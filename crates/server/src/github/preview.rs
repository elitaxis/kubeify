//! Pull request previews.
//!
//! An environment opts in with preview settings (it becomes a *template*).
//! When a pull request against a repository one of its resources builds
//! from is opened, reopened or gets new commits, Kubeify creates (or
//! updates) an ephemeral environment `pr-<n>-<template>` in the same
//! project: a copy of the template's apps, services and volumes and their
//! variables, with every resource that builds from the pull request's
//! repository switched to `refs/pull/<n>/head` and pinned to its head
//! commit. Each deploy goes through the shared entry point (deploy
//! controls apply). When the pull request is closed or merged, or the
//! preview idles past its TTL, the environment is deleted with its
//! containers, volumes and host ports.
//!
//! **Fork safety**: pull requests from forks are not previewed unless the
//! template allows fork previews, and their previews **never** receive
//! secret values (secret variables and secret files are copied empty;
//! variable groups, which may hold secrets, are not attached), whatever
//! `include_secrets` says. Same-repository pull requests get secret values
//! only with `include_secrets`.
//!
//! Not copied: one-click databases and cron jobs (point previews at a
//! shared staging database through variables instead).
//!
//! URLs: until wildcard preview domains (Phase 5), the comment lists each
//! published port as `http://<server address>:<host port>`; the
//! `github_previews.url` slot is reserved for the preview domain.

use std::collections::BTreeMap;

use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::deploy::{DeployOrigin, OriginKind, ResourceKind};
use kubeify_core::{EnvironmentId, Error as CoreError, ResourceId, VariableId};
use kubeify_db::DbError;
use kubeify_db::deploy::{
    self as ddb, NewResource, Resource, StoredValue, VarOwner, VariableWrite,
};
use kubeify_db::github::{
    self as gdb, GithubApp, Installation, Preview, PreviewSettings, PreviewWrite,
};
use kubeify_db::tenancy::{self, Environment};
use zeroize::Zeroizing;

use super::events::{PrAction, PullRequest};
use super::trigger::{self, Started};
use crate::audit::{AuditEntry, AuditTarget};
use crate::deploy::snapshot;
use crate::secrets::SecretContext;
use crate::state::AppState;

/// The preview environment slug of a pull request.
#[must_use]
pub fn preview_slug(number: i64, template_slug: &str) -> String {
    let mut s = format!("pr-{number}-{template_slug}");
    s.truncate(kubeify_core::validate::name::MAX_SLUG_LEN);
    while s.ends_with('-') {
        s.pop();
    }
    s
}

/// The ref a pull request's head is fetched from (works for forks).
#[must_use]
pub fn pull_ref(number: i64) -> String {
    format!("refs/pull/{number}/head")
}

/// Whether secret values may be copied into a preview.
#[must_use]
pub fn secrets_allowed(settings: &PreviewSettings, fork: bool) -> bool {
    settings.include_secrets && !fork
}

/// Template environments (preview settings on) with a resource building
/// from `repository_id` of `inst`, and those resources.
async fn templates(
    state: &AppState,
    inst: &Installation,
    repository_id: i64,
) -> Result<Vec<(Environment, PreviewSettings)>, CoreError> {
    let resources =
        gdb::resources_for_repository(&state.pool, inst.org_id, inst.id, repository_id).await?;
    let mut envs: Vec<EnvironmentId> = resources.iter().map(|r| r.environment_id).collect();
    envs.sort();
    envs.dedup();
    let mut out = Vec::new();
    for e in envs {
        let Some(s) = gdb::preview_settings(&state.pool, e)
            .await?
            .filter(|s| s.enabled)
        else {
            continue;
        };
        // A preview environment is never a template itself.
        if gdb::preview_of_environment(&state.pool, e).await?.is_some() {
            continue;
        }
        if let Some(env) = tenancy::get_environment(&state.pool, e)
            .await?
            .filter(|x| x.deleted_at.is_none())
        {
            out.push((env, s));
        }
    }
    Ok(out)
}

/// Handles a `pull_request` event; returns a summary for the delivery log.
pub async fn on_pull_request(
    state: &AppState,
    _app: &GithubApp,
    inst: &Installation,
    pr: &PullRequest,
) -> Result<String, CoreError> {
    let templates = templates(state, inst, pr.repository_id).await?;
    if templates.is_empty() {
        return Ok("no environment previews this repository".into());
    }
    let mut notes = Vec::new();
    for (template, settings) in templates {
        let note = match pr.action {
            PrAction::Close => close(state, inst, &template, pr).await?,
            PrAction::Update => update(state, inst, &template, &settings, pr).await?,
        };
        notes.push(format!("{}: {note}", template.slug));
    }
    Ok(notes.join("; "))
}

fn write<'a>(inst: &Installation, template: &Environment, pr: &'a PullRequest) -> PreviewWrite<'a> {
    PreviewWrite {
        org_id: template.org_id,
        project_id: template.project_id,
        template_environment_id: template.id,
        installation_ref: inst.id,
        repository_id: pr.repository_id,
        repository: &pr.repository,
        pull_request: i32::try_from(pr.number).unwrap_or(i32::MAX),
        head_sha: &pr.head_sha,
        head_ref: &pr.head_ref,
        fork: pr.fork,
    }
}

async fn close(
    state: &AppState,
    inst: &Installation,
    template: &Environment,
    pr: &PullRequest,
) -> Result<String, CoreError> {
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let p = gdb::lock_preview(&mut tx, &write(inst, template, pr)).await?;
    let how = if pr.merged { "merged" } else { "closed" };
    if let Some(env) = p.environment_id {
        teardown_environment(
            state,
            &mut tx,
            env,
            &format!("pull request #{} {how}", pr.number),
        )
        .await?;
    }
    gdb::update_preview(
        &mut tx,
        p.id,
        None,
        &pr.head_sha,
        &pr.head_ref,
        pr.fork,
        p.secrets_included,
        "closed",
        &format!("pull request {how}"),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(format!("preview of #{} removed ({how})", pr.number))
}

/// Deletes a preview environment now: its resources' containers, volumes
/// and ports are removed and the rows purged by housekeeping.
pub async fn teardown_environment(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    env: EnvironmentId,
    why: &str,
) -> Result<(), CoreError> {
    let Some(e) = tenancy::get_environment(&mut *conn, env).await? else {
        return Ok(());
    };
    if e.deleted_at.is_some() {
        return Ok(());
    }
    let resources = ddb::list_resources(&mut *conn, env, false).await?;
    for r in &resources {
        if let Some(active) = ddb::active_deployment(&mut *conn, r.id).await? {
            // Best effort: the job stops at its next safe point.
            let _ = crate::deploy::job::cancel(state, &active).await;
        }
        crate::deploy::queue_teardown(state, &mut *conn, r, true).await?;
        ddb::set_desired_state(&mut *conn, r.id, "stopped").await?;
        ddb::release_ports(&mut *conn, r.id).await?;
    }
    // Recovery window 0: purged by the next housekeeping run.
    tenancy::soft_delete_environment(&mut *conn, env, None, 0).await?;
    crate::audit::record_system(
        &mut *conn,
        AuditEntry::new(
            "environment.delete",
            AuditTarget::org(e.org_id, "environment", e.id, &e.slug).in_project(e.project_id),
        )
        .metadata(serde_json::json!({"preview": true, "reason": why})),
    )
    .await?;
    Ok(())
}

async fn update(
    state: &AppState,
    inst: &Installation,
    template: &Environment,
    settings: &PreviewSettings,
    pr: &PullRequest,
) -> Result<String, CoreError> {
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let p = gdb::lock_preview(&mut tx, &write(inst, template, pr)).await?;
    let skip = |note: String| (note, "skipped");
    let decision = if pr.fork && !settings.fork_previews {
        Some(skip(
            "pull requests from forks are not previewed (fork previews are off)".into(),
        ))
    } else if p.state != "active"
        && gdb::count_active_previews(&mut *tx, template.id).await?
            >= i64::from(settings.max_previews)
    {
        Some(skip(format!(
            "the limit of {} concurrent previews is reached",
            settings.max_previews
        )))
    } else {
        None
    };
    if let Some((note, st)) = decision {
        gdb::update_preview(
            &mut tx,
            p.id,
            p.environment_id,
            &pr.head_sha,
            &pr.head_ref,
            pr.fork,
            p.secrets_included,
            if p.state == "active" { "active" } else { st },
            &note,
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
        return Ok(note);
    }
    // Reuse the live preview environment, or create one.
    let existing = match p.environment_id {
        Some(e) => tenancy::get_environment(&mut *tx, e)
            .await?
            .filter(|x| x.deleted_at.is_none()),
        None => None,
    };
    let (env, created, secrets) = match existing {
        Some(e) => (e, false, p.secrets_included && !pr.fork),
        None => {
            let secrets = secrets_allowed(settings, pr.fork);
            let env = create_environment(state, &mut tx, template, pr, secrets).await?;
            (env, true, secrets)
        }
    };
    gdb::update_preview(
        &mut tx,
        p.id,
        Some(env.id),
        &pr.head_sha,
        &pr.head_ref,
        pr.fork,
        secrets,
        "active",
        if created { "created" } else { "updated" },
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;

    // Deploy: the pull request's resources at the head commit; on
    // creation also the others (their template sources).
    let origin = DeployOrigin {
        kind: OriginKind::PullRequest,
        provider: "github".into(),
        repository: pr.repository.clone(),
        repository_id: Some(pr.repository_id),
        branch: pr.head_ref.clone(),
        base_branch: Some(pr.base_ref.clone()),
        commit: pr.head_sha.clone(),
        pull_request: u64::try_from(pr.number).ok(),
        actor: pr.sender.clone(),
        fork: pr.fork,
    };
    let mut queued = 0;
    let mut refused = Vec::new();
    for r in ddb::list_resources(&state.pool, env.id, false).await? {
        let Ok(kind) = r.kind() else { continue };
        if !kind.runs_containers() {
            continue;
        }
        let spec: ResourceSpec = serde_json::from_value(r.spec.clone()).unwrap_or_default();
        let ours = spec
            .source
            .as_ref()
            .and_then(|s| s.github())
            .is_some_and(|g| {
                g.installation_id == inst.id && g.repository_id == Some(pr.repository_id)
            });
        let started = if ours {
            trigger::deploy(state, r.id, inst.id, origin.clone()).await?
        } else if created {
            deploy_plain(state, &r).await?
        } else {
            continue;
        };
        match started {
            Started::Queued(_) | Started::AwaitingApproval(_) | Started::Waiting => queued += 1,
            Started::Refused(c, m) => refused.push(format!("{}: {c} ({m})", r.slug)),
        }
    }
    let mut note = format!(
        "preview {} ({} deploy(s) started{})",
        if created { "created" } else { "updated" },
        queued,
        if secrets {
            ", secrets included"
        } else {
            ", secrets withheld"
        }
    );
    if !refused.is_empty() {
        note.push_str(&format!("; refused: {}", refused.join(", ")));
        gdb::update_preview(
            &mut *state.pool.acquire().await.map_err(DbError::from)?,
            p.id,
            Some(env.id),
            &pr.head_sha,
            &pr.head_ref,
            pr.fork,
            secrets,
            "active",
            &note,
        )
        .await?;
    }
    Ok(note)
}

/// Deploys a copied resource that does not build from the pull request.
async fn deploy_plain(state: &AppState, r: &Resource) -> Result<Started, CoreError> {
    use crate::deploy::ops::{self, Outcome, Request};
    let (Some(project), Some(env)) = (
        tenancy::get_project(&state.pool, r.project_id).await?,
        tenancy::get_environment(&state.pool, r.environment_id).await?,
    ) else {
        return Ok(Started::Refused("not_found".into(), "gone".into()));
    };
    let caller = trigger::caller(None);
    let req = Request {
        idempotency_key: Some(format!("github:preview:{}", r.id)),
        ..Request::new(kubeify_core::deploy::Trigger::Deploy)
    };
    Ok(
        match ops::start(state, &caller, r, &project, &env, req).await {
            Ok(Outcome::Queued { deployment, .. }) => Started::Queued(deployment.id),
            Ok(Outcome::AwaitingApproval { request, .. }) => Started::AwaitingApproval(request.id),
            Err(e) if e.status().is_server_error() => {
                return Err(CoreError::internal(std::io::Error::other(
                    e.to_problem().detail.unwrap_or_default(),
                )));
            }
            Err(e) => {
                let (c, m) = trigger::refusal(&e);
                Started::Refused(c, m)
            }
        },
    )
}

/// Re-encrypts a ciphertext for another object (contexts bind the row).
async fn reseal(
    state: &AppState,
    from: &SecretContext,
    to: &SecretContext,
    ct: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let plain = state
        .keyring
        .decrypt(from, ct)
        .await
        .map_err(CoreError::from)?;
    state
        .keyring
        .encrypt(to, plain.expose())
        .await
        .map_err(CoreError::from)
}

/// Creates the preview environment: copies of the template's apps,
/// services and volumes with their variables.
async fn create_environment(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    template: &Environment,
    pr: &PullRequest,
    secrets: bool,
) -> Result<Environment, CoreError> {
    let slug = preview_slug(pr.number, &template.slug);
    let name: String = format!("PR #{} ({})", pr.number, template.name)
        .chars()
        .take(100)
        .collect();
    let env = tenancy::create_environment(
        &mut *conn,
        template.org_id,
        template.project_id,
        &slug,
        &name,
        // Previews inherit the template's protection (approvals) ...
        template.protected,
    )
    .await
    .map_err(|e| {
        if e.unique_violation().is_some() {
            CoreError::Conflict(format!(
                "an environment '{slug}' already exists in the project"
            ))
        } else {
            e.into()
        }
    })?;
    let org = template.org_id;
    // ... and its deploy controls (allowed sources: a fork's preview also
    // needs the template's `allow_fork_pull_requests`).
    if let Some(mut c) =
        kubeify_db::deploy_controls::environment_controls(&mut *conn, template.id).await?
    {
        c.environment_id = env.id;
        kubeify_db::deploy_controls::put_environment_controls(conn, &c).await?;
    }
    // Environment variables.
    for v in ddb::list_variables(&mut *conn, VarOwner::Environment(template.id)).await? {
        copy_variable(state, conn, org, &v, VarOwner::Environment(env.id), secrets).await?;
    }
    for r in ddb::list_resources(&mut *conn, template.id, false).await? {
        let Ok(kind) = r.kind() else { continue };
        if !matches!(
            kind,
            ResourceKind::App | ResourceKind::Service | ResourceKind::Volume
        ) {
            continue;
        }
        copy_resource(state, conn, &r, &env, pr, secrets).await?;
    }
    crate::audit::record_system(
        &mut *conn,
        AuditEntry::new(
            "environment.create",
            AuditTarget::org(org, "environment", env.id, &env.slug).in_project(env.project_id),
        )
        .metadata(serde_json::json!({
            "preview": true, "template_environment_id": template.id,
            "repository": pr.repository, "pull_request": pr.number, "fork": pr.fork,
            "secrets_included": secrets,
        })),
    )
    .await?;
    Ok(env)
}

async fn copy_variable(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    org: kubeify_core::OrgId,
    v: &ddb::Variable,
    owner: VarOwner,
    secrets: bool,
) -> Result<(), CoreError> {
    let id = VariableId::generate();
    let sealed;
    let value = if v.secret {
        let plain: Zeroizing<Vec<u8>> = match (&v.ciphertext, secrets) {
            (Some(ct), true) => Zeroizing::new(
                state
                    .keyring
                    .decrypt(&snapshot::variable_context(org, v.id), ct)
                    .await
                    .map_err(CoreError::from)?
                    .expose()
                    .to_vec(),
            ),
            // Withheld: the name stays, the value is empty.
            _ => Zeroizing::new(Vec::new()),
        };
        sealed = state
            .keyring
            .encrypt(&snapshot::variable_context(org, id), &plain)
            .await
            .map_err(CoreError::from)?;
        StoredValue::Sealed(&sealed)
    } else {
        StoredValue::Plain(v.value.as_deref().unwrap_or_default())
    };
    ddb::insert_variable(
        conn,
        id,
        org,
        owner,
        &VariableWrite {
            name: &v.name,
            value,
            build: v.build,
            runtime: v.runtime,
            by: None,
        },
    )
    .await?;
    Ok(())
}

async fn copy_resource(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    env: &Environment,
    pr: &PullRequest,
    secrets: bool,
) -> Result<ResourceId, CoreError> {
    let org = r.org_id;
    let mut spec: ResourceSpec =
        serde_json::from_value(r.spec.clone()).map_err(CoreError::internal)?;
    if let Some(g) = spec.source.as_mut().and_then(|s| s.github_mut())
        && g.repository_id == Some(pr.repository_id)
    {
        g.git_ref = pull_ref(pr.number);
        g.auto_deploy = false;
    }
    // Published ports get fresh host ports from the server's range.
    for p in &mut spec.ports {
        if let Some(publish) = p.publish.as_mut() {
            publish.host_port = None;
        }
    }
    let id = ResourceId::generate();
    let spec_json = serde_json::to_value(&spec).map_err(CoreError::internal)?;
    let new = ddb::insert_resource(
        conn,
        &NewResource {
            id,
            org_id: org,
            project_id: env.project_id,
            environment_id: env.id,
            kind: r.kind()?,
            slug: &r.slug,
            name: &r.name,
            description: &r.description,
            server_id: r.server_id,
            placement: &r.placement,
            spec: &spec_json,
            created_by: None,
        },
    )
    .await?;
    crate::deploy::placement::sync_ports(conn, id, r.server_id, &spec)
        .await
        .map_err(|e| CoreError::Conflict(e.to_problem().detail.unwrap_or_default()))?;
    // Files.
    for f in ddb::list_files(&mut *conn, r.id).await? {
        let content = if f.secret {
            let plain: Zeroizing<Vec<u8>> = if secrets {
                Zeroizing::new(
                    state
                        .keyring
                        .decrypt(&snapshot::file_context(org, r.id, &f.path), &f.content)
                        .await
                        .map_err(CoreError::from)?
                        .expose()
                        .to_vec(),
                )
            } else {
                Zeroizing::new(Vec::new())
            };
            state
                .keyring
                .encrypt(&snapshot::file_context(org, id, &f.path), &plain)
                .await
                .map_err(CoreError::from)?
        } else {
            f.content.clone()
        };
        ddb::put_file(
            conn,
            id,
            &ddb::StoredFile {
                path: f.path.clone(),
                secret: f.secret,
                content,
            },
        )
        .await?;
    }
    // Pull credentials (used by the Engine only, never visible to the
    // workload) and clone credentials of other Git sources.
    if let (Some(ct), Some(user), Some(server)) =
        (&r.registry_auth, &r.registry_username, &r.registry_server)
    {
        let ct = reseal(
            state,
            &snapshot::registry_context(org, r.id),
            &snapshot::registry_context(org, id),
            ct,
        )
        .await?;
        ddb::set_registry_auth(conn, id, Some((&ct, user, server))).await?;
    }
    if let Some(mut c) = kubeify_db::builds::git_credentials(&mut *conn, r.id).await? {
        c.ciphertext = reseal(
            state,
            &crate::deploy::git::credentials_context(org, r.id),
            &crate::deploy::git::credentials_context(org, id),
            &c.ciphertext,
        )
        .await?;
        c.resource_id = id;
        kubeify_db::builds::put_git_credentials(conn, &c).await?;
    }
    // Variables; groups (which may hold secrets) only with secrets.
    for v in ddb::list_variables(&mut *conn, VarOwner::Resource(r.id)).await? {
        copy_variable(state, conn, org, &v, VarOwner::Resource(id), secrets).await?;
    }
    if secrets {
        let groups: Vec<_> = ddb::resource_groups(&mut *conn, r.id)
            .await?
            .into_iter()
            .map(|g| g.id)
            .collect();
        if !groups.is_empty() {
            ddb::set_resource_groups(conn, id, &groups).await?;
        }
    }
    crate::audit::record_system(
        &mut *conn,
        AuditEntry::new("resource.create", crate::deploy::ops::resource_audit(&new))
            .metadata(serde_json::json!({"preview": true, "copied_from": r.id})),
    )
    .await?;
    Ok(id)
}

/// Tears down previews idle past their TTL (housekeeping).
pub async fn expire(state: &AppState) -> Result<usize, CoreError> {
    let due = gdb::expired_previews(&state.pool).await?;
    let mut n = 0;
    for p in due {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        if let Some(env) = p.environment_id {
            teardown_environment(state, &mut tx, env, "preview expired").await?;
        }
        gdb::update_preview(
            &mut tx,
            p.id,
            None,
            &p.head_sha,
            &p.head_ref,
            p.fork,
            p.secrets_included,
            "expired",
            "no new commits within the preview's time to live",
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
        n += 1;
    }
    Ok(n)
}

/// One line of the preview comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentLine {
    /// Resource slug.
    pub slug: String,
    /// Status text.
    pub status: String,
    /// URLs (published ports).
    pub urls: Vec<String>,
}

/// The overall state of a preview from its resources' deployments.
#[must_use]
pub fn overall(states: &[Option<String>]) -> &'static str {
    if states.iter().any(|s| s.as_deref() == Some("failed")) {
        "Failed"
    } else if states.iter().all(|s| s.as_deref() == Some("succeeded")) && !states.is_empty() {
        "Ready"
    } else {
        "Deploying"
    }
}

/// The preview comment (Markdown). The first line is a hidden marker.
#[must_use]
pub fn comment_body(
    p: &Preview,
    template: &str,
    lines: &[CommentLine],
    states: &[Option<String>],
    dashboard: Option<&str>,
) -> String {
    let mut s = format!("<!-- kubeify-preview:{} -->\n", p.id);
    let head = &p.head_sha[..p.head_sha.len().min(7)];
    match p.state.as_str() {
        "active" => {
            s.push_str(&format!(
                "**Kubeify preview** of `{template}` for {head}: **{}**\n\n",
                overall(states)
            ));
            if !lines.is_empty() {
                s.push_str("| Resource | Status | URL |\n|---|---|---|\n");
                for l in lines {
                    let urls = if l.urls.is_empty() {
                        "—".to_owned()
                    } else {
                        l.urls.join("<br>")
                    };
                    s.push_str(&format!("| `{}` | {} | {} |\n", l.slug, l.status, urls));
                }
                s.push('\n');
            }
            s.push_str(if p.secrets_included {
                "Secret values were copied from the template environment.\n"
            } else if p.fork {
                "This pull request comes from a fork: secret values were **not** copied.\n"
            } else {
                "Secret values were not copied (the template does not include secrets).\n"
            });
            s.push_str(
                "URLs are the server's address and published port until preview domains are set up.\n",
            );
        }
        "skipped" => s.push_str(&format!(
            "**Kubeify preview** of `{template}`: not created — {}.\n",
            p.note
        )),
        "expired" => s.push_str(&format!(
            "**Kubeify preview** of `{template}`: removed after its time to live without new commits.\n"
        )),
        _ => s.push_str(&format!(
            "**Kubeify preview** of `{template}`: removed ({}).\n",
            p.note
        )),
    }
    if let Some(d) = dashboard {
        s.push_str(&format!("\n[Open in Kubeify]({d})\n"));
    }
    s
}

/// Comment lines and deployment states of a preview environment.
pub async fn comment_lines(
    state: &AppState,
    env: EnvironmentId,
) -> Result<(Vec<CommentLine>, Vec<Option<String>>), CoreError> {
    let rows = gdb::environment_deploy_states(&state.pool, env).await?;
    let mut lines = Vec::new();
    let mut states = Vec::new();
    let mut addresses: BTreeMap<kubeify_core::ServerId, String> = BTreeMap::new();
    for r in rows {
        if r.kind == ResourceKind::Volume.as_str() {
            continue;
        }
        states.push(r.state.clone());
        let status = match r.state.as_deref() {
            None => "not deployed".to_owned(),
            Some("succeeded") => format!(
                "deployed{}",
                r.commit_sha
                    .as_deref()
                    .map(|c| format!(" ({})", &c[..c.len().min(7)]))
                    .unwrap_or_default()
            ),
            Some("failed") => format!(
                "failed: {}",
                r.error_message
                    .unwrap_or_default()
                    .chars()
                    .filter(|c| !c.is_control() && *c != '|')
                    .take(120)
                    .collect::<String>()
            ),
            Some(s) => s.to_owned(),
        };
        let mut urls = Vec::new();
        for p in ddb::resource_ports(&state.pool, r.resource_id).await? {
            if p.protocol != "tcp" {
                continue;
            }
            let addr = match addresses.get(&p.server_id) {
                Some(a) => a.clone(),
                None => {
                    let a = crate::ops::databases::server_address(state, p.server_id).await;
                    addresses.insert(p.server_id, a.clone());
                    a
                }
            };
            urls.push(format!("http://{addr}:{}", p.host_port));
        }
        lines.push(CommentLine {
            slug: r.slug,
            status,
            urls,
        });
    }
    Ok((lines, states))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn settings(include: bool) -> PreviewSettings {
        PreviewSettings {
            environment_id: EnvironmentId::generate(),
            org_id: kubeify_core::OrgId::generate(),
            enabled: true,
            include_secrets: include,
            fork_previews: true,
            max_previews: 5,
            ttl_hours: 72,
            updated_by: None,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn forks_never_get_secrets() {
        assert!(secrets_allowed(&settings(true), false));
        assert!(!secrets_allowed(&settings(true), true));
        assert!(!secrets_allowed(&settings(false), false));
        assert!(!secrets_allowed(&settings(false), true));
    }

    #[test]
    fn slugs_and_refs() {
        assert_eq!(preview_slug(12, "staging"), "pr-12-staging");
        let long = preview_slug(123_456, &"a".repeat(40));
        assert!(long.len() <= 40 && long.starts_with("pr-123456-"));
        assert!(kubeify_core::validate::Slug::parse(&long).is_ok());
        assert!(kubeify_core::validate::Slug::parse(&preview_slug(7, "x-")).is_ok());
        assert_eq!(pull_ref(7), "refs/pull/7/head");
        assert!(kubeify_core::deploy::build::check_git_ref(&pull_ref(7)).is_ok());
    }

    fn preview(state: &str, fork: bool, secrets: bool) -> Preview {
        Preview {
            id: Uuid::nil(),
            org_id: kubeify_core::OrgId::generate(),
            project_id: kubeify_core::ProjectId::generate(),
            template_environment_id: EnvironmentId::generate(),
            environment_id: None,
            installation_ref: Uuid::nil(),
            repository_id: 1,
            repository: "a/b".into(),
            pull_request: 3,
            head_sha: "0123456789abcdef0123456789abcdef01234567".into(),
            head_ref: "f".into(),
            fork,
            secrets_included: secrets,
            state: state.into(),
            note: "pull request merged".into(),
            comment_id: None,
            comment_hash: None,
            url: None,
            last_event_at: time::OffsetDateTime::UNIX_EPOCH,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
            closed_at: None,
        }
    }

    #[test]
    fn comments() {
        let lines = vec![CommentLine {
            slug: "api".into(),
            status: "deployed (0123456)".into(),
            urls: vec!["http://203.0.113.5:20001".into()],
        }];
        let states = vec![Some("succeeded".to_owned())];
        let c = comment_body(
            &preview("active", true, false),
            "staging",
            &lines,
            &states,
            Some("https://p/x"),
        );
        assert!(c.starts_with("<!-- kubeify-preview:"));
        assert!(c.contains("**Ready**"));
        assert!(c.contains("http://203.0.113.5:20001"));
        assert!(c.contains("fork: secret values were **not** copied"));
        assert!(c.contains("[Open in Kubeify](https://p/x)"));
        let closed = comment_body(&preview("closed", false, false), "staging", &[], &[], None);
        assert!(closed.contains("removed (pull request merged)"));
        assert_eq!(
            overall(&[Some("succeeded".into()), Some("failed".into())]),
            "Failed"
        );
        assert_eq!(overall(&[Some("building".into())]), "Deploying");
        assert_eq!(overall(&[]), "Deploying");
    }
}
