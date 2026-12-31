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
//! URLs: the comment lists each resource's domains (Phase 5 preview
//! domains: generated under the wildcard base or as sslip.io-style names by
//! `crate::routing`, which also fills `github_previews.url`) and then each
//! published port as `http://<server address>:<host port>`.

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
use super::trigger::{self, Event, Started};
use crate::audit::{AuditEntry, AuditTarget};
use crate::deploy::snapshot;
use crate::secrets::SecretContext;
use crate::state::AppState;

/// The preview environment slug of a pull request:
/// `pr-<number>-<repository hash>-<template>`. The short hash of the
/// repository ID keeps pull requests of different repositories (same
/// number, same template) apart. When that is too long the template part
/// is cut and a short hash of the whole template slug is appended, so two
/// long templates sharing a prefix still get different slugs.
#[must_use]
pub fn preview_slug(number: i64, template_slug: &str, repository_id: i64) -> String {
    use sha2::{Digest, Sha256};
    let max = kubeify_core::validate::name::MAX_SLUG_LEN;
    let hash = hex::encode(Sha256::digest(repository_id.to_string().as_bytes()));
    let mut s = format!("pr-{number}-{}-{template_slug}", &hash[..4]);
    let trim = |s: &mut String| {
        while s.ends_with('-') {
            s.pop();
        }
    };
    if s.len() <= max {
        trim(&mut s);
        return s;
    }
    let tail = format!(
        "-{}",
        &hex::encode(Sha256::digest(template_slug.as_bytes()))[..4]
    );
    s.truncate(max - tail.len());
    trim(&mut s);
    s.push_str(&tail);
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
    app: &GithubApp,
    inst: &Installation,
    pr: &PullRequest,
    event: &Event,
) -> Result<String, CoreError> {
    if pr.action == PrAction::Close {
        return close(state, inst, pr).await;
    }
    let templates = templates(state, inst, pr.repository_id).await?;
    if templates.is_empty() {
        return Ok("No environment makes previews for this repository.".into());
    }
    let mut notes = Vec::new();
    for (template, settings) in templates {
        let note = update(state, app, inst, &template, &settings, pr, event).await?;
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

/// Tears down every preview of a closed pull request, straight from the
/// preview rows (whether or not previews are still enabled, or the
/// template still builds from the repository).
async fn close(
    state: &AppState,
    inst: &Installation,
    pr: &PullRequest,
) -> Result<String, CoreError> {
    let number = i32::try_from(pr.number).unwrap_or(i32::MAX);
    let ids = gdb::previews_of_pull_request(&state.pool, inst.id, pr.repository_id, number).await?;
    if ids.is_empty() {
        return Ok("This pull request had no preview.".into());
    }
    let how = if pr.merged { "merged" } else { "closed" };
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    for id in &ids {
        let Some(p) = gdb::lock_preview_by_id(&mut tx, *id).await? else {
            continue;
        };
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
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(format!(
        "Pull request #{} was {how}. Removed {}.",
        pr.number,
        super::webhook::counted(ids.len(), "preview", "previews")
    ))
}

/// Closes active previews (their environments torn down) in `conn`'s
/// transaction, e.g. before their app, installation or template goes.
/// Returns how many were closed.
pub async fn close_previews(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    ids: &[uuid::Uuid],
    why: &str,
) -> Result<usize, CoreError> {
    let mut n = 0;
    for id in ids {
        let Some(p) = gdb::lock_preview_by_id(&mut *conn, *id).await? else {
            continue;
        };
        if p.state != "active" {
            continue;
        }
        if let Some(env) = p.environment_id {
            teardown_environment(state, &mut *conn, env, why).await?;
        }
        gdb::update_preview(
            &mut *conn,
            p.id,
            None,
            &p.head_sha,
            &p.head_ref,
            p.fork,
            p.secrets_included,
            "closed",
            why,
        )
        .await?;
        n += 1;
    }
    Ok(n)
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
    app: &GithubApp,
    inst: &Installation,
    template: &Environment,
    settings: &PreviewSettings,
    pr: &PullRequest,
    event: &Event,
) -> Result<String, CoreError> {
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    // One pull request at a time per template: two cannot both take the
    // last of `max_previews`.
    gdb::lock_preview_template(&mut tx, template.id).await?;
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
            "the limit of {} previews at once is reached",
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
            // In a savepoint: a preview that does not fit the quotas is
            // skipped (the comment says why), nothing of it is kept.
            let mut sp = sqlx::Acquire::begin(&mut *tx)
                .await
                .map_err(DbError::from)?;
            match create_environment(state, &mut sp, template, pr, secrets).await? {
                Ok(env) => {
                    sp.commit().await.map_err(DbError::from)?;
                    (env, true, secrets)
                }
                Err(refusal) => {
                    sp.rollback().await.map_err(DbError::from)?;
                    let note = refusal;
                    gdb::update_preview(
                        &mut tx,
                        p.id,
                        None,
                        &pr.head_sha,
                        &pr.head_ref,
                        pr.fork,
                        p.secrets_included,
                        "skipped",
                        &note,
                    )
                    .await?;
                    tx.commit().await.map_err(DbError::from)?;
                    return Ok(note);
                }
            }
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
    if created || p.state != "active" {
        // Its apps and services now want preview domains (an active
        // preview makes them candidates): name them now, not at the
        // routing leader's backstop.
        crate::routing::generated_changed(state);
    }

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
        web_url: Some(app.web_url.clone()),
        digest: None,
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
            trigger::deploy(state, r.id, inst.id, origin.clone(), event).await?
        } else if created {
            deploy_plain(state, &r, None).await?
        } else if never_deployed(state, &r).await? {
            // A copy whose first deploy failed (or never started): retry
            // it with this update (once per head commit).
            deploy_plain(state, &r, Some(&pr.head_sha)).await?
        } else {
            continue;
        };
        match started {
            Started::Queued(_)
            | Started::AwaitingApproval(_)
            | Started::Waiting
            | Started::Superseded => queued += 1,
            Started::Refused(_, m) => refused.push(format!(
                "{}: {}",
                r.slug,
                m.trim_end().trim_end_matches('.')
            )),
        }
    }
    let mut note = format!(
        "preview {}, {} started, secret values {}",
        if created { "created" } else { "updated" },
        super::webhook::counted(queued, "deploy", "deploys"),
        if secrets { "included" } else { "left out" }
    );
    if !refused.is_empty() {
        note.push_str(&format!(". Not deployed: {}", refused.join("; ")));
        // Only while still active: the pull request may have been closed
        // meanwhile, and a late note must not bring the preview back.
        gdb::set_active_preview_note(&state.pool, p.id, &note).await?;
    }
    Ok(note)
}

/// Whether a copied resource has never been deployed successfully and
/// nothing is in progress for it (its first deploy failed, was cancelled,
/// or never started).
async fn never_deployed(state: &AppState, r: &Resource) -> Result<bool, CoreError> {
    if r.current_deployment_id.is_some() {
        return Ok(false);
    }
    let latest = ddb::list_deployments(&state.pool, r.id, None, 1).await?;
    Ok(latest
        .first()
        .is_none_or(|d| matches!(d.state.as_str(), "failed" | "cancelled")))
}

/// Deploys a copied resource that does not build from the pull request
/// (`retry`: the head commit of a later update retrying a failed first
/// deploy; one attempt per commit).
async fn deploy_plain(
    state: &AppState,
    r: &Resource,
    retry: Option<&str>,
) -> Result<Started, CoreError> {
    use crate::deploy::ops::{self, Outcome, Request};
    let (Some(project), Some(env)) = (
        tenancy::get_project(&state.pool, r.project_id).await?,
        tenancy::get_environment(&state.pool, r.environment_id).await?,
    ) else {
        return Ok(Started::Refused("not_found".into(), "gone".into()));
    };
    let caller = trigger::caller(None);
    let req = Request {
        idempotency_key: Some(match retry {
            Some(sha) => format!("github:preview:{}:{sha}", r.id),
            None => format!("github:preview:{}", r.id),
        }),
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
/// services and volumes with their variables. `Ok(Err(why))`: the preview
/// cannot be created — a copy would exceed a project or environment quota,
/// or the slug is taken (nothing should be kept).
async fn create_environment(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    template: &Environment,
    pr: &PullRequest,
    secrets: bool,
) -> Result<Result<Environment, String>, CoreError> {
    // Held until the copies exist: a preview is as private as its project
    // (n94), and nothing it copies may open it.
    let tailscale_only =
        kubeify_db::tailscale::share_project(&mut *conn, template.project_id).await?;
    let slug = preview_slug(pr.number, &template.slug, pr.repository_id);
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
    .await;
    let env = match env {
        Ok(env) => env,
        // Another environment already has this slug: skip the preview
        // (the comment says why) rather than failing the event.
        Err(e) if e.unique_violation().is_some() => {
            return Ok(Err(format!(
                "an environment '{slug}' already exists in the project"
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let org = template.org_id;
    gdb::mark_preview_environment(&mut *conn, env.id, org).await?;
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
        if tailscale_only
            && let Ok(spec) = serde_json::from_value::<ResourceSpec>(r.spec.clone())
            && let Err(e) = crate::tailscale::guard_spec(conn, template.project_id, &spec).await
        {
            return Ok(Err(format!(
                "{}: {}",
                r.name,
                e.to_problem().detail.unwrap_or_default()
            )));
        }
        if let Err(why) = copy_resource(state, conn, &r, &env, pr, secrets).await? {
            return Ok(Err(format!("it does not fit the quotas: {why}")));
        }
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
    Ok(Ok(env))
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

/// Copies a template resource into the preview environment. `Ok(Err(why))`:
/// the copy would exceed a quota.
async fn copy_resource(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    env: &Environment,
    pr: &PullRequest,
    secrets: bool,
) -> Result<Result<ResourceId, String>, CoreError> {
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
    // Quotas apply to previews like to any resource (count and storage
    // now; replicas, CPU and memory when each deploy starts).
    if let Err(e) = crate::deploy::controls::quota::enforce_subject(
        &mut *conn,
        &crate::deploy::controls::quota::Subject {
            id,
            project_id: env.project_id,
            environment_id: env.id,
            kind: r.kind().ok(),
            spec: &spec,
            running: false,
        },
    )
    .await
    {
        if e.reason() == Some("quota_exceeded") {
            return Ok(Err(e.to_problem().detail.unwrap_or_default()));
        }
        return Err(CoreError::internal(std::io::Error::other(
            e.to_problem().detail.unwrap_or_default(),
        )));
    }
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
    crate::deploy::placement::sync_ports(conn, state.agents.as_ref(), id, r.server_id, &spec)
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
    Ok(Ok(id))
}

/// Blanks the secret values copied into live previews whose template no
/// longer allows them (previews turned off, or secret copying turned off):
/// secret variables and secret files (path kept, content emptied), and
/// unlinks the variable groups the copies used (leader housekeeping).
/// Running containers keep their environment and files until the
/// preview's next deploy. Turning secret copying back on does not refill
/// live previews (only previews created afterwards get secrets). Returns
/// how many previews changed.
pub async fn withdraw_secrets(state: &AppState) -> Result<usize, CoreError> {
    let mut n = 0;
    for p in gdb::previews_with_withdrawn_secrets(&state.pool, None).await? {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        if withdraw_preview_secrets(state, &mut tx, &p).await? {
            tx.commit().await.map_err(DbError::from)?;
            n += 1;
        }
    }
    Ok(n)
}

/// [`withdraw_secrets`] for the live previews of one template, in the
/// caller's transaction: the settings change that turns secret copying (or
/// previews) off withdraws them at once, under the template lock, so no
/// pull request event deploys the copies in between (DS P4 N2). Returns
/// how many previews changed.
pub async fn withdraw_template_secrets(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    template: EnvironmentId,
) -> Result<usize, CoreError> {
    let mut n = 0;
    for p in gdb::previews_with_withdrawn_secrets(&mut *conn, Some(template)).await? {
        if withdraw_preview_secrets(state, conn, &p).await? {
            n += 1;
        }
    }
    Ok(n)
}

/// Blanks one preview's copied secrets in `conn`'s transaction (`false`:
/// already withdrawn, or no longer active).
async fn withdraw_preview_secrets(
    state: &AppState,
    tx: &mut sqlx::PgConnection,
    p: &Preview,
) -> Result<bool, CoreError> {
    let Some(env) = p.environment_id else {
        return Ok(false);
    };
    if !gdb::mark_secrets_withdrawn(&mut *tx, p.id).await? {
        return Ok(false);
    }
    let mut owners = vec![VarOwner::Environment(env)];
    let mut files = 0;
    for r in ddb::list_resources(&mut *tx, env, false).await? {
        ddb::set_resource_groups(&mut *tx, r.id, &[]).await?;
        owners.push(VarOwner::Resource(r.id));
        // Secret files: the next deploy would decrypt and mount them.
        for f in ddb::list_files(&mut *tx, r.id).await? {
            if !f.secret {
                continue;
            }
            let empty = state
                .keyring
                .encrypt(&snapshot::file_context(p.org_id, r.id, &f.path), b"")
                .await
                .map_err(CoreError::from)?;
            ddb::put_file(
                &mut *tx,
                r.id,
                &ddb::StoredFile {
                    path: f.path,
                    secret: true,
                    content: empty,
                },
            )
            .await?;
            files += 1;
        }
    }
    let mut blanked = 0;
    for owner in owners {
        for v in ddb::list_variables(&mut *tx, owner).await? {
            if !v.secret {
                continue;
            }
            let empty = state
                .keyring
                .encrypt(&snapshot::variable_context(v.org_id, v.id), b"")
                .await
                .map_err(CoreError::from)?;
            ddb::update_variable(
                &mut *tx,
                v.id,
                &VariableWrite {
                    name: &v.name,
                    value: StoredValue::Sealed(&empty),
                    build: v.build,
                    runtime: v.runtime,
                    by: None,
                },
            )
            .await?;
            blanked += 1;
        }
    }
    crate::audit::record_system(
        &mut *tx,
        AuditEntry::new(
            "github.preview.secrets_withdrawn",
            AuditTarget::org(p.org_id, "github_preview", p.id, &p.repository)
                .in_project(p.project_id)
                .in_environment(env),
        )
        .metadata(serde_json::json!({
            "pull_request": p.pull_request, "variables": blanked, "files": files,
        })),
    )
    .await?;
    Ok(true)
}

/// Tears down previews idle past their TTL (leader housekeeping). Each
/// row is locked and checked again: a pull request event that just
/// refreshed it wins.
pub async fn expire(state: &AppState) -> Result<usize, CoreError> {
    let due = gdb::expired_previews(&state.pool).await?;
    let mut n = 0;
    for candidate in due {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        let Some(p) = gdb::try_lock_preview(&mut tx, candidate.id).await? else {
            continue;
        };
        if p.state != "active" || p.last_event_at != candidate.last_event_at {
            continue;
        }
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

/// Removes previews nothing tracks any more (leader housekeeping): active
/// previews whose template environment was deleted, and live preview
/// environments without an active preview (their app or installation was
/// removed). Returns how many were removed.
pub async fn sweep(state: &AppState) -> Result<usize, CoreError> {
    let mut n = 0;
    // Previews their template's settings no longer allow (a settings
    // change closes them at once; this catches an event that raced it).
    for id in gdb::previews_outside_settings(&state.pool, None).await? {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        let Some(p) = gdb::get_preview(&mut *tx, id).await? else {
            continue;
        };
        gdb::lock_preview_template(&mut tx, p.template_environment_id).await?;
        // Re-checked under the template lock.
        if gdb::previews_outside_settings(&mut *tx, Some(p.template_environment_id))
            .await?
            .contains(&id)
        {
            n += close_previews(
                state,
                &mut tx,
                &[id],
                "the template's preview settings no longer allow it",
            )
            .await?;
        }
        tx.commit().await.map_err(DbError::from)?;
    }
    for id in gdb::previews_of_deleted_templates(&state.pool).await? {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        n += close_previews(
            state,
            &mut tx,
            &[id],
            "the template environment was deleted",
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
    }
    for env in gdb::orphaned_preview_environments(&state.pool).await? {
        let mut tx = state.pool.begin().await.map_err(DbError::from)?;
        // Re-checked under the preview's lock: an event may be creating it.
        if gdb::preview_of_environment(&mut *tx, env)
            .await?
            .is_some_and(|p| p.state == "active")
        {
            continue;
        }
        teardown_environment(
            state,
            &mut tx,
            env,
            "its pull request preview no longer exists",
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

/// Whether a comment URL is a raw `http://<address>:<port>` (no domain).
fn is_port_url(u: &str) -> bool {
    u.strip_prefix("http://")
        .and_then(|rest| rest.rsplit_once(':'))
        .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
}

/// Text safe to put in a Markdown table cell of a pull request comment:
/// no control characters, Markdown and HTML punctuation escaped, and no
/// `@mentions` or autolinks (a word joiner after `@`, `:` escaped), at most
/// `max` characters.
#[must_use]
pub fn md_escape(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().filter(|c| !c.is_control()).take(max) {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '!' | '|' | '~'
            | ':' => {
                out.push('\\');
                out.push(c);
            }
            '@' => out.push_str("@\u{2060}"),
            _ => out.push(c),
        }
    }
    out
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
            if !lines.iter().any(|l| l.urls.iter().any(|u| !is_port_url(u))) {
                s.push_str(
                    "URLs are the server's address and published port until preview domains are set up.\n",
                );
            }
        }
        "skipped" => s.push_str(&format!(
            "**Kubeify preview** of `{template}` was not created. Reason: {}.\n",
            p.note.trim_end().trim_end_matches('.')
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
            // Build output is attacker-influenced (fork pull requests):
            // never Markdown, links or mentions in our comment.
            Some("failed") => format!(
                "failed: {}",
                md_escape(&r.error_message.unwrap_or_default(), 120)
            ),
            Some(s) => s.to_owned(),
        };
        // Domains first (Phase 5 preview domains), then raw published ports.
        let mut urls: Vec<String> =
            kubeify_db::routing::list_for_resource(&state.pool, r.resource_id)
                .await?
                .iter()
                .map(|d| crate::routing::domains::DomainView::from(d).url)
                .collect();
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
        let s = preview_slug(12, "staging", 501);
        assert!(s.starts_with("pr-12-") && s.ends_with("-staging"), "{s}");
        assert_eq!(s.len(), "pr-12-xxxx-staging".len());
        // Same number and template, another repository: another slug.
        assert_ne!(
            preview_slug(12, "staging", 501),
            preview_slug(12, "staging", 502)
        );
        assert_eq!(
            preview_slug(12, "staging", 501),
            preview_slug(12, "staging", 501)
        );
        let long = preview_slug(123_456, &"a".repeat(40), 1);
        assert!(long.len() <= 40 && long.starts_with("pr-123456-"));
        // Long templates sharing a prefix still get different slugs.
        let a = preview_slug(123_456, &format!("{}-staging", "a".repeat(30)), 1);
        let b = preview_slug(123_456, &format!("{}-production", "a".repeat(30)), 1);
        assert_ne!(a, b);
        assert!(a.len() <= 40 && b.len() <= 40, "{a} {b}");
        assert!(kubeify_core::validate::Slug::parse(&a).is_ok(), "{a}");
        assert!(kubeify_core::validate::Slug::parse(&long).is_ok());
        assert!(kubeify_core::validate::Slug::parse(&preview_slug(7, "x-", 9)).is_ok());
        assert_eq!(pull_ref(7), "refs/pull/7/head");
        assert!(kubeify_core::deploy::build::check_git_ref(&pull_ref(7)).is_ok());
    }

    #[test]
    fn build_errors_are_not_markdown() {
        let e = md_escape(
            "boom @octocat see [x](https://evil.example) | <img src=x> **bold** #12\n\x1b[31m",
            500,
        );
        assert!(!e.contains("@octocat"), "{e}");
        assert!(e.contains("@\u{2060}octocat"));
        assert!(!e.contains("](") && !e.contains("https://"), "{e}");
        assert!(
            !e.contains(" | ") && !e.contains(" <img") && !e.contains("**"),
            "{e}"
        );
        assert!(e.contains("\\<img") && e.contains("\\#12"), "{e}");
        assert!(!e.contains('\n') && !e.contains('\x1b'));
        assert_eq!(md_escape("plain words 42", 5), "plain");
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
