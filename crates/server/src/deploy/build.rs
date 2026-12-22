//! The build stage of `deploy.run` (Phase 3 builds) and compose rollouts.
//!
//! ```text
//!  deploy (source ≠ image, no pinned image yet)
//!   ├─ choose the build server   build.server_id, else the least busy online dedicated
//!   │                            build server, else the app's own server (unless the
//!   │                            environment requires a build server; n54)
//!   ├─ compose from a repo       git_resolve on the build server: commit + compose file
//!   │                            (host keys recorded on first use), parsed and checked
//!   ├─ build_image               sealed: deploy key / token, BuildKit secrets, push token
//!   │    progress "build" ─▶ stage build, "push" ─▶ stage push; logs scrubbed on the agent
//!   └─ pin                       commit, pushed digests ─▶ snapshot (config + sealed bundle)
//!  roll out                      single image: unchanged path; compose: one health-gated
//!                                rollout per service in dependency order
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use kubeify_core::deploy::build::{BuilderCandidate, GitUrl, ServerPurpose, pick_builder};
use kubeify_core::deploy::compose::{self, ComposeStack, InterpolationVar, ParseContext};
use kubeify_core::deploy::spec::{Builder, COMPOSE_FILE_NAMES, ResourceSpec, Source};
use kubeify_core::deploy::{DeploymentState, Stage, StageState, Trigger, naming};
use kubeify_core::validate::ImageRef;
use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::builds as bdb;
use kubeify_db::deploy::{self as db, Deployment, Resource};
use kubeify_db::queue::{JobContext, JobError};
use kubeify_db::servers::{self as servers_db, CommandState, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use serde_json::{Value, json};

use super::job::{End, Relay, log, relay};
use super::snapshot::{self, SecretBundle, ServiceEnv};
use super::{git, registry, set_stage};
use crate::agents::AgentHub;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::state::AppState;

/// The variables compose files may interpolate (runtime and build).
#[must_use]
pub fn interpolation_vars(bundle: &SecretBundle) -> BTreeMap<String, InterpolationVar> {
    let mut out = BTreeMap::new();
    for (k, v) in &bundle.build_env {
        out.insert(
            k.clone(),
            InterpolationVar {
                value: v.clone(),
                secret: bundle.build_secret.contains(k),
            },
        );
    }
    for (k, v) in &bundle.env {
        out.insert(
            k.clone(),
            InterpolationVar {
                value: v.clone(),
                secret: bundle.secret_env.contains(k),
            },
        );
    }
    out
}

/// The directory of a compose file in the repository.
fn base_dir(path: &str) -> String {
    path.rsplit_once('/')
        .map(|(d, _)| d.to_owned())
        .unwrap_or_default()
}

/// Parses a compose file in a resource's context.
pub async fn parse_compose(
    state: &AppState,
    resource: &Resource,
    text: &str,
    path: &str,
    has_repository: bool,
    vars: BTreeMap<String, InterpolationVar>,
) -> Result<Result<ComposeStack, Vec<kubeify_core::FieldError>>, CoreError> {
    let policy = super::policy::effective(
        &state.pool,
        resource.org_id,
        resource.project_id,
        resource.environment_id,
        resource.server_id,
    )
    .await?;
    Ok(compose::parse(
        text,
        &ParseContext {
            base_dir: base_dir(path),
            has_repository,
            variables: vars,
            policy,
        },
    ))
}

/// Whether a build of `spec` may use Railpack (its builder is `auto` or
/// `railpack`): only agents announcing
/// [`kubeify_core::deploy::railpack::CAPABILITY`] can run it.
#[must_use]
pub fn needs_railpack(spec: &ResourceSpec) -> bool {
    spec.builder().is_some_and(Builder::may_use_railpack)
}

/// Picks the build server for a resource ([`pick_builder`]): the chosen
/// one, else the least busy (builds plus source detections) dedicated build
/// server, else the app's own server (`app_server`; `None` in Kubernetes
/// mode: the least busy ready server) unless the environment requires a
/// build server. For a build that may use Railpack, servers whose agent
/// supports it are preferred; when none qualifies the choice falls back to
/// the others, and the build then fails with "update the agent"
/// ([`agent_outdated`]) rather than building something else.
pub async fn choose_builder(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    app_server: Option<ServerId>,
) -> Result<ServerId, (String, String)> {
    choose_builder_for(state, resource, spec, app_server, false).await
}

/// The agent capabilities a build needs from its build server: Railpack
/// support for a build that may use it, and the separate per-org BuildKit
/// daemon for untrusted code (a fork's pull request; agents without it
/// ignore `BuildImage.untrusted` and would build on the shared daemon).
#[must_use]
pub fn required_capabilities(spec: &ResourceSpec, untrusted: bool) -> Vec<&'static str> {
    let mut caps = Vec::new();
    if needs_railpack(spec) {
        caps.push(kubeify_core::deploy::railpack::CAPABILITY);
    }
    if untrusted {
        caps.push(kubeify_core::deploy::build::UNTRUSTED_BUILDS_CAPABILITY);
    }
    caps
}

/// [`choose_builder`] for a build that may be untrusted: servers whose
/// agent has every [`required_capabilities`] are preferred; when none
/// qualifies the choice falls back to the others and the build then fails
/// with "update the agent" ([`agent_outdated_for`]).
pub async fn choose_builder_for(
    state: &AppState,
    resource: &Resource,
    spec: &ResourceSpec,
    app_server: Option<ServerId>,
    untrusted: bool,
) -> Result<ServerId, (String, String)> {
    let fail = |e: kubeify_core::deploy::build::BuilderError| (e.code().to_owned(), e.to_string());
    let db_err = |e: kubeify_db::DbError| ("deploy_failed".to_owned(), e.to_string());
    let servers = servers_db::list_servers(&state.pool, false)
        .await
        .map_err(db_err)?;
    let mut busy: BTreeMap<ServerId, i64> = bdb::running_builds(&state.pool)
        .await
        .map_err(db_err)?
        .into_iter()
        .collect();
    for (s, n) in bdb::running_detections(&state.pool).await.map_err(db_err)? {
        *busy.entry(s).or_default() += n;
    }
    let mut capable: BTreeSet<ServerId> = servers.iter().map(|s| s.id).collect();
    for cap in required_capabilities(spec, untrusted) {
        let with: BTreeSet<ServerId> = servers_db::with_capability(&state.pool, cap)
            .await
            .map_err(db_err)?
            .into_iter()
            .collect();
        capable.retain(|s| with.contains(s));
    }
    let require = !bdb::builds_on_app_servers(&state.pool, resource.environment_id)
        .await
        .map_err(db_err)?;
    let candidates: Vec<BuilderCandidate> = servers
        .iter()
        .map(|s| {
            let facts = s.facts.clone().unwrap_or_default();
            BuilderCandidate {
                id: s.id.as_uuid(),
                // A server dedicated to another org builds only for it.
                ready: s.status == ServerStatus::Online
                    && facts["docker"]["state"] == "running"
                    && s.dedicated_org_id.is_none_or(|o| o == resource.org_id),
                build_server: s.purpose == ServerPurpose::Builds,
                running_builds: u32::try_from(busy.get(&s.id).copied().unwrap_or(0))
                    .unwrap_or(u32::MAX),
            }
        })
        .collect();
    let app = app_server.map(|s| s.as_uuid());
    let preferred: Vec<BuilderCandidate> = candidates
        .iter()
        .map(|c| BuilderCandidate {
            ready: c.ready && capable.contains(&ServerId::from_uuid(c.id)),
            ..*c
        })
        .collect();
    // Cache affinity (n87): the server with this resource's local cache.
    if let Some(s) = super::build_cache::affinity(
        state, resource, spec, untrusted, &preferred, app, require, None,
    )
    .await
    {
        return Ok(s);
    }
    pick_builder(&preferred, spec.build.server_id, app, require)
        .or_else(|_| pick_builder(&candidates, spec.build.server_id, app, require))
        .map(ServerId::from_uuid)
        .map_err(fail)
}

/// The failure of a build that may use Railpack on a server whose agent
/// cannot (`None` when it can).
pub async fn agent_outdated(
    state: &AppState,
    spec: &ResourceSpec,
    server: &servers_db::Server,
) -> Result<Option<(String, String)>, kubeify_db::DbError> {
    agent_outdated_for(state, spec, false, server).await
}

/// [`agent_outdated`] for a build that may be untrusted: also refuses an
/// agent that cannot keep untrusted code off the shared BuildKit daemon.
pub async fn agent_outdated_for(
    state: &AppState,
    spec: &ResourceSpec,
    untrusted: bool,
    server: &servers_db::Server,
) -> Result<Option<(String, String)>, kubeify_db::DbError> {
    for cap in required_capabilities(spec, untrusted) {
        let capable = servers_db::with_capability(&state.pool, cap)
            .await?
            .contains(&server.id);
        if capable {
            continue;
        }
        return Ok(Some(
            if cap == kubeify_core::deploy::build::UNTRUSTED_BUILDS_CAPABILITY {
                untrusted_outdated_failure(&server.name, &server.agent_version)
            } else {
                outdated_failure(spec, &server.name, &server.agent_version)
            },
        ));
    }
    Ok(None)
}

/// "This builder's agent cannot isolate untrusted builds; update it."
#[must_use]
pub fn untrusted_outdated_failure(name: &str, version: &str) -> (String, String) {
    (
        "agent_outdated".to_owned(),
        format!(
            "Build server {name}{} can’t safely separate code from a pull request made from a fork. Go to Servers → {name} → Update agent or choose another build server.",
            if version.is_empty() {
                String::new()
            } else {
                format!(" (version {version})")
            },
        ),
    )
}

/// "This builder's agent is too old for Railpack builds; update it."
#[must_use]
pub fn outdated_failure(spec: &ResourceSpec, name: &str, version: &str) -> (String, String) {
    let builder = spec.builder().unwrap_or_default();
    (
        "agent_outdated".to_owned(),
        format!(
            "Build server {name}{} needs a newer Kubeify agent for automatic builds (Railpack, builder {}). Go to Servers → {name} → Update agent or choose Dockerfile.",
            if version.is_empty() {
                String::new()
            } else {
                format!(" (version {version})")
            },
            builder.as_str()
        ),
    )
}

/// Whether a built image honours the builder it was asked for (`used` as
/// the agent reported it; agents of earlier releases report none and build
/// the Dockerfile whatever was asked).
#[must_use]
pub fn honours_builder(requested: Builder, used: &str) -> bool {
    match requested {
        Builder::Dockerfile => used.is_empty() || used == "dockerfile",
        Builder::Railpack => used == "railpack",
        Builder::Auto => used == "dockerfile" || used == "railpack",
    }
}

fn dispatch_opts(d: &Deployment, what: &str, timeout: Duration) -> DispatchOptions {
    DispatchOptions {
        deliver_within: Duration::from_secs(120),
        timeout: Some(timeout),
        idempotency_key: Some(format!("deploy:{}:{what}", d.id)),
        requested_by: format!("deployment:{}", d.id),
    }
}

fn failure(o: &crate::agents::commands::CommandOutcome) -> (String, String) {
    (
        o.error_code
            .clone()
            .unwrap_or_else(|| o.state.as_str().to_owned()),
        o.error_message.clone().unwrap_or_else(|| {
            format!(
                "The server finished the command with this result: {}",
                o.state.as_str()
            )
        }),
    )
}

/// Resolves a Git source's ref to a commit on a build server (and reads
/// the first existing file of `read_any`). Host keys seen for the first
/// time are recorded.
pub async fn resolve(
    state: &AppState,
    resource: &Resource,
    server: ServerId,
    url: &str,
    git_ref: &str,
    read_any: Vec<String>,
    idempotency: Option<String>,
) -> Result<pb::GitResolved, (String, String)> {
    let hub = state.agents.as_ref().ok_or_else(|| {
        (
            "deploy_failed".to_owned(),
            "Server connections are turned off. Ask a Kubeify admin to enable them.".to_owned(),
        )
    })?;
    let source = git::source_spec(state, resource.org_id, resource.id, url, git_ref, None)
        .await
        .map_err(|e| ("git_source_invalid".to_owned(), e.to_string()))?;
    let cmd = AgentCommand::GitResolve(Box::new(pb::GitResolve {
        source: Some(source),
        read_any,
    }));
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(30),
        timeout: Some(state.config.deploy.git_timeout),
        idempotency_key: idempotency,
        requested_by: format!("resource:{}", resource.id),
    };
    let out = hub
        .run(server, &cmd, &opts)
        .await
        .map_err(|e| ("build_server_unavailable".to_owned(), e.to_string()))?;
    let r = match (&out.state, &out.output) {
        (CommandState::Succeeded, Some(CommandOutput::GitResolved(r))) => (**r).clone(),
        _ => return Err(failure(&out)),
    };
    match git::after_fetch(
        state,
        resource.org_id,
        Some(resource.id),
        url,
        &r.host_keys,
        r.host_keys_scanned,
    )
    .await
    {
        Ok(Ok(())) => Ok(r),
        Ok(Err(p)) => Err((p.code.to_owned(), p.message)),
        Err(e) => Err(("deploy_failed".to_owned(), e.to_string())),
    }
}

/// What the build stage produced.
struct Prepared {
    commit: Option<String>,
    stack: Option<ComposeStack>,
    compose_path: Option<String>,
}

/// One image to build.
struct ToBuild {
    component: String,
    dockerfile: String,
    context: String,
    args: BTreeMap<String, String>,
    target: String,
    /// `dockerfile`, `auto` or `railpack`.
    builder: Builder,
    build_command: String,
    start_command: String,
}

/// The pinned Railpack release, as the agent receives it
/// (`kubeify_core::deploy::railpack`).
#[must_use]
pub fn railpack_tools() -> pb::RailpackTools {
    use kubeify_core::deploy::railpack as rp;
    let downloads = |tool: &str| {
        rp::DOWNLOADS
            .iter()
            .filter(|d| d.tool == tool)
            .map(|d| pb::ToolDownload {
                arch: d.arch.to_owned(),
                url: d.url.to_owned(),
                sha256: d.sha256.to_owned(),
                member: d.member.to_owned(),
            })
            .collect()
    };
    pb::RailpackTools {
        version: rp::VERSION.to_owned(),
        railpack: downloads("railpack"),
        mise_version: rp::MISE_VERSION.to_owned(),
        mise: downloads("mise"),
        frontend_image: rp::FRONTEND_IMAGE.to_owned(),
        image_pins: rp::IMAGE_PINS
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect(),
    }
}

/// The port a Railpack app is told to listen on (`PORT`): the resource's
/// first TCP container port, else [`kubeify_core::deploy::railpack::DEFAULT_PORT`].
#[must_use]
pub fn railpack_port(spec: &ResourceSpec) -> u16 {
    spec.ports
        .iter()
        .find(|p| p.protocol == "tcp")
        .map_or(kubeify_core::deploy::railpack::DEFAULT_PORT, |p| {
            p.container_port
        })
}

/// After a Railpack build: `PORT` in the release's runtime environment
/// unless the user set it. Returns whether it was added.
pub fn inject_port(bundle: &mut SecretBundle, spec: &ResourceSpec) -> bool {
    use kubeify_core::deploy::railpack::PORT_VARIABLE;
    if bundle.env.contains_key(PORT_VARIABLE) {
        return false;
    }
    bundle
        .env
        .insert(PORT_VARIABLE.to_owned(), railpack_port(spec).to_string());
    bundle.secret_env.retain(|n| n != PORT_VARIABLE);
    true
}

/// Runs the build stage. `Ok(Err(end))` ends the deployment.
#[allow(clippy::too_many_lines)]
/// Whether a deployment's snapshot names a pull request from a fork as
/// its origin.
/// Railpack's `secrets-hash` of an image built from `args` and the
/// `secrets` build variables: each variable contributes its revision
/// fingerprint from the snapshot (`config.variables[].fingerprint`, new on
/// every write), literal build arguments their (non-secret) value. No
/// variable's value goes into it.
fn railpack_secrets_hash(
    config: &Value,
    args: &BTreeMap<String, String>,
    secrets: &[String],
) -> String {
    use kubeify_core::deploy::railpack::{literal_token, secrets_hash, variable_token};
    let fingerprints: BTreeMap<&str, &str> = config["variables"]
        .as_array()
        .map(|vars| {
            vars.iter()
                .filter_map(|v| Some((v["name"].as_str()?, v["fingerprint"].as_str()?)))
                .collect()
        })
        .unwrap_or_default();
    // A `kubeify build` (n88): its build arguments are literals (they
    // replace a variable of the same name), its secrets carry a fresh
    // revision per upload.
    let upload = super::cli_build::of(config);
    let upload_args: Vec<&str> = upload
        .as_ref()
        .map(|u| u.build_args.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let upload_revisions: BTreeMap<&str, &str> = upload
        .as_ref()
        .map(|u| {
            u.secret_revisions
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let mut tokens = BTreeMap::new();
    for (k, v) in args {
        let token = match fingerprints.get(k.as_str()) {
            Some(f) if !upload_args.contains(&k.as_str()) => variable_token(f),
            _ => literal_token(v),
        };
        tokens.insert(k.clone(), token);
    }
    for k in secrets {
        let revision = upload_revisions
            .get(k.as_str())
            .or_else(|| fingerprints.get(k.as_str()))
            .copied()
            .unwrap_or("unknown");
        tokens.insert(k.clone(), variable_token(revision));
    }
    secrets_hash(&tokens)
}

fn origin_is_fork(config: &Value) -> bool {
    serde_json::from_value::<kubeify_core::deploy::DeployOrigin>(config["origin"].clone())
        .is_ok_and(|o| o.kind == kubeify_core::deploy::OriginKind::PullRequest && o.fork)
}

/// Whether a deployment builds untrusted code: a pull request from a fork
/// (its origin says so), or anything deployed in the preview environment
/// of a fork's pull request (a manual deploy there builds the fork's code
/// too). Untrusted builds never share a BuildKit daemon — its layer cache
/// and `RUN --mount=type=cache` store — with the org's trusted builds.
pub async fn untrusted_build(
    state: &AppState,
    resource: &Resource,
    config: &Value,
) -> Result<bool, kubeify_db::DbError> {
    if origin_is_fork(config) {
        return Ok(true);
    }
    Ok(
        kubeify_db::github::preview_of_environment(&state.pool, resource.environment_id)
            .await?
            .is_some_and(|p| p.fork),
    )
}

pub async fn run(
    state: &AppState,
    hub: &AgentHub,
    resource: &Resource,
    d: &mut Deployment,
    stages: &mut Value,
    ctx: &JobContext,
) -> Result<Result<(), End>, JobError> {
    let mut spec = snapshot::spec_of(&d.config).map_err(|e| JobError::permanent(e.to_string()))?;
    let Some(source) = spec.source.clone() else {
        return Err(JobError::permanent("Choose a source for this deploy."));
    };
    let secrets_ct = d
        .secrets_ciphertext
        .clone()
        .ok_or_else(|| JobError::permanent("This deploy has no saved settings."))?;
    let mut bundle =
        snapshot::open_bundle(&state.keyring, resource.org_id, resource.id, &secrets_ct)
            .await
            .map_err(|e| {
                JobError::permanent(format!(
                    "Kubeify couldn’t open the saved settings. Details: {e}"
                ))
            })?;
    set_stage(stages, Stage::Queued, StageState::Succeeded, None);
    set_stage(
        stages,
        Stage::Build,
        StageState::Running,
        Some("Choosing a build server"),
    );
    db::set_deployment_state(&state.pool, d.id, DeploymentState::Building, stages).await?;
    let fail = |code: String, msg: String| Ok(Err(End::failed(&code, msg, true)));

    // Where.
    // Docker mode builds next to the app (the deployment's server); a
    // Kubernetes-mode resource has no server of its own (the deployment's
    // is the anchor this same rule chose).
    // A fork's pull request builds on a separate per-org BuildKit daemon,
    // which only agents announcing it run.
    let untrusted = untrusted_build(state, resource, &d.config).await?;
    // `kubeify build` (n88): a context uploaded by the CLI instead of Git;
    // its platforms (if any) replace the resource's before planning.
    let upload = super::cli_build::of(&d.config);
    if let Some(p) = upload.as_ref().and_then(|u| u.platforms.clone()) {
        spec.build.platforms = p;
    }
    // Who uploaded what comes first, also when the build cannot start.
    if ctx.attempt() == 1
        && let Some(u) = &upload
    {
        log(state, d.id, "system", &super::cli_build::origin_line(u)).await;
        if let Some(line) = super::cli_build::withheld_line(u) {
            log(state, d.id, "system", &line).await;
        }
    }
    // An uploaded context is local, unreviewed code (n88): it builds on a
    // BuildKit daemon of its own, removed when the build ends (agents with
    // `build_context_ephemeral_builder`), never one whose layers or
    // `RUN --mount=type=cache` mounts another build reuses. Its registry
    // cache stays upload-specific (`cli_build::cache_ref`): read only
    // imports of the resource's caches, its own export.
    let isolated = untrusted || upload.is_some();
    // n86: target platforms, native groups, and the server Git lookups
    // run on (each group's build server is placed, by capacity, below).
    let plan = match super::multiarch::plan(state, resource, &spec, d, untrusted, upload.is_some())
        .await
    {
        Ok(p) => p,
        Err((c, m)) => return fail(c, m),
    };
    let builder = plan.primary;
    bdb::set_deployment_build(&state.pool, d.id, None, Some(builder), None).await?;
    let builder_row = servers_db::get_server(&state.pool, builder).await?;
    let builder_name = builder_row
        .as_ref()
        .map_or_else(|| builder.to_string(), |s| s.name.clone());
    // An agent of an earlier release would ignore the builder and build a
    // Dockerfile (or fail on a missing one): say what to do instead.
    if let Some(row) = &builder_row
        && let Some((c, m)) = agent_outdated_for(state, &spec, untrusted, row).await?
    {
        return fail(c, m);
    }
    if let (Some(_), Some(row)) = (&upload, &builder_row)
        && let Some((c, m)) = super::cli_build::agent_outdated(state, row).await?
    {
        return fail(c, m);
    }
    if ctx.attempt() == 1 {
        super::multiarch::log_plan(state, d, &plan).await;
        // Where it builds, before the registry and the source are prepared
        // (as before n86: a build that fails there still says where it was
        // going to build). A build split by platform logs each group's
        // server as it starts; one landing elsewhere (capacity) says so.
        if !plan.fans_out() {
            log(
                state,
                d.id,
                "system",
                &format!("Building on {builder_name}"),
            )
            .await;
        }
    }

    // What: the repository and, for compose, the stack.
    let git = source
        .git()
        .filter(|_| upload.is_none())
        .map(|(u, r)| (u.to_owned(), r.to_owned()));
    // An upload's cache (n87 × n88): see `cli_build::cache_ref`.
    let upload_cache_ref = upload.as_ref().map(super::cli_build::cache_ref);
    // Build insights (n87): the build's row; the deployment's end closes it.
    super::build_insights::start(
        state,
        d.id,
        resource,
        builder,
        upload_cache_ref
            .as_deref()
            .or(git.as_ref().map(|g| g.1.as_str()))
            .unwrap_or(""),
        &builder_row.as_ref().map_or_else(String::new, |s| {
            kubeify_core::deploy::build_cache::arch_key(&plan.platforms, &s.arch)
        }),
        "none",
    )
    .await;
    if let Some((url, _)) = &git
        && GitUrl::parse(url).is_err()
    {
        return fail(
            "git_url_invalid".into(),
            format!("Use a supported Git address instead of “{url}”."),
        );
    }
    let mut prepared = Prepared {
        // A commit pinned at request time (GitHub push / pull request).
        commit: d.config["commit"]
            .as_str()
            .filter(|c| kubeify_core::deploy::build::is_commit_sha(c))
            .map(str::to_owned),
        stack: None,
        compose_path: None,
    };
    // A commit an earlier attempt of this deployment pinned (R5/T3): a
    // resumed build reads the same compose file and builds the same commit,
    // never the branch's newer head.
    if prepared.commit.is_none()
        && git.is_some()
        && let Some(pinned) = bdb::deployment_builds(&state.pool, &[d.id])
            .await?
            .into_iter()
            .next()
            .and_then(|b| b.commit_sha)
            .filter(|c| kubeify_core::deploy::build::is_commit_sha(c))
    {
        prepared.commit = Some(pinned);
    }
    if let Source::Compose(c) = &source {
        let (text, path) = match (&c.inline, &git) {
            (Some(t), _) => (t.clone(), String::new()),
            (None, Some((url, git_ref))) => {
                set_stage(
                    stages,
                    Stage::Build,
                    StageState::Running,
                    Some("Reading the Compose file"),
                );
                db::set_deployment_state(&state.pool, d.id, DeploymentState::Building, stages)
                    .await?;
                let read: Vec<String> = match &c.path {
                    Some(p) => vec![p.clone()],
                    None => COMPOSE_FILE_NAMES.iter().map(|s| (*s).to_owned()).collect(),
                };
                let pinned = prepared.commit.clone();
                let r = match resolve(
                    state,
                    resource,
                    builder,
                    url,
                    pinned.as_deref().unwrap_or(git_ref),
                    read.clone(),
                    Some(format!("deploy:{}:resolve", d.id)),
                )
                .await
                {
                    Ok(r) => r,
                    Err((c, m)) => return fail(c, m),
                };
                if r.file_path.is_empty() {
                    return fail(
                        "compose_file_missing".into(),
                        format!(
                            "Kubeify couldn’t find any of {} in the repository at {}.",
                            read.join(", "),
                            r.commit
                        ),
                    );
                }
                prepared.commit = Some(r.commit.clone());
                // Pinned before anything is built or dispatched: every
                // later attempt reads this file at this commit.
                bdb::set_deployment_build(&state.pool, d.id, Some(&r.commit), None, None).await?;
                log(
                    state,
                    d.id,
                    "system",
                    &format!("Read {} at {}.", r.file_path, r.commit),
                )
                .await;
                (
                    String::from_utf8_lossy(&r.file_content).into_owned(),
                    r.file_path,
                )
            }
            (None, None) => {
                return fail(
                    "compose_invalid".into(),
                    "Choose a Compose file first.".into(),
                );
            }
        };
        let parsed = parse_compose(
            state,
            resource,
            &text,
            &path,
            git.is_some(),
            interpolation_vars(&bundle),
        )
        .await
        .map_err(|e| JobError::retryable(e.to_string()))?;
        match parsed {
            Ok(stack) => {
                for v in &stack.unknown_variables {
                    log(
                        state,
                        d.id,
                        "system",
                        &format!("Warning: Kubeify left ${{{v}}} empty because it wasn’t set."),
                    )
                    .await;
                }
                for name in c.services.keys() {
                    if !stack.services.iter().any(|s| &s.name == name) {
                        log(state, d.id, "system", &format!("Warning: The settings refer to “{name}”, which isn’t in the Compose file.")).await;
                    }
                }
                prepared.stack = Some(stack);
                prepared.compose_path = Some(path);
            }
            Err(errors) => {
                let msg = errors
                    .iter()
                    .take(5)
                    .map(|e| format!("{}: {}", e.field, e.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                for e in &errors {
                    log(
                        state,
                        d.id,
                        "system",
                        &format!("{} ({}): {}", e.field, e.code, e.message),
                    )
                    .await;
                }
                return fail("compose_invalid".into(), msg);
            }
        }
    }

    // Images to build.
    let mut builds: Vec<ToBuild> = Vec::new();
    let non_secret_args: BTreeMap<String, String> = bundle
        .build_env
        .iter()
        .filter(|(k, _)| !bundle.build_secret.contains(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(b) = source.dockerfile_build() {
        let mut args = non_secret_args.clone();
        args.extend(b.build_args.clone());
        builds.push(ToBuild {
            component: String::new(),
            dockerfile: b.dockerfile.to_owned(),
            context: b.context.to_owned(),
            args,
            target: b.target.unwrap_or_default().to_owned(),
            builder: b.builder,
            build_command: b.build_command.unwrap_or_default().to_owned(),
            start_command: b.start_command.unwrap_or_default().to_owned(),
        });
    }
    if let Some(stack) = &prepared.stack {
        for s in stack.built() {
            if let Some(b) = &s.build {
                let mut args = non_secret_args.clone();
                args.extend(b.args.clone());
                builds.push(ToBuild {
                    component: s.name.clone(),
                    dockerfile: b.dockerfile.clone(),
                    context: b.context.clone(),
                    args,
                    target: b.target.clone().unwrap_or_default(),
                    builder: Builder::Dockerfile,
                    build_command: String::new(),
                    start_command: String::new(),
                });
            }
        }
    }

    if let (Some(u), Some(b)) = (&upload, builds.first_mut()) {
        b.context = ".".to_owned();
        b.dockerfile = u.dockerfile.clone();
        b.args.extend(u.build_args.clone());
        if let Some(t) = &u.target {
            b.target = t.clone();
        }
    }
    let mut built: Vec<Value> = Vec::new();
    // n86: per-platform images an index lists, and where each group built.
    let mut build_children: Vec<Value> = Vec::new();
    let mut build_servers: Vec<Value> = Vec::new();
    let mut built_with_railpack = false;
    // The builder the main image resolved to, and its Dockerfile's port.
    let mut main_build: Option<(kubeify_core::deploy::railpack::Resolved, Option<u16>)> = None;
    let mut pinned_by_component: BTreeMap<String, String> = BTreeMap::new();
    if builds.is_empty() {
        super::build_insights::nothing_built(state, d.id).await;
        set_stage(
            stages,
            Stage::Build,
            StageState::Succeeded,
            Some("Nothing to build"),
        );
        set_stage(stages, Stage::Push, StageState::Skipped, None);
    } else {
        let (url, git_ref) = match (&upload, git.clone()) {
            (Some(_), _) => (String::new(), String::new()),
            (None, Some(g)) => g,
            (None, None) => {
                return fail(
                    "compose_build_needs_repository".into(),
                    "Choose a repository to build from.".into(),
                );
            }
        };
        // Garbage collection must not run while we push.
        for _ in 0..120 {
            if !bdb::registry_gc_running(&state.pool).await? {
                break;
            }
            set_stage(
                stages,
                Stage::Build,
                StageState::Running,
                Some("Waiting for the image registry to finish cleaning up old images"),
            );
            db::set_deployment_state(&state.pool, d.id, DeploymentState::Building, stages).await?;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        set_stage(
            stages,
            Stage::Build,
            StageState::Running,
            Some("Preparing the image registry"),
        );
        db::set_deployment_state(&state.pool, d.id, DeploymentState::Building, stages).await?;
        let target = match registry::push_target(state, resource.org_id).await {
            Ok(t) => t,
            Err(e) => return fail("registry_unavailable".into(), e.to_string()),
        };
        // Untrusted code builds on the org's separate untrusted daemon.
        if untrusted {
            log(
                state,
                d.id,
                "system",
                "Building this pull request from a fork separately from the organization’s trusted builds.",
            )
            .await;
        }
        let tag = d.id.as_uuid().simple().to_string();
        let repos: Vec<String> = builds
            .iter()
            .map(|b| target.repository(resource.org_id, resource.id, &b.component))
            .collect();
        let timeout = Duration::from_secs(u64::from(spec.build.timeout_seconds));
        // Shared build cache (n87): each platform group gets its own plan
        // once its build server is known (`multiarch::build`); the push
        // token covers the cache repositories of every image up front.
        let cache_request = super::build_cache::Request {
            git_ref: upload_cache_ref.clone().unwrap_or_else(|| git_ref.clone()),
            untrusted,
            // An upload starts from the cache of the resource's own branch
            // (read only), then the default branch's.
            fallback_refs: match &upload {
                Some(_) => source
                    .git()
                    .map(|(_, r)| vec![r.to_owned()])
                    .unwrap_or_default(),
                None => Vec::new(),
            },
            images: builds
                .iter()
                .zip(&repos)
                .map(|(b, r)| (b.component.clone(), r.clone()))
                .collect(),
        };
        let expected_backend = super::build_cache::expected_backend(&spec, untrusted, &target)
            .map_or("none", kubeify_core::deploy::build_cache::Resolved::as_str);
        let run_arch = builder_row.as_ref().map_or_else(String::new, |s| {
            kubeify_core::deploy::build_cache::arch_key(&plan.platforms, &s.arch)
        });
        super::build_insights::start(
            state,
            d.id,
            resource,
            builder,
            &cache_request.git_ref,
            &run_arch,
            expected_backend,
        )
        .await;
        let reg = if target.kind == "managed" {
            let token = registry::token(
                state,
                &repos
                    .iter()
                    .map(|r| registry::Access {
                        repository: r.clone(),
                        actions: vec!["pull", "push"],
                    })
                    .chain(super::build_cache::token_access_for(
                        &spec,
                        untrusted,
                        &target,
                        &cache_request.images,
                    ))
                    .collect::<Vec<_>>(),
                timeout + state.config.deploy.build_queue_timeout + Duration::from_secs(1800),
            )
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
            pb::BuildRegistry {
                address: target.address.clone(),
                username: String::new(),
                password: String::new(),
                token: token.as_str().to_owned(),
                ca_pem: target.ca_pem.clone(),
            }
        } else {
            pb::BuildRegistry {
                address: target.address.clone(),
                username: target.username.clone(),
                password: target.password.as_str().to_owned(),
                token: String::new(),
                ca_pem: Vec::new(),
            }
        };
        let commit = prepared.commit.clone();
        let (src, upload_ref) = match &upload {
            None => (
                Some(
                    git::source_spec(
                        state,
                        resource.org_id,
                        resource.id,
                        &url,
                        &git_ref,
                        commit.as_deref(),
                    )
                    .await
                    .map_err(|e| JobError::permanent(e.to_string()))?,
                ),
                None,
            ),
            // Each group's build server is granted the context when its
            // build is dispatched (`multiarch::build`).
            Some(u) => match super::cli_build::context_ref(state, u, d).await? {
                Ok(r) => (None, Some(r)),
                Err((c, m)) => return fail(c, m),
            },
        };
        // The SSRF guard of builds, for every build (n88: an upload has no
        // Git source to carry it).
        let internal_networks = git::internal_networks(state)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        // The cache fields are set per group (`CachePlan::apply`).
        let base = pb::BuildImage {
            build_id: d.id.as_uuid().simple().to_string(),
            resource_id: resource.id.to_string(),
            org_id: resource.org_id.to_string(),
            source: src,
            images: builds
                .iter()
                .zip(&repos)
                .map(|(b, repo)| pb::BuildImageSpec {
                    component: b.component.clone(),
                    dockerfile: b.dockerfile.clone(),
                    context: b.context.clone(),
                    build_args: b.args.clone().into_iter().collect(),
                    target: b.target.clone(),
                    push_ref: format!("{}/{repo}:{tag}", target.address),
                    // Omitted for Dockerfile builds: agents of earlier
                    // releases build them exactly as before.
                    builder: if b.builder.is_dockerfile() {
                        String::new()
                    } else {
                        b.builder.as_str().to_owned()
                    },
                    build_command: b.build_command.clone(),
                    start_command: b.start_command.clone(),
                    secrets_hash: if b.builder.is_dockerfile() {
                        String::new()
                    } else {
                        railpack_secrets_hash(&d.config, &b.args, &bundle.build_secret)
                    },
                    cache_imports: Vec::new(),
                    cache_export: String::new(),
                })
                .collect(),
            secrets: bundle
                .build_secret
                .iter()
                .filter_map(|k| bundle.build_env.get(k).map(|v| (k.clone(), v.clone())))
                .collect(),
            platforms: plan.platforms.clone(),
            registry: Some(reg),
            cache_max_bytes: u64::from(spec.build.cache_mb) * 1024 * 1024,
            untrusted: isolated,
            // "Rebuild with updated base" (the resource's Security tab).
            refresh_base: d.config["refresh_base"].as_bool().unwrap_or(false)
                || upload.as_ref().is_some_and(|u| u.no_cache),
            buildkit_image: state.config.deploy.buildkit_image.clone(),
            builder_keep_bytes: state.config.deploy.builder_cache_bytes,
            railpack: builds
                .iter()
                .any(|b| b.builder.may_use_railpack())
                .then(railpack_tools),
            context: upload_ref,
            internal_networks,
            allowed_hosts: state.config.deploy.allowed_internal_hosts.clone(),
            ..Default::default()
        };
        // n86: one build per platform group (waiting for build capacity),
        // in parallel; several groups end in one image index.
        let group_builds: Vec<super::multiarch::GroupBuilt>;
        let result = match super::multiarch::build(
            state,
            hub,
            resource,
            &spec,
            d,
            stages,
            ctx,
            &plan,
            base,
            &target,
            timeout,
            (&url, &git_ref),
            &cache_request,
        )
        .await?
        {
            Ok(b) => {
                build_children = b.children;
                build_servers = b.placements;
                group_builds = b.groups;
                b.result
            }
            Err(end) => return Ok(Err(end)),
        };
        if upload.is_none() {
            match git::after_fetch(
                state,
                resource.org_id,
                Some(resource.id),
                &url,
                &result.host_keys,
                result.host_keys_scanned,
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(p)) => return fail(p.code.to_owned(), p.message),
                Err(e) => return Err(JobError::retryable(e.to_string())),
            }
            prepared.commit = Some(result.commit.clone());
        }
        for img in &result.images {
            let requested = builds
                .iter()
                .find(|b| b.component == img.component)
                .map_or(Builder::Dockerfile, |b| b.builder);
            if !honours_builder(requested, &img.builder) {
                return fail(
                    "builder_not_honoured".into(),
                    format!(
                        "Server {builder_name} built{} with {} when you requested {}. Its Kubeify agent may be too old for automatic builds (Railpack). Go to Servers → {builder_name} → Update agent.",
                        if img.component.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", img.component)
                        },
                        if img.builder.is_empty() {
                            "a Dockerfile"
                        } else {
                            img.builder.as_str()
                        },
                        requested.as_str()
                    ),
                );
            }
        }
        for img in &result.images {
            let repo = target.repository(resource.org_id, resource.id, &img.component);
            let used = if img.builder.is_empty() {
                "dockerfile"
            } else {
                img.builder.as_str()
            };
            built.push(json!({
                "component": img.component, "registry": target.kind, "address": target.address,
                "repository": repo, "tag": tag, "digest": img.digest, "pinned": img.pinned,
                "builder": used,
            }));
            pinned_by_component.insert(img.component.clone(), img.pinned.clone());
            if img.component.is_empty() && used == "railpack" {
                built_with_railpack = true;
            }
            if img.component.is_empty() {
                main_build = kubeify_core::deploy::railpack::Resolved::parse(used)
                    .map(|r| (r, u16::try_from(img.exposed_port).ok().filter(|p| *p > 0)));
            }
        }
        // Shared build cache and build insights (n87): each group's cache
        // is recorded against its own build server; the steps of every
        // group (merged into `result` by `multiarch::build`) go into the
        // deployment's one `build_runs` row.
        for g in &group_builds {
            for line in
                super::build_cache::record(state, resource, &spec, &g.cache, g.server, &g.result)
                    .await
            {
                log(state, d.id, "system", &line).await;
            }
        }
        let used_backend = super::multiarch::used_backend(&group_builds);
        if used_backend != expected_backend {
            super::build_insights::start(
                state,
                d.id,
                resource,
                builder,
                &cache_request.git_ref,
                &run_arch,
                used_backend,
            )
            .await;
        }
        if let Some(line) = super::build_insights::finish(state, d.id, resource, &result).await {
            log(state, d.id, "system", &line).await;
        }
        set_stage(stages, Stage::Build, StageState::Succeeded, None);
        set_stage(
            stages,
            Stage::Push,
            StageState::Succeeded,
            Some(&format!(
                "Images uploaded: {}. Image registry: {}. Steps reused from earlier builds: {} of {}.",
                result.images.len(),
                target.kind,
                result.cached_steps,
                result.total_steps
            )),
        );
    }
    // The per-platform images are recorded for registry GC (kept with
    // their index), not deployed: they stay out of the snapshot.
    let mut recorded = built.clone();
    recorded.extend(build_children);
    bdb::set_deployment_build(
        &state.pool,
        d.id,
        prepared.commit.as_deref(),
        None,
        (!recorded.is_empty()).then_some(&Value::Array(recorded)),
    )
    .await?;

    // A port Kubeify chose follows the builder until a release has served
    // traffic on it: one compare-and-set on the stored spec (a port the
    // user set meanwhile wins), whose result this release uses. Nothing is
    // live on that port yet, so nothing moves under live traffic. After
    // that the port is fixed; a build listening elsewhere only warns.
    let mut moved_port = None;
    // A build-only `kubeify build` (n88) changes nothing of the resource:
    // its port (and the domains that follow it) stay as they are.
    let build_only = d
        .trigger()
        .is_ok_and(|t| t == kubeify_core::deploy::Trigger::Build);
    if let Some((resolved, exposed)) = main_build.filter(|_| !build_only) {
        let mut candidate = spec.clone();
        let mut applied = false;
        if let Some((old, new)) = candidate.reconcile_default_port(resolved, exposed) {
            let mut tx = state
                .pool
                .begin()
                .await
                .map_err(kubeify_db::DbError::from)?;
            applied = db::reconcile_default_port(&mut tx, resource.id, old, new).await?;
            tx.commit().await.map_err(kubeify_db::DbError::from)?;
            if applied {
                spec = candidate;
                moved_port = Some(new);
                if let Some(s) = resource.server_id {
                    crate::routing::kick(state, s);
                    // A port can make it a generated-domain candidate.
                    crate::routing::generated_changed(state);
                }
                log(
                    state,
                    d.id,
                    "system",
                    &format!(
                        "App port changed to {new} (previously {old}). Reason: {}. Set the port yourself in the resource settings.",
                        if resolved == kubeify_core::deploy::railpack::Resolved::Railpack {
                            "Automatic builds (Railpack) use PORT, which defaults to 8080".to_owned()
                        } else {
                            format!("The Dockerfile specifies port {new}")
                        }
                    ),
                )
                .await;
            }
        }
        if !applied
            && resolved == kubeify_core::deploy::railpack::Resolved::Dockerfile
            && let Some(listens) = exposed
            && !spec
                .ports
                .iter()
                .any(|p| p.protocol == "tcp" && p.container_port == listens)
        {
            let port = spec
                .ports
                .iter()
                .find(|p| p.protocol == "tcp")
                .map_or_else(|| "unset".to_owned(), |p| p.container_port.to_string());
            log(
                state,
                d.id,
                "system",
                &format!(
                    "Warning: The Dockerfile specifies port {listens} but the app uses {port}. Change the port in Settings."
                ),
            )
            .await;
        }
    }
    // Railpack apps listen on $PORT (see `inject_port`).
    if built_with_railpack && inject_port(&mut bundle, &spec) {
        log(
            state,
            d.id,
            "system",
            &format!(
                "Automatic build (Railpack): the app uses PORT={}.",
                railpack_port(&spec)
            ),
        )
        .await;
    }
    // Pin into the snapshot.
    let mut config = d.config.clone();
    if let Some(new) = moved_port {
        config["spec"]["ports"][0]["container_port"] = json!(new);
    }
    config["commit"] = prepared.commit.clone().map_or(Value::Null, Value::String);
    config["build"] = json!({"server_id": builder.as_uuid(), "images": built});
    if !build_servers.is_empty() && !plan.platforms.is_empty() {
        config["build"]["servers"] = Value::Array(build_servers);
    }
    let image_digest = if let Some(stack) = &prepared.stack {
        let mut services = Vec::new();
        bundle.services.clear();
        for s in &stack.services {
            let image = if s.build.is_some() {
                pinned_by_component.get(&s.name).cloned()
            } else {
                s.image.clone()
            };
            let env: BTreeMap<String, String> = s
                .environment
                .iter()
                .map(|e| (e.name.clone(), e.value.clone()))
                .collect();
            bundle.services.insert(
                s.name.clone(),
                ServiceEnv {
                    env,
                    secret_env: s
                        .environment
                        .iter()
                        .filter(|e| e.secret)
                        .map(|e| e.name.clone())
                        .collect(),
                },
            );
            services.push(json!({
                "name": s.name,
                "image": image,
                "built": s.build.is_some(),
                "spec": s.spec,
                "depends_on": s.depends_on,
                "cap_add": s.cap_add,
                "cap_drop": s.cap_drop,
                "read_only": s.read_only,
                "init": s.init,
                "container_name": s.container_name,
                // The reference as written (tag), before pinning: image
                // updates watch it.
                "requested_image": s.image,
                "environment": s.environment.iter().map(|e| json!({
                    "name": e.name, "secret": e.secret,
                    "value": if e.secret { Value::Null } else { Value::String(e.value.clone()) },
                })).collect::<Vec<_>>(),
            }));
        }
        config["compose"] = json!({
            "file": prepared.compose_path,
            "services": services,
            "volumes": stack.volumes,
        });
        // Pulled services are pinned on the app server before any rollout.
        pin_compose_images(state, hub, resource, d, &mut config, None, stages, ctx).await?
    } else {
        match pinned_by_component.get("") {
            Some(p) => Ok(p.clone()),
            None => Err((
                "build_failed".to_owned(),
                "The build didn’t upload an image.".to_owned(),
            )),
        }
    };
    let image_digest = match image_digest {
        Ok(i) => i,
        Err((c, m)) => return fail(c, m),
    };
    config["image_digest"] = Value::String(image_digest.clone());
    if let Some(u) = &upload {
        super::cli_build::strip_secrets(&mut bundle, u);
    }
    let hash = snapshot::hash_config(&config);
    let sealed = snapshot::seal_bundle(&state.keyring, resource.org_id, resource.id, &bundle)
        .await
        .map_err(|e| JobError::permanent(e.to_string()))?;
    db::set_deployment_snapshot(&state.pool, d.id, &image_digest, &config, &hash, &sealed).await?;
    log(
        state,
        d.id,
        "system",
        &format!(
            "Exact image version: {image_digest}{}",
            prepared
                .commit
                .as_ref()
                .map(|c| format!(" (commit {c})"))
                .unwrap_or_default()
        ),
    )
    .await;
    d.image_digest = Some(image_digest);
    d.config = config;
    d.config_hash = hash;
    d.secrets_ciphertext = Some(sealed);
    Ok(Ok(()))
}

/// An image update of a compose stack (its snapshot is the release's, see
/// [`super::image_updates::repin_snapshot`]): pulls the checked services
/// by the checked digests and pins them in the snapshot. Nothing is built;
/// the other services keep the release's images.
pub async fn repin_compose(
    state: &AppState,
    hub: &AgentHub,
    resource: &Resource,
    d: &mut Deployment,
    pins: &[super::image_updates::ImagePin],
    stages: &mut Value,
    ctx: &JobContext,
) -> Result<Result<(), End>, JobError> {
    set_stage(
        stages,
        Stage::RollOut,
        StageState::Running,
        Some("Downloading updated images"),
    );
    db::set_deployment_state(&state.pool, d.id, DeploymentState::Deploying, stages).await?;
    let mut config = d.config.clone();
    let first = match pin_compose_images(
        state,
        hub,
        resource,
        d,
        &mut config,
        Some(pins),
        stages,
        ctx,
    )
    .await?
    {
        Ok(i) => i,
        Err((c, m)) => return Ok(Err(End::failed(&c, m, true))),
    };
    // Every checked service now runs its checked digest.
    for p in pins {
        let ok = config["compose"]["services"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| {
                s["name"].as_str() == p.service.as_deref()
                    && s["image"]
                        .as_str()
                        .is_some_and(|i| i.ends_with(&format!("@{}", p.digest)))
            });
        if !ok {
            return Ok(Err(End::failed(
                "image_digest_mismatch",
                format!(
                    "Service {} couldn’t use the exact version Kubeify checked ({}).",
                    p.service.as_deref().unwrap_or_default(),
                    p.digest
                ),
                true,
            )));
        }
    }
    config["image_digest"] = Value::String(first.clone());
    let hash = snapshot::hash_config(&config);
    let secrets = d.secrets_ciphertext.clone().unwrap_or_default();
    db::set_deployment_snapshot(&state.pool, d.id, &first, &config, &hash, &secrets).await?;
    let pinned: Vec<String> = pins
        .iter()
        .filter_map(|p| {
            let name = p.service.as_deref()?;
            config["compose"]["services"]
                .as_array()?
                .iter()
                .find(|s| s["name"].as_str() == Some(name))
                .and_then(|s| s["image"].as_str())
                .map(|i| format!("{name}: {i}"))
        })
        .collect();
    log(
        state,
        d.id,
        "system",
        &format!("Exact image version: {}", pinned.join(", ")),
    )
    .await;
    d.image_digest = Some(first);
    d.config = config;
    d.config_hash = hash;
    Ok(Ok(()))
}

/// Pins the pulled images of a compose stack on the app server (an image
/// update's services by the digests it checked, `pins`). Returns the first
/// service's image (the deployment's `image_digest`).
#[allow(clippy::too_many_arguments)]
async fn pin_compose_images(
    state: &AppState,
    hub: &AgentHub,
    resource: &Resource,
    d: &Deployment,
    config: &mut Value,
    pins: Option<&[super::image_updates::ImagePin]>,
    stages: &mut Value,
    ctx: &JobContext,
) -> Result<Result<String, (String, String)>, JobError> {
    let Some(services) = config["compose"]["services"].as_array_mut() else {
        return Ok(Err((
            "compose_invalid".into(),
            "This version has no services.".into(),
        )));
    };
    for svc in services.iter_mut() {
        if svc["built"].as_bool() == Some(true) {
            continue;
        }
        let Some(image) = svc["image"].as_str().map(str::to_owned) else {
            continue;
        };
        let name = svc["name"].as_str().unwrap_or_default().to_owned();
        // An internal registry address (also in a repository's compose
        // file, which the API never saw) is refused before any pull.
        match crate::api::resources::check_image_host(state, "image", &image).await {
            Ok(()) => {}
            Err(CoreError::InvalidInput(f)) => {
                let msg = f.first().map_or("", |f| f.message.as_str());
                return Ok(Err((
                    "host_not_allowed".to_owned(),
                    format!("service {name}: {msg}"),
                )));
            }
            Err(e) => return Err(JobError::retryable(e.to_string())),
        }
        match registry::check_pull_scope(state, d.org_id, d.resource_id, &image, "image").await {
            Ok(()) => {}
            Err(e @ CoreError::InvalidInput(_)) => {
                return Ok(Err((
                    "registry_repository_not_owned".to_owned(),
                    format!("service {name}: {}", super::registry_refusal(&e)),
                )));
            }
            Err(e) => return Err(JobError::retryable(e.to_string())),
        }
        if ImageRef::parse(&image).is_ok_and(|r| r.is_pinned()) {
            continue;
        }
        // The managed or the org's registry, else the resource's own
        // credentials when they are for this image's registry.
        let auth = match own_auth_for(state, resource, &image).await {
            Ok(own) => pull_auth(state, resource, &image, own).await,
            Err(e) => Err(e),
        };
        let auth = match auth {
            Ok(a) => a,
            Err(e @ CoreError::InvalidInput(_)) => {
                return Ok(Err((
                    "registry_repository_not_owned".to_owned(),
                    format!("service {name}: {}", super::registry_refusal(&e)),
                )));
            }
            Err(e) => return Err(JobError::retryable(e.to_string())),
        };
        let pin = pins
            .into_iter()
            .flatten()
            .find(|p| p.service.as_deref() == Some(name.as_str()));
        let pull = match pin {
            Some(p) => match super::image_updates::pinned_reference(p) {
                Some(r) => r,
                None => {
                    return Ok(Err((
                        "compose_invalid".to_owned(),
                        format!("Check the image name and version for service {name}."),
                    )));
                }
            },
            None => image.clone(),
        };
        let cmd =
            AgentCommand::DockerPullImage(Box::new(pb::DockerPullImage { image: pull, auth }));
        let rec = hub
            .dispatch(
                d.server_id,
                &cmd,
                &dispatch_opts(
                    d,
                    &format!("pull:{name}"),
                    state.config.deploy.rollout_timeout,
                ),
            )
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        let out = relay(state, hub, d, stages, rec.id, ctx, Relay::Rollout).await?;
        match (&out.state, &out.output) {
            (CommandState::Succeeded, Some(CommandOutput::DockerPulledImage(p))) => {
                if let Some(want) = pin
                    && !p.pinned.ends_with(&format!("@{}", want.digest))
                {
                    return Ok(Err((
                        "image_digest_mismatch".to_owned(),
                        format!(
                            "For service {name}, the server downloaded {} instead of the version Kubeify checked ({}).",
                            p.pinned, want.digest
                        ),
                    )));
                }
                svc["image"] = Value::String(p.pinned.clone());
            }
            _ => return Ok(Err(failure(&out))),
        }
    }
    Ok(services
        .first()
        .and_then(|s| s["image"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            (
                "compose_invalid".to_owned(),
                "This version has no services.".to_owned(),
            )
        }))
}

/// A registry host as Docker compares it (`index.docker.io` and
/// `registry-1.docker.io` are Docker Hub).
fn registry_host(host: &str) -> String {
    let h = host.trim().trim_end_matches('/').to_ascii_lowercase();
    match h.as_str() {
        "index.docker.io" | "registry-1.docker.io" => "docker.io".to_owned(),
        _ => h,
    }
}

/// Whether registry credentials for `server` may be sent when pulling
/// `image` (only to the registry they are for).
#[must_use]
pub fn credentials_apply(server: &str, image: &str) -> bool {
    ImageRef::parse(image).is_ok_and(|r| registry_host(server) == registry_host(r.registry()))
}

/// The resource's own registry credentials when they are for `image`'s
/// registry (a compose stack's other images, and a single image moved to
/// another registry, never receive them).
pub async fn own_auth_for(
    state: &AppState,
    resource: &Resource,
    image: &str,
) -> Result<Option<pb::RegistryAuth>, CoreError> {
    let Some(ct) = &resource.registry_auth else {
        return Ok(None);
    };
    if ImageRef::parse(image).is_err() {
        return Ok(None);
    }
    let plain = state
        .keyring
        .decrypt(
            &snapshot::registry_context(resource.org_id, resource.id),
            ct,
        )
        .await
        .map_err(CoreError::from)?;
    let auth: snapshot::RegistryAuth =
        serde_json::from_slice(plain.expose()).map_err(CoreError::internal)?;
    if !credentials_apply(&auth.server, image) {
        return Ok(None);
    }
    Ok(Some(pb::RegistryAuth {
        server: auth.server.clone(),
        username: auth.username.clone(),
        password: auth.password.clone(),
        ..Default::default()
    }))
}

/// Pull credentials for an image of a deployment: the managed registry
/// (token), the org's external registry, or the resource's own
/// credentials.
pub async fn pull_auth(
    state: &AppState,
    resource: &Resource,
    image: &str,
    own: Option<pb::RegistryAuth>,
) -> Result<Option<pb::RegistryAuth>, CoreError> {
    if let Some(a) = registry::pull_auth(state, resource.org_id, resource.id, image).await? {
        return Ok(Some(a));
    }
    if let (Ok(r), Some(org)) = (
        ImageRef::parse(image),
        bdb::org_registry(&state.pool, resource.org_id).await?,
    ) && org.mode == "external"
        && let (Some(url), Some(user), Some(ct)) = (
            &org.external_url,
            &org.external_username,
            &org.credentials_ciphertext,
        )
        && url.split('/').next() == Some(r.registry())
    {
        let pw = state
            .keyring
            .decrypt_str(&registry::external_context(resource.org_id), ct)
            .await
            .map_err(CoreError::from)?;
        return Ok(Some(pb::RegistryAuth {
            server: r.registry().to_owned(),
            username: user.clone(),
            password: pw.expose().to_owned(),
            registry_token: String::new(),
            ca_pem: Vec::new(),
        }));
    }
    Ok(own)
}

/// Allocates host ports for a stack's published service ports (kept when
/// unchanged) on `server`.
pub async fn sync_compose_ports(
    state: &AppState,
    resource: &Resource,
    server: ServerId,
    services: &[Value],
) -> Result<Result<(), String>, kubeify_db::DbError> {
    use kubeify_core::deploy::ports::{self as core_ports, PortAllocError};
    let mut wanted: Vec<(String, String, u16, Option<u16>)> = Vec::new();
    for s in services {
        let name = s["name"].as_str().unwrap_or_default().to_owned();
        let Ok(spec) = serde_json::from_value::<ResourceSpec>(s["spec"].clone()) else {
            continue;
        };
        for (cp, proto, host) in spec.published() {
            wanted.push((name.clone(), proto.to_owned(), cp, host));
        }
    }
    let mut tx = state.pool.begin().await?;
    db::lock_server_ports(&mut tx, server).await?;
    let current = bdb::component_ports(&mut *tx, resource.id).await?;
    // Ports the stack held (the edge listens on them for it) are its own,
    // not "in use on the host".
    let own: BTreeSet<(String, u16)> = current
        .iter()
        .filter_map(|c| Some((c.protocol.clone(), u16::try_from(c.host_port).ok()?)))
        .collect();
    for c in &current {
        let keep = wanted.iter().any(|(n, p, cp, h)| {
            *n == c.component
                && *p == c.protocol
                && i32::from(*cp) == c.container_port
                && h.is_none_or(|h| i32::from(h) == c.host_port)
        });
        if !keep {
            bdb::release_component_port(
                &mut tx,
                resource.id,
                &c.component,
                &c.protocol,
                c.container_port,
            )
            .await?;
        }
    }
    let current = bdb::component_ports(&mut *tx, resource.id).await?;
    let (start, end) = db::port_range(&mut *tx, server).await?.unwrap_or((
        i32::from(core_ports::DEFAULT_RANGE.0),
        i32::from(core_ports::DEFAULT_RANGE.1),
    ));
    let mut taken: BTreeSet<(String, u16)> = db::server_ports(&mut *tx, server)
        .await?
        .iter()
        .filter_map(|a| Some((a.protocol.clone(), u16::try_from(a.host_port).ok()?)))
        .collect();
    // What is in use on the host itself (as for single-container
    // resources).
    let mut in_use =
        super::placement::HostPortsInUse::load(&mut tx, state.agents.as_ref(), server, own).await?;
    for (name, proto, cp, host) in wanted {
        if current.iter().any(|c| {
            c.component == name && c.protocol == proto && c.container_port == i32::from(cp)
        }) {
            continue;
        }
        let same: BTreeSet<u16> = taken
            .iter()
            .filter(|(p, _)| *p == proto)
            .map(|(_, x)| *x)
            .collect();
        let pick = |in_use: &super::placement::HostPortsInUse<'_>| match host {
            Some(h) => core_ports::check_explicit_on_host(h, &same, &in_use.of(&proto)).map(|()| h),
            None => core_ports::pick_on_host(
                u16::try_from(start).unwrap_or(core_ports::DEFAULT_RANGE.0),
                u16::try_from(end).unwrap_or(core_ports::DEFAULT_RANGE.1),
                &same,
                &in_use.of(&proto),
            ),
        };
        let mut port = pick(&in_use);
        // Refused only because of the stored listening ports: ask the
        // agent what listens now (they can be stale).
        if matches!(
            port,
            Err(PortAllocError::InUseOnHost(_) | PortAllocError::Exhausted(..))
        ) && in_use.rescan(&mut tx).await?
        {
            port = pick(&in_use);
        }
        let port = match port {
            Ok(p) => p,
            Err(PortAllocError::Taken(p) | PortAllocError::InUseOnHost(p)) => {
                return Ok(Err(format!(
                    "Port {p}/{proto} ({name}) is already in use on this server. Choose another port."
                )));
            }
            Err(e) => return Ok(Err(format!("{name}: {e}"))),
        };
        let r = bdb::allocate_component_port(
            &mut tx,
            server,
            resource.id,
            &bdb::ComponentPort {
                component: name.clone(),
                protocol: proto.clone(),
                container_port: i32::from(cp),
                host_port: i32::from(port),
            },
        )
        .await;
        if let Err(e) = r {
            if e.unique_violation().is_some() {
                return Ok(Err(format!(
                    "Port {port}/{proto} is already in use on this server. Choose another port."
                )));
            }
            return Err(e);
        }
        taken.insert((proto, port));
    }
    tx.commit().await?;
    Ok(Ok(()))
}

/// The workload of one compose service.
#[allow(clippy::too_many_arguments)]
fn service_workload(
    resource: &Resource,
    d: &Deployment,
    svc: &Value,
    spec: &ResourceSpec,
    bundle: &SecretBundle,
    image: &str,
    ports: &[bdb::ComponentPort],
    replicas: u32,
) -> pb::Workload {
    let name = svc["name"].as_str().unwrap_or_default().to_owned();
    let mut merged = SecretBundle::default();
    merged.env.clone_from(&bundle.env);
    merged.secret_env.clone_from(&bundle.secret_env);
    if let Some(own) = bundle.services.get(&name) {
        for (k, v) in &own.env {
            merged.env.insert(k.clone(), v.clone());
            merged.secret_env.retain(|x| x != k);
        }
        merged.secret_env.extend(own.secret_env.iter().cloned());
    }
    let mut w = super::workload(resource, d, spec, &merged, image);
    w.component.clone_from(&name);
    w.replicas = replicas;
    w.ports = spec
        .ports
        .iter()
        .map(|p| pb::PortMapping {
            container_port: u32::from(p.container_port),
            protocol: p.protocol.clone(),
            host_port: ports
                .iter()
                .find(|a| {
                    a.component == name
                        && a.protocol == p.protocol
                        && a.container_port == i32::from(p.container_port)
                })
                .and_then(|a| u32::try_from(a.host_port).ok())
                .filter(|_| p.publish.is_some())
                .unwrap_or(0),
        })
        .collect();
    w.volumes = spec
        .volumes
        .iter()
        .map(|v| pb::VolumeSpec {
            name: naming::private_volume(resource.id.as_uuid(), &v.name),
            path: v.path.clone(),
            read_only: v.read_only,
            labels: [
                (naming::LABEL_RESOURCE.to_owned(), resource.id.to_string()),
                (
                    naming::LABEL_ENVIRONMENT.to_owned(),
                    resource.environment_id.to_string(),
                ),
            ]
            .into_iter()
            .collect(),
        })
        .collect();
    w.files = Vec::new();
    w.aliases = vec![format!("{}-{}", resource.slug, name.replace('_', "-"))];
    // `container_name` is another host name on the stack's network (the
    // containers keep their per-rollout names: old and new replicas of a
    // service run side by side during a rolling update).
    let mut stack_aliases = vec![name.clone()];
    if let Some(c) = svc["container_name"].as_str().filter(|c| *c != name) {
        stack_aliases.push(c.to_owned());
    }
    w.extra_networks = vec![pb::NetworkAttachment {
        name: naming::stack_network(resource.id.as_uuid()),
        aliases: stack_aliases,
    }];
    w.cap_add = str_list(&svc["cap_add"]);
    w.cap_drop = str_list(&svc["cap_drop"]);
    w.read_only = svc["read_only"].as_bool().unwrap_or(false);
    w.init = svc["init"].as_bool().unwrap_or(false);
    w
}

fn str_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Rolls a compose release out service by service (dependency order),
/// then scales services the new release no longer defines to zero.
#[allow(clippy::too_many_lines)]
#[expect(
    clippy::too_many_arguments,
    reason = "the deploy job's context (state, hub, resource, deployment, stages, job, trigger, secrets)"
)]
pub async fn rollout_compose(
    state: &AppState,
    hub: &AgentHub,
    resource: &Resource,
    d: &Deployment,
    stages: &mut Value,
    ctx: &JobContext,
    trigger: Trigger,
    bundle: &SecretBundle,
) -> Result<End, JobError> {
    let services: Vec<Value> = d.config["compose"]["services"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if services.is_empty() {
        return Ok(End::failed(
            "compose_invalid",
            "This version has no services.",
            true,
        ));
    }
    if trigger.creates_release() {
        match sync_compose_ports(state, resource, d.server_id, &services).await? {
            Ok(()) => {}
            Err(m) => return Ok(End::failed("port_conflict", m, true)),
        }
    }
    let ports = bdb::component_ports(&state.pool, resource.id).await?;
    let policy = super::policy::effective(
        &state.pool,
        resource.org_id,
        resource.project_id,
        resource.environment_id,
        resource.server_id,
    )
    .await?;
    let edge = super::edge_settings(&state.config.deploy);
    let timeout = state.config.deploy.rollout_timeout;
    let mut done: Vec<String> = Vec::new();
    let mut results: Vec<Value> = Vec::new();
    let stopping = d.replicas == 0;
    let n = services.len();
    for (i, svc) in services.iter().enumerate() {
        let name = svc["name"].as_str().unwrap_or_default().to_owned();
        let spec: ResourceSpec = serde_json::from_value(svc["spec"].clone())
            .map_err(|e| JobError::permanent(format!("service {name}: {e}")))?;
        let violations = kubeify_core::deploy::policy::check(&policy, &spec);
        if let Some(v) = violations.first() {
            return Ok(End::failed(
                &format!("policy_violation:{}", v.rule),
                format!("service {name}: {}", super::policy::summarize(&violations)),
                done.is_empty(),
            ));
        }
        let Some(image) = svc["image"].as_str().map(str::to_owned) else {
            return Ok(End::failed(
                "compose_invalid",
                format!("Choose an exact image version for service {name}."),
                done.is_empty(),
            ));
        };
        // Allowed sources (deploy controls): pulled service images.
        if svc["built"].as_bool() != Some(true)
            && let Some(msg) =
                super::controls::sources::image_refusal(state, resource, &image).await?
        {
            return Ok(End::failed(
                "source_not_allowed",
                format!("service {name}: {msg}"),
                done.is_empty(),
            ));
        }
        let own = own_auth_for(state, resource, &image).await.map_err(|e| {
            JobError::permanent(format!(
                "Kubeify couldn’t use the image registry sign-in details. Details: {e}"
            ))
        })?;
        let auth = match pull_auth(state, resource, &image, own).await {
            Ok(a) => a,
            Err(e @ CoreError::InvalidInput(_)) => {
                return Ok(End::failed(
                    "registry_repository_not_owned",
                    format!("service {name}: {}", super::registry_refusal(&e)),
                    done.is_empty(),
                ));
            }
            Err(e) => return Err(JobError::retryable(e.to_string())),
        };
        let replicas = if stopping { 0 } else { spec.replicas };
        let workload = service_workload(resource, d, svc, &spec, bundle, &image, &ports, replicas);
        let cmd = AgentCommand::DockerRollout(Box::new(pb::DockerRollout {
            workload: Some(workload),
            recreate: !matches!(trigger, Trigger::Scale | Trigger::Start),
            edge: Some(edge.clone()),
            registry_auth: auth,
            run_hooks: false,
        }));
        let detail = format!("service {name} ({}/{n})", i + 1);
        set_stage(stages, Stage::RollOut, StageState::Running, Some(&detail));
        let (strategy, reason) = super::docker_strategy(&resource.kind, &spec);
        super::set_rollout(
            stages,
            &json!({
                "component": name, "service_index": i + 1, "service_count": n,
                "strategy": strategy, "reason": reason,
                "phase": Value::Null, "old_total": Value::Null, "old_serving": Value::Null,
                "new_total": Value::Null, "new_healthy": Value::Null,
            }),
        );
        db::set_deployment_state(&state.pool, d.id, DeploymentState::Deploying, stages).await?;
        log(
            state,
            d.id,
            "system",
            &format!("Starting the new version of {detail}"),
        )
        .await;
        let rec = hub
            .dispatch(
                d.server_id,
                &cmd,
                &dispatch_opts(d, &format!("rollout:{name}"), timeout),
            )
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        db::set_deployment_command(&state.pool, d.id, rec.id).await?;
        let out = relay(state, hub, d, stages, rec.id, ctx, Relay::Rollout).await?;
        let r = match &out.output {
            Some(CommandOutput::DockerRollout(r)) => Some(super::job::rollout_json(r)),
            _ => None,
        };
        results.push(json!({"service": name, "result": r}));
        match out.state {
            CommandState::Succeeded => done.push(name),
            CommandState::Cancelled => {
                let (c, m) = failure(&out);
                let mut end = End::cancelled(&c, m);
                end.kept_previous = done.is_empty();
                end.result = Some(json!({"services": results}));
                return Ok(end);
            }
            _ => {
                let (c, m) = failure(&out);
                let msg = if done.is_empty() {
                    format!("service {name}: {m}")
                } else {
                    format!("service {name}: {m} (already updated: {})", done.join(", "))
                };
                let mut end = End::failed(&c, msg, done.is_empty());
                end.result = Some(json!({"services": results}));
                return Ok(end);
            }
        }
    }
    // Services the previous release ran that this one does not define.
    if trigger.creates_release()
        && let Some(prev) = resource.current_deployment_id
        && prev != d.id
        && let Some(prev) = db::get_deployment(&state.pool, prev).await?
    {
        let current: BTreeSet<&str> = services.iter().filter_map(|s| s["name"].as_str()).collect();
        for old in prev.config["compose"]["services"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Some(name) = old["name"].as_str() else {
                continue;
            };
            if current.contains(name) {
                continue;
            }
            let Ok(spec) = serde_json::from_value::<ResourceSpec>(old["spec"].clone()) else {
                continue;
            };
            let image = old["image"].as_str().unwrap_or_default().to_owned();
            let workload = service_workload(resource, &prev, old, &spec, bundle, &image, &[], 0);
            let cmd = AgentCommand::DockerRollout(Box::new(pb::DockerRollout {
                workload: Some(workload),
                recreate: true,
                edge: Some(edge.clone()),
                registry_auth: None,
                run_hooks: false,
            }));
            log(
                state,
                d.id,
                "system",
                &format!("Removing service {name} because it’s no longer in the Compose file."),
            )
            .await;
            if let Ok(rec) = hub
                .dispatch(
                    d.server_id,
                    &cmd,
                    &dispatch_opts(d, &format!("remove:{name}"), timeout),
                )
                .await
            {
                let _ = relay(state, hub, d, stages, rec.id, ctx, Relay::Rollout).await;
            }
        }
    }
    Ok(End {
        state: DeploymentState::Succeeded,
        code: None,
        message: None,
        kept_previous: false,
        result: Some(json!({"services": results})),
    })
}

/// The repository a source fetches, for API views (`None` for images and
/// inline compose files).
#[must_use]
pub fn repository_of(spec: &ResourceSpec) -> Option<(String, String)> {
    spec.source
        .as_ref()
        .and_then(Source::git)
        .map(|(u, r)| (u.to_owned(), r.to_owned()))
}

/// Whether the source is a GitHub App repository.
#[must_use]
pub fn is_github(spec: &ResourceSpec) -> bool {
    spec.source.as_ref().and_then(Source::github).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Railpack's secrets-hash follows variable revisions, never values.
    #[test]
    fn railpack_secrets_hash_uses_revisions_not_values() {
        let config = |fp: &str| {
            serde_json::json!({"variables": [
                {"name": "NPM_TOKEN", "secret": true, "value": null, "fingerprint": fp},
                {"name": "NODE_ENV", "secret": false, "value": "production", "fingerprint": "f-env"}
            ]})
        };
        let args = |env: &str| {
            BTreeMap::from([
                ("NODE_ENV".to_owned(), env.to_owned()),
                ("LITERAL".to_owned(), "1".to_owned()),
            ])
        };
        let secrets = vec!["NPM_TOKEN".to_owned()];
        let a = railpack_secrets_hash(&config("f1"), &args("production"), &secrets);
        assert_eq!(a.len(), 64);
        // Same revisions: same hash whatever the values are.
        assert_eq!(
            a,
            railpack_secrets_hash(&config("f1"), &args("staging"), &secrets)
        );
        // A new revision of the secret (its value changed): a new hash.
        assert_ne!(
            a,
            railpack_secrets_hash(&config("f2"), &args("production"), &secrets)
        );
        // A literal build argument counts by its value.
        let mut changed = args("production");
        changed.insert("LITERAL".into(), "2".into());
        assert_ne!(a, railpack_secrets_hash(&config("f1"), &changed, &secrets));
    }

    #[test]
    fn railpack_secrets_hash_follows_uploaded_secrets_and_arguments() {
        let config = |rev: &str, arg: &str| {
            serde_json::json!({
                "variables": [
                    {"name": "NPM_TOKEN", "secret": true, "value": null, "fingerprint": "f1"},
                    {"name": "NODE_ENV", "secret": false, "value": "production", "fingerprint": "f-env"}
                ],
                "upload": {"context_id": uuid::Uuid::nil(), "dockerfile": "Dockerfile",
                           "sha256": "", "size_bytes": 0, "files": 0, "uploaded_by": "ada",
                           "secrets": ["NPM_TOKEN"], "build_args": {"NODE_ENV": arg},
                           "secret_revisions": {"NPM_TOKEN": rev}}
            })
        };
        let secrets = vec!["NPM_TOKEN".to_owned()];
        let args = |v: &str| BTreeMap::from([("NODE_ENV".to_owned(), v.to_owned())]);
        let a = railpack_secrets_hash(&config("r1", "dev"), &args("dev"), &secrets);
        // A new upload of the secret: a new revision, a new hash, although
        // the resource's variable did not change.
        assert_ne!(
            a,
            railpack_secrets_hash(&config("r2", "dev"), &args("dev"), &secrets)
        );
        // An uploaded build argument counts by its value, not by the
        // resource variable of the same name.
        assert_ne!(
            a,
            railpack_secrets_hash(&config("r1", "test"), &args("test"), &secrets)
        );
    }

    #[test]
    fn fork_pull_requests_are_untrusted() {
        let origin = |kind: &str, fork: bool| {
            serde_json::json!({"origin": {"kind": kind, "provider": "github",
                "repository": "acme/web", "branch": "f", "commit": "a".repeat(40),
                "fork": fork}})
        };
        assert!(origin_is_fork(&origin("pull_request", true)));
        assert!(!origin_is_fork(&origin("pull_request", false)));
        assert!(!origin_is_fork(&origin("push", true)));
        assert!(!origin_is_fork(&serde_json::json!({"origin": null})));
        assert!(!origin_is_fork(&serde_json::json!({})));
    }

    #[test]
    fn own_registry_credentials_go_only_to_their_registry() {
        assert!(credentials_apply("ghcr.io", "ghcr.io/acme/web:1"));
        assert!(credentials_apply(
            "GHCR.io",
            "ghcr.io/acme/web@sha256:{}"
                .replace("{}", &"a".repeat(64))
                .as_str()
        ));
        assert!(credentials_apply("index.docker.io", "nginx:1"));
        assert!(credentials_apply("docker.io", "acme/web:1"));
        assert!(credentials_apply(
            "registry.lan:5000",
            "registry.lan:5000/x:1"
        ));
        // A single image switched to another registry, a lookalike host or
        // another port never receives them.
        assert!(!credentials_apply("ghcr.io", "evil.example/acme/web:1"));
        assert!(!credentials_apply(
            "ghcr.io",
            "ghcr.io.evil.example/acme/web:1"
        ));
        assert!(!credentials_apply(
            "registry.lan:5000",
            "registry.lan:5001/x:1"
        ));
        assert!(!credentials_apply("ghcr.io", "nginx:1"));
        assert!(!credentials_apply("ghcr.io", "not a reference"));
    }
}
