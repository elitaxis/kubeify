//! Source detection for the create flow: how a Git or GitHub source would
//! build (its Dockerfile, or Railpack) before the resource exists.
//!
//! Detection runs where a build would (`SourceDetect`): the control plane
//! never fetches user repositories itself. The agent clones shallowly into
//! a scratch container, checks the Dockerfile path and, when Railpack would
//! be used, runs `railpack prepare` (no build). Bounded by
//! `deploy.git_timeout` plus time for Railpack (at most
//! [`MAX_DETECT_TIME`], within the route's own request timeout
//! [`crate::http::DETECT_REQUEST_TIMEOUT`]), outputs capped at 512 KiB,
//! output scrubbed of credentials, the scratch container limited in
//! memory, CPU and processes; at most
//! [`kubeify_core::deploy::build::MAX_DETECTIONS_PER_SERVER`] per server,
//! counted like builds when choosing the least busy one. A repeated
//! identical request while one runs waits for that one instead of
//! starting another. Nothing is kept on the server. Failures (unreachable
//! host, no access, nothing to build) are answered as `problems` in plain
//! language with what to do, not as errors.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use futures::FutureExt as _;
use futures::future::{BoxFuture, Shared};

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use kubeify_core::authz::Permission;
use kubeify_core::deploy::build::{DetectCandidate, GitTransport, GitUrl, pick_detect_server};
use kubeify_core::deploy::railpack::{self as rp, Resolved};
use kubeify_core::deploy::spec::{Builder, ResourceKind, ResourceSpec, Source};
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ResourceId, ServerId};
use kubeify_db::servers::{self as servers_db, CommandState, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::{environment_target, load_environment};
use super::resources::load_authorized;
use crate::actor::Caller;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, AuditExempt, AuditTarget, Mutation};
use crate::deploy::{build as dbuild, git};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

/// Extra time Railpack gets on top of `deploy.git_timeout` (tool download
/// on first use, version lookups).
const RAILPACK_TIME: Duration = Duration::from_secs(180);
/// How long the agent has to take the command.
const DELIVER_WITHIN: Duration = Duration::from_secs(30);
/// Most time a detection runs on the agent: its request (bounded by
/// [`crate::http::DETECT_REQUEST_TIMEOUT`]) must still answer after
/// delivery and the work.
pub const MAX_DETECT_TIME: Duration = Duration::from_secs(
    crate::http::DETECT_REQUEST_TIMEOUT.as_secs() - DELIVER_WITHIN.as_secs() - 10,
);

/// The time a detection may run on the agent for `deploy.git_timeout`.
#[must_use]
pub fn detect_time(git_timeout: Duration) -> Duration {
    (git_timeout + RAILPACK_TIME).min(MAX_DETECT_TIME)
}

/// A source to detect. Build variables (the environment's and a
/// resource's) are not applied: Railpack settings made through
/// `RAILPACK_*` variables do not show in the result.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DetectSourceRequest {
    /// The source exactly as the resource would be created with it: `git`,
    /// or `dockerfile` with a `git` or `github` repository. Its `ref`,
    /// `context` (root directory), `dockerfile`, `builder` and Railpack
    /// commands are used.
    pub source: Source,
    /// An existing resource of this environment whose stored Git
    /// credentials (deploy key or HTTPS token) may be used, when its
    /// repository URL is the one detected (`resource:update` on it).
    #[serde(default)]
    pub resource_id: Option<Uuid>,
    /// The server to run on. Default: the least busy online dedicated build
    /// server, else `app_server_id`, else any ready server (only build
    /// servers when the environment requires one). A chosen server must
    /// qualify the same way, and its agent must support Railpack.
    #[serde(default)]
    pub build_server_id: Option<Uuid>,
    /// The server the resource will run on (its placement), as a hint: a
    /// build falls back to it when no dedicated build server is free, so
    /// detection does too. Unlike `build_server_id` it never makes the
    /// detection fail: when the environment requires a build server, it is
    /// ignored.
    #[serde(default)]
    pub app_server_id: Option<Uuid>,
}

/// The builder a source resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectedBuilder {
    /// Its Dockerfile.
    Dockerfile,
    /// Railpack.
    Railpack,
}

/// What Railpack detected.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RailpackDetectionView {
    /// Providers (languages), e.g. `["node"]`.
    pub providers: Vec<String>,
    /// Framework, e.g. `next`, `django`, `rails`.
    pub framework: Option<String>,
    /// Resolved version of the main language, e.g. `22.23.5`.
    pub language_version: Option<String>,
    /// Package manager, e.g. `npm`, `pnpm`, `uv`.
    pub package_manager: Option<String>,
    /// Build command it would run (after overrides).
    pub build_command: Option<String>,
    /// Command the container would start with (after overrides).
    pub start_command: Option<String>,
    /// Railpack version.
    pub version: String,
}

/// A problem, in plain language, with what to do.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DetectProblem {
    /// Stable code: `nothing_to_build`, `dockerfile_missing`,
    /// `railpack_failed`, `railpack_config_invalid`,
    /// `railpack_plan_too_large`, `workspace_full` (too large to check),
    /// `build_context_missing`, `git_auth_failed`, `git_ref_not_found`,
    /// `git_unreachable`, `git_repository_not_found`,
    /// `build_server_unavailable`, `build_server_required`, `no_build_server`,
    /// `build_server_busy`, `agent_outdated`, ... (agent failure codes
    /// pass through). Warnings: `commands_ignored`,
    /// `build_variables_not_applied`.
    pub code: String,
    /// What is wrong.
    pub message: String,
    /// What to do about it.
    pub hint: String,
}

/// How a source would build.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DetectSourceResponse {
    /// What a build would use; `null` when nothing would build (see
    /// `problems`).
    pub builder: Option<DetectedBuilder>,
    /// The source's builder setting detection followed (an omitted
    /// `builder` means `dockerfile`; the create flow sends `auto`).
    pub requested_builder: Builder,
    /// Commit the ref points to.
    pub commit: Option<String>,
    /// The Dockerfile path (repository-relative) when it exists.
    pub dockerfile_path: Option<String>,
    /// What Railpack detected, when it ran.
    pub railpack: Option<RailpackDetectionView>,
    /// Suggested container port: the Dockerfile's first `EXPOSE`d TCP port,
    /// or for Railpack the port Kubeify gives the app (`PORT`, 8080 unless
    /// the resource declares another).
    pub port: Option<u16>,
    /// Problems; empty when the source builds.
    pub problems: Vec<DetectProblem>,
    /// Things that build but not as the source asks, or that detection
    /// left out: `commands_ignored` (`auto` found the Dockerfile, so the
    /// build and start commands do not apply), `build_variables_not_applied`
    /// (the environment, the resource or the source has build variables).
    pub warnings: Vec<DetectProblem>,
    /// The builder server detection ran on.
    pub server_id: Option<Uuid>,
}

impl DetectSourceResponse {
    fn new(requested: Builder) -> Self {
        Self {
            builder: None,
            requested_builder: requested,
            commit: None,
            dockerfile_path: None,
            railpack: None,
            port: None,
            problems: Vec::new(),
            warnings: Vec::new(),
            server_id: None,
        }
    }

    fn problem(mut self, code: &str, message: impl Into<String>, hint: impl Into<String>) -> Self {
        self.problems.push(DetectProblem {
            code: code.to_owned(),
            message: message.into(),
            hint: hint.into(),
        });
        self
    }
}

/// The Dockerfile path as the user sees it (relative to the repository
/// root; the configured path already is).
fn display_path(p: &str) -> String {
    p.trim_start_matches("./").to_owned()
}

/// A failure of the agent (fetch, context) as a problem.
fn agent_problem(
    code: &str,
    message: &str,
    url: &str,
    git_ref: &str,
    context: &str,
) -> (String, String) {
    let transport = GitUrl::parse(url).map(|u| u.transport).ok();
    match code {
        "git_auth_failed" => (
            "Kubeify could not read the repository: the Git host refused access.".to_owned(),
            match transport {
                Some(GitTransport::Ssh) => "Create the resource, give its deploy key read access to the repository, then check again using that resource.".to_owned(),
                _ => "Connect the GitHub App, save an HTTPS token on the resource or make the repository public. Then check again using that resource.".to_owned(),
            },
        ),
        "git_ref_not_found" => (
            format!("There is no branch, tag or commit '{git_ref}' in the repository."),
            "Check the branch name (the default is main).".to_owned(),
        ),
        "git_repository_not_found" => (
            "The repository was not found at that URL.".to_owned(),
            "Check the address and sign-in details. Private repositories can appear missing if you don’t have access.".to_owned(),
        ),
        "git_unreachable" | "host_unreachable" => (
            format!("The build server couldn’t reach the Git host. Details: {message}"),
            "Check the URL and that the build server can reach the host.".to_owned(),
        ),
        "host_not_allowed" => (
            message.to_owned(),
            "Use a public Git server or ask a Kubeify admin to allow private Git servers.".to_owned(),
        ),
        "git_host_key_changed" => (
            message.to_owned(),
            "If the host's key really changed, forget the recorded keys (Git host keys) and try again.".to_owned(),
        ),
        "build_context_missing" | "build_context_outside" => (
            format!("Kubeify can’t use “{context}” as the folder to build from. Details: {message}"),
            "Choose a folder in the repository or enter “.” for the top folder.".to_owned(),
        ),
        "railpack_unavailable" | "railpack_checksum_mismatch" => (
            format!("Kubeify couldn’t prepare automatic builds (Railpack) on the build server. Details: {message}"),
            "Check that the build server can download from github.com, then try again.".to_owned(),
        ),
        "railpack_config_invalid" => (
            format!("{}.", message.trim_end().trim_end_matches('.')),
            "Make the Railpack config file a regular file inside the repository (at most 512 KiB), or remove it.".to_owned(),
        ),
        "workspace_full" => (
            "The repository exceeds the 512 MiB limit for this check.".to_owned(),
            "Choose a smaller repository or create the resource and deploy it. Builds don’t have this limit.".to_owned(),
        ),
        "agent_unavailable" => (
            "The build server isn’t connected and couldn’t check the repository.".to_owned(),
            "Check the server's status (Servers), or choose another build server.".to_owned(),
        ),
        "build_server_busy" => (
            format!("{}.", message.trim_end().trim_end_matches('.')),
            "Wait for the running detections to finish and try again.".to_owned(),
        ),
        "unsupported" | "agent_outdated" => (
            "The Kubeify agent on the build server is too old to check the repository.".to_owned(),
            "Update the agent on the build server (Servers, Update agent), then try again.".to_owned(),
        ),
        "cancelled" | "timed_out" => (
            "Detection took too long and was stopped.".to_owned(),
            "A large repository or a slow Git server can delay this check. Try again.".to_owned(),
        ),
        _ => (
            message.to_owned(),
            "Try again. If the check keeps failing, check the build server.".to_owned(),
        ),
    }
}

/// The server detection runs on ([`pick_detect_server`]), by the build
/// rule (n54): the chosen one when it qualifies, else the least busy
/// (builds plus detections) online dedicated build server whose agent
/// supports Railpack, else any such ready server unless the environment
/// requires a build server (a server dedicated to another org is never
/// used).
async fn detect_server(
    state: &AppState,
    org: OrgId,
    environment: EnvironmentId,
    chosen: Option<Uuid>,
    app_server: Option<Uuid>,
) -> Result<Result<ServerId, (&'static str, String)>, ApiError> {
    let servers = servers_db::list_servers(&state.pool, false).await?;
    let builds: std::collections::BTreeMap<ServerId, i64> =
        kubeify_db::builds::running_builds(&state.pool)
            .await?
            .into_iter()
            .collect();
    let detections: std::collections::BTreeMap<ServerId, i64> =
        kubeify_db::builds::running_detections(&state.pool)
            .await?
            .into_iter()
            .collect();
    let capable: std::collections::BTreeSet<ServerId> =
        servers_db::with_capability(&state.pool, rp::CAPABILITY)
            .await?
            .into_iter()
            .collect();
    let require = !kubeify_db::builds::builds_on_app_servers(&state.pool, environment).await?;
    let count = |m: &std::collections::BTreeMap<ServerId, i64>, id: &ServerId| {
        u32::try_from(m.get(id).copied().unwrap_or(0)).unwrap_or(u32::MAX)
    };
    let candidates: Vec<DetectCandidate> = servers
        .iter()
        .map(|s| {
            let facts = s.facts.clone().unwrap_or_default();
            DetectCandidate {
                id: s.id.as_uuid(),
                ready: s.status == ServerStatus::Online
                    && facts["docker"]["state"] == "running"
                    && s.dedicated_org_id.is_none_or(|o| o == org),
                build_server: s.purpose == kubeify_core::deploy::build::ServerPurpose::Builds,
                capable: capable.contains(&s.id),
                busy: count(&builds, &s.id).saturating_add(count(&detections, &s.id)),
                detections: count(&detections, &s.id),
            }
        })
        .collect();
    Ok(pick_detect_server(&candidates, chosen, app_server, require)
        .map(ServerId::from_uuid)
        .map_err(|e| (e.code(), e.to_string())))
}

/// A detection waited for by every identical request that arrives while
/// it runs.
type Running = Shared<BoxFuture<'static, Result<DetectSourceResponse, String>>>;

/// Detections running in this instance, by [`Detection::key`].
static RUNNING: LazyLock<Mutex<HashMap<String, Running>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// One detection's input, owned (it runs in its own task, so a request
/// that times out or is abandoned does not stop it, and a repeated one
/// joins it).
struct Detection {
    state: AppState,
    caller: Caller,
    org: OrgId,
    project: kubeify_core::ProjectId,
    environment: EnvironmentId,
    requested: Builder,
    url: String,
    git_ref: String,
    context: String,
    dockerfile: String,
    target: Option<String>,
    build_command: Option<String>,
    start_command: Option<String>,
    secrets: git::Secrets,
    build_server_id: Option<Uuid>,
    app_server_id: Option<Uuid>,
    resource_id: Option<Uuid>,
    /// Build variables (and build arguments) that apply to builds of this
    /// source but not to detection, by name.
    build_variables: Vec<String>,
}

impl Detection {
    /// Identical requests (environment, source, credentials and their
    /// current values, server) share a key: a retry after rotating a
    /// deploy key or token starts a new run.
    fn key(&self) -> String {
        use sha2::Digest as _;
        let mut creds = sha2::Sha256::new();
        for part in [
            self.secrets.ssh_private_key.as_str(),
            self.secrets.https_token.as_str(),
            self.secrets.https_user.as_str(),
        ] {
            creds.update(part.as_bytes());
            creds.update([0]);
        }
        let v = serde_json::json!([
            hex::encode(creds.finalize()),
            self.environment.as_uuid(),
            self.requested.as_str(),
            self.url,
            self.git_ref,
            self.context,
            self.dockerfile,
            self.target,
            self.build_command,
            self.start_command,
            self.build_server_id,
            self.app_server_id,
            self.resource_id,
        ]);
        hex::encode(sha2::Sha256::digest(v.to_string().as_bytes()))
    }
}

/// Starts `d`, or joins the identical detection already running.
fn start_or_join(d: Detection) -> Running {
    let key = d.key();
    let mut running = RUNNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(r) = running.get(&key) {
        return r.clone();
    }
    let k = key.clone();
    let task = tokio::spawn(async move {
        let out = run_detection(d)
            .await
            .map_err(|e| format!("source detection failed: {e:?}"));
        RUNNING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&k);
        out
    });
    let shared = async move { task.await.unwrap_or_else(|e| Err(e.to_string())) }
        .boxed()
        .shared();
    running.insert(key, shared.clone());
    shared
}

/// Detects how a Git or GitHub source would build, before the resource
/// exists (`resource:create` on the environment): the Dockerfile at the
/// configured path, or what Railpack makes of the root directory. Runs
/// where a build would; nothing is saved (SSH host keys seen for the first
/// time are recorded, as on any fetch). Problems such as "nothing to
/// build" or "no access" are reported in the body.
#[utoipa::path(
    post, path = "/api/v1/environments/{environment_id}/source/detect", tag = "builds", operation_id = "detectSource",
    description = "Runs where a build would (a dedicated build server, else any ready server unless the environment requires a build server) on an agent that supports Railpack; nothing is saved. Build variables (the environment's and the resource's) are NOT applied during detection, so Railpack settings made through RAILPACK_* variables do not show in the result. Using `resource_id`'s stored credentials and recording an SSH host key on first use are audited. A repeated identical request while one runs waits for that one. The route has its own 6-minute request timeout.",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = DetectSourceRequest,
    responses(
        (status = 200, description = "The result (also when nothing would build).", body = DetectSourceResponse),
        (status = 403, description = "Missing resource:create (or resource:update on resource_id).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid or non-Git source, or a resource_id of another environment or repository.", body = Problem, content_type = "application/problem+json"),
    ),
)]
#[allow(clippy::too_many_lines)]
pub async fn detect_source(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DetectSourceRequest>,
) -> Result<Response, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::ResourceCreate, &environment_target(&env))?;
    if !matches!(req.source, Source::Git(_) | Source::Dockerfile(_)) {
        return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: "source/type".into(),
            code: "source_not_detectable".into(),
            message: "Choose a Git or GitHub repository to check the source.".into(),
        }])
        .into());
    }
    let mut spec = ResourceSpec {
        source: Some(req.source),
        ..ResourceSpec::default()
    };
    let errors = spec.validate(ResourceKind::App, "");
    if !errors.is_empty() {
        return Err(CoreError::InvalidInput(errors).into());
    }
    // GitHub App repositories: repository ID and clone URL from GitHub.
    crate::github::source::prepare(&state, env.org_id, &mut spec).await?;
    let requested = spec.builder().unwrap_or_default();
    let source = spec.source.clone().unwrap_or(Source::Image {
        image: String::new(),
    });
    let Some(b) = source.dockerfile_build() else {
        return Err(CoreError::Conflict("Choose a source with a repository.".into()).into());
    };
    let (url, git_ref) = (b.url.to_owned(), b.git_ref.to_owned());
    let out = DetectSourceResponse::new(requested);
    if let Ok(parsed) = GitUrl::parse(&url) {
        git::check_host_literal(&state, "source/url", &parsed.host, parsed.port).await?;
    }
    // Credentials: a GitHub installation token, or (with `resource_id`)
    // the stored credentials of a resource whose repository this is.
    let mut reused = None;
    let secrets = if let Some(g) = source.github() {
        match crate::github::source::repository_credentials(&state, env.org_id, g).await {
            Ok(s) => s,
            Err(e) => {
                let msg = e.to_string();
                return Ok(respond(out.problem(
                    "github_unavailable",
                    msg,
                    "Check the GitHub App installation (Settings → GitHub) and its access to the repository.",
                )));
            }
        }
    } else if let Some(rid) = req.resource_id {
        let r = load_authorized(
            &state,
            &caller,
            ResourceId::from_uuid(rid),
            Permission::ResourceUpdate,
        )
        .await?;
        let same_repo = serde_json::from_value::<ResourceSpec>(r.spec.clone())
            .ok()
            .and_then(|s| dbuild::repository_of(&s))
            .is_some_and(|(u, _)| u == url);
        if r.environment_id != env.id || !same_repo {
            return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
                field: "resource_id".into(),
                code: "resource_mismatch".into(),
                message:
                    "Choose a resource in this environment that uses the same repository address."
                        .into(),
            }])
            .into());
        }
        let s = git::secrets(&state, env.org_id, r.id).await?;
        reused = Some(r);
        s
    } else {
        git::Secrets::default()
    };
    if state.agents.is_none() {
        return Ok(respond(out.problem(
            "build_server_unavailable",
            "Server connections are off, so Kubeify can’t check the repository.",
            "Ask a Kubeify admin to enable server connections and add a server.",
        )));
    }
    // A resource's stored deploy key or token is about to leave the vault.
    if let Some(r) = &reused {
        let target = AuditTarget::org(env.org_id, "resource", r.id, r.slug.clone())
            .in_project(r.project_id)
            .in_environment(r.environment_id);
        Mutation::begin(&state.pool, &caller)
            .await?
            .commit(
                AuditEntry::new("source.detect_with_credentials", target)
                    .metadata(serde_json::json!({"url": url, "ref": git_ref})),
            )
            .await?;
    }
    // What a build would apply that detection does not (said in the
    // result).
    let mut build_variables: std::collections::BTreeSet<String> =
        b.build_args.keys().cloned().collect();
    let mut owners = vec![kubeify_db::deploy::VarOwner::Environment(env.id)];
    if let Some(r) = &reused {
        owners.push(kubeify_db::deploy::VarOwner::Resource(r.id));
        // Shared groups attached to the resource.
        for g in kubeify_db::deploy::resource_groups(&state.pool, r.id).await? {
            owners.push(kubeify_db::deploy::VarOwner::Group(g.id));
        }
    }
    for owner in owners {
        for v in kubeify_db::deploy::list_variables(&state.pool, owner).await? {
            if v.build {
                build_variables.insert(v.name);
            }
        }
    }
    let detection = Detection {
        state: state.clone(),
        caller: caller.clone(),
        org: env.org_id,
        project: env.project_id,
        environment: env.id,
        requested,
        url,
        git_ref,
        context: b.context.to_owned(),
        dockerfile: b.dockerfile.to_owned(),
        target: b.target.map(str::to_owned),
        build_command: b.build_command.map(str::to_owned),
        start_command: b.start_command.map(str::to_owned),
        secrets,
        build_server_id: req.build_server_id,
        app_server_id: req.app_server_id,
        resource_id: req.resource_id,
        build_variables: build_variables.into_iter().collect(),
    };
    match start_or_join(detection).await {
        Ok(out) => Ok(respond(out)),
        Err(m) => Err(ApiError::internal(std::io::Error::other(m))),
    }
}

/// Runs one detection to its result.
#[allow(clippy::too_many_lines)]
async fn run_detection(d: Detection) -> Result<DetectSourceResponse, ApiError> {
    let state = &d.state;
    let mut out = DetectSourceResponse::new(d.requested);
    if !d.build_variables.is_empty() {
        out.warnings.push(DetectProblem {
            code: "build_variables_not_applied".to_owned(),
            message: format!(
                "This check skips build variables ({}). The build will use them.",
                d.build_variables.join(", ")
            ),
            hint:
                "Automatic build settings from RAILPACK_* variables appear only in the build log."
                    .to_owned(),
        });
    }

    let Some(hub) = state.agents.as_ref() else {
        return Ok(out.problem(
            "build_server_unavailable",
            "Server connections are off, so Kubeify can’t check the repository.",
            "Ask a Kubeify admin to enable server connections and add a server.",
        ));
    };
    let server = match detect_server(
        state,
        d.org,
        d.environment,
        d.build_server_id,
        d.app_server_id,
    )
    .await?
    {
        Ok(s) => s,
        Err((code, why)) => {
            let hint = match code {
                "agent_outdated" => {
                    "Update the agent on the build server (Servers, Update agent), then try again."
                }
                "build_server_busy" => "Wait for the running detections to finish and try again.",
                "build_server_required" => {
                    "Choose a dedicated build server or Automatic, or turn off Require a build server in the environment’s settings."
                }
                "no_build_server" => {
                    "Make a server a dedicated build server (Servers, the server, Settings), or turn off Require a build server in the environment’s settings."
                }
                _ => "Bring a server online (Servers), or choose another build server.",
            };
            return Ok(out.problem(code, why, hint));
        }
    };
    out.server_id = Some(server.as_uuid());
    let src = git::source_spec_with(state, d.org, &d.secrets, &d.url, &d.git_ref, None).await?;
    let request_id = Uuid::now_v7().simple().to_string();
    let cmd = AgentCommand::SourceDetect(Box::new(pb::SourceDetect {
        source: Some(src),
        context: d.context.clone(),
        dockerfile: d.dockerfile.clone(),
        builder: d.requested.as_str().to_owned(),
        build_command: d.build_command.clone().unwrap_or_default(),
        start_command: d.start_command.clone().unwrap_or_default(),
        railpack: Some(dbuild::railpack_tools()),
        request_id: request_id[..24].to_owned(),
    }));
    let opts = DispatchOptions {
        deliver_within: DELIVER_WITHIN,
        timeout: Some(detect_time(state.config.deploy.git_timeout)),
        idempotency_key: None,
        requested_by: format!("environment:{}", d.environment),
    };
    let outcome = match hub.run(server, &cmd, &opts).await {
        Ok(o) => o,
        Err(e) => {
            return Ok(out.problem(
                "build_server_unavailable",
                format!("The build server couldn’t start the check. Details: {e}"),
                "Try again, or choose another build server.",
            ));
        }
    };
    let detected = match (&outcome.state, outcome.output) {
        (CommandState::Succeeded, Some(CommandOutput::SourceDetected(r))) => *r,
        (st, _) => {
            let code = outcome
                .error_code
                .clone()
                .unwrap_or_else(|| st.as_str().to_owned());
            let message = outcome
                .error_message
                .clone()
                .unwrap_or_else(|| format!("detection ended {}", st.as_str()));
            let (m, h) = agent_problem(&code, &message, &d.url, &d.git_ref, &d.context);
            return Ok(out.problem(&code, m, h));
        }
    };
    // A host key recorded on first use (trusted from now on for every
    // fetch of the org) is audited in the same transaction.
    match git::after_fetch_audited(
        state,
        d.org,
        None,
        &d.url,
        &detected.host_keys,
        detected.host_keys_scanned,
        Some(git::HostKeyAudit {
            caller: &d.caller,
            project: d.project,
            environment: d.environment,
            via: "source.detect",
        }),
    )
    .await?
    {
        Ok(()) => {}
        Err(p) => {
            let hint = "If the host's key really changed, forget the recorded keys (Git host keys) and try again.";
            return Ok(out.problem(p.code, p.message, hint));
        }
    }
    out.commit = Some(detected.commit.clone());
    let dockerfile = display_path(&d.dockerfile);
    let outcome_rp = if detected.railpack_ran && !detected.railpack_info.is_empty() {
        rp::parse_prepare(
            &detected.railpack_info,
            (!detected.railpack_plan.is_empty()).then_some(detected.railpack_plan.as_slice()),
        )
        .ok()
    } else {
        None
    };
    let (resolved, problems) = rp::summarize(
        d.requested,
        &dockerfile,
        detected.dockerfile_found,
        outcome_rp.as_ref(),
    );
    if detected.dockerfile_found {
        out.dockerfile_path = Some(dockerfile.clone());
    }
    if let Some(o) = &outcome_rp {
        let det = &o.detected;
        out.railpack = Some(RailpackDetectionView {
            providers: det.providers.clone(),
            framework: det.framework.clone(),
            language_version: det.language_version.clone(),
            package_manager: det.package_manager.clone(),
            build_command: det.build_command.clone(),
            start_command: det.start_command.clone(),
            version: rp::VERSION.to_owned(),
        });
    }
    out.builder = resolved.map(|r| match r {
        Resolved::Dockerfile => DetectedBuilder::Dockerfile,
        Resolved::Railpack => DetectedBuilder::Railpack,
    });
    out.port = match resolved {
        Some(Resolved::Dockerfile) => rp::dockerfile_port(
            &String::from_utf8_lossy(&detected.dockerfile_content),
            d.target.as_deref(),
        ),
        Some(Resolved::Railpack) => Some(rp::DEFAULT_PORT),
        None => None,
    };
    if let Some(w) = commands_ignored(resolved, &dockerfile, &d) {
        out.warnings.push(w);
    }
    // The plan was too large to read back: nothing would build.
    let resolved = if detected.railpack_plan_too_large && resolved == Some(Resolved::Railpack) {
        out.builder = None;
        out.port = None;
        out.problems.push(DetectProblem {
            code: "railpack_plan_too_large".to_owned(),
            message: format!(
                "The automatic build plan exceeds {} KiB, so Railpack can’t build this code.",
                rp::MAX_OUTPUT_BYTES / 1024
            ),
            hint: "Simplify railpack.json or add a Dockerfile.".to_owned(),
        });
        None
    } else {
        resolved
    };
    for p in problems {
        out.problems.push(DetectProblem {
            code: p.code.to_owned(),
            message: p.message,
            hint: p.hint,
        });
    }
    // Railpack failed without writing its info (crashed, killed).
    if detected.railpack_ran && outcome_rp.is_none() && resolved.is_none() {
        let tail = detected
            .railpack_output
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect::<String>();
        if let Some(p) = out
            .problems
            .iter_mut()
            .find(|p| p.code == "railpack_failed")
        {
            p.message = format!(
                "The automatic build failed (Railpack error code {}). Details: {tail}",
                detected.railpack_exit_code
            );
        }
    }
    Ok(out)
}

/// The `commands_ignored` warning: `auto` resolved to the Dockerfile while
/// build or start commands are set (they only apply to Railpack).
fn commands_ignored(
    resolved: Option<Resolved>,
    dockerfile: &str,
    d: &Detection,
) -> Option<DetectProblem> {
    let set: Vec<&str> = [
        ("build command", d.build_command.as_deref()),
        ("start command", d.start_command.as_deref()),
    ]
    .iter()
    .filter(|(_, c)| c.is_some_and(|c| !c.is_empty()))
    .map(|(n, _)| *n)
    .collect();
    (resolved == Some(Resolved::Dockerfile) && !set.is_empty()).then(|| DetectProblem {
        code: "commands_ignored".to_owned(),
        message: format!(
            "The repository has a Dockerfile at {dockerfile}, so it builds with that and the {} {} ignored.",
            set.join(" and "),
            if set.len() == 1 { "is" } else { "are" }
        ),
        hint: "Remove the commands to use the ones in the Dockerfile, or choose Automatic (Railpack) to build without it.".to_owned(),
    })
}

fn respond(out: DetectSourceResponse) -> Response {
    let mut resp = Json(out).into_response();
    // A dry run: nothing is saved (credential use is audited on its own).
    resp.extensions_mut().insert(AuditExempt);
    resp
}

#[cfg(test)]
mod tests {
    use super::agent_problem;

    #[test]
    fn agent_problems_end_in_one_period() {
        for code in ["railpack_config_invalid", "build_server_busy"] {
            for message in ["Check failed", "Check failed."] {
                let (text, _) =
                    agent_problem(code, message, "https://example.com/repo", "main", ".");
                assert_eq!(text, "Check failed.");
            }
        }
    }
}
