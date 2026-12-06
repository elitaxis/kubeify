//! Source detection for the create flow: how a Git or GitHub source would
//! build (its Dockerfile, or Railpack) before the resource exists.
//!
//! Detection runs on a builder server (`SourceDetect`): the control plane
//! never fetches user repositories itself. The agent clones shallowly into
//! a scratch container, checks the Dockerfile path and, when Railpack would
//! be used, runs `railpack prepare` (no build). Bounded by
//! `deploy.git_timeout` plus time for Railpack, outputs capped at 512 KiB,
//! output scrubbed of credentials; nothing is kept on the server. Failures
//! (unreachable host, no access, nothing to build) are answered as
//! `problems` in plain language with what to do, not as errors.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use kubeify_core::authz::Permission;
use kubeify_core::deploy::build::{BuilderCandidate, GitTransport, GitUrl, pick_builder};
use kubeify_core::deploy::railpack::{self as rp, Resolved};
use kubeify_core::deploy::spec::{Builder, ResourceKind, ResourceSpec, Source};
use kubeify_core::{EnvironmentId, Error as CoreError, ResourceId, ServerId};
use kubeify_db::servers::{self as servers_db, CommandState, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::{environment_target, load_environment};
use super::resources::load_authorized;
use crate::actor::Caller;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions, MAX_COMMAND_TIMEOUT};
use crate::audit::AuditExempt;
use crate::deploy::{build as dbuild, git};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

/// Extra time Railpack gets on top of `deploy.git_timeout` (tool download
/// on first use, version lookups).
const RAILPACK_TIME: Duration = Duration::from_secs(180);

/// A source to detect.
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
    /// The builder server to run on. Default: the least busy online server
    /// labelled `role=builder`.
    #[serde(default)]
    pub build_server_id: Option<Uuid>,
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
    /// `railpack_failed`, `build_context_missing`, `git_auth_failed`,
    /// `git_ref_not_found`, `git_unreachable`, `git_repository_not_found`,
    /// `build_server_unavailable`, ... (agent failure codes pass through).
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
                Some(GitTransport::Ssh) => "Create the resource, add its deploy key to the repository (read access is enough), then detect again with its resource_id.".to_owned(),
                _ => "Make the repository public, connect it through the GitHub App, or save an HTTPS token on the resource and detect again with its resource_id.".to_owned(),
            },
        ),
        "git_ref_not_found" => (
            format!("There is no branch, tag or commit '{git_ref}' in the repository."),
            "Check the branch name (the default is main).".to_owned(),
        ),
        "git_repository_not_found" => (
            "The repository was not found at that URL.".to_owned(),
            "Check the URL; a private repository also answers \"not found\" without credentials.".to_owned(),
        ),
        "git_unreachable" | "host_unreachable" => (
            format!("The Git host could not be reached from the build server ({message})."),
            "Check the URL and that the build server can reach the host.".to_owned(),
        ),
        "host_not_allowed" => (
            message.to_owned(),
            "Use a public Git host, or ask an instance admin to allow it.".to_owned(),
        ),
        "git_host_key_changed" => (
            message.to_owned(),
            "If the host's key really changed, forget the recorded keys (Git host keys) and try again.".to_owned(),
        ),
        "build_context_missing" | "build_context_outside" => (
            format!("The root directory '{context}' cannot be used: {message}."),
            "Point the root directory at a folder that exists in the repository (\".\" is the top).".to_owned(),
        ),
        "railpack_unavailable" | "railpack_checksum_mismatch" => (
            format!("Railpack could not be prepared on the build server: {message}"),
            "Check that the build server can download from github.com, then try again.".to_owned(),
        ),
        "cancelled" | "timed_out" => (
            "Detection took too long and was stopped.".to_owned(),
            "Try again; a very large repository or a slow Git host can cause this.".to_owned(),
        ),
        _ => (
            message.to_owned(),
            "Try again; if it keeps failing, check the build server.".to_owned(),
        ),
    }
}

/// The builder server detection runs on: `chosen`, else the least busy
/// online `role=builder` server (a server dedicated to another org is
/// never used); with none, any ready server when the environment allows
/// builds on app servers.
async fn detect_server(
    state: &AppState,
    org: kubeify_core::OrgId,
    environment: EnvironmentId,
    chosen: Option<Uuid>,
) -> Result<Result<ServerId, String>, ApiError> {
    let servers = servers_db::list_servers(&state.pool, false).await?;
    let busy: std::collections::BTreeMap<ServerId, i64> =
        kubeify_db::builds::running_builds(&state.pool)
            .await?
            .into_iter()
            .collect();
    let (k, v) = kubeify_core::deploy::build::BUILDER_LABEL;
    let candidates: Vec<BuilderCandidate> = servers
        .iter()
        .map(|s| {
            let facts = s.facts.clone().unwrap_or_default();
            let labels: std::collections::BTreeMap<String, String> =
                serde_json::from_value(s.labels.clone()).unwrap_or_default();
            BuilderCandidate {
                id: s.id.as_uuid(),
                ready: s.status == ServerStatus::Online
                    && facts["docker"]["state"] == "running"
                    && s.dedicated_org_id.is_none_or(|o| o == org),
                builder_label: labels.get(k).is_some_and(|x| x == v),
                running_builds: u32::try_from(busy.get(&s.id).copied().unwrap_or(0))
                    .unwrap_or(u32::MAX),
            }
        })
        .collect();
    match pick_builder(&candidates, chosen, Uuid::nil(), false) {
        Ok(id) => Ok(Ok(ServerId::from_uuid(id))),
        Err(e) => {
            if chosen.is_none()
                && kubeify_db::builds::builds_on_app_servers(&state.pool, environment).await?
                && let Some(c) = candidates
                    .iter()
                    .filter(|c| c.ready)
                    .min_by_key(|c| (c.running_builds, c.id))
            {
                return Ok(Ok(ServerId::from_uuid(c.id)));
            }
            Ok(Err(e.to_string()))
        }
    }
}

/// Detects how a Git or GitHub source would build, before the resource
/// exists (`resource:create` on the environment): the Dockerfile at the
/// configured path, or what Railpack makes of the root directory. Runs on
/// a builder server; nothing is saved (SSH host keys seen for the first
/// time are recorded, as on any fetch). Problems such as "nothing to
/// build" or "no access" are reported in the body.
#[utoipa::path(
    post, path = "/api/v1/environments/{environment_id}/source/detect", tag = "builds", operation_id = "detectSource",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = DetectSourceRequest,
    responses(
        (status = 200, description = "The result (also when nothing would build).", body = DetectSourceResponse),
        (status = 403, description = "Missing resource:create.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid or non-Git source.", body = Problem, content_type = "application/problem+json"),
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
            message: "detection takes a git or dockerfile source (a Git or GitHub repository)"
                .into(),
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
        return Err(CoreError::Conflict("the source has no repository to fetch".into()).into());
    };
    let (url, git_ref) = (b.url.to_owned(), b.git_ref.to_owned());
    let mut out = DetectSourceResponse::new(requested);
    if let Ok(parsed) = GitUrl::parse(&url) {
        git::check_host_literal(&state, "source/url", &parsed.host, parsed.port).await?;
    }
    // Credentials: a GitHub installation token, or (with `resource_id`)
    // the stored credentials of a resource whose repository this is.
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
                message: "the resource must be in this environment and use the same repository URL"
                    .into(),
            }])
            .into());
        }
        git::secrets(&state, env.org_id, r.id).await?
    } else {
        git::Secrets::default()
    };
    let Some(hub) = state.agents.as_ref() else {
        return Ok(respond(out.problem(
            "build_server_unavailable",
            "Agents are disabled on this control plane, so there is no build server to detect with.",
            "Enable agents and add a build server.",
        )));
    };
    let server = match detect_server(&state, env.org_id, env.id, req.build_server_id).await? {
        Ok(s) => s,
        Err(why) => {
            return Ok(respond(out.problem(
                "build_server_unavailable",
                format!("No build server can run detection: {why}."),
                "Add a server with the label role=builder (Servers), or bring the chosen one online.",
            )));
        }
    };
    out.server_id = Some(server.as_uuid());
    let src = git::source_spec_with(&state, env.org_id, &secrets, &url, &git_ref, None).await?;
    let request_id = Uuid::now_v7().simple().to_string();
    let cmd = AgentCommand::SourceDetect(Box::new(pb::SourceDetect {
        source: Some(src),
        context: b.context.to_owned(),
        dockerfile: b.dockerfile.to_owned(),
        builder: requested.as_str().to_owned(),
        build_command: b.build_command.unwrap_or_default().to_owned(),
        start_command: b.start_command.unwrap_or_default().to_owned(),
        railpack: Some(dbuild::railpack_tools()),
        request_id: request_id[..24].to_owned(),
    }));
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(30),
        timeout: Some((state.config.deploy.git_timeout + RAILPACK_TIME).min(MAX_COMMAND_TIMEOUT)),
        idempotency_key: None,
        requested_by: format!("environment:{}", env.id),
    };
    let outcome = match hub.run(server, &cmd, &opts).await {
        Ok(o) => o,
        Err(e) => {
            return Ok(respond(out.problem(
                "build_server_unavailable",
                format!("The build server did not take the detection: {e}"),
                "Try again, or choose another build server.",
            )));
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
            let (m, h) = agent_problem(&code, &message, &url, &git_ref, b.context);
            return Ok(respond(out.problem(&code, m, h)));
        }
    };
    match git::after_fetch(
        &state,
        env.org_id,
        None,
        &url,
        &detected.host_keys,
        detected.host_keys_scanned,
    )
    .await?
    {
        Ok(()) => {}
        Err(p) => {
            let hint = "If the host's key really changed, forget the recorded keys (Git host keys) and try again.";
            return Ok(respond(out.problem(p.code, p.message, hint)));
        }
    }
    out.commit = Some(detected.commit.clone());
    let dockerfile = display_path(b.dockerfile);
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
        requested,
        &dockerfile,
        detected.dockerfile_found,
        outcome_rp.as_ref(),
    );
    if detected.dockerfile_found {
        out.dockerfile_path = Some(dockerfile);
    }
    if let Some(o) = &outcome_rp {
        let d = &o.detected;
        out.railpack = Some(RailpackDetectionView {
            providers: d.providers.clone(),
            framework: d.framework.clone(),
            language_version: d.language_version.clone(),
            package_manager: d.package_manager.clone(),
            build_command: d.build_command.clone(),
            start_command: d.start_command.clone(),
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
            b.target,
        ),
        Some(Resolved::Railpack) => Some(rp::DEFAULT_PORT),
        None => None,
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
                "Railpack failed (exit {}): {tail}",
                detected.railpack_exit_code
            );
        }
    }
    Ok(respond(out))
}

fn respond(out: DetectSourceResponse) -> Response {
    let mut resp = Json(out).into_response();
    // A dry run: nothing is saved.
    resp.extensions_mut().insert(AuditExempt);
    resp
}
