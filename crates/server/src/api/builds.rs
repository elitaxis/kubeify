//! Builds (Phase 3): Git credentials (deploy keys, HTTPS tokens), pinned
//! SSH host keys, compose validation, build settings of environments, the
//! build cache, and registries (the managed one, per-org external ones).
//!
//! Build settings of a resource (`spec.build`) and its source
//! (`spec.source`) are edited with the resource itself
//! (`PATCH /resources/{id}`).

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, Permission, Target};
use kubeify_core::deploy::build::{GitTransport, GitUrl, HostKey};
use kubeify_core::deploy::compose::{self, ParseContext};
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::validate::ImageRef;
use kubeify_core::{EnvironmentId, Error as CoreError, FieldError, OrgId, ResourceId, ServerId};
use kubeify_db::builds as db;
use kubeify_db::queue::EnqueueOptions;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::{check_confirm, environment_target, load_environment, load_org};
use super::resources::load_authorized;
use crate::actor::Caller;
use crate::agents::commands::{AgentCommand, DispatchOptions};
use crate::audit::{AuditEntry, AuditExempt, AuditTarget, Mutation};
use crate::deploy::ops::resource_audit;
use crate::deploy::{build as dbuild, git, registry};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

fn internal(e: impl std::fmt::Display) -> ApiError {
    CoreError::internal(std::io::Error::other(e.to_string())).into()
}

fn spec_of(r: &kubeify_db::deploy::Resource) -> Result<ResourceSpec, ApiError> {
    serde_json::from_value(r.spec.clone()).map_err(internal)
}

// ------------------------------------------------------------------ views

/// The repository a resource builds from.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RepositoryView {
    /// Git URL.
    pub url: String,
    /// Branch, tag or commit.
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// `ssh` (deploy key) or `https` (token).
    pub transport: GitTransport,
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
}

/// A resource's Git credentials (the secret part is never returned).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GitCredentialsView {
    /// `deploy_key` or `https_token`.
    pub kind: String,
    /// The deploy key's public key: add it to the Git host (read access).
    pub public_key: Option<String>,
    /// `SHA256:...` of the deploy key.
    pub fingerprint: Option<String>,
    /// HTTPS user name.
    pub https_user: Option<String>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A recorded SSH host key.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HostKeyView {
    /// Host.
    pub host: String,
    /// Port.
    pub port: i32,
    /// Key type.
    pub key_type: String,
    /// `SHA256:...`.
    pub fingerprint: String,
    /// Recorded (first use).
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen_at: OffsetDateTime,
    /// Last successful fetch with it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_verified_at: Option<OffsetDateTime>,
}

impl From<db::HostKeyRow> for HostKeyView {
    fn from(r: db::HostKeyRow) -> Self {
        Self {
            host: r.host,
            port: r.port,
            key_type: r.key_type,
            fingerprint: r.fingerprint,
            first_seen_at: r.first_seen_at,
            last_verified_at: r.last_verified_at,
        }
    }
}

/// Git status of a resource.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GitStatusView {
    /// The repository (none for images and inline compose files).
    pub repository: Option<RepositoryView>,
    /// Credentials.
    pub credentials: Option<GitCredentialsView>,
    /// `not_applicable` (HTTPS or no repository), `not_recorded` (recorded
    /// on the first build or check), `recorded`.
    pub host_key_state: String,
    /// Recorded host keys of the repository's host.
    pub host_keys: Vec<HostKeyView>,
    /// What to do next, in plain language (e.g. "Add the deploy key to the
    /// repository").
    pub hint: Option<String>,
}

async fn git_status(
    state: &AppState,
    r: &kubeify_db::deploy::Resource,
) -> Result<GitStatusView, ApiError> {
    let spec = spec_of(r)?;
    let repo = dbuild::repository_of(&spec);
    let creds = db::git_credentials(&state.pool, r.id).await?;
    let parsed = repo.as_ref().and_then(|(u, _)| GitUrl::parse(u).ok());
    let (host_key_state, host_keys) = match &parsed {
        Some(p) if p.transport == GitTransport::Ssh => {
            let keys = db::host_keys(&state.pool, r.org_id, &p.host, i32::from(p.port)).await?;
            (
                if keys.is_empty() {
                    "not_recorded"
                } else {
                    "recorded"
                }
                .to_owned(),
                keys.into_iter().map(HostKeyView::from).collect(),
            )
        }
        _ => ("not_applicable".to_owned(), Vec::new()),
    };
    let hint = match (&parsed, &creds) {
        (Some(p), None) if p.transport == GitTransport::Ssh => Some(
            "Generate a deploy key and add its public key to the repository (read access) — or use a public HTTPS URL.".to_owned(),
        ),
        (Some(p), Some(c)) if p.transport == GitTransport::Ssh && c.kind != "deploy_key" => {
            Some("This SSH URL needs a deploy key; the stored HTTPS token is not used.".to_owned())
        }
        (Some(p), Some(c)) if p.transport == GitTransport::Https && c.kind == "deploy_key" => {
            Some("This HTTPS URL needs a token (or none for public repositories); the deploy key is not used.".to_owned())
        }
        _ => None,
    };
    Ok(GitStatusView {
        repository: match (&repo, &parsed) {
            (Some((url, git_ref)), Some(p)) => Some(RepositoryView {
                url: url.clone(),
                git_ref: git_ref.clone(),
                transport: p.transport,
                host: p.host.clone(),
                port: p.port,
            }),
            _ => None,
        },
        credentials: creds.map(|c| GitCredentialsView {
            kind: c.kind,
            public_key: c.public_key,
            fingerprint: c.fingerprint,
            https_user: c.https_user,
            created_at: c.created_at,
        }),
        host_key_state,
        host_keys,
        hint,
    })
}

/// Git status of a resource (`resource:read`): repository, credentials
/// (public parts only), recorded host keys.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/git", tag = "builds", operation_id = "getResourceGit",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Git status.", body = GitStatusView),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_resource_git(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<GitStatusView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    Ok(Json(git_status(&state, &r).await?))
}

/// A generated deploy key.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DeployKeyView {
    /// Public key (OpenSSH): add it to the repository's deploy keys with
    /// read access. The private key never leaves Kubeify unencrypted.
    pub public_key: String,
    /// `SHA256:...`.
    pub fingerprint: String,
    /// An earlier key (or token) was replaced: remove the old public key
    /// from the Git host.
    pub replaced: bool,
}

/// Generates (or rotates) the resource's ed25519 deploy key
/// (`resource:update`). The private key is encrypted with the org key; the
/// public key is returned to add to the Git host.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/git/deploy-key", tag = "builds", operation_id = "generateDeployKey",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 201, description = "Generated.", body = DeployKeyView),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn generate_deploy_key(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<DeployKeyView>), ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let old = db::git_credentials(&state.pool, r.id).await?;
    let key = git::generate_deploy_key(&format!("kubeify-{}", r.slug))?;
    let ct = state
        .keyring
        .encrypt(
            &git::credentials_context(r.org_id, r.id),
            key.private.as_bytes(),
        )
        .await
        .map_err(|e| ApiError::from(CoreError::from(e)))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::put_git_credentials(
        m.conn(),
        &db::GitCredentials {
            resource_id: r.id,
            org_id: r.org_id,
            kind: "deploy_key".into(),
            public_key: Some(key.public.clone()),
            fingerprint: Some(key.fingerprint.clone()),
            https_user: None,
            ciphertext: ct,
            created_by: caller.user_id(),
            created_at: OffsetDateTime::now_utc(),
        },
    )
    .await?;
    m.commit(
        AuditEntry::new(
            if old.is_some() {
                "resource.git.deploy_key.rotate"
            } else {
                "resource.git.deploy_key.generate"
            },
            resource_audit(&r),
        )
        .metadata(serde_json::json!({
            "fingerprint": key.fingerprint,
            "previous_fingerprint": old.as_ref().and_then(|o| o.fingerprint.clone()),
        })),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(DeployKeyView {
            public_key: key.public,
            fingerprint: key.fingerprint,
            replaced: old.is_some(),
        }),
    ))
}

/// An HTTPS token for a repository.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpsTokenRequest {
    /// The token (stored encrypted, never returned).
    pub token: String,
    /// User name sent with it (default `x-access-token`, which most hosts
    /// accept with a token).
    #[serde(default)]
    pub username: Option<String>,
}

/// Stores an HTTPS token for the resource's repository
/// (`resource:update`; replaces a deploy key).
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/git/token", tag = "builds", operation_id = "setGitToken",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = HttpsTokenRequest,
    responses(
        (status = 200, description = "Stored.", body = GitStatusView),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_git_token(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<HttpsTokenRequest>,
) -> Result<Json<GitStatusView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let token = req.token.trim().to_owned();
    if token.is_empty() || token.len() > 4096 || token.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "token",
            "required",
            "1–4096 characters, no control characters",
        ));
    }
    let user = req
        .username
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty());
    if let Some(u) = &user
        && (u.len() > 128
            || u.chars()
                .any(|c| c.is_control() || c == ':' || c.is_whitespace()))
    {
        return Err(ApiError::invalid_field(
            "username",
            "invalid",
            "up to 128 characters, no spaces or ':'",
        ));
    }
    let ct = state
        .keyring
        .encrypt(&git::credentials_context(r.org_id, r.id), token.as_bytes())
        .await
        .map_err(|e| ApiError::from(CoreError::from(e)))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::put_git_credentials(
        m.conn(),
        &db::GitCredentials {
            resource_id: r.id,
            org_id: r.org_id,
            kind: "https_token".into(),
            public_key: None,
            fingerprint: None,
            https_user: user.clone(),
            ciphertext: ct,
            created_by: caller.user_id(),
            created_at: OffsetDateTime::now_utc(),
        },
    )
    .await?;
    m.commit(
        AuditEntry::new("resource.git.token.set", resource_audit(&r))
            .metadata(serde_json::json!({"username": user})),
    )
    .await?;
    Ok(Json(git_status(&state, &r).await?))
}

/// Removes the resource's Git credentials (`resource:update`).
#[utoipa::path(
    delete, path = "/api/v1/resources/{resource_id}/git/credentials", tag = "builds", operation_id = "deleteGitCredentials",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Removed.", body = GitStatusView),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_git_credentials(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<GitStatusView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::delete_git_credentials(m.conn(), r.id).await?;
    m.commit(AuditEntry::new(
        "resource.git.credentials.delete",
        resource_audit(&r),
    ))
    .await?;
    Ok(Json(git_status(&state, &r).await?))
}

/// Result of a connection check.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct GitCheckView {
    /// The build server reached the repository.
    pub ok: bool,
    /// Failure code: `no_build_server`, `build_server_unavailable`,
    /// `build_on_app_server_not_allowed`, `git_auth_failed`,
    /// `git_host_key_changed`, `git_ref_not_found`, `git_unreachable`,
    /// `git_repository_not_found`, `git_fetch_failed`, ...
    pub code: Option<String>,
    /// What happened, in plain language.
    pub message: Option<String>,
    /// The commit the ref points to now.
    pub commit: Option<String>,
    /// Host keys the host presented (`SHA256:...`), when scanned.
    pub host_key_fingerprints: Vec<String>,
    /// The host keys were recorded by this check (first use).
    pub host_keys_recorded: bool,
    /// The build server that checked.
    pub server_id: Option<Uuid>,
}

/// Checks that a build server can reach the repository with the stored
/// credentials and resolves the ref (`resource:update`). On first use the
/// host's SSH keys are recorded. Failures are reported in the body
/// (`ok: false`, `code`, `message`).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/git/check", tag = "builds", operation_id = "checkResourceGit",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "The result.", body = GitCheckView),
        (status = 409, description = "The resource has no Git repository or no server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_resource_git(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<GitCheckView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let spec = spec_of(&r)?;
    let (url, git_ref) = dbuild::repository_of(&spec).ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "the resource has no Git repository".into(),
        ))
    })?;
    let app = r.server_id.ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "the resource is not placed on a server".into(),
        ))
    })?;
    let parsed = GitUrl::parse(&url).ok();
    let before = match &parsed {
        Some(p) => db::host_keys(&state.pool, r.org_id, &p.host, i32::from(p.port))
            .await?
            .len(),
        None => 0,
    };
    let mut view = GitCheckView {
        ok: false,
        code: None,
        message: None,
        commit: None,
        host_key_fingerprints: Vec::new(),
        host_keys_recorded: false,
        server_id: None,
    };
    match dbuild::choose_builder(&state, &r, &spec, Some(app)).await {
        Err((c, m)) => {
            view.code = Some(c);
            view.message = Some(m);
        }
        Ok(server) => {
            view.server_id = Some(server.as_uuid());
            match dbuild::resolve(&state, &r, server, &url, &git_ref, Vec::new(), None).await {
                Err((c, m)) => {
                    view.code = Some(c);
                    view.message = Some(m);
                }
                Ok(res) => {
                    view.ok = true;
                    view.host_keys_recorded = res.host_keys_scanned && before == 0;
                    view.host_key_fingerprints = res
                        .host_keys
                        .iter()
                        .filter_map(|l| HostKey::parse_line(l))
                        .map(|k| k.fingerprint())
                        .collect();
                    view.commit = Some(res.commit);
                }
            }
        }
    }
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new("resource.git.check", resource_audit(&r)).metadata(serde_json::json!({
            "ok": view.ok, "code": view.code, "commit": view.commit,
            "host_keys_recorded": view.host_keys_recorded, "server_id": view.server_id,
        })),
    )
    .await?;
    Ok(Json(view))
}

/// Clears the resource's build cache on its build servers
/// (`resource:update`).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/build-cache/clear", tag = "builds", operation_id = "clearBuildCache",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 202, description = "Clearing on every build server that built it."),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn clear_build_cache(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let servers: Vec<Uuid> = sqlx::query_scalar!(
        r#"SELECT DISTINCT build_server_id AS "s!" FROM deployments
           WHERE resource_id = $1 AND build_server_id IS NOT NULL"#,
        r.id.as_uuid(),
    )
    .fetch_all(&state.pool)
    .await
    .map_err(kubeify_db::DbError::from)?;
    if let Some(hub) = state.agents.as_ref() {
        for s in &servers {
            let cmd = AgentCommand::BuildCacheClear(Box::new(pb::BuildCacheClear {
                resource_id: r.id.as_uuid().simple().to_string(),
                cache_key: String::new(),
                helper_image: state.config.deploy.buildkit_image.clone(),
            }));
            let opts = DispatchOptions {
                deliver_within: Duration::from_secs(3600),
                timeout: Some(Duration::from_secs(600)),
                idempotency_key: None,
                requested_by: format!("resource:{}", r.id),
            };
            if let Err(e) = hub.dispatch(ServerId::from_uuid(*s), &cmd, &opts).await {
                tracing::warn!(server = %s, error = %e, "cannot queue a build cache clear");
            }
        }
    }
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new("resource.build_cache.clear", resource_audit(&r))
            .metadata(serde_json::json!({"servers": servers})),
    )
    .await?;
    Ok(StatusCode::ACCEPTED)
}

// ------------------------------------------------------------ host keys

/// Recorded Git host keys of an org.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HostKeyList {
    /// Keys.
    pub items: Vec<HostKeyView>,
}

/// Lists the org's recorded Git host keys (`provider:manage`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/git-host-keys", tag = "builds", operation_id = "listGitHostKeys",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Keys.", body = HostKeyList),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_git_host_keys(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<HostKeyList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::ProviderManage, &Target::Org { org_id: org.id })?;
    Ok(Json(HostKeyList {
        items: db::list_host_keys(&state.pool, org.id)
            .await?
            .into_iter()
            .map(HostKeyView::from)
            .collect(),
    }))
}

/// Which host's keys to forget.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ForgetHostKeysRequest {
    /// Host.
    pub host: String,
    /// Port (default 22).
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// Type the host name to confirm.
    pub confirm: String,
}

const fn default_ssh_port() -> u16 {
    22
}

/// Forgets a Git host's recorded SSH keys (`provider:manage`; type the
/// host). The next build or check records whatever the host presents —
/// only do this when the host's key change is expected.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/git-host-keys/forget", tag = "builds", operation_id = "forgetGitHostKeys",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = ForgetHostKeysRequest,
    responses(
        (status = 200, description = "Forgotten; remaining keys.", body = HostKeyList),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn forget_git_host_keys(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ForgetHostKeysRequest>,
) -> Result<Json<HostKeyList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::ProviderManage, &Target::Org { org_id: org.id })?;
    let host = req.host.trim().to_ascii_lowercase();
    check_confirm(&req.confirm.trim().to_ascii_lowercase(), &host)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let n = db::delete_host_keys(m.conn(), org.id, &host, i32::from(req.port)).await?;
    m.commit(
        AuditEntry::new(
            "git.host_keys.forget",
            AuditTarget::org(org.id, "git_host", format!("{host}:{}", req.port), &host),
        )
        .metadata(serde_json::json!({"host": host, "port": req.port, "keys": n})),
    )
    .await?;
    Ok(Json(HostKeyList {
        items: db::list_host_keys(&state.pool, org.id)
            .await?
            .into_iter()
            .map(HostKeyView::from)
            .collect(),
    }))
}

// ------------------------------------------------------- compose dry run

/// A compose file to check.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ComposeValidateRequest {
    /// The compose file (YAML, at most 256 KiB).
    pub compose: String,
    /// Its path in the repository (build contexts are relative to its
    /// directory). Omit for inline files.
    #[serde(default)]
    pub path: Option<String>,
    /// Whether it comes from a repository (services may `build`).
    #[serde(default)]
    pub repository: bool,
}

/// One service as Kubeify will run it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ComposeServiceView {
    /// Name (its host name inside the stack).
    pub name: String,
    /// Image to pull (services that are not built).
    pub image: Option<String>,
    /// Built from the repository.
    pub build: Option<compose::ComposeBuild>,
    /// Replicas.
    pub replicas: u32,
    /// Ports: `container[/proto]` or `host:container[/proto]` (published).
    pub ports: Vec<String>,
    /// Named volumes mounted.
    pub volumes: Vec<String>,
    /// Has a health check.
    pub health_check: bool,
    /// Started after these.
    pub depends_on: Vec<String>,
    /// Environment variable names (values are not echoed).
    pub environment: Vec<String>,
}

/// Dry-run result.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ComposeValidation {
    /// No errors.
    pub valid: bool,
    /// Services in start order (when valid).
    pub services: Vec<ComposeServiceView>,
    /// Named volumes.
    pub volumes: Vec<String>,
    /// Every problem (field paths under `compose/...`).
    pub errors: Vec<FieldErrorView>,
    /// Variables referenced but not defined (interpolated as empty).
    pub unknown_variables: Vec<String>,
}

/// A validation error.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FieldErrorView {
    /// Field path.
    pub field: String,
    /// Stable code.
    pub code: String,
    /// Message.
    pub message: String,
}

impl From<FieldError> for FieldErrorView {
    fn from(e: FieldError) -> Self {
        Self {
            field: e.field,
            code: e.code,
            message: e.message,
        }
    }
}

/// Parses and checks a compose file without saving anything
/// (`resource:create` on the environment): the strict key allowlist, the
/// runtime policy and every field. Variables of the environment are not
/// interpolated here (references are listed in `unknown_variables`).
#[utoipa::path(
    post, path = "/api/v1/environments/{environment_id}/compose/validate", tag = "builds", operation_id = "validateCompose",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = ComposeValidateRequest,
    responses(
        (status = 200, description = "The result (also when invalid).", body = ComposeValidation),
        (status = 403, description = "Missing resource:create.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn validate_compose(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ComposeValidateRequest>,
) -> Result<Response, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::ResourceCreate, &environment_target(&env))?;
    let policy =
        crate::deploy::policy::effective(&state.pool, env.org_id, env.project_id, env.id, None)
            .await?;
    let path = req.path.unwrap_or_default();
    let base = path
        .rsplit_once('/')
        .map(|(d, _)| d.to_owned())
        .unwrap_or_default();
    let out = match compose::parse(
        &req.compose,
        &ParseContext {
            base_dir: base,
            has_repository: req.repository,
            variables: Default::default(),
            policy,
        },
    ) {
        Ok(stack) => ComposeValidation {
            valid: true,
            services: stack
                .services
                .iter()
                .map(|s| ComposeServiceView {
                    name: s.name.clone(),
                    image: s.image.clone(),
                    build: s.build.clone(),
                    replicas: s.spec.replicas,
                    ports: s
                        .spec
                        .ports
                        .iter()
                        .map(|p| match &p.publish {
                            Some(pb) => format!(
                                "{}:{}/{}",
                                pb.host_port
                                    .map_or_else(|| "auto".to_owned(), |h| h.to_string()),
                                p.container_port,
                                p.protocol
                            ),
                            None => format!("{}/{}", p.container_port, p.protocol),
                        })
                        .collect(),
                    volumes: s
                        .spec
                        .volumes
                        .iter()
                        .map(|v| format!("{}:{}", v.name, v.path))
                        .collect(),
                    health_check: s.spec.health_check.is_some(),
                    depends_on: s.depends_on.clone(),
                    environment: s.environment.iter().map(|e| e.name.clone()).collect(),
                })
                .collect(),
            volumes: stack.volumes.clone(),
            errors: Vec::new(),
            unknown_variables: stack.unknown_variables.clone(),
        },
        Err(errors) => ComposeValidation {
            valid: false,
            services: Vec::new(),
            volumes: Vec::new(),
            errors: errors.into_iter().map(FieldErrorView::from).collect(),
            unknown_variables: Vec::new(),
        },
    };
    let mut resp = Json(out).into_response();
    // A dry run changes nothing.
    resp.extensions_mut().insert(AuditExempt);
    Ok(resp)
}

// ------------------------------------------------ environment build setting

/// Build settings of an environment.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentBuildSettings {
    /// Builds of this environment's resources may run on their own (app)
    /// servers when no dedicated build server is online. On by default;
    /// `false` requires a build server (shown as "Require a build server";
    /// decision n54).
    pub builds_on_app_servers: bool,
}

/// Build settings of an environment (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/build-settings", tag = "builds", operation_id = "getEnvironmentBuildSettings",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "Settings.", body = EnvironmentBuildSettings),
        (status = 403, description = "Missing project:read on the environment.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_environment_build_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<EnvironmentBuildSettings>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    // Visibility alone also admits members granted only a resource inside
    // the environment; the environment's settings need `project:read` on
    // it, like its other reads.
    caller.authorize(Permission::ProjectRead, &environment_target(&env))?;
    Ok(Json(EnvironmentBuildSettings {
        builds_on_app_servers: db::builds_on_app_servers(&state.pool, env.id).await?,
    }))
}

/// Changes an environment's build settings (`settings:manage`: keeping
/// builds off production servers is a deploy control).
#[utoipa::path(
    put, path = "/api/v1/environments/{environment_id}/build-settings", tag = "builds", operation_id = "setEnvironmentBuildSettings",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = EnvironmentBuildSettings,
    responses(
        (status = 200, description = "Updated.", body = EnvironmentBuildSettings),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_environment_build_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<EnvironmentBuildSettings>,
) -> Result<Json<EnvironmentBuildSettings>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::SettingsManage, &environment_target(&env))?;
    let before = db::builds_on_app_servers(&state.pool, env.id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_builds_on_app_servers(m.conn(), env.id, req.builds_on_app_servers).await?;
    m.commit(
        AuditEntry::new(
            "environment.build_settings.update",
            AuditTarget::org(env.org_id, "environment", env.id, &env.slug)
                .in_project(env.project_id)
                .in_environment(env.id),
        )
        .diff(
            Some(&serde_json::json!({"builds_on_app_servers": before})),
            Some(&serde_json::json!({"builds_on_app_servers": req.builds_on_app_servers})),
        ),
    )
    .await?;
    Ok(Json(req))
}

// ------------------------------------------------------------- registries

/// An org's registry for built images.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrgRegistryView {
    /// `managed` (Kubeify's registry on the mesh) or `external`.
    pub mode: String,
    /// External registry `host[:port][/namespace]`.
    pub external_url: Option<String>,
    /// External user.
    pub external_username: Option<String>,
    /// Whether an external password is stored (never returned).
    pub has_password: bool,
}

/// Choose the org's registry.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OrgRegistryRequest {
    /// `managed` or `external`.
    pub mode: String,
    /// External registry `host[:port][/namespace]`.
    #[serde(default)]
    pub external_url: Option<String>,
    /// External user.
    #[serde(default)]
    pub external_username: Option<String>,
    /// External password or token (omit to keep the stored one).
    #[serde(default)]
    pub external_password: Option<String>,
}

fn org_registry_view(r: Option<db::OrgRegistry>) -> OrgRegistryView {
    match r {
        Some(r) => OrgRegistryView {
            mode: r.mode,
            external_url: r.external_url,
            external_username: r.external_username,
            has_password: r.credentials_ciphertext.is_some(),
        },
        None => OrgRegistryView {
            mode: "managed".into(),
            external_url: None,
            external_username: None,
            has_password: false,
        },
    }
}

/// The org's registry for built images (`provider:manage`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/registry", tag = "builds", operation_id = "getOrgRegistry",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Settings.", body = OrgRegistryView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_org_registry(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<OrgRegistryView>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::ProviderManage, &Target::Org { org_id: org.id })?;
    Ok(Json(org_registry_view(
        db::org_registry(&state.pool, org.id).await?,
    )))
}

/// Sets the org's registry (`provider:manage`). External credentials are
/// encrypted with the org key.
#[utoipa::path(
    put, path = "/api/v1/orgs/{org_id}/registry", tag = "builds", operation_id = "setOrgRegistry",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = OrgRegistryRequest,
    responses(
        (status = 200, description = "Updated.", body = OrgRegistryView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_org_registry(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<OrgRegistryRequest>,
) -> Result<Json<OrgRegistryView>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::ProviderManage, &Target::Org { org_id: org.id })?;
    let existing = db::org_registry(&state.pool, org.id).await?;
    let mut fields = super::common::Fields::default();
    let row = match req.mode.as_str() {
        "managed" => db::OrgRegistry {
            org_id: org.id,
            mode: "managed".into(),
            external_url: None,
            external_username: None,
            credentials_ciphertext: None,
            updated_by: caller.user_id(),
            updated_at: OffsetDateTime::now_utc(),
        },
        "external" => {
            let url = req
                .external_url
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_owned();
            // host[:port][/namespace]: checked as an image name prefix.
            let ok = !url.is_empty()
                && !url.contains("://")
                && url.contains(['.', ':'])
                && ImageRef::parse(&format!("{url}/probe"))
                    .is_ok_and(|r| url.starts_with(r.registry()));
            if !ok {
                fields.push(
                    "external_url",
                    "registry_invalid",
                    "a registry host[:port][/namespace], e.g. ghcr.io/acme",
                );
            }
            let user = req
                .external_username
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .to_owned();
            if user.is_empty() || user.len() > 256 {
                fields.push("external_username", "required", "1–256 characters");
            }
            let ct = match (&req.external_password, &existing) {
                (Some(p), _) if !p.is_empty() && p.len() <= 4096 => Some(
                    state
                        .keyring
                        .encrypt(&registry::external_context(org.id), p.as_bytes())
                        .await
                        .map_err(|e| ApiError::from(CoreError::from(e)))?,
                ),
                (None, Some(e)) if e.credentials_ciphertext.is_some() => {
                    e.credentials_ciphertext.clone()
                }
                _ => {
                    fields.push("external_password", "required", "1–4096 characters");
                    None
                }
            };
            db::OrgRegistry {
                org_id: org.id,
                mode: "external".into(),
                external_url: Some(url),
                external_username: Some(user),
                credentials_ciphertext: ct,
                updated_by: caller.user_id(),
                updated_at: OffsetDateTime::now_utc(),
            }
        }
        _ => {
            fields.push("mode", "invalid", "managed or external");
            return Err(fields
                .finish()
                .err()
                .unwrap_or_else(|| internal("validation")));
        }
    };
    fields.finish()?;
    if let Some(url) = &row.external_url {
        let address = url.split('/').next().unwrap_or_default();
        let (host, port) = kubeify_core::validate::net::split_registry_host(address);
        crate::deploy::git::check_host_literal(&state, "external_url", &host, port).await?;
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::put_org_registry(m.conn(), &row).await?;
    m.commit(
        AuditEntry::new("org.registry.update", AuditTarget::org(org.id, "org", org.id, &org.slug)).diff(
            Some(&serde_json::json!({"mode": existing.as_ref().map(|e| e.mode.clone()), "external_url": existing.as_ref().and_then(|e| e.external_url.clone())})),
            Some(&serde_json::json!({"mode": row.mode, "external_url": row.external_url})),
        ),
    )
    .await?;
    Ok(Json(org_registry_view(Some(row))))
}

/// The managed registry.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ManagedRegistryView {
    /// Builds push to it unless an org uses an external registry.
    pub enabled: bool,
    /// Chosen server (`null`: the control-plane host).
    pub server_id: Option<Uuid>,
    /// Port on the server's mesh address.
    pub port: i32,
    /// Where it serves now (mesh address only).
    pub address: Option<String>,
    /// Server it runs on now.
    pub running_on: Option<Uuid>,
    /// Certificate expiry (internal CA; renewed 30 days ahead).
    #[serde(with = "time::serde::rfc3339::option")]
    pub tls_not_after: Option<OffsetDateTime>,
    /// Last successful start/check.
    #[serde(with = "time::serde::rfc3339::option")]
    pub ensured_at: Option<OffsetDateTime>,
    /// Last error.
    pub last_error: Option<String>,
    /// Garbage collection running since.
    #[serde(with = "time::serde::rfc3339::option")]
    pub gc_started_at: Option<OffsetDateTime>,
    /// Last garbage collection.
    #[serde(with = "time::serde::rfc3339::option")]
    pub gc_finished_at: Option<OffsetDateTime>,
    /// Its result (`deleted_tags`, `selected`, `output` or `error`).
    pub gc_result: Option<serde_json::Value>,
}

fn managed_view(r: db::ManagedRegistry) -> ManagedRegistryView {
    ManagedRegistryView {
        enabled: r.enabled,
        server_id: r.server_id.map(|s| s.as_uuid()),
        port: r.port,
        address: r.address,
        running_on: r.running_on.map(|s| s.as_uuid()),
        tls_not_after: r.tls_not_after,
        ensured_at: r.ensured_at,
        last_error: r.last_error,
        gc_started_at: r.gc_started_at,
        gc_finished_at: r.gc_finished_at,
        gc_result: r.gc_result,
    }
}

/// The managed registry (`instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/instance/registry", tag = "builds", operation_id = "getManagedRegistry",
    responses(
        (status = 200, description = "The managed registry.", body = ManagedRegistryView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_managed_registry(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<ManagedRegistryView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    Ok(Json(managed_view(db::managed_registry(&state.pool).await?)))
}

/// Managed registry placement.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedRegistryRequest {
    /// Enable it.
    pub enabled: bool,
    /// Server to run it on (`null`: the control-plane host). Moving it does
    /// not move stored images; redeploys rebuild.
    #[serde(default)]
    pub server_id: Option<Uuid>,
    /// Port on the mesh address (default 8447).
    #[serde(default)]
    pub port: Option<u16>,
}

/// Changes where the managed registry runs (`instance:servers`). It
/// starts (or moves) with the next build or `POST /instance/registry/ensure`.
#[utoipa::path(
    put, path = "/api/v1/instance/registry", tag = "builds", operation_id = "setManagedRegistry",
    request_body = ManagedRegistryRequest,
    responses(
        (status = 200, description = "Updated.", body = ManagedRegistryView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_managed_registry(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<ManagedRegistryRequest>,
) -> Result<Json<ManagedRegistryView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let port = req
        .port
        .unwrap_or(kubeify_core::deploy::ports::REGISTRY_PORT);
    if port < 1024
        || (kubeify_core::deploy::ports::RESERVED_HOST_PORTS.contains(&port)
            && port != kubeify_core::deploy::ports::REGISTRY_PORT)
    {
        return Err(ApiError::invalid_field(
            "port",
            "port_invalid",
            "1024–65535, not a port Kubeify reserves",
        ));
    }
    let server = req.server_id.map(ServerId::from_uuid);
    if let Some(s) = server
        && kubeify_db::servers::get_server(&state.pool, s)
            .await?
            .is_none_or(|x| x.removed_at.is_some())
    {
        return Err(ApiError::invalid_field(
            "server_id",
            "server_unknown",
            "no such server",
        ));
    }
    if i32::from(port)
        == kubeify_db::backups::get_settings(&state.pool)
            .await?
            .mesh_store_port
    {
        return Err(ApiError::invalid_field(
            "port",
            "port_in_use",
            "the mesh backup store uses this port on the mesh address",
        ));
    }
    let before = db::managed_registry(&state.pool).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_managed_registry(
        m.conn(),
        req.enabled,
        server,
        i32::from(port),
        caller.user_id(),
    )
    .await?;
    m.commit(
        AuditEntry::new("instance.registry.update", AuditTarget::instance("registry", None, "managed registry")).diff(
            Some(&serde_json::json!({"enabled": before.enabled, "server_id": before.server_id, "port": before.port})),
            Some(&serde_json::json!({"enabled": req.enabled, "server_id": server, "port": port})),
        ),
    )
    .await?;
    Ok(Json(managed_view(db::managed_registry(&state.pool).await?)))
}

/// Starts (or checks) the managed registry now (`instance:servers`).
#[utoipa::path(
    post, path = "/api/v1/instance/registry/ensure", tag = "builds", operation_id = "ensureManagedRegistry",
    responses(
        (status = 200, description = "Running.", body = ManagedRegistryView),
        (status = 409, description = "It cannot run (no server, no mesh address, agent unreachable).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn ensure_managed_registry(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<ManagedRegistryView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let address = registry::ensure(&state).await?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new(
            "instance.registry.ensure",
            AuditTarget::instance("registry", None, "managed registry"),
        )
        .metadata(serde_json::json!({"address": address})),
    )
    .await?;
    Ok(Json(managed_view(db::managed_registry(&state.pool).await?)))
}

/// A queued job.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct QueuedJob {
    /// Job ID (progress at `/jobs/{id}` in development, and in the registry
    /// view's `gc_*` fields).
    pub job_id: Uuid,
}

/// Runs registry garbage collection now (`instance:servers`): deletes
/// images no current, in-flight or kept release uses.
#[utoipa::path(
    post, path = "/api/v1/instance/registry/gc", tag = "builds", operation_id = "runRegistryGc",
    responses(
        (status = 202, description = "Queued.", body = QueuedJob),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn run_registry_gc(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<(StatusCode, Json<QueuedJob>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let job = state
        .queue
        .enqueue_in(
            m.conn(),
            &registry::RegistryGcJob {
                requested_by: caller.label.clone(),
            },
            EnqueueOptions::new(),
        )
        .await?
        .id();
    m.commit(
        AuditEntry::new(
            "instance.registry.gc",
            AuditTarget::instance("registry", None, "managed registry"),
        )
        .metadata(serde_json::json!({"job_id": job})),
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(QueuedJob {
            job_id: job.as_uuid(),
        }),
    ))
}

/// What registry garbage collection would delete now.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RegistryGcPlan {
    /// `repository:tag` to delete.
    pub delete: Vec<String>,
}

/// Dry run of registry garbage collection (`instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/instance/registry/gc", tag = "builds", operation_id = "planRegistryGc",
    responses((status = 200, description = "The plan.", body = RegistryGcPlan)),
)]
pub async fn plan_registry_gc(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<RegistryGcPlan>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    Ok(Json(RegistryGcPlan {
        delete: registry::gc_plan(&state)
            .await?
            .into_iter()
            .map(|(r, t)| format!("{r}:{t}"))
            .collect(),
    }))
}
