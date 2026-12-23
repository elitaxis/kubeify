//! Per-server GitHub Actions settings. Instance admins control capacity.
//! Enrolling a repository also requires its org's provider permission.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::State;
use kubeify_core::authz::{InstancePermission, Permission, Target};
use kubeify_core::{Error as CoreError, ErrorCode, ServerId};
use kubeify_db::{github_runners as db, servers};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

/// A repository selected from a GitHub App installation.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GithubRunnerRepositoryId {
    /// Kubeify installation ID.
    pub installation_id: Uuid,
    /// GitHub repository ID.
    pub repository_id: i64,
}

/// A repository assigned to a server.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubRunnerRepository {
    /// Kubeify installation ID.
    pub installation_id: Uuid,
    /// GitHub repository ID.
    pub repository_id: i64,
    /// Current owner/name.
    pub full_name: String,
    /// Current visibility reported by GitHub.
    pub private: bool,
    /// Most recent shared snapshot for this server's architecture.
    pub snapshot_bytes: Option<i32>,
    pub snapshot_saved_at: Option<String>,
    /// Latest transfer on this server, independent of other servers' uploads.
    pub snapshot_outcome: Option<String>,
    pub snapshot_reported_at: Option<String>,
}

/// A server's GitHub Actions settings and current usage.
#[derive(Debug, Serialize, ToSchema)]
pub struct GithubRunnerSettings {
    /// The server accepts new work for the selected repositories.
    pub enabled: bool,
    /// Maximum number of simultaneous workers.
    pub slots: i32,
    /// Allow local dependency caches to persist between jobs.
    pub cache_enabled: bool,
    /// Run kubeify-docker jobs with persistent BuildKit state for private repositories.
    pub docker_cache_enabled: bool,
    /// Allow private workflows to use a dedicated rootless Docker Engine.
    pub services_enabled: bool,
    /// Share private repository dependency snapshots across opted-in servers.
    pub shared_cache_enabled: bool,
    /// Accept workflows from explicitly selected public repositories.
    pub allow_public: bool,
    /// A runner cache cleanup or BuildKit readiness check is pending.
    pub cleanup_pending: bool,
    /// The current agent session passed its rootless BuildKit check.
    pub docker_ready: bool,
    /// The current agent passed its service container probe.
    pub services_ready: bool,
    /// Latest worker provisioning error. Cleared when settings change.
    pub last_error: Option<String>,
    /// Caller can manage the provider in every currently selected org.
    pub can_edit_repositories: bool,
    /// Allowed repositories in orgs the caller can read.
    pub repositories: Vec<GithubRunnerRepository>,
    /// Number omitted because the caller lacks org:read.
    pub hidden_repositories: usize,
    /// Number of reserved slots, including draining workers.
    pub active: i64,
}

/// Replace a server's GitHub Actions settings.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetGithubRunnerSettings {
    /// Accept new work. Disabling lets running jobs finish.
    pub enabled: bool,
    /// Maximum number of simultaneous workers (default 1). Each needs
    /// 4 GiB of host memory when the total is known.
    #[serde(default = "default_slots")]
    #[schema(minimum = 1, maximum = 8)]
    pub slots: i32,
    /// Allow persistent dependency caches for trusted workflows (default off).
    #[serde(default)]
    pub cache_enabled: bool,
    /// Enable kubeify-docker builds and layer caching for private repositories (default off).
    #[serde(default)]
    pub docker_cache_enabled: bool,
    /// Allow private workflows to use a dedicated rootless Docker Engine.
    #[serde(default)]
    pub services_enabled: bool,
    /// Share private repository dependency snapshots across opted-in servers.
    #[serde(default)]
    pub shared_cache_enabled: bool,
    /// Explicitly permit public repositories (default off). Workflows
    /// may execute contributions from untrusted forks.
    #[serde(default)]
    pub allow_public: bool,
    /// Complete set of trusted repositories. Required to enable.
    #[serde(default)]
    pub repositories: Vec<GithubRunnerRepositoryId>,
}

fn default_slots() -> i32 {
    1
}

fn not_found(id: ServerId) -> ApiError {
    CoreError::NotFound {
        kind: "server",
        id: id.to_string(),
    }
    .into()
}

fn can_edit_repositories(caller: &Caller, settings: &db::Settings) -> bool {
    settings.repositories.iter().all(|r| {
        caller
            .authorize(
                Permission::ProviderManage,
                &Target::Org { org_id: r.org_id },
            )
            .is_ok()
    })
}

fn view(caller: &Caller, settings: db::Settings) -> GithubRunnerSettings {
    let count = settings.repositories.len();
    let can_edit_repositories = can_edit_repositories(caller, &settings);
    let repositories: Vec<_> = settings
        .repositories
        .into_iter()
        .filter(|r| {
            caller
                .authorize(Permission::OrgRead, &Target::Org { org_id: r.org_id })
                .is_ok()
        })
        .map(|r| GithubRunnerRepository {
            installation_id: r.installation_id,
            repository_id: r.repository_id,
            full_name: r.full_name,
            private: r.private,
            snapshot_bytes: r.snapshot_bytes,
            snapshot_saved_at: r.snapshot_saved_at.and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            }),
            snapshot_outcome: r.snapshot_outcome,
            snapshot_reported_at: r.snapshot_reported_at.and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            }),
        })
        .collect();
    GithubRunnerSettings {
        enabled: settings.enabled,
        slots: settings.slots,
        cache_enabled: settings.cache_enabled,
        docker_cache_enabled: settings.docker_cache_enabled,
        allow_public: settings.allow_public,
        last_error: settings.last_error,
        cleanup_pending: settings.cleanup_pending,
        docker_ready: settings.docker_ready,
        services_ready: settings.services_ready,
        services_enabled: settings.services_enabled,
        shared_cache_enabled: settings.shared_cache_enabled,
        can_edit_repositories,
        hidden_repositories: count - repositories.len(),
        repositories,
        active: settings.active,
    }
}

// The instance audit log must not disclose private repository names.
fn snapshot(settings: &db::Settings) -> Value {
    let repositories: Vec<_> = settings
        .repositories
        .iter()
        .map(|r| json!({"installation_id": r.installation_id, "repository_id": r.repository_id}))
        .collect();
    json!({
        "enabled": settings.enabled,
        "slots": settings.slots,
        "cache_enabled": settings.cache_enabled,
        "docker_cache_enabled": settings.docker_cache_enabled,
        "services_enabled": settings.services_enabled,
        "shared_cache_enabled": settings.shared_cache_enabled,
        "allow_public": settings.allow_public,
        "repositories": repositories,
    })
}

/// Read GitHub Actions settings for a server (`instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/github-runners", tag = "servers", operation_id = "getServerGithubRunners",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "Settings and usage.", body = GithubRunnerSettings),
        (status = 403, description = "Missing instance:servers.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_server_github_runners(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<GithubRunnerSettings>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let id = ServerId::from_uuid(server_id);
    let settings = db::get(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(id))?;
    Ok(Json(view(&caller, settings)))
}

/// Replace GitHub Actions settings (`instance:servers` and `provider:manage`
/// on each org). An instance admin can always disable and clear the list.
/// Only select repositories whose workflows can be trusted on this host.
#[utoipa::path(
    put, path = "/api/v1/servers/{server_id}/github-runners", tag = "servers", operation_id = "setServerGithubRunners",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    request_body = SetGithubRunnerSettings,
    responses(
        (status = 200, description = "Updated settings.", body = GithubRunnerSettings),
        (status = 403, description = "Missing instance:servers or provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Server dedicated to another organization.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid capacity or repository selection.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_server_github_runners(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<SetGithubRunnerSettings>,
) -> Result<Json<GithubRunnerSettings>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    if !(1..=8).contains(&req.slots) {
        return Err(ApiError::invalid_field(
            "slots",
            "out_of_range",
            "Choose 1 to 8 workers.",
        ));
    }
    if req.enabled && req.repositories.is_empty() {
        return Err(ApiError::invalid_field(
            "repositories",
            "required",
            "Select at least one trusted repository.",
        ));
    }
    let ids: Vec<_> = req
        .repositories
        .iter()
        .map(|r| (r.installation_id, r.repository_id))
        .collect();
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(ApiError::invalid_field(
            "repositories",
            "duplicate",
            "Select each repository only once.",
        ));
    }
    let id = ServerId::from_uuid(server_id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let server = servers::lock_server(m.conn(), id)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| not_found(id))?;
    // The agent caps each runner at 4 GiB. A missing or zero total
    // means the agent has yet to report usable memory facts.
    if req.enabled
        && let Some(total) = server
            .facts
            .as_ref()
            .and_then(|facts| facts.get("memory_total_bytes"))
            .and_then(Value::as_u64)
            .filter(|bytes| *bytes > 0)
        && total < req.slots as u64 * (4 << 30)
    {
        return Err(ApiError::invalid_field(
            "slots",
            "insufficient_memory",
            format!(
                "This setup needs {} GiB of server memory (4 GiB per worker).",
                req.slots * 4
            ),
        ));
    }
    let before = db::get(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found(id))?;
    if !ids.is_empty() {
        // A partial view of the list must never silently revoke other
        // organizations' grants. Allow an explicit disable-and-clear even
        // after an org administrator has lost their membership.
        if !can_edit_repositories(&caller, &before) {
            return Err(ApiError::new(
                ErrorCode::PermissionDenied,
                "Editing this list requires provider:manage for all selected repositories.",
            ));
        }
        let repos = db::lock_repositories(m.conn(), &ids).await?;
        if repos.len() != ids.len() || repos.iter().any(|(id, _)| !caller.actor.is_member_of(*id)) {
            return Err(ApiError::invalid_field(
                "repositories",
                "unavailable",
                "Choose active repositories from connected GitHub App installations that aren’t suspended.",
            ));
        }
        for (org_id, private) in repos {
            caller.authorize(Permission::ProviderManage, &Target::Org { org_id })?;
            if !private && !req.allow_public {
                return Err(ApiError::invalid_field(
                    "allow_public",
                    "public_repository",
                    "Remove public repositories or explicitly allow public repositories on this server.",
                ));
            }
            if server.dedicated_org_id.is_some_and(|org| org != org_id) {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "This server is dedicated to a different organization.",
                ));
            }
        }
    }
    if req.enabled && db::conflicting_grants(m.conn(), id, &ids).await? {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "Choose one GitHub App installation per repository across all runner servers.",
        ));
    }
    db::set(
        m.conn(),
        id,
        req.enabled,
        req.slots,
        req.cache_enabled,
        req.docker_cache_enabled,
        req.services_enabled,
        req.shared_cache_enabled,
        req.allow_public,
        &ids,
    )
    .await?;
    let after = db::get(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found(id))?;
    m.commit(
        AuditEntry::new(
            "server.github_runners.update",
            AuditTarget::instance("server", Some(id.to_string()), server.name),
        )
        .diff(Some(&snapshot(&before)), Some(&snapshot(&after))),
    )
    .await?;
    Ok(Json(view(&caller, after)))
}

/// Clear runner caches after draining this server. Settings stay in place.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/github-runners/clear-caches", tag = "servers", operation_id = "clearServerGithubRunnerCaches",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 202, description = "Cache cleanup queued.", body = GithubRunnerSettings),
        (status = 403, description = "Missing instance:servers.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn clear_server_github_runner_caches(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<(axum::http::StatusCode, Json<GithubRunnerSettings>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let id = ServerId::from_uuid(server_id);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let server = servers::lock_server(m.conn(), id)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| not_found(id))?;
    let before = db::get(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found(id))?;
    if !can_edit_repositories(&caller, &before) {
        return Err(ApiError::new(
            ErrorCode::PermissionDenied,
            "Clearing caches requires provider:manage for all selected repositories.",
        ));
    }
    db::clear_caches(m.conn(), id).await?;
    let settings = db::get(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found(id))?;
    m.commit(AuditEntry::new(
        "server.github_runners.clear_caches",
        AuditTarget::instance("server", Some(id.to_string()), server.name),
    ))
    .await?;
    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(view(&caller, settings)),
    ))
}
