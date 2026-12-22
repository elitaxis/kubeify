//! Deploy controls API (spec §4 "Controlling what gets deployed"):
//! protected environments and approval settings, deployment requests
//! (approve, reject, cancel), freeze windows, allowed sources, runtime
//! policies (org and project) and resource quotas with usage.
//!
//! Reads need `project:read` (org policy: `org:read`) so members can see
//! why a deploy was refused; every change needs `settings:manage` at the
//! object's scope (loosening an org runtime rule for a project needs it at
//! the org) and is audited. Deciding on requests needs `deploy:approve`
//! (and the environment's approver role).

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{self, Permission, Target};
use kubeify_core::deploy::{DeployOrigin, RuntimePolicy};
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ProjectId, ResourceId, RoleId};
use kubeify_db::deploy as ddb;
use kubeify_db::deploy_controls::{
    self as dc, DeploymentRequest, EnvironmentControls, FreezeWindow, ProjectRuntimePolicy,
    QuotaLimits,
};
use kubeify_db::tenancy::{self, Environment, Project};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{
    Fields, environment_target, load_environment, load_org, load_project, project_target,
};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::deploy::controls::approvals;
use crate::deploy::controls::freeze::{self, FreezeSchedule};
use crate::deploy::controls::quota::{self, Usage};
use crate::deploy::controls::requests::{self, Decision};
use crate::deploy::controls::sources::{self, RepositoryRule};
use crate::deploy::policy;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

fn internal(e: impl std::error::Error + Send + Sync + 'static) -> ApiError {
    ApiError::from(CoreError::internal(e))
}

fn env_audit(e: &Environment) -> AuditTarget {
    AuditTarget::org(e.org_id, "environment", e.id, &e.slug)
        .in_project(e.project_id)
        .in_environment(e.id)
}

fn project_audit(p: &Project) -> AuditTarget {
    AuditTarget::org(p.org_id, "project", p.id, &p.slug).in_project(p.id)
}

async fn env_read(state: &AppState, caller: &Caller, id: Uuid) -> Result<Environment, ApiError> {
    let e = load_environment(state, caller, EnvironmentId::from_uuid(id), false).await?;
    caller.authorize(Permission::ProjectRead, &environment_target(&e))?;
    Ok(e)
}

async fn env_manage(state: &AppState, caller: &Caller, id: Uuid) -> Result<Environment, ApiError> {
    let e = env_read(state, caller, id).await?;
    caller.authorize(Permission::SettingsManage, &environment_target(&e))?;
    Ok(e)
}

async fn controls_of(state: &AppState, e: &Environment) -> Result<EnvironmentControls, ApiError> {
    Ok(dc::environment_controls(&state.pool, e.id)
        .await?
        .unwrap_or_else(|| EnvironmentControls::defaults(e.org_id, e.id)))
}

// ---------------------------------------------------------------- protection

/// A role, briefly.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RoleSummary {
    /// ID.
    pub id: Uuid,
    /// Key (`maintainer`, or a custom role's slug).
    pub key: String,
    /// Display name.
    pub name: String,
    /// Built-in.
    pub builtin: bool,
}

/// Protection and approval settings of an environment.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProtectionView {
    /// Environment.
    pub environment_id: Uuid,
    /// Deploys and rollbacks need approval.
    pub protected: bool,
    /// Distinct approvals needed (1–10).
    pub required_approvals: i16,
    /// Approvers must hold this role (or, for a built-in role, a more
    /// privileged built-in one); `null`: anyone with `deploy:approve`.
    pub approver_role: Option<RoleSummary>,
    /// The configured approver role no longer exists: nobody can approve
    /// until the setting is changed.
    pub approver_role_missing: bool,
    /// Seconds a request stays open (300–2592000, default 86400).
    pub request_ttl_seconds: i32,
    /// A new request supersedes older open ones of the same resource.
    pub supersede_pending: bool,
}

async fn protection_view(
    state: &AppState,
    e: &Environment,
    c: &EnvironmentControls,
) -> Result<ProtectionView, ApiError> {
    let (role, missing) = match c.approver_role_id {
        None => (None, false),
        Some(id) => match tenancy::get_role(&state.pool, RoleId::from_uuid(id)).await? {
            Some(r) if r.org_id.is_none() || r.org_id == Some(e.org_id) => (
                Some(RoleSummary {
                    id: r.id.as_uuid(),
                    key: r.key,
                    name: r.name,
                    builtin: r.builtin,
                }),
                false,
            ),
            _ => (None, true),
        },
    };
    Ok(ProtectionView {
        environment_id: e.id.as_uuid(),
        protected: e.protected,
        required_approvals: c.required_approvals,
        approver_role: role,
        approver_role_missing: missing,
        request_ttl_seconds: c.request_ttl_seconds,
        supersede_pending: c.supersede_pending,
    })
}

/// An environment's protection and approval settings (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/protection", tag = "deploy-controls", operation_id = "getEnvironmentProtection",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "The settings.", body = ProtectionView),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_protection(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<ProtectionView>, ApiError> {
    let e = env_read(&state, &caller, environment_id).await?;
    let c = controls_of(&state, &e).await?;
    Ok(Json(protection_view(&state, &e, &c).await?))
}

/// Change protection settings (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectionRequest {
    /// Deploys and rollbacks need approval.
    #[serde(default)]
    pub protected: Option<bool>,
    /// Distinct approvals needed (1–10).
    #[serde(default)]
    pub required_approvals: Option<i16>,
    /// Approver role (`null` clears it: anyone with `deploy:approve`). The
    /// role must include `deploy:approve`.
    #[serde(default, deserialize_with = "serde_with_none::deserialize")]
    #[schema(value_type = Option<Uuid>)]
    pub approver_role_id: Option<Option<Uuid>>,
    /// Seconds a request stays open (300–2592000).
    #[serde(default)]
    pub request_ttl_seconds: Option<i32>,
    /// A new request supersedes older open ones of the same resource.
    #[serde(default)]
    pub supersede_pending: Option<bool>,
}

/// `Option<Option<T>>` fields: absent = unchanged, `null` = clear.
mod serde_with_none {
    use serde::{Deserialize, Deserializer};

    pub(super) fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        d: D,
    ) -> Result<Option<Option<T>>, D::Error> {
        Ok(Some(Option::deserialize(d)?))
    }
}

/// Changes protection and approval settings (`settings:manage`; audited).
#[utoipa::path(
    put, path = "/api/v1/environments/{environment_id}/protection", tag = "deploy-controls", operation_id = "setEnvironmentProtection",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = ProtectionRequest,
    responses(
        (status = 200, description = "Updated.", body = ProtectionView),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (e.g. a role without deploy:approve).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_protection(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ProtectionRequest>,
) -> Result<Json<ProtectionView>, ApiError> {
    let e = env_manage(&state, &caller, environment_id).await?;
    let before_c = controls_of(&state, &e).await?;
    let before = protection_view(&state, &e, &before_c).await?;
    let mut c = before_c.clone();
    let mut fields = Fields::default();
    if let Some(n) = req.required_approvals {
        if (1..=10).contains(&n) {
            c.required_approvals = n;
        } else {
            fields.push(
                "required_approvals",
                "out_of_range",
                "Enter a number from 1 to 10.",
            );
        }
    }
    if let Some(t) = req.request_ttl_seconds {
        if (300..=2_592_000).contains(&t) {
            c.request_ttl_seconds = t;
        } else {
            fields.push(
                "request_ttl_seconds",
                "out_of_range",
                "Choose a duration from 300 seconds (5 minutes) to 2592000 seconds (30 days).",
            );
        }
    }
    if let Some(s) = req.supersede_pending {
        c.supersede_pending = s;
    }
    if let Some(role) = req.approver_role_id {
        match role {
            None => c.approver_role_id = None,
            Some(id) => match tenancy::get_role(&state.pool, RoleId::from_uuid(id)).await? {
                Some(r)
                    if (r.org_id.is_none() || r.org_id == Some(e.org_id))
                        && approvals::valid_approver_role(r.permissions) =>
                {
                    c.approver_role_id = Some(id);
                }
                Some(r) if r.org_id.is_none() || r.org_id == Some(e.org_id) => fields.push(
                    "approver_role_id",
                    "role_cannot_approve",
                    "Choose a role with the deploy:approve permission.",
                ),
                _ => fields.push(
                    "approver_role_id",
                    "not_found",
                    "Choose a role in this organization.",
                ),
            },
        }
    }
    fields.finish()?;
    let protected = req.protected.unwrap_or(e.protected);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    dc::put_environment_controls(m.conn(), &c).await?;
    if protected != e.protected {
        dc::set_environment_protected(m.conn(), e.id, protected).await?;
    }
    let fresh = Environment {
        protected,
        ..e.clone()
    };
    let after = protection_view(&state, &fresh, &c).await?;
    m.commit(
        AuditEntry::new("environment.protection.update", env_audit(&e))
            .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

// ----------------------------------------------------------- allowed sources

/// Allowed sources of an environment.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowedSources {
    /// Only builds from listed repositories/branches may deploy.
    #[serde(default)]
    pub restrict_repositories: bool,
    /// Repository rules (`github.com/acme/*`, `acme/api`; branch globs).
    #[serde(default)]
    pub repositories: Vec<RepositoryRule>,
    /// Pull requests from forks may deploy (preview deployments).
    #[serde(default)]
    pub allow_fork_pull_requests: bool,
    /// Only listed images may deploy (image sources).
    #[serde(default)]
    pub restrict_images: bool,
    /// Image repository globs (`ghcr.io/acme/*`, `nginx`, `managed`).
    #[serde(default)]
    pub images: Vec<String>,
}

fn sources_view(c: &EnvironmentControls) -> AllowedSources {
    AllowedSources {
        restrict_repositories: c.restrict_repositories,
        repositories: serde_json::from_value(c.repositories.clone()).unwrap_or_default(),
        allow_fork_pull_requests: c.allow_fork_pull_requests,
        restrict_images: c.restrict_images,
        images: serde_json::from_value(c.images.clone()).unwrap_or_default(),
    }
}

/// An environment's allowed sources (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/allowed-sources", tag = "deploy-controls", operation_id = "getAllowedSources",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "The rules.", body = AllowedSources),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_allowed_sources(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<AllowedSources>, ApiError> {
    let e = env_read(&state, &caller, environment_id).await?;
    Ok(Json(sources_view(&controls_of(&state, &e).await?)))
}

/// Replaces an environment's allowed sources (`settings:manage`; audited).
/// Enforced for every trigger at the deploy entry point.
#[utoipa::path(
    put, path = "/api/v1/environments/{environment_id}/allowed-sources", tag = "deploy-controls", operation_id = "setAllowedSources",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = AllowedSources,
    responses(
        (status = 200, description = "Updated.", body = AllowedSources),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid pattern.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_allowed_sources(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<AllowedSources>,
) -> Result<Json<AllowedSources>, ApiError> {
    let e = env_manage(&state, &caller, environment_id).await?;
    let errors = sources::validate(&req.repositories, &req.images);
    if !errors.is_empty() {
        return Err(CoreError::InvalidInput(errors).into());
    }
    let before_c = controls_of(&state, &e).await?;
    let before = sources_view(&before_c);
    let c = EnvironmentControls {
        restrict_repositories: req.restrict_repositories,
        repositories: serde_json::to_value(&req.repositories).map_err(internal)?,
        allow_fork_pull_requests: req.allow_fork_pull_requests,
        restrict_images: req.restrict_images,
        images: serde_json::to_value(
            req.images
                .iter()
                .map(|i| i.trim().to_owned())
                .collect::<Vec<_>>(),
        )
        .map_err(internal)?,
        ..before_c
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    dc::put_environment_controls(m.conn(), &c).await?;
    let after = sources_view(&c);
    m.commit(
        AuditEntry::new("environment.allowed_sources.update", env_audit(&e))
            .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

// ------------------------------------------------------------ freeze windows

/// A freeze window.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FreezeWindowView {
    /// ID.
    pub id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Name.
    pub name: String,
    /// Why (shown in refusals).
    pub reason: String,
    /// Enabled.
    pub enabled: bool,
    /// Schedule.
    pub schedule: Option<FreezeSchedule>,
    /// Active now.
    pub active: bool,
    /// The next occurrence (start, end) after now, if within 8 days (or
    /// a future one-off window).
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_starts_at: Option<OffsetDateTime>,
    /// End of the next occurrence.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_ends_at: Option<OffsetDateTime>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

fn ts(secs: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(secs).ok()
}

fn window_view(w: &FreezeWindow, now: i64) -> FreezeWindowView {
    let schedule = freeze::schedule_of(w);
    let active = w.enabled
        && schedule
            .as_ref()
            .is_some_and(|s| s.active_at(now).is_some());
    let next = schedule.as_ref().and_then(|s| s.next_after(now));
    FreezeWindowView {
        id: w.id,
        environment_id: w.environment_id.as_uuid(),
        name: w.name.clone(),
        reason: w.reason.clone(),
        enabled: w.enabled,
        schedule,
        active,
        next_starts_at: next.and_then(|(s, _)| ts(s)),
        next_ends_at: next.and_then(|(_, e)| ts(e)),
        created_at: w.created_at,
        updated_at: w.updated_at,
    }
}

/// The freeze in force now.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FreezeStatus {
    /// The active window (the one ending last).
    pub window_id: Uuid,
    /// Its name.
    pub name: String,
    /// Its reason.
    pub reason: String,
    /// When no window is active any more (chained windows included).
    #[serde(with = "time::serde::rfc3339")]
    pub frozen_until: OffsetDateTime,
}

/// Freeze windows of an environment and the freeze in force.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FreezeWindowList {
    /// Windows, oldest first.
    pub items: Vec<FreezeWindowView>,
    /// Active freeze (`null`: deploys are not frozen).
    pub frozen: Option<FreezeStatus>,
}

/// Freeze windows and the current freeze status (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/freeze-windows", tag = "deploy-controls", operation_id = "listFreezeWindows",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "Windows.", body = FreezeWindowList),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_freeze_windows(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<FreezeWindowList>, ApiError> {
    let e = env_read(&state, &caller, environment_id).await?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (windows, frozen) = freeze::status(&state, &e, now).await?;
    let frozen = frozen.and_then(|f| {
        windows.get(f.window).map(|w| FreezeStatus {
            window_id: w.id,
            name: w.name.clone(),
            reason: w.reason.clone(),
            frozen_until: ts(f.until).unwrap_or(OffsetDateTime::UNIX_EPOCH),
        })
    });
    Ok(Json(FreezeWindowList {
        items: windows.iter().map(|w| window_view(w, now)).collect(),
        frozen,
    }))
}

/// Create a freeze window.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateFreezeWindow {
    /// Name (1–100 characters).
    pub name: String,
    /// Why (at most 500 characters; shown in refusals).
    #[serde(default)]
    pub reason: String,
    /// Enabled (default true).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Schedule.
    pub schedule: FreezeSchedule,
}

const fn yes() -> bool {
    true
}

/// Change a freeze window (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateFreezeWindow {
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Reason.
    #[serde(default)]
    pub reason: Option<String>,
    /// Enabled.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Schedule.
    #[serde(default)]
    pub schedule: Option<FreezeSchedule>,
}

fn check_window(fields: &mut Fields, name: &str, reason: &str, schedule: &FreezeSchedule) {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        fields.push(
            "name",
            "invalid_length",
            "Use 1 to 100 characters without control characters.",
        );
    }
    if reason.chars().count() > 500 || reason.chars().any(|c| c.is_control() && c != '\n') {
        fields.push("reason", "invalid_length", "Use up to 500 characters.");
    }
    for e in schedule.validate("schedule") {
        fields.push(&e.field, &e.code, e.message);
    }
}

/// Adds a freeze window (`settings:manage`; audited).
#[utoipa::path(
    post, path = "/api/v1/environments/{environment_id}/freeze-windows", tag = "deploy-controls", operation_id = "createFreezeWindow",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = CreateFreezeWindow,
    responses(
        (status = 201, description = "Created.", body = FreezeWindowView),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_freeze_window(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateFreezeWindow>,
) -> Result<(StatusCode, Json<FreezeWindowView>), ApiError> {
    let e = env_manage(&state, &caller, environment_id).await?;
    let mut fields = Fields::default();
    check_window(&mut fields, &req.name, &req.reason, &req.schedule);
    if dc::list_freeze_windows(&state.pool, e.id).await?.len() >= 50 {
        fields.push("", "too_many", "at most 50 freeze windows per environment");
    }
    fields.finish()?;
    let w = FreezeWindow {
        id: Uuid::now_v7(),
        org_id: e.org_id,
        project_id: e.project_id,
        environment_id: e.id,
        name: req.name.trim().to_owned(),
        reason: req.reason.trim().to_owned(),
        enabled: req.enabled,
        schedule: serde_json::to_value(&req.schedule).map_err(internal)?,
        created_by: caller.user_id(),
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    dc::insert_freeze_window(m.conn(), &w).await?;
    let view = window_view(&w, OffsetDateTime::now_utc().unix_timestamp());
    m.commit(
        AuditEntry::new("freeze_window.create", env_audit(&e))
            .diff::<(), _>(None, Some(&view))
            .metadata(json!({"freeze_window_id": w.id})),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn load_window(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<(FreezeWindow, Environment), ApiError> {
    let w = dc::get_freeze_window(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("freeze_window", id))?;
    let e = env_read(state, caller, w.environment_id.as_uuid())
        .await
        .map_err(|_| not_found("freeze_window", id))?;
    caller.authorize(Permission::SettingsManage, &environment_target(&e))?;
    Ok((w, e))
}

/// Changes a freeze window (`settings:manage`; audited).
#[utoipa::path(
    patch, path = "/api/v1/freeze-windows/{freeze_window_id}", tag = "deploy-controls", operation_id = "updateFreezeWindow",
    params(("freeze_window_id" = Uuid, Path, description = "Freeze window ID")),
    request_body = UpdateFreezeWindow,
    responses(
        (status = 200, description = "Updated.", body = FreezeWindowView),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such window.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_freeze_window(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateFreezeWindow>,
) -> Result<Json<FreezeWindowView>, ApiError> {
    let (w, e) = load_window(&state, &caller, id).await?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let before = window_view(&w, now);
    let schedule = match req.schedule {
        Some(s) => s,
        None => freeze::schedule_of(&w).ok_or_else(|| {
            ApiError::invalid_field(
                "schedule",
                "required",
                "Kubeify can’t use the saved schedule. Enter a new one.",
            )
        })?,
    };
    let name = req.name.unwrap_or_else(|| w.name.clone());
    let reason = req.reason.unwrap_or_else(|| w.reason.clone());
    let mut fields = Fields::default();
    check_window(&mut fields, &name, &reason, &schedule);
    fields.finish()?;
    let updated = FreezeWindow {
        name: name.trim().to_owned(),
        reason: reason.trim().to_owned(),
        enabled: req.enabled.unwrap_or(w.enabled),
        schedule: serde_json::to_value(&schedule).map_err(internal)?,
        updated_at: OffsetDateTime::now_utc(),
        ..w
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !dc::update_freeze_window(m.conn(), &updated).await? {
        return Err(not_found("freeze_window", id));
    }
    let after = window_view(&updated, now);
    m.commit(
        AuditEntry::new("freeze_window.update", env_audit(&e))
            .diff(Some(&before), Some(&after))
            .metadata(json!({"freeze_window_id": id})),
    )
    .await?;
    Ok(Json(after))
}

/// Deletes a freeze window (`settings:manage`; audited).
#[utoipa::path(
    delete, path = "/api/v1/freeze-windows/{freeze_window_id}", tag = "deploy-controls", operation_id = "deleteFreezeWindow",
    params(("freeze_window_id" = Uuid, Path, description = "Freeze window ID")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such window.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_freeze_window(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (w, e) = load_window(&state, &caller, id).await?;
    let before = window_view(&w, OffsetDateTime::now_utc().unix_timestamp());
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !dc::delete_freeze_window(m.conn(), id).await? {
        return Err(not_found("freeze_window", id));
    }
    m.commit(
        AuditEntry::new("freeze_window.delete", env_audit(&e))
            .diff::<_, ()>(Some(&before), None)
            .metadata(json!({"freeze_window_id": id})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------- runtime policies

/// An org's runtime policy (every rule toggleable).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/runtime-policy", tag = "deploy-controls", operation_id = "getOrgRuntimePolicy",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    responses(
        (status = 200, description = "The policy (the built-in one until changed).", body = RuntimePolicy),
        (status = 404, description = "No such organization (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_org_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<RuntimePolicy>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::OrgRead, &Target::Org { org_id: org.id })?;
    let row = dc::org_runtime_policy(&state.pool, org.id).await?;
    Ok(Json(policy::org_policy(row)))
}

/// Replaces an org's runtime policy (`settings:manage` at the org;
/// audited). Applies before any workload starts: deploys, compose
/// services, hooks and cron runs.
#[utoipa::path(
    put, path = "/api/v1/orgs/{org_id}/runtime-policy", tag = "deploy-controls", operation_id = "setOrgRuntimePolicy",
    params(("org_id" = Uuid, Path, description = "Organization ID")),
    request_body = RuntimePolicy,
    responses(
        (status = 200, description = "Updated.", body = RuntimePolicy),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_org_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RuntimePolicy>,
) -> Result<Json<RuntimePolicy>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::SettingsManage, &Target::Org { org_id: org.id })?;
    let before = policy::org_policy(dc::org_runtime_policy(&state.pool, org.id).await?);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    dc::put_org_runtime_policy(
        m.conn(),
        org.id,
        &dc::OrgRuntimePolicy {
            block_privileged: req.block_privileged,
            block_host_network: req.block_host_network,
            block_host_path_mounts: req.block_host_path_mounts,
            block_docker_socket_mounts: req.block_docker_socket_mounts,
            block_root_user: req.block_root_user,
            require_pinned_digest: req.require_pinned_digest,
        },
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "runtime_policy.update",
            AuditTarget::org(org.id, "org", org.id, &org.slug),
        )
        .diff(Some(&before), Some(&req)),
    )
    .await?;
    Ok(Json(req))
}

/// Project overrides of the org's runtime policy (`null` = inherit).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyOverrides {
    /// Block privileged containers.
    #[serde(default)]
    pub block_privileged: Option<bool>,
    /// Block the host network.
    #[serde(default)]
    pub block_host_network: Option<bool>,
    /// Block host path mounts.
    #[serde(default)]
    pub block_host_path_mounts: Option<bool>,
    /// Block container runtime socket mounts.
    #[serde(default)]
    pub block_docker_socket_mounts: Option<bool>,
    /// Require an explicit non-root user.
    #[serde(default)]
    pub block_root_user: Option<bool>,
    /// Require images pinned by digest.
    #[serde(default)]
    pub require_pinned_digest: Option<bool>,
}

impl From<PolicyOverrides> for ProjectRuntimePolicy {
    fn from(p: PolicyOverrides) -> Self {
        Self {
            block_privileged: p.block_privileged,
            block_host_network: p.block_host_network,
            block_host_path_mounts: p.block_host_path_mounts,
            block_docker_socket_mounts: p.block_docker_socket_mounts,
            block_root_user: p.block_root_user,
            require_pinned_digest: p.require_pinned_digest,
        }
    }
}

impl From<ProjectRuntimePolicy> for PolicyOverrides {
    fn from(p: ProjectRuntimePolicy) -> Self {
        Self {
            block_privileged: p.block_privileged,
            block_host_network: p.block_host_network,
            block_host_path_mounts: p.block_host_path_mounts,
            block_docker_socket_mounts: p.block_docker_socket_mounts,
            block_root_user: p.block_root_user,
            require_pinned_digest: p.require_pinned_digest,
        }
    }
}

/// An org-level approval of a project's loosening override.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LooseningApproval {
    /// The rule turned off for the project.
    pub rule: String,
    /// Who approved it (holding `settings:manage` at the org).
    pub approved_by: Option<String>,
    /// When.
    pub approved_at: Option<String>,
}

/// A project's runtime policy: overrides, the org policy and the result.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProjectPolicyView {
    /// Overrides (`null` = inherit the org's toggle). Overrides that turn a
    /// rule off where the org has it off too are not stored.
    pub overrides: PolicyOverrides,
    /// The org policy.
    pub org: RuntimePolicy,
    /// What applies to the project's workloads (databases are exempt from
    /// `block_root_user` and `require_pinned_digest`).
    pub effective: RuntimePolicy,
    /// Rules the overrides loosen relative to the org (and that apply).
    pub loosened: Vec<String>,
    /// Org-level approvals of the loosening overrides.
    pub approvals: Vec<LooseningApproval>,
    /// Loosening overrides without an org-level approval: they do not
    /// apply (the org's toggle wins), e.g. after the org turned the rule on.
    /// Saving them again needs `settings:manage` at the org.
    pub unapproved: Vec<String>,
}

fn policy_view(
    org: RuntimePolicy,
    over: ProjectRuntimePolicy,
    approvals: &serde_json::Value,
) -> ProjectPolicyView {
    let in_force = policy::in_force(org, over, approvals);
    ProjectPolicyView {
        overrides: over.into(),
        org,
        effective: policy::resolve(org, Some(in_force)),
        loosened: policy::loosened(org, in_force)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        approvals: approvals
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(rule, a)| LooseningApproval {
                        rule: rule.clone(),
                        approved_by: a["label"].as_str().map(str::to_owned),
                        approved_at: a["at"].as_str().map(str::to_owned),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        unapproved: policy::unapproved(org, over, approvals)
            .into_iter()
            .map(str::to_owned)
            .collect(),
    }
}

async fn project_policy_view(state: &AppState, p: &Project) -> Result<ProjectPolicyView, ApiError> {
    let org = policy::org_policy(dc::org_runtime_policy(&state.pool, p.org_id).await?);
    let over = dc::project_runtime_policy(&state.pool, p.id)
        .await?
        .unwrap_or_default();
    let approvals = dc::project_loosening_approvals(&state.pool, p.id).await?;
    Ok(policy_view(org, over, &approvals))
}

/// A project's runtime policy (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/runtime-policy", tag = "deploy-controls", operation_id = "getProjectRuntimePolicy",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    responses(
        (status = 200, description = "The policy.", body = ProjectPolicyView),
        (status = 404, description = "No such project (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_project_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<ProjectPolicyView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    caller.authorize(Permission::ProjectRead, &project_target(&p))?;
    Ok(Json(project_policy_view(&state, &p).await?))
}

/// Replaces a project's overrides (`settings:manage` on the project;
/// loosening a rule the org turns on needs `settings:manage` at the org).
/// Audited.
#[utoipa::path(
    put, path = "/api/v1/projects/{project_id}/runtime-policy", tag = "deploy-controls", operation_id = "setProjectRuntimePolicy",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    request_body = PolicyOverrides,
    responses(
        (status = 200, description = "Updated.", body = ProjectPolicyView),
        (status = 403, description = "Missing settings:manage (at the org when loosening).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_project_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<PolicyOverrides>,
) -> Result<Json<ProjectPolicyView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    caller.authorize(Permission::SettingsManage, &project_target(&p))?;
    let org = policy::org_policy(dc::org_runtime_policy(&state.pool, p.org_id).await?);
    // Only overrides that say something are stored (see `normalize`).
    let over = policy::normalize(org, req.into());
    let loosening = policy::loosened(org, over);
    if !loosening.is_empty() {
        caller.authorize(
            Permission::SettingsManage,
            &Target::Org { org_id: p.org_id },
        )?;
    }
    let before = project_policy_view(&state, &p).await?;
    // Each loosening is approved by whoever saved it at the org level
    // (kept when it was approved before); approvals of rules no longer
    // loosened are dropped.
    let previous = dc::project_loosening_approvals(&state.pool, p.id).await?;
    let now = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let mut approvals = serde_json::Map::new();
    for rule in &loosening {
        let a = previous
            .get(*rule)
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(
                || serde_json::json!({"by": caller.user_id(), "label": caller.label, "at": now}),
            );
        approvals.insert((*rule).to_owned(), a);
    }
    let approvals = serde_json::Value::Object(approvals);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    dc::put_project_runtime_policy(m.conn(), p.org_id, p.id, &over, &approvals).await?;
    let after = policy_view(org, over, &approvals);
    m.commit(
        AuditEntry::new("runtime_policy.update", project_audit(&p))
            .diff(Some(&before.overrides), Some(&after.overrides))
            .metadata(serde_json::json!({"loosening_approved": loosening})),
    )
    .await?;
    Ok(Json(after))
}

// -------------------------------------------------------------------- quotas

/// Quota limits (`null` = unlimited).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuotaLimitsView {
    /// Resources (every kind).
    #[serde(default)]
    pub max_resources: Option<i32>,
    /// Replicas of running workloads.
    #[serde(default)]
    pub max_replicas: Option<i32>,
    /// CPU limits × replicas, in millicores.
    #[serde(default)]
    pub max_cpu_millicores: Option<i64>,
    /// Memory limits × replicas, in MiB.
    #[serde(default)]
    pub max_memory_mb: Option<i64>,
    /// Declared storage, in MiB.
    #[serde(default)]
    pub max_storage_mb: Option<i64>,
}

impl From<QuotaLimits> for QuotaLimitsView {
    fn from(q: QuotaLimits) -> Self {
        Self {
            max_resources: q.max_resources,
            max_replicas: q.max_replicas,
            max_cpu_millicores: q.max_cpu_millicores,
            max_memory_mb: q.max_memory_mb,
            max_storage_mb: q.max_storage_mb,
        }
    }
}

impl From<QuotaLimitsView> for QuotaLimits {
    fn from(q: QuotaLimitsView) -> Self {
        Self {
            max_resources: q.max_resources,
            max_replicas: q.max_replicas,
            max_cpu_millicores: q.max_cpu_millicores,
            max_memory_mb: q.max_memory_mb,
            max_storage_mb: q.max_storage_mb,
        }
    }
}

/// A quota with current usage.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct QuotaView {
    /// `project` or `environment`.
    pub scope: String,
    /// Limits.
    pub limits: QuotaLimitsView,
    /// Current usage.
    pub usage: Usage,
}

async fn usage_for(
    state: &AppState,
    project: ProjectId,
    env: Option<EnvironmentId>,
) -> Result<Usage, ApiError> {
    let rows = dc::quota_resources(&state.pool, project).await?;
    let (p, envs) = quota::totals(&rows, None);
    Ok(match env {
        None => p,
        Some(e) => envs.get(&e).copied().unwrap_or_default(),
    })
}

fn check_limits(q: &QuotaLimitsView) -> Result<(), ApiError> {
    let mut fields = Fields::default();
    let neg = |v: Option<i64>| v.is_some_and(|x| x < 0);
    for (name, bad) in [
        ("max_resources", neg(q.max_resources.map(i64::from))),
        ("max_replicas", neg(q.max_replicas.map(i64::from))),
        ("max_cpu_millicores", neg(q.max_cpu_millicores)),
        ("max_memory_mb", neg(q.max_memory_mb)),
        ("max_storage_mb", neg(q.max_storage_mb)),
    ] {
        if bad {
            fields.push(
                name,
                "out_of_range",
                "Enter zero or more, or leave empty for no limit.",
            );
        }
    }
    fields.finish()
}

/// A project's quota and usage (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/quota", tag = "deploy-controls", operation_id = "getProjectQuota",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    responses(
        (status = 200, description = "Limits and usage.", body = QuotaView),
        (status = 404, description = "No such project (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_project_quota(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<QuotaView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    caller.authorize(Permission::ProjectRead, &project_target(&p))?;
    Ok(Json(QuotaView {
        scope: "project".into(),
        limits: dc::quota(&state.pool, p.id, None)
            .await?
            .unwrap_or_default()
            .into(),
        usage: usage_for(&state, p.id, None).await?,
    }))
}

/// Sets a project's quota (`settings:manage`; all limits `null` removes
/// it). Existing usage above a new limit is kept; further growth is
/// refused. Audited.
#[utoipa::path(
    put, path = "/api/v1/projects/{project_id}/quota", tag = "deploy-controls", operation_id = "setProjectQuota",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    request_body = QuotaLimitsView,
    responses(
        (status = 200, description = "Updated.", body = QuotaView),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Negative limit.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_project_quota(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<QuotaLimitsView>,
) -> Result<Json<QuotaView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    caller.authorize(Permission::SettingsManage, &project_target(&p))?;
    check_limits(&req)?;
    let before: QuotaLimitsView = dc::quota(&state.pool, p.id, None)
        .await?
        .unwrap_or_default()
        .into();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    dc::put_quota(m.conn(), p.org_id, p.id, None, &req.into()).await?;
    m.commit(AuditEntry::new("quota.update", project_audit(&p)).diff(Some(&before), Some(&req)))
        .await?;
    Ok(Json(QuotaView {
        scope: "project".into(),
        limits: req,
        usage: usage_for(&state, p.id, None).await?,
    }))
}

/// An environment's quota and usage (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/quota", tag = "deploy-controls", operation_id = "getEnvironmentQuota",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "Limits and usage.", body = QuotaView),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_environment_quota(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<QuotaView>, ApiError> {
    let e = env_read(&state, &caller, environment_id).await?;
    Ok(Json(QuotaView {
        scope: "environment".into(),
        limits: dc::quota(&state.pool, e.project_id, Some(e.id))
            .await?
            .unwrap_or_default()
            .into(),
        usage: usage_for(&state, e.project_id, Some(e.id)).await?,
    }))
}

/// Sets an environment's quota (`settings:manage`; all `null` removes
/// it). Audited.
#[utoipa::path(
    put, path = "/api/v1/environments/{environment_id}/quota", tag = "deploy-controls", operation_id = "setEnvironmentQuota",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = QuotaLimitsView,
    responses(
        (status = 200, description = "Updated.", body = QuotaView),
        (status = 403, description = "Missing settings:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Negative limit.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_environment_quota(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<QuotaLimitsView>,
) -> Result<Json<QuotaView>, ApiError> {
    let e = env_manage(&state, &caller, environment_id).await?;
    check_limits(&req)?;
    let before: QuotaLimitsView = dc::quota(&state.pool, e.project_id, Some(e.id))
        .await?
        .unwrap_or_default()
        .into();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    dc::put_quota(m.conn(), e.org_id, e.project_id, Some(e.id), &req.into()).await?;
    m.commit(AuditEntry::new("quota.update", env_audit(&e)).diff(Some(&before), Some(&req)))
        .await?;
    Ok(Json(QuotaView {
        scope: "environment".into(),
        limits: req,
        usage: usage_for(&state, e.project_id, Some(e.id)).await?,
    }))
}

// ------------------------------------------------------- deployment requests

/// One approver's decision.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ApprovalView {
    /// User.
    pub user_id: Uuid,
    /// User (email at the time).
    pub user_label: String,
    /// `approve` or `reject`.
    pub decision: String,
    /// Comment (the reason of a rejection).
    pub comment: String,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// What the caller may do with a request.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RequestActions {
    /// May approve or reject now.
    pub can_decide: bool,
    /// Why not (`self_approval`, `approval_permission_required`,
    /// `approver_role_required`, `request_not_pending`, `already_decided`).
    pub cannot_decide_reason: Option<String>,
    /// May cancel (the requester, or `deploy:cancel`).
    pub can_cancel: bool,
}

/// A deployment request (a deploy or rollback into a protected
/// environment waiting for, or decided by, approvers).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DeploymentRequestView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Environment name.
    pub environment_name: String,
    /// Resource.
    pub resource_id: Uuid,
    /// Resource name.
    pub resource_name: String,
    /// Resource slug.
    pub resource_slug: String,
    /// Per-resource number.
    pub number: i32,
    /// `deploy` or `rollback`.
    pub trigger: String,
    /// `pending`, `approved` (waiting to start), `dispatched`, `rejected`,
    /// `expired`, `superseded`, `cancelled`, `failed`.
    pub state: String,
    /// Approvals needed.
    pub required_approvals: i16,
    /// Distinct approvals so far.
    pub approvals: usize,
    /// Approver role (`null`: anyone with `deploy:approve`).
    pub approver_role_id: Option<Uuid>,
    /// Decisions, oldest first.
    pub decisions: Vec<ApprovalView>,
    /// GitHub push/pull request that caused it (`null`: manual).
    pub origin: Option<DeployOrigin>,
    /// Rollback target.
    pub rollback_to: Option<Uuid>,
    /// Image (as configured, or the release's pinned digest).
    pub image: Option<String>,
    /// Pinned digest (rollbacks).
    pub image_digest: Option<String>,
    /// Commit that will be built (Git sources; pinned when requested).
    pub commit: Option<String>,
    /// Configuration hash of the snapshot.
    pub config_hash: String,
    /// Replicas.
    pub replicas: i32,
    /// The release serving when the request was made.
    pub base_deployment_id: Option<Uuid>,
    /// Configuration diff against it (variable values only with
    /// `env:read`; secret values never).
    pub diff: Value,
    /// Requested with a freeze override.
    pub override_freeze: bool,
    /// Requester's note.
    pub reason: String,
    /// Requester (`null`: Kubeify, e.g. a GitHub push).
    pub requested_by: Option<Uuid>,
    /// Requester label (email, or `github:<login>`).
    pub requested_label: String,
    /// Requested.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Expires (open requests).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Decided.
    #[serde(with = "time::serde::rfc3339::option")]
    pub decided_at: Option<OffsetDateTime>,
    /// Decided by.
    pub decided_label: Option<String>,
    /// Reason of a rejection or cancellation.
    pub decision_reason: Option<String>,
    /// The deployment it started.
    pub deployment_id: Option<Uuid>,
    /// The request that superseded it.
    pub superseded_by: Option<Uuid>,
    /// Why an approved request waits (`frozen`, `deployment_in_progress`)
    /// or failed to start.
    pub blocked_code: Option<String>,
    /// Explanation of `blocked_code`.
    pub blocked_message: Option<String>,
    /// What the caller may do.
    pub actions: RequestActions,
}

/// The view of a request for `caller`.
pub async fn request_view(
    state: &AppState,
    caller: &Caller,
    r: &DeploymentRequest,
) -> Result<DeploymentRequestView, ApiError> {
    let decisions = dc::approvals(&state.pool, r.id).await?;
    let res = ddb::get_resource(&state.pool, r.resource_id).await?;
    let env = tenancy::get_environment(&state.pool, r.environment_id).await?;
    Ok(build_view(
        caller,
        r,
        &decisions,
        res.as_ref(),
        env.as_ref(),
    ))
}

fn build_view(
    caller: &Caller,
    r: &DeploymentRequest,
    decisions: &[dc::Approval],
    res: Option<&ddb::Resource>,
    env: Option<&Environment>,
) -> DeploymentRequestView {
    let count = approvals::approvals(decisions.iter().map(|a| (a.user_id, a.decision.as_str())));
    let mut diff = r.diff.clone();
    let can_read_env = res.is_some_and(|x| {
        authz::authorize(
            &caller.actor,
            Permission::EnvRead,
            &super::resources::resource_target(x),
        )
        .is_ok()
    });
    if !can_read_env {
        super::deployments::strip_values(&mut diff);
    }
    let decided = caller
        .user_id()
        .is_some_and(|u| decisions.iter().any(|a| a.user_id == u));
    let why_not = if r.state != "pending" {
        Some("request_not_pending".to_owned())
    } else if decided {
        Some("already_decided".to_owned())
    } else {
        requests::can_decide(caller, r)
            .err()
            .map(|e| e.reason().to_owned())
    };
    let can_cancel = r.is_open()
        && ((r.requested_by.is_some() && r.requested_by == caller.user_id())
            || res.is_some_and(|x| {
                authz::authorize(
                    &caller.actor,
                    Permission::DeployCancel,
                    &super::resources::resource_target(x),
                )
                .is_ok()
            }));
    DeploymentRequestView {
        id: r.id,
        org_id: r.org_id.as_uuid(),
        project_id: r.project_id.as_uuid(),
        environment_id: r.environment_id.as_uuid(),
        environment_name: env.map(|e| e.name.clone()).unwrap_or_default(),
        resource_id: r.resource_id.as_uuid(),
        resource_name: res.map(|x| x.name.clone()).unwrap_or_default(),
        resource_slug: res.map(|x| x.slug.clone()).unwrap_or_default(),
        number: r.number,
        trigger: r.trigger.clone(),
        state: r.state.clone(),
        required_approvals: r.required_approvals,
        approvals: count,
        approver_role_id: r.approver_role_id,
        decisions: decisions
            .iter()
            .map(|a| ApprovalView {
                user_id: a.user_id.as_uuid(),
                user_label: a.user_label.clone(),
                decision: a.decision.clone(),
                comment: a.comment.clone(),
                created_at: a.created_at,
            })
            .collect(),
        origin: r
            .origin
            .clone()
            .and_then(|o| serde_json::from_value(o).ok()),
        rollback_to: r.rollback_to.map(|d| d.as_uuid()),
        image: r.image.clone(),
        image_digest: r.image_digest.clone(),
        commit: r.config["commit"].as_str().map(str::to_owned),
        config_hash: r.config_hash.clone(),
        replicas: r.replicas,
        base_deployment_id: r.base_deployment_id.map(|d| d.as_uuid()),
        diff,
        override_freeze: r.override_freeze,
        reason: r.reason.clone(),
        requested_by: r.requested_by.map(|u| u.as_uuid()),
        requested_label: r.requested_label.clone(),
        created_at: r.created_at,
        expires_at: r.expires_at,
        decided_at: r.decided_at,
        decided_label: r.decided_label.clone(),
        decision_reason: r.decision_reason.clone(),
        deployment_id: r.deployment_id.map(|d| d.as_uuid()),
        superseded_by: r.superseded_by,
        blocked_code: r.error_code.clone(),
        blocked_message: r.error_message.clone(),
        actions: RequestActions {
            can_decide: why_not.is_none(),
            cannot_decide_reason: why_not,
            can_cancel,
        },
    }
}

/// Deployment requests.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentRequestList {
    /// Requests, newest first.
    pub items: Vec<DeploymentRequestView>,
}

/// Filters.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RequestQuery {
    /// Project.
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// Environment.
    #[serde(default)]
    pub environment_id: Option<Uuid>,
    /// Resource.
    #[serde(default)]
    pub resource_id: Option<Uuid>,
    /// Comma-separated states (`pending,approved`); default all.
    #[serde(default)]
    pub state: Option<String>,
    /// Only requests the caller can approve or reject now.
    #[serde(default)]
    pub actionable: bool,
    /// At most this many (1–200, default 50).
    #[serde(default)]
    pub limit: Option<i64>,
}

const STATES: &[&str] = &[
    "pending",
    "approved",
    "dispatched",
    "rejected",
    "expired",
    "superseded",
    "cancelled",
    "failed",
];

/// Deployment requests of an org the caller can see (`resource:read` on
/// each resource). `actionable=true` lists what waits for the caller
/// (the approvals inbox, e.g. on mobile).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/deployment-requests", tag = "deploy-controls", operation_id = "listDeploymentRequests",
    params(("org_id" = Uuid, Path, description = "Organization ID"), RequestQuery),
    responses(
        (status = 200, description = "Requests.", body = DeploymentRequestList),
        (status = 404, description = "No such organization (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid filter.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_requests(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<RequestQuery>,
) -> Result<Json<DeploymentRequestList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let states: Vec<String> = q
        .state
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if let Some(bad) = states.iter().find(|s| !STATES.contains(&s.as_str())) {
        return Err(ApiError::invalid_field(
            "state",
            "unknown_state",
            format!("Kubeify doesn’t recognize the status “{bad}”."),
        ));
    }
    let limit = q.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::invalid_field(
            "limit",
            "out_of_range",
            "Enter a number from 1 to 200.",
        ));
    }
    let filter = dc::RequestFilter {
        project_id: q.project_id.map(ProjectId::from_uuid),
        environment_id: q.environment_id.map(EnvironmentId::from_uuid),
        resource_id: q.resource_id.map(ResourceId::from_uuid),
        states,
        limit: limit.saturating_mul(4).min(800),
    };
    let items = request_views(
        &state,
        &caller,
        org.id,
        &filter,
        q.actionable,
        usize::try_from(limit).unwrap_or(50),
    )
    .await?;
    Ok(Json(DeploymentRequestList { items }))
}

/// Requests of `org` matching `filter` that the caller may read (and, with
/// `actionable`, may decide now), at most `limit`, newest first.
pub(crate) async fn request_views(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    filter: &dc::RequestFilter,
    actionable: bool,
    limit: usize,
) -> Result<Vec<DeploymentRequestView>, ApiError> {
    let rows = dc::list_requests(&state.pool, org, filter).await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut decisions: BTreeMap<Uuid, Vec<dc::Approval>> = BTreeMap::new();
    for a in dc::approvals_of(&state.pool, &ids).await? {
        decisions.entry(a.request_id).or_default().push(a);
    }
    // The requests' resources and environments, in one query each.
    let resource_ids: Vec<ResourceId> = rows
        .iter()
        .map(|r| r.resource_id)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let env_ids: Vec<EnvironmentId> = rows
        .iter()
        .map(|r| r.environment_id)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let resources: BTreeMap<ResourceId, ddb::Resource> =
        ddb::get_resources(&state.pool, &resource_ids)
            .await?
            .into_iter()
            .map(|x| (x.id, x))
            .collect();
    let envs: BTreeMap<EnvironmentId, Environment> =
        tenancy::get_environments(&state.pool, &env_ids)
            .await?
            .into_iter()
            .map(|x| (x.id, x))
            .collect();
    let mut items = Vec::new();
    for r in &rows {
        let res = resources.get(&r.resource_id);
        let visible = res.is_some_and(|x| {
            authz::authorize(
                &caller.actor,
                Permission::ResourceRead,
                &super::resources::resource_target(x),
            )
            .is_ok()
        });
        if !visible {
            continue;
        }
        let env = envs.get(&r.environment_id);
        let v = build_view(
            caller,
            r,
            decisions.get(&r.id).map_or(&[][..], Vec::as_slice),
            res,
            env,
        );
        if actionable && !v.actions.can_decide {
            continue;
        }
        items.push(v);
        if items.len() >= limit {
            break;
        }
    }
    Ok(items)
}

/// A deployment request with its diff and decisions (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/deployment-requests/{request_id}", tag = "deploy-controls", operation_id = "getDeploymentRequest",
    params(("request_id" = Uuid, Path, description = "Deployment request ID")),
    responses(
        (status = 200, description = "The request.", body = DeploymentRequestView),
        (status = 404, description = "No such request (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_request(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<DeploymentRequestView>, ApiError> {
    let (r, _) = requests::load_visible(&state, &caller, id).await?;
    Ok(Json(request_view(&state, &caller, &r).await?))
}

/// A decision's comment.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    /// Comment (required to reject; at most 1000 characters).
    #[serde(default)]
    pub comment: String,
}

/// Approves a request (`deploy:approve` and the environment's approver
/// role; never one's own). With enough distinct approvals it starts at
/// once, or waits while a freeze window is active or another deployment
/// runs. Audited.
#[utoipa::path(
    post, path = "/api/v1/deployment-requests/{request_id}/approve", tag = "deploy-controls", operation_id = "approveDeploymentRequest",
    params(("request_id" = Uuid, Path, description = "Deployment request ID")),
    request_body = DecisionRequest,
    responses(
        (status = 200, description = "Recorded (state shows whether it is approved or dispatched).", body = DeploymentRequestView),
        (status = 403, description = "Not an eligible approver (`reason`: `self_approval`, `approval_permission_required`, `approver_role_required`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such request (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Not pending, expired, or already decided by the caller (`reason`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn approve_request(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<DeploymentRequestView>, ApiError> {
    let req: DecisionRequest = if body.iter().all(u8::is_ascii_whitespace) {
        DecisionRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::invalid_field("body", "invalid_json", e.to_string()))?
    };
    let r = requests::decide(&state, &caller, id, Decision::Approve, &req.comment).await?;
    Ok(Json(request_view(&state, &caller, &r).await?))
}

/// Rejects a request with a reason (any eligible approver; ends it).
/// Audited.
#[utoipa::path(
    post, path = "/api/v1/deployment-requests/{request_id}/reject", tag = "deploy-controls", operation_id = "rejectDeploymentRequest",
    params(("request_id" = Uuid, Path, description = "Deployment request ID")),
    request_body = DecisionRequest,
    responses(
        (status = 200, description = "Rejected.", body = DeploymentRequestView),
        (status = 403, description = "Not an eligible approver (`reason`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such request (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Not pending, or expired (`reason`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A reason is required.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reject_request(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DecisionRequest>,
) -> Result<Json<DeploymentRequestView>, ApiError> {
    let r = requests::decide(&state, &caller, id, Decision::Reject, &req.comment).await?;
    Ok(Json(request_view(&state, &caller, &r).await?))
}

/// Cancel a request.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    /// Why (optional).
    #[serde(default)]
    pub reason: String,
}

/// Cancels an open request (its requester, or `deploy:cancel`). Audited.
#[utoipa::path(
    post, path = "/api/v1/deployment-requests/{request_id}/cancel", tag = "deploy-controls", operation_id = "cancelDeploymentRequest",
    params(("request_id" = Uuid, Path, description = "Deployment request ID")),
    request_body = CancelRequest,
    responses(
        (status = 200, description = "Cancelled.", body = DeploymentRequestView),
        (status = 403, description = "Not the requester and missing deploy:cancel.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such request (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "No longer open.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_request(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<DeploymentRequestView>, ApiError> {
    let req: CancelRequest = if body.iter().all(u8::is_ascii_whitespace) {
        CancelRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::invalid_field("body", "invalid_json", e.to_string()))?
    };
    let r = requests::cancel(&state, &caller, id, &req.reason).await?;
    Ok(Json(request_view(&state, &caller, &r).await?))
}
