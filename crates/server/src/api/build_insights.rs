//! Shared build cache and build insights API (decision n87): a resource's
//! cache entries (list, clear one branch or all), a deployment's build
//! steps, and the org's build history and analytics (the runner analytics
//! pattern of `github_runner_analytics`).

use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{Permission, Target};
use kubeify_core::deploy::build_cache::{self as bc, Resolved};
use kubeify_core::{
    DeploymentId, EnvironmentId, Error as CoreError, OrgId, ProjectId, ResourceId, ServerId,
};
use kubeify_db::build_insights as idb;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::load_org;
use super::resources::{load_authorized, resource_target};
use crate::actor::Caller;
use crate::agents::commands::{AgentCommand, DispatchOptions};
use crate::audit::{AuditEntry, Mutation};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

/// Steps served from the cache among all build steps (`None` without steps).
fn hit_rate(cached: i64, total: i64) -> Option<f64> {
    #[allow(clippy::cast_precision_loss)]
    (total > 0).then(|| cached as f64 / total as f64)
}

// ---------------------------------------------------------------- cache

/// One build cache of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildCacheEntryView {
    pub id: Uuid,
    /// Compose service ("" for single-image builds).
    pub component: String,
    /// The Git ref the builds were of, as configured.
    pub branch: String,
    /// `amd64`, `arm64`, ... (several platforms joined by `_`).
    pub arch: String,
    /// `local` (on `server_id`) or `registry` (shared by every build server).
    pub backend: String,
    pub server_id: Option<Uuid>,
    pub server_name: Option<String>,
    /// Registry caches: `repository:tag` in the push registry.
    pub reference: Option<String>,
    /// Written by untrusted code (a fork's pull request; local only).
    pub untrusted: bool,
    /// Bytes (0: unknown, e.g. on an external registry).
    pub size_bytes: i64,
    /// Builds that used it, and those that imported a cache.
    pub builds: i32,
    pub hits: i32,
    /// Build steps served from the cache, among all steps of those builds
    /// (0–1; `null` before a build reported steps).
    pub hit_rate: Option<f64>,
    pub created_at: String,
    pub last_used_at: String,
}

/// A resource's build caches.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildCacheList {
    /// `auto`, `local` or `registry` (the resource's setting).
    pub setting: String,
    /// What builds use now: `local`, `registry`, or `none` (cache off).
    pub backend: String,
    /// The cap, MiB (0: off).
    pub cache_mb: u32,
    /// Bytes the listed entries hold (known sizes).
    pub used_bytes: i64,
    /// Most recently used first.
    pub items: Vec<BuildCacheEntryView>,
}

/// Lists a resource's build caches (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/build-cache", tag = "builds", operation_id = "listBuildCache",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Cache entries.", body = BuildCacheList),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_build_cache(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<BuildCacheList>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    let spec: kubeify_core::deploy::spec::ResourceSpec =
        serde_json::from_value(r.spec.clone()).unwrap_or_default();
    let managed = !matches!(
        kubeify_db::builds::org_registry(&state.pool, r.org_id).await?,
        Some(reg) if reg.mode == "external"
    );
    let backend = bc::resolve_backend(
        spec.build.cache_backend,
        spec.build.cache_mb,
        managed,
        false,
    );
    let entries = idb::live_entries(&state.pool, r.id.as_uuid()).await?;
    let ids: Vec<Uuid> = entries.iter().filter_map(|e| e.server_id).collect();
    let names: std::collections::BTreeMap<Uuid, String> = if ids.is_empty() {
        std::collections::BTreeMap::new()
    } else {
        kubeify_db::servers::list_servers(&state.pool, true)
            .await?
            .into_iter()
            .filter(|s| ids.contains(&s.id.as_uuid()))
            .map(|s| (s.id.as_uuid(), s.name))
            .collect()
    };
    Ok(Json(BuildCacheList {
        setting: spec.build.cache_backend.as_str().to_owned(),
        backend: backend.map_or("none", Resolved::as_str).to_owned(),
        cache_mb: spec.build.cache_mb,
        used_bytes: entries.iter().map(|e| e.size_bytes).sum(),
        items: entries
            .into_iter()
            .map(|e| BuildCacheEntryView {
                id: e.id,
                server_name: e.server_id.and_then(|s| names.get(&s).cloned()),
                reference: (e.backend == "registry").then(|| format!("{}:{}", e.repository, e.tag)),
                hit_rate: hit_rate(e.cached_steps, e.total_steps),
                component: e.component,
                branch: e.branch,
                arch: e.arch,
                backend: e.backend,
                server_id: e.server_id,
                untrusted: e.untrusted,
                size_bytes: e.size_bytes,
                builds: e.builds,
                hits: e.hits,
                created_at: rfc3339(e.created_at),
                last_used_at: rfc3339(e.last_used_at),
            })
            .collect(),
    }))
}

/// Which cache to clear.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ClearCacheQuery {
    /// Only this branch (as listed in `branch`); omit to clear everything.
    pub branch: Option<String>,
}

/// What a clear did.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildCacheCleared {
    /// Local cache directories queued for removal on their build servers.
    pub local_entries: usize,
    /// Registry caches no build imports any more (their tags are deleted
    /// at the next registry garbage collection).
    pub registry_entries: usize,
    /// Build servers a removal was sent to.
    pub servers: Vec<Uuid>,
}

/// Clears the resource's build cache: one branch (`?branch=`) or all of it,
/// local and shared (`resource:update`). Local caches are removed on their
/// build servers; shared registry caches are never imported again and
/// their tags go at the next registry garbage collection.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/build-cache/clear", tag = "builds", operation_id = "clearBuildCache",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ClearCacheQuery),
    responses(
        (status = 202, description = "Clearing.", body = BuildCacheCleared),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource, or no cache for that branch.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn clear_build_cache(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ClearCacheQuery>,
) -> Result<(StatusCode, Json<BuildCacheCleared>), ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let live = idb::live_entries(&state.pool, r.id.as_uuid()).await?;
    let branch = q.branch.as_deref().map(str::trim).filter(|b| !b.is_empty());
    let chosen: Vec<&idb::CacheEntry> = match branch {
        None => live.iter().collect(),
        Some(b) => live
            .iter()
            .filter(|e| e.branch == b || bc::normalize_branch(&e.branch) == bc::normalize_branch(b))
            .collect(),
    };
    if let Some(b) = branch
        && chosen.is_empty()
    {
        return Err(not_found("build cache branch", b));
    }
    let res = r.id.as_uuid().simple().to_string();
    // Local caches: per entry (one branch), or the whole volume on every
    // server that ever built the resource, any platform group of it
    // (everything, as before n87).
    let mut sends: Vec<(Uuid, String)> = Vec::new();
    if branch.is_some() {
        for e in chosen.iter().filter(|e| e.backend == "local") {
            if let Some(s) = e.server_id {
                sends.push((s, format!("{res}/{}", e.location)));
            }
        }
    } else {
        // Every server that built any platform group (n86's build slots
        // stay with their deployment), not only each deployment's first.
        let servers: Vec<Uuid> = sqlx::query_scalar!(
            r#"SELECT build_server_id AS "s!" FROM deployments
               WHERE resource_id = $1 AND build_server_id IS NOT NULL
               UNION
               SELECT bs.server_id AS "s!" FROM build_slots bs
               JOIN deployments d ON d.id = bs.deployment_id
               WHERE d.resource_id = $1 AND bs.server_id IS NOT NULL"#,
            r.id.as_uuid(),
        )
        .fetch_all(&state.pool)
        .await
        .map_err(kubeify_db::DbError::from)?;
        let mut all: BTreeSet<Uuid> = servers.into_iter().collect();
        all.extend(chosen.iter().filter_map(|e| e.server_id));
        sends.extend(all.into_iter().map(|s| (s, String::new())));
    }
    let local: Vec<Uuid> = chosen
        .iter()
        .filter(|e| e.backend == "local")
        .map(|e| e.id)
        .collect();
    let shared: Vec<Uuid> = chosen
        .iter()
        .filter(|e| e.backend == "registry")
        .map(|e| e.id)
        .collect();
    let mut servers: Vec<Uuid> = sends.iter().map(|(s, _)| *s).collect();
    servers.sort_unstable();
    servers.dedup();
    // The bookkeeping and its audit event in one transaction; the agents
    // are told only once it committed.
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    idb::delete_entries(m.conn(), &local).await?;
    idb::evict(m.conn(), &shared).await?;
    m.commit(
        AuditEntry::new("resource.build_cache.clear", resource_audit(&r)).metadata(
            serde_json::json!({
                "servers": servers, "branch": branch,
                "local_entries": local.len(), "registry_entries": shared.len(),
            }),
        ),
    )
    .await?;
    if let Some(hub) = state.agents.as_ref() {
        for (s, key) in &sends {
            let cmd = AgentCommand::BuildCacheClear(Box::new(pb::BuildCacheClear {
                resource_id: res.clone(),
                cache_key: key.clone(),
                helper_image: state.config.deploy.buildkit_image.clone(),
            }));
            let opts = DispatchOptions {
                deliver_within: StdDuration::from_secs(3600),
                timeout: Some(StdDuration::from_secs(600)),
                idempotency_key: None,
                requested_by: format!("resource:{}", r.id),
            };
            if let Err(e) = hub.dispatch(ServerId::from_uuid(*s), &cmd, &opts).await {
                tracing::warn!(server = %s, error = %e, "cannot queue a build cache clear");
            }
        }
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(BuildCacheCleared {
            local_entries: local.len(),
            registry_entries: shared.len(),
            servers,
        }),
    ))
}

// ------------------------------------------------------------- insights

/// One step of a build.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct BuildStepView {
    /// Compose service ("" for single-image builds).
    pub component: String,
    pub platform: String,
    /// As BuildKit names it (scrubbed, at most 256 characters).
    pub name: String,
    pub duration_ms: u64,
    pub cached: bool,
    /// `done`, `cached`, `error`, `canceled`, `incomplete`.
    pub state: String,
    pub index: u32,
    /// BuildKit's own step (loading the definition, exporting): not
    /// counted as a build step.
    #[serde(default)]
    pub internal: bool,
    /// Cached steps: the last uncached duration of the same step.
    #[serde(default)]
    pub saved_ms: Option<i64>,
}

/// A deployment's build.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildInsights {
    pub deployment_id: Uuid,
    /// `running`, `succeeded`, `failed`, `cancelled`.
    pub state: String,
    pub error_code: Option<String>,
    pub server_id: Option<Uuid>,
    pub git_ref: String,
    pub commit: Option<String>,
    pub arch: String,
    /// `none`, `local` or `registry`.
    pub cache_backend: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<i64>,
    pub total_steps: i32,
    pub cached_steps: i32,
    /// `cached_steps / total_steps` (`null` without steps).
    pub cache_hit_rate: Option<f64>,
    pub time_saved_ms: i64,
    /// In build order, per image.
    pub steps: Vec<BuildStepView>,
    /// More steps ran than were kept (1000 at most).
    pub steps_truncated: bool,
}

/// A deployment's build insights: its steps, cache hits and time saved
/// (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/deployments/{deployment_id}/build-insights", tag = "builds", operation_id = "getBuildInsights",
    params(("deployment_id" = Uuid, Path, description = "Deployment ID")),
    responses(
        (status = 200, description = "The build.", body = BuildInsights),
        (status = 404, description = "No such deployment, no access, or it built nothing.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_build_insights(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(deployment_id): ApiPath<Uuid>,
) -> Result<Json<BuildInsights>, ApiError> {
    let d = kubeify_db::deploy::get_deployment(&state.pool, DeploymentId::from_uuid(deployment_id))
        .await?
        .ok_or_else(|| not_found("deployment", deployment_id))?;
    let r = super::resources::load_resource(&state, &caller, d.resource_id, false).await?;
    caller.authorize(Permission::ResourceRead, &resource_target(&r))?;
    let b = idb::get_run(&state.pool, deployment_id)
        .await?
        .ok_or_else(|| not_found("build", deployment_id))?;
    let steps: Vec<BuildStepView> = serde_json::from_value(b.steps).unwrap_or_default();
    Ok(Json(BuildInsights {
        deployment_id,
        duration_ms: b
            .finished_at
            .map(|f| i64::try_from((f - b.started_at).whole_milliseconds()).unwrap_or(0)),
        cache_hit_rate: hit_rate(i64::from(b.cached_steps), i64::from(b.total_steps)),
        state: b.state,
        error_code: b.error_code,
        server_id: b.server_id,
        git_ref: b.git_ref,
        commit: b.commit_sha,
        arch: b.arch,
        cache_backend: b.cache_backend,
        started_at: rfc3339(b.started_at),
        finished_at: b.finished_at.map(rfc3339),
        total_steps: b.total_steps,
        cached_steps: b.cached_steps,
        time_saved_ms: b.time_saved_ms,
        steps,
        steps_truncated: b.steps_truncated,
    }))
}

/// The resources of the org with builds that the caller may read.
async fn readable_resources(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    since: Option<OffsetDateTime>,
) -> Result<Vec<Uuid>, ApiError> {
    Ok(idb::build_resources(&state.pool, org.as_uuid(), since)
        .await?
        .into_iter()
        .filter(|(r, p, e)| {
            caller
                .authorize(
                    Permission::ResourceRead,
                    &Target::Resource {
                        org_id: org,
                        project_id: ProjectId::from_uuid(*p),
                        environment_id: EnvironmentId::from_uuid(*e),
                        resource_id: ResourceId::from_uuid(*r),
                    },
                )
                .is_ok()
        })
        .map(|(r, _, _)| r)
        .collect())
}

/// Build history filters.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct BuildHistoryQuery {
    pub resource_id: Option<Uuid>,
    pub server_id: Option<Uuid>,
    /// `running`, `succeeded`, `failed` or `cancelled`.
    pub state: Option<String>,
    /// The Git ref as configured.
    pub branch: Option<String>,
    /// Only builds started in the last N days (1–90).
    pub days: Option<i32>,
    /// Builds started before this time (RFC 3339; the previous page's
    /// `next_before`).
    pub before: Option<String>,
    /// Page size (1–200, default 50).
    pub limit: Option<i64>,
}

/// One build of the org.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildHistoryItem {
    pub deployment_id: Uuid,
    pub deployment_number: i32,
    pub resource_id: Uuid,
    pub resource_name: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub server_id: Option<Uuid>,
    pub server_name: Option<String>,
    pub git_ref: String,
    pub commit: Option<String>,
    pub arch: String,
    pub cache_backend: String,
    pub state: String,
    pub error_code: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<i64>,
    pub total_steps: i32,
    pub cached_steps: i32,
    pub cache_hit_rate: Option<f64>,
    pub time_saved_ms: i64,
}

/// A page of the org's builds.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildHistory {
    /// Newest first.
    pub items: Vec<BuildHistoryItem>,
    /// Pass as `before` for the next page (`null`: no more).
    pub next_before: Option<String>,
}

/// The org's builds, newest first: only resources the caller may read
/// (`resource:read`; any member of the org may ask).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/builds", tag = "builds", operation_id = "listOrgBuilds",
    params(("org_id" = Uuid, Path, description = "Org ID"), BuildHistoryQuery),
    responses(
        (status = 200, description = "Builds.", body = BuildHistory),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A filter is invalid.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_org_builds(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<BuildHistoryQuery>,
) -> Result<Json<BuildHistory>, ApiError> {
    // Any member who can see the org: rows are limited to the resources
    // the caller may read (a project-scoped member sees their projects').
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    if let Some(s) = &q.state
        && !matches!(s.as_str(), "running" | "succeeded" | "failed" | "cancelled")
    {
        return Err(ApiError::invalid_field(
            "state",
            "invalid_state",
            "Choose running, succeeded, failed or cancelled.",
        ));
    }
    let since = match q.days {
        None => None,
        Some(d) if (1..=90).contains(&d) => {
            Some(OffsetDateTime::now_utc() - Duration::days(i64::from(d)))
        }
        Some(_) => {
            return Err(ApiError::invalid_field(
                "days",
                "out_of_range",
                "Enter a number from 1 to 90.",
            ));
        }
    };
    let before = match &q.before {
        None => None,
        Some(b) => Some(OffsetDateTime::parse(b, &Rfc3339).map_err(|_| {
            ApiError::invalid_field(
                "before",
                "invalid_time",
                "Enter a date and time with a time zone, such as 2026-01-01T12:00:00Z.",
            )
        })?),
    };
    let limit = q.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::invalid_field(
            "limit",
            "out_of_range",
            "Enter a number from 1 to 200.",
        ));
    }
    let resources = readable_resources(&state, &caller, org.id, since).await?;
    let rows = idb::history(
        &state.pool,
        &idb::HistoryFilter {
            org_id: org.id.as_uuid(),
            resources,
            resource_id: q.resource_id,
            server_id: q.server_id,
            state: q.state.clone(),
            git_ref: q.branch.clone().filter(|b| !b.is_empty()),
            since,
            before,
            limit: limit + 1,
        },
    )
    .await?;
    let more = rows.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    let items: Vec<BuildHistoryItem> = rows
        .into_iter()
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|b| BuildHistoryItem {
            cache_hit_rate: hit_rate(i64::from(b.cached_steps), i64::from(b.total_steps)),
            deployment_id: b.deployment_id,
            deployment_number: b.deployment_number,
            resource_id: b.resource_id,
            resource_name: b.resource_name,
            project_id: b.project_id,
            environment_id: b.environment_id,
            server_id: b.server_id,
            server_name: b.server_name,
            git_ref: b.git_ref,
            commit: b.commit_sha,
            arch: b.arch,
            cache_backend: b.cache_backend,
            state: b.state,
            error_code: b.error_code,
            started_at: rfc3339(b.started_at),
            finished_at: b.finished_at.map(rfc3339),
            duration_ms: b.duration_ms,
            total_steps: b.total_steps,
            cached_steps: b.cached_steps,
            time_saved_ms: b.time_saved_ms,
        })
        .collect();
    let next_before = if more {
        items.last().map(|i| i.started_at.clone())
    } else {
        None
    };
    Ok(Json(BuildHistory { items, next_before }))
}

/// Reporting window.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct BuildAnalyticsQuery {
    /// UTC calendar days including today: 7 (default) or 30.
    pub days: Option<i32>,
}

/// Build totals. Durations count finished builds only.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct BuildStats {
    pub total: i64,
    pub running: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub cancelled: i64,
    /// Successes among successes and failures (0–1).
    pub success_rate: Option<f64>,
    pub p50_seconds: Option<f64>,
    pub p95_seconds: Option<f64>,
    /// Build steps served from the cache among all build steps (0–1).
    pub cache_hit_rate: Option<f64>,
    pub cached_steps: i64,
    pub total_steps: i64,
    /// Sum of the last uncached durations of steps that were cached.
    pub time_saved_seconds: f64,
}

impl From<&idb::Stats> for BuildStats {
    fn from(s: &idb::Stats) -> Self {
        #[allow(clippy::cast_precision_loss)]
        Self {
            total: s.total,
            running: s.running,
            succeeded: s.succeeded,
            failed: s.failed,
            cancelled: s.cancelled,
            success_rate: (s.succeeded + s.failed > 0)
                .then(|| s.succeeded as f64 / (s.succeeded + s.failed) as f64),
            p50_seconds: s.p50_ms.map(|v| v / 1000.0),
            p95_seconds: s.p95_ms.map(|v| v / 1000.0),
            cache_hit_rate: hit_rate(s.cached_steps, s.total_steps),
            cached_steps: s.cached_steps,
            total_steps: s.total_steps,
            time_saved_seconds: s.time_saved_ms as f64 / 1000.0,
        }
    }
}

/// A UTC calendar day, including days without builds.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildDay {
    pub date: String,
    pub stats: BuildStats,
}

/// The org's build analytics.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuildAnalytics {
    pub days: i32,
    pub summary: BuildStats,
    /// Oldest first.
    pub daily: Vec<BuildDay>,
}

/// Build analytics of the org (count, success rate, p50/p95 duration,
/// cache hit rate, time saved) over 7 or 30 days: only resources the
/// caller may read.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/builds/analytics", tag = "builds", operation_id = "getBuildAnalytics",
    params(("org_id" = Uuid, Path, description = "Org ID"), BuildAnalyticsQuery),
    responses(
        (status = 200, description = "Build analytics.", body = BuildAnalytics),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unsupported reporting window.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_build_analytics(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<BuildAnalyticsQuery>,
) -> Result<Json<BuildAnalytics>, ApiError> {
    // Any member who can see the org: rows are limited to the resources
    // the caller may read (a project-scoped member sees their projects').
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let days = q.days.unwrap_or(7);
    if !matches!(days, 7 | 30) {
        return Err(ApiError::invalid_field(
            "days",
            "invalid_window",
            "Choose 7 or 30 days.",
        ));
    }
    let first = OffsetDateTime::now_utc().date() - Duration::days(i64::from(days - 1));
    let since = first.midnight().assume_utc();
    let resources = readable_resources(&state, &caller, org.id, Some(since)).await?;
    let rows = idb::analytics(&state.pool, org.id.as_uuid(), &resources, since).await?;
    let mut daily: Vec<BuildDay> = (0..days)
        .map(|i| BuildDay {
            date: (first + Duration::days(i64::from(i))).to_string(),
            stats: BuildStats::default(),
        })
        .collect();
    let mut summary = BuildStats::default();
    for row in &rows {
        match row.day {
            Some(day) => {
                if let Ok(i) = usize::try_from((day - first).whole_days())
                    && let Some(bucket) = daily.get_mut(i)
                {
                    bucket.stats = BuildStats::from(row);
                }
            }
            None => summary = BuildStats::from(row),
        }
    }
    Ok(Json(BuildAnalytics {
        days,
        summary,
        daily,
    }))
}
