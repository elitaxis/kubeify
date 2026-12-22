//! Vulnerabilities of deployed images (decisions n71, n72): a resource's
//! Security tab, an environment's per-resource counts (canvas badges), a
//! rescan, and the instance's scanning policy.
//!
//! Reads need `resource:read`; a rescan needs `resource:operate`; the
//! policy is read like the server pool and changed with
//! `instance:servers`. Rebuilding against updated base images is a normal
//! deploy with `refresh_base` (`POST /resources/{id}/deploy`).

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, Permission, authorize_pool_read};
use kubeify_core::vulnscan::{Counts, Finding, Summary};
use kubeify_core::{EnvironmentId, Error as CoreError, ResourceId};
use kubeify_db::vulnscan as db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::load_environment;
use super::resources::load_authorized;
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;
use crate::vulnscan::{self, release_images};

// --------------------------------------------------------------- policy

/// The instance's image scanning policy.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[schema(as = VulnerabilityScanPolicy)]
#[serde(deny_unknown_fields)]
pub struct PolicyView {
    /// Scan deployed images (after each deploy and on schedule). Each
    /// server keeps a vulnerability database of about 2 GB (another 1.5 GB
    /// once an image has Java archives).
    pub enabled: bool,
    /// Scan every running image again this often, hours (6 to 720): new
    /// vulnerabilities are published against unchanged images.
    pub interval_hours: i32,
}

/// The scanning policy.
#[utoipa::path(
    get, path = "/api/v1/vulnerability-scanning/policy", tag = "vulnerabilities", operation_id = "getVulnerabilityScanPolicy",
    responses((status = 200, description = "The policy.", body = PolicyView)),
)]
pub async fn get_policy(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<PolicyView>, ApiError> {
    authorize_pool_read(&caller.actor).map_err(|d| ApiError::from(CoreError::from(d)))?;
    let p = db::policy(&state.pool).await?;
    Ok(Json(PolicyView {
        enabled: p.enabled,
        interval_hours: p.interval_hours,
    }))
}

/// Changes the scanning policy (`instance:servers`).
#[utoipa::path(
    put, path = "/api/v1/vulnerability-scanning/policy", tag = "vulnerabilities", operation_id = "setVulnerabilityScanPolicy",
    request_body = PolicyView,
    responses(
        (status = 200, description = "Updated.", body = PolicyView),
        (status = 422, description = "Out of range.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_policy(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<PolicyView>,
) -> Result<Json<PolicyView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    if !(6..=720).contains(&req.interval_hours) {
        return Err(ApiError::invalid_field(
            "interval_hours",
            "out_of_range",
            "Choose a duration from 6 hours to 30 days.",
        ));
    }
    let before = db::policy(&state.pool).await?;
    let mut mu = Mutation::begin(&state.pool, &caller).await?;
    db::set_policy(
        mu.conn(),
        req.enabled,
        req.interval_hours,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?;
    mu.commit(
        AuditEntry::new(
            "vulnerability_scanning.policy.update",
            AuditTarget::instance("vulnerability_scan_policy", None, "Vulnerability scanning"),
        )
        .diff(
            Some(&json!({"enabled": before.enabled, "interval_hours": before.interval_hours})),
            Some(&json!(req)),
        ),
    )
    .await?;
    Ok(Json(req))
}

// ------------------------------------------------------------- resource

/// The scan of one image of a release.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ImageVulnerabilities)]
pub struct ImageView {
    /// Compose service (`null` for the main image).
    pub component: Option<String>,
    /// Pinned reference.
    pub image: String,
    /// `sha256:…`.
    pub digest: String,
    /// `pending` (never scanned yet), `ok`, `unavailable` (no database,
    /// agent too old, not enough disk, server offline: try later),
    /// `failed`.
    pub state: String,
    /// Why not `ok`, when known: `agent_outdated` (the scanner needs a
    /// newer agent on the server), `server_offline`.
    pub reason: Option<String>,
    /// The platform of the image scanned on the resource's server
    /// (`linux/arm64/v8`).
    pub platform: Option<String>,
    /// A scan is queued or running.
    pub scanning: bool,
    /// Why it is unavailable or failed (counts are then the last known).
    pub error: Option<String>,
    /// Last scan.
    #[serde(with = "time::serde::rfc3339::option")]
    pub scanned_at: Option<OffsetDateTime>,
    /// When the vulnerability database it used was built.
    #[serde(with = "time::serde::rfc3339::option")]
    pub database_updated_at: Option<OffsetDateTime>,
    /// Scanner and version (`trivy 0.76.2`).
    pub scanner: Option<String>,
    /// The image's operating system.
    pub os: Option<String>,
    /// Distinct vulnerabilities by severity.
    pub counts: Counts,
    /// Those with a fixed version available.
    pub fixable: Counts,
    /// Most severe first (fixable first within a severity).
    pub findings: Vec<Finding>,
    /// Findings not listed.
    pub more_findings: u32,
}

/// How to pick up fixes: rebuild (built images, with updated base images)
/// or redeploy (image sources: the tag is resolved again).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = VulnerabilityFixAction)]
pub enum FixAction {
    /// `POST /resources/{id}/deploy` with `refresh_base: true`.
    Rebuild,
    /// `POST /resources/{id}/deploy`.
    Redeploy,
}

/// Vulnerabilities of a resource's current release.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ResourceVulnerabilities)]
pub struct ResourceView {
    /// `ok`; `pending`, `unavailable` or `failed` (the first image that is
    /// not `ok`); `disabled` (scanning is off), `kubernetes` (images of
    /// Kubernetes deployments are not scanned), `no_release` (never
    /// deployed), `no_images` (no image pinned by digest).
    pub state: String,
    /// A scan is queued or running.
    pub scanning: bool,
    /// The release scanned.
    pub deployment_id: Option<Uuid>,
    /// Sums over the images.
    pub counts: Counts,
    /// Fixable, summed over the images.
    pub fixable: Counts,
    /// Newest scan of any image.
    #[serde(with = "time::serde::rfc3339::option")]
    pub scanned_at: Option<OffsetDateTime>,
    /// Per image.
    pub images: Vec<ImageView>,
    /// How fixes are picked up (`null` when nothing is fixable).
    pub fix_action: Option<FixAction>,
}

fn fix_action(config: &Value) -> FixAction {
    let built_source = matches!(
        config["source"]["type"].as_str(),
        Some("git" | "dockerfile")
    );
    let built_service = config["compose"]["services"]
        .as_array()
        .is_some_and(|a| a.iter().any(|s| s["built"].as_bool() == Some(true)));
    if built_source || built_service {
        FixAction::Rebuild
    } else {
        FixAction::Redeploy
    }
}

fn empty(state: &str) -> ResourceView {
    ResourceView {
        state: state.into(),
        scanning: false,
        deployment_id: None,
        counts: Counts::default(),
        fixable: Counts::default(),
        scanned_at: None,
        images: Vec::new(),
        fix_action: None,
    }
}

async fn resource_view(state: &AppState, resource: Uuid) -> Result<ResourceView, ApiError> {
    if !db::policy(&state.pool).await?.enabled {
        return Ok(empty("disabled"));
    }
    let releases = db::current_releases(&state.pool, None, Some(resource)).await?;
    let Some(r) = releases.into_iter().next() else {
        return Ok(empty("no_release"));
    };
    if vulnscan::is_kubernetes(&r.config) {
        return Ok(ResourceView {
            deployment_id: Some(r.deployment_id),
            ..empty("kubernetes")
        });
    }
    let imgs = release_images(r.image_digest.as_deref(), &r.config);
    if imgs.is_empty() {
        return Ok(ResourceView {
            deployment_id: Some(r.deployment_id),
            ..empty("no_images")
        });
    }
    let digests: Vec<String> = imgs.iter().map(|i| i.digest.clone()).collect();
    // As the release's server runs them (the platform image its containers
    // use of a multi-platform digest).
    let scans = db::scans(&state.pool, r.server_id, &digests).await?;
    let mut view = ResourceView {
        deployment_id: Some(r.deployment_id),
        ..empty("ok")
    };
    let mut first_problem: Option<String> = None;
    for img in imgs {
        let scan = scans.iter().find(|s| s.image_digest == img.digest);
        let summary: Summary = scan
            .and_then(|s| serde_json::from_value(s.summary.clone()).ok())
            .unwrap_or_default();
        let st = scan.map_or_else(|| "pending".to_owned(), |s| s.state.clone());
        let scanning = scan.is_none_or(|s| s.requested_at.is_some());
        if st != "ok" && first_problem.is_none() {
            first_problem = Some(st.clone());
        }
        view.scanning |= scanning;
        view.counts.merge(&summary.counts);
        view.fixable.merge(&summary.fixable);
        let scanned_at = scan.and_then(|s| s.scanned_at);
        view.scanned_at = view.scanned_at.max(scanned_at);
        view.images.push(ImageView {
            component: (!img.component.is_empty()).then_some(img.component),
            image: img.reference,
            digest: img.digest,
            state: st,
            reason: scan.and_then(|s| s.reason.clone()),
            platform: scan.and_then(|s| s.platform.clone()),
            scanning,
            error: scan.and_then(|s| s.error.clone()),
            scanned_at,
            database_updated_at: scan.and_then(|s| s.db_updated_at),
            scanner: scan
                .and_then(|s| s.scanner_version.clone())
                .map(|v| format!("trivy {v}")),
            os: summary.os,
            counts: summary.counts,
            fixable: summary.fixable,
            findings: summary.findings,
            more_findings: summary.more_findings,
        });
    }
    if let Some(p) = first_problem {
        view.state = p;
    }
    if view.fixable.total() > 0 {
        view.fix_action = Some(fix_action(&r.config));
    }
    Ok(view)
}

/// Vulnerabilities in the images of a resource's current release
/// (`resource:read`): counts by severity, fixable counts, the most severe
/// findings with package, installed and fixed version, and when it was
/// last scanned.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/vulnerabilities", tag = "vulnerabilities", operation_id = "getResourceVulnerabilities",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "The scan results.", body = ResourceView),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ResourceView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    Ok(Json(resource_view(&state, r.id.as_uuid()).await?))
}

/// Scans the images of a resource's current release again
/// (`resource:operate`). The scan runs on the resource's server in the
/// background, one scan at a time per server.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/vulnerabilities/scan", tag = "vulnerabilities", operation_id = "scanResourceVulnerabilities",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 202, description = "Queued.", body = ResourceView),
        (status = 403, description = "Missing resource:operate.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Scanning is off, never deployed, or a Kubernetes deployment.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn scan_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<ResourceView>), ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceOperate,
    )
    .await?;
    let n = vulnscan::request_resource(&state, r.id.as_uuid()).await?;
    let mu = Mutation::begin(&state.pool, &caller).await?;
    mu.commit(
        AuditEntry::new("vulnerability.scan_request", resource_audit(&r))
            .metadata(json!({"images": n})),
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(resource_view(&state, r.id.as_uuid()).await?),
    ))
}

/// Fixable critical and high vulnerabilities of one resource.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ResourceVulnerabilityCount)]
pub struct CountView {
    /// Resource.
    pub resource_id: Uuid,
    /// Fixable critical.
    pub fixable_critical: u32,
    /// Fixable high.
    pub fixable_high: u32,
}

/// Resources with fixable critical or high vulnerabilities.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = EnvironmentVulnerabilities)]
pub struct EnvironmentView {
    /// Resources the caller may read, with any.
    pub items: Vec<CountView>,
}

/// Resources of an environment whose current release has fixable critical
/// or high vulnerabilities (only resources the caller may read).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/vulnerabilities", tag = "vulnerabilities", operation_id = "listEnvironmentVulnerabilities",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "Resources with fixable critical or high vulnerabilities.", body = EnvironmentView),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_environment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<EnvironmentView>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    if !db::policy(&state.pool).await?.enabled {
        return Ok(Json(EnvironmentView { items: Vec::new() }));
    }
    let items =
        vulnscan::fixable_critical_high(&state, &caller.actor, env.org_id, Some(env.id.as_uuid()))
            .await?
            .into_iter()
            .map(|e| CountView {
                resource_id: e.resource_id,
                fixable_critical: e.fixable.critical,
                fixable_high: e.fixable.high,
            })
            .collect();
    Ok(Json(EnvironmentView { items }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_images_rebuild_and_image_sources_redeploy() {
        assert_eq!(
            fix_action(&json!({"source": {"type": "git"}})),
            FixAction::Rebuild
        );
        assert_eq!(
            fix_action(&json!({"source": {"type": "image"}})),
            FixAction::Redeploy
        );
        assert_eq!(
            fix_action(
                &json!({"source": {"type": "compose"}, "compose": {"services": [{"built": true}]}})
            ),
            FixAction::Rebuild
        );
        assert_eq!(
            fix_action(
                &json!({"source": {"type": "compose"}, "compose": {"services": [{"built": false}]}})
            ),
            FixAction::Redeploy
        );
    }
}
