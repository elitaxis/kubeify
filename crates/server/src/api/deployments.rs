//! Deployments: triggers (deploy, redeploy, rollback, restart, stop, start,
//! scale), history with config diffs, logs, cancellation, live events.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode};
use kubeify_core::authz::{self, Permission, Target};
use kubeify_core::deploy::spec::{ResourceKind, ResourceSpec};
use kubeify_core::deploy::{DeploymentState, Trigger};
use kubeify_core::{DeploymentId, Error as CoreError, ResourceId};
use kubeify_db::deploy::{self as db, Deployment, Resource};
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::deploy_controls::DeploymentRequestView;
use super::resources::{load_authorized, load_resource, resource_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditExempt, Mutation};
use crate::auth::live::{Need, REVOKED_CLOSE_CODE, StreamAuth, recheck_interval};
use crate::deploy::ops::{self, Request, resource_audit};
use crate::deploy::snapshot;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::http::origin;
use crate::state::AppState;

pub(crate) fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

/// One pipeline stage.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StageView {
    /// `queued`, `build`, `push`, `roll_out`, `healthy`.
    pub stage: String,
    /// `pending`, `running`, `succeeded`, `failed`, `skipped`, `cancelled`.
    pub state: String,
    /// Started.
    pub started_at: Option<String>,
    /// Finished.
    pub finished_at: Option<String>,
    /// Last message.
    pub message: String,
    /// `roll_out` only: the rollout as the agent reports it (live while it
    /// runs, the last report afterwards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout: Option<RolloutProgress>,
}

/// A rollout's live state (the `roll_out` stage of a deployment).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct RolloutProgress {
    /// How running replicas are replaced: `rolling` (new replicas pass the
    /// health gate before old ones stop), `stop_first` (old replicas stop
    /// first; see `reason`), or in Kubernetes mode `blue_green`/`canary`.
    #[serde(default)]
    pub strategy: Option<String>,
    /// Why `stop_first`: `database` (one server per data volume) or
    /// `host_network` (replicas hold the host's ports).
    #[serde(default)]
    pub reason: Option<String>,
    /// Current phase: `pull`, `pre_deploy`, `stop_old`, `start`, `health`,
    /// `switch`, `post_deploy`, `drain`, `healthy` (done). Absent until the
    /// agent reports.
    #[serde(default)]
    pub phase: Option<String>,
    /// The phase's last message.
    #[serde(default)]
    pub detail: Option<String>,
    /// Compose stacks: the service rolling out now.
    #[serde(default)]
    pub component: Option<String>,
    /// Compose stacks: its position (1-based) and the number of services.
    #[serde(default)]
    pub service_index: Option<u32>,
    /// Compose stacks: the number of services.
    #[serde(default)]
    pub service_count: Option<u32>,
    /// Replicas of the previous release when the rollout started (kept
    /// ones included).
    #[serde(default)]
    pub old_total: Option<u32>,
    /// Of those, still serving.
    #[serde(default)]
    pub old_serving: Option<u32>,
    /// New replicas this rollout starts.
    #[serde(default)]
    pub new_total: Option<u32>,
    /// Of those, past the health gate.
    #[serde(default)]
    pub new_healthy: Option<u32>,
}

/// A deployment.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Deployment)]
pub struct DeploymentView {
    /// ID.
    pub id: Uuid,
    /// Resource.
    pub resource_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Server.
    pub server_id: Uuid,
    /// Number (per resource).
    pub number: i32,
    /// What started it.
    pub trigger: Trigger,
    /// State.
    pub state: DeploymentState,
    /// Stages with timing.
    pub stages: Vec<StageView>,
    /// The release it runs (itself for deploy/redeploy/rollback).
    pub release_id: Uuid,
    /// The deployment whose snapshot was reused (redeploy, rollback).
    pub source_deployment_id: Option<Uuid>,
    /// Image as configured.
    pub image: Option<String>,
    /// Image pinned by digest (set once resolved or built).
    pub image_digest: Option<String>,
    /// Commit built (Git sources; pinned when the build fetched it).
    pub commit: Option<String>,
    /// The event that triggered it (GitHub push or pull request; with the
    /// GitHub web URL, `github.com` or a GitHub Enterprise Server); absent
    /// for manual deploys.
    pub origin: Option<kubeify_core::deploy::DeployOrigin>,
    /// Source type (`image`, `dockerfile`, `git`, `compose`).
    pub source_type: Option<String>,
    /// The builder the release's image was built with (`dockerfile` or
    /// `railpack`, as the build server reported it). `null` for image and
    /// compose sources and before the build ran; redeploys and rollbacks
    /// show their release's.
    pub builder: Option<crate::api::detect::DetectedBuilder>,
    /// Server the images were built on.
    pub build_server_id: Option<Uuid>,
    /// Images the build pushed (pinned references).
    pub built_images: Vec<String>,
    /// SHA-256 of the configuration snapshot.
    pub config_hash: String,
    /// Replicas.
    pub replicas: i32,
    /// Whether this is the resource's current release.
    pub current: bool,
    /// Whether a rollback to it is possible now: a successful release that
    /// is not the current one and whose images are still kept on the
    /// server or in the registry (`keep_images`).
    pub rollback_available: bool,
    /// Error code (failures).
    pub error_code: Option<String>,
    /// Error message (failures).
    pub error_message: Option<String>,
    /// After a failure: the previous release kept serving.
    pub kept_previous: bool,
    /// Rollout details (containers, steps).
    pub result: Option<Value>,
    /// The job running it (progress also streams at `/deployments/{id}/events`).
    pub job_id: Option<Uuid>,
    /// Who started it.
    pub requested_by: Option<Uuid>,
    /// Who started it (label).
    pub requested_label: String,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Duration in seconds (finished deployments).
    pub duration_seconds: Option<i64>,
}

pub(crate) fn view(
    d: &Deployment,
    current: Option<kubeify_core::DeploymentId>,
) -> Result<DeploymentView, ApiError> {
    Ok(DeploymentView {
        id: d.id.as_uuid(),
        resource_id: d.resource_id.as_uuid(),
        environment_id: d.environment_id.as_uuid(),
        server_id: d.server_id.as_uuid(),
        number: d.number,
        trigger: d.trigger()?,
        state: d.state()?,
        stages: serde_json::from_value(d.stages.clone()).unwrap_or_default(),
        release_id: d.release_id.unwrap_or(d.id).as_uuid(),
        source_deployment_id: d.source_deployment_id.map(|x| x.as_uuid()),
        image: d.image.clone(),
        image_digest: d.image_digest.clone(),
        commit: d.config["commit"].as_str().map(str::to_owned),
        origin: serde_json::from_value(d.config["origin"].clone()).ok(),
        source_type: d.config["source"]["type"].as_str().map(str::to_owned),
        builder: built_with(&d.config),
        // Only deploys (and build-only `kubeify build`s) build; redeploys
        // and rollbacks reuse a release.
        build_server_id: matches!(d.trigger()?, Trigger::Deploy | Trigger::Build)
            .then(|| d.config["build"]["server_id"].as_str())
            .flatten()
            .and_then(|s| Uuid::parse_str(s).ok()),
        built_images: matches!(d.trigger()?, Trigger::Deploy | Trigger::Build)
            .then(|| d.config["build"]["images"].as_array())
            .flatten()
            .map(|a| {
                a.iter()
                    .filter_map(|i| i["pinned"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        config_hash: d.config_hash.clone(),
        replicas: d.replicas,
        current: current == Some(d.id),
        rollback_available: false,
        error_code: d.error_code.clone(),
        error_message: d.error_message.clone(),
        kept_previous: d.kept_previous,
        result: d.result.clone(),
        job_id: d.job_id.map(|j| j.as_uuid()),
        requested_by: d.requested_by.map(|u| u.as_uuid()),
        requested_label: d.requested_label.clone(),
        created_at: d.created_at,
        started_at: d.started_at,
        finished_at: d.finished_at,
        duration_seconds: match (d.started_at, d.finished_at) {
            (Some(s), Some(f)) => Some((f - s).whole_seconds()),
            _ => None,
        },
    })
}

/// The builder of a snapshot's single built image (`config.build.images`,
/// the entry without a component). Builds from before Railpack recorded
/// none: they were Dockerfile builds.
fn built_with(config: &Value) -> Option<crate::api::detect::DetectedBuilder> {
    use crate::api::detect::DetectedBuilder;
    if !matches!(
        config["source"]["type"].as_str(),
        Some("git" | "dockerfile")
    ) {
        return None;
    }
    let main = config["build"]["images"]
        .as_array()?
        .iter()
        .find(|i| i["component"].as_str().is_none_or(str::is_empty))?;
    match main["builder"].as_str() {
        Some("railpack") => Some(DetectedBuilder::Railpack),
        Some("dockerfile") | None => Some(DetectedBuilder::Dockerfile),
        Some(_) => None,
    }
}

/// Options of a trigger.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TriggerRequest {
    /// Repeating a request with the same key returns the deployment it
    /// created instead of starting another.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Why: required with `override_freeze`; shown to approvers of a
    /// protected environment (at most 1000 characters).
    #[serde(default)]
    pub reason: Option<String>,
    /// Deploy despite an active freeze window (`deploy:override_freeze`;
    /// audited with the reason).
    #[serde(default)]
    pub override_freeze: bool,
    /// Deploy only: rebuild against updated base images — every base image
    /// is resolved from its registry again and no cached layers are used
    /// (a build's own cache is refreshed). Image sources ignore it: a
    /// deploy always resolves their tag again.
    #[serde(default)]
    pub refresh_base: bool,
}

/// An optional JSON body (empty = defaults).
fn optional_body(body: &[u8]) -> Result<TriggerRequest, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(TriggerRequest::default());
    }
    serde_json::from_slice(body)
        .map_err(|e| ApiError::invalid_field("body", "invalid_json", e.to_string()))
}

fn check_key(k: Option<&String>) -> Result<(), ApiError> {
    if let Some(k) = k
        && (k.is_empty() || k.len() > 200 || k.chars().any(char::is_control))
    {
        return Err(ApiError::invalid_field(
            "idempotency_key",
            "invalid_length",
            "1–200 printable characters",
        ));
    }
    Ok(())
}

async fn trigger(
    state: &AppState,
    caller: &Caller,
    resource_id: Uuid,
    permission: Permission,
    req: Request,
) -> Result<Response, ApiError> {
    check_key(req.idempotency_key.as_ref())?;
    let r = load_authorized(
        state,
        caller,
        ResourceId::from_uuid(resource_id),
        permission,
    )
    .await?;
    let project = tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| not_found("project", r.project_id))?;
    let env = tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| not_found("environment", r.environment_id))?;
    let outcome = ops::start(state, caller, &r, &project, &env, req).await?;
    let created = outcome.created();
    let mut resp = match outcome {
        ops::Outcome::Queued { deployment, .. } => {
            let fresh = db::get_resource(&state.pool, r.id).await?;
            let current = fresh.and_then(|x| x.current_deployment_id);
            (StatusCode::ACCEPTED, Json(view(&deployment, current)?)).into_response()
        }
        // Protected environment: the request waits for approval.
        ops::Outcome::AwaitingApproval { request, .. } => {
            let v = super::deploy_controls::request_view(state, caller, &request).await?;
            let location = format!("/api/v1/deployment-requests/{}", request.id);
            (
                StatusCode::CREATED,
                [(http::header::LOCATION, location)],
                Json(v),
            )
                .into_response()
        }
    };
    if !created {
        // An idempotent replay writes nothing.
        resp.extensions_mut().insert(AuditExempt);
    }
    Ok(resp)
}

macro_rules! trigger_endpoint {
    ($fn:ident, $path:literal, $op:literal, $perm:expr, $trig:expr, $perm_doc:literal, $doc:literal) => {
        #[doc = $doc]
        #[utoipa::path(
            post, path = $path, tag = "deployments", operation_id = $op,
            params(("resource_id" = Uuid, Path, description = "Resource ID")),
            request_body = TriggerRequest,
            responses(
                (status = 202, description = "Queued (or the deployment an idempotency key already created).", body = DeploymentView),
                (status = 201, description = "Protected environment: a deployment request now waits for approval (`Location`: the request). Deploy and rollback only.", body = DeploymentRequestView),
                (status = 403, description = $perm_doc, body = Problem, content_type = "application/problem+json"),
                (status = 409, description = "A deployment is in progress, or nothing to act on.", body = Problem, content_type = "application/problem+json"),
                (status = 412, description = "A freeze window is active (`reason: frozen`, `freeze_window`, `frozen_until`).", body = Problem, content_type = "application/problem+json"),
                (status = 422, description = "Invalid configuration (e.g. a variable reference cycle).", body = Problem, content_type = "application/problem+json"),
            ),
        )]
        pub async fn $fn(
            State(state): State<AppState>,
            caller: Caller,
            ApiPath(resource_id): ApiPath<Uuid>,
            body: axum::body::Bytes,
        ) -> Result<Response, ApiError> {
            let req = optional_body(&body)?;
            trigger(
                &state,
                &caller,
                resource_id,
                $perm,
                Request {
                    idempotency_key: req.idempotency_key,
                    reason: req.reason,
                    override_freeze: req.override_freeze,
                    refresh_base: req.refresh_base && matches!($trig, Trigger::Deploy),
                    ..Request::new($trig)
                },
            )
            .await
        }
    };
}

trigger_endpoint!(
    deploy_resource,
    "/api/v1/resources/{resource_id}/deploy",
    "deployResource",
    Permission::DeployCreate,
    Trigger::Deploy,
    "Missing deploy:create, or refused by a deploy control: `reason` is `policy_violation` (with `rule`), `source_not_allowed` (with `source`) or `quota_exceeded` (with `quota`).",
    "Deploys the current configuration (`deploy:create`): variables are resolved and the image tag is pinned to a digest; the rollout is health-gated and zero-downtime."
);
trigger_endpoint!(
    redeploy_resource,
    "/api/v1/resources/{resource_id}/redeploy",
    "redeployResource",
    Permission::DeployCreate,
    Trigger::Redeploy,
    "Missing deploy:create.",
    "Redeploys the current release with fresh containers (`deploy:create`): same image digest and configuration snapshot."
);
trigger_endpoint!(
    restart_resource,
    "/api/v1/resources/{resource_id}/restart",
    "restartResource",
    Permission::ResourceOperate,
    Trigger::Restart,
    "Missing resource:operate.",
    "Rolling restart of the current release (`resource:operate`), health-gated."
);
trigger_endpoint!(
    stop_resource,
    "/api/v1/resources/{resource_id}/stop",
    "stopResource",
    Permission::ResourceOperate,
    Trigger::Stop,
    "Missing resource:operate.",
    "Stops every replica (`resource:operate`); volumes and ports are kept."
);
trigger_endpoint!(
    start_resource,
    "/api/v1/resources/{resource_id}/start",
    "startResource",
    Permission::ResourceOperate,
    Trigger::Start,
    "Missing resource:operate.",
    "Starts the current release again (`resource:operate`)."
);

/// Roll back to a release.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    /// A previous successful deploy/redeploy/rollback of this resource.
    pub deployment_id: Uuid,
    /// Idempotency key.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Why (required with `emergency` or `override_freeze`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Roll back despite an active freeze window (`deploy:override_freeze`).
    #[serde(default)]
    pub override_freeze: bool,
    /// Emergency rollback (`deploy:emergency_rollback`): no approval in a
    /// protected environment and no freeze check; audited with the reason.
    #[serde(default)]
    pub emergency: bool,
}

/// Rolls back to a previous successful release (`deploy:rollback`): its
/// image digest and configuration snapshot (secrets included) are deployed
/// again as a new release.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/rollback", tag = "deployments", operation_id = "rollbackResource",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = RollbackRequest,
    responses(
        (status = 202, description = "Queued.", body = DeploymentView),
        (status = 201, description = "Protected environment: a deployment request now waits for approval.", body = DeploymentRequestView),
        (status = 403, description = "Missing deploy:rollback, or refused by a deploy control (`reason`).", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "A freeze window is active (`reason: frozen`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such deployment of this resource.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Not a successful release, outside the rollback window (its images were removed: see `rollback_available`), or a deployment is in progress.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn rollback_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RollbackRequest>,
) -> Result<Response, ApiError> {
    trigger(
        &state,
        &caller,
        resource_id,
        Permission::DeployRollback,
        Request {
            idempotency_key: req.idempotency_key,
            rollback_to: Some(DeploymentId::from_uuid(req.deployment_id)),
            reason: req.reason,
            override_freeze: req.override_freeze,
            emergency: req.emergency,
            ..Request::new(Trigger::Rollback)
        },
    )
    .await
}

/// Scale a resource.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScaleRequest {
    /// Replicas (0–50), all on the resource's server.
    pub replicas: u32,
    /// Idempotency key.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Result of a scale request.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScaleResponse {
    /// The new replica count.
    pub replicas: u32,
    /// The deployment applying it (absent when nothing is deployed yet:
    /// the next deploy uses the new count).
    pub deployment: Option<DeploymentView>,
}

/// Changes the replica count (`resource:operate`). With a running release
/// the difference is started (health-gated) or drained and stopped.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/scale", tag = "deployments", operation_id = "scaleResource",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = ScaleRequest,
    responses(
        (status = 202, description = "Queued (or stored for the next deploy).", body = ScaleResponse),
        (status = 403, description = "Missing resource:operate, or a quota would be exceeded (`reason: quota_exceeded`, `quota`).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A deployment is in progress.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid replica count.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn scale_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ScaleRequest>,
) -> Result<Response, ApiError> {
    if req.replicas > kubeify_core::deploy::spec::MAX_REPLICAS {
        return Err(ApiError::invalid_field(
            "replicas",
            "replicas_out_of_range",
            "between 0 and 50",
        ));
    }
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceOperate,
    )
    .await?;
    let mut spec: ResourceSpec = serde_json::from_value(r.spec.clone())
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    // One-click databases run a single server (one data directory), also
    // when the replicas are stored for a stopped database.
    if r.kind == ResourceKind::Database.as_str() && req.replicas > 1 {
        return Err(CoreError::Conflict("databases run a single replica".into()).into());
    }
    if spec.host_network && req.replicas > 1 {
        return Err(ApiError::invalid_field(
            "replicas",
            "replicas_with_host_network",
            "only one replica can use the host network",
        ));
    }
    if r.current_deployment_id.is_none() || r.desired_state == "stopped" {
        let before = spec.replicas;
        spec.replicas = req.replicas;
        let value =
            serde_json::to_value(&spec).map_err(|e| ApiError::from(CoreError::internal(e)))?;
        let mut m = Mutation::begin(&state.pool, &caller).await?;
        crate::deploy::controls::quota::enforce(m.conn(), &r, &spec, false).await?;
        db::set_spec(m.conn(), r.id, &value).await?;
        m.commit(AuditEntry::new("resource.scale", resource_audit(&r)).diff(
            Some(&serde_json::json!({"replicas": before})),
            Some(&serde_json::json!({"replicas": req.replicas})),
        ))
        .await?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(ScaleResponse {
                replicas: req.replicas,
                deployment: None,
            }),
        )
            .into_response());
    }
    check_key(req.idempotency_key.as_ref())?;
    let project = tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| not_found("project", r.project_id))?;
    let env = tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| not_found("environment", r.environment_id))?;
    let outcome = ops::start(
        &state,
        &caller,
        &r,
        &project,
        &env,
        Request {
            idempotency_key: req.idempotency_key,
            replicas: Some(req.replicas),
            ..Request::new(Trigger::Scale)
        },
    )
    .await?;
    let created = outcome.created();
    let deployment = match outcome.deployment() {
        Some(d) => Some(view(d, r.current_deployment_id)?),
        None => None,
    };
    let mut resp = (
        StatusCode::ACCEPTED,
        Json(ScaleResponse {
            replicas: req.replicas,
            deployment,
        }),
    )
        .into_response();
    if !created {
        resp.extensions_mut().insert(AuditExempt);
    }
    Ok(resp)
}

/// What a deploy would change.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeployPreview {
    /// Hash of the configuration a deploy would use now.
    pub config_hash: String,
    /// Hash of the current release (if any).
    pub current_config_hash: Option<String>,
    /// The release the diff is against (`null`: none yet). A client
    /// compares it with the resource's current release to tell whether the
    /// answer is still about the release that serves.
    pub current_deployment_id: Option<Uuid>,
    /// Whether deploying would change anything (besides re-resolving the
    /// image tag).
    pub changed: bool,
    /// Field-level diff (variable values only with `env:read`; secret
    /// values never). Git sources include `commit` (`before` → `after`,
    /// the commit the ref points to now).
    pub diff: Value,
    /// Why the commit could not be resolved now (no build server, auth,
    /// host key, ...); the diff then has no `commit`.
    pub commit_error: Option<String>,
}

/// Dry run (spec §10): the configuration diff a deploy would apply now,
/// against the current release (`resource:read`; variable values need
/// `env:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/deploy/preview", tag = "deployments", operation_id = "previewDeploy",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "The diff.", body = DeployPreview),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "The configuration does not resolve (e.g. a reference cycle).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn preview_deploy(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<DeployPreview>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    let project = tenancy::get_project(&state.pool, r.project_id)
        .await?
        .ok_or_else(|| not_found("project", r.project_id))?;
    let env = tenancy::get_environment(&state.pool, r.environment_id)
        .await?
        .ok_or_else(|| not_found("environment", r.environment_id))?;
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone())
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    let snap = snapshot::build(&state, &r, &spec, &project, &env, &caller.actor).await?;
    let mut after = snap.config;
    // Git sources: the commit a deploy would build now.
    let mut commit_error = None;
    if let (Some((url, git_ref)), Some(app)) =
        (crate::deploy::build::repository_of(&spec), r.server_id)
    {
        match crate::deploy::build::choose_builder(&state, &r, &spec, Some(app)).await {
            Ok(server) => {
                match crate::deploy::build::resolve(
                    &state,
                    &r,
                    server,
                    &url,
                    &git_ref,
                    Vec::new(),
                    None,
                )
                .await
                {
                    Ok(res) => after["commit"] = Value::String(res.commit),
                    Err((c, m)) => commit_error = Some(format!("{c}: {m}")),
                }
            }
            Err((c, m)) => commit_error = Some(format!("{c}: {m}")),
        }
    }
    let current = match r.current_deployment_id {
        Some(id) => db::get_deployment(&state.pool, id).await?,
        None => None,
    };
    let mut before = current.as_ref().map_or(Value::Null, |d| d.config.clone());
    // The digest and build results are resolved at deploy time; compare
    // like with like.
    if let Some(b) = before.as_object_mut() {
        b.insert("image_digest".into(), Value::Null);
        b.remove("build");
        b.remove("compose");
        if commit_error.is_some() {
            b.insert("commit".into(), Value::Null);
        }
    }
    let mut diff = snapshot::diff(&before, &after);
    // An inline compose file: what changes per service (a repository
    // file is read when the build runs).
    if let Some(services) = &snap.compose_services {
        let previous: Vec<Value> = current
            .as_ref()
            .and_then(|d| d.config["compose"]["services"].as_array().cloned())
            .unwrap_or_default();
        let changes = snapshot::compose_diff(&previous, services);
        if !changes.is_empty()
            && let Some(o) = diff.as_object_mut()
        {
            o.insert("compose".into(), Value::Array(changes));
        }
    }
    let can_read_env =
        authz::authorize(&caller.actor, Permission::EnvRead, &resource_target(&r)).is_ok();
    if !can_read_env {
        strip_values(&mut diff);
    }
    let before_hash = (!before.is_null()).then(|| snapshot::hash_config(&before));
    let after_hash = snapshot::hash_config(&after);
    Ok(Json(DeployPreview {
        changed: before_hash.as_deref() != Some(after_hash.as_str()),
        config_hash: after_hash,
        current_deployment_id: current.as_ref().map(|d| d.id.as_uuid()),
        current_config_hash: current.map(|d| d.config_hash),
        diff,
        commit_error,
    }))
}

pub(crate) fn strip_values(diff: &mut Value) {
    if let Some(vars) = diff.get_mut("variables").and_then(Value::as_array_mut) {
        for v in vars {
            if let Some(o) = v.as_object_mut() {
                o.remove("before");
                o.remove("after");
            }
        }
    }
}

/// History cursor.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeploymentListQuery {
    /// Only deployments numbered below this (paging).
    #[serde(default)]
    pub before: Option<i32>,
    /// Page size (1–100, default 25).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// A page of deployments.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentList {
    /// Newest first.
    pub items: Vec<DeploymentView>,
    /// Cursor for the next page.
    pub next_before: Option<i32>,
}

/// A resource's deployment history, newest first (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/deployments", tag = "deployments", operation_id = "listDeployments",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), DeploymentListQuery),
    responses(
        (status = 200, description = "Deployments.", body = DeploymentList),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_deployments(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<DeploymentListQuery>,
) -> Result<Json<DeploymentList>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    let limit = q.limit.unwrap_or(25).clamp(1, 100);
    let rows = db::list_deployments(&state.pool, r.id, q.before, limit).await?;
    let next_before = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|d| d.number))
        .flatten();
    let available = crate::deploy::retention::rollback_available(&state, &r).await?;
    let items = rows
        .iter()
        .map(|d| {
            let mut v = view(d, r.current_deployment_id)?;
            v.rollback_available = !v.current && available.contains(&d.id);
            Ok(v)
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(DeploymentList { items, next_before }))
}

async fn load_deployment(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<(Deployment, Resource), ApiError> {
    let d = db::get_deployment(&state.pool, DeploymentId::from_uuid(id))
        .await?
        .ok_or_else(|| not_found("deployment", id))?;
    let r = load_resource(state, caller, d.resource_id, false).await?;
    caller.authorize(permission, &resource_target(&r))?;
    Ok((d, r))
}

/// A deployment with its configuration snapshot.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentDetail {
    /// The deployment.
    pub deployment: DeploymentView,
    /// Its configuration snapshot (spec, placement, ports, volumes, files;
    /// variables with non-secret values when the caller has `env:read`,
    /// names and flags only otherwise; secret values never).
    pub config: Value,
}

/// Fetches a deployment with its snapshot (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/deployments/{deployment_id}", tag = "deployments", operation_id = "getDeployment",
    params(("deployment_id" = Uuid, Path, description = "Deployment ID")),
    responses(
        (status = 200, description = "The deployment.", body = DeploymentDetail),
        (status = 404, description = "No such deployment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_deployment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(deployment_id): ApiPath<Uuid>,
) -> Result<Json<DeploymentDetail>, ApiError> {
    let (d, r) = load_deployment(&state, &caller, deployment_id, Permission::ResourceRead).await?;
    let mut config = d.config.clone();
    if authz::authorize(&caller.actor, Permission::EnvRead, &resource_target(&r)).is_err()
        && let Some(vars) = config.get_mut("variables").and_then(Value::as_array_mut)
    {
        for v in vars {
            if let Some(o) = v.as_object_mut() {
                o.remove("value");
            }
        }
    }
    let mut deployment = view(&d, r.current_deployment_id)?;
    deployment.rollback_available = !deployment.current
        && crate::deploy::retention::rollback_available(&state, &r)
            .await?
            .contains(&d.id);
    Ok(Json(DeploymentDetail { deployment, config }))
}

/// A commit status Kubeify reports to GitHub for a deployment.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CommitStatusView {
    /// `owner/name`.
    pub repository: String,
    /// Commit.
    pub sha: String,
    /// Status context (`kubeify/<project>/<environment>/<resource>`).
    pub context: String,
    /// What Kubeify reports (`pending`, `success`, `failure`, `error`).
    pub state: String,
    /// Its description.
    pub description: String,
    /// What GitHub last accepted (`null`: not reported yet).
    pub reported_state: Option<String>,
    /// When.
    #[serde(with = "time::serde::rfc3339::option")]
    pub reported_at: Option<OffsetDateTime>,
    /// Why the last report failed.
    pub last_error: Option<String>,
    /// The commit on GitHub (the app's web URL).
    pub commit_url: Option<String>,
}

/// Commit statuses of a deployment.
#[derive(Debug, Serialize, ToSchema)]
pub struct CommitStatusList {
    /// Statuses (one per repository and context).
    pub items: Vec<CommitStatusView>,
}

/// The commit statuses Kubeify reports to GitHub for a deployment and
/// what GitHub last accepted (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/deployments/{deployment_id}/commit-statuses", tag = "deployments", operation_id = "listDeploymentCommitStatuses",
    params(("deployment_id" = Uuid, Path, description = "Deployment ID")),
    responses(
        (status = 200, description = "Statuses (empty for deployments not from GitHub).", body = CommitStatusList),
        (status = 404, description = "No such deployment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_commit_statuses(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(deployment_id): ApiPath<Uuid>,
) -> Result<Json<CommitStatusList>, ApiError> {
    let (d, _) = load_deployment(&state, &caller, deployment_id, Permission::ResourceRead).await?;
    let mut items = Vec::new();
    for s in kubeify_db::github::statuses_of_deployment(&state.pool, d.id).await? {
        let web = match kubeify_db::github::get_installation(&state.pool, s.installation_ref)
            .await?
        {
            Some(i) if i.org_id == d.org_id => kubeify_db::github::get_app(&state.pool, i.app_ref)
                .await?
                .map(|a| a.web_url),
            _ => None,
        };
        items.push(CommitStatusView {
            commit_url: web.map(|w| {
                format!(
                    "{}/{}/commit/{}",
                    w.trim_end_matches('/'),
                    s.repository,
                    s.sha
                )
            }),
            repository: s.repository,
            sha: s.sha,
            context: s.context,
            state: s.desired_state,
            description: s.desired_description,
            reported_state: s.reported_state,
            reported_at: s.reported_at,
            last_error: s.last_error,
        });
    }
    Ok(Json(CommitStatusList { items }))
}

/// Diff target.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DiffQuery {
    /// Compare with this deployment (default: the release before it).
    #[serde(default)]
    pub against: Option<Uuid>,
}

/// A configuration diff between two deployments.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeploymentDiff {
    /// The older deployment (absent for a first release).
    pub from: Option<Uuid>,
    /// This deployment.
    pub to: Uuid,
    /// Field-level changes.
    pub diff: Value,
}

/// What changed between a deployment and the previous release (or
/// `against`) (`resource:read`; variable values need `env:read`, secret
/// values are never shown).
#[utoipa::path(
    get, path = "/api/v1/deployments/{deployment_id}/diff", tag = "deployments", operation_id = "diffDeployment",
    params(("deployment_id" = Uuid, Path, description = "Deployment ID"), DiffQuery),
    responses(
        (status = 200, description = "The diff.", body = DeploymentDiff),
        (status = 404, description = "No such deployment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn diff_deployment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(deployment_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<DiffQuery>,
) -> Result<Json<DeploymentDiff>, ApiError> {
    let (d, r) = load_deployment(&state, &caller, deployment_id, Permission::ResourceRead).await?;
    let other = match q.against {
        Some(id) => Some(
            db::get_deployment(&state.pool, DeploymentId::from_uuid(id))
                .await?
                .filter(|x| x.resource_id == d.resource_id)
                .ok_or_else(|| not_found("deployment", id))?,
        ),
        None => db::successful_releases(&state.pool, d.resource_id, 200)
            .await?
            .into_iter()
            .find(|x| x.number < d.number),
    };
    let mut diff = snapshot::diff(
        &other.as_ref().map_or(Value::Null, |o| o.config.clone()),
        &d.config,
    );
    if authz::authorize(&caller.actor, Permission::EnvRead, &resource_target(&r)).is_err() {
        strip_values(&mut diff);
    }
    Ok(Json(DeploymentDiff {
        from: other.map(|o| o.id.as_uuid()),
        to: d.id.as_uuid(),
        diff,
    }))
}

/// Log cursor.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LogQuery {
    /// Lines after this sequence number.
    #[serde(default)]
    pub after: Option<i32>,
    /// At most this many lines (1–5000, default 1000).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// A deployment log line (OpenAPI: `DeploymentLogLine`).
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = DeploymentLogLine)]
pub struct LogLineView {
    /// Sequence number.
    pub seq: i32,
    /// `system`, `stdout`, `stderr`.
    pub stream: String,
    /// Text (secret values masked by the agent).
    pub line: String,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// Deployment log lines (OpenAPI: `DeploymentLogPage`).
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = DeploymentLogPage)]
pub struct LogPage {
    /// Lines.
    pub items: Vec<LogLineView>,
    /// Pass as `after` for more.
    pub next_after: i32,
}

/// A deployment's log (`log:read`).
#[utoipa::path(
    get, path = "/api/v1/deployments/{deployment_id}/logs", tag = "deployments", operation_id = "deploymentLogs",
    params(("deployment_id" = Uuid, Path, description = "Deployment ID"), LogQuery),
    responses(
        (status = 200, description = "Lines.", body = LogPage),
        (status = 403, description = "Missing log:read.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such deployment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn deployment_logs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(deployment_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<LogQuery>,
) -> Result<Json<LogPage>, ApiError> {
    let (d, _) = load_deployment(&state, &caller, deployment_id, Permission::LogRead).await?;
    let after = q.after.unwrap_or(0).max(0);
    let lines = db::logs_after(
        &state.pool,
        d.id,
        after,
        q.limit.unwrap_or(1000).clamp(1, 5000),
    )
    .await?;
    let next_after = lines.last().map_or(after, |l| l.seq);
    Ok(Json(LogPage {
        items: lines
            .into_iter()
            .map(|l| LogLineView {
                seq: l.seq,
                stream: l.stream,
                line: l.line,
                at: l.at,
            })
            .collect(),
        next_after,
    }))
}

/// Cancels a queued or running deployment (`deploy:cancel`). A rollout is
/// cancelled until traffic switched; the previous release keeps serving.
#[utoipa::path(
    post, path = "/api/v1/deployments/{deployment_id}/cancel", tag = "deployments", operation_id = "cancelDeployment",
    params(("deployment_id" = Uuid, Path, description = "Deployment ID")),
    responses(
        (status = 202, description = "Cancellation requested (or done).", body = DeploymentView),
        (status = 403, description = "Missing deploy:cancel.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already finished.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_deployment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(deployment_id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<DeploymentView>), ApiError> {
    let (d, r) = load_deployment(&state, &caller, deployment_id, Permission::DeployCancel).await?;
    if d.state()?.is_terminal() {
        return Err(
            CoreError::Conflict(format!("deployment #{} already {}", d.number, d.state)).into(),
        );
    }
    // Record the request first (the audit entry must not depend on the
    // job's timing).
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new("deployment.cancel", resource_audit(&r))
                .metadata(serde_json::json!({"deployment_id": d.id, "number": d.number})),
        )
        .await?;
    crate::deploy::job::cancel(&state, &d).await?;
    let fresh = db::get_deployment(&state.pool, d.id)
        .await?
        .ok_or_else(|| not_found("deployment", d.id))?;
    Ok((
        StatusCode::ACCEPTED,
        Json(view(&fresh, r.current_deployment_id)?),
    ))
}

/// A message on a deployment's event stream.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeploymentStreamMessage {
    /// The deployment as it is now (first message, and after changes).
    Snapshot {
        /// The deployment.
        deployment: Box<DeploymentView>,
    },
    /// New log lines.
    Logs {
        /// Lines.
        lines: Vec<LogLineView>,
    },
    /// Job progress (percent, message).
    Progress {
        /// Percent.
        percent: Option<i16>,
        /// Message.
        message: Option<String>,
    },
}

/// Live events of a deployment over WebSocket (`resource:read`; log lines
/// need `log:read`): a snapshot, then progress, log lines and state
/// changes, closing once the deployment finished. Same-origin rules as
/// `/jobs/{id}/events`.
#[utoipa::path(
    get, path = "/api/v1/deployments/{deployment_id}/events", tag = "deployments", operation_id = "deploymentEvents",
    params(("deployment_id" = Uuid, Path, description = "Deployment ID")),
    responses(
        (status = 101, description = "Switching to WebSocket; messages are `DeploymentStreamMessage` JSON text frames."),
        (status = 403, description = "Cross-origin handshake.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such deployment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn deployment_events(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(deployment_id): ApiPath<Uuid>,
    headers: HeaderMap,
    crate::auth::session::MaybeSession(session): crate::auth::session::MaybeSession,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    let public = state.config.server.public_base_url.as_deref();
    let allowed = if session.is_some() {
        origin::allowed_strict(&headers, public, state.auth.insecure_cookies)
    } else {
        origin::allowed(&headers, public, state.auth.insecure_cookies)
    };
    if !allowed {
        return Err(ApiError::new(
            kubeify_core::ErrorCode::PermissionDenied,
            "WebSocket connections are only accepted from the Kubeify dashboard's own origin.",
        ));
    }
    let ws = ws.map_err(|r| ApiError::http(r.status(), Some(r.body_text())))?;
    let (d, r) = load_deployment(&state, &caller, deployment_id, Permission::ResourceRead).await?;
    let target = resource_target(&r);
    let logs = authz::authorize(&caller.actor, Permission::LogRead, &target).is_ok();
    let auth = StreamAuth::new(
        &caller,
        session.as_ref().map(|s| s.id),
        Need::Permission(Permission::ResourceRead, target),
    );
    Ok(ws.on_upgrade(move |socket| {
        stream(
            socket,
            state,
            d.id,
            r.current_deployment_id,
            logs.then_some(target),
            auth,
        )
    }))
}

async fn send(socket: &mut WebSocket, msg: &DeploymentStreamMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(t) => socket.send(Message::Text(t.into())).await.is_ok(),
        Err(_) => false,
    }
}

async fn stream(
    mut socket: WebSocket,
    state: AppState,
    id: DeploymentId,
    current: Option<DeploymentId>,
    mut logs: Option<Target>,
    mut auth: StreamAuth,
) {
    let _open = state.metrics.websocket();
    let mut events = state.events.subscribe();
    let mut after = 0;
    let mut last: Option<(String, Value)> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut recheck = tokio::time::interval(recheck_interval(&state));
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    recheck.reset();
    loop {
        let Ok(Some(d)) = db::get_deployment(&state.pool, id).await else {
            break;
        };
        let key = (d.state.clone(), d.stages.clone());
        if last.as_ref() != Some(&key) {
            last = Some(key);
            let Ok(v) = view(&d, current) else { break };
            if !send(
                &mut socket,
                &DeploymentStreamMessage::Snapshot {
                    deployment: Box::new(v),
                },
            )
            .await
            {
                return;
            }
        }
        if logs.is_some()
            && let Ok(lines) = db::logs_after(&state.pool, id, after, 500).await
            && !lines.is_empty()
        {
            after = lines.last().map_or(after, |l| l.seq);
            let lines = lines
                .into_iter()
                .map(|l| LogLineView {
                    seq: l.seq,
                    stream: l.stream,
                    line: l.line,
                    at: l.at,
                })
                .collect();
            if !send(&mut socket, &DeploymentStreamMessage::Logs { lines }).await {
                return;
            }
        }
        if d.state().is_ok_and(DeploymentState::is_terminal) {
            break;
        }
        tokio::select! {
            () = state.shutdown.cancelled() => break,
            incoming = socket.recv() => match incoming {
                None | Some(Err(_) | Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            },
            ev = events.recv() => match ev {
                Ok(e) if Some(e.job_id()) == d.job_id => {
                    if let kubeify_db::queue::JobEvent::Progress { percent, message, .. } = &*e
                        && !send(&mut socket, &DeploymentStreamMessage::Progress {
                            percent: percent.map(i16::from),
                            message: Some(message.clone()),
                        }).await
                    {
                        return;
                    }
                }
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => break,
            },
            _ = tick.tick() => {}
            _ = recheck.tick() => {
                match auth.recheck_actor(&state).await {
                    Err(why) => {
                        let _ = socket
                            .send(Message::Close(Some(CloseFrame {
                                code: REVOKED_CLOSE_CODE,
                                reason: why.into(),
                            })))
                            .await;
                        return;
                    }
                    // Log lines stop (the stream stays) once `log:read` is gone.
                    Ok(Some(actor)) => {
                        if logs.as_ref().is_some_and(|t| {
                            authz::authorize(&actor, Permission::LogRead, t).is_err()
                        }) {
                            logs = None;
                        }
                    }
                    Ok(None) => {}
                }
            }
        }
    }
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: 1000,
            reason: "deployment finished".into(),
        })))
        .await;
}

#[cfg(test)]
mod tests {
    use super::built_with;
    use crate::api::detect::DetectedBuilder;
    use serde_json::json;

    #[test]
    fn the_builder_comes_from_the_build() {
        let built = |source: &str, images: serde_json::Value| {
            built_with(&json!({"source": {"type": source}, "build": {"images": images}}))
        };
        assert_eq!(
            built("git", json!([{"component": "", "builder": "railpack"}])),
            Some(DetectedBuilder::Railpack)
        );
        assert_eq!(
            built(
                "dockerfile",
                json!([{"component": "", "builder": "dockerfile"}])
            ),
            Some(DetectedBuilder::Dockerfile)
        );
        // Built before builders were recorded: a Dockerfile build.
        assert_eq!(
            built("git", json!([{"component": "", "pinned": "r/x@sha256:1"}])),
            Some(DetectedBuilder::Dockerfile)
        );
        // Not built yet, compose stacks and images: none.
        assert_eq!(built_with(&json!({"source": {"type": "git"}})), None);
        assert_eq!(
            built(
                "compose",
                json!([{"component": "web", "builder": "dockerfile"}])
            ),
            None
        );
        assert_eq!(built("image", json!([])), None);
    }
}
