//! Image updates of a resource (decision n68): the opt-in watch of its
//! image tags, its last check and a manual check.

use axum::Json;
use axum::extract::State;
use kubeify_core::ResourceId;
use kubeify_core::authz::Permission;
use kubeify_core::deploy::spec::{ResourceSpec, Source};
use kubeify_core::validate::ImageRef;
use kubeify_db::deploy::{self as db, Resource};
use kubeify_db::image_updates as watches;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::deployments::not_found;
use super::resources::{load_authorized, resource_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, Mutation};
use crate::deploy::image_updates::{
    self as iu, DEFAULT_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS, MIN_INTERVAL_SECONDS,
};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

/// One image the watch follows.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchedImageView {
    /// Compose stacks: the service.
    pub service: Option<String>,
    /// The reference as configured (a tag).
    pub image: String,
    /// The digest the current release runs.
    pub current_digest: Option<String>,
    /// The digest the tag pointed at in the last check.
    pub latest_digest: Option<String>,
}

/// A resource's image updates.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ImageUpdatesView {
    /// Roll out new digests of the watched tags automatically.
    pub enabled: bool,
    /// Minutes between checks (each check is jittered by up to a tenth).
    pub interval_minutes: u32,
    /// Whether anything can be watched (an image by tag, or compose
    /// services pulling images by tag, of a deployed release).
    pub eligible: bool,
    /// Why not (when `eligible` is false).
    pub ineligible_reason: Option<String>,
    /// What is watched.
    pub images: Vec<WatchedImageView>,
    /// The last check.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_checked_at: Option<OffsetDateTime>,
    /// The next check (while enabled).
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_check_at: Option<OffsetDateTime>,
    /// `up_to_date`, `update_found`, `waiting`, `skipped` (its deployment
    /// did not run: the configuration changed after the check),
    /// `not_eligible` or `error`.
    pub last_result: Option<String>,
    /// What the last check found or why it failed.
    pub last_message: Option<String>,
    /// The deployment the last update started.
    pub last_deployment_id: Option<Uuid>,
}

/// Changes a resource's image updates.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImageUpdatesRequest {
    /// Roll out new digests automatically.
    pub enabled: bool,
    /// Minutes between checks (5–10080). Omit to keep the current interval (initially 60).
    #[serde(default)]
    #[schema(minimum = 5, maximum = 10080)]
    pub interval_minutes: Option<u32>,
}

// A watch may be configured before the first deploy or while a new
// source is staged. The worker still requires a matching running release.
fn tagged_image(kind: &str, spec: &ResourceSpec) -> bool {
    matches!(kind, "app" | "service")
        && matches!(&spec.source, Some(Source::Image { image })
            if ImageRef::parse(image).is_ok_and(|i| !i.is_pinned()))
}

/// Save a tag watch and its audit event in the resource mutation.
pub(super) async fn configure_image_tag(
    m: &mut Mutation<'_>,
    caller: &Caller,
    r: &Resource,
    spec: &ResourceSpec,
    req: ImageUpdatesRequest,
) -> Result<AuditEntry, ApiError> {
    caller.authorize(Permission::ResourceUpdate, &resource_target(r))?;
    caller.authorize(Permission::DeployCreate, &resource_target(r))?;
    if req.enabled && !tagged_image(&r.kind, spec) {
        return Err(ApiError::invalid_field(
            "image_updates/enabled",
            "not_eligible",
            "Choose an image tag such as :latest without an exact digest to deploy updates automatically.",
        ));
    }
    configure(m, r, req, "image_updates/interval_minutes").await
}

async fn configure(
    m: &mut Mutation<'_>,
    r: &Resource,
    req: ImageUpdatesRequest,
    field: &'static str,
) -> Result<AuditEntry, ApiError> {
    watches::lock_row(m.conn(), r.id).await?;
    let before = watches::get(m.conn(), r.id).await?;
    let seconds = req.interval_minutes.map_or_else(
        || {
            before
                .as_ref()
                .map_or(DEFAULT_INTERVAL_SECONDS, |w| w.interval_seconds)
        },
        |minutes| i32::try_from(minutes.saturating_mul(60)).unwrap_or(i32::MAX),
    );
    if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&seconds) {
        return Err(ApiError::invalid_field(
            field,
            "out_of_range",
            "Choose a duration from 5 minutes to 7 days (10080 minutes).",
        ));
    }
    let now = OffsetDateTime::now_utc();
    // Turning on a disabled watch checks soon. An unchanged enabled watch, or
    // one currently deferred after a registry error (e.g. Retry-After), keeps
    // its scheduled time; shortening a healthy watch pulls the next check in
    // to at most the new interval.
    let next_check = match before.as_ref().filter(|w| w.enabled) {
        Some(w) => match w.next_check_at {
            Some(existing)
                if seconds == w.interval_seconds || w.last_result.as_deref() == Some("error") =>
            {
                existing
            }
            Some(_) => now + time::Duration::seconds(i64::from(seconds)),
            None => now + time::Duration::seconds(30),
        },
        None => now + time::Duration::seconds(30),
    };
    watches::configure(m.conn(), r.id, r.org_id, req.enabled, seconds, next_check).await?;
    Ok(
        AuditEntry::new("resource.image_updates", resource_audit(r)).diff(
            Some(&serde_json::json!({
                "enabled": before.as_ref().is_some_and(|w| w.enabled),
                "interval_minutes": before.as_ref().map(|w| w.interval_seconds / 60),
            })),
            Some(&serde_json::json!({"enabled": req.enabled, "interval_minutes": seconds / 60})),
        ),
    )
}

async fn view(
    state: &AppState,
    r: &kubeify_db::deploy::Resource,
) -> Result<ImageUpdatesView, ApiError> {
    let (watch, list) = iu::current(state, r).await?;
    let latest: Vec<(Option<String>, String, String)> = watch
        .as_ref()
        .and_then(|w| w.latest.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|v| {
            Some((
                v["service"].as_str().map(str::to_owned),
                v["image"].as_str()?.to_owned(),
                v["digest"].as_str()?.to_owned(),
            ))
        })
        .collect();
    let (eligible, ineligible_reason, images) = match list {
        Ok(images) => (true, None, images),
        Err(why) => (false, Some(why), Vec::new()),
    };
    let images = images
        .into_iter()
        .map(|w| WatchedImageView {
            latest_digest: latest
                .iter()
                .find(|(s, i, _)| *s == w.service && *i == w.image)
                .map(|(_, _, d)| d.clone()),
            service: w.service,
            image: w.image,
            current_digest: w.current_digest,
        })
        .collect();
    Ok(ImageUpdatesView {
        enabled: watch.as_ref().is_some_and(|w| w.enabled),
        interval_minutes: u32::try_from(
            watch
                .as_ref()
                .map_or(DEFAULT_INTERVAL_SECONDS, |w| w.interval_seconds)
                / 60,
        )
        .unwrap_or(60),
        eligible,
        ineligible_reason,
        images,
        last_checked_at: watch.as_ref().and_then(|w| w.last_checked_at),
        next_check_at: watch
            .as_ref()
            .filter(|w| w.enabled)
            .and_then(|w| w.next_check_at),
        last_result: watch.as_ref().and_then(|w| w.last_result.clone()),
        last_message: watch.as_ref().and_then(|w| w.last_message.clone()),
        last_deployment_id: watch
            .as_ref()
            .and_then(|w| w.last_deployment_id)
            .map(|d| d.as_uuid()),
    })
}

/// A resource's image updates (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/image-updates", tag = "deployments", operation_id = "getImageUpdates",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Settings and the last check.", body = ImageUpdatesView),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_image_updates(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ImageUpdatesView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    Ok(Json(view(&state, &r).await?))
}

/// Turns image updates on or off (`resource:update` and `deploy:create`:
/// an enabled watch deploys on its own). Audited as
/// `resource.image_updates`.
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/image-updates", tag = "deployments", operation_id = "setImageUpdates",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = ImageUpdatesRequest,
    responses(
        (status = 200, description = "Updated.", body = ImageUpdatesView),
        (status = 403, description = "Missing resource:update or deploy:create.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Nothing to watch (`reason: not_eligible`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Interval out of range.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_image_updates(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ImageUpdatesRequest>,
) -> Result<Json<ImageUpdatesView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    caller.authorize(Permission::DeployCreate, &resource_target(&r))?;
    if req.enabled
        && !serde_json::from_value::<ResourceSpec>(r.spec.clone())
            .is_ok_and(|spec| tagged_image(&r.kind, &spec))
        && let Err(why) = iu::watched(&state, &r).await?
    {
        return Err(crate::auth::with_reason(
            kubeify_core::Error::Conflict(format!(
                "Kubeify can’t check for image updates. Details: {why}"
            )),
            "not_eligible",
        ));
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let locked = db::lock_resource(m.conn(), r.id)
        .await?
        .filter(|x| x.deleted_at.is_none())
        .ok_or_else(|| not_found("resource", r.id))?;
    let entry = configure(&mut m, &locked, req, "interval_minutes").await?;
    m.commit(entry).await?;
    Ok(Json(view(&state, &locked).await?))
}

/// Checks the watched tags now (`deploy:create`; audited as
/// `resource.image_updates.check`). With image updates on, a
/// new digest starts a deployment as a scheduled check would; with them
/// off, the result only says whether one is available.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/image-updates/check", tag = "deployments", operation_id = "checkImageUpdates",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "The check ran (its outcome is `last_result`).", body = ImageUpdatesView),
        (status = 403, description = "Missing deploy:create.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_image_updates(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ImageUpdatesView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::DeployCreate,
    )
    .await?;
    // A watch row records the result (off unless it was turned on).
    if watches::get(&state.pool, r.id).await?.is_none() {
        watches::configure(
            &state.pool,
            r.id,
            r.org_id,
            false,
            DEFAULT_INTERVAL_SECONDS,
            OffsetDateTime::now_utc(),
        )
        .await?;
    }
    iu::check(&state, r.id, true).await?;
    let v = view(&state, &r).await?;
    // Who asked, and what it found (a deploy it started is audited too).
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new("resource.image_updates.check", resource_audit(&r)).metadata(
            serde_json::json!({
                "result": v.last_result,
                "deployment_id": v.last_deployment_id,
            }),
        ),
    )
    .await?;
    Ok(Json(v))
}
