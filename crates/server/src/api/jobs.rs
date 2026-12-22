//! Job endpoints.
//!
//! `GET /jobs/{id}` is always mounted and authorized through the object the
//! job belongs to (`kubeify_db::job_owner`): reading a backup's job needs
//! `backup:read` on that backup, a self-backup's `instance:settings`, and
//! so on; jobs with no known owner are `404`. Cancellation, the event
//! stream and the demo job are development helpers: mounted only with
//! `server.dev_endpoints`, and only for instance admins.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode, header};
use kubeify_core::error::ValidationFailure;
use kubeify_core::error::Validator;
use kubeify_core::{Error as CoreError, JobId};
use kubeify_db::queue::{CancelOutcome, EnqueueOptions, Enqueued, JobEvent, JobRecord, JobState};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::Caller;
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::http::origin;
use crate::jobs::DemoJob;
use crate::state::AppState;

/// How often an open event stream re-reads the job row (NOTIFY is
/// best-effort; this bounds how stale a stream can get).
const RECHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Lifecycle state of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JobState)]
pub enum JobStateDto {
    /// Waiting to run.
    Queued,
    /// Running on a worker.
    Running,
    /// Finished successfully.
    Succeeded,
    /// Failed permanently or ran out of attempts.
    Failed,
    /// Cancelled.
    Cancelled,
}

impl From<JobState> for JobStateDto {
    fn from(s: JobState) -> Self {
        match s {
            JobState::Queued => Self::Queued,
            JobState::Running => Self::Running,
            JobState::Succeeded => Self::Succeeded,
            JobState::Failed => Self::Failed,
            JobState::Cancelled => Self::Cancelled,
        }
    }
}

/// A job as returned by the API (payload and worker internals omitted).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Job)]
pub struct JobView {
    /// Job ID.
    pub id: Uuid,
    /// Job kind (e.g. `dev.demo`).
    pub kind: String,
    /// Current state.
    pub state: JobStateDto,
    /// Times the job has been claimed.
    pub attempts: i32,
    /// Attempt budget.
    pub max_attempts: i32,
    /// Higher runs first.
    pub priority: i16,
    /// Last reported progress (0–100).
    pub progress_percent: Option<i16>,
    /// Last reported progress message.
    pub progress_message: Option<String>,
    /// Error of the last failed attempt.
    pub last_error: Option<String>,
    /// When cancellation was requested.
    #[serde(with = "time::serde::rfc3339::option")]
    pub cancel_requested_at: Option<OffsetDateTime>,
    /// Not claimable before this time.
    #[serde(with = "time::serde::rfc3339")]
    pub run_at: OffsetDateTime,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last update.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// When the current/last attempt started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// When the job reached a terminal state.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

impl From<JobRecord> for JobView {
    fn from(r: JobRecord) -> Self {
        Self {
            id: r.id.as_uuid(),
            kind: r.kind,
            state: r.state.into(),
            attempts: r.attempts,
            max_attempts: r.max_attempts,
            priority: r.priority,
            progress_percent: r.progress_percent,
            progress_message: r.progress_message,
            last_error: r.last_error,
            cancel_requested_at: r.cancel_requested_at,
            run_at: r.run_at,
            created_at: r.created_at,
            updated_at: r.updated_at,
            started_at: r.started_at,
            finished_at: r.finished_at,
        }
    }
}

/// Result of a cancellation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CancelResult {
    /// The job was queued and is now cancelled (or was already cancelled).
    Cancelled,
    /// The job is running; its handler was asked to stop.
    Requested,
}

/// Response of `POST /jobs/{id}/cancel`.
#[derive(Debug, Serialize, ToSchema)]
pub struct CancelResponse {
    /// What happened.
    pub result: CancelResult,
    /// The job after the request.
    pub job: JobView,
}

/// Request to enqueue a demo job.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DemoJobRequest {
    /// Number of progress steps (1–1000).
    #[serde(default = "default_steps")]
    #[schema(default = 5, minimum = 1, maximum = 1000)]
    pub steps: u32,
    /// Delay per step in milliseconds (0–60000).
    #[serde(default = "default_step_ms")]
    #[schema(default = 200, minimum = 0, maximum = 60000)]
    pub step_ms: u64,
    /// Fail permanently after the last step.
    #[serde(default)]
    pub fail: bool,
    /// Deduplicates enqueues (1–256 characters).
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

const fn default_steps() -> u32 {
    5
}

const fn default_step_ms() -> u64 {
    200
}

/// Response of an enqueue.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnqueueResponse {
    /// The job ID (new, or existing for a duplicate idempotency key).
    pub id: Uuid,
    /// Whether the idempotency key matched an existing job.
    pub duplicate: bool,
}

/// A message on the job event WebSocket (server → client, JSON text frames).
///
/// The first message is always a `snapshot`. `state` and `progress` follow
/// as they happen; another `snapshot` is sent whenever the server re-reads
/// the job (after missed events). After a terminal `state` (or a terminal
/// snapshot) the server closes with code 1000; on shutdown with 1001.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobStreamMessage {
    /// The full current job.
    Snapshot {
        /// The job.
        job: JobView,
    },
    /// The job entered a new state.
    State {
        /// Job ID.
        job_id: Uuid,
        /// Job kind.
        kind: String,
        /// New state.
        state: JobStateDto,
        /// Attempt counter after the transition.
        attempt: i32,
        /// Error that caused the transition, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Progress reported by the handler.
    Progress {
        /// Job ID.
        job_id: Uuid,
        /// Job kind.
        kind: String,
        /// 0–100, if known.
        percent: Option<u8>,
        /// Status message.
        message: String,
    },
}

impl From<&JobEvent> for JobStreamMessage {
    fn from(e: &JobEvent) -> Self {
        match e {
            JobEvent::State {
                job_id,
                kind,
                state,
                attempt,
                error,
            } => Self::State {
                job_id: job_id.as_uuid(),
                kind: kind.clone(),
                state: (*state).into(),
                attempt: *attempt,
                error: error.clone(),
            },
            JobEvent::Progress {
                job_id,
                kind,
                percent,
                message,
            } => Self::Progress {
                job_id: job_id.as_uuid(),
                kind: kind.clone(),
                percent: *percent,
                message: message.clone(),
            },
        }
    }
}

async fn load(state: &AppState, id: JobId) -> Result<JobRecord, ApiError> {
    state.queue.get(id).await?.ok_or_else(|| not_found(id))
}

fn not_found(id: JobId) -> ApiError {
    CoreError::NotFound {
        kind: "job",
        id: id.to_string(),
    }
    .into()
}

/// Fetches a job (progress of a deployment, backup, restore, restore test,
/// backup retention run, cron run, resource teardown, certificate order,
/// self-backup, update run, cluster operation or registry garbage
/// collection), for callers allowed to read that object. Other kinds
/// (mail, notification deliveries, webhooks, certificate delivery) are
/// internal: `404`.
#[utoipa::path(
    get,
    path = "/api/v1/jobs/{id}",
    tag = "jobs",
    operation_id = "getJob",
    params(("id" = Uuid, Path, description = "Job ID")),
    responses(
        (status = 200, description = "The job.", body = JobView),
        (status = 401, description = "Not signed in.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such job (or no access to what it belongs to).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Malformed job ID.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_job(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<JobView>, ApiError> {
    let id = JobId::from_uuid(id);
    let job = load(&state, id).await?;
    if job.kind == <DemoJob as kubeify_db::queue::Job>::KIND && state.config.server.dev_endpoints {
        dev_only(&caller).map_err(|_| not_found(id))?;
    } else {
        authorize_job(&state, &caller, id).await?;
    }
    Ok(Json(job.into()))
}

/// The caller may read `id`'s state: through the object the job belongs
/// to; otherwise (or when it belongs to nothing Kubeify knows) `404`.
async fn authorize_job(state: &AppState, caller: &Caller, id: JobId) -> Result<(), ApiError> {
    use kubeify_core::authz::{InstancePermission, Permission, Target};
    use kubeify_core::{EnvironmentId, OrgId, ProjectId, ResourceId};
    let Some(o) = kubeify_db::job_owner::job_owner(&state.pool, id).await? else {
        return Err(not_found(id));
    };
    let instance = |p: InstancePermission| caller.authorize_instance(p).map_err(|_| not_found(id));
    let org_target = || -> Option<Target> {
        let (org, project, env) = (o.org_id?, o.project_id?, o.environment_id?);
        let (org_id, project_id, environment_id) = (
            OrgId::from_uuid(org),
            ProjectId::from_uuid(project),
            EnvironmentId::from_uuid(env),
        );
        Some(match o.resource_id {
            Some(r) => Target::Resource {
                org_id,
                project_id,
                environment_id,
                resource_id: ResourceId::from_uuid(r),
            },
            None => Target::Environment {
                org_id,
                project_id,
                environment_id,
            },
        })
    };
    let read = |p: Permission| match org_target() {
        Some(t) => caller.ensure_visible(p, &t, "job", id),
        None => Err(not_found(id)),
    };
    match o.kind.as_str() {
        // A teardown (the resource was deleted, soft-deleted rows stay
        // until purged): `resource:read` on it, like its deployments.
        "deployment" | "cron_run" | "teardown" => read(Permission::ResourceRead),
        "backup" | "restore" => read(Permission::BackupRead),
        // An ACME order: whoever may read the certificate (org members;
        // instance certificates need instance settings).
        "certificate" => match o.org_id {
            Some(org) => caller.ensure_visible(
                Permission::OrgRead,
                &Target::Org {
                    org_id: OrgId::from_uuid(org),
                },
                "job",
                id,
            ),
            None => instance(InstancePermission::Settings),
        },
        "self_backup" => instance(InstancePermission::Settings),
        "self_update" => instance(InstancePermission::Update),
        "host_update" | "cluster_operation" | "registry_gc" => {
            instance(InstancePermission::Servers)
        }
        _ => Err(not_found(id)),
    }
}

/// Development routes: instance admins only.
fn dev_only(caller: &Caller) -> Result<(), ApiError> {
    caller.authorize_instance(kubeify_core::authz::InstancePermission::Settings)
}

/// Requests cancellation of a job.
///
/// Queued jobs are cancelled immediately (`200`, `cancelled`). Running jobs
/// are asked to stop and end `cancelled` once their handler observes it
/// (`202`, `requested`). Cancelling an already cancelled job is a no-op
/// (`200`); a job that already succeeded or failed yields `409`.
#[utoipa::path(
    post,
    path = "/api/v1/jobs/{id}/cancel",
    tag = "jobs",
    operation_id = "cancelJob",
    params(("id" = Uuid, Path, description = "Job ID")),
    responses(
        (status = 200, description = "The job is cancelled.", body = CancelResponse),
        (status = 202, description = "Cancellation was requested from the running handler.", body = CancelResponse),
        (status = 404, description = "No such job.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The job already finished.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_job(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<CancelResponse>), ApiError> {
    dev_only(&caller)?;
    let id = JobId::from_uuid(id);
    let (status, result) = match state.queue.cancel(id, Some("requested via API")).await? {
        CancelOutcome::Cancelled | CancelOutcome::AlreadyFinished(JobState::Cancelled) => {
            (StatusCode::OK, CancelResult::Cancelled)
        }
        CancelOutcome::Requested => (StatusCode::ACCEPTED, CancelResult::Requested),
        CancelOutcome::AlreadyFinished(s) => {
            return Err(
                CoreError::Conflict(format!("This job has already finished ({s}).")).into(),
            );
        }
        CancelOutcome::NotFound => return Err(not_found(id)),
    };
    let job = load(&state, id).await?.into();
    tracing::info!(job.id = %id, ?result, "job cancellation requested");
    Ok((status, Json(CancelResponse { result, job })))
}

/// Streams a job's state and progress over a WebSocket.
///
/// Messages are JSON `JobStreamMessage` objects (see that schema). Closes
/// after the job reaches a terminal state. Browser handshakes must come from
/// the panel's own origin (`server.public_base_url` or the `Host` the
/// request was sent to); other `Origin`s get `403`. A handshake carrying a
/// session cookie must send `Origin`.
#[utoipa::path(
    get,
    path = "/api/v1/jobs/{id}/events",
    tag = "jobs",
    operation_id = "jobEvents",
    params(("id" = Uuid, Path, description = "Job ID")),
    responses(
        (status = 101, description = "Switching to the WebSocket protocol; messages are `JobStreamMessage` JSON text frames."),
        (status = 403, description = "Cross-origin WebSocket handshake.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such job.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Malformed job ID.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn job_events(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    headers: HeaderMap,
    crate::auth::session::MaybeSession(session): crate::auth::session::MaybeSession,
    caller: Caller,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    dev_only(&caller)?;
    let id = JobId::from_uuid(id);
    // A handshake authenticated by the session cookie must come from a
    // browser on the dashboard's origin: `Origin` is required then (browsers
    // always send it on WebSocket handshakes, and CSRF tokens cannot be
    // attached to them).
    let public = state.config.server.public_base_url.as_deref();
    let allowed = if session.is_some() {
        origin::allowed_strict(&headers, public, state.auth.insecure_cookies)
    } else {
        origin::allowed(&headers, public, state.auth.insecure_cookies)
    };
    if !allowed {
        return Err(ApiError::new(
            kubeify_core::ErrorCode::PermissionDenied,
            "Open the connection from the Kubeify dashboard.",
        ));
    }
    let ws = ws.map_err(|r| ApiError::http(r.status(), Some(r.body_text())))?;
    // 404 before upgrading.
    let _ = load(&state, id).await?;
    Ok(ws.on_upgrade(move |socket| stream_job(socket, state, id)))
}

async fn stream_job(mut socket: WebSocket, state: AppState, id: JobId) {
    let _open = state.metrics.websocket();
    // Subscribe before the snapshot so nothing between them is missed.
    let mut events = state.events.subscribe();
    let Some(mut last) = send_snapshot(&mut socket, &state, id).await else {
        return;
    };
    if last.is_terminal() {
        close(&mut socket, 1000, "job finished").await;
        return;
    }
    let mut recheck = tokio::time::interval(RECHECK_INTERVAL);
    recheck.reset();
    loop {
        tokio::select! {
            () = state.shutdown.cancelled() => {
                close(&mut socket, 1001, "The server is shutting down.").await;
                return;
            }
            incoming = socket.recv() => match incoming {
                None | Some(Err(_) | Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {} // Client messages are ignored; pings are answered by axum.
            },
            event = events.recv() => match event {
                Ok(event) if event.job_id() == id => {
                    if !send(&mut socket, &JobStreamMessage::from(&*event)).await {
                        return;
                    }
                    if let JobEvent::State { state: s, .. } = &*event {
                        last = *s;
                        if s.is_terminal() {
                            close(&mut socket, 1000, "job finished").await;
                            return;
                        }
                    }
                }
                Ok(_) => {}
                Err(RecvError::Lagged(_)) => {
                    let Some(s) = send_snapshot(&mut socket, &state, id).await else { return };
                    last = s;
                    if last.is_terminal() {
                        close(&mut socket, 1000, "job finished").await;
                        return;
                    }
                }
                Err(RecvError::Closed) => {
                    close(&mut socket, 1001, "The server is shutting down.").await;
                    return;
                }
            },
            _ = recheck.tick() => {
                match state.queue.get(id).await {
                    Ok(Some(rec)) if rec.state != last => {
                        last = rec.state;
                        if !send(&mut socket, &JobStreamMessage::Snapshot { job: rec.into() }).await {
                            return;
                        }
                        if last.is_terminal() {
                            close(&mut socket, 1000, "job finished").await;
                            return;
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        close(&mut socket, 1000, "This job no longer exists.").await;
                        return;
                    }
                    Err(e) => tracing::warn!(job.id = %id, error = %e, "event stream: re-reading job failed"),
                }
            }
        }
    }
}

/// Sends the current job; returns its state, or `None` if the stream should end.
async fn send_snapshot(socket: &mut WebSocket, state: &AppState, id: JobId) -> Option<JobState> {
    match state.queue.get(id).await {
        Ok(Some(rec)) => {
            let s = rec.state;
            send(socket, &JobStreamMessage::Snapshot { job: rec.into() })
                .await
                .then_some(s)
        }
        Ok(None) => {
            close(socket, 1000, "This job no longer exists.").await;
            None
        }
        Err(e) => {
            tracing::warn!(job.id = %id, error = %e, "event stream: reading job failed");
            close(socket, 1011, "internal error").await;
            None
        }
    }
}

async fn send(socket: &mut WebSocket, msg: &JobStreamMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(text) => socket.send(Message::Text(text.into())).await.is_ok(),
        Err(e) => {
            tracing::error!(error = %e, "event stream: serializing message failed");
            false
        }
    }
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

#[derive(Debug, thiserror::Error)]
enum InputError {
    #[error("Enter a number from {min} to {max}.")]
    OutOfRange { min: u64, max: u64 },
    #[error("Use 1 to 256 characters.")]
    Length,
}

impl ValidationFailure for InputError {
    fn code(&self) -> &'static str {
        match self {
            Self::OutOfRange { .. } => "out_of_range",
            Self::Length => "invalid_length",
        }
    }
}

fn in_range(v: u64, min: u64, max: u64) -> Result<u64, InputError> {
    if (min..=max).contains(&v) {
        Ok(v)
    } else {
        Err(InputError::OutOfRange { min, max })
    }
}

/// Enqueues a harmless demo job (development only).
///
/// The job reports progress `steps` times, `step_ms` apart, then succeeds
/// (or fails permanently with `fail: true`). Returns `202` with a
/// `Location` header pointing at the job.
#[utoipa::path(
    post,
    path = "/api/v1/dev/jobs/demo",
    tag = "dev",
    operation_id = "enqueueDemoJob",
    request_body = DemoJobRequest,
    responses(
        (status = 202, description = "Enqueued (or deduplicated by idempotency key).", body = EnqueueResponse,
            headers(("location" = String, description = "URL of the job"))),
        (status = 422, description = "Invalid input; see `errors`.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn enqueue_demo(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<DemoJobRequest>,
) -> Result<Response, ApiError> {
    dev_only(&caller)?;
    let mut v = Validator::new();
    v.check("steps", in_range(u64::from(req.steps), 1, 1000));
    v.check("step_ms", in_range(req.step_ms, 0, 60_000));
    if let Some(key) = &req.idempotency_key {
        let len = key.chars().count();
        v.check(
            "idempotency_key",
            if (1..=256).contains(&len) {
                Ok(())
            } else {
                Err(InputError::Length)
            },
        );
    }
    v.finish()?;

    let mut opts = EnqueueOptions::new();
    if let Some(key) = req.idempotency_key {
        opts = opts.idempotency_key(key);
    }
    let job = DemoJob {
        steps: req.steps,
        step_ms: req.step_ms,
        fail: req.fail,
    };
    let enqueued = state.queue.enqueue(&job, opts).await?;
    let id = enqueued.id();
    let location = format!("/api/v1/jobs/{id}");
    let body = EnqueueResponse {
        id: id.as_uuid(),
        duplicate: matches!(enqueued, Enqueued::Duplicate(_)),
    };
    Ok((
        StatusCode::ACCEPTED,
        [(header::LOCATION, location)],
        Json(body),
    )
        .into_response())
}
