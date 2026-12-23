//! Scheduled jobs (cron) of an app: CRUD, run now, history with exit
//! status, duration and output.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::Permission;
use kubeify_core::ops::cron::Concurrency;
use kubeify_core::validate::{CronSchedule, Slug};
use kubeify_core::{AgentCommandId, Error as CoreError, ResourceId};
use kubeify_db::deploy::Resource;
use kubeify_db::ops as db;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::Fields;
use super::resources::load_authorized;
use crate::actor::Caller;
use crate::audit::{AuditEntry, Mutation};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::ops::cron as sched;
use crate::state::AppState;

/// Most jobs per app.
pub const MAX_JOBS: usize = 50;

/// A scheduled job.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronJobView {
    /// ID.
    pub id: Uuid,
    /// The app.
    pub resource_id: Uuid,
    /// Slug.
    pub slug: String,
    /// Name.
    pub name: String,
    /// Cron expression (normalized, 5 fields).
    pub schedule: String,
    /// IANA time zone.
    pub timezone: String,
    /// Program and arguments.
    pub command: Vec<String>,
    /// Concurrency policy.
    pub concurrency: Concurrency,
    /// Timeout in seconds.
    pub timeout_seconds: i32,
    /// A slot later than this is skipped (missed-run policy).
    pub starting_deadline_seconds: i32,
    /// Enabled.
    pub enabled: bool,
    /// Next scheduled run.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_run_at: Option<OffsetDateTime>,
    /// The latest run.
    pub last_run: Option<CronRunView>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A run.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronRunView {
    /// ID.
    pub id: Uuid,
    /// Job.
    pub cron_job_id: Uuid,
    /// The slot (manual runs: when it was requested).
    #[serde(with = "time::serde::rfc3339")]
    pub slot_at: OffsetDateTime,
    /// `schedule` or `manual`.
    pub trigger: String,
    /// `queued`, `running`, `succeeded`, `failed`, `timed_out`, `skipped`,
    /// `cancelled`.
    pub state: String,
    /// Why it was skipped or failed.
    pub message: String,
    /// Scheduled runs missed before it (missed-run policy).
    pub missed: i32,
    /// Release it ran.
    pub deployment_id: Option<Uuid>,
    /// Image.
    pub image: Option<String>,
    /// Exit status.
    pub exit_code: Option<i64>,
    /// Duration in milliseconds.
    pub duration_ms: Option<i64>,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

impl From<db::CronRun> for CronRunView {
    fn from(r: db::CronRun) -> Self {
        Self {
            duration_ms: r
                .started_at
                .zip(r.finished_at)
                .map(|(a, b)| i64::try_from((b - a).whole_milliseconds()).unwrap_or(0)),
            id: r.id,
            cron_job_id: r.cron_job_id,
            slot_at: r.slot_at,
            trigger: r.trigger,
            state: r.state,
            message: r.message,
            missed: r.missed,
            deployment_id: r.deployment_id,
            image: r.image,
            exit_code: r.exit_code,
            started_at: r.started_at,
            finished_at: r.finished_at,
        }
    }
}

async fn job_view(state: &AppState, j: db::CronJob) -> Result<CronJobView, ApiError> {
    let last = db::list_cron_runs(&state.pool, j.id, 1)
        .await?
        .into_iter()
        .next();
    Ok(CronJobView {
        id: j.id,
        resource_id: j.resource_id,
        slug: j.slug,
        name: j.name,
        schedule: j.schedule,
        timezone: j.timezone,
        command: j.command,
        concurrency: Concurrency::parse(&j.concurrency).unwrap_or_default(),
        timeout_seconds: j.timeout_seconds,
        starting_deadline_seconds: j.starting_deadline_seconds,
        enabled: j.enabled,
        next_run_at: j.next_run_at,
        last_run: last.map(CronRunView::from),
        created_at: j.created_at,
    })
}

/// Create or change a scheduled job (omitted fields keep their value on
/// change).
#[derive(Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CronJobRequest {
    /// Name (required on create).
    #[serde(default)]
    pub name: Option<String>,
    /// Slug (unique per app; derived from the name).
    #[serde(default)]
    pub slug: Option<String>,
    /// Cron expression: 5 fields or `@hourly`, `@daily`, ... (required on
    /// create).
    #[serde(default)]
    pub schedule: Option<String>,
    /// IANA time zone (default `UTC`).
    #[serde(default)]
    pub timezone: Option<String>,
    /// Program and arguments, e.g. `["sh", "-c", "./cleanup"]` (required on
    /// create).
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// `forbid` (default), `allow` or `replace`.
    #[serde(default)]
    pub concurrency: Option<Concurrency>,
    /// Seconds before the run is stopped (1–3600, default 600).
    #[serde(default)]
    pub timeout_seconds: Option<i32>,
    /// A run more than this many seconds late is skipped (0–86400, default
    /// 300).
    #[serde(default)]
    pub starting_deadline_seconds: Option<i32>,
    /// Enabled (default true).
    #[serde(default)]
    pub enabled: Option<bool>,
}

fn validate(fields: &mut Fields, j: &db::CronJob) {
    if CronSchedule::parse(&j.schedule).is_err() {
        // Parsed (with the precise error) by the caller first.
    }
    if sched::time_zone(&j.timezone).is_none() {
        fields.push(
            "timezone",
            "timezone_unknown",
            "Enter a time zone such as UTC or Europe/Berlin.",
        );
    }
    if j.command.is_empty()
        || j.command.len() > 256
        || j.command.iter().any(|a| a.len() > 8192 || a.contains('\0'))
    {
        fields.push(
            "command",
            "command_invalid",
            "Enter 1 to 256 arguments of up to 8192 bytes each, without null characters.",
        );
    }
    if !(1..=3600).contains(&j.timeout_seconds) {
        fields.push(
            "timeout_seconds",
            "out_of_range",
            "Enter a number from 1 to 3600.",
        );
    }
    if !(0..=86_400).contains(&j.starting_deadline_seconds) {
        fields.push(
            "starting_deadline_seconds",
            "out_of_range",
            "Enter a number from 0 to 86400.",
        );
    }
    if j.name.trim().is_empty() || j.name.len() > 100 {
        fields.push("name", "name_invalid", "1–100 characters");
    }
}

async fn load_app(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<Resource, ApiError> {
    let r = load_authorized(state, caller, ResourceId::from_uuid(id), permission).await?;
    if !matches!(r.kind.as_str(), "app" | "service") {
        return Err(ApiError::from(CoreError::Conflict(
            "Schedule jobs for apps or background services.".into(),
        )));
    }
    Ok(r)
}

async fn load_job(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<(db::CronJob, Resource), ApiError> {
    let missing = || {
        ApiError::from(CoreError::NotFound {
            kind: "cron job",
            id: id.to_string(),
        })
    };
    let j = db::get_cron_job(&state.pool, id)
        .await?
        .ok_or_else(missing)?;
    let r = load_authorized(
        state,
        caller,
        ResourceId::from_uuid(j.resource_id),
        permission,
    )
    .await
    .map_err(|e| {
        if e.status() == StatusCode::NOT_FOUND {
            missing()
        } else {
            e
        }
    })?;
    Ok((j, r))
}

/// Jobs of an app.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronJobList {
    /// Jobs.
    pub items: Vec<CronJobView>,
}

/// Scheduled jobs of an app (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/cron-jobs", tag = "cron", operation_id = "listCronJobs",
    params(("resource_id" = Uuid, Path, description = "App (resource) ID")),
    responses((status = 200, description = "Jobs.", body = CronJobList)),
)]
pub async fn list_cron_jobs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<CronJobList>, ApiError> {
    let r = load_app(&state, &caller, resource_id, Permission::ResourceRead).await?;
    let mut items = Vec::new();
    for j in db::list_cron_jobs(&state.pool, r.id.as_uuid()).await? {
        items.push(job_view(&state, j).await?);
    }
    Ok(Json(CronJobList { items }))
}

/// Creates a scheduled job (`resource:update`; audited). It runs the
/// command in a one-off container from the app's current release, on the
/// app's server, with the app's environment.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/cron-jobs", tag = "cron", operation_id = "createCronJob",
    params(("resource_id" = Uuid, Path, description = "App (resource) ID")),
    request_body = CronJobRequest,
    responses(
        (status = 201, description = "Created.", body = CronJobView),
        (status = 409, description = "Slug taken, or the resource is not an app/service.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid schedule, time zone, command, ...", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_cron_job(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CronJobRequest>,
) -> Result<(StatusCode, Json<CronJobView>), ApiError> {
    let r = load_app(&state, &caller, resource_id, Permission::ResourceUpdate).await?;
    let mut fields = Fields::default();
    let (name, slug) = super::common::name_and_slug(
        &mut fields,
        req.name.as_deref().unwrap_or(""),
        req.slug.as_deref(),
    );
    let name = name.map(|n| n.as_str().to_owned()).unwrap_or_default();
    let schedule = fields.check(
        "schedule",
        CronSchedule::parse(req.schedule.as_deref().unwrap_or("")),
    );
    let now = OffsetDateTime::now_utc();
    let mut job = db::CronJob {
        id: Uuid::now_v7(),
        org_id: r.org_id.as_uuid(),
        resource_id: r.id.as_uuid(),
        slug: slug.map(|s| s.as_str().to_owned()).unwrap_or_default(),
        name: name.trim().to_owned(),
        schedule: schedule
            .as_ref()
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default(),
        timezone: req.timezone.clone().unwrap_or_else(|| "UTC".into()),
        command: req.command.clone().unwrap_or_default(),
        concurrency: req.concurrency.unwrap_or_default().as_str().to_owned(),
        timeout_seconds: req.timeout_seconds.unwrap_or(600),
        starting_deadline_seconds: req.starting_deadline_seconds.unwrap_or(300),
        enabled: req.enabled.unwrap_or(true),
        next_run_at: None,
        created_by: caller.user_id().map(|u| u.as_uuid()),
        created_at: now,
        updated_at: now,
    };
    validate(&mut fields, &job);
    fields.finish()?;
    if db::list_cron_jobs(&state.pool, r.id.as_uuid()).await?.len() >= MAX_JOBS {
        return Err(ApiError::from(CoreError::Conflict(format!(
            "Each app can have up to {MAX_JOBS} scheduled jobs."
        ))));
    }
    job.next_run_at = if job.enabled {
        sched::next_of(&job, now)
    } else {
        None
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::upsert_cron_job(m.conn(), &job)
        .await
        .map_err(|e| super::common::conflict_on_unique(e, "cron job", &job.slug))?;
    m.commit(
        AuditEntry::new("cron_job.create", resource_audit(&r)).diff::<(), _>(
            None,
            Some(
                &json!({"id": job.id, "slug": job.slug, "schedule": job.schedule,
                "timezone": job.timezone, "command": job.command, "concurrency": job.concurrency}),
            ),
        ),
    )
    .await?;
    crate::wake::changed(&state, crate::wake::Scheduler::Cron);
    let j = db::get_cron_job(&state.pool, job.id)
        .await?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "cron job",
                id: job.id.to_string(),
            })
        })?;
    Ok((StatusCode::CREATED, Json(job_view(&state, j).await?)))
}

/// A scheduled job (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/cron-jobs/{cron_job_id}", tag = "cron", operation_id = "getCronJob",
    params(("cron_job_id" = Uuid, Path, description = "Cron job ID")),
    responses(
        (status = 200, description = "The job.", body = CronJobView),
        (status = 404, description = "No such job (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_cron_job(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CronJobView>, ApiError> {
    let (j, _) = load_job(&state, &caller, id, Permission::ResourceRead).await?;
    Ok(Json(job_view(&state, j).await?))
}

/// Changes a scheduled job (`resource:update`; audited). A new schedule or
/// time zone recomputes the next run.
#[utoipa::path(
    patch, path = "/api/v1/cron-jobs/{cron_job_id}", tag = "cron", operation_id = "updateCronJob",
    params(("cron_job_id" = Uuid, Path, description = "Cron job ID")),
    request_body = CronJobRequest,
    responses(
        (status = 200, description = "Updated.", body = CronJobView),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_cron_job(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CronJobRequest>,
) -> Result<Json<CronJobView>, ApiError> {
    let (before, r) = load_job(&state, &caller, id, Permission::ResourceUpdate).await?;
    let mut fields = Fields::default();
    let mut job = before.clone();
    if let Some(n) = &req.name {
        n.trim().clone_into(&mut job.name);
    }
    if let Some(s) = &req.slug
        && let Some(s) = fields.check("slug", Slug::parse(s.trim()))
    {
        job.slug = s.as_str().to_owned();
    }
    if let Some(s) = &req.schedule
        && let Some(s) = fields.check("schedule", CronSchedule::parse(s))
    {
        job.schedule = s.as_str().to_owned();
    }
    if let Some(tz) = &req.timezone {
        tz.clone_into(&mut job.timezone);
    }
    if let Some(c) = &req.command {
        c.clone_into(&mut job.command);
    }
    if let Some(c) = req.concurrency {
        job.concurrency = c.as_str().to_owned();
    }
    if let Some(t) = req.timeout_seconds {
        job.timeout_seconds = t;
    }
    if let Some(d) = req.starting_deadline_seconds {
        job.starting_deadline_seconds = d;
    }
    if let Some(e) = req.enabled {
        job.enabled = e;
    }
    validate(&mut fields, &job);
    fields.finish()?;
    let reschedule = job.schedule != before.schedule
        || job.timezone != before.timezone
        || job.enabled != before.enabled
        || job.next_run_at.is_none();
    if reschedule {
        job.next_run_at = if job.enabled {
            sched::next_of(&job, OffsetDateTime::now_utc())
        } else {
            None
        };
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::upsert_cron_job(m.conn(), &job)
        .await
        .map_err(|e| super::common::conflict_on_unique(e, "cron job", &job.slug))?;
    let snap = |j: &db::CronJob| {
        json!({"slug": j.slug, "name": j.name, "schedule": j.schedule, "timezone": j.timezone,
               "command": j.command, "concurrency": j.concurrency, "timeout_seconds": j.timeout_seconds,
               "starting_deadline_seconds": j.starting_deadline_seconds, "enabled": j.enabled})
    };
    m.commit(
        AuditEntry::new("cron_job.update", resource_audit(&r))
            .diff(Some(&snap(&before)), Some(&snap(&job)))
            .metadata(json!({"cron_job_id": job.id})),
    )
    .await?;
    crate::wake::changed(&state, crate::wake::Scheduler::Cron);
    let j = db::get_cron_job(&state.pool, id).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "cron job",
            id: id.to_string(),
        })
    })?;
    Ok(Json(job_view(&state, j).await?))
}

/// Deletes a scheduled job and its history (`resource:update`; audited).
/// A running run keeps running until it ends.
#[utoipa::path(
    delete, path = "/api/v1/cron-jobs/{cron_job_id}", tag = "cron", operation_id = "deleteCronJob",
    params(("cron_job_id" = Uuid, Path, description = "Cron job ID")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 404, description = "No such job (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_cron_job(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (j, r) = load_job(&state, &caller, id, Permission::ResourceUpdate).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::delete_cron_job(m.conn(), id).await?;
    m.commit(
        AuditEntry::new("cron_job.delete", resource_audit(&r))
            .metadata(json!({"cron_job_id": id, "slug": j.slug})),
    )
    .await?;
    crate::wake::changed(&state, crate::wake::Scheduler::Cron);
    Ok(StatusCode::NO_CONTENT)
}

/// Runs a job now (`resource:operate`; audited). The concurrency policy
/// applies.
#[utoipa::path(
    post, path = "/api/v1/cron-jobs/{cron_job_id}/run", tag = "cron", operation_id = "runCronJob",
    params(("cron_job_id" = Uuid, Path, description = "Cron job ID")),
    responses(
        (status = 202, description = "Queued.", body = CronRunView),
        (status = 404, description = "No such job (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn run_cron_job(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<CronRunView>), ApiError> {
    let (j, r) = load_job(&state, &caller, id, Permission::ResourceOperate).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let run = sched::queue_run(
        &state,
        m.conn(),
        &j,
        OffsetDateTime::now_utc(),
        "manual",
        0,
        caller.user_id().map(|u| u.as_uuid()),
    )
    .await?
    .ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "Kubeify couldn’t schedule this run. Try again.".into(),
        ))
    })?;
    m.commit(
        AuditEntry::new("cron_job.run", resource_audit(&r))
            .metadata(json!({"cron_job_id": id, "run_id": run})),
    )
    .await?;
    let run = db::get_cron_run(&state.pool, run).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "cron run",
            id: run.to_string(),
        })
    })?;
    Ok((StatusCode::ACCEPTED, Json(run.into())))
}

/// Run history paging.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RunsQuery {
    /// Page size (1–100, default 20).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Runs of a job.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronRunList {
    /// Newest first (the last 100 are kept).
    pub items: Vec<CronRunView>,
}

/// Run history of a job (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/cron-jobs/{cron_job_id}/runs", tag = "cron", operation_id = "listCronRuns",
    params(("cron_job_id" = Uuid, Path, description = "Cron job ID"), RunsQuery),
    responses((status = 200, description = "Runs.", body = CronRunList)),
)]
pub async fn list_cron_runs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<RunsQuery>,
) -> Result<Json<CronRunList>, ApiError> {
    let _ = load_job(&state, &caller, id, Permission::ResourceRead).await?;
    let runs = db::list_cron_runs(&state.pool, id, q.limit.unwrap_or(20).clamp(1, 100)).await?;
    Ok(Json(CronRunList {
        items: runs.into_iter().map(CronRunView::from).collect(),
    }))
}

async fn load_run(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<(db::CronRun, Resource), ApiError> {
    let missing = || {
        ApiError::from(CoreError::NotFound {
            kind: "cron run",
            id: id.to_string(),
        })
    };
    let run = db::get_cron_run(&state.pool, id)
        .await?
        .ok_or_else(missing)?;
    let (_, r) = load_job(state, caller, run.cron_job_id, permission)
        .await
        .map_err(|e| {
            if e.status() == StatusCode::NOT_FOUND {
                missing()
            } else {
                e
            }
        })?;
    Ok((run, r))
}

/// A run (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/cron-runs/{run_id}", tag = "cron", operation_id = "getCronRun",
    params(("run_id" = Uuid, Path, description = "Run ID")),
    responses((status = 200, description = "The run.", body = CronRunView)),
)]
pub async fn get_cron_run(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CronRunView>, ApiError> {
    let (run, _) = load_run(&state, &caller, id, Permission::ResourceRead).await?;
    Ok(Json(run.into()))
}

/// Output of a run.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronRunLogs {
    /// Lines (stdout/stderr of the job, `system` lines from Kubeify), secret
    /// values masked.
    pub lines: Vec<CronRunLine>,
}

/// One output line.
#[derive(Debug, Serialize, ToSchema)]
pub struct CronRunLine {
    /// `stdout`, `stderr`, `system`.
    pub stream: String,
    /// Text.
    pub line: String,
}

/// Output of a run (`log:read`; at most 1 MiB is kept per run).
#[utoipa::path(
    get, path = "/api/v1/cron-runs/{run_id}/logs", tag = "cron", operation_id = "getCronRunLogs",
    params(("run_id" = Uuid, Path, description = "Run ID")),
    responses((status = 200, description = "Output.", body = CronRunLogs)),
)]
pub async fn get_cron_run_logs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CronRunLogs>, ApiError> {
    let (run, _) = load_run(&state, &caller, id, Permission::LogRead).await?;
    let mut lines = Vec::new();
    if let (Some(cmd), Some(hub)) = (run.agent_command_id, state.agents.as_ref()) {
        let chunks = hub
            .logs(AgentCommandId::from_uuid(cmd), 0)
            .await
            .map_err(|e| ApiError::from(kubeify_core::Error::from(e)))?;
        for c in chunks {
            for l in String::from_utf8_lossy(&c.data).lines() {
                lines.push(CronRunLine {
                    stream: c.stream.clone(),
                    line: l.to_owned(),
                });
            }
        }
    }
    Ok(Json(CronRunLogs { lines }))
}

/// Cancels a queued or running run (`resource:operate`; audited): its
/// container is stopped.
#[utoipa::path(
    post, path = "/api/v1/cron-runs/{run_id}/cancel", tag = "cron", operation_id = "cancelCronRun",
    params(("run_id" = Uuid, Path, description = "Run ID")),
    responses(
        (status = 200, description = "Cancelled (or already finished).", body = CronRunView),
    ),
)]
pub async fn cancel_cron_run(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CronRunView>, ApiError> {
    let (run, r) = load_run(&state, &caller, id, Permission::ResourceOperate).await?;
    if let (Some(cmd), Some(hub)) = (run.agent_command_id, state.agents.as_ref()) {
        let _ = hub
            .cancel(AgentCommandId::from_uuid(cmd), "A user cancelled this run.")
            .await;
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::finish_cron_run(
        m.conn(),
        id,
        "cancelled",
        None,
        &format!("Cancelled by {}.", caller.label),
    )
    .await?;
    m.commit(
        AuditEntry::new("cron_run.cancel", resource_audit(&r)).metadata(json!({"run_id": id})),
    )
    .await?;
    let run = db::get_cron_run(&state.pool, id).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "cron run",
            id: id.to_string(),
        })
    })?;
    Ok(Json(run.into()))
}
