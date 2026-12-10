//! Host maintenance (Phase 8): the policy, update detections, maintenance
//! windows, update/reboot runs, Docker prune plans and alert bookkeeping.
//!
//! Thin and typed: planning, scheduling, authorization and auditing live in
//! `kubeify-server` (`hostmaint`).

use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// --------------------------------------------------------------- policy

/// The instance-wide maintenance policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Servers of one group updated at once.
    pub concurrency: i32,
    /// Detection interval.
    pub detect_interval_minutes: i32,
    /// `disk.low` threshold (percent free).
    pub disk_low_percent: i32,
    /// Install security updates automatically inside maintenance windows.
    pub auto_security_updates: bool,
    /// Automatic security updates also update Docker and containerd.
    pub auto_security_include_docker: bool,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// The policy.
pub async fn policy<'e>(e: impl PgExecutor<'e>) -> Result<Policy, DbError> {
    Ok(sqlx::query_as!(
        Policy,
        "SELECT concurrency, detect_interval_minutes, disk_low_percent, auto_security_updates,
                auto_security_include_docker, updated_at
         FROM host_maintenance_policy WHERE id = 1"
    )
    .fetch_one(e)
    .await?)
}

/// Replaces the policy.
#[allow(clippy::too_many_arguments)]
pub async fn set_policy<'e>(
    e: impl PgExecutor<'e>,
    concurrency: i32,
    detect_interval_minutes: i32,
    disk_low_percent: i32,
    auto_security_updates: bool,
    auto_security_include_docker: bool,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE host_maintenance_policy SET concurrency = $1, detect_interval_minutes = $2,
             disk_low_percent = $3, auto_security_updates = $4,
             auto_security_include_docker = $5, updated_by = $6, updated_at = now()
         WHERE id = 1",
        concurrency,
        detect_interval_minutes,
        disk_low_percent,
        auto_security_updates,
        auto_security_include_docker,
        by
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A server's or cluster's policy override (`None` fields inherit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Override {
    /// Automatic security updates.
    pub auto_security_updates: Option<bool>,
    /// Also Docker and containerd.
    pub auto_security_include_docker: Option<bool>,
}

/// The override of a server or a cluster (exactly one is given).
pub async fn policy_override<'e>(
    e: impl PgExecutor<'e>,
    server: Option<Uuid>,
    cluster: Option<Uuid>,
) -> Result<Override, DbError> {
    let row = sqlx::query!(
        "SELECT auto_security_updates, auto_security_include_docker
         FROM host_maintenance_overrides
         WHERE ($1::uuid IS NOT NULL AND server_id = $1)
            OR ($2::uuid IS NOT NULL AND cluster_id = $2)",
        server,
        cluster
    )
    .fetch_optional(e)
    .await?;
    Ok(row.map_or_else(Override::default, |r| Override {
        auto_security_updates: r.auto_security_updates,
        auto_security_include_docker: r.auto_security_include_docker,
    }))
}

/// Sets (or, when both fields inherit, removes) the override of a server
/// or a cluster (exactly one is given).
pub async fn set_policy_override<'e>(
    e: impl PgExecutor<'e>,
    server: Option<Uuid>,
    cluster: Option<Uuid>,
    o: Override,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    if o == Override::default() {
        sqlx::query!(
            "DELETE FROM host_maintenance_overrides
             WHERE ($1::uuid IS NOT NULL AND server_id = $1)
                OR ($2::uuid IS NOT NULL AND cluster_id = $2)",
            server,
            cluster
        )
        .execute(e)
        .await?;
        return Ok(());
    }
    if let Some(server) = server {
        sqlx::query!(
            "INSERT INTO host_maintenance_overrides
                 (id, server_id, auto_security_updates, auto_security_include_docker, updated_by)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (server_id) DO UPDATE
                 SET auto_security_updates = EXCLUDED.auto_security_updates,
                     auto_security_include_docker = EXCLUDED.auto_security_include_docker,
                     updated_by = EXCLUDED.updated_by, updated_at = now()",
            Uuid::now_v7(),
            server,
            o.auto_security_updates,
            o.auto_security_include_docker,
            by
        )
        .execute(e)
        .await?;
    } else if let Some(cluster) = cluster {
        sqlx::query!(
            "INSERT INTO host_maintenance_overrides
                 (id, cluster_id, auto_security_updates, auto_security_include_docker, updated_by)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (cluster_id) DO UPDATE
                 SET auto_security_updates = EXCLUDED.auto_security_updates,
                     auto_security_include_docker = EXCLUDED.auto_security_include_docker,
                     updated_by = EXCLUDED.updated_by, updated_at = now()",
            Uuid::now_v7(),
            cluster,
            o.auto_security_updates,
            o.auto_security_include_docker,
            by
        )
        .execute(e)
        .await?;
    }
    Ok(())
}

/// Every override: `(server_id, cluster_id, override)`.
pub async fn policy_overrides<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(Option<Uuid>, Option<Uuid>, Override)>, DbError> {
    let rows = sqlx::query!(
        "SELECT server_id, cluster_id, auto_security_updates, auto_security_include_docker
         FROM host_maintenance_overrides"
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.server_id,
                r.cluster_id,
                Override {
                    auto_security_updates: r.auto_security_updates,
                    auto_security_include_docker: r.auto_security_include_docker,
                },
            )
        })
        .collect())
}

/// The last automatic security run of a server: `(fingerprint, run)`.
pub async fn auto_update<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
) -> Result<Option<(String, Uuid)>, DbError> {
    let row = sqlx::query!(
        "SELECT fingerprint, run_id FROM host_auto_updates WHERE server_id = $1",
        server
    )
    .fetch_optional(e)
    .await?;
    Ok(row.map(|r| (r.fingerprint, r.run_id)))
}

/// Records the automatic security run of a server.
pub async fn set_auto_update<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    fingerprint: &str,
    run: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO host_auto_updates (server_id, fingerprint, run_id) VALUES ($1, $2, $3)
         ON CONFLICT (server_id) DO UPDATE
             SET fingerprint = EXCLUDED.fingerprint, run_id = EXCLUDED.run_id, created_at = now()",
        server,
        fingerprint,
        run
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Latest stored detections of live servers: `(server, report)`.
pub async fn all_scans<'e>(e: impl PgExecutor<'e>) -> Result<Vec<(Uuid, Value)>, DbError> {
    let rows = sqlx::query!(
        "SELECT h.server_id, h.report FROM host_update_scans h
         JOIN servers s ON s.id = h.server_id WHERE s.removed_at IS NULL"
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.server_id, r.report)).collect())
}

// ---------------------------------------------------------------- scans

/// The latest detection of a server.
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    /// Server.
    pub server_id: Uuid,
    /// When.
    pub scanned_at: OffsetDateTime,
    /// The agent's report (JSON).
    pub report: Value,
    /// Why the detection failed (the report is then the previous one).
    pub error: Option<String>,
    /// Fingerprint of the updates last announced.
    pub announced: Option<String>,
}

/// The detection of a server.
pub async fn scan<'e>(e: impl PgExecutor<'e>, server: Uuid) -> Result<Option<Scan>, DbError> {
    Ok(sqlx::query_as!(
        Scan,
        "SELECT server_id, scanned_at, report, error, announced
         FROM host_update_scans WHERE server_id = $1",
        server
    )
    .fetch_optional(e)
    .await?)
}

/// Stores a successful detection.
pub async fn put_scan<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    at: OffsetDateTime,
    report: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO host_update_scans (server_id, scanned_at, report, error)
         VALUES ($1, $2, $3, NULL)
         ON CONFLICT (server_id) DO UPDATE
             SET scanned_at = EXCLUDED.scanned_at, report = EXCLUDED.report, error = NULL",
        server,
        at,
        report
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records a failed detection (keeps the previous report).
pub async fn scan_failed<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    at: OffsetDateTime,
    error: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO host_update_scans (server_id, scanned_at, report, error)
         VALUES ($1, $2, '{}'::jsonb, $3)
         ON CONFLICT (server_id) DO UPDATE SET scanned_at = EXCLUDED.scanned_at, error = $3",
        server,
        at,
        error
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the fingerprint of announced updates; true when it changed.
pub async fn set_announced<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    fingerprint: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE host_update_scans SET announced = $2
         WHERE server_id = $1 AND announced IS DISTINCT FROM $2",
        server,
        fingerprint
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Online servers whose detection is older than `before` (or missing).
pub async fn servers_due_scan<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
    limit: i64,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT s.id FROM servers s
           LEFT JOIN host_update_scans h ON h.server_id = s.id
           WHERE s.status = 'online' AND s.removed_at IS NULL
             AND (h.scanned_at IS NULL OR h.scanned_at < $1)
           ORDER BY h.scanned_at NULLS FIRST LIMIT $2"#,
        before,
        limit
    )
    .fetch_all(e)
    .await?)
}

// -------------------------------------------------------------- windows

/// A weekly maintenance window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// ID.
    pub id: Uuid,
    /// Server (or `cluster_id`).
    pub server_id: Option<Uuid>,
    /// Cluster (or `server_id`).
    pub cluster_id: Option<Uuid>,
    /// ISO weekdays.
    pub weekdays: Vec<i16>,
    /// Local start `HH:MM`.
    pub start_time: String,
    /// Length.
    pub duration_minutes: i32,
    /// IANA time zone.
    pub timezone: String,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// A window to store.
#[derive(Debug, Clone)]
pub struct NewWindow<'a> {
    /// ID.
    pub id: Uuid,
    /// Server (or cluster).
    pub server_id: Option<Uuid>,
    /// Cluster (or server).
    pub cluster_id: Option<Uuid>,
    /// ISO weekdays.
    pub weekdays: &'a [i16],
    /// `HH:MM`.
    pub start_time: &'a str,
    /// Length.
    pub duration_minutes: i32,
    /// IANA time zone.
    pub timezone: &'a str,
    /// Creator.
    pub created_by: Option<Uuid>,
}

/// Inserts a window.
pub async fn insert_window<'e>(e: impl PgExecutor<'e>, w: &NewWindow<'_>) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO maintenance_windows (id, server_id, cluster_id, weekdays, start_time,
             duration_minutes, timezone, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        w.id,
        w.server_id,
        w.cluster_id,
        w.weekdays,
        w.start_time,
        w.duration_minutes,
        w.timezone,
        w.created_by
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Updates a window's schedule.
pub async fn update_window<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    weekdays: &[i16],
    start_time: &str,
    duration_minutes: i32,
    timezone: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE maintenance_windows SET weekdays = $2, start_time = $3, duration_minutes = $4,
             timezone = $5, updated_at = now() WHERE id = $1",
        id,
        weekdays,
        start_time,
        duration_minutes,
        timezone
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Deletes a window.
pub async fn delete_window<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    let n = sqlx::query!("DELETE FROM maintenance_windows WHERE id = $1", id)
        .execute(e)
        .await?
        .rows_affected();
    Ok(n > 0)
}

/// One window.
pub async fn window<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Window>, DbError> {
    Ok(sqlx::query_as!(
        Window,
        "SELECT id, server_id, cluster_id, weekdays, start_time, duration_minutes, timezone,
                created_at, updated_at
         FROM maintenance_windows WHERE id = $1",
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Windows of a server (`server`) or a cluster (`cluster`).
pub async fn windows<'e>(
    e: impl PgExecutor<'e>,
    server: Option<Uuid>,
    cluster: Option<Uuid>,
) -> Result<Vec<Window>, DbError> {
    Ok(sqlx::query_as!(
        Window,
        "SELECT id, server_id, cluster_id, weekdays, start_time, duration_minutes, timezone,
                created_at, updated_at
         FROM maintenance_windows
         WHERE ($1::uuid IS NOT NULL AND server_id = $1)
            OR ($2::uuid IS NOT NULL AND cluster_id = $2)
         ORDER BY created_at, id",
        server,
        cluster
    )
    .fetch_all(e)
    .await?)
}

// ----------------------------------------------------------------- runs

/// An update or reboot run.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    /// ID.
    pub id: Uuid,
    /// Server.
    pub server_id: Uuid,
    /// Concurrency group.
    pub group_key: String,
    /// `update` / `reboot`.
    pub kind: String,
    /// Items (JSON).
    pub items: Value,
    /// Confirmed drain plan (JSON).
    pub plan: Value,
    /// `now` / `window`.
    pub timing: String,
    /// State.
    pub state: String,
    /// Window it may start in.
    pub window_start: Option<OffsetDateTime>,
    /// End of that window.
    pub window_end: Option<OffsetDateTime>,
    /// Steps (JSON).
    pub steps: Value,
    /// Log.
    pub log: String,
    /// Error code.
    pub error_code: Option<String>,
    /// Error message.
    pub error_message: Option<String>,
    /// A reboot is pending after it.
    pub reboot_required: bool,
    /// The k3s upgrade operation it started.
    pub cluster_operation_id: Option<Uuid>,
    /// Job.
    pub job_id: Option<Uuid>,
    /// Requester.
    pub requested_by: Option<Uuid>,
    /// Cancellation requested.
    pub cancel_requested_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
}

/// A run to insert.
#[derive(Debug, Clone)]
pub struct NewRun<'a> {
    /// ID.
    pub id: Uuid,
    /// Server.
    pub server_id: Uuid,
    /// Group.
    pub group_key: &'a str,
    /// `update` / `reboot`.
    pub kind: &'a str,
    /// Items.
    pub items: &'a Value,
    /// Drain plan.
    pub plan: &'a Value,
    /// `now` / `window`.
    pub timing: &'a str,
    /// Initial state (`queued` / `scheduled`; automatic runs
    /// `queued_guarded`, a state the previous release's leader does not
    /// start).
    pub state: &'a str,
    /// Window bounds.
    pub window_start: Option<OffsetDateTime>,
    /// Window end.
    pub window_end: Option<OffsetDateTime>,
    /// Steps.
    pub steps: &'a Value,
    /// Requester.
    pub requested_by: Option<Uuid>,
}

/// Inserts a run. `false`: the server already has an unfinished one.
pub async fn insert_run(conn: &mut PgConnection, r: &NewRun<'_>) -> Result<bool, DbError> {
    let res = sqlx::query!(
        "INSERT INTO host_update_runs (id, server_id, group_key, kind, items, plan, timing, state,
             window_start, window_end, steps, requested_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT DO NOTHING",
        r.id,
        r.server_id,
        r.group_key,
        r.kind,
        r.items,
        r.plan,
        r.timing,
        r.state,
        r.window_start,
        r.window_end,
        r.steps,
        r.requested_by
    )
    .execute(&mut *conn)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// One run.
pub async fn run<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Run>, DbError> {
    Ok(
        sqlx::query_as!(Run, "SELECT id, server_id, group_key, kind, items, plan, timing, state, window_start, window_end,
                steps, log, error_code, error_message, reboot_required, cluster_operation_id,
                job_id, requested_by, cancel_requested_at, created_at, started_at, finished_at
         FROM host_update_runs WHERE id = $1", id)
            .fetch_optional(e)
            .await?,
    )
}

/// Runs of a server, newest first.
pub async fn runs<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    limit: i64,
) -> Result<Vec<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        "SELECT id, server_id, group_key, kind, items, plan, timing, state, window_start, window_end,
                steps, log, error_code, error_message, reboot_required, cluster_operation_id,
                job_id, requested_by, cancel_requested_at, created_at, started_at, finished_at
         FROM host_update_runs WHERE server_id = $1
         ORDER BY created_at DESC LIMIT $2",
        server,
        limit
    )
    .fetch_all(e)
    .await?)
}

/// The unfinished run of a server.
pub async fn active_run<'e>(e: impl PgExecutor<'e>, server: Uuid) -> Result<Option<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        "SELECT id, server_id, group_key, kind, items, plan, timing, state, window_start, window_end,
                steps, log, error_code, error_message, reboot_required, cluster_operation_id,
                job_id, requested_by, cancel_requested_at, created_at, started_at, finished_at
         FROM host_update_runs
         WHERE server_id = $1 AND state IN ('scheduled', 'queued', 'queued_guarded', 'running')",
        server
    )
    .fetch_optional(e)
    .await?)
}

/// Runs waiting to start (`scheduled`, `queued`, `queued_guarded`), oldest
/// first.
pub async fn waiting_runs<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        "SELECT id, server_id, group_key, kind, items, plan, timing, state, window_start, window_end,
                steps, log, error_code, error_message, reboot_required, cluster_operation_id,
                job_id, requested_by, cancel_requested_at, created_at, started_at, finished_at
         FROM host_update_runs
         WHERE state IN ('scheduled', 'queued', 'queued_guarded') ORDER BY created_at, id"
    )
    .fetch_all(e)
    .await?)
}

/// Running runs per group.
pub async fn running_per_group<'e>(e: impl PgExecutor<'e>) -> Result<Vec<(String, i64)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT group_key, count(*) AS "n!" FROM host_update_runs
           WHERE state = 'running' GROUP BY group_key"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.group_key, r.n)).collect())
}

/// Moves a waiting run to another waiting state (window opened/closed).
pub async fn set_waiting<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &str,
    window_start: Option<OffsetDateTime>,
    window_end: Option<OffsetDateTime>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE host_update_runs SET state = $2, window_start = $3, window_end = $4
         WHERE id = $1 AND state IN ('scheduled', 'queued', 'queued_guarded')",
        id,
        state,
        window_start,
        window_end
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Claims a waiting run for execution (`running`, with its job).
pub async fn start_run<'e>(e: impl PgExecutor<'e>, id: Uuid, job: Uuid) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE host_update_runs SET state = 'running', job_id = $2, started_at = now()
         WHERE id = $1 AND state IN ('scheduled', 'queued', 'queued_guarded') AND cancel_requested_at IS NULL",
        id,
        job
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Replaces the steps.
pub async fn set_steps<'e>(e: impl PgExecutor<'e>, id: Uuid, steps: &Value) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE host_update_runs SET steps = $2 WHERE id = $1",
        id,
        steps
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Most log kept per run.
pub const LOG_CAP: i32 = 512 * 1024;

/// Appends log text (capped; the oldest text is kept).
pub async fn append_log<'e>(e: impl PgExecutor<'e>, id: Uuid, text: &str) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE host_update_runs SET log = left(log || $2, $3) WHERE id = $1",
        id,
        text,
        LOG_CAP
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the k3s upgrade operation.
pub async fn set_cluster_operation<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    op: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE host_update_runs SET cluster_operation_id = $2 WHERE id = $1",
        id,
        op
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Finishes a run (only from a non-terminal state).
pub async fn finish_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &str,
    code: Option<&str>,
    message: Option<&str>,
    reboot_required: bool,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE host_update_runs SET state = $2, error_code = $3, error_message = $4,
             reboot_required = $5, finished_at = now()
         WHERE id = $1 AND state IN ('scheduled', 'queued', 'queued_guarded', 'running')",
        id,
        state,
        code,
        message,
        reboot_required
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Requests cancellation. Waiting runs are cancelled at once (true);
/// running ones stop at the next step.
pub async fn request_cancel<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "UPDATE host_update_runs
         SET cancel_requested_at = coalesce(cancel_requested_at, now()),
             state = CASE WHEN state IN ('scheduled', 'queued', 'queued_guarded') THEN 'cancelled' ELSE state END,
             finished_at = CASE WHEN state IN ('scheduled', 'queued', 'queued_guarded') THEN now() ELSE finished_at END
         WHERE id = $1 AND state IN ('scheduled', 'queued', 'queued_guarded', 'running')
         RETURNING state",
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Whether cancellation was requested.
pub async fn cancel_requested<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT cancel_requested_at IS NOT NULL AS "c!" FROM host_update_runs WHERE id = $1"#,
        id
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

// ---------------------------------------------------------- prune plans

/// A stored prune plan.
#[derive(Debug, Clone, PartialEq)]
pub struct PrunePlan {
    /// ID.
    pub id: Uuid,
    /// Server.
    pub server_id: Uuid,
    /// The plan (JSON).
    pub plan: Value,
    /// Images that stay.
    pub protected_images: Vec<String>,
    /// Creator.
    pub created_by: Option<Uuid>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Executed.
    pub executed_at: Option<OffsetDateTime>,
    /// The agent's result (JSON).
    pub result: Option<Value>,
}

/// Stores a plan.
pub async fn insert_prune_plan<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    server: Uuid,
    plan: &Value,
    protected_images: &[String],
    by: Option<Uuid>,
    expires_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO docker_prune_plans (id, server_id, plan, protected_images, created_by,
             expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
        id,
        server,
        plan,
        protected_images,
        by,
        expires_at
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One plan.
pub async fn prune_plan<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<PrunePlan>, DbError> {
    Ok(sqlx::query_as!(
        PrunePlan,
        "SELECT id, server_id, plan, protected_images, created_by, created_at, expires_at,
                executed_at, result
         FROM docker_prune_plans WHERE id = $1",
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Marks a plan executed (once). False: already executed.
pub async fn claim_prune_plan<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE docker_prune_plans SET executed_at = now()
         WHERE id = $1 AND executed_at IS NULL AND expires_at > now()",
        id
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Stores the result of an executed plan.
pub async fn set_prune_result<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    result: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE docker_prune_plans SET result = $2 WHERE id = $1",
        id,
        result
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Deletes plans older than `before`.
pub async fn prune_old_plans<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM docker_prune_plans WHERE created_at < $1",
        before
    )
    .execute(e)
    .await?
    .rows_affected())
}

// --------------------------------------------------------------- alerts

/// Records an alert if none of this kind was raised since `since`; true
/// when it should be raised now.
pub async fn raise_alert<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    kind: &str,
    since: OffsetDateTime,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "INSERT INTO host_alerts (server_id, kind, raised_at) VALUES ($1, $2, now())
         ON CONFLICT (server_id, kind) DO UPDATE SET raised_at = now()
             WHERE host_alerts.raised_at < $3",
        server,
        kind,
        since
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Clears an alert (the condition went away).
pub async fn clear_alert<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    kind: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM host_alerts WHERE server_id = $1 AND kind = $2",
        server,
        kind
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------ prune keep

/// Every image reference Kubeify deployments on `server` use or used:
/// `(image, digest, config, retained)` where `retained` = the release's
/// images were not retired.
pub async fn deployment_images<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
) -> Result<Vec<(Option<String>, Option<String>, Value, bool)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT image, image_digest, config, images_retired_at IS NULL AS "retained!"
           FROM deployments WHERE server_id = $1"#,
        server
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.image, r.image_digest, r.config, r.retained))
        .collect())
}

/// IDs of live (not deleted) resources.
pub async fn live_resource_ids<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT id FROM resources WHERE deleted_at IS NULL")
            .fetch_all(e)
            .await?,
    )
}

/// A live resource placed on a server, with where it lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedResource {
    /// ID.
    pub id: Uuid,
    /// Slug.
    pub slug: String,
    /// Kind.
    pub kind: String,
    /// `running` / `stopped`.
    pub desired_state: String,
    /// Project name.
    pub project: String,
    /// Environment name.
    pub environment: String,
}

/// Live resources placed on `server` (Docker mode).
pub async fn placed_resources<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
) -> Result<Vec<PlacedResource>, DbError> {
    Ok(sqlx::query_as!(
        PlacedResource,
        r#"SELECT r.id, r.slug, r.kind, r.desired_state, p.name AS project, e.name AS environment
           FROM resources r
           JOIN projects p ON p.id = r.project_id
           JOIN environments e ON e.id = r.environment_id
           WHERE r.server_id = $1 AND r.deleted_at IS NULL
           ORDER BY r.slug, r.id"#,
        server
    )
    .fetch_all(e)
    .await?)
}
