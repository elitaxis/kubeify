//! Kubeify self-update (Phase 8): settings, verified release manifests,
//! rolling update runs with their steps, and per-server agent updates.
//!
//! Thin and typed: signature verification, planning, authorization and
//! auditing live in `kubeify-server` (`selfupdate`).

use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------------- settings

/// The settings row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `stable` / `beta`.
    pub channel: String,
    /// Install offered releases automatically in the window.
    pub auto_update: bool,
    /// ISO weekdays of the window (1 = Monday; empty = every day).
    pub window_weekdays: Vec<i16>,
    /// Local start `HH:MM`.
    pub window_start: String,
    /// Window length.
    pub window_minutes: i32,
    /// IANA time zone of the window.
    pub timezone: String,
    /// Require a recent self-backup before starting.
    pub require_backup: bool,
    /// How recent.
    pub backup_max_age_hours: i32,
    /// Agents per batch.
    pub agent_batch_size: i32,
    /// Pause between agent batches.
    pub agent_batch_pause_seconds: i32,
    /// Stop agent rollouts after more failures than this.
    pub agent_failure_threshold: i32,
    /// Last release check.
    pub last_checked_at: Option<OffsetDateTime>,
    /// Why the last check failed.
    pub last_check_error: Option<String>,
    /// Last settings change.
    pub updated_at: OffsetDateTime,
}

/// Reads the settings.
pub async fn settings<'e>(e: impl PgExecutor<'e>) -> Result<Settings, DbError> {
    Ok(sqlx::query_as!(
        Settings,
        r#"SELECT channel, auto_update, window_weekdays AS "window_weekdays!", window_start,
                  window_minutes, timezone, require_backup, backup_max_age_hours,
                  agent_batch_size, agent_batch_pause_seconds, agent_failure_threshold,
                  last_checked_at, last_check_error, updated_at
           FROM self_update_settings"#
    )
    .fetch_one(e)
    .await?)
}

/// What an administrator can change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsUpdate<'a> {
    /// Channel.
    pub channel: &'a str,
    /// Auto-update.
    pub auto_update: bool,
    /// Window weekdays.
    pub window_weekdays: &'a [i16],
    /// Window start.
    pub window_start: &'a str,
    /// Window length.
    pub window_minutes: i32,
    /// Time zone.
    pub timezone: &'a str,
    /// Require a recent self-backup.
    pub require_backup: bool,
    /// Its maximum age.
    pub backup_max_age_hours: i32,
    /// Agent batch size.
    pub agent_batch_size: i32,
    /// Pause.
    pub agent_batch_pause_seconds: i32,
    /// Failure threshold.
    pub agent_failure_threshold: i32,
}

/// Stores the settings.
pub async fn set_settings<'e>(
    e: impl PgExecutor<'e>,
    s: &SettingsUpdate<'_>,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE self_update_settings
           SET channel = $1, auto_update = $2, window_weekdays = $3, window_start = $4,
               window_minutes = $5, timezone = $6, require_backup = $7,
               backup_max_age_hours = $8, agent_batch_size = $9,
               agent_batch_pause_seconds = $10, agent_failure_threshold = $11,
               updated_at = now(), updated_by = $12"#,
        s.channel,
        s.auto_update,
        s.window_weekdays,
        s.window_start,
        s.window_minutes,
        s.timezone,
        s.require_backup,
        s.backup_max_age_hours,
        s.agent_batch_size,
        s.agent_batch_pause_seconds,
        s.agent_failure_threshold,
        by
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the outcome of a release check.
pub async fn set_checked<'e>(
    e: impl PgExecutor<'e>,
    at: OffsetDateTime,
    error: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_update_settings SET last_checked_at = $1, last_check_error = $2",
        at,
        error
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- releases

/// A verified release manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Version.
    pub version: String,
    /// Channel.
    pub channel: String,
    /// Exact signed bytes.
    pub manifest: Vec<u8>,
    /// minisign signature.
    pub signature: String,
    /// Release time.
    pub released_at: OffsetDateTime,
    /// `channel` / `upload`.
    pub source: String,
    /// When Kubeify first saw it.
    pub discovered_at: OffsetDateTime,
    /// "Update available" recorded.
    pub announced_at: Option<OffsetDateTime>,
}

/// A release to store.
#[derive(Debug, Clone, Copy)]
pub struct NewRelease<'a> {
    /// Version.
    pub version: &'a str,
    /// Channel.
    pub channel: &'a str,
    /// Signed bytes.
    pub manifest: &'a [u8],
    /// Signature.
    pub signature: &'a str,
    /// Release time.
    pub released_at: OffsetDateTime,
    /// `channel` / `upload`.
    pub source: &'a str,
    /// Uploader.
    pub uploaded_by: Option<Uuid>,
}

/// Stores (or refreshes) a verified release. Returns true when it is new.
pub async fn upsert_release<'e>(
    e: impl PgExecutor<'e>,
    r: &NewRelease<'_>,
) -> Result<bool, DbError> {
    let inserted = sqlx::query_scalar!(
        r#"INSERT INTO self_update_releases
               (version, channel, manifest, signature, released_at, source, uploaded_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           ON CONFLICT (version) DO UPDATE
               SET manifest = EXCLUDED.manifest, signature = EXCLUDED.signature,
                   channel = EXCLUDED.channel, released_at = EXCLUDED.released_at
           RETURNING (xmax = 0) AS "inserted!""#,
        r.version,
        r.channel,
        r.manifest,
        r.signature,
        r.released_at,
        r.source,
        r.uploaded_by
    )
    .fetch_one(e)
    .await?;
    Ok(inserted)
}

/// One release.
pub async fn release<'e>(
    e: impl PgExecutor<'e>,
    version: &str,
) -> Result<Option<Release>, DbError> {
    Ok(sqlx::query_as!(
        Release,
        r#"SELECT version, channel, manifest, signature, released_at, source, discovered_at,
                  announced_at
           FROM self_update_releases WHERE version = $1"#,
        version
    )
    .fetch_optional(e)
    .await?)
}

/// All stored releases (newest discovery first; callers sort by semver).
pub async fn releases<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Release>, DbError> {
    Ok(sqlx::query_as!(
        Release,
        r#"SELECT version, channel, manifest, signature, released_at, source, discovered_at,
                  announced_at
           FROM self_update_releases ORDER BY discovered_at DESC LIMIT 200"#
    )
    .fetch_all(e)
    .await?)
}

/// Marks the "update available" event as recorded. True the first time.
pub async fn mark_announced<'e>(e: impl PgExecutor<'e>, version: &str) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE self_update_releases SET announced_at = now()
         WHERE version = $1 AND announced_at IS NULL",
        version
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// ------------------------------------------------------------------ runs

/// A run.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    /// ID.
    pub id: Uuid,
    /// `update` / `rollback` / `agents`.
    pub kind: String,
    /// Version before.
    pub from_version: String,
    /// Version after.
    pub to_version: String,
    /// State.
    pub state: String,
    /// `manual` / `auto` / `cli`.
    pub trigger: String,
    /// Who asked.
    pub requested_by: Option<Uuid>,
    /// Backup override reason.
    pub backup_override_reason: Option<String>,
    /// The plan.
    pub plan: Value,
    /// Step running now.
    pub current_step: Option<String>,
    /// Why it failed.
    pub error: Option<String>,
    /// Cancel no longer possible.
    pub point_of_no_return_at: Option<OffsetDateTime>,
    /// Contract migrations ran.
    pub contract_applied_at: Option<OffsetDateTime>,
    /// Control-plane hosts declared permanently gone for the contract step
    /// (`[{"server_id", "reason", "by", "at"}]`).
    pub contract_ignored_hosts: Value,
    /// Cancel requested.
    pub cancel_requested_at: Option<OffsetDateTime>,
    /// The job.
    pub job_id: Option<Uuid>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
}

/// A run to record.
#[derive(Debug, Clone)]
pub struct NewRun<'a> {
    /// ID.
    pub id: Uuid,
    /// Kind.
    pub kind: &'a str,
    /// From.
    pub from_version: &'a str,
    /// To.
    pub to_version: &'a str,
    /// Trigger.
    pub trigger: &'a str,
    /// Requester.
    pub requested_by: Option<Uuid>,
    /// Override reason.
    pub backup_override_reason: Option<&'a str>,
    /// Plan.
    pub plan: &'a Value,
}

/// Inserts a queued run. `false` when another run is active.
pub async fn insert_run(conn: &mut PgConnection, r: &NewRun<'_>) -> Result<bool, DbError> {
    let res = sqlx::query!(
        r#"INSERT INTO self_update_runs
               (id, kind, from_version, to_version, trigger, requested_by,
                backup_override_reason, plan)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT DO NOTHING"#,
        r.id,
        r.kind,
        r.from_version,
        r.to_version,
        r.trigger,
        r.requested_by,
        r.backup_override_reason,
        r.plan
    )
    .execute(conn)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Records the job of a run.
pub async fn set_job<'e>(e: impl PgExecutor<'e>, id: Uuid, job: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_update_runs SET job_id = $2 WHERE id = $1",
        id,
        job
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One run.
pub async fn run<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        r#"SELECT id, kind, from_version, to_version, state, trigger, requested_by,
                  backup_override_reason, plan, current_step, error, point_of_no_return_at,
                  contract_applied_at, contract_ignored_hosts, cancel_requested_at, job_id,
                  created_at, started_at, finished_at
           FROM self_update_runs WHERE id = $1"#,
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Recent runs, newest first.
pub async fn runs<'e>(e: impl PgExecutor<'e>, limit: i64) -> Result<Vec<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        r#"SELECT id, kind, from_version, to_version, state, trigger, requested_by,
                  backup_override_reason, plan, current_step, error, point_of_no_return_at,
                  contract_applied_at, contract_ignored_hosts, cancel_requested_at, job_id,
                  created_at, started_at, finished_at
           FROM self_update_runs ORDER BY created_at DESC, id DESC LIMIT $1"#,
        limit
    )
    .fetch_all(e)
    .await?)
}

/// The active (queued or running) run.
pub async fn active_run<'e>(e: impl PgExecutor<'e>) -> Result<Option<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        r#"SELECT id, kind, from_version, to_version, state, trigger, requested_by,
                  backup_override_reason, plan, current_step, error, point_of_no_return_at,
                  contract_applied_at, contract_ignored_hosts, cancel_requested_at, job_id,
                  created_at, started_at, finished_at
           FROM self_update_runs WHERE state IN ('queued', 'running')"#
    )
    .fetch_optional(e)
    .await?)
}

/// The newest finished update to `version` (auto-update does not retry a
/// release whose run failed).
pub async fn last_run_to<'e>(
    e: impl PgExecutor<'e>,
    version: &str,
) -> Result<Option<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        r#"SELECT id, kind, from_version, to_version, state, trigger, requested_by,
                  backup_override_reason, plan, current_step, error, point_of_no_return_at,
                  contract_applied_at, contract_ignored_hosts, cancel_requested_at, job_id,
                  created_at, started_at, finished_at
           FROM self_update_runs WHERE kind = 'update' AND to_version = $1
           ORDER BY created_at DESC LIMIT 1"#,
        version
    )
    .fetch_optional(e)
    .await?)
}

/// The newest succeeded update (what a rollback returns from).
pub async fn last_succeeded_update<'e>(e: impl PgExecutor<'e>) -> Result<Option<Run>, DbError> {
    Ok(sqlx::query_as!(
        Run,
        r#"SELECT id, kind, from_version, to_version, state, trigger, requested_by,
                  backup_override_reason, plan, current_step, error, point_of_no_return_at,
                  contract_applied_at, contract_ignored_hosts, cancel_requested_at, job_id,
                  created_at, started_at, finished_at
           FROM self_update_runs WHERE kind IN ('update', 'rollback') AND state = 'succeeded'
           ORDER BY finished_at DESC NULLS LAST, created_at DESC LIMIT 1"#
    )
    .fetch_optional(e)
    .await?)
}

/// Marks a run running (idempotent; keeps the first start time).
pub async fn mark_running<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_update_runs SET state = 'running', started_at = COALESCE(started_at, now())
         WHERE id = $1 AND state IN ('queued', 'running')",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets the step running now.
pub async fn set_current_step<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    step: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_update_runs SET current_step = $2 WHERE id = $1",
        id,
        step
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the point of no return (first host swap). Returns false when a
/// cancel was requested first (the caller must stop instead).
pub async fn pass_point_of_no_return<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE self_update_runs SET point_of_no_return_at = COALESCE(point_of_no_return_at, now())
         WHERE id = $1 AND cancel_requested_at IS NULL",
        id
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Records that contract migrations ran.
pub async fn mark_contract_applied<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_update_runs SET contract_applied_at = COALESCE(contract_applied_at, now())
         WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Adds a control-plane host to an active run's contract exceptions
/// (`entry`: `{"server_id", "reason", "by", "at"}`). False when the run is
/// not active or its contract migrations already ran.
pub async fn ignore_contract_host<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    entry: &Value,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE self_update_runs
           SET contract_ignored_hosts = contract_ignored_hosts || jsonb_build_array($2::jsonb)
           WHERE id = $1 AND kind = 'update' AND state IN ('queued', 'running')
             AND contract_applied_at IS NULL"#,
        id,
        entry,
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Requests cancellation. Returns false once the point of no return passed
/// (or the run is not active).
pub async fn request_cancel<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE self_update_runs SET cancel_requested_at = COALESCE(cancel_requested_at, now())
         WHERE id = $1 AND state IN ('queued', 'running') AND point_of_no_return_at IS NULL",
        id
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Finishes a run (only an active one).
pub async fn finish<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &str,
    error: Option<&str>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE self_update_runs SET state = $2, error = $3, finished_at = now(),
                current_step = NULL
         WHERE id = $1 AND state IN ('queued', 'running')",
        id,
        state,
        error
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// ----------------------------------------------------------------- steps

/// A step of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Order.
    pub seq: i32,
    /// Stable key (`preflight`, `control_plane:<server>`, `contract`,
    /// `agents:<n>`).
    pub key: String,
    /// Title.
    pub title: String,
    /// State.
    pub state: String,
    /// One-line status.
    pub detail: String,
    /// Log (bounded).
    pub log: String,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
}

/// Most log text kept per step.
pub const STEP_LOG_CAP: i32 = 64 * 1024;

/// Creates the steps of a run (pending), in order.
pub async fn insert_steps(
    conn: &mut PgConnection,
    run: Uuid,
    steps: &[(String, String)],
) -> Result<(), DbError> {
    for (i, (key, title)) in steps.iter().enumerate() {
        let seq = i32::try_from(i).unwrap_or(i32::MAX);
        sqlx::query!(
            "INSERT INTO self_update_steps (run_id, seq, key, title) VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING",
            run,
            seq,
            key,
            title
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Appends a step (after the existing ones), e.g. an agent batch.
pub async fn append_step<'e>(
    e: impl PgExecutor<'e>,
    run: Uuid,
    key: &str,
    title: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO self_update_steps (run_id, seq, key, title)
         SELECT $1, COALESCE(max(seq) + 1, 0), $2, $3 FROM self_update_steps WHERE run_id = $1
         ON CONFLICT DO NOTHING",
        run,
        key,
        title
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The steps of a run, in order.
pub async fn steps<'e>(e: impl PgExecutor<'e>, run: Uuid) -> Result<Vec<Step>, DbError> {
    Ok(sqlx::query_as!(
        Step,
        r#"SELECT seq, key, title, state, detail, log, started_at, finished_at
           FROM self_update_steps WHERE run_id = $1 ORDER BY seq"#,
        run
    )
    .fetch_all(e)
    .await?)
}

/// Sets a step's state and detail (start/finish times follow the state).
pub async fn set_step<'e>(
    e: impl PgExecutor<'e>,
    run: Uuid,
    key: &str,
    state: &str,
    detail: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE self_update_steps
           SET state = $3, detail = $4,
               started_at = CASE WHEN $3 = 'pending' THEN started_at
                                 ELSE COALESCE(started_at, now()) END,
               finished_at = CASE WHEN $3 IN ('pending', 'running') THEN NULL ELSE now() END
           WHERE run_id = $1 AND key = $2"#,
        run,
        key,
        state,
        detail
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Appends log lines to a step (keeps the newest [`STEP_LOG_CAP`] bytes).
pub async fn append_log<'e>(
    e: impl PgExecutor<'e>,
    run: Uuid,
    key: &str,
    text: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE self_update_steps
           SET log = right(log || $3, $4)
           WHERE run_id = $1 AND key = $2"#,
        run,
        key,
        text,
        STEP_LOG_CAP
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Replaces a step's log (a host's update process reports its whole log).
pub async fn set_log<'e>(
    e: impl PgExecutor<'e>,
    run: Uuid,
    key: &str,
    text: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_update_steps SET log = right($3, $4) WHERE run_id = $1 AND key = $2",
        run,
        key,
        text,
        STEP_LOG_CAP
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks every pending step of a run with `state` (cancelled/skipped).
pub async fn close_pending_steps<'e>(
    e: impl PgExecutor<'e>,
    run: Uuid,
    state: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_update_steps SET state = $2, finished_at = now()
         WHERE run_id = $1 AND state IN ('pending', 'running')",
        run,
        state
    )
    .execute(e)
    .await?;
    Ok(())
}

// --------------------------------------------------------- agent updates

/// The last agent update of a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentUpdate {
    /// Server.
    pub server_id: Uuid,
    /// Run (none for "update this agent").
    pub run_id: Option<Uuid>,
    /// Version before.
    pub from_version: String,
    /// Target.
    pub to_version: String,
    /// `queued` / `updating` / `succeeded` / `failed` / `rolled_back`.
    pub state: String,
    /// Why it failed.
    pub error: Option<String>,
    /// Started.
    pub started_at: OffsetDateTime,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
}

/// An `updating` agent record older than this belongs to an update whose
/// control plane died mid-way; a new update may take it over.
pub const STALE_AGENT_UPDATE_SECS: i64 = 3600;

/// Claims a server's agent for an update (replaces the previous record).
/// A conditional transition: false while another update of that agent is
/// `updating` (unless it is the same run re-entering after a restart, or
/// the record is older than [`STALE_AGENT_UPDATE_SECS`]), so two updates
/// never own one agent.
pub async fn start_agent_update<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    run: Option<Uuid>,
    from: &str,
    to: &str,
    by: Option<Uuid>,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        r#"INSERT INTO agent_updates (server_id, run_id, from_version, to_version, state,
                                      requested_by)
           VALUES ($1, $2, $3, $4, 'updating', $5)
           ON CONFLICT (server_id) DO UPDATE
               SET run_id = EXCLUDED.run_id, from_version = EXCLUDED.from_version,
                   to_version = EXCLUDED.to_version, state = 'updating', error = NULL,
                   requested_by = EXCLUDED.requested_by, started_at = now(), finished_at = NULL
               WHERE agent_updates.state <> 'updating'
                  OR ($2::uuid IS NOT NULL AND agent_updates.run_id = $2)
                  OR agent_updates.started_at < now() - make_interval(secs => $6)"#,
        server,
        run,
        from,
        to,
        by,
        STALE_AGENT_UPDATE_SECS as f64
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Finishes an agent update.
pub async fn finish_agent_update<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    state: &str,
    error: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE agent_updates SET state = $2, error = $3, finished_at = now()
         WHERE server_id = $1",
        server,
        state,
        error
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Every server's last agent update.
pub async fn agent_updates<'e>(e: impl PgExecutor<'e>) -> Result<Vec<AgentUpdate>, DbError> {
    Ok(sqlx::query_as!(
        AgentUpdate,
        r#"SELECT server_id, run_id, from_version, to_version, state, error, started_at,
                  finished_at
           FROM agent_updates"#
    )
    .fetch_all(e)
    .await?)
}

/// One server's last agent update.
pub async fn agent_update<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
) -> Result<Option<AgentUpdate>, DbError> {
    Ok(sqlx::query_as!(
        AgentUpdate,
        r#"SELECT server_id, run_id, from_version, to_version, state, error, started_at,
                  finished_at
           FROM agent_updates WHERE server_id = $1"#,
        server
    )
    .fetch_optional(e)
    .await?)
}

// ------------------------------------------------------ control plane

/// A live control-plane instance (heartbeat within `fresh`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveInstance {
    /// Instance ID.
    pub id: Uuid,
    /// Container host name.
    pub hostname: String,
    /// Version it runs.
    pub version: String,
    /// Started.
    pub started_at: OffsetDateTime,
}

/// Instances whose heartbeat is newer than `since`.
pub async fn live_instances<'e>(
    e: impl PgExecutor<'e>,
    since: OffsetDateTime,
) -> Result<Vec<LiveInstance>, DbError> {
    Ok(sqlx::query_as!(
        LiveInstance,
        r#"SELECT id, hostname, version, started_at FROM control_plane_instances
           WHERE heartbeat_at >= $1 ORDER BY started_at"#,
        since
    )
    .fetch_all(e)
    .await?)
}

// ------------------------------------------- control-plane host replacement

/// Advisory lock key (transaction level) under which the replacement lease
/// and update runs are checked against each other.
pub const REPLACEMENT_LOCK_KEY: i64 = 0x6b75_6265_6366_7031; // "kubecfp1"

/// The holder of the replacement lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacementLease {
    /// Who holds it (`cli:<host>`).
    pub holder: String,
    /// Taken with `--force` (guards skipped, audited).
    pub forced: bool,
    /// Why it was forced.
    pub reason: Option<String>,
    /// Taken.
    pub acquired_at: OffsetDateTime,
    /// Free after this.
    pub expires_at: OffsetDateTime,
}

/// Serializes lease and run checks (in `conn`'s transaction).
pub async fn lock_replacement(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query!("SELECT pg_advisory_xact_lock($1)", REPLACEMENT_LOCK_KEY)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The unexpired replacement lease, if any.
pub async fn replacement_lease<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Option<ReplacementLease>, DbError> {
    Ok(sqlx::query_as!(
        ReplacementLease,
        "SELECT holder, forced, reason, acquired_at, expires_at
         FROM control_plane_replacement_lease WHERE expires_at > now()"
    )
    .fetch_optional(e)
    .await?)
}

/// Takes (or renews, for the same holder) the replacement lease for
/// `ttl_secs`. Call after [`lock_replacement`]. False when another holder
/// has an unexpired lease (unless `force`).
pub async fn take_replacement_lease(
    conn: &mut PgConnection,
    holder: &str,
    ttl_secs: i64,
    force: bool,
    reason: Option<&str>,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "INSERT INTO control_plane_replacement_lease (holder, forced, reason, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))
         ON CONFLICT (singleton) DO UPDATE
           SET holder = EXCLUDED.holder, forced = EXCLUDED.forced, reason = EXCLUDED.reason,
               acquired_at = now(), expires_at = EXCLUDED.expires_at
           WHERE control_plane_replacement_lease.expires_at <= now()
              OR control_plane_replacement_lease.holder = EXCLUDED.holder
              OR $2",
        holder,
        force,
        reason,
        ttl_secs as f64
    )
    .execute(&mut *conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Marks a lease taken by the new release for a `kubeify update` that got
/// none ([`release_reserved`] gives it back).
const RESERVED: &str = "reserved by the new release";

/// Takes the lease for `holder` unless it is held already. Call after
/// [`lock_replacement`].
pub async fn reserve_replacement(
    conn: &mut PgConnection,
    holder: &str,
    ttl_secs: i64,
) -> Result<bool, DbError> {
    take_replacement_lease(conn, holder, ttl_secs, false, Some(RESERVED)).await
}

/// Gives back a lease of [`reserve_replacement`]: the update is confirmed.
pub async fn release_reserved<'e>(e: impl PgExecutor<'e>) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM control_plane_replacement_lease WHERE reason = $1",
        RESERVED
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Gives the lease back (only `holder`'s).
pub async fn release_replacement_lease<'e>(
    e: impl PgExecutor<'e>,
    holder: &str,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "DELETE FROM control_plane_replacement_lease WHERE holder = $1",
        holder
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}
