//! Kubeify self-backups (Phase 7, control-plane half): the schedule,
//! retention and recovery-key settings, the destinations self-backups go
//! to, the install settings the installer recorded, and the run history.
//!
//! Thin and typed like the rest of the crate: validation, authorization,
//! encryption and auditing live in `kubeify-server`.

use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------------- settings

/// The settings row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfBackupSettings {
    /// Stable ID of this installation.
    pub installation_id: Uuid,
    /// Scheduled backups on/off.
    pub enabled: bool,
    /// Cron expression.
    pub schedule: String,
    /// IANA time zone of the schedule.
    pub timezone: String,
    /// Retention: newest N.
    pub keep_last: i32,
    /// Retention: newest per day, last N days.
    pub keep_daily: i32,
    /// Retention: newest per ISO week, last N weeks.
    pub keep_weekly: i32,
    /// Retention: newest per month, last N months.
    pub keep_monthly: i32,
    /// Recovery key, public half (`kubeify-rk1-…`).
    pub recovery_public_key: Option<String>,
    /// Its ID (`rk-…`).
    pub recovery_key_id: Option<String>,
    /// When it was set.
    pub recovery_key_set_at: Option<OffsetDateTime>,
    /// The manifest verify key exported with the recovery key
    /// (`kubeify-sv1-…`).
    pub manifest_verify_key: Option<String>,
    /// Next scheduled slot.
    pub next_run_at: Option<OffsetDateTime>,
    /// What the installer recorded about the control-plane host.
    pub install_settings: Option<Value>,
    /// When it recorded it.
    pub install_settings_at: Option<OffsetDateTime>,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// Reads the settings.
pub async fn settings<'e>(e: impl PgExecutor<'e>) -> Result<SelfBackupSettings, DbError> {
    Ok(sqlx::query_as!(
        SelfBackupSettings,
        r#"SELECT installation_id, enabled, schedule, timezone, keep_last, keep_daily,
                  keep_weekly, keep_monthly, recovery_public_key, recovery_key_id,
                  recovery_key_set_at, manifest_verify_key, next_run_at, install_settings,
                  install_settings_at, updated_at
           FROM self_backup_settings"#
    )
    .fetch_one(e)
    .await?)
}

/// Locks the settings row (`FOR UPDATE`) in `conn`'s transaction.
pub async fn lock_settings(conn: &mut PgConnection) -> Result<SelfBackupSettings, DbError> {
    Ok(sqlx::query_as!(
        SelfBackupSettings,
        r#"SELECT installation_id, enabled, schedule, timezone, keep_last, keep_daily,
                  keep_weekly, keep_monthly, recovery_public_key, recovery_key_id,
                  recovery_key_set_at, manifest_verify_key, next_run_at, install_settings,
                  install_settings_at, updated_at
           FROM self_backup_settings FOR UPDATE"#
    )
    .fetch_one(conn)
    .await?)
}

/// The schedule and retention part of the settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleSettings {
    /// Scheduled backups on/off.
    pub enabled: bool,
    /// Cron expression (validated by the caller).
    pub schedule: String,
    /// IANA time zone (validated by the caller).
    pub timezone: String,
    /// Retention: newest N.
    pub keep_last: i32,
    /// Retention: daily.
    pub keep_daily: i32,
    /// Retention: weekly.
    pub keep_weekly: i32,
    /// Retention: monthly.
    pub keep_monthly: i32,
    /// Next slot (computed by the caller; `None` while disabled).
    pub next_run_at: Option<OffsetDateTime>,
}

/// Stores the schedule and retention.
pub async fn set_schedule<'e>(
    e: impl PgExecutor<'e>,
    s: &ScheduleSettings,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE self_backup_settings
           SET enabled = $1, schedule = $2, timezone = $3, keep_last = $4, keep_daily = $5,
               keep_weekly = $6, keep_monthly = $7, next_run_at = $8,
               updated_at = now(), updated_by = $9"#,
        s.enabled,
        s.schedule,
        s.timezone,
        s.keep_last,
        s.keep_daily,
        s.keep_weekly,
        s.keep_monthly,
        s.next_run_at,
        by,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets the next scheduled slot.
pub async fn set_next_run<'e>(
    e: impl PgExecutor<'e>,
    next: Option<OffsetDateTime>,
) -> Result<(), DbError> {
    sqlx::query!("UPDATE self_backup_settings SET next_run_at = $1", next)
        .execute(e)
        .await?;
    Ok(())
}

/// The recovery key's public half (`kubeify-rk1-…`), when one is set.
/// Every backup (self and workload) adds a `recovery` key wrap with it.
pub async fn recovery_public_key<'e>(e: impl PgExecutor<'e>) -> Result<Option<String>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT recovery_public_key FROM self_backup_settings")
            .fetch_one(e)
            .await?,
    )
}

/// The new recovery key and the manifest signing key generated with it.
#[derive(Debug, Clone, Copy)]
pub struct NewRecoveryKey<'a> {
    /// Recovery key, public half (`kubeify-rk1-…`).
    pub public_key: &'a str,
    /// Its ID (`rk-…`).
    pub key_id: &'a str,
    /// The manifest signing key's seed, encrypted with the instance data
    /// key.
    pub signing_key_enc: &'a [u8],
    /// Its verify half (`kubeify-sv1-…`).
    pub verify_key: &'a str,
}

/// Replaces the recovery key (public half and its ID) and the manifest
/// signing key that goes with it.
pub async fn set_recovery_key<'e>(
    e: impl PgExecutor<'e>,
    k: &NewRecoveryKey<'_>,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE self_backup_settings
           SET recovery_public_key = $1, recovery_key_id = $2, recovery_key_set_at = now(),
               recovery_key_set_by = $3, manifest_signing_key = $4, manifest_verify_key = $5,
               updated_at = now(), updated_by = $3"#,
        k.public_key,
        k.key_id,
        by,
        k.signing_key_enc,
        k.verify_key,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The encrypted manifest signing key, when one is set.
pub async fn manifest_signing_key<'e>(e: impl PgExecutor<'e>) -> Result<Option<Vec<u8>>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT manifest_signing_key FROM self_backup_settings")
            .fetch_one(e)
            .await?,
    )
}

/// Records the installer's settings of the control-plane host.
pub async fn set_install_settings<'e>(e: impl PgExecutor<'e>, v: &Value) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_backup_settings SET install_settings = $1, install_settings_at = now()",
        v
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The newest applied migration (the schema version a dump carries).
pub async fn schema_version<'e>(e: impl PgExecutor<'e>) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT COALESCE(max(version), 0) AS "v!" FROM _sqlx_migrations WHERE success"#
    )
    .fetch_one(e)
    .await?)
}

// --------------------------------------------------------- destinations

/// Destination IDs self-backups are written to.
pub async fn destination_ids<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT destination_id FROM self_backup_destinations ORDER BY added_at, destination_id"
    )
    .fetch_all(e)
    .await?)
}

/// Replaces the destination list (in `conn`'s transaction). Returns
/// `false` when an ID is not an instance-scoped destination.
pub async fn set_destinations(
    conn: &mut PgConnection,
    ids: &[Uuid],
    by: Option<Uuid>,
) -> Result<bool, DbError> {
    let known: i64 = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM backup_destinations
           WHERE id = ANY($1) AND org_id IS NULL"#,
        ids
    )
    .fetch_one(&mut *conn)
    .await?;
    let mut unique = ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if usize::try_from(known).unwrap_or(0) != unique.len() {
        return Ok(false);
    }
    sqlx::query!(
        "DELETE FROM self_backup_destinations WHERE NOT (destination_id = ANY($1))",
        &unique
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"INSERT INTO self_backup_destinations (destination_id, added_by)
           SELECT unnest($1::uuid[]), $2
           ON CONFLICT (destination_id) DO NOTHING"#,
        &unique,
        by,
    )
    .execute(&mut *conn)
    .await?;
    Ok(true)
}

// ----------------------------------------------------------------- runs

/// A self-backup run (or missed slot).
#[derive(Debug, Clone, PartialEq)]
pub struct SelfBackup {
    /// ID (also the backup ID in the manifest and the destination path).
    pub id: Uuid,
    /// queued, running, succeeded, partial, failed, cancelled, missed.
    pub status: String,
    /// schedule, manual, cli.
    pub trigger: String,
    /// Scheduled slot.
    pub scheduled_for: Option<OffsetDateTime>,
    /// Queue job.
    pub job_id: Option<Uuid>,
    /// Control-plane host whose agent ran it.
    pub server_id: Option<Uuid>,
    /// Who asked (manual).
    pub requested_by: Option<Uuid>,
    /// Kubeify version that took it.
    pub kubeify_version: String,
    /// Schema version of the dump.
    pub schema_version: i64,
    /// Recovery key it is sealed to.
    pub recovery_key_id: String,
    /// Bytes before compression and encryption.
    pub plaintext_size: i64,
    /// Bytes stored (per destination).
    pub stored_size: i64,
    /// Outcome per destination.
    pub destinations: Value,
    /// Why it failed.
    pub error: String,
    /// Missed slots (status missed).
    pub missed_count: i32,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
    /// Removed from its destinations.
    pub pruned_at: Option<OffsetDateTime>,
    /// A restore used it.
    pub restored_at: Option<OffsetDateTime>,
    /// The control plane checked its manifest signature (or `kubeify
    /// restore` restored it).
    pub verified: bool,
    /// Copies written completely to destinations that still exist (0 once
    /// pruned). The backup a `kubeify restore` came from has no recorded
    /// outcome (its run was still in flight in its own dump): it counts
    /// the configured self-backup destinations, which that run wrote to
    /// (deleting them all leaves it with none).
    pub stored_copies: i64,
}

impl SelfBackup {
    /// Whether it counts as a restorable point for the update preflight:
    /// succeeded, verified, not pruned and still stored on a destination
    /// that exists (the same rule as [`last_outcome`]).
    #[must_use]
    pub fn counts_for_update(&self) -> bool {
        self.status == "succeeded"
            && self.verified
            && self.pruned_at.is_none()
            && self.stored_copies > 0
    }
}

/// A new run.
#[derive(Debug, Clone)]
pub struct NewSelfBackup<'a> {
    /// ID.
    pub id: Uuid,
    /// Initial status (queued, or missed).
    pub status: &'a str,
    /// schedule, manual, cli.
    pub trigger: &'a str,
    /// Scheduled slot.
    pub scheduled_for: Option<OffsetDateTime>,
    /// Who asked.
    pub requested_by: Option<Uuid>,
    /// Missed slots.
    pub missed_count: i32,
    /// Error text (missed: why).
    pub error: &'a str,
}

/// Inserts a run. Returns `false` when its slot already has one.
pub async fn insert<'e>(e: impl PgExecutor<'e>, b: &NewSelfBackup<'_>) -> Result<bool, DbError> {
    let done = matches!(b.status, "missed");
    let r = sqlx::query!(
        r#"INSERT INTO self_backups (id, status, trigger, scheduled_for, requested_by,
                                     missed_count, error, finished_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8 THEN now() END)
           ON CONFLICT (scheduled_for) WHERE scheduled_for IS NOT NULL DO NOTHING"#,
        b.id,
        b.status,
        b.trigger,
        b.scheduled_for,
        b.requested_by,
        b.missed_count,
        b.error,
        done,
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Records the queue job of a run.
pub async fn set_job<'e>(e: impl PgExecutor<'e>, id: Uuid, job: Uuid) -> Result<(), DbError> {
    sqlx::query!("UPDATE self_backups SET job_id = $2 WHERE id = $1", id, job)
        .execute(e)
        .await?;
    Ok(())
}

/// What a run is about to write.
#[derive(Debug, Clone)]
pub struct Started<'a> {
    /// Agent that runs the dump.
    pub server_id: Uuid,
    /// Kubeify version.
    pub kubeify_version: &'a str,
    /// Schema version.
    pub schema_version: i64,
    /// Recovery key.
    pub recovery_key_id: &'a str,
}

/// Marks a queued run as running. Returns `false` when it is not queued
/// or running any more (cancelled, or finished by an earlier attempt).
pub async fn mark_running<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    s: &Started<'_>,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        r#"UPDATE self_backups
           SET status = 'running', server_id = $2, kubeify_version = $3, schema_version = $4,
               recovery_key_id = $5, started_at = COALESCE(started_at, now()), error = ''
           WHERE id = $1 AND status IN ('queued', 'running')"#,
        id,
        s.server_id,
        s.kubeify_version,
        s.schema_version,
        s.recovery_key_id,
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// The outcome of a run.
#[derive(Debug, Clone)]
pub struct Finished<'a> {
    /// succeeded, partial, failed, cancelled.
    pub status: &'a str,
    /// Bytes before compression/encryption.
    pub plaintext_size: i64,
    /// Bytes stored.
    pub stored_size: i64,
    /// Outcome per destination.
    pub destinations: &'a Value,
    /// Error text.
    pub error: &'a str,
    /// The control plane checked the written manifest's signature (only
    /// verified successes count as a restorable point, DS 7–8 N1).
    pub verified: bool,
}

/// Records a run's outcome (only while it is queued or running).
pub async fn finish<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    f: &Finished<'_>,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        r#"UPDATE self_backups
           SET status = $2, plaintext_size = $3, stored_size = $4, destinations = $5,
               error = $6, verified = $7, finished_at = now()
           WHERE id = $1 AND status IN ('queued', 'running')"#,
        id,
        f.status,
        f.plaintext_size,
        f.stored_size,
        f.destinations,
        f.error,
        f.verified,
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// One run.
pub async fn get<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<SelfBackup>, DbError> {
    Ok(sqlx::query_as!(
        SelfBackup,
        r#"SELECT id, status, trigger, scheduled_for, job_id, server_id, requested_by,
                  kubeify_version, schema_version, recovery_key_id, plaintext_size, stored_size,
                  destinations, error, missed_count, created_at, started_at, finished_at,
                  pruned_at, restored_at, verified,
                  CASE WHEN pruned_at IS NOT NULL THEN 0
                       WHEN restored_at IS NOT NULL
                            AND jsonb_array_length(self_backups.destinations) = 0
                         THEN (SELECT count(*) FROM self_backup_destinations)
                       ELSE (SELECT count(*) FROM jsonb_array_elements(self_backups.destinations) d
                             JOIN backup_destinations bd ON bd.id::text = d->>'id'
                             WHERE d->>'ok' = 'true') END AS "stored_copies!"
           FROM self_backups WHERE id = $1"#,
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Runs, newest first; `before` pages by creation time.
pub async fn list<'e>(
    e: impl PgExecutor<'e>,
    limit: i64,
    before: Option<OffsetDateTime>,
) -> Result<Vec<SelfBackup>, DbError> {
    Ok(sqlx::query_as!(
        SelfBackup,
        r#"SELECT id, status, trigger, scheduled_for, job_id, server_id, requested_by,
                  kubeify_version, schema_version, recovery_key_id, plaintext_size, stored_size,
                  destinations, error, missed_count, created_at, started_at, finished_at,
                  pruned_at, restored_at, verified,
                  CASE WHEN pruned_at IS NOT NULL THEN 0
                       WHEN restored_at IS NOT NULL
                            AND jsonb_array_length(self_backups.destinations) = 0
                         THEN (SELECT count(*) FROM self_backup_destinations)
                       ELSE (SELECT count(*) FROM jsonb_array_elements(self_backups.destinations) d
                             JOIN backup_destinations bd ON bd.id::text = d->>'id'
                             WHERE d->>'ok' = 'true') END AS "stored_copies!"
           FROM self_backups
           WHERE $2::timestamptz IS NULL OR created_at < $2
           ORDER BY created_at DESC, id DESC
           LIMIT $1"#,
        limit,
        before,
    )
    .fetch_all(e)
    .await?)
}

/// Backups whose data is still on their destinations (succeeded or
/// partial, not pruned), newest first: the input of retention.
pub async fn stored<'e>(e: impl PgExecutor<'e>) -> Result<Vec<SelfBackup>, DbError> {
    Ok(sqlx::query_as!(
        SelfBackup,
        r#"SELECT id, status, trigger, scheduled_for, job_id, server_id, requested_by,
                  kubeify_version, schema_version, recovery_key_id, plaintext_size, stored_size,
                  destinations, error, missed_count, created_at, started_at, finished_at,
                  pruned_at, restored_at, verified,
                  CASE WHEN pruned_at IS NOT NULL THEN 0
                       WHEN restored_at IS NOT NULL
                            AND jsonb_array_length(self_backups.destinations) = 0
                         THEN (SELECT count(*) FROM self_backup_destinations)
                       ELSE (SELECT count(*) FROM jsonb_array_elements(self_backups.destinations) d
                             JOIN backup_destinations bd ON bd.id::text = d->>'id'
                             WHERE d->>'ok' = 'true') END AS "stored_copies!"
           FROM self_backups
           WHERE status IN ('succeeded', 'partial') AND pruned_at IS NULL
           ORDER BY created_at DESC, id DESC"#
    )
    .fetch_all(e)
    .await?)
}

/// Time of the newest successful backup and of the newest run's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastOutcome {
    /// Newest `succeeded` run (finished) whose manifest signature the
    /// control plane verified and that is still restorable: not pruned,
    /// and written completely to at least one destination that still
    /// exists (DS 7–8 N7; see [`SelfBackup::stored_copies`] for the backup
    /// a restore came from). The update preflight, its plan, `update
    /// status` and the settings view all read this.
    pub last_success_at: Option<OffsetDateTime>,
    /// Newest `failed`/`partial`/`missed` run.
    pub last_failure_at: Option<OffsetDateTime>,
}

/// The last-success indicator.
pub async fn last_outcome<'e>(e: impl PgExecutor<'e>) -> Result<LastOutcome, DbError> {
    Ok(sqlx::query_as!(
        LastOutcome,
        r#"SELECT
             (SELECT max(finished_at) FROM self_backups b
               WHERE b.status = 'succeeded' AND b.verified AND b.pruned_at IS NULL
                 AND CASE WHEN b.restored_at IS NOT NULL
                               AND jsonb_array_length(b.destinations) = 0
                            THEN EXISTS (SELECT 1 FROM self_backup_destinations)
                          ELSE EXISTS (SELECT 1 FROM jsonb_array_elements(b.destinations) d
                                       JOIN backup_destinations bd ON bd.id::text = d->>'id'
                                       WHERE d->>'ok' = 'true') END) AS last_success_at,
             (SELECT max(COALESCE(finished_at, created_at)) FROM self_backups
               WHERE status IN ('failed', 'partial', 'missed')) AS last_failure_at"#
    )
    .fetch_one(e)
    .await?)
}

/// Whether a run is queued or running.
pub async fn active<'e>(e: impl PgExecutor<'e>) -> Result<Option<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id FROM self_backups WHERE status IN ('queued', 'running')
           ORDER BY created_at LIMIT 1"#
    )
    .fetch_optional(e)
    .await?)
}

/// Runs stuck in `queued`/`running` whose job ended without finishing
/// them (the control plane died mid-run; the job is not retried) at least
/// ten minutes ago. The delay leaves a restored control plane time to mark
/// the backup it was restored from (its row was `running` in the dump and
/// its job is dead-lettered when the restored control plane starts).
pub async fn stuck<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT b.id FROM self_backups b
         WHERE b.status IN ('queued', 'running') AND b.job_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id = b.job_id
                           AND (j.state IN ('queued', 'running')
                                OR j.finished_at > now() - interval '10 minutes'))
           AND b.created_at < now() - interval '1 minute'"
    )
    .fetch_all(e)
    .await?)
}

/// Replaces a run's per-destination outcome (retention removed some
/// copies).
pub async fn set_outcome_destinations<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    destinations: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_backups SET destinations = $2 WHERE id = $1",
        id,
        destinations
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a backup pruned.
pub async fn mark_pruned<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE self_backups SET pruned_at = COALESCE(pruned_at, now()) WHERE id = $1",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a run cancelled (queued or running only).
pub async fn cancel<'e>(e: impl PgExecutor<'e>, id: Uuid, why: &str) -> Result<bool, DbError> {
    let r = sqlx::query!(
        r#"UPDATE self_backups SET status = 'cancelled', error = $2, finished_at = now()
           WHERE id = $1 AND status IN ('queued', 'running')"#,
        id,
        why,
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// After `kubeify restore`: the backup the database came from is marked
/// restored and verified (`kubeify restore` checked its signature). Only
/// a row that was in flight in the dump (inside its own dump it was still
/// `running`) becomes succeeded; a row that had already ended keeps its
/// status (DS 7–8 N5). Runs that were in flight when the dump was taken
/// are failed.
pub async fn mark_restored(conn: &mut PgConnection, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE self_backups
           SET status = CASE WHEN status IN ('queued', 'running') THEN 'succeeded' ELSE status END,
               error = CASE WHEN status IN ('queued', 'running') THEN '' ELSE error END,
               verified = true,
               finished_at = COALESCE(finished_at, now()), restored_at = now()
           WHERE id = $1"#,
        id
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"UPDATE self_backups
           SET status = 'failed', finished_at = now(),
               error = 'The backup was interrupted because the main Kubeify server was restored from another backup.'
           WHERE id <> $1 AND status IN ('queued', 'running')"#,
        id
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Deletes history beyond the newest `keep` rows (only rows whose data is
/// gone: pruned, failed, cancelled or missed).
pub async fn trim_history<'e>(e: impl PgExecutor<'e>, keep: i64) -> Result<u64, DbError> {
    let r = sqlx::query!(
        r#"DELETE FROM self_backups
           WHERE id IN (
             SELECT id FROM self_backups ORDER BY created_at DESC, id DESC OFFSET $1)
             AND (pruned_at IS NOT NULL OR status IN ('failed', 'cancelled', 'missed'))"#,
        keep
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected())
}

// ------------------------------------------------- disaster recovery

/// What [`move_placements`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MovedPlacements {
    /// Resources now placed on the new host (they need a redeploy there).
    pub resources: Vec<Uuid>,
    /// Host ports moved with them.
    pub ports: u64,
}

/// `kubeify restore` on a new machine: resources placed on the lost
/// control-plane host `from` move to its replacement `to` (placement and
/// host-port allocations). Deployment history keeps pointing at `from`.
pub async fn move_placements(
    conn: &mut PgConnection,
    from: Uuid,
    to: Uuid,
) -> Result<MovedPlacements, DbError> {
    let resources = sqlx::query_scalar!(
        r#"UPDATE resources
           SET server_id = $2::uuid,
               placement = CASE WHEN placement ? 'server_id'
                                THEN jsonb_set(placement, '{server_id}', to_jsonb($2::uuid::text))
                                ELSE placement END,
               updated_at = now()
           WHERE server_id = $1
           RETURNING id"#,
        from,
        to,
    )
    .fetch_all(&mut *conn)
    .await?;
    let ports = sqlx::query!(
        r#"UPDATE port_allocations p SET server_id = $2
           WHERE p.server_id = $1
             AND NOT EXISTS (SELECT 1 FROM port_allocations q
                             WHERE q.server_id = $2 AND q.protocol = p.protocol
                               AND q.host_port = p.host_port)"#,
        from,
        to,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(MovedPlacements { resources, ports })
}
