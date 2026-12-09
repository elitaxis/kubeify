//! Workload backups (Phase 7): destinations, schedules (policies) with
//! retention, backup history with per-destination copies, restores and
//! restore tests. See `docs/architecture.md`, "Backups (Phase 7)".

use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// Instance-wide backup settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSettings {
    /// Endpoints may resolve to loopback/private addresses.
    pub allow_private_endpoints: bool,
    /// Port of the mesh backup store.
    pub mesh_store_port: i32,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// The mesh store port of installs before decision n41 (the column's
/// default), the same as the managed registry's default port.
pub const LEGACY_MESH_STORE_PORT: i32 = 8447;
/// The mesh store port that replaces [`LEGACY_MESH_STORE_PORT`] while the
/// managed registry uses that port too.
pub const MESH_STORE_PORT: i32 = 8449;

/// Reads the settings.
///
/// A stored [`LEGACY_MESH_STORE_PORT`] while the managed registry listens
/// on that same port (the old default of both) reads as
/// [`MESH_STORE_PORT`]: the row is not rewritten by a migration, since the
/// previous release still reads it during an update (decision n41).
/// [`crate::builds::set_managed_registry`] pins the value before the
/// registry's port changes, so this mapping never flips afterwards.
pub async fn get_settings<'e>(e: impl PgExecutor<'e>) -> Result<BackupSettings, DbError> {
    let r = sqlx::query!(
        r#"SELECT b.allow_private_endpoints,
                  CASE WHEN b.mesh_store_port = $1 AND r.port = $1 THEN $2
                       ELSE b.mesh_store_port END AS "mesh_store_port!",
                  b.updated_at
             FROM backup_settings b LEFT JOIN managed_registry r ON r.id"#,
        LEGACY_MESH_STORE_PORT,
        MESH_STORE_PORT
    )
    .fetch_one(e)
    .await?;
    Ok(BackupSettings {
        allow_private_endpoints: r.allow_private_endpoints,
        mesh_store_port: r.mesh_store_port,
        updated_at: r.updated_at,
    })
}

/// Stores the port [`get_settings`] reads for the legacy default (see
/// there), so a later change of the managed registry's port does not move
/// the mesh store. Called before the registry's port is written.
pub async fn pin_legacy_mesh_store_port(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_settings SET mesh_store_port = $2
          WHERE mesh_store_port = $1
            AND EXISTS (SELECT 1 FROM managed_registry WHERE id AND port = $1)",
        LEGACY_MESH_STORE_PORT,
        MESH_STORE_PORT
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Replaces the settings.
pub async fn update_settings<'e>(
    e: impl PgExecutor<'e>,
    allow_private_endpoints: bool,
    mesh_store_port: i32,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_settings SET allow_private_endpoints = $1, mesh_store_port = $2,
                updated_at = now(), updated_by = $3",
        allow_private_endpoints,
        mesh_store_port,
        by
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A destination row.
#[derive(Debug, Clone, PartialEq)]
pub struct Destination {
    /// ID.
    pub id: Uuid,
    /// Org (`None`: instance scope).
    pub org_id: Option<Uuid>,
    /// Name.
    pub name: String,
    /// `s3`, `sftp`, `local`, `mesh`.
    pub kind: String,
    /// local/mesh: the server.
    pub server_id: Option<Uuid>,
    /// Encrypted configuration.
    pub config_ciphertext: Vec<u8>,
    /// Configuration without secrets.
    pub public_config: serde_json::Value,
    /// Last connection test.
    pub last_test_at: Option<OffsetDateTime>,
    /// Its outcome.
    pub last_test_ok: Option<bool>,
    /// Its message.
    pub last_test_message: Option<String>,
    /// Creator.
    pub created_by: Option<Uuid>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

macro_rules! destination_from {
    ($r:expr) => {
        Destination {
            id: $r.id,
            org_id: $r.org_id,
            name: $r.name,
            kind: $r.kind,
            server_id: $r.server_id,
            config_ciphertext: $r.config_ciphertext,
            public_config: $r.public_config,
            last_test_at: $r.last_test_at,
            last_test_ok: $r.last_test_ok,
            last_test_message: $r.last_test_message,
            created_by: $r.created_by,
            created_at: $r.created_at,
            updated_at: $r.updated_at,
        }
    };
}

/// Inserts a destination.
pub async fn insert_destination<'e>(
    e: impl PgExecutor<'e>,
    d: &Destination,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO backup_destinations (id, org_id, name, kind, server_id, config_ciphertext,
             public_config, created_by, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)",
        d.id,
        d.org_id,
        d.name,
        d.kind,
        d.server_id,
        d.config_ciphertext,
        d.public_config,
        d.created_by,
        d.created_at
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Updates a destination's name and configuration.
pub async fn update_destination<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    name: &str,
    config_ciphertext: &[u8],
    public_config: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_destinations SET name = $2, config_ciphertext = $3, public_config = $4,
                updated_at = now(), last_test_at = NULL, last_test_ok = NULL, last_test_message = NULL
         WHERE id = $1",
        id,
        name,
        config_ciphertext,
        public_config
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One destination.
pub async fn get_destination<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Destination>, DbError> {
    let r = sqlx::query!(
        "SELECT id, org_id, name, kind, server_id, config_ciphertext, public_config, last_test_at,
                last_test_ok, last_test_message, created_by, created_at, updated_at
         FROM backup_destinations WHERE id = $1",
        id
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| destination_from!(r)))
}

/// Destinations of an org (`None`: instance scope), by name.
pub async fn list_destinations<'e>(
    e: impl PgExecutor<'e>,
    org: Option<Uuid>,
) -> Result<Vec<Destination>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, org_id, name, kind, server_id, config_ciphertext, public_config, last_test_at,
                last_test_ok, last_test_message, created_by, created_at, updated_at
         FROM backup_destinations WHERE org_id IS NOT DISTINCT FROM $1 ORDER BY lower(name)",
        org
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| destination_from!(r)).collect())
}

/// Mesh destinations stored on `server` (its store serves them).
pub async fn mesh_destinations_on<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
) -> Result<Vec<Destination>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, org_id, name, kind, server_id, config_ciphertext, public_config, last_test_at,
                last_test_ok, last_test_message, created_by, created_at, updated_at
         FROM backup_destinations WHERE kind = 'mesh' AND server_id = $1",
        server
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| destination_from!(r)).collect())
}

/// Records that `server` was handed mesh destination `id`'s token (its
/// store serves the namespace to it from now on).
pub async fn record_destination_holder<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    server: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO backup_destination_holders (destination_id, server_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
        id,
        server
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The servers (not removed) that were handed destination `id`'s token.
pub async fn destination_holders<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT h.server_id FROM backup_destination_holders h
           JOIN servers s ON s.id = h.server_id
          WHERE h.destination_id = $1 AND s.removed_at IS NULL
          ORDER BY h.server_id",
        id
    )
    .fetch_all(e)
    .await?)
}

/// Mesh destinations whose token `server` was handed.
pub async fn mesh_destinations_held_by<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
) -> Result<Vec<Destination>, DbError> {
    let rows = sqlx::query!(
        "SELECT d.id, d.org_id, d.name, d.kind, d.server_id, d.config_ciphertext, d.public_config,
                d.last_test_at, d.last_test_ok, d.last_test_message, d.created_by, d.created_at,
                d.updated_at
           FROM backup_destinations d
           JOIN backup_destination_holders h ON h.destination_id = d.id
          WHERE d.kind = 'mesh' AND h.server_id = $1",
        server
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| destination_from!(r)).collect())
}

/// Servers storing at least one mesh destination (running a store).
pub async fn mesh_store_servers<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT server_id AS "server_id!" FROM backup_destinations
            WHERE kind = 'mesh' AND server_id IS NOT NULL"#
    )
    .fetch_all(e)
    .await?)
}

/// Replaces a destination's sealed configuration (a rotated token),
/// keeping its name and test state.
pub async fn set_destination_config<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    config_ciphertext: &[u8],
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_destinations SET config_ciphertext = $2, updated_at = now() WHERE id = $1",
        id,
        config_ciphertext
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Deletes a destination (its copies and policy links go with it).
pub async fn delete_destination<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM backup_destinations WHERE id = $1", id)
        .execute(e)
        .await?;
    Ok(())
}

/// Records a connection test.
pub async fn set_destination_test<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    ok: bool,
    message: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_destinations SET last_test_at = now(), last_test_ok = $2, last_test_message = $3
         WHERE id = $1",
        id,
        ok,
        message
    )
    .execute(e)
    .await?;
    Ok(())
}

/// How a destination is used: `(policies, stored copies)`.
pub async fn destination_usage<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<(i64, i64), DbError> {
    let r = sqlx::query!(
        r#"SELECT (SELECT count(*) FROM backup_policy_destinations WHERE destination_id = $1) AS "policies!",
                  (SELECT count(*) FROM backup_copies WHERE destination_id = $1 AND status = 'stored') AS "copies!""#,
        id
    )
    .fetch_one(e)
    .await?;
    Ok((r.policies, r.copies))
}

/// A schedule that writes to a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationSchedule {
    /// Schedule ID.
    pub id: Uuid,
    /// Schedule name.
    pub name: String,
    /// Its resource.
    pub resource_id: Uuid,
    /// The resource's name.
    pub resource_name: String,
}

/// The schedules writing to a destination (at most `limit`, by resource
/// then name).
pub async fn destination_schedules<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    limit: i64,
) -> Result<Vec<DestinationSchedule>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT p.id, p.name, p.resource_id, r.name AS resource_name
           FROM backup_policy_destinations pd
           JOIN backup_policies p ON p.id = pd.policy_id
           JOIN resources r ON r.id = p.resource_id
           WHERE pd.destination_id = $1
           ORDER BY r.name, p.name
           LIMIT $2"#,
        id,
        limit
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| DestinationSchedule {
            id: r.id,
            name: r.name,
            resource_id: r.resource_id,
            resource_name: r.resource_name,
        })
        .collect())
}

/// A backup policy (schedule, destinations, retention).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Resource.
    pub resource_id: Uuid,
    /// Name.
    pub name: String,
    /// `database` or `volume`.
    pub source_kind: String,
    /// Volume (mount name) for `volume`.
    pub volume: Option<String>,
    /// Cron expression (`None`: on demand).
    pub schedule: Option<String>,
    /// IANA time zone.
    pub timezone: String,
    /// Enabled.
    pub enabled: bool,
    /// Keep the newest N.
    pub keep_last: i32,
    /// Keep one per day for N days.
    pub keep_daily: i32,
    /// Keep one per week for N weeks.
    pub keep_weekly: i32,
    /// Keep one per month for N months.
    pub keep_monthly: i32,
    /// Automatic restore test.
    pub restore_test: bool,
    /// `archive` or `snapshot` (Kubernetes-mode volumes, CSI).
    pub method: String,
    /// Grace before a slot is missed.
    pub missed_after_seconds: i32,
    /// Next slot.
    pub next_run_at: Option<OffsetDateTime>,
    /// Creator.
    pub created_by: Option<Uuid>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

macro_rules! policy_from {
    ($r:expr) => {
        Policy {
            id: $r.id,
            org_id: $r.org_id,
            resource_id: $r.resource_id,
            name: $r.name,
            source_kind: $r.source_kind,
            volume: $r.volume,
            schedule: $r.schedule,
            timezone: $r.timezone,
            enabled: $r.enabled,
            keep_last: $r.keep_last,
            keep_daily: $r.keep_daily,
            keep_weekly: $r.keep_weekly,
            keep_monthly: $r.keep_monthly,
            restore_test: $r.restore_test,
            method: $r.method,
            missed_after_seconds: $r.missed_after_seconds,
            next_run_at: $r.next_run_at,
            created_by: $r.created_by,
            created_at: $r.created_at,
            updated_at: $r.updated_at,
        }
    };
}

/// Inserts or replaces a policy.
pub async fn upsert_policy<'e>(e: impl PgExecutor<'e>, p: &Policy) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO backup_policies (id, org_id, resource_id, name, schedule, timezone, enabled,
             keep_last, keep_daily, keep_weekly, keep_monthly, restore_test, missed_after_seconds,
             next_run_at, created_by, created_at, updated_at, source_kind, volume, method)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, now(), $17, $18,
                 $19)
         ON CONFLICT (id) DO UPDATE SET name = $4, schedule = $5, timezone = $6, enabled = $7,
             keep_last = $8, keep_daily = $9, keep_weekly = $10, keep_monthly = $11,
             restore_test = $12, missed_after_seconds = $13, next_run_at = $14, updated_at = now(),
             source_kind = $17, volume = $18, method = $19",
        p.id,
        p.org_id,
        p.resource_id,
        p.name,
        p.schedule,
        p.timezone,
        p.enabled,
        p.keep_last,
        p.keep_daily,
        p.keep_weekly,
        p.keep_monthly,
        p.restore_test,
        p.missed_after_seconds,
        p.next_run_at,
        p.created_by,
        p.created_at,
        p.source_kind,
        p.volume,
        p.method
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One policy.
pub async fn get_policy<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Policy>, DbError> {
    let r = sqlx::query!(
        "SELECT id, org_id, resource_id, name, source_kind, volume, schedule, timezone, enabled, keep_last, keep_daily,
                keep_weekly, keep_monthly, restore_test, missed_after_seconds, next_run_at,
                created_by, created_at, updated_at, method
         FROM backup_policies WHERE id = $1",
        id
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| policy_from!(r)))
}

/// Policies of a resource.
pub async fn list_policies<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Vec<Policy>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, org_id, resource_id, name, source_kind, volume, schedule, timezone, enabled, keep_last, keep_daily,
                keep_weekly, keep_monthly, restore_test, missed_after_seconds, next_run_at,
                created_by, created_at, updated_at, method
         FROM backup_policies WHERE resource_id = $1 ORDER BY name",
        resource
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| policy_from!(r)).collect())
}

/// Policies of an org (overview).
pub async fn list_org_policies<'e>(
    e: impl PgExecutor<'e>,
    org: Uuid,
) -> Result<Vec<Policy>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, org_id, resource_id, name, source_kind, volume, schedule, timezone, enabled, keep_last, keep_daily,
                keep_weekly, keep_monthly, restore_test, missed_after_seconds, next_run_at,
                created_by, created_at, updated_at, method
         FROM backup_policies WHERE org_id = $1 ORDER BY created_at",
        org
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| policy_from!(r)).collect())
}

/// The earliest slot of any enabled scheduled policy (the scheduler sleeps
/// until then).
pub async fn next_policy_due<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT min(next_run_at) FROM backup_policies WHERE enabled AND schedule IS NOT NULL"
    )
    .fetch_one(e)
    .await?)
}

/// What the backup scheduler has to do, in one read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchedulerOutlook {
    /// The earliest slot of any enabled scheduled policy.
    pub next_due: Option<OffsetDateTime>,
    /// A backup, restore, restore test or prune is in flight: the
    /// crash-recovery sweeps ([`stuck_backups`], [`stuck_restores`],
    /// [`stuck_restore_tests`], [`clear_stale_prunes`]) may find
    /// something. False means none of them can.
    pub in_flight: bool,
}

/// The scheduler's [`SchedulerOutlook`].
pub async fn scheduler_outlook<'e>(e: impl PgExecutor<'e>) -> Result<SchedulerOutlook, DbError> {
    let r = sqlx::query!(
        r#"SELECT
               (SELECT min(next_run_at) FROM backup_policies
                WHERE enabled AND schedule IS NOT NULL) AS next_due,
               (EXISTS (SELECT 1 FROM backups WHERE status IN ('queued', 'running'))
                -- Not EXISTS: the planner would expect a quick match
                -- (pruned backups keep `pruning_at`) and scan the table.
                OR (SELECT min(created_at) FROM backups
                    WHERE pruning_at IS NOT NULL AND pruned_at IS NULL) IS NOT NULL
                OR EXISTS (SELECT 1 FROM backups
                           WHERE restore_test_status IN ('pending', 'running'))
                OR EXISTS (SELECT 1 FROM backup_restores
                           WHERE status IN ('queued', 'running'))) AS "in_flight!""#
    )
    .fetch_one(e)
    .await?;
    Ok(SchedulerOutlook {
        next_due: r.next_due,
        in_flight: r.in_flight,
    })
}

/// Locks enabled scheduled policies whose slot is due.
pub async fn lock_due_policies(
    conn: &mut PgConnection,
    now: OffsetDateTime,
    limit: i64,
) -> Result<Vec<Policy>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, org_id, resource_id, name, source_kind, volume, schedule, timezone, enabled, keep_last, keep_daily,
                keep_weekly, keep_monthly, restore_test, missed_after_seconds, next_run_at,
                created_by, created_at, updated_at, method
         FROM backup_policies
         WHERE enabled AND schedule IS NOT NULL AND next_run_at IS NOT NULL AND next_run_at <= $1
         ORDER BY next_run_at LIMIT $2 FOR UPDATE SKIP LOCKED",
        now,
        limit
    )
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| policy_from!(r)).collect())
}

/// Sets the next slot.
pub async fn set_next_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    next: Option<OffsetDateTime>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_policies SET next_run_at = $2 WHERE id = $1",
        id,
        next
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Deletes a policy (its backups stay).
pub async fn delete_policy<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM backup_policies WHERE id = $1", id)
        .execute(e)
        .await?;
    Ok(())
}

/// Replaces a policy's destinations.
pub async fn set_policy_destinations(
    conn: &mut PgConnection,
    policy: Uuid,
    destinations: &[Uuid],
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM backup_policy_destinations WHERE policy_id = $1",
        policy
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "INSERT INTO backup_policy_destinations (policy_id, destination_id)
         SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING",
        policy,
        destinations
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A policy's destinations.
pub async fn policy_destinations<'e>(
    e: impl PgExecutor<'e>,
    policy: Uuid,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT destination_id FROM backup_policy_destinations WHERE policy_id = $1
         ORDER BY destination_id",
        policy
    )
    .fetch_all(e)
    .await?)
}

/// A backup.
#[derive(Debug, Clone, PartialEq)]
pub struct Backup {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Resource (`None` once deleted).
    pub resource_id: Option<Uuid>,
    /// Resource name at backup time.
    pub resource_name: String,
    /// Policy.
    pub policy_id: Option<Uuid>,
    /// Server it ran on.
    pub server_id: Option<Uuid>,
    /// `schedule`, `manual`, `pre_restore`.
    pub trigger: String,
    /// `database` or `volume`.
    pub source_kind: String,
    /// Database engine.
    pub engine: Option<String>,
    /// Volume (mount name).
    pub volume: Option<String>,
    /// `archive` (dump or tar through the artifact pipeline) or
    /// `snapshot` (a CSI VolumeSnapshot kept in the cluster).
    pub method: String,
    /// Kubernetes mode: where it ran (`cluster_id`, `namespace`), the
    /// per-run access objects to clean up (`grant`, `helper`), the claim
    /// and, for snapshots, `snapshot` / `snapshot_class` / `restore_size`.
    pub kubernetes: Option<serde_json::Value>,
    /// `queued`, `running`, `succeeded`, `partial`, `failed`, `cancelled`.
    pub status: String,
    /// Directory on the destinations.
    pub dir: String,
    /// Scheduled slot.
    pub scheduled_for: Option<OffsetDateTime>,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
    /// Plaintext bytes.
    pub plaintext_size: Option<i64>,
    /// Stored bytes (per copy).
    pub stored_size: Option<i64>,
    /// Manifest.
    pub manifest: Option<serde_json::Value>,
    /// Manifest MAC.
    pub manifest_mac: Option<String>,
    /// Error.
    pub error: Option<String>,
    /// Durable job.
    pub job_id: Option<Uuid>,
    /// Agent command.
    pub agent_command_id: Option<Uuid>,
    /// Requester.
    pub requested_by: Option<Uuid>,
    /// Restore test status.
    pub restore_test_status: Option<String>,
    /// Restore test message.
    pub restore_test_message: Option<String>,
    /// Restore test verification output.
    pub restore_test_output: Option<String>,
    /// Restore test time.
    pub restore_test_at: Option<OffsetDateTime>,
    /// Pruned.
    pub pruned_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
}

macro_rules! backup_from {
    ($r:expr) => {
        Backup {
            id: $r.id,
            org_id: $r.org_id,
            project_id: $r.project_id,
            environment_id: $r.environment_id,
            resource_id: $r.resource_id,
            resource_name: $r.resource_name,
            policy_id: $r.policy_id,
            server_id: $r.server_id,
            trigger: $r.trigger,
            source_kind: $r.source_kind,
            engine: $r.engine,
            volume: $r.volume,
            method: $r.method,
            kubernetes: $r.kubernetes,
            status: $r.status,
            dir: $r.dir,
            scheduled_for: $r.scheduled_for,
            started_at: $r.started_at,
            finished_at: $r.finished_at,
            plaintext_size: $r.plaintext_size,
            stored_size: $r.stored_size,
            manifest: $r.manifest,
            manifest_mac: $r.manifest_mac,
            error: $r.error,
            job_id: $r.job_id,
            agent_command_id: $r.agent_command_id,
            requested_by: $r.requested_by,
            restore_test_status: $r.restore_test_status,
            restore_test_message: $r.restore_test_message,
            restore_test_output: $r.restore_test_output,
            restore_test_at: $r.restore_test_at,
            pruned_at: $r.pruned_at,
            created_at: $r.created_at,
        }
    };
}

/// Inserts a backup.
pub async fn insert_backup<'e>(e: impl PgExecutor<'e>, b: &Backup) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO backups (id, org_id, project_id, environment_id, resource_id, resource_name,
             policy_id, server_id, trigger, source_kind, engine, volume, status, dir, scheduled_for,
             requested_by, restore_test_status, created_at, method, kubernetes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
                 $19, $20)",
        b.id,
        b.org_id,
        b.project_id,
        b.environment_id,
        b.resource_id,
        b.resource_name,
        b.policy_id,
        b.server_id,
        b.trigger,
        b.source_kind,
        b.engine,
        b.volume,
        b.status,
        b.dir,
        b.scheduled_for,
        b.requested_by,
        b.restore_test_status,
        b.created_at,
        b.method,
        b.kubernetes
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One backup.
pub async fn get_backup<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Backup>, DbError> {
    let r = sqlx::query!(
        "SELECT id, org_id, project_id, environment_id, resource_id, resource_name, policy_id,
                server_id, trigger, source_kind, engine, volume, status, dir, scheduled_for,
                started_at, finished_at, plaintext_size, stored_size, manifest, manifest_mac, error,
                job_id, agent_command_id, requested_by, restore_test_status, restore_test_message,
                restore_test_output, restore_test_at, pruned_at, created_at, method, kubernetes
         FROM backups WHERE id = $1",
        id
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| backup_from!(r)))
}

/// Filter of [`list_backups`].
#[derive(Debug, Clone, Default)]
pub struct BackupFilter {
    /// Org (required).
    pub org_id: Uuid,
    /// Only this resource.
    pub resource_id: Option<Uuid>,
    /// Only this policy.
    pub policy_id: Option<Uuid>,
    /// Only these project IDs (`None`: any).
    pub project_ids: Option<Vec<Uuid>>,
    /// Only this status.
    pub status: Option<String>,
    /// Older than this (paging).
    pub before: Option<OffsetDateTime>,
    /// Include pruned backups.
    pub include_pruned: bool,
}

/// Backups, newest first.
pub async fn list_backups<'e>(
    e: impl PgExecutor<'e>,
    f: &BackupFilter,
    limit: i64,
) -> Result<Vec<Backup>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, org_id, project_id, environment_id, resource_id, resource_name, policy_id,
                server_id, trigger, source_kind, engine, volume, status, dir, scheduled_for,
                started_at, finished_at, plaintext_size, stored_size, manifest, manifest_mac, error,
                job_id, agent_command_id, requested_by, restore_test_status, restore_test_message,
                restore_test_output, restore_test_at, pruned_at, created_at, method, kubernetes
         FROM backups
         WHERE org_id = $1
           AND ($2::uuid IS NULL OR resource_id = $2)
           AND ($3::uuid IS NULL OR policy_id = $3)
           AND ($4::uuid[] IS NULL OR project_id = ANY($4))
           AND ($5::text IS NULL OR status = $5)
           AND ($6::timestamptz IS NULL OR created_at < $6)
           AND ($7 OR pruned_at IS NULL)
         ORDER BY created_at DESC LIMIT $8",
        f.org_id,
        f.resource_id,
        f.policy_id,
        f.project_ids.as_deref(),
        f.status,
        f.before,
        f.include_pruned,
        limit
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| backup_from!(r)).collect())
}

/// Records a Kubernetes-mode backup's cluster details (merged into
/// what is there).
pub async fn set_backup_kubernetes<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    details: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET kubernetes = COALESCE(kubernetes, '{}'::jsonb) || $2 WHERE id = $1",
        id,
        details
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a backup that runs in a cluster without an agent (CSI
/// snapshots) running.
pub async fn start_cluster_backup<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET status = 'running', started_at = COALESCE(started_at, now())
         WHERE id = $1 AND status IN ('queued', 'running')",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a backup running.
pub async fn start_backup<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    server: Uuid,
    command: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET status = 'running', server_id = $2, agent_command_id = $3,
                started_at = COALESCE(started_at, now())
         WHERE id = $1 AND status IN ('queued', 'running')",
        id,
        server,
        command
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the durable job.
pub async fn set_backup_job<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    job: Uuid,
) -> Result<(), DbError> {
    sqlx::query!("UPDATE backups SET job_id = $2 WHERE id = $1", id, job)
        .execute(e)
        .await?;
    Ok(())
}

/// What a finished backup records.
#[derive(Debug, Clone, Default)]
pub struct BackupFinish {
    /// Final status.
    pub status: String,
    /// Plaintext bytes.
    pub plaintext_size: Option<i64>,
    /// Stored bytes.
    pub stored_size: Option<i64>,
    /// Manifest.
    pub manifest: Option<serde_json::Value>,
    /// Manifest MAC.
    pub manifest_mac: Option<String>,
    /// Error.
    pub error: Option<String>,
}

/// Finishes a backup (once: only from queued/running).
pub async fn finish_backup<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    f: &BackupFinish,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "UPDATE backups SET status = $2, plaintext_size = $3, stored_size = $4, manifest = $5,
                manifest_mac = $6, error = $7, finished_at = now(),
                restore_test_status = CASE WHEN $2 IN ('succeeded', 'partial') THEN restore_test_status ELSE NULL END
         WHERE id = $1 AND status IN ('queued', 'running')",
        id,
        f.status,
        f.plaintext_size,
        f.stored_size,
        f.manifest,
        f.manifest_mac,
        f.error
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// Records a restore test's state.
pub async fn set_restore_test<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    status: &str,
    message: Option<&str>,
    output: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET restore_test_status = $2, restore_test_message = $3,
                restore_test_output = $4, restore_test_at = now()
         WHERE id = $1",
        id,
        status,
        message,
        output
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a backup pruned from every destination.
pub async fn mark_pruned<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET pruned_at = now() WHERE id = $1 AND pruned_at IS NULL",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A backup retention looks at, with the destinations holding a stored
/// copy of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionItem {
    /// Backup.
    pub id: Uuid,
    /// When it was taken.
    pub created_at: OffsetDateTime,
    /// `archive` or `snapshot` (snapshots have no copies).
    pub method: String,
    /// Destinations with a `stored` copy.
    pub destinations: Vec<Uuid>,
}

/// A policy's successful backups that are not pruned or being pruned,
/// newest first, with their stored copies (retention per destination).
pub async fn retention_items<'e>(
    e: impl PgExecutor<'e>,
    policy: Uuid,
) -> Result<Vec<RetentionItem>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT b.id, b.created_at, b.method,
                  COALESCE(array_agg(c.destination_id) FILTER (WHERE c.status = 'stored'),
                           '{}') AS "destinations!: Vec<Uuid>"
           FROM backups b
           LEFT JOIN backup_copies c ON c.backup_id = b.id
           WHERE b.policy_id = $1 AND b.status IN ('succeeded', 'partial')
             AND b.pruned_at IS NULL AND b.pruning_at IS NULL
           GROUP BY b.id
           ORDER BY b.created_at DESC"#,
        policy
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| RetentionItem {
            id: r.id,
            created_at: r.created_at,
            method: r.method,
            destinations: r.destinations,
        })
        .collect())
}

/// Whether a prune may start on a backup ([`begin_prune`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneGate {
    /// Marked `pruning`: delete its copies, then [`mark_pruned`] (or
    /// [`end_prune`] when some copy could not be deleted).
    Started,
    /// A queued or running restore or restore test uses it: skipped.
    InUse,
    /// Another prune of it is in progress (its marker is fresh).
    InProgress,
    /// Already pruned, or gone.
    Gone,
}

/// A prune marker that made no progress for this long belongs to a prune
/// that died (control-plane crash): it is taken over or cleared. A live
/// prune refreshes it after every copy ([`touch_prune`]).
pub const STALE_PRUNE_SECS: i64 = 3600;

/// Takes a backup out of service for pruning, under its row lock (in
/// `conn`'s transaction): refused while a restore or restore test of it is
/// queued or running. [`lock_for_restore`] takes the same lock.
pub async fn begin_prune(conn: &mut PgConnection, id: Uuid) -> Result<PruneGate, DbError> {
    let Some(row) = sqlx::query!(
        r#"SELECT pruned_at, pruning_at, restore_test_status FROM backups
           WHERE id = $1 FOR UPDATE"#,
        id
    )
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(PruneGate::Gone);
    };
    if row.pruned_at.is_some() {
        return Ok(PruneGate::Gone);
    }
    // A fresh marker: another prune is working on it. A stale one (that
    // prune died): resume the deletion here.
    if let Some(at) = row.pruning_at
        && at > OffsetDateTime::now_utc() - time::Duration::seconds(STALE_PRUNE_SECS)
    {
        return Ok(PruneGate::InProgress);
    }
    let restoring = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM backup_restores
                          WHERE backup_id = $1 AND status IN ('queued', 'running')) AS "x!""#,
        id
    )
    .fetch_one(&mut *conn)
    .await?;
    let testing = matches!(
        row.restore_test_status.as_deref(),
        Some("pending" | "queued" | "running")
    );
    if restoring || testing {
        return Ok(PruneGate::InUse);
    }
    sqlx::query!("UPDATE backups SET pruning_at = now() WHERE id = $1", id)
        .execute(&mut *conn)
        .await?;
    Ok(PruneGate::Started)
}

/// Records progress of a prune (keeps its marker fresh).
pub async fn touch_prune<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET pruning_at = now()
         WHERE id = $1 AND pruned_at IS NULL AND pruning_at IS NOT NULL",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Clears prune markers left by prunes that died (no progress for
/// [`STALE_PRUNE_SECS`]): the backups become usable (restorable, and
/// considered by retention again). Each row is updated under its row
/// lock, so this never races [`begin_prune`] or [`lock_for_restore`].
pub async fn clear_stale_prunes<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "UPDATE backups SET pruning_at = NULL
         WHERE pruned_at IS NULL AND pruning_at IS NOT NULL
           AND pruning_at < now() - make_interval(secs => $1)
         RETURNING id",
        STALE_PRUNE_SECS as f64
    )
    .fetch_all(e)
    .await?)
}

/// A prune that left copies behind: the backup is usable again.
pub async fn end_prune<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET pruning_at = NULL WHERE id = $1 AND pruned_at IS NULL",
        id
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Locks a backup row for a restore or restore test that is about to be
/// queued (in `conn`'s transaction). False when it is pruned or being
/// pruned.
pub async fn lock_for_restore(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT (pruned_at IS NULL AND pruning_at IS NULL) AS "usable!" FROM backups
           WHERE id = $1 FOR UPDATE"#,
        id
    )
    .fetch_optional(conn)
    .await?
    .unwrap_or(false))
}

/// Archives outside every retention policy (manual backups without a
/// policy, or whose policy was deleted) with no stored copy left (their
/// destinations were deleted): nothing to keep, so they are pruned
/// instead of staying `succeeded` with nothing behind them. Ten minutes
/// after they finished, so a run still recording its copies is left
/// alone.
pub async fn copyless_unmanaged<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT b.id FROM backups b
           WHERE b.policy_id IS NULL AND b.method <> 'snapshot'
             AND b.status IN ('succeeded', 'partial')
             AND b.pruned_at IS NULL AND b.pruning_at IS NULL
             AND b.finished_at < now() - interval '10 minutes'
             AND NOT EXISTS (SELECT 1 FROM backup_copies c
                             WHERE c.backup_id = b.id AND c.status = 'stored')
           LIMIT 100"#
    )
    .fetch_all(e)
    .await?)
}

/// Backups stuck in `queued`/`running` whose job ended (crashes).
pub async fn stuck_backups<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT b.id FROM backups b
         WHERE b.status IN ('queued', 'running') AND b.job_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id = b.job_id
                           AND j.state IN ('queued', 'running'))
           AND b.created_at < now() - interval '1 minute'"
    )
    .fetch_all(e)
    .await?)
}

/// A copy of a backup on a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    /// Backup.
    pub backup_id: Uuid,
    /// Destination.
    pub destination_id: Uuid,
    /// `pending`, `stored`, `failed`, `pruned`.
    pub status: String,
    /// Bytes stored.
    pub stored_bytes: i64,
    /// Error.
    pub error: String,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Inserts or updates a copy.
pub async fn upsert_copy<'e>(
    e: impl PgExecutor<'e>,
    backup: Uuid,
    destination: Uuid,
    status: &str,
    stored_bytes: i64,
    error: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO backup_copies (backup_id, destination_id, status, stored_bytes, error, updated_at)
         VALUES ($1, $2, $3, $4, $5, now())
         ON CONFLICT (backup_id, destination_id) DO UPDATE
           SET status = $3, stored_bytes = $4, error = $5, updated_at = now()",
        backup,
        destination,
        status,
        stored_bytes,
        error
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Copies of backups.
pub async fn list_copies<'e>(
    e: impl PgExecutor<'e>,
    backups: &[Uuid],
) -> Result<Vec<Copy>, DbError> {
    let rows = sqlx::query!(
        "SELECT backup_id, destination_id, status, stored_bytes, error, updated_at
         FROM backup_copies WHERE backup_id = ANY($1) ORDER BY backup_id, destination_id",
        backups
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Copy {
            backup_id: r.backup_id,
            destination_id: r.destination_id,
            status: r.status,
            stored_bytes: r.stored_bytes,
            error: r.error,
            updated_at: r.updated_at,
        })
        .collect())
}

/// A restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restore {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Backup.
    pub backup_id: Uuid,
    /// Target resource.
    pub target_resource_id: Option<Uuid>,
    /// Target name.
    pub target_resource_name: String,
    /// `same`, `new`, `other`.
    pub mode: String,
    /// Destination read from.
    pub destination_id: Option<Uuid>,
    /// `queued`, `running`, `succeeded`, `failed`, `cancelled`.
    pub status: String,
    /// Safety backup taken first.
    pub safety_backup_id: Option<Uuid>,
    /// Error.
    pub error: Option<String>,
    /// Durable job.
    pub job_id: Option<Uuid>,
    /// Agent command.
    pub agent_command_id: Option<Uuid>,
    /// Requester.
    pub requested_by: Option<Uuid>,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// A running CSI snapshot restore that cannot complete its claim
    /// replacement yet: why (`run_state.recovery.reason`).
    pub recovery: Option<String>,
}

macro_rules! restore_from {
    ($r:expr) => {
        Restore {
            id: $r.id,
            org_id: $r.org_id,
            backup_id: $r.backup_id,
            target_resource_id: $r.target_resource_id,
            target_resource_name: $r.target_resource_name,
            mode: $r.mode,
            destination_id: $r.destination_id,
            status: $r.status,
            safety_backup_id: $r.safety_backup_id,
            error: $r.error,
            job_id: $r.job_id,
            agent_command_id: $r.agent_command_id,
            requested_by: $r.requested_by,
            started_at: $r.started_at,
            finished_at: $r.finished_at,
            created_at: $r.created_at,
            recovery: $r.recovery,
        }
    };
}

/// Inserts a restore.
pub async fn insert_restore<'e>(e: impl PgExecutor<'e>, r: &Restore) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO backup_restores (id, org_id, backup_id, target_resource_id, target_resource_name,
             mode, destination_id, status, requested_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        r.id,
        r.org_id,
        r.backup_id,
        r.target_resource_id,
        r.target_resource_name,
        r.mode,
        r.destination_id,
        r.status,
        r.requested_by,
        r.created_at
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One restore.
pub async fn get_restore<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Restore>, DbError> {
    let r = sqlx::query!(
        "SELECT id, org_id, backup_id, target_resource_id, target_resource_name, mode,
                destination_id, status, safety_backup_id, error, job_id, agent_command_id,
                requested_by, started_at, finished_at, created_at,
                CASE WHEN status IN ('queued', 'running')
                     THEN run_state #>> '{recovery,reason}' END AS recovery
         FROM backup_restores WHERE id = $1",
        id
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| restore_from!(r)))
}

/// Restores of a backup, or into a resource, newest first.
pub async fn list_restores<'e>(
    e: impl PgExecutor<'e>,
    org: Uuid,
    backup: Option<Uuid>,
    target: Option<Uuid>,
    limit: i64,
) -> Result<Vec<Restore>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, org_id, backup_id, target_resource_id, target_resource_name, mode,
                destination_id, status, safety_backup_id, error, job_id, agent_command_id,
                requested_by, started_at, finished_at, created_at,
                CASE WHEN status IN ('queued', 'running')
                     THEN run_state #>> '{recovery,reason}' END AS recovery
         FROM backup_restores
         WHERE org_id = $1 AND ($2::uuid IS NULL OR backup_id = $2)
           AND ($3::uuid IS NULL OR target_resource_id = $3)
         ORDER BY created_at DESC LIMIT $4",
        org,
        backup,
        target,
        limit
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| restore_from!(r)).collect())
}

/// Records the restore's job.
pub async fn set_restore_job<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    job: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_restores SET job_id = $2 WHERE id = $1",
        id,
        job
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks a restore running.
pub async fn start_restore<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    command: Option<Uuid>,
    safety_backup: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_restores SET status = 'running', agent_command_id = COALESCE($2, agent_command_id),
                safety_backup_id = COALESCE($3, safety_backup_id), started_at = COALESCE(started_at, now())
         WHERE id = $1 AND status IN ('queued', 'running')",
        id,
        command,
        safety_backup
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Finishes a restore (once).
pub async fn finish_restore<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    status: &str,
    error: Option<&str>,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "UPDATE backup_restores SET status = $2, error = $3, finished_at = now()
         WHERE id = $1 AND status IN ('queued', 'running')",
        id,
        status,
        error
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// Records what another instance needs to take a restore over (the
/// server its command goes to, the cluster objects to remove afterwards),
/// before the command is dispatched (DS 7–8 N12). A pending recovery
/// ([`set_restore_recovery`]) is kept.
pub async fn set_restore_run_state<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    state: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_restores
         SET run_state = CASE WHEN jsonb_typeof(run_state -> 'recovery') = 'object'
                              THEN $2 || jsonb_build_object('recovery', run_state -> 'recovery')
                              ELSE $2 END
         WHERE id = $1",
        id,
        state
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records a restore's pending recovery (`run_state.recovery`) while it
/// is still running; the rest of its run state is kept.
pub async fn set_restore_recovery<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    recovery: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_restores
         SET run_state = jsonb_set(COALESCE(run_state, '{}'::jsonb), '{recovery}', $2)
         WHERE id = $1 AND status IN ('queued', 'running')",
        id,
        recovery
    )
    .execute(e)
    .await?;
    Ok(())
}

/// See [`set_restore_run_state`].
pub async fn restore_run_state<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<serde_json::Value>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT run_state FROM backup_restores WHERE id = $1", id)
            .fetch_optional(e)
            .await?
            .flatten(),
    )
}

/// Records the one volume (mount name) a restore backs up and overwrites,
/// resolved when it was requested.
pub async fn set_restore_target_volume<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    volume: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backup_restores SET target_volume = $2 WHERE id = $1",
        id,
        volume
    )
    .execute(e)
    .await?;
    Ok(())
}

/// See [`set_restore_target_volume`].
pub async fn restore_target_volume<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT target_volume FROM backup_restores WHERE id = $1",
        id
    )
    .fetch_optional(e)
    .await?
    .flatten())
}

/// Restores stuck in `queued`/`running` whose job ended. The caller
/// leaves those alone whose agent command is still live (the agent may be
/// writing the target) and finishes the others from their command.
pub async fn stuck_restores<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT r.id FROM backup_restores r
         WHERE r.status IN ('queued', 'running') AND r.job_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id = r.job_id
                           AND j.state IN ('queued', 'running'))
           AND r.created_at < now() - interval '1 minute'"
    )
    .fetch_all(e)
    .await?)
}

/// Restore tests left `pending`/`running` by a job that ended without
/// finishing them (control-plane crash); otherwise retention treats the
/// backup as in use forever. Those whose agent command is still live are
/// left alone (the agent may still be reading the backup, DS 7–8 N12);
/// the caller finishes the others from their command
/// ([`finish_restore_test`]). Only the current test counts
/// ([`set_restore_test_run`]: its job, and its command keyed
/// `backup-restore-test:<backup>:<run>`); rows of older releases have no
/// run and the commands and auto-test jobs keyed `backup-restore-test:<backup>`.
pub async fn stuck_restore_tests<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT b.id FROM backups b
          WHERE b.restore_test_status IN ('pending', 'running')
            AND b.status NOT IN ('queued', 'running')
            AND COALESCE(b.restore_test_at, b.finished_at) < now() - interval '2 minutes'
            AND NOT EXISTS (SELECT 1 FROM jobs j
                            WHERE j.kind = 'backup.restore_test'
                              AND (j.id = b.restore_test_run
                                   OR j.idempotency_key = 'backup-restore-test:' || b.id::text)
                              AND j.state IN ('queued', 'running'))
            AND NOT EXISTS (SELECT 1 FROM agent_commands c
                            WHERE c.idempotency_key = 'backup-restore-test:' || b.id::text
                                      || COALESCE(':' || b.restore_test_run::text, '')
                              AND c.state IN ('pending', 'running'))"
    )
    .fetch_all(e)
    .await?)
}

/// Records the current restore test of a backup: the job queued for it.
/// Its agent command is keyed by it, so a new test of the same backup on
/// the same server dispatches a new command, and only this test's job and
/// command count for the sweep ([`stuck_restore_tests`]) and a re-run.
pub async fn set_restore_test_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    run: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE backups SET restore_test_run = $2 WHERE id = $1",
        id,
        run
    )
    .execute(e)
    .await?;
    Ok(())
}

/// See [`set_restore_test_run`]; `None` for tests queued by an older
/// release.
pub async fn restore_test_run<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Uuid>, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT restore_test_run FROM backups WHERE id = $1", id)
            .fetch_optional(e)
            .await?
            .flatten(),
    )
}

/// Records the outcome of a restore test that is still `pending` or
/// `running` (once: false if something else finished it).
pub async fn finish_restore_test<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    status: &str,
    message: Option<&str>,
    output: Option<&str>,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "UPDATE backups SET restore_test_status = $2, restore_test_message = $3,
                restore_test_output = $4, restore_test_at = now()
         WHERE id = $1 AND restore_test_status IN ('pending', 'running')",
        id,
        status,
        message,
        output
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// The mesh (overlay) address a server's agent reported, if any.
pub async fn mesh_address<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
) -> Result<Option<String>, DbError> {
    let r = sqlx::query_scalar!(
        r#"SELECT NULLIF(COALESCE(mesh_status->>'overlay_address', ''), '') AS "address"
           FROM server_network_status WHERE server_id = $1"#,
        server
    )
    .fetch_optional(e)
    .await?;
    Ok(r.flatten())
}

/// Serializes starting backups and restores of one resource (in `conn`'s
/// transaction): the "is a backup or restore of it active?" checks and the
/// insert happen under this lock on every path (API backup, scheduler,
/// restore), so a backup never starts next to a restore of the same
/// resource or the other way round.
pub async fn lock_resource_backups(conn: &mut PgConnection, resource: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.backup-resource:' || $1, 0))",
        resource.to_string()
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Active (queued or running) backups of a resource.
pub async fn active_backups<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM backups WHERE resource_id = $1 AND status IN ('queued', 'running')",
        resource
    )
    .fetch_all(e)
    .await?)
}

/// Whether a restore into a resource of `environment` is queued or
/// running (the Kubernetes reconciler leaves the environment alone then).
pub async fn restore_active_in_environment<'e>(
    e: impl PgExecutor<'e>,
    environment: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
             SELECT 1 FROM backup_restores br JOIN resources r ON r.id = br.target_resource_id
             WHERE r.environment_id = $1 AND br.status IN ('queued', 'running')
           ) AS "active!""#,
        environment
    )
    .fetch_one(e)
    .await?)
}

/// Whether a CSI snapshot restore into a resource of `environment` is
/// pending recovery (`run_state.recovery`: its original claim is gone and
/// the replacement is not complete). Deploys there would render an empty
/// claim under the name, so they wait. Only a recorded recovery object
/// counts: other restores record `"recovery": null` or nothing (final
/// council round 3, Sol note).
pub async fn restore_recovering_in_environment<'e>(
    e: impl PgExecutor<'e>,
    environment: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
             SELECT 1 FROM backup_restores br JOIN resources r ON r.id = br.target_resource_id
             WHERE r.environment_id = $1 AND br.status IN ('queued', 'running')
               AND jsonb_typeof(br.run_state -> 'recovery') = 'object'
           ) AS "recovering!""#,
        environment
    )
    .fetch_one(e)
    .await?)
}

/// Claims that an active (queued or running) CSI snapshot restore into a
/// resource of `environment` replaces (`run_state.kubernetes.claim`,
/// recorded before the original claim is touched). A rollout must not
/// create them while the restore runs: that would be an empty claim under
/// the name (final council round 3, Sol #2).
pub async fn restore_planned_claims<'e>(
    e: impl PgExecutor<'e>,
    environment: Uuid,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT br.run_state #>> '{kubernetes,claim,name}' AS "name!"
           FROM backup_restores br JOIN resources r ON r.id = br.target_resource_id
           WHERE r.environment_id = $1 AND br.status IN ('queued', 'running')
             AND br.run_state #>> '{kubernetes,claim,name}' IS NOT NULL"#,
        environment
    )
    .fetch_all(e)
    .await?)
}

/// Active (queued or running) restores into a resource.
pub async fn active_restores<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM backup_restores WHERE target_resource_id = $1 AND status IN ('queued', 'running')",
        resource
    )
    .fetch_all(e)
    .await?)
}
