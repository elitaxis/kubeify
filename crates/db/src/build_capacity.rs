//! Build server capacity (decision n86): per-server build limits and the
//! slots builds hold or wait for.
//!
//! A deployment's build has one `build_slots` row per platform group:
//! waiting (`server_id` NULL) or holding a slot on a server until its
//! build ends (`released_at`). Placement runs inside one transaction that
//! holds [`lock_placement`], so two builds never take the last slot of a
//! server at once. Rows of deployments that are no longer queued or
//! building never count.

use kubeify_core::{DeploymentId, ServerId};
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;

use crate::DbError;

/// A server's build settings (`None`: automatic / no limit).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerBuildSettings {
    /// Most builds at once (`None`: automatic from its CPU cores).
    pub concurrency: Option<i32>,
    /// CPU limit of each BuildKit daemon, millicores.
    pub cpu_millis: Option<i32>,
    /// Memory limit of each BuildKit daemon, MiB.
    pub memory_mb: Option<i32>,
}

/// A server's settings (defaults when none are stored).
pub async fn settings<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<ServerBuildSettings, DbError> {
    let row = sqlx::query!(
        "SELECT concurrency, cpu_millis, memory_mb FROM server_build_settings WHERE server_id = $1",
        server as ServerId
    )
    .fetch_optional(e)
    .await?;
    Ok(
        row.map_or_else(ServerBuildSettings::default, |r| ServerBuildSettings {
            concurrency: r.concurrency,
            cpu_millis: r.cpu_millis,
            memory_mb: r.memory_mb,
        }),
    )
}

/// Every server's stored settings.
pub async fn all_settings<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(ServerId, ServerBuildSettings)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT server_id AS "server_id: ServerId", concurrency, cpu_millis, memory_mb
           FROM server_build_settings"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.server_id,
                ServerBuildSettings {
                    concurrency: r.concurrency,
                    cpu_millis: r.cpu_millis,
                    memory_mb: r.memory_mb,
                },
            )
        })
        .collect())
}

/// Replaces a server's settings (all `None`: back to the defaults).
pub async fn set_settings(
    conn: &mut PgConnection,
    server: ServerId,
    s: ServerBuildSettings,
) -> Result<(), DbError> {
    if s == ServerBuildSettings::default() {
        sqlx::query!(
            "DELETE FROM server_build_settings WHERE server_id = $1",
            server as ServerId
        )
        .execute(&mut *conn)
        .await?;
        return Ok(());
    }
    sqlx::query!(
        r#"INSERT INTO server_build_settings (server_id, concurrency, cpu_millis, memory_mb)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (server_id) DO UPDATE SET
               concurrency = EXCLUDED.concurrency, cpu_millis = EXCLUDED.cpu_millis,
               memory_mb = EXCLUDED.memory_mb, updated_at = now()"#,
        server as ServerId,
        s.concurrency,
        s.cpu_millis,
        s.memory_mb,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Serializes build placement across instances (transaction-scoped).
pub async fn lock_placement(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query!("SELECT pg_advisory_xact_lock(hashtextextended('kubeify.build_slots', 0))")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Builds running per server: held slots of deployments still in flight,
/// plus in-flight deployments that hold no slot row at all (started by a
/// control plane before n86, or before their placement: counted on their
/// build server as before).
pub async fn running_builds<'e>(e: impl PgExecutor<'e>) -> Result<Vec<(ServerId, i64)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT server_id AS "server!: ServerId", count(*) AS "n!" FROM (
               SELECT s.server_id FROM build_slots s
               JOIN deployments d ON d.id = s.deployment_id
               WHERE s.server_id IS NOT NULL AND s.released_at IS NULL
                 AND d.state IN ('queued', 'building', 'pushing')
               UNION ALL
               SELECT d.build_server_id FROM deployments d
               WHERE d.state IN ('building', 'pushing') AND d.build_server_id IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM build_slots s WHERE s.deployment_id = d.id)
           ) x GROUP BY server_id"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.server, r.n)).collect())
}

/// One slot row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSlot {
    /// Deployment.
    pub deployment_id: DeploymentId,
    /// Platform group.
    pub group_key: String,
    /// Its platforms.
    pub platforms: Vec<String>,
    /// The server holding it (`None`: waiting).
    pub server_id: Option<ServerId>,
    /// Built by emulation.
    pub emulated: bool,
    /// When the plan recorded it.
    pub queued_at: OffsetDateTime,
    /// Since when it waits for capacity (its place in the queue); `None`
    /// while the build is still being planned.
    pub waiting_since: Option<OffsetDateTime>,
    /// When it got its server.
    pub claimed_at: Option<OffsetDateTime>,
    /// When its build ended.
    pub released_at: Option<OffsetDateTime>,
}

/// A deployment's slot rows.
pub async fn slots_of<'e>(
    e: impl PgExecutor<'e>,
    deployment: DeploymentId,
) -> Result<Vec<BuildSlot>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT deployment_id AS "deployment_id: DeploymentId", group_key, platforms,
                  server_id AS "server_id: ServerId", emulated, queued_at, waiting_since,
                  claimed_at, released_at
           FROM build_slots WHERE deployment_id = $1 ORDER BY queued_at, group_key"#,
        deployment as DeploymentId
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| BuildSlot {
            deployment_id: r.deployment_id,
            group_key: r.group_key,
            platforms: r.platforms,
            server_id: r.server_id,
            emulated: r.emulated,
            queued_at: r.queued_at,
            waiting_since: r.waiting_since,
            claimed_at: r.claimed_at,
            released_at: r.released_at,
        })
        .collect())
}

/// One group of a build's plan as first made (n86): its position, key,
/// platforms and whether it builds natively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedGroup {
    /// Position in the plan (the first keeps the single-build command
    /// names).
    pub index: i32,
    /// Group key.
    pub key: String,
    /// Its platforms.
    pub platforms: Vec<String>,
    /// Built natively.
    pub native: bool,
}

/// The plan a deployment's build was first given, or records `groups` as
/// that plan (one waiting slot row per group, in one statement) and
/// returns them. A resumed build therefore runs the same groups under the
/// same command names, whatever servers exist by then.
pub async fn fix_plan(
    conn: &mut PgConnection,
    deployment: DeploymentId,
    groups: &[PlannedGroup],
) -> Result<Vec<PlannedGroup>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT group_index AS "group_index!", group_key, platforms, native FROM build_slots
           WHERE deployment_id = $1 AND group_index IS NOT NULL
           ORDER BY group_index"#,
        deployment as DeploymentId,
    )
    .fetch_all(&mut *conn)
    .await?;
    if !rows.is_empty() {
        return Ok(rows
            .into_iter()
            .map(|r| PlannedGroup {
                index: r.group_index,
                key: r.group_key,
                platforms: r.platforms,
                native: r.native,
            })
            .collect());
    }
    let index: Vec<i32> = groups.iter().map(|g| g.index).collect();
    let keys: Vec<String> = groups.iter().map(|g| g.key.clone()).collect();
    // Postgres arrays are rectangular: platforms travel joined.
    let platforms: Vec<String> = groups.iter().map(|g| g.platforms.join(",")).collect();
    let native: Vec<bool> = groups.iter().map(|g| g.native).collect();
    sqlx::query!(
        r#"INSERT INTO build_slots (deployment_id, group_key, platforms, group_index, native)
           SELECT $1, k, CASE WHEN p = '' THEN '{}'::text[] ELSE string_to_array(p, ',') END, i, n
           FROM UNNEST($2::int[], $3::text[], $4::text[], $5::bool[]) AS t(i, k, p, n)
           ON CONFLICT (deployment_id, group_key) DO UPDATE
               SET group_index = EXCLUDED.group_index, native = EXCLUDED.native"#,
        deployment as DeploymentId,
        &index,
        &keys,
        &platforms,
        &native,
    )
    .execute(&mut *conn)
    .await?;
    Ok(groups.to_vec())
}

/// Asks for capacity for one group: from now on it waits (`waiting_since`,
/// kept by a row that waits already, e.g. after the job resumed on another
/// instance) for one of `eligible` (`multiarch::eligible_servers`, set each
/// time: the servers may change). Rows of a build still being planned
/// have neither and never compete.
pub async fn request_capacity(
    conn: &mut PgConnection,
    deployment: DeploymentId,
    group_key: &str,
    platforms: &[String],
    eligible: &[uuid::Uuid],
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO build_slots (deployment_id, group_key, platforms, waiting_since, eligible)
           VALUES ($1, $2, $3, now(), $4)
           ON CONFLICT (deployment_id, group_key) DO UPDATE
               SET waiting_since = COALESCE(build_slots.waiting_since, now()),
                   eligible = EXCLUDED.eligible"#,
        deployment as DeploymentId,
        group_key,
        platforms,
        eligible,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Per server of `eligible`: the builds that asked for capacity before
/// this group, still wait and may use that server. Each counts against
/// that server's free slots only (first come, first served per server: a
/// waiter held up by a full server never holds up a free one).
pub async fn ahead_per_server(
    conn: &mut PgConnection,
    deployment: DeploymentId,
    group_key: &str,
    eligible: &[uuid::Uuid],
) -> Result<Vec<(uuid::Uuid, i64)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT s.id AS "server!", count(w.deployment_id) AS "n!"
           FROM UNNEST($3::uuid[]) AS s(id)
           JOIN build_slots me ON me.deployment_id = $1 AND me.group_key = $2
           LEFT JOIN build_slots w
             ON w.server_id IS NULL AND w.released_at IS NULL
            AND w.waiting_since IS NOT NULL AND s.id = ANY(w.eligible)
            AND (w.waiting_since, w.deployment_id) < (me.waiting_since, me.deployment_id)
            AND EXISTS (SELECT 1 FROM deployments d WHERE d.id = w.deployment_id
                        AND d.state IN ('queued', 'building', 'pushing'))
           GROUP BY s.id"#,
        deployment as DeploymentId,
        group_key,
        eligible,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| (r.server, r.n))
    .collect())
}

/// Builds that asked for capacity before this group, still wait and may
/// use one of the same servers: its place in the queue as shown (the
/// claim itself is decided per server, [`ahead_per_server`]).
pub async fn waiting_ahead(
    conn: &mut PgConnection,
    deployment: DeploymentId,
    group_key: &str,
    eligible: &[uuid::Uuid],
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM build_slots w
           JOIN deployments d ON d.id = w.deployment_id
           JOIN build_slots me ON me.deployment_id = $1 AND me.group_key = $2
           WHERE w.server_id IS NULL AND w.released_at IS NULL
             AND w.waiting_since IS NOT NULL AND w.eligible && $3::uuid[]
             AND d.state IN ('queued', 'building', 'pushing')
             AND (w.waiting_since, w.deployment_id) < (me.waiting_since, me.deployment_id)"#,
        deployment as DeploymentId,
        group_key,
        eligible,
    )
    .fetch_one(&mut *conn)
    .await?)
}

/// Takes a slot on `server` (the caller holds [`lock_placement`] and has
/// checked capacity).
pub async fn claim_slot(
    conn: &mut PgConnection,
    deployment: DeploymentId,
    group_key: &str,
    server: ServerId,
    emulated: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE build_slots SET server_id = $3, emulated = $4, claimed_at = now()
           WHERE deployment_id = $1 AND group_key = $2"#,
        deployment as DeploymentId,
        group_key,
        server as ServerId,
        emulated,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Frees one group's slot (its build ended).
pub async fn release_slot<'e>(
    e: impl PgExecutor<'e>,
    deployment: DeploymentId,
    group_key: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE build_slots SET released_at = now()
           WHERE deployment_id = $1 AND group_key = $2 AND released_at IS NULL"#,
        deployment as DeploymentId,
        group_key,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Frees every slot of a deployment (its build stage ended, whatever the
/// outcome).
pub async fn release_all<'e>(
    e: impl PgExecutor<'e>,
    deployment: DeploymentId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE build_slots SET released_at = now() WHERE deployment_id = $1 AND released_at IS NULL",
        deployment as DeploymentId,
    )
    .execute(e)
    .await?;
    Ok(())
}
