//! Demand for ephemeral GitHub runners and exclusive server slots.
//! No transaction spans a call to GitHub. A reservation without an agent
//! command expires if the scheduler dies during registration.

use kubeify_core::{AgentCommandId, OrgId, ServerId};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::DbError;

/// Record demand only for opted-in repositories. Keep a tombstone when
/// in_progress or completed races ahead of queued. The actual runner may
/// have been requested for another job in the same repository.
#[allow(clippy::too_many_arguments)]
pub async fn observe<'a>(
    pool: impl sqlx::Acquire<'a, Database = sqlx::Postgres>,
    app: Uuid,
    installation: i64,
    repository: i64,
    job: i64,
    docker_build: bool,
    services: bool,
    queued: bool,
    runner: Option<Uuid>,
) -> Result<bool, DbError> {
    let mut tx = pool.begin().await?;
    let recorded = sqlx::query!(
        "INSERT INTO github_runner_jobs (installation_ref, repository_id, job_id, queued, docker_build, services)
         SELECT i.id, r.repository_id, $4, $5, $6, $7
         FROM github_installations i JOIN github_repositories r ON r.installation_ref = i.id
         WHERE i.app_ref = $1 AND i.installation_id = $2 AND r.repository_id = $3
           AND (NOT $5 OR (NOT r.archived AND NOT i.suspended))
           AND ((NOT $5 AND EXISTS (
                    SELECT 1 FROM github_runner_jobs j WHERE j.installation_ref = i.id
                    AND j.repository_id = $3 AND j.job_id = $4))
             OR EXISTS (SELECT 1 FROM github_runner_repositories p JOIN github_runner_servers c
                       USING (server_id) WHERE c.enabled AND p.installation_ref = i.id
                       AND p.repository_id = $3 AND (r.private OR c.allow_public)
                       AND (NOT $6 OR (c.docker_cache_enabled AND r.private))
                       AND (NOT $7 OR (c.services_enabled AND r.private))))
         ON CONFLICT (installation_ref, repository_id, job_id)
         DO UPDATE SET queued = github_runner_jobs.queued AND EXCLUDED.queued",
        app,
        installation,
        repository,
        job,
        queued,
        docker_build,
        services
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if !queued && let Some(id) = runner {
        sqlx::query!(
            "UPDATE github_runner_leases l SET picked_up = TRUE
             FROM github_installations i WHERE l.id = $1 AND l.installation_ref = i.id
               AND i.app_ref = $2 AND i.installation_id = $3 AND l.repository_id = $4",
            id,
            app,
            installation,
            repository
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(recorded)
}

/// One reservation. The JIT configuration never goes in these tables.
#[derive(Debug)]
pub struct Lease {
    pub id: Uuid,
    pub server_id: ServerId,
    pub slot: i32,
    pub org_id: OrgId,
    pub app_ref: Uuid,
    pub installation_ref: Uuid,
    pub installation_id: i64,
    pub repository_id: i64,
    pub full_name: String,
    pub allow_public: bool,
    pub job_id: i64,
    pub docker_build: bool,
    pub services: bool,
}

/// Prefer organizations and repositories with fewer active jobs, then
/// older demand. Prefer healthy servers with the lowest occupancy and
/// use cache affinity and rotation to break ties.
/// Serialize the short choice + insert across
/// control planes. A free slot number alone isn't enough after shrinking
/// a server's capacity while jobs are running.
pub async fn reserve(pool: &PgPool) -> Result<Option<Lease>, DbError> {
    let mut tx = pool.begin().await?;
    if !sqlx::query_scalar!(
        r#"SELECT pg_try_advisory_xact_lock(hashtextextended('kubeify.github_runners', 0)) AS "won!""#
    ).fetch_one(&mut *tx).await? {
        return Ok(None);
    }
    let Some(lease) = sqlx::query_as!(
        Lease,
        r#"SELECT $1::uuid AS "id!", t.server_id AS "server_id!: ServerId",
                  free.slot AS "slot!", t.org_id AS "org_id!: OrgId", t.app_ref AS "app_ref!",
                  t.installation_ref AS "installation_ref!", t.installation_id AS "installation_id!",
                  t.repository_id AS "repository_id!", t.full_name AS "full_name!",
                  t.allow_public AS "allow_public!", j.job_id, j.docker_build, j.services
           FROM github_runner_jobs j
           JOIN github_runner_targets_v2 t USING (installation_ref, repository_id)
           JOIN servers s ON s.id = t.server_id
           JOIN github_runner_servers cfg ON cfg.server_id = t.server_id
           JOIN github_runner_repositories hint ON hint.server_id = t.server_id
                AND hint.installation_ref = t.installation_ref AND hint.repository_id = t.repository_id
           CROSS JOIN LATERAL (
               SELECT count(*) AS used FROM github_runner_leases l WHERE l.server_id = t.server_id
           ) load
           CROSS JOIN LATERAL (
               SELECT slot FROM generate_series(1, t.slots) slot
               WHERE NOT EXISTS (SELECT 1 FROM github_runner_leases l
                                 WHERE l.server_id = t.server_id AND l.slot = slot.slot)
               ORDER BY CASE WHEN j.attempts=0 AND j.docker_build THEN slot.slot=t.last_docker_slot
                             WHEN j.attempts=0 AND t.cache_enabled THEN slot.slot=hint.last_package_slot
                        END DESC NULLS LAST,
                        (slot.slot - 1 + t.slots - (CASE WHEN j.failed_server=t.server_id
                            THEN coalesce(j.failed_slot,j.attempts) ELSE 0 END % t.slots)) % t.slots LIMIT 1
           ) free
           WHERE j.queued AND j.created_at > now() - interval '24 hours'
             AND (NOT j.docker_build OR (t.docker_cache_enabled AND 'github_runner_maintenance'=ANY(s.agent_capabilities)))
             AND (NOT j.services OR t.services_enabled)
             AND (cfg.maintenance_command IS NULL OR cfg.maintenance_probe)
             AND NOT cfg.purge_requested
             AND NOT (cfg.cleanup_requested AND 'github_runner_maintenance'=ANY(s.agent_capabilities))
             AND j.retry_at <= now() AND load.used < t.slots
             AND NOT EXISTS (SELECT 1 FROM github_runner_leases l
                             WHERE l.installation_ref = j.installation_ref
                               AND l.repository_id = j.repository_id AND l.job_id = j.job_id
                               AND NOT l.picked_up AND NOT l.demand_expired)
             AND (SELECT count(*) FROM github_runner_leases l
                  WHERE l.installation_ref = j.installation_ref AND l.repository_id = j.repository_id
                    AND l.services = j.services AND l.docker_build = j.docker_build AND NOT l.picked_up AND NOT l.demand_expired)
               < (SELECT count(*) FROM github_runner_jobs q WHERE q.queued
                  AND q.installation_ref = j.installation_ref AND q.repository_id = j.repository_id
                  AND q.services = j.services AND q.docker_build = j.docker_build AND q.created_at > now() - interval '24 hours')
           ORDER BY (SELECT count(*) FROM github_runner_leases l WHERE l.org_id=t.org_id),
                    (SELECT count(*) FROM github_runner_leases l WHERE l.installation_ref=j.installation_ref AND l.repository_id=j.repository_id),
                    j.created_at, j.job_id,
                    COALESCE(cfg.startup_failed_until > now(), false),
                    j.failed_server IS NOT DISTINCT FROM t.server_id,
                    load.used::numeric / t.slots,
                    CASE WHEN j.docker_build AND j.attempts = 0 AND free.slot = t.last_docker_slot
                         THEN t.last_docker_at
                         WHEN NOT j.docker_build AND t.cache_enabled AND j.attempts = 0 AND free.slot=hint.last_package_slot
                         THEN hint.last_package_at END DESC NULLS LAST,
                    t.last_assigned_at NULLS FIRST, t.server_id
           LIMIT 1 FOR UPDATE OF s, cfg, j SKIP LOCKED"#,
        Uuid::now_v7()
    ).fetch_optional(&mut *tx).await? else {
        return Ok(None);
    };
    sqlx::query!(
        "INSERT INTO github_runner_leases
            (id, server_id, slot, org_id, installation_ref, repository_id, job_id, docker_build, services)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        lease.id,
        lease.server_id as ServerId,
        lease.slot,
        lease.org_id as OrgId,
        lease.installation_ref,
        lease.repository_id,
        lease.job_id,
        lease.docker_build,
        lease.services
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "UPDATE github_runner_servers SET last_assigned_at = now() WHERE server_id = $1",
        lease.server_id as ServerId
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(lease))
}

/// Lock and re-check eligibility immediately before inserting a sealed
/// command. Returns the current cache policy, or None if no longer eligible.
pub async fn lock_for_dispatch(
    conn: &mut PgConnection,
    lease: &Lease,
    private: bool,
) -> Result<Option<bool>, DbError> {
    sqlx::query_scalar!(
        r#"SELECT t.cache_enabled AND $3 AS "cache_enabled!"
           FROM github_runner_leases l JOIN github_runner_targets_v2 t
               USING (server_id, installation_ref, repository_id)
           JOIN github_runner_jobs j USING (installation_ref, repository_id, job_id)
           WHERE l.id = $1 AND l.command_id IS NULL AND j.queued AND l.slot <= t.slots
             AND t.full_name = $2 AND l.org_id = t.org_id AND ($3 OR t.allow_public)
             AND j.services = l.services AND (NOT l.services OR ($3 AND t.services_enabled))
             AND j.docker_build = l.docker_build AND (NOT l.docker_build OR ($3 AND t.docker_cache_enabled))
           FOR UPDATE OF l, j FOR SHARE OF t"#,
        lease.id,
        lease.full_name,
        private
    )
    .fetch_optional(conn)
    .await
    .map_err(Into::into)
}

/// Called under the dispatch grant lock. Each private cache gets a
/// random volume ID that is stable only for its uninterrupted grant.
pub async fn cache_key(
    conn: &mut PgConnection,
    lease: &Lease,
    layers: bool,
) -> Result<String, DbError> {
    let kind = if layers { "layers" } else { "package" };
    Ok(sqlx::query_scalar!(
        "INSERT INTO github_runner_caches
         (server_id, installation_ref, repository_id, slot, kind)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (server_id, installation_ref, repository_id, slot, kind)
         DO UPDATE SET kind=EXCLUDED.kind RETURNING id",
        lease.server_id as ServerId,
        lease.installation_ref,
        lease.repository_id,
        lease.slot,
        kind
    )
    .fetch_one(conn)
    .await?
    .to_string())
}

/// Link the command in the same transaction that enqueues it.
pub async fn attach(
    conn: &mut PgConnection,
    id: Uuid,
    command: AgentCommandId,
    runner_id: i64,
    cache: bool,
    private: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "WITH launched AS (
            UPDATE github_runner_leases SET command_id = $2, runner_id = $3,
                   package_cache = $4, public_job = NOT $5 WHERE id = $1
            RETURNING server_id
         )
         UPDATE github_runner_servers SET last_error = NULL
         WHERE server_id IN (SELECT server_id FROM launched) AND last_error IS NOT NULL",
        id,
        command as AgentCommandId,
        runner_id,
        cache,
        private
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Remove only a reservation that never committed a command. A database
/// disconnect during COMMIT can otherwise cause us to delete a live runner.
pub async fn release(
    pool: &PgPool,
    lease: &Lease,
    stale: bool,
    error: Option<&str>,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH released AS (
             DELETE FROM github_runner_leases WHERE id = $1 AND command_id IS NULL
             RETURNING installation_ref, repository_id, job_id, server_id
         ), failed AS (
             UPDATE github_runner_servers SET last_error = $3
             WHERE $3::text IS NOT NULL AND server_id IN (SELECT server_id FROM released)
         ), retry AS (
             UPDATE github_runner_jobs j SET queued = NOT $2, attempts = attempts + 1,
                failed_server = r.server_id, failed_slot = NULL,
                retry_at = now() + make_interval(secs => 15 * (1 << least(attempts, 5)))
             FROM released r WHERE j.queued AND j.installation_ref = r.installation_ref
               AND j.repository_id = r.repository_id AND j.job_id = r.job_id
         )
         SELECT EXISTS (SELECT 1 FROM released) AS "released!""#,
        lease.id,
        stale,
        error
    )
    .fetch_one(pool)
    .await?)
}

/// Record only the identifiers needed to delete this runner. Do this
/// before dispatch so a crash after registration leaves recoverable work.
pub async fn remember(pool: &PgPool, lease: &Lease, runner: i64) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO github_runner_registrations
            (lease_id, app_ref, installation_id, repository_id, full_name, runner_id)
         VALUES ($1, $2, $3, $4, $5, $6)",
        lease.id,
        lease.app_ref,
        lease.installation_id,
        lease.repository_id,
        lease.full_name,
        runner
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// A registration that failed before a job began.
#[derive(Debug)]
pub struct UnusedRunner {
    pub lease_id: Uuid,
    pub app_ref: Uuid,
    pub installation_id: i64,
    pub repository_id: i64,
    pub full_name: String,
    pub runner_id: i64,
}

/// Claim a bounded batch across control planes. Advance the retry time
/// before network I/O so a lost worker cannot strand a registration.
pub async fn cleanup_due(pool: &PgPool) -> Result<Vec<UnusedRunner>, DbError> {
    Ok(sqlx::query_as!(UnusedRunner,
        "WITH due AS (
            SELECT r.lease_id FROM github_runner_registrations r
            WHERE r.retry_at <= now() AND NOT EXISTS
                (SELECT 1 FROM github_runner_leases l WHERE l.id = r.lease_id)
            ORDER BY r.retry_at LIMIT 4 FOR UPDATE SKIP LOCKED
         )
         UPDATE github_runner_registrations r SET attempts = attempts + 1,
             retry_at = now() + make_interval(secs => 60 * (1 << least(attempts, 6)))
         FROM due WHERE r.lease_id = due.lease_id
         RETURNING r.lease_id, r.app_ref, r.installation_id, r.repository_id, r.full_name, r.runner_id"
    ).fetch_all(pool).await?)
}

pub async fn forget(pool: &PgPool, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM github_runner_registrations WHERE lease_id = $1",
        id
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// A command owns its slot even if GitHub's completed event comes first.
/// A dead control plane can leave a short-lived pre-registration lease.
/// Only unsuccessful starts incur backoff. GitHub may have given a
/// successful runner a different job, leaving its original job waiting.
pub async fn reap(pool: &PgPool) -> Result<(), DbError> {
    sqlx::query!(
        r#"WITH expired AS (
             DELETE FROM github_runner_jobs WHERE created_at < now() - interval '24 hours'
         ), abandoned AS (
             DELETE FROM github_runner_leases WHERE command_id IS NULL
                AND created_at < now() - interval '2 minutes'
         ), lost_launch AS (
             -- Leave the original command, slot and dedication intact.
             -- Another host can recheck GitHub demand after startup plus
             -- the idle watchdog, even if this agent never reconnects.
             UPDATE github_runner_leases l SET demand_expired = TRUE
             FROM agent_commands c
             WHERE c.id=l.command_id AND c.state='running'
               AND NOT l.picked_up AND NOT l.demand_expired
               AND c.started_at < now() - interval '30 minutes'
         ), blocked AS (
             -- An offline server is temporarily undeliverable. Remember
             -- the placement failure before a quick reconnect can restore
             -- cache affinity. Withdrawn demand and grants just cancel.
             SELECT c.id, (s.status <> 'online' OR s.session_id IS NULL) AND EXISTS (
                 SELECT 1 FROM github_runner_leases l
                 JOIN github_runner_repositories p USING (server_id,installation_ref,repository_id)
                 JOIN github_runner_jobs j USING (installation_ref,repository_id,job_id)
                 WHERE l.command_id=c.id AND j.queued
             ) AS disconnected
             FROM agent_commands c JOIN servers s ON s.id=c.server_id
             WHERE c.kind = 'github_runner' AND c.state = 'pending'
               AND NOT EXISTS (SELECT 1 FROM github_runner_deliverable d WHERE d.command_id = c.id)
         ), withdrawn AS (
             UPDATE agent_commands c SET finished_at = now(),
                    state = CASE WHEN b.disconnected THEN 'failed' ELSE 'cancelled' END,
                    error_code = CASE WHEN b.disconnected THEN 'agent_unavailable' ELSE 'cancelled' END,
                    error_message = CASE WHEN b.disconnected THEN 'The server disconnected before it received the GitHub runner.'
                                        ELSE 'This GitHub runner is no longer needed or doesn’t meet the job requirements.' END
             FROM blocked b WHERE c.id=b.id AND c.state='pending'
         ), done AS (
             DELETE FROM github_runner_leases l USING agent_commands c
             WHERE c.id = l.command_id AND c.state NOT IN ('pending', 'running')
             RETURNING l.*, c.state, c.error_code
         ), warmed AS (
             UPDATE github_runner_repositories p SET
                   last_docker_slot = coalesce(d.docker_slot,p.last_docker_slot),
                   last_docker_at = CASE WHEN d.docker_slot IS NOT NULL THEN now() ELSE p.last_docker_at END,
                   last_package_slot = coalesce(d.package_slot,p.last_package_slot),
                   last_package_at = CASE WHEN d.package_slot IS NOT NULL THEN now() ELSE p.last_package_at END
             FROM (SELECT server_id, installation_ref, repository_id,
                       max(slot) FILTER (WHERE docker_build) AS docker_slot,
                       max(slot) FILTER (WHERE package_cache) AS package_slot
                   FROM done WHERE (docker_build OR package_cache) AND state = 'succeeded'
                   GROUP BY server_id, installation_ref, repository_id) d
             WHERE p.server_id = d.server_id AND p.installation_ref = d.installation_ref
               AND p.repository_id = d.repository_id
         ), failed AS (
             SELECT * FROM done WHERE NOT picked_up AND NOT demand_expired
                AND state NOT IN ('succeeded', 'cancelled')
         ), retry AS (
             -- A listener may have timed out because it couldn't connect.
             -- Rotate any still-queued work without marking its host unhealthy.
             UPDATE github_runner_jobs j SET attempts = attempts + 1,
                failed_server = f.server_id, failed_slot = f.slot,
                retry_at = now() + make_interval(secs => 15 * (1 << least(attempts, 5)))
             FROM failed f WHERE j.queued AND j.installation_ref = f.installation_ref
               AND j.repository_id = f.repository_id AND j.job_id = f.job_id
         ), report AS (
             UPDATE github_runner_servers SET startup_failed_until = now() + interval '10 minutes',
                last_error = 'The runner couldn’t start. Check Docker, disk space, the firewall and the GitHub connection. For Docker jobs, check that BuildKit can run without administrator access.'
             WHERE enabled AND server_id IN (SELECT server_id FROM failed
                    WHERE coalesce(error_code,'') NOT IN ('runner_idle','agent_unavailable','agent_lost_command','busy','slot_busy'))
         )
         DELETE FROM github_runner_registrations r
         WHERE r.lease_id IN (SELECT id FROM done WHERE picked_up OR state = 'succeeded')
            OR r.created_at < now() - interval '24 hours'"#
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Bind a fresh workspace to its repository and architecture under the
/// dispatch lock. Clearing the snapshot severs this binding permanently.
pub async fn bind_shared_cache(conn: &mut PgConnection, lease: &Lease) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "WITH snapshot AS (
            INSERT INTO github_runner_snapshots (installation_ref, repository_id, arch)
            SELECT t.installation_ref, t.repository_id, s.arch
            FROM github_runner_targets_v2 t JOIN servers s ON s.id=t.server_id
            WHERE t.server_id=$1 AND t.installation_ref=$2 AND t.repository_id=$3
              AND t.shared_cache_enabled
            ON CONFLICT (installation_ref,repository_id,arch)
                DO UPDATE SET arch=EXCLUDED.arch RETURNING id
         )
         UPDATE github_runner_leases SET shared_cache=true, snapshot_id=snapshot.id
         FROM snapshot WHERE github_runner_leases.id=$4",
        lease.server_id as ServerId,
        lease.installation_ref,
        lease.repository_id,
        lease.id
    )
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Check the grant before accepting a potentially large upload.
pub async fn snapshot_allowed(
    pool: &PgPool,
    server: ServerId,
    command: AgentCommandId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM github_runner_snapshot_access
        WHERE server_id=$1 AND command_id=$2) AS "allowed!""#,
        server as ServerId,
        command as AgentCommandId
    )
    .fetch_one(pool)
    .await?)
}

/// Fresh, authorized snapshots only. An empty result is a cold start.
pub async fn restore_snapshot(
    pool: &PgPool,
    server: ServerId,
    command: AgentCommandId,
) -> Result<Option<Vec<u8>>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT d.archive AS "archive!" FROM github_runner_snapshots d
        JOIN github_runner_snapshot_access a ON a.snapshot_id=d.id
        WHERE a.server_id=$1 AND a.command_id=$2 AND d.archive IS NOT NULL
          AND d.updated_at > now()-interval '7 days'"#,
        server as ServerId,
        command as AgentCommandId
    )
    .fetch_optional(pool)
    .await?)
}

/// Atomically replace one complete snapshot. Serialize writers only after
/// transfer, so the combined compressed payload stays within 1 GiB.
pub async fn save_snapshot(
    pool: &PgPool,
    server: ServerId,
    command: AgentCommandId,
    data: &[u8],
) -> Result<bool, DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query!("SELECT pg_advisory_xact_lock(hashtextextended('kubeify.runner_snapshots',0))")
        .execute(&mut *tx)
        .await?;
    // A transfer can spend time waiting for another writer or cleanup.
    // Lock the generation first, then re-read the grant in a fresh statement.
    // Detaching a lease must wait for publication, or win and prevent it.
    // Skip a busy lease because revocation can lock it before the snapshot.
    let Some(snapshot) = sqlx::query_scalar!(
        "SELECT d.id FROM github_runner_snapshots d
         JOIN github_runner_snapshot_access a ON a.snapshot_id=d.id
         WHERE a.server_id=$1 AND a.command_id=$2 FOR UPDATE OF d",
        server as ServerId,
        command as AgentCommandId
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    let changed = sqlx::query!(
        "WITH authorized AS (
            SELECT l.snapshot_id FROM github_runner_leases l
            JOIN github_runner_snapshot_access a USING(server_id,command_id,snapshot_id)
            WHERE l.server_id=$1 AND l.command_id=$2 AND l.snapshot_id=$3
            FOR SHARE OF l SKIP LOCKED
         )
         UPDATE github_runner_snapshots d SET archive=$4,updated_at=clock_timestamp()
         FROM authorized a WHERE d.id=a.snapshot_id",
        server as ServerId,
        command as AgentCommandId,
        snapshot,
        data
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(false);
    }
    sqlx::query!(
        "WITH ranked AS (
        SELECT id, sum(octet_length(archive)) OVER(ORDER BY updated_at DESC,id) AS used
        FROM github_runner_snapshots WHERE archive IS NOT NULL)
        UPDATE github_runner_snapshots SET archive=NULL
        WHERE id IN (SELECT id FROM ranked WHERE used>1073741824)"
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Drop expired payloads, preserving a running writer's binding.
pub async fn expire_snapshots(pool: &PgPool) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE github_runner_snapshots SET archive=NULL
        WHERE archive IS NOT NULL AND updated_at <= now()-interval '7 days'"
    )
    .execute(pool)
    .await?;
    // Binding upserts the snapshot before setting the lease's foreign key.
    // Skip in-flight binds, then check leases again in a fresh statement
    // snapshot while holding the row locks. A single DELETE could otherwise
    // wait for a bind to commit and null out its newly attached lease.
    let mut tx = pool.begin().await?;
    let candidates = sqlx::query_scalar!(
        "SELECT d.id FROM github_runner_snapshots d
         WHERE d.archive IS NULL
           AND NOT EXISTS (SELECT 1 FROM github_runner_cache_reports r
                    WHERE r.snapshot_id=d.id AND r.reported_at > now()-interval '7 days')
           AND NOT EXISTS (SELECT 1 FROM github_runner_leases l WHERE l.snapshot_id=d.id)
         ORDER BY d.updated_at LIMIT 1000 FOR UPDATE SKIP LOCKED"
    )
    .fetch_all(&mut *tx)
    .await?;
    if !candidates.is_empty() {
        sqlx::query!(
            "DELETE FROM github_runner_snapshots d WHERE d.id = ANY($1)
             AND NOT EXISTS (SELECT 1 FROM github_runner_cache_reports r
                    WHERE r.snapshot_id=d.id AND r.reported_at > now()-interval '7 days')
             AND NOT EXISTS (SELECT 1 FROM github_runner_leases l WHERE l.snapshot_id=d.id)",
            &candidates
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Keep only known outcome codes for an active lease. Neither agent log
/// text nor any credentials are copied into runner settings.
pub async fn record_snapshot_outcome(
    pool: &PgPool,
    command: AgentCommandId,
    outcome: &str,
) -> Result<(), DbError> {
    if !matches!(
        outcome,
        "restored" | "miss" | "saved" | "busy" | "too_large" | "restore_failed" | "save_failed"
    ) {
        return Ok(());
    }
    sqlx::query!(
        "INSERT INTO github_runner_cache_reports
        (server_id,installation_ref,repository_id,snapshot_id,outcome)
        SELECT l.server_id,l.installation_ref,l.repository_id,a.snapshot_id,$2
        FROM github_runner_snapshot_access a JOIN github_runner_leases l USING(command_id,server_id)
        WHERE a.command_id=$1
        ON CONFLICT(server_id,installation_ref,repository_id) DO UPDATE SET
            outcome=EXCLUDED.outcome,snapshot_id=EXCLUDED.snapshot_id,reported_at=now()",
        command as AgentCommandId,
        outcome
    )
    .execute(pool)
    .await?;
    Ok(())
}
