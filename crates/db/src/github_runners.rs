//! Per-server GitHub Actions capacity and repository grants. Settings and
//! their grants change together under the server row lock. A disabled
//! server can still have runners finishing previously assigned work.

use kubeify_core::{OrgId, ServerId};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::DbError;

/// One repository allowed on a server.
#[derive(Debug)]
pub struct Repository {
    /// Kubeify installation ID.
    pub installation_id: Uuid,
    /// GitHub repository ID.
    pub repository_id: i64,
    /// Current owner/name.
    pub full_name: String,
    /// Current repository visibility.
    pub private: bool,
    pub snapshot_bytes: Option<i32>,
    pub snapshot_saved_at: Option<time::OffsetDateTime>,
    pub snapshot_outcome: Option<String>,
    pub snapshot_reported_at: Option<time::OffsetDateTime>,
    /// Organization that owns the installation.
    pub org_id: OrgId,
}

/// Server configuration and number of slots in use.
#[derive(Debug)]
pub struct Settings {
    pub enabled: bool,
    pub slots: i32,
    pub cache_enabled: bool,
    pub docker_cache_enabled: bool,
    pub services_enabled: bool,
    pub services_ready: bool,
    pub shared_cache_enabled: bool,
    pub allow_public: bool,
    pub last_error: Option<String>,
    pub cleanup_pending: bool,
    pub docker_ready: bool,
    pub repositories: Vec<Repository>,
    pub active: i64,
}

/// Read a consistent snapshot, including defaults for a server that has
/// never opted in. A removed or unknown server has no settings.
pub async fn get<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<Settings>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT COALESCE(g.enabled, false) AS "enabled!",
                  COALESCE(g.slots, 1) AS "slots!",
                  COALESCE(g.cache_enabled, false) AS "cache_enabled!",
                  COALESCE(g.docker_cache_enabled, false) AS "docker_cache_enabled!",
                  COALESCE(g.services_enabled, false) AS "services_enabled!",
                  COALESCE(g.shared_cache_enabled, false) AS "shared_cache_enabled!",
                  COALESCE(s.status='online' AND 'github_runner_services'=ANY(s.agent_capabilities),false) AS "services_ready!",
                  COALESCE(g.allow_public, false) AS "allow_public!",
                  CASE WHEN s.status='online' AND (g.enabled OR g.cleanup_requested)
                         AND NOT ('github_runner'=ANY(s.agent_capabilities))
                       THEN 'GitHub runners are unavailable. Check Docker and update the Kubeify agent on this server.'
                       WHEN s.status='online' AND (g.docker_cache_enabled OR g.cleanup_requested)
                         AND NOT ('github_runner_maintenance'=ANY(s.agent_capabilities))
                       THEN 'Update the Kubeify agent on this server to build with Docker and clean up saved build files.'
                       WHEN s.status='online' AND g.services_enabled AND NOT ('github_runner_services_probe'=ANY(s.agent_capabilities))
                       THEN 'Update the Kubeify agent to run background services with Docker.'
                       WHEN s.status='online' AND g.shared_cache_enabled AND NOT ('github_runner_shared_cache'=ANY(s.agent_capabilities))
                       THEN 'Update the Kubeify agent to reuse downloaded dependencies between jobs.'
                       ELSE COALESCE(g.services_error,g.maintenance_error,g.last_error) END AS "last_error?",
                  COALESCE(g.cleanup_requested OR (g.maintenance_command IS NOT NULL AND NOT g.maintenance_probe),false) AS "cleanup_pending!",
                  COALESCE(s.status='online' AND 'github_runner_buildkit'=ANY(s.agent_capabilities)
                     AND 'github_runner_maintenance'=ANY(s.agent_capabilities),false) AS "docker_ready!",
                  (SELECT count(*) FROM github_runner_leases l WHERE l.server_id = s.id) AS "active!",
                  r.installation_ref AS "installation_id?", r.repository_id AS "repository_id?",
                  CASE WHEN d.updated_at > now()-interval '7 days' THEN octet_length(d.archive) END AS "snapshot_bytes?",
                  CASE WHEN d.archive IS NOT NULL AND d.updated_at > now()-interval '7 days' THEN d.updated_at END AS "snapshot_saved_at?",
                  report.outcome AS "snapshot_outcome?", report.reported_at AS "snapshot_reported_at?",
                  r.full_name AS "full_name?", r.private AS "private?", i.org_id AS "org_id?: OrgId"
           FROM servers s
           LEFT JOIN github_runner_servers g ON g.server_id = s.id
           LEFT JOIN github_runner_repositories p ON p.server_id = s.id
           LEFT JOIN github_repositories r USING (installation_ref, repository_id)
           LEFT JOIN github_installations i ON i.id = r.installation_ref
           LEFT JOIN github_runner_snapshots d ON g.shared_cache_enabled AND g.enabled AND r.private
                 AND d.installation_ref=r.installation_ref AND d.repository_id=r.repository_id
                 AND d.arch=s.arch
           LEFT JOIN github_runner_cache_reports report ON report.snapshot_id=d.id AND report.server_id=s.id
                 AND report.reported_at > now()-interval '7 days'
           WHERE s.id = $1 AND s.removed_at IS NULL
           ORDER BY r.full_name, r.installation_ref, r.repository_id"#,
        server as ServerId
    )
    .fetch_all(e)
    .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    Ok(Some(Settings {
        enabled: first.enabled,
        slots: first.slots,
        cache_enabled: first.cache_enabled,
        docker_cache_enabled: first.docker_cache_enabled,
        services_enabled: first.services_enabled,
        services_ready: first.services_ready,
        shared_cache_enabled: first.shared_cache_enabled,
        allow_public: first.allow_public,
        last_error: first.last_error.clone(),
        cleanup_pending: first.cleanup_pending,
        docker_ready: first.docker_ready,
        active: first.active,
        repositories: rows
            .into_iter()
            .filter_map(|r| {
                Some(Repository {
                    installation_id: r.installation_id?,
                    repository_id: r.repository_id?,
                    full_name: r.full_name?,
                    private: r.private?,
                    snapshot_bytes: r.snapshot_bytes,
                    snapshot_saved_at: r.snapshot_saved_at,
                    snapshot_outcome: r.snapshot_outcome,
                    snapshot_reported_at: r.snapshot_reported_at,
                    org_id: r.org_id?,
                })
            })
            .collect(),
    }))
}

/// The org and privacy flag of each eligible repository. Hold app, installation and
/// repository stable until the grants are committed. The caller must check
/// that every requested pair matched and authorize each org.
pub async fn lock_repositories(
    conn: &mut PgConnection,
    repositories: &[(Uuid, i64)],
) -> Result<Vec<(OrgId, bool)>, DbError> {
    let (installations, ids): (Vec<_>, Vec<_>) = repositories.iter().copied().unzip();
    Ok(sqlx::query!(
        r#"SELECT i.org_id AS "org_id: OrgId", r.private
           FROM unnest($1::uuid[], $2::bigint[]) AS p (installation_ref, repository_id)
           JOIN github_repositories r USING (installation_ref, repository_id)
           JOIN github_installations i ON i.id = r.installation_ref
           JOIN github_apps a ON a.id = i.app_ref AND a.org_id = i.org_id
           WHERE NOT r.archived AND NOT i.suspended AND a.state = 'active'
           FOR SHARE OF r, i, a"#,
        &installations,
        &ids
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|r| (r.org_id, r.private))
    .collect())
}

/// Replace capacity and grants under the caller's server lock. Keep
/// scheduling history across settings edits.
#[allow(clippy::too_many_arguments)]
pub async fn set(
    conn: &mut PgConnection,
    server: ServerId,
    enabled: bool,
    slots: i32,
    cache_enabled: bool,
    docker_cache_enabled: bool,
    services_enabled: bool,
    shared_cache_enabled: bool,
    allow_public: bool,
    repositories: &[(Uuid, i64)],
) -> Result<(), DbError> {
    // Enabled lists already take this lock during conflict detection.
    // A disable must see withdrawals committed by other servers before
    // deciding whether this is the last shared cache participant.
    if !enabled {
        lock_grants(conn).await?;
    }
    sqlx::query!(
        "INSERT INTO github_runner_servers (server_id, enabled, slots, cache_enabled, docker_cache_enabled, allow_public, services_enabled, shared_cache_enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (server_id) DO UPDATE SET
            enabled = EXCLUDED.enabled, slots = EXCLUDED.slots, cache_enabled = EXCLUDED.cache_enabled,
            docker_cache_enabled = EXCLUDED.docker_cache_enabled,
            services_enabled=EXCLUDED.services_enabled, shared_cache_enabled=EXCLUDED.shared_cache_enabled,
            services_after=now(), services_failures=0, services_error=NULL,
            cleanup_requested = github_runner_servers.cleanup_requested OR
                (github_runner_servers.enabled AND (NOT EXCLUDED.enabled
                    OR EXCLUDED.slots < github_runner_servers.slots
                    OR (github_runner_servers.cache_enabled AND NOT EXCLUDED.cache_enabled)
                    OR (github_runner_servers.docker_cache_enabled AND NOT EXCLUDED.docker_cache_enabled))),
            maintenance_after=now(), maintenance_error=NULL, probe_failures=0, startup_failed_until=NULL,
            allow_public = EXCLUDED.allow_public, last_error = NULL",
        server as ServerId,
        enabled,
        slots,
        cache_enabled,
        docker_cache_enabled,
        allow_public,
        services_enabled,
        shared_cache_enabled
    )
    .execute(&mut *conn)
    .await?;
    let (installations, ids): (Vec<_>, Vec<_>) = repositories.iter().copied().unzip();
    sqlx::query!(
        "WITH requested AS (
             SELECT * FROM unnest($2::uuid[], $3::bigint[]) AS p (installation_ref, repository_id)
         ), removed AS (
             DELETE FROM github_runner_repositories g
             WHERE g.server_id = $1 AND NOT EXISTS (
                 SELECT 1 FROM requested r WHERE r.installation_ref = g.installation_ref
                    AND r.repository_id = g.repository_id)
         )
         INSERT INTO github_runner_repositories (server_id, installation_ref, repository_id)
         SELECT $1, installation_ref, repository_id FROM requested ON CONFLICT DO NOTHING",
        server as ServerId,
        &installations,
        &ids
    )
    .execute(&mut *conn)
    .await?;
    if !enabled || !shared_cache_enabled {
        sqlx::query!(
            "DELETE FROM github_runner_cache_reports WHERE server_id=$1",
            server as ServerId
        )
        .execute(&mut *conn)
        .await?;
        sqlx::query!(
            "UPDATE github_runner_leases SET snapshot_id=NULL
             WHERE server_id=$1 AND snapshot_id IS NOT NULL",
            server as ServerId
        )
        .execute(&mut *conn)
        .await?;
        sqlx::query!("DELETE FROM github_runner_snapshots d USING github_runner_repositories p
            WHERE p.server_id=$1 AND p.installation_ref=d.installation_ref AND p.repository_id=d.repository_id
              AND NOT EXISTS(SELECT 1 FROM github_runner_repositories r JOIN github_runner_servers g USING(server_id)
                WHERE r.installation_ref=d.installation_ref AND r.repository_id=d.repository_id
                  AND g.enabled AND g.shared_cache_enabled)", server as ServerId).execute(&mut *conn).await?;
    }
    // Retire the identity at revocation, even if the offline host will
    // receive its cleanup request only after a later re-enable. Removing
    // a grant separately cascades to all of its cache identities.
    sqlx::query!(
        "DELETE FROM github_runner_caches WHERE server_id=$1 AND
                  (NOT $2 OR slot>$3 OR (kind='package' AND NOT $4) OR (kind='layers' AND NOT $5))",
        server as ServerId,
        enabled,
        slots,
        cache_enabled,
        docker_cache_enabled
    )
    .execute(&mut *conn)
    .await?;
    // Serialize with claim_command on the command row. A worker that
    // already started drains, but a revoked pending command never runs.
    sqlx::query!(
        "UPDATE agent_commands c SET state = 'cancelled', finished_at = now(),
            error_code = 'cancelled', error_message = 'The GitHub runner settings changed.'
         WHERE c.server_id = $1 AND c.kind = 'github_runner' AND c.state = 'pending'
           AND NOT EXISTS (SELECT 1 FROM github_runner_deliverable d WHERE d.command_id = c.id)",
        server as ServerId,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Serialize enrollment and withdrawals, including soft server deletion.
pub(crate) async fn lock_grants(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.github_runner_grants', 0))"
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Serialize enrollment across servers. A repository on one GitHub host
/// may have many workers, but only one installation may create demand.
pub async fn conflicting_grants(
    conn: &mut PgConnection,
    server: ServerId,
    ids: &[(Uuid, i64)],
) -> Result<bool, DbError> {
    lock_grants(conn).await?;
    let (installs, repos): (Vec<_>, Vec<_>) = ids.iter().copied().unzip();
    Ok(sqlx::query_scalar!(
        r#"WITH requested AS (
              SELECT installation_ref, repository_id FROM unnest($2::uuid[], $3::bigint[]) r(installation_ref, repository_id)
           ), grants AS (
              SELECT * FROM requested
              UNION SELECT p.installation_ref, p.repository_id FROM github_runner_repositories p
                JOIN github_runner_servers g USING (server_id)
                WHERE p.server_id <> $1 AND g.enabled AND p.repository_id = ANY($3)
           )
           SELECT EXISTS (
              SELECT 1 FROM grants g JOIN github_installations i ON i.id = g.installation_ref
              JOIN github_apps a ON a.id = i.app_ref
              LEFT JOIN requested r USING (installation_ref,repository_id)
              GROUP BY rtrim(a.api_url, '/'), g.repository_id
              HAVING count(*) > 1 AND count(r.repository_id) > 0
           ) AS "conflict!""#, server as ServerId, &installs, &repos
    ).fetch_one(conn).await?)
}

/// Clear every local volume and, when enabled, the enrolled repositories’ shared snapshots.
pub async fn clear_caches(conn: &mut PgConnection, server: ServerId) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM github_runner_caches WHERE server_id=$1",
        server as ServerId
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "DELETE FROM github_runner_snapshots d USING github_runner_repositories p
                  JOIN github_runner_servers g USING(server_id)
                  WHERE p.server_id=$1 AND g.shared_cache_enabled
                  AND p.installation_ref=d.installation_ref AND p.repository_id=d.repository_id",
        server as ServerId
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!("INSERT INTO github_runner_servers (server_id,cleanup_requested,purge_requested)
                 VALUES ($1,true,true) ON CONFLICT (server_id) DO UPDATE SET
                 cleanup_requested=true, purge_requested=true, maintenance_after=now(), maintenance_error=NULL",
                 server as ServerId).execute(conn).await?;
    Ok(())
}

/// Allowlist only identities that were actually allocated and are still
/// authorized. A newly re-added grant cannot resurrect a deleted key.
pub async fn retained_caches(
    conn: &mut PgConnection,
    server: ServerId,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(r#"SELECT c.kind || ':' || c.id::text AS "key!"
           FROM github_runner_caches c JOIN github_repositories r USING (installation_ref, repository_id)
           WHERE c.server_id=$1 AND r.private ORDER BY c.id"#,
        server as ServerId).fetch_all(conn).await?)
}

#[derive(Debug)]
pub struct Maintenance {
    pub server_id: ServerId,
    pub session: Uuid,
    pub purge: bool,
    pub probe: bool,
    pub services: bool,
}

/// Cleanup requires a drain. A networkless probe owns no cache and can
/// run alongside jobs after each reconnect without interrupting placement.
pub async fn maintenance_target(conn: &mut PgConnection) -> Result<Option<Maintenance>, DbError> {
    Ok(sqlx::query_as!(
        Maintenance,
        r#"SELECT g.server_id AS "server_id: ServerId", s.session_id AS "session!",
               g.purge_requested AS purge, NOT g.cleanup_requested AS "probe!",
               NOT g.cleanup_requested AND probe.services AS "services!"
           FROM github_runner_servers g JOIN servers s ON s.id=g.server_id
           CROSS JOIN LATERAL (SELECT g.enabled AND g.services_enabled AND g.services_after<=now()
                  AND 'github_runner_services_probe'=ANY(s.agent_capabilities)
                  AND NOT ('github_runner_services'=ANY(s.agent_capabilities)) AS services) probe
           WHERE g.maintenance_command IS NULL
             AND ((g.cleanup_requested AND g.maintenance_after<=now())
                OR (NOT g.cleanup_requested AND (probe.services OR
                    (g.maintenance_after<=now() AND g.enabled AND g.docker_cache_enabled
                     AND NOT ('github_runner_buildkit'=ANY(s.agent_capabilities))))))
             AND s.status='online' AND s.session_id IS NOT NULL AND s.removed_at IS NULL
             AND 'github_runner_maintenance'=ANY(s.agent_capabilities)
             AND (NOT g.cleanup_requested OR NOT EXISTS(
                    SELECT 1 FROM github_runner_leases l WHERE l.server_id=g.server_id))
             AND NOT EXISTS(SELECT 1 FROM host_update_runs u WHERE u.server_id=g.server_id
                            AND u.state IN ('queued','queued_guarded','running'))
           ORDER BY g.maintenance_after LIMIT 1 FOR UPDATE OF s,g SKIP LOCKED"#
    )
    .fetch_optional(conn)
    .await?)
}

pub async fn attach_maintenance(
    conn: &mut PgConnection,
    m: &Maintenance,
    command: kubeify_core::AgentCommandId,
) -> Result<(), DbError> {
    sqlx::query!("UPDATE github_runner_servers SET cleanup_requested=false,purge_requested=false,
                  maintenance_command=$2,maintenance_session=$3,maintenance_probe=$4,maintenance_purge=$5,maintenance_services=$6
                  WHERE server_id=$1",m.server_id as ServerId,command as kubeify_core::AgentCommandId,m.session,m.probe,m.purge,m.services)
        .execute(conn).await?;
    Ok(())
}

/// An agent advertises maintenance support. The control plane records a
/// successful BuildKit probe only for the exact session that requested it.
/// The next Hello replaces this signal and triggers a fresh probe.
pub async fn finish_maintenance(pool: &sqlx::PgPool) -> Result<(), DbError> {
    // A replacement session cannot claim a pending probe. A delivered
    // probe may still be running, so let it finish before probing again.
    sqlx::query!(
        "UPDATE agent_commands c SET state='cancelled', finished_at=now(),
                error_code='cancelled', error_message='The server connection changed.'
         FROM github_runner_servers g JOIN servers s ON s.id=g.server_id
         WHERE c.id=g.maintenance_command AND c.state='pending' AND g.maintenance_probe
           AND g.maintenance_session IS DISTINCT FROM s.session_id"
    )
    .execute(pool)
    .await?;
    sqlx::query!(
        "WITH done AS (
            SELECT g.server_id,g.maintenance_session,g.maintenance_probe,g.maintenance_purge,g.maintenance_services,
                   CASE WHEN g.maintenance_services THEN 'github_runner_services' ELSE 'github_runner_buildkit' END AS capability,
                   (c.state='succeeded' OR (g.maintenance_probe AND
                       g.maintenance_session IS DISTINCT FROM s.session_id)) AS ok,
                   c.error_code FROM github_runner_servers g
            JOIN agent_commands c ON c.id=g.maintenance_command
            JOIN servers s ON s.id=g.server_id
            WHERE c.state NOT IN ('pending','running') FOR UPDATE OF s,g SKIP LOCKED
         ), ready AS (
            UPDATE servers s SET agent_capabilities=array_append(s.agent_capabilities,d.capability)
            FROM done d WHERE s.id=d.server_id AND d.maintenance_probe AND d.ok
              AND s.session_id=d.maintenance_session AND NOT (d.capability=ANY(s.agent_capabilities))
         )
         UPDATE github_runner_servers g SET maintenance_command=NULL,
            services_after=CASE WHEN NOT d.maintenance_services THEN g.services_after
                WHEN d.ok THEN now() ELSE now()+make_interval(mins => 5 * (1 << least(g.services_failures,4))) END,
            services_failures=CASE WHEN NOT d.maintenance_services THEN g.services_failures
                WHEN d.ok THEN 0 ELSE least(g.services_failures+1,4) END,
            services_error=CASE WHEN NOT d.maintenance_services THEN g.services_error
                WHEN d.ok OR NOT g.services_enabled THEN NULL
                WHEN d.error_code='image_pull_failed' THEN 'Kubeify couldn’t download the rootless Docker image. Check access to the image registry.'
                ELSE 'Docker couldn’t run the test service. Check user namespaces, /dev/net/tun and Docker settings.' END,
            maintenance_after=CASE WHEN d.maintenance_services THEN g.maintenance_after WHEN d.ok OR g.cleanup_requested THEN now()
                WHEN d.maintenance_probe THEN now()+make_interval(mins => 5 * (1 << least(g.probe_failures,4)))
                ELSE now()+interval '5 minutes' END,
            probe_failures=CASE WHEN d.maintenance_services THEN g.probe_failures WHEN d.maintenance_probe AND NOT d.ok
                THEN least(g.probe_failures+1,4) ELSE 0 END,
            maintenance_error=CASE WHEN d.maintenance_services THEN g.maintenance_error WHEN d.ok THEN NULL
                WHEN d.error_code='buildkit_unavailable' THEN 'BuildKit couldn’t start without administrator access. Check Linux user namespaces and Docker security settings.'
                WHEN d.error_code='image_pull_failed' THEN 'Kubeify couldn’t download the rootless BuildKit image. Check the server’s access to the image registry.'
                ELSE 'Runner maintenance failed. Check Docker and disk space. Kubeify will retry.' END,
            cleanup_requested=g.cleanup_requested OR (NOT d.maintenance_probe AND NOT d.ok),
            purge_requested=g.purge_requested OR (d.maintenance_purge AND NOT d.ok)
         FROM done d WHERE g.server_id=d.server_id"
    ).execute(pool).await?;
    Ok(())
}
