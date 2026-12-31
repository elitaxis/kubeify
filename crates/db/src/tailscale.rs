//! Domains and projects behind Tailscale (decision n94): what each server's
//! agent says about Tailscale, the project switch and what could still open
//! a project to the internet.

use kubeify_core::{EnvironmentId, ProjectId, ResourceId, ServerId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::DbError;

/// Tailscale on a server, as its agent last reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTailscale {
    /// Server.
    pub server_id: ServerId,
    /// `not_installed`, `logged_out`, `too_old`, `conflict` or `ready`.
    pub state: String,
    /// Installed version (empty: none).
    pub version: String,
    /// Tailnet addresses (IPv4 first).
    pub addresses: Vec<String>,
    /// MagicDNS name (empty: none).
    pub dns_name: String,
    /// What to do about a state other than `ready`.
    pub message: String,
}

/// Stores a server's report. Returns whether anything changed.
pub async fn put_status<'e>(e: impl PgExecutor<'e>, s: &ServerTailscale) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"INSERT INTO server_tailscale (server_id, state, version, addresses, dns_name, message)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (server_id) DO UPDATE SET state = $2, version = $3, addresses = $4,
               dns_name = $5, message = $6, updated_at = now()
           WHERE (server_tailscale.state, server_tailscale.version, server_tailscale.addresses,
                  server_tailscale.dns_name, server_tailscale.message)
                 IS DISTINCT FROM ($2, $3, $4, $5, $6)"#,
        s.server_id as ServerId,
        s.state,
        s.version,
        &s.addresses,
        s.dns_name,
        s.message,
    )
    .execute(e)
    .await?
    .rows_affected()
        > 0)
}

/// What the agents of `servers` last reported (`None`: of every server).
pub async fn statuses<'e>(
    e: impl PgExecutor<'e>,
    servers: Option<&[ServerId]>,
) -> Result<Vec<ServerTailscale>, DbError> {
    let ids: Option<Vec<Uuid>> = servers.map(|s| s.iter().map(|i| i.as_uuid()).collect());
    Ok(sqlx::query_as!(
        ServerTailscale,
        r#"SELECT server_id AS "server_id: ServerId", state, version, addresses, dns_name, message
           FROM server_tailscale WHERE $1::uuid[] IS NULL OR server_id = ANY($1)
           ORDER BY server_id"#,
        ids.as_deref(),
    )
    .fetch_all(e)
    .await?)
}

/// Every name (domain hosts and www aliases) only a tailnet reaches: the
/// domain's own choice or its project's.
pub async fn names<'e>(e: impl PgExecutor<'e>) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH d AS (
               SELECT d.hostname, d.www_redirect FROM domains d
               JOIN projects p ON p.id = d.project_id
               WHERE d.access <> 'public' OR p.tailscale_only
           )
           SELECT hostname AS "name!" FROM d
           UNION SELECT 'www.' || hostname FROM d WHERE www_redirect = 'www_to_apex'
           UNION SELECT substr(hostname, 5) FROM d WHERE www_redirect = 'apex_to_www'"#,
    )
    .fetch_all(e)
    .await?)
}

/// Which of `names` a server may still answer on the internet: `(name,
/// server)`. Until the server confirmed a routing document without the name
/// (it is offline, or the change failed there), or when an older release
/// wrote its document.
pub async fn maybe_public<'e>(
    e: impl PgExecutor<'e>,
    names: &[String],
) -> Result<Vec<(String, String)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT n.name AS "name!", s.name AS server
           FROM server_routing r
           JOIN servers s ON s.id = r.server_id AND s.removed_at IS NULL AND NOT s.gone
           CROSS JOIN unnest($1::text[]) AS n(name)
           WHERE r.revision > 0
             AND (r.public_names IS NULL OR r.names_revision IS DISTINCT FROM r.revision
                  OR n.name = ANY(r.public_names))
           ORDER BY 1, 2"#,
        names,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.name, r.server))
    .collect())
}

/// What is Tailscale only: the projects by name, then the host names that
/// are by their own choice.
pub async fn private_things<'e>(
    e: impl PgExecutor<'e>,
) -> Result<(Vec<String>, Vec<String>), DbError> {
    let r = sqlx::query!(
        r#"SELECT ARRAY(SELECT name FROM projects WHERE tailscale_only AND deleted_at IS NULL
                        ORDER BY name) AS "projects!",
                  ARRAY(SELECT DISTINCT d.hostname FROM domains d
                        JOIN resources r ON r.id = d.resource_id AND r.deleted_at IS NULL
                        JOIN environments en ON en.id = d.environment_id AND en.deleted_at IS NULL
                        JOIN projects p ON p.id = d.project_id AND p.deleted_at IS NULL
                        WHERE d.access <> 'public' ORDER BY d.hostname) AS "domains!""#
    )
    .fetch_one(e)
    .await?;
    Ok((r.projects, r.domains))
}

/// Whether a project is Tailscale only, holding its row so the switch
/// cannot be turned on before this transaction ends. Every write that could
/// open something in the project to the internet takes this first.
pub async fn share_project(conn: &mut PgConnection, id: ProjectId) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT tailscale_only FROM projects WHERE id = $1 FOR SHARE",
        id as ProjectId,
    )
    .fetch_optional(conn)
    .await?
    .unwrap_or(false))
}

/// Whether a project is Tailscale only (no lock: an early answer).
pub async fn project_only<'e>(e: impl PgExecutor<'e>, id: ProjectId) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT tailscale_only FROM projects WHERE id = $1",
        id as ProjectId,
    )
    .fetch_optional(e)
    .await?
    .unwrap_or(false))
}

/// Locks a project's row to turn the switch: waits for every write that
/// holds [`share_project`], and later ones see the new value.
pub async fn lock_project(conn: &mut PgConnection, id: ProjectId) -> Result<Option<bool>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT tailscale_only FROM projects WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        id as ProjectId,
    )
    .fetch_optional(conn)
    .await?)
}

/// Turns the switch.
pub async fn set_project(conn: &mut PgConnection, id: ProjectId, on: bool) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE projects SET tailscale_only = $2, updated_at = now() WHERE id = $1",
        id as ProjectId,
        on,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// What could open a resource to the internet.
#[derive(Debug, Clone, PartialEq)]
pub struct Opening {
    /// Resource.
    pub resource_id: ResourceId,
    /// Its name.
    pub name: String,
    /// Its kind.
    pub kind: String,
    /// Its stored spec.
    pub spec: Value,
    /// The configuration of the release that may still run: until a stop of
    /// it succeeded or its containers were removed.
    pub running: Option<Value>,
    /// The configuration of a deployment in flight.
    pub inflight: Option<Value>,
    /// It should be stopped, whether or not it is yet.
    pub stopping: bool,
    /// Deleted, or its environment is (restorable until purged): only what
    /// still runs of it counts.
    pub deleted: bool,
    /// The server it is placed on.
    pub server: Option<String>,
    /// That server is not connected.
    pub offline: bool,
    /// Deleted, and why its last teardown failed.
    pub teardown_error: Option<String>,
    /// A public database.
    pub public_database: bool,
    /// Customer domains (Cloudflare for SaaS) are on, or were and a server
    /// may still answer them.
    pub customer_domains: bool,
    /// Its environment runs on a Kubernetes cluster.
    pub kubernetes: bool,
    /// How many domains it has.
    pub domains: i64,
}

/// The resources of a project with what could open them, the deleted ones
/// included. `environment` and `resource` narrow it to one, which counts as
/// not deleted (it is about to be restored).
pub async fn openings<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
    environment: Option<EnvironmentId>,
    resource: Option<ResourceId>,
) -> Result<Vec<Opening>, DbError> {
    Ok(sqlx::query_as!(
        Opening,
        r#"SELECT r.id AS "resource_id: ResourceId", r.name, r.kind, r.spec,
                  -- Stopped once a stop after its last start succeeded, or its
                  -- containers were removed after it (deleted, moved).
                  CASE WHEN NOT EXISTS (SELECT 1 FROM deployments s
                                        WHERE s.resource_id = r.id AND s.trigger = 'stop'
                                          AND s.state = 'succeeded' AND s.number > l.number)
                        AND (r.torn_down_at IS NULL OR r.torn_down_at < l.ended)
                        -- Nothing removes them from a server Kubeify gave up.
                        AND NOT ((r.deleted_at IS NOT NULL OR en.deleted_at IS NOT NULL)
                                 AND COALESCE(rs.removed_at IS NOT NULL OR rs.gone, FALSE))
                       THEN d.config END AS "running?",
                  f.config AS "inflight?",
                  (r.desired_state = 'stopped') AS "stopping!",
                  ((r.deleted_at IS NOT NULL AND $3::uuid IS NULL)
                   OR (en.deleted_at IS NOT NULL AND $2::uuid IS NULL AND $3::uuid IS NULL))
                      AS "deleted!",
                  rs.name AS "server?",
                  COALESCE(rs.status <> 'online', FALSE) AS "offline!",
                  -- Its last teardown ended without removing them.
                  CASE WHEN r.deleted_at IS NOT NULL OR en.deleted_at IS NOT NULL THEN (
                      SELECT CASE WHEN j.state IN ('failed', 'cancelled')
                                  THEN COALESCE(j.last_error, '') END
                      FROM jobs j
                      WHERE j.kind IN ('resource.teardown', 'k8s.teardown')
                        AND j.payload ->> 'resource_id' = r.id::text
                      ORDER BY j.created_at DESC LIMIT 1) END AS "teardown_error?",
                  COALESCE((SELECT s.public FROM database_settings s
                            WHERE s.resource_id = r.id), FALSE) AS "public_database!",
                  (EXISTS (SELECT 1 FROM customer_domain_settings c WHERE c.resource_id = r.id)
                   OR EXISTS (SELECT 1 FROM custom_hostnames h
                              JOIN server_routing sr ON h.hostname = ANY(sr.public_names)
                              JOIN servers sv ON sv.id = sr.server_id AND sv.removed_at IS NULL
                                              AND NOT sv.gone
                              WHERE h.resource_id = r.id)) AS "customer_domains!",
                  (en.cluster_id IS NOT NULL) AS "kubernetes!",
                  (SELECT count(*) FROM domains m WHERE m.resource_id = r.id) AS "domains!"
           FROM resources r
           JOIN environments en ON en.id = r.environment_id
           LEFT JOIN servers rs ON rs.id = r.server_id
           LEFT JOIN deployments d ON d.id = r.current_deployment_id
           LEFT JOIN LATERAL (
               SELECT x.number, COALESCE(x.finished_at, x.created_at) AS ended
               FROM deployments x
               WHERE x.resource_id = r.id AND x.state = 'succeeded' AND x.trigger <> 'stop'
                 AND x.config -> 'build_only' IS DISTINCT FROM 'true'::jsonb
               ORDER BY x.number DESC LIMIT 1
           ) l ON TRUE
           LEFT JOIN LATERAL (
               SELECT x.config FROM deployments x
               WHERE x.resource_id = r.id
                 AND x.state IN ('queued', 'building', 'pushing', 'deploying')
                 AND x.trigger <> 'stop'
                 AND x.config -> 'build_only' IS DISTINCT FROM 'true'::jsonb
               ORDER BY x.number DESC LIMIT 1
           ) f ON TRUE
           WHERE r.project_id = $1
             AND ($2::uuid IS NULL OR r.environment_id = $2)
             AND ($3::uuid IS NULL OR r.id = $3)
           ORDER BY en.created_at, r.name, r.id"#,
        project as ProjectId,
        environment.map(|e| e.as_uuid()),
        resource.map(|r| r.as_uuid()),
    )
    .fetch_all(e)
    .await?)
}

/// Names a project shares with other projects (the same host name, another
/// path): `(host name, whether the other row is Tailscale only)`.
pub async fn shared_names<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
) -> Result<Vec<(String, bool)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT DISTINCT o.hostname, (o.access <> 'public' OR p.tailscale_only) AS "tailscale!"
           FROM domains d
           JOIN domains o ON o.hostname = d.hostname AND o.project_id <> d.project_id
           JOIN projects p ON p.id = o.project_id
           WHERE d.project_id = $1 ORDER BY o.hostname"#,
        project as ProjectId,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.hostname, r.tailscale))
    .collect())
}

/// The host names of a project's domains, with their stored access.
pub async fn project_names<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
) -> Result<Vec<(String, String)>, DbError> {
    Ok(sqlx::query!(
        "SELECT DISTINCT hostname, access FROM domains WHERE project_id = $1 ORDER BY hostname",
        project as ProjectId,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.hostname, r.access))
    .collect())
}

/// Sets the stored access of every row of a host name but `except`.
/// Returns the changed rows' resources.
pub async fn set_access_of_name(
    conn: &mut PgConnection,
    hostname: &str,
    except: Uuid,
    access: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE domains SET access = $3, updated_at = now()
           WHERE hostname = $1 AND id <> $2 AND access <> $3"#,
        hostname,
        except,
        access,
    )
    .execute(conn)
    .await?;
    Ok(())
}
