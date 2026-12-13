//! Dedication of servers and clusters to one org (instance ceiling for the
//! host-escape rules) and what changing it must check: who else uses the
//! physical hosts, which workloads of the dedicated org run there, and
//! whether host-level access was ever possible (`host_access_*`).

use kubeify_core::cluster::ClusterId;
use kubeify_core::{OrgId, ServerId};
use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;

use crate::DbError;

/// When host-level access was first possible on a target, and for which
/// org (`None`: never, or acknowledged since).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostAccess {
    /// The org whose workloads could use it.
    pub org_id: Option<OrgId>,
    /// Since.
    pub at: OffsetDateTime,
}

/// A workload of an org on a target, as deployed or being deployed: its
/// slug, saved spec and the configuration of the release that runs (or
/// is being rolled out).
#[derive(Debug, Clone, PartialEq)]
pub struct Workload {
    /// Resource slug.
    pub slug: String,
    /// Saved spec.
    pub spec: Value,
    /// Release configuration (`config` of the deployment), when there is
    /// one.
    pub config: Option<Value>,
}

/// Records that `org`'s workloads may use host-level access on `server`
/// (it is dedicated to that org). False when the server is not (or no
/// longer) dedicated to `org`.
pub async fn note_server_host_access<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    org: OrgId,
) -> Result<bool, DbError> {
    let r = sqlx::query_scalar!(
        r#"UPDATE servers SET host_access_org_id = $2,
               host_access_at = CASE WHEN host_access_org_id = $2 AND host_access_at IS NOT NULL
                                     THEN host_access_at ELSE now() END
           WHERE id = $1 AND dedicated_org_id = $2
           RETURNING id AS "id: ServerId""#,
        server as ServerId,
        org.as_uuid(),
    )
    .fetch_optional(e)
    .await?;
    Ok(r.is_some())
}

/// [`note_server_host_access`] for a cluster (and its node servers: the
/// pods run on those hosts).
pub async fn note_cluster_host_access<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    org: OrgId,
) -> Result<bool, DbError> {
    let r = sqlx::query_scalar!(
        r#"WITH c AS (
               UPDATE clusters SET host_access_org_id = $2,
                   host_access_at = CASE WHEN host_access_org_id = $2 AND host_access_at IS NOT NULL
                                         THEN host_access_at ELSE now() END
               WHERE id = $1 AND dedicated_org_id = $2
               RETURNING id),
           s AS (
               UPDATE servers SET host_access_org_id = $2,
                   host_access_at = CASE WHEN host_access_org_id = $2 AND host_access_at IS NOT NULL
                                         THEN host_access_at ELSE now() END
               WHERE id IN (SELECT n.server_id FROM cluster_nodes n JOIN c ON c.id = n.cluster_id
                            WHERE n.state <> 'removed')
               RETURNING id)
           SELECT id AS "id!: ClusterId" FROM c"#,
        cluster as ClusterId,
        org.as_uuid(),
    )
    .fetch_optional(e)
    .await?;
    Ok(r.is_some())
}

/// Whether `org` is already recorded as having host access on `server`
/// (a cheap read before [`note_server_host_access`]).
pub async fn server_host_access<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<HostAccess>, DbError> {
    let r = sqlx::query!(
        r#"SELECT host_access_org_id AS "org: OrgId", host_access_at FROM servers WHERE id = $1"#,
        server as ServerId,
    )
    .fetch_optional(e)
    .await?;
    Ok(r.and_then(|r| r.host_access_at.map(|at| HostAccess { org_id: r.org, at })))
}

/// [`server_host_access`] for a cluster.
pub async fn cluster_host_access<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Option<HostAccess>, DbError> {
    let r = sqlx::query!(
        r#"SELECT host_access_org_id AS "org: OrgId", host_access_at FROM clusters WHERE id = $1"#,
        cluster as ClusterId,
    )
    .fetch_optional(e)
    .await?;
    Ok(r.and_then(|r| r.host_access_at.map(|at| HostAccess { org_id: r.org, at })))
}

/// Copies a cluster's record of host access to one of its node servers
/// (the server leaves the cluster), unless the server's is older.
pub async fn inherit_cluster_host_access<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    server: ServerId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers s SET host_access_org_id = c.host_access_org_id,
                host_access_at = c.host_access_at
         FROM clusters c
         WHERE c.id = $1 AND s.id = $2 AND c.host_access_at IS NOT NULL
           AND (s.host_access_at IS NULL OR s.host_access_at > c.host_access_at)",
        cluster as ClusterId,
        server as ServerId,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets the host access of a server (an acknowledged change of its
/// dedication).
pub async fn clear_server_host_access<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET host_access_org_id = NULL, host_access_at = NULL WHERE id = $1",
        server as ServerId,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// [`clear_server_host_access`] for a cluster.
pub async fn clear_cluster_host_access<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET host_access_org_id = NULL, host_access_at = NULL WHERE id = $1",
        cluster as ClusterId,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Orgs whose builds or GitHub Actions workers run on `server` now.
/// Include workers that are draining after the server was disabled.
pub async fn orgs_building_on_server<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Vec<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT org_id AS "org_id!: OrgId" FROM deployments
           WHERE build_server_id = $1 AND state IN ('building', 'pushing')
           UNION SELECT org_id FROM github_runner_leases WHERE server_id = $1"#,
        server as ServerId,
    )
    .fetch_all(e)
    .await?)
}

/// The live servers that are nodes of a cluster.
pub async fn member_servers<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Vec<(ServerId, String, Option<OrgId>)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT s.id AS "id: ServerId", s.name, s.dedicated_org_id AS "org: OrgId"
           FROM cluster_nodes n JOIN servers s ON s.id = n.server_id
           WHERE n.cluster_id = $1 AND n.state <> 'removed' AND s.removed_at IS NULL
           ORDER BY s.name"#,
        cluster as ClusterId,
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.name, r.org)).collect())
}

/// The cluster a server is a live node of, with the cluster's dedication.
pub async fn cluster_of_server<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<(ClusterId, String, Option<OrgId>)>, DbError> {
    let r = sqlx::query!(
        r#"SELECT c.id AS "id: ClusterId", c.name, c.dedicated_org_id AS "org: OrgId"
           FROM cluster_nodes n JOIN clusters c ON c.id = n.cluster_id
           WHERE n.server_id = $1 AND n.state <> 'removed' AND c.deleted_at IS NULL"#,
        server as ServerId,
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| (r.id, r.name, r.org)))
}

/// Sets the dedication of every live server that is a node of a cluster.
pub async fn set_member_servers_dedication<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    org: Option<OrgId>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET dedicated_org_id = $2, updated_at = now()
         WHERE id IN (SELECT server_id FROM cluster_nodes
                      WHERE cluster_id = $1 AND state <> 'removed' AND server_id IS NOT NULL)
           AND removed_at IS NULL",
        cluster as ClusterId,
        org.map(|o| o.as_uuid()),
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Workloads of `org` placed on `server` (Docker mode): live resources
/// that are not stopped, with their current release, and deployments
/// still in flight there.
pub async fn workloads_on_server<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    org: OrgId,
) -> Result<Vec<Workload>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT r.slug AS "slug!", r.spec AS "spec!", d.config AS "config?"
           FROM resources r LEFT JOIN deployments d ON d.id = r.current_deployment_id
           WHERE r.server_id = $1 AND r.org_id = $2 AND r.deleted_at IS NULL
             AND r.desired_state <> 'stopped'
           UNION ALL
           SELECT r.slug, r.spec, d.config
           FROM deployments d JOIN resources r ON r.id = d.resource_id
           WHERE d.server_id = $1 AND d.org_id = $2
             AND d.state IN ('queued', 'building', 'pushing', 'deploying')"#,
        server as ServerId,
        org.as_uuid(),
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Workload {
            slug: r.slug,
            spec: r.spec,
            config: r.config,
        })
        .collect())
}

/// Workloads of `org` in environments bound to `cluster`: live resources
/// that are not stopped, with their current release, and deployments
/// still in flight there.
pub async fn workloads_on_cluster<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    org: OrgId,
) -> Result<Vec<Workload>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT r.slug AS "slug!", r.spec AS "spec!", d.config AS "config?"
           FROM resources r
           JOIN environments e ON e.id = r.environment_id
           LEFT JOIN deployments d ON d.id = r.current_deployment_id
           WHERE e.cluster_id = $1 AND e.deleted_at IS NULL AND r.org_id = $2
             AND r.deleted_at IS NULL AND r.desired_state <> 'stopped'
           UNION ALL
           SELECT r.slug, r.spec, d.config
           FROM deployments d
           JOIN resources r ON r.id = d.resource_id
           JOIN environments e ON e.id = d.environment_id
           WHERE e.cluster_id = $1 AND d.org_id = $2
             AND d.state IN ('queued', 'building', 'pushing', 'deploying')"#,
        cluster as ClusterId,
        org.as_uuid(),
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Workload {
            slug: r.slug,
            spec: r.spec,
            config: r.config,
        })
        .collect())
}

/// A server or cluster dedicated to one org that other orgs' resources
/// (Docker mode) or environments (Kubernetes mode) still use, deleted but
/// restorable ones included: placements from before the dedication held
/// on the hosts (an upgrade stamped a cluster's dedication on its nodes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// The server or cluster.
    pub id: uuid::Uuid,
    /// Its name.
    pub name: String,
    /// The org it is dedicated to.
    pub dedicated_org_id: OrgId,
    /// Slugs of the other orgs' resources (servers) or environments
    /// (clusters).
    pub slugs: Vec<String>,
}

/// Servers dedicated to an org that hold resources of other orgs.
pub async fn server_conflicts<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Conflict>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT s.id, s.name, s.dedicated_org_id AS "org!: OrgId",
                  array_agg(DISTINCT r.slug ORDER BY r.slug) AS "slugs!"
           FROM servers s JOIN resources r ON r.server_id = s.id
           WHERE s.dedicated_org_id IS NOT NULL AND s.removed_at IS NULL
             AND r.org_id <> s.dedicated_org_id
           GROUP BY s.id, s.name, s.dedicated_org_id
           ORDER BY s.name"#,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Conflict {
            id: r.id,
            name: r.name,
            dedicated_org_id: r.org,
            slugs: r.slugs,
        })
        .collect())
}

/// Whether `server` is dedicated to an org but holds resources of other
/// orgs (deleted ones included, [`server_conflicts`]): it is shared until
/// they are gone (final council round 3, Sol #1).
pub async fn server_conflicted<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
             SELECT 1 FROM servers s JOIN resources r ON r.server_id = s.id
             WHERE s.id = $1 AND s.dedicated_org_id IS NOT NULL
               AND r.org_id <> s.dedicated_org_id
           ) AS "conflicted!""#,
        server as ServerId,
    )
    .fetch_one(e)
    .await?)
}

/// Whether `cluster` is dedicated to an org but other orgs' environments
/// are bound to it ([`cluster_conflicts`]) or other orgs' resources are
/// placed on one of its live nodes ([`server_conflicts`]): it is shared
/// until they are gone (final council round 3, Sol #1).
pub async fn cluster_conflicted<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
             SELECT 1 FROM clusters c JOIN environments en ON en.cluster_id = c.id
             WHERE c.id = $1 AND c.dedicated_org_id IS NOT NULL
               AND en.org_id <> c.dedicated_org_id
           ) OR EXISTS (
             SELECT 1 FROM clusters c
             JOIN cluster_nodes n ON n.cluster_id = c.id AND n.state <> 'removed'
             JOIN resources r ON r.server_id = n.server_id
             WHERE c.id = $1 AND c.dedicated_org_id IS NOT NULL
               AND r.org_id <> c.dedicated_org_id
           ) AS "conflicted!""#,
        cluster as ClusterId,
    )
    .fetch_one(e)
    .await?)
}

/// Clusters dedicated to an org that other orgs' environments are bound
/// to.
pub async fn cluster_conflicts<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Conflict>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT c.id, c.name, c.dedicated_org_id AS "org!: OrgId",
                  array_agg(DISTINCT en.slug ORDER BY en.slug) AS "slugs!"
           FROM clusters c JOIN environments en ON en.cluster_id = c.id
           WHERE c.dedicated_org_id IS NOT NULL AND c.deleted_at IS NULL
             AND en.org_id <> c.dedicated_org_id
           GROUP BY c.id, c.name, c.dedicated_org_id
           ORDER BY c.name"#,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Conflict {
            id: r.id,
            name: r.name,
            dedicated_org_id: r.org,
            slugs: r.slugs,
        })
        .collect())
}

/// Names of the live servers and clusters dedicated to `org` (an org is
/// not deleted while it has any: final council round 2, Sol #2).
pub async fn dedicated_targets<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT name AS "name!" FROM (
               SELECT 'server ' || name AS name FROM servers
               WHERE dedicated_org_id = $1 AND removed_at IS NULL
               UNION ALL
               SELECT 'cluster ' || name FROM clusters
               WHERE dedicated_org_id = $1 AND deleted_at IS NULL) t
           ORDER BY name"#,
        org.as_uuid(),
    )
    .fetch_all(e)
    .await?)
}

/// Every live server that is a live node of a cluster, with the cluster
/// (its dedication is the cluster's).
pub async fn node_clusters<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<(ServerId, ClusterId, String)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT n.server_id AS "server!: ServerId", c.id AS "id: ClusterId", c.name
           FROM cluster_nodes n JOIN clusters c ON c.id = n.cluster_id
           WHERE n.state <> 'removed' AND n.server_id IS NOT NULL AND c.deleted_at IS NULL"#,
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.server, r.id, r.name)).collect())
}
