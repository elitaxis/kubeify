//! Named routing middlewares of an org and their attachment to domains
//! (decision n61; `20280111120000_route_from_any_server_and_middlewares.sql`).

use kubeify_core::{OrgId, ResourceId, ServerId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// A stored middleware.
#[derive(Debug, Clone, PartialEq)]
pub struct Middleware {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Name (unique in the org).
    pub name: String,
    /// Kind (`forward_auth`, …).
    pub kind: String,
    /// Typed configuration (JSON of `kubeify_core::routing::MiddlewareConfig`;
    /// basic auth: user names only).
    pub config: Value,
    /// Basic auth: sealed `user:hash` lines.
    pub secret_sealed: Option<Vec<u8>>,
    /// Free text.
    pub description: String,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// What a create or update writes.
#[derive(Debug, Clone)]
pub struct MiddlewareWrite {
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: String,
    /// Configuration.
    pub config: Value,
    /// Basic auth: sealed lines.
    pub secret_sealed: Option<Vec<u8>>,
    /// Description.
    pub description: String,
}

/// The middlewares of an org, by name.
pub async fn list<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<Vec<Middleware>, DbError> {
    Ok(sqlx::query_as!(
        Middleware,
        r#"SELECT id, org_id AS "org_id: OrgId", name, kind, config, secret_sealed, description,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM routing_middlewares WHERE org_id = $1 ORDER BY name"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?)
}

/// One middleware.
pub async fn get<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<Middleware>, DbError> {
    Ok(sqlx::query_as!(
        Middleware,
        r#"SELECT id, org_id AS "org_id: OrgId", name, kind, config, secret_sealed, description,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM routing_middlewares WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Locks one middleware row (`FOR UPDATE`) for an update or delete.
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<Middleware>, DbError> {
    Ok(sqlx::query_as!(
        Middleware,
        r#"SELECT id, org_id AS "org_id: OrgId", name, kind, config, secret_sealed, description,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM routing_middlewares WHERE id = $1 FOR UPDATE"#,
        id,
    )
    .fetch_optional(conn)
    .await?)
}

/// How many middlewares an org has.
pub async fn count<'e>(e: impl PgExecutor<'e>, org: OrgId) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM routing_middlewares WHERE org_id = $1"#,
        org as OrgId,
    )
    .fetch_one(e)
    .await?)
}

/// Creates a middleware.
pub async fn insert(
    conn: &mut PgConnection,
    id: Uuid,
    org: OrgId,
    w: &MiddlewareWrite,
    by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO routing_middlewares
               (id, org_id, name, kind, config, secret_sealed, description, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
        id,
        org as OrgId,
        w.name,
        w.kind,
        w.config,
        w.secret_sealed,
        w.description,
        by as Option<UserId>,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Replaces a middleware's name, configuration and description (its kind
/// never changes).
pub async fn update(conn: &mut PgConnection, id: Uuid, w: &MiddlewareWrite) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE routing_middlewares
           SET name = $2, config = $3, secret_sealed = $4, description = $5, updated_at = now()
           WHERE id = $1"#,
        id,
        w.name,
        w.config,
        w.secret_sealed,
        w.description,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Deletes a middleware (fails with a foreign-key violation while it is
/// attached to a domain).
pub async fn delete(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    Ok(
        sqlx::query!("DELETE FROM routing_middlewares WHERE id = $1", id)
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// A domain using a middleware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    /// Domain.
    pub domain_id: Uuid,
    /// Its host name.
    pub hostname: String,
    /// Its path prefix.
    pub path_prefix: String,
    /// Its resource.
    pub resource_id: ResourceId,
    /// The server its resource is placed on.
    pub server_id: Option<ServerId>,
}

/// The domains using middleware `id`, outside the trash (their resource,
/// environment and project not deleted).
pub async fn usage<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Vec<Usage>, DbError> {
    Ok(sqlx::query_as!(
        Usage,
        r#"SELECT d.id AS domain_id, d.hostname, d.path_prefix,
                  d.resource_id AS "resource_id: ResourceId",
                  r.server_id AS "server_id: ServerId"
           FROM domain_middlewares dm
           JOIN domains d ON d.id = dm.domain_id
           JOIN resources r ON r.id = d.resource_id
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           WHERE dm.middleware_id = $1 AND r.deleted_at IS NULL
             AND en.deleted_at IS NULL AND p.deleted_at IS NULL
           ORDER BY d.hostname, d.path_prefix"#,
        id,
    )
    .fetch_all(e)
    .await?)
}

/// Detaches middleware `id` from the domains in the trash (resource,
/// environment or project deleted) and returns their host names. Deleting
/// a middleware does this: such a domain comes back from the trash without
/// it.
pub async fn detach_trashed(conn: &mut PgConnection, id: Uuid) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"DELETE FROM domain_middlewares dm
           USING domains d, resources r, environments en, projects p
           WHERE dm.middleware_id = $1 AND d.id = dm.domain_id AND r.id = d.resource_id
             AND en.id = r.environment_id AND p.id = r.project_id
             AND (r.deleted_at IS NOT NULL OR en.deleted_at IS NOT NULL
                  OR p.deleted_at IS NOT NULL)
           RETURNING d.hostname"#,
        id,
    )
    .fetch_all(conn)
    .await?)
}

/// How many domains outside the trash use each of the org's middlewares.
pub async fn usage_counts<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<(Uuid, i64)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT m.id, count(d.id) AS "n!"
           FROM routing_middlewares m
           LEFT JOIN domain_middlewares dm ON dm.middleware_id = m.id
           LEFT JOIN domains d ON d.id = dm.domain_id
               AND EXISTS (SELECT 1 FROM resources r
                           JOIN environments en ON en.id = r.environment_id
                           JOIN projects p ON p.id = r.project_id
                           WHERE r.id = d.resource_id AND r.deleted_at IS NULL
                             AND en.deleted_at IS NULL AND p.deleted_at IS NULL)
           WHERE m.org_id = $1 GROUP BY m.id"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.id, r.n))
    .collect())
}

/// A middleware attached to a domain.
#[derive(Debug, Clone, PartialEq)]
pub struct Attached {
    /// Domain.
    pub domain_id: Uuid,
    /// Position (0 first).
    pub position: i32,
    /// The middleware.
    pub middleware_id: Uuid,
    /// Its name.
    pub name: String,
    /// Its kind.
    pub kind: String,
}

/// The middlewares of the given domains, in order.
pub async fn attached<'e>(
    e: impl PgExecutor<'e>,
    domains: &[Uuid],
) -> Result<Vec<Attached>, DbError> {
    Ok(sqlx::query_as!(
        Attached,
        r#"SELECT dm.domain_id, dm.position, m.id AS middleware_id, m.name, m.kind
           FROM domain_middlewares dm JOIN routing_middlewares m ON m.id = dm.middleware_id
           WHERE dm.domain_id = ANY($1)
           ORDER BY dm.domain_id, dm.position"#,
        domains,
    )
    .fetch_all(e)
    .await?)
}

/// The full middlewares (configuration and sealed secrets) attached to
/// domains of live resources on `server` (`None`: on any server), with the
/// domain and position.
pub async fn for_server<'e>(
    e: impl PgExecutor<'e>,
    server: Option<ServerId>,
) -> Result<Vec<(Uuid, i32, Middleware)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT dm.domain_id, dm.position,
                  m.id, m.org_id AS "org_id: OrgId", m.name, m.kind, m.config, m.secret_sealed,
                  m.description, m.created_by AS "created_by: UserId", m.created_at, m.updated_at
           FROM domain_middlewares dm
           JOIN routing_middlewares m ON m.id = dm.middleware_id
           JOIN domains d ON d.id = dm.domain_id
           JOIN resources r ON r.id = d.resource_id
           WHERE r.server_id IS NOT NULL AND ($1::uuid IS NULL OR r.server_id = $1)
             AND r.deleted_at IS NULL
           ORDER BY dm.domain_id, dm.position"#,
        server as Option<ServerId>,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.domain_id,
                r.position,
                Middleware {
                    id: r.id,
                    org_id: r.org_id,
                    name: r.name,
                    kind: r.kind,
                    config: r.config,
                    secret_sealed: r.secret_sealed,
                    description: r.description,
                    created_by: r.created_by,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                },
            )
        })
        .collect())
}

/// Replaces the ordered middleware list of a domain.
pub async fn set_for_domain(
    conn: &mut PgConnection,
    domain: Uuid,
    middlewares: &[Uuid],
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM domain_middlewares WHERE domain_id = $1",
        domain
    )
    .execute(&mut *conn)
    .await?;
    for (i, m) in middlewares.iter().enumerate() {
        sqlx::query!(
            "INSERT INTO domain_middlewares (domain_id, middleware_id, position) VALUES ($1, $2, $3)",
            domain,
            m,
            i32::try_from(i).unwrap_or(i32::MAX),
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}
