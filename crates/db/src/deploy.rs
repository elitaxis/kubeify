//! Deployments data access: resources, file mounts, variables and shared
//! groups, deployments and their logs, host port allocations.
//!
//! Thin and typed, like the rest of this crate: validation, authorization,
//! encryption and auditing live in `kubeify-server`. Secret material only
//! ever arrives here already encrypted.

use kubeify_core::deploy::{DeploymentState, ResourceKind, Trigger};
use kubeify_core::{
    AgentCommandId, DeploymentId, EnvironmentId, JobId, OrgId, ProjectId, ResourceId, ServerId,
    UserId, VariableGroupId, VariableId,
};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// --------------------------------------------------------------- resources

/// A resource row.
#[derive(Debug, Clone, PartialEq)]
pub struct Resource {
    /// ID.
    pub id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Kind (`app`, ...).
    pub kind: String,
    /// Slug (unique among live resources of the environment).
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Server it is placed on.
    pub server_id: Option<ServerId>,
    /// Requested placement (JSON).
    pub placement: Value,
    /// The `ResourceSpec` (JSON).
    pub spec: Value,
    /// Encrypted registry credentials.
    pub registry_auth: Option<Vec<u8>>,
    /// Registry user name (not secret).
    pub registry_username: Option<String>,
    /// Registry host the credentials are for.
    pub registry_server: Option<String>,
    /// `running` or `stopped`.
    pub desired_state: String,
    /// Current release.
    pub current_deployment_id: Option<DeploymentId>,
    /// Last reported status (JSON).
    pub status: Option<Value>,
    /// When the status was reported.
    pub status_at: Option<OffsetDateTime>,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Soft-deleted at.
    pub deleted_at: Option<OffsetDateTime>,
    /// Purged after.
    pub purge_after: Option<OffsetDateTime>,
}

impl Resource {
    /// Typed kind.
    pub fn kind(&self) -> Result<ResourceKind, DbError> {
        ResourceKind::parse(&self.kind)
            .ok_or_else(|| DbError::Decode(format!("unknown resource kind '{}'", self.kind)))
    }
}

/// A resource to insert.
#[derive(Debug, Clone)]
pub struct NewResource<'a> {
    /// ID.
    pub id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Kind.
    pub kind: ResourceKind,
    /// Slug.
    pub slug: &'a str,
    /// Name.
    pub name: &'a str,
    /// Description.
    pub description: &'a str,
    /// Server.
    pub server_id: Option<ServerId>,
    /// Requested placement.
    pub placement: &'a Value,
    /// Spec.
    pub spec: &'a Value,
    /// Creator.
    pub created_by: Option<UserId>,
}

/// Inserts a resource (unique violation on `resources_slug_key` if the slug
/// is taken in the environment).
pub async fn insert_resource(
    conn: &mut PgConnection,
    r: &NewResource<'_>,
) -> Result<Resource, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name,
                                  description, server_id, placement, spec, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
           RETURNING id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after"#,
        r.id as ResourceId,
        r.org_id as OrgId,
        r.project_id as ProjectId,
        r.environment_id as EnvironmentId,
        r.kind.as_str(),
        r.slug,
        r.name,
        r.description,
        r.server_id as Option<ServerId>,
        r.placement,
        r.spec,
        r.created_by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

/// Resources by ID (deleted ones included; missing ones are left out).
pub async fn get_resources<'e>(
    e: impl PgExecutor<'e>,
    ids: &[ResourceId],
) -> Result<Vec<Resource>, DbError> {
    let ids: Vec<uuid::Uuid> = ids.iter().map(|i| i.as_uuid()).collect();
    Ok(sqlx::query_as!(
        Resource,
        r#"SELECT id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after
           FROM resources WHERE id = ANY($1)"#,
        &ids,
    )
    .fetch_all(e)
    .await?)
}

/// A resource by ID (deleted ones included).
pub async fn get_resource<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
) -> Result<Option<Resource>, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"SELECT id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after
           FROM resources WHERE id = $1"#,
        id as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// Locks a resource row for the rest of the transaction.
pub async fn lock_resource(
    conn: &mut PgConnection,
    id: ResourceId,
) -> Result<Option<Resource>, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"SELECT id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after
           FROM resources WHERE id = $1 FOR UPDATE"#,
        id as ResourceId,
    )
    .fetch_optional(conn)
    .await?)
}

/// Resources of an environment (live, or soft-deleted with `deleted`),
/// ordered by slug.
pub async fn list_resources<'e>(
    e: impl PgExecutor<'e>,
    environment: EnvironmentId,
    deleted: bool,
) -> Result<Vec<Resource>, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"SELECT id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after
           FROM resources WHERE environment_id = $1 AND (deleted_at IS NOT NULL) = $2
           ORDER BY slug, id"#,
        environment as EnvironmentId,
        deleted,
    )
    .fetch_all(e)
    .await?)
}

/// Live resources placed on a server.
pub async fn list_server_resources<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Vec<Resource>, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"SELECT id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after
           FROM resources WHERE server_id = $1 AND deleted_at IS NULL ORDER BY id"#,
        server as ServerId,
    )
    .fetch_all(e)
    .await?)
}

/// `(server, spec)` of every live resource with a server (placement
/// capacity).
pub async fn placed_specs<'e>(e: impl PgExecutor<'e>) -> Result<Vec<(ServerId, Value)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT server_id AS "server_id!: ServerId", spec FROM resources
           WHERE server_id IS NOT NULL AND deleted_at IS NULL"#
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| (r.server_id, r.spec)).collect())
}

/// Changeable fields of a resource.
#[derive(Debug, Clone)]
pub struct ResourceUpdate<'a> {
    /// Slug.
    pub slug: &'a str,
    /// Name.
    pub name: &'a str,
    /// Description.
    pub description: &'a str,
    /// Server.
    pub server_id: Option<ServerId>,
    /// Requested placement.
    pub placement: &'a Value,
    /// Spec.
    pub spec: &'a Value,
}

/// Updates a live resource.
pub async fn update_resource(
    conn: &mut PgConnection,
    id: ResourceId,
    u: &ResourceUpdate<'_>,
) -> Result<Option<Resource>, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"UPDATE resources SET slug = $2, name = $3, description = $4, server_id = $5,
                  placement = $6, spec = $7, updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after"#,
        id as ResourceId,
        u.slug,
        u.name,
        u.description,
        u.server_id as Option<ServerId>,
        u.placement,
        u.spec,
    )
    .fetch_optional(conn)
    .await?)
}

/// Sets (or clears, with `None`) the encrypted registry credentials.
pub async fn set_registry_auth(
    conn: &mut PgConnection,
    id: ResourceId,
    auth: Option<(&[u8], &str, &str)>,
) -> Result<bool, DbError> {
    let (ct, user, server) = match auth {
        Some((c, u, s)) => (Some(c), Some(u), Some(s)),
        None => (None, None, None),
    };
    Ok(sqlx::query!(
        r#"UPDATE resources SET registry_auth = $2, registry_username = $3, registry_server = $4,
                  updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL"#,
        id as ResourceId,
        ct,
        user,
        server,
    )
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Sets `running`/`stopped`.
pub async fn set_desired_state<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    state: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE resources SET desired_state = $2, updated_at = now() WHERE id = $1",
        id as ResourceId,
        state,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets the replica count inside the stored spec.
pub async fn set_spec<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    spec: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE resources SET spec = $2, updated_at = now() WHERE id = $1 AND deleted_at IS NULL",
        id as ResourceId,
        spec,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets a resource's Kubeify-chosen port (`ports: [{.., "defaulted":
/// true}]`, see `PortConfig::defaulted`) from `old` to `new` after a
/// build resolved its builder, and moves the domains on `old` with it.
/// One compare-and-set: it applies only while the stored spec still has
/// exactly that defaulted port (a port the user set wins) and the live
/// release neither used a defaulted port (once one served traffic on it,
/// the port is fixed) nor serves on `old` (a port the user had set, then
/// cleared: its domains still carry that release's traffic). Returns
/// whether it applied.
pub async fn reconcile_default_port(
    conn: &mut PgConnection,
    id: ResourceId,
    old: u16,
    new: u16,
) -> Result<bool, DbError> {
    let applied = sqlx::query!(
        r#"UPDATE resources r
           SET spec = jsonb_set(r.spec, '{ports,0,container_port}', to_jsonb($3::int)),
               updated_at = now()
           WHERE r.id = $1 AND r.deleted_at IS NULL
             AND jsonb_typeof(r.spec->'ports') = 'array'
             AND jsonb_array_length(r.spec->'ports') = 1
             AND r.spec->'ports'->0->'defaulted' = 'true'::jsonb
             AND (r.spec->'ports'->0->>'container_port')::int = $2
             AND NOT EXISTS (
                 SELECT 1 FROM deployments d
                 WHERE d.id = r.current_deployment_id
                   AND (d.config->'spec'->'ports'->0->'defaulted' = 'true'::jsonb
                        OR EXISTS (
                            SELECT 1
                            FROM jsonb_array_elements(
                                     CASE WHEN jsonb_typeof(d.config->'spec'->'ports') = 'array'
                                          THEN d.config->'spec'->'ports'
                                          ELSE '[]'::jsonb END) p
                            WHERE (p->>'container_port')::int = $2)))"#,
        id as ResourceId,
        i32::from(old),
        i32::from(new),
    )
    .execute(&mut *conn)
    .await?
    .rows_affected()
        == 1;
    if applied {
        sqlx::query!(
            "UPDATE domains SET target_port = $3, updated_at = now() WHERE resource_id = $1 AND target_port = $2",
            id as ResourceId,
            i32::from(old),
            i32::from(new),
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(applied)
}

/// Points the resource at its new current release.
pub async fn set_current_deployment<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    deployment: DeploymentId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE resources SET current_deployment_id = $2, updated_at = now() WHERE id = $1",
        id as ResourceId,
        deployment as DeploymentId,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Stores the last reported container status.
pub async fn set_status<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    status: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE resources SET status = $2, status_at = now() WHERE id = $1",
        id as ResourceId,
        status,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Deleted resources (or of a deleted environment or project) whose
/// containers were never recorded as removed since they last ran, whose
/// server is back (or which run in a cluster), and with no teardown under
/// way: it failed for good while the server was offline, or an earlier
/// release did it and recorded nothing.
pub async fn missing_teardowns<'e>(
    e: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<ResourceId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT r.id AS "id: ResourceId"
           FROM resources r
           JOIN environments en ON en.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           LEFT JOIN servers s ON s.id = r.server_id
           WHERE (r.deleted_at IS NOT NULL OR en.deleted_at IS NOT NULL OR p.deleted_at IS NOT NULL)
             AND (CASE WHEN r.server_id IS NULL THEN en.cluster_id IS NOT NULL
                       ELSE s.status = 'online' AND s.removed_at IS NULL END)
             AND EXISTS (SELECT 1 FROM deployments d
                         WHERE d.resource_id = r.id AND d.state = 'succeeded' AND d.trigger <> 'stop'
                           AND (r.torn_down_at IS NULL
                                OR r.torn_down_at < COALESCE(d.finished_at, d.created_at)))
             AND NOT EXISTS (SELECT 1 FROM jobs j
                             WHERE j.kind IN ('resource.teardown', 'k8s.teardown')
                               AND j.payload ->> 'resource_id' = r.id::text
                               -- One that ended: again after an hour, or once
                               -- the server came back since.
                               AND (j.state IN ('queued', 'running')
                                    OR j.created_at > GREATEST(now() - interval '1 hour',
                                                               s.session_started_at)))
           ORDER BY r.updated_at, r.id LIMIT $1"#,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Records that a resource's containers are gone from `server` (`None`: a
/// cluster). Nothing when it is placed elsewhere by now: what runs there is
/// another matter.
pub async fn torn_down<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    server: Option<ServerId>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE resources SET torn_down_at = now()
           WHERE id = $1 AND server_id IS NOT DISTINCT FROM $2"#,
        id as ResourceId,
        server as Option<ServerId>,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Soft-deletes a live resource.
pub async fn soft_delete_resource(
    conn: &mut PgConnection,
    id: ResourceId,
    by: Option<UserId>,
    retention_days: i32,
) -> Result<Option<Resource>, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"UPDATE resources SET deleted_at = now(), deleted_by = $2,
                  purge_after = now() + make_interval(days => $3), updated_at = now()
           WHERE id = $1 AND deleted_at IS NULL
           RETURNING id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after"#,
        id as ResourceId,
        by as Option<UserId>,
        retention_days,
    )
    .fetch_optional(conn)
    .await?)
}

/// Restores a soft-deleted resource (stopped; unique violation if its slug
/// was reused meanwhile).
pub async fn restore_resource(
    conn: &mut PgConnection,
    id: ResourceId,
) -> Result<Option<Resource>, DbError> {
    Ok(sqlx::query_as!(
        Resource,
        r#"UPDATE resources SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL,
                  desired_state = 'stopped', updated_at = now()
           WHERE id = $1 AND deleted_at IS NOT NULL
           RETURNING id AS "id: ResourceId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
           environment_id AS "environment_id: EnvironmentId", kind, slug, name, description,
           server_id AS "server_id: ServerId", placement, spec, registry_auth, registry_username,
           registry_server, desired_state, current_deployment_id AS "current_deployment_id: DeploymentId",
           status, status_at, created_by AS "created_by: UserId", created_at, updated_at, deleted_at,
           purge_after"#,
        id as ResourceId,
    )
    .fetch_optional(conn)
    .await?)
}

/// A hard-deleted resource (its containers and volumes still need removing
/// from its server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgedResource {
    /// ID.
    pub id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// Server.
    pub server_id: Option<ServerId>,
    /// Kind.
    pub kind: String,
    /// Slug.
    pub slug: String,
}

/// Hard-deletes resources whose recovery window passed.
pub async fn purge_resources<'e>(
    e: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<PurgedResource>, DbError> {
    Ok(sqlx::query_as!(
        PurgedResource,
        r#"DELETE FROM resources WHERE id IN (
               SELECT id FROM resources WHERE deleted_at IS NOT NULL AND purge_after <= now()
               ORDER BY purge_after LIMIT $1)
           RETURNING id AS "id: ResourceId", org_id AS "org_id: OrgId",
                     server_id AS "server_id: ServerId", kind, slug"#,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Live resources of soft-deleted projects or environments (their
/// workloads should stop) and every resource of a project/environment that
/// is about to be purged.
pub async fn resources_in_deleted_scopes<'e>(
    e: impl PgExecutor<'e>,
) -> Result<Vec<PurgedResource>, DbError> {
    Ok(sqlx::query_as!(
        PurgedResource,
        r#"SELECT r.id AS "id: ResourceId", r.org_id AS "org_id: OrgId",
                  r.server_id AS "server_id: ServerId", r.kind, r.slug
           FROM resources r
           JOIN environments e ON e.id = r.environment_id
           JOIN projects p ON p.id = r.project_id
           WHERE (e.deleted_at IS NOT NULL OR p.deleted_at IS NOT NULL)
             AND r.server_id IS NOT NULL
             AND (r.desired_state = 'running'
                  OR e.purge_after <= now() + interval '1 minute'
                  OR p.purge_after <= now() + interval '1 minute')"#
    )
    .fetch_all(e)
    .await?)
}

// ------------------------------------------------------------------- files

/// A file mount's stored content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFile {
    /// Path in the container.
    pub path: String,
    /// Secret (content is ciphertext).
    pub secret: bool,
    /// Content (ciphertext when secret).
    pub content: Vec<u8>,
}

/// File contents of a resource, by path.
pub async fn list_files<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<StoredFile>, DbError> {
    Ok(sqlx::query_as!(
        StoredFile,
        "SELECT path, secret, content FROM resource_files WHERE resource_id = $1 ORDER BY path",
        resource as ResourceId,
    )
    .fetch_all(e)
    .await?)
}

/// File contents of several resources (resource, file), by path.
pub async fn list_files_of<'e>(
    e: impl PgExecutor<'e>,
    resources: &[ResourceId],
) -> Result<Vec<(ResourceId, StoredFile)>, DbError> {
    let ids: Vec<Uuid> = resources.iter().map(|r| r.as_uuid()).collect();
    let rows = sqlx::query!(
        r#"SELECT resource_id AS "resource_id: ResourceId", path, secret, content
           FROM resource_files WHERE resource_id = ANY($1) ORDER BY resource_id, path"#,
        &ids,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.resource_id,
                StoredFile {
                    path: r.path,
                    secret: r.secret,
                    content: r.content,
                },
            )
        })
        .collect())
}

/// Stores one file's content.
pub async fn put_file(
    conn: &mut PgConnection,
    resource: ResourceId,
    file: &StoredFile,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO resource_files (resource_id, path, secret, content) VALUES ($1, $2, $3, $4)
           ON CONFLICT (resource_id, path)
           DO UPDATE SET secret = EXCLUDED.secret, content = EXCLUDED.content, updated_at = now()"#,
        resource as ResourceId,
        file.path,
        file.secret,
        file.content,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Removes contents of paths no longer in the spec.
pub async fn retain_files(
    conn: &mut PgConnection,
    resource: ResourceId,
    keep: &[String],
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM resource_files WHERE resource_id = $1 AND NOT (path = ANY($2))",
        resource as ResourceId,
        keep,
    )
    .execute(conn)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ groups

/// A shared variable group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableGroup {
    /// ID.
    pub id: VariableGroupId,
    /// Org.
    pub org_id: OrgId,
    /// Project (None: org-level).
    pub project_id: Option<ProjectId>,
    /// Slug (unique per org/project level).
    pub slug: String,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Creates a group.
pub async fn insert_group(
    conn: &mut PgConnection,
    id: VariableGroupId,
    org: OrgId,
    project: Option<ProjectId>,
    slug: &str,
    name: &str,
    description: &str,
) -> Result<VariableGroup, DbError> {
    Ok(sqlx::query_as!(
        VariableGroup,
        r#"INSERT INTO variable_groups (id, org_id, project_id, slug, name, description)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id AS "id: VariableGroupId", org_id AS "org_id: OrgId",
                     project_id AS "project_id: ProjectId", slug, name, description, created_at,
                     updated_at"#,
        id as VariableGroupId,
        org as OrgId,
        project as Option<ProjectId>,
        slug,
        name,
        description,
    )
    .fetch_one(conn)
    .await?)
}

/// A group by ID.
pub async fn get_group<'e>(
    e: impl PgExecutor<'e>,
    id: VariableGroupId,
) -> Result<Option<VariableGroup>, DbError> {
    Ok(sqlx::query_as!(
        VariableGroup,
        r#"SELECT id AS "id: VariableGroupId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId", slug, name, description, created_at, updated_at
           FROM variable_groups WHERE id = $1"#,
        id as VariableGroupId,
    )
    .fetch_optional(e)
    .await?)
}

/// Groups of an org (org-level and every project's), by slug.
pub async fn list_groups<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Vec<VariableGroup>, DbError> {
    Ok(sqlx::query_as!(
        VariableGroup,
        r#"SELECT id AS "id: VariableGroupId", org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId", slug, name, description, created_at, updated_at
           FROM variable_groups WHERE org_id = $1 ORDER BY project_id NULLS FIRST, slug"#,
        org as OrgId,
    )
    .fetch_all(e)
    .await?)
}

/// Updates a group.
pub async fn update_group(
    conn: &mut PgConnection,
    id: VariableGroupId,
    slug: &str,
    name: &str,
    description: &str,
) -> Result<Option<VariableGroup>, DbError> {
    Ok(sqlx::query_as!(
        VariableGroup,
        r#"UPDATE variable_groups SET slug = $2, name = $3, description = $4, updated_at = now()
           WHERE id = $1
           RETURNING id AS "id: VariableGroupId", org_id AS "org_id: OrgId",
                     project_id AS "project_id: ProjectId", slug, name, description, created_at,
                     updated_at"#,
        id as VariableGroupId,
        slug,
        name,
        description,
    )
    .fetch_optional(conn)
    .await?)
}

/// Deletes a group (its variables and attachments go with it).
pub async fn delete_group(conn: &mut PgConnection, id: VariableGroupId) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM variable_groups WHERE id = $1",
        id as VariableGroupId
    )
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

/// Groups attached to a resource, in order.
pub async fn resource_groups<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<VariableGroup>, DbError> {
    Ok(sqlx::query_as!(
        VariableGroup,
        r#"SELECT g.id AS "id: VariableGroupId", g.org_id AS "org_id: OrgId",
                  g.project_id AS "project_id: ProjectId", g.slug, g.name, g.description,
                  g.created_at, g.updated_at
           FROM resource_variable_groups a JOIN variable_groups g ON g.id = a.group_id
           WHERE a.resource_id = $1 ORDER BY a.position"#,
        resource as ResourceId,
    )
    .fetch_all(e)
    .await?)
}

/// Replaces the groups attached to a resource.
pub async fn set_resource_groups(
    conn: &mut PgConnection,
    resource: ResourceId,
    groups: &[VariableGroupId],
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM resource_variable_groups WHERE resource_id = $1",
        resource as ResourceId
    )
    .execute(&mut *conn)
    .await?;
    for (i, g) in groups.iter().enumerate() {
        sqlx::query!(
            "INSERT INTO resource_variable_groups (resource_id, group_id, position) VALUES ($1, $2, $3)",
            resource as ResourceId,
            *g as VariableGroupId,
            i32::try_from(i).unwrap_or(i32::MAX),
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Every `(resource, group)` attachment in an environment, in order.
pub async fn environment_attachments<'e>(
    e: impl PgExecutor<'e>,
    environment: EnvironmentId,
) -> Result<Vec<(ResourceId, VariableGroupId)>, DbError> {
    let rows = sqlx::query!(
        r#"SELECT a.resource_id AS "resource_id: ResourceId", a.group_id AS "group_id: VariableGroupId"
           FROM resource_variable_groups a JOIN resources r ON r.id = a.resource_id
           WHERE r.environment_id = $1 AND r.deleted_at IS NULL
           ORDER BY a.resource_id, a.position"#,
        environment as EnvironmentId,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.resource_id, r.group_id))
        .collect())
}

/// Live resources a group is attached to.
pub async fn group_resources<'e>(
    e: impl PgExecutor<'e>,
    group: VariableGroupId,
) -> Result<Vec<ResourceId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT a.resource_id AS "id: ResourceId" FROM resource_variable_groups a
           JOIN resources r ON r.id = a.resource_id
           WHERE a.group_id = $1 AND r.deleted_at IS NULL"#,
        group as VariableGroupId,
    )
    .fetch_all(e)
    .await?)
}

// --------------------------------------------------------------- variables

/// Who owns a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarOwner {
    /// An environment.
    Environment(EnvironmentId),
    /// A resource.
    Resource(ResourceId),
    /// A shared group.
    Group(VariableGroupId),
}

impl VarOwner {
    fn columns(self) -> (Option<Uuid>, Option<Uuid>, Option<Uuid>) {
        match self {
            Self::Environment(e) => (Some(e.as_uuid()), None, None),
            Self::Resource(r) => (None, Some(r.as_uuid()), None),
            Self::Group(g) => (None, None, Some(g.as_uuid())),
        }
    }
}

/// A stored variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    /// ID.
    pub id: VariableId,
    /// Org.
    pub org_id: OrgId,
    /// Owning environment.
    pub environment_id: Option<EnvironmentId>,
    /// Owning resource.
    pub resource_id: Option<ResourceId>,
    /// Owning group.
    pub group_id: Option<VariableGroupId>,
    /// Name.
    pub name: String,
    /// Plaintext value (non-secrets).
    pub value: Option<String>,
    /// Ciphertext (secrets).
    pub ciphertext: Option<Vec<u8>>,
    /// Secret.
    pub secret: bool,
    /// Available to builds.
    pub build: bool,
    /// Injected at runtime.
    pub runtime: bool,
    /// Revision (changes with every write).
    pub revision: Uuid,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Last writer.
    pub updated_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

impl Variable {
    /// The owner.
    pub fn owner(&self) -> Result<VarOwner, DbError> {
        match (self.environment_id, self.resource_id, self.group_id) {
            (Some(e), None, None) => Ok(VarOwner::Environment(e)),
            (None, Some(r), None) => Ok(VarOwner::Resource(r)),
            (None, None, Some(g)) => Ok(VarOwner::Group(g)),
            _ => Err(DbError::Decode("variable without exactly one owner".into())),
        }
    }
}

/// A variable value to store.
#[derive(Debug, Clone)]
pub enum StoredValue<'a> {
    /// Non-secret plaintext.
    Plain(&'a str),
    /// Secret ciphertext.
    Sealed(&'a [u8]),
}

/// Variables of an owner, by name.
pub async fn list_variables<'e>(
    e: impl PgExecutor<'e>,
    owner: VarOwner,
) -> Result<Vec<Variable>, DbError> {
    let (env, res, grp) = owner.columns();
    Ok(sqlx::query_as!(
        Variable,
        r#"SELECT id AS "id: VariableId", org_id AS "org_id: OrgId",
                  environment_id AS "environment_id: EnvironmentId",
                  resource_id AS "resource_id: ResourceId", group_id AS "group_id: VariableGroupId",
                  name, value, ciphertext, secret, build, runtime, revision,
                  created_by AS "created_by: UserId", updated_by AS "updated_by: UserId",
                  created_at, updated_at
           FROM variables
           WHERE environment_id IS NOT DISTINCT FROM $1 AND resource_id IS NOT DISTINCT FROM $2
             AND group_id IS NOT DISTINCT FROM $3
           ORDER BY name"#,
        env,
        res,
        grp,
    )
    .fetch_all(e)
    .await?)
}

/// Every variable resolution in an environment can see: the
/// environment's, its live resources', and the org's groups'.
pub async fn scope_variables<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    environment: EnvironmentId,
) -> Result<Vec<Variable>, DbError> {
    Ok(sqlx::query_as!(
        Variable,
        r#"SELECT v.id AS "id: VariableId", v.org_id AS "org_id: OrgId",
                  v.environment_id AS "environment_id: EnvironmentId",
                  v.resource_id AS "resource_id: ResourceId", v.group_id AS "group_id: VariableGroupId",
                  v.name, v.value, v.ciphertext, v.secret, v.build, v.runtime, v.revision,
                  v.created_by AS "created_by: UserId", v.updated_by AS "updated_by: UserId",
                  v.created_at, v.updated_at
           FROM variables v
           LEFT JOIN resources r ON r.id = v.resource_id
           WHERE v.org_id = $1
             AND (v.environment_id = $2
                  OR (r.environment_id = $2 AND r.deleted_at IS NULL)
                  OR v.group_id IS NOT NULL)
           ORDER BY v.name, v.id"#,
        org as OrgId,
        environment as EnvironmentId,
    )
    .fetch_all(e)
    .await?)
}

/// A variable by ID.
pub async fn get_variable<'e>(
    e: impl PgExecutor<'e>,
    id: VariableId,
) -> Result<Option<Variable>, DbError> {
    Ok(sqlx::query_as!(
        Variable,
        r#"SELECT id AS "id: VariableId", org_id AS "org_id: OrgId",
                  environment_id AS "environment_id: EnvironmentId",
                  resource_id AS "resource_id: ResourceId", group_id AS "group_id: VariableGroupId",
                  name, value, ciphertext, secret, build, runtime, revision,
                  created_by AS "created_by: UserId", updated_by AS "updated_by: UserId",
                  created_at, updated_at
           FROM variables WHERE id = $1"#,
        id as VariableId,
    )
    .fetch_optional(e)
    .await?)
}

/// A variable to write.
#[derive(Debug, Clone)]
pub struct VariableWrite<'a> {
    /// Name.
    pub name: &'a str,
    /// Value.
    pub value: StoredValue<'a>,
    /// Build-time.
    pub build: bool,
    /// Runtime.
    pub runtime: bool,
    /// Writer.
    pub by: Option<UserId>,
}

impl VariableWrite<'_> {
    fn split(&self) -> (Option<&str>, Option<&[u8]>, bool) {
        match self.value {
            StoredValue::Plain(v) => (Some(v), None, false),
            StoredValue::Sealed(c) => (None, Some(c), true),
        }
    }
}

/// Inserts a variable (unique violation on `variables_name_key` if the
/// owner already has the name).
pub async fn insert_variable(
    conn: &mut PgConnection,
    id: VariableId,
    org: OrgId,
    owner: VarOwner,
    w: &VariableWrite<'_>,
) -> Result<Variable, DbError> {
    let (env, res, grp) = owner.columns();
    let (value, ct, secret) = w.split();
    Ok(sqlx::query_as!(
        Variable,
        r#"INSERT INTO variables (id, org_id, environment_id, resource_id, group_id, name, value,
                                  ciphertext, secret, build, runtime, revision, created_by, updated_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
           RETURNING id AS "id: VariableId", org_id AS "org_id: OrgId",
                  environment_id AS "environment_id: EnvironmentId",
                  resource_id AS "resource_id: ResourceId", group_id AS "group_id: VariableGroupId",
                  name, value, ciphertext, secret, build, runtime, revision,
                  created_by AS "created_by: UserId", updated_by AS "updated_by: UserId",
                  created_at, updated_at"#,
        id as VariableId,
        org as OrgId,
        env,
        res,
        grp,
        w.name,
        value,
        ct,
        secret,
        w.build,
        w.runtime,
        Uuid::now_v7(),
        w.by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

/// Rewrites a variable (new revision).
pub async fn update_variable(
    conn: &mut PgConnection,
    id: VariableId,
    w: &VariableWrite<'_>,
) -> Result<Option<Variable>, DbError> {
    let (value, ct, secret) = w.split();
    Ok(sqlx::query_as!(
        Variable,
        r#"UPDATE variables SET name = $2, value = $3, ciphertext = $4, secret = $5, build = $6,
                  runtime = $7, revision = $8, updated_by = $9, updated_at = now()
           WHERE id = $1
           RETURNING id AS "id: VariableId", org_id AS "org_id: OrgId",
                  environment_id AS "environment_id: EnvironmentId",
                  resource_id AS "resource_id: ResourceId", group_id AS "group_id: VariableGroupId",
                  name, value, ciphertext, secret, build, runtime, revision,
                  created_by AS "created_by: UserId", updated_by AS "updated_by: UserId",
                  created_at, updated_at"#,
        id as VariableId,
        w.name,
        value,
        ct,
        secret,
        w.build,
        w.runtime,
        Uuid::now_v7(),
        w.by as Option<UserId>,
    )
    .fetch_optional(conn)
    .await?)
}

/// Deletes a variable.
pub async fn delete_variable(conn: &mut PgConnection, id: VariableId) -> Result<bool, DbError> {
    Ok(
        sqlx::query!("DELETE FROM variables WHERE id = $1", id as VariableId)
            .execute(conn)
            .await?
            .rows_affected()
            == 1,
    )
}

/// One history entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableChange {
    /// Sequence.
    pub id: i64,
    /// Name.
    pub name: String,
    /// `create`, `update`, `delete`.
    pub action: String,
    /// Secret at the time (values then absent).
    pub secret: bool,
    /// Previous value (non-secrets).
    pub old_value: Option<String>,
    /// New value (non-secrets).
    pub new_value: Option<String>,
    /// Flag changes.
    pub changes: Value,
    /// Who.
    pub actor_user_id: Option<UserId>,
    /// Who (label).
    pub actor_label: String,
    /// When.
    pub at: OffsetDateTime,
}

/// A change to record.
#[derive(Debug, Clone)]
pub struct NewVariableChange<'a> {
    /// Org.
    pub org_id: OrgId,
    /// Owner.
    pub owner: VarOwner,
    /// Name.
    pub name: &'a str,
    /// Action.
    pub action: &'a str,
    /// Secret (before or after).
    pub secret: bool,
    /// Old value (never for secrets).
    pub old_value: Option<&'a str>,
    /// New value (never for secrets).
    pub new_value: Option<&'a str>,
    /// Flag changes.
    pub changes: &'a Value,
    /// Who.
    pub actor_user_id: Option<UserId>,
    /// Who (label).
    pub actor_label: &'a str,
}

/// Records a change.
pub async fn insert_variable_change(
    conn: &mut PgConnection,
    c: &NewVariableChange<'_>,
) -> Result<(), DbError> {
    let (env, res, grp) = c.owner.columns();
    let (old, new) = if c.secret {
        (None, None)
    } else {
        (c.old_value, c.new_value)
    };
    sqlx::query!(
        r#"INSERT INTO variable_history (org_id, environment_id, resource_id, group_id, name, action,
                                         secret, old_value, new_value, changes, actor_user_id, actor_label)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"#,
        c.org_id as OrgId,
        env,
        res,
        grp,
        c.name,
        c.action,
        c.secret,
        old,
        new,
        c.changes,
        c.actor_user_id as Option<UserId>,
        c.actor_label,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Scrubs recorded values of a variable that became secret (its earlier,
/// non-secret values are no longer shown).
pub async fn redact_variable_history(
    conn: &mut PgConnection,
    owner: VarOwner,
    name: &str,
) -> Result<(), DbError> {
    let (env, res, grp) = owner.columns();
    sqlx::query!(
        r#"UPDATE variable_history SET old_value = NULL, new_value = NULL, secret = TRUE
           WHERE environment_id IS NOT DISTINCT FROM $1 AND resource_id IS NOT DISTINCT FROM $2
             AND group_id IS NOT DISTINCT FROM $3 AND name = $4"#,
        env,
        res,
        grp,
        name,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A variable became secret: its old plaintext value leaves the stored
/// deployment snapshots too (`deployments.config`, and a deploy request's
/// `config` and `diff`), which `GET /deployments/{id}` and deploy previews
/// show to anyone with `env:read`. Applies to every resource of
/// `environments` (where the variable resolves). A snapshot entry is
/// blanked when it is one of `names`, or when its value contains
/// `old_value` (a variable that referenced it: `${{ X }}`); `old_value` is
/// only matched when it has at least 4 characters. Returns how many
/// snapshots changed.
pub async fn redact_snapshot_values(
    conn: &mut PgConnection,
    environments: &[Uuid],
    names: &[String],
    old_value: Option<&str>,
) -> Result<u64, DbError> {
    let needle = old_value.filter(|v| v.chars().count() >= 4);
    let deployments = sqlx::query!(
        r#"WITH hit AS (
               SELECT d.id,
                      jsonb_agg(CASE WHEN v->>'value' IS NOT NULL
                                      AND (v->>'name' = ANY($2)
                                           OR ($3::text IS NOT NULL AND strpos(v->>'value', $3) > 0))
                                     THEN jsonb_set(v, '{value}', 'null'::jsonb) ELSE v END
                                ORDER BY ord) AS vars
               FROM deployments d,
                    jsonb_array_elements(CASE WHEN jsonb_typeof(d.config->'variables') = 'array'
                                              THEN d.config->'variables' ELSE '[]'::jsonb END)
                        WITH ORDINALITY AS e(v, ord)
               WHERE d.environment_id = ANY($1)
               GROUP BY d.id
           )
           UPDATE deployments d SET config = jsonb_set(d.config, '{variables}', hit.vars)
           FROM hit
           WHERE d.id = hit.id AND d.config->'variables' IS DISTINCT FROM hit.vars"#,
        environments,
        names,
        needle,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let requests = sqlx::query!(
        r#"WITH hit AS (
               SELECT r.id,
                      (SELECT jsonb_agg(CASE WHEN v->>'value' IS NOT NULL
                                              AND (v->>'name' = ANY($2)
                                                   OR ($3::text IS NOT NULL AND strpos(v->>'value', $3) > 0))
                                             THEN jsonb_set(v, '{value}', 'null'::jsonb) ELSE v END
                                        ORDER BY ord)
                       FROM jsonb_array_elements(CASE WHEN jsonb_typeof(r.config->'variables') = 'array'
                                                      THEN r.config->'variables' ELSE '[]'::jsonb END)
                            WITH ORDINALITY AS e(v, ord)) AS vars,
                      (SELECT jsonb_agg(CASE WHEN (jsonb_exists(v, 'before') OR jsonb_exists(v, 'after'))
                                              AND (v->>'name' = ANY($2)
                                                   OR ($3::text IS NOT NULL
                                                       AND (strpos(COALESCE(v->>'before', ''), $3) > 0
                                                            OR strpos(COALESCE(v->>'after', ''), $3) > 0)))
                                             THEN v || '{"before": null, "after": null, "secret": true}'::jsonb
                                             ELSE v END
                                        ORDER BY ord)
                       FROM jsonb_array_elements(CASE WHEN jsonb_typeof(r.diff->'variables') = 'array'
                                                      THEN r.diff->'variables' ELSE '[]'::jsonb END)
                            WITH ORDINALITY AS e(v, ord)) AS diff_vars
               FROM deployment_requests r
               WHERE r.environment_id = ANY($1)
           )
           UPDATE deployment_requests r
           SET config = CASE WHEN hit.vars IS NULL THEN r.config
                             ELSE jsonb_set(r.config, '{variables}', hit.vars) END,
               diff = CASE WHEN hit.diff_vars IS NULL THEN r.diff
                           ELSE jsonb_set(r.diff, '{variables}', hit.diff_vars) END
           FROM hit
           WHERE r.id = hit.id
             AND (r.config->'variables' IS DISTINCT FROM COALESCE(hit.vars, r.config->'variables')
                  OR r.diff->'variables' IS DISTINCT FROM COALESCE(hit.diff_vars, r.diff->'variables'))"#,
        environments,
        names,
        needle,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(deployments + requests)
}

/// History of an owner's variables, newest first (before `before` when
/// given).
pub async fn variable_history<'e>(
    e: impl PgExecutor<'e>,
    owner: VarOwner,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<VariableChange>, DbError> {
    let (env, res, grp) = owner.columns();
    Ok(sqlx::query_as!(
        VariableChange,
        r#"SELECT id, name, action, secret, old_value, new_value, changes,
                  actor_user_id AS "actor_user_id: UserId", actor_label, at
           FROM variable_history
           WHERE environment_id IS NOT DISTINCT FROM $1 AND resource_id IS NOT DISTINCT FROM $2
             AND group_id IS NOT DISTINCT FROM $3 AND ($4::BIGINT IS NULL OR id < $4)
           ORDER BY id DESC LIMIT $5"#,
        env,
        res,
        grp,
        before,
        limit,
    )
    .fetch_all(e)
    .await?)
}

// ------------------------------------------------------------- deployments

/// A deployment row.
#[derive(Debug, Clone, PartialEq)]
pub struct Deployment {
    /// ID.
    pub id: DeploymentId,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Resource.
    pub resource_id: ResourceId,
    /// Server.
    pub server_id: ServerId,
    /// Per-resource number.
    pub number: i32,
    /// Trigger.
    pub trigger: String,
    /// State.
    pub state: String,
    /// Stages (JSON).
    pub stages: Value,
    /// Release it runs.
    pub release_id: Option<DeploymentId>,
    /// Snapshot reused from.
    pub source_deployment_id: Option<DeploymentId>,
    /// Configured image.
    pub image: Option<String>,
    /// Pinned image.
    pub image_digest: Option<String>,
    /// Non-secret snapshot.
    pub config: Value,
    /// Its hash.
    pub config_hash: String,
    /// Encrypted runtime environment and file contents.
    pub secrets_ciphertext: Option<Vec<u8>>,
    /// Replicas.
    pub replicas: i32,
    /// Job.
    pub job_id: Option<JobId>,
    /// Agent command.
    pub agent_command_id: Option<AgentCommandId>,
    /// Idempotency key.
    pub idempotency_key: Option<String>,
    /// Error code.
    pub error_code: Option<String>,
    /// Error message.
    pub error_message: Option<String>,
    /// The previous release kept serving.
    pub kept_previous: bool,
    /// Outcome details (JSON).
    pub result: Option<Value>,
    /// Requester.
    pub requested_by: Option<UserId>,
    /// Requester label.
    pub requested_label: String,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
}

impl Deployment {
    /// Typed state.
    pub fn state(&self) -> Result<DeploymentState, DbError> {
        DeploymentState::parse(&self.state)
            .ok_or_else(|| DbError::Decode(format!("unknown deployment state '{}'", self.state)))
    }

    /// Typed trigger.
    pub fn trigger(&self) -> Result<Trigger, DbError> {
        Trigger::of_row(&self.trigger, &self.config)
            .ok_or_else(|| DbError::Decode(format!("unknown trigger '{}'", self.trigger)))
    }
}

/// A deployment to insert.
#[derive(Debug, Clone)]
pub struct NewDeployment<'a> {
    /// ID.
    pub id: DeploymentId,
    /// Resource (org/project/environment taken from it).
    pub resource: &'a Resource,
    /// Server.
    pub server_id: ServerId,
    /// Trigger.
    pub trigger: Trigger,
    /// Stages.
    pub stages: &'a Value,
    /// Release.
    pub release_id: Option<DeploymentId>,
    /// Snapshot source.
    pub source_deployment_id: Option<DeploymentId>,
    /// Configured image.
    pub image: Option<&'a str>,
    /// Pinned image (copied for redeploys/rollbacks).
    pub image_digest: Option<&'a str>,
    /// Snapshot.
    pub config: &'a Value,
    /// Hash.
    pub config_hash: &'a str,
    /// Encrypted secrets.
    pub secrets_ciphertext: Option<&'a [u8]>,
    /// Replicas.
    pub replicas: i32,
    /// Idempotency key.
    pub idempotency_key: Option<&'a str>,
    /// Requester.
    pub requested_by: Option<UserId>,
    /// Requester label.
    pub requested_label: &'a str,
}

/// Inserts a deployment with the next number (call with the resource row
/// locked). Unique violation on `deployments_active_key` when one is
/// already in flight.
pub async fn insert_deployment(
    conn: &mut PgConnection,
    d: &NewDeployment<'_>,
) -> Result<Deployment, DbError> {
    let r = d.resource;
    Ok(sqlx::query_as!(
        Deployment,
        r#"INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id,
               number, trigger, stages, release_id, source_deployment_id, image, image_digest,
               config, config_hash, secrets_ciphertext, replicas, idempotency_key, requested_by,
               requested_label)
           VALUES ($1, $2, $3, $4, $5, $6,
               (SELECT COALESCE(MAX(number), 0) + 1 FROM deployments WHERE resource_id = $5),
               $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
           RETURNING id AS "id: DeploymentId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
               environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
               server_id AS "server_id: ServerId", number, trigger, state, stages,
               release_id AS "release_id: DeploymentId", source_deployment_id AS "source_deployment_id: DeploymentId",
               image, image_digest, config, config_hash, secrets_ciphertext, replicas,
               job_id AS "job_id: JobId", agent_command_id AS "agent_command_id: AgentCommandId",
               idempotency_key, error_code, error_message, kept_previous, result,
               requested_by AS "requested_by: UserId", requested_label, created_at, started_at, finished_at"#,
        d.id as DeploymentId,
        r.org_id as OrgId,
        r.project_id as ProjectId,
        r.environment_id as EnvironmentId,
        r.id as ResourceId,
        d.server_id as ServerId,
        d.trigger.stored(),
        d.stages,
        d.release_id as Option<DeploymentId>,
        d.source_deployment_id as Option<DeploymentId>,
        d.image,
        d.image_digest,
        d.config,
        d.config_hash,
        d.secrets_ciphertext,
        d.replicas,
        d.idempotency_key,
        d.requested_by as Option<UserId>,
        d.requested_label,
    )
    .fetch_one(conn)
    .await?)
}

/// A deployment by ID.
pub async fn get_deployment<'e>(
    e: impl PgExecutor<'e>,
    id: DeploymentId,
) -> Result<Option<Deployment>, DbError> {
    Ok(sqlx::query_as!(
        Deployment,
        r#"SELECT id AS "id: DeploymentId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
               environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
               server_id AS "server_id: ServerId", number, trigger, state, stages,
               release_id AS "release_id: DeploymentId", source_deployment_id AS "source_deployment_id: DeploymentId",
               image, image_digest, config, config_hash, secrets_ciphertext, replicas,
               job_id AS "job_id: JobId", agent_command_id AS "agent_command_id: AgentCommandId",
               idempotency_key, error_code, error_message, kept_previous, result,
               requested_by AS "requested_by: UserId", requested_label, created_at, started_at, finished_at
           FROM deployments WHERE id = $1"#,
        id as DeploymentId,
    )
    .fetch_optional(e)
    .await?)
}

/// A resource's deployment with an idempotency key.
pub async fn deployment_by_key<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    key: &str,
) -> Result<Option<Deployment>, DbError> {
    Ok(sqlx::query_as!(
        Deployment,
        r#"SELECT id AS "id: DeploymentId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
               environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
               server_id AS "server_id: ServerId", number, trigger, state, stages,
               release_id AS "release_id: DeploymentId", source_deployment_id AS "source_deployment_id: DeploymentId",
               image, image_digest, config, config_hash, secrets_ciphertext, replicas,
               job_id AS "job_id: JobId", agent_command_id AS "agent_command_id: AgentCommandId",
               idempotency_key, error_code, error_message, kept_previous, result,
               requested_by AS "requested_by: UserId", requested_label, created_at, started_at, finished_at
           FROM deployments WHERE resource_id = $1 AND idempotency_key = $2"#,
        resource as ResourceId,
        key,
    )
    .fetch_optional(e)
    .await?)
}

/// A resource's deployments, newest first (`before` = number cursor).
pub async fn list_deployments<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    before: Option<i32>,
    limit: i64,
) -> Result<Vec<Deployment>, DbError> {
    Ok(sqlx::query_as!(
        Deployment,
        r#"SELECT id AS "id: DeploymentId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
               environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
               server_id AS "server_id: ServerId", number, trigger, state, stages,
               release_id AS "release_id: DeploymentId", source_deployment_id AS "source_deployment_id: DeploymentId",
               image, image_digest, config, config_hash, secrets_ciphertext, replicas,
               job_id AS "job_id: JobId", agent_command_id AS "agent_command_id: AgentCommandId",
               idempotency_key, error_code, error_message, kept_previous, result,
               requested_by AS "requested_by: UserId", requested_label, created_at, started_at, finished_at
           FROM deployments WHERE resource_id = $1 AND ($2::INTEGER IS NULL OR number < $2)
           ORDER BY number DESC LIMIT $3"#,
        resource as ResourceId,
        before,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Successful releases of a resource, newest first.
pub async fn successful_releases<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    limit: i64,
) -> Result<Vec<Deployment>, DbError> {
    Ok(sqlx::query_as!(
        Deployment,
        r#"SELECT id AS "id: DeploymentId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
               environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
               server_id AS "server_id: ServerId", number, trigger, state, stages,
               release_id AS "release_id: DeploymentId", source_deployment_id AS "source_deployment_id: DeploymentId",
               image, image_digest, config, config_hash, secrets_ciphertext, replicas,
               job_id AS "job_id: JobId", agent_command_id AS "agent_command_id: AgentCommandId",
               idempotency_key, error_code, error_message, kept_previous, result,
               requested_by AS "requested_by: UserId", requested_label, created_at, started_at, finished_at
           FROM deployments
           WHERE resource_id = $1 AND state = 'succeeded'
             AND trigger IN ('deploy', 'redeploy', 'rollback')
           ORDER BY number DESC LIMIT $2"#,
        resource as ResourceId,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Releases of a resource whose images were retired (removed from the
/// server or the managed registry).
pub async fn retired_releases<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<DeploymentId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id AS "id: DeploymentId" FROM deployments
           WHERE resource_id = $1 AND images_retired_at IS NOT NULL"#,
        resource as ResourceId,
    )
    .fetch_all(e)
    .await?)
}

/// Records that the images of these releases were retired (first time
/// only).
pub async fn mark_images_retired<'e>(
    e: impl PgExecutor<'e>,
    releases: &[DeploymentId],
) -> Result<u64, DbError> {
    let ids: Vec<Uuid> = releases.iter().map(|d| d.as_uuid()).collect();
    Ok(sqlx::query!(
        r#"UPDATE deployments SET images_retired_at = now()
           WHERE id = ANY($1) AND images_retired_at IS NULL"#,
        &ids,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// The deployment in flight for a resource, if any.
pub async fn active_deployment<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Option<Deployment>, DbError> {
    Ok(sqlx::query_as!(
        Deployment,
        r#"SELECT id AS "id: DeploymentId", org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
               environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
               server_id AS "server_id: ServerId", number, trigger, state, stages,
               release_id AS "release_id: DeploymentId", source_deployment_id AS "source_deployment_id: DeploymentId",
               image, image_digest, config, config_hash, secrets_ciphertext, replicas,
               job_id AS "job_id: JobId", agent_command_id AS "agent_command_id: AgentCommandId",
               idempotency_key, error_code, error_message, kept_previous, result,
               requested_by AS "requested_by: UserId", requested_label, created_at, started_at, finished_at
           FROM deployments
           WHERE resource_id = $1 AND state IN ('queued', 'building', 'pushing', 'deploying')"#,
        resource as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// How many replicas the resource runs now: those of its latest
/// successful deployment that ran containers (a release, or a scale,
/// restart or start of it; a stop runs none, and neither does a
/// build-only `kubeify build`, n88). `None` before the first.
/// Saved but undeployed settings never count.
pub async fn applied_replicas<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Option<i32>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT replicas FROM deployments
           WHERE resource_id = $1 AND state = 'succeeded' AND trigger <> 'stop'
             AND config -> 'build_only' IS DISTINCT FROM 'true'::jsonb
           ORDER BY number DESC
           LIMIT 1"#,
        resource as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// Links the job running a deployment.
pub async fn set_deployment_job<'e>(
    e: impl PgExecutor<'e>,
    id: DeploymentId,
    job: JobId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE deployments SET job_id = $2 WHERE id = $1",
        id as DeploymentId,
        job as JobId,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Links the agent command doing the work.
pub async fn set_deployment_command<'e>(
    e: impl PgExecutor<'e>,
    id: DeploymentId,
    command: AgentCommandId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE deployments SET agent_command_id = $2 WHERE id = $1",
        id as DeploymentId,
        command as AgentCommandId,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Moves a non-terminal deployment to `state` with new stages (and
/// `started_at` on first start). Returns `false` if it was already
/// terminal.
pub async fn set_deployment_state<'e>(
    e: impl PgExecutor<'e>,
    id: DeploymentId,
    state: DeploymentState,
    stages: &Value,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE deployments SET state = $2, stages = $3,
                  started_at = COALESCE(started_at, CASE WHEN $2 <> 'queued' THEN now() END)
           WHERE id = $1 AND state IN ('queued', 'building', 'pushing', 'deploying')"#,
        id as DeploymentId,
        state.as_str(),
        stages,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// Records the pinned image and snapshot of a deployment resolved by its
/// job.
pub async fn set_deployment_snapshot<'e>(
    e: impl PgExecutor<'e>,
    id: DeploymentId,
    image_digest: &str,
    config: &Value,
    config_hash: &str,
    secrets: &[u8],
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE deployments SET image_digest = $2, config = $3, config_hash = $4,
                  secrets_ciphertext = $5
           WHERE id = $1"#,
        id as DeploymentId,
        image_digest,
        config,
        config_hash,
        secrets,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The outcome of a deployment.
#[derive(Debug, Clone)]
pub struct DeploymentOutcome<'a> {
    /// Terminal state.
    pub state: DeploymentState,
    /// Final stages.
    pub stages: &'a Value,
    /// Error code.
    pub error_code: Option<&'a str>,
    /// Error message.
    pub error_message: Option<&'a str>,
    /// The previous release kept serving.
    pub kept_previous: bool,
    /// Details.
    pub result: Option<&'a Value>,
}

/// Finishes a non-terminal deployment. Returns `false` if it already was
/// terminal.
pub async fn finish_deployment<'e>(
    e: impl PgExecutor<'e>,
    id: DeploymentId,
    o: &DeploymentOutcome<'_>,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE deployments SET state = $2, stages = $3, error_code = $4, error_message = $5,
                  kept_previous = $6, result = $7, finished_at = now(),
                  started_at = COALESCE(started_at, now())
           WHERE id = $1 AND state IN ('queued', 'building', 'pushing', 'deploying')"#,
        id as DeploymentId,
        o.state.as_str(),
        o.stages,
        o.error_code,
        o.error_message,
        o.kept_previous,
        o.result,
    )
    .execute(e)
    .await?
    .rows_affected()
        == 1)
}

/// One log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    /// Sequence (1-based).
    pub seq: i32,
    /// `system`, `stdout`, `stderr`.
    pub stream: String,
    /// Text.
    pub line: String,
    /// When.
    pub at: OffsetDateTime,
}

/// Most lines stored per deployment.
pub const MAX_LOG_LINES: i32 = 10_000;

/// Appends lines (silently dropping what exceeds [`MAX_LOG_LINES`]).
pub async fn append_logs(
    conn: &mut PgConnection,
    deployment: DeploymentId,
    lines: &[(&str, &str)],
) -> Result<(), DbError> {
    if lines.is_empty() {
        return Ok(());
    }
    let last: i32 = sqlx::query_scalar!(
        r#"SELECT COALESCE(MAX(seq), 0) AS "n!" FROM deployment_logs WHERE deployment_id = $1"#,
        deployment as DeploymentId,
    )
    .fetch_one(&mut *conn)
    .await?;
    let room = usize::try_from(MAX_LOG_LINES - last).unwrap_or(0);
    let take = lines.len().min(room);
    if take == 0 {
        return Ok(());
    }
    let streams: Vec<String> = lines[..take].iter().map(|(s, _)| (*s).to_owned()).collect();
    let texts: Vec<String> = lines[..take]
        .iter()
        .map(|(_, l)| {
            let mut l = (*l).to_owned();
            if l.len() > 8192 {
                let mut cut = 8192;
                while !l.is_char_boundary(cut) {
                    cut -= 1;
                }
                l.truncate(cut);
            }
            l
        })
        .collect();
    sqlx::query!(
        r#"INSERT INTO deployment_logs (deployment_id, seq, stream, line)
           SELECT $1, $2::INTEGER + ord::INTEGER, s, l FROM UNNEST($3::TEXT[], $4::TEXT[]) WITH ORDINALITY AS t(s, l, ord)"#,
        deployment as DeploymentId,
        last,
        &streams,
        &texts,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A fingerprint of a deployment's sealed secret snapshot, its SHA-256 in
/// hex (`Some("")` when it has none, `None` for an unknown deployment):
/// cheap enough to check on every log batch, unlike reading the whole row.
/// Not `md5()`, which a FIPS-mode Postgres refuses.
pub async fn snapshot_fingerprint<'e>(
    e: impl PgExecutor<'e>,
    deployment: DeploymentId,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT COALESCE(encode(sha256(secrets_ciphertext), 'hex'), '') AS "fingerprint!" FROM deployments WHERE id = $1"#,
        deployment as DeploymentId,
    )
    .fetch_optional(e)
    .await?)
}

/// How many lines a deployment's log has (its last sequence number).
pub async fn deployment_log_len<'e>(
    e: impl PgExecutor<'e>,
    deployment: DeploymentId,
) -> Result<i32, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT COALESCE(MAX(seq), 0) AS "n!" FROM deployment_logs WHERE deployment_id = $1"#,
        deployment as DeploymentId,
    )
    .fetch_one(e)
    .await?)
}

/// Lines after `after` (sequence), at most `limit`.
pub async fn logs_after<'e>(
    e: impl PgExecutor<'e>,
    deployment: DeploymentId,
    after: i32,
    limit: i64,
) -> Result<Vec<LogLine>, DbError> {
    Ok(sqlx::query_as!(
        LogLine,
        r#"SELECT seq, stream, line, at FROM deployment_logs
           WHERE deployment_id = $1 AND seq > $2 ORDER BY seq LIMIT $3"#,
        deployment as DeploymentId,
        after,
        limit,
    )
    .fetch_all(e)
    .await?)
}

// ------------------------------------------------------------------- ports

/// A host port held by a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortAllocation {
    /// Server.
    pub server_id: ServerId,
    /// `tcp` or `udp`.
    pub protocol: String,
    /// Host port.
    pub host_port: i32,
    /// Owner.
    pub resource_id: ResourceId,
    /// Container port it forwards to.
    pub container_port: i32,
    /// Since.
    pub created_at: OffsetDateTime,
}

/// Every allocation on a server, by port.
pub async fn server_ports<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Vec<PortAllocation>, DbError> {
    Ok(sqlx::query_as!(
        PortAllocation,
        r#"SELECT server_id AS "server_id: ServerId", protocol, host_port,
                  resource_id AS "resource_id: ResourceId", container_port, created_at
           FROM port_allocations WHERE server_id = $1 ORDER BY host_port, protocol"#,
        server as ServerId,
    )
    .fetch_all(e)
    .await?)
}

/// A resource's allocations.
pub async fn resource_ports<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<PortAllocation>, DbError> {
    Ok(sqlx::query_as!(
        PortAllocation,
        r#"SELECT server_id AS "server_id: ServerId", protocol, host_port,
                  resource_id AS "resource_id: ResourceId", container_port, created_at
           FROM port_allocations WHERE resource_id = $1 ORDER BY host_port, protocol"#,
        resource as ResourceId,
    )
    .fetch_all(e)
    .await?)
}

/// Host ports of several resources.
pub async fn resource_ports_of<'e>(
    e: impl PgExecutor<'e>,
    resources: &[ResourceId],
) -> Result<Vec<PortAllocation>, DbError> {
    let ids: Vec<Uuid> = resources.iter().map(|r| r.as_uuid()).collect();
    Ok(sqlx::query_as!(
        PortAllocation,
        r#"SELECT server_id AS "server_id: ServerId", protocol, host_port,
                  resource_id AS "resource_id: ResourceId", container_port, created_at
           FROM port_allocations WHERE resource_id = ANY($1)
           ORDER BY resource_id, host_port, protocol"#,
        &ids,
    )
    .fetch_all(e)
    .await?)
}

/// Locks a server's allocations (serializes allocation on that server).
pub async fn lock_server_ports(conn: &mut PgConnection, server: ServerId) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.ports:' || $1::TEXT, 0))",
        server.as_uuid().to_string(),
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Removes every allocation of a resource.
pub async fn release_ports(conn: &mut PgConnection, resource: ResourceId) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM port_allocations WHERE resource_id = $1",
        resource as ResourceId
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Inserts an allocation (primary-key violation if the port is taken).
pub async fn allocate_port(
    conn: &mut PgConnection,
    server: ServerId,
    protocol: &str,
    host_port: i32,
    resource: ResourceId,
    container_port: i32,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO port_allocations (server_id, protocol, host_port, resource_id, container_port)
           VALUES ($1, $2, $3, $4, $5)"#,
        server as ServerId,
        protocol,
        host_port,
        resource as ResourceId,
        container_port,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A server's port range.
pub async fn port_range<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<(i32, i32)>, DbError> {
    Ok(sqlx::query!(
        "SELECT port_range_start, port_range_end FROM servers WHERE id = $1",
        server as ServerId,
    )
    .fetch_optional(e)
    .await?
    .map(|r| (r.port_range_start, r.port_range_end)))
}

/// Sets a server's port range.
pub async fn set_port_range<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
    start: i32,
    end: i32,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE servers SET port_range_start = $2, port_range_end = $3 WHERE id = $1",
        server as ServerId,
        start,
        end,
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------ retention

/// Resources with more than `keep` deployments (retention candidates).
pub async fn resources_over_deployment_cap<'e>(
    e: impl PgExecutor<'e>,
    keep: i64,
) -> Result<Vec<ResourceId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT resource_id AS "resource_id!: ResourceId" FROM deployments
           GROUP BY resource_id HAVING count(*) > $1"#,
        keep,
    )
    .fetch_all(e)
    .await?)
}

/// Deletes up to `limit` finished deployments of `resource` (their logs
/// cascade) outside its newest `keep`. Never deleted: deployments in
/// flight, the current one and its release, releases in `protect` (the
/// rollback window), anything a Kubernetes workload, an open deployment
/// request or a commit status still to report refers to, the release or
/// source of the newest ones and of those in flight, and deployments whose
/// managed-registry images were not collected yet (the registry collector
/// finds images through them).
pub async fn prune_deployments<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    keep: i64,
    protect: &[DeploymentId],
    limit: i64,
) -> Result<u64, DbError> {
    let protect: Vec<Uuid> = protect.iter().map(|d| d.as_uuid()).collect();
    Ok(sqlx::query!(
        r#"WITH newest AS (
               SELECT id, release_id, source_deployment_id FROM deployments
               WHERE resource_id = $1 ORDER BY number DESC LIMIT $2),
           cur AS (
               SELECT d.id, d.release_id FROM resources r
               JOIN deployments d ON d.id = r.current_deployment_id
               WHERE r.id = $1),
           victims AS (
               SELECT d.id FROM deployments d
               WHERE d.resource_id = $1
                 AND d.state IN ('succeeded', 'failed', 'cancelled')
                 AND d.id <> ALL($3::uuid[])
                 AND NOT EXISTS (SELECT 1 FROM newest n
                                 WHERE d.id IN (n.id, n.release_id, n.source_deployment_id))
                 AND NOT EXISTS (SELECT 1 FROM cur c WHERE d.id IN (c.id, c.release_id))
                 AND NOT EXISTS (SELECT 1 FROM deployments k
                                 WHERE k.resource_id = $1
                                   AND k.state IN ('queued', 'building', 'pushing', 'deploying')
                                   AND d.id IN (k.release_id, k.source_deployment_id))
                 AND NOT EXISTS (SELECT 1 FROM k8s_workloads w
                                 WHERE w.resource_id = $1
                                   AND d.id IN (w.release_id, w.deployment_id, w.standby_release_id))
                 AND NOT EXISTS (SELECT 1 FROM deployment_requests q
                                 WHERE q.resource_id = $1
                                   AND q.state IN ('pending', 'approved', 'pending_guarded',
                                                   'approved_guarded')
                                   AND d.id IN (q.rollback_to, q.release_id,
                                                q.source_deployment_id, q.base_deployment_id))
                 AND NOT EXISTS (SELECT 1 FROM github_commit_statuses s
                                 WHERE s.deployment_id = d.id AND s.attempts < 10
                                   AND (s.reported_state IS DISTINCT FROM s.desired_state
                                        OR s.reported_description IS DISTINCT FROM s.desired_description))
                 AND NOT (d.built_images IS NOT NULL AND d.images_retired_at IS NULL
                          AND d.built_images @> '[{"registry": "managed"}]'::jsonb)
               ORDER BY d.number LIMIT $4)
           DELETE FROM deployments WHERE id IN (SELECT id FROM victims)"#,
        resource as ResourceId,
        keep,
        &protect,
        limit,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Deletes the logs of up to `limit` deployments of `resource` that
/// finished more than `days` days ago, outside its newest `keep` and not
/// current (deployments kept as rollback targets do not need their logs).
pub async fn prune_old_deployment_logs<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    keep: i64,
    days: i32,
    limit: i64,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"DELETE FROM deployment_logs WHERE deployment_id IN (
               SELECT d.id FROM deployments d
               WHERE d.resource_id = $1
                 AND d.finished_at < now() - make_interval(days => $3)
                 AND d.id NOT IN (SELECT id FROM deployments WHERE resource_id = $1
                                  ORDER BY number DESC LIMIT $2)
                 AND d.id IS DISTINCT FROM (SELECT current_deployment_id FROM resources
                                            WHERE id = $1)
                 AND EXISTS (SELECT 1 FROM deployment_logs l WHERE l.deployment_id = d.id)
               ORDER BY d.number LIMIT $4)"#,
        resource as ResourceId,
        keep,
        days,
        limit,
    )
    .execute(e)
    .await?
    .rows_affected())
}
