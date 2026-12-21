//! Deploy controls data access (spec §4 "Controlling what gets
//! deployed"): environment approval settings and allowed sources, freeze
//! windows, runtime policies, resource quotas, deployment requests and
//! their approvals.
//!
//! Thin and typed: validation, evaluation, authorization and auditing live
//! in `kubeify-server` (`deploy::controls`).

use kubeify_core::{DeploymentId, EnvironmentId, OrgId, ProjectId, ResourceId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------ environment controls

/// The stored controls of an environment (absent row = defaults).
#[derive(Debug, Clone, PartialEq)]
pub struct EnvironmentControls {
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Org.
    pub org_id: OrgId,
    /// Approvals needed.
    pub required_approvals: i16,
    /// Role approvers must hold (`None`: any holder of `deploy:approve`).
    pub approver_role_id: Option<Uuid>,
    /// Lifetime of a request.
    pub request_ttl_seconds: i32,
    /// A newer request supersedes older open ones of the same resource.
    pub supersede_pending: bool,
    /// Only listed repositories may deploy.
    pub restrict_repositories: bool,
    /// Repository rules (JSON array).
    pub repositories: Value,
    /// Pull requests from forks may deploy.
    pub allow_fork_pull_requests: bool,
    /// Only listed images may deploy.
    pub restrict_images: bool,
    /// Image patterns (JSON array).
    pub images: Value,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

impl EnvironmentControls {
    /// The defaults of an environment without a row.
    #[must_use]
    pub fn defaults(org_id: OrgId, environment_id: EnvironmentId) -> Self {
        Self {
            environment_id,
            org_id,
            required_approvals: 1,
            approver_role_id: None,
            request_ttl_seconds: 86_400,
            supersede_pending: true,
            restrict_repositories: false,
            repositories: Value::Array(Vec::new()),
            allow_fork_pull_requests: false,
            restrict_images: false,
            images: Value::Array(Vec::new()),
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }
}

/// The controls row of an environment.
pub async fn environment_controls<'e>(
    e: impl PgExecutor<'e>,
    environment: EnvironmentId,
) -> Result<Option<EnvironmentControls>, DbError> {
    Ok(sqlx::query_as!(
        EnvironmentControls,
        r#"SELECT environment_id AS "environment_id: EnvironmentId", org_id AS "org_id: OrgId",
                  required_approvals, approver_role_id, request_ttl_seconds, supersede_pending,
                  restrict_repositories, repositories, allow_fork_pull_requests, restrict_images,
                  images, updated_at
           FROM environment_controls WHERE environment_id = $1"#,
        environment as EnvironmentId,
    )
    .fetch_optional(e)
    .await?)
}

/// Writes every field of an environment's controls.
pub async fn put_environment_controls(
    conn: &mut PgConnection,
    c: &EnvironmentControls,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO environment_controls (environment_id, org_id, required_approvals,
               approver_role_id, request_ttl_seconds, supersede_pending, restrict_repositories,
               repositories, allow_fork_pull_requests, restrict_images, images, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())
           ON CONFLICT (environment_id) DO UPDATE SET
               required_approvals = EXCLUDED.required_approvals,
               approver_role_id = EXCLUDED.approver_role_id,
               request_ttl_seconds = EXCLUDED.request_ttl_seconds,
               supersede_pending = EXCLUDED.supersede_pending,
               restrict_repositories = EXCLUDED.restrict_repositories,
               repositories = EXCLUDED.repositories,
               allow_fork_pull_requests = EXCLUDED.allow_fork_pull_requests,
               restrict_images = EXCLUDED.restrict_images,
               images = EXCLUDED.images,
               updated_at = now()"#,
        c.environment_id as EnvironmentId,
        c.org_id as OrgId,
        c.required_approvals,
        c.approver_role_id,
        c.request_ttl_seconds,
        c.supersede_pending,
        c.restrict_repositories,
        &c.repositories,
        c.allow_fork_pull_requests,
        c.restrict_images,
        &c.images,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Sets `environments.protected`.
pub async fn set_environment_protected(
    conn: &mut PgConnection,
    environment: EnvironmentId,
    protected: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE environments SET protected = $2, updated_at = now() WHERE id = $1",
        environment as EnvironmentId,
        protected,
    )
    .execute(conn)
    .await?;
    Ok(())
}

// ------------------------------------------------------------ freeze windows

/// A freeze window row.
#[derive(Debug, Clone, PartialEq)]
pub struct FreezeWindow {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Name.
    pub name: String,
    /// Why (shown in refusals).
    pub reason: String,
    /// Enabled.
    pub enabled: bool,
    /// Schedule (JSON).
    pub schedule: Value,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// Freeze windows of an environment, oldest first.
pub async fn list_freeze_windows<'e>(
    e: impl PgExecutor<'e>,
    environment: EnvironmentId,
) -> Result<Vec<FreezeWindow>, DbError> {
    Ok(sqlx::query_as!(
        FreezeWindow,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId", name, reason, enabled,
                  schedule, created_by AS "created_by: UserId", created_at, updated_at
           FROM freeze_windows WHERE environment_id = $1 ORDER BY created_at, id"#,
        environment as EnvironmentId,
    )
    .fetch_all(e)
    .await?)
}

/// A freeze window by ID.
pub async fn get_freeze_window<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<FreezeWindow>, DbError> {
    Ok(sqlx::query_as!(
        FreezeWindow,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId", name, reason, enabled,
                  schedule, created_by AS "created_by: UserId", created_at, updated_at
           FROM freeze_windows WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Inserts a freeze window.
pub async fn insert_freeze_window(
    conn: &mut PgConnection,
    w: &FreezeWindow,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO freeze_windows (id, org_id, project_id, environment_id, name, reason,
               enabled, schedule, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
        w.id,
        w.org_id as OrgId,
        w.project_id as ProjectId,
        w.environment_id as EnvironmentId,
        w.name,
        w.reason,
        w.enabled,
        &w.schedule,
        w.created_by as Option<UserId>,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Updates a freeze window's name, reason, enabled flag and schedule.
pub async fn update_freeze_window(
    conn: &mut PgConnection,
    w: &FreezeWindow,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE freeze_windows SET name = $2, reason = $3, enabled = $4, schedule = $5,
               updated_at = now()
           WHERE id = $1"#,
        w.id,
        w.name,
        w.reason,
        w.enabled,
        &w.schedule,
    )
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Deletes a freeze window.
pub async fn delete_freeze_window(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    let n = sqlx::query!("DELETE FROM freeze_windows WHERE id = $1", id)
        .execute(conn)
        .await?
        .rows_affected();
    Ok(n > 0)
}

// ---------------------------------------------------------- runtime policies

/// Org runtime policy toggles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgRuntimePolicy {
    /// Block privileged.
    pub block_privileged: bool,
    /// Block host network.
    pub block_host_network: bool,
    /// Block host path mounts.
    pub block_host_path_mounts: bool,
    /// Block runtime socket mounts.
    pub block_docker_socket_mounts: bool,
    /// Block running as root.
    pub block_root_user: bool,
    /// Require pinned digests.
    pub require_pinned_digest: bool,
}

/// Project overrides (`None` = inherit).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProjectRuntimePolicy {
    /// Block privileged.
    pub block_privileged: Option<bool>,
    /// Block host network.
    pub block_host_network: Option<bool>,
    /// Block host path mounts.
    pub block_host_path_mounts: Option<bool>,
    /// Block runtime socket mounts.
    pub block_docker_socket_mounts: Option<bool>,
    /// Block running as root.
    pub block_root_user: Option<bool>,
    /// Require pinned digests.
    pub require_pinned_digest: Option<bool>,
}

/// The org's stored policy.
pub async fn org_runtime_policy<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
) -> Result<Option<OrgRuntimePolicy>, DbError> {
    Ok(sqlx::query_as!(
        OrgRuntimePolicy,
        r#"SELECT block_privileged, block_host_network, block_host_path_mounts,
                  block_docker_socket_mounts, block_root_user, require_pinned_digest
           FROM org_runtime_policies WHERE org_id = $1"#,
        org as OrgId,
    )
    .fetch_optional(e)
    .await?)
}

/// Writes the org's policy.
pub async fn put_org_runtime_policy(
    conn: &mut PgConnection,
    org: OrgId,
    p: &OrgRuntimePolicy,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO org_runtime_policies (org_id, block_privileged, block_host_network,
               block_host_path_mounts, block_docker_socket_mounts, block_root_user,
               require_pinned_digest, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, now())
           ON CONFLICT (org_id) DO UPDATE SET
               block_privileged = EXCLUDED.block_privileged,
               block_host_network = EXCLUDED.block_host_network,
               block_host_path_mounts = EXCLUDED.block_host_path_mounts,
               block_docker_socket_mounts = EXCLUDED.block_docker_socket_mounts,
               block_root_user = EXCLUDED.block_root_user,
               require_pinned_digest = EXCLUDED.require_pinned_digest,
               updated_at = now()"#,
        org as OrgId,
        p.block_privileged,
        p.block_host_network,
        p.block_host_path_mounts,
        p.block_docker_socket_mounts,
        p.block_root_user,
        p.require_pinned_digest,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The project's overrides.
pub async fn project_runtime_policy<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
) -> Result<Option<ProjectRuntimePolicy>, DbError> {
    Ok(sqlx::query_as!(
        ProjectRuntimePolicy,
        r#"SELECT block_privileged, block_host_network, block_host_path_mounts,
                  block_docker_socket_mounts, block_root_user, require_pinned_digest
           FROM project_runtime_policies WHERE project_id = $1"#,
        project as ProjectId,
    )
    .fetch_optional(e)
    .await?)
}

/// The org-level approvals of a project's loosening overrides (a JSON
/// object: rule name → `{"by", "label", "at"}`; empty without a row).
pub async fn project_loosening_approvals<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
) -> Result<Value, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT loosening_approvals FROM project_runtime_policies WHERE project_id = $1",
        project as ProjectId,
    )
    .fetch_optional(e)
    .await?
    .unwrap_or_else(|| Value::Object(serde_json::Map::new())))
}

/// Writes the project's overrides and the org-level approvals of the
/// loosening ones.
pub async fn put_project_runtime_policy(
    conn: &mut PgConnection,
    org: OrgId,
    project: ProjectId,
    p: &ProjectRuntimePolicy,
    approvals: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO project_runtime_policies (project_id, org_id, block_privileged,
               block_host_network, block_host_path_mounts, block_docker_socket_mounts,
               block_root_user, require_pinned_digest, loosening_approvals, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
           ON CONFLICT (project_id) DO UPDATE SET
               block_privileged = EXCLUDED.block_privileged,
               block_host_network = EXCLUDED.block_host_network,
               block_host_path_mounts = EXCLUDED.block_host_path_mounts,
               block_docker_socket_mounts = EXCLUDED.block_docker_socket_mounts,
               block_root_user = EXCLUDED.block_root_user,
               require_pinned_digest = EXCLUDED.require_pinned_digest,
               loosening_approvals = EXCLUDED.loosening_approvals,
               updated_at = now()"#,
        project as ProjectId,
        org as OrgId,
        p.block_privileged,
        p.block_host_network,
        p.block_host_path_mounts,
        p.block_docker_socket_mounts,
        p.block_root_user,
        p.require_pinned_digest,
        approvals,
    )
    .execute(conn)
    .await?;
    Ok(())
}

// -------------------------------------------------------------------- quotas

/// Quota limits of a project or an environment (`None` = unlimited).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaLimits {
    /// Live resources (every kind).
    pub max_resources: Option<i32>,
    /// Replicas of running resources.
    pub max_replicas: Option<i32>,
    /// CPU limits × replicas.
    pub max_cpu_millicores: Option<i64>,
    /// Memory limits × replicas.
    pub max_memory_mb: Option<i64>,
    /// Declared storage.
    pub max_storage_mb: Option<i64>,
}

/// The quota of a project (`environment = None`) or an environment.
pub async fn quota<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
    environment: Option<EnvironmentId>,
) -> Result<Option<QuotaLimits>, DbError> {
    Ok(sqlx::query_as!(
        QuotaLimits,
        r#"SELECT max_resources, max_replicas, max_cpu_millicores, max_memory_mb, max_storage_mb
           FROM resource_quotas
           WHERE project_id = $1 AND environment_id IS NOT DISTINCT FROM $2"#,
        project as ProjectId,
        environment as Option<EnvironmentId>,
    )
    .fetch_optional(e)
    .await?)
}

/// Writes a quota (every limit `None` removes it).
pub async fn put_quota(
    conn: &mut PgConnection,
    org: OrgId,
    project: ProjectId,
    environment: Option<EnvironmentId>,
    q: &QuotaLimits,
) -> Result<(), DbError> {
    if *q == QuotaLimits::default() {
        sqlx::query!(
            "DELETE FROM resource_quotas WHERE project_id = $1 AND environment_id IS NOT DISTINCT FROM $2",
            project as ProjectId,
            environment as Option<EnvironmentId>,
        )
        .execute(conn)
        .await?;
        return Ok(());
    }
    sqlx::query!(
        r#"INSERT INTO resource_quotas (id, org_id, project_id, environment_id, max_resources,
               max_replicas, max_cpu_millicores, max_memory_mb, max_storage_mb, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
           ON CONFLICT (project_id, environment_id) DO UPDATE SET
               max_resources = EXCLUDED.max_resources,
               max_replicas = EXCLUDED.max_replicas,
               max_cpu_millicores = EXCLUDED.max_cpu_millicores,
               max_memory_mb = EXCLUDED.max_memory_mb,
               max_storage_mb = EXCLUDED.max_storage_mb,
               updated_at = now()"#,
        Uuid::now_v7(),
        org as OrgId,
        project as ProjectId,
        environment as Option<EnvironmentId>,
        q.max_resources,
        q.max_replicas,
        q.max_cpu_millicores,
        q.max_memory_mb,
        q.max_storage_mb,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// What quota accounting needs of a live resource.
#[derive(Debug, Clone, PartialEq)]
pub struct QuotaResource {
    /// ID.
    pub id: ResourceId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Kind.
    pub kind: String,
    /// Spec (JSON).
    pub spec: Value,
    /// `running` or `stopped`.
    pub desired_state: String,
    /// Has a current release.
    pub deployed: bool,
    /// Compose services of the current release (JSON array), if any.
    pub compose_services: Option<Value>,
    /// The spec of a deployment in flight (queued, building, pushing or
    /// deploying; not a stop), from its snapshot.
    pub inflight_spec: Option<Value>,
    /// Its replicas.
    pub inflight_replicas: Option<i32>,
    /// Its compose services (once its build rendered them).
    pub inflight_compose_services: Option<Value>,
}

/// Live resources of a project, for quota accounting, with the deployment
/// each one has in flight (it counts before it lands: a first deploy has
/// no current release yet, a rollback runs its own snapshot).
pub async fn quota_resources<'e>(
    e: impl PgExecutor<'e>,
    project: ProjectId,
) -> Result<Vec<QuotaResource>, DbError> {
    Ok(sqlx::query_as!(
        QuotaResource,
        r#"SELECT r.id AS "id: ResourceId", r.environment_id AS "environment_id: EnvironmentId",
                  r.kind, r.spec, r.desired_state,
                  (r.current_deployment_id IS NOT NULL) AS "deployed!",
                  d.config -> 'compose' -> 'services' AS "compose_services?",
                  f.config -> 'spec' AS "inflight_spec?",
                  f.replicas AS "inflight_replicas?",
                  f.config -> 'compose' -> 'services' AS "inflight_compose_services?"
           FROM resources r
           JOIN environments e ON e.id = r.environment_id AND e.deleted_at IS NULL
           LEFT JOIN deployments d ON d.id = r.current_deployment_id
           LEFT JOIN LATERAL (
               SELECT x.config, x.replicas FROM deployments x
               WHERE x.resource_id = r.id
                 AND x.state IN ('queued', 'building', 'pushing', 'deploying')
                 AND x.trigger <> 'stop'
                 AND x.config -> 'build_only' IS DISTINCT FROM 'true'::jsonb
               ORDER BY x.number DESC LIMIT 1
           ) f ON TRUE
           WHERE r.project_id = $1 AND r.deleted_at IS NULL"#,
        project as ProjectId,
    )
    .fetch_all(e)
    .await?)
}

/// Serializes quota checks of one project (transaction-scoped advisory
/// lock), so two concurrent changes cannot both fit the last slot.
pub async fn lock_project_quota(
    conn: &mut PgConnection,
    project: ProjectId,
) -> Result<(), DbError> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.quota:' || $1, 0))",
        project.to_string(),
    )
    .execute(conn)
    .await?;
    Ok(())
}

// ------------------------------------------------------- deployment requests

/// A deployment request row.
#[derive(Debug, Clone, PartialEq)]
pub struct DeploymentRequest {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Resource.
    pub resource_id: ResourceId,
    /// Per-resource number.
    pub number: i32,
    /// Trigger (`deploy`, `rollback`).
    pub trigger: String,
    /// State.
    pub state: String,
    /// Approvals needed (copied from the settings when made).
    pub required_approvals: i16,
    /// Role approvers must hold (copied when made).
    pub approver_role_id: Option<Uuid>,
    /// What triggered it (JSON `DeployOrigin`), if not a manual request.
    pub origin: Option<Value>,
    /// Rollback target.
    pub rollback_to: Option<DeploymentId>,
    /// Release reused.
    pub release_id: Option<DeploymentId>,
    /// Snapshot reused from.
    pub source_deployment_id: Option<DeploymentId>,
    /// Image.
    pub image: Option<String>,
    /// Pinned image.
    pub image_digest: Option<String>,
    /// Non-secret snapshot.
    pub config: Value,
    /// Its hash.
    pub config_hash: String,
    /// Sealed secret bundle.
    pub secrets_ciphertext: Option<Vec<u8>>,
    /// Replicas.
    pub replicas: i32,
    /// Current release when made.
    pub base_deployment_id: Option<DeploymentId>,
    /// Diff against it.
    pub diff: Value,
    /// Requested with a freeze override.
    pub override_freeze: bool,
    /// Requester's note.
    pub reason: String,
    /// Idempotency key.
    pub idempotency_key: Option<String>,
    /// Requester.
    pub requested_by: Option<UserId>,
    /// Requester label.
    pub requested_label: String,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Expires.
    pub expires_at: OffsetDateTime,
    /// Decided (approved, rejected, cancelled, expired, superseded).
    pub decided_at: Option<OffsetDateTime>,
    /// By.
    pub decided_by: Option<UserId>,
    /// By (label).
    pub decided_label: Option<String>,
    /// Rejection/cancellation reason.
    pub decision_reason: Option<String>,
    /// The deployment it started.
    pub deployment_id: Option<DeploymentId>,
    /// The request that superseded it.
    pub superseded_by: Option<Uuid>,
    /// Why dispatching failed.
    pub error_code: Option<String>,
    /// Why dispatching failed (text).
    pub error_message: Option<String>,
    /// A database exposure change applied when the request is dispatched.
    pub pending_exposure: Option<Value>,
    /// Not dispatched when the resource is stopped by then (an image
    /// update's request).
    pub only_if_running: bool,
    /// Stored as `pending_guarded` / `approved_guarded` (an image update's
    /// request, Sol R4 K1): states the previous release's approval endpoint
    /// and dispatcher never match. [`Self::state`] reads `pending` /
    /// `approved` for them.
    pub guarded: bool,
}

/// The stored states of open requests (guarded included).
pub const OPEN_STATES: [&str; 4] = ["pending", "approved", "pending_guarded", "approved_guarded"];

impl DeploymentRequest {
    /// Waiting for approvals or for dispatch.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.state == "pending" || self.state == "approved"
    }
}

/// A request to insert.
#[derive(Debug, Clone)]
pub struct NewDeploymentRequest<'a> {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Project.
    pub project_id: ProjectId,
    /// Environment.
    pub environment_id: EnvironmentId,
    /// Resource.
    pub resource_id: ResourceId,
    /// Trigger.
    pub trigger: &'a str,
    /// Approvals needed.
    pub required_approvals: i16,
    /// Approver role.
    pub approver_role_id: Option<Uuid>,
    /// Origin.
    pub origin: Option<&'a Value>,
    /// Rollback target.
    pub rollback_to: Option<DeploymentId>,
    /// Release.
    pub release_id: Option<DeploymentId>,
    /// Snapshot source.
    pub source_deployment_id: Option<DeploymentId>,
    /// Image.
    pub image: Option<&'a str>,
    /// Pinned image.
    pub image_digest: Option<&'a str>,
    /// Snapshot.
    pub config: &'a Value,
    /// Hash.
    pub config_hash: &'a str,
    /// Sealed secrets.
    pub secrets_ciphertext: Option<&'a [u8]>,
    /// Replicas.
    pub replicas: i32,
    /// Current release.
    pub base_deployment_id: Option<DeploymentId>,
    /// Diff.
    pub diff: &'a Value,
    /// Freeze override.
    pub override_freeze: bool,
    /// Note.
    pub reason: &'a str,
    /// Idempotency key.
    pub idempotency_key: Option<&'a str>,
    /// Requester.
    pub requested_by: Option<UserId>,
    /// Requester label.
    pub requested_label: &'a str,
    /// Lifetime.
    pub ttl_seconds: i32,
    /// Database exposure applied at dispatch.
    pub pending_exposure: Option<&'a Value>,
    /// Not dispatched when the resource is stopped by then.
    pub only_if_running: bool,
    /// Waits as `pending_guarded` (see [`DeploymentRequest::guarded`]).
    pub guarded: bool,
}

/// Inserts a request with the next number (call with the resource locked).
pub async fn insert_request(
    conn: &mut PgConnection,
    r: &NewDeploymentRequest<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO deployment_requests (id, org_id, project_id, environment_id, resource_id,
               number, trigger, required_approvals, approver_role_id, origin, rollback_to,
               release_id, source_deployment_id, image, image_digest, config, config_hash,
               secrets_ciphertext, replicas, base_deployment_id, diff, override_freeze, reason,
               idempotency_key, requested_by, requested_label, expires_at, pending_exposure,
               only_if_running, state)
           VALUES ($1, $2, $3, $4, $5,
               (SELECT COALESCE(MAX(number), 0) + 1 FROM deployment_requests WHERE resource_id = $5),
               $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22,
               $23, $24, $25, now() + make_interval(secs => $26), $27, $28,
               CASE WHEN $29 THEN 'pending_guarded' ELSE 'pending' END)"#,
        r.id,
        r.org_id as OrgId,
        r.project_id as ProjectId,
        r.environment_id as EnvironmentId,
        r.resource_id as ResourceId,
        r.trigger,
        r.required_approvals,
        r.approver_role_id,
        r.origin,
        r.rollback_to as Option<DeploymentId>,
        r.release_id as Option<DeploymentId>,
        r.source_deployment_id as Option<DeploymentId>,
        r.image,
        r.image_digest,
        r.config,
        r.config_hash,
        r.secrets_ciphertext,
        r.replicas,
        r.base_deployment_id as Option<DeploymentId>,
        r.diff,
        r.override_freeze,
        r.reason,
        r.idempotency_key,
        r.requested_by as Option<UserId>,
        r.requested_label,
        f64::from(r.ttl_seconds),
        r.pending_exposure,
        r.only_if_running,
        r.guarded,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// A request by ID.
pub async fn get_request<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<DeploymentRequest>, DbError> {
    Ok(sqlx::query_as!(
        DeploymentRequest,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
                  number, trigger,
                  CASE state WHEN 'pending_guarded' THEN 'pending'
                             WHEN 'approved_guarded' THEN 'approved' ELSE state END AS "state!",
                  required_approvals, approver_role_id, origin,
                  rollback_to AS "rollback_to: DeploymentId", release_id AS "release_id: DeploymentId",
                  source_deployment_id AS "source_deployment_id: DeploymentId", image, image_digest,
                  config, config_hash, secrets_ciphertext, replicas,
                  base_deployment_id AS "base_deployment_id: DeploymentId", diff, override_freeze,
                  reason, idempotency_key, requested_by AS "requested_by: UserId", requested_label,
                  created_at, expires_at, decided_at, decided_by AS "decided_by: UserId",
                  decided_label, decision_reason, deployment_id AS "deployment_id: DeploymentId",
                  superseded_by, error_code, error_message, pending_exposure, only_if_running,
                  state IN ('pending_guarded', 'approved_guarded') AS "guarded!"
           FROM deployment_requests WHERE id = $1"#,
        id,
    )
    .fetch_optional(e)
    .await?)
}

/// Locks a request row (in `conn`'s transaction).
pub async fn lock_request(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM deployment_requests WHERE id = $1 FOR UPDATE",
        id
    )
    .fetch_optional(conn)
    .await?
    .is_some())
}

/// The request created with an idempotency key.
pub async fn request_by_key<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    key: &str,
) -> Result<Option<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM deployment_requests WHERE resource_id = $1 AND idempotency_key = $2",
        resource as ResourceId,
        key,
    )
    .fetch_optional(e)
    .await?)
}

/// Frees a finished request's idempotency key (a replay of the key after
/// the request was rejected, expired, superseded, cancelled or failed is a
/// fresh attempt). Live requests keep their key.
pub async fn release_request_key<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE deployment_requests SET idempotency_key = NULL
           WHERE id = $1
             AND state NOT IN ('pending', 'approved', 'pending_guarded', 'approved_guarded')"#,
        id,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Drops the sealed secret bundles of finished requests (rejected,
/// expired, superseded, cancelled, failed or dispatched — a dispatched
/// request's deployment holds its own copy). The rest of the row stays for
/// the audit trail. Returns how many were pruned.
pub async fn prune_request_secrets<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE deployment_requests SET secrets_ciphertext = NULL
           WHERE secrets_ciphertext IS NOT NULL
             AND state NOT IN ('pending', 'approved', 'pending_guarded', 'approved_guarded')"#,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Filters for [`list_requests`].
#[derive(Debug, Clone, Default)]
pub struct RequestFilter {
    /// Project.
    pub project_id: Option<ProjectId>,
    /// Environment.
    pub environment_id: Option<EnvironmentId>,
    /// Resource.
    pub resource_id: Option<ResourceId>,
    /// States (empty = all).
    pub states: Vec<String>,
    /// Newest first, at most this many.
    pub limit: i64,
}

/// Requests of an org, newest first.
pub async fn list_requests<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    f: &RequestFilter,
) -> Result<Vec<DeploymentRequest>, DbError> {
    Ok(sqlx::query_as!(
        DeploymentRequest,
        r#"SELECT id, org_id AS "org_id: OrgId", project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId", resource_id AS "resource_id: ResourceId",
                  number, trigger,
                  CASE state WHEN 'pending_guarded' THEN 'pending'
                             WHEN 'approved_guarded' THEN 'approved' ELSE state END AS "state!",
                  required_approvals, approver_role_id, origin,
                  rollback_to AS "rollback_to: DeploymentId", release_id AS "release_id: DeploymentId",
                  source_deployment_id AS "source_deployment_id: DeploymentId", image, image_digest,
                  config, config_hash, NULL::bytea AS "secrets_ciphertext?", replicas,
                  base_deployment_id AS "base_deployment_id: DeploymentId", diff, override_freeze,
                  reason, idempotency_key, requested_by AS "requested_by: UserId", requested_label,
                  created_at, expires_at, decided_at, decided_by AS "decided_by: UserId",
                  decided_label, decision_reason, deployment_id AS "deployment_id: DeploymentId",
                  superseded_by, error_code, error_message, pending_exposure, only_if_running,
                  state IN ('pending_guarded', 'approved_guarded') AS "guarded!"
           FROM deployment_requests
           WHERE org_id = $1
             AND ($2::uuid IS NULL OR project_id = $2)
             AND ($3::uuid IS NULL OR environment_id = $3)
             AND ($4::uuid IS NULL OR resource_id = $4)
             AND (cardinality($5::text[]) = 0
                  OR CASE state WHEN 'pending_guarded' THEN 'pending'
                                WHEN 'approved_guarded' THEN 'approved' ELSE state END = ANY($5))
           ORDER BY created_at DESC, id DESC
           LIMIT $6"#,
        org as OrgId,
        f.project_id as Option<ProjectId>,
        f.environment_id as Option<EnvironmentId>,
        f.resource_id as Option<ResourceId>,
        &f.states,
        f.limit,
    )
    .fetch_all(e)
    .await?)
}

/// A pending request someone may still decide (see [`awaiting_decision`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undecided {
    /// The request.
    pub id: Uuid,
    /// Its environment's project.
    pub project_id: ProjectId,
    /// Its environment.
    pub environment_id: EnvironmentId,
    /// Its resource.
    pub resource_id: ResourceId,
    /// The resource's project (its `resource:read` target).
    pub resource_project_id: ProjectId,
    /// The resource's environment.
    pub resource_environment_id: EnvironmentId,
    /// Approver role the environment requires.
    pub approver_role_id: Option<Uuid>,
    /// Requester.
    pub requested_by: Option<UserId>,
}

/// Pending requests of `org` that `user` neither made nor decided yet,
/// newest first, at most `limit`: the candidates of an approver's "waiting
/// for you" count (one query; the caller applies the permission checks).
pub async fn awaiting_decision<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    user: UserId,
    limit: i64,
) -> Result<Vec<Undecided>, DbError> {
    Ok(sqlx::query_as!(
        Undecided,
        r#"SELECT dr.id, dr.project_id AS "project_id: ProjectId",
                  dr.environment_id AS "environment_id: EnvironmentId",
                  dr.resource_id AS "resource_id: ResourceId",
                  r.project_id AS "resource_project_id: ProjectId",
                  r.environment_id AS "resource_environment_id: EnvironmentId",
                  dr.approver_role_id, dr.requested_by AS "requested_by: UserId"
           FROM deployment_requests dr
           JOIN resources r ON r.id = dr.resource_id
           WHERE dr.org_id = $1 AND dr.state IN ('pending', 'pending_guarded')
             AND dr.requested_by IS DISTINCT FROM $2
             AND NOT EXISTS (SELECT 1 FROM deployment_approvals a
                             WHERE a.request_id = dr.id AND a.user_id = $2)
           ORDER BY dr.created_at DESC, dr.id DESC
           LIMIT $3"#,
        org as OrgId,
        user as UserId,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Open requests (pending or approved) of a resource, oldest first.
pub async fn open_requests<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id FROM deployment_requests
           WHERE resource_id = $1
             AND state IN ('pending', 'approved', 'pending_guarded', 'approved_guarded')
           ORDER BY created_at, id"#,
        resource as ResourceId,
    )
    .fetch_all(e)
    .await?)
}

/// Open requests past their expiry.
pub async fn due_expired<'e>(e: impl PgExecutor<'e>, limit: i64) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id FROM deployment_requests
           WHERE state IN ('pending', 'approved', 'pending_guarded', 'approved_guarded')
             AND expires_at <= now()
           ORDER BY expires_at LIMIT $1"#,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Approved requests not dispatched yet (still valid).
pub async fn approved_waiting<'e>(
    e: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT id FROM deployment_requests
           WHERE state IN ('approved', 'approved_guarded') AND expires_at > now()
           ORDER BY decided_at NULLS FIRST, created_at LIMIT $1"#,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Moves a request to a decided state (`approved`, `rejected`,
/// `cancelled`, `expired`, `superseded`) if it is still open (an approved
/// guarded request stays guarded: `approved_guarded`).
pub async fn decide_request(
    conn: &mut PgConnection,
    id: Uuid,
    state: &str,
    by: Option<(Option<UserId>, &str)>,
    reason: Option<&str>,
    superseded_by: Option<Uuid>,
) -> Result<bool, DbError> {
    let (user, label) = by.map_or((None, None), |(u, l)| (u, Some(l)));
    let n = sqlx::query!(
        r#"UPDATE deployment_requests
           SET state = CASE WHEN $2 = 'approved' AND state = 'pending_guarded'
                            THEN 'approved_guarded' ELSE $2 END,
               decided_at = now(), decided_by = $3, decided_label = $4,
               decision_reason = $5, superseded_by = $6
           WHERE id = $1
             AND state IN ('pending', 'approved', 'pending_guarded', 'approved_guarded')"#,
        id,
        state,
        user as Option<UserId>,
        label,
        reason,
        superseded_by,
    )
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Records the deployment an approved request started. Only an approved
/// request moves (`false`: it was cancelled, superseded or expired
/// meanwhile and nothing changed).
pub async fn mark_dispatched(
    conn: &mut PgConnection,
    id: Uuid,
    deployment: DeploymentId,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE deployment_requests
           SET state = 'dispatched', deployment_id = $2, error_code = NULL, error_message = NULL
           WHERE id = $1 AND state IN ('approved', 'approved_guarded')"#,
        id,
        deployment as DeploymentId,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if n != 1 {
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE deployments SET request_id = $2 WHERE id = $1",
        deployment as DeploymentId,
        id,
    )
    .execute(conn)
    .await?;
    Ok(true)
}

/// Marks an approved request `stale`: the release it was approved against
/// is no longer the current one. It never starts.
pub async fn mark_stale(
    conn: &mut PgConnection,
    id: Uuid,
    code: &str,
    message: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        r#"UPDATE deployment_requests
           SET state = 'stale', error_code = $2, error_message = $3
           WHERE id = $1 AND state IN ('approved', 'approved_guarded')"#,
        id,
        code,
        message,
    )
    .execute(conn)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Notes why an approved request is still waiting (freeze, active
/// deployment), or, with `fail`, moves it to `failed`.
pub async fn note_dispatch(
    conn: &mut PgConnection,
    id: Uuid,
    code: &str,
    message: &str,
    fail: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE deployment_requests
           SET error_code = $2, error_message = $3,
               state = CASE WHEN $4 THEN 'failed' ELSE state END
           WHERE id = $1 AND state IN ('approved', 'approved_guarded')"#,
        id,
        code,
        message,
        fail,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// One approver's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// Request.
    pub request_id: Uuid,
    /// User.
    pub user_id: UserId,
    /// User label.
    pub user_label: String,
    /// `approve` or `reject`.
    pub decision: String,
    /// Comment.
    pub comment: String,
    /// When.
    pub created_at: OffsetDateTime,
}

/// Records a decision (unique violation when the user already decided).
pub async fn insert_approval(
    conn: &mut PgConnection,
    request: Uuid,
    user: UserId,
    label: &str,
    decision: &str,
    comment: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO deployment_approvals (request_id, user_id, user_label, decision, comment)
           VALUES ($1, $2, $3, $4, $5)"#,
        request,
        user as UserId,
        label,
        decision,
        comment,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Decisions on a request, oldest first.
pub async fn approvals<'e>(
    e: impl PgExecutor<'e>,
    request: Uuid,
) -> Result<Vec<Approval>, DbError> {
    Ok(sqlx::query_as!(
        Approval,
        r#"SELECT request_id, user_id AS "user_id: UserId", user_label, decision, comment, created_at
           FROM deployment_approvals WHERE request_id = $1 ORDER BY created_at, user_id"#,
        request,
    )
    .fetch_all(e)
    .await?)
}

/// Decisions on several requests.
pub async fn approvals_of<'e>(
    e: impl PgExecutor<'e>,
    requests: &[Uuid],
) -> Result<Vec<Approval>, DbError> {
    Ok(sqlx::query_as!(
        Approval,
        r#"SELECT request_id, user_id AS "user_id: UserId", user_label, decision, comment, created_at
           FROM deployment_approvals WHERE request_id = ANY($1) ORDER BY created_at, user_id"#,
        requests,
    )
    .fetch_all(e)
    .await?)
}
