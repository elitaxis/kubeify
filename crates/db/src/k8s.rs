//! Kubernetes-mode workloads (Phase 6): what Kubeify applied for each
//! resource in a cluster, its observed status, and override patches.

use kubeify_core::{DeploymentId, ResourceId, UserId};
use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// A resource's Kubernetes state.
#[derive(Debug, Clone, PartialEq)]
pub struct Workload {
    /// Resource.
    pub resource_id: ResourceId,
    /// Cluster.
    pub cluster_id: Uuid,
    /// Namespace.
    pub namespace: String,
    /// The release that serves.
    pub release_id: Option<DeploymentId>,
    /// The deployment that last changed what runs.
    pub deployment_id: Option<DeploymentId>,
    /// `rolling` / `blue_green` / `canary`.
    pub strategy: String,
    /// Blue-green: the serving color.
    pub active_color: Option<String>,
    /// Blue-green: the release kept on the other color.
    pub standby_release_id: Option<DeploymentId>,
    /// Desired replicas.
    pub replicas: i32,
    /// Stopped (zero replicas).
    pub stopped: bool,
    /// Restart nonce.
    pub restart_nonce: Option<String>,
    /// Hash of the last applied set.
    pub applied_hash: Option<String>,
    /// When it was applied.
    pub applied_at: Option<OffsetDateTime>,
    /// Drift corrections so far.
    pub drift_corrections: i64,
    /// Last drift correction.
    pub last_drift_at: Option<OffsetDateTime>,
    /// Last apply error.
    pub last_error: Option<String>,
    /// Observed status.
    pub status: Value,
    /// When it was observed.
    pub status_at: Option<OffsetDateTime>,
}

/// What a rollout leaves running.
#[derive(Debug, Clone)]
pub struct WorkloadWrite<'a> {
    /// Resource.
    pub resource_id: ResourceId,
    /// Cluster.
    pub cluster_id: Uuid,
    /// Namespace.
    pub namespace: &'a str,
    /// Serving release.
    pub release_id: Option<DeploymentId>,
    /// The deployment.
    pub deployment_id: DeploymentId,
    /// Strategy.
    pub strategy: &'a str,
    /// Blue-green color.
    pub active_color: Option<&'a str>,
    /// Blue-green standby release.
    pub standby_release_id: Option<DeploymentId>,
    /// Replicas.
    pub replicas: i32,
    /// Stopped.
    pub stopped: bool,
    /// Restart nonce.
    pub restart_nonce: Option<&'a str>,
    /// Hash of the applied set.
    pub applied_hash: &'a str,
}

/// The state of one resource.
pub async fn get<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Option<Workload>, DbError> {
    Ok(sqlx::query_as!(
        Workload,
        r#"SELECT resource_id AS "resource_id: ResourceId", cluster_id, namespace,
                  release_id AS "release_id: DeploymentId",
                  deployment_id AS "deployment_id: DeploymentId",
                  strategy, active_color,
                  standby_release_id AS "standby_release_id: DeploymentId",
                  replicas, stopped, restart_nonce, applied_hash, applied_at,
                  drift_corrections, last_drift_at, last_error, status, status_at
           FROM k8s_workloads WHERE resource_id = $1"#,
        resource as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// Every resource deployed to a cluster.
pub async fn list_for_cluster<'e>(
    e: impl PgExecutor<'e>,
    cluster: Uuid,
) -> Result<Vec<Workload>, DbError> {
    Ok(sqlx::query_as!(
        Workload,
        r#"SELECT w.resource_id AS "resource_id: ResourceId", w.cluster_id, w.namespace,
                  w.release_id AS "release_id: DeploymentId",
                  w.deployment_id AS "deployment_id: DeploymentId",
                  w.strategy, w.active_color,
                  w.standby_release_id AS "standby_release_id: DeploymentId",
                  w.replicas, w.stopped, w.restart_nonce, w.applied_hash, w.applied_at,
                  w.drift_corrections, w.last_drift_at, w.last_error, w.status, w.status_at
           FROM k8s_workloads w JOIN resources r ON r.id = w.resource_id
           WHERE w.cluster_id = $1 AND r.deleted_at IS NULL
           ORDER BY w.resource_id"#,
        cluster,
    )
    .fetch_all(e)
    .await?)
}

/// Records what a rollout left running.
pub async fn put<'e>(e: impl PgExecutor<'e>, w: &WorkloadWrite<'_>) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO k8s_workloads (resource_id, cluster_id, namespace, release_id, deployment_id,
               strategy, active_color, standby_release_id, replicas, stopped, restart_nonce,
               applied_hash, applied_at, last_error)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now(), NULL)
           ON CONFLICT (resource_id) DO UPDATE SET
               cluster_id = EXCLUDED.cluster_id, namespace = EXCLUDED.namespace,
               release_id = EXCLUDED.release_id, deployment_id = EXCLUDED.deployment_id,
               strategy = EXCLUDED.strategy, active_color = EXCLUDED.active_color,
               standby_release_id = EXCLUDED.standby_release_id, replicas = EXCLUDED.replicas,
               stopped = EXCLUDED.stopped, restart_nonce = EXCLUDED.restart_nonce,
               applied_hash = EXCLUDED.applied_hash, applied_at = now(), last_error = NULL,
               updated_at = now()"#,
        w.resource_id as ResourceId,
        w.cluster_id,
        w.namespace,
        w.release_id as Option<DeploymentId>,
        w.deployment_id as DeploymentId,
        w.strategy,
        w.active_color,
        w.standby_release_id as Option<DeploymentId>,
        w.replicas,
        w.stopped,
        w.restart_nonce,
        w.applied_hash,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records a reconcile pass: the applied hash, whether it corrected
/// drift, and the error (if any).
pub async fn record_pass<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    applied_hash: Option<&str>,
    drift: bool,
    error: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE k8s_workloads SET
               applied_hash = COALESCE($2, applied_hash),
               applied_at = CASE WHEN $2::text IS NULL THEN applied_at ELSE now() END,
               drift_corrections = drift_corrections + CASE WHEN $3 THEN 1 ELSE 0 END,
               last_drift_at = CASE WHEN $3 THEN now() ELSE last_drift_at END,
               last_error = $4,
               updated_at = now()
           WHERE resource_id = $1"#,
        resource as ResourceId,
        applied_hash,
        drift,
        error,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Stores the observed status.
pub async fn set_status<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    status: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE k8s_workloads SET status = $2, status_at = now() WHERE resource_id = $1",
        resource as ResourceId,
        status,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets a resource's state (after its objects were removed).
pub async fn delete<'e>(e: impl PgExecutor<'e>, resource: ResourceId) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM k8s_workloads WHERE resource_id = $1",
        resource as ResourceId
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Stored override patches.
#[derive(Debug, Clone, PartialEq)]
pub struct Overrides {
    /// Patches (JSON array).
    pub patches: Value,
    /// Revision (bumped on every save).
    pub revision: i64,
    /// Who saved them last.
    pub updated_by: Option<UserId>,
    /// When.
    pub updated_at: OffsetDateTime,
}

/// A resource's override patches.
pub async fn overrides<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
) -> Result<Option<Overrides>, DbError> {
    Ok(sqlx::query_as!(
        Overrides,
        r#"SELECT patches, revision, updated_by AS "updated_by: UserId", updated_at
           FROM k8s_overrides WHERE resource_id = $1"#,
        resource as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// Saves a resource's override patches (an empty list removes them).
pub async fn put_overrides<'e>(
    e: impl PgExecutor<'e>,
    resource: ResourceId,
    patches: &Value,
    by: Option<UserId>,
) -> Result<i64, DbError> {
    let rev = sqlx::query_scalar!(
        r#"INSERT INTO k8s_overrides (resource_id, patches, updated_by)
           VALUES ($1, $2, $3)
           ON CONFLICT (resource_id) DO UPDATE SET patches = EXCLUDED.patches,
               revision = k8s_overrides.revision + 1, updated_by = EXCLUDED.updated_by,
               updated_at = now()
           RETURNING revision"#,
        resource as ResourceId,
        patches,
        by as Option<UserId>,
    )
    .fetch_one(e)
    .await?;
    Ok(rev)
}

/// The newest stored log line of a pod (where the collector resumes).
pub async fn last_log_at<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    container: &str,
) -> Result<Option<OffsetDateTime>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT max(at) AS "at" FROM log_lines WHERE resource_id = $1 AND container = $2"#,
        resource,
        container,
    )
    .fetch_one(e)
    .await?)
}

// ------------------------------------------------------------ purges

/// Kubernetes objects to remove after a hard delete (written by triggers
/// on `resources` and `environments`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purge {
    /// ID.
    pub id: Uuid,
    /// Cluster.
    pub cluster_id: Uuid,
    /// Namespace.
    pub namespace: String,
    /// Environment (the namespace's).
    pub environment_id: Uuid,
    /// `None`: the whole namespace; else the resource's objects and claims.
    pub resource_id: Option<Uuid>,
    /// Failed attempts so far.
    pub attempts: i32,
}

/// Pending purges of a cluster, oldest first.
pub async fn list_purges<'e>(
    e: impl PgExecutor<'e>,
    cluster: Uuid,
    limit: i64,
) -> Result<Vec<Purge>, DbError> {
    Ok(sqlx::query_as!(
        Purge,
        "SELECT id, cluster_id, namespace, environment_id, resource_id, attempts
         FROM k8s_purges WHERE cluster_id = $1 ORDER BY created_at LIMIT $2",
        cluster,
        limit
    )
    .fetch_all(e)
    .await?)
}

/// A purge is done (or abandoned).
pub async fn finish_purge<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM k8s_purges WHERE id = $1", id)
        .execute(e)
        .await?;
    Ok(())
}

/// A purge attempt failed (retried on the next pass).
pub async fn fail_purge<'e>(e: impl PgExecutor<'e>, id: Uuid, error: &str) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE k8s_purges SET attempts = attempts + 1, last_error = $2 WHERE id = $1",
        id,
        error
    )
    .execute(e)
    .await?;
    Ok(())
}
