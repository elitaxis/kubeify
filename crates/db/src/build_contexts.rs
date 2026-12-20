//! Build contexts uploaded by `kubeify build` (decision n88).
//!
//! The bytes live in `build_context_chunks` (at most [`CHUNK_BYTES`] per
//! row, in order) so every control-plane instance can serve them to the
//! build server's agent. A context is used by at most one deployment
//! ([`claim`]); only the build servers that deployment dispatched to (one
//! per platform group, n86) may read it ([`grant`], [`readable`]) while
//! the deployment is building.
//! [`expire`] deletes contexts whose deployment ended and unclaimed ones
//! past their expiry (including uploads interrupted by a crash).

use kubeify_core::{DeploymentId, OrgId, ResourceId, ServerId, UserId};
use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// Largest chunk row.
pub const CHUNK_BYTES: usize = 1024 * 1024;

/// A stored context.
#[derive(Debug, Clone)]
pub struct BuildContext {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Resource it was uploaded for.
    pub resource_id: ResourceId,
    /// Uploader.
    pub uploaded_by: Option<UserId>,
    /// Uploader as shown.
    pub uploaded_label: String,
    /// `uploading` or `ready`.
    pub state: String,
    /// `none`, `gzip` or `zstd` (ready contexts).
    pub compression: Option<String>,
    /// Bytes stored.
    pub size_bytes: i64,
    /// SHA-256 (hex) of the stored bytes (ready contexts).
    pub sha256: Option<String>,
    /// Entries.
    pub files: i64,
    /// Bytes of file content.
    pub unpacked_bytes: i64,
    /// The deployment that uses it.
    pub deployment_id: Option<DeploymentId>,
    /// The build servers allowed to fetch it.
    pub server_ids: Vec<Uuid>,
    /// Uploaded.
    pub created_at: OffsetDateTime,
    /// Deleted after this unless claimed.
    pub expires_at: OffsetDateTime,
}

/// A new upload.
#[derive(Debug)]
pub struct NewContext<'a> {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: OrgId,
    /// Resource.
    pub resource_id: ResourceId,
    /// Uploader.
    pub uploaded_by: Option<UserId>,
    /// Uploader as shown.
    pub uploaded_label: &'a str,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

/// What a finished upload holds.
#[derive(Debug)]
pub struct Finished<'a> {
    /// `none`, `gzip` or `zstd`.
    pub compression: &'a str,
    /// Bytes stored.
    pub size_bytes: i64,
    /// SHA-256 (hex).
    pub sha256: &'a str,
    /// Entries.
    pub files: i64,
    /// Bytes of file content.
    pub unpacked_bytes: i64,
}

/// Why an upload may not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The org has `max_uploads` uploads in progress.
    Busy,
    /// The org's stored contexts reach its cap.
    Quota,
}

/// Starts an upload (`uploading`) unless its org already has
/// `max_uploads` in progress or `max_bytes` stored (uploads in progress,
/// unused ones and those of builds in flight). Serialized per org.
pub async fn create_limited(
    pool: &sqlx::PgPool,
    c: &NewContext<'_>,
    max_uploads: i64,
    max_bytes: i64,
) -> Result<Result<(), Refused>, DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('kubeify.build_contexts:' || $1, 0))",
        c.org_id.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    let usage = sqlx::query!(
        r#"SELECT count(*) FILTER (WHERE state = 'uploading') AS "uploading!",
                  COALESCE(sum(size_bytes), 0)::BIGINT AS "bytes!"
           FROM build_contexts
           WHERE org_id = $1 AND (deployment_id IS NOT NULL OR expires_at > now())"#,
        c.org_id as OrgId,
    )
    .fetch_one(&mut *tx)
    .await?;
    if usage.uploading >= max_uploads {
        return Ok(Err(Refused::Busy));
    }
    if usage.bytes >= max_bytes {
        return Ok(Err(Refused::Quota));
    }
    create(&mut *tx, c).await?;
    tx.commit().await?;
    Ok(Ok(()))
}

/// Starts an upload (`uploading`).
pub async fn create<'e>(e: impl PgExecutor<'e>, c: &NewContext<'_>) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO build_contexts (id, org_id, resource_id, uploaded_by, uploaded_label, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
        c.id,
        c.org_id as OrgId,
        c.resource_id as ResourceId,
        c.uploaded_by as Option<UserId>,
        c.uploaded_label,
        c.expires_at,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// What [`append_chunk`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Appended {
    /// Stored.
    Stored,
    /// The upload is gone (expired, deleted).
    Gone,
    /// It would take the org's stored contexts beyond `max_bytes`.
    OverQuota,
}

/// Stores chunk `seq` of an upload in progress, counting it in the
/// context's size and keeping the upload alive for `ttl` more (a slow,
/// steady upload is never deleted mid-stream), unless the org's stored
/// contexts would exceed `max_bytes`.
pub async fn append_chunk(
    pool: &sqlx::PgPool,
    id: Uuid,
    seq: i32,
    data: &[u8],
    ttl: std::time::Duration,
    max_bytes: i64,
) -> Result<Appended, DbError> {
    let r = sqlx::query!(
        "WITH c AS (
             UPDATE build_contexts b
             SET size_bytes = b.size_bytes + octet_length($3::bytea),
                 expires_at = GREATEST(b.expires_at, now() + make_interval(secs => $4::float8))
             WHERE b.id = $1 AND b.state = 'uploading'
               AND (SELECT COALESCE(sum(o.size_bytes), 0)::BIGINT FROM build_contexts o
                    WHERE o.org_id = b.org_id
                      AND (o.deployment_id IS NOT NULL OR o.expires_at > now()))
                   + octet_length($3::bytea) <= $5::BIGINT
             RETURNING b.id)
         INSERT INTO build_context_chunks (context_id, seq, data) SELECT id, $2, $3::bytea FROM c",
        id,
        seq,
        data,
        ttl.as_secs_f64(),
        max_bytes,
    )
    .execute(pool)
    .await?;
    if r.rows_affected() == 1 {
        return Ok(Appended::Stored);
    }
    let alive: Option<String> = sqlx::query_scalar!(
        "SELECT state FROM build_contexts WHERE id = $1 AND state = 'uploading'",
        id
    )
    .fetch_optional(pool)
    .await?;
    Ok(if alive.is_some() {
        Appended::OverQuota
    } else {
        Appended::Gone
    })
}

/// Marks an upload complete. `false` when it is gone (expired meanwhile).
pub async fn finish<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    f: &Finished<'_>,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "UPDATE build_contexts SET state = 'ready', compression = $2, size_bytes = $3, sha256 = $4,
                files = $5, unpacked_bytes = $6
         WHERE id = $1 AND state = 'uploading'",
        id,
        f.compression,
        f.size_bytes,
        f.sha256,
        f.files,
        f.unpacked_bytes,
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Deletes a context (and its chunks).
pub async fn delete<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM build_contexts WHERE id = $1", id)
        .execute(e)
        .await?;
    Ok(())
}

/// A context by ID.
pub async fn get<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<Option<BuildContext>, DbError> {
    Ok(sqlx::query_as!(
        BuildContext,
        r#"SELECT id, org_id AS "org_id: OrgId", resource_id AS "resource_id: ResourceId",
                  uploaded_by AS "uploaded_by: UserId", uploaded_label, state, compression,
                  size_bytes, sha256, files, unpacked_bytes,
                  deployment_id AS "deployment_id: DeploymentId", server_ids,
                  created_at, expires_at
           FROM build_contexts WHERE id = $1"#,
        id
    )
    .fetch_optional(e)
    .await?)
}

/// Binds a ready, unexpired, unclaimed context of `resource` to the
/// deployment that builds it. `false` when it is not (any more) usable.
pub async fn claim<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    resource: ResourceId,
    deployment: DeploymentId,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "UPDATE build_contexts SET deployment_id = $3
         WHERE id = $1 AND resource_id = $2 AND state = 'ready' AND deployment_id IS NULL
           AND expires_at > now()",
        id,
        resource as ResourceId,
        deployment as DeploymentId,
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Allows `server` (a build server a deployment dispatches part of its
/// build to) to fetch the context the deployment claimed. Idempotent.
pub async fn grant<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    deployment: DeploymentId,
    server: ServerId,
) -> Result<bool, DbError> {
    let r = sqlx::query!(
        "UPDATE build_contexts
         SET server_ids = CASE WHEN $3 = ANY(server_ids) THEN server_ids
                               ELSE array_append(server_ids, $3) END
         WHERE id = $1 AND deployment_id = $2",
        id,
        deployment as DeploymentId,
        server as ServerId,
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// The context `server` may read for `deployment` while it builds: its
/// size, SHA-256 and the number of chunks. `None` without a grant.
pub async fn readable<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    deployment: DeploymentId,
    server: ServerId,
) -> Result<Option<(i64, String, i64)>, DbError> {
    let row = sqlx::query!(
        r#"SELECT c.size_bytes, c.sha256 AS "sha256!",
                  (SELECT count(*) FROM build_context_chunks k WHERE k.context_id = c.id) AS "chunks!"
           FROM build_contexts c JOIN deployments d ON d.id = c.deployment_id
           WHERE c.id = $1 AND c.deployment_id = $2 AND $3 = ANY(c.server_ids) AND c.state = 'ready'
             AND c.sha256 IS NOT NULL AND d.state IN ('queued', 'building')"#,
        id,
        deployment as DeploymentId,
        server as ServerId,
    )
    .fetch_optional(e)
    .await?;
    Ok(row.map(|r| (r.size_bytes, r.sha256, r.chunks)))
}

/// Chunk `seq` of a context.
pub async fn chunk<'e>(
    e: impl PgExecutor<'e>,
    id: Uuid,
    seq: i32,
) -> Result<Option<Vec<u8>>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT data FROM build_context_chunks WHERE context_id = $1 AND seq = $2",
        id,
        seq
    )
    .fetch_optional(e)
    .await?)
}

/// Deletes contexts whose deployment ended and unclaimed ones past their
/// expiry. Returns how many.
pub async fn expire<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    let r = sqlx::query!(
        "DELETE FROM build_contexts c
         WHERE (c.deployment_id IS NULL AND c.expires_at < now())
            OR EXISTS (SELECT 1 FROM deployments d WHERE d.id = c.deployment_id
                       AND d.state IN ('succeeded', 'failed', 'cancelled'))"
    )
    .execute(e)
    .await?;
    Ok(r.rows_affected())
}
