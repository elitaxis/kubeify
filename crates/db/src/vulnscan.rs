//! Image vulnerability scans: the policy, the latest scan per image digest
//! and the releases whose images are scanned.
//!
//! Thin and typed: scheduling, the agent command, events and the API live
//! in `kubeify-server` (`vulnscan`).

use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// The instance's scanning policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Scans run at all.
    pub enabled: bool,
    /// Every running image is scanned again this often.
    pub interval_hours: i32,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// The policy.
pub async fn policy<'e>(e: impl PgExecutor<'e>) -> Result<Policy, DbError> {
    Ok(sqlx::query_as!(
        Policy,
        "SELECT enabled, interval_hours, updated_at FROM vuln_scan_policy WHERE id = 1"
    )
    .fetch_one(e)
    .await?)
}

/// Replaces the policy.
pub async fn set_policy<'e>(
    e: impl PgExecutor<'e>,
    enabled: bool,
    interval_hours: i32,
    by: Option<Uuid>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE vuln_scan_policy SET enabled = $1, interval_hours = $2, updated_by = $3,
             updated_at = now() WHERE id = 1",
        enabled,
        interval_hours,
        by
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The latest scan of an image.
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    /// `sha256:…`.
    pub image_digest: String,
    /// Pinned reference.
    pub image_ref: String,
    /// Where it is scanned.
    pub server_id: Option<Uuid>,
    /// `pending`, `ok`, `unavailable`, `failed`.
    pub state: String,
    /// A scan is wanted since.
    pub requested_at: Option<OffsetDateTime>,
    /// Last scan.
    pub scanned_at: Option<OffsetDateTime>,
    /// Why it is unavailable or failed.
    pub error: Option<String>,
    /// Scanner version.
    pub scanner_version: Option<String>,
    /// When the vulnerability database was built.
    pub db_updated_at: Option<OffsetDateTime>,
    /// Critical.
    pub critical: i32,
    /// High.
    pub high: i32,
    /// Fixable critical.
    pub fixable_critical: i32,
    /// Fixable high.
    pub fixable_high: i32,
    /// The summary (JSON).
    pub summary: Value,
    /// Announced fingerprint.
    pub announced: Option<String>,
}

/// Scans of `digests` (missing ones are not returned).
pub async fn scans<'e>(e: impl PgExecutor<'e>, digests: &[String]) -> Result<Vec<Scan>, DbError> {
    Ok(sqlx::query_as!(
        Scan,
        "SELECT image_digest, image_ref, server_id, state, requested_at, scanned_at, error,
                scanner_version, db_updated_at, critical, high, fixable_critical, fixable_high,
                summary, announced
         FROM image_vuln_scans WHERE image_digest = ANY($1)",
        digests
    )
    .fetch_all(e)
    .await?)
}

/// Asks for a scan of an image on `server` (a new row, or the existing one
/// marked as wanted). With `only_if_older`, an image scanned after it is
/// left alone (scheduled rescans).
pub async fn request<'e>(
    e: impl PgExecutor<'e>,
    digest: &str,
    image_ref: &str,
    server: Uuid,
    only_if_older: Option<OffsetDateTime>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "INSERT INTO image_vuln_scans (image_digest, image_ref, server_id, requested_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (image_digest) DO UPDATE
             SET image_ref = EXCLUDED.image_ref, server_id = EXCLUDED.server_id,
                 requested_at = COALESCE(image_vuln_scans.requested_at, now())
             WHERE $4::timestamptz IS NULL
                OR image_vuln_scans.scanned_at IS NULL
                OR image_vuln_scans.scanned_at < $4",
        digest,
        image_ref,
        server,
        only_if_older
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Servers with wanted scans.
pub async fn servers_with_requests<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT DISTINCT server_id AS "server_id!" FROM image_vuln_scans
           WHERE requested_at IS NOT NULL AND server_id IS NOT NULL"#
    )
    .fetch_all(e)
    .await?)
}

/// The wanted scans of `server`, oldest request first.
pub async fn requested<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    limit: i64,
) -> Result<Vec<(String, String)>, DbError> {
    let rows = sqlx::query!(
        "SELECT image_digest, image_ref FROM image_vuln_scans
         WHERE server_id = $1 AND requested_at IS NOT NULL
         ORDER BY requested_at, image_digest LIMIT $2",
        server,
        limit
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.image_digest, r.image_ref))
        .collect())
}

/// A scan's outcome.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome<'a> {
    /// `ok`, `unavailable`, `failed`.
    pub state: &'a str,
    /// Why not `ok`.
    pub error: Option<&'a str>,
    /// Scanner version.
    pub scanner_version: Option<&'a str>,
    /// Database build time.
    pub db_updated_at: Option<OffsetDateTime>,
    /// Critical.
    pub critical: i32,
    /// High.
    pub high: i32,
    /// Fixable critical.
    pub fixable_critical: i32,
    /// Fixable high.
    pub fixable_high: i32,
    /// Summary JSON (`ok`; otherwise the previous one is kept).
    pub summary: Option<&'a Value>,
}

/// Stores a scan's outcome. The request is cleared unless a newer one
/// arrived after `started` (it scans again). An `unavailable` or `failed`
/// scan keeps the previous counts and summary (shown as last known).
pub async fn put_outcome<'e>(
    e: impl PgExecutor<'e>,
    digest: &str,
    started: OffsetDateTime,
    o: &Outcome<'_>,
) -> Result<(), DbError> {
    let ok = o.state == "ok";
    sqlx::query!(
        "UPDATE image_vuln_scans SET
             state = $2, error = $3, scanned_at = now(),
             scanner_version = COALESCE($4, scanner_version),
             db_updated_at = COALESCE($5, db_updated_at),
             critical = CASE WHEN $10 THEN $6 ELSE critical END,
             high = CASE WHEN $10 THEN $7 ELSE high END,
             fixable_critical = CASE WHEN $10 THEN $8 ELSE fixable_critical END,
             fixable_high = CASE WHEN $10 THEN $9 ELSE fixable_high END,
             summary = COALESCE($11, summary),
             requested_at = CASE WHEN requested_at <= $12 THEN NULL ELSE requested_at END
         WHERE image_digest = $1",
        digest,
        o.state,
        o.error,
        o.scanner_version,
        o.db_updated_at,
        o.critical,
        o.high,
        o.fixable_critical,
        o.fixable_high,
        ok,
        o.summary,
        started
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the announced fingerprint; true when it changed.
pub async fn set_announced<'e>(
    e: impl PgExecutor<'e>,
    digest: &str,
    fingerprint: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE image_vuln_scans SET announced = $2
         WHERE image_digest = $1 AND announced IS DISTINCT FROM $2",
        digest,
        fingerprint
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Deletes scans of images no current release runs, `older_than` after
/// they were last scanned (or created). Returns how many.
pub async fn delete_stale<'e>(
    e: impl PgExecutor<'e>,
    current: &[String],
    older_than: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM image_vuln_scans
         WHERE NOT (image_digest = ANY($1))
           AND COALESCE(scanned_at, created_at) < $2",
        current,
        older_than
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// A resource's current release.
#[derive(Debug, Clone, PartialEq)]
pub struct CurrentRelease {
    /// Resource.
    pub resource_id: Uuid,
    /// Its slug.
    pub slug: String,
    /// Org.
    pub org_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// The release.
    pub deployment_id: Uuid,
    /// The server it runs on.
    pub server_id: Uuid,
    /// Pinned main image (`repo@sha256:…`).
    pub image_digest: Option<String>,
    /// Snapshot (compose services carry their own images).
    pub config: Value,
}

/// Current releases of live resources, optionally of one environment or
/// one resource.
pub async fn current_releases<'e>(
    e: impl PgExecutor<'e>,
    environment: Option<Uuid>,
    resource: Option<Uuid>,
) -> Result<Vec<CurrentRelease>, DbError> {
    Ok(sqlx::query_as!(
        CurrentRelease,
        r#"SELECT r.id AS resource_id, r.slug, r.org_id, r.project_id, r.environment_id,
                  d.id AS deployment_id, d.server_id, d.image_digest, d.config
           FROM resources r
           JOIN deployments d ON d.id = r.current_deployment_id
           WHERE r.deleted_at IS NULL
             AND ($1::uuid IS NULL OR r.environment_id = $1)
             AND ($2::uuid IS NULL OR r.id = $2)
           ORDER BY r.slug, r.id"#,
        environment,
        resource
    )
    .fetch_all(e)
    .await?)
}
