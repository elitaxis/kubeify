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

/// The latest scan of an image on one platform.
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    /// `sha256:…` (the reference's digest; an index digest names a
    /// different image per platform).
    pub image_digest: String,
    /// `servers.arch` of the servers that run it.
    pub arch: String,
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
    /// The local image ID the agent scanned.
    pub image_id: Option<String>,
    /// Its platform (`linux/amd64`).
    pub platform: Option<String>,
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

/// Scans of `digests` on `arch` (missing ones are not returned).
pub async fn scans<'e>(
    e: impl PgExecutor<'e>,
    arch: &str,
    digests: &[String],
) -> Result<Vec<Scan>, DbError> {
    Ok(sqlx::query_as!(
        Scan,
        "SELECT image_digest, arch, image_ref, server_id, state, requested_at, scanned_at,
                image_id, platform, error, scanner_version, db_updated_at, critical, high,
                fixable_critical, fixable_high, summary, announced
         FROM image_vuln_scans WHERE arch = $1 AND image_digest = ANY($2)",
        arch,
        digests
    )
    .fetch_all(e)
    .await?)
}

/// Asks for a scan of an image as `server` runs it (a new row for the
/// server's architecture, or the existing one marked as wanted). With
/// `only_if_older`, an image scanned after it is left alone (scheduled
/// rescans).
pub async fn request<'e>(
    e: impl PgExecutor<'e>,
    digest: &str,
    image_ref: &str,
    server: Uuid,
    only_if_older: Option<OffsetDateTime>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "INSERT INTO image_vuln_scans (image_digest, arch, image_ref, server_id, requested_at)
         SELECT $1, s.arch, $2, s.id, now() FROM servers s WHERE s.id = $3
         ON CONFLICT (image_digest, arch) DO UPDATE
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

/// One wanted scan of a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// `sha256:…`.
    pub image_digest: String,
    /// The architecture it is scanned for.
    pub arch: String,
    /// Pinned reference.
    pub image_ref: String,
}

/// A claimed batch: the wanted scans one agent command runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// Stable while the batch is the same (also across leaders): the
    /// command's idempotency key.
    pub id: Uuid,
    /// The scans, oldest request first.
    pub items: Vec<Wanted>,
}

/// Claims the next batch of wanted scans of `server` (oldest request
/// first). The rows keep the batch ID until their outcome is stored, so
/// the same rows give the same ID (a new leader resumes the command); any
/// other set of rows gets a new one.
pub async fn claim_batch(
    conn: &mut sqlx::PgConnection,
    server: Uuid,
    limit: i64,
) -> Result<Option<Batch>, DbError> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let rows = sqlx::query!(
        "SELECT image_digest, arch, image_ref, batch_id FROM image_vuln_scans
         WHERE server_id = $1 AND requested_at IS NOT NULL
         ORDER BY requested_at, image_digest, arch LIMIT $2
         FOR UPDATE",
        server,
        limit
    )
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let digests: Vec<String> = rows.iter().map(|r| r.image_digest.clone()).collect();
    let arches: Vec<String> = rows.iter().map(|r| r.arch.clone()).collect();
    let same = match rows[0].batch_id {
        Some(b) if rows.iter().all(|r| r.batch_id == Some(b)) => {
            let members = sqlx::query_scalar!(
                r#"SELECT count(*) AS "n!" FROM image_vuln_scans WHERE batch_id = $1"#,
                b
            )
            .fetch_one(&mut *tx)
            .await?;
            (usize::try_from(members).unwrap_or(0) == rows.len()).then_some(b)
        }
        _ => None,
    };
    let id = match same {
        Some(b) => b,
        None => {
            let b = Uuid::now_v7();
            sqlx::query!(
                "UPDATE image_vuln_scans SET batch_id = $1
                 WHERE (image_digest, arch) IN (SELECT * FROM unnest($2::text[], $3::text[]))",
                b,
                &digests,
                &arches
            )
            .execute(&mut *tx)
            .await?;
            b
        }
    };
    tx.commit().await?;
    Ok(Some(Batch {
        id,
        items: rows
            .into_iter()
            .map(|r| Wanted {
                image_digest: r.image_digest,
                arch: r.arch,
                image_ref: r.image_ref,
            })
            .collect(),
    }))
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
    /// The local image ID scanned (`ok`).
    pub image_id: Option<&'a str>,
    /// Its platform (`ok`).
    pub platform: Option<&'a str>,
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

/// Stores a scan's outcome and releases its batch claim. The request is
/// cleared unless a newer one arrived after `started` (it scans again). An
/// `unavailable` or `failed` scan keeps the previous counts and summary
/// (shown as last known).
pub async fn put_outcome<'e>(
    e: impl PgExecutor<'e>,
    digest: &str,
    arch: &str,
    started: OffsetDateTime,
    o: &Outcome<'_>,
) -> Result<(), DbError> {
    let ok = o.state == "ok";
    sqlx::query!(
        "UPDATE image_vuln_scans SET
             state = $3, error = $4, scanned_at = now(), batch_id = NULL,
             scanner_version = COALESCE($5, scanner_version),
             db_updated_at = COALESCE($6, db_updated_at),
             critical = CASE WHEN $11 THEN $7 ELSE critical END,
             high = CASE WHEN $11 THEN $8 ELSE high END,
             fixable_critical = CASE WHEN $11 THEN $9 ELSE fixable_critical END,
             fixable_high = CASE WHEN $11 THEN $10 ELSE fixable_high END,
             summary = COALESCE($12, summary),
             image_id = CASE WHEN $11 THEN $14 ELSE image_id END,
             platform = CASE WHEN $11 THEN $15 ELSE platform END,
             requested_at = CASE WHEN requested_at <= $13 THEN NULL ELSE requested_at END
         WHERE image_digest = $1 AND arch = $2",
        digest,
        arch,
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
        started,
        o.image_id,
        o.platform
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the announced fingerprint; true when it changed.
pub async fn set_announced<'e>(
    e: impl PgExecutor<'e>,
    digest: &str,
    arch: &str,
    fingerprint: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "UPDATE image_vuln_scans SET announced = $3
         WHERE image_digest = $1 AND arch = $2 AND announced IS DISTINCT FROM $3",
        digest,
        arch,
        fingerprint
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Deletes scans of images no current release runs (`current`: digest and
/// architecture pairs), `older_than` after they were last scanned (or
/// created). Returns how many.
pub async fn delete_stale<'e>(
    e: impl PgExecutor<'e>,
    current: &[(String, String)],
    older_than: OffsetDateTime,
) -> Result<u64, DbError> {
    let (digests, arches): (Vec<String>, Vec<String>) = current.iter().cloned().unzip();
    Ok(sqlx::query!(
        "DELETE FROM image_vuln_scans v
         WHERE NOT EXISTS (SELECT 1 FROM unnest($1::text[], $2::text[]) AS c (digest, arch)
                           WHERE c.digest = v.image_digest AND c.arch = v.arch)
           AND COALESCE(v.scanned_at, v.created_at) < $3",
        &digests,
        &arches,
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
    /// That server's architecture (`servers.arch`): which platform's
    /// image of a multi-platform digest it runs.
    pub arch: String,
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
                  d.id AS deployment_id, d.server_id, COALESCE(s.arch, '') AS "arch!",
                  d.image_digest, d.config
           FROM resources r
           JOIN deployments d ON d.id = r.current_deployment_id
           LEFT JOIN servers s ON s.id = d.server_id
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

/// Fixable critical and high vulnerabilities of a resource's current
/// release, summed over its distinct images (as its server's platform
/// runs them; latest scans that finished).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exposure {
    /// Resource.
    pub resource_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Server the release runs on.
    pub server_id: Uuid,
    /// Fixable critical.
    pub fixable_critical: i64,
    /// Fixable high.
    pub fixable_high: i64,
}

/// The live resources of `org` (optionally of one environment) whose
/// current release has fixable critical or high vulnerabilities. Docker
/// releases only (Kubernetes releases are not scanned). The images of a
/// release are its compose services' when it has any, else its main
/// image (see `kubeify_server::vulnscan::release_images`).
pub async fn exposures<'e>(
    e: impl PgExecutor<'e>,
    org: Uuid,
    environment: Option<Uuid>,
) -> Result<Vec<Exposure>, DbError> {
    Ok(sqlx::query_as!(
        Exposure,
        r#"WITH rel AS (
               SELECT r.id AS resource_id, r.project_id, r.environment_id, d.server_id,
                      COALESCE(s.arch, '') AS arch, d.image_digest, d.config
               FROM resources r
               JOIN deployments d ON d.id = r.current_deployment_id
               LEFT JOIN servers s ON s.id = d.server_id
               WHERE r.org_id = $1 AND r.deleted_at IS NULL
                 AND ($2::uuid IS NULL OR r.environment_id = $2)
                 AND COALESCE(d.config -> 'kubernetes', 'null'::jsonb) = 'null'::jsonb
           ),
           refs AS (
               SELECT rel.resource_id, rel.arch, svc ->> 'image' AS ref
               FROM rel, jsonb_array_elements(rel.config -> 'compose' -> 'services') AS svc
               WHERE jsonb_typeof(rel.config -> 'compose' -> 'services') = 'array'
               UNION ALL
               SELECT rel.resource_id, rel.arch, rel.image_digest
               FROM rel
               WHERE jsonb_typeof(rel.config -> 'compose' -> 'services') IS DISTINCT FROM 'array'
                  OR jsonb_array_length(rel.config -> 'compose' -> 'services') = 0
           ),
           imgs AS (
               SELECT DISTINCT resource_id, arch,
                      substring(ref FROM '@(sha256:[0-9a-f]{64})$') AS digest
               FROM refs
           ),
           sums AS (
               SELECT i.resource_id, SUM(v.fixable_critical)::bigint AS critical,
                      SUM(v.fixable_high)::bigint AS high
               FROM imgs i
               JOIN image_vuln_scans v
                 ON v.image_digest = i.digest AND v.arch = i.arch AND v.scanned_at IS NOT NULL
               GROUP BY i.resource_id
           )
           SELECT rel.resource_id AS "resource_id!", rel.project_id AS "project_id!",
                  rel.environment_id AS "environment_id!", rel.server_id AS "server_id!",
                  sums.critical AS "fixable_critical!", sums.high AS "fixable_high!"
           FROM rel JOIN sums ON sums.resource_id = rel.resource_id
           WHERE sums.critical + sums.high > 0
           ORDER BY rel.resource_id"#,
        org,
        environment
    )
    .fetch_all(e)
    .await?)
}
