//! Image vulnerability scans: the policy, the images each server runs
//! (requests, batches, outcomes), the results per platform image and the
//! releases whose images are scanned.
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

/// An image as one server runs it, with its latest scan's outcome and
/// the results of the platform image that scan found.
#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    /// `sha256:…` (the reference's digest; an index digest names a
    /// different image per platform).
    pub image_digest: String,
    /// The server that runs it.
    pub server_id: Uuid,
    /// Pinned reference.
    pub image_ref: String,
    /// `pending`, `ok`, `unavailable`, `failed` (the latest scan).
    pub state: String,
    /// Why not `ok`, as a code (`agent_outdated`, `server_offline`).
    pub reason: Option<String>,
    /// Why it is unavailable or failed.
    pub error: Option<String>,
    /// A scan is wanted since.
    pub requested_at: Option<OffsetDateTime>,
    /// The platform image of the latest successful scan (manifest digest
    /// or image ID).
    pub scan_key: Option<String>,
    /// Its platform (`linux/arm64/v8`).
    pub platform: Option<String>,
    /// When it was scanned.
    pub scanned_at: Option<OffsetDateTime>,
    /// Scanner version.
    pub scanner_version: Option<String>,
    /// When the vulnerability database was built.
    pub db_updated_at: Option<OffsetDateTime>,
    /// The summary (JSON; `{}` before the first successful scan).
    pub summary: Value,
}

/// The images `digests` as `server` runs them (missing ones are not
/// returned).
pub async fn scans<'e>(
    e: impl PgExecutor<'e>,
    server: Uuid,
    digests: &[String],
) -> Result<Vec<Scan>, DbError> {
    Ok(sqlx::query_as!(
        Scan,
        r#"SELECT t.image_digest, t.server_id, t.image_ref, t.state, t.reason, t.error,
                  t.requested_at, t.scan_key, v.platform AS "platform?",
                  v.scanned_at AS "scanned_at?", v.scanner_version AS "scanner_version?",
                  v.db_updated_at AS "db_updated_at?",
                  COALESCE(v.summary, '{}'::jsonb) AS "summary!"
           FROM image_scan_targets t
           LEFT JOIN image_vuln_scans v ON v.scan_key = t.scan_key
           WHERE t.server_id = $1 AND t.image_digest = ANY($2)"#,
        server,
        digests
    )
    .fetch_all(e)
    .await?)
}

/// Asks for a scan of an image as `server` runs it. A new request (or one
/// under another reference) starts a new generation: a batch claimed
/// before only clears the generation it claimed. With `only_if_older`, an
/// image whose latest scan was after it is left alone (scheduled
/// rescans).
pub async fn request<'e>(
    e: impl PgExecutor<'e>,
    digest: &str,
    image_ref: &str,
    server: Uuid,
    only_if_older: Option<OffsetDateTime>,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "INSERT INTO image_scan_targets AS t (image_digest, server_id, image_ref, arch,
                                             requested_at, generation)
         SELECT $1, s.id, $2, s.arch, now(), 1 FROM servers s WHERE s.id = $3
         ON CONFLICT (image_digest, server_id) DO UPDATE
             SET image_ref = EXCLUDED.image_ref, arch = EXCLUDED.arch,
                 generation = CASE
                     WHEN t.requested_at IS NULL OR t.image_ref <> EXCLUDED.image_ref
                         THEN t.generation + 1
                     ELSE t.generation END,
                 requested_at = COALESCE(t.requested_at, now())
             WHERE $4::timestamptz IS NULL
                OR t.attempted_at IS NULL
                OR t.attempted_at < $4",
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

/// Servers with wanted scans or a batch to resume.
pub async fn servers_with_requests<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT server_id AS "server_id!" FROM image_scan_targets
           WHERE requested_at IS NOT NULL
           UNION
           SELECT server_id FROM image_scan_batches"#
    )
    .fetch_all(e)
    .await?)
}

/// One member of a batch, as claimed (immutable).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Wanted {
    /// `sha256:…`.
    pub image_digest: String,
    /// The pinned reference the command scans.
    pub image_ref: String,
    /// The request generation claimed.
    pub generation: i64,
}

/// A claimed batch: the wanted scans one agent command runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// The command's idempotency key (also across leaders).
    pub id: Uuid,
    /// The members, oldest request first, as claimed.
    pub items: Vec<Wanted>,
}

/// The batch of `server` to run: the one claimed earlier and not finished
/// (a new leader resumes the same command with the same members), else a
/// new one of its oldest wanted scans.
pub async fn claim_batch(
    conn: &mut sqlx::PgConnection,
    server: Uuid,
    limit: i64,
) -> Result<Option<Batch>, DbError> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    // Serializes claims of one server (a leader handing over).
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('image_scan_batch:' || $1::uuid::text, 0))",
        server
    )
    .fetch_one(&mut *tx)
    .await?;
    let open = sqlx::query!(
        "SELECT id, members FROM image_scan_batches WHERE server_id = $1
         ORDER BY created_at, id LIMIT 1",
        server
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(b) = open {
        tx.commit().await?;
        let items: Vec<Wanted> = serde_json::from_value(b.members)
            .map_err(|e| DbError::Decode(format!("scan batch {}: {e}", b.id)))?;
        return Ok(Some(Batch { id: b.id, items }));
    }
    let rows = sqlx::query!(
        "SELECT image_digest, image_ref, generation FROM image_scan_targets
         WHERE server_id = $1 AND requested_at IS NOT NULL
         ORDER BY requested_at, image_digest LIMIT $2
         FOR UPDATE",
        server,
        limit
    )
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let items: Vec<Wanted> = rows
        .into_iter()
        .map(|r| Wanted {
            image_digest: r.image_digest,
            image_ref: r.image_ref,
            generation: r.generation,
        })
        .collect();
    let id = Uuid::now_v7();
    let members =
        serde_json::to_value(&items).map_err(|e| DbError::Decode(format!("scan batch: {e}")))?;
    sqlx::query!(
        "INSERT INTO image_scan_batches (id, server_id, members) VALUES ($1, $2, $3)",
        id,
        server,
        members
    )
    .execute(&mut *tx)
    .await?;
    let digests: Vec<String> = items.iter().map(|w| w.image_digest.clone()).collect();
    sqlx::query!(
        "UPDATE image_scan_targets SET batch_id = $1
         WHERE server_id = $2 AND image_digest = ANY($3)",
        id,
        server,
        &digests
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(Batch { id, items }))
}

/// Ends a batch once every member's outcome is stored.
pub async fn end_batch<'e>(e: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM image_scan_batches WHERE id = $1", id)
        .execute(e)
        .await?;
    Ok(())
}

/// What a successful scan found: the platform image and its results.
#[derive(Debug, Clone, PartialEq)]
pub struct Found<'a> {
    /// The platform manifest digest, or the image ID (`key_kind`).
    pub scan_key: &'a str,
    /// `manifest` or `image_id`.
    pub key_kind: &'a str,
    /// `linux/arm64/v8`.
    pub platform: &'a str,
    /// The local image ID.
    pub image_id: &'a str,
    /// Critical.
    pub critical: i32,
    /// High.
    pub high: i32,
    /// Fixable critical.
    pub fixable_critical: i32,
    /// Fixable high.
    pub fixable_high: i32,
    /// Summary JSON.
    pub summary: &'a Value,
}

/// A scan's outcome.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome<'a> {
    /// `ok`, `unavailable`, `failed`.
    pub state: &'a str,
    /// Why not `ok`, as a code.
    pub reason: Option<&'a str>,
    /// Why not `ok`.
    pub error: Option<&'a str>,
    /// Scanner version.
    pub scanner_version: Option<&'a str>,
    /// Database build time.
    pub db_updated_at: Option<OffsetDateTime>,
    /// `ok`: what was scanned (results keyed by it).
    pub found: Option<Found<'a>>,
}

/// Stores the outcome of batch `batch`'s member `w` on `server`. The
/// results of an `ok` scan replace those of its platform image, unless
/// they were made with an older vulnerability database than the stored
/// ones (Sol R4 L6: another server's scanner may lag behind; results of
/// an unknown database age never replace dated ones). The request is
/// cleared only when it is still the generation the batch claimed (a
/// newer request scans again). An `unavailable` or `failed` scan keeps the
/// previous results (shown as last known). Returns whether an `ok` scan's
/// results were stored (`false` for an older database's, and for any
/// outcome that is not `ok`).
pub async fn put_outcome(
    conn: &mut sqlx::PgConnection,
    server: Uuid,
    batch: Uuid,
    w: &Wanted,
    o: &Outcome<'_>,
) -> Result<bool, DbError> {
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let mut accepted = false;
    if let Some(f) = &o.found {
        accepted = sqlx::query!(
            "INSERT INTO image_vuln_scans AS v (scan_key, key_kind, platform, image_id,
                 scanned_at, scanner_version, db_updated_at, critical, high,
                 fixable_critical, fixable_high, summary)
             VALUES ($1, $2, $3, $4, now(), $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (scan_key) DO UPDATE
                 SET key_kind = EXCLUDED.key_kind, platform = EXCLUDED.platform,
                     image_id = EXCLUDED.image_id, scanned_at = now(),
                     scanner_version = COALESCE(EXCLUDED.scanner_version, v.scanner_version),
                     db_updated_at = COALESCE(EXCLUDED.db_updated_at, v.db_updated_at),
                     critical = EXCLUDED.critical, high = EXCLUDED.high,
                     fixable_critical = EXCLUDED.fixable_critical,
                     fixable_high = EXCLUDED.fixable_high, summary = EXCLUDED.summary
               WHERE v.db_updated_at IS NULL
                  OR EXCLUDED.db_updated_at >= v.db_updated_at",
            f.scan_key,
            f.key_kind,
            f.platform,
            f.image_id,
            o.scanner_version,
            o.db_updated_at,
            f.critical,
            f.high,
            f.fixable_critical,
            f.fixable_high,
            f.summary
        )
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
    }
    sqlx::query!(
        "UPDATE image_scan_targets SET
             state = $4, reason = $5, error = $6, attempted_at = now(),
             scan_key = COALESCE($7, scan_key),
             requested_at = CASE WHEN generation = $8 THEN NULL ELSE requested_at END,
             batch_id = CASE WHEN batch_id = $3 THEN NULL ELSE batch_id END
         WHERE server_id = $1 AND image_digest = $2",
        server,
        w.image_digest,
        batch,
        o.state,
        o.reason,
        o.error,
        o.found.as_ref().map(|f| f.scan_key),
        w.generation
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(accepted)
}

/// Records that `resource` was told of the fixable findings `fingerprint`
/// of the platform image `scan_key`; true when that is news to it (a first
/// announcement, or other findings than it was last told of).
pub async fn claim_announcement<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    scan_key: &str,
    fingerprint: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query!(
        "INSERT INTO image_vuln_announcements AS a (resource_id, scan_key, fingerprint)
         VALUES ($1, $2, $3)
         ON CONFLICT (resource_id, scan_key) DO UPDATE
            SET fingerprint = EXCLUDED.fingerprint, announced_at = now()
          WHERE a.fingerprint IS DISTINCT FROM EXCLUDED.fingerprint",
        resource,
        scan_key,
        fingerprint
    )
    .execute(e)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// A scan of `scan_key` found no fixable critical/high findings: every
/// resource hears of the next ones again.
pub async fn clear_announcements<'e>(
    e: impl PgExecutor<'e>,
    scan_key: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE image_vuln_announcements SET fingerprint = '', announced_at = now()
         WHERE scan_key = $1 AND fingerprint <> ''",
        scan_key
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The stored results' summary of the platform image `scan_key` (the
/// accepted ones, see [`put_outcome`]), if it was ever scanned.
pub async fn stored_summary<'e>(
    e: impl PgExecutor<'e>,
    scan_key: &str,
) -> Result<Option<Value>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT summary FROM image_vuln_scans WHERE scan_key = $1",
        scan_key
    )
    .fetch_optional(e)
    .await?)
}

/// The images (digest and server) whose latest successful scan found the
/// platform image `scan_key`.
pub async fn targets_of<'e>(
    e: impl PgExecutor<'e>,
    scan_key: &str,
) -> Result<Vec<(String, Uuid)>, DbError> {
    Ok(sqlx::query!(
        "SELECT image_digest, server_id FROM image_scan_targets WHERE scan_key = $1",
        scan_key
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.image_digest, r.server_id))
    .collect())
}

/// Deletes images no current release runs (`current`: digest and server
/// pairs) `older_than` after their latest scan (or request), then results
/// no image points at. Returns how many images.
pub async fn delete_stale(
    conn: &mut sqlx::PgConnection,
    current: &[(String, Uuid)],
    older_than: OffsetDateTime,
) -> Result<u64, DbError> {
    let (digests, servers): (Vec<String>, Vec<Uuid>) = current.iter().cloned().unzip();
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let n = sqlx::query!(
        "DELETE FROM image_scan_targets t
         WHERE NOT EXISTS (SELECT 1 FROM unnest($1::text[], $2::uuid[]) AS c (digest, server)
                           WHERE c.digest = t.image_digest AND c.server = t.server_id)
           AND t.batch_id IS NULL
           AND COALESCE(t.attempted_at, t.created_at) < $3",
        &digests,
        &servers,
        older_than
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query!(
        "DELETE FROM image_vuln_scans v
         WHERE NOT EXISTS (SELECT 1 FROM image_scan_targets t WHERE t.scan_key = v.scan_key)
           AND v.scanned_at < $1",
        older_than
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(n)
}

/// A resource's current release.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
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

/// A pass only needs repositories with running deployments. An installation
/// can grant access to thousands of other repositories. The caller checks
/// each repository's latest policy again before publishing.
pub async fn remediation_targets<'e>(
    e: impl PgExecutor<'e>,
    bootstrap: &[(Uuid, i64)],
) -> Result<Vec<(Uuid, i64)>, DbError> {
    let (installations, repositories): (Vec<_>, Vec<_>) = bootstrap.iter().copied().unzip();
    Ok(sqlx::query_as(
        "WITH configured AS (
             SELECT installation_ref, default_enabled, included, excluded
             FROM github_remediation_policies
             WHERE default_enabled OR cardinality(included) > 0
             UNION ALL
             SELECT b.installation_ref, false, array_agg(b.repo), '{}'::bigint[]
             FROM unnest($1::uuid[], $2::bigint[]) b(installation_ref, repo)
             WHERE NOT EXISTS (SELECT 1 FROM github_remediation_policies p
                               WHERE p.installation_ref = b.installation_ref)
             GROUP BY b.installation_ref
         )
         SELECT DISTINCT i.id, gr.repository_id
         FROM configured c
         JOIN github_installations i ON i.id = c.installation_ref AND NOT i.suspended
         JOIN resources r ON r.org_id = i.org_id AND r.deleted_at IS NULL
         JOIN deployments d ON d.id = r.current_deployment_id AND d.resource_id = r.id
         JOIN github_repositories gr ON gr.installation_ref = i.id
             AND gr.repository_id::text = d.config #>> '{source,repository,repository_id}'
         WHERE r.desired_state = 'running' AND NOT gr.archived
           AND d.config #>> '{source,repository,installation_id}' = i.id::text
           AND (c.default_enabled OR gr.repository_id = ANY(c.included))
           AND gr.repository_id <> ALL(c.excluded)
         ORDER BY i.id, gr.repository_id",
    )
    .bind(installations)
    .bind(repositories)
    .fetch_all(e)
    .await?)
}

/// Current releases of `org`'s live, running resources whose snapshot was
/// built from the GitHub repository `repository_id`, still named
/// `full_name`, of `installation`. Never pull request previews.
pub async fn releases_of_repository<'e>(
    e: impl PgExecutor<'e>,
    org: Uuid,
    installation: Uuid,
    repository_id: i64,
    full_name: &str,
) -> Result<Vec<CurrentRelease>, DbError> {
    Ok(sqlx::query_as::<_, CurrentRelease>(
        "SELECT r.id AS resource_id, r.slug, r.org_id, r.project_id, r.environment_id,
                d.id AS deployment_id, d.server_id, COALESCE(s.arch, '') AS arch,
                d.image_digest, d.config
         FROM resources r
         JOIN deployments d ON d.id = r.current_deployment_id AND d.resource_id = r.id
         JOIN environments e ON e.id = r.environment_id AND e.deleted_at IS NULL
         JOIN projects p ON p.id = r.project_id AND p.deleted_at IS NULL
         LEFT JOIN servers s ON s.id = d.server_id
         WHERE r.org_id = $1 AND r.deleted_at IS NULL AND r.desired_state = 'running'
           AND d.config ->> 'upload' IS NULL
           AND d.config #>> '{source,repository,type}' = 'github'
           AND d.config #>> '{source,repository,installation_id}' = $2::uuid::text
           AND d.config #>> '{source,repository,repository_id}' = $3::bigint::text
           AND lower(d.config #>> '{source,repository,repository}') = lower($4)
           AND d.config #>> '{origin,kind}' IS DISTINCT FROM 'pull_request'
           AND NOT EXISTS (SELECT 1 FROM github_preview_environments m
                           WHERE m.environment_id = r.environment_id)
         ORDER BY r.id",
    )
    .bind(org)
    .bind(installation)
    .bind(repository_id)
    .bind(full_name)
    .fetch_all(e)
    .await?)
}

/// Fixable critical and high vulnerabilities of a resource's current
/// release, summed over its distinct images (as its server runs them: the
/// results of the platform image its latest successful scan found).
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
                      d.image_digest, d.config
               FROM resources r
               JOIN deployments d ON d.id = r.current_deployment_id
               WHERE r.org_id = $1 AND r.deleted_at IS NULL
                 AND ($2::uuid IS NULL OR r.environment_id = $2)
                 AND COALESCE(d.config -> 'kubernetes', 'null'::jsonb) = 'null'::jsonb
           ),
           refs AS (
               SELECT rel.resource_id, rel.server_id, svc ->> 'image' AS ref
               FROM rel, jsonb_array_elements(rel.config -> 'compose' -> 'services') AS svc
               WHERE jsonb_typeof(rel.config -> 'compose' -> 'services') = 'array'
               UNION ALL
               SELECT rel.resource_id, rel.server_id, rel.image_digest
               FROM rel
               WHERE jsonb_typeof(rel.config -> 'compose' -> 'services') IS DISTINCT FROM 'array'
                  OR jsonb_array_length(rel.config -> 'compose' -> 'services') = 0
           ),
           imgs AS (
               SELECT DISTINCT resource_id, server_id,
                      substring(ref FROM '@(sha256:[0-9a-f]{64})$') AS digest
               FROM refs
           ),
           sums AS (
               SELECT i.resource_id, SUM(v.fixable_critical)::bigint AS critical,
                      SUM(v.fixable_high)::bigint AS high
               FROM imgs i
               JOIN image_scan_targets t
                 ON t.image_digest = i.digest AND t.server_id = i.server_id
               JOIN image_vuln_scans v ON v.scan_key = t.scan_key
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
