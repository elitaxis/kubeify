//! Shared build cache entries and build insights (decision n87).

use serde_json::Value;
use sqlx::{PgExecutor, PgPool};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::DbError;

// ------------------------------------------------------------ cache entries

/// One build cache (a resource's image on one branch and architecture, in
/// one place).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub id: Uuid,
    pub org_id: Uuid,
    pub resource_id: Uuid,
    pub component: String,
    pub branch: String,
    pub branch_key: String,
    pub arch: String,
    /// `local` or `registry`.
    pub backend: String,
    /// Local: the build server holding it.
    pub server_id: Option<Uuid>,
    /// Local: the directory key; registry: `registry/repository:tag`.
    pub location: String,
    pub registry: String,
    /// `managed` or `external` (registry entries).
    pub registry_kind: String,
    pub repository: String,
    pub tag: String,
    pub untrusted: bool,
    pub size_bytes: i64,
    pub builds: i32,
    pub hits: i32,
    pub cached_steps: i64,
    pub total_steps: i64,
    pub created_at: OffsetDateTime,
    pub last_used_at: OffsetDateTime,
    pub evicted_at: Option<OffsetDateTime>,
}

/// What a build did with one cache entry.
#[derive(Debug, Clone)]
pub struct CacheUse<'a> {
    pub org_id: Uuid,
    pub resource_id: Uuid,
    pub component: &'a str,
    pub branch: &'a str,
    pub branch_key: &'a str,
    pub arch: &'a str,
    pub backend: &'a str,
    pub server_id: Option<Uuid>,
    pub location: &'a str,
    pub registry: &'a str,
    pub registry_kind: &'a str,
    pub repository: &'a str,
    pub tag: &'a str,
    pub untrusted: bool,
    /// Bytes (0: unknown, the stored size is kept).
    pub size_bytes: i64,
    /// The build imported a cache.
    pub hit: bool,
    pub cached_steps: i64,
    pub total_steps: i64,
    /// The cache was written: the entry exists (again) from now on.
    pub exported: bool,
}

/// Records a build's use of its cache entry: created or revived when it
/// was written, else only counted (when it still exists). Returns the
/// entry's ID when there is one.
pub async fn record_cache_use<'e>(
    e: impl PgExecutor<'e>,
    u: &CacheUse<'_>,
) -> Result<Option<Uuid>, DbError> {
    if u.exported {
        return Ok(Some(
            sqlx::query_scalar!(
                r#"INSERT INTO build_cache_entries AS c
                     (id, org_id, resource_id, component, branch, branch_key, arch, backend,
                      server_id, location, registry, registry_kind, repository, tag, untrusted,
                      size_bytes, builds, hits, cached_steps, total_steps)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                           $16, 1, $17, $18, $19)
                   ON CONFLICT (resource_id, component, backend, location,
                                COALESCE(server_id, '00000000-0000-0000-0000-000000000000'::uuid))
                   DO UPDATE SET branch = EXCLUDED.branch,
                       size_bytes = CASE WHEN EXCLUDED.size_bytes > 0 THEN EXCLUDED.size_bytes
                                         ELSE c.size_bytes END,
                       builds = c.builds + 1, hits = c.hits + EXCLUDED.hits,
                       cached_steps = c.cached_steps + EXCLUDED.cached_steps,
                       total_steps = c.total_steps + EXCLUDED.total_steps,
                       last_used_at = now(), evicted_at = NULL
                   RETURNING id"#,
                Uuid::now_v7(),
                u.org_id,
                u.resource_id,
                u.component,
                u.branch,
                u.branch_key,
                u.arch,
                u.backend,
                u.server_id,
                u.location,
                u.registry,
                u.registry_kind,
                u.repository,
                u.tag,
                u.untrusted,
                u.size_bytes,
                i32::from(u.hit),
                u.cached_steps,
                u.total_steps,
            )
            .fetch_one(e)
            .await?,
        ));
    }
    Ok(sqlx::query_scalar!(
        r#"UPDATE build_cache_entries
           SET builds = builds + 1, hits = hits + $6, cached_steps = cached_steps + $7,
               total_steps = total_steps + $8, last_used_at = now()
           WHERE resource_id = $1 AND component = $2 AND backend = $3 AND location = $4
             AND server_id IS NOT DISTINCT FROM $5 AND evicted_at IS NULL
           RETURNING id"#,
        u.resource_id,
        u.component,
        u.backend,
        u.location,
        u.server_id,
        i32::from(u.hit),
        u.cached_steps,
        u.total_steps,
    )
    .fetch_optional(e)
    .await?)
}

/// A resource's live (not evicted) cache entries, most recently used first.
pub async fn live_entries<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<Vec<CacheEntry>, DbError> {
    Ok(sqlx::query_as!(
        CacheEntry,
        r#"SELECT id, org_id, resource_id, component, branch, branch_key, arch, backend,
                  server_id, location, registry, registry_kind, repository, tag, untrusted,
                  size_bytes, builds, hits, cached_steps, total_steps, created_at,
                  last_used_at, evicted_at
           FROM build_cache_entries WHERE resource_id = $1 AND evicted_at IS NULL
           ORDER BY last_used_at DESC, id"#,
        resource,
    )
    .fetch_all(e)
    .await?)
}

/// Marks entries evicted (never imported again; registry tags are deleted
/// by the next registry garbage collection). Returns how many changed.
pub async fn evict<'e>(e: impl PgExecutor<'e>, ids: &[Uuid]) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "UPDATE build_cache_entries SET evicted_at = now()
         WHERE id = ANY($1) AND evicted_at IS NULL",
        ids,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Deletes entries (local ones once cleared on their server; registry ones
/// once the collector deleted their tags).
pub async fn delete_entries<'e>(e: impl PgExecutor<'e>, ids: &[Uuid]) -> Result<u64, DbError> {
    Ok(
        sqlx::query!("DELETE FROM build_cache_entries WHERE id = ANY($1)", ids)
            .execute(e)
            .await?
            .rows_affected(),
    )
}

/// The build server whose local cache of this resource (and architecture)
/// a build used last, for cache affinity.
pub async fn last_local_builder<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    arch: Option<&str>,
) -> Result<Option<Uuid>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT server_id AS "server_id!" FROM build_cache_entries
           WHERE resource_id = $1 AND backend = 'local' AND evicted_at IS NULL
             AND server_id IS NOT NULL AND ($2::text IS NULL OR arch = $2)
           ORDER BY last_used_at DESC LIMIT 1"#,
        resource,
        arch,
    )
    .fetch_optional(e)
    .await?)
}

/// Registry cache tags in the managed registry at `address` that no build
/// uses any more: evicted or cleared entries, and every entry of a deleted
/// resource. `(entry, repository, tag)`.
pub async fn collectable_cache_tags<'e>(
    e: impl PgExecutor<'e>,
    address: &str,
) -> Result<Vec<(Uuid, String, String)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT c.id, c.repository, c.tag FROM build_cache_entries c
           LEFT JOIN resources r ON r.id = c.resource_id
           WHERE c.backend = 'registry' AND c.registry_kind = 'managed' AND c.registry = $1
             AND (c.evicted_at IS NOT NULL OR r.id IS NULL OR r.deleted_at IS NOT NULL)
             AND NOT EXISTS (SELECT 1 FROM build_cache_entries l
                             WHERE l.backend = 'registry' AND l.registry = c.registry
                               AND l.repository = c.repository AND l.tag = c.tag
                               AND l.evicted_at IS NULL AND l.id <> c.id)
             -- A build in flight may export this very tag again (its entry
             -- is recorded only when it ends): wait for it.
             AND NOT EXISTS (SELECT 1 FROM deployments d
                             WHERE d.resource_id = c.resource_id
                               AND d.state IN ('queued', 'building', 'pushing', 'deploying'))
           ORDER BY c.repository, c.tag"#,
        address,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.id, r.repository, r.tag))
    .collect())
}

/// Forgets local cache entries of resources that no longer exist (their
/// volumes went with the resource).
pub async fn prune_orphans<'e>(e: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM build_cache_entries c
         WHERE c.backend = 'local'
           AND NOT EXISTS (SELECT 1 FROM resources r WHERE r.id = c.resource_id)"
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Registry cache tags in use (kept by the collector) at `address`.
pub async fn live_cache_tags<'e>(
    e: impl PgExecutor<'e>,
    address: &str,
) -> Result<Vec<(String, String)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT c.repository, c.tag FROM build_cache_entries c
           JOIN resources r ON r.id = c.resource_id
           WHERE c.backend = 'registry' AND c.registry = $1 AND c.evicted_at IS NULL
             AND r.deleted_at IS NULL
           ORDER BY 1, 2"#,
        address,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.repository, r.tag))
    .collect())
}

// ----------------------------------------------------------------- runs

/// A build a deployment ran.
#[derive(Debug, Clone, PartialEq)]
pub struct BuildRun {
    pub deployment_id: Uuid,
    pub org_id: Uuid,
    pub resource_id: Uuid,
    pub server_id: Option<Uuid>,
    pub git_ref: String,
    pub commit_sha: Option<String>,
    pub arch: String,
    pub cache_backend: String,
    pub state: String,
    pub error_code: Option<String>,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    pub total_steps: i32,
    pub cached_steps: i32,
    pub time_saved_ms: i64,
    pub steps: Value,
    pub steps_truncated: bool,
}

/// A build starting (again, on a retried attempt).
#[derive(Debug, Clone)]
pub struct NewRun<'a> {
    pub deployment_id: Uuid,
    pub org_id: Uuid,
    pub resource_id: Uuid,
    pub server_id: Uuid,
    pub git_ref: &'a str,
    pub arch: &'a str,
    pub cache_backend: &'a str,
}

/// Records that a deployment's build started.
pub async fn start_run<'e>(e: impl PgExecutor<'e>, r: &NewRun<'_>) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO build_runs (deployment_id, org_id, resource_id, server_id, git_ref, arch,
                                 cache_backend)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (deployment_id) DO UPDATE
         SET server_id = EXCLUDED.server_id, git_ref = EXCLUDED.git_ref, arch = EXCLUDED.arch,
             cache_backend = EXCLUDED.cache_backend, state = 'running', error_code = NULL,
             finished_at = NULL",
        r.deployment_id,
        r.org_id,
        r.resource_id,
        r.server_id,
        r.git_ref,
        r.arch,
        r.cache_backend,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// What a finished build reported.
#[derive(Debug, Clone)]
pub struct RunResult<'a> {
    pub commit_sha: Option<&'a str>,
    pub total_steps: i32,
    pub cached_steps: i32,
    pub time_saved_ms: i64,
    pub steps: &'a Value,
    pub steps_truncated: bool,
}

/// Records a build that succeeded.
pub async fn finish_run<'e>(
    e: impl PgExecutor<'e>,
    deployment: Uuid,
    r: &RunResult<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE build_runs SET state = 'succeeded', finished_at = now(), commit_sha = $2,
                total_steps = $3, cached_steps = $4, time_saved_ms = $5, steps = $6,
                steps_truncated = $7
         WHERE deployment_id = $1",
        deployment,
        r.commit_sha,
        r.total_steps,
        r.cached_steps,
        r.time_saved_ms,
        r.steps,
        r.steps_truncated,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Ends a deployment's running build (`failed` or `cancelled`) when the
/// deployment ends before its build finished.
pub async fn end_running<'e>(
    e: impl PgExecutor<'e>,
    deployment: Uuid,
    state: &str,
    error_code: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE build_runs SET state = $2, error_code = $3, finished_at = now()
         WHERE deployment_id = $1 AND state = 'running'",
        deployment,
        state,
        error_code,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets the running build of a deployment that built nothing.
pub async fn forget_running<'e>(e: impl PgExecutor<'e>, deployment: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM build_runs WHERE deployment_id = $1 AND state = 'running'",
        deployment,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// A deployment's build.
pub async fn get_run<'e>(
    e: impl PgExecutor<'e>,
    deployment: Uuid,
) -> Result<Option<BuildRun>, DbError> {
    Ok(sqlx::query_as!(
        BuildRun,
        r#"SELECT deployment_id, org_id, resource_id, server_id, git_ref, commit_sha, arch,
                  cache_backend, state, error_code, started_at, finished_at, total_steps,
                  cached_steps, time_saved_ms, steps, steps_truncated
           FROM build_runs WHERE deployment_id = $1"#,
        deployment,
    )
    .fetch_optional(e)
    .await?)
}

/// The last uncached duration of the steps `keys` (`(component,
/// platform, step)`) of a resource: only those a build's result names.
pub async fn step_durations<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    keys: &[(String, String, String)],
) -> Result<Vec<(String, String, String, i64)>, DbError> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let (mut c, mut p, mut s) = (Vec::new(), Vec::new(), Vec::new());
    for (component, platform, step) in keys {
        c.push(component.clone());
        p.push(platform.clone());
        s.push(step.clone());
    }
    Ok(sqlx::query!(
        "SELECT d.component, d.platform, d.step, d.duration_ms FROM build_step_durations d
         JOIN UNNEST($2::text[], $3::text[], $4::text[]) AS k(c, p, s)
           ON d.component = k.c AND d.platform = k.p AND d.step = k.s
         WHERE d.resource_id = $1",
        resource,
        &c,
        &p,
        &s,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.component, r.platform, r.step, r.duration_ms))
    .collect())
}

/// Most step durations kept per resource (the most recently updated).
pub const MAX_STEP_DURATIONS_PER_RESOURCE: i64 = 2000;

/// Records the uncached durations of steps that ran.
pub async fn record_step_durations<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
    rows: &[(String, String, String, i64)],
) -> Result<(), DbError> {
    if rows.is_empty() {
        return Ok(());
    }
    let (mut c, mut p, mut s, mut d) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (component, platform, step, ms) in rows {
        c.push(component.clone());
        p.push(platform.clone());
        s.push(step.clone());
        d.push(*ms);
    }
    sqlx::query!(
        "INSERT INTO build_step_durations (resource_id, component, platform, step, duration_ms)
         SELECT $1, c, p, s, d FROM UNNEST($2::text[], $3::text[], $4::text[], $5::bigint[])
                AS t(c, p, s, d)
         ON CONFLICT (resource_id, component, platform, step)
         DO UPDATE SET duration_ms = EXCLUDED.duration_ms, updated_at = now()",
        resource,
        &c,
        &p,
        &s,
        &d,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Keeps at most [`MAX_STEP_DURATIONS_PER_RESOURCE`] step durations of a
/// resource (the most recently updated): a build with ever-changing step
/// names (a timestamp in a `RUN`) cannot grow the table without bound.
pub async fn trim_step_durations<'e>(
    e: impl PgExecutor<'e>,
    resource: Uuid,
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "DELETE FROM build_step_durations WHERE resource_id = $1 AND ctid IN (
             SELECT ctid FROM build_step_durations WHERE resource_id = $1
             ORDER BY updated_at DESC OFFSET $2)",
        resource,
        MAX_STEP_DURATIONS_PER_RESOURCE,
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Forgets step durations not seen for 30 days, in batches of 2000 until
/// none is left (at most 100 batches a run, so housekeeping keeps up).
pub async fn prune_step_durations(pool: &PgPool) -> Result<u64, DbError> {
    let mut total = 0;
    for _ in 0..100 {
        let n = sqlx::query!(
            "DELETE FROM build_step_durations WHERE ctid IN (
                 SELECT ctid FROM build_step_durations
                 WHERE updated_at < now() - interval '30 days' LIMIT 2000)"
        )
        .execute(pool)
        .await?
        .rows_affected();
        total += n;
        if n < 2000 {
            break;
        }
    }
    Ok(total)
}

// -------------------------------------------------------- history/analytics

/// Filters of the org's build history.
#[derive(Debug, Clone, Default)]
pub struct HistoryFilter {
    pub org_id: Uuid,
    /// Only these resources (the ones the caller may read).
    pub resources: Vec<Uuid>,
    pub resource_id: Option<Uuid>,
    pub server_id: Option<Uuid>,
    pub state: Option<String>,
    pub git_ref: Option<String>,
    pub since: Option<OffsetDateTime>,
    /// Started before (pagination cursor).
    pub before: Option<OffsetDateTime>,
    pub limit: i64,
}

/// One row of the build history.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryRow {
    pub deployment_id: Uuid,
    pub deployment_number: i32,
    pub resource_id: Uuid,
    pub resource_name: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub server_id: Option<Uuid>,
    pub server_name: Option<String>,
    pub git_ref: String,
    pub commit_sha: Option<String>,
    pub arch: String,
    pub cache_backend: String,
    pub state: String,
    pub error_code: Option<String>,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    pub duration_ms: Option<i64>,
    pub total_steps: i32,
    pub cached_steps: i32,
    pub time_saved_ms: i64,
}

/// The org's builds, newest first.
pub async fn history<'e>(
    e: impl PgExecutor<'e>,
    f: &HistoryFilter,
) -> Result<Vec<HistoryRow>, DbError> {
    Ok(sqlx::query_as!(
        HistoryRow,
        r#"SELECT b.deployment_id, d.number AS deployment_number, b.resource_id,
                  r.name AS resource_name, r.project_id, r.environment_id, b.server_id,
                  s.name AS "server_name?", b.git_ref, b.commit_sha, b.arch, b.cache_backend,
                  b.state, b.error_code, b.started_at, b.finished_at,
                  (EXTRACT(EPOCH FROM b.finished_at - b.started_at) * 1000)::BIGINT AS duration_ms,
                  b.total_steps, b.cached_steps, b.time_saved_ms
           FROM build_runs b
           JOIN deployments d ON d.id = b.deployment_id
           JOIN resources r ON r.id = b.resource_id
           LEFT JOIN servers s ON s.id = b.server_id
           WHERE b.org_id = $1 AND b.resource_id = ANY($2)
             AND ($3::uuid IS NULL OR b.resource_id = $3)
             AND ($4::uuid IS NULL OR b.server_id = $4)
             AND ($5::text IS NULL OR b.state = $5)
             AND ($6::text IS NULL OR b.git_ref = $6)
             AND ($7::timestamptz IS NULL OR b.started_at >= $7)
             AND ($8::timestamptz IS NULL OR b.started_at < $8)
           ORDER BY b.started_at DESC, b.deployment_id DESC
           LIMIT $9"#,
        f.org_id,
        &f.resources,
        f.resource_id,
        f.server_id,
        f.state,
        f.git_ref,
        f.since,
        f.before,
        f.limit,
    )
    .fetch_all(e)
    .await?)
}

/// The resources with builds in the org since `since`, with their
/// project and environment (to authorize each).
pub async fn build_resources<'e>(
    e: impl PgExecutor<'e>,
    org: Uuid,
    since: Option<OffsetDateTime>,
) -> Result<Vec<(Uuid, Uuid, Uuid)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT DISTINCT r.id, r.project_id, r.environment_id FROM build_runs b
           JOIN resources r ON r.id = b.resource_id
           WHERE b.org_id = $1 AND ($2::timestamptz IS NULL OR b.started_at >= $2)"#,
        org,
        since,
    )
    .fetch_all(e)
    .await?
    .into_iter()
    .map(|r| (r.id, r.project_id, r.environment_id))
    .collect())
}

/// Build totals of a UTC day, or of the whole window (`day` None).
#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    pub day: Option<Date>,
    pub total: i64,
    pub running: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub cancelled: i64,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub cached_steps: i64,
    pub total_steps: i64,
    pub time_saved_ms: i64,
}

/// Build analytics of the given resources since `since`: the window and
/// each UTC day with builds. Durations count finished builds only.
pub async fn analytics(
    pool: &PgPool,
    org: Uuid,
    resources: &[Uuid],
    since: OffsetDateTime,
) -> Result<Vec<Stats>, DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query_as!(
        Stats,
        r#"WITH b AS (
             SELECT (started_at AT TIME ZONE 'UTC')::date AS day, state, cached_steps,
                    total_steps, time_saved_ms,
                    CASE WHEN finished_at >= started_at AND state <> 'running'
                         THEN EXTRACT(EPOCH FROM finished_at - started_at) * 1000 END AS ms
             FROM build_runs
             WHERE org_id = $1 AND resource_id = ANY($2) AND started_at >= $3
           )
           SELECT CASE WHEN GROUPING(day) = 0 THEN day END AS day,
                  count(*) AS "total!",
                  count(*) FILTER (WHERE state = 'running') AS "running!",
                  count(*) FILTER (WHERE state = 'succeeded') AS "succeeded!",
                  count(*) FILTER (WHERE state = 'failed') AS "failed!",
                  count(*) FILTER (WHERE state = 'cancelled') AS "cancelled!",
                  (percentile_cont(0.5) WITHIN GROUP (ORDER BY ms))::float8 AS p50_ms,
                  (percentile_cont(0.95) WITHIN GROUP (ORDER BY ms))::float8 AS p95_ms,
                  COALESCE(sum(cached_steps), 0)::BIGINT AS "cached_steps!",
                  COALESCE(sum(total_steps), 0)::BIGINT AS "total_steps!",
                  COALESCE(sum(time_saved_ms), 0)::BIGINT AS "time_saved_ms!"
           FROM b GROUP BY GROUPING SETS ((day), ())
           ORDER BY day NULLS FIRST"#,
        org,
        resources,
        since,
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows)
}
