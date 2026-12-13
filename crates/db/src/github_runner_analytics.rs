//! Bounded CI history for GitHub Actions jobs tracked by Kubeify.

use kubeify_core::OrgId;
use sqlx::{PgConnection, PgPool};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::DbError;

/// Metadata from a signed, filtered workflow_job event.
#[derive(Debug)]
pub struct Observation<'a> {
    pub app: Uuid,
    pub installation: i64,
    pub repository: i64,
    pub job: i64,
    pub run_id: Option<i64>,
    pub name: Option<&'a str>,
    pub label: &'a str,
    pub status: &'a str,
    pub conclusion: Option<&'a str>,
    pub created_at: Option<OffsetDateTime>,
    pub started_at: Option<OffsetDateTime>,
    pub completed_at: Option<OffsetDateTime>,
    pub runner: Option<Uuid>,
}

/// Only tracked demand can create history. Existing rows can receive late
/// completions after a grant is disabled and the demand row is gone. Match
/// the lease by runner name, never by the job that triggered registration.
pub async fn observe(conn: &mut PgConnection, event: &Observation<'_>) -> Result<bool, DbError> {
    let result = sqlx::query!(
        "INSERT INTO github_runner_analytics AS a
           (installation_ref, repository_id, job_id, run_id, name, label, status,
            conclusion, queued_at, started_at, completed_at, server_id)
         SELECT i.id, $3, $4, $5, $6, $7, $8, $9,
                LEAST($10::timestamptz, j.created_at, old.queued_at, now()), $11, $12, l.server_id
         FROM github_installations i
         LEFT JOIN github_runner_jobs j ON j.installation_ref = i.id
              AND j.repository_id = $3 AND j.job_id = $4
         LEFT JOIN github_runner_analytics old ON old.installation_ref = i.id
              AND old.repository_id = $3 AND old.job_id = $4
         LEFT JOIN github_runner_leases l ON l.id = $13 AND l.installation_ref = i.id
              AND l.repository_id = $3 AND l.org_id = i.org_id
         WHERE i.app_ref = $1 AND i.installation_id = $2
            AND (j.job_id IS NOT NULL OR old.job_id IS NOT NULL)
         ON CONFLICT (installation_ref, repository_id, job_id) DO UPDATE
         SET status = CASE WHEN a.status = 'completed' OR EXCLUDED.status = 'queued'
                           THEN a.status ELSE EXCLUDED.status END,
             run_id = COALESCE(a.run_id, EXCLUDED.run_id),
             name = COALESCE(a.name, EXCLUDED.name),
             conclusion = COALESCE(a.conclusion, EXCLUDED.conclusion),
             queued_at = LEAST(a.queued_at, EXCLUDED.queued_at),
             started_at = COALESCE(a.started_at, EXCLUDED.started_at),
             completed_at = COALESCE(a.completed_at, EXCLUDED.completed_at),
             server_id = COALESCE(a.server_id, EXCLUDED.server_id)",
        event.app,
        event.installation,
        event.repository,
        event.job,
        event.run_id,
        event.name,
        event.label,
        event.status,
        event.conclusion,
        event.created_at,
        event.started_at,
        event.completed_at,
        event.runner,
    )
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Delete in small batches so a long outage cannot produce a large transaction.
pub async fn prune(pool: &PgPool) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM github_runner_analytics
         WHERE (installation_ref, repository_id, job_id) IN (
             SELECT installation_ref, repository_id, job_id FROM github_runner_analytics
             WHERE queued_at < now() - interval '30 days'
             ORDER BY queued_at LIMIT 2000 FOR UPDATE SKIP LOCKED)"
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// One UTC day, one repository, or the summary when both keys are null.
#[derive(Debug)]
pub struct Group {
    pub day: Option<Date>,
    pub repository: Option<String>,
    pub github_host: Option<String>,
    pub repository_id: Option<i64>,
    pub total: i64,
    pub queued: i64,
    pub running: i64,
    pub completed: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub cancelled: i64,
    pub active_servers: i64,
    pub success_rate: Option<f64>,
    pub avg_queue_seconds: Option<f64>,
    pub avg_duration_seconds: Option<f64>,
}

#[derive(Debug)]
pub struct RecentJob {
    pub job_id: i64,
    pub github_host: String,
    pub repository_id: i64,
    pub run_id: Option<i64>,
    pub repository: String,
    pub name: Option<String>,
    pub label: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub queued_at: OffsetDateTime,
    pub queue_seconds: Option<f64>,
    pub duration_seconds: Option<f64>,
}

/// Aggregate in Postgres and return at most ten repositories and 25 recent
/// jobs alongside daily totals. Both reads see the same snapshot.
pub async fn report(
    pool: &PgPool,
    org: OrgId,
    since: OffsetDateTime,
) -> Result<(Vec<Group>, Vec<RecentJob>), DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let groups = sqlx::query_as!(
        Group,
        r#"WITH jobs AS (
             SELECT (a.queued_at AT TIME ZONE 'UTC')::date AS day,
                    a.github_host, a.repository_id, a.repository, a.status, a.conclusion, a.server_id,
                    CASE WHEN a.started_at >= a.queued_at
                         THEN EXTRACT(EPOCH FROM a.started_at - a.queued_at) END AS wait,
                    CASE WHEN a.completed_at >= a.started_at
                         THEN EXTRACT(EPOCH FROM a.completed_at - a.started_at) END AS duration
             FROM github_runner_report_jobs a
             WHERE a.org_id = $1 AND a.queued_at >= $2
           ), counts AS (
             SELECT day, github_host, repository_id,
                    CASE WHEN repository_id IS NOT NULL THEN min(repository) END AS repository,
                    count(*) AS total,
                    count(*) FILTER (WHERE status = 'queued') AS queued,
                    count(*) FILTER (WHERE status = 'in_progress') AS running,
                    count(*) FILTER (WHERE status = 'completed') AS completed,
                    count(*) FILTER (WHERE conclusion = 'success') AS succeeded,
                    count(*) FILTER (WHERE conclusion IN ('failure', 'timed_out', 'action_required',
                                                         'startup_failure', 'stale')) AS failed,
                    count(*) FILTER (WHERE conclusion = 'cancelled') AS cancelled,
                    count(DISTINCT server_id) AS active_servers,
                    avg(wait)::float8 AS avg_queue_seconds, avg(duration)::float8 AS avg_duration_seconds
             FROM jobs GROUP BY GROUPING SETS ((), (day), (github_host, repository_id))
           )
           SELECT day AS "day?", repository AS "repository?", github_host AS "github_host?",
                  repository_id AS "repository_id?", total AS "total!",
                  queued AS "queued!", running AS "running!", completed AS "completed!",
                  succeeded AS "succeeded!", failed AS "failed!", cancelled AS "cancelled!",
                  100::float8 * succeeded / NULLIF(succeeded + failed, 0) AS "success_rate?",
                  active_servers AS "active_servers!", avg_queue_seconds AS "avg_queue_seconds?",
                  avg_duration_seconds AS "avg_duration_seconds?"
           FROM (SELECT *, row_number() OVER (PARTITION BY repository IS NULL
                                             ORDER BY total DESC, repository, github_host, repository_id) AS rank FROM counts) c
           WHERE repository IS NULL OR rank <= 10 ORDER BY total DESC, repository, github_host, repository_id"#,
        org as OrgId,
        since,
    )
    .fetch_all(&mut *tx)
    .await?;
    let recent = sqlx::query_as!(
        RecentJob,
        r#"SELECT a.job_id AS "job_id!", a.run_id, a.repository AS "repository!",
                  a.github_host AS "github_host!", a.repository_id AS "repository_id!",
                  a.name, a.label AS "label!", a.status AS "status!", a.conclusion, a.queued_at AS "queued_at!",
                  CASE WHEN a.started_at >= a.queued_at
                       THEN EXTRACT(EPOCH FROM a.started_at - a.queued_at)::float8 END AS "queue_seconds?",
                  CASE WHEN a.completed_at >= a.started_at
                       THEN EXTRACT(EPOCH FROM a.completed_at - a.started_at)::float8 END AS "duration_seconds?"
           FROM github_runner_report_jobs a
           WHERE a.org_id = $1 AND a.queued_at >= $2
           ORDER BY a.queued_at DESC, a.job_id DESC, a.github_host, a.repository_id LIMIT 25"#,
        org as OrgId,
        since,
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((groups, recent))
}
