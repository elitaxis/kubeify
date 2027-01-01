//! Image update watches of resources (decision n68;
//! `20280112130000_image_update_watches.sql`).

use kubeify_core::{DeploymentId, OrgId, ResourceId};
use serde_json::Value;
use sqlx::PgExecutor;
use time::OffsetDateTime;

use crate::DbError;

/// A resource's image update watch.
#[derive(Debug, Clone, PartialEq)]
pub struct Watch {
    /// Resource.
    pub resource_id: ResourceId,
    /// Org.
    pub org_id: OrgId,
    /// On.
    pub enabled: bool,
    /// Between checks.
    pub interval_seconds: i32,
    /// Next check (enabled watches).
    pub next_check_at: Option<OffsetDateTime>,
    /// Last check.
    pub last_checked_at: Option<OffsetDateTime>,
    /// `up_to_date`, `update_found`, `waiting`, `not_eligible`, `error`.
    pub last_result: Option<String>,
    /// What happened (user-facing; never a credential).
    pub last_message: Option<String>,
    /// The registry's answers at the last check.
    pub latest: Value,
    /// The digest set the last started deployment was for.
    pub last_triggered: Option<String>,
    /// The deployment it started.
    pub last_deployment_id: Option<DeploymentId>,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// Ensures a watch row exists for `id` (initially disabled) without
/// overwriting an existing or concurrently configured watch.
pub async fn ensure_disabled<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    org: OrgId,
    interval_seconds: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO image_update_watches (resource_id, org_id, enabled, interval_seconds)
         VALUES ($1, $2, false, $3)
         ON CONFLICT (resource_id) DO NOTHING",
    )
    .bind(id.as_uuid())
    .bind(org.as_uuid())
    .bind(interval_seconds)
    .execute(e)
    .await?;
    Ok(())
}

/// Locks the resource's watch row (if present) for the duration of the
/// surrounding transaction so concurrent watch updates and registry deferrals
/// serialize.
pub async fn lock_row<'e>(e: impl PgExecutor<'e>, id: ResourceId) -> Result<(), DbError> {
    sqlx::query("SELECT 1 FROM image_update_watches WHERE resource_id = $1 FOR UPDATE")
        .bind(id.as_uuid())
        .fetch_optional(e)
        .await?;
    Ok(())
}

/// The watch of a resource.
pub async fn get<'e>(e: impl PgExecutor<'e>, id: ResourceId) -> Result<Option<Watch>, DbError> {
    Ok(sqlx::query_as!(
        Watch,
        r#"SELECT resource_id AS "resource_id: ResourceId", org_id AS "org_id: OrgId",
                  enabled, interval_seconds, next_check_at, last_checked_at, last_result,
                  last_message, latest, last_triggered,
                  last_deployment_id AS "last_deployment_id: DeploymentId", updated_at
           FROM image_update_watches WHERE resource_id = $1"#,
        id as ResourceId,
    )
    .fetch_optional(e)
    .await?)
}

/// Turns the watch on or off and sets its interval; the first check of an
/// enabled watch is due at `first_check`.
pub async fn configure<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    org: OrgId,
    enabled: bool,
    interval_seconds: i32,
    first_check: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO image_update_watches (resource_id, org_id, enabled, interval_seconds, next_check_at)
           VALUES ($1, $2, $3, $4, CASE WHEN $3 THEN $5::timestamptz END)
           ON CONFLICT (resource_id) DO UPDATE
              SET enabled = EXCLUDED.enabled,
                  interval_seconds = EXCLUDED.interval_seconds,
                  -- Turning it on (or shortening the interval) checks soon;
                  -- an unchanged enabled watch keeps its schedule.
                  next_check_at = CASE
                      WHEN NOT EXCLUDED.enabled THEN NULL
                      WHEN NOT image_update_watches.enabled
                           OR image_update_watches.next_check_at IS NULL
                           OR image_update_watches.next_check_at > EXCLUDED.next_check_at
                      THEN EXCLUDED.next_check_at
                      ELSE image_update_watches.next_check_at END,
                  updated_at = now()"#,
        id as ResourceId,
        org as OrgId,
        enabled,
        interval_seconds,
        first_check,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Claims up to `limit` enabled watches whose check is due: each one's
/// next check moves to `now + its interval × jitter` (`jitter` in
/// 0.9–1.1, per row), so another instance or tick never checks it again
/// meanwhile. Returns the claimed resources.
pub async fn claim_due<'e>(e: impl PgExecutor<'e>, limit: i64) -> Result<Vec<ResourceId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE image_update_watches w
              SET next_check_at = now()
                  + make_interval(secs => w.interval_seconds * (0.9 + random() * 0.2))
            WHERE w.resource_id IN (
                SELECT resource_id FROM image_update_watches
                 WHERE enabled AND next_check_at <= now()
                 ORDER BY next_check_at
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED)
           RETURNING w.resource_id AS "resource_id: ResourceId""#,
        limit,
    )
    .fetch_all(e)
    .await?)
}

/// Moves the next check (a registry's `Retry-After`, or a manual check
/// that just ran).
pub async fn defer<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    until: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE image_update_watches SET next_check_at = GREATEST(next_check_at, $2)
         WHERE resource_id = $1 AND enabled",
        id as ResourceId,
        until,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The outcome of a check.
#[derive(Debug, Clone)]
pub struct CheckResult<'a> {
    /// `up_to_date`, `update_found`, `waiting`, `not_eligible`, `error`.
    pub result: &'a str,
    /// What happened.
    pub message: Option<&'a str>,
    /// The registry's answers (kept from the previous check when `None`).
    pub latest: Option<&'a Value>,
    /// A deployment (or request) was started for this digest set.
    pub triggered: Option<&'a str>,
    /// The deployment it started.
    pub deployment: Option<DeploymentId>,
}

/// Records a check.
pub async fn record<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    r: &CheckResult<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE image_update_watches
              SET last_checked_at = now(), last_result = $2, last_message = left($3, 2000),
                  latest = COALESCE($4, latest),
                  last_triggered = COALESCE($5, last_triggered),
                  last_deployment_id = COALESCE($6, last_deployment_id),
                  updated_at = now()
            WHERE resource_id = $1"#,
        id as ResourceId,
        r.result,
        r.message,
        r.latest,
        r.triggered,
        r.deployment.map(|d| d.as_uuid()),
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Forgets that the digest set `key` was started (its update was skipped
/// before it ran), unless a later update replaced it, and frees the
/// idempotency key `request_key` its finished deployment or request held
/// (else starting the same digests again would answer with the skipped
/// one).
pub async fn release<'e>(
    e: impl PgExecutor<'e>,
    id: ResourceId,
    key: &str,
    request_key: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH d AS (
               UPDATE deployments SET idempotency_key = NULL
                WHERE resource_id = $1 AND idempotency_key = $3
                  AND state IN ('succeeded', 'failed', 'cancelled')
           ), q AS (
               UPDATE deployment_requests SET idempotency_key = NULL
                WHERE resource_id = $1 AND idempotency_key = $3
                  AND state NOT IN ('pending', 'approved', 'pending_guarded', 'approved_guarded')
           ), w AS (
               UPDATE image_update_watches SET last_triggered = NULL, updated_at = now()
                WHERE resource_id = $1 AND last_triggered = $2
               RETURNING 1
           )
           SELECT count(*) AS "n!" FROM w"#,
        id as ResourceId,
        key,
        request_key,
    )
    .fetch_one(e)
    .await?
        == 1)
}
