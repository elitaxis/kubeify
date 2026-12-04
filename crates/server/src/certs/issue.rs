//! The `cert.issue` job: one ACME order for one certificate (first issue
//! or renewal), idempotent: the row is claimed (`issuing`) before anything
//! happens, a claim held by a live job blocks others, and a stuck claim
//! expires after 30 minutes. Failures are recorded on the row with the
//! next attempt (exponential backoff; at least an hour after the CA says
//! `rateLimited`); the reconciler queues the next attempt when it is due.

use std::time::Duration;

use kubeify_db::certs::{self as db, Certificate};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler, JobQueue};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::acme::{self, IssueError};
use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// A claim older than this is considered abandoned.
pub const STALE_CLAIM_SECS: i64 = 30 * 60;
/// First retry delay.
pub const BACKOFF_BASE: Duration = Duration::from_secs(10 * 60);
/// Longest retry delay.
pub const BACKOFF_MAX: Duration = Duration::from_secs(24 * 3600);
/// Least delay after a rate limit.
pub const RATE_LIMIT_MIN: Duration = Duration::from_secs(3600);

/// Issue (or renew) one certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueJob {
    /// Certificate.
    pub certificate_id: Uuid,
    /// Ignore the backoff ("renew now", "retry now").
    #[serde(default)]
    pub force: bool,
}

impl Job for IssueJob {
    const KIND: &'static str = "cert.issue";
    // Retries are the reconciler's (with the backoff on the row).
    const MAX_ATTEMPTS: u32 = 1;
}

/// Delay before attempt `failures + 1`.
#[must_use]
pub fn backoff(failures: i32, rate_limited: bool) -> Duration {
    let exp = u32::try_from(failures.saturating_sub(1).clamp(0, 16)).unwrap_or(0);
    let d = BACKOFF_BASE
        .saturating_mul(2_u32.saturating_pow(exp))
        .min(BACKOFF_MAX);
    if rate_limited {
        d.max(RATE_LIMIT_MIN)
    } else {
        d
    }
}

/// Deterministic jitter in `[0, max)` for a certificate (spreads renewals
/// of certificates issued together).
#[must_use]
pub fn jitter(id: Uuid, max: Duration) -> Duration {
    let b = id.as_bytes();
    let v = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let max_s = max.as_secs().max(1);
    Duration::from_secs(v % max_s)
}

/// When to renew a certificate valid `not_before..not_after`:
/// `renew_before_days` before expiry, but never before half its lifetime
/// (short-lived certificates), minus a per-certificate jitter of up to 12
/// hours (a tenth of the lifetime for short ones).
#[must_use]
pub fn renew_at(
    id: Uuid,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    renew_before_days: i64,
) -> OffsetDateTime {
    let lifetime = not_after - not_before;
    let by_days = not_after - time::Duration::days(renew_before_days);
    let half = not_before + lifetime / 2;
    let at = by_days.max(half);
    let cap = Duration::from_secs(12 * 3600)
        .min(Duration::try_from(lifetime / 10).unwrap_or(Duration::ZERO));
    at - time::Duration::try_from(jitter(id, cap)).unwrap_or(time::Duration::ZERO)
}

/// First issuance keeps failing: notify after this many failures.
pub const FIRST_ISSUE_ALERT_AFTER: i32 = 3;
/// A certificate whose names have no HTTP-01 path waits this long.
pub const BLOCKED_RETRY: Duration = Duration::from_secs(10 * 60);

/// Fairness key and priority of an order: a scheduled renewal of an issued
/// certificate runs ahead of new orders and has a key of its own, so one
/// organization's slow new orders (DNS propagation) never hold back its or
/// anyone's renewals. The `acme` job class runs one job per key at once.
#[must_use]
pub fn fairness(cert: &Certificate, force: bool) -> (String, i16) {
    let owner = cert.org_id.map_or_else(
        || "instance".to_owned(),
        |o| crate::jobs::org_key(o.as_uuid()),
    );
    if cert.chain_pem.is_some() && !force {
        (format!("acme-renew:{owner}"), 10)
    } else {
        (format!("acme:{owner}"), 0)
    }
}

/// Queues issuance of `cert`. Its `updated_at` (which every attempt
/// changes) deduplicates repeated requests for the same state; a forced
/// request always queues.
pub async fn enqueue(
    queue: &JobQueue,
    conn: &mut sqlx::PgConnection,
    cert: &Certificate,
    force: bool,
) -> Result<(), kubeify_db::DbError> {
    let (id, generation) = (cert.id, cert.updated_at);
    let (fairness_key, priority) = fairness(cert, force);
    let key = if force {
        format!(
            "cert.issue:{id}:force:{}",
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        )
    } else {
        format!("cert.issue:{id}:{}", generation.unix_timestamp_nanos())
    };
    queue
        .enqueue_in(
            conn,
            &IssueJob {
                certificate_id: id,
                force,
            },
            EnqueueOptions::new()
                .idempotency_key(key)
                .fairness_key(fairness_key)
                .priority(priority),
        )
        .await
        .map(|_| ())
}

/// Why an order must wait before contacting the CA (and for how long):
/// none of its HTTP-01 names has a challenge path, or its organization's
/// order budget is used up (first issuance and forced orders; scheduled
/// renewals of issued certificates never wait for it).
async fn preflight(
    state: &AppState,
    cert: &Certificate,
    renewal: bool,
    force: bool,
) -> Result<Option<(String, Duration)>, kubeify_db::DbError> {
    if let Some(reason) = http01_blocked(state, cert).await? {
        return Ok(Some((reason, BLOCKED_RETRY)));
    }
    let Some(org) = cert.org_id else {
        return Ok(None);
    };
    if renewal && !force {
        return Ok(None);
    }
    let c = &state.config.certs;
    let mut conn = state.pool.acquire().await?;
    let wait = db::take_order_token(
        &mut conn,
        &crate::jobs::org_key(org.as_uuid()),
        f64::from(c.org_orders_per_hour),
        f64::from(c.org_orders_burst),
    )
    .await?;
    Ok(wait.map(|w| {
        let mins = w.as_secs().div_ceil(60);
        (
            format!(
                "waiting for this organization's certificate order budget ({} new orders per hour); the next order starts in about {mins} min",
                c.org_orders_per_hour
            ),
            w,
        )
    }))
}

/// HTTP-01 names of `cert` that are routed, but only on servers without a
/// challenge path (no control-plane mesh address): the CA could never
/// reach them, so no order is placed (it would only burn the shared
/// account's failed-validation budget).
async fn http01_blocked(
    state: &AppState,
    cert: &Certificate,
) -> Result<Option<String>, kubeify_db::DbError> {
    if cert.challenge.as_deref() == Some("dns-01") {
        return Ok(None);
    }
    let names: Vec<String> = cert
        .domains
        .iter()
        .filter(|d| !d.starts_with("*."))
        .cloned()
        .collect();
    if names.is_empty() {
        return Ok(None);
    }
    let routed = db::routed_hosts_named(&state.pool, &names).await?;
    let mut conn = state.pool.acquire().await?;
    for name in &names {
        let rows: Vec<_> = routed.iter().filter(|r| &r.hostname == name).collect();
        if rows.is_empty() {
            continue;
        }
        let mut reason = None;
        let mut reachable = false;
        for r in rows {
            match crate::routing::http01_blocked(&mut conn, r.server_id).await {
                Ok(None) => reachable = true,
                Ok(Some(why)) => reason = Some(why),
                Err(e) => {
                    tracing::warn!(error = %e, "checking the HTTP-01 path");
                    reachable = true;
                }
            }
        }
        if !reachable && let Some(why) = reason {
            return Ok(Some(format!("{name}: {why}")));
        }
    }
    Ok(None)
}

fn target(c: &Certificate) -> AuditTarget {
    match c.org_id {
        Some(o) => AuditTarget::org(o, "certificate", c.id, c.name.clone()),
        None => AuditTarget::instance("certificate", Some(c.id.to_string()), c.name.clone()),
    }
}

/// Handler for [`IssueJob`].
#[derive(Debug, Clone)]
pub struct IssueHandler {
    /// State.
    pub state: AppState,
}

impl JobHandler for IssueHandler {
    type Job = IssueJob;

    async fn handle(&self, job: IssueJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let db_err = |e: kubeify_db::DbError| JobError::retryable(e.to_string());
        let Some(cert) = db::get_certificate(&state.pool, job.certificate_id)
            .await
            .map_err(db_err)?
        else {
            return Ok(());
        };
        if cert.source != "acme" {
            return Ok(());
        }
        if !db::claim_issuance(&state.pool, cert.id, STALE_CLAIM_SECS, job.force)
            .await
            .map_err(db_err)?
        {
            return Ok(());
        }
        let renewal = cert.chain_pem.is_some();
        if let Some(reason) = preflight(state, &cert, renewal, job.force)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?
        {
            let (message, wait) = reason;
            let next = OffsetDateTime::now_utc()
                + time::Duration::try_from(wait).unwrap_or(time::Duration::HOUR);
            db::defer_issuance(&state.pool, cert.id, &message, next)
                .await
                .map_err(db_err)?;
            tracing::info!(certificate = %cert.id, reason = %message, "certificate order deferred");
            return Ok(());
        }
        match acme::order(state, &cert, Some(&ctx)).await {
            Ok(issued) => {
                let key_ct = state
                    .keyring
                    .encrypt(
                        &acme::key_context(cert.org_id, cert.id),
                        issued.key_pem.as_bytes(),
                    )
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?;
                let eff = acme::effective(state)
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?;
                let c = &issued.chain;
                let renew = renew_at(cert.id, c.not_before, c.not_after, eff.renew_before_days);
                let mut tx = state
                    .pool
                    .begin()
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?;
                db::store_material(
                    &mut tx,
                    cert.id,
                    &db::Material {
                        chain_pem: &c.chain_pem,
                        key_ciphertext: &key_ct,
                        sans: &c.sans,
                        issuer: &c.issuer,
                        serial: &c.serial,
                        fingerprint_sha256: &c.fingerprint_sha256,
                        not_before: c.not_before,
                        not_after: c.not_after,
                        renew_after: Some(renew),
                    },
                    Some(issued.account_id),
                    Some(&issued.order_url),
                )
                .await
                .map_err(db_err)?;
                record_system(
                    &mut tx,
                    AuditEntry::new(
                        if renewal {
                            "certificate.renew"
                        } else {
                            "certificate.issue"
                        },
                        target(&cert),
                    )
                    .metadata(json!({
                        "domains": cert.domains,
                        "issuer": c.issuer,
                        "not_after": c.not_after.unix_timestamp(),
                        "fingerprint_sha256": c.fingerprint_sha256,
                    })),
                )
                .await
                .map_err(db_err)?;
                db::notify_changed(&mut tx).await.map_err(db_err)?;
                tx.commit()
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?;
                tracing::info!(certificate = %cert.id, domains = ?cert.domains, renewal, "certificate issued");
                Ok(())
            }
            Err(IssueError::Cancelled) => {
                let _ = db::release_issuance(&state.pool, cert.id).await;
                Err(JobError::Cancelled)
            }
            Err(e) => {
                let rate_limited = matches!(
                    e,
                    IssueError::Acme {
                        rate_limited: true,
                        ..
                    }
                );
                let delay = backoff(cert.failures + 1, rate_limited);
                let next = OffsetDateTime::now_utc()
                    + time::Duration::try_from(delay).unwrap_or(time::Duration::HOUR);
                let message = e.to_string();
                tracing::warn!(certificate = %cert.id, domains = ?cert.domains, error = %message, "certificate issuance failed");
                let mut tx = state
                    .pool
                    .begin()
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?;
                db::record_issue_failure(&mut *tx, cert.id, &message, next)
                    .await
                    .map_err(db_err)?;
                record_system(
                    &mut tx,
                    AuditEntry::new("certificate.issue_failed", target(&cert)).metadata(json!({
                        "domains": cert.domains,
                        "error": message,
                        "renewal": renewal,
                        "next_attempt_at": next.unix_timestamp(),
                        "rate_limited": rate_limited,
                    })),
                )
                .await
                .map_err(db_err)?;
                tx.commit()
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?;
                if renewal {
                    super::alerts::on_renewal_failure(state, &cert, &message).await;
                } else if cert.failures + 1 >= FIRST_ISSUE_ALERT_AFTER {
                    super::alerts::on_first_issue_failing(state, &cert, &message, next).await;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(1, false), Duration::from_secs(600));
        assert_eq!(backoff(2, false), Duration::from_secs(1200));
        assert_eq!(backoff(3, false), Duration::from_secs(2400));
        assert_eq!(backoff(50, false), BACKOFF_MAX);
        assert_eq!(backoff(1, true), RATE_LIMIT_MIN);
        assert_eq!(backoff(0, false), Duration::from_secs(600));
    }

    #[test]
    fn renewal_schedule() {
        let id = Uuid::now_v7();
        let nb = OffsetDateTime::from_unix_timestamp(1_700_000_000)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        // 90-day certificate, renew 30 days before: day 60 minus ≤ 12 h.
        let na = nb + time::Duration::days(90);
        let at = renew_at(id, nb, na, 30);
        assert!(at <= nb + time::Duration::days(60));
        assert!(at > nb + time::Duration::days(60) - time::Duration::hours(12));
        // 6-day certificate: half its lifetime (never "already due").
        let na = nb + time::Duration::days(6);
        let at = renew_at(id, nb, na, 30);
        assert!(at <= nb + time::Duration::days(3));
        assert!(at > nb + time::Duration::days(3) - time::Duration::hours(15));
        assert!(at > nb);
        // Deterministic per certificate.
        assert_eq!(renew_at(id, nb, na, 30), at);
        assert!(jitter(id, Duration::from_secs(10)) < Duration::from_secs(10));
    }
}
