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

/// Queues issuance of `id`. `generation` (the row's `updated_at`, which
/// every attempt changes) deduplicates repeated requests for the same
/// state; a forced request always queues.
pub async fn enqueue(
    queue: &JobQueue,
    conn: &mut sqlx::PgConnection,
    id: Uuid,
    generation: OffsetDateTime,
    force: bool,
) -> Result<(), kubeify_db::DbError> {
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
            EnqueueOptions {
                idempotency_key: Some(key),
                ..Default::default()
            },
        )
        .await
        .map(|_| ())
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
