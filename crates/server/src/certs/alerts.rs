//! Certificate expiry alerts (spec §10, §11 "cert expiring"): an audit
//! event `certificate.expiring` when a certificate crosses 21, 7, 3 and 1
//! days before expiry (once each), and once when a renewal fails within 21
//! days of expiry. The Activity feed reads them; Phase 9 notifications
//! subscribe to the action.
//!
//! Uploaded certificates alert at every threshold (nobody renews them but
//! their owner). ACME certificates in use alert only once their renewal is
//! overdue: a healthy 90-day certificate renews 30 days ahead and never
//! alerts, and a short-lived one (renewed at half its lifetime) does not
//! alert the moment it is issued.

use std::collections::HashSet;

use kubeify_db::certs::{self as db, Certificate};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// Days before expiry that raise an alert.
pub const THRESHOLDS: [i32; 4] = [21, 7, 3, 1];
/// Marker threshold for "renewal failing" (once per expiry).
pub const RENEWAL_FAILING: i32 = 0;

/// The threshold to alert for with `days_left` remaining: the smallest
/// threshold not below it (`None` above 21 days).
#[must_use]
pub fn threshold_for(days_left: i64) -> Option<i32> {
    THRESHOLDS
        .iter()
        .rev()
        .copied()
        .find(|t| days_left <= i64::from(*t))
}

/// Whole days left, rounded up (a certificate with 6.2 days left is "7
/// days").
#[must_use]
pub fn days_left(not_after: OffsetDateTime, now: OffsetDateTime) -> i64 {
    let secs = (not_after - now).whole_seconds();
    if secs <= 0 {
        0
    } else {
        (secs + 86_399) / 86_400
    }
}

fn target(c: &Certificate) -> AuditTarget {
    match c.org_id {
        Some(o) => AuditTarget::org(o, "certificate", c.id, c.name.clone()),
        None => AuditTarget::instance("certificate", Some(c.id.to_string()), c.name.clone()),
    }
}

async fn raise(
    state: &AppState,
    c: &Certificate,
    threshold: i32,
    reason: &str,
    now: OffsetDateTime,
) {
    let Some(na) = c.not_after else { return };
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "cannot record a certificate alert");
            return;
        }
    };
    match db::record_expiry_alert(&mut *tx, c.id, na, threshold).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!(error = %e, "cannot record a certificate alert");
            return;
        }
    }
    let entry = AuditEntry::new("certificate.expiring", target(c)).metadata(json!({
        "domains": c.domains,
        "days_left": days_left(na, now),
        "threshold_days": threshold,
        "not_after": na.unix_timestamp(),
        "source": c.source,
        "reason": reason,
        "last_error": c.last_error,
    }));
    if let Err(e) = record_system(&mut tx, entry).await {
        tracing::warn!(error = %e, "cannot record a certificate alert");
        return;
    }
    let event = crate::notify::sources::certificate_expiring(c, days_left(na, now), reason);
    if let Err(e) = crate::notify::emit(&mut tx, event).await {
        tracing::warn!(error = %e, "cannot record a certificate alert");
        return;
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(error = %e, "cannot record a certificate alert");
        return;
    }
    tracing::warn!(certificate = %c.id, domains = ?c.domains, threshold, reason, "certificate expiring");
}

/// Raises due alerts for certificates in use (distributed somewhere) and
/// every custom certificate.
pub async fn check(
    state: &AppState,
    certs: &[Certificate],
    in_use: &HashSet<Uuid>,
    now: OffsetDateTime,
) {
    for c in certs {
        let Some(na) = c.not_after else { continue };
        if c.chain_pem.is_none() || !(in_use.contains(&c.id) || c.source == "custom") {
            continue;
        }
        let overdue = c
            .renew_after
            .is_some_and(|r| r + super::status::RENEWAL_GRACE < now);
        // Issued ones (ACME, Cloudflare Origin CA) alert only once their
        // renewal is overdue.
        if c.source != "custom" && !overdue {
            continue;
        }
        if let Some(t) = threshold_for(days_left(na, now)) {
            let reason = if c.source == "custom" {
                "upload a renewed certificate"
            } else if c.issue_state == "failed" {
                "renewal is failing"
            } else {
                "renewal has not completed yet"
            };
            raise(state, c, t, reason, now).await;
        }
    }
}

/// A first issuance failed [`super::issue::FIRST_ISSUE_ALERT_AFTER`] times
/// or more: notify once (until the certificate is issued). Expiry alerts
/// cannot cover it (there is no expiry yet), and the name has no working
/// HTTPS meanwhile.
pub async fn on_first_issue_failing(
    state: &AppState,
    c: &Certificate,
    error: &str,
    next_attempt_at: OffsetDateTime,
) {
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "cannot record a certificate alert");
            return;
        }
    };
    match db::mark_issue_failure_alerted(&mut *tx, c.id).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!(error = %e, "cannot record a certificate alert");
            return;
        }
    }
    let event = crate::notify::sources::certificate_issue_failed(c, error, next_attempt_at);
    if let Err(e) = crate::notify::emit(&mut tx, event).await {
        tracing::warn!(error = %e, "cannot record a certificate alert");
        return;
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(error = %e, "cannot record a certificate alert");
        return;
    }
    tracing::warn!(certificate = %c.id, domains = ?c.domains, "first issuance keeps failing");
}

/// A renewal failed: alert once per expiry if it is within 21 days.
pub async fn on_renewal_failure(state: &AppState, c: &Certificate, _error: &str) {
    let now = OffsetDateTime::now_utc();
    if let Some(na) = c.not_after
        && days_left(na, now) <= i64::from(THRESHOLDS[0])
    {
        raise(state, c, RENEWAL_FAILING, "renewal failed", now).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds() {
        assert_eq!(threshold_for(30), None);
        assert_eq!(threshold_for(22), None);
        assert_eq!(threshold_for(21), Some(21));
        assert_eq!(threshold_for(8), Some(21));
        assert_eq!(threshold_for(7), Some(7));
        assert_eq!(threshold_for(4), Some(7));
        assert_eq!(threshold_for(3), Some(3));
        assert_eq!(threshold_for(2), Some(3));
        assert_eq!(threshold_for(1), Some(1));
        assert_eq!(threshold_for(0), Some(1));
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(100);
        assert_eq!(days_left(now + time::Duration::hours(1), now), 1);
        assert_eq!(days_left(now + time::Duration::days(7), now), 7);
        assert_eq!(days_left(now - time::Duration::days(1), now), 0);
    }
}
