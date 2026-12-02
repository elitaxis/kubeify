//! Sign-in lockout with backoff and brute-force alerts (spec §10).
//!
//! Two counters per failed sign-in, kept in Postgres so every server
//! instance sees them:
//!
//! - **account**: keyed by a hash of the normalized email address that was
//!   tried, so unknown addresses are throttled exactly like real ones and
//!   lockout reveals nothing. After `auth.lockout_threshold` failures (5)
//!   the account is locked for 1 minute, doubling with each further
//!   failure up to `auth.lockout_max` (1 hour).
//! - **network**: keyed by the client address (IPv6 per /64). After
//!   `auth.lockout_ip_threshold` failures (50) the network is locked the
//!   same way, which stops password spraying across many accounts.
//!
//! Counters restart after `auth.lockout_window` (1 hour) without failures.
//! A successful sign-in clears the account counter (not the network one).
//! While locked, sign-in attempts are refused before any password check
//! with `429 rate_limited` and `Retry-After`.
//!
//! Reaching a threshold is a **brute-force alert**: an
//! `auth.brute_force_detected` audit event, and mail to the account owner
//! (if the account exists) and to every instance admin (for existing
//! accounts and network-wide attacks).

use std::net::IpAddr;
use std::time::Duration;

use kubeify_core::Error as CoreError;
use kubeify_db::auth as db;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::actor::RequestMeta;
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::config::AuthConfig;
use crate::error::ApiError;
use crate::http::rate_limit::bucket;
use crate::mail::Template;
use crate::state::AppState;

/// Lockout policy.
#[derive(Debug, Clone, Copy)]
pub struct Throttle {
    threshold: u32,
    ip_threshold: u32,
    window: Duration,
    max: Duration,
}

/// Base lock duration (doubles per failure past the threshold).
const BASE_LOCK: Duration = Duration::from_secs(60);

/// The counter key of an email address.
#[must_use]
pub fn account_key(email: &str) -> String {
    let digest = Sha256::digest(email.trim().to_lowercase().as_bytes());
    format!("acct:{}", hex::encode(&digest[..16]))
}

/// The counter key of a client address.
#[must_use]
pub fn network_key(ip: IpAddr) -> String {
    format!("ip:{}", bucket(ip))
}

/// What a recorded failure triggered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Failure {
    /// The account just reached the threshold (alert).
    pub account_alert: bool,
    /// The network just reached the threshold (alert).
    pub network_alert: bool,
    /// Account failures in the current window.
    pub account_failures: i32,
}

impl Throttle {
    /// From configuration.
    #[must_use]
    pub fn from_config(cfg: &AuthConfig) -> Self {
        Self {
            threshold: cfg.lockout_threshold,
            ip_threshold: cfg.lockout_ip_threshold,
            window: cfg.lockout_window,
            max: cfg.lockout_max,
        }
    }

    /// Lock duration after `failures` (0 below the threshold).
    #[must_use]
    pub fn lock_for(&self, failures: i32, threshold: u32) -> Duration {
        let Ok(failures) = u32::try_from(failures) else {
            return Duration::ZERO;
        };
        if failures < threshold {
            return Duration::ZERO;
        }
        let doublings = (failures - threshold).min(20);
        BASE_LOCK.saturating_mul(1_u32 << doublings).min(self.max)
    }

    fn keys(email: Option<&str>, ip: Option<IpAddr>) -> Vec<String> {
        let mut keys = Vec::with_capacity(2);
        if let Some(e) = email {
            keys.push(account_key(e));
        }
        if let Some(ip) = ip {
            keys.push(network_key(ip));
        }
        keys
    }

    /// Refuses with `429` while the account or network is locked.
    pub async fn check(
        &self,
        state: &AppState,
        email: Option<&str>,
        ip: Option<IpAddr>,
    ) -> Result<(), ApiError> {
        let keys = Self::keys(email, ip);
        if keys.is_empty() {
            return Ok(());
        }
        if let Some(until) = db::locked_until(&state.pool, &keys).await? {
            let secs = (until - OffsetDateTime::now_utc()).whole_seconds().max(1);
            let secs = u64::try_from(secs).unwrap_or(1);
            return Err(super::with_reason(
                ApiError::from(CoreError::RateLimited {
                    retry_after_secs: Some(secs),
                })
                .with_extension("retry_after", json!(secs)),
                "locked",
            ));
        }
        Ok(())
    }

    /// Records a failed attempt and applies locks.
    pub async fn fail(
        &self,
        state: &AppState,
        email: Option<&str>,
        ip: Option<IpAddr>,
    ) -> Result<Failure, ApiError> {
        let window = i64::try_from(self.window.as_secs()).unwrap_or(i64::MAX);
        let now = OffsetDateTime::now_utc();
        let mut out = Failure::default();
        if let Some(email) = email {
            let key = account_key(email);
            let n = db::record_failure(&state.pool, &key, window).await?;
            out.account_failures = n;
            let lock = self.lock_for(n, self.threshold);
            if !lock.is_zero() {
                db::lock_key(&state.pool, &key, now + lock).await?;
            }
            out.account_alert = u32::try_from(n).is_ok_and(|n| n == self.threshold);
        }
        if let Some(ip) = ip {
            let key = network_key(ip);
            let n = db::record_failure(&state.pool, &key, window).await?;
            let lock = self.lock_for(n, self.ip_threshold);
            if !lock.is_zero() {
                db::lock_key(&state.pool, &key, now + lock).await?;
            }
            out.network_alert = u32::try_from(n).is_ok_and(|n| n == self.ip_threshold);
        }
        Ok(out)
    }

    /// Clears the account counter after a successful sign-in.
    pub async fn succeed(&self, state: &AppState, email: &str) -> Result<(), ApiError> {
        db::clear_key(&state.pool, &account_key(email)).await?;
        Ok(())
    }
}

/// Records a failed sign-in attempt: audit, counters, and alerts.
/// `email` is the address that was tried (may not exist); `method` is
/// `password`, `totp`, `recovery_code`, `passkey`, `setup_token`, ...
pub async fn record_failure(
    state: &AppState,
    email: Option<&str>,
    method: &str,
    meta: &RequestMeta,
) -> Result<(), ApiError> {
    let throttle = state.auth.throttle;
    let failure = throttle.fail(state, email, meta.ip).await?;
    let user = match email {
        Some(e) => kubeify_db::tenancy::find_user_by_email(&state.pool, e).await?,
        None => None,
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let target = match &user {
        Some(u) => AuditTarget::instance("user", Some(u.id.to_string()), &u.email),
        None => AuditTarget::instance("user", None, email.unwrap_or("")),
    };
    audit::record_anonymous(
        &mut tx,
        email.unwrap_or("anonymous"),
        meta,
        AuditEntry::new("auth.sign_in_failed", target.clone())
            .metadata(json!({"method": method, "failures": failure.account_failures})),
    )
    .await?;
    if failure.account_alert || failure.network_alert {
        let scope = if failure.account_alert {
            "account"
        } else {
            "network"
        };
        audit::record_anonymous(
            &mut tx,
            email.unwrap_or("anonymous"),
            meta,
            AuditEntry::new("auth.brute_force_detected", target).metadata(json!({
                "scope": scope,
                "method": method,
                "failures": failure.account_failures,
            })),
        )
        .await?;
        let ip = meta
            .ip
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
        let account = email.unwrap_or("(several accounts)").to_owned();
        let when = super::when_now();
        if failure.account_alert
            && let Some(u) = &user
        {
            super::notify(
                state,
                &mut tx,
                &u.email,
                &Template::BruteForceAlert {
                    name: u.display_name.clone(),
                    account: u.email.clone(),
                    ip: ip.clone(),
                    attempts: failure.account_failures.to_string(),
                    when: when.clone(),
                    security_url: super::link(state, super::paths::SECURITY),
                },
            )
            .await?;
        }
        // Admins hear about attacks on real accounts and on the whole
        // instance (network threshold), not about every unknown address an
        // attacker tries (that would let them flood admin inboxes).
        let admins = if failure.network_alert || user.is_some() {
            db::list_instance_admins(&mut *tx).await?
        } else {
            Vec::new()
        };
        for (_, admin_email, admin_name) in admins {
            if user.as_ref().is_some_and(|u| u.email == admin_email) && failure.account_alert {
                continue;
            }
            super::notify(
                state,
                &mut tx,
                &admin_email,
                &Template::BruteForceAlert {
                    name: admin_name,
                    account: account.clone(),
                    ip: ip.clone(),
                    attempts: if failure.account_alert {
                        failure.account_failures.to_string()
                    } else {
                        "many".to_owned()
                    },
                    when: when.clone(),
                    security_url: super::link(state, "/settings/audit"),
                },
            )
            .await?;
        }
        tracing::warn!(scope, method, "possible brute-force attack on sign-in");
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        let t = Throttle::from_config(&AuthConfig::default());
        assert_eq!(t.lock_for(4, 5), Duration::ZERO);
        assert_eq!(t.lock_for(5, 5), Duration::from_secs(60));
        assert_eq!(t.lock_for(6, 5), Duration::from_secs(120));
        assert_eq!(t.lock_for(7, 5), Duration::from_secs(240));
        assert_eq!(t.lock_for(100, 5), Duration::from_secs(3600));
        assert_eq!(t.lock_for(-1, 5), Duration::ZERO);
    }

    #[test]
    fn keys_hide_the_email_and_group_networks() {
        let k = account_key(" Ada@Example.com ");
        assert_eq!(k, account_key("ada@example.com"));
        assert!(!k.contains("ada"));
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        assert_eq!(network_key(a), network_key(b));
    }
}
