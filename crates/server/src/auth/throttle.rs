//! Sign-in lockout with backoff and brute-force alerts (spec §10).
//!
//! Three kinds of counter, kept in Postgres so every server instance sees
//! them:
//!
//! - **account**: keyed by a hash of the normalized email address that was
//!   tried, so unknown addresses are throttled exactly like real ones and
//!   lockout reveals nothing. After `auth.lockout_threshold` failures (5)
//!   the account is locked for 1 minute, doubling with each further
//!   failure up to `auth.lockout_max` (1 hour). Every failed factor counts
//!   (password, TOTP, recovery code, passkey, re-authentication).
//! - **second factor**: keyed by the user ID; only failed second factors
//!   (TOTP, recovery code, passkey step, re-authentication by code) count,
//!   with the same threshold and backoff. A correct password never resets
//!   it, so knowing the password does not buy unlimited code guesses.
//! - **network**: keyed by the client address (IPv6 per /64). After
//!   `auth.lockout_ip_threshold` failures (50) the network is locked the
//!   same way, which stops password spraying across many accounts.
//!
//! Counters restart after `auth.lockout_window` (1 hour) without failures.
//! The account and second-factor counters are cleared only when a session
//! is actually issued (after the second factor, if any); the network
//! counter is never cleared by a success.
//!
//! **Attempts are reserved before they are verified**: [`Throttle::reserve`]
//! counts the attempt as a failure up front, under a row lock on each
//! counter, and refuses with `429 rate_limited` (`reason: locked`,
//! `Retry-After`) while a counter is locked. A successful attempt gives the
//! reservation back ([`Attempt::release`]); a failed one keeps it and is
//! reported ([`Attempt::failed`]). Concurrent requests therefore cannot
//! all pass the check before any of them is recorded: at most `threshold`
//! attempts are verified per lock period.
//!
//! **Mail sends** requested anonymously (verification resends, password
//! reset links) are throttled with the same table: at most
//! [`SEND_PER_ACCOUNT`] per address and kind and [`SEND_PER_NETWORK`] per
//! client network per [`SEND_WINDOW`] (see [`reserve_send`] and
//! [`SendSlot`]). Callers answer
//! exactly as if the mail was sent, so throttling reveals nothing.
//!
//! Reaching a threshold is a **brute-force alert**: an
//! `auth.brute_force_detected` audit event, and mail to the account owner
//! (if the account exists) and to every instance admin (for existing
//! accounts and network-wide attacks).

use std::net::IpAddr;
use std::time::Duration;

use kubeify_core::{Error as CoreError, UserId};
use kubeify_db::auth as db;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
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

/// The second-factor counter key of a user.
#[must_use]
pub fn second_factor_key(user: UserId) -> String {
    format!("mfa:{user}")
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
    /// The user's second factor just reached the threshold (alert).
    pub second_factor_alert: bool,
    /// The network just reached the threshold (alert).
    pub network_alert: bool,
    /// Account failures in the current window.
    pub account_failures: i32,
    /// Second-factor failures in the current window.
    pub second_factor_failures: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counter {
    Account,
    SecondFactor,
    Network,
}

/// One reserved counter.
#[derive(Debug)]
struct Reserved {
    counter: Counter,
    key: String,
    failures: i32,
    alert: bool,
    /// The lock this reservation set (to lift again on release).
    lock: Option<OffsetDateTime>,
    /// The lock value it replaced.
    previous: Option<OffsetDateTime>,
}

/// An attempt counted in advance by [`Throttle::reserve`]. Call
/// [`Attempt::release`] when it succeeded or [`Attempt::failed`] when it
/// failed; dropping it keeps it counted as a failure (fail closed).
#[derive(Debug)]
#[must_use = "release a successful attempt or report a failed one"]
pub struct Attempt {
    reserved: Vec<Reserved>,
}

fn locked_error(until: OffsetDateTime) -> ApiError {
    let secs = (until - OffsetDateTime::now_utc()).whole_seconds().max(1);
    let secs = u64::try_from(secs).unwrap_or(1);
    super::with_reason(
        ApiError::from(CoreError::RateLimited {
            retry_after_secs: Some(secs),
        })
        .with_extension("retry_after", json!(secs)),
        "locked",
    )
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

    /// Counts an attempt as a failure before it is verified: refuses with
    /// `429` (`reason: locked`) while the account (`email`), the user's
    /// second factor (`second_factor`) or the client network (`ip`) is
    /// locked; otherwise increments each counter under a row lock and
    /// applies the lock its new count calls for.
    pub async fn reserve(
        &self,
        state: &AppState,
        email: Option<&str>,
        second_factor: Option<UserId>,
        ip: Option<IpAddr>,
    ) -> Result<Attempt, ApiError> {
        let mut wanted = Vec::with_capacity(3);
        if let Some(e) = email {
            wanted.push((Counter::Account, account_key(e), self.threshold));
        }
        if let Some(u) = second_factor {
            wanted.push((Counter::SecondFactor, second_factor_key(u), self.threshold));
        }
        if let Some(ip) = ip {
            wanted.push((Counter::Network, network_key(ip), self.ip_threshold));
        }
        let mut attempt = Attempt {
            reserved: Vec::with_capacity(wanted.len()),
        };
        for (counter, key, threshold) in wanted {
            match self.reserve_key(state, counter, key, threshold).await {
                Ok(Ok(reserved)) => attempt.reserved.push(reserved),
                Ok(Err(until)) => {
                    attempt.release(state).await?;
                    return Err(locked_error(until));
                }
                Err(e) => {
                    // Best effort: do not leave earlier counters reserved.
                    let _ = attempt.release(state).await;
                    return Err(e);
                }
            }
        }
        Ok(attempt)
    }

    /// Reserves one counter: `Ok(Err(until))` when it is locked.
    async fn reserve_key(
        &self,
        state: &AppState,
        counter: Counter,
        key: String,
        threshold: u32,
    ) -> Result<Result<Reserved, OffsetDateTime>, ApiError> {
        let now = OffsetDateTime::now_utc();
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let row = db::lock_throttle(&mut tx, &key).await?;
        if let Some(until) = row.locked_until.filter(|u| *u > now) {
            tx.rollback().await.map_err(kubeify_db::DbError::from)?;
            return Ok(Err(until));
        }
        let restart = row.failures <= 0 || row.last_failure_at + self.window < now;
        let failures = if restart {
            1
        } else {
            row.failures.saturating_add(1)
        };
        let lock = self.lock_for(failures, threshold);
        let lock = (!lock.is_zero()).then(|| now + lock);
        db::set_throttle(&mut tx, &key, failures, restart, lock.or(row.locked_until)).await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        Ok(Ok(Reserved {
            counter,
            key,
            failures,
            alert: u32::try_from(failures).is_ok_and(|n| n == threshold),
            lock,
            previous: row.locked_until,
        }))
    }

    /// Clears the account and second-factor counters once a session has
    /// been issued (never after a first factor alone).
    pub async fn succeed(
        &self,
        state: &AppState,
        email: &str,
        user: UserId,
    ) -> Result<(), ApiError> {
        db::clear_key(&state.pool, &account_key(email)).await?;
        db::clear_key(&state.pool, &second_factor_key(user)).await?;
        Ok(())
    }
}

impl Attempt {
    /// The attempt succeeded: gives every reservation back (the counters
    /// are not cleared; see [`Throttle::succeed`]).
    pub async fn release(mut self, state: &AppState) -> Result<(), ApiError> {
        for r in std::mem::take(&mut self.reserved) {
            db::release_throttle(&state.pool, &r.key, r.lock, r.previous).await?;
        }
        Ok(())
    }

    /// What the reservation recorded, as a failure.
    #[must_use]
    pub fn failure(&self) -> Failure {
        let mut out = Failure::default();
        for r in &self.reserved {
            match r.counter {
                Counter::Account => {
                    out.account_alert = r.alert;
                    out.account_failures = r.failures;
                }
                Counter::SecondFactor => {
                    out.second_factor_alert = r.alert;
                    out.second_factor_failures = r.failures;
                }
                Counter::Network => out.network_alert = r.alert,
            }
        }
        out
    }

    /// The attempt failed: keeps the reservation and records the failure
    /// (audit, alerts). `email` is the address that was tried (may not
    /// exist); `method` is `password`, `totp`, `recovery_code`, `passkey`,
    /// `setup_token`, ...
    pub async fn failed(
        self,
        state: &AppState,
        email: Option<&str>,
        method: &str,
        meta: &RequestMeta,
    ) -> Result<(), ApiError> {
        report_failure(state, email, method, meta, self.failure()).await
    }
}

/// Records a failed sign-in attempt (already counted): audit and alerts.
async fn report_failure(
    state: &AppState,
    email: Option<&str>,
    method: &str,
    meta: &RequestMeta,
    failure: Failure,
) -> Result<(), ApiError> {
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
        AuditEntry::new("auth.sign_in_failed", target.clone()).metadata(json!({
            "method": method,
            "failures": failure.account_failures,
            "second_factor_failures": failure.second_factor_failures,
        })),
    )
    .await?;
    let user_alert = failure.account_alert || failure.second_factor_alert;
    if user_alert || failure.network_alert {
        let scope = if failure.account_alert {
            "account"
        } else if failure.second_factor_alert {
            "second_factor"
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
                "second_factor_failures": failure.second_factor_failures,
            })),
        )
        .await?;
        let attempts = if failure.second_factor_alert && !failure.account_alert {
            failure.second_factor_failures
        } else {
            failure.account_failures
        }
        .to_string();
        let ip = meta
            .ip
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
        let account = email.unwrap_or("(several accounts)").to_owned();
        let when = super::when_now();
        if user_alert && let Some(u) = &user {
            crate::notify::emit(
                &mut tx,
                crate::notify::sources::security(
                    "security.brute_force",
                    u.id.as_uuid(),
                    &u.email,
                    "Repeated failed sign-ins",
                    &format!("{attempts} failed attempts; the last from {ip}."),
                    json!({"scope": scope, "method": method, "attempts": attempts, "ip": ip}),
                ),
            )
            .await?;
            super::notify(
                state,
                &mut tx,
                &u.email,
                &Template::BruteForceAlert {
                    name: u.display_name.clone(),
                    account: u.email.clone(),
                    ip: ip.clone(),
                    attempts: attempts.clone(),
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
            if user.as_ref().is_some_and(|u| u.email == admin_email) && user_alert {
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
                    attempts: if user_alert {
                        attempts.clone()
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

/// Most mails of one kind per address per [`SEND_WINDOW`].
pub const SEND_PER_ACCOUNT: i32 = 5;
/// Most anonymously requested mails per client network per [`SEND_WINDOW`].
pub const SEND_PER_NETWORK: i32 = 30;
/// The send-throttling window (restarts after a window without sends).
pub const SEND_WINDOW: Duration = Duration::from_secs(3600);

/// A mail that anonymous clients can trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendKind {
    /// Email verification resend.
    Verification,
    /// Password reset link.
    PasswordReset,
}

impl SendKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Verification => "verify",
            Self::PasswordReset => "reset",
        }
    }
}

/// The send counter key of an address for one kind of mail.
#[must_use]
pub fn send_account_key(kind: SendKind, email: &str) -> String {
    format!("send:{}:{}", kind.as_str(), account_key(email))
}

/// The send counter key of a client network.
#[must_use]
pub fn send_network_key(ip: IpAddr) -> String {
    format!("send:{}", network_key(ip))
}

/// A mail request that passed the send limits ([`reserve_send`]). Its
/// counters stay locked in the caller's transaction until
/// [`SendSlot::count`] records it.
#[derive(Debug)]
#[must_use = "count the request with SendSlot::count before committing"]
pub struct SendSlot {
    /// (key, count after this request, starts a new window)
    account: (String, i32, bool),
    network: Option<(String, i32, bool)>,
}

/// Whether another `kind` mail to `email`, requested from `ip`, may be
/// sent now (`None`: over a limit, send nothing). Locks the counters in
/// the caller's transaction; record the request with [`SendSlot::count`]
/// in the same transaction once the mail is queued. Call it for every
/// request, whether the account exists or not, and answer the same either
/// way.
pub async fn reserve_send(
    conn: &mut PgConnection,
    kind: SendKind,
    email: &str,
    ip: Option<IpAddr>,
) -> Result<Option<SendSlot>, ApiError> {
    let Some(account) = check_send(conn, send_account_key(kind, email), SEND_PER_ACCOUNT).await?
    else {
        return Ok(None);
    };
    let network = match ip {
        Some(ip) => match check_send(conn, send_network_key(ip), SEND_PER_NETWORK).await? {
            Some(n) => Some(n),
            None => return Ok(None),
        },
        None => None,
    };
    Ok(Some(SendSlot { account, network }))
}

/// Locks one send counter; the counter after this request, if allowed.
async fn check_send(
    conn: &mut PgConnection,
    key: String,
    limit: i32,
) -> Result<Option<(String, i32, bool)>, ApiError> {
    let row = db::lock_throttle(conn, &key).await?;
    let restart =
        row.failures <= 0 || row.last_failure_at + SEND_WINDOW < OffsetDateTime::now_utc();
    let sent = if restart { 0 } else { row.failures };
    Ok((sent < limit).then(|| (key, sent.saturating_add(1), restart)))
}

impl SendSlot {
    /// Records the request: against the client network always (anonymous
    /// traffic, whether the address exists or not), and against the
    /// address only when a mail was actually queued (`mailed`), so a
    /// request that sent nothing (unknown address, mail not configured, a
    /// failed transaction) never uses up the address's quota.
    pub async fn count(self, conn: &mut PgConnection, mailed: bool) -> Result<(), ApiError> {
        if mailed {
            let (key, count, restart) = &self.account;
            db::set_throttle(&mut *conn, key, *count, *restart, None).await?;
        }
        if let Some((key, count, restart)) = &self.network {
            db::set_throttle(&mut *conn, key, *count, *restart, None).await?;
        }
        Ok(())
    }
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
