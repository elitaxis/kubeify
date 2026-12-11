//! Cloudflare connections: the sealed token, the check (token, accounts,
//! zones, capabilities), its notifications, and the leader loop that
//! re-checks every connection daily.

use std::time::Duration;

use kubeify_core::OrgId;
use kubeify_db::cloudflare::{self as db, CheckResult, Connection, TokenFacts};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::check::{self, ZoneEntry};
use super::client::{CfError, Client, RetryPolicy, TokenKind};
use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::secrets::SecretContext;
use crate::state::AppState;

/// Notify this long before a token expires.
pub const EXPIRY_WARNING: time::Duration = time::Duration::days(14);
/// Longest a check may take.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(180);
/// How long a check started from the dashboard probes zones (the panel
/// answers every request within 30 s); the rest is checked in the
/// background.
pub const INTERACTIVE_PROBE_BUDGET: Duration = Duration::from_secs(15);

/// Failures outside Cloudflare's answers (database, keys).
#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    /// Database.
    #[error(transparent)]
    Db(#[from] kubeify_db::DbError),
    /// Encryption keys.
    #[error("cannot open the stored token: {0}")]
    Crypto(String),
}

impl From<ConnectionError> for kubeify_core::Error {
    fn from(e: ConnectionError) -> Self {
        match e {
            ConnectionError::Db(d) => d.into(),
            ConnectionError::Crypto(m) => Self::Internal(m.into()),
        }
    }
}

/// Encryption context of a connection's token.
#[must_use]
pub fn token_context(org: Option<OrgId>, id: Uuid) -> SecretContext {
    match org {
        Some(o) => SecretContext::org(o, "cloudflare_connection.token"),
        None => SecretContext::instance("cloudflare_connection.token"),
    }
    .for_object(id)
}

/// Seals a token for a connection.
///
/// # Errors
///
/// When the owner's data key cannot be used.
pub async fn seal(
    state: &AppState,
    org: Option<OrgId>,
    id: Uuid,
    token: &str,
) -> Result<Vec<u8>, ConnectionError> {
    state
        .keyring
        .encrypt(&token_context(org, id), token.trim().as_bytes())
        .await
        .map_err(|e| ConnectionError::Crypto(e.to_string()))
}

/// The connection's token (either sealing format).
///
/// # Errors
///
/// When it cannot be decrypted or read.
pub async fn token(state: &AppState, c: &Connection) -> Result<Zeroizing<String>, ConnectionError> {
    let crypto = |e: crate::secrets::CryptoError| ConnectionError::Crypto(e.to_string());
    if c.token_format == "dns_provider" {
        let plain = state
            .keyring
            .decrypt(
                &crate::certs::acme::provider_context(c.org_id, c.id),
                &c.token,
            )
            .await
            .map_err(crypto)?;
        let v: Value = serde_json::from_slice(plain.expose())
            .map_err(|_| ConnectionError::Crypto("stored credentials are unreadable".into()))?;
        let t = v["api_token"]
            .as_str()
            .ok_or_else(|| ConnectionError::Crypto("stored credentials have no token".into()))?;
        return Ok(Zeroizing::new(t.trim().to_owned()));
    }
    let plain = state
        .keyring
        .decrypt(&token_context(c.org_id, c.id), &c.token)
        .await
        .map_err(crypto)?;
    let s = std::str::from_utf8(plain.expose())
        .map_err(|_| ConnectionError::Crypto("stored token is unreadable".into()))?;
    Ok(Zeroizing::new(s.to_owned()))
}

/// A client for `token` with the configured base URL and retries.
#[must_use]
pub fn client(state: &AppState, token: &str) -> Client {
    Client::new(&state.config.cloudflare.api_url, Some(token)).with_retry(RetryPolicy {
        max_retries: state.config.cloudflare.max_retries,
        ..RetryPolicy::default()
    })
}

/// A client for a stored connection.
///
/// # Errors
///
/// When the token cannot be opened.
pub async fn client_for(state: &AppState, c: &Connection) -> Result<Client, ConnectionError> {
    let t = token(state, c).await?;
    Ok(client(state, &t))
}

/// Names of the zones a connection holds.
#[must_use]
pub fn zone_names(c: &Connection) -> Vec<String> {
    check::parse_zones(&c.zones)
        .into_iter()
        .map(|z| z.name)
        .collect()
}

/// The zone (longest suffix) of `name` among the connection's zones.
#[must_use]
pub fn zone_of(c: &Connection, name: &str) -> Option<ZoneEntry> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    check::parse_zones(&c.zones)
        .into_iter()
        .filter(|z| name == z.name || name.ends_with(&format!(".{}", z.name)))
        .max_by_key(|z| z.name.len())
}

fn parse_time(s: Option<&str>) -> Option<OffsetDateTime> {
    s.and_then(|s| OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok())
}

/// What a check found, before it is stored.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// `ok`, `limited`, `failed`, `error`.
    pub status: &'static str,
    /// What went wrong (failed, error) or what is missing (limited).
    pub error: Option<String>,
    /// Token facts, when Cloudflare verified the token.
    pub token: Option<(String, TokenKind, String, Option<OffsetDateTime>)>,
    /// Accounts (`[{id, name}]`), when listed.
    pub accounts: Option<Value>,
    /// Zones with capabilities, when listed.
    pub zones: Option<Vec<ZoneEntry>>,
    /// Every zone was probed (false: the time budget ran out).
    pub complete: bool,
}

impl Outcome {
    /// An outcome without token facts, accounts or zones.
    #[must_use]
    pub const fn bare(status: &'static str, error: Option<String>) -> Self {
        Self {
            status,
            error,
            token: None,
            accounts: None,
            zones: None,
            complete: true,
        }
    }
}

/// Checks `token` against Cloudflare: verifies it (user or account token),
/// lists accounts and zones and probes every capability on each zone
/// (until `deadline`, if any).
pub async fn inspect(
    client: &Client,
    account_hint: Option<&str>,
    deadline: Option<tokio::time::Instant>,
) -> Outcome {
    let info = match client.verify_token(account_hint).await {
        Ok(i) => i,
        Err(e @ CfError::Auth(_)) => {
            return Outcome::bare("failed", Some(e.to_string()));
        }
        Err(e) => {
            return Outcome::bare("error", Some(e.to_string()));
        }
    };
    let facts = Some((
        info.status.id.clone(),
        info.kind,
        info.status.status.clone(),
        parse_time(info.status.expires_on.as_deref()),
    ));
    if info.status.status != "active" {
        return Outcome {
            status: "failed",
            error: Some(format!(
                "Cloudflare reports the token as {}",
                if info.status.status.is_empty() {
                    "not active"
                } else {
                    &info.status.status
                }
            )),
            token: facts,
            accounts: None,
            zones: None,
            complete: true,
        };
    }
    let accounts = match client.accounts().await {
        Ok(a) => Some(json!(
            a.iter()
                .map(|a| json!({"id": a.id, "name": a.name}))
                .collect::<Vec<_>>()
        )),
        Err(_) => info
            .account_id
            .as_ref()
            .map(|id| json!([{"id": id, "name": ""}])),
    };
    let zones = match client.zones(None).await {
        Ok(z) => z,
        Err(e @ (CfError::Forbidden(_) | CfError::Auth(_))) => {
            return Outcome {
                status: "limited",
                error: Some(format!(
                    "the token cannot list zones (it needs Zone → Zone → Read): {e}"
                )),
                token: facts,
                accounts,
                zones: Some(Vec::new()),
                complete: true,
            };
        }
        Err(e) => {
            return Outcome {
                status: "error",
                error: Some(e.to_string()),
                token: facts,
                accounts,
                zones: None,
                complete: true,
            };
        }
    };
    let mut entries: Vec<ZoneEntry> = zones.iter().map(ZoneEntry::from_zone).collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let (entries, complete) = check::probe_zones(client, entries, deadline).await;
    let status = check::status_of(&entries);
    let error = if entries.is_empty() {
        Some("the token can see no zones; give it access to the zones Kubeify should manage".into())
    } else {
        None
    };
    Outcome {
        status,
        error,
        token: facts,
        accounts,
        zones: Some(entries),
        complete,
    }
}

/// The account ID to verify an account token against on a re-check.
fn account_hint(c: &Connection) -> Option<String> {
    (c.token_kind.as_deref() == Some("account"))
        .then(|| {
            c.accounts.as_array()?.first()?["id"]
                .as_str()
                .map(str::to_owned)
        })
        .flatten()
}

/// Checks a stored connection now and records the result (and raises
/// notifications). Returns the updated row (unchanged when the token was
/// replaced meanwhile).
///
/// # Errors
///
/// Database or key failures (Cloudflare's answers are part of the result).
pub async fn check_now(state: &AppState, c: &Connection) -> Result<Connection, ConnectionError> {
    check_with(state, c, account_hint(c).as_deref(), None)
        .await
        .map(|(c, _)| c)
}

/// A check started from the dashboard: probing stops after
/// [`INTERACTIVE_PROBE_BUDGET`] and a background check finishes the zones
/// left.
///
/// # Errors
///
/// Database or key failures.
pub async fn check_interactive(
    state: &AppState,
    c: &Connection,
) -> Result<Connection, ConnectionError> {
    let deadline = tokio::time::Instant::now() + INTERACTIVE_PROBE_BUDGET;
    let (updated, complete) =
        check_with(state, c, account_hint(c).as_deref(), Some(deadline)).await?;
    if !complete {
        let state = state.clone();
        let row = updated.clone();
        tokio::spawn(async move {
            if let Err(e) = check_now(&state, &row).await {
                tracing::warn!(connection = %row.id, error = %e, "cannot finish a Cloudflare connection check");
            }
        });
    }
    Ok(updated)
}

/// Checks a stored connection (`hint`: the account of an account-owned
/// token; `deadline`: when to stop probing zones). The second value is
/// whether every zone was probed.
///
/// # Errors
///
/// Database or key failures.
pub async fn check_with(
    state: &AppState,
    c: &Connection,
    hint: Option<&str>,
    deadline: Option<tokio::time::Instant>,
) -> Result<(Connection, bool), ConnectionError> {
    let t = token(state, c).await?;
    let cl = client(state, &t);
    let limit = if deadline.is_some() {
        INTERACTIVE_PROBE_BUDGET * 2 - Duration::from_secs(5)
    } else {
        CHECK_TIMEOUT
    };
    let out = match tokio::time::timeout(limit, inspect(&cl, hint, deadline)).await {
        Ok(o) => o,
        Err(_) => Outcome::bare("error", Some("Cloudflare did not answer in time".into())),
    };
    let updated = store(state, c, &out).await?;
    let Some(updated) = updated else {
        let current = db::get_connection(&state.pool, c.id)
            .await?
            .unwrap_or_else(|| c.clone());
        return Ok((current, true));
    };
    // A migrated token is resealed in the connection's own format once it
    // is known to work.
    if updated.token_format == "dns_provider" && matches!(out.status, "ok" | "limited") {
        match seal(state, updated.org_id, updated.id, &t).await {
            Ok(new) => {
                if let Err(e) =
                    db::reseal_token(&state.pool, updated.id, &updated.token, &new).await
                {
                    tracing::warn!(error = %e, "cannot reseal a migrated Cloudflare token");
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot reseal a migrated Cloudflare token"),
        }
    }
    alert(state, &updated).await;
    let current = db::get_connection(&state.pool, c.id)
        .await?
        .unwrap_or(updated);
    Ok((current, out.complete))
}

async fn store(
    state: &AppState,
    c: &Connection,
    out: &Outcome,
) -> Result<Option<Connection>, ConnectionError> {
    let zones = out
        .zones
        .as_ref()
        .map(|z| serde_json::to_value(z).unwrap_or_else(|_| json!([])));
    let token = out
        .token
        .as_ref()
        .map(|(id, kind, status, exp)| TokenFacts {
            id: Some(id.as_str()).filter(|s| !s.is_empty()),
            kind: Some(kind.as_str()),
            status: Some(status.as_str()).filter(|s| !s.is_empty()),
            expires_at: *exp,
        });
    Ok(db::record_check(
        &state.pool,
        c.id,
        &c.token,
        &CheckResult {
            status: out.status,
            error: out.error.as_deref(),
            token,
            accounts: out.accounts.as_ref(),
            zones: zones.as_ref(),
        },
    )
    .await?)
}

/// The notification keys the connection's state calls for.
#[must_use]
pub fn alert_keys(c: &Connection, now: OffsetDateTime) -> Vec<String> {
    let mut keys = Vec::new();
    if c.status == "failed" {
        keys.push("failed".to_owned());
    }
    if let Some(exp) = c.token_expires_at
        && c.status != "failed"
        && exp - now <= EXPIRY_WARNING
    {
        keys.push(format!("expiring:{}", exp.unix_timestamp()));
    }
    keys
}

fn audit_target(c: &Connection) -> AuditTarget {
    match c.org_id {
        Some(o) => AuditTarget::org(o, "cloudflare_connection", c.id, c.name.clone()),
        None => AuditTarget::instance(
            "cloudflare_connection",
            Some(c.id.to_string()),
            c.name.clone(),
        ),
    }
}

/// Sends the notifications the connection's state calls for, once each.
pub async fn alert(state: &AppState, c: &Connection) {
    let now = OffsetDateTime::now_utc();
    let keys = alert_keys(c, now);
    if let Err(e) = db::retain_alerted(&state.pool, c.id, &keys).await {
        tracing::warn!(error = %e, "cannot update Cloudflare connection alerts");
        return;
    }
    for key in keys {
        if c.alerted.contains(&key) {
            continue;
        }
        let r: Result<(), kubeify_db::DbError> = async {
            let mut tx = state.pool.begin().await?;
            if !db::mark_alerted(&mut *tx, c.id, &key).await? {
                return Ok(());
            }
            let (action, event) = if key == "failed" {
                let why = c
                    .last_check_error
                    .clone()
                    .unwrap_or_else(|| "Cloudflare refused the token".into());
                (
                    "cloudflare_connection.failing",
                    crate::notify::sources::cloudflare_connection_failing(c, &why),
                )
            } else {
                let days = c
                    .token_expires_at
                    .map_or(0, |e| (e - now).whole_days().max(0));
                (
                    "cloudflare_connection.token_expiring",
                    crate::notify::sources::cloudflare_token_expiring(c, days),
                )
            };
            record_system(
                &mut tx,
                AuditEntry::new(action, audit_target(c)).metadata(json!({
                    "status": c.status,
                    "error": c.last_check_error,
                    "token_expires_at": c.token_expires_at.map(OffsetDateTime::unix_timestamp),
                })),
            )
            .await?;
            crate::notify::emit(&mut tx, event).await?;
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "cannot raise a Cloudflare connection alert");
        }
    }
}

/// One pass of the leader: re-check connections not checked within
/// `cloudflare.check_interval` (a few per pass).
pub async fn recheck_due(state: &AppState) -> Result<usize, ConnectionError> {
    let interval = time::Duration::try_from(state.config.cloudflare.check_interval)
        .unwrap_or(time::Duration::days(1));
    let due = db::connections_due(&state.pool, OffsetDateTime::now_utc() - interval, 10).await?;
    let n = due.len();
    for c in due {
        match check_now(state, &c).await {
            Ok(u) => {
                tracing::info!(connection = %u.id, status = %u.status, "checked a Cloudflare connection")
            }
            Err(e) => {
                tracing::warn!(connection = %c.id, error = %e, "cannot check a Cloudflare connection")
            }
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(status: &str, expires: Option<OffsetDateTime>) -> Connection {
        Connection {
            id: Uuid::nil(),
            org_id: None,
            name: "cf".into(),
            token: vec![],
            token_format: "token".into(),
            token_id: None,
            token_kind: Some("account".into()),
            token_status: None,
            token_expires_at: expires,
            accounts: json!([{"id": "acc1", "name": "A"}]),
            zones: json!([{"name": "example.com"}, {"name": "a.example.com"}]),
            status: status.into(),
            last_check_at: None,
            last_check_error: None,
            last_ok_at: None,
            alerted: vec![],
            manage_dns: true,
            created_by: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn alerts_zones_and_hints() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(alert_keys(&conn("failed", None), now), vec!["failed"]);
        assert!(alert_keys(&conn("ok", Some(now + time::Duration::days(30))), now).is_empty());
        let soon = now + time::Duration::days(3);
        assert_eq!(
            alert_keys(&conn("ok", Some(soon)), now),
            vec![format!("expiring:{}", soon.unix_timestamp())]
        );
        let c = conn("ok", None);
        assert_eq!(
            zone_of(&c, "x.a.example.com").unwrap().name,
            "a.example.com"
        );
        assert_eq!(zone_of(&c, "example.com.").unwrap().name, "example.com");
        assert!(zone_of(&c, "notexample.com").is_none());
        assert_eq!(account_hint(&c).as_deref(), Some("acc1"));
        assert_eq!(zone_names(&c), vec!["example.com", "a.example.com"]);
    }
}
