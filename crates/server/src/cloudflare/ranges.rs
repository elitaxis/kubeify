//! Cloudflare's edge address ranges: fetched from `GET /ips` (no token)
//! by the `cloudflare` leader every `cloudflare.ips_refresh_interval`,
//! stored in `cloudflare_ip_ranges`, and read by routing (the DNS hint)
//! and the firewall/client-address code. The built-in list in
//! [`kubeify_core::routing::cloudflare_ips`] applies until a fetch has
//! succeeded.
//!
//! A fetched list is accepted only when every entry parses, both families
//! are present and every range passes
//! [`cloudflare_ips::range_problem`] (no wider than /8 for IPv4 or /16 for
//! IPv6, nothing in private or special-use space): the list decides who may reach servers whose firewall
//! admits only Cloudflare, so a broken or hostile answer must not open it.
//! When the stored list changes, `NOTIFY` [`CHANNEL`] tells every instance:
//! each keeps the list in force in memory ([`Cache`], loaded at start and
//! by [`listen`] on every notification) and, when it changed, re-syncs its
//! servers' routing documents (edge trust, Cloudflare-only firewalls) and
//! its panel's `CF-Connecting-IP` trust
//! ([`crate::routing::origin::ranges_changed`], decision n77).

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ipnet::IpNet;
use kubeify_core::routing::cloudflare_ips;
use kubeify_db::cloudflare as db;
use serde::Serialize;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;

use super::client::{CfError, Client, IpList};
use crate::state::AppState;

/// `NOTIFY` channel raised when the stored ranges change.
pub const CHANNEL: &str = "kubeify_cloudflare_ips";

/// After a failed fetch, wait this long before the next attempt.
pub const RETRY_AFTER_FAILURE: time::Duration = time::Duration::hours(1);

/// Where the ranges in force come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareRangesSource)]
pub enum Source {
    /// Fetched from Cloudflare.
    Fetched,
    /// The built-in list.
    BuiltIn,
}

/// The ranges in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranges {
    /// Every range (IPv4 first).
    pub nets: Vec<IpNet>,
    /// Where they come from.
    pub source: Source,
    /// When they were fetched (fetched only).
    pub fetched_at: Option<OffsetDateTime>,
}

impl Ranges {
    /// The built-in list.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            nets: cloudflare_ips::builtin_ranges(),
            source: Source::BuiltIn,
            fetched_at: None,
        }
    }

    /// Whether `ip` is a Cloudflare edge address.
    #[must_use]
    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip))
    }

    /// IPv4 ranges.
    pub fn ipv4(&self) -> impl Iterator<Item = &IpNet> {
        self.nets.iter().filter(|n| matches!(n, IpNet::V4(_)))
    }

    /// IPv6 ranges.
    pub fn ipv6(&self) -> impl Iterator<Item = &IpNet> {
        self.nets.iter().filter(|n| matches!(n, IpNet::V6(_)))
    }
}

/// The ranges in force: the stored copy, else the built-in list.
pub async fn current(pool: &sqlx::PgPool) -> Ranges {
    match db::ip_ranges(pool).await {
        Ok(Some(r)) => {
            // Stored lists were checked when fetched; check again so a
            // tampered row cannot widen whom the edges trust.
            let mut nets = cloudflare_ips::parse_ranges(&r.ipv4);
            nets.extend(cloudflare_ips::parse_ranges(&r.ipv6));
            nets.retain(cloudflare_ips::valid_range);
            if nets.is_empty() {
                Ranges::builtin()
            } else {
                Ranges {
                    nets,
                    source: Source::Fetched,
                    fetched_at: Some(r.fetched_at),
                }
            }
        }
        Ok(None) => Ranges::builtin(),
        Err(e) => {
            tracing::warn!(error = %e, "cannot read Cloudflare's address ranges; using the built-in list");
            Ranges::builtin()
        }
    }
}

/// This instance's copy of the ranges in force ([`current`]), read by
/// routing documents, firewalls and the panel's client-address logic
/// without a database round trip. Starts as the built-in list; [`load`]
/// replaces it.
#[derive(Debug, Clone)]
pub struct Cache(Arc<RwLock<Arc<Ranges>>>);

impl Default for Cache {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(Arc::new(Ranges::builtin()))))
    }
}

impl Cache {
    /// The ranges in force.
    #[must_use]
    pub fn get(&self) -> Arc<Ranges> {
        self.0
            .read()
            .map_or_else(|p| p.into_inner().clone(), |g| g.clone())
    }

    /// Replaces the ranges; returns whether the addresses changed.
    pub fn set(&self, ranges: Ranges) -> bool {
        let next = Arc::new(ranges);
        let mut g = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = g.nets != next.nets;
        *g = next;
        changed
    }
}

/// Reads the stored ranges into this instance's [`Cache`]; returns whether
/// the addresses changed.
pub async fn load(state: &AppState) -> bool {
    state.cloudflare_ranges.set(current(&state.pool).await)
}

/// Every instance: reloads the [`Cache`] when [`CHANNEL`] is notified (and
/// after a lost connection, when a notification may have been missed) and
/// re-syncs routing and the panel's trust when the addresses changed.
/// Runs until `stop`.
pub async fn listen(state: AppState, stop: CancellationToken) {
    let reload = |state: &AppState| {
        let state = state.clone();
        async move {
            if load(&state).await {
                tracing::info!("Cloudflare's address ranges changed; re-syncing routing");
                crate::routing::origin::ranges_changed(&state);
            }
        }
    };
    let mut backoff = Duration::from_millis(500);
    loop {
        let connect = async {
            let mut l = kubeify_db::pool::listener(&state.pool).await?;
            l.listen(CHANNEL).await?;
            Ok::<_, sqlx::Error>(l)
        };
        let mut l = tokio::select! {
            () = stop.cancelled() => return,
            r = connect => match r {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "Cloudflare ranges listener: connect failed");
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            },
        };
        backoff = Duration::from_millis(500);
        // Anything stored before this LISTEN took effect.
        reload(&state).await;
        loop {
            let n = tokio::select! {
                () = stop.cancelled() => return,
                n = l.try_recv() => n,
            };
            match n {
                // A change, or some may have been missed: read the list.
                Ok(_) => reload(&state).await,
                Err(e) => {
                    tracing::warn!(error = %e, "Cloudflare ranges listener failed; reconnecting");
                    break;
                }
            }
        }
    }
}

/// Validates a fetched list; returns it normalized (sorted, deduplicated).
///
/// # Errors
///
/// What is wrong with it.
pub fn validate(list: &IpList) -> Result<(Vec<String>, Vec<String>), String> {
    let parse = |items: &[String], v4: bool| -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for s in items {
            let n: IpNet = s
                .trim()
                .parse()
                .map_err(|_| format!("'{s}' is not an address range"))?;
            if matches!(n, IpNet::V4(_)) != v4 {
                return Err(format!("'{s}' is in the wrong list"));
            }
            if let Some(problem) = cloudflare_ips::range_problem(&n) {
                return Err(format!("'{s}' {problem}"));
            }
            out.push(n.trunc().to_string());
        }
        out.sort();
        out.dedup();
        if out.is_empty() {
            return Err(format!(
                "the {} list is empty",
                if v4 { "IPv4" } else { "IPv6" }
            ));
        }
        Ok(out)
    };
    Ok((
        parse(&list.ipv4_cidrs, true)?,
        parse(&list.ipv6_cidrs, false)?,
    ))
}

/// Fetches the ranges and stores them. Returns whether they changed.
///
/// # Errors
///
/// The fetch failure (also recorded on the stored row).
pub async fn refresh(state: &AppState) -> Result<bool, String> {
    let client = Client::new(&state.config.cloudflare.api_url, None);
    let fetched = client.ips().await.map_err(|e: CfError| e.to_string());
    let result = fetched.and_then(|l| validate(&l).map(|(v4, v6)| (v4, v6, l.etag)));
    match result {
        Ok((v4, v6, etag)) => {
            let mut tx = state.pool.begin().await.map_err(|e| e.to_string())?;
            let changed = db::store_ip_ranges(&mut *tx, &v4, &v6, etag.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            if changed {
                sqlx::query("SELECT pg_notify($1, 'changed')")
                    .bind(CHANNEL)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            tx.commit().await.map_err(|e| e.to_string())?;
            if changed {
                tracing::info!(
                    ipv4 = v4.len(),
                    ipv6 = v6.len(),
                    "Cloudflare's address ranges changed"
                );
            }
            Ok(changed)
        }
        Err(e) => {
            if let Err(db) = db::record_ip_ranges_failure(&state.pool, &e).await {
                tracing::warn!(error = %db, "cannot record a failed Cloudflare ranges fetch");
            }
            Err(e)
        }
    }
}

/// Whether a refresh is due.
pub async fn refresh_due(state: &AppState) -> bool {
    let every = time::Duration::try_from(state.config.cloudflare.ips_refresh_interval)
        .unwrap_or(time::Duration::days(1));
    let now = OffsetDateTime::now_utc();
    match db::ip_ranges(&state.pool).await {
        Ok(Some(r)) => {
            let next = if r.last_error.is_some() {
                (r.last_attempt_at + RETRY_AFTER_FAILURE).min(r.fetched_at + every)
            } else {
                r.fetched_at + every
            };
            now >= next
        }
        Ok(None) => true,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(v4: &[&str], v6: &[&str]) -> IpList {
        IpList {
            ipv4_cidrs: v4.iter().map(|s| (*s).to_owned()).collect(),
            ipv6_cidrs: v6.iter().map(|s| (*s).to_owned()).collect(),
            etag: None,
        }
    }

    #[test]
    fn fetched_lists_are_checked() {
        let (v4, v6) = validate(&list(
            &["104.16.0.0/13", "173.245.48.0/20", "104.16.0.0/13"],
            &["2606:4700::/32"],
        ))
        .unwrap();
        assert_eq!(v4, vec!["104.16.0.0/13", "173.245.48.0/20"]);
        assert_eq!(v6, vec!["2606:4700::/32"]);
        assert!(validate(&list(&["0.0.0.0/0"], &["2606:4700::/32"])).is_err());
        assert!(validate(&list(&["104.16.0.0/13"], &["::/0"])).is_err());
        assert!(validate(&list(&["104.16.0.0/13"], &[])).is_err());
        assert!(validate(&list(&["nope"], &["2606:4700::/32"])).is_err());
        assert!(validate(&list(&["2606:4700::/32"], &["2606:4700::/32"])).is_err());
        assert!(validate(&list(&["10.0.0.0/8"], &["2606:4700::/32"])).is_err());
        assert!(validate(&list(&["104.16.0.0/13"], &["fd00::/16"])).is_err());
        let cache = Cache::default();
        assert_eq!(cache.get().source, Source::BuiltIn);
        assert!(!cache.set(Ranges::builtin()), "same addresses");
        assert!(cache.set(Ranges {
            nets: vec!["104.16.0.0/13".parse().unwrap()],
            source: Source::Fetched,
            fetched_at: None,
        }));
        assert_eq!(cache.get().nets.len(), 1);
        let b = Ranges::builtin();
        assert!(b.contains(&"104.21.14.239".parse().unwrap()));
        assert!(!b.contains(&"192.0.2.1".parse().unwrap()));
        assert!(b.ipv4().count() > 0 && b.ipv6().count() > 0);
    }
}
