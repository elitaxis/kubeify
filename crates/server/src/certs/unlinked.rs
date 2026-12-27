//! Certificates for the page unknown host names get (decision n92).
//!
//! A name nothing is linked to answers "This site doesn't exist" (n65).
//! Over HTTPS that needs a certificate for the name on the server the
//! visitor reached:
//!
//! ```text
//!  visitor ─▶ page (agent) ─ UnlinkedHosts ─▶ tls_unlinked_hosts (reported)
//!                                                │ certs leader: DNS check
//!                                                ▼
//!                                             verified ─▶ instance wildcard covering it,
//!                                                         else its own order (HTTP-01)
//!  routing drops a name ─▶ tls_unlinked_hosts (unrouted) ─▶ the certificate it had stays
//! ```
//!
//! - A `Host` header is a claim, not a fact: a name is ordered only after
//!   its DNS was seen pointing at Kubeify, so nobody can spend the ACME
//!   account's limits on names that do not reach it.
//! - Anyone can point DNS here, so orders are few: [`MAX_PER_DAY`] for the
//!   instance and [`MAX_PER_DOMAIN`] per domain and week. Let's Encrypt
//!   allows a domain 50 a week, and real sites under it need them.
//! - A report never brings another organization's certificate, or an
//!   uploaded one, to a server: only the instance's automatic wildcard and
//!   certificates ordered here.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};

use kubeify_core::ServerId;
use kubeify_core::validate::domain::{DomainName, DomainPolicy};
use kubeify_db::DbError;
use kubeify_db::certs::{self as db, Certificate, UnlinkedHost};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{issue, select};
use crate::state::AppState;

/// New certificates for unlinked names per day, all servers together.
pub const MAX_PER_DAY: usize = 20;
/// New certificates for unlinked names per domain and [`KEEP_ORDERS`].
pub const MAX_PER_DOMAIN: usize = 5;
/// How long an order counts towards [`MAX_PER_DOMAIN`]; its row stays at
/// least that long.
pub const KEEP_ORDERS: time::Duration = time::Duration::days(7);
/// An order that failed this often is given up (until its row goes).
pub const MAX_FAILURES: i32 = 5;
/// Names nobody asked for in this many days are forgotten.
pub const FORGET_AFTER_DAYS: i32 = 30;
/// Reported names per server waiting for their DNS check.
pub const MAX_UNVERIFIED: i64 = 50;
/// Names taken from one report.
pub const MAX_REPORT: usize = 32;
/// DNS checks at once.
const CHECKS: i64 = 8;

/// The names of a report worth checking: public host names, normalized.
#[must_use]
pub fn reportable(hostnames: &[String]) -> Vec<String> {
    let names: BTreeSet<String> = hostnames
        .iter()
        .take(MAX_REPORT)
        .filter_map(|h| DomainName::parse(h, DomainPolicy::HOSTNAME).ok())
        .map(|d| d.as_str().to_owned())
        .filter(|h| !h.ends_with(".kubeify.internal"))
        .collect();
    names.into_iter().collect()
}

/// The domain an order counts against: the last two labels. Coarser than
/// the registered domain under suffixes like `co.uk`, which only makes the
/// limit stricter there.
#[must_use]
pub fn limit_domain(host: &str) -> &str {
    host.rmatch_indices('.')
        .nth(1)
        .map_or(host, |(i, _)| &host[i + 1..])
}

/// Whether one more order for `host` fits the limits, given the
/// certificates ordered for unlinked names so far.
#[must_use]
pub fn within_limits(host: &str, ordered: &[Certificate], now: OffsetDateTime) -> bool {
    let day = ordered
        .iter()
        .filter(|c| c.created_at > now - time::Duration::DAY)
        .count();
    let domain = ordered
        .iter()
        .filter(|c| c.created_at > now - KEEP_ORDERS)
        .filter(|c| {
            c.domains
                .iter()
                .any(|d| limit_domain(d) == limit_domain(host))
        })
        .count();
    day < MAX_PER_DAY && domain < MAX_PER_DOMAIN
}

/// Unlinked names and the certificates ordered for them.
#[derive(Debug, Default)]
pub struct Unlinked {
    hosts: Vec<UnlinkedHost>,
    certs: Vec<Certificate>,
}

impl Unlinked {
    /// Loads them, after forgetting names that are routed again or that
    /// nobody asks for.
    pub async fn load(state: &AppState) -> Result<Self, DbError> {
        db::purge_unlinked_hosts(&state.pool, FORGET_AFTER_DAYS).await?;
        Ok(Self {
            hosts: db::list_unlinked_hosts(&state.pool).await?,
            certs: db::list_unlinked_certificates(&state.pool).await?,
        })
    }

    /// Whether the wildcard `name` covers one of the names.
    #[must_use]
    pub fn needs(&self, name: &str) -> bool {
        self.hosts.iter().any(|h| select::covers(name, &h.hostname))
    }

    /// Adds the certificates of the page to each Traefik's set. `certs`:
    /// the certificates of routed names; `wildcard`: the instance's
    /// automatic `*.base`.
    pub fn add_to<'a>(
        &'a self,
        desired: &mut BTreeMap<(ServerId, String), Vec<&'a Certificate>>,
        certs: &'a [Certificate],
        wildcard: Option<&str>,
        now: OffsetDateTime,
    ) {
        for h in &self.hosts {
            let set = desired.entry((h.server_id, h.target.clone())).or_default();
            if served(set, &h.hostname) {
                continue;
            }
            if let Some(c) = certificate_for(h, certs, &self.certs, wildcard, now) {
                set.push(c);
            }
        }
    }

    /// Verified names without a certificate where they arrive, and without
    /// an order.
    fn missing(
        &self,
        desired: &BTreeMap<(ServerId, String), Vec<&Certificate>>,
        wildcard: Option<&str>,
    ) -> BTreeSet<String> {
        self.hosts
            .iter()
            .filter(|h| h.verified_at.is_some())
            .filter(|h| !wildcard.is_some_and(|w| select::covers(w, &h.hostname)))
            .filter(|h| {
                !desired
                    .get(&(h.server_id, h.target.clone()))
                    .is_some_and(|set| served(set, &h.hostname))
            })
            .filter(|h| !self.certs.iter().any(|c| c.domains.contains(&h.hostname)))
            .map(|h| h.hostname.clone())
            .collect()
    }

    /// Orders what is missing, queues due orders and renewals, and removes
    /// certificates no name needs.
    pub async fn issue(
        &self,
        state: &AppState,
        desired: &BTreeMap<(ServerId, String), Vec<&Certificate>>,
        wildcard: Option<&str>,
        auto_issue: bool,
        key_type: &str,
        now: OffsetDateTime,
    ) -> Result<(), DbError> {
        let mut ordered = self.certs.clone();
        let missing = self.missing(desired, wildcard);
        if auto_issue && !missing.is_empty() {
            let mut tx = state.pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('kubeify.certs.order'))")
                .execute(&mut *tx)
                .await?;
            ordered = db::list_unlinked_certificates(&mut *tx).await?;
            for host in missing {
                if ordered.iter().any(|c| c.domains.contains(&host)) {
                    continue;
                }
                if !within_limits(&host, &ordered, now) {
                    tracing::debug!(hostname = %host, "no certificate for an unlinked name: over the limit");
                    continue;
                }
                let c = db::insert_certificate(
                    &mut tx,
                    &db::NewCertificate {
                        id: Uuid::now_v7(),
                        org_id: None,
                        source: "acme",
                        name: &host,
                        domains: std::slice::from_ref(&host),
                        auto: true,
                        challenge: Some("http-01"),
                        dns_provider_id: None,
                        key_type,
                        created_by: None,
                    },
                )
                .await?;
                db::mark_unlinked(&mut *tx, c.id).await?;
                tracing::info!(hostname = %host, "ordering a certificate for the page of an unlinked name");
                ordered.push(c);
            }
            tx.commit().await?;
        }
        for c in &ordered {
            let needed = self
                .hosts
                .iter()
                .any(|h| h.verified_at.is_some() && c.domains.contains(&h.hostname));
            let old = c.created_at < now - KEEP_ORDERS;
            let given_up = c.chain_pem.is_none() && c.failures >= MAX_FAILURES;
            if (!needed || given_up) && c.issue_state != "issuing" {
                if old {
                    db::delete_certificate(&state.pool, c.id).await?;
                }
                continue;
            }
            let due = c.next_attempt_at.is_none_or(|t| t <= now)
                && (c.chain_pem.is_none() || c.renew_after.is_some_and(|t| t <= now));
            let stale = c
                .issue_started_at
                .is_some_and(|t| t < now - time::Duration::seconds(issue::STALE_CLAIM_SECS));
            if (c.issue_state != "issuing" && due) || (c.issue_state == "issuing" && stale) {
                let mut tx = state.pool.begin().await?;
                // After everything else that waits for the CA.
                issue::enqueue_as(&state.queue, &mut tx, c, false, "acme:unlinked", -10).await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }
}

/// Whether a certificate of `set` that browsers may trust covers `host`.
fn served(set: &[&Certificate], host: &str) -> bool {
    set.iter().any(|c| {
        c.source != select::ORIGIN_CA
            && select::served_names(c)
                .iter()
                .any(|p| select::covers(p, host))
    })
}

/// The certificate of the page for `h`: the automatic one the server had
/// while it routed the name, the instance's wildcard, or the one ordered
/// for the name.
fn certificate_for<'a>(
    h: &UnlinkedHost,
    certs: &'a [Certificate],
    unlinked: &'a [Certificate],
    wildcard: Option<&str>,
    now: OffsetDateTime,
) -> Option<&'a Certificate> {
    let automatic = |c: &&Certificate| c.auto && c.source == "acme" && select::usable(c, now);
    let had = certs.iter().filter(automatic).find(|c| {
        h.unrouted_at.is_some() && c.org_id == h.org_id && c.domains.contains(&h.hostname)
    });
    let base = || {
        let w = wildcard.filter(|w| select::covers(w, &h.hostname))?;
        certs
            .iter()
            .filter(automatic)
            .find(|c| c.org_id.is_none() && c.domains.iter().any(|d| d == w))
    };
    let own = || {
        unlinked
            .iter()
            .filter(automatic)
            .find(|c| c.domains.contains(&h.hostname))
    };
    had.or_else(base).or_else(own)
}

/// Checks the DNS of reported names in the background (lookups can take
/// seconds; the reconciler does not wait for them). One run at a time.
pub fn verify_in_background(state: &AppState) {
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = verify(&state).await {
            tracing::warn!(error = %e, "cannot check the DNS of unlinked names");
        }
        RUNNING.store(false, Ordering::SeqCst);
    });
}

/// Checks a batch of reported names and wakes the reconciler.
pub async fn verify(state: &AppState) -> Result<(), kubeify_core::Error> {
    let pending = db::unverified_hosts(&state.pool, CHECKS).await?;
    if pending.is_empty() {
        return Ok(());
    }
    let checks = futures::future::join_all(
        pending
            .iter()
            .map(|(server, host)| points_here(state, *server, host)),
    )
    .await;
    let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
    for ((server, host), ok) in pending.iter().zip(checks) {
        let ok = ok?;
        tracing::debug!(hostname = %host, ok, "checked the DNS of an unlinked name");
        db::record_unlinked_check(&mut conn, *server, host, ok).await?;
    }
    db::notify_changed(&mut conn).await?;
    Ok(())
}

/// Whether `host` resolves to Kubeify, so that the CA's HTTP-01 request
/// arrives. A name behind Cloudflare's proxy does not count: visitors get
/// Cloudflare's certificate there.
async fn points_here(
    state: &AppState,
    server: ServerId,
    host: &str,
) -> Result<bool, kubeify_core::Error> {
    {
        let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
        if crate::routing::http01_blocked(&mut conn, server)
            .await?
            .is_some()
        {
            return Ok(false);
        }
    }
    let settings = kubeify_db::routing::settings(&state.pool).await?;
    let own: Vec<_> = crate::routing::public_address(state, server)
        .await
        .into_iter()
        .collect();
    let mut any = own.clone();
    for s in crate::routing::ingress_servers(state).await? {
        any.extend(crate::routing::public_address(state, s).await);
    }
    let cf = crate::cloudflare::ranges::current(&state.pool).await;
    let check =
        crate::routing::dns::check_any(&cf, host, &own, &any, settings.ingress_hostname.as_deref())
            .await;
    Ok(check.status == "ok")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn cert(host: &str, now: OffsetDateTime, age: time::Duration) -> Certificate {
        let mut c = select::tests_support::cert("acme", &[host], 60);
        c.domains = vec![host.to_owned()];
        c.auto = true;
        c.org_id = None;
        c.created_at = now - age;
        c
    }

    fn host(name: &str, unrouted: bool, verified: bool) -> UnlinkedHost {
        let now = OffsetDateTime::now_utc();
        UnlinkedHost {
            server_id: ServerId::from_uuid(Uuid::nil()),
            target: "edge".into(),
            hostname: name.into(),
            org_id: None,
            unrouted_at: unrouted.then_some(now),
            verified_at: verified.then_some(now),
        }
    }

    #[test]
    fn only_public_host_names_are_taken_from_a_report() {
        let names: Vec<String> = [
            "B.example.com",
            "a.example.com",
            "a.example.com",
            "10.0.0.1",
            "[2001:db8::1]",
            "localhost",
            "*.example.com",
            "x.kubeify.internal",
        ]
        .map(str::to_owned)
        .into();
        assert_eq!(reportable(&names), ["a.example.com", "b.example.com"]);
        let many: Vec<String> = (0..100).map(|i| format!("h{i}.example.com")).collect();
        assert_eq!(reportable(&many).len(), MAX_REPORT);
    }

    #[test]
    fn orders_are_limited_per_domain_and_day() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(limit_domain("a.b.example.com"), "example.com");
        assert_eq!(limit_domain("example.com"), "example.com");
        let hour = time::Duration::HOUR;
        let mut ordered: Vec<Certificate> = (0..MAX_PER_DOMAIN)
            .map(|i| cert(&format!("h{i}.example.com"), now, hour))
            .collect();
        assert!(!within_limits("new.example.com", &ordered, now));
        assert!(within_limits("new.example.org", &ordered, now));
        // A week later the domain's orders no longer count.
        for c in &mut ordered {
            c.created_at = now - KEEP_ORDERS - hour;
        }
        assert!(within_limits("new.example.com", &ordered, now));
        let day: Vec<Certificate> = (0..MAX_PER_DAY)
            .map(|i| cert(&format!("www.site{i}.com"), now, hour))
            .collect();
        assert!(!within_limits("new.example.com", &day, now));
    }

    #[test]
    fn a_report_only_brings_instance_wildcards_and_own_orders() {
        let now = OffsetDateTime::now_utc();
        let day = time::Duration::DAY;
        let wildcard = cert("*.apps.example.com", now, day);
        let mut uploaded = cert("*.shop.example.com", now, day);
        uploaded.source = "custom".into();
        uploaded.auto = false;
        let mut foreign = cert("old.example.com", now, day);
        foreign.org_id = Some(kubeify_core::OrgId::from_uuid(Uuid::now_v7()));
        let own = [cert("gone.example.org", now, day)];
        let certs = [wildcard, uploaded, foreign];
        let pick = |h: &UnlinkedHost| {
            certificate_for(h, &certs, &own, Some("*.apps.example.com"), now).map(|c| c.id)
        };
        assert_eq!(
            pick(&host("x.apps.example.com", false, true)),
            Some(certs[0].id)
        );
        assert_eq!(pick(&host("x.shop.example.com", false, true)), None);
        assert_eq!(pick(&host("old.example.com", false, true)), None);
        assert_eq!(
            pick(&host("gone.example.org", false, true)),
            Some(own[0].id)
        );
        // The server had the org's certificate while it routed the name.
        let mut had = host("old.example.com", true, false);
        assert_eq!(pick(&had), None, "another owner's");
        had.org_id = certs[2].org_id;
        assert_eq!(pick(&had), Some(certs[2].id));
    }
}
