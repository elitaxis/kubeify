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
//!                                                         else cert.issue_page (HTTP-01)
//!  routing drops a name ─▶ tls_unlinked_hosts (unrouted) ─▶ the certificate it had stays
//! ```
//!
//! - **Who gets a key.** A report is a claim: visitors choose the `Host`
//!   header, and an organization's administrators may control a server
//!   dedicated to it. A server gets a certificate it did not have only when
//!   the name's DNS points at that very server ([`accepts`]), and never the
//!   instance's wildcard when it is dedicated. Uploaded certificates and
//!   other organizations' are never used.
//! - **Limits.** Anyone can point DNS here, so orders are few
//!   ([`MAX_PER_DAY`], [`MAX_PER_DOMAIN`], [`MAX_CERTIFICATES`]): Let's
//!   Encrypt allows a domain 50 a week, and real sites need them. The job
//!   checks everything again right before it contacts the CA.
//! - **Routed names first.** These certificates only fill room a server's
//!   set has left ([`MAX_PER_SERVER`], [`MAX_SET`], [`MAX_SET_BYTES`]): an
//!   agent refuses a set that is too large as a whole.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use kubeify_core::validate::domain::{DomainName, DomainPolicy};
use kubeify_core::{OrgId, ServerId};
use kubeify_db::DbError;
use kubeify_db::certs::{self as db, Certificate, UnlinkedHost, UnlinkedLimits};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{acme, issue, select};
use crate::cloudflare::ranges::Ranges;
use crate::routing::dns;
use crate::state::AppState;

/// First orders for unlinked names per day, all servers together (every
/// attempt counts).
pub const MAX_PER_DAY: i64 = 20;
/// First orders for unlinked names per domain in 7 days.
pub const MAX_PER_DOMAIN: i64 = 5;
/// Certificates for unlinked names on the instance.
pub const MAX_CERTIFICATES: usize = 200;
/// Certificates added to one Traefik's set for the page.
pub const MAX_PER_SERVER: usize = 100;
/// The page adds nothing to a set of this many certificates...
pub const MAX_SET: usize = 1000;
/// ... or of this many bytes (a command holds 8 MiB).
pub const MAX_SET_BYTES: usize = 4 * 1024 * 1024;
/// A certificate no name needs is kept this long (its name may come back).
pub const KEEP: time::Duration = time::Duration::days(7);
/// A first order that failed this often is given up until its row goes.
pub const MAX_FAILURES: i32 = 5;
/// A renewal that failed this often is given up (about two weeks).
pub const MAX_RENEWAL_FAILURES: i32 = 15;
/// Names nobody asked for in this many days are forgotten.
pub const FORGET_AFTER_DAYS: i32 = 30;
/// Names remembered per server.
pub const LIMITS: UnlinkedLimits = UnlinkedLimits {
    per_server: 1000,
    per_domain: 20,
    unverified: 50,
};
/// Names taken from one report.
pub const MAX_REPORT: usize = 32;
/// DNS checks at once.
const CHECKS: i64 = 8;
/// A refused order is looked at again after this long.
const REFUSED_RETRY: time::Duration = time::Duration::HOUR;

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

/// What the servers are, for the choice of certificates.
#[derive(Debug, Default)]
pub struct Servers {
    /// The org each server is dedicated to.
    pub dedicated: HashMap<ServerId, OrgId>,
    /// The certificates each server has (either Traefik).
    pub held: HashMap<ServerId, HashSet<Uuid>>,
}

impl Servers {
    fn holds(&self, server: ServerId, id: Uuid) -> bool {
        self.held.get(&server).is_some_and(|h| h.contains(&id))
    }

    /// Whether the server of `h` has this very key from when it routed the
    /// name. A renewal makes a new key under the same ID: that one goes
    /// only where the name is routed or points.
    fn kept(&self, h: &UnlinkedHost, c: &Certificate) -> bool {
        self.holds(h.server_id, c.id) && h.unrouted_at.is_some_and(|t| c.updated_at <= t)
    }
}

/// A desired set per (server, Traefik).
pub type Desired<'a> = BTreeMap<(ServerId, String), Vec<&'a Certificate>>;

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
        let reserved: Vec<String> = crate::routing::public_base_host(state)
            .into_iter()
            .collect();
        db::purge_unlinked_hosts(&state.pool, FORGET_AFTER_DAYS, &reserved).await?;
        // Certificates first: a renewal clears the servers its name left
        // before it stores the new key, so a key read here never meets an
        // older list of servers.
        let certs = db::list_unlinked_certificates(&state.pool).await?;
        let hosts = db::list_unlinked_hosts(&state.pool).await?;
        Ok(Self { hosts, certs })
    }

    /// Whether the wildcard `name` covers one of the names.
    #[must_use]
    pub fn needs(&self, name: &str) -> bool {
        self.hosts.iter().any(|h| select::covers(name, &h.hostname))
    }

    /// The page's certificate of a name just linked on `server`, which has
    /// it: it serves until the name's own certificate exists.
    #[must_use]
    pub fn stand_in(
        &self,
        host: &str,
        server: ServerId,
        servers: &Servers,
        now: OffsetDateTime,
    ) -> Option<&Certificate> {
        self.certs.iter().find(|c| {
            select::usable(c, now)
                && servers.holds(server, c.id)
                && c.domains.iter().any(|d| d == host)
        })
    }

    /// Adds the certificates of the page to each Traefik's set, where it
    /// has room. `certs`: the certificates of routed names; `wildcard`: the
    /// instance's `*.base`. Returns the names that still need an order.
    pub fn add_to<'a>(
        &'a self,
        desired: &mut Desired<'a>,
        certs: &'a [Certificate],
        wildcard: Option<&str>,
        servers: &Servers,
        now: OffsetDateTime,
    ) -> Vec<String> {
        let mut added: HashMap<(ServerId, &str), usize> = HashMap::new();
        let mut missing: Vec<String> = Vec::new();
        for h in &self.hosts {
            let set = desired.entry((h.server_id, h.target.clone())).or_default();
            if served(set, &h.hostname) {
                continue;
            }
            let n = added.entry((h.server_id, h.target.as_str())).or_default();
            if *n >= MAX_PER_SERVER || set.len() >= MAX_SET || size(set) >= MAX_SET_BYTES {
                continue;
            }
            if let Some(c) = self.certificate_for(h, certs, wildcard, servers, now) {
                set.push(c);
                *n += 1;
            } else if h.verified_at.is_some()
                && !wildcard_coming(h, certs, wildcard, servers, now)
                && !missing.contains(&h.hostname)
                && !self.certs.iter().any(|c| c.domains.contains(&h.hostname))
            {
                missing.push(h.hostname.clone());
            }
        }
        missing
    }

    /// The certificate of the page for `h`: the automatic one the server
    /// had while it routed the name, the instance's wildcard, or the one
    /// ordered for the name.
    fn certificate_for<'a>(
        &'a self,
        h: &UnlinkedHost,
        certs: &'a [Certificate],
        wildcard: Option<&str>,
        servers: &Servers,
        now: OffsetDateTime,
    ) -> Option<&'a Certificate> {
        let automatic = |c: &&Certificate| c.auto && c.source == "acme" && select::usable(c, now);
        let dedicated = servers.dedicated.get(&h.server_id);
        // Dedicated to another org since: its administrators must not read
        // the former owner's key.
        let had = || {
            let mine = dedicated.is_none() || dedicated == h.org_id.as_ref();
            certs.iter().filter(automatic).find(|c| {
                mine && select::same_owner(c, h.org_id)
                    && c.domains.iter().any(|d| select::covers(d, &h.hostname))
                    && servers.kept(h, c)
            })
        };
        let base = || {
            let w = wildcard.filter(|w| {
                h.verified_at.is_some() && dedicated.is_none() && select::covers(w, &h.hostname)
            })?;
            certs
                .iter()
                .filter(automatic)
                .find(|c| c.org_id.is_none() && c.domains.iter().any(|d| d == w))
        };
        let own = || {
            self.certs.iter().filter(automatic).find(|c| {
                c.domains.contains(&h.hostname) && (h.verified_at.is_some() || servers.kept(h, c))
            })
        };
        had().or_else(base).or_else(own)
    }

    /// Whether a name of `c` points at a server that reported it.
    fn wants(&self, c: &Certificate) -> bool {
        self.hosts
            .iter()
            .any(|h| h.verified_at.is_some() && c.domains.contains(&h.hostname))
    }

    /// Orders certificates for `missing` names, queues due orders and
    /// renewals, and removes certificates no name needs.
    pub async fn issue(
        &self,
        state: &AppState,
        missing: Vec<String>,
        desired: &Desired<'_>,
        auto_issue: bool,
        key_type: &str,
        now: OffsetDateTime,
    ) -> Result<(), DbError> {
        let mut ordered = self.certs.clone();
        if auto_issue && !missing.is_empty() && ordered.len() < MAX_CERTIFICATES {
            let mut tx = state.pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('kubeify.certs.order'))")
                .execute(&mut *tx)
                .await?;
            ordered = db::list_unlinked_certificates(&mut *tx).await?;
            let linked = db::linked_names(&mut *tx, &missing).await?;
            // The job counts attempts; no more rows than it may serve soon.
            // Those given up, or whose name points elsewhere now, wait for
            // nothing.
            let mut waiting = ordered
                .iter()
                .filter(|c| c.chain_pem.is_none() && c.failures < MAX_FAILURES && self.wants(c))
                .count();
            for host in missing {
                if waiting >= usize::try_from(MAX_PER_DAY).unwrap_or(0)
                    || ordered.len() >= MAX_CERTIFICATES
                {
                    break;
                }
                let domain = ordered
                    .iter()
                    .filter(|c| c.created_at > now - KEEP)
                    .filter(|c| {
                        c.domains
                            .iter()
                            .any(|d| limit_domain(d) == limit_domain(&host))
                    })
                    .count();
                if linked.contains(&host)
                    || domain >= usize::try_from(MAX_PER_DOMAIN).unwrap_or(0)
                    || ordered.iter().any(|c| c.domains.contains(&host))
                {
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
                waiting += 1;
            }
            tx.commit().await?;
        }
        for c in &ordered {
            let needed = self.wants(c);
            let delivered = desired.values().flatten().any(|d| d.id == c.id);
            match next_step(c, needed, delivered, auto_issue, now) {
                Step::Nothing => {}
                Step::Delete => {
                    db::delete_certificate(&state.pool, c.id).await?;
                }
                Step::Order => {
                    let fingerprint = c.fingerprint_sha256.clone().unwrap_or_default();
                    state
                        .queue
                        .enqueue(
                            &IssuePageJob {
                                certificate_id: c.id,
                                queued_fingerprint: fingerprint,
                            },
                            // After everything else that waits for the CA.
                            EnqueueOptions::new()
                                .idempotency_key(format!(
                                    "cert.issue_page:{}:{}",
                                    c.id,
                                    c.updated_at.unix_timestamp_nanos()
                                ))
                                .fairness_key("acme:unlinked".to_owned())
                                .priority(-10),
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }
}

/// What the reconciler does with a certificate of an unlinked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Nothing,
    Order,
    Delete,
}

fn next_step(
    c: &Certificate,
    needed: bool,
    delivered: bool,
    auto_issue: bool,
    now: OffsetDateTime,
) -> Step {
    if c.issue_state == "issuing" {
        let stale = c
            .issue_started_at
            .is_some_and(|t| t < now - time::Duration::seconds(issue::STALE_CLAIM_SECS));
        return if stale && needed && auto_issue {
            Step::Order
        } else {
            Step::Nothing
        };
    }
    let limit = if c.chain_pem.is_some() {
        MAX_RENEWAL_FAILURES
    } else {
        MAX_FAILURES
    };
    let given_up = c.failures >= limit;
    if !needed || given_up {
        let useless = !delivered && (!needed || !select::usable(c, now));
        return if useless && c.created_at < now - KEEP {
            Step::Delete
        } else {
            Step::Nothing
        };
    }
    let due = c.next_attempt_at.is_none_or(|t| t <= now)
        && (c.chain_pem.is_none() || c.renew_after.is_some_and(|t| t <= now));
    if due && auto_issue {
        Step::Order
    } else {
        Step::Nothing
    }
}

/// Size of a set as delivered, roughly.
fn size(set: &[&Certificate]) -> usize {
    set.iter()
        .map(|c| {
            c.chain_pem.as_ref().map_or(0, String::len)
                + c.key_ciphertext.as_ref().map_or(0, Vec::len)
        })
        .sum()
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

/// Whether `h` waits for the instance's wildcard instead of an order of its
/// own: an automatic one is (being) ordered. With an uploaded or manual one
/// in its place none is, and those never serve the page.
fn wildcard_coming(
    h: &UnlinkedHost,
    certs: &[Certificate],
    wildcard: Option<&str>,
    servers: &Servers,
    now: OffsetDateTime,
) -> bool {
    wildcard.is_some_and(|w| {
        select::covers(w, &h.hostname)
            && !servers.dedicated.contains_key(&h.server_id)
            && select::best_for(w, None, certs, now).is_none_or(|c| c.auto && c.source == "acme")
    })
}

/// Checks the DNS of reported names in the background (lookups can take
/// seconds; the reconciler does not wait for them). One run at a time.
pub fn verify_in_background(state: &AppState) {
    static RUNNING: AtomicBool = AtomicBool::new(false);
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            RUNNING.store(false, Ordering::SeqCst);
        }
    }
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let reset = Reset;
    let state = state.clone();
    tokio::spawn(async move {
        let _reset = reset;
        if let Err(e) = verify(&state).await {
            tracing::warn!(error = %e, "cannot check the DNS of unlinked names");
        }
    });
}

/// Makes the DNS checks of `hosts` wait for each other until the
/// transaction ends. Held from the lookup until its result is recorded: a
/// slow check could otherwise bring back a server that a renewal just
/// cleared, and that server would get the new key.
async fn lock_checks(conn: &mut sqlx::PgConnection, hosts: &BTreeSet<&str>) -> Result<(), DbError> {
    for host in hosts {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('kubeify.page_dns:' || $1::text))")
            .bind(*host)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Checks a batch of reported names and wakes the reconciler.
pub async fn verify(state: &AppState) -> Result<(), kubeify_core::Error> {
    let pending = db::unverified_hosts(&state.pool, CHECKS).await?;
    if pending.is_empty() {
        return Ok(());
    }
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let names: BTreeSet<&str> = pending.iter().map(|(_, h)| h.as_str()).collect();
    lock_checks(&mut tx, &names).await?;
    let checks = futures::future::join_all(
        pending
            .iter()
            .map(|(server, host)| points_here(state, *server, host)),
    )
    .await;
    for ((server, host), ok) in pending.iter().zip(checks) {
        let ok = ok?;
        tracing::debug!(hostname = %host, ?ok, "checked the DNS of an unlinked name");
        db::record_unlinked_check(&mut tx, *server, host, ok).await?;
    }
    db::notify_changed(&mut tx).await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}

/// Whether a name with these addresses arrives at the server with `own`
/// addresses. `ingress`: the shared ingress host name and its addresses
/// (it may be a load balancer), for servers of the shared pool only. A name
/// behind Cloudflare's proxy does not count: visitors get Cloudflare's
/// certificate there.
fn accepts(
    cf: &Ranges,
    host: &str,
    resolved: &[IpAddr],
    own: &[IpAddr],
    ingress: Option<(&str, &[IpAddr])>,
) -> bool {
    let (name, addresses) = ingress.map_or((None, &[][..]), |(n, a)| (Some(n), a));
    !resolved.iter().any(|ip| cf.contains(ip))
        && dns::classify_any(cf, host, resolved, own, &[], name, addresses).status == "ok"
}

/// Whether `host` resolves to `server`, so that visitors and the CA's
/// HTTP-01 request arrive there. `None`: DNS did not answer.
async fn points_here(
    state: &AppState,
    server: ServerId,
    host: &str,
) -> Result<Option<bool>, kubeify_core::Error> {
    match dns::resolve_checked(host).await {
        Some(resolved) => Ok(Some(arrives(state, server, host, &resolved).await?)),
        None => Ok(None),
    }
}

/// Whether a name that resolves to `resolved` arrives at `server`.
async fn arrives(
    state: &AppState,
    server: ServerId,
    host: &str,
    resolved: &[IpAddr],
) -> Result<bool, kubeify_core::Error> {
    let (dedicated, seen) = {
        let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
        if crate::routing::http01_blocked(&mut conn, server)
            .await?
            .is_some()
        {
            return Ok(false);
        }
        match kubeify_db::servers::get_server(&mut *conn, server).await? {
            Some(s) => (
                s.dedicated_org_id.is_some(),
                crate::ops::databases::seen_address(&s),
            ),
            None => return Ok(false),
        }
    };
    // An address the instance's administrators set or the control plane saw.
    // Never the server's host name, which its agent reports and which may
    // look like another server's address.
    let own: Vec<IpAddr> = kubeify_db::routing::server_routing(&state.pool, server)
        .await?
        .and_then(|r| r.public_address)
        .or(seen)
        .and_then(|a| a.parse().ok())
        .into_iter()
        .collect();
    let ingress = kubeify_db::routing::settings(&state.pool)
        .await?
        .ingress_hostname
        .filter(|_| !dedicated);
    let addresses = match &ingress {
        Some(i) => dns::resolve(i).await,
        None => Vec::new(),
    };
    let cf = crate::cloudflare::ranges::current(&state.pool).await;
    Ok(accepts(
        &cf,
        host,
        resolved,
        &own,
        ingress.as_deref().map(|i| (i, addresses.as_slice())),
    ))
}

/// Order (or renew) the certificate of an unlinked name. A kind of its own:
/// servers of the previous release never run it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuePageJob {
    /// Certificate.
    pub certificate_id: Uuid,
    /// See [`issue::IssueJob::queued_fingerprint`].
    pub queued_fingerprint: String,
}

impl Job for IssuePageJob {
    const KIND: &'static str = "cert.issue_page";
    // Retries are the reconciler's (with the backoff on the row).
    const MAX_ATTEMPTS: u32 = 1;
}

/// Handler for [`IssuePageJob`].
#[derive(Debug, Clone)]
pub struct IssuePageHandler {
    /// State.
    pub state: AppState,
}

/// Why no order goes out for `c` now, checked right before it would.
async fn refusal(
    state: &AppState,
    c: &Certificate,
) -> Result<Option<&'static str>, kubeify_core::Error> {
    if !acme::effective(state).await.is_ok_and(|e| e.auto_issue) {
        return Ok(Some("Automatic certificates are turned off."));
    }
    let Some(host) = c.domains.first() else {
        return Ok(Some("The certificate has no name."));
    };
    if !db::linked_names(&state.pool, std::slice::from_ref(host))
        .await?
        .is_empty()
    {
        return Ok(Some("The name is linked now."));
    }
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    lock_checks(&mut tx, &BTreeSet::from([host.as_str()])).await?;
    let servers: BTreeSet<ServerId> = db::list_unlinked_hosts(&mut *tx)
        .await?
        .into_iter()
        .filter(|h| h.verified_at.is_some() && &h.hostname == host)
        .map(|h| h.server_id)
        .collect();
    // One answer for all of them: while a name moves, separate lookups could
    // each approve another server, and all of those get the new key.
    let Some(resolved) = dns::resolve_checked(host).await else {
        return Ok(Some("DNS did not answer for the name."));
    };
    let mut checks = Vec::with_capacity(servers.len());
    for server in servers {
        checks.push((server, arrives(state, server, host, &resolved).await?));
    }
    for (server, ok) in &checks {
        db::record_unlinked_check(&mut tx, *server, host, Some(*ok)).await?;
    }
    tx.commit().await.map_err(DbError::from)?;
    if !checks.iter().any(|(_, ok)| *ok) {
        return Ok(Some(
            "The name does not point at a server that reported it.",
        ));
    }
    if c.chain_pem.is_none() {
        let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
        if !db::take_unlinked_order(
            &mut conn,
            host,
            limit_domain(host),
            MAX_PER_DAY,
            MAX_PER_DOMAIN,
        )
        .await?
        {
            return Ok(Some("The limit for names nothing is linked to is reached."));
        }
    }
    Ok(None)
}

impl JobHandler for IssuePageHandler {
    type Job = IssuePageJob;

    async fn handle(&self, job: IssuePageJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let retry = |e: &dyn std::fmt::Display| JobError::retryable(e.to_string());
        let Some(c) = db::get_certificate(&state.pool, job.certificate_id)
            .await
            .map_err(|e| retry(&e))?
        else {
            return Ok(());
        };
        if let Some(why) = refusal(state, &c).await.map_err(|e| retry(&e))? {
            tracing::debug!(certificate = %c.id, why, "no certificate for an unlinked name now");
            let next = OffsetDateTime::now_utc() + REFUSED_RETRY;
            db::defer_issuance(&state.pool, c.id, why, next)
                .await
                .map_err(|e| retry(&e))?;
            return Ok(());
        }
        issue::IssueHandler {
            state: state.clone(),
        }
        .handle(
            issue::IssueJob {
                certificate_id: c.id,
                force: false,
                queued_fingerprint: Some(job.queued_fingerprint),
            },
            ctx,
        )
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn cert(host: &str) -> Certificate {
        let mut c = select::tests_support::cert("acme", &[host], 60);
        c.auto = true;
        c
    }

    fn server(n: u128) -> ServerId {
        ServerId::from_uuid(Uuid::from_u128(n))
    }

    fn host(name: &str, unrouted: bool, verified: bool) -> UnlinkedHost {
        let now = OffsetDateTime::now_utc();
        UnlinkedHost {
            server_id: server(1),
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
        assert_eq!(limit_domain("a.b.example.com"), "example.com");
        assert_eq!(limit_domain("example.com"), "example.com");
    }

    /// Council 2026-12-27: a server that reports a name pointing at another
    /// server gets nothing for it.
    #[test]
    fn a_name_must_point_at_the_server_that_reports_it() {
        let cf = Ranges::builtin();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (a, b) = ([ip("198.51.99.1")], [ip("198.51.99.2")]);
        let to = |resolved: &[IpAddr], own: &[IpAddr], ingress| {
            accepts(&cf, "x.example.com", resolved, own, ingress)
        };
        assert!(to(&a, &a, None));
        assert!(!to(&a, &b, None));
        assert!(!to(&[], &a, None));
        assert!(!to(&a, &[], None));
        // The shared ingress name (a load balancer), shared servers only.
        let lb = [ip("198.51.99.9")];
        assert!(to(&lb, &b, Some(("in.example.com", &lb))));
        assert!(!to(&lb, &b, None));
        // Cloudflare in front, even when the ingress name is proxied too.
        let proxied = [ip("104.21.14.239")];
        assert!(!to(&proxied, &b, Some(("in.example.com", &proxied))));
    }

    #[test]
    fn the_page_uses_what_the_server_may_have() {
        let now = OffsetDateTime::now_utc();
        let org = OrgId::from_uuid(Uuid::from_u128(7));
        let wildcard = cert("*.apps.example.com");
        let mut uploaded = cert("*.shop.example.com");
        uploaded.source = "custom".into();
        uploaded.auto = false;
        let mut orgs = cert("old.example.com");
        orgs.org_id = Some(org);
        let certs = [wildcard, uploaded, orgs];
        let pages = Unlinked {
            hosts: Vec::new(),
            certs: vec![cert("gone.example.org")],
        };
        let mut servers = Servers::default();
        let pick = |h: &UnlinkedHost, s: &Servers| {
            pages
                .certificate_for(h, &certs, Some("*.apps.example.com"), s, now)
                .map(|c| c.id)
        };
        let (base, had, own) = (certs[0].id, certs[2].id, pages.certs[0].id);
        assert_eq!(
            pick(&host("x.apps.example.com", false, true), &servers),
            Some(base)
        );
        assert_eq!(
            pick(&host("x.apps.example.com", false, false), &servers),
            None
        );
        assert_eq!(
            pick(&host("x.shop.example.com", false, true), &servers),
            None
        );
        assert_eq!(pick(&host("old.example.com", false, true), &servers), None);
        assert_eq!(
            pick(&host("gone.example.org", false, true), &servers),
            Some(own)
        );
        assert_eq!(
            pick(&host("gone.example.org", false, false), &servers),
            None
        );

        // Unlinked here: only what this server really had.
        let mut old = host("old.example.com", true, false);
        old.org_id = Some(org);
        assert_eq!(pick(&old, &servers), None);
        servers.held.insert(server(1), HashSet::from([had, base]));
        assert_eq!(pick(&old, &servers), Some(had));
        assert_eq!(pick(&host("old.example.com", true, false), &servers), None);
        assert_eq!(
            pick(&host("x.apps.example.com", true, false), &servers),
            Some(base)
        );

        // Renewed since for others: the new key does not follow.
        let mut before = old.clone();
        before.unrouted_at = Some(certs[2].updated_at - time::Duration::HOUR);
        assert_eq!(pick(&before, &servers), None);
        let mut gone = host("gone.example.org", true, false);
        servers.held.entry(server(1)).or_default().insert(own);
        assert_eq!(pick(&gone, &servers), Some(own));
        gone.unrouted_at = Some(pages.certs[0].updated_at - time::Duration::HOUR);
        assert_eq!(pick(&gone, &servers), None);
        gone.verified_at = Some(now);
        assert_eq!(pick(&gone, &servers), Some(own));

        // Dedicated since: to the owner it stays, to another org it goes,
        // and a report never brings the wildcard.
        servers.dedicated.insert(server(1), org);
        assert_eq!(pick(&old, &servers), Some(had));
        assert_eq!(
            pick(&host("x.apps.example.com", false, true), &servers),
            None
        );
        servers
            .dedicated
            .insert(server(1), OrgId::from_uuid(Uuid::from_u128(8)));
        assert_eq!(pick(&old, &servers), None);
    }

    #[test]
    fn missing_names_are_ordered_unless_the_wildcard_comes() {
        let now = OffsetDateTime::now_utc();
        let w = Some("*.apps.example.com");
        let pages = Unlinked {
            hosts: vec![
                host("z.example.org", false, true),
                host("a.example.org", false, true),
                host("x.apps.example.com", false, true),
                host("unrouted.example.org", true, false),
            ],
            certs: Vec::new(),
        };
        let mut servers = Servers::default();
        let missing = |certs: &[Certificate], s: &Servers| {
            pages.add_to(&mut Desired::new(), certs, w, s, now)
        };
        // Oldest first, not by name.
        assert_eq!(missing(&[], &servers), ["z.example.org", "a.example.org"]);
        // An uploaded wildcard does not serve the page, and none is ordered.
        let mut manual = cert("*.apps.example.com");
        manual.auto = false;
        let all = ["z.example.org", "a.example.org", "x.apps.example.com"];
        assert_eq!(missing(&[manual], &servers), all);
        servers
            .dedicated
            .insert(server(1), OrgId::from_uuid(Uuid::from_u128(8)));
        assert_eq!(missing(&[], &servers), all);
    }

    #[test]
    fn routed_certificates_come_first() {
        let now = OffsetDateTime::now_utc();
        let names: Vec<String> = (0..MAX_PER_SERVER + 5)
            .map(|i| format!("h{i}.example.org"))
            .collect();
        let pages = Unlinked {
            hosts: names.iter().map(|n| host(n, false, true)).collect(),
            certs: names.iter().map(|n| cert(n)).collect(),
        };
        let key = (server(1), "edge".to_owned());
        let filled = |routed: &[Certificate]| {
            let mut desired = Desired::new();
            desired.insert(key.clone(), routed.iter().collect());
            pages.add_to(&mut desired, &[], None, &Servers::default(), now);
            desired[&key].len()
        };
        assert_eq!(filled(&[]), MAX_PER_SERVER);
        let routed: Vec<Certificate> = (0..MAX_SET - 1)
            .map(|i| cert(&format!("r{i}.example.com")))
            .collect();
        assert_eq!(filled(&routed), MAX_SET);
        let mut large = cert("large.example.com");
        large.chain_pem = Some("x".repeat(MAX_SET_BYTES));
        assert_eq!(filled(&[large]), 1);
    }

    #[test]
    fn orders_renewals_and_removal() {
        let now = OffsetDateTime::now_utc();
        let mut c = cert("a.example.org");
        c.created_at = now - KEEP - time::Duration::HOUR;
        let step =
            |c: &Certificate, needed, delivered, auto| next_step(c, needed, delivered, auto, now);
        assert_eq!(step(&c, true, true, true), Step::Nothing);
        assert_eq!(step(&c, false, false, true), Step::Delete);
        // Still standing in for a name that was linked.
        assert_eq!(step(&c, false, true, true), Step::Nothing);
        c.renew_after = Some(now - time::Duration::HOUR);
        assert_eq!(step(&c, true, true, true), Step::Order);
        assert_eq!(step(&c, true, true, false), Step::Nothing, "turned off");
        c.failures = MAX_RENEWAL_FAILURES;
        assert_eq!(step(&c, true, false, true), Step::Nothing, "usable still");
        c.not_after = Some(now - time::Duration::HOUR);
        assert_eq!(step(&c, true, false, true), Step::Delete);
        let mut first = cert("b.example.org");
        first.chain_pem = None;
        assert_eq!(step(&first, true, false, true), Step::Order);
        assert_eq!(step(&first, true, false, false), Step::Nothing);
        first.failures = MAX_FAILURES;
        assert_eq!(step(&first, true, false, true), Step::Nothing);
    }
}
