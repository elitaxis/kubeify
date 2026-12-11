//! Certificate status per host name (the Domains tab, the panel domain
//! switch). Stable for the routing side: `for_hostnames`.

use kubeify_core::{OrgId, ServerId};
use kubeify_db::certs::{self as db, Certificate};
use kubeify_db::{DbError, PgPool};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::hosts::normalize;
use super::select;

/// An uploaded certificate is "expiring" within this many days.
pub const EXPIRING_DAYS: i64 = 14;
/// An ACME certificate is "expiring" once its renewal is overdue by this
/// much (or within [`ACME_LAST_DAYS`] of expiry), whatever its lifetime.
pub const RENEWAL_GRACE: time::Duration = time::Duration::hours(1);
/// See [`RENEWAL_GRACE`].
pub const ACME_LAST_DAYS: i64 = 3;

/// Whether `c` (usable) should be flagged as expiring: an uploaded
/// certificate within 14 days, an ACME certificate whose renewal is overdue
/// (short-lived certificates renew at half their lifetime, so a fixed
/// window would flag them all the time).
#[must_use]
pub fn is_expiring(c: &Certificate, now: OffsetDateTime) -> bool {
    let Some(na) = c.not_after else { return false };
    let left = (na - now).whole_days();
    if c.source == "custom" {
        return left < EXPIRING_DAYS;
    }
    left < ACME_LAST_DAYS || c.renew_after.is_some_and(|r| r + RENEWAL_GRACE < now)
}

/// State of a host name's certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HostCertState {
    /// A valid certificate covers it.
    Valid,
    /// Covered, but it expires within 14 days (renewal is late or failing).
    Expiring,
    /// An order is in flight.
    Issuing,
    /// The last order failed (see `reason`); retried with backoff.
    Failed,
    /// Waiting to be ordered (`reason` says why when an order was
    /// deferred: no HTTP-01 challenge path from the server, the server's
    /// edge router not serving the name's routing yet, or the
    /// organization's order budget).
    Pending,
    /// No certificate and none ordered (e.g. automatic issuance is off).
    None,
}

/// The certificate covering a name.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CertSummary {
    /// Certificate ID.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// `acme`, `custom` or `origin_ca` (Cloudflare Origin CA).
    pub source: String,
    /// Issuer.
    pub issuer: Option<String>,
    /// Expiry (RFC 3339).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub not_after: Option<OffsetDateTime>,
    /// Instance-owned.
    pub instance: bool,
}

/// Delivery to one Traefik that routes the name.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Delivery {
    /// Server.
    #[schema(value_type = Uuid)]
    pub server_id: ServerId,
    /// `edge` or `control_plane`.
    pub target: String,
    /// Whether that Traefik confirmed the current set (including this
    /// name's certificate).
    pub applied: bool,
    /// Last delivery error.
    pub error: Option<String>,
}

/// Status of one name.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HostCertStatus {
    /// Host name (normalized).
    pub hostname: String,
    /// State.
    pub state: HostCertState,
    /// The certificate serving it (valid/expiring).
    pub certificate: Option<CertSummary>,
    /// Why issuance failed or what it waits for.
    pub reason: Option<String>,
    /// Next issuance attempt (failed).
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub next_attempt_at: Option<OffsetDateTime>,
    /// Where the name is routed and whether its certificate arrived there.
    pub deliveries: Vec<Delivery>,
}

fn summary(c: &Certificate) -> CertSummary {
    CertSummary {
        id: c.id,
        name: c.name.clone(),
        source: c.source.clone(),
        issuer: c.issuer.clone(),
        not_after: c.not_after,
        instance: c.org_id.is_none(),
    }
}

/// Status of `hostnames` as seen by `org` (None: instance-owned names such
/// as the panel domain).
pub async fn for_hostnames(
    pool: &PgPool,
    org: Option<OrgId>,
    hostnames: &[String],
) -> Result<Vec<HostCertStatus>, DbError> {
    let names: Vec<String> = hostnames.iter().map(|h| normalize(h)).collect();
    let certs = db::certificates_for_org(pool, org).await?;
    let routed = db::routed_hosts_named(pool, &names).await?;
    let dists = db::list_distributions(pool).await?;
    let proxied = crate::cloudflare::proxied::Proxied::load(pool).await?;
    let now = OffsetDateTime::now_utc();
    Ok(names
        .iter()
        .map(|h| compute(h, org, &certs, &routed, &dists, now, proxied.cert_proxy(h)))
        .collect())
}

/// Status of one name (pure).
#[must_use]
pub fn compute(
    host: &str,
    org: Option<OrgId>,
    certs: &[Certificate],
    routed: &[db::RoutedHostRow],
    dists: &[db::Distribution],
    now: OffsetDateTime,
    proxy: select::Proxy,
) -> HostCertStatus {
    let best = select::best_for_with(host, org, certs, now, proxy);
    let deliveries = routed
        .iter()
        .filter(|r| r.hostname == host && (r.org_id == org || org.is_none()))
        .map(|r| {
            let d = dists
                .iter()
                .find(|d| d.server_id == r.server_id && d.target == r.target);
            let applied = match (best, d) {
                (Some(c), Some(d)) => {
                    d.applied_revision >= d.desired_revision && d.certificate_ids.contains(&c.id)
                }
                _ => false,
            };
            Delivery {
                server_id: r.server_id,
                target: r.target.clone(),
                applied,
                error: d.and_then(|d| d.last_error.clone()),
            }
        })
        .collect();
    // Orders in flight: ACME, and Origin CA for a name Cloudflare proxies
    // (or is about to).
    let ordered: Vec<&Certificate> = select::acme_for(host, org, certs)
        .chain(select::origin_for(host, org, certs).filter(|_| proxy.allow_origin))
        .collect();
    let in_flight = ordered.iter().find(|c| c.issue_state == "issuing");
    let failed = ordered
        .iter()
        .filter(|c| c.issue_state == "failed")
        .max_by_key(|c| c.last_error_at);
    let (state, reason, next) = match best {
        Some(c) => {
            let renewal_failure = ordered
                .iter()
                .find(|o| o.id == c.id && o.issue_state == "failed")
                .and_then(|o| o.last_error.clone());
            if is_expiring(c, now) {
                (HostCertState::Expiring, renewal_failure, None)
            } else {
                (HostCertState::Valid, renewal_failure, None)
            }
        }
        None => {
            if in_flight.is_some() {
                (HostCertState::Issuing, None, None)
            } else if let Some(f) = failed {
                (
                    HostCertState::Failed,
                    f.last_error.clone(),
                    f.next_attempt_at,
                )
            } else if let Some(o) = ordered.first() {
                // Waiting: a deferred order says why (no HTTP-01 challenge
                // path from the server, routing not confirmed yet, the
                // organization's order budget).
                let waiting = ordered.iter().find(|c| c.last_error.is_some()).unwrap_or(o);
                (
                    HostCertState::Pending,
                    waiting.last_error.clone(),
                    waiting.next_attempt_at,
                )
            } else {
                (HostCertState::None, None, None)
            }
        }
    };
    HostCertStatus {
        hostname: host.to_owned(),
        state,
        certificate: best.map(summary),
        reason,
        next_attempt_at: next,
        deliveries,
    }
}
