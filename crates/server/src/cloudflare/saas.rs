//! Customer domains through Cloudflare for SaaS (decision n79).
//!
//! ```text
//!  customer: store.alice.test CNAME shop.example.com (proxied, in the SaaS zone)
//!       │
//!       ▼
//!  Cloudflare edge ── custom hostname store.alice.test, custom origin
//!       │             shop.example.com: TLS name (SNI) shop.example.com,
//!       │             Host store.alice.test
//!       ▼
//!  any Kubeify edge ── SNI passthrough to the owner (n60) ── owner's
//!                      certificate for shop.example.com; its HTTP routers
//!                      also match Host(store.alice.test)
//! ```
//!
//! - [`check_setup`]: what the zone needs (Cloudflare for SaaS enabled, the
//!   origin domain's record proxied, a fallback origin) — set up where the
//!   API allows it, reported where only the owner can act.
//! - [`register`] / [`poll`] / [`remove`]: one customer domain at
//!   Cloudflare, one operation at a time under the row's lease
//!   ([`db::claim`]); ownership only by the ID Cloudflare returned to
//!   Kubeify's own create (Sol H5; anything else is the owner's call).
//! - [`probe_pass`]: the end-to-end check of each active customer domain
//!   (only through Cloudflare's addresses, answered by Kubeify's route);
//!   [`sync_full_rules`]: `ssl: full` exceptions per customer domain.
//! - [`start`]: the leader-elected sync job (`cloudflare_saas`): polls
//!   pending domains with backoff, stops when final, alerts, removes what
//!   was deleted (also when the resource went away), cleans up zones no
//!   resource uses any more.

use std::time::Duration;

use kubeify_core::{Error as CoreError, OrgId, ResourceId};
use kubeify_db::cloudflare::Connection;
use kubeify_db::custom_hostnames::{
    self as db, CustomHostname as Row, Observed, SaasZone, Settings,
};
use kubeify_db::{LeaderConfig, LeaderElection, Leadership};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;
use uuid::Uuid;

use super::check::{self, Grant};
use super::client::{
    CfError, Client, CustomHostname, DnsRecordFilter, FallbackOrigin, NewCustomHostname,
    NewCustomHostnameSsl, Rule,
};
use super::connections;
use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// Leader role of the sync job.
pub const ROLE: &str = "cloudflare_saas";
/// How often the job looks for due work (and on [`wake`]).
const TICK: Duration = Duration::from_secs(10);
/// Label prefix of the fallback origin record Kubeify creates in a zone
/// (`kubeify-saas-fallback-<installation marker>`).
pub const FALLBACK_LABEL: &str = "kubeify-saas-fallback";
/// `ref` prefix of Kubeify's `ssl: full` rules for customer domains
/// (`kubeify_saas_full_<installation marker>_<n>`).
pub const FULL_RULE_REF: &str = "kubeify_saas_full_";
/// Description of those rules.
pub const FULL_RULE_DESCRIPTION: &str = "Kubeify: SSL Full for customer domains (Cloudflare for SaaS custom origin; managed by Kubeify, do not edit)";
/// A create request may still take effect at Cloudflare this long after
/// its answer (or timeout).
const CREATED_SKEW_AFTER: time::Duration = time::Duration::seconds(60);
/// The window's end for rows of review round 1, which recorded no answer.
const CREATE_SETTLE: time::Duration = time::Duration::minutes(15);
/// The lease of one operation on a customer domain ([`db::claim`]).
pub const LEASE: Duration = Duration::from_secs(kubeify_db::cloudflare_dns::OPERATION_LEASE_SECS);
/// The longest one operation runs (inside its lease).
pub const OP_BUDGET: Duration = Duration::from_secs(150);
/// The longest a create request may take before its answer counts as
/// unclear.
const CREATE_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest wait for one end-to-end HTTPS request.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// The name of this installation's fallback origin record in `zone`
/// (`marker`: the installation's, `kubeify_db::cloudflare_dns::instance_marker`,
/// the same marker every Cloudflare object Kubeify creates carries; a
/// restore keeps it). A record with another installation's marker is not
/// this one's, so two Kubeify installations sharing a zone never touch
/// each other's setup.
#[must_use]
pub fn fallback_name(marker: &str, zone: &str) -> String {
    format!("{FALLBACK_LABEL}-{marker}.{zone}")
}

/// The `ref` prefix of this installation's `ssl: full` rules.
#[must_use]
pub fn full_rule_ref(marker: &str) -> String {
    format!("{FULL_RULE_REF}{marker}_")
}

/// This installation's marker (see [`fallback_name`]).
async fn own_marker(state: &AppState) -> Result<String, CoreError> {
    Ok(kubeify_db::cloudflare_dns::instance_marker(&state.pool).await?)
}
/// Poll interval of an active customer domain (certificate problems).
const ACTIVE_POLL: Duration = Duration::from_secs(12 * 3600);
/// Poll interval of a failed one Cloudflare may still revive.
const FAILED_POLL: Duration = Duration::from_secs(6 * 3600);
/// Longest wait between polls of a pending one.
const PENDING_POLL_MAX: Duration = Duration::from_secs(30 * 60);
/// "Never" for final states (blocked, deleted at Cloudflare); "Check now"
/// polls again.
const FINAL_POLL: Duration = Duration::from_secs(365 * 24 * 3600);
/// Setups that are ready are checked again this often.
const SETUP_RECHECK_READY: time::Duration = time::Duration::hours(24);
/// Setups that need action are checked again this often.
const SETUP_RECHECK_OTHER: time::Duration = time::Duration::minutes(10);

fn wake_notify() -> &'static tokio::sync::Notify {
    static W: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// Wakes this instance's sync job (when it leads `cloudflare_saas`; other
/// instances' leaders find the work within [`TICK`]).
pub fn wake() {
    wake_notify().notify_one();
}

// ================================================================ setup

/// Something the zone or the resource lacks for customer domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SetupProblem {
    /// `saas_not_enabled`, `token_permission`, `origin_record_missing`,
    /// `origin_not_proxied`, `origin_pending` (Kubeify is turning the
    /// managed origin record's proxy on), `fallback_origin`,
    /// `fallback_pending`, `fallback_unconfirmed`, `fallback_record_missing`
    /// (the fallback origin names Kubeify's record, which is gone, and the
    /// connection may not create it again),
    /// `ssl_mode`, `behind_cloudflare_off`, `connection`, `cloudflare`,
    /// `tls_unverified` (no HTTPS request through Cloudflare reached the
    /// app yet, or some customer domains are not verified), `ssl_full_rule`
    /// (Kubeify set SSL Full for the customer domains Cloudflare refused
    /// under Full (strict), or cannot), `tls_failed` (still failing),
    /// `connection_not_eligible` (new customer domains are refused through
    /// the connection), `origin_ip_restrictions` (the origin domain's IP
    /// allowlist or rate limit also admits Cloudflare's shared trust).
    pub kind: String,
    /// What to do, in words.
    pub message: String,
    /// Customer domains cannot work until it is fixed.
    pub blocking: bool,
    /// Where to fix it (Cloudflare's dashboard), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_url: Option<String>,
}

impl SetupProblem {
    fn new(kind: &str, blocking: bool, message: impl Into<String>) -> Self {
        Self {
            kind: kind.to_owned(),
            message: message.into(),
            blocking,
            action_url: None,
        }
    }

    fn url(mut self, url: impl Into<String>) -> Self {
        self.action_url = Some(url.into());
        self
    }
}

/// Cloudflare's dashboard page of a zone (`page`: `ssl-tls/custom-hostnames`, `dns/records`).
#[must_use]
pub fn dashboard_url(account_id: &str, zone_name: &str, page: &str) -> String {
    if account_id.is_empty() {
        format!("https://dash.cloudflare.com/?to=/:account/{zone_name}/{page}")
    } else {
        format!("https://dash.cloudflare.com/{account_id}/{zone_name}/{page}")
    }
}

/// The status a setup's problems add up to: `ready` only once an HTTPS
/// request through Cloudflare reached the app (`verified`), `unverified`
/// while nothing blocks but none did yet.
#[must_use]
pub fn setup_status(problems: &[SetupProblem], unreachable: bool, verified: bool) -> &'static str {
    if unreachable {
        "error"
    } else if problems.iter().any(|p| p.blocking) {
        "action_required"
    } else if verified {
        "ready"
    } else {
        "unverified"
    }
}

fn transient(e: &CfError) -> bool {
    matches!(
        e,
        CfError::Network(_) | CfError::Server { .. } | CfError::RateLimited { .. }
    )
}

/// Checks (and where the API allows, sets up) what customer domains on `s`
/// need, and records the result. Never fails on Cloudflare's answers (they
/// are the result); fails on database errors.
///
/// # Errors
///
/// Database or key failures.
pub async fn check_setup(state: &AppState, s: &Settings) -> Result<Vec<SetupProblem>, CoreError> {
    // Eligibility first (Sol H6): a connection no longer eligible for this
    // organization creates no zone setup, publishes no fallback record and
    // sets no fallback origin; it still reads and cleans up what exists.
    let may = eligible(state, s).await?;
    let (mut problems, unreachable) = inspect_setup(state, s, may.is_ok()).await?;
    if let Err(why) = may {
        problems.push(SetupProblem::new(
            "connection_not_eligible",
            true,
            format!(
                "You can’t add new customer domains. {why} Existing domains keep working. Kubeify still uses this connection to remove them."
            ),
        ));
    }
    if let Some(p) = origin_restrictions(state, s).await? {
        problems.push(p);
    }
    let mut verified = false;
    if !unreachable && !problems.iter().any(|p| p.blocking) {
        let (more, ok) = verify_tls(state, s).await?;
        problems.extend(more);
        verified = ok;
    }
    let status = setup_status(&problems, unreachable, verified);
    db::record_setup(
        &state.pool,
        s.resource_id,
        status,
        &serde_json::to_value(&problems).unwrap_or_else(|_| json!([])),
    )
    .await?;
    Ok(problems)
}

/// Whether the origin domain has an IP allowlist or a rate limit (review
/// round 2, decision I): with customer domains on, its edges also accept
/// Cloudflare's shared origin-pull certificate, so those restrictions are
/// only as strong as Cloudflare's shared trust boundary.
#[must_use]
pub fn ip_restricted(d: &kubeify_db::routing::Domain) -> bool {
    !d.ip_allowlist.is_empty() || d.rate_limit_average.is_some()
}

/// The warning [`ip_restricted`] calls for, in words.
#[must_use]
pub fn restriction_warning(origin: &str) -> String {
    format!(
        "{origin} limits IP addresses or requests per visitor. Customer domains may use Cloudflare’s shared client certificate, so any Cloudflare account can send requests to {origin}. These limits depend on the visitor address Cloudflare reports. Protect private content with a password prompt or a separate domain."
    )
}

async fn origin_restrictions(
    state: &AppState,
    s: &Settings,
) -> Result<Option<SetupProblem>, CoreError> {
    let doms = kubeify_db::routing::list_for_resource(&state.pool, s.resource_id).await?;
    Ok(doms
        .iter()
        .any(|d| d.hostname == s.origin_hostname && ip_restricted(d))
        .then(|| {
            SetupProblem::new(
                "origin_ip_restrictions",
                false,
                restriction_warning(&s.origin_hostname),
            )
        }))
}

async fn inspect_setup(
    state: &AppState,
    s: &Settings,
    may_write: bool,
) -> Result<(Vec<SetupProblem>, bool), CoreError> {
    let mut out = Vec::new();
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id).await?
    else {
        out.push(SetupProblem::new(
            "connection",
            true,
            "This Cloudflare connection is gone. Turn customer domains off and then on again with another connection.",
        ));
        return Ok((out, false));
    };
    let zone = check::parse_zones(&c.zones)
        .into_iter()
        .find(|z| z.id == s.zone_id);
    let account = zone
        .as_ref()
        .map(|z| z.account_id.clone())
        .unwrap_or_default();
    let hostnames_page = dashboard_url(&account, &s.zone_name, "ssl-tls/custom-hostnames");
    let dns_page = dashboard_url(&account, &s.zone_name, "dns/records");
    if c.status == "failed" {
        out.push(SetupProblem::new(
            "connection",
            true,
            format!(
                "Cloudflare rejected the token for connection {}. Replace it in Settings → Cloudflare.",
                c.name
            ),
        ));
        return Ok((out, false));
    }
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    // Cloudflare for SaaS: a read of the zone's custom hostnames tells
    // whether it is enabled (it needs a payment method on the account, so
    // only the owner can turn it on in Cloudflare's dashboard).
    let read = client
        .raw(
            reqwest::Method::GET,
            &format!("zones/{}/custom_hostnames", s.zone_id),
            &[("per_page", "5".into())],
            None,
        )
        .await;
    if let Err(e) = &read
        && transient(e)
    {
        out.push(SetupProblem::new(
            "cloudflare",
            true,
            format!("Kubeify couldn’t reach Cloudflare. Details: {e}"),
        ));
        return Ok((out, true));
    }
    match check::read_verdict(&read) {
        Ok(()) => {}
        Err((Grant::Unavailable, why)) => {
            out.push(
                SetupProblem::new(
                    "saas_not_enabled",
                    true,
                    format!(
                        "Turn on Cloudflare for SaaS for {} in Cloudflare under SSL/TLS → Custom Hostnames. Cloudflare requires a payment method and includes 100 customer domains, then charges $0.10 per extra domain per month. Cloudflare reported: {why}",
                        s.zone_name
                    ),
                )
                .url(hostnames_page.clone()),
            );
            return Ok((out, false));
        }
        Err((_, why)) => {
            out.push(SetupProblem::new(
                "token_permission",
                true,
                format!(
                    "The token for connection {} can’t manage custom hostnames on {}. Give it “Zone → SSL and Certificates → Edit”. Cloudflare reported: {why}",
                    c.name, s.zone_name
                ),
            ));
            return Ok((out, false));
        }
    }
    // The custom origin must be a proxied record in the zone. When Kubeify
    // controls its record (n78), it keeps it proxied (forced under `auto`)
    // and says why not yet; otherwise (not managed, or records Kubeify did
    // not create, a missing permission, an error) Cloudflare's records are
    // read.
    let managed = kubeify_db::cloudflare_dns::get_name(&state.pool, &s.origin_hostname)
        .await?
        .filter(|n| {
            n.zone_id == s.zone_id
                && matches!(n.state.as_str(), "ok" | "waiting" | "pending" | "blocked")
        });
    if let Some(n) = &managed {
        if !n.proxied_live {
            let detail = n.detail.clone().unwrap_or_default();
            let p = match n.state.as_str() {
                _ if !n.proxied => SetupProblem::new(
                    "origin_not_proxied",
                    true,
                    format!(
                        "Set Cloudflare to Automatic or On for {}. Customer domains need to send traffic through Cloudflare.",
                        s.origin_hostname
                    ),
                ),
                // Blocked (review round 2, decisions B and D): the zone is
                // not active yet, or Cloudflare cannot be made to check the
                // origin's certificate; nothing is published until fixed.
                "blocked" => SetupProblem::new(
                    "origin_blocked",
                    true,
                    format!(
                        "Customer domains can’t reach the app because {} isn’t available through Cloudflare yet. Details: {}",
                        s.origin_hostname,
                        if detail.is_empty() {
                            "Check the domain’s Cloudflare status."
                        } else {
                            detail.as_str()
                        }
                    ),
                ),
                _ => SetupProblem::new(
                    "origin_pending",
                    false,
                    format!(
                        "Kubeify is switching {} to send traffic through Cloudflare. Customer domains can reach the app after the switch.{}",
                        s.origin_hostname,
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(" Details: {detail}")
                        }
                    ),
                ),
            };
            out.push(p.url(dns_page.clone()));
        }
    } else {
        match client
        .dns_records(
            &s.zone_id,
            &DnsRecordFilter {
                name: Some(s.origin_hostname.clone()),
                ..DnsRecordFilter::default()
            },
        )
        .await
    {
        Ok(records) => {
            let usable: Vec<_> = records
                .iter()
                .filter(|r| matches!(r.record_type.as_str(), "A" | "AAAA" | "CNAME"))
                .collect();
            if usable.is_empty() {
                out.push(
                    SetupProblem::new(
                        "origin_record_missing",
                        true,
                        format!(
                            "{} has no DNS record in Cloudflare. In Cloudflare, add an A, AAAA or CNAME record pointing to your Kubeify servers and turn on the proxy (orange cloud) so customer domains can reach the app.",
                            s.origin_hostname
                        ),
                    )
                    .url(dns_page.clone()),
                );
            } else if usable.iter().any(|r| r.proxied != Some(true)) {
                out.push(
                    SetupProblem::new(
                        "origin_not_proxied",
                        true,
                        format!(
                            "The DNS record for {} is set to Direct (DNS only). Turn on the proxy in Cloudflare (orange cloud) so customer domains can reach the app.",
                            s.origin_hostname
                        ),
                    )
                    .url(dns_page.clone()),
                );
            }
        }
        Err(e) if transient(&e) => {
            out.push(SetupProblem::new(
                "cloudflare",
                true,
                format!("Kubeify couldn’t reach Cloudflare. Details: {e}"),
            ));
            return Ok((out, true));
        }
        Err(e) => out.push(SetupProblem::new(
            "token_permission",
            false,
            format!(
                "Kubeify can’t read the DNS records for {} to check that {} sends traffic through Cloudflare. Give the token “Zone → DNS → Edit”. Details: {e}",
                s.zone_name, s.origin_hostname
            ),
        )),
    }
    }
    if let Some(p) = ensure_fallback(state, &client, &c, s, &dns_page, may_write).await? {
        out.push(p);
    }
    // The zone's SSL mode applies to customer domains too.
    if let Ok(mode) = client.zone_setting(&s.zone_id, "ssl").await {
        match mode.value.as_str() {
            Some("flexible") => out.push(SetupProblem::new(
                "ssl_mode",
                false,
                format!(
                    "Customers can’t open the site because the Flexible SSL/TLS setting for {} sends them back to HTTPS repeatedly. In Cloudflare, choose Full (strict) or Full.",
                    s.zone_name
                ),
            ).url(dashboard_url(&account, &s.zone_name, "ssl-tls"))),
            Some("off") => out.push(SetupProblem::new(
                "ssl_mode",
                true,
                format!("{}'s SSL/TLS mode is Off: customer domains get no HTTPS. Use Full (strict) or Full.", s.zone_name),
            ).url(dashboard_url(&account, &s.zone_name, "ssl-tls"))),
            _ => {}
        }
    }
    let routing = kubeify_db::routing::settings(&state.pool).await?;
    let proxied = super::proxied::Proxied::load(&state.pool).await?;
    if !crate::routing::origin::behind_cloudflare(&routing, &proxied) {
        out.push(SetupProblem::new(
            "behind_cloudflare_off",
            false,
            "Customer domains always come through Cloudflare, but no name Kubeify manages is proxied yet: let Kubeify manage the origin domain's DNS record (Settings → Cloudflare), or turn on Settings → Routing → \"Behind Cloudflare\", so apps, allowlists and rate limits see visitors' addresses instead of Cloudflare's.",
        ));
    }
    Ok((out, false))
}

/// Makes sure the zone has a fallback origin (Cloudflare needs one for
/// custom hostnames): an existing one is kept (someone else's is never
/// touched); otherwise the managed DNS reconciler (n78) keeps the proxied
/// record `kubeify-saas-fallback-<marker>.<zone>` (this zone row asks for
/// it) and Kubeify sets it as the fallback origin once the record is
/// proxied. Returns a problem when that is not possible or not done yet.
///
/// The zone's setup is written only through the connection that holds it
/// (`cloudflare_saas_zones.connection_id`: the first that set it up, kept
/// while it works) — never through another organization's connection
/// (decision N of review round 2); others only read. Only when `may_write`
/// (the settings' connection is still eligible, Sol H6) is a zone row
/// created, the holder replaced, or the fallback origin set: otherwise
/// what exists is only read.
///
/// The fallback origin is Kubeify's only after Cloudflare answered
/// Kubeify's own `PUT` (Sol H5), with the identity it returned (its
/// timestamps): never recorded before the call, never inferred from its
/// name. One that names Kubeify's record without that answer (a lost
/// answer) is kept, with its record, and shown for review; Kubeify never
/// removes it by itself.
async fn ensure_fallback(
    state: &AppState,
    client: &Client,
    c: &Connection,
    s: &Settings,
    dns_page: &str,
    may_write: bool,
) -> Result<Option<SetupProblem>, CoreError> {
    let marker = own_marker(state).await?;
    let name = fallback_name(&marker, &s.zone_name);
    let known = db::get_zone(&state.pool, &s.zone_id).await?;
    if known.is_none() && !may_write {
        return Ok(read_fallback(client, s, None).await);
    }
    let mut zone = known
        .clone()
        .unwrap_or_else(|| SaasZone::new(&s.zone_id, c.id, &s.zone_name));
    // The zone's setup stays with the connection that made it while that
    // connection works (resources of several organizations may share a
    // zone); a failing or gone one is replaced by this one.
    if zone.connection_id != c.id {
        let holder =
            kubeify_db::cloudflare::get_connection(&state.pool, zone.connection_id).await?;
        match holder {
            Some(k) if k.status != "failed" => {
                return Ok(read_fallback(client, s, Some(&k.name)).await);
            }
            _ if may_write => zone.connection_id = c.id,
            _ => return Ok(read_fallback(client, s, None).await),
        }
    }
    // Kubeify's record at the fallback name (the managed DNS reconciler's,
    // n78), if any.
    let record = kubeify_db::cloudflare_dns::get_name(&state.pool, &name)
        .await?
        .filter(|n| n.zone_id == s.zone_id);
    let current = match client.fallback_origin(&s.zone_id).await {
        Ok(f) => f,
        Err(e) => {
            return Ok(Some(SetupProblem::new(
                "fallback_origin",
                transient(&e),
                format!(
                    "Kubeify couldn’t check the fallback origin for {}. Details: {e}",
                    s.zone_name
                ),
            )));
        }
    };
    let problem = if let Some(f) = current {
        let origin = f.origin.clone().unwrap_or_default();
        // An attempt whose answer was lost (Sol r4): resolved by what
        // Cloudflare has now. Without Cloudflare's answer nothing proves
        // which write made a setting naming the attempted record (an
        // operator may have set the same one since; Sol r5): it is kept
        // for review (below, `fallback_unconfirmed`), never Kubeify's;
        // anything else was not Kubeify's either.
        if zone.fallback_attempt.is_some() {
            zone.fallback_attempt = None;
            zone.fallback_attempt_at = None;
        }
        // Kubeify's only while it still has the identity Kubeify recorded
        // from Cloudflare's answer (Sol H5): another origin, or another
        // creation time, means someone else set it since.
        if zone.fallback_set && fallback_identity(&zone, &f) == Identity::Other {
            zone.fallback_set = false;
            zone.fallback_created_at = None;
            zone.fallback_updated_at = None;
        }
        zone.fallback_origin = Some(origin.clone());
        zone.fallback_status.clone_from(&f.status);
        // Sol r4/r5 H6: the setting names Kubeify's record, which is gone
        // (all or some of its records), and the connection may not create
        // it again.
        let record_missing = origin == name
            && record.as_ref().is_some_and(|n| {
                n.state == "blocked"
                    && n.detail
                        .as_deref()
                        .is_some_and(|d| d.contains(super::dns::NOT_CREATED_AGAIN))
            });
        match f.status.as_deref() {
            _ if record_missing => Some(
                SetupProblem::new(
                    "fallback_record_missing",
                    true,
                    format!(
                        "Customer domains in {} may not reach the app because Cloudflare is missing records for the fallback origin {name}. Kubeify can’t recreate them through this connection. Add the missing proxied records, set a different fallback origin under SSL/TLS → Custom Hostnames or enable customer domains again with a connection that can create records. Details: {}",
                        s.zone_name,
                        record
                            .as_ref()
                            .and_then(|n| n.detail.clone())
                            .unwrap_or_else(|| "see the connection problem".into())
                    ),
                )
                .url(dns_page.to_owned()),
            ),
            Some(other)
                if other != "active" && (!f.errors.is_empty() || other.contains("fail")) =>
            {
                Some(SetupProblem::new(
                    "fallback_origin",
                    true,
                    format!(
                        "{}'s fallback origin {origin} is {other}: {}",
                        s.zone_name,
                        f.errors.join("; ")
                    ),
                ))
            }
            _ if origin == name && !zone.fallback_set => Some(SetupProblem::new(
                "fallback_unconfirmed",
                false,
                format!(
                    "{}'s fallback origin is Kubeify's record {name}, but Kubeify never got Cloudflare's answer setting it (or cannot tell it is the setting it made): Kubeify keeps the record and never removes the setting by itself. Remove it under SSL/TLS → Custom Hostnames when no customer domains need it any more.",
                    s.zone_name
                ),
            )),
            Some("active") => None,
            _ => Some(SetupProblem::new(
                "fallback_pending",
                false,
                format!(
                    "{}'s fallback origin {origin} is being deployed by Cloudflare (usually a few minutes)",
                    s.zone_name
                ),
            )),
        }
    } else {
        // None at Cloudflare: the reconciler wants Kubeify's record while
        // this row says the zone has no fallback origin (an attempt whose
        // answer was lost did not take effect, or was undone).
        zone.fallback_origin = None;
        zone.fallback_set = false;
        zone.fallback_record_id = None;
        zone.fallback_status = None;
        zone.fallback_created_at = None;
        zone.fallback_updated_at = None;
        zone.fallback_attempt = None;
        zone.fallback_attempt_at = None;
        match record {
            // Only over Kubeify's own record, proxied in an active zone:
            // authority before policy (review round 2, decision A; a
            // record at the name that Kubeify does not own never becomes
            // the fallback origin), and a pending zone publishes nothing
            // (decision B: `proxied_live` needs an active zone).
            Some(n) if n.authority && n.proxied_live && n.state != "conflict" && !may_write => {
                Some(SetupProblem::new(
                    "fallback_origin",
                    true,
                    format!(
                        "{} has no fallback origin, and this resource's Cloudflare connection may no longer set one up (see the connection problem)",
                        s.zone_name
                    ),
                ))
            }
            Some(n) if n.authority && n.proxied_live && n.state != "conflict" => {
                // A fresh, affirmative observation that the zone is active
                // and not paused first (Sol H2): a paused zone serves the
                // record DNS only.
                match client.zone(&s.zone_id).await {
                    // An answer without the pause flag is no evidence
                    // (Sol r5 H2).
                    Ok(z) if z.status == "active" && z.paused == Some(false) => {}
                    Ok(z) => {
                        return Ok(Some(SetupProblem::new(
                            "fallback_origin",
                            true,
                            format!(
                                "{} has no fallback origin, and Kubeify sets one only while Cloudflare proxies the zone (it is {})",
                                s.zone_name,
                                match z.paused {
                                    Some(true) => "paused".to_owned(),
                                    Some(false) => z.status,
                                    None => format!("{}, but Cloudflare did not say whether it is paused", z.status),
                                }
                            ),
                        )));
                    }
                    Err(e) => {
                        return Ok(Some(SetupProblem::new(
                            "fallback_origin",
                            transient(&e),
                            format!("Kubeify couldn’t check the status of {} in Cloudflare. Details: {e}", s.zone_name),
                        )));
                    }
                }
                // Kubeify's only once Cloudflare answered (Sol H5). The
                // attempt is stored first, apart from ownership (Sol r4): a
                // lost answer leaves it unresolved, so the zone row and the
                // record stay until a read of Cloudflare's setting decides.
                zone.fallback_attempt = Some(name.clone());
                zone.fallback_attempt_at = Some(OffsetDateTime::now_utc());
                db::upsert_zone(&state.pool, &zone).await?;
                let set = client.set_fallback_origin(&s.zone_id, &name).await;
                audit_fallback(
                    state,
                    c.org_id,
                    c.id,
                    &s.zone_id,
                    &s.zone_name,
                    "cloudflare.fallback_origin.set",
                    json!({"origin": name, "ok": set.is_ok(),
                           "reason": "customer domains in the zone need a fallback origin"}),
                )
                .await;
                match set {
                    Ok(f) => {
                        zone.fallback_attempt = None;
                        zone.fallback_attempt_at = None;
                        zone.fallback_set = true;
                        zone.fallback_origin = Some(f.origin.clone().unwrap_or_else(|| name.clone()));
                        zone.fallback_status.clone_from(&f.status);
                        zone.fallback_created_at = parse_time(f.created_at.as_deref());
                        zone.fallback_updated_at = parse_time(f.updated_at.as_deref());
                        (f.status.as_deref() != Some("active")).then(|| {
                            SetupProblem::new(
                                "fallback_pending",
                                false,
                                format!(
                                    "Kubeify set {name} as {}'s fallback origin; Cloudflare is deploying it (usually a few minutes)",
                                    s.zone_name
                                ),
                            )
                        })
                    }
                    Err(e) => {
                        // Refused: nothing was set. Otherwise (no answer, a
                        // failure, an unreadable answer) it may have taken
                        // effect: the attempt stays until a read decides.
                        if !(transient(&e) || matches!(e, CfError::Decode(_))) {
                            zone.fallback_attempt = None;
                            zone.fallback_attempt_at = None;
                        }
                        Some(SetupProblem::new(
                            "fallback_origin",
                            !transient(&e),
                            format!(
                                "cannot set {name} as {}'s fallback origin: {e}",
                                s.zone_name
                            ),
                        ))
                    }
                }
            }
            Some(n) if n.state == "conflict" => Some(
                SetupProblem::new(
                    "fallback_origin",
                    true,
                    format!(
                        "{name} already exists in Cloudflare. Choose a record that sends traffic through Cloudflare as the fallback origin under SSL/TLS → Custom Hostnames, or remove {name} so Kubeify can create it."
                    ),
                )
                .url(dns_page.to_owned()),
            ),
            Some(n) if n.state == "blocked" => Some(SetupProblem::new(
                "fallback_origin",
                true,
                format!(
                    "{} has no fallback origin and Kubeify cannot publish {name} yet: {}",
                    s.zone_name,
                    n.detail.as_deref().unwrap_or("see the zone's Cloudflare state")
                ),
            )),
            Some(n) if matches!(n.state.as_str(), "missing_permission" | "error") => Some(
                SetupProblem::new(
                    "fallback_origin",
                    true,
                    format!(
                        "{} has no fallback origin and Kubeify can’t create {name}. Give the token Zone → DNS → Edit, or create a proxied record and set it as the fallback origin under SSL/TLS → Custom Hostnames. Details: {}",
                        s.zone_name,
                        n.detail.as_deref().unwrap_or("Cloudflare refused it")
                    ),
                )
                .url(dns_page.to_owned()),
            ),
            _ => Some(SetupProblem::new(
                "fallback_pending",
                false,
                format!(
                    "{} has no fallback origin: Kubeify is creating the proxied record {name} and sets it as the fallback origin next",
                    s.zone_name
                ),
            )),
        }
    };
    if known.as_ref() != Some(&zone) {
        db::upsert_zone(&state.pool, &zone).await?;
        // The fallback origin record follows this row (n78's reconciler).
        super::dns::changed(state);
    }
    Ok(problem)
}

/// Whether the fallback origin Cloudflare has now is the one Kubeify set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// Same origin and the same creation time as Cloudflare answered
    /// Kubeify's `PUT`.
    Same,
    /// Same origin, but a creation time is missing (on either side): it
    /// cannot be told apart from one someone else set since.
    Unknown,
    /// Another origin or another creation time: someone else's now.
    Other,
}

/// Compares Cloudflare's fallback origin with what Kubeify recorded from
/// its own `PUT` (Sol H5).
#[must_use]
pub fn fallback_identity(zone: &SaasZone, f: &FallbackOrigin) -> Identity {
    if f.origin.is_none() || f.origin != zone.fallback_origin {
        return Identity::Other;
    }
    // Compared to the microsecond (what the database keeps).
    let micros = |t: OffsetDateTime| t.unix_timestamp_nanos() / 1000;
    match (
        zone.fallback_created_at,
        parse_time(f.created_at.as_deref()),
    ) {
        (Some(a), Some(b)) if micros(a) == micros(b) => Identity::Same,
        (Some(_), Some(_)) => Identity::Other,
        _ => Identity::Unknown,
    }
}

/// The fallback origin as another connection's setup keeps it (`holder`),
/// or while this connection may not set one up (None): read through this
/// connection, never changed through it.
async fn read_fallback(
    client: &Client,
    s: &Settings,
    holder: Option<&str>,
) -> Option<SetupProblem> {
    let via = holder.map_or_else(String::new, |h| {
        format!(" (set up through the Cloudflare connection {h})")
    });
    match client.fallback_origin(&s.zone_id).await {
        Ok(Some(f)) if f.status.as_deref() == Some("active") => None,
        Ok(Some(f)) => Some(SetupProblem::new(
            "fallback_pending",
            false,
            format!(
                "{}'s fallback origin {} is {}{via}",
                s.zone_name,
                f.origin.unwrap_or_default(),
                f.status.unwrap_or_else(|| "pending".into())
            ),
        )),
        Ok(None) => Some(match holder {
            Some(h) => SetupProblem::new(
                "fallback_pending",
                false,
                format!(
                    "{} has no fallback origin yet: Kubeify sets it up through the Cloudflare connection {h}, which holds this zone's customer domains setup",
                    s.zone_name
                ),
            ),
            None => SetupProblem::new(
                "fallback_origin",
                true,
                format!(
                    "{} has no fallback origin, and this resource's Cloudflare connection may no longer set one up (see the connection problem)",
                    s.zone_name
                ),
            ),
        }),
        Err(e) => Some(SetupProblem::new(
            "fallback_origin",
            transient(&e),
            format!(
                "Kubeify couldn’t check the fallback origin for {}. Details: {e}",
                s.zone_name
            ),
        )),
    }
}

// ============================================================ hostnames

/// Kubeify's summary of Cloudflare's statuses: `active` (hostname and
/// certificate active), `failed` (Cloudflare gave up, blocked it, or the
/// certificate is in an error state), else `pending`. The bool: final
/// (Cloudflare will not change it by itself).
#[must_use]
pub fn summarize(status: Option<&str>, ssl_status: Option<&str>) -> (&'static str, bool) {
    let st = status.unwrap_or("pending");
    let ssl = ssl_status.unwrap_or("initializing");
    match st {
        "blocked" | "deleted" | "test_blocked" | "test_failed" => return ("failed", true),
        "moved" | "pending_blocked" => return ("failed", false),
        _ => {}
    }
    if ssl.ends_with("_timed_out")
        || matches!(ssl, "expired" | "deleted" | "inactive" | "deactivating")
    {
        return ("failed", false);
    }
    if matches!(st, "active" | "active_redeploying") && ssl == "active" {
        return ("active", false);
    }
    ("pending", false)
}

/// When to poll next: pending ones after `base`, doubling per unchanged
/// poll up to 30 minutes (Cloudflare itself checks 10 times in the first
/// 20 minutes, then up to every 4 hours for 7 days); active ones twice a
/// day; failed ones every 6 hours; final ones practically never.
#[must_use]
pub fn next_delay(state: &str, is_final: bool, checks: i32, base: Duration) -> Duration {
    match state {
        "active" => ACTIVE_POLL,
        "failed" if is_final => FINAL_POLL,
        "failed" => FAILED_POLL,
        _ => {
            let shift = u32::try_from(checks.clamp(0, 6)).unwrap_or(0);
            base.saturating_mul(1 << shift).min(PENDING_POLL_MAX)
        }
    }
}

fn as_time(d: Duration) -> time::Duration {
    time::Duration::try_from(d).unwrap_or(time::Duration::days(365))
}

/// The records a customer adds, from Cloudflare's answer.
fn records_of(h: &CustomHostname) -> (Value, Value, Vec<String>) {
    let mut own = serde_json::Map::new();
    if let Some(o) = &h.ownership_verification {
        if let Some(n) = &o.name {
            own.insert("txt_name".into(), json!(n));
        }
        if let Some(v) = &o.value {
            own.insert("txt_value".into(), json!(v));
        }
    }
    if let Some(o) = &h.ownership_verification_http {
        if let Some(u) = &o.http_url {
            own.insert("http_url".into(), json!(u));
        }
        if let Some(b) = &o.http_body {
            own.insert("http_body".into(), json!(b));
        }
    }
    let mut errors: Vec<String> = h.verification_errors.clone();
    let ssl_records = h.ssl.as_ref().map_or_else(
        || json!([]),
        |ssl| {
            for e in &ssl.validation_errors {
                if let Some(m) = e["message"].as_str().or_else(|| e.as_str()) {
                    errors.push(m.to_owned());
                }
            }
            json!(
                ssl.validation_records
                    .iter()
                    .map(|r| {
                        let mut m = serde_json::Map::new();
                        for (k, v) in [
                            ("txt_name", &r.txt_name),
                            ("txt_value", &r.txt_value),
                            ("http_url", &r.http_url),
                            ("http_body", &r.http_body),
                            ("cname", &r.cname),
                            ("cname_target", &r.cname_target),
                            ("status", &r.status),
                        ] {
                            if let Some(v) = v {
                                m.insert(k.into(), json!(v));
                            }
                        }
                        Value::Object(m)
                    })
                    .collect::<Vec<_>>()
            )
        },
    );
    errors.truncate(20);
    for e in &mut errors {
        *e = e.chars().take(300).collect();
    }
    (Value::Object(own), ssl_records, errors)
}

fn parse_time(s: Option<&str>) -> Option<OffsetDateTime> {
    s.and_then(|s| OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok())
}

/// The minimum TLS version Kubeify asks for.
const MIN_TLS: &str = "1.2";

/// The window in which a create attempt of Kubeify's may still produce a
/// custom hostname at Cloudflare: from the pre-check that found none of
/// the name to when the request answered or timed out (plus
/// [`CREATED_SKEW_AFTER`]). Kubeify never adopts what it finds by matching
/// it against an attempt (Sol H5): it owns a custom hostname only by the
/// ID Cloudflare returned to its own create; anything found after an
/// attempt without that answer goes to the owner ([`adopt_conflict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// The pre-check.
    pub from: OffsetDateTime,
    /// The answer (or the latest moment it could come).
    pub to: OffsetDateTime,
}

impl Window {
    /// The window of `row`'s last create attempt, if it made one.
    #[must_use]
    pub fn of(row: &Row) -> Option<Self> {
        let from = row.create_requested_at?;
        // Rows of review round 1 recorded no answer: the longest a request
        // could have taken.
        let to = row.create_answer_at.unwrap_or(from + CREATE_SETTLE);
        Some(Self { from, to })
    }

    /// Whether nothing the attempt asked for can still appear.
    #[must_use]
    pub fn settled(&self, now: OffsetDateTime) -> bool {
        now > self.to + CREATED_SKEW_AFTER
    }
}

/// What the owner is shown of a custom hostname a conflict found (Sol H5):
/// its ID and settings, to decide whether it is the app's.
#[must_use]
pub fn candidate_of(h: &CustomHostname) -> Value {
    let ssl = h.ssl.as_ref();
    json!({
        "id": h.id,
        "custom_origin_server": h.custom_origin_server,
        "custom_origin_sni": h.custom_origin_sni.as_deref().filter(|s| !s.is_empty()),
        "certificate_validation": ssl.and_then(|s| s.method.clone()),
        "certificate_type": ssl.and_then(|s| s.cert_type.clone()),
        "min_tls_version": ssl
            .and_then(|s| s.settings.as_ref())
            .and_then(|s| s["min_tls_version"].as_str()),
        "created_at": h.created_at,
        "status": h.status,
    })
}

fn conflict_message(hostname: &str, reason: &str) -> String {
    if reason == "existing" {
        format!(
            "Someone else added {hostname} to Cloudflare. Kubeify left it alone. Remove it in Cloudflare and choose “Check now”, or choose “This is ours” only if it belongs to this app."
        )
    } else {
        format!(
            "Kubeify cannot tell who added {hostname} because Cloudflare didn’t confirm the request. Kubeify left it alone. Compare its ID and settings. Choose “This is ours” if it belongs to this app, or “Not ours” to forget it here without changing Cloudflare."
        )
    }
}

/// Cloudflare's "duplicate custom hostname" answer (`409`, or code 1406
/// on another status).
fn duplicate(e: &CfError) -> bool {
    match e {
        CfError::Conflict(_) => true,
        CfError::Invalid { errors, .. } => errors.has(1406),
        _ => false,
    }
}

/// What one create step found or did.
#[derive(Debug)]
pub enum Step {
    /// Cloudflare has Kubeify's custom hostname (created now, or proven to
    /// be an earlier attempt's).
    Created(Box<CustomHostname>),
    /// Cloudflare has a custom hostname of the name whose ID Cloudflare
    /// never returned to a create of Kubeify's: `(reason, it)`; `existing`
    /// when it was there before Kubeify ever asked, `unproven` after an
    /// attempt without an answer.
    Conflict(&'static str, Box<CustomHostname>),
    /// An earlier attempt may still produce one: look again later.
    Wait,
}

/// The custom hostnames Cloudflare has of exactly `host`.
async fn named(client: &Client, zone_id: &str, host: &str) -> Result<Vec<CustomHostname>, CfError> {
    Ok(client
        .custom_hostnames(zone_id, Some(host))
        .await?
        .into_iter()
        .filter(|h| h.hostname == host)
        .collect())
}

/// One step of a customer domain's create state machine, under its lease
/// `token` (the caller holds it): a custom hostname of the name at
/// Cloudflare is a conflict for the owner (Sol H5: never adopted by
/// matching; `existing` when Kubeify never asked, else `unproven`), else
/// (when `may_create`, and once an earlier attempt settled) Kubeify asks
/// Cloudflare once and owns what Cloudflare's answer names. The pre-check
/// moment and the latest possible answer are recorded before the request,
/// the real answer's moment after it.
///
/// # Errors
///
/// Cloudflare's refusal or failure; database errors; a refused new
/// attempt (`may_create` false).
async fn create_step(
    state: &AppState,
    client: &Client,
    zone_id: &str,
    origin: &str,
    row: &Row,
    token: Uuid,
    may_create: Result<(), String>,
) -> Result<Step, RegisterError> {
    let checked_at = OffsetDateTime::now_utc();
    let found = named(client, zone_id, &row.hostname).await?;
    let earlier = Window::of(row);
    if let Some(h) = found.first() {
        let reason = if earlier.is_some() {
            "unproven"
        } else {
            "existing"
        };
        return Ok(Step::Conflict(reason, Box::new(h.clone())));
    }
    if earlier.is_some_and(|w| !w.settled(OffsetDateTime::now_utc())) {
        return Ok(Step::Wait);
    }
    may_create.map_err(|why| RegisterError::Core(CoreError::Conflict(why)))?;
    // Nothing of the name at Cloudflare now, and nothing an earlier
    // attempt asked for can still appear: a new attempt.
    let latest = OffsetDateTime::now_utc() + as_time(OP_BUDGET);
    if !db::record_create_attempt(&state.pool, row.id, token, checked_at, latest, origin)
        .await
        .map_err(CoreError::from)?
    {
        return Err(
            CoreError::Conflict("The customer domain changed. Check it again.".into()).into(),
        );
    }
    let sent = tokio::time::timeout(
        CREATE_TIMEOUT,
        client.create_custom_hostname(zone_id, &new_request(row, origin)),
    )
    .await;
    db::record_create_answer(&state.pool, row.id, token)
        .await
        .map_err(CoreError::from)?;
    let answered = match sent {
        Ok(r) => r,
        Err(_) => Err(CfError::Network("Cloudflare didn’t answer in time.".into())),
    };
    match answered {
        // Cloudflare's answer to Kubeify's own request: the only proof.
        Ok(h) => {
            super::audit::write(
                state,
                AuditEntry::new(
                    "cloudflare.custom_hostname.create",
                    AuditTarget::org(row.org_id, "custom_hostname", row.id, row.hostname.clone()),
                )
                .metadata(
                    json!({"connection_id": row.connection_id, "zone_id": zone_id,
                                 "cloudflare_id": h.id, "hostname": row.hostname,
                                 "origin": origin, "reason": "customer domain added"}),
                ),
            )
            .await;
            Ok(Step::Created(Box::new(h)))
        }
        Err(e) if duplicate(&e) => {
            // Someone created it between the pre-check and the request, or
            // a retry of this very request met its own first try: Kubeify
            // cannot tell which, so the owner decides (Sol H5).
            let found = named(client, zone_id, &row.hostname).await?;
            match found.first() {
                Some(h) => Ok(Step::Conflict("unproven", Box::new(h.clone()))),
                // Refused as a duplicate the token does not see (another
                // zone's): Cloudflare's definitive answer.
                None => Err(e.into()),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// Stores what Cloudflare reported for `row`. Returns the updated row
/// (None: removed meanwhile).
async fn observe(
    state: &AppState,
    row: &Row,
    h: &CustomHostname,
) -> Result<Option<Row>, CoreError> {
    // Kept also when the row is being removed meanwhile, so the removal
    // finds what Kubeify created.
    db::record_cf_id(&state.pool, row.id, &h.id).await?;
    let ssl_status = h.ssl.as_ref().and_then(|s| s.status.clone());
    let (summary, is_final) = summarize(h.status.as_deref(), ssl_status.as_deref());
    let changed = row.state != summary
        || row.cf_status.as_deref() != h.status.as_deref()
        || row.ssl_status != ssl_status;
    let checks = if changed {
        0
    } else {
        row.checks.saturating_add(1)
    };
    let base = state.config.cloudflare.custom_hostnames_poll_interval;
    let next = OffsetDateTime::now_utc() + as_time(next_delay(summary, is_final, checks, base));
    let (ownership, ssl_records, errors) = records_of(h);
    let updated = db::record_observed(
        &state.pool,
        row.id,
        &Observed {
            cf_id: Some(h.id.as_str()),
            state: summary,
            cf_status: h.status.as_deref(),
            ssl_status: ssl_status.as_deref(),
            ownership: &ownership,
            ssl_records: &ssl_records,
            errors: &errors,
            ssl_expires_at: parse_time(h.ssl.as_ref().and_then(|s| s.expires_on.as_deref())),
            checks,
            next_check_at: next,
        },
    )
    .await?;
    if let Some(u) = &updated {
        alert(state, u).await;
        // A customer domain turning active: the end-to-end check can run.
        if u.state == "active"
            && row.state != "active"
            && let Some(r) = u.resource_id
        {
            db::setup_due(&state.pool, r).await?;
            wake();
        }
    }
    Ok(updated)
}

/// Records a conflict: the row becomes a `conflict` (the owner decides).
async fn conflict(
    state: &AppState,
    row: &Row,
    reason: &str,
    found: &CustomHostname,
) -> Result<Option<Row>, CoreError> {
    let next = OffsetDateTime::now_utc() + as_time(FINAL_POLL);
    Ok(db::record_conflict(
        &state.pool,
        row.id,
        &conflict_message(&row.hostname, reason),
        next,
        reason,
        Some(&found.id),
        Some(&candidate_of(found)),
    )
    .await?)
}

/// The request that creates `row` at Cloudflare.
#[must_use]
pub fn new_request(row: &Row, origin: &str) -> NewCustomHostname {
    NewCustomHostname {
        hostname: row.hostname.clone(),
        ssl: NewCustomHostnameSsl {
            method: row.ssl_method.clone(),
            cert_type: "dv".into(),
            settings: json!({"min_tls_version": MIN_TLS}),
        },
        custom_origin_server: Some(origin.to_owned()),
        custom_origin_sni: None,
        custom_metadata: None,
    }
}

/// A Cloudflare failure for the API: input errors stay Cloudflare's words.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    /// Cloudflare refused or failed.
    #[error(transparent)]
    Cf(#[from] CfError),
    /// Database or keys.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl RegisterError {
    /// Whether Cloudflare may have created the custom hostname anyway (no
    /// clear answer, or Kubeify failed after it answered): the row stays
    /// and the sync job finds out (a custom hostname found then goes to
    /// the owner: Sol H5).
    #[must_use]
    pub fn unclear(&self) -> bool {
        match self {
            // An answer Kubeify could not read may be a success.
            Self::Cf(e) => transient(e) || matches!(e, CfError::Decode(_) | CfError::TooLarge),
            Self::Core(CoreError::Conflict(_)) => false,
            Self::Core(_) => true,
        }
    }
}

/// What [`register`] did.
#[derive(Debug)]
pub enum Registered {
    /// Cloudflare has it (created now, or Kubeify's own earlier attempt).
    Created(Box<Row>),
    /// Cloudflare had a custom hostname of that name before Kubeify asked:
    /// nothing was changed there (the caller removes the row).
    Existing,
    /// Cloudflare has a custom hostname of that name Kubeify cannot prove
    /// it created: the row is a `conflict` for the owner to decide.
    Unproven(Box<Row>),
}

/// Whether the settings' connection may still be used for *new* custom
/// hostnames and policy (SSL exception rules) of the settings' resource
/// (decision N of review round 2): the organization's own connection; an
/// instance connection an instance admin chose (`delegated`); or an
/// instance connection under the single-organization rule while the
/// organization's own connections do not hold the zone. Cleanup of what
/// was created keeps working regardless. `Err`: why not.
///
/// # Errors
///
/// Database errors (outer).
pub async fn eligible(state: &AppState, s: &Settings) -> Result<Result<(), String>, CoreError> {
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id).await?
    else {
        return Ok(Err("This Cloudflare connection was removed.".into()));
    };
    if c.org_id == Some(s.org_id) {
        return Ok(Ok(()));
    }
    if c.org_id.is_some() {
        return Ok(Err(format!(
            "Connection {} belongs to another organization.",
            c.name
        )));
    }
    if s.delegated {
        return Ok(Ok(()));
    }
    if !super::dns::single_org(&state.pool).await? {
        return Ok(Err(format!(
            "The shared Cloudflare connection {} stopped managing customer domains when another organization joined this Kubeify. Ask a Kubeify admin to enable it again or connect the organization’s own Cloudflare token.",
            c.name
        )));
    }
    let own = kubeify_db::cloudflare::list_connections(&state.pool, Some(s.org_id)).await?;
    if own
        .iter()
        .flat_map(|o| check::parse_zones(&o.zones))
        .any(|z| z.id == s.zone_id)
    {
        return Ok(Err(format!(
            "Your organization now manages {} through its own Cloudflare connection. Turn customer domains on again with that connection.",
            s.zone_name
        )));
    }
    Ok(Ok(()))
}

/// Whether a zone's customer domains setup may provision something new
/// through `connection` (its fallback origin record and setting, Sol H6):
/// some resource using the zone through that connection is still eligible
/// ([`eligible`]).
///
/// # Errors
///
/// Database errors.
pub async fn may_provision(
    state: &AppState,
    zone_id: &str,
    connection: Uuid,
) -> Result<bool, CoreError> {
    for s in db::settings_of_zone(&state.pool, zone_id).await? {
        if s.connection_id == connection && eligible(state, &s).await?.is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Creates `row` at Cloudflare (custom origin = the settings' origin
/// domain) under the lease `token` the caller holds (the API's insert)
/// and stores the answer. A custom hostname of that name that was there
/// first, or that Kubeify cannot prove it created, is left alone.
///
/// # Errors
///
/// Cloudflare's refusal or failure; database errors; a connection no
/// longer eligible. See [`RegisterError::unclear`].
pub async fn register(
    state: &AppState,
    s: &Settings,
    row: &Row,
    token: Uuid,
) -> Result<Registered, RegisterError> {
    let c = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id)
        .await
        .map_err(CoreError::from)?
        .ok_or_else(|| CoreError::Conflict("This Cloudflare connection was removed.".into()))?;
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let may = eligible(state, s).await?;
    let step = create_step(
        state,
        &client,
        &s.zone_id,
        &s.origin_hostname,
        row,
        token,
        may,
    )
    .await?;
    let out = match step {
        Step::Created(h) => {
            // Cloudflare may leave the validation records out of the
            // create answer; the first poll fills them in.
            let updated = observe(state, row, &h).await?;
            wake();
            Registered::Created(Box::new(updated.unwrap_or_else(|| row.clone())))
        }
        Step::Conflict("existing", _) => Registered::Existing,
        Step::Conflict(reason, h) => {
            let updated = conflict(state, row, reason, &h).await?;
            Registered::Unproven(Box::new(updated.unwrap_or_else(|| row.clone())))
        }
        // A first attempt never waits.
        Step::Wait => Registered::Unproven(Box::new(row.clone())),
    };
    Ok(out)
}

/// Polls one customer domain under its lease (creating it at Cloudflare
/// when an earlier attempt did not get that far; adopting only what
/// Kubeify proves it created).
async fn poll(state: &AppState, row: &Row, token: Uuid) -> Result<(), CoreError> {
    let Some(resource) = row.resource_id else {
        db::mark_deleting(&state.pool, row.id).await?;
        return Ok(());
    };
    let Some(s) = db::get_settings(&state.pool, resource).await? else {
        db::mark_deleting(&state.pool, row.id).await?;
        return Ok(());
    };
    if row.state == "conflict" {
        // The owner decides ("This is ours" / "Not ours"); "Check now"
        // looks again whether it is still there.
        return check_conflict(state, &s, row).await;
    }
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id).await?
    else {
        return failed_call(
            state,
            row,
            &CfError::Network("This Cloudflare connection was removed.".into()),
        )
        .await;
    };
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let answer: Result<Step, RegisterError> = match &row.cf_id {
        Some(id) => client
            .custom_hostname(&s.zone_id, id)
            .await
            .map(|h| Step::Created(Box::new(h)))
            .map_err(Into::into),
        None => {
            let may = eligible(state, &s).await?;
            create_step(
                state,
                &client,
                &s.zone_id,
                &s.origin_hostname,
                row,
                token,
                may,
            )
            .await
        }
    };
    match answer {
        Ok(Step::Created(h)) => {
            let was_routed = row.cf_id.is_some();
            observe(state, row, &h).await?;
            if !was_routed {
                kick_resource(state, resource).await;
            }
        }
        Ok(Step::Conflict(reason, h)) => {
            conflict(state, row, reason, &h).await?;
        }
        Ok(Step::Wait) => {
            failed_call(
                state,
                row,
                &CfError::Network(
                    "Kubeify is waiting for Cloudflare to finish an earlier request.".into(),
                ),
            )
            .await?;
        }
        Err(RegisterError::Cf(CfError::NotFound(_))) if row.cf_id.is_some() => {
            // Removed at Cloudflare (by hand, or deleted after staying
            // `moved` for 7 days): Kubeify keeps the row as failed.
            let observed = CustomHostname {
                id: row.cf_id.clone().unwrap_or_default(),
                hostname: row.hostname.clone(),
                status: Some("deleted".into()),
                ssl: None,
                ownership_verification: None,
                ownership_verification_http: None,
                verification_errors: vec![
                    "Cloudflare no longer lists this custom hostname. Remove it and add it again."
                        .into(),
                ],
                custom_origin_server: None,
                custom_origin_sni: None,
                custom_metadata: None,
                created_at: None,
            };
            observe(state, row, &observed).await?;
        }
        Err(RegisterError::Cf(e)) => failed_call(state, row, &e).await?,
        Err(RegisterError::Core(CoreError::Conflict(why))) => {
            // A new attempt is refused (the connection is no longer
            // eligible): reported on the row and the setup.
            failed_call(state, row, &CfError::Network(why)).await?;
        }
        Err(RegisterError::Core(e)) => return Err(e),
    }
    Ok(())
}

/// Looks again at a conflict: gone at Cloudflare → pending again (the
/// next poll creates Kubeify's own); still there → unchanged.
async fn check_conflict(state: &AppState, s: &Settings, row: &Row) -> Result<(), CoreError> {
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id).await?
    else {
        return Ok(());
    };
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    match named(&client, &s.zone_id, &row.hostname).await {
        Ok(list) if list.is_empty() => {
            db::clear_conflict(&state.pool, row.id).await?;
            wake();
        }
        Ok(list) => {
            let reason = row.conflict_reason.as_deref().unwrap_or("existing");
            conflict(state, row, reason, &list[0]).await?;
        }
        Err(e) => failed_call(state, row, &e).await?,
    }
    Ok(())
}

/// Runs `f` on one customer domain under its lease (skipped while another
/// operation holds it). Returns whether it ran.
async fn with_lease<F, Fut>(state: &AppState, id: Uuid, f: F) -> Result<bool, CoreError>
where
    F: FnOnce(Row, Uuid) -> Fut,
    Fut: std::future::Future<Output = Result<(), CoreError>>,
{
    let token = Uuid::new_v4();
    let Some(row) = db::claim(&state.pool, id, token, LEASE.as_secs_f64()).await? else {
        return Ok(false);
    };
    let r = tokio::time::timeout(OP_BUDGET, f(row, token)).await;
    db::release(&state.pool, id, token).await?;
    match r {
        Ok(r) => r.map(|()| true),
        Err(_) => {
            tracing::warn!(id = %id, "a customer domain operation ran out of time");
            Ok(true)
        }
    }
}

/// Polls one customer domain now (the API's "Check now"). Returns false
/// when another operation is running on it (it finishes on its own).
///
/// # Errors
///
/// Database errors.
pub async fn poll_one(state: &AppState, id: Uuid) -> Result<bool, CoreError> {
    match db::get(&state.pool, id).await? {
        Some(row) if row.state != "deleting" => {
            with_lease(state, id, |row, token| async move {
                poll(state, &row, token).await
            })
            .await
        }
        _ => Ok(true),
    }
}

async fn failed_call(state: &AppState, row: &Row, e: &CfError) -> Result<(), CoreError> {
    let checks = row.checks.saturating_add(1);
    let base = state.config.cloudflare.custom_hostnames_poll_interval;
    let delay = base
        .saturating_mul(1 << u32::try_from(checks.clamp(0, 6)).unwrap_or(0))
        .min(PENDING_POLL_MAX);
    db::record_failure(
        &state.pool,
        row.id,
        &e.to_string().chars().take(500).collect::<String>(),
        checks,
        OffsetDateTime::now_utc() + as_time(delay),
    )
    .await?;
    Ok(())
}

/// Why a removal cannot succeed as things stand, from Cloudflare's
/// refusal: the token refused (`auth`), or the zone no longer in the
/// account (`zone_gone`, asked again). None: retry.
async fn blocked_by(client: &Client, zone_id: &str, e: &CfError) -> Option<&'static str> {
    match e {
        CfError::Auth(_) => Some("auth"),
        CfError::Forbidden(_) | CfError::Invalid { .. } | CfError::NotFound(_) => {
            match client.zone(zone_id).await {
                Err(CfError::NotFound(_) | CfError::Forbidden(_)) => Some("zone_gone"),
                Err(CfError::Auth(_)) => Some("auth"),
                Ok(_) if matches!(e, CfError::Forbidden(_)) => Some("auth"),
                _ => None,
            }
        }
        _ => None,
    }
}

async fn failed_removal(
    state: &AppState,
    client: Option<&Client>,
    row: &Row,
    e: &CfError,
) -> Result<(), CoreError> {
    let blocked = match client {
        Some(c) => blocked_by(c, &row.zone_id, e).await,
        None => Some("auth"),
    };
    let checks = row.checks.saturating_add(1);
    let base = state.config.cloudflare.custom_hostnames_poll_interval;
    let delay = base
        .saturating_mul(1 << u32::try_from(checks.clamp(0, 6)).unwrap_or(0))
        .min(PENDING_POLL_MAX);
    tracing::warn!(hostname = %row.hostname, error = %e, blocked = ?blocked, "cannot remove a customer domain at Cloudflare; retrying");
    db::record_cleanup_failure(
        &state.pool,
        row.id,
        &e.to_string().chars().take(500).collect::<String>(),
        blocked,
        checks,
        OffsetDateTime::now_utc() + as_time(delay),
    )
    .await?;
    Ok(())
}

/// Removes a `deleting` customer domain at Cloudflare under its lease,
/// then its row. The row is the only record of what to remove, so it
/// stays until Cloudflare confirmed (or the owner explicitly forgets it,
/// listed in the audit log); connections and organizations cannot be
/// deleted meanwhile. Only a custom hostname whose ID Cloudflare returned
/// to Kubeify's own create (or the owner confirmed) is removed (Sol H5): a
/// row without one whose create may have reached Cloudflare is looked up
/// first, and one found there is left alone and shown to the owner
/// (`cleanup_blocked = unproven`, its ID and settings: "This is ours"
/// removes it, "Not ours" forgets the row).
async fn remove(state: &AppState, row: &Row) -> Result<(), CoreError> {
    let window = Window::of(row);
    if row.cf_id.is_none() && window.is_none() {
        // Never asked Cloudflare: nothing there.
        db::delete_row(&state.pool, row.id).await?;
        return Ok(());
    }
    let Some(conn_id) = row.connection_id else {
        return failed_removal(
            state,
            None,
            row,
            &CfError::Network(
                "Kubeify has no record of a Cloudflare connection for this domain.".into(),
            ),
        )
        .await;
    };
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, conn_id).await? else {
        return failed_removal(
            state,
            None,
            row,
            &CfError::Network("This domain’s Cloudflare connection was removed.".into()),
        )
        .await;
    };
    // A token that cannot be opened (unsealing failed) is a cleanup that
    // cannot succeed as things stand: recorded (`auth`), so the row shows
    // as stuck and the owner can act (Opus R3 note).
    let client = match connections::client_for(state, &c).await {
        Ok(cl) => cl,
        Err(e) => {
            return failed_removal(
                state,
                None,
                row,
                &CfError::Network(format!(
                    "Kubeify couldn’t read the Cloudflare token. Details: {e}"
                )),
            )
            .await;
        }
    };
    let cf_id = match (&row.cf_id, window) {
        (Some(id), _) => id.clone(),
        (None, None) => unreachable!("handled above"),
        (None, Some(w)) => {
            let found = match named(&client, &row.zone_id, &row.hostname).await {
                Ok(f) => f,
                Err(e) => return failed_removal(state, Some(&client), row, &e).await,
            };
            if let Some(h) = found.first() {
                // Kubeify's lost create, or someone else's: it cannot tell
                // (Sol H5). Left alone, and shown to the owner.
                let checks = row.checks.saturating_add(1);
                db::record_unproven_removal(
                    &state.pool,
                    row.id,
                    &h.id,
                    &candidate_of(h),
                    &format!(
                        "Kubeify cannot tell who added {} (ID {}) because Cloudflare didn’t confirm the request. Kubeify left it alone. Choose “This is ours” to remove it from Cloudflare or “Not ours” to forget it here.",
                        row.hostname, h.id
                    ),
                    checks,
                    OffsetDateTime::now_utc() + as_time(FAILED_POLL),
                )
                .await?;
                return Ok(());
            } else if w.settled(OffsetDateTime::now_utc()) {
                db::delete_row(&state.pool, row.id).await?;
                return Ok(());
            } else {
                // The create may still appear: look again later.
                return failed_call(
                    state,
                    row,
                    &CfError::Network(
                        "Kubeify is waiting for Cloudflare to finish an earlier request.".into(),
                    ),
                )
                .await;
            }
        }
    };
    match client.delete_custom_hostname(&row.zone_id, &cf_id).await {
        Ok(()) => {
            super::audit::write(
                state,
                AuditEntry::new(
                    "cloudflare.custom_hostname.delete",
                    AuditTarget::org(row.org_id, "custom_hostname", row.id, row.hostname.clone()),
                )
                .metadata(json!({"connection_id": c.id, "zone_id": row.zone_id,
                                 "cloudflare_id": cf_id, "hostname": row.hostname,
                                 "reason": "customer domain removed (or its app, org or customer domains setup)"})),
            )
            .await;
            db::delete_row(&state.pool, row.id).await?;
            Ok(())
        }
        Err(e) => failed_removal(state, Some(&client), row, &e).await,
    }
}

/// Re-syncs the routing of the resource's server.
pub async fn kick_resource(state: &AppState, resource: ResourceId) {
    match kubeify_db::deploy::get_resource(&state.pool, resource).await {
        Ok(Some(r)) => {
            if let Some(s) = r.server_id {
                crate::routing::kick(state, s);
            } else {
                crate::routing::peers_changed();
            }
        }
        Ok(None) => crate::routing::peers_changed(),
        Err(e) => tracing::warn!(error = %e, "cannot load a resource to re-sync its routing"),
    }
}

/// Switches customer domains off for a resource: every customer domain is
/// marked for removal (the sync job removes them at Cloudflare) and the
/// settings go. Returns how many domains were marked.
///
/// # Errors
///
/// Database errors.
pub async fn disable(
    conn: &mut sqlx::PgConnection,
    resource: ResourceId,
) -> Result<u64, CoreError> {
    let n = db::mark_resource_deleting(&mut *conn, resource).await?;
    db::delete_settings(&mut *conn, resource).await?;
    Ok(n)
}

/// The owner says the custom hostname a conflict found (`cf_id`, the one
/// shown) is this app's: Kubeify adopts it (polls, routes and removes it
/// from now on). Checked at Cloudflare first: it must still be there with
/// that ID and the name.
///
/// # Errors
///
/// `Conflict` when the conflict changed (another custom hostname found,
/// none any more); Cloudflare or database failures.
pub async fn adopt_conflict(
    state: &AppState,
    s: &Settings,
    row: &Row,
    cf_id: &str,
) -> Result<Row, RegisterError> {
    let c = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id)
        .await
        .map_err(CoreError::from)?
        .ok_or_else(|| CoreError::Conflict("This Cloudflare connection was removed.".into()))?;
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let h = match client.custom_hostname(&s.zone_id, cf_id).await {
        Ok(h) if h.hostname == row.hostname => h,
        Ok(_) | Err(CfError::NotFound(_)) => {
            return Err(CoreError::Conflict(
                "The custom hostname changed in Cloudflare. Check it again before continuing."
                    .into(),
            )
            .into());
        }
        Err(e) => return Err(e.into()),
    };
    let Some(adopted) = db::adopt_conflict(&state.pool, row.id, cf_id)
        .await
        .map_err(CoreError::from)?
    else {
        return Err(CoreError::Conflict(
            "the customer domain changed meanwhile; check again and review it".into(),
        )
        .into());
    };
    let updated = observe(state, &adopted, &h).await?;
    Ok(updated.unwrap_or(adopted))
}

// ======================================================== end-to-end TLS

/// The path an edge routes to the control plane for a customer domain
/// (the end-to-end check's answer, see [`origin_check_answer`]).
pub use kubeify_core::routing::traefik::ORIGIN_CHECK_PREFIX;

/// The default end-to-end check target: the customer's name itself,
/// reached only at Cloudflare's addresses.
pub const DEFAULT_PROBE_URL: &str = "https://{host}";

/// The answer Kubeify's route gives to an end-to-end check of `host` with
/// `nonce`: HMAC-SHA256 over the name and the nonce with the
/// installation's probe key (hex). Only a request that reached an edge
/// routing `host` for Kubeify (which passes the path to the control plane)
/// can carry it; a cache cannot (a fresh nonce each time).
#[must_use]
pub fn origin_check_answer(key: &[u8], host: &str, nonce: &str) -> String {
    use hmac::{KeyInit, Mac};
    let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    mac.update(b"kubeify-origin-check\n");
    mac.update(host.as_bytes());
    mac.update(b"\n");
    mac.update(nonce.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Whether `n` is a nonce Kubeify sends (32 to 64 hex digits).
#[must_use]
pub fn valid_nonce(n: &str) -> bool {
    (32..=64).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `GET /.well-known/kubeify-origin-check/{nonce}` (outside `/api`,
/// unauthenticated, rate limited by the edges' challenge route): answers
/// [`origin_check_answer`] for a customer domain Kubeify has (the `Host`
/// the edge passed on), `404` for anything else. Never cached.
pub async fn respond_origin_check(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(nonce): axum::extract::Path<String>,
    headers: http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let plain = |status: http::StatusCode, body: String| {
        (
            status,
            [
                (http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (http::header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response()
    };
    let host = headers
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| {
            h.rsplit_once(':')
                .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
                .map_or(h, |(h, _)| h)
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if !valid_nonce(&nonce) || host.is_empty() {
        return plain(http::StatusCode::NOT_FOUND, "not found\n".into());
    }
    let known = match db::by_hostname(&state.pool, &host).await {
        Ok(h) => h.is_some_and(|h| h.state != "deleting"),
        Err(e) => {
            tracing::warn!(error = %e, "origin check lookup failed");
            return plain(
                http::StatusCode::SERVICE_UNAVAILABLE,
                "unavailable\n".into(),
            );
        }
    };
    if !known {
        return plain(http::StatusCode::NOT_FOUND, "not found\n".into());
    }
    match db::probe_key(&state.pool).await {
        Ok(key) => plain(
            http::StatusCode::OK,
            origin_check_answer(&key, &host, &nonce),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "origin check key unavailable");
            plain(
                http::StatusCode::SERVICE_UNAVAILABLE,
                "unavailable\n".into(),
            )
        }
    }
}

/// One HTTPS request to a customer domain through Cloudflare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// Kubeify's route answered with the expected proof: the request went
    /// through Cloudflare to an edge routing the name, and Cloudflare
    /// accepted the origin's certificate.
    Reached,
    /// Cloudflare's own `526` (its structured error, not an origin's
    /// answer): it refused the origin's certificate under Full (strict).
    Cloudflare526,
    /// Another error Cloudflare generated (`52x`, `530`, ...).
    CloudflareError(u16),
    /// Cloudflare answered, but not with Kubeify's proof (a WAF block, a
    /// cache, another origin, an agent that does not route the check
    /// yet, the app's own error).
    Unexpected(u16),
    /// The request did not go through Cloudflare (the name does not
    /// resolve only to Cloudflare's addresses), or no answer.
    NotThrough(String),
}

/// Whether `body` is Cloudflare's structured error with `code`
/// (`cloudflare_error: true`, `error_code`; asked for with `Accept:
/// application/json`, documented under "Error responses").
fn cloudflare_error(body: &str, code: u16) -> bool {
    serde_json::from_str::<Value>(body).is_ok_and(|v| {
        v["cloudflare_error"] == Value::Bool(true)
            && v["error_code"].as_u64() == Some(u64::from(code))
    })
}

impl Probe {
    /// Classifies an answer: its status, whether it carries Cloudflare's
    /// `cf-ray`, its body and the proof expected from Kubeify's route.
    #[must_use]
    pub fn classify(status: u16, via_cloudflare: bool, body: &str, expected: &str) -> Self {
        if !via_cloudflare {
            return Self::NotThrough(format!(
                "answered {status} without going through Cloudflare"
            ));
        }
        if status == 200 && body.trim() == expected {
            return Self::Reached;
        }
        if cloudflare_error(body, status) {
            return if status == 526 {
                Self::Cloudflare526
            } else {
                Self::CloudflareError(status)
            };
        }
        Self::Unexpected(status)
    }

    /// The result's name in the database.
    #[must_use]
    pub fn result(&self) -> &'static str {
        match self {
            Self::Reached => "reached",
            Self::Cloudflare526 => "cloudflare_526",
            Self::CloudflareError(_) | Self::Unexpected(_) => "edge_error",
            Self::NotThrough(_) => "not_through",
        }
    }

    /// In words.
    #[must_use]
    pub fn detail(&self) -> String {
        match self {
            Self::Reached => "Kubeify reached the app through Cloudflare.".into(),
            Self::Cloudflare526 => {
                "Cloudflare rejected the server’s HTTPS certificate (error 526).".into()
            }
            Self::CloudflareError(c) => format!(
                "Cloudflare couldn’t reach the app or establish an HTTPS connection (error {c})."
            ),
            Self::Unexpected(c) => format!(
                "Cloudflare’s response ({c}) didn’t include Kubeify’s confirmation. Check for firewall rules, cached responses, traffic going to another server or an outdated Kubeify agent."
            ),
            Self::NotThrough(w) => w.clone(),
        }
    }
}

/// Whether every address `host` resolves to is Cloudflare's: only then
/// does a request to it go through Cloudflare (decision O of review round
/// 2). Returns the address to connect to.
///
/// # Errors
///
/// Why not, in words.
pub fn through_cloudflare(
    ranges: &super::ranges::Ranges,
    host: &str,
    resolved: &[std::net::IpAddr],
) -> Result<std::net::IpAddr, String> {
    let Some(first) = resolved.first() else {
        return Err(format!("{host} does not resolve (yet)"));
    };
    let outside: Vec<String> = resolved
        .iter()
        .filter(|ip| !ranges.contains(ip))
        .map(ToString::to_string)
        .collect();
    if outside.is_empty() {
        Ok(*first)
    } else {
        Err(format!(
            "{host} resolves to {} outside Cloudflare's addresses (the customer's CNAME is not in place, or another proxy is in front)",
            outside.join(", ")
        ))
    }
}

/// Reads at most 8 KiB of an answer.
async fn small_body(mut resp: reqwest::Response) -> String {
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        out.extend_from_slice(&chunk);
        if out.len() > 8192 {
            out.truncate(8192);
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Sends one end-to-end check to `host`: resolves the name itself and
/// connects only to Cloudflare's addresses, asks for a fresh nonce's
/// proof (no cache) and Cloudflare's structured errors. A non-default
/// `cloudflare.custom_hostnames_probe_url` (tests only) is used as is.
async fn probe(state: &AppState, host: &str) -> Result<Probe, CoreError> {
    let key = db::probe_key(&state.pool).await?;
    let nonce = hex::encode(rand::random::<[u8; 16]>());
    let expected = origin_check_answer(&key, host, &nonce);
    let template = state
        .config
        .cloudflare
        .custom_hostnames_probe_url
        .trim_end_matches('/')
        .to_owned();
    let headers = [
        ("accept", "application/json".to_owned()),
        ("cache-control", "no-cache".to_owned()),
    ];
    let sent = if template == DEFAULT_PROBE_URL {
        let resolved = crate::routing::dns::resolve(host).await;
        let ranges = state.cloudflare_ranges.get();
        let ip = match through_cloudflare(&ranges, host, &resolved) {
            Ok(ip) => ip,
            Err(why) => return Ok(Probe::NotThrough(why)),
        };
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(PROBE_TIMEOUT)
            .resolve(host, std::net::SocketAddr::new(ip, 443))
            .build()
            .map_err(|e| CoreError::Internal(format!("probe client: {e}").into()))?;
        let mut req = client.get(format!("https://{host}{ORIGIN_CHECK_PREFIX}{nonce}"));
        for (k, v) in &headers {
            req = req.header(*k, v);
        }
        req.send().await.map_err(|e| e.without_url().to_string())
    } else {
        let raw = format!(
            "{}{ORIGIN_CHECK_PREFIX}{nonce}",
            template.replace("{host}", host)
        );
        let Ok(url) = reqwest::Url::parse(&raw) else {
            return Ok(Probe::NotThrough("not a valid URL".into()));
        };
        tokio::time::timeout(
            PROBE_TIMEOUT,
            crate::notify::net::guarded_request(state, reqwest::Method::GET, &url, &headers),
        )
        .await
        .map_err(|_| "no answer in time".to_owned())
        .and_then(|r| r.map_err(|e| e.to_string()))
    };
    Ok(match sent {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let ray = resp.headers().contains_key("cf-ray");
            let body = small_body(resp).await;
            Probe::classify(status, ray, &body, &expected)
        }
        Err(e) => Probe::NotThrough(e),
    })
}

/// How long two Cloudflare `526` answers must be apart before Kubeify adds
/// the exception (a transient cause, e.g. a certificate being replaced,
/// does not relax anything).
const STRICT_526_SPAN: time::Duration = time::Duration::minutes(10);
/// End-to-end checks of a customer domain that reached the app repeat
/// this often (one that did not: [`SETUP_RECHECK_OTHER`]).
const PROBE_RECHECK_OK: time::Duration = time::Duration::hours(24);
/// Most end-to-end checks per pass.
const PROBES_PER_PASS: i64 = 10;

/// Checks due customer domains end to end (decision O of review round 2):
/// every active customer domain on its own schedule. A Cloudflare `526`
/// on two checks at least [`STRICT_526_SPAN`] apart turns that customer
/// domain's `ssl: full` exception on (audited, notified) unless its owner
/// declined it; the rules follow in [`sync_full_rules`].
async fn probe_pass(state: &AppState) -> Result<(), CoreError> {
    for row in db::probe_due(&state.pool, PROBES_PER_PASS).await? {
        let Some(resource) = row.resource_id else {
            continue;
        };
        let Some(s) = db::get_settings(&state.pool, resource).await? else {
            continue;
        };
        let p = probe(state, &row.hostname).await?;
        let now = OffsetDateTime::now_utc();
        let mut run = row.strict_526_at;
        let mut detail = p.detail();
        let mut turned_on = false;
        let next = match &p {
            Probe::Reached => {
                run = None;
                now + PROBE_RECHECK_OK
            }
            Probe::Cloudflare526 => {
                let first = *run.get_or_insert(now);
                match row.ssl_exception.as_str() {
                    "on" => {
                        // A later rule may decide for it: the rules are
                        // read and written again now.
                        db::full_rule_stale(&state.pool, &s.zone_id, s.connection_id).await?;
                        detail = format!(
                            "{detail} Kubeify already set SSL Full for {}. Check the certificate for {} and make sure a later rule hasn’t switched it back to Full (strict).",
                            row.hostname, s.origin_hostname
                        );
                    }
                    "declined" => {
                        detail = format!(
                            "{detail} The SSL Full exception was removed. Visitors can’t reach {} until Cloudflare accepts the certificate.",
                            row.hostname
                        );
                    }
                    _ if now - first >= STRICT_526_SPAN => {
                        turn_exception_on(state, &s, &row).await?;
                        turned_on = true;
                        detail = format!(
                            "{detail} This happened twice at least 10 minutes apart. Kubeify set SSL Full for {} only, so Cloudflare no longer checks the server’s certificate for this name.",
                            row.hostname
                        );
                    }
                    _ => {
                        detail = format!(
                            "{detail} Kubeify will check again in 10 minutes. If Cloudflare rejects the certificate again, Kubeify will set SSL Full for {} only, so Cloudflare will stop checking the certificate for this name.",
                            row.hostname
                        );
                    }
                }
                now + SETUP_RECHECK_OTHER
            }
            _ => now + SETUP_RECHECK_OTHER,
        };
        db::record_host_probe(
            &state.pool,
            row.id,
            &db::HostProbe {
                result: p.result(),
                detail: Some(&detail),
                strict_526_at: run,
                next_at: next,
            },
        )
        .await?;
        let at = now
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        db::record_probe(
            &state.pool,
            resource,
            &json!({"host": row.hostname, "result": p.result(), "at": at, "detail": detail}),
            p == Probe::Reached,
        )
        .await?;
        if turned_on || row.probe_result.as_deref() != Some(p.result()) {
            db::setup_due(&state.pool, resource).await?;
        }
    }
    Ok(())
}

async fn turn_exception_on(state: &AppState, s: &Settings, row: &Row) -> Result<(), CoreError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    if !db::set_ssl_exception(&mut *tx, row.id, "on").await? {
        return Ok(());
    }
    record_system(
        &mut tx,
        AuditEntry::new(
            "custom_hostname.ssl_exception",
            AuditTarget::org(row.org_id, "custom_hostname", row.id, row.hostname.clone()),
        )
        .metadata(json!({"resource_id": s.resource_id, "zone": s.zone_name,
                         "host": row.hostname, "status": 526, "exception": "on",
                         "reason": "cloudflare_526_twice"})),
    )
    .await?;
    crate::notify::emit(
        &mut tx,
        crate::notify::sources::custom_hostnames_ssl_full(s, &row.hostname),
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(())
}

/// What a resource's customer domains' end-to-end checks add to its
/// setup problems, and whether some check reached the app.
async fn verify_tls(
    state: &AppState,
    s: &Settings,
) -> Result<(Vec<SetupProblem>, bool), CoreError> {
    let sum = db::probe_summary(&state.pool, s.resource_id).await?;
    let mut out = Vec::new();
    if sum.active == 0 {
        out.push(SetupProblem::new(
            "tls_unverified",
            false,
            "Kubeify checks each customer domain end to end through Cloudflare once it is active (Cloudflare may refuse Full (strict) for a customer domain on a custom origin with its own 526; Kubeify then sets SSL Full for that customer domain only).",
        ));
        return Ok((out, s.tls_verified_at.is_some()));
    }
    let rule = db::full_rules(&state.pool)
        .await?
        .into_iter()
        .find(|r| r.zone_id == s.zone_id && r.connection_id == s.connection_id);
    let mut failed = Vec::new();
    let mut unverified = Vec::new();
    for (host, result, detail) in &sum.failing {
        let line = format!(
            "{host}: {}.",
            detail
                .as_deref()
                .unwrap_or(result)
                .trim_end()
                .trim_end_matches('.')
        );
        if result == "cloudflare_526" && sum.exceptions.contains(host) {
            failed.push(line);
        } else {
            unverified.push(line);
        }
    }
    if !sum.exceptions.is_empty() {
        let page = dashboard_url("", &s.zone_name, "ssl-tls");
        match rule.as_ref().map(|r| r.state.as_str()) {
            Some("missing_permission" | "error") => out.push(
                SetupProblem::new(
                    "ssl_full_rule",
                    true,
                    format!(
                        "Cloudflare rejected the HTTPS certificate for {} in Full (strict) mode (error 526). Kubeify couldn’t add the SSL Full exception. Give the token Zone → Config Rules → Edit or remove the exception on those customer domains. Details: {}",
                        sum.exceptions.join(", "),
                        rule.as_ref()
                            .and_then(|r| r.detail.clone())
                            .unwrap_or_else(|| "Cloudflare refused it".into())
                    ),
                )
                .url(page),
            ),
            _ => out.push(SetupProblem::new(
                "ssl_full_rule",
                false,
                format!(
                    "Cloudflare refused Full (strict) for {} (its own 526 on two checks: they reach Kubeify through a custom origin), so Kubeify set SSL Full for those customer domains only with its own configuration rule. The zone's SSL mode, its other names and the other customer domains are unchanged; the exception can be removed per customer domain.",
                    sum.exceptions.join(", ")
                ),
            )),
        }
    }
    if !failed.is_empty() {
        out.push(
            SetupProblem::new(
                "tls_failed",
                true,
                format!(
                    "These domains still fail with SSL Full. {}",
                    failed.join(" ")
                ),
            )
            .url(dashboard_url("", &s.zone_name, "ssl-tls")),
        );
    }
    if !unverified.is_empty() {
        out.push(SetupProblem::new(
            "tls_unverified",
            false,
            format!(
                "Kubeify hasn’t verified these domains yet. It checks again every 10 minutes. {}",
                unverified.join(" ")
            ),
        ));
    }
    Ok((out, sum.verified || s.tls_verified_at.is_some()))
}

/// The ref prefix of this installation's `ssl: full` rules through one
/// connection (`kubeify_saas_full_<marker>_<connection>_`: the last 8 hex
/// digits of its ID — the random part of a UUIDv7; the first ones are the
/// creation time, shared by connections made within a minute).
#[must_use]
pub fn connection_rule_ref(marker: &str, connection: Uuid) -> String {
    format!(
        "{}{}_",
        full_rule_ref(marker),
        super::plan::connection_tag(connection)
    )
}

/// This installation's `ssl: full` rules for `hosts` through one
/// connection (`prefix`: [`connection_rule_ref`]), as few as fit.
#[must_use]
pub fn full_rules(prefix: &str, hosts: &[String]) -> Vec<Rule> {
    let mut sorted = hosts.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut chunks: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for h in sorted {
        let mut next = cur.clone();
        next.push(h.clone());
        if !cur.is_empty() && super::plan::expression(&next).len() > super::plan::MAX_EXPRESSION {
            chunks.push(std::mem::take(&mut cur));
            cur.push(h);
        } else {
            cur = next;
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
        .iter()
        .enumerate()
        .map(|(i, hs)| Rule {
            id: None,
            reference: Some(format!("{prefix}{i}")),
            expression: super::plan::expression(hs),
            description: Some(FULL_RULE_DESCRIPTION.into()),
            action: "set_config".into(),
            action_parameters: json!({"ssl": "full"}),
            enabled: Some(true),
        })
        .collect()
}

const CONFIG_PHASE: &str = "http_config_settings";

/// Writes this installation's `ssl: full` rules of a zone through one
/// connection (none when `hosts` is empty). Only rules with its `ref`
/// prefix are touched. Returns `(state, detail)`.
async fn write_full_rules(
    state: &AppState,
    marker: &str,
    zone_id: &str,
    connection: Uuid,
    hosts: &[String],
) -> Result<(&'static str, Option<String>), CoreError> {
    let prefix = connection_rule_ref(marker, connection);
    let want = full_rules(&prefix, hosts);
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, connection).await? else {
        return Ok(("error", Some("the Cloudflare connection is gone".into())));
    };
    let zone = check::parse_zones(&c.zones)
        .into_iter()
        .find(|e| e.id == zone_id);
    // A zone not active at Cloudflare serves nothing yet: no new policy
    // there (review round 2, decision B); what is written stays.
    if let Some(e) = zone
        .as_ref()
        .filter(|e| !want.is_empty() && !e.status.is_empty() && e.status != "active")
    {
        return Ok((
            "error",
            Some(format!(
                "the zone {} is not active at Cloudflare ({})",
                e.name, e.status
            )),
        ));
    }
    if !want.is_empty()
        && zone
            .as_ref()
            .is_none_or(|e| !super::plan::may(e, check::Capability::ConfigRules))
    {
        let why = zone.as_ref().map_or_else(
            || format!("the connection {} does not see the zone", c.name),
            |e| super::plan::missing(e, check::Capability::ConfigRules),
        );
        return Ok(("missing_permission", Some(why)));
    }
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let ours = |r: &Rule| {
        r.reference
            .as_deref()
            .is_some_and(|x| x.starts_with(&prefix))
    };
    let mut writes: Vec<Value> = Vec::new();
    let result: Result<(), CfError> = async {
        let Some(entry) = client.phase_entrypoint(zone_id, CONFIG_PHASE).await? else {
            if !want.is_empty() {
                let rs = client
                    .create_zone_ruleset(zone_id, "default", CONFIG_PHASE, &want)
                    .await?;
                writes.push(json!({"op": "create_ruleset", "ruleset_id": rs.id,
                    "rules": rs.rules.iter().filter(|r| ours(r))
                        .map(|r| json!({"rule_id": r.id, "ref": r.reference, "expression": r.expression}))
                        .collect::<Vec<_>>()}));
            }
            return Ok(());
        };
        let mut all: Vec<Rule> = entry.rules;
        for w in &want {
            match all.iter().find(|r| ours(r) && r.reference == w.reference) {
                Some(r) if super::plan::same_rule(r, w) => {}
                Some(r) => {
                    let id = r.id.clone().unwrap_or_default();
                    all = client.update_rule(zone_id, &entry.id, &id, w).await?.rules;
                    writes.push(json!({"op": "update", "ruleset_id": entry.id, "rule_id": id,
                        "ref": w.reference, "expression": w.expression}));
                }
                None => {
                    all = client.add_rule(zone_id, &entry.id, w).await?.rules;
                    let id = all
                        .iter()
                        .find(|r| ours(r) && r.reference == w.reference)
                        .and_then(|r| r.id.clone());
                    writes.push(json!({"op": "add", "ruleset_id": entry.id, "rule_id": id,
                        "ref": w.reference, "expression": w.expression}));
                }
            }
        }
        let extra: Vec<String> = all
            .iter()
            .filter(|r| ours(r) && !want.iter().any(|w| w.reference == r.reference))
            .filter_map(|r| r.id.clone())
            .collect();
        for id in extra {
            client.delete_rule(zone_id, &entry.id, &id).await?;
            writes.push(json!({"op": "delete", "ruleset_id": entry.id, "rule_id": id}));
            all.retain(|r| r.id.as_deref() != Some(id.as_str()));
        }
        // After every rule of others that sets the SSL mode: otherwise a
        // later rule would decide the mode for these names again. Any
        // Kubeify installation's rules are never a reason to move
        // (`to_move_last` ignores them): strict rules name app names in
        // the zone, these name customer domains, which are never in the
        // zone (`own_zone`) nor a domain, so no name is in both; and two
        // installations or connections sharing a zone never move rules
        // back and forth. The end state: others' rules, then Kubeify's.
        for id in super::plan::to_move_last(&all, ours, |_| false) {
            client.move_rule_last(zone_id, &entry.id, &id).await?;
            writes.push(json!({"op": "move_last", "ruleset_id": entry.id, "rule_id": id}));
        }
        Ok(())
    }
    .await;
    super::audit::zone(
        state,
        super::audit::ZoneRef {
            org: c.org_id,
            connection_id: c.id,
            zone_id,
            zone_name: zone.as_ref().map_or(zone_id, |z| z.name.as_str()),
        },
        "cloudflare.ssl_rules.sync",
        json!({"writes": writes, "hosts": hosts,
               "reason": "SSL Full for the customer domains Cloudflare refused under Full (strict)"}),
    )
    .await;
    Ok(match result {
        Ok(()) => (if want.is_empty() { "none" } else { "ok" }, None),
        Err(e) => {
            tracing::warn!(zone = %zone_id, error = %e, "cannot write Kubeify's SSL Full rules for customer domains");
            let st = if matches!(e, CfError::Forbidden(_) | CfError::Auth(_)) {
                "missing_permission"
            } else {
                "error"
            };
            (st, Some(e.to_string()))
        }
    })
}

/// Failed rule writes are retried this often.
const RULE_RETRY: time::Duration = time::Duration::minutes(10);
/// Written rules are read again (and fixed: changed, removed, or behind a
/// later rule of someone else's) this often.
const RULE_REFRESH: time::Duration = time::Duration::minutes(30);

/// Keeps every zone's `ssl: full` rules in step with the customer domains
/// whose exception is on, per zone and per connection serving them
/// (decision N of review round 2: never one organization's token for
/// another's names). A connection no longer eligible for new policy
/// keeps covering the names it already covers (removing them would break
/// them) but takes no new ones. Rules no customer domain needs any more
/// are removed, then their record.
async fn sync_full_rules(state: &AppState) -> Result<(), CoreError> {
    use std::collections::BTreeMap;
    let existing = db::full_rules(&state.pool).await?;
    let wanted = db::exceptions(&state.pool).await?;
    if existing.is_empty() && wanted.is_empty() {
        return Ok(());
    }
    let mut groups: BTreeMap<(String, Uuid), (String, Vec<String>)> = BTreeMap::new();
    let mut eligibility: BTreeMap<ResourceId, bool> = BTreeMap::new();
    for e in &wanted {
        let ok = match eligibility.get(&e.resource_id) {
            Some(ok) => *ok,
            None => {
                let ok = match db::get_settings(&state.pool, e.resource_id).await? {
                    Some(s) => eligible(state, &s).await?.is_ok(),
                    None => false,
                };
                eligibility.insert(e.resource_id, ok);
                ok
            }
        };
        let covered = existing.iter().any(|r| {
            r.zone_id == e.zone_id
                && r.connection_id == e.connection_id
                && r.hosts.contains(&e.hostname)
        });
        if ok || covered {
            groups
                .entry((e.zone_id.clone(), e.connection_id))
                .or_insert_with(|| (e.zone_name.clone(), Vec::new()))
                .1
                .push(e.hostname.clone());
        }
    }
    for r in &existing {
        groups
            .entry((r.zone_id.clone(), r.connection_id))
            .or_insert_with(|| (r.zone_name.clone(), Vec::new()));
    }
    let marker = own_marker(state).await?;
    let now = OffsetDateTime::now_utc();
    for ((zone_id, connection), (zone_name, mut hosts)) in groups {
        hosts.sort();
        hosts.dedup();
        let before = existing
            .iter()
            .find(|r| r.zone_id == zone_id && r.connection_id == connection);
        let same = before.is_some_and(|b| {
            b.hosts == hosts && b.state == "ok" && now - b.updated_at < RULE_REFRESH
        });
        let failed_recently = before.is_some_and(|b| {
            matches!(b.state.as_str(), "error" | "missing_permission")
                && now - b.updated_at < RULE_RETRY
        });
        if same || failed_recently || (before.is_none() && hosts.is_empty()) {
            continue;
        }
        let (st, detail) = write_full_rules(state, &marker, &zone_id, connection, &hosts).await?;
        if st == "none" {
            db::delete_full_rule(&state.pool, &zone_id, connection).await?;
        } else {
            // A failed write keeps the hosts it was meant to cover only when
            // they were covered before (unknown is not gone).
            let recorded = if st == "ok" {
                hosts.clone()
            } else {
                before.map(|b| b.hosts.clone()).unwrap_or_default()
            };
            db::record_full_rule(
                &state.pool,
                &zone_id,
                connection,
                &zone_name,
                &recorded,
                st,
                detail.as_deref(),
            )
            .await?;
        }
    }
    Ok(())
}

// =============================================================== alerts

/// The notification keys a customer domain's state calls for.
#[must_use]
pub fn alert_keys(row: &Row) -> Vec<String> {
    let mut keys = Vec::new();
    if row.state == "failed" {
        keys.push(format!(
            "failed:{}:{}",
            row.cf_status.as_deref().unwrap_or("-"),
            row.ssl_status.as_deref().unwrap_or("-")
        ));
    }
    keys
}

/// Sends the notifications a customer domain's state calls for, once each.
pub async fn alert(state: &AppState, row: &Row) {
    if row.state == "deleting" {
        return;
    }
    let keys = alert_keys(row);
    if let Err(e) = db::retain_alerted(&state.pool, row.id, &keys).await {
        tracing::warn!(error = %e, "cannot update customer domain alerts");
        return;
    }
    for key in keys {
        if row.alerted.contains(&key) {
            continue;
        }
        let r: Result<(), kubeify_db::DbError> = async {
            let mut tx = state.pool.begin().await?;
            if !db::mark_alerted(&mut *tx, row.id, &key).await? {
                return Ok(());
            }
            let certificate = !matches!(
                row.cf_status.as_deref(),
                Some(
                    "moved"
                        | "blocked"
                        | "deleted"
                        | "pending_blocked"
                        | "test_blocked"
                        | "test_failed"
                )
            );
            let event = crate::notify::sources::custom_hostname_failed(row, certificate);
            record_system(
                &mut tx,
                AuditEntry::new(
                    "custom_hostname.failed",
                    AuditTarget::org(row.org_id, "custom_hostname", row.id, row.hostname.clone()),
                )
                .metadata(json!({
                    "resource_id": row.resource_id,
                    "status": row.cf_status,
                    "ssl_status": row.ssl_status,
                    "errors": row.errors,
                })),
            )
            .await?;
            crate::notify::emit(&mut tx, event).await?;
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "cannot raise a customer domain alert");
        }
    }
}

// ============================================================= sync job

/// Starts the leader-elected sync job.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| run(s.clone(), leadership),
        )),
    ]
}

async fn run(state: AppState, leadership: Leadership) {
    tracing::info!(term = leadership.term(), "cloudflare_saas leader: starting");
    let tick = TICK.min(state.config.cloudflare.custom_hostnames_poll_interval);
    loop {
        tokio::select! {
            () = leadership.lost() => break,
            r = pass(&state) => {
                if let Err(e) = r {
                    tracing::warn!(error = %e, "customer domains sync failed");
                }
            }
        }
        tokio::select! {
            () = leadership.lost() => break,
            () = wake_notify().notified() => {}
            () = tokio::time::sleep(tick) => {}
        }
    }
    tracing::info!(term = leadership.term(), "cloudflare_saas leader: stopped");
}

/// One pass: switch off customer domains of deleted resources, re-check
/// due setups, poll due customer domains, remove deleted ones at
/// Cloudflare, clean up zones no resource uses.
///
/// # Errors
///
/// Database errors.
pub async fn pass(state: &AppState) -> Result<(), CoreError> {
    // Fenced against the ownership reset (Sol H10): see
    // [`kubeify_db::cloudflare_dns::WriterFence`].
    let fence = kubeify_db::cloudflare_dns::WriterFence::acquire(&state.pool).await?;
    let r = pass_fenced(state).await;
    fence.release().await;
    r
}

async fn pass_fenced(state: &AppState) -> Result<(), CoreError> {
    let mut kicked = false;
    for resource in db::settings_of_deleted_resources(&state.pool).await? {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let n = disable(&mut tx, resource).await?;
        record_system(
            &mut tx,
            AuditEntry::new(
                "custom_hostnames.disable",
                AuditTarget::instance("resource", Some(resource.to_string()), "deleted resource"),
            )
            .metadata(json!({"resource_id": resource, "reason": "resource_deleted", "removed": n})),
        )
        .await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        kicked = true;
    }
    if db::mark_orphans_deleting(&state.pool).await? > 0 {
        kicked = true;
    }
    if kicked {
        crate::routing::peers_changed();
    }
    let now = OffsetDateTime::now_utc();
    for s in db::settings_due(
        &state.pool,
        now - SETUP_RECHECK_READY,
        now - SETUP_RECHECK_OTHER,
        10,
    )
    .await?
    {
        if let Err(e) = check_setup(state, &s).await {
            tracing::warn!(resource = %s.resource_id, error = %e, "cannot check a customer domains setup");
        }
    }
    let due = db::due(&state.pool, 50).await?;
    let mut removed = false;
    for row in due {
        // One operation per customer domain at a time: a row whose lease
        // another operation (the API's create, "Check now") holds is
        // skipped until it ends.
        let deleting = row.state == "deleting";
        let r = with_lease(state, row.id, |row, token| async move {
            if row.state == "deleting" {
                remove(state, &row).await
            } else {
                poll(state, &row, token).await
            }
        })
        .await;
        removed |= deleting;
        if let Err(e) = r {
            tracing::warn!(hostname = %row.hostname, error = %e, "customer domain sync failed");
        }
    }
    if removed {
        crate::routing::peers_changed();
    }
    if let Err(e) = probe_pass(state).await {
        tracing::warn!(error = %e, "customer domains end-to-end checks failed");
    }
    sync_full_rules(state).await?;
    cleanup_zones(state).await
}

/// Runs an API request's work with Cloudflare for customer domains (the
/// setup check, a create, "Check now", adopting a conflict) under the
/// Cloudflare writers' fence, like the background passes (Sol r4 H10): an
/// ownership reset waits for it, and it never starts while one runs, so it
/// never reads the old marker or IDs and writes after the reset. Dropped
/// before the end (a request's time budget), the fence ends with it.
///
/// # Errors
///
/// Database errors taking the fence.
pub async fn fenced<T>(
    state: &AppState,
    work: impl std::future::Future<Output = T>,
) -> Result<T, CoreError> {
    let fence = kubeify_db::cloudflare_dns::WriterFence::acquire(&state.pool).await?;
    let r = work.await;
    fence.release().await;
    Ok(r)
}

/// A fallback origin kept for review is read again this often.
const REVIEW_RECHECK: Duration = Duration::from_secs(3600);

fn review_checked()
-> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    static M: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    M.get_or_init(Default::default)
}

/// Zones no resource and no customer domain uses any more: the fallback
/// origin goes only while it still has the identity Cloudflare returned to
/// Kubeify's own `PUT` (Sol H5: same origin, same creation time), then
/// (through the reconciler) its record. One that names Kubeify's record
/// but whose identity Kubeify cannot confirm (a lost answer — even one set
/// after Kubeify's attempt may be an operator's, Sol r5 — or no creation
/// time) is kept with its record and its zone row, listed for review
/// ([`fallback_reviews`]: the owner says "This is ours — remove it" or
/// "Not ours — forget it", [`resolve_fallback_review`]) and when the
/// connection or organization is deleted, and read again hourly: gone or
/// changed there, the zone row goes. The zone row stays until Cloudflare
/// confirmed (it is the only record of what to remove). (The `ssl: full`
/// rules follow their customer domains: [`sync_full_rules`].)
async fn cleanup_zones(state: &AppState) -> Result<(), CoreError> {
    let unused = db::unused_zones(&state.pool).await?;
    if unused.is_empty() {
        return Ok(());
    }
    let marker = own_marker(state).await?;
    for zone_id in unused {
        let Some(z) = db::get_zone(&state.pool, &zone_id).await? else {
            continue;
        };
        let name = fallback_name(&marker, &z.zone_name);
        let review = !z.fallback_set && z.fallback_origin.as_deref() == Some(name.as_str());
        // An attempt whose answer was lost (Sol r4): the setting may be in
        // place; Cloudflare's current one is read before anything goes.
        let attempt = z.fallback_attempt.is_some();
        if !z.fallback_set && !review && !attempt {
            // Never Kubeify's setting: only the row (and the record) go.
            db::delete_zone(&state.pool, &zone_id).await?;
            super::dns::changed(state);
            continue;
        }
        if review
            && !attempt
            && review_checked()
                .lock()
                .map(|m| {
                    m.get(&zone_id)
                        .is_some_and(|t| t.elapsed() < REVIEW_RECHECK)
                })
                .unwrap_or(false)
        {
            continue;
        }
        let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, z.connection_id).await?
        else {
            // Not possible since the connection is kept (older rows).
            db::delete_zone(&state.pool, &zone_id).await?;
            continue;
        };
        let client = match connections::client_for(state, &c).await {
            Ok(cl) => cl,
            Err(e) => {
                tracing::warn!(zone = %z.zone_name, error = %e, "cannot open a Cloudflare token to clean up a customer domains zone");
                continue;
            }
        };
        if let Ok(mut m) = review_checked().lock() {
            m.insert(zone_id.clone(), std::time::Instant::now());
        }
        let current = match client.fallback_origin(&zone_id).await {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(zone = %z.zone_name, error = %e, "cannot read the fallback origin");
                continue;
            }
        };
        match current {
            // Only on the identity Cloudflare's answer to Kubeify's own
            // `PUT` gave (Sol r5: an attempt whose answer was lost proves
            // nothing; a same-label setting may be an operator's).
            Some(f) if z.fallback_set && fallback_identity(&z, &f) == Identity::Same => {
                if let Err(e) = client.delete_fallback_origin(&zone_id).await {
                    tracing::warn!(zone = %z.zone_name, error = %e, "cannot remove the fallback origin Kubeify set");
                    continue;
                }
                audit_fallback(
                    state,
                    c.org_id,
                    c.id,
                    &zone_id,
                    &z.zone_name,
                    "cloudflare.fallback_origin.delete",
                    json!({"origin": f.origin,
                           "reason": "no app uses customer domains in the zone any more"}),
                )
                .await;
            }
            Some(f) if f.origin.as_deref() == Some(name.as_str()) => {
                // Kubeify's record, but not provably the setting Kubeify
                // made: kept for review, never removed by itself.
                if z.fallback_set || attempt {
                    let mut kept = z.clone();
                    kept.fallback_set = false;
                    kept.fallback_origin = Some(name.clone());
                    kept.fallback_attempt = None;
                    kept.fallback_attempt_at = None;
                    db::upsert_zone(&state.pool, &kept).await?;
                    tracing::warn!(zone = %z.zone_name, "the fallback origin names Kubeify's record but Kubeify cannot confirm it set it; left at Cloudflare for review");
                }
                continue;
            }
            // Gone, or someone else's now: nothing of Kubeify's to remove.
            _ => {}
        }
        // Kubeify's fallback record goes with the zone row (the managed DNS
        // reconciler removes records no longer wanted).
        db::delete_zone(&state.pool, &zone_id).await?;
        if let Ok(mut m) = review_checked().lock() {
            m.remove(&zone_id);
        }
        super::dns::changed(state);
    }
    Ok(())
}

/// A zone row kept for review: no resource uses the zone any more, and its
/// fallback origin names Kubeify's record without proof that Kubeify set
/// it (Sol r5).
fn in_review(z: &SaasZone, marker: &str) -> bool {
    !z.fallback_set
        && z.fallback_attempt.is_none()
        && z.fallback_origin.as_deref() == Some(fallback_name(marker, &z.zone_name).as_str())
}

/// Zones whose fallback origin is kept for review (see [`cleanup_zones`]):
/// the zone rows, for the owner's choice.
///
/// # Errors
///
/// Database errors.
pub async fn fallback_reviews(state: &AppState) -> Result<Vec<SaasZone>, CoreError> {
    let unused = db::unused_zones(&state.pool).await?;
    if unused.is_empty() {
        return Ok(Vec::new());
    }
    let marker = own_marker(state).await?;
    let mut out = Vec::new();
    for zone_id in unused {
        if let Some(z) = db::get_zone(&state.pool, &zone_id).await?
            && in_review(&z, &marker)
        {
            out.push(z);
        }
    }
    Ok(out)
}

/// The zone row `zone_id` of connection `c`, kept for review with
/// `shown` as its fallback origin.
///
/// # Errors
///
/// Not found; a conflict when it is not (or no longer) kept for review.
pub async fn review_row(
    state: &AppState,
    c: &Connection,
    zone_id: &str,
    shown: &str,
) -> Result<SaasZone, CoreError> {
    let z = fallback_reviews(state)
        .await?
        .into_iter()
        .find(|z| z.zone_id == zone_id && z.connection_id == c.id)
        .ok_or_else(|| {
            CoreError::Conflict(
                "this zone's fallback origin is not kept for review (it is in use, Kubeify's own, or already resolved)".into(),
            )
        })?;
    if z.fallback_origin.as_deref() != Some(shown) {
        return Err(CoreError::Conflict(
            "the fallback origin changed since it was shown; reload and review it".into(),
        ));
    }
    Ok(z)
}

/// "This is ours — remove it" for a fallback origin kept for review (Sol
/// r5): removed at Cloudflare while it still names the record shown, then
/// Kubeify forgets the zone row (the reconciler removes the record). Under
/// the writers' fence.
///
/// # Errors
///
/// A conflict when Cloudflare's setting changed, cannot be read or
/// refused the removal; database errors.
pub async fn remove_reviewed_fallback(
    state: &AppState,
    c: &Connection,
    z: &SaasZone,
) -> Result<(), CoreError> {
    let shown = z.fallback_origin.clone().unwrap_or_default();
    fenced(state, async {
        let client = connections::client_for(state, c)
            .await
            .map_err(CoreError::from)?;
        match client.fallback_origin(&z.zone_id).await {
            Ok(Some(f)) if f.origin.as_deref() == Some(shown.as_str()) => client
                .delete_fallback_origin(&z.zone_id)
                .await
                .map_err(|e| {
                    CoreError::Conflict(format!(
                        "Cloudflare refused removing the fallback origin: {e}"
                    ))
                })?,
            Ok(Some(_)) => {
                return Err(CoreError::Conflict(
                    "the fallback origin changed at Cloudflare since it was shown; nothing removed"
                        .into(),
                ));
            }
            Ok(None) => {}
            Err(e) => {
                return Err(CoreError::Conflict(format!(
                    "cannot read the fallback origin at Cloudflare: {e}"
                )));
            }
        }
        db::delete_zone(&state.pool, &z.zone_id).await?;
        Ok(())
    })
    .await??;
    if let Ok(mut m) = review_checked().lock() {
        m.remove(&z.zone_id);
    }
    super::dns::changed(state);
    Ok(())
}

/// Audits a fallback origin change Kubeify made on its own (system).
async fn audit_fallback(
    state: &AppState,
    org: Option<OrgId>,
    connection_id: Uuid,
    zone_id: &str,
    zone_name: &str,
    action: &'static str,
    meta: Value,
) {
    super::audit::zone(
        state,
        super::audit::ZoneRef {
            org,
            connection_id,
            zone_id,
            zone_name,
        },
        action,
        meta,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_summarize() {
        assert_eq!(summarize(Some("active"), Some("active")), ("active", false));
        assert_eq!(
            summarize(Some("active_redeploying"), Some("active")),
            ("active", false)
        );
        assert_eq!(
            summarize(Some("pending"), Some("pending_validation")),
            ("pending", false)
        );
        assert_eq!(
            summarize(Some("active"), Some("pending_issuance")),
            ("pending", false)
        );
        assert_eq!(summarize(None, None), ("pending", false));
        assert_eq!(summarize(Some("moved"), Some("active")), ("failed", false));
        assert_eq!(summarize(Some("blocked"), None), ("failed", true));
        assert_eq!(summarize(Some("deleted"), None), ("failed", true));
        assert_eq!(
            summarize(Some("active"), Some("validation_timed_out")),
            ("failed", false)
        );
        assert_eq!(
            summarize(Some("active"), Some("expired")),
            ("failed", false)
        );
    }

    #[test]
    fn polling_backs_off_and_stops_when_final() {
        let base = Duration::from_secs(60);
        assert_eq!(next_delay("pending", false, 0, base), base);
        assert_eq!(next_delay("pending", false, 2, base), base * 4);
        assert_eq!(next_delay("pending", false, 50, base), PENDING_POLL_MAX);
        assert_eq!(next_delay("active", false, 0, base), ACTIVE_POLL);
        assert_eq!(next_delay("failed", false, 0, base), FAILED_POLL);
        assert_eq!(next_delay("failed", true, 0, base), FINAL_POLL);
    }

    #[test]
    fn setup_status_and_links() {
        let p = |blocking| SetupProblem::new("x", blocking, "m");
        assert_eq!(setup_status(&[], false, true), "ready");
        assert_eq!(setup_status(&[p(false)], false, true), "ready");
        // Nothing blocks, but no request through Cloudflare reached the
        // app yet (decision 10 of review round 1).
        assert_eq!(setup_status(&[p(false)], false, false), "unverified");
        assert_eq!(
            setup_status(&[p(false), p(true)], false, true),
            "action_required"
        );
        assert_eq!(setup_status(&[], true, true), "error");
        assert_eq!(
            dashboard_url("acc1", "example.com", "ssl-tls/custom-hostnames"),
            "https://dash.cloudflare.com/acc1/example.com/ssl-tls/custom-hostnames"
        );
        assert!(dashboard_url("", "example.com", "dns/records").contains("?to=/:account/"));
    }

    fn row(requested: Option<OffsetDateTime>) -> Row {
        Row {
            id: uuid::Uuid::nil(),
            org_id: kubeify_core::OrgId::from_uuid(uuid::Uuid::nil()),
            resource_id: None,
            connection_id: None,
            zone_id: "z".into(),
            hostname: "store.alice.test".into(),
            cf_id: None,
            state: "pending".into(),
            cf_status: None,
            ssl_status: None,
            ssl_method: "http".into(),
            ownership: json!({}),
            ssl_records: json!([]),
            errors: vec![],
            ssl_expires_at: None,
            checks: 0,
            next_check_at: OffsetDateTime::UNIX_EPOCH,
            last_checked_at: None,
            last_error: None,
            alerted: vec![],
            created_by: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
            activated_at: None,
            create_requested_at: requested,
            create_origin: Some("shop.example.com".into()),
            op_token: None,
            op_until: None,
            create_answer_at: requested.map(|r| r + time::Duration::seconds(2)),
            conflict_reason: None,
            conflict_cf_id: None,
            cleanup_failing_since: None,
            cleanup_blocked: None,
            probe_next_at: None,
            probe_result: None,
            probe_at: None,
            probe_detail: None,
            tls_verified_at: None,
            strict_526_at: None,
            ssl_exception: "none".into(),
            ssl_exception_at: None,
            conflict_candidate: None,
        }
    }

    fn at_cf(created: &str, origin: &str, method: &str) -> CustomHostname {
        CustomHostname {
            id: "ch1".into(),
            hostname: "store.alice.test".into(),
            status: Some("pending".into()),
            ssl: Some(super::super::client::CustomHostnameSsl {
                method: Some(method.into()),
                cert_type: Some("dv".into()),
                settings: Some(json!({"min_tls_version": "1.2"})),
                ..Default::default()
            }),
            ownership_verification: None,
            ownership_verification_http: None,
            verification_errors: vec![],
            custom_origin_server: Some(origin.into()),
            custom_origin_sni: None,
            custom_metadata: None,
            created_at: Some(created.into()),
        }
    }

    fn t(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    /// Sol H5: what a conflict shows of the custom hostname found (its ID
    /// and settings, missing ones as null), and when an earlier attempt
    /// settled (nothing it asked for can still appear).
    #[test]
    fn candidates_and_settled_attempts() {
        let asked = t("2026-12-11T10:00:00Z");
        let r = row(Some(asked));
        let w = Window::of(&r).unwrap();
        assert_eq!(w.to, t("2026-12-11T10:00:02Z"));
        let h = at_cf("2026-12-11T10:00:01Z", "shop.example.com", "http");
        let c = candidate_of(&h);
        assert_eq!(c["id"], json!(h.id));
        assert_eq!(c["custom_origin_server"], json!("shop.example.com"));
        assert_eq!(c["custom_origin_sni"], Value::Null);
        assert_eq!(c["certificate_validation"], json!("http"));
        assert_eq!(c["min_tls_version"], json!("1.2"));
        assert_eq!(c["created_at"], json!("2026-12-11T10:00:01Z"));
        let mut bare = h.clone();
        bare.ssl = None;
        bare.created_at = None;
        let c = candidate_of(&bare);
        assert_eq!(c["certificate_validation"], Value::Null);
        assert_eq!(c["created_at"], Value::Null);
        // No attempt recorded: no window at all.
        assert!(Window::of(&row(None)).is_none());
        // Settled only after the window's end plus the skew.
        assert!(!w.settled(t("2026-12-11T10:01:01Z")));
        assert!(w.settled(t("2026-12-11T10:01:03Z")));
    }

    /// Opus H1: the fallback name and rule refs carry the installation
    /// marker; review round 2 (Sol R2-5): and the connection.
    #[test]
    fn instance_specific_names() {
        assert_eq!(
            fallback_name("0a1b2c3d4e", "example.com"),
            "kubeify-saas-fallback-0a1b2c3d4e.example.com"
        );
        let conn = uuid::Uuid::parse_str("12345678-9abc-def0-1234-56789abcdef0").unwrap();
        let prefix = connection_rule_ref("0a1b2c3d4e", conn);
        assert_eq!(prefix, "kubeify_saas_full_0a1b2c3d4e_9abcdef0_");
        // Two connections made in the same minute (UUIDv7: same time
        // prefix) get different refs.
        let a = uuid::Uuid::parse_str("01a267b3-5945-73ff-9b22-fc6a9631dd2c").unwrap();
        let b = uuid::Uuid::parse_str("01a267b3-595b-70e3-89ee-ebb90646f681").unwrap();
        assert_ne!(connection_rule_ref("m", a), connection_rule_ref("m", b));
        assert!(prefix.starts_with(&full_rule_ref("0a1b2c3d4e")));
        let rules = full_rules(
            &prefix,
            &["b.test".into(), "a.test".into(), "a.test".into()],
        );
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].reference.as_deref(),
            Some("kubeify_saas_full_0a1b2c3d4e_9abcdef0_0")
        );
        assert_eq!(
            rules[0].expression,
            "(http.host in {\"a.test\" \"b.test\"})"
        );
        assert_eq!(rules[0].action_parameters, json!({"ssl": "full"}));
        assert!(full_rules(&prefix, &[]).is_empty());
        // Many names: several rules, each within Cloudflare's limit.
        let many: Vec<String> = (0..400)
            .map(|i| format!("customer-{i:03}.example.org"))
            .collect();
        let rules = full_rules(&prefix, &many);
        assert!(rules.len() > 1);
        assert!(
            rules
                .iter()
                .all(|r| r.expression.len() <= super::super::plan::MAX_EXPRESSION)
        );
        // Any installation's rules never make this one move its own.
        let rule = |r: &str| Rule {
            id: None,
            reference: Some(r.into()),
            expression: String::new(),
            description: None,
            action: "set_config".into(),
            action_parameters: json!({"ssl": "full"}),
            enabled: Some(true),
        };
        use super::super::plan::is_any_kubeify_rule;
        assert!(is_any_kubeify_rule(&rule(
            "kubeify_ssl_deadbeef00_abcd1234_0"
        )));
        assert!(is_any_kubeify_rule(&rule("kubeify_saas_full_deadbeef00_0")));
        assert!(!is_any_kubeify_rule(&rule("owner_rule")));
        // Both kinds of rules name a connection by the same tag: the last
        // 8 hex digits of its ID.
        let c = Uuid::from_u128(0x0193_0000_0000_7000_8000_0000_1234_abcd);
        assert_eq!(
            connection_rule_ref("deadbeef00", c),
            "kubeify_saas_full_deadbeef00_1234abcd_"
        );
        assert_eq!(
            super::super::plan::ssl_rule_prefix("deadbeef00", c),
            "kubeify_ssl_deadbeef00_1234abcd_"
        );
    }

    /// Opus M-a, Sol R2-10 (decision O): only Kubeify's proof is success,
    /// only Cloudflare's own structured 526 asks for the exception.
    #[test]
    fn probe_answers() {
        let key = b"0123456789abcdef0123456789abcdef";
        let nonce = "00112233445566778899aabbccddeeff";
        let proof = origin_check_answer(key, "store.alice.test", nonce);
        assert_eq!(proof.len(), 64);
        // Bound to the name and the nonce.
        assert_ne!(proof, origin_check_answer(key, "store.bob.test", nonce));
        assert_ne!(
            proof,
            origin_check_answer(key, "store.alice.test", "00112233445566778899aabbccddeef0")
        );
        assert!(valid_nonce(nonce));
        assert!(!valid_nonce("short"));
        assert!(!valid_nonce(&"g".repeat(32)));
        let cf526 = r#"{"cloudflare_error": true, "error_code": 526, "ray_id": "x"}"#;
        let cf521 = r#"{"cloudflare_error": true, "error_code": 521}"#;
        assert_eq!(Probe::classify(200, true, &proof, &proof), Probe::Reached);
        assert_eq!(
            Probe::classify(200, true, &format!("{proof}\n"), &proof),
            Probe::Reached
        );
        // Any other 200, a WAF 403, a cache hit, a routing 421: not proof.
        assert_eq!(
            Probe::classify(200, true, "hello", &proof),
            Probe::Unexpected(200)
        );
        assert_eq!(
            Probe::classify(403, true, "blocked", &proof),
            Probe::Unexpected(403)
        );
        assert_eq!(
            Probe::classify(421, true, "", &proof),
            Probe::Unexpected(421)
        );
        // Cloudflare's own errors, by their structured body.
        assert_eq!(
            Probe::classify(526, true, cf526, &proof),
            Probe::Cloudflare526
        );
        assert_eq!(
            Probe::classify(521, true, cf521, &proof),
            Probe::CloudflareError(521)
        );
        // An application's 526 forwarded by Cloudflare is not Cloudflare's.
        assert_eq!(
            Probe::classify(526, true, "app error", &proof),
            Probe::Unexpected(526)
        );
        assert_eq!(
            Probe::classify(526, true, cf521, &proof),
            Probe::Unexpected(526)
        );
        // Not through Cloudflare (no `cf-ray`): never anything else.
        assert!(matches!(
            Probe::classify(526, false, cf526, &proof),
            Probe::NotThrough(_)
        ));
        assert!(matches!(
            Probe::classify(200, false, &proof, &proof),
            Probe::NotThrough(_)
        ));
    }

    /// Decision O: the probe only connects when the name resolves only to
    /// Cloudflare's addresses.
    #[test]
    fn probe_goes_only_through_cloudflare() {
        let ranges = super::super::ranges::Ranges::builtin();
        let cf: std::net::IpAddr = "104.16.1.1".parse().unwrap();
        let other: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(through_cloudflare(&ranges, "a.test", &[cf]), Ok(cf));
        assert!(through_cloudflare(&ranges, "a.test", &[]).is_err());
        assert!(through_cloudflare(&ranges, "a.test", &[other]).is_err());
        let mixed = through_cloudflare(&ranges, "a.test", &[cf, other]).unwrap_err();
        assert!(mixed.contains("203.0.113.7"), "{mixed}");
    }
}
