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
//!   Cloudflare.
//! - [`start`]: the leader-elected sync job (`cloudflare_saas`): polls
//!   pending domains with backoff, stops when final, alerts, removes what
//!   was deleted (also when the resource went away), cleans up zones no
//!   resource uses any more.

use std::time::Duration;

use kubeify_core::{Error as CoreError, ResourceId};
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

use super::check::{self, Grant};
use super::client::{
    CfError, Client, CustomHostname, DnsRecordFilter, MarkOwner, NewCustomHostname,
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
/// Cloudflare's date of a custom hostname may run this far behind the
/// moment Kubeify recorded asking for it (clock skew).
const CREATED_SKEW: time::Duration = time::Duration::minutes(2);
/// How long a create request may still be under way (Cloudflare client
/// timeouts and retries): a row being removed whose create had no answer
/// waits this long before it is dropped without a custom hostname found.
const CREATE_SETTLE: time::Duration = time::Duration::minutes(15);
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
    /// `fallback_pending`,
    /// `ssl_mode`, `behind_cloudflare_off`, `connection`, `cloudflare`,
    /// `tls_unverified` (no HTTPS request through Cloudflare reached the
    /// app yet), `ssl_full_rule` (Kubeify set SSL Full for the zone's
    /// customer domains after a `526`), `tls_failed` (still failing).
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
    let (mut problems, unreachable) = inspect_setup(state, s).await?;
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

async fn inspect_setup(
    state: &AppState,
    s: &Settings,
) -> Result<(Vec<SetupProblem>, bool), CoreError> {
    let mut out = Vec::new();
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id).await?
    else {
        out.push(SetupProblem::new(
            "connection",
            true,
            "the Cloudflare connection is gone; switch customer domains off and on again with another connection",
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
                "Cloudflare refuses the token of connection {}; replace it in Settings → Cloudflare",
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
            format!("cannot ask Cloudflare: {e}"),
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
                        "Cloudflare for SaaS is not enabled on {}. Open SSL/TLS → Custom Hostnames in Cloudflare's dashboard and enable it (Cloudflare asks for a payment method; 100 customer domains are included, then $0.10 per domain and month). Cloudflare said: {why}",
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
                    "the token of connection {} cannot manage custom hostnames on {}: give it Zone → SSL and Certificates → Edit. Cloudflare said: {why}",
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
            n.zone_id == s.zone_id && matches!(n.state.as_str(), "ok" | "waiting" | "pending")
        });
    if let Some(n) = &managed {
        if !n.proxied_live {
            let detail = n.detail.clone().unwrap_or_default();
            let p = match n.state.as_str() {
                _ if !n.proxied => SetupProblem::new(
                    "origin_not_proxied",
                    true,
                    format!(
                        "{}'s Cloudflare proxy is switched off on its domain; set it to Automatic or On: Cloudflare only sends customer domains to a proxied origin",
                        s.origin_hostname
                    ),
                ),
                _ => SetupProblem::new(
                    "origin_pending",
                    false,
                    format!(
                        "Kubeify is turning Cloudflare's proxy on for {}{}; customer domains reach the app once it is proxied",
                        s.origin_hostname,
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(" ({detail})")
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
                            "{} has no DNS record in Cloudflare. Create a proxied (orange cloud) A, AAAA or CNAME record for it pointing at your Kubeify servers: Cloudflare sends customer domains to it.",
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
                            "{}'s DNS record is not proxied by Cloudflare (grey cloud). Turn the proxy on (orange cloud): Cloudflare only sends customer domains to a proxied origin.",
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
                format!("cannot ask Cloudflare: {e}"),
            ));
            return Ok((out, true));
        }
        Err(e) => out.push(SetupProblem::new(
            "token_permission",
            false,
            format!(
                "cannot read {}'s DNS records to check that {} is proxied (give the token Zone → DNS → Edit): {e}",
                s.zone_name, s.origin_hostname
            ),
        )),
    }
    }
    if let Some(p) = ensure_fallback(state, &client, &c, s, &dns_page).await? {
        out.push(p);
    }
    // The zone's SSL mode applies to customer domains too.
    if let Ok(mode) = client.zone_setting(&s.zone_id, "ssl").await {
        match mode.value.as_str() {
            Some("flexible") => out.push(SetupProblem::new(
                "ssl_mode",
                false,
                format!(
                    "{}'s SSL/TLS mode is Flexible: Cloudflare talks plain HTTP to Kubeify, which redirects to HTTPS (a redirect loop for customers). Use Full (strict) or Full.",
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

/// Whether the records at this instance's fallback name `name` are
/// Kubeify's: the managed DNS reconciler's row there is not a conflict, or
/// (no row yet) every record Cloudflare has there carries this
/// installation's marker (a comment without one, or another
/// installation's, is not proof). A fallback origin naming them is then
/// this installation's to keep and remove; otherwise it is someone else's
/// (never touched).
async fn own_fallback_records(
    state: &AppState,
    client: &Client,
    zone_id: &str,
    name: &str,
) -> Result<bool, CoreError> {
    if let Some(n) = kubeify_db::cloudflare_dns::get_name(&state.pool, name)
        .await?
        .filter(|n| n.zone_id == zone_id)
    {
        return Ok(n.state != "conflict");
    }
    let records = client
        .dns_records(
            zone_id,
            &DnsRecordFilter {
                name: Some(name.to_owned()),
                ..DnsRecordFilter::default()
            },
        )
        .await;
    let marker = own_marker(state).await?;
    // Unreadable: not proven (left alone).
    Ok(records
        .is_ok_and(|r| !r.is_empty() && r.iter().all(|r| r.owner(&marker) == MarkOwner::Ours)))
}

/// Makes sure the zone has a fallback origin (Cloudflare needs one for
/// custom hostnames): an existing one is kept (someone else's is never
/// touched); otherwise the managed DNS reconciler (n78) keeps the proxied
/// record `kubeify-saas-fallback-<marker>.<zone>` (this zone row asks for it) and
/// Kubeify sets it as the fallback origin once the record is proxied.
/// Returns a problem when that is not possible or not done yet.
async fn ensure_fallback(
    state: &AppState,
    client: &Client,
    c: &Connection,
    s: &Settings,
    dns_page: &str,
) -> Result<Option<SetupProblem>, CoreError> {
    let marker = own_marker(state).await?;
    let name = fallback_name(&marker, &s.zone_name);
    let known = db::get_zone(&state.pool, &s.zone_id).await?;
    let mut zone = known
        .clone()
        .unwrap_or_else(|| SaasZone::new(&s.zone_id, c.id, &s.zone_name));
    // The zone's setup stays with the connection that made it while that
    // connection works (resources of several organizations may share a
    // zone; the setup's objects are the instance's, not a token's).
    if zone.connection_id != c.id {
        let keep = kubeify_db::cloudflare::get_connection(&state.pool, zone.connection_id)
            .await?
            .is_some_and(|k| k.status != "failed");
        if !keep {
            zone.connection_id = c.id;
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
                format!("cannot read {}'s fallback origin: {e}", s.zone_name),
            )));
        }
    };
    let problem = if let Some(f) = current {
        let origin = f.origin.clone().unwrap_or_default();
        // Kubeify's only when it names this instance's own record (the
        // name carries the installation marker; someone else's record
        // there is a conflict of the reconciler). Anything else — another
        // installation's record, the owner's — is not Kubeify's to remove.
        zone.fallback_set =
            origin == name && own_fallback_records(state, client, &s.zone_id, &name).await?;
        zone.fallback_origin = Some(origin.clone());
        zone.fallback_status.clone_from(&f.status);
        match f.status.as_deref() {
            Some("active") => None,
            Some(other) if !f.errors.is_empty() || other.contains("fail") => {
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
        // this row says the zone has no fallback origin.
        zone.fallback_origin = None;
        zone.fallback_set = false;
        zone.fallback_record_id = None;
        zone.fallback_status = None;
        match record {
            Some(n) if n.proxied_live && n.state != "conflict" => {
                // Recorded before the call: an answer lost on the way still
                // leaves the setting known as Kubeify's.
                let mut intent = zone.clone();
                intent.fallback_origin = Some(name.clone());
                intent.fallback_set = true;
                db::upsert_zone(&state.pool, &intent).await?;
                match client.set_fallback_origin(&s.zone_id, &name).await {
                    Ok(f) => {
                        zone = intent;
                        zone.fallback_status.clone_from(&f.status);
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
                        if transient(&e) {
                            // Maybe set: the next read tells (the name is
                            // this instance's either way).
                            zone = intent;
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
                        "{name} exists in Cloudflare and Kubeify did not create it. Set a fallback origin under SSL/TLS → Custom Hostnames (any proxied record of the zone), or remove {name} so Kubeify creates it."
                    ),
                )
                .url(dns_page.to_owned()),
            ),
            Some(n) if matches!(n.state.as_str(), "missing_permission" | "error") => Some(
                SetupProblem::new(
                    "fallback_origin",
                    true,
                    format!(
                        "{} has no fallback origin and Kubeify cannot create {name}: {}. Give the token Zone → DNS → Edit, or create a proxied record yourself and set it as the fallback origin under SSL/TLS → Custom Hostnames.",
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

/// Whether a custom hostname Cloudflare has for `row`'s name is the one
/// Kubeify asked for (its answer never came back, or Kubeify crashed before
/// storing it): Cloudflare created it no earlier than Kubeify first asked
/// (`requested`, minus clock skew), with the settings Kubeify sends — the
/// custom origin and the certificate validation method. Without that proof
/// it is someone else's (another Kubeify instance's, the owner's) and
/// Kubeify never adopts, changes or removes it.
#[must_use]
pub fn created_by_kubeify(
    h: &CustomHostname,
    row: &Row,
    origin: &str,
    requested: Option<OffsetDateTime>,
) -> bool {
    let Some(requested) = requested else {
        return false;
    };
    let Some(created) = parse_time(h.created_at.as_deref()) else {
        return false;
    };
    h.hostname == row.hostname
        && h.custom_origin_server.as_deref() == Some(origin)
        && h.ssl
            .as_ref()
            .and_then(|s| s.method.as_deref())
            .is_none_or(|m| m == row.ssl_method)
        && created >= requested - CREATED_SKEW
}

/// What [`find_ours`] found at Cloudflare for a row without an ID.
enum Found {
    /// Kubeify's (proven).
    Ours(Box<CustomHostname>),
    /// Someone else's of that name.
    Foreign,
    /// None of that name.
    Nothing,
}

/// Looks for the custom hostname Kubeify asked for (see
/// [`created_by_kubeify`]).
async fn find_ours(
    client: &Client,
    zone_id: &str,
    row: &Row,
    origin: &str,
    requested: Option<OffsetDateTime>,
) -> Result<Found, CfError> {
    let list = client
        .custom_hostnames(zone_id, Some(&row.hostname))
        .await?;
    let mut foreign = false;
    for h in list {
        if h.hostname != row.hostname {
            continue;
        }
        if created_by_kubeify(&h, row, origin, requested) {
            return Ok(Found::Ours(Box::new(h)));
        }
        foreign = true;
    }
    Ok(if foreign {
        Found::Foreign
    } else {
        Found::Nothing
    })
}

fn conflict_message(hostname: &str) -> String {
    format!(
        "Cloudflare already has a custom hostname {hostname} that Kubeify did not create (another Kubeify instance's or the zone owner's); Kubeify leaves it alone. Remove it in Cloudflare's dashboard, then use \"Check now\"."
    )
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

/// Asks Cloudflare to create `row` (the moment is recorded first). A
/// duplicate answer is resolved by [`find_ours`]: Kubeify's own earlier
/// attempt is adopted, anything else is `Ok(None)` (a conflict).
async fn create_at_cloudflare(
    state: &AppState,
    client: &Client,
    s: &Settings,
    row: &Row,
) -> Result<Option<CustomHostname>, RegisterError> {
    let Some(requested) = db::mark_create_requested(&state.pool, row.id, &s.origin_hostname)
        .await
        .map_err(CoreError::from)?
    else {
        return Err(CoreError::Conflict("the customer domain was removed".into()).into());
    };
    match client
        .create_custom_hostname(&s.zone_id, &new_request(row, &s.origin_hostname))
        .await
    {
        Ok(h) => Ok(Some(h)),
        Err(e) if duplicate(&e) => {
            match find_ours(client, &s.zone_id, row, &s.origin_hostname, Some(requested)).await? {
                Found::Ours(h) => Ok(Some(*h)),
                Found::Foreign => Ok(None),
                // Cloudflare refused a duplicate it does not list (another
                // zone's, or not visible to this token).
                Found::Nothing => Err(e.into()),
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
        }
    }
    Ok(updated)
}

/// Records a [`Found::Foreign`] answer: the row becomes a `conflict`.
async fn conflict(state: &AppState, row: &Row) -> Result<Option<Row>, CoreError> {
    let next = OffsetDateTime::now_utc() + as_time(FINAL_POLL);
    Ok(db::record_conflict(&state.pool, row.id, &conflict_message(&row.hostname), next).await?)
}

/// The request that creates `row` at Cloudflare.
#[must_use]
pub fn new_request(row: &Row, origin: &str) -> NewCustomHostname {
    NewCustomHostname {
        hostname: row.hostname.clone(),
        ssl: NewCustomHostnameSsl {
            method: row.ssl_method.clone(),
            cert_type: "dv".into(),
            settings: json!({"min_tls_version": "1.2"}),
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
    /// and the sync job finds out (see [`created_by_kubeify`]).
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
    /// Cloudflare has a custom hostname of that name Kubeify did not
    /// create: nothing was changed there.
    Conflict,
}

/// Creates `row` at Cloudflare (custom origin = the settings' origin
/// domain) and stores the answer. The moment of asking is recorded first,
/// so a lost answer is resolved later by proof; a custom hostname of that
/// name that Kubeify did not create is a conflict and left alone.
///
/// # Errors
///
/// Cloudflare's refusal or failure; database errors. See
/// [`RegisterError::unclear`].
pub async fn register(
    state: &AppState,
    s: &Settings,
    row: &Row,
) -> Result<Registered, RegisterError> {
    let c = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id)
        .await
        .map_err(CoreError::from)?
        .ok_or_else(|| CoreError::Conflict("the Cloudflare connection is gone".into()))?;
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let Some(created) = create_at_cloudflare(state, &client, s, row).await? else {
        return Ok(Registered::Conflict);
    };
    // Cloudflare may leave the validation records out of the create answer;
    // the first poll fills them in.
    let updated = observe(state, row, &created).await?;
    wake();
    Ok(Registered::Created(Box::new(
        updated.unwrap_or_else(|| row.clone()),
    )))
}

/// Polls one customer domain (creating it at Cloudflare when an earlier
/// attempt did not get that far; adopting only what Kubeify created).
async fn poll(state: &AppState, row: &Row) -> Result<(), CoreError> {
    let Some(resource) = row.resource_id else {
        db::mark_deleting(&state.pool, row.id).await?;
        return Ok(());
    };
    let Some(s) = db::get_settings(&state.pool, resource).await? else {
        db::mark_deleting(&state.pool, row.id).await?;
        return Ok(());
    };
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id).await?
    else {
        return failed_call(
            state,
            row,
            &CfError::Network("the Cloudflare connection is gone".into()),
        )
        .await;
    };
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let answer: Result<Option<CustomHostname>, RegisterError> = match &row.cf_id {
        Some(id) => client
            .custom_hostname(&s.zone_id, id)
            .await
            .map(Some)
            .map_err(Into::into),
        None => {
            match find_ours(
                &client,
                &s.zone_id,
                row,
                row.create_origin.as_deref().unwrap_or(&s.origin_hostname),
                row.create_requested_at,
            )
            .await
            {
                Ok(Found::Ours(h)) => Ok(Some(*h)),
                Ok(Found::Foreign) => Ok(None),
                Ok(Found::Nothing) => create_at_cloudflare(state, &client, &s, row).await,
                Err(e) => Err(e.into()),
            }
        }
    };
    match answer {
        Ok(Some(h)) => {
            let was_routed = row.cf_id.is_some();
            observe(state, row, &h).await?;
            if !was_routed {
                kick_resource(state, resource).await;
            }
        }
        Ok(None) => {
            conflict(state, row).await?;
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
                    "Cloudflare no longer has this custom hostname; remove it and add it again"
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
        Err(RegisterError::Core(e)) => return Err(e),
    }
    Ok(())
}

/// Polls one customer domain now (the API's "Check now").
///
/// # Errors
///
/// Database errors.
pub async fn poll_one(state: &AppState, id: uuid::Uuid) -> Result<(), CoreError> {
    match db::get(&state.pool, id).await? {
        Some(row) if row.state != "deleting" => poll(state, &row).await,
        _ => Ok(()),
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

/// Removes a `deleting` customer domain at Cloudflare, then its row. The
/// row is the only record of what to remove, so it stays until Cloudflare
/// confirmed (connections and organizations cannot be deleted meanwhile).
/// A row without Cloudflare's ID whose create may have reached Cloudflare
/// is looked up there first (only a proven one is removed).
async fn remove(state: &AppState, row: &Row) -> Result<(), CoreError> {
    let Some(conn_id) = row.connection_id else {
        // Never had a connection recorded (not possible since the
        // connection is kept; older rows): nothing Kubeify can reach.
        db::delete_row(&state.pool, row.id).await?;
        return Ok(());
    };
    if row.cf_id.is_none() && row.create_requested_at.is_none() {
        // Never asked Cloudflare: nothing there.
        db::delete_row(&state.pool, row.id).await?;
        return Ok(());
    }
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, conn_id).await? else {
        db::delete_row(&state.pool, row.id).await?;
        return Ok(());
    };
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let cf_id = match &row.cf_id {
        Some(id) => id.clone(),
        None => {
            let origin = row.create_origin.clone().unwrap_or_default();
            let found =
                find_ours(&client, &row.zone_id, row, &origin, row.create_requested_at).await;
            // Someone else's of that name: Kubeify's create cannot have
            // succeeded (the name is taken), so nothing of Kubeify's is there.
            let ours = match found {
                Ok(Found::Ours(h)) => Some(*h),
                Ok(Found::Foreign) => {
                    db::delete_row(&state.pool, row.id).await?;
                    return Ok(());
                }
                Ok(Found::Nothing) => None,
                Err(e) => return failed_call(state, row, &e).await,
            };
            match ours {
                Some(h) => h.id,
                None => {
                    let settled = row
                        .create_requested_at
                        .is_none_or(|at| OffsetDateTime::now_utc() - at > CREATE_SETTLE);
                    if settled {
                        db::delete_row(&state.pool, row.id).await?;
                        return Ok(());
                    }
                    // The create may still be under way: look again later.
                    return failed_call(
                        state,
                        row,
                        &CfError::Network(
                            "waiting for an earlier request to Cloudflare to finish".into(),
                        ),
                    )
                    .await;
                }
            }
        }
    };
    match client.delete_custom_hostname(&row.zone_id, &cf_id).await {
        Ok(()) => {
            db::delete_row(&state.pool, row.id).await?;
            Ok(())
        }
        Err(e) => {
            tracing::warn!(hostname = %row.hostname, error = %e, "cannot remove a customer domain at Cloudflare; retrying");
            failed_call(state, row, &e).await
        }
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

// ======================================================== end-to-end TLS

/// One HTTPS request to a customer domain through Cloudflare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// Cloudflare answered with something the origin produced (any status
    /// but its own 52x errors): the zone's SSL mode works for customer
    /// domains.
    Reached(u16),
    /// Cloudflare refused the origin's certificate (`526`): Full (strict)
    /// with a custom origin.
    Invalid,
    /// Another Cloudflare error between Cloudflare and the origin (`52x`,
    /// `530`).
    EdgeError(u16),
    /// The answer did not come through Cloudflare (the customer's CNAME
    /// is not in place yet), or no answer.
    NotThrough(String),
}

impl Probe {
    /// Classifies an answer: its status and whether Cloudflare sent it
    /// (`cf-ray`).
    #[must_use]
    pub fn classify(status: u16, via_cloudflare: bool) -> Self {
        if !via_cloudflare {
            return Self::NotThrough(format!(
                "answered {status} without going through Cloudflare"
            ));
        }
        match status {
            526 => Self::Invalid,
            520..=530 => Self::EdgeError(status),
            s => Self::Reached(s),
        }
    }

    fn status(&self) -> Option<u16> {
        match self {
            Self::Reached(s) | Self::EdgeError(s) => Some(*s),
            Self::Invalid => Some(526),
            Self::NotThrough(_) => None,
        }
    }
}

/// Sends one HTTPS request to `host` (through the outbound guard: the
/// customer's name may resolve anywhere; no redirects, the body unread).
async fn probe(state: &AppState, host: &str) -> Probe {
    let raw = state
        .config
        .cloudflare
        .custom_hostnames_probe_url
        .replace("{host}", host);
    let Ok(url) = reqwest::Url::parse(&raw) else {
        return Probe::NotThrough("not a valid URL".into());
    };
    let req = crate::notify::net::guarded_request(state, reqwest::Method::GET, &url, &[]);
    match tokio::time::timeout(PROBE_TIMEOUT, req).await {
        Ok(Ok(resp)) => Probe::classify(
            resp.status().as_u16(),
            resp.headers().contains_key("cf-ray"),
        ),
        Ok(Err(e)) => Probe::NotThrough(e.to_string()),
        Err(_) => Probe::NotThrough("no answer in time".into()),
    }
}

/// Checks a resource's customer domains end to end (decision n79, review
/// round 1): an HTTPS request to an active customer domain through
/// Cloudflare. Cloudflare's docs disagree on whether Full (strict) works
/// with a custom origin; a `526` answers it: Kubeify adds its own
/// configuration rule `ssl: full` for this zone's customer domains only
/// (never the zone's mode or other names), notifies the owner, and checks
/// again. Returns the problems to report and whether the setup counts as
/// verified (now, or earlier with nothing failing now).
async fn verify_tls(
    state: &AppState,
    s: &Settings,
) -> Result<(Vec<SetupProblem>, bool), CoreError> {
    let earlier = s.tls_verified_at.is_some();
    let hosts = db::active_for_resource(&state.pool, s.resource_id, 3).await?;
    if hosts.is_empty() {
        return Ok((
            vec![SetupProblem::new(
                "tls_unverified",
                false,
                "Kubeify checks an HTTPS request through Cloudflare once the first customer domain is active (Cloudflare may refuse Full (strict) for customer domains on a custom origin with a 526; Kubeify then sets SSL Full for them).",
            )],
            earlier,
        ));
    }
    let mut last = Probe::NotThrough("not checked".into());
    let mut last_host = String::new();
    for host in &hosts {
        let mut p = probe(state, host).await;
        if p == Probe::Invalid {
            // In place before this check and still 526: not the SSL mode.
            let before = db::get_zone(&state.pool, &s.zone_id).await?;
            let was_applied = before.as_ref().is_some_and(|z| covers(z, host));
            // The rule is wanted from now on; write it and ask once more.
            let (changed, applied) = want_full_rule(state, s, host).await?;
            if applied {
                p = probe(state, host).await;
            }
            if p == Probe::Invalid {
                record_probe(state, s, host, &p, false).await?;
                let z = db::get_zone(&state.pool, &s.zone_id).await?;
                return Ok((
                    vec![full_rule_problem(s, host, z.as_ref(), changed, was_applied)],
                    false,
                ));
            }
        }
        match &p {
            Probe::Reached(_) => {
                record_probe(state, s, host, &p, true).await?;
                let z = db::get_zone(&state.pool, &s.zone_id).await?;
                let mut out = Vec::new();
                if z.as_ref().is_some_and(|z| z.ssl_full_rule) {
                    out.push(SetupProblem::new(
                        "ssl_full_rule",
                        false,
                        format!(
                            "Cloudflare refused Full (strict) for {}'s customer domains (526: they reach Kubeify through a custom origin), so Kubeify set SSL Full for them with its own configuration rule. The zone's SSL mode and its other names are unchanged.",
                            s.zone_name
                        ),
                    ));
                }
                return Ok((out, true));
            }
            Probe::EdgeError(code) => {
                record_probe(state, s, host, &p, false).await?;
                return Ok((
                    vec![SetupProblem::new(
                        "tls_unverified",
                        false,
                        format!(
                            "Cloudflare answered {code} for {host}: it cannot reach the app or complete HTTPS with it (is the app running and its domain's certificate in place?)"
                        ),
                    )],
                    false,
                ));
            }
            Probe::NotThrough(_) | Probe::Invalid => {
                last = p;
                last_host.clone_from(host);
            }
        }
    }
    record_probe(state, s, &last_host, &last, false).await?;
    let why = match &last {
        Probe::NotThrough(w) => w.clone(),
        _ => String::new(),
    };
    Ok((
        vec![SetupProblem::new(
            "tls_unverified",
            false,
            format!(
                "Kubeify could not check HTTPS through Cloudflare yet ({last_host}: {why}); the customer's CNAME may not be in place. Checked again in a few minutes."
            ),
        )],
        earlier,
    ))
}

async fn record_probe(
    state: &AppState,
    s: &Settings,
    host: &str,
    p: &Probe,
    verified: bool,
) -> Result<(), CoreError> {
    let at = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let detail = match p {
        Probe::NotThrough(w) => Some(w.clone()),
        _ => None,
    };
    db::record_probe(
        &state.pool,
        s.resource_id,
        &json!({"host": host, "status": p.status(), "at": at, "detail": detail}),
        verified,
    )
    .await?;
    Ok(())
}

/// Whether the zone's `ssl: full` rule is at Cloudflare and covers `host`.
fn covers(z: &SaasZone, host: &str) -> bool {
    z.ssl_full_rule && z.ssl_full_state == "ok" && z.ssl_full_hosts.iter().any(|h| h == host)
}

/// The problem a `526` leaves (`was_applied`: the rule covered `host`
/// before this check, so Cloudflare had time to apply it).
fn full_rule_problem(
    s: &Settings,
    host: &str,
    z: Option<&SaasZone>,
    changed: bool,
    was_applied: bool,
) -> SetupProblem {
    let page = dashboard_url("", &s.zone_name, "ssl-tls");
    match z {
        Some(z) if was_applied && covers(z, host) => {
            SetupProblem::new(
                "tls_failed",
                true,
                format!(
                    "Cloudflare still answers 526 for {host} although Kubeify set SSL Full for {}'s customer domains: check the origin domain {}'s certificate, and that no later configuration rule of the zone sets Full (strict) for them.",
                    s.zone_name, s.origin_hostname
                ),
            )
            .url(page)
        }
        Some(z) if matches!(z.ssl_full_state.as_str(), "missing_permission" | "error") => {
            SetupProblem::new(
                "ssl_full_rule",
                true,
                format!(
                    "Cloudflare answers 526 for {host}: Full (strict) does not work for customer domains on a custom origin. Kubeify cannot add its SSL Full rule for them ({}). Give the token Zone → Config Rules → Edit, or set {}'s SSL/TLS mode to Full.",
                    z.ssl_full_detail.as_deref().unwrap_or("Cloudflare refused it"),
                    s.zone_name
                ),
            )
            .url(page)
        }
        _ => SetupProblem::new(
            "ssl_full_rule",
            false,
            format!(
                "Cloudflare answered 526 for {host}: Full (strict) does not work for customer domains on a custom origin. Kubeify {} its own configuration rule setting SSL Full for {}'s customer domains only (the zone's mode and other names are unchanged) and checks again in a few minutes.",
                if changed { "added" } else { "keeps" },
                s.zone_name
            ),
        ),
    }
}

/// Turns the zone's `ssl: full` rule on (notifying the owner the first
/// time) and writes it now. Returns `(turned on now, written with host)`.
async fn want_full_rule(
    state: &AppState,
    s: &Settings,
    host: &str,
) -> Result<(bool, bool), CoreError> {
    let changed = db::want_ssl_full(&state.pool, &s.zone_id, true).await?;
    if changed {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        record_system(
            &mut tx,
            AuditEntry::new(
                "custom_hostnames.ssl_full_rule",
                AuditTarget::org(
                    s.org_id,
                    "resource",
                    s.resource_id,
                    s.origin_hostname.clone(),
                ),
            )
            .metadata(
                json!({"resource_id": s.resource_id, "zone": s.zone_name, "host": host,
                             "status": 526}),
            ),
        )
        .await?;
        crate::notify::emit(
            &mut tx,
            crate::notify::sources::custom_hostnames_ssl_full(s, host),
        )
        .await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
    }
    let marker = own_marker(state).await?;
    let Some(z) = db::get_zone(&state.pool, &s.zone_id).await? else {
        return Ok((changed, false));
    };
    sync_full_rule(state, &marker, &z).await?;
    let applied = db::get_zone(&state.pool, &s.zone_id)
        .await?
        .is_some_and(|z| covers(&z, host));
    Ok((changed, applied))
}

/// This instance's `ssl: full` rules for `hosts` (as few as fit, like
/// n78's strict rules).
#[must_use]
pub fn full_rules(marker: &str, hosts: &[String]) -> Vec<Rule> {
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
    let prefix = full_rule_ref(marker);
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

/// Writes this instance's `ssl: full` rules of a zone (none when the rule
/// is not wanted or no customer domain is left) and records the outcome.
/// Only rules with this instance's `ref` prefix are touched.
async fn sync_full_rule(state: &AppState, marker: &str, z: &SaasZone) -> Result<(), CoreError> {
    let hosts = if z.ssl_full_rule {
        db::full_rule_hosts(&state.pool, &z.zone_id).await?
    } else {
        Vec::new()
    };
    let want = full_rules(marker, &hosts);
    let record = |st: &'static str, detail: Option<String>| {
        let hosts = hosts.clone();
        async move { db::record_ssl_full(&state.pool, &z.zone_id, &hosts, st, detail.as_deref()).await }
    };
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, z.connection_id).await?
    else {
        record("error", Some("the Cloudflare connection is gone".into())).await?;
        return Ok(());
    };
    let zone = check::parse_zones(&c.zones)
        .into_iter()
        .find(|e| e.id == z.zone_id);
    if !want.is_empty()
        && zone
            .as_ref()
            .is_none_or(|e| !super::plan::may(e, check::Capability::ConfigRules))
    {
        let why = zone.as_ref().map_or_else(
            || format!("the connection {} does not see the zone", c.name),
            |e| super::plan::missing(e, check::Capability::ConfigRules),
        );
        record("missing_permission", Some(why)).await?;
        return Ok(());
    }
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let prefix = full_rule_ref(marker);
    let ours = |r: &Rule| {
        r.reference
            .as_deref()
            .is_some_and(|x| x.starts_with(&prefix))
    };
    let result: Result<(), CfError> = async {
        let Some(entry) = client.phase_entrypoint(&z.zone_id, CONFIG_PHASE).await? else {
            if !want.is_empty() {
                client
                    .create_zone_ruleset(&z.zone_id, "default", CONFIG_PHASE, &want)
                    .await?;
            }
            return Ok(());
        };
        let mut all: Vec<Rule> = entry.rules;
        for w in &want {
            match all.iter().find(|r| ours(r) && r.reference == w.reference) {
                Some(r) if super::plan::same_rule(r, w) => {}
                Some(r) => {
                    let id = r.id.clone().unwrap_or_default();
                    all = client
                        .update_rule(&z.zone_id, &entry.id, &id, w)
                        .await?
                        .rules;
                }
                None => {
                    all = client.add_rule(&z.zone_id, &entry.id, w).await?.rules;
                }
            }
        }
        let extra: Vec<String> = all
            .iter()
            .filter(|r| ours(r) && !want.iter().any(|w| w.reference == r.reference))
            .filter_map(|r| r.id.clone())
            .collect();
        for id in extra {
            client.delete_rule(&z.zone_id, &entry.id, &id).await?;
            all.retain(|r| r.id.as_deref() != Some(id.as_str()));
        }
        // After every other rule that sets the SSL mode (someone else's,
        // and this installation's Full (strict) rules, which never name
        // customer domains): otherwise a later rule would decide the mode
        // for the customer domains again (n78's ordering, Sol #11).
        for id in super::plan::to_move_last(&all, ours, |_| false) {
            client.move_rule_last(&z.zone_id, &entry.id, &id).await?;
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => record(if want.is_empty() { "none" } else { "ok" }, None).await?,
        Err(e) => {
            let st = if matches!(e, CfError::Forbidden(_) | CfError::Auth(_)) {
                "missing_permission"
            } else {
                "error"
            };
            tracing::warn!(zone = %z.zone_name, error = %e, "cannot write Kubeify's SSL Full rule for customer domains");
            record(st, Some(e.to_string())).await?;
        }
    }
    Ok(())
}

/// Keeps every zone's `ssl: full` rule in step with its customer domains
/// (a write when the covered names change; failed writes are retried by
/// the setup checks).
async fn sync_full_rules(state: &AppState) -> Result<(), CoreError> {
    let zones = db::ssl_full_zones(&state.pool).await?;
    if zones.is_empty() {
        return Ok(());
    }
    let marker = own_marker(state).await?;
    for z in zones {
        let want = if z.ssl_full_rule {
            db::full_rule_hosts(&state.pool, &z.zone_id).await?
        } else {
            Vec::new()
        };
        if want != z.ssl_full_hosts || (!want.is_empty() && z.ssl_full_state == "none") {
            sync_full_rule(state, &marker, &z).await?;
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
        let r = if row.state == "deleting" {
            removed = true;
            remove(state, &row).await
        } else {
            poll(state, &row).await
        };
        if let Err(e) = r {
            tracing::warn!(hostname = %row.hostname, error = %e, "customer domain sync failed");
        }
    }
    if removed {
        crate::routing::peers_changed();
    }
    sync_full_rules(state).await?;
    cleanup_zones(state).await
}

/// Zones no resource and no customer domain uses any more: Kubeify's
/// `ssl: full` rule goes, then the fallback origin if it names this
/// instance's own record, then (through the reconciler) that record. The
/// zone row stays until Cloudflare confirmed (it is the only record of
/// what to remove).
async fn cleanup_zones(state: &AppState) -> Result<(), CoreError> {
    let unused = db::unused_zones(&state.pool).await?;
    if unused.is_empty() {
        return Ok(());
    }
    let marker = own_marker(state).await?;
    for zone_id in unused {
        let Some(mut z) = db::get_zone(&state.pool, &zone_id).await? else {
            continue;
        };
        let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, z.connection_id).await?
        else {
            // Not possible since the connection is kept (older rows).
            db::delete_zone(&state.pool, &zone_id).await?;
            continue;
        };
        if !z.ssl_full_hosts.is_empty() || z.ssl_full_state != "none" || z.ssl_full_rule {
            z.ssl_full_rule = false;
            db::want_ssl_full(&state.pool, &zone_id, false).await?;
            sync_full_rule(state, &marker, &z).await?;
            match db::get_zone(&state.pool, &zone_id).await? {
                Some(after) if after.ssl_full_state == "none" => {}
                _ => continue,
            }
        }
        let client = connections::client_for(state, &c)
            .await
            .map_err(CoreError::from)?;
        let name = fallback_name(&marker, &z.zone_name);
        // Only this instance's own fallback (its name carries the instance
        // marker and the record there is Kubeify's), read again first.
        let maybe_ours = z.fallback_set || z.fallback_origin.as_deref() == Some(name.as_str());
        let current = if maybe_ours {
            client.fallback_origin(&zone_id).await
        } else {
            Ok(None)
        };
        match current {
            Ok(Some(f))
                if f.origin.as_deref() == Some(name.as_str())
                    && own_fallback_records(state, &client, &zone_id, &name).await? =>
            {
                if let Err(e) = client.delete_fallback_origin(&zone_id).await {
                    tracing::warn!(zone = %z.zone_name, error = %e, "cannot remove the fallback origin Kubeify set");
                    continue;
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(zone = %z.zone_name, error = %e, "cannot read the fallback origin");
                continue;
            }
        }
        // Kubeify's fallback record goes with the zone row (the managed DNS
        // reconciler removes records no longer wanted).
        db::delete_zone(&state.pool, &zone_id).await?;
        super::dns::changed(state);
    }
    Ok(())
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
        }
    }

    fn at_cf(created: &str, origin: &str, method: &str) -> CustomHostname {
        CustomHostname {
            id: "ch1".into(),
            hostname: "store.alice.test".into(),
            status: Some("pending".into()),
            ssl: Some(super::super::client::CustomHostnameSsl {
                method: Some(method.into()),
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

    /// Sol S3, Opus L3: only a custom hostname created after Kubeify asked,
    /// with Kubeify's origin and method, is Kubeify's.
    #[test]
    fn ownership_needs_proof() {
        let asked = OffsetDateTime::parse(
            "2026-12-11T10:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let r = row(Some(asked));
        let o = "shop.example.com";
        assert!(created_by_kubeify(
            &at_cf("2026-12-11T10:00:05Z", o, "http"),
            &r,
            o,
            Some(asked)
        ));
        // Clock skew of a minute is tolerated.
        assert!(created_by_kubeify(
            &at_cf("2026-12-11T09:59:00Z", o, "http"),
            &r,
            o,
            Some(asked)
        ));
        // Older than the request, another origin or method, no request
        // recorded, no date: someone else's.
        assert!(!created_by_kubeify(
            &at_cf("2026-12-11T09:00:00Z", o, "http"),
            &r,
            o,
            Some(asked)
        ));
        assert!(!created_by_kubeify(
            &at_cf("2026-12-11T10:00:05Z", "x.example.com", "http"),
            &r,
            o,
            Some(asked)
        ));
        assert!(!created_by_kubeify(
            &at_cf("2026-12-11T10:00:05Z", o, "txt"),
            &r,
            o,
            Some(asked)
        ));
        assert!(!created_by_kubeify(
            &at_cf("2026-12-11T10:00:05Z", o, "http"),
            &r,
            o,
            None
        ));
        let mut undated = at_cf("2026-12-11T10:00:05Z", o, "http");
        undated.created_at = None;
        assert!(!created_by_kubeify(&undated, &r, o, Some(asked)));
    }

    /// Opus H1: the fallback name and rule refs carry the installation marker.
    #[test]
    fn instance_specific_names() {
        assert_eq!(
            fallback_name("0a1b2c3d4e", "example.com"),
            "kubeify-saas-fallback-0a1b2c3d4e.example.com"
        );
        let rules = full_rules(
            "0a1b2c3d4e",
            &["b.test".into(), "a.test".into(), "a.test".into()],
        );
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].reference.as_deref(),
            Some("kubeify_saas_full_0a1b2c3d4e_0")
        );
        assert_eq!(
            rules[0].expression,
            "(http.host in {\"a.test\" \"b.test\"})"
        );
        assert_eq!(rules[0].action_parameters, json!({"ssl": "full"}));
        assert!(full_rules("0a1b2c3d4e", &[]).is_empty());
        // Many names: several rules, each within Cloudflare's limit.
        let many: Vec<String> = (0..400)
            .map(|i| format!("customer-{i:03}.example.org"))
            .collect();
        let rules = full_rules("0a1b2c3d4e", &many);
        assert!(rules.len() > 1);
        assert!(
            rules
                .iter()
                .all(|r| r.expression.len() <= super::super::plan::MAX_EXPRESSION)
        );
        assert_eq!(
            rules[1].reference.as_deref(),
            Some("kubeify_saas_full_0a1b2c3d4e_1")
        );
    }

    /// Decision 10: which answers verify, which ask for the rule.
    #[test]
    fn probe_answers() {
        assert_eq!(Probe::classify(200, true), Probe::Reached(200));
        assert_eq!(Probe::classify(404, true), Probe::Reached(404));
        assert_eq!(Probe::classify(502, true), Probe::Reached(502));
        assert_eq!(Probe::classify(526, true), Probe::Invalid);
        assert_eq!(Probe::classify(525, true), Probe::EdgeError(525));
        assert_eq!(Probe::classify(521, true), Probe::EdgeError(521));
        assert_eq!(Probe::classify(530, true), Probe::EdgeError(530));
        // Not through Cloudflare (no `cf-ray`): the customer's own server.
        assert!(matches!(Probe::classify(526, false), Probe::NotThrough(_)));
        assert!(matches!(Probe::classify(200, false), Probe::NotThrough(_)));
    }
}
