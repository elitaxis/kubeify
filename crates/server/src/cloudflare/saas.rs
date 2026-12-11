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
    CfError, Client, CustomHostname, DnsRecordFilter, NewCustomHostname, NewCustomHostnameSsl,
    NewDnsRecord, managed_comment,
};
use super::connections;
use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// Leader role of the sync job.
pub const ROLE: &str = "cloudflare_saas";
/// How often the job looks for due work (and on [`wake`]).
const TICK: Duration = Duration::from_secs(10);
/// Label of the fallback origin record Kubeify creates in a zone.
pub const FALLBACK_LABEL: &str = "kubeify-saas-fallback";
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
    /// `origin_not_proxied`, `fallback_origin`, `fallback_pending`,
    /// `ssl_mode`, `behind_cloudflare_off`, `connection`, `cloudflare`.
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

/// The status a setup's problems add up to.
#[must_use]
pub fn setup_status(problems: &[SetupProblem], unreachable: bool) -> &'static str {
    if unreachable {
        "error"
    } else if problems.iter().any(|p| p.blocking) {
        "action_required"
    } else {
        "ready"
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
    let (problems, unreachable) = inspect_setup(state, s).await?;
    let status = setup_status(&problems, unreachable);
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
    // The custom origin must be a proxied record in the zone.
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
            "Customer domains always come through Cloudflare: turn on Settings → Routing → \"Behind Cloudflare\" so apps, allowlists and rate limits see visitors' addresses instead of Cloudflare's.",
        ));
    }
    Ok((out, false))
}

/// Makes sure the zone has a fallback origin (Cloudflare needs one for
/// custom hostnames): an existing one is kept; otherwise Kubeify creates a
/// proxied record `kubeify-saas-fallback.<zone>` and sets it. Returns a
/// problem when that is not possible or not active yet.
async fn ensure_fallback(
    state: &AppState,
    client: &Client,
    c: &Connection,
    s: &Settings,
    dns_page: &str,
) -> Result<Option<SetupProblem>, CoreError> {
    let known = db::get_zone(&state.pool, &s.zone_id).await?;
    let mut zone = known.clone().unwrap_or(SaasZone {
        zone_id: s.zone_id.clone(),
        connection_id: c.id,
        zone_name: s.zone_name.clone(),
        fallback_origin: None,
        fallback_set: false,
        fallback_record_id: None,
        fallback_status: None,
    });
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
        if zone.fallback_origin.as_deref() != Some(origin.as_str()) {
            // Someone else set (or changed) it: not Kubeify's to remove.
            zone.fallback_set = false;
        }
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
        let name = format!("{FALLBACK_LABEL}.{}", s.zone_name);
        let routing = kubeify_db::routing::settings(&state.pool).await?;
        // The ingress host name when there is one (stable), else the
        // resource's own domain: every edge answers both (n60), and
        // customer domains Kubeify creates never use the fallback (they
        // name a custom origin).
        let target = routing
            .ingress_hostname
            .clone()
            .filter(|h| h != &name)
            .unwrap_or_else(|| s.origin_hostname.clone());
        match ensure_owned_record(
            client,
            &s.zone_id,
            &name,
            "CNAME",
            &target,
            "customer domains fallback origin",
        )
        .await
        {
            Ok(record_id) => {
                zone.fallback_record_id = record_id.or(zone.fallback_record_id.take());
                match client.set_fallback_origin(&s.zone_id, &name).await {
                    Ok(f) => {
                        zone.fallback_origin = Some(name.clone());
                        zone.fallback_set = true;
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
                    Err(e) => Some(SetupProblem::new(
                        "fallback_origin",
                        true,
                        format!(
                            "cannot set {name} as {}'s fallback origin: {e}",
                            s.zone_name
                        ),
                    )),
                }
            }
            Err(OwnedRecordError::NotOwned) => Some(
                SetupProblem::new(
                    "fallback_origin",
                    true,
                    format!(
                        "{name} exists in Cloudflare and Kubeify did not create it. Set a fallback origin under SSL/TLS → Custom Hostnames (any proxied record of the zone), or remove {name} so Kubeify creates it."
                    ),
                )
                .url(dns_page.to_owned()),
            ),
            Err(OwnedRecordError::Cf(e)) => Some(
                SetupProblem::new(
                    "fallback_origin",
                    true,
                    format!(
                        "{} has no fallback origin and Kubeify cannot create one ({e}). Give the token Zone → DNS → Edit, or create a proxied record yourself and set it as the fallback origin under SSL/TLS → Custom Hostnames.",
                        s.zone_name
                    ),
                )
                .url(dns_page.to_owned()),
            ),
        }
    };
    if known.as_ref() != Some(&zone) {
        db::upsert_zone(&state.pool, &zone).await?;
    }
    Ok(problem)
}

// ------------------------------------------- Kubeify-owned DNS records
//
// A small self-contained helper until n78's managed DNS records land:
// creates or updates a record Kubeify owns (marked with
// `client::managed_comment`, decision n76) and never touches one it does
// not own. n78's reusable function replaces it.

/// Why [`ensure_owned_record`] did not write.
#[derive(Debug)]
pub enum OwnedRecordError {
    /// A record of that name exists and Kubeify does not own it.
    NotOwned,
    /// Cloudflare refused or failed.
    Cf(CfError),
}

/// Creates (or brings back in line) a proxied record Kubeify owns.
/// Returns its ID (None: nothing to change and no ID known).
///
/// # Errors
///
/// [`OwnedRecordError`].
pub async fn ensure_owned_record(
    client: &Client,
    zone_id: &str,
    name: &str,
    record_type: &str,
    content: &str,
    detail: &str,
) -> Result<Option<String>, OwnedRecordError> {
    let existing = client
        .dns_records(
            zone_id,
            &DnsRecordFilter {
                name: Some(name.to_owned()),
                ..DnsRecordFilter::default()
            },
        )
        .await
        .map_err(OwnedRecordError::Cf)?;
    let want = NewDnsRecord {
        record_type: record_type.to_owned(),
        name: name.to_owned(),
        content: content.to_owned(),
        ttl: 1,
        proxied: Some(true),
        comment: Some(managed_comment(detail)),
        tags: Vec::new(),
    };
    if let Some(r) = existing.first() {
        if !r.is_kubeify_managed() {
            return Err(OwnedRecordError::NotOwned);
        }
        if r.record_type == record_type && r.content == content && r.proxied == Some(true) {
            return Ok(Some(r.id.clone()));
        }
        return client
            .update_dns_record(zone_id, &r.id, &want)
            .await
            .map(|r| Some(r.id))
            .map_err(OwnedRecordError::Cf);
    }
    client
        .create_dns_record(zone_id, &want)
        .await
        .map(|r| Some(r.id))
        .map_err(OwnedRecordError::Cf)
}

/// Removes a record Kubeify created (only when it still carries Kubeify's
/// marker).
async fn remove_owned_record(client: &Client, zone_id: &str, name: &str, id: &str) {
    match client
        .dns_records(
            zone_id,
            &DnsRecordFilter {
                name: Some(name.to_owned()),
                ..DnsRecordFilter::default()
            },
        )
        .await
    {
        Ok(list) => {
            if list.iter().any(|r| r.id == id && r.is_kubeify_managed())
                && let Err(e) = client.delete_dns_record(zone_id, id).await
            {
                tracing::warn!(zone = zone_id, error = %e, "cannot remove Kubeify's fallback origin record");
            }
        }
        Err(e) => {
            tracing::warn!(zone = zone_id, error = %e, "cannot look up Kubeify's fallback origin record");
        }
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

/// Stores what Cloudflare reported for `row`. Returns the updated row
/// (None: removed meanwhile).
async fn observe(
    state: &AppState,
    row: &Row,
    h: &CustomHostname,
) -> Result<Option<Row>, CoreError> {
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
    }
    Ok(updated)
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

/// Creates `row` at Cloudflare (custom origin = the settings' origin
/// domain) and stores the answer. A custom hostname of that name already
/// in the zone with the same origin (an earlier attempt) is adopted.
///
/// # Errors
///
/// Cloudflare's refusal or failure; database errors.
pub async fn register(state: &AppState, s: &Settings, row: &Row) -> Result<Row, RegisterError> {
    let c = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id)
        .await
        .map_err(CoreError::from)?
        .ok_or_else(|| CoreError::Conflict("the Cloudflare connection is gone".into()))?;
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    let created = match client
        .create_custom_hostname(&s.zone_id, &new_request(row, &s.origin_hostname))
        .await
    {
        Ok(h) => h,
        Err(CfError::Conflict(e)) => {
            let found = client
                .custom_hostnames(&s.zone_id, Some(&row.hostname))
                .await?;
            match found.into_iter().find(|h| {
                h.hostname == row.hostname
                    && h.custom_origin_server.as_deref() == Some(s.origin_hostname.as_str())
            }) {
                Some(h) => h,
                None => return Err(CfError::Conflict(e).into()),
            }
        }
        Err(e) => return Err(e.into()),
    };
    // Cloudflare may leave the validation records out of the create answer;
    // the first poll fills them in.
    let updated = observe(state, row, &created).await?;
    wake();
    Ok(updated.unwrap_or_else(|| row.clone()))
}

/// Polls one customer domain (creating it at Cloudflare when an earlier
/// attempt did not get that far).
async fn poll(state: &AppState, row: &Row) -> Result<(), CoreError> {
    let Some(resource) = row.resource_id else {
        db::mark_deleting(&state.pool, row.id).await?;
        return Ok(());
    };
    let Some(s) = db::get_settings(&state.pool, resource).await? else {
        db::mark_deleting(&state.pool, row.id).await?;
        return Ok(());
    };
    let result = async {
        let c = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id)
            .await?
            .ok_or_else(|| CfError::Network("the Cloudflare connection is gone".into()));
        let c = match c {
            Ok(c) => c,
            Err(e) => return Ok::<_, CoreError>(Err(e)),
        };
        let client = connections::client_for(state, &c)
            .await
            .map_err(CoreError::from)?;
        let answer = match &row.cf_id {
            Some(id) => client.custom_hostname(&s.zone_id, id).await,
            None => match client
                .custom_hostnames(&s.zone_id, Some(&row.hostname))
                .await
            {
                Ok(list) => match list.into_iter().find(|h| h.hostname == row.hostname) {
                    Some(h) => Ok(h),
                    None => {
                        client
                            .create_custom_hostname(
                                &s.zone_id,
                                &new_request(row, &s.origin_hostname),
                            )
                            .await
                    }
                },
                Err(e) => Err(e),
            },
        };
        Ok(answer)
    }
    .await?;
    match result {
        Ok(h) => {
            let was_routed = row.cf_id.is_some();
            observe(state, row, &h).await?;
            if !was_routed {
                kick_resource(state, resource).await;
            }
        }
        Err(CfError::NotFound(_)) if row.cf_id.is_some() => {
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
        Err(e) => failed_call(state, row, &e).await?,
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

/// Removes a `deleting` customer domain at Cloudflare, then its row.
async fn remove(state: &AppState, row: &Row) -> Result<(), CoreError> {
    let (Some(cf_id), Some(conn_id)) = (&row.cf_id, row.connection_id) else {
        // Never reached Cloudflare, or its connection is gone (nothing
        // Kubeify can remove any more).
        db::delete_row(&state.pool, row.id).await?;
        return Ok(());
    };
    let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, conn_id).await? else {
        db::delete_row(&state.pool, row.id).await?;
        return Ok(());
    };
    let client = connections::client_for(state, &c)
        .await
        .map_err(CoreError::from)?;
    match client.delete_custom_hostname(&row.zone_id, cf_id).await {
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
    cleanup_zones(state).await
}

/// Zones no resource and no customer domain uses any more: Kubeify's
/// fallback origin and its record go.
async fn cleanup_zones(state: &AppState) -> Result<(), CoreError> {
    for zone_id in db::unused_zones(&state.pool).await? {
        let Some(z) = db::get_zone(&state.pool, &zone_id).await? else {
            continue;
        };
        let Some(c) = kubeify_db::cloudflare::get_connection(&state.pool, z.connection_id).await?
        else {
            db::delete_zone(&state.pool, &zone_id).await?;
            continue;
        };
        let client = connections::client_for(state, &c)
            .await
            .map_err(CoreError::from)?;
        if z.fallback_set {
            // Only when it is still the one Kubeify set.
            match client.fallback_origin(&zone_id).await {
                Ok(Some(f)) if f.origin == z.fallback_origin => {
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
        }
        if let (Some(id), Some(name)) = (&z.fallback_record_id, &z.fallback_origin) {
            remove_owned_record(&client, &zone_id, name, id).await;
        }
        db::delete_zone(&state.pool, &zone_id).await?;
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
        assert_eq!(setup_status(&[], false), "ready");
        assert_eq!(setup_status(&[p(false)], false), "ready");
        assert_eq!(setup_status(&[p(false), p(true)], false), "action_required");
        assert_eq!(setup_status(&[], true), "error");
        assert_eq!(
            dashboard_url("acc1", "example.com", "ssl-tls/custom-hostnames"),
            "https://dash.cloudflare.com/acc1/example.com/ssl-tls/custom-hostnames"
        );
        assert!(dashboard_url("", "example.com", "dns/records").contains("?to=/:account/"));
    }
}
