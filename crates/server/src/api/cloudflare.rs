//! Cloudflare connections (decision n76): one API token each, owned by an
//! org (`provider:manage`) or the instance (instance admins), like DNS
//! providers. The token is write-only: it is verified on the spot, sealed
//! with the owner's data key and never returned. Every change is audited.
//!
//! A connection lists the accounts and zones its token sees and, per zone,
//! what it may do (DNS records, Origin CA certificates, configuration
//! rules, zone settings, custom hostnames), checked without changing
//! anything; it is re-checked daily and on demand.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::{Error as CoreError, OrgId};
use kubeify_db::cloudflare::{self as db, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::certs::{
    Owner, audit_target, authorize_providers, clean_name, not_found, owner_of, rfc3339, visible,
};
use super::common::{check_confirm, load_org};
use crate::actor::Caller;
use crate::audit::{AuditEntry, Mutation};
use crate::cloudflare::check::{self, CapabilitySummary, ZoneEntry};
use crate::cloudflare::connections::{self, Outcome};
use crate::cloudflare::ranges;
use crate::cloudflare::setup::{self, TokenTemplate};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;

const KIND: &str = "cloudflare_connection";

// ================================================================ views

/// An account a connection's token sees.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[schema(as = CloudflareAccount)]
pub struct AccountView {
    /// Account ID.
    pub id: String,
    /// Account name.
    #[serde(default)]
    pub name: String,
}

/// A Cloudflare connection (the token is never returned).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CloudflareConnectionView {
    /// ID.
    pub id: Uuid,
    /// Owning org (null: instance-owned).
    pub org_id: Option<Uuid>,
    /// Name.
    pub name: String,
    /// `unchecked` (not checked yet), `ok` (every capability on every
    /// zone), `limited` (works; some capabilities or zones missing),
    /// `failed` (Cloudflare refused the token), `error` (the check could
    /// not complete).
    pub status: String,
    /// What went wrong or is missing, in plain words.
    pub status_message: Option<String>,
    /// `user` or `account` (who owns the token at Cloudflare).
    pub token_kind: Option<String>,
    /// `active`, `disabled` or `expired`.
    pub token_status: Option<String>,
    /// When the token expires (RFC 3339; null: never or unknown).
    pub token_expires_at: Option<String>,
    /// Accounts the token sees.
    pub accounts: Vec<AccountView>,
    /// Zones the token sees, with what it may do on each.
    pub zones: Vec<ZoneEntry>,
    /// Each capability across the zones, with what it unlocks.
    pub capabilities: Vec<CapabilitySummary>,
    /// Carried over from a Cloudflare DNS provider (same ID).
    pub migrated_from_dns_provider: bool,
    /// Kubeify manages DNS records in its zones: proxied records, origin
    /// certificates, per-host SSL rules (decision n78). Off for
    /// connections carried over from a DNS provider until turned on.
    pub manage_dns: bool,
    /// Last check.
    pub last_check_at: Option<String>,
    /// Last check that found the token working.
    pub last_ok_at: Option<String>,
    /// Created.
    pub created_at: String,
    /// Updated.
    pub updated_at: String,
}

/// Builds the view of a stored connection.
#[must_use]
pub fn view(c: &Connection) -> CloudflareConnectionView {
    let zones = check::parse_zones(&c.zones);
    let accounts: Vec<AccountView> = serde_json::from_value(c.accounts.clone()).unwrap_or_default();
    CloudflareConnectionView {
        id: c.id,
        org_id: c.org_id.map(|o| o.as_uuid()),
        name: c.name.clone(),
        status: c.status.clone(),
        status_message: c.last_check_error.clone(),
        token_kind: c.token_kind.clone(),
        token_status: c.token_status.clone(),
        token_expires_at: c.token_expires_at.map(rfc3339),
        accounts,
        capabilities: check::summarize(&zones),
        zones,
        migrated_from_dns_provider: c.token_format == "dns_provider",
        manage_dns: c.manage_dns,
        last_check_at: c.last_check_at.map(rfc3339),
        last_ok_at: c.last_ok_at.map(rfc3339),
        created_at: rfc3339(c.created_at),
        updated_at: rfc3339(c.updated_at),
    }
}

/// Connections.
#[derive(Debug, Serialize, ToSchema)]
pub struct CloudflareConnectionList {
    /// Items.
    pub items: Vec<CloudflareConnectionView>,
    /// Organizations' domains in zones only the instance's connections
    /// hold, while the instance has several organizations: Kubeify does not
    /// manage their DNS records (an instance connection keeps an org's names
    /// only while the instance has a single org; decision n78), so the org
    /// should connect its own token. Instance list: every org; an org's
    /// list: its own.
    pub org_names_unmanaged: Vec<CloudflareOrgNamesNotice>,
}

/// An org's domains no connection manages any more (see
/// [`CloudflareConnectionList::org_names_unmanaged`]).
#[derive(Debug, Serialize, ToSchema)]
pub struct CloudflareOrgNamesNotice {
    /// The org.
    pub org_id: Uuid,
    /// Its name.
    pub org_name: String,
    /// Some of its domains (at most 20).
    pub hostnames: Vec<String>,
    /// How many.
    pub count: usize,
    /// What to do, in words.
    pub message: String,
}

/// Connect Cloudflare.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateCloudflareConnection {
    /// Name (default `Cloudflare`, or the token's account name).
    #[serde(default)]
    pub name: Option<String>,
    /// The API token (write-only).
    pub api_token: String,
    /// The account an account-owned token belongs to, when Kubeify cannot
    /// find it on its own (optional).
    #[serde(default)]
    pub account_id: Option<String>,
    /// Manage DNS records in the token's zones (default true; n78).
    #[serde(default)]
    pub manage_dns: Option<bool>,
}

/// Change a connection. A new token is verified before it replaces the
/// stored one.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateCloudflareConnection {
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// A new API token (write-only).
    #[serde(default)]
    pub api_token: Option<String>,
    /// The account of an account-owned token (optional).
    #[serde(default)]
    pub account_id: Option<String>,
    /// Manage DNS records in the token's zones (n78). Turning it off keeps
    /// the records Kubeify created (it stops changing them).
    #[serde(default)]
    pub manage_dns: Option<bool>,
}

/// Cloudflare's edge address ranges in force.
#[derive(Debug, Serialize, ToSchema)]
pub struct CloudflareIpRanges {
    /// `fetched` (from Cloudflare's `/ips`) or `built_in`.
    pub source: ranges::Source,
    /// IPv4 ranges.
    pub ipv4: Vec<String>,
    /// IPv6 ranges.
    pub ipv6: Vec<String>,
    /// Last successful fetch.
    pub fetched_at: Option<String>,
    /// Last attempt.
    pub last_attempt_at: Option<String>,
    /// Last attempt's error.
    pub last_error: Option<String>,
}

// ============================================================== helpers

fn clean_token(t: &str) -> Result<String, ApiError> {
    let t = t.trim();
    if t.is_empty() || t.len() > 512 || t.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ApiError::invalid_field(
            "api_token",
            "token_invalid",
            "Paste the Cloudflare API token on one line without spaces.",
        ));
    }
    Ok(t.to_owned())
}

fn clean_account(a: Option<&str>) -> Result<Option<String>, ApiError> {
    match a.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(a) if a.len() <= 64 && a.chars().all(|c| c.is_ascii_alphanumeric()) => {
            Ok(Some(a.to_owned()))
        }
        Some(_) => Err(ApiError::invalid_field(
            "account_id",
            "account_invalid",
            "Enter the Cloudflare account ID using letters and numbers.",
        )),
    }
}

/// Verifies a token before it is stored: refused tokens are an input
/// error; when Cloudflare cannot be reached the connection is stored with
/// status `error` and checked again later.
async fn verify(state: &AppState, token: &str, account: Option<&str>) -> Result<Outcome, ApiError> {
    let client = connections::client(state, token);
    let deadline = tokio::time::Instant::now() + connections::INTERACTIVE_PROBE_BUDGET;
    let out = match tokio::time::timeout(
        connections::INTERACTIVE_PROBE_BUDGET * 2 - std::time::Duration::from_secs(5),
        connections::inspect(&client, account, Some(deadline)),
    )
    .await
    {
        Ok(o) => o,
        Err(_) => Outcome::bare(
            "error",
            Some("Cloudflare didn’t respond in time. Try again.".into()),
        ),
    };
    if out.status == "failed" {
        return Err(ApiError::invalid_field(
            "api_token",
            "token_refused",
            out.error.unwrap_or_else(|| {
                "Cloudflare rejected the token. Check it or create a new one.".into()
            }),
        ));
    }
    Ok(out)
}

async fn record(
    conn: &mut sqlx::PgConnection,
    c: &Connection,
    out: &Outcome,
) -> Result<Connection, ApiError> {
    let zones = out
        .zones
        .as_ref()
        .map(|z| serde_json::to_value(z).unwrap_or_else(|_| json!([])));
    let token = out
        .token
        .as_ref()
        .map(|(id, kind, status, exp)| db::TokenFacts {
            id: Some(id.as_str()).filter(|s| !s.is_empty()),
            kind: Some(kind.as_str()),
            status: Some(status.as_str()).filter(|s| !s.is_empty()),
            expires_at: *exp,
        });
    db::record_check(
        conn,
        c.id,
        &c.token,
        &db::CheckResult {
            status: out.status,
            error: out.error.as_deref(),
            token,
            accounts: out.accounts.as_ref(),
            zones: zones.as_ref(),
        },
    )
    .await?
    .ok_or_else(|| not_found(KIND, c.id))
}

/// Finishes a check the dashboard's time budget cut short, in the
/// background.
fn finish_in_background(state: &AppState, c: &Connection, out: &Outcome) {
    if out.complete {
        return;
    }
    let state = state.clone();
    let c = c.clone();
    tokio::spawn(async move {
        if let Err(e) = connections::check_now(&state, &c).await {
            tracing::warn!(connection = %c.id, error = %e, "cannot finish a Cloudflare connection check");
        }
    });
}

/// Refuses a token that an existing connection of the same owner already
/// holds (Cloudflare's token ID).
async fn refuse_duplicate(
    state: &AppState,
    owner: Owner,
    out: &Outcome,
    except: Option<Uuid>,
) -> Result<(), ApiError> {
    let Some((token_id, ..)) = &out.token else {
        return Ok(());
    };
    if token_id.is_empty() {
        return Ok(());
    }
    let existing = db::list_connections(&state.pool, owner.org()).await?;
    if let Some(c) = existing
        .iter()
        .find(|c| c.token_id.as_deref() == Some(token_id.as_str()) && Some(c.id) != except)
    {
        return Err(CoreError::Conflict(format!(
            "This token is already connected as “{}”.",
            c.name
        ))
        .into());
    }
    Ok(())
}

fn default_name(out: &Outcome) -> String {
    out.accounts
        .as_ref()
        .and_then(|a| a.as_array())
        .filter(|a| a.len() == 1)
        .and_then(|a| a[0]["name"].as_str())
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map_or_else(
            || "Cloudflare".to_owned(),
            |n| n.chars().take(100).collect(),
        )
}

/// Connects a token for `owner` (verified first). Shared with the DNS
/// provider API's `cloudflare` kind.
pub(crate) async fn create(
    state: &AppState,
    caller: &Caller,
    owner: Owner,
    name: Option<&str>,
    api_token: &str,
    account_id: Option<&str>,
    manage_dns: bool,
) -> Result<Connection, ApiError> {
    authorize_providers(caller, owner)?;
    let token = clean_token(api_token)?;
    let account = clean_account(account_id)?;
    let explicit_name = match name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => Some(clean_name(n)?),
        None => None,
    };
    let out = verify(state, &token, account.as_deref()).await?;
    refuse_duplicate(state, owner, &out, None).await?;
    let name = explicit_name.unwrap_or_else(|| default_name(&out));
    let id = Uuid::now_v7();
    let sealed = connections::seal(state, owner.org(), id, &token)
        .await
        .map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, caller).await?;
    let c = db::insert_connection(
        m.conn(),
        &db::NewConnection {
            id,
            org_id: owner.org(),
            name: &name,
            token: &sealed,
            created_by: caller.user_id(),
        },
    )
    .await
    .map_err(|e| super::common::conflict_on_unique(e, KIND, "name"))?;
    if !manage_dns {
        kubeify_db::cloudflare_dns::set_manage_dns(&mut *m.conn(), id, false).await?;
    }
    let mut c = record(m.conn(), &c, &out).await?;
    c.manage_dns = manage_dns;
    m.commit(
        AuditEntry::new(
            "cloudflare_connection.create",
            audit_target(owner, KIND, id, &name),
        )
        .metadata(json!({
            "status": c.status,
            "token_kind": c.token_kind,
            "zones": connections::zone_names(&c),
            "manage_dns": manage_dns,
        })),
    )
    .await?;
    connections::alert(state, &c).await;
    finish_in_background(state, &c, &out);
    crate::cloudflare::dns::changed(state);
    Ok(c)
}

/// Loads a connection the caller may manage (404 otherwise).
pub(crate) async fn load(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<Option<Connection>, ApiError> {
    let Some(c) = db::get_connection(&state.pool, id).await? else {
        return Ok(None);
    };
    if !visible(caller, c.org_id) {
        return Ok(None);
    }
    authorize_providers(caller, owner_of(c.org_id))?;
    Ok(Some(c))
}

async fn load_or_404(state: &AppState, caller: &Caller, id: Uuid) -> Result<Connection, ApiError> {
    load(state, caller, id)
        .await?
        .ok_or_else(|| not_found(KIND, id))
}

/// Renames a connection and/or replaces its token (verified first).
pub(crate) async fn update(
    state: &AppState,
    caller: &Caller,
    c: &Connection,
    name: Option<&str>,
    api_token: Option<&str>,
    account_id: Option<&str>,
    manage_dns: Option<bool>,
) -> Result<Connection, ApiError> {
    let owner = owner_of(c.org_id);
    let name = match name {
        Some(n) => clean_name(n)?,
        None => c.name.clone(),
    };
    let account = clean_account(account_id)?;
    let (sealed, out, legacy) = match api_token {
        Some(t) => {
            let token = clean_token(t)?;
            let out = verify(state, &token, account.as_deref()).await?;
            refuse_duplicate(state, owner, &out, Some(c.id)).await?;
            let sealed = connections::seal(state, c.org_id, c.id, &token)
                .await
                .map_err(CoreError::from)?;
            // The previous release's provider row with this ID (while both
            // releases run) takes the new token too, in its own format
            // (Sol R2-12): neither an old process nor the contract
            // migration's copy keeps the old token.
            let legacy = if db::has_legacy_provider(&state.pool, c.id).await? {
                let plain = zeroize::Zeroizing::new(json!({"api_token": token}).to_string());
                Some(
                    state
                        .keyring
                        .encrypt(
                            &crate::certs::acme::provider_context(c.org_id, c.id),
                            plain.as_bytes(),
                        )
                        .await
                        .map_err(CoreError::from)?,
                )
            } else {
                None
            };
            (Some(sealed), Some(out), legacy)
        }
        None => (None, None, None),
    };
    let mut m = Mutation::begin(&state.pool, caller).await?;
    if let Some(l) = &legacy {
        // Before the connection's own update: the mirror trigger copies
        // it onto the connection, which the update then replaces.
        db::set_legacy_provider_credentials(m.conn(), c.id, l).await?;
    }
    let mut updated = db::update_connection(m.conn(), c.id, &name, sealed.as_deref())
        .await
        .map_err(|e| super::common::conflict_on_unique(e, KIND, "name"))?
        .ok_or_else(|| not_found(KIND, c.id))?;
    if let Some(out) = &out {
        updated = record(m.conn(), &updated, out).await?;
    }
    if let Some(on) = manage_dns {
        kubeify_db::cloudflare_dns::set_manage_dns(&mut *m.conn(), c.id, on).await?;
        kubeify_db::cloudflare_dns::mark_connection_pending(&mut *m.conn(), c.id).await?;
        updated.manage_dns = on;
    }
    let after_dns = updated.manage_dns;
    m.commit(
        AuditEntry::new(
            "cloudflare_connection.update",
            audit_target(owner, KIND, c.id, &name),
        )
        .diff(
            Some(&json!({"name": c.name, "manage_dns": c.manage_dns})),
            Some(&json!({"name": name, "manage_dns": after_dns})),
        )
        .metadata(json!({"token_changed": api_token.is_some(), "status": updated.status})),
    )
    .await?;
    if let Some(out) = &out {
        connections::alert(state, &updated).await;
        finish_in_background(state, &updated, out);
    }
    crate::cloudflare::dns::changed(state);
    Ok(updated)
}

/// Delete a Cloudflare connection.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteConnectionRequest {
    /// The connection's name, typed to confirm.
    pub confirm: String,
    /// Disconnect although Kubeify still keeps objects at Cloudflare
    /// through it: DNS records, configuration rules, client certificates,
    /// Origin CA certificates, a zone's customer domains setup (fallback
    /// origin) or SSL Full rules for customer domains, and custom
    /// hostnames whose removal is stuck (the token is refused, the zone is
    /// no longer in the account, or it has failed for more than a day;
    /// Cloudflare keeps billing them). They stay there as they are, listed
    /// in the `409` before and in the audit entry with their Cloudflare
    /// IDs, and Kubeify forgets them. Refused while a custom hostname is
    /// still being removed normally (`reason: customer_domains_remain`).
    #[serde(default)]
    pub leave_at_cloudflare: bool,
}

/// A short list for a message (`a, b, c and 4 more`).
fn short_list(v: &[String]) -> String {
    let shown: Vec<&str> = v.iter().take(5).map(String::as_str).collect();
    if v.len() > 5 {
        format!("{} and {} more", shown.join(", "), v.len() - 5)
    } else {
        shown.join(", ")
    }
}

/// A zone's customer domains setup Kubeify keeps through a connection:
/// `(zone id, zone name, fallback origin Kubeify set)`.
type SaasZoneLeft = (String, String, Option<String>);

/// Everything Kubeify still keeps at Cloudflare for a connection or an
/// organization: what deleting it with `leave_at_cloudflare` leaves there
/// (review round 2, Opus M-c). One refusal lists all of it (which custom
/// hostnames are stuck and why), one confirmation leaves all of it, one
/// audit entry names every object with its Cloudflare ID.
pub(crate) struct Leftovers {
    /// DNS records, SSL rules, client and Origin CA certificates (n78).
    pub dns: kubeify_db::cloudflare_dns::ConnectionObjects,
    /// Custom hostnames still to be removed (n79).
    pub hostnames: Vec<kubeify_db::custom_hostnames::Leftover>,
    /// Zones' customer domains setup.
    pub saas_zones: Vec<SaasZoneLeft>,
    /// `ssl: full` rules for customer domains: `(zone id, zone name,
    /// connection)`.
    pub full_rules: Vec<kubeify_db::custom_hostnames::ZoneObject>,
}

impl Leftovers {
    /// What an organization keeps at Cloudflare: for its names, its
    /// customer domains, and through its connections.
    pub(crate) async fn of_org(
        conn: &mut sqlx::PgConnection,
        org: OrgId,
    ) -> Result<Self, ApiError> {
        use kubeify_db::custom_hostnames as ch;
        // Released names too (screen tour 2026-12-12): with DNS management
        // off, the org's proxied, Kubeify-marked records stay at
        // Cloudflare; the deletion lists them like a connection's.
        let dns = kubeify_db::cloudflare_dns::org_objects(&mut *conn, org).await?;
        let hostnames = ch::leftovers_of_org(&mut *conn, org).await?;
        let mut saas_zones = Vec::new();
        for (zone, name, _) in ch::org_saas_zones(&mut *conn, org).await? {
            saas_zones.push(Self::saas_zone(conn, zone, name).await?);
        }
        let full_rules = ch::org_full_rules(&mut *conn, org).await?;
        Ok(Self {
            dns,
            hostnames,
            saas_zones,
            full_rules,
        })
    }

    async fn saas_zone(
        conn: &mut sqlx::PgConnection,
        zone: String,
        name: String,
    ) -> Result<SaasZoneLeft, ApiError> {
        let fallback = kubeify_db::custom_hostnames::get_zone(&mut *conn, &zone)
            .await?
            .and_then(|z| {
                // Kubeify's setting, or one an attempt whose answer was
                // lost may have made (Sol r4).
                if z.fallback_set {
                    z.fallback_origin
                } else {
                    z.fallback_attempt
                }
            });
        Ok((zone, name, fallback))
    }

    /// Nothing left at Cloudflare.
    pub(crate) fn is_empty(&self) -> bool {
        self.dns.is_empty()
            && self.hostnames.is_empty()
            && self.saas_zones.is_empty()
            && self.full_rules.is_empty()
    }

    /// Names Kubeify no longer manages (DNS management off): their records
    /// stay at Cloudflare as they are (the owner's now); listed, never a
    /// reason to refuse.
    pub(crate) fn released(&self) -> &[String] {
        &self.dns.released
    }

    /// Something to list in the audit entry (what stays, or released
    /// names).
    pub(crate) fn worth_listing(&self) -> bool {
        !self.is_empty() || !self.released().is_empty()
    }

    /// Custom hostnames whose removal is still under way (not stuck):
    /// they are billed and their rows are the only record, so they are
    /// never left while Kubeify can still remove them.
    pub(crate) fn removing(&self) -> Vec<String> {
        self.hostnames
            .iter()
            .filter(|l| !l.stuck)
            .map(|l| l.hostname.clone())
            .collect()
    }

    /// Whether stuck custom hostnames (billed by Cloudflare) are among
    /// what would be left.
    pub(crate) fn has_stuck(&self) -> bool {
        self.hostnames.iter().any(|l| l.stuck)
    }

    /// Why one custom hostname's removal is stuck.
    fn why(l: &kubeify_db::custom_hostnames::Leftover) -> String {
        match l.blocked.as_deref() {
            Some("auth") => "Cloudflare rejected the token".to_owned(),
            Some("zone_gone") => "The domain is no longer in this Cloudflare account".to_owned(),
            _ => match &l.last_error {
                Some(e) => format!("The connection has failed for more than a day. Details: {e}"),
                None => "The connection has failed for more than a day".to_owned(),
            },
        }
    }

    /// Lists everything for a refusal.
    pub(crate) fn describe(&self) -> String {
        let d = &self.dns;
        let mut parts = Vec::new();
        if !d.names.is_empty() {
            parts.push(format!("DNS records of {}", short_list(&d.names)));
        }
        if !d.zones.is_empty() {
            parts.push(format!(
                "SSL rules or origin-pull certificates in {}",
                short_list(&d.zones)
            ));
        }
        if !d.certificates.is_empty() {
            parts.push(format!(
                "Origin CA certificates for {}",
                short_list(&d.certificates)
            ));
        }
        if !d.zone_settings.is_empty() {
            parts.push(format!(
                "zone settings it turned on ({}; turned back off once no name needs them)",
                short_list(&d.zone_settings)
            ));
        }
        if !self.saas_zones.is_empty() {
            let names: Vec<String> = self.saas_zones.iter().map(|z| z.1.clone()).collect();
            parts.push(format!(
                "the customer domains setup (fallback origin) in {}",
                short_list(&names)
            ));
        }
        if !self.full_rules.is_empty() {
            let names: Vec<String> = self.full_rules.iter().map(|z| z.1.clone()).collect();
            parts.push(format!(
                "SSL Full rules for customer domains in {}",
                short_list(&names)
            ));
        }
        let stuck: Vec<String> = self
            .hostnames
            .iter()
            .filter(|l| l.stuck)
            .map(|l| format!("{} ({})", l.hostname, Self::why(l)))
            .collect();
        let removing = self.removing();
        if !removing.is_empty() {
            parts.push(format!(
                "customer domains still being removed ({}): {}",
                removing.len(),
                short_list(&removing)
            ));
        }
        if !stuck.is_empty() {
            parts.push(format!(
                "customer domains that can’t be removed ({}): {}",
                stuck.len(),
                short_list(&stuck)
            ));
        }
        if !self.released().is_empty() {
            parts.push(format!(
                "records Kubeify no longer manages, which will stay in place ({})",
                short_list(self.released())
            ));
        }
        parts.join("; ")
    }

    /// The refusal: `reason_wait` while custom hostnames are still being
    /// removed (`leave_at_cloudflare` refused), `reason_stuck` when stuck
    /// custom hostnames are among what would be left, else
    /// `reason_objects`. Lists everything (also as `left_at_cloudflare`).
    pub(crate) fn refusal(
        &self,
        what: &str,
        marker: &str,
        reason_wait: &str,
        reason_stuck: &str,
        reason_objects: &str,
    ) -> ApiError {
        let removing = !self.removing().is_empty();
        let advice = if removing {
            ". Try again in a minute. Cloudflare charges for customer domains, so Kubeify must finish removing them first."
        } else if self.has_stuck() {
            ". Update the token or add the zone back so Kubeify can remove them. If you delete anyway, everything stays at Cloudflare. Cloudflare keeps charging for customer domains and sending visitors to your servers until you remove them in Cloudflare’s dashboard."
        } else {
            ". Remove the domains first or turn off DNS management to keep the records, then wait a minute. If you delete anyway, everything stays at Cloudflare."
        };
        let reason = if removing {
            reason_wait
        } else if self.has_stuck() {
            reason_stuck
        } else {
            reason_objects
        };
        // No "Conflict:" prefix (screen tour 2026-12-12).
        crate::auth::with_reason(
            ApiError::new(
                kubeify_core::ErrorCode::Conflict,
                format!(
                    "Kubeify still keeps {} at Cloudflare {what}{advice}",
                    self.describe()
                ),
            ),
            reason,
        )
        .with_extension("left_at_cloudflare", self.audit(marker))
    }

    /// Every object with its Cloudflare ID, for the audit entry.
    pub(crate) fn audit(&self, marker: &str) -> serde_json::Value {
        let mut v = match &self.dns.ids {
            serde_json::Value::Object(m) => m.clone(),
            _ => serde_json::Map::new(),
        };
        v.insert(
            "customer_domain_zones".into(),
            json!(
                self.saas_zones
                    .iter()
                    .map(|(id, name, fallback)| json!({
                        "zone_id": id, "zone_name": name, "fallback_origin": fallback,
                    }))
                    .collect::<Vec<_>>()
            ),
        );
        v.insert(
            "customer_domain_ssl_rules".into(),
            json!(
                self.full_rules
                    .iter()
                    .map(|(id, name, conn)| json!({
                        "zone_id": id, "zone_name": name,
                        "rule_ref_prefix": crate::cloudflare::saas::connection_rule_ref(marker, *conn),
                    }))
                    .collect::<Vec<_>>()
            ),
        );
        v.insert(
            "custom_hostnames".into(),
            json!(
                self.hostnames
                    .iter()
                    .map(|l| json!({
                        "hostname": l.hostname, "zone_id": l.zone_id,
                        "cloudflare_id": l.cf_id, "stuck": l.stuck,
                        "blocked": l.blocked, "last_error": l.last_error,
                    }))
                    .collect::<Vec<_>>()
            ),
        );
        serde_json::Value::Object(v)
    }

    /// Forgets the SaaS side (the rows are the only record; the objects
    /// stay at Cloudflare). The DNS side is forgotten by the caller (by
    /// connection or by organization).
    pub(crate) async fn forget_saas(&self, conn: &mut sqlx::PgConnection) -> Result<(), ApiError> {
        use kubeify_db::custom_hostnames as ch;
        let ids: Vec<Uuid> = self.hostnames.iter().map(|l| l.id).collect();
        ch::forget_rows(&mut *conn, &ids).await?;
        for (zone, _, c) in &self.full_rules {
            ch::delete_full_rule(&mut *conn, zone, *c).await?;
        }
        for (zone, _, _) in &self.saas_zones {
            ch::delete_zone(&mut *conn, zone).await?;
        }
        Ok(())
    }
}

/// Deletes a connection (type its name to confirm). Refused while
/// resources use it for customer domains. Refused (`409`) while Kubeify
/// still keeps objects at Cloudflare through it, with one list of all of
/// them (also as the problem's `left_at_cloudflare`): `reason:
/// customer_domains_remain` while custom hostnames are still being
/// removed (they are billed and their rows are the only record: never
/// left then); `customer_domains_stuck` when custom hostnames whose
/// removal cannot succeed are among them, `cloudflare_objects` otherwise —
/// for both, `leave_at_cloudflare` disconnects anyway and leaves all of it
/// there (Opus L2, M-c). A zone's customer domains setup moves to another
/// connection the zone's customer domains use, when there is one.
pub(crate) async fn delete(
    state: &AppState,
    caller: &Caller,
    c: &Connection,
    confirm: &str,
    leave_at_cloudflare: bool,
) -> Result<(), ApiError> {
    check_confirm(confirm, &c.name)?;
    let mut m = Mutation::begin(&state.pool, caller).await?;
    // Named (screen tour 2026-12-12: only a count, with a "Conflict:"
    // prefix).
    let used =
        kubeify_db::custom_hostnames::resources_using_connection(&mut *m.conn(), c.id).await?;
    if !used.is_empty() {
        let names: Vec<String> = used.iter().map(|(_, n)| n.clone()).collect();
        return Err(crate::auth::with_reason(
            ApiError::new(
                kubeify_core::ErrorCode::Conflict,
                format!(
                    "Customer domains use this connection in {}. Turn customer domains off there first.",
                    short_list(&names)
                ),
            ),
            "customer_domains_in_use",
        )
        .with_extension(
            "resources",
            json!(
                used.iter()
                    .map(|(id, n)| json!({"id": id, "name": n}))
                    .collect::<Vec<_>>()
            ),
        ));
    }
    // A zone's customer domains setup (fallback origin and its record)
    // moves to another connection the zone's customer domains use (the
    // objects are the installation's, not a token's); otherwise it is one
    // of the objects below.
    let mut saas_zones = Vec::new();
    for zone in kubeify_db::custom_hostnames::zones_of_connection(&mut *m.conn(), c.id).await? {
        match kubeify_db::custom_hostnames::other_zone_connection(&mut *m.conn(), &zone, c.id)
            .await?
        {
            Some(other) => {
                kubeify_db::custom_hostnames::move_zone(&mut *m.conn(), &zone, other).await?;
                kubeify_db::cloudflare_dns::move_fallback_names(&mut *m.conn(), &zone, c.id, other)
                    .await?;
            }
            None => {
                let name = kubeify_db::custom_hostnames::get_zone(&mut *m.conn(), &zone)
                    .await?
                    .map_or_else(|| zone.clone(), |z| z.zone_name);
                saas_zones.push(Leftovers::saas_zone(m.conn(), zone, name).await?);
            }
        }
    }
    let left = Leftovers {
        dns: kubeify_db::cloudflare_dns::connection_objects(m.conn(), c.id).await?,
        hostnames: kubeify_db::custom_hostnames::leftovers_of_connection(&mut *m.conn(), c.id)
            .await?,
        saas_zones,
        full_rules: kubeify_db::custom_hostnames::full_rules_of_connection(&mut *m.conn(), c.id)
            .await?,
    };
    let marker = kubeify_db::cloudflare_dns::instance_marker(&mut *m.conn()).await?;
    if !left.is_empty() && (!leave_at_cloudflare || !left.removing().is_empty()) {
        crate::cloudflare::dns::changed(state);
        crate::cloudflare::saas::wake();
        let what = if c.status == "failed" {
            "through this connection (its token fails its check: updating it lets Kubeify remove them)"
        } else {
            "through this connection"
        };
        return Err(left.refusal(
            what,
            &marker,
            "customer_domains_remain",
            "customer_domains_stuck",
            "cloudflare_objects",
        ));
    }
    // Left at Cloudflare (explicit, listed in the audit entry): Kubeify
    // forgets the customer domains, the zones' setup and the rules.
    left.forget_saas(m.conn()).await?;
    db::delete_connection(m.conn(), c.id).await?;
    // The previous release's provider row with this ID goes too (Sol
    // R2-12): the contract migration would copy it back.
    db::delete_legacy_provider(m.conn(), c.id).await?;
    m.commit(
        AuditEntry::new(
            "cloudflare_connection.delete",
            audit_target(owner_of(c.org_id), KIND, c.id, &c.name),
        )
        .metadata(json!({ "left_at_cloudflare": left.audit(&marker) })),
    )
    .await?;
    crate::cloudflare::dns::changed(state);
    Ok(())
}

/// Checks a connection now.
pub(crate) async fn check_connection(
    state: &AppState,
    caller: &Caller,
    c: &Connection,
) -> Result<Connection, ApiError> {
    let updated = connections::check_interactive(state, c)
        .await
        .map_err(CoreError::from)?;
    let m = Mutation::begin(&state.pool, caller).await?;
    m.commit(
        AuditEntry::new(
            "cloudflare_connection.check",
            audit_target(owner_of(c.org_id), KIND, c.id, &c.name),
        )
        .metadata(json!({"status": updated.status})),
    )
    .await?;
    Ok(updated)
}

// ============================================================ handlers

/// How to create a token for Kubeify: pre-filled links to Cloudflare's
/// "create API token" form and the permissions it needs (any signed-in
/// user).
#[utoipa::path(
    get, path = "/api/v1/cloudflare/token-template", tag = "cloudflare", operation_id = "cloudflareTokenTemplate",
    responses((status = 200, description = "Links and permissions.", body = TokenTemplate)),
)]
pub async fn token_template(caller: Caller) -> Result<Json<TokenTemplate>, ApiError> {
    let _ = caller.user_id();
    Ok(Json(setup::template()))
}

async fn list(state: &AppState, owner: Owner) -> Result<CloudflareConnectionList, ApiError> {
    let rows = db::list_connections(&state.pool, owner.org()).await?;
    let notices = crate::cloudflare::dns::org_names_notices(state, owner.org()).await?;
    Ok(CloudflareConnectionList {
        items: rows.iter().map(view).collect(),
        org_names_unmanaged: notices
            .into_iter()
            .map(|n| {
                let message = format!(
                    "{} of {}’s domains ({}{}) rely on the shared Cloudflare connection. Because this Kubeify now has several organizations, Kubeify stopped managing their DNS records, server certificates and SSL rules. Existing Cloudflare records stay in place. Connect {}’s own token under Settings → Cloudflare.",
                    n.count,
                    n.org_name,
                    n.hostnames.iter().take(3).cloned().collect::<Vec<_>>().join(", "),
                    if n.count > 3 { ", …" } else { "" },
                    n.org_name,
                );
                CloudflareOrgNamesNotice {
                    org_id: n.org_id.as_uuid(),
                    org_name: n.org_name,
                    hostnames: n.hostnames,
                    count: n.count,
                    message,
                }
            })
            .collect(),
    })
}

/// An org's Cloudflare connections (`provider:manage`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/cloudflare-connections", tag = "cloudflare", operation_id = "listOrgCloudflareConnections",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Connections (no tokens).", body = CloudflareConnectionList),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<CloudflareConnectionList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    authorize_providers(&caller, Owner::Org(org.id))?;
    Ok(Json(list(&state, Owner::Org(org.id)).await?))
}

/// Instance-owned Cloudflare connections (instance admins).
#[utoipa::path(
    get, path = "/api/v1/instance/cloudflare-connections", tag = "cloudflare", operation_id = "listInstanceCloudflareConnections",
    responses(
        (status = 200, description = "Connections (no tokens).", body = CloudflareConnectionList),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_instance(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<CloudflareConnectionList>, ApiError> {
    authorize_providers(&caller, Owner::Instance)?;
    Ok(Json(list(&state, Owner::Instance).await?))
}

/// Connects Cloudflare to an org (`provider:manage`): the token is
/// verified, its zones and permissions checked, then stored encrypted.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/cloudflare-connections", tag = "cloudflare", operation_id = "createOrgCloudflareConnection",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateCloudflareConnection,
    responses(
        (status = 201, description = "Connected (check results included).", body = CloudflareConnectionView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name in use, or the token is already connected.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input, or Cloudflare refused the token (`token_refused`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateCloudflareConnection>,
) -> Result<(StatusCode, Json<CloudflareConnectionView>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let c = create(
        &state,
        &caller,
        Owner::Org(org.id),
        req.name.as_deref(),
        &req.api_token,
        req.account_id.as_deref(),
        req.manage_dns.unwrap_or(true),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view(&c))))
}

/// Connects Cloudflare to the instance (instance admins): for the panel
/// domain, the instance's wildcard base and other instance-owned names.
#[utoipa::path(
    post, path = "/api/v1/instance/cloudflare-connections", tag = "cloudflare", operation_id = "createInstanceCloudflareConnection",
    request_body = CreateCloudflareConnection,
    responses(
        (status = 201, description = "Connected (check results included).", body = CloudflareConnectionView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name in use, or the token is already connected.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input, or Cloudflare refused the token (`token_refused`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_instance(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CreateCloudflareConnection>,
) -> Result<(StatusCode, Json<CloudflareConnectionView>), ApiError> {
    let c = create(
        &state,
        &caller,
        Owner::Instance,
        req.name.as_deref(),
        &req.api_token,
        req.account_id.as_deref(),
        req.manage_dns.unwrap_or(true),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view(&c))))
}

/// A Cloudflare connection (no token).
#[utoipa::path(
    get, path = "/api/v1/cloudflare-connections/{id}", tag = "cloudflare", operation_id = "getCloudflareConnection",
    params(("id" = Uuid, Path, description = "Connection ID")),
    responses(
        (status = 200, description = "The connection.", body = CloudflareConnectionView),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CloudflareConnectionView>, ApiError> {
    Ok(Json(view(&load_or_404(&state, &caller, id).await?)))
}

/// Renames a connection or replaces its token (a new token is verified and
/// checked before it is stored).
#[utoipa::path(
    patch, path = "/api/v1/cloudflare-connections/{id}", tag = "cloudflare", operation_id = "updateCloudflareConnection",
    params(("id" = Uuid, Path, description = "Connection ID")),
    request_body = UpdateCloudflareConnection,
    responses(
        (status = 200, description = "Updated.", body = CloudflareConnectionView),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name in use, or the token is already connected.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input, or Cloudflare refused the token.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn patch(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateCloudflareConnection>,
) -> Result<Json<CloudflareConnectionView>, ApiError> {
    let c = load_or_404(&state, &caller, id).await?;
    let updated = update(
        &state,
        &caller,
        &c,
        req.name.as_deref(),
        req.api_token.as_deref(),
        req.account_id.as_deref(),
        req.manage_dns,
    )
    .await?;
    Ok(Json(view(&updated)))
}

/// Disconnects Cloudflare (type the connection's name to confirm).
/// Certificates that named it fall back to the choice by zone.
#[utoipa::path(
    delete, path = "/api/v1/cloudflare-connections/{id}", tag = "cloudflare", operation_id = "deleteCloudflareConnection",
    params(("id" = Uuid, Path, description = "Connection ID")),
    request_body = DeleteConnectionRequest,
    responses(
        (status = 204, description = "Deleted."),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Customer domains use it (`reason: customer_domains_in_use`, the resources named in the detail and listed in `resources` as `{id, name}`), or Kubeify still keeps objects at Cloudflare through it, all listed in the detail and in `left_at_cloudflare`: custom hostnames still being removed (`reason: customer_domains_remain`; never left), stuck custom hostnames among them (`reason: customer_domains_stuck`), or DNS records, SSL rules, certificates, a zone's customer domains setup or SSL Full rules (`reason: cloudflare_objects`); for the last two `leave_at_cloudflare` disconnects anyway.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn remove(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DeleteConnectionRequest>,
) -> Result<StatusCode, ApiError> {
    let c = load_or_404(&state, &caller, id).await?;
    delete(&state, &caller, &c, &req.confirm, req.leave_at_cloudflare).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Checks a connection now: the token, its accounts and zones, and what it
/// may do on each zone (nothing is changed at Cloudflare).
#[utoipa::path(
    post, path = "/api/v1/cloudflare-connections/{id}/check", tag = "cloudflare", operation_id = "checkCloudflareConnection",
    params(("id" = Uuid, Path, description = "Connection ID")),
    responses(
        (status = 200, description = "The connection with the new results.", body = CloudflareConnectionView),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CloudflareConnectionView>, ApiError> {
    let c = load_or_404(&state, &caller, id).await?;
    Ok(Json(view(&check_connection(&state, &caller, &c).await?)))
}

/// Cloudflare's edge address ranges in force (instance admins): fetched
/// daily from Cloudflare, else the built-in list.
#[utoipa::path(
    get, path = "/api/v1/instance/cloudflare/ip-ranges", tag = "cloudflare", operation_id = "cloudflareIpRanges",
    responses(
        (status = 200, description = "The ranges.", body = CloudflareIpRanges),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn ip_ranges(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<CloudflareIpRanges>, ApiError> {
    authorize_providers(&caller, Owner::Instance)?;
    let stored = db::ip_ranges(&state.pool).await?;
    let current = ranges::current(&state.pool).await;
    Ok(Json(CloudflareIpRanges {
        source: current.source,
        ipv4: current.ipv4().map(ToString::to_string).collect(),
        ipv6: current.ipv6().map(ToString::to_string).collect(),
        fetched_at: stored.as_ref().map(|r| rfc3339(r.fetched_at)),
        last_attempt_at: stored.as_ref().map(|r| rfc3339(r.last_attempt_at)),
        last_error: stored.and_then(|r| r.last_error),
    }))
}
