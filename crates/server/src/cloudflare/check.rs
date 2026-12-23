//! What a connection's token may do, zone by zone.
//!
//! Cloudflare does not tell a token its own permissions (that needs the
//! "API Tokens Read" permission, which Kubeify does not ask for). So each
//! capability is probed per zone without changing anything:
//!
//! - an **edit** request that is deliberately invalid (a malformed record,
//!   CSR, expression or setting value). Cloudflare checks a token's
//!   permissions before it reads the body, so a token without the
//!   permission gets `403` (or a zone-access error), and a token with it
//!   gets a validation error (`400`). The probe bodies can never be
//!   accepted; should one ever be, what it created is removed at once and
//!   the capability counts as granted.
//!
//! Custom hostnames are first **read** as well: that tells "Cloudflare for
//! SaaS is not enabled on the zone" (`unavailable`) apart from a missing
//! permission. Anything else (a 5xx, an unexpected answer) is `unknown`,
//! with the reason, and the next check tries again.
//!
//! Cost: at most 6 calls per zone, for at most [`MAX_PROBED_ZONES`] zones
//! (Cloudflare allows 1200 calls per 5 minutes per user, shared with the
//! owner's other tools). A check started from the dashboard stops probing
//! after a time budget (the panel's requests must answer in 30 s); the
//! zones left are probed by a background check right after.

use std::collections::BTreeMap;

use futures::StreamExt as _;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use super::client::{CfError, Client, Zone};

/// Zones probed per check (more keep `unknown`).
pub const MAX_PROBED_ZONES: usize = 50;
/// Zones probed at once.
const PROBE_CONCURRENCY: usize = 4;

/// Something a connection can be used for.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareCapability)]
pub enum Capability {
    /// Create and change DNS records (Zone → DNS → Edit).
    DnsRecords,
    /// Origin CA certificates (Zone → SSL and Certificates → Edit).
    SslCertificates,
    /// Configuration rules (Zone → Config Rules → Edit).
    ConfigRules,
    /// Zone settings such as authenticated origin pulls (Zone → Zone
    /// Settings → Edit).
    ZoneSettings,
    /// Custom hostnames, Cloudflare for SaaS (Zone → SSL and Certificates
    /// → Edit, with Cloudflare for SaaS enabled on the zone).
    CustomHostnames,
}

/// Every capability, in display order.
pub const ALL: [Capability; 5] = [
    Capability::DnsRecords,
    Capability::SslCertificates,
    Capability::ConfigRules,
    Capability::ZoneSettings,
    Capability::CustomHostnames,
];

impl Capability {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsRecords => "dns_records",
            Self::SslCertificates => "ssl_certificates",
            Self::ConfigRules => "config_rules",
            Self::ZoneSettings => "zone_settings",
            Self::CustomHostnames => "custom_hostnames",
        }
    }

    /// Short label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DnsRecords => "DNS records",
            Self::SslCertificates => "Origin certificates",
            Self::ConfigRules => "Per-host SSL rules",
            Self::ZoneSettings => "Zone settings",
            Self::CustomHostnames => "Customer domains",
        }
    }

    /// The token permission it needs, as Cloudflare's dashboard names it.
    #[must_use]
    pub const fn permission(self) -> &'static str {
        match self {
            Self::DnsRecords => "Zone → DNS → Edit",
            Self::SslCertificates | Self::CustomHostnames => "Zone → SSL and Certificates → Edit",
            Self::ConfigRules => "Zone → Config Rules → Edit",
            Self::ZoneSettings => "Zone → Zone Settings → Edit",
        }
    }

    /// What it unlocks in Kubeify.
    #[must_use]
    pub const fn unlocks(self) -> &'static str {
        match self {
            Self::DnsRecords => {
                "Verify domains, including wildcards, by DNS record and create records that send web traffic through Cloudflare."
            }
            Self::SslCertificates => {
                "Use Cloudflare Origin CA certificates instead of Let’s Encrypt for domains served through Cloudflare."
            }
            Self::ConfigRules => {
                "Use SSL “Full (strict)” for individual domains served through Cloudflare without changing the zone’s SSL setting."
            }
            Self::ZoneSettings => {
                "Accept only connections from Cloudflare for these domains (Authenticated Origin Pulls)."
            }
            Self::CustomHostnames => {
                "Let customers use their own domains with your app. The zone needs Cloudflare for SaaS."
            }
        }
    }

    /// Whether the connection counts as fully working without it
    /// (Cloudflare for SaaS is an opt-in per zone).
    #[must_use]
    pub const fn optional(self) -> bool {
        matches!(self, Self::CustomHostnames)
    }

    /// Parses the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// A probe's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareGrant)]
pub enum Grant {
    /// The token may do it on this zone.
    Granted,
    /// The token lacks the permission (or access to the zone).
    Denied,
    /// The zone's plan or settings do not offer it (e.g. Cloudflare for
    /// SaaS not enabled).
    Unavailable,
    /// Not known (probe failed, or the zone was not probed).
    Unknown,
}

impl Grant {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }
}

/// One capability on one zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = CloudflareCapabilityResult)]
pub struct CapabilityResult {
    /// Verdict.
    pub grant: Grant,
    /// Why, in plain words (denied, unavailable, unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A zone the token sees, with what it may do there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = CloudflareZone)]
pub struct ZoneEntry {
    /// Cloudflare's zone ID (empty for zones carried over from a DNS
    /// provider and not checked yet).
    #[serde(default)]
    pub id: String,
    /// Zone name.
    pub name: String,
    /// `active`, `pending`, ...
    #[serde(default)]
    pub status: String,
    /// Cloudflare is paused for the zone (it serves the records DNS only,
    /// whatever their proxy status: Sol H2). None: not known (an entry
    /// stored before Kubeify read the flag, or an answer without it): the
    /// entry's status then is no evidence the zone proxies anything (Sol r4
    /// H2, r5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    /// Account ID.
    #[serde(default)]
    pub account_id: String,
    /// Account name.
    #[serde(default)]
    pub account_name: String,
    /// Plan name.
    #[serde(default)]
    pub plan: String,
    /// Results per capability (`dns_records`, ...).
    #[serde(default)]
    pub capabilities: BTreeMap<String, CapabilityResult>,
}

impl ZoneEntry {
    /// The entry for a zone, nothing probed yet.
    #[must_use]
    pub fn from_zone(z: &Zone) -> Self {
        Self {
            id: z.id.clone(),
            name: z.name.to_ascii_lowercase(),
            status: z.status.clone(),
            paused: z.paused,
            account_id: z.account.id.clone(),
            account_name: z.account.name.clone(),
            plan: z.plan.as_ref().map(|p| p.name.clone()).unwrap_or_default(),
            capabilities: BTreeMap::new(),
        }
    }

    /// The verdict for `cap` (unknown when not probed).
    #[must_use]
    pub fn grant(&self, cap: Capability) -> Grant {
        self.capabilities
            .get(cap.as_str())
            .map_or(Grant::Unknown, |r| r.grant)
    }

    fn set(&mut self, cap: Capability, grant: Grant, detail: Option<String>) {
        self.capabilities
            .insert(cap.as_str().to_owned(), CapabilityResult { grant, detail });
    }
}

/// Parses stored zones (unreadable entries are dropped).
#[must_use]
pub fn parse_zones(v: &Value) -> Vec<ZoneEntry> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|z| serde_json::from_value(z.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether an error says the token has no access to the zone or object
/// (some endpoints answer `400` rather than `403` for that).
fn access_refused(e: &CfError) -> bool {
    match e {
        CfError::Forbidden(_) | CfError::Auth(_) => true,
        CfError::Invalid { errors, .. } => {
            errors.has(1010)
                || errors.mentions("not authorized")
                || errors.mentions("unauthorized")
                || errors.mentions("do not have access")
                || errors.mentions("not part of your account")
                || errors.mentions("authentication error")
        }
        _ => false,
    }
}

/// Whether an error says the feature is not available on the zone: by
/// Cloudflare's error code ([`CfError::NotEntitled`]); for answers without
/// one, by what the message says. Never by a word that also appears in
/// URLs (live test 2026-12-12, second run: "plan" matched only because of
/// Cloudflare's sales link, `…/plans/enterprise/contact/`).
fn unavailable(e: &CfError) -> bool {
    matches!(e, CfError::NotEntitled(_))
        || e.errors().is_some_and(|errs| {
            errs.mentions("not entitled")
                || errs.mentions("entitlement")
                || errs.mentions("is not enabled")
        })
}

/// What the custom hostnames capability says when Cloudflare for SaaS is
/// not enabled on the zone.
pub const SAAS_NOT_ENABLED: &str = "Cloudflare for SaaS isn't enabled on this zone: enable it under SSL/TLS → Custom Hostnames in Cloudflare's dashboard (https://developers.cloudflare.com/cloudflare-for-platforms/cloudflare-for-saas/start/getting-started/)";

/// Verdict of a read probe: `Ok(())` readable, else the verdict to report.
///
/// # Errors
///
/// The verdict and its reason when the read was refused or failed.
pub fn read_verdict(r: &Result<Value, CfError>) -> Result<(), (Grant, String)> {
    match r {
        Ok(_) | Err(CfError::NotFound(_)) => Ok(()),
        Err(e) if unavailable(e) => Err((Grant::Unavailable, e.to_string())),
        Err(e) if access_refused(e) => Err((Grant::Denied, e.to_string())),
        Err(e) => Err((Grant::Unknown, e.to_string())),
    }
}

/// Verdict of an edit probe (a deliberately invalid write).
#[must_use]
pub fn edit_verdict(r: &Result<Value, CfError>) -> (Grant, Option<String>) {
    match r {
        Ok(_) => (Grant::Granted, None),
        Err(e) if access_refused(e) => (Grant::Denied, Some(e.to_string())),
        Err(e) if unavailable(e) => (Grant::Unavailable, Some(e.to_string())),
        // Refused for its (invalid) content: permitted.
        Err(CfError::Invalid { .. } | CfError::Conflict(_)) => (Grant::Granted, None),
        Err(e) => (Grant::Unknown, Some(e.to_string())),
    }
}

/// Verdict of a confirming write: `Some(Denied)` when Cloudflare refused
/// it for the token's permissions; `None` (the edit probe decides) for
/// anything else — accepted, refused for its content, or refused because
/// the feature is not available on the zone.
#[must_use]
pub fn confirm_verdict(r: &Result<Value, CfError>) -> Option<Grant> {
    match r {
        Err(e) if unavailable(e) => None,
        Err(e) if access_refused(e) => Some(Grant::Denied),
        _ => None,
    }
}

/// A GET: path and query.
type Read = (Method, String, Vec<(&'static str, String)>);

/// A write: method, path, body.
type Write = (Method, String, Value);

/// A probe's requests.
struct Probe {
    read: Option<Read>,
    /// A zone-level write checked by Cloudflare's gateway before its body:
    /// a permission refusal there denies the capability; any other answer
    /// says nothing (the `edit` probe decides).
    confirm: Option<Write>,
    edit: Write,
}

fn probes(cap: Capability, z: &ZoneEntry) -> Probe {
    let id = &z.id;
    let name = &z.name;
    match cap {
        Capability::DnsRecords => Probe {
            read: None,
            confirm: None,
            // "content" is not an IPv4 address: never accepted.
            edit: (
                Method::POST,
                format!("zones/{id}/dns_records"),
                json!({"type": "A", "name": format!("_kubeify-permission-check.{name}"),
                       "content": "kubeify-permission-check", "ttl": 1,
                       "comment": "Kubeify permission check (refused on purpose)"}),
            ),
        },
        Capability::SslCertificates => Probe {
            // Cloudflare checks an Origin CA request's CSR before the
            // token's permission (live test 2026-12-12: `1007 CSR parsed
            // as empty` without SSL and Certificates), and its Origin CA
            // list answers such a token with an empty list. A zone-level
            // SSL and Certificates read does tell: refused (10000) without
            // the permission (verified on a real zone; Cloudflare's docs
            // list SSL and Certificates Read or Write for it).
            read: Some((
                Method::GET,
                format!("zones/{id}/origin_tls_client_auth/hostnames/certificates"),
                Vec::new(),
            )),
            // Read is not Edit: a zone-level SSL and Certificates write
            // (an upload that is not a certificate, never accepted) is
            // refused by the gateway without Edit, like the read without
            // any access. Cloudflare may also refuse it because the zone
            // has no per-hostname origin pulls: that says nothing here.
            confirm: Some((
                Method::POST,
                format!("zones/{id}/origin_tls_client_auth/hostnames/certificates"),
                json!({"certificate": "kubeify-permission-check",
                       "private_key": "kubeify-permission-check"}),
            )),
            // Not a CSR: never accepted.
            edit: (
                Method::POST,
                "certificates".into(),
                json!({"hostnames": [name], "request_type": "origin-ecc",
                       "requested_validity": 7, "csr": "kubeify-permission-check"}),
            ),
        },
        Capability::ConfigRules => Probe {
            read: None,
            confirm: None,
            // An unbalanced expression: never accepted, so no ruleset is
            // created (and an existing entry point is never replaced).
            edit: (
                Method::POST,
                format!("zones/{id}/rulesets"),
                json!({"name": "kubeify-permission-check", "kind": "zone",
                       "phase": "http_config_settings",
                       "rules": [{"expression": "(kubeify permission check",
                                  "action": "set_config",
                                  "action_parameters": {"ssl": "strict"},
                                  "description": "Kubeify permission check (refused on purpose)"}]}),
            ),
        },
        Capability::ZoneSettings => Probe {
            read: None,
            confirm: None,
            // Not `on`/`off`: never accepted.
            edit: (
                Method::PATCH,
                format!("zones/{id}/settings/tls_client_auth"),
                json!({"value": "kubeify-permission-check"}),
            ),
        },
        Capability::CustomHostnames => Probe {
            read: Some((
                Method::GET,
                format!("zones/{id}/custom_hostnames"),
                vec![("per_page", "5".into())],
            )),
            confirm: None,
            // An empty host name: never accepted.
            edit: (
                Method::POST,
                format!("zones/{id}/custom_hostnames"),
                json!({"hostname": "", "ssl": {"method": "http", "type": "dv"}}),
            ),
        },
    }
}

/// Removes whatever an edit probe unexpectedly created.
async fn undo(client: &Client, cap: Capability, zone_id: &str, created: &Value) {
    let Some(id) = created["id"].as_str() else {
        return;
    };
    let r = match cap {
        Capability::DnsRecords => client.delete_dns_record(zone_id, id).await,
        Capability::SslCertificates => client.revoke_origin_certificate(id).await,
        Capability::ConfigRules => client
            .raw(
                Method::DELETE,
                &format!("zones/{zone_id}/rulesets/{id}"),
                &[],
                None,
            )
            .await
            .map(|_| ()),
        Capability::CustomHostnames => client.delete_custom_hostname(zone_id, id).await,
        Capability::ZoneSettings => Ok(()),
    };
    if let Err(e) = r {
        tracing::warn!(error = %e, capability = cap.as_str(), "cannot remove what a Cloudflare permission check created");
    }
}

/// Probes one capability on one zone.
pub async fn probe(client: &Client, cap: Capability, z: &ZoneEntry) -> CapabilityResult {
    if z.id.is_empty() {
        return CapabilityResult {
            grant: Grant::Unknown,
            detail: Some("zone not checked yet".into()),
        };
    }
    let p = probes(cap, z);
    let saas = |grant: Grant, detail: Option<String>| CapabilityResult {
        detail: if grant == Grant::Unavailable && cap == Capability::CustomHostnames {
            Some(format!(
                "{SAAS_NOT_ENABLED}. Cloudflare said: {}",
                detail.unwrap_or_default()
            ))
        } else {
            detail
        },
        grant,
    };
    if let Some((m, path, q)) = p.read
        && let Err((grant, detail)) = read_verdict(&client.raw(m, &path, &q, None).await)
    {
        return saas(grant, Some(detail));
    }
    if let Some((m, path, body)) = p.confirm {
        let r = client.raw(m, &path, &[], Some(&body)).await;
        if let Ok(created) = &r
            && let Some(cid) = created["id"].as_str()
        {
            // Never accepted; removed should it ever be.
            let _ = client
                .raw(Method::DELETE, &format!("{path}/{cid}"), &[], None)
                .await;
        }
        if let Some(grant) = confirm_verdict(&r) {
            return CapabilityResult {
                grant,
                detail: r.err().map(|e| e.to_string()),
            };
        }
    }
    let (m, path, body) = p.edit;
    let r = client.raw(m, &path, &[], Some(&body)).await;
    if let Ok(created) = &r {
        undo(client, cap, &z.id, created).await;
    }
    let (grant, detail) = edit_verdict(&r);
    saas(grant, detail)
}

/// Detail of a zone a check had no time for.
pub const NOT_YET: &str = "not checked yet; Kubeify finishes the check in the background";

/// Probes every capability on `zones` (at most [`MAX_PROBED_ZONES`]; the
/// rest stay unknown). Past `deadline` no new probe starts: what is left
/// stays unknown ([`NOT_YET`]) and the second value is `false`.
pub async fn probe_zones(
    client: &Client,
    zones: Vec<ZoneEntry>,
    deadline: Option<tokio::time::Instant>,
) -> (Vec<ZoneEntry>, bool) {
    let late = move || deadline.is_some_and(|d| tokio::time::Instant::now() >= d);
    let futs = zones.into_iter().enumerate().map(|(i, mut z)| async move {
        let mut complete = true;
        for cap in ALL {
            if i >= MAX_PROBED_ZONES {
                z.set(
                    cap,
                    Grant::Unknown,
                    Some(format!(
                        "not checked: only the first {MAX_PROBED_ZONES} zones are"
                    )),
                );
            } else if late() {
                complete = false;
                z.set(cap, Grant::Unknown, Some(NOT_YET.to_owned()));
            } else {
                let r = probe(client, cap, &z).await;
                z.set(cap, r.grant, r.detail);
            }
        }
        (i, z, complete)
    });
    let mut out: Vec<(usize, ZoneEntry, bool)> = futures::stream::iter(futs)
        .buffer_unordered(PROBE_CONCURRENCY)
        .collect()
        .await;
    out.sort_by_key(|(i, _, _)| *i);
    let complete = out.iter().all(|(_, _, c)| *c);
    (out.into_iter().map(|(_, z, _)| z).collect(), complete)
}

/// A connection's status from its zones: `ok` when every required
/// capability is granted on every zone, else `limited`.
#[must_use]
pub fn status_of(zones: &[ZoneEntry]) -> &'static str {
    let all = !zones.is_empty()
        && zones.iter().all(|z| {
            ALL.iter()
                .filter(|c| !c.optional())
                .all(|c| z.grant(*c) == Grant::Granted)
        });
    if all { "ok" } else { "limited" }
}

/// One capability across the connection's zones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = CloudflareCapabilitySummary)]
pub struct CapabilitySummary {
    /// Capability.
    pub capability: Capability,
    /// Short label.
    pub label: String,
    /// Permission the token needs.
    pub permission: String,
    /// What it unlocks.
    pub unlocks: String,
    /// `granted` (every zone), `partial` (some zones), `denied` (no zone;
    /// the token lacks the permission somewhere), `unavailable` (no zone
    /// offers it), `unknown` (not checked).
    pub status: String,
    /// Zones where it is granted.
    pub granted_zones: Vec<String>,
    /// Zones where it is not, with the reason.
    pub missing_zones: Vec<MissingZone>,
}

/// A zone where a capability is missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = CloudflareMissingZone)]
pub struct MissingZone {
    /// Zone name.
    pub zone: String,
    /// Verdict.
    pub grant: Grant,
    /// Why.
    pub detail: Option<String>,
}

/// Per-capability summary of `zones`.
#[must_use]
pub fn summarize(zones: &[ZoneEntry]) -> Vec<CapabilitySummary> {
    ALL.iter()
        .map(|&cap| {
            let mut granted = Vec::new();
            let mut missing = Vec::new();
            for z in zones {
                let r = z.capabilities.get(cap.as_str());
                match r.map(|r| r.grant) {
                    Some(Grant::Granted) => granted.push(z.name.clone()),
                    g => missing.push(MissingZone {
                        zone: z.name.clone(),
                        grant: g.unwrap_or(Grant::Unknown),
                        detail: r.and_then(|r| r.detail.clone()),
                    }),
                }
            }
            let any = |g: Grant| missing.iter().any(|m| m.grant == g);
            let status = if zones.is_empty() {
                "unknown"
            } else if missing.is_empty() {
                "granted"
            } else if !granted.is_empty() {
                "partial"
            } else if any(Grant::Denied) {
                "denied"
            } else if any(Grant::Unavailable) {
                "unavailable"
            } else {
                "unknown"
            };
            CapabilitySummary {
                capability: cap,
                label: cap.label().to_owned(),
                permission: cap.permission().to_owned(),
                unlocks: cap.unlocks().to_owned(),
                status: status.to_owned(),
                granted_zones: granted,
                missing_zones: missing,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::client::{ApiErrors, ApiMessage};
    use super::*;

    fn errs(code: i64, msg: &str) -> ApiErrors {
        ApiErrors(vec![ApiMessage {
            code,
            message: msg.into(),
        }])
    }

    /// Live test (2026-12-12): Cloudflare checks an Origin CA CSR before
    /// the permission, so the invalid-CSR probe said "granted" without SSL
    /// and Certificates. The zone-level write confirms: a permission
    /// refusal denies; an entitlement refusal or a content error says
    /// nothing (the other probes decide).
    #[test]
    fn confirming_write_verdicts() {
        assert_eq!(
            confirm_verdict(&Err(CfError::Forbidden(errs(
                10000,
                "Authentication error"
            )))),
            Some(Grant::Denied)
        );
        assert_eq!(
            confirm_verdict(&Err(CfError::Forbidden(errs(
                9109,
                "Unauthorized to access requested resource"
            )))),
            Some(Grant::Denied)
        );
        assert_eq!(
            confirm_verdict(&Err(CfError::Forbidden(errs(
                1414,
                "not entitled to per-hostname authenticated origin pulls"
            )))),
            None
        );
        assert_eq!(
            confirm_verdict(&Err(CfError::Invalid {
                status: 400,
                errors: errs(1406, "invalid certificate or key"),
            })),
            None
        );
        assert_eq!(confirm_verdict(&Ok(json!({}))), None);
    }

    /// Live test (2026-12-12, second run): Cloudflare for SaaS missing is
    /// `unavailable` by its code, never because "plan" appears in a URL;
    /// a permission refusal mentioning a plan stays `denied`.
    #[test]
    fn entitlement_by_code_not_by_words_in_urls() {
        assert_eq!(
            read_verdict(&Err(CfError::NotEntitled(errs(
                1404,
                "No quota has been allocated"
            ))))
            .unwrap_err()
            .0,
            Grant::Unavailable
        );
        assert_eq!(
            read_verdict(&Err(CfError::Forbidden(errs(
                10000,
                "Authentication error; see https://www.cloudflare.com/plans/"
            ))))
            .unwrap_err()
            .0,
            Grant::Denied
        );
        assert_eq!(
            edit_verdict(&Err(CfError::NotEntitled(errs(
                1456,
                "available with SSL for SaaS"
            ))))
            .0,
            Grant::Unavailable
        );
    }

    #[test]
    fn verdicts() {
        assert_eq!(read_verdict(&Ok(json!([]))), Ok(()));
        assert_eq!(read_verdict(&Err(CfError::NotFound(errs(0, "")))), Ok(()));
        assert_eq!(
            read_verdict(&Err(CfError::Forbidden(errs(
                10000,
                "Authentication error"
            ))))
            .unwrap_err()
            .0,
            Grant::Denied
        );
        assert_eq!(
            read_verdict(&Err(CfError::Forbidden(errs(
                1401,
                "Not entitled to custom hostnames"
            ))))
            .unwrap_err()
            .0,
            Grant::Unavailable
        );
        assert_eq!(
            read_verdict(&Err(CfError::Server {
                status: 502,
                errors: errs(0, "")
            }))
            .unwrap_err()
            .0,
            Grant::Unknown
        );
        let invalid = |code, msg: &str| -> Result<Value, CfError> {
            Err(CfError::Invalid {
                status: 400,
                errors: errs(code, msg),
            })
        };
        assert_eq!(
            edit_verdict(&invalid(9005, "Content for A record is invalid")).0,
            Grant::Granted
        );
        assert_eq!(
            edit_verdict(&invalid(
                1010,
                "This zone is either not part of your account, or you do not have access to it"
            ))
            .0,
            Grant::Denied
        );
        assert_eq!(
            edit_verdict(&Err(CfError::Forbidden(errs(
                10000,
                "Authentication error"
            ))))
            .0,
            Grant::Denied
        );
        assert_eq!(edit_verdict(&Ok(json!({"id": "x"}))).0, Grant::Granted);
        assert_eq!(
            edit_verdict(&Err(CfError::Network("down".into()))).0,
            Grant::Unknown
        );
    }

    fn zone(name: &str, grants: &[(Capability, Grant)]) -> ZoneEntry {
        let mut z = ZoneEntry {
            id: format!("id-{name}"),
            name: name.into(),
            status: "active".into(),
            paused: Some(false),
            account_id: String::new(),
            account_name: String::new(),
            plan: String::new(),
            capabilities: BTreeMap::new(),
        };
        for (c, g) in grants {
            z.set(*c, *g, None);
        }
        z
    }

    #[test]
    fn status_and_summary() {
        use Capability::*;
        use Grant::*;
        let full = [
            (DnsRecords, Granted),
            (SslCertificates, Granted),
            (ConfigRules, Granted),
            (ZoneSettings, Granted),
            (CustomHostnames, Unavailable),
        ];
        let a = zone("a.com", &full);
        let b = zone("b.com", &[(DnsRecords, Granted), (SslCertificates, Denied)]);
        assert_eq!(
            status_of(std::slice::from_ref(&a)),
            "ok",
            "SaaS is optional"
        );
        assert_eq!(status_of(&[a.clone(), b.clone()]), "limited");
        assert_eq!(status_of(&[]), "limited");
        let s = summarize(&[a, b]);
        let by = |c: Capability| s.iter().find(|x| x.capability == c).unwrap();
        assert_eq!(by(DnsRecords).status, "granted");
        assert_eq!(by(SslCertificates).status, "partial");
        assert_eq!(by(SslCertificates).missing_zones[0].zone, "b.com");
        assert_eq!(
            by(CustomHostnames).status,
            "unavailable",
            "unavailable + unknown"
        );
        assert_eq!(by(ConfigRules).status, "partial");
        assert_eq!(summarize(&[])[0].status, "unknown");
        let stored = serde_json::to_value(vec![zone("c.com", &full)]).unwrap();
        assert_eq!(parse_zones(&stored)[0].grant(ConfigRules), Granted);
        assert_eq!(Capability::parse("config_rules"), Some(ConfigRules));
    }
}
