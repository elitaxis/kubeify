//! TLS certificates (Phase 5): ACME settings (instance), certificates
//! (org or instance), DNS providers for DNS-01 (org or instance), and
//! certificate status per host name (the Domains tab).
//!
//! Permissions: org certificates are read by members (`org:read`) and
//! managed with `domain:manage` at the org; org DNS providers need
//! `provider:manage`; instance-owned certificates and providers, and the
//! ACME settings, need `instance:settings`. Private keys and provider
//! credentials are write-only: no endpoint returns them.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, Permission, Target};
use kubeify_core::validate::domain::{DomainName, DomainPolicy};
use kubeify_core::{Error as CoreError, ErrorCode, OrgId};
use kubeify_db::certs::{self as db, Certificate, DnsProvider};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::common::{ConfirmRequest, check_confirm, load_org};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::certs::dns::{self as cdns, Kind, ProviderSpec};
use crate::certs::pem::{self, KeyType, PemError};
use crate::certs::status::{self, HostCertStatus};
use crate::certs::{acme, issue, select};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

pub(crate) fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

pub(crate) fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn org_target(org: OrgId) -> Target {
    Target::Org { org_id: org }
}

/// Who owns an object: an org or the instance.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Owner {
    /// An org.
    Org(OrgId),
    /// The instance.
    Instance,
}

impl Owner {
    pub(crate) const fn org(self) -> Option<OrgId> {
        match self {
            Self::Org(o) => Some(o),
            Self::Instance => None,
        }
    }
}

/// Read access to an owner's objects (404 when the caller may not know it).
fn authorize_read(caller: &Caller, owner: Owner) -> Result<(), ApiError> {
    match owner {
        Owner::Org(o) => caller.authorize(Permission::OrgRead, &org_target(o)),
        Owner::Instance => caller.authorize_instance(InstancePermission::Settings),
    }
}

fn authorize_certs(caller: &Caller, owner: Owner) -> Result<(), ApiError> {
    match owner {
        Owner::Org(o) => caller.authorize(Permission::DomainManage, &org_target(o)),
        Owner::Instance => caller.authorize_instance(InstancePermission::Settings),
    }
}

pub(crate) fn authorize_providers(caller: &Caller, owner: Owner) -> Result<(), ApiError> {
    match owner {
        Owner::Org(o) => caller.authorize(Permission::ProviderManage, &org_target(o)),
        Owner::Instance => caller.authorize_instance(InstancePermission::Settings),
    }
}

pub(crate) fn audit_target(owner: Owner, kind: &'static str, id: Uuid, label: &str) -> AuditTarget {
    match owner {
        Owner::Org(o) => AuditTarget::org(o, kind, id, label.to_owned()),
        Owner::Instance => AuditTarget::instance(kind, Some(id.to_string()), label.to_owned()),
    }
}

pub(crate) fn owner_of(org: Option<OrgId>) -> Owner {
    org.map_or(Owner::Instance, Owner::Org)
}

/// Resolves the owner of an object the caller asks about by ID: members
/// see their org's objects; instance objects need instance settings.
pub(crate) fn visible(caller: &Caller, org: Option<OrgId>) -> bool {
    match org {
        Some(o) => caller.actor.is_member_of(o),
        None => caller
            .authorize_instance(InstancePermission::Settings)
            .is_ok(),
    }
}

// ================================================================ views

/// A certificate (never its private key).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CertificateView {
    /// ID.
    pub id: Uuid,
    /// Owning org (null: instance-owned, serves every org).
    pub org_id: Option<Uuid>,
    /// `acme`, `custom` or `origin_ca` (a Cloudflare Origin CA certificate
    /// for names Cloudflare proxies, issued and renewed automatically).
    pub source: String,
    /// Name.
    pub name: String,
    /// Names it serves (ACME: ordered names; custom: assigned names).
    pub domains: Vec<String>,
    /// Ordered automatically for a routed name.
    pub auto: bool,
    /// `http-01` or `dns-01` (ACME).
    pub challenge: Option<String>,
    /// DNS provider (DNS-01).
    pub dns_provider_id: Option<Uuid>,
    /// Key type.
    pub key_type: String,
    /// Subject alternative names of the current certificate.
    pub sans: Vec<String>,
    /// Issuer.
    pub issuer: Option<String>,
    /// Serial (hex).
    pub serial: Option<String>,
    /// SHA-256 fingerprint of the leaf (hex).
    pub fingerprint_sha256: Option<String>,
    /// Valid from.
    pub not_before: Option<String>,
    /// Valid until.
    pub not_after: Option<String>,
    /// `valid`, `expiring` (under 14 days), `expired`, `issuing`, `failed`
    /// or `pending`.
    pub state: String,
    /// Last issuance error.
    pub last_error: Option<String>,
    /// When.
    pub last_error_at: Option<String>,
    /// Consecutive failures.
    pub failures: i32,
    /// Next attempt (after a failure).
    pub next_attempt_at: Option<String>,
    /// Renewal due (ACME).
    pub renew_after: Option<String>,
    /// Created.
    pub created_at: String,
    /// Updated.
    pub updated_at: String,
    /// The chain (detail only; leaf first).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<String>,
}

/// Derived state of a certificate.
#[must_use]
pub fn cert_state(c: &Certificate, now: OffsetDateTime) -> &'static str {
    if select::usable(c, now) {
        if c.issue_state == "issuing" {
            "issuing"
        } else if status::is_expiring(c, now) {
            "expiring"
        } else {
            "valid"
        }
    } else if c.issue_state == "issuing" {
        "issuing"
    } else if c.issue_state == "failed" {
        "failed"
    } else if c.chain_pem.is_some() {
        "expired"
    } else {
        "pending"
    }
}

fn cert_view(c: &Certificate, detail: bool) -> CertificateView {
    let now = OffsetDateTime::now_utc();
    CertificateView {
        id: c.id,
        org_id: c.org_id.map(|o| o.as_uuid()),
        source: c.source.clone(),
        name: c.name.clone(),
        domains: c.domains.clone(),
        auto: c.auto,
        challenge: c.challenge.clone(),
        dns_provider_id: c.dns_provider_id,
        key_type: c.key_type.clone(),
        sans: c.sans.clone(),
        issuer: c.issuer.clone(),
        serial: c.serial.clone(),
        fingerprint_sha256: c.fingerprint_sha256.clone(),
        not_before: c.not_before.map(rfc3339),
        not_after: c.not_after.map(rfc3339),
        state: cert_state(c, now).to_owned(),
        last_error: c.last_error.clone(),
        last_error_at: c.last_error_at.map(rfc3339),
        failures: c.failures,
        next_attempt_at: c.next_attempt_at.map(rfc3339),
        renew_after: c.renew_after.map(rfc3339),
        created_at: rfc3339(c.created_at),
        updated_at: rfc3339(c.updated_at),
        chain_pem: if detail { c.chain_pem.clone() } else { None },
    }
}

/// Certificates.
#[derive(Debug, Serialize, ToSchema)]
pub struct CertificateList {
    /// Items.
    pub items: Vec<CertificateView>,
}

/// A certificate written, with non-fatal findings.
#[derive(Debug, Serialize, ToSchema)]
pub struct CertificateResult {
    /// The certificate.
    pub certificate: CertificateView,
    /// Warnings (e.g. expiring soon).
    pub warnings: Vec<String>,
}

/// A DNS provider (credentials are never returned).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DnsProviderView {
    /// ID.
    pub id: Uuid,
    /// Owning org (null: instance-owned).
    pub org_id: Option<Uuid>,
    /// Name.
    pub name: String,
    /// `cloudflare`, `route53` or `rfc2136`.
    pub kind: String,
    /// Zones it serves (suffix match; empty: any).
    pub zones: Vec<String>,
    /// Non-secret settings.
    pub config: Value,
    /// Credential fields that are set (names only).
    pub credentials_set: Vec<String>,
    /// Last connection test.
    pub last_test_at: Option<String>,
    /// Its result.
    pub last_test_ok: Option<bool>,
    /// Its message.
    pub last_test_error: Option<String>,
    /// Set for `cloudflare` entries: they are Cloudflare connections (n76),
    /// managed under `/cloudflare-connections`; this is the connection's ID
    /// (the same as `id`).
    pub cloudflare_connection_id: Option<Uuid>,
    /// Created.
    pub created_at: String,
    /// Updated.
    pub updated_at: String,
}

/// A Cloudflare connection presented as a DNS provider (kind
/// `cloudflare`; zones are the zones its token sees).
fn connection_as_provider(c: &kubeify_db::cloudflare::Connection) -> DnsProviderView {
    DnsProviderView {
        id: c.id,
        org_id: c.org_id.map(|o| o.as_uuid()),
        name: c.name.clone(),
        kind: "cloudflare".to_owned(),
        zones: crate::cloudflare::connections::zone_names(c),
        config: json!({}),
        credentials_set: vec!["api_token".to_owned()],
        last_test_at: c.last_check_at.map(rfc3339),
        last_test_ok: match c.status.as_str() {
            "unchecked" => None,
            s => Some(matches!(s, "ok" | "limited")),
        },
        last_test_error: c.last_check_error.clone(),
        cloudflare_connection_id: Some(c.id),
        created_at: rfc3339(c.created_at),
        updated_at: rfc3339(c.updated_at),
    }
}

fn provider_view(p: &DnsProvider, credentials_set: Vec<String>) -> DnsProviderView {
    DnsProviderView {
        id: p.id,
        org_id: p.org_id.map(|o| o.as_uuid()),
        name: p.name.clone(),
        kind: p.kind.clone(),
        zones: p.zones.clone(),
        config: p.config.clone(),
        credentials_set,
        last_test_at: p.last_test_at.map(rfc3339),
        last_test_ok: p.last_test_ok,
        last_test_error: p.last_test_error.clone(),
        cloudflare_connection_id: None,
        created_at: rfc3339(p.created_at),
        updated_at: rfc3339(p.updated_at),
    }
}

async fn credential_names(state: &AppState, p: &DnsProvider) -> Vec<String> {
    match state
        .keyring
        .decrypt(&acme::provider_context(p.org_id, p.id), &p.credentials)
        .await
    {
        Ok(plain) => serde_json::from_slice::<Value>(plain.expose())
            .ok()
            .and_then(|v| v.as_object().map(|m| m.keys().cloned().collect()))
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// DNS providers.
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsProviderList {
    /// Items.
    pub items: Vec<DnsProviderView>,
}

/// One field of a provider kind (for forms).
#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderField {
    /// Key in `config` or `credentials`.
    pub key: &'static str,
    /// Label.
    pub label: &'static str,
    /// `config` (shown again) or `credentials` (write-only).
    pub section: &'static str,
    /// Required.
    pub required: bool,
    /// Help text.
    pub help: &'static str,
}

/// A provider kind.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderKindView {
    /// Kind.
    pub kind: Kind,
    /// Display name.
    pub label: &'static str,
    /// Fields.
    pub fields: Vec<ProviderField>,
}

/// Provider kinds.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderKindList {
    /// Items.
    pub items: Vec<ProviderKindView>,
}

fn field(
    key: &'static str,
    label: &'static str,
    section: &'static str,
    required: bool,
    help: &'static str,
) -> ProviderField {
    ProviderField {
        key,
        label,
        section,
        required,
        help,
    }
}

/// The catalogue of DNS provider kinds and their fields.
#[must_use]
pub fn provider_kinds() -> Vec<ProviderKindView> {
    vec![
        ProviderKindView {
            kind: Kind::Cloudflare,
            label: "Cloudflare",
            fields: vec![field(
                "api_token",
                "API token",
                "credentials",
                true,
                "Kubeify saves this connection in Settings → Cloudflare, checks the token and lists the domains it can manage.",
            )],
        },
        ProviderKindView {
            kind: Kind::Route53,
            label: "Amazon Route 53",
            fields: vec![
                field(
                    "access_key_id",
                    "Access key ID",
                    "credentials",
                    true,
                    "Use the IAM user’s key, or the key of the user that assumes the role.",
                ),
                field(
                    "secret_access_key",
                    "Secret access key",
                    "credentials",
                    true,
                    "",
                ),
                field(
                    "session_token",
                    "Session token",
                    "credentials",
                    false,
                    "Only for temporary credentials.",
                ),
                field(
                    "hosted_zone_id",
                    "Hosted zone ID",
                    "config",
                    false,
                    "Leave empty to find the zone by name.",
                ),
                field(
                    "role_arn",
                    "Role ARN",
                    "config",
                    false,
                    "Kubeify uses this role for each change (STS).",
                ),
                field(
                    "external_id",
                    "External ID",
                    "config",
                    false,
                    "Enter this only if the role requires it.",
                ),
                field(
                    "region",
                    "Signing region",
                    "config",
                    false,
                    "Use us-east-1 unless you use another partition.",
                ),
            ],
        },
        ProviderKindView {
            kind: Kind::Rfc2136,
            label: "RFC 2136 (BIND, Knot, PowerDNS)",
            fields: vec![
                field(
                    "server",
                    "Primary server",
                    "config",
                    true,
                    "Enter the main DNS server’s IP address and port, such as 192.0.2.53:53.",
                ),
                field(
                    "tsig_key_name",
                    "TSIG key name",
                    "config",
                    true,
                    "Match the name on the DNS server.",
                ),
                field(
                    "tsig_algorithm",
                    "TSIG algorithm",
                    "config",
                    false,
                    "hmac-sha256 (default), hmac-sha384 or hmac-sha512.",
                ),
                field(
                    "tsig_secret",
                    "TSIG secret",
                    "credentials",
                    true,
                    "Copy the Base64 value from the server’s key file.",
                ),
            ],
        },
    ]
}

/// ACME settings.
#[derive(Debug, Serialize, ToSchema)]
pub struct AcmeSettingsView {
    /// Directory URL in force.
    pub directory_url: String,
    /// Account contact.
    pub contact_email: Option<String>,
    /// External account binding key ID.
    pub eab_kid: Option<String>,
    /// Whether an EAB HMAC key is stored (never returned).
    pub eab_hmac_key_set: bool,
    /// Key type of new certificates.
    pub key_type: String,
    /// Renew this many days before expiry.
    pub renew_before_days: i64,
    /// Issue for routed names automatically.
    pub auto_issue: bool,
    /// Whether these are saved settings (false: configuration defaults).
    pub saved: bool,
    /// The ACME account at this directory, once registered.
    pub account_url: Option<String>,
    /// Well-known directories.
    pub presets: Vec<AcmePreset>,
}

/// A well-known ACME directory.
#[derive(Debug, Serialize, ToSchema)]
pub struct AcmePreset {
    /// Name.
    pub name: &'static str,
    /// Directory URL.
    pub url: &'static str,
    /// Needs external account binding.
    pub eab: bool,
}

const PRESETS: [(&str, &str, bool); 3] = [
    (
        "Let's Encrypt",
        "https://acme-v02.api.letsencrypt.org/directory",
        false,
    ),
    (
        "Let's Encrypt (testing)",
        "https://acme-staging-v02.api.letsencrypt.org/directory",
        false,
    ),
    ("ZeroSSL", "https://acme.zerossl.com/v2/DV90", true),
];

/// Host names to look up.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StatusQuery {
    /// Comma-separated host names (at most 100).
    pub hostnames: String,
}

/// Certificate status per host name.
#[derive(Debug, Serialize, ToSchema)]
pub struct HostStatusList {
    /// Items, in the order asked.
    pub items: Vec<HostCertStatus>,
}

// ============================================================= requests

/// Order an ACME certificate.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateAcmeCertificate {
    /// Names (1–100; `*.example.com` needs DNS-01).
    pub domains: Vec<String>,
    /// Display name (default: the first name).
    #[serde(default)]
    pub name: Option<String>,
    /// `http-01` (default; wildcards always use `dns-01`) or `dns-01`.
    #[serde(default)]
    pub challenge: Option<String>,
    /// DNS provider for DNS-01 (default: chosen by zone).
    #[serde(default)]
    pub dns_provider_id: Option<Uuid>,
    /// Key type (default: the ACME settings').
    #[serde(default)]
    pub key_type: Option<String>,
}

/// Upload a certificate.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadCertificate {
    /// Display name.
    pub name: String,
    /// PEM chain (leaf and intermediates; any order).
    pub chain_pem: String,
    /// PEM private key (PKCS#8, SEC1 or PKCS#1; not encrypted). Write-only.
    pub key_pem: String,
    /// Names to serve with it (default: every name it covers). Each must
    /// be covered by the certificate.
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Change a certificate.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateCertificate {
    /// New name.
    #[serde(default)]
    pub name: Option<String>,
    /// New assigned names (custom certificates; each must be covered).
    #[serde(default)]
    pub domains: Option<Vec<String>>,
}

/// Create a DNS provider.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDnsProvider {
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: Kind,
    /// Zones it serves (e.g. `example.com`).
    #[serde(default)]
    pub zones: Vec<String>,
    /// Non-secret settings (see `GET /dns-providers/kinds`).
    #[serde(default)]
    pub config: Value,
    /// Secrets (write-only).
    #[schema(value_type = Object)]
    pub credentials: Value,
}

/// Change a DNS provider. Omitted `credentials` keep the stored ones.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDnsProvider {
    /// Name.
    #[serde(default)]
    pub name: Option<String>,
    /// Zones.
    #[serde(default)]
    pub zones: Option<Vec<String>>,
    /// Settings (replaces).
    #[serde(default)]
    pub config: Option<Value>,
    /// Secrets (replace all; write-only).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub credentials: Option<Value>,
}

/// Result of a connection test.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderTestResult {
    /// Whether the provider accepted the credentials.
    pub ok: bool,
    /// What it reported.
    pub message: String,
}

/// ACME settings change.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutAcmeSettings {
    /// Directory URL (https).
    pub directory_url: String,
    /// Account contact email.
    #[serde(default)]
    pub contact_email: Option<String>,
    /// EAB key ID (with `eab_hmac_key`).
    #[serde(default)]
    pub eab_kid: Option<String>,
    /// EAB HMAC key (base64url). Write-only: omitted keeps the stored one,
    /// empty clears it.
    #[serde(default)]
    pub eab_hmac_key: Option<String>,
    /// Key type: `ecdsa_p256` (default), `ecdsa_p384`, `rsa2048`,
    /// `rsa3072`, `rsa4096`.
    #[serde(default)]
    pub key_type: Option<String>,
    /// Renew this many days before expiry (1–60, default 30).
    #[serde(default)]
    pub renew_before_days: Option<i32>,
    /// Issue certificates for routed names automatically (default true).
    #[serde(default)]
    pub auto_issue: Option<bool>,
}

// ============================================================ validation

fn parse_domains(
    field: &str,
    input: &[String],
    allow_wildcard: bool,
) -> Result<Vec<String>, ApiError> {
    if input.is_empty() || input.len() > 100 {
        return Err(ApiError::invalid_field(
            field,
            "domains_count",
            "Enter 1 to 100 domain names.",
        ));
    }
    let policy = if allow_wildcard {
        DomainPolicy::WILDCARD
    } else {
        DomainPolicy::HOSTNAME
    };
    let mut out: Vec<String> = Vec::new();
    for d in input {
        let name = DomainName::parse(d.trim(), policy).map_err(|e| {
            ApiError::invalid_field(
                field,
                kubeify_core::error::ValidationFailure::code(&e),
                e.to_string(),
            )
        })?;
        let name = name.as_str().to_owned();
        if !name.contains('.')
            || name.ends_with(".internal")
            || name.ends_with(".local")
            || name == "localhost"
        {
            return Err(ApiError::invalid_field(
                field,
                "domain_not_public",
                format!(
                    "Choose a public domain instead of {name}. A certificate provider can’t issue a certificate for this address."
                ),
            ));
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

fn pem_error(e: &PemError) -> ApiError {
    let field = match e {
        PemError::Key(_) | PemError::KeyMismatch => "key_pem",
        PemError::NotCovered(_) => "domains",
        _ => "chain_pem",
    };
    let code = match e {
        PemError::Chain(_) => "certificate_invalid",
        PemError::Key(_) => "key_invalid",
        PemError::KeyMismatch => "key_mismatch",
        PemError::NotCovered(_) => "domain_not_covered",
        PemError::Validity(_) => "certificate_not_valid_now",
        PemError::Generate(_) => "generate_failed",
    };
    ApiError::invalid_field(field, code, e.to_string())
}

pub(crate) fn clean_name(name: &str) -> Result<String, ApiError> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 100 || n.chars().any(char::is_control) {
        return Err(ApiError::invalid_field(
            "name",
            "name_invalid",
            "Use 1 to 100 characters.",
        ));
    }
    Ok(n.to_owned())
}

fn clean_zones(zones: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::new();
    for z in zones {
        let n = DomainName::parse(z.trim().trim_end_matches('.'), DomainPolicy::HOSTNAME)
            .map_err(|e| ApiError::invalid_field("zones", "zone_invalid", e.to_string()))?;
        let n = n.as_str().to_owned();
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.len() > 50 {
        return Err(ApiError::invalid_field(
            "zones",
            "zones_count",
            "Choose up to 50 zones.",
        ));
    }
    Ok(out)
}

/// RFC 2136 servers of org providers may not point at the host, link-local
/// or metadata addresses, the mesh or the internal network (SSRF).
async fn check_provider_target(
    state: &AppState,
    owner: Owner,
    spec: &ProviderSpec,
) -> Result<(), ApiError> {
    if spec.kind != Kind::Rfc2136 || matches!(owner, Owner::Instance) {
        return Ok(());
    }
    let settings = cdns::rfc2136::Settings::from_spec(spec)
        .map_err(|(f, m)| ApiError::invalid_field(f, "provider_invalid", m))?;
    // Fails closed: without Kubeify's private networks (the mesh, the
    // control plane's Docker networks and host addresses) nothing is
    // allowed.
    let internal = crate::deploy::git::internal_networks(state)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "cannot load Kubeify's private networks for the RFC 2136 check");
            ApiError::new(
                ErrorCode::Unavailable,
                "Kubeify couldn’t check the DNS server against its private networks. Try again.",
            )
        })?;
    if let Some(why) = kubeify_core::validate::net::refused_reason(settings.server.ip(), &internal)
    {
        return Err(ApiError::invalid_field(
            "config",
            "address_not_allowed",
            format!("Choose a different DNS server. This one is {why}."),
        ));
    }
    Ok(())
}

// ========================================================= ACME settings

async fn settings_view(state: &AppState) -> Result<AcmeSettingsView, ApiError> {
    let stored = db::get_acme_settings(&state.pool).await?;
    let eff = acme::effective(state)
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
    let account = db::get_acme_account(&state.pool, &eff.directory_url).await?;
    Ok(AcmeSettingsView {
        directory_url: eff.directory_url.clone(),
        contact_email: eff.contact_email.clone(),
        eab_kid: eff.eab_kid.clone(),
        eab_hmac_key_set: eff.eab_hmac.is_some(),
        key_type: eff.key_type.as_str().to_owned(),
        renew_before_days: eff.renew_before_days,
        auto_issue: eff.auto_issue,
        saved: stored.is_some(),
        account_url: account.map(|a| a.account_url),
        presets: PRESETS
            .iter()
            .map(|(name, url, eab)| AcmePreset {
                name,
                url,
                eab: *eab,
            })
            .collect(),
    })
}

/// The ACME settings (instance admins).
#[utoipa::path(
    get, path = "/api/v1/instance/acme", tag = "certificates", operation_id = "getAcmeSettings",
    responses(
        (status = 200, description = "Settings in force.", body = AcmeSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_acme_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<AcmeSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    Ok(Json(settings_view(&state).await?))
}

/// Saves the ACME settings (instance admins). A new directory registers a
/// new account on first use.
#[utoipa::path(
    put, path = "/api/v1/instance/acme", tag = "certificates", operation_id = "putAcmeSettings",
    request_body = PutAcmeSettings,
    responses(
        (status = 200, description = "Saved.", body = AcmeSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn put_acme_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<PutAcmeSettings>,
) -> Result<Json<AcmeSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let url = req.directory_url.trim().trim_end_matches('/');
    let parsed = url::Url::parse(url).map_err(|_| {
        ApiError::invalid_field(
            "directory_url",
            "url_invalid",
            "Enter a web address starting with https://.",
        )
    })?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(ApiError::invalid_field(
            "directory_url",
            "url_invalid",
            "Enter a web address starting with https://.",
        ));
    }
    let contact = req
        .contact_email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(c) = contact
        && (!c.contains('@')
            || c.len() > 254
            || c.chars().any(|ch| ch.is_whitespace() || ch.is_control()))
    {
        return Err(ApiError::invalid_field(
            "contact_email",
            "email_invalid",
            "Enter an email address.",
        ));
    }
    let key_type = match req.key_type.as_deref() {
        None => KeyType::EcdsaP256,
        Some(k) => KeyType::parse(k).ok_or_else(|| {
            ApiError::invalid_field(
                "key_type",
                "key_type_invalid",
                "Choose a key type: ecdsa_p256, ecdsa_p384, rsa2048, rsa3072 or rsa4096.",
            )
        })?,
    };
    let renew = req.renew_before_days.unwrap_or(30);
    if !(1..=60).contains(&renew) {
        return Err(ApiError::invalid_field(
            "renew_before_days",
            "out_of_range",
            "Choose 1 to 60 days.",
        ));
    }
    let kid = req
        .eab_kid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let eab_ct: Option<Option<Vec<u8>>> = match req.eab_hmac_key.as_deref() {
        None => None,
        Some("") => Some(None),
        Some(k) => {
            use base64::Engine as _;
            let raw = Zeroizing::new(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(k.trim().trim_end_matches('='))
                    .map_err(|_| {
                        ApiError::invalid_field(
                            "eab_hmac_key",
                            "eab_invalid",
                            "Copy the key exactly as your certificate provider shows it (base64url).",
                        )
                    })?,
            );
            Some(Some(
                state
                    .keyring
                    .encrypt(&acme::eab_context(), &raw)
                    .await
                    .map_err(CoreError::from)?,
            ))
        }
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::put_acme_settings(
        m.conn(),
        url,
        contact,
        kid,
        eab_ct.as_ref().map(|o| o.as_deref()),
        key_type.as_str(),
        renew,
        req.auto_issue.unwrap_or(true),
        caller.user_id(),
    )
    .await?;
    db::notify_changed(m.conn()).await?;
    m.commit(
        AuditEntry::new(
            "acme_settings.update",
            AuditTarget::instance("acme_settings", None, "ACME"),
        )
        .metadata(json!({
            "directory_url": url,
            "contact_email": contact,
            "eab_kid": kid,
            "eab_hmac_key_changed": eab_ct.is_some(),
            "key_type": key_type.as_str(),
            "renew_before_days": renew,
            "auto_issue": req.auto_issue.unwrap_or(true),
        })),
    )
    .await?;
    Ok(Json(settings_view(&state).await?))
}

/// Forgets the instance's ACME account at the directory in force: the
/// next order registers a new account (new key, current contact address).
/// For a suspected key leak or a contact or terms problem. The old account
/// stays registered at the CA (Kubeify no longer holds its key). Typed
/// confirmation: the directory's host name.
#[utoipa::path(
    post, path = "/api/v1/instance/acme/account/forget", tag = "certificates", operation_id = "forgetAcmeAccount",
    request_body = ConfirmRequest,
    responses(
        (status = 200, description = "Forgotten; the next order registers a new account.", body = AcmeSettingsView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "No account is registered at this directory.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Wrong confirmation.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn forget_acme_account(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<Json<AcmeSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let eff = acme::effective(&state).await.map_err(CoreError::internal)?;
    let host = url::Url::parse(&eff.directory_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| eff.directory_url.clone());
    check_confirm(&req.confirm, &host)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // The same lock registration takes: never races a registration.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('kubeify.acme_account'))")
        .execute(&mut *m.conn())
        .await
        .map_err(kubeify_db::DbError::from)?;
    let Some(account) = db::get_acme_account(&mut *m.conn(), &eff.directory_url).await? else {
        return Err(CoreError::Conflict(
            "No account is registered at this certificate provider address.".into(),
        )
        .into());
    };
    db::delete_acme_account(&mut *m.conn(), &eff.directory_url).await?;
    m.commit(
        AuditEntry::new(
            "acme_account.forget",
            AuditTarget::instance(
                "acme_account",
                Some(account.id.to_string()),
                "certificate provider account",
            ),
        )
        .metadata(json!({
            "directory_url": eff.directory_url,
            "account_url": account.account_url,
            "contact_email": account.contact_email,
        })),
    )
    .await?;
    tracing::warn!(directory = %eff.directory_url, "the ACME account was forgotten; the next order registers a new one");
    Ok(Json(settings_view(&state).await?))
}

// ========================================================= certificates

async fn list_certs(state: &AppState, owner: Owner) -> Result<CertificateList, ApiError> {
    Ok(CertificateList {
        items: db::list_certificates(&state.pool, owner.org())
            .await?
            .iter()
            .map(|c| cert_view(c, false))
            .collect(),
    })
}

/// An org's certificates (members).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/certificates", tag = "certificates", operation_id = "listOrgCertificates",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Certificates.", body = CertificateList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_org_certificates(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<CertificateList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    authorize_read(&caller, Owner::Org(org.id))?;
    Ok(Json(list_certs(&state, Owner::Org(org.id)).await?))
}

/// Instance-owned certificates (instance admins).
#[utoipa::path(
    get, path = "/api/v1/instance/certificates", tag = "certificates", operation_id = "listInstanceCertificates",
    responses(
        (status = 200, description = "Certificates.", body = CertificateList),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_instance_certificates(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<CertificateList>, ApiError> {
    authorize_read(&caller, Owner::Instance)?;
    Ok(Json(list_certs(&state, Owner::Instance).await?))
}

async fn create_acme(
    state: &AppState,
    caller: &Caller,
    owner: Owner,
    req: CreateAcmeCertificate,
) -> Result<(StatusCode, Json<CertificateResult>), ApiError> {
    authorize_certs(caller, owner)?;
    let domains = parse_domains("domains", &req.domains, true)?;
    let wildcard = domains.iter().any(|d| d.starts_with("*."));
    // Names only a tailnet reaches (n94) cannot answer over the web.
    let private = {
        let names = kubeify_db::tailscale::names(&state.pool).await?;
        domains.iter().find(|d| names.contains(d)).cloned()
    };
    if let Some(name) = &private
        && req.challenge.as_deref() == Some("http-01")
    {
        return Err(ApiError::invalid_field(
            "challenge",
            "tailscale_needs_dns01",
            crate::tailscale::needs_dns(name),
        ));
    }
    let wildcard = wildcard || private.is_some();
    let challenge = match req.challenge.as_deref() {
        None if wildcard => "dns-01",
        None | Some("http-01") if !wildcard => "http-01",
        Some("dns-01") => "dns-01",
        Some("http-01") => {
            return Err(ApiError::invalid_field(
                "challenge",
                "wildcard_needs_dns01",
                "Verify wildcard domains by DNS record at your domain provider.",
            ));
        }
        _ => {
            return Err(ApiError::invalid_field(
                "challenge",
                "challenge_invalid",
                "Choose verification by web request or by DNS record.",
            ));
        }
    };
    if let Some(pid) = req.dns_provider_id {
        // A DNS provider or a Cloudflare connection (one ID space, n76).
        let p = acme::source_by_id(state, pid)
            .await?
            .filter(|p| p.org_id().is_none() || p.org_id() == owner.org())
            .ok_or_else(|| {
                ApiError::invalid_field(
                    "dns_provider_id",
                    "not_found",
                    "Choose an existing DNS provider.",
                )
            })?;
        if p.org_id().is_none() && owner.org().is_some() {
            // Instance providers serve org certificates only through the
            // automatic choice by zone, not by explicit reference.
            return Err(ApiError::invalid_field(
                "dns_provider_id",
                "not_found",
                "Choose a DNS provider in this organization.",
            ));
        }
    }
    let eff = acme::effective(state)
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
    let key_type = match req.key_type.as_deref() {
        None => eff.key_type,
        Some(k) => KeyType::parse(k).ok_or_else(|| {
            ApiError::invalid_field(
                "key_type",
                "key_type_invalid",
                "Choose a key type: ecdsa_p256, ecdsa_p384, rsa2048, rsa3072 or rsa4096.",
            )
        })?,
    };
    let name = match req.name.as_deref() {
        Some(n) => clean_name(n)?,
        None => domains[0].clone(),
    };
    let id = Uuid::now_v7();
    let mut m = Mutation::begin(&state.pool, caller).await?;
    // An org orders only names no one else routes and that are not the
    // instance's (DS 5 #1).
    if let Some(org) = owner.org() {
        let public_host = crate::routing::public_base_host(state);
        crate::routing::domains::check_certificate_names(
            m.conn(),
            org,
            &domains,
            public_host.as_deref(),
        )
        .await?;
    }
    let c = db::insert_certificate(
        m.conn(),
        &db::NewCertificate {
            id,
            org_id: owner.org(),
            source: "acme",
            name: &name,
            domains: &domains,
            auto: false,
            challenge: Some(challenge),
            dns_provider_id: req.dns_provider_id,
            key_type: key_type.as_str(),
            created_by: caller.user_id(),
        },
    )
    .await?;
    issue::enqueue(&state.queue, m.conn(), &c, true).await?;
    m.commit(
        AuditEntry::new(
            "certificate.create",
            audit_target(owner, "certificate", c.id, &name),
        )
        .metadata(json!({"source": "acme", "domains": domains, "challenge": challenge})),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(CertificateResult {
            certificate: cert_view(&c, false),
            warnings: Vec::new(),
        }),
    ))
}

/// Orders an ACME certificate for an org (`domain:manage`).
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/certificates", tag = "certificates", operation_id = "createOrgCertificate",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateAcmeCertificate,
    responses(
        (status = 201, description = "Ordered (issuance runs in the background).", body = CertificateResult),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A name another organization routes, or one of this instance's names (panel domain, public address, wildcard bases, names under them the org does not route).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_org_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateAcmeCertificate>,
) -> Result<(StatusCode, Json<CertificateResult>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    create_acme(&state, &caller, Owner::Org(org.id), req).await
}

/// Orders an instance-owned ACME certificate (instance admins).
#[utoipa::path(
    post, path = "/api/v1/instance/certificates", tag = "certificates", operation_id = "createInstanceCertificate",
    request_body = CreateAcmeCertificate,
    responses(
        (status = 201, description = "Ordered.", body = CertificateResult),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_instance_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CreateAcmeCertificate>,
) -> Result<(StatusCode, Json<CertificateResult>), ApiError> {
    create_acme(&state, &caller, Owner::Instance, req).await
}

async fn upload(
    state: &AppState,
    caller: &Caller,
    owner: Owner,
    req: UploadCertificate,
) -> Result<(StatusCode, Json<CertificateResult>), ApiError> {
    authorize_certs(caller, owner)?;
    let name = clean_name(&req.name)?;
    let key_pem = Zeroizing::new(req.key_pem);
    let v = pem::validate_upload(
        &req.chain_pem,
        &key_pem,
        &req.domains,
        OffsetDateTime::now_utc(),
    )
    .map_err(|e| pem_error(&e))?;
    let id = Uuid::now_v7();
    let key_ct = state
        .keyring
        .encrypt(
            &acme::key_context(owner.org(), id),
            v.key.pkcs8_pem.as_bytes(),
        )
        .await
        .map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, caller).await?;
    db::insert_certificate(
        m.conn(),
        &db::NewCertificate {
            id,
            org_id: owner.org(),
            source: "custom",
            name: &name,
            domains: &v.domains,
            auto: false,
            challenge: None,
            dns_provider_id: None,
            key_type: "custom",
            created_by: caller.user_id(),
        },
    )
    .await?;
    let c = &v.chain;
    db::store_material(
        m.conn(),
        id,
        &db::Material {
            chain_pem: &c.chain_pem,
            key_ciphertext: &key_ct,
            sans: &c.sans,
            issuer: &c.issuer,
            serial: &c.serial,
            fingerprint_sha256: &c.fingerprint_sha256,
            not_before: c.not_before,
            not_after: c.not_after,
            renew_after: None,
        },
        None,
        None,
    )
    .await?;
    db::notify_changed(m.conn()).await?;
    let stored = db::get_certificate(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found("certificate", id))?;
    m.commit(
        AuditEntry::new(
            "certificate.upload",
            audit_target(owner, "certificate", id, &name),
        )
        .metadata(json!({
            "domains": v.domains,
            "sans": c.sans,
            "issuer": c.issuer,
            "not_after": rfc3339(c.not_after),
            "fingerprint_sha256": c.fingerprint_sha256,
        })),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(CertificateResult {
            certificate: cert_view(&stored, false),
            warnings: v.warnings,
        }),
    ))
}

/// Uploads a certificate for an org (`domain:manage`): the chain is put in
/// order, the key must match, the names must be covered, it must be valid
/// now.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/certificates/upload", tag = "certificates", operation_id = "uploadOrgCertificate",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = UploadCertificate,
    responses(
        (status = 201, description = "Stored (key encrypted).", body = CertificateResult),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid chain, key or names.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn upload_org_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UploadCertificate>,
) -> Result<(StatusCode, Json<CertificateResult>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    upload(&state, &caller, Owner::Org(org.id), req).await
}

/// Uploads an instance-owned certificate (instance admins), e.g. for the
/// panel domain.
#[utoipa::path(
    post, path = "/api/v1/instance/certificates/upload", tag = "certificates", operation_id = "uploadInstanceCertificate",
    request_body = UploadCertificate,
    responses(
        (status = 201, description = "Stored.", body = CertificateResult),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid chain, key or names.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn upload_instance_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<UploadCertificate>,
) -> Result<(StatusCode, Json<CertificateResult>), ApiError> {
    upload(&state, &caller, Owner::Instance, req).await
}

async fn load_cert(state: &AppState, caller: &Caller, id: Uuid) -> Result<Certificate, ApiError> {
    let c = db::get_certificate(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("certificate", id))?;
    if !visible(caller, c.org_id) {
        return Err(not_found("certificate", id));
    }
    Ok(c)
}

/// A certificate with its chain (never the key).
#[utoipa::path(
    get, path = "/api/v1/certificates/{id}", tag = "certificates", operation_id = "getCertificate",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 200, description = "The certificate.", body = CertificateView),
        (status = 404, description = "No such certificate (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CertificateView>, ApiError> {
    let c = load_cert(&state, &caller, id).await?;
    authorize_read(&caller, owner_of(c.org_id))?;
    Ok(Json(cert_view(&c, true)))
}

/// Renames a certificate or changes the names a custom certificate serves.
#[utoipa::path(
    patch, path = "/api/v1/certificates/{id}", tag = "certificates", operation_id = "updateCertificate",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    request_body = UpdateCertificate,
    responses(
        (status = 200, description = "Updated.", body = CertificateView),
        (status = 404, description = "No such certificate (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateCertificate>,
) -> Result<Json<CertificateView>, ApiError> {
    let c = load_cert(&state, &caller, id).await?;
    let owner = owner_of(c.org_id);
    authorize_certs(&caller, owner)?;
    let name = match &req.name {
        Some(n) => clean_name(n)?,
        None => c.name.clone(),
    };
    let domains = match &req.domains {
        None => c.domains.clone(),
        Some(_) if c.source != "custom" => {
            return Err(ApiError::invalid_field(
                "domains",
                "domains_fixed",
                "You can’t change the domains on this certificate. Request a new certificate.",
            ));
        }
        Some(d) => {
            let parsed = parse_domains("domains", d, true)?;
            for n in &parsed {
                if !c.sans.iter().any(|s| select::covers(s, n)) {
                    return Err(pem_error(&PemError::NotCovered(n.clone())));
                }
            }
            parsed
        }
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::update_certificate_meta(m.conn(), id, &name, &domains).await?;
    db::notify_changed(m.conn()).await?;
    let updated = db::get_certificate(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found("certificate", id))?;
    m.commit(
        AuditEntry::new(
            "certificate.update",
            audit_target(owner, "certificate", id, &name),
        )
        .diff(
            Some(&json!({"name": c.name, "domains": c.domains})),
            Some(&json!({"name": name, "domains": domains})),
        ),
    )
    .await?;
    Ok(Json(cert_view(&updated, false)))
}

/// Deletes a certificate (type its name to confirm). Traefik stops serving
/// it; routed names it covered get a new one when automatic issuance is on.
#[utoipa::path(
    delete, path = "/api/v1/certificates/{id}", tag = "certificates", operation_id = "deleteCertificate",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    request_body = ConfirmRequest,
    responses(
        (status = 204, description = "Deleted."),
        (status = 404, description = "No such certificate (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "An Origin CA order is running.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    let c = load_cert(&state, &caller, id).await?;
    let owner = owner_of(c.org_id);
    authorize_certs(&caller, owner)?;
    check_confirm(&req.confirm, &c.name)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if c.source == crate::certs::select::ORIGIN_CA {
        db::lock_certificate(m.conn(), id).await?;
        if let Some(current) = db::get_certificate(&mut *m.conn(), id).await?
            && current.issue_state == "issuing"
            && current.issue_started_at.is_some_and(|t| {
                t > OffsetDateTime::now_utc()
                    - time::Duration::seconds(crate::certs::issue::STALE_CLAIM_SECS)
            })
        {
            return Err(CoreError::Conflict(
                "Kubeify is already requesting this certificate. Wait for it to finish.".into(),
            )
            .into());
        }
        db::queue_origin_revocation(m.conn(), id, None).await?;
    }
    db::delete_certificate(&mut *m.conn(), id).await?;
    db::notify_changed(m.conn()).await?;
    m.commit(
        AuditEntry::new("certificate.delete", audit_target(owner, "certificate", id, &c.name))
            .metadata(json!({"domains": c.domains, "source": c.source, "fingerprint_sha256": c.fingerprint_sha256})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// "Renew now" / "retry now" requests per certificate per 24 hours.
pub const FORCED_PER_DAY: i64 = 3;

/// Renews an ACME certificate now (or retries a failed order), ignoring
/// the backoff. At most once a minute and three times a day per
/// certificate; new orders also count against the organization's order
/// budget.
#[utoipa::path(
    post, path = "/api/v1/certificates/{id}/renew", tag = "certificates", operation_id = "renewCertificate",
    params(("id" = Uuid, Path, description = "Certificate ID")),
    responses(
        (status = 202, description = "Queued.", body = CertificateView),
        (status = 404, description = "No such certificate (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Not an ACME certificate, or an order is running.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Ordered less than a minute ago, or renewed three times in 24 hours.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn renew_certificate(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<CertificateView>), ApiError> {
    let c = load_cert(&state, &caller, id).await?;
    let owner = owner_of(c.org_id);
    authorize_certs(&caller, owner)?;
    if c.source != "acme" && c.source != crate::certs::select::ORIGIN_CA {
        return Err(
            CoreError::Conflict("Upload a new certificate to renew this one.".into()).into(),
        );
    }
    if c.issue_state == "issuing" {
        return Err(CoreError::Conflict(
            "Kubeify is already requesting this certificate. Wait for it to finish.".into(),
        )
        .into());
    }
    // Every forced order (a renewal, or a retry of a first issuance that
    // has no material yet) goes to the instance's shared ACME account: at
    // most one a minute, and FORCED_PER_DAY a day, per certificate (Let's
    // Encrypt allows five duplicate certificates a week). New orders also
    // take tokens from the organization's order budget (`cert.issue`).
    let now = OffsetDateTime::now_utc();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Serializes concurrent requests for this certificate.
    let _ = db::lock_certificate(&mut *m.conn(), id).await?;
    let (recent, last) =
        db::forced_renewals_since(&mut *m.conn(), id, now - time::Duration::days(1)).await?;
    if c.updated_at > now - time::Duration::minutes(1)
        || last.is_some_and(|t| t > now - time::Duration::minutes(1))
    {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            "Wait a minute after requesting or changing this certificate, then try again.",
        ));
    }
    if recent >= FORCED_PER_DAY {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            format!(
                "You’ve used “Renew now” {FORCED_PER_DAY} times in the last 24 hours. Kubeify will keep trying automatically."
            ),
        ));
    }
    db::record_forced_renewal(&mut *m.conn(), id).await?;
    db::make_due(&mut *m.conn(), id).await?;
    issue::enqueue(&state.queue, m.conn(), &c, true).await?;
    m.commit(AuditEntry::new(
        "certificate.renew_request",
        audit_target(owner, "certificate", id, &c.name),
    ))
    .await?;
    Ok((StatusCode::ACCEPTED, Json(cert_view(&c, false))))
}

// =============================================================== status

fn parse_hostnames(q: &str) -> Result<Vec<String>, ApiError> {
    let names: Vec<String> = q
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if names.is_empty() || names.len() > 100 {
        return Err(ApiError::invalid_field(
            "hostnames",
            "hostnames_count",
            "Enter 1 to 100 domain names.",
        ));
    }
    Ok(names)
}

/// Certificate status of host names in an org (members): state, the
/// certificate serving each, the failure reason and delivery per server.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/certificates/status", tag = "certificates", operation_id = "orgCertificateStatus",
    params(("org_id" = Uuid, Path, description = "Org ID"), StatusQuery),
    responses(
        (status = 200, description = "Status per name.", body = HostStatusList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn org_status(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<StatusQuery>,
) -> Result<Json<HostStatusList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    authorize_read(&caller, Owner::Org(org.id))?;
    let names = parse_hostnames(&q.hostnames)?;
    Ok(Json(HostStatusList {
        items: status::for_hostnames(&state.pool, Some(org.id), &names).await?,
    }))
}

/// Certificate status of instance-owned names such as the panel domain
/// (instance admins).
#[utoipa::path(
    get, path = "/api/v1/instance/certificates/status", tag = "certificates", operation_id = "instanceCertificateStatus",
    params(StatusQuery),
    responses(
        (status = 200, description = "Status per name.", body = HostStatusList),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn instance_status(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<StatusQuery>,
) -> Result<Json<HostStatusList>, ApiError> {
    authorize_read(&caller, Owner::Instance)?;
    let names = parse_hostnames(&q.hostnames)?;
    Ok(Json(HostStatusList {
        items: status::for_hostnames(&state.pool, None, &names).await?,
    }))
}

// ========================================================= DNS providers

/// DNS provider kinds and their fields (any signed-in user).
#[utoipa::path(
    get, path = "/api/v1/dns-providers/kinds", tag = "certificates", operation_id = "listDnsProviderKinds",
    responses((status = 200, description = "Kinds.", body = ProviderKindList)),
)]
pub async fn list_provider_kinds(caller: Caller) -> Result<Json<ProviderKindList>, ApiError> {
    let _ = caller.user_id();
    Ok(Json(ProviderKindList {
        items: provider_kinds(),
    }))
}

async fn list_providers(state: &AppState, owner: Owner) -> Result<DnsProviderList, ApiError> {
    let rows = db::list_dns_providers(&state.pool, owner.org()).await?;
    let mut items = Vec::with_capacity(rows.len());
    for p in &rows {
        items.push(provider_view(p, credential_names(state, p).await));
    }
    for c in kubeify_db::cloudflare::list_connections(&state.pool, owner.org()).await? {
        items.push(connection_as_provider(&c));
    }
    Ok(DnsProviderList { items })
}

/// An org's DNS providers (`provider:manage`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/dns-providers", tag = "certificates", operation_id = "listOrgDnsProviders",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Providers (no credentials).", body = DnsProviderList),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_org_providers(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<DnsProviderList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    authorize_providers(&caller, Owner::Org(org.id))?;
    Ok(Json(list_providers(&state, Owner::Org(org.id)).await?))
}

/// Instance-owned DNS providers (instance admins).
#[utoipa::path(
    get, path = "/api/v1/instance/dns-providers", tag = "certificates", operation_id = "listInstanceDnsProviders",
    responses(
        (status = 200, description = "Providers (no credentials).", body = DnsProviderList),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_instance_providers(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<DnsProviderList>, ApiError> {
    authorize_providers(&caller, Owner::Instance)?;
    Ok(Json(list_providers(&state, Owner::Instance).await?))
}

fn object_or_empty(v: Value) -> Value {
    if v.is_null() { json!({}) } else { v }
}

async fn create_provider(
    state: &AppState,
    caller: &Caller,
    owner: Owner,
    req: CreateDnsProvider,
) -> Result<(StatusCode, Json<DnsProviderView>), ApiError> {
    authorize_providers(caller, owner)?;
    let name = clean_name(&req.name)?;
    let zones = clean_zones(&req.zones)?;
    if req.kind == Kind::Cloudflare {
        // A Cloudflare connection now (n76): verified, its zones come from
        // Cloudflare; the `zones` given stand in only while Cloudflare has
        // not listed any (it could not be reached).
        ProviderSpec {
            kind: Kind::Cloudflare,
            config: object_or_empty(req.config.clone()),
            credentials: req.credentials.clone(),
        }
        .validate()
        .map_err(|(f, m)| ApiError::invalid_field(f, "provider_invalid", m))?;
        let token = req.credentials["api_token"].as_str().unwrap_or_default();
        let mut c =
            super::cloudflare::create(state, caller, owner, Some(&name), token, None, false)
                .await?;
        if !zones.is_empty() && crate::cloudflare::connections::zone_names(&c).is_empty() {
            let seeded: Vec<Value> = zones.iter().map(|z| json!({"name": z})).collect();
            if let Some(u) =
                kubeify_db::cloudflare::seed_zones(&state.pool, c.id, &Value::Array(seeded)).await?
            {
                c = u;
            }
        }
        return Ok((StatusCode::CREATED, Json(connection_as_provider(&c))));
    }
    let spec = ProviderSpec {
        kind: req.kind,
        config: object_or_empty(req.config),
        credentials: Value::Object(Default::default()),
    };
    let credentials = Zeroizing::new(
        serde_json::to_vec(&req.credentials)
            .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?,
    );
    let full = ProviderSpec {
        credentials: req.credentials,
        ..spec.clone()
    };
    full.validate()
        .map_err(|(f, m)| ApiError::invalid_field(f, "provider_invalid", m))?;
    check_provider_target(state, owner, &full).await?;
    let id = Uuid::now_v7();
    let ct = state
        .keyring
        .encrypt(&acme::provider_context(owner.org(), id), &credentials)
        .await
        .map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, caller).await?;
    let p = db::insert_dns_provider(
        m.conn(),
        &db::NewDnsProvider {
            id,
            org_id: owner.org(),
            name: &name,
            kind: req.kind.as_str(),
            zones: &zones,
            config: &spec.config,
            credentials: &ct,
            created_by: caller.user_id(),
        },
    )
    .await
    .map_err(|e| super::common::conflict_on_unique(e, "dns_provider", "name"))?;
    m.commit(
        AuditEntry::new(
            "dns_provider.create",
            audit_target(owner, "dns_provider", id, &name),
        )
        .metadata(json!({"kind": req.kind.as_str(), "zones": zones, "config": spec.config})),
    )
    .await?;
    let names = full
        .credentials
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    Ok((StatusCode::CREATED, Json(provider_view(&p, names))))
}

/// Adds a DNS provider to an org (`provider:manage`). Credentials are
/// encrypted and never returned.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/dns-providers", tag = "certificates", operation_id = "createOrgDnsProvider",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateDnsProvider,
    responses(
        (status = 201, description = "Created.", body = DnsProviderView),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name in use.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_org_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateDnsProvider>,
) -> Result<(StatusCode, Json<DnsProviderView>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    create_provider(&state, &caller, Owner::Org(org.id), req).await
}

/// Adds an instance-owned DNS provider (instance admins).
#[utoipa::path(
    post, path = "/api/v1/instance/dns-providers", tag = "certificates", operation_id = "createInstanceDnsProvider",
    request_body = CreateDnsProvider,
    responses(
        (status = 201, description = "Created.", body = DnsProviderView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Name in use.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_instance_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<CreateDnsProvider>,
) -> Result<(StatusCode, Json<DnsProviderView>), ApiError> {
    create_provider(&state, &caller, Owner::Instance, req).await
}

async fn load_provider(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> Result<DnsProvider, ApiError> {
    let p = db::get_dns_provider(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("dns_provider", id))?;
    if !visible(caller, p.org_id) {
        return Err(not_found("dns_provider", id));
    }
    authorize_providers(caller, owner_of(p.org_id))?;
    Ok(p)
}

/// A DNS provider (no credentials).
#[utoipa::path(
    get, path = "/api/v1/dns-providers/{id}", tag = "certificates", operation_id = "getDnsProvider",
    params(("id" = Uuid, Path, description = "DNS provider ID")),
    responses(
        (status = 200, description = "The provider.", body = DnsProviderView),
        (status = 404, description = "No such provider (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<DnsProviderView>, ApiError> {
    if let Some(c) = super::cloudflare::load(&state, &caller, id).await? {
        return Ok(Json(connection_as_provider(&c)));
    }
    let p = load_provider(&state, &caller, id).await?;
    let names = credential_names(&state, &p).await;
    Ok(Json(provider_view(&p, names)))
}

/// Changes a DNS provider (credentials replaced only when given).
#[utoipa::path(
    patch, path = "/api/v1/dns-providers/{id}", tag = "certificates", operation_id = "updateDnsProvider",
    params(("id" = Uuid, Path, description = "DNS provider ID")),
    request_body = UpdateDnsProvider,
    responses(
        (status = 200, description = "Updated.", body = DnsProviderView),
        (status = 404, description = "No such provider (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateDnsProvider>,
) -> Result<Json<DnsProviderView>, ApiError> {
    if let Some(c) = super::cloudflare::load(&state, &caller, id).await? {
        // A Cloudflare connection: name and token only.
        let token = match &req.credentials {
            Some(cr) => {
                ProviderSpec {
                    kind: Kind::Cloudflare,
                    config: json!({}),
                    credentials: cr.clone(),
                }
                .validate()
                .map_err(|(f, m)| ApiError::invalid_field(f, "provider_invalid", m))?;
                cr["api_token"].as_str().map(str::to_owned)
            }
            None => None,
        };
        let name = req.name.as_deref().map(clean_name).transpose()?;
        let updated = super::cloudflare::update(
            &state,
            &caller,
            &c,
            name.as_deref(),
            token.as_deref(),
            None,
            None,
        )
        .await?;
        return Ok(Json(connection_as_provider(&updated)));
    }
    let p = load_provider(&state, &caller, id).await?;
    let owner = owner_of(p.org_id);
    let kind = Kind::parse(&p.kind)
        .ok_or_else(|| ApiError::new(ErrorCode::Internal, "Choose a supported provider."))?;
    let name = match &req.name {
        Some(n) => clean_name(n)?,
        None => p.name.clone(),
    };
    let zones = match &req.zones {
        Some(z) => clean_zones(z)?,
        None => p.zones.clone(),
    };
    let config = req
        .config
        .clone()
        .map_or_else(|| p.config.clone(), object_or_empty);
    let credentials: Value = match &req.credentials {
        Some(c) => c.clone(),
        None => {
            let plain = state
                .keyring
                .decrypt(&acme::provider_context(p.org_id, p.id), &p.credentials)
                .await
                .map_err(CoreError::from)?;
            serde_json::from_slice(plain.expose()).unwrap_or(Value::Null)
        }
    };
    let spec = ProviderSpec {
        kind,
        config: config.clone(),
        credentials,
    };
    spec.validate()
        .map_err(|(f, m)| ApiError::invalid_field(f, "provider_invalid", m))?;
    check_provider_target(&state, owner, &spec).await?;
    let ct = match &req.credentials {
        Some(c) => {
            let bytes = Zeroizing::new(
                serde_json::to_vec(c)
                    .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?,
            );
            Some(
                state
                    .keyring
                    .encrypt(&acme::provider_context(p.org_id, p.id), &bytes)
                    .await
                    .map_err(CoreError::from)?,
            )
        }
        None => None,
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let updated = db::update_dns_provider(m.conn(), id, &name, &zones, &config, ct.as_deref())
        .await
        .map_err(|e| super::common::conflict_on_unique(e, "dns_provider", "name"))?
        .ok_or_else(|| not_found("dns_provider", id))?;
    m.commit(
        AuditEntry::new(
            "dns_provider.update",
            audit_target(owner, "dns_provider", id, &name),
        )
        .diff(
            Some(&json!({"name": p.name, "zones": p.zones, "config": p.config})),
            Some(&json!({"name": name, "zones": zones, "config": config})),
        )
        .metadata(json!({"credentials_changed": req.credentials.is_some()})),
    )
    .await?;
    let names = spec
        .credentials
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    Ok(Json(provider_view(&updated, names)))
}

/// Deletes a DNS provider (type its name to confirm). Certificates that
/// named it fall back to the choice by zone.
#[utoipa::path(
    delete, path = "/api/v1/dns-providers/{id}", tag = "certificates", operation_id = "deleteDnsProvider",
    params(("id" = Uuid, Path, description = "DNS provider ID")),
    request_body = ConfirmRequest,
    responses(
        (status = 204, description = "Deleted."),
        (status = 404, description = "No such provider (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<StatusCode, ApiError> {
    if let Some(c) = super::cloudflare::load(&state, &caller, id).await? {
        super::cloudflare::delete(&state, &caller, &c, &req.confirm, false).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let p = load_provider(&state, &caller, id).await?;
    check_confirm(&req.confirm, &p.name)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::delete_dns_provider(m.conn(), id).await?;
    m.commit(AuditEntry::new(
        "dns_provider.delete",
        audit_target(owner_of(p.org_id), "dns_provider", id, &p.name),
    ))
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Tests a DNS provider's credentials (lists the zones it sees; RFC 2136
/// adds and removes a `_kubeify-test` TXT record).
#[utoipa::path(
    post, path = "/api/v1/dns-providers/{id}/test", tag = "certificates", operation_id = "testDnsProvider",
    params(("id" = Uuid, Path, description = "DNS provider ID")),
    responses(
        (status = 200, description = "Result (also stored on the provider).", body = ProviderTestResult),
        (status = 404, description = "No such provider (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn test_provider(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ProviderTestResult>, ApiError> {
    if let Some(c) = super::cloudflare::load(&state, &caller, id).await? {
        let u = super::cloudflare::check_connection(&state, &caller, &c).await?;
        let ok = matches!(u.status.as_str(), "ok" | "limited");
        let names = crate::cloudflare::connections::zone_names(&u);
        let message = match (&u.last_check_error, ok) {
            (Some(e), _) => e.clone(),
            (None, true) if names.is_empty() => {
                "The token works but can’t access any domains.".to_owned()
            }
            (None, true) => format!(
                "The token works. Domains it can access: {}",
                names.join(", ")
            ),
            (None, false) => u.status.clone(),
        };
        return Ok(Json(ProviderTestResult { ok, message }));
    }
    let p = load_provider(&state, &caller, id).await?;
    let provider = acme::build_provider(&state, &acme::Dns01Source::Provider(p.clone()))
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(45), provider.test()).await;
    let (ok, message) = match outcome {
        Ok(Ok(m)) => (true, m),
        Ok(Err(e)) => (false, e.to_string()),
        Err(_) => (
            false,
            "The provider didn’t respond within 45 seconds. Try again.".to_owned(),
        ),
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_dns_provider_test(&mut *m.conn(), id, ok, (!ok).then_some(message.as_str())).await?;
    m.commit(
        AuditEntry::new(
            "dns_provider.test",
            audit_target(owner_of(p.org_id), "dns_provider", id, &p.name),
        )
        .metadata(json!({"ok": ok})),
    )
    .await?;
    Ok(Json(ProviderTestResult { ok, message }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_input() {
        assert_eq!(
            parse_domains(
                "d",
                &["App.Example.com".into(), "app.example.com".into()],
                true
            )
            .ok(),
            Some(vec!["app.example.com".to_owned()])
        );
        assert!(parse_domains("d", &[], true).is_err());
        assert!(parse_domains("d", &["localhost".into()], true).is_err());
        assert!(parse_domains("d", &["x.kubeify.internal".into()], true).is_err());
        assert!(parse_domains("d", &["*.example.com".into()], false).is_err());
        assert!(parse_domains("d", &["*.example.com".into()], true).is_ok());
        assert!(parse_hostnames(" a.example.com, ,b.example.com").is_ok_and(|v| v.len() == 2));
        assert!(parse_hostnames("").is_err());
        assert_eq!(provider_kinds().len(), 3);
    }
}
