//! Customer domains through Cloudflare for SaaS (decision n79): an app's
//! customers bring their own domains (`store.alice.test CNAME
//! shop.example.com`), Cloudflare issues their certificates, and Kubeify
//! routes them to the app.
//!
//! - `GET/PUT/DELETE /resources/{id}/custom-hostnames/settings`: switch
//!   customer domains on (choose the resource's own domain in a zone of a
//!   Cloudflare connection: the custom origin and CNAME target) or off;
//!   `POST …/settings/check` re-checks what the zone needs. Changing them
//!   needs `domain:manage` on the resource.
//! - `GET/POST /resources/{id}/custom-hostnames`, `GET/DELETE
//!   /custom-hostnames/{id}`, `POST /custom-hostnames/{id}/check`: the
//!   customer domains, with Cloudflare's statuses and the exact records the
//!   customer adds. They need `custom_hostname:manage` (reading also
//!   `resource:read`), so an app can manage its own customers' domains with
//!   a token limited to `custom_hostname:manage` on that one resource.

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, Permission};
use kubeify_core::routing::model::parse_hostname;
use kubeify_core::{Error as CoreError, ResourceId};
use kubeify_db::cloudflare::Connection;
use kubeify_db::custom_hostnames::{self as db, CustomHostname, Settings};
use kubeify_db::deploy::Resource;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::Fields;
use super::resources::{load_resource, resource_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::cloudflare::check::{Capability, Grant};
use crate::cloudflare::client::CfError;
use crate::cloudflare::connections::zone_of;
use crate::cloudflare::saas::{self, RegisterError, Registered, SetupProblem};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::routing::domains;
use crate::state::AppState;

const KIND: &str = "custom_hostname";
/// Longest a setup check started from the API waits for Cloudflare.
const SETUP_CHECK_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

fn rfc3339(t: Option<time::OffsetDateTime>) -> Option<String> {
    t.and_then(|t| {
        t.format(&time::format_description::well_known::Rfc3339)
            .ok()
    })
}

// ================================================================ views

/// A zone and domain customer domains can ride on.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomerDomainCandidate {
    /// Connection.
    pub connection_id: Uuid,
    /// Connection name.
    pub connection_name: String,
    /// Zone.
    pub zone_id: String,
    /// Zone name.
    pub zone_name: String,
    /// The resource's domain in that zone.
    pub origin_hostname: String,
    /// What the connection's last check found for custom hostnames on the
    /// zone: `granted`, `unavailable` (Cloudflare for SaaS not enabled),
    /// `denied`, `unknown`.
    pub custom_hostnames: Grant,
    /// The domain has an IP allowlist or a rate limit: with customer
    /// domains on, its edges also accept Cloudflare's shared origin-pull
    /// certificate, so those are only as strong as Cloudflare's shared
    /// trust (the dialog warns; `ip_restriction_warning` says why).
    pub ip_restricted: bool,
    /// The warning, in words (when `ip_restricted`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_restriction_warning: Option<String>,
}

/// Customer domains of a resource: on or off, where, and what is missing.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomHostnameSettingsView {
    /// Switched on.
    pub enabled: bool,
    /// Connection.
    pub connection_id: Option<Uuid>,
    /// Connection name.
    pub connection_name: Option<String>,
    /// Zone.
    pub zone_id: Option<String>,
    /// Zone name.
    pub zone_name: Option<String>,
    /// The resource's own domain: Cloudflare's custom origin for customer
    /// domains.
    pub origin_hostname: Option<String>,
    /// What customers point their CNAME at (the origin domain).
    pub cname_target: Option<String>,
    /// `ready`, `action_required` (see `problems`), `error` (Cloudflare
    /// could not be asked), `off`.
    pub status: String,
    /// What is missing, and where to fix it.
    pub problems: Vec<SetupProblem>,
    /// Last setup check.
    pub checked_at: Option<String>,
    /// Customer domains of this resource.
    pub count: i64,
    /// Most customer domains this resource may have.
    pub max_per_resource: u32,
    /// Customer domains of the organization.
    pub org_count: i64,
    /// Most customer domains of the organization.
    pub max_per_org: u32,
    /// Zones and domains it could be switched on with (callers with
    /// `domain:manage` only; empty otherwise).
    pub candidates: Vec<CustomerDomainCandidate>,
}

/// A DNS record (or HTTP token) the customer puts in place.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomerRecord {
    /// `CNAME`, `TXT` or `HTTP` (a file the customer serves).
    #[serde(rename = "type")]
    pub record_type: String,
    /// Record name (`HTTP`: the URL).
    pub name: String,
    /// Record value (`HTTP`: the body).
    pub value: String,
    /// `routing` (sends the traffic), `ownership` (proves the name is
    /// theirs before the switch), `certificate` (lets Cloudflare issue the
    /// certificate).
    pub purpose: String,
    /// Needed (false: optional, e.g. ownership before the CNAME switch).
    pub required: bool,
}

/// A customer domain.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomHostnameView {
    /// ID.
    pub id: Uuid,
    /// Resource (null: the resource is gone; removal at Cloudflare pending).
    pub resource_id: Option<Uuid>,
    /// The customer's host name.
    pub hostname: String,
    /// `pending` (validation or certificate under way), `active` (serving),
    /// `failed` (see `errors`), `deleting`, `conflict` (Cloudflare has a
    /// custom hostname of the name Kubeify did not create or cannot prove
    /// it created: see `conflict`).
    pub state: String,
    /// Cloudflare's hostname status (`pending`, `active`, `moved`,
    /// `blocked`, ...).
    pub status: Option<String>,
    /// Cloudflare's certificate status (`initializing`,
    /// `pending_validation`, `pending_issuance`, `active`, ...).
    pub ssl_status: Option<String>,
    /// Certificate validation: `http` (automatic once the CNAME is in
    /// place) or `txt` (a TXT record, so the certificate exists before the
    /// switch).
    pub certificate_validation: String,
    /// What the customer adds, in their DNS (or on their site for `HTTP`).
    pub records: Vec<CustomerRecord>,
    /// Cloudflare's validation errors.
    pub errors: Vec<String>,
    /// The last failed call to Cloudflare, if the last one failed.
    pub last_error: Option<String>,
    /// Certificate expiry.
    pub certificate_expires_at: Option<String>,
    /// Created.
    pub created_at: String,
    /// When it became active.
    pub activated_at: Option<String>,
    /// Last time Kubeify asked Cloudflare.
    pub last_checked_at: Option<String>,
    /// Next time Kubeify asks.
    pub next_check_at: String,
    /// A conflict: what Kubeify found (state `conflict`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<CustomHostnameConflict>,
    /// Kubeify's `ssl: full` exception for this customer domain only:
    /// `none`, `on` (Cloudflare refused Full (strict) with its own 526 on
    /// two checks at least 10 minutes apart), `declined` (removed by the
    /// owner; not added again by itself).
    pub ssl_exception: String,
    /// The end-to-end check through Cloudflare (active ones).
    pub check: CustomHostnameCheck,
    /// Removal at Cloudflare failing (state `deleting`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<CustomHostnameCleanup>,
}

/// A customer domain's conflict: Cloudflare has a custom hostname of the
/// name whose ID Cloudflare never returned to Kubeify's own create, so only
/// the owner can say whether it is the app's (Sol H5).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomHostnameConflict {
    /// `existing` (Cloudflare had it before Kubeify asked) or `unproven`
    /// (found after a create of Kubeify's that got no clear answer, or was
    /// refused as a duplicate).
    pub reason: String,
    /// Cloudflare's ID of the custom hostname found: what "This is ours"
    /// adopts (send it back to confirm).
    pub cloudflare_id: Option<String>,
    /// What Cloudflare reported of it, to compare with this app's.
    pub candidate: Option<CustomHostnameCandidate>,
    /// `true`: the customer domain is being removed (state `deleting`):
    /// "This is ours" removes the custom hostname found at Cloudflare,
    /// "Not ours" forgets the customer domain here.
    pub removal: bool,
}

/// A custom hostname a conflict found, as Cloudflare reported it.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct CustomHostnameCandidate {
    /// Cloudflare's ID.
    pub id: Option<String>,
    /// Its custom origin (this app's would be the origin domain).
    pub custom_origin_server: Option<String>,
    /// Its custom origin SNI (Kubeify never sets one).
    pub custom_origin_sni: Option<String>,
    /// Certificate validation (`http` or `txt`).
    pub certificate_validation: Option<String>,
    /// Minimum TLS version (Kubeify asks for 1.2).
    pub min_tls_version: Option<String>,
    /// When Cloudflare created it.
    pub created_at: Option<String>,
    /// Cloudflare's status.
    pub status: Option<String>,
}

fn candidate_view(v: &serde_json::Value) -> CustomHostnameCandidate {
    let f = |k: &str| v[k].as_str().map(str::to_owned);
    CustomHostnameCandidate {
        id: f("id"),
        custom_origin_server: f("custom_origin_server"),
        custom_origin_sni: f("custom_origin_sni"),
        certificate_validation: f("certificate_validation"),
        min_tls_version: f("min_tls_version"),
        created_at: f("created_at"),
        status: f("status"),
    }
}

/// Whether a customer domain being removed waits for the owner: Cloudflare
/// has a custom hostname of the name Kubeify cannot tell is its own.
fn unproven_removal(h: &CustomHostname) -> bool {
    h.state == "deleting" && h.cf_id.is_none() && h.cleanup_blocked.as_deref() == Some("unproven")
}

/// A customer domain's end-to-end check.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomHostnameCheck {
    /// `reached`, `cloudflare_526`, `edge_error`, `not_through` (null:
    /// not checked yet).
    pub result: Option<String>,
    /// In words.
    pub detail: Option<String>,
    /// Last check.
    pub checked_at: Option<String>,
    /// Last check that reached the app.
    pub verified_at: Option<String>,
}

/// A customer domain's failing removal.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomHostnameCleanup {
    /// Failing since.
    pub failing_since: Option<String>,
    /// `auth` (the token is refused) or `zone_gone` (the zone is not in
    /// the account any more): it cannot succeed as things stand; the
    /// connection or organization can then be deleted with
    /// `leave_at_cloudflare` (listed, audited).
    pub blocked: Option<String>,
}

fn records(h: &CustomHostname, cname_target: Option<&str>) -> Vec<CustomerRecord> {
    let mut out = Vec::new();
    if let Some(t) = cname_target {
        out.push(CustomerRecord {
            record_type: "CNAME".into(),
            name: h.hostname.clone(),
            value: t.to_owned(),
            purpose: "routing".into(),
            required: true,
        });
    }
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().map(str::to_owned);
    if let (Some(n), Some(v)) = (s(&h.ownership, "txt_name"), s(&h.ownership, "txt_value")) {
        out.push(CustomerRecord {
            record_type: "TXT".into(),
            name: n,
            value: v,
            purpose: "ownership".into(),
            required: false,
        });
    }
    if let Some(list) = h.ssl_records.as_array() {
        for r in list {
            if let (Some(n), Some(v)) = (s(r, "txt_name"), s(r, "txt_value")) {
                out.push(CustomerRecord {
                    record_type: "TXT".into(),
                    name: n,
                    value: v,
                    purpose: "certificate".into(),
                    required: h.ssl_method == "txt",
                });
            } else if let (Some(n), Some(v)) = (s(r, "cname"), s(r, "cname_target")) {
                out.push(CustomerRecord {
                    record_type: "CNAME".into(),
                    name: n,
                    value: v,
                    purpose: "certificate".into(),
                    required: true,
                });
            }
        }
    }
    out
}

fn view(h: &CustomHostname, cname_target: Option<&str>) -> CustomHostnameView {
    CustomHostnameView {
        id: h.id,
        resource_id: h.resource_id.map(|r| r.as_uuid()),
        hostname: h.hostname.clone(),
        state: h.state.clone(),
        status: h.cf_status.clone(),
        ssl_status: h.ssl_status.clone(),
        certificate_validation: h.ssl_method.clone(),
        records: records(h, cname_target),
        errors: h.errors.clone(),
        last_error: h.last_error.clone(),
        certificate_expires_at: rfc3339(h.ssl_expires_at),
        created_at: rfc3339(Some(h.created_at)).unwrap_or_default(),
        activated_at: rfc3339(h.activated_at),
        last_checked_at: rfc3339(h.last_checked_at),
        next_check_at: rfc3339(Some(h.next_check_at)).unwrap_or_default(),
        conflict: (h.state == "conflict" || unproven_removal(h)).then(|| CustomHostnameConflict {
            reason: if unproven_removal(h) {
                "unproven".into()
            } else {
                h.conflict_reason
                    .clone()
                    .unwrap_or_else(|| "existing".into())
            },
            cloudflare_id: h.conflict_cf_id.clone(),
            candidate: h.conflict_candidate.as_ref().map(candidate_view),
            removal: h.state == "deleting",
        }),
        ssl_exception: h.ssl_exception.clone(),
        check: CustomHostnameCheck {
            result: h.probe_result.clone(),
            detail: h.probe_detail.clone(),
            checked_at: rfc3339(h.probe_at),
            verified_at: rfc3339(h.tls_verified_at),
        },
        cleanup: (h.state == "deleting" && h.cleanup_failing_since.is_some()).then(|| {
            CustomHostnameCleanup {
                failing_since: rfc3339(h.cleanup_failing_since),
                blocked: h.cleanup_blocked.clone(),
            }
        }),
    }
}

fn audit_target(h: &CustomHostname, r: &Resource) -> AuditTarget {
    AuditTarget::org(h.org_id, KIND, h.id, &h.hostname)
        .in_project(r.project_id)
        .in_environment(r.environment_id)
}

fn resource_audit(r: &Resource) -> AuditTarget {
    AuditTarget::org(r.org_id, "resource", r.id, &r.name)
        .in_project(r.project_id)
        .in_environment(r.environment_id)
}

// ================================================================ access

/// Loads a resource the caller may manage customer domains of
/// (`write`: `custom_hostname:manage`; else that or `resource:read`).
async fn load_for(
    state: &AppState,
    caller: &Caller,
    id: ResourceId,
    write: bool,
) -> Result<Resource, ApiError> {
    let r = load_resource(state, caller, id, false).await?;
    let target = resource_target(&r);
    if write {
        caller.authorize(Permission::CustomHostnameManage, &target)?;
    } else if caller
        .authorize(Permission::CustomHostnameManage, &target)
        .is_err()
    {
        caller.authorize(Permission::ResourceRead, &target)?;
    }
    Ok(r)
}

async fn load_hostname(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    write: bool,
) -> Result<(CustomHostname, Resource), ApiError> {
    let h = db::get(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(KIND, id))?;
    let Some(resource) = h.resource_id else {
        return Err(not_found(KIND, id));
    };
    let r = load_for(state, caller, resource, write)
        .await
        .map_err(|e| {
            if e.status() == StatusCode::NOT_FOUND {
                not_found(KIND, id)
            } else {
                e
            }
        })?;
    Ok((h, r))
}

/// The connections the caller may use for the resource's customer domains:
/// the resource's org's, and the instance's for instance admins. On an
/// instance with a single organization (the rule n78 applies to its DNS
/// names and certificates) the instance's connections also serve that
/// organization's members for the zones its own connections do not hold.
async fn usable_connections(
    state: &AppState,
    caller: &Caller,
    r: &Resource,
) -> Result<Vec<Connection>, ApiError> {
    let mut out = kubeify_db::cloudflare::list_connections(&state.pool, Some(r.org_id)).await?;
    let instance = kubeify_db::cloudflare::list_connections(&state.pool, None).await?;
    if caller
        .authorize_instance(InstancePermission::Settings)
        .is_ok()
    {
        out.extend(instance);
    } else if crate::cloudflare::dns::single_org(&state.pool).await? {
        let own: Vec<String> = out
            .iter()
            .flat_map(|c| crate::cloudflare::check::parse_zones(&c.zones))
            .map(|z| z.id)
            .filter(|id| !id.is_empty())
            .collect();
        for c in instance {
            let zones = crate::cloudflare::check::parse_zones(&c.zones);
            if zones
                .iter()
                .any(|z| !z.id.is_empty() && !own.contains(&z.id))
            {
                out.push(c);
            }
        }
    }
    Ok(out)
}

/// Whether `zone_id` may be used through `c` by this caller (see
/// [`usable_connections`]: an instance connection serves a single
/// organization's members only for zones its own connections lack).
fn zone_usable(c: &Connection, own: &[Connection], zone_id: &str, admin: bool) -> bool {
    c.org_id.is_some()
        || admin
        || !own
            .iter()
            .filter(|o| o.org_id.is_some())
            .flat_map(|o| crate::cloudflare::check::parse_zones(&o.zones))
            .any(|z| z.id == zone_id)
}

/// Domains of the resource customer domains can ride on: exact names
/// routed at `/` (all paths), not previews.
fn origin_candidates(domains: &[kubeify_db::routing::Domain]) -> Vec<&kubeify_db::routing::Domain> {
    domains
        .iter()
        .filter(|d| d.path_prefix == "/" && !d.hostname.starts_with("*.") && d.kind != "preview")
        // Cloudflare cannot reach a Tailscale-only domain (decision n94).
        .filter(|d| !d.tailscale())
        .collect()
}

async fn settings_view(
    state: &AppState,
    caller: &Caller,
    r: &Resource,
    s: Option<&Settings>,
) -> Result<CustomHostnameSettingsView, ApiError> {
    let (count, org_count) = db::counts(&state.pool, r.id, r.org_id).await?;
    let can_manage = caller
        .authorize(Permission::DomainManage, &resource_target(r))
        .is_ok();
    let mut candidates = Vec::new();
    if can_manage {
        let doms = kubeify_db::routing::list_for_resource(&state.pool, r.id).await?;
        let conns = usable_connections(state, caller, r).await?;
        let admin = caller
            .authorize_instance(InstancePermission::Settings)
            .is_ok();
        for d in origin_candidates(&doms) {
            for c in &conns {
                if let Some(z) = zone_of(c, &d.hostname)
                    && !z.id.is_empty()
                    && z.name != d.hostname
                    && zone_usable(c, &conns, &z.id, admin)
                {
                    candidates.push(CustomerDomainCandidate {
                        connection_id: c.id,
                        connection_name: c.name.clone(),
                        zone_id: z.id.clone(),
                        zone_name: z.name.clone(),
                        origin_hostname: d.hostname.clone(),
                        custom_hostnames: z.grant(Capability::CustomHostnames),
                        ip_restricted: saas::ip_restricted(d),
                        ip_restriction_warning: saas::ip_restricted(d)
                            .then(|| saas::restriction_warning(&d.hostname)),
                    });
                }
            }
        }
    }
    let cfg = &state.config.cloudflare;
    let Some(s) = s else {
        return Ok(CustomHostnameSettingsView {
            enabled: false,
            connection_id: None,
            connection_name: None,
            zone_id: None,
            zone_name: None,
            origin_hostname: None,
            cname_target: None,
            status: "off".into(),
            problems: Vec::new(),
            checked_at: None,
            count,
            max_per_resource: cfg.custom_hostnames_per_resource,
            org_count,
            max_per_org: cfg.custom_hostnames_per_org,
            candidates,
        });
    };
    let conn = kubeify_db::cloudflare::get_connection(&state.pool, s.connection_id).await?;
    Ok(CustomHostnameSettingsView {
        enabled: true,
        connection_id: Some(s.connection_id),
        connection_name: conn.map(|c| c.name),
        zone_id: Some(s.zone_id.clone()),
        zone_name: Some(s.zone_name.clone()),
        origin_hostname: Some(s.origin_hostname.clone()),
        cname_target: Some(s.origin_hostname.clone()),
        status: s.status.clone(),
        problems: serde_json::from_value(s.problems.clone()).unwrap_or_default(),
        checked_at: rfc3339(s.checked_at),
        count,
        max_per_resource: cfg.custom_hostnames_per_resource,
        org_count,
        max_per_org: cfg.custom_hostnames_per_org,
        candidates,
    })
}

/// Runs the setup check, bounded (the background job finishes a slow one),
/// under the Cloudflare writers' fence (Sol r4 H10: it may set the zone's
/// fallback origin).
async fn check_setup_bounded(state: &AppState, s: &Settings) {
    match tokio::time::timeout(
        SETUP_CHECK_BUDGET,
        saas::fenced(state, saas::check_setup(state, s)),
    )
    .await
    {
        Ok(Ok(Ok(_))) => {}
        Ok(Ok(Err(e)) | Err(e)) => {
            tracing::warn!(resource = %s.resource_id, error = %e, "customer domains setup check failed")
        }
        Err(_) => {
            tracing::info!(resource = %s.resource_id, "customer domains setup check continues in the background")
        }
    }
}

// ============================================================== settings

/// Customer domains of a resource: on or off, and what is missing.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/custom-hostnames/settings", tag = "routing",
    operation_id = "getCustomHostnameSettings",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Settings.", body = CustomHostnameSettingsView),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<CustomHostnameSettingsView>, ApiError> {
    let r = load_for(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    let s = db::get_settings(&state.pool, r.id).await?;
    Ok(Json(settings_view(&state, &caller, &r, s.as_ref()).await?))
}

/// Switch customer domains on.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CustomHostnameSettingsRequest {
    /// A Cloudflare connection of the resource's org (or of the instance,
    /// for instance admins).
    pub connection_id: Uuid,
    /// One of the resource's own domains (exact name, routed at `/`) in a
    /// zone of that connection: Cloudflare's custom origin for customer
    /// domains and the CNAME target customers use. It must be a proxied
    /// record in the zone.
    pub origin_hostname: String,
}

/// Switches customer domains on (or moves them to another of the
/// resource's domains in the same zone) and checks the zone: Kubeify sets
/// a fallback origin where none exists and reports what only the owner can
/// do in Cloudflare (enable Cloudflare for SaaS, proxy the origin record).
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/custom-hostnames/settings", tag = "routing",
    operation_id = "setCustomHostnameSettings",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = CustomHostnameSettingsRequest,
    responses(
        (status = 200, description = "On; `status`/`problems` say what is missing.", body = CustomHostnameSettingsView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Customer domains exist in another zone, the resource cannot have them (database, Kubernetes, a Tailscale-only project: `project_tailscale_only`), or the origin domain's Cloudflare proxy is switched off.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (unknown connection, domain not the resource's or not in the zone).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn put_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CustomHostnameSettingsRequest>,
) -> Result<Json<CustomHostnameSettingsView>, ApiError> {
    let r = load_resource(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    caller.authorize(Permission::DomainManage, &resource_target(&r))?;
    if !matches!(r.kind.as_str(), "app" | "service") {
        return Err(CoreError::Conflict(format!(
            "Choose an app or background service for customer domains. This type doesn’t support them ({}).",
            r.kind
        ))
        .into());
    }
    if kubeify_db::clusters::environment_cluster(&state.pool, r.environment_id)
        .await?
        .is_some()
    {
        return Err(CoreError::Conflict(
            "Kubernetes environments don’t support customer domains yet.".into(),
        )
        .into());
    }
    let origin = req
        .origin_hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let mut fields = Fields::default();
    let conns = usable_connections(&state, &caller, &r).await?;
    let conn = conns.iter().find(|c| c.id == req.connection_id);
    if conn.is_none() {
        fields.push(
            "connection_id",
            "not_found",
            "Choose a Cloudflare connection from this organization.",
        );
    }
    let doms = kubeify_db::routing::list_for_resource(&state.pool, r.id).await?;
    if !origin_candidates(&doms)
        .iter()
        .any(|d| d.hostname == origin)
    {
        fields.push(
            "origin_hostname",
            "not_a_domain",
            "Choose one of this resource’s domains with an exact name and the path /.",
        );
    }
    let admin = caller
        .authorize_instance(InstancePermission::Settings)
        .is_ok();
    let zone = conn
        .and_then(|c| zone_of(c, &origin))
        .filter(|z| conn.is_some_and(|c| zone_usable(c, &conns, &z.id, admin)));
    if conn.is_some() && zone.as_ref().is_none_or(|z| z.id.is_empty()) {
        fields.push(
            "origin_hostname",
            "not_in_zone",
            "The token can’t access a Cloudflare zone for this address. Check its permissions.",
        );
    }
    if zone.as_ref().is_some_and(|z| z.name == origin) {
        fields.push(
            "origin_hostname",
            "zone_apex",
            "Choose a subdomain for the server address instead of the main domain.",
        );
    }
    fields.finish()?;
    let (Some(conn), Some(zone)) = (conn, zone) else {
        return Err(CoreError::Conflict("no zone".into()).into());
    };
    // Cloudflare only sends customer domains to a proxied origin: a domain
    // whose Cloudflare proxy is switched off (n78) cannot be it.
    if let Some(d) = origin_candidates(&doms)
        .iter()
        .find(|d| d.hostname == origin)
        && kubeify_db::cloudflare_dns::domain_proxied(&state.pool, d.id).await? == Some(false)
    {
        return Err(CoreError::Conflict(format!(
            "Turn on Cloudflare for {origin} first (Automatic or On). Cloudflare only forwards customer domains to addresses that use its network."
        ))
        .into());
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Customer domains open the app to the internet (n94): not in a
    // Tailscale-only project, nor through a domain that just became one
    // (its write holds the name's lock).
    crate::tailscale::guard(
        m.conn(),
        r.project_id,
        crate::tailscale::OpeningKind::CustomerDomain,
        "Customer domains can’t be used here.",
    )
    .await?;
    kubeify_db::routing::lock_hostname(m.conn(), &origin).await?;
    if kubeify_db::routing::by_hostname(&mut *m.conn(), &origin)
        .await?
        .iter()
        .any(kubeify_db::routing::Domain::tailscale)
    {
        return Err(ApiError::invalid_field(
            "origin_hostname",
            "tailscale_only",
            "This domain is Tailscale only, so Cloudflare can’t reach it. Choose a public one.",
        ));
    }
    let before = db::get_settings(&mut *m.conn(), r.id).await?;
    if let Some(b) = &before
        && b.zone_id != zone.id
        && db::counts(&mut *m.conn(), r.id, r.org_id).await?.0 > 0
    {
        return Err(CoreError::Conflict(format!(
            "Remove the customer domains from {} before moving to another zone.",
            b.zone_name
        ))
        .into());
    }
    if let Some(b) = &before
        && b.origin_hostname != origin
        && db::counts(&mut *m.conn(), r.id, r.org_id).await?.0 > 0
    {
        return Err(CoreError::Conflict(format!(
            "Remove the customer domains that use {} before choosing another address.",
            b.origin_hostname
        ))
        .into());
    }
    let s = db::upsert_settings(
        m.conn(),
        &db::NewSettings {
            resource_id: r.id,
            org_id: r.org_id,
            connection_id: conn.id,
            zone_id: &zone.id,
            zone_name: &zone.name,
            origin_hostname: &origin,
            created_by: caller.user_id(),
            // An instance admin choosing an instance connection delegates
            // it explicitly (it keeps serving the resource when the
            // instance gets more organizations).
            delegated: admin && conn.org_id.is_none(),
        },
    )
    .await?;
    m.commit(
        AuditEntry::new("custom_hostnames.enable", resource_audit(&r))
            .diff(
                before
                    .as_ref()
                    .map(|b| {
                        json!({"connection_id": b.connection_id, "zone": b.zone_name,
                               "origin_hostname": b.origin_hostname})
                    })
                    .as_ref(),
                Some(&json!({"connection_id": conn.id, "zone": zone.name,
                             "origin_hostname": origin,
                             "delegated": admin && conn.org_id.is_none()})),
            )
            .metadata(json!({"resource_id": r.id})),
    )
    .await?;
    // The origin's record turns proxied under `auto` (n78).
    crate::cloudflare::dns::changed(&state);
    check_setup_bounded(&state, &s).await;
    saas::kick_resource(&state, r.id).await;
    let s = db::get_settings(&state.pool, r.id).await?;
    Ok(Json(settings_view(&state, &caller, &r, s.as_ref()).await?))
}

/// Switches customer domains off: every customer domain is removed at
/// Cloudflare (in the background) and stops routing at once.
#[utoipa::path(
    delete, path = "/api/v1/resources/{resource_id}/custom-hostnames/settings", tag = "routing",
    operation_id = "disableCustomHostnames",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 204, description = "Off."),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access), or not on.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let r = load_resource(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    caller.authorize(Permission::DomainManage, &resource_target(&r))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let Some(before) = db::get_settings(&mut *m.conn(), r.id).await? else {
        return Err(not_found("customer domain settings", r.id));
    };
    let removed = saas::disable(m.conn(), r.id).await?;
    m.commit(
        AuditEntry::new("custom_hostnames.disable", resource_audit(&r))
            .diff(
                Some(&json!({"zone": before.zone_name, "origin_hostname": before.origin_hostname})),
                None::<&serde_json::Value>,
            )
            .metadata(json!({"resource_id": r.id, "removed": removed})),
    )
    .await?;
    saas::wake();
    crate::cloudflare::dns::changed(&state);
    saas::kick_resource(&state, r.id).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Checks the zone's setup again now (after fixing something in
/// Cloudflare).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/custom-hostnames/settings/check", tag = "routing",
    operation_id = "checkCustomHostnameSettings",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Checked.", body = CustomHostnameSettingsView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access), or not on.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<CustomHostnameSettingsView>, ApiError> {
    let r = load_resource(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    caller.authorize(Permission::DomainManage, &resource_target(&r))?;
    let Some(s) = db::get_settings(&state.pool, r.id).await? else {
        return Err(not_found("customer domain settings", r.id));
    };
    check_setup_bounded(&state, &s).await;
    let s = db::get_settings(&state.pool, r.id).await?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new("custom_hostnames.check", resource_audit(&r))
            .metadata(json!({"resource_id": r.id, "status": s.as_ref().map(|s| s.status.clone())})),
    )
    .await?;
    Ok(Json(settings_view(&state, &caller, &r, s.as_ref()).await?))
}

// ============================================================ hostnames

/// A resource's customer domains.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CustomHostnameList {
    /// Customer domains, newest first.
    pub items: Vec<CustomHostnameView>,
    /// What customers point their CNAME at (null: customer domains off).
    pub cname_target: Option<String>,
}

/// A resource's customer domains with Cloudflare's statuses and the
/// records each customer adds.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/custom-hostnames", tag = "routing",
    operation_id = "listCustomHostnames",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Customer domains.", body = CustomHostnameList),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<CustomHostnameList>, ApiError> {
    let r = load_for(&state, &caller, ResourceId::from_uuid(resource_id), false).await?;
    let s = db::get_settings(&state.pool, r.id).await?;
    let target = s.as_ref().map(|s| s.origin_hostname.as_str());
    let items = db::list_for_resource(&state.pool, r.id)
        .await?
        .iter()
        .map(|h| view(h, target))
        .collect();
    Ok(Json(CustomHostnameList {
        items,
        cname_target: target.map(str::to_owned),
    }))
}

/// Add a customer domain.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateCustomHostname {
    /// The customer's host name (`store.alice.test`; no wildcards, not in
    /// the resource's own zone).
    pub hostname: String,
    /// `http` (default: automatic once the customer's CNAME is in place) or
    /// `txt` (the customer adds a TXT record, so the certificate exists
    /// before they switch the CNAME).
    #[serde(default)]
    pub certificate_validation: Option<String>,
}

fn cf_error(e: CfError) -> ApiError {
    match e {
        CfError::Conflict(errs) => CoreError::Conflict(format!(
            "Cloudflare already has this customer domain. Details: {errs}"
        ))
        .into(),
        CfError::Invalid { errors, .. } => CoreError::Conflict(format!(
            "Cloudflare rejected this customer domain. Details: {errors}"
        ))
        .into(),
        CfError::Forbidden(errs) | CfError::Auth(errs) => CoreError::Conflict(format!(
            "Cloudflare refused the request. Check that Cloudflare for SaaS is on and that the token can manage custom hostnames. Details: {errs}"
        ))
        .into(),
        other => CoreError::Unavailable(format!("Cloudflare: {other}")).into(),
    }
}

/// Adds a customer domain: Kubeify creates the custom hostname at
/// Cloudflare (custom origin = the resource's origin domain) and answers
/// with the records the customer adds. It routes once Cloudflare accepted
/// it; Cloudflare sends traffic once the customer's CNAME is in place and
/// the certificate is issued.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/custom-hostnames", tag = "routing",
    operation_id = "createCustomHostname",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = CreateCustomHostname,
    responses(
        (status = 201, description = "Created at Cloudflare.", body = CustomHostnameView),
        (status = 202, description = "Cloudflare's answer was unclear (unreachable, a server error) or Kubeify failed after it: kept as `pending` with `last_error`; Kubeify finds out in the background (adopting only a custom hostname it created).", body = CustomHostnameView),
        (status = 403, description = "Missing custom_hostname:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Customer domains are off; the name is taken (another customer domain, a domain, the panel, an instance base, another org's wildcard); a cap is reached; Cloudflare refused it, or already has a custom hostname of that name Kubeify did not create (left alone).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid host name.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateCustomHostname>,
) -> Result<(StatusCode, Json<CustomHostnameView>), ApiError> {
    let r = load_for(&state, &caller, ResourceId::from_uuid(resource_id), true).await?;
    let Some(s) = db::get_settings(&state.pool, r.id).await? else {
        return Err(CoreError::Conflict(
            "Turn on customer domains for this resource first.".into(),
        )
        .into());
    };
    let mut fields = Fields::default();
    let method = req.certificate_validation.as_deref().unwrap_or("http");
    if !matches!(method, "http" | "txt") {
        fields.push(
            "certificate_validation",
            "invalid",
            "Choose verification by web request or by TXT record at your domain provider.",
        );
    }
    let name = match parse_hostname(&req.hostname) {
        Ok(d) => {
            let n = d.as_str().to_owned();
            if n.starts_with("*.") {
                fields.push(
                    "hostname",
                    "wildcard",
                    "Wildcards require Cloudflare Enterprise. Add each domain separately.",
                );
            }
            if n == s.zone_name || n.ends_with(&format!(".{}", s.zone_name)) {
                fields.push(
                    "hostname",
                    "own_zone",
                    format!(
                        "You already own this zone ({}). Add the address as a regular domain instead.",
                        s.zone_name
                    ),
                );
            }
            if n.ends_with(".sslip.io") || n.ends_with(".nip.io") {
                fields.push("hostname", "invalid", "Enter a domain your customer owns.");
            }
            n
        }
        Err((code, msg)) => {
            fields.push("hostname", &code, msg);
            String::new()
        }
    };
    fields.finish()?;
    // The connection must still serve this organization for new customer
    // domains (decision N of review round 2; existing ones keep working).
    if let Err(why) = saas::eligible(&state, &s).await? {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "Kubeify can’t add customer domains right now. Details: {why}"
            )),
            "connection_not_eligible",
        ));
    }
    let cfg = &state.config.cloudflare;
    let id = Uuid::now_v7();
    // The lease of this request's create: the sync job leaves the row alone
    // until it ends (one operation per customer domain at a time).
    let token = Uuid::new_v4();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // The same locks as domain writes: a domain and a customer domain of
    // one name cannot both pass.
    let mut locks: Vec<String> = std::iter::once(name.clone())
        .chain(domains::covering_wildcard(&name))
        .collect();
    locks.sort_unstable();
    for n in &locks {
        kubeify_db::routing::lock_hostname(m.conn(), n).await?;
    }
    let (count, org_count) = db::counts(&mut *m.conn(), r.id, r.org_id).await?;
    if count >= i64::from(cfg.custom_hostnames_per_resource) {
        return Err(CoreError::Conflict(format!(
            "This resource has reached its limit of {count} customer domains."
        ))
        .into());
    }
    if org_count >= i64::from(cfg.custom_hostnames_per_org) {
        return Err(CoreError::Conflict(format!(
            "This organization has reached its limit of {org_count} customer domains."
        ))
        .into());
    }
    if let Some(other) = db::by_hostname(&mut *m.conn(), &name).await? {
        return Err(CoreError::Conflict(if other.org_id == r.org_id {
            format!("“{name}” is already a customer domain.")
        } else {
            format!("“{name}” is already in use.")
        })
        .into());
    }
    if !kubeify_db::routing::by_hostname(&mut *m.conn(), &name)
        .await?
        .is_empty()
        || !kubeify_db::routing::alias_owners(&mut *m.conn(), &name)
            .await?
            .is_empty()
    {
        return Err(CoreError::Conflict(format!(
            "“{name}” is already a regular domain. Remove it first to use it as a customer domain."
        ))
        .into());
    }
    let settings = kubeify_db::routing::settings(&mut *m.conn()).await?;
    let public_host = crate::routing::public_base_host(&state);
    domains::check_ownership(m.conn(), r.org_id, &name, &settings, public_host.as_deref()).await?;
    let row = db::insert(
        m.conn(),
        &db::NewCustomHostname {
            id,
            org_id: r.org_id,
            resource_id: r.id,
            connection_id: s.connection_id,
            zone_id: &s.zone_id,
            hostname: &name,
            ssl_method: method,
            created_by: caller.user_id(),
            op_token: token,
            lease_secs: saas::LEASE.as_secs_f64(),
        },
    )
    .await
    .map_err(|e| {
        if e.unique_violation().is_some() {
            ApiError::from(CoreError::Conflict(format!("“{name}” is already in use.")))
        } else {
            e.into()
        }
    })?;
    m.commit(
        AuditEntry::new("custom_hostname.create", audit_target(&row, &r)).metadata(
            json!({"resource_id": r.id, "certificate_validation": method,
                             "zone": s.zone_name, "origin_hostname": s.origin_hostname}),
        ),
    )
    .await?;
    // Under the Cloudflare writers' fence (Sol r4 H10).
    let outcome = tokio::time::timeout(
        saas::OP_BUDGET,
        saas::fenced(&state, saas::register(&state, &s, &row, token)),
    )
    .await
    .unwrap_or_else(|_| {
        Ok(Err(RegisterError::Cf(CfError::Network(
            "Cloudflare didn’t respond in time. Try again.".into(),
        ))))
    })
    .unwrap_or_else(|e| Err(RegisterError::Core(e)));
    let created = match outcome {
        Ok(Registered::Created(h)) => {
            db::release(&state.pool, row.id, token).await?;
            *h
        }
        Ok(Registered::Existing) => {
            // Someone else's custom hostname of that name, there before
            // Kubeify asked: left alone, and nothing of Kubeify's there.
            db::delete_refused(&state.pool, row.id, token).await?;
            return Err(CoreError::Conflict(format!(
                "Someone else set up “{name}” in Cloudflare. Remove that custom hostname there before adding it here."
            ))
            .into());
        }
        Ok(Registered::Unproven(h)) => {
            // Found after an unclear answer, not matching Kubeify's request
            // exactly: kept as a conflict for the owner to decide.
            db::release(&state.pool, row.id, token).await?;
            return Ok((
                StatusCode::ACCEPTED,
                Json(view(&h, Some(&s.origin_hostname))),
            ));
        }
        Err(e) if e.unclear() => {
            // Cloudflare may have created it: the row stays (not routed
            // until Cloudflare's ID is known) and the sync job finds out,
            // adopting only what Kubeify proves it created.
            let msg = e.to_string().chars().take(500).collect::<String>();
            db::record_failure(
                &state.pool,
                row.id,
                &msg,
                1,
                time::OffsetDateTime::now_utc()
                    + state.config.cloudflare.custom_hostnames_poll_interval,
            )
            .await?;
            db::release(&state.pool, row.id, token).await?;
            saas::wake();
            let h = db::get(&state.pool, row.id).await?.unwrap_or(row);
            return Ok((
                StatusCode::ACCEPTED,
                Json(view(&h, Some(&s.origin_hostname))),
            ));
        }
        Err(e) => {
            // Cloudflare refused this request (the only one): nothing
            // there. Removed only while this request still holds the row.
            if !db::delete_refused(&state.pool, row.id, token).await? {
                db::release(&state.pool, row.id, token).await?;
            }
            return Err(match e {
                RegisterError::Cf(cf) => cf_error(cf),
                RegisterError::Core(c) => c.into(),
            });
        }
    };
    saas::kick_resource(&state, r.id).await;
    Ok((
        StatusCode::CREATED,
        Json(view(&created, Some(&s.origin_hostname))),
    ))
}

/// One customer domain.
#[utoipa::path(
    get, path = "/api/v1/custom-hostnames/{id}", tag = "routing", operation_id = "getCustomHostname",
    params(("id" = Uuid, Path, description = "Customer domain ID")),
    responses(
        (status = 200, description = "The customer domain.", body = CustomHostnameView),
        (status = 404, description = "No such customer domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CustomHostnameView>, ApiError> {
    let (h, r) = load_hostname(&state, &caller, id, false).await?;
    let s = db::get_settings(&state.pool, r.id).await?;
    Ok(Json(view(
        &h,
        s.as_ref().map(|s| s.origin_hostname.as_str()),
    )))
}

/// Removes a customer domain: it stops routing at once and is removed at
/// Cloudflare in the background.
#[utoipa::path(
    delete, path = "/api/v1/custom-hostnames/{id}", tag = "routing", operation_id = "deleteCustomHostname",
    params(("id" = Uuid, Path, description = "Customer domain ID")),
    responses(
        (status = 204, description = "Removed."),
        (status = 403, description = "Missing custom_hostname:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such customer domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (h, r) = load_hostname(&state, &caller, id, true).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::mark_deleting(m.conn(), h.id).await? {
        return Err(not_found(KIND, id));
    }
    m.commit(
        AuditEntry::new("custom_hostname.delete", audit_target(&h, &r))
            .metadata(json!({"resource_id": r.id, "status": h.cf_status})),
    )
    .await?;
    saas::wake();
    saas::kick_resource(&state, r.id).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Asks Cloudflare about a customer domain now (after the customer changed
/// their DNS) and restarts the polling backoff.
#[utoipa::path(
    post, path = "/api/v1/custom-hostnames/{id}/check", tag = "routing", operation_id = "checkCustomHostname",
    params(("id" = Uuid, Path, description = "Customer domain ID")),
    responses(
        (status = 200, description = "Checked (or queued, when Cloudflare is slow).", body = CustomHostnameView),
        (status = 403, description = "Missing custom_hostname:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such customer domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CustomHostnameView>, ApiError> {
    let (h, r) = load_hostname(&state, &caller, id, true).await?;
    if h.state != "deleting" {
        db::poll_now(&state.pool, h.id).await?;
        // Under the Cloudflare writers' fence (Sol r4 H10).
        match tokio::time::timeout(
            SETUP_CHECK_BUDGET,
            saas::fenced(&state, saas::poll_one(&state, h.id)),
        )
        .await
        {
            Ok(Ok(Ok(true))) => {}
            // Slow, or another operation holds it: the sync job goes on.
            Ok(Ok(Ok(false))) | Err(_) => saas::wake(),
            Ok(Ok(Err(e)) | Err(e)) => return Err(e.into()),
        }
    }
    let h = db::get(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(KIND, id))?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new("custom_hostname.check", audit_target(&h, &r)).metadata(
            json!({"resource_id": r.id, "status": h.cf_status, "ssl_status": h.ssl_status}),
        ),
    )
    .await?;
    let s = db::get_settings(&state.pool, r.id).await?;
    Ok(Json(view(
        &h,
        s.as_ref().map(|s| s.origin_hostname.as_str()),
    )))
}

/// The owner's answer to a customer domain's conflict.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveConflictRequest {
    /// `ours`: the custom hostname found is this app's; Kubeify adopts it
    /// (polls, routes and later removes it). `not_ours`: Kubeify forgets
    /// the customer domain here; nothing changes at Cloudflare.
    pub decision: String,
    /// The `conflict.cloudflare_id` shown (required for `ours`): Kubeify
    /// adopts exactly that one, or answers `409` when it changed.
    #[serde(default)]
    pub cloudflare_id: Option<String>,
}

/// Resolves a conflict (review round 2, decision M): Cloudflare has a
/// custom hostname of the name Kubeify did not create or cannot prove it
/// created. "This is ours" needs `domain:manage` (Kubeify may later remove
/// the adopted custom hostname); "Not ours" needs `custom_hostname:manage`.
/// Both are audited.
#[utoipa::path(
    post, path = "/api/v1/custom-hostnames/{id}/conflict", tag = "routing",
    operation_id = "resolveCustomHostnameConflict",
    params(("id" = Uuid, Path, description = "Customer domain ID")),
    request_body = ResolveConflictRequest,
    responses(
        (status = 200, description = "Adopted (`ours`; for a customer domain being removed: removed at Cloudflare next).", body = CustomHostnameView),
        (status = 204, description = "Forgotten (`not_ours`)."),
        (status = 403, description = "Missing permission.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such customer domain (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Not a conflict, or Cloudflare's custom hostname changed since it was shown (check again).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid decision, or `cloudflare_id` missing.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn resolve_conflict(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ResolveConflictRequest>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    let (h, r) = load_hostname(&state, &caller, id, true).await?;
    if unproven_removal(&h) {
        return resolve_unproven_removal(&state, &caller, &h, &r, &req).await;
    }
    if h.state != "conflict" {
        return Err(
            CoreError::Conflict("This customer domain has no conflict to resolve.".into()).into(),
        );
    }
    match req.decision.as_str() {
        "ours" => {
            caller.authorize(Permission::DomainManage, &resource_target(&r))?;
            let Some(cf_id) = req.cloudflare_id.as_deref().filter(|c| !c.is_empty()) else {
                return Err(ApiError::invalid_field(
                    "cloudflare_id",
                    "required",
                    "Enter the Cloudflare ID shown for this customer domain.",
                ));
            };
            if h.conflict_cf_id.as_deref() != Some(cf_id) {
                return Err(CoreError::Conflict(
                    "The customer domain changed in Cloudflare. Check and review it again.".into(),
                )
                .into());
            }
            let Some(s) = db::get_settings(&state.pool, r.id).await? else {
                return Err(CoreError::Conflict(
                    "Turn on customer domains for this resource first.".into(),
                )
                .into());
            };
            // Under the Cloudflare writers' fence (Sol r4 H10).
            let adopted = saas::fenced(&state, saas::adopt_conflict(&state, &s, &h, cf_id))
                .await?
                .map_err(|e| match e {
                    RegisterError::Cf(cf) => cf_error(cf),
                    RegisterError::Core(c) => c.into(),
                })?;
            let m = Mutation::begin(&state.pool, &caller).await?;
            m.commit(
                AuditEntry::new("custom_hostname.adopt", audit_target(&h, &r))
                    .metadata(json!({"resource_id": r.id, "cloudflare_id": cf_id,
                           "reason": h.conflict_reason})),
            )
            .await?;
            saas::kick_resource(&state, r.id).await;
            Ok(Json(view(&adopted, Some(&s.origin_hostname))).into_response())
        }
        "not_ours" => {
            let mut m = Mutation::begin(&state.pool, &caller).await?;
            if !db::forget_conflict(m.conn(), h.id).await? {
                return Err(CoreError::Conflict(
                    "This customer domain has no conflict to resolve.".into(),
                )
                .into());
            }
            m.commit(
                AuditEntry::new("custom_hostname.forget", audit_target(&h, &r)).metadata(
                    json!({"resource_id": r.id, "cloudflare_id": h.conflict_cf_id,
                           "reason": h.conflict_reason, "left_at_cloudflare": true}),
                ),
            )
            .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(ApiError::invalid_field(
            "decision",
            "invalid",
            "Confirm whether these records belong to this Kubeify.",
        )),
    }
}

/// The owner's answer for a customer domain being removed whose custom
/// hostname Kubeify cannot tell is its own (Sol H5): `ours` removes the
/// one shown at Cloudflare (`domain:manage`), `not_ours` forgets the row
/// here (`custom_hostname:manage`). Audited.
async fn resolve_unproven_removal(
    state: &AppState,
    caller: &Caller,
    h: &CustomHostname,
    r: &Resource,
    req: &ResolveConflictRequest,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    let (ok, action) = match req.decision.as_str() {
        "ours" => {
            caller.authorize(Permission::DomainManage, &resource_target(r))?;
            let Some(cf_id) = req.cloudflare_id.as_deref().filter(|c| !c.is_empty()) else {
                return Err(ApiError::invalid_field(
                    "cloudflare_id",
                    "required",
                    "Enter the Cloudflare ID shown for this customer domain.",
                ));
            };
            let mut m = Mutation::begin(&state.pool, caller).await?;
            let ok = db::confirm_unproven_removal(m.conn(), h.id, cf_id).await?;
            if ok {
                m.commit(
                    AuditEntry::new("custom_hostname.adopt", audit_target(h, r))
                        .metadata(json!({"resource_id": r.id, "cloudflare_id": cf_id,
                               "reason": "unproven", "removal": true})),
                )
                .await?;
            }
            (ok, "ours")
        }
        "not_ours" => {
            let mut m = Mutation::begin(&state.pool, caller).await?;
            let ok = db::forget_unproven_removal(m.conn(), h.id).await?;
            if ok {
                m.commit(
                    AuditEntry::new("custom_hostname.forget", audit_target(h, r)).metadata(
                        json!({"resource_id": r.id, "cloudflare_id": h.conflict_cf_id,
                               "reason": "unproven", "removal": true,
                               "left_at_cloudflare": true}),
                    ),
                )
                .await?;
            }
            (ok, "not_ours")
        }
        _ => {
            return Err(ApiError::invalid_field(
                "decision",
                "invalid",
                "Confirm whether these records belong to this Kubeify.",
            ));
        }
    };
    if !ok {
        return Err(CoreError::Conflict(
            "The customer domain changed in Cloudflare. Check and review it again.".into(),
        )
        .into());
    }
    if action == "ours" {
        saas::wake();
        let h = db::get(&state.pool, h.id)
            .await?
            .unwrap_or_else(|| h.clone());
        let s = db::get_settings(&state.pool, r.id).await?;
        return Ok(Json(view(&h, s.as_ref().map(|s| s.origin_hostname.as_str()))).into_response());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Removes Kubeify's `ssl: full` exception of one customer domain (review
/// round 2, decision O): Cloudflare validates its origin certificate under
/// Full (strict) again, and the exception is not added again by itself
/// (a Cloudflare 526 is then reported as failing).
#[utoipa::path(
    delete, path = "/api/v1/custom-hostnames/{id}/ssl-exception", tag = "routing",
    operation_id = "removeCustomHostnameSslException",
    params(("id" = Uuid, Path, description = "Customer domain ID")),
    responses(
        (status = 200, description = "Removed (the rule follows within seconds).", body = CustomHostnameView),
        (status = 403, description = "Missing custom_hostname:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such customer domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn remove_ssl_exception(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CustomHostnameView>, ApiError> {
    set_exception(&state, &caller, id, "declined").await
}

/// Allows Kubeify's `ssl: full` exception for one customer domain again
/// (after it was removed): Kubeify sets SSL Full for it only. Needs
/// `domain:manage` (it relaxes how Cloudflare checks the origin).
#[utoipa::path(
    post, path = "/api/v1/custom-hostnames/{id}/ssl-exception", tag = "routing",
    operation_id = "allowCustomHostnameSslException",
    params(("id" = Uuid, Path, description = "Customer domain ID")),
    responses(
        (status = 200, description = "On (the rule follows within seconds).", body = CustomHostnameView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such customer domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn allow_ssl_exception(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<CustomHostnameView>, ApiError> {
    set_exception(&state, &caller, id, "on").await
}

async fn set_exception(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    value: &str,
) -> Result<Json<CustomHostnameView>, ApiError> {
    let (h, r) = load_hostname(state, caller, id, true).await?;
    if value == "on" {
        caller.authorize(Permission::DomainManage, &resource_target(&r))?;
    }
    let mut m = Mutation::begin(&state.pool, caller).await?;
    if db::set_ssl_exception(m.conn(), h.id, value).await? {
        m.commit(
            AuditEntry::new("custom_hostname.ssl_exception", audit_target(&h, &r)).diff(
                Some(&json!({"exception": h.ssl_exception})),
                Some(&json!({"exception": value})),
            ),
        )
        .await?;
        saas::wake();
        db::setup_due(&state.pool, r.id).await?;
    }
    let h = db::get(&state.pool, id)
        .await?
        .ok_or_else(|| not_found(KIND, id))?;
    let s = db::get_settings(&state.pool, r.id).await?;
    Ok(Json(view(
        &h,
        s.as_ref().map(|s| s.origin_hostname.as_str()),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(method: &str) -> CustomHostname {
        CustomHostname {
            id: Uuid::nil(),
            org_id: kubeify_core::OrgId::from_uuid(Uuid::nil()),
            resource_id: None,
            connection_id: None,
            zone_id: "z".into(),
            hostname: "store.alice.test".into(),
            cf_id: Some("c".into()),
            state: "pending".into(),
            cf_status: Some("pending".into()),
            ssl_status: Some("pending_validation".into()),
            ssl_method: method.into(),
            ownership: json!({"txt_name": "_cf-custom-hostname.store.alice.test", "txt_value": "own"}),
            ssl_records: json!([{"txt_name": "_acme-challenge.store.alice.test", "txt_value": "tok"},
                                {"http_url": "http://store.alice.test/.well-known/x", "http_body": "b"}]),
            errors: vec![],
            ssl_expires_at: None,
            checks: 0,
            next_check_at: time::OffsetDateTime::UNIX_EPOCH,
            last_checked_at: None,
            last_error: None,
            alerted: vec![],
            created_by: None,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
            activated_at: None,
            create_requested_at: None,
            create_origin: None,
            op_token: None,
            op_until: None,
            create_answer_at: None,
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

    #[test]
    fn records_the_customer_adds() {
        let r = records(&row("txt"), Some("shop.example.com"));
        let kinds: Vec<(&str, &str, bool)> = r
            .iter()
            .map(|r| (r.record_type.as_str(), r.purpose.as_str(), r.required))
            .collect();
        assert_eq!(
            kinds,
            [
                ("CNAME", "routing", true),
                ("TXT", "ownership", false),
                ("TXT", "certificate", true)
            ]
        );
        assert_eq!(r[0].name, "store.alice.test");
        assert_eq!(r[0].value, "shop.example.com");
        // HTTP validation: Cloudflare serves the token itself once the
        // CNAME points at it, so the TXT is optional.
        let r = records(&row("http"), Some("shop.example.com"));
        assert!(!r[2].required);
    }
}
