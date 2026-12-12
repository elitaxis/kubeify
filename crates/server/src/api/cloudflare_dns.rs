//! Managed DNS records at Cloudflare (decision n78): their state, the
//! instance names' proxy settings, and taking over records Kubeify did
//! not create. A domain's own setting and state are part of the domain
//! (`cloudflare_proxy`, `cloudflare`).

use axum::Json;
use axum::extract::State;
use kubeify_core::{Error as CoreError, OrgId};
use kubeify_db::cloudflare_dns as db;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::certs::{Owner, authorize_providers};
use super::common::load_org;
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::cloudflare::dns::{NameView, ProxyChoice, ZoneStateView, name_view, zone_view};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::state::AppState;
use kubeify_core::authz::{InstancePermission, Permission};

/// Take over the records at a name that Kubeify did not create.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareTakeOver)]
pub struct TakeOverRequest {
    /// The managed name in conflict (a domain's name or its www alias).
    pub hostname: String,
    /// The IDs of the records shown (`conflicts[].id`): exactly the
    /// records listed now, or `409` ("look again"; Sol R2-9). Exactly
    /// these are taken over, once; records found later at the name are a
    /// conflict again.
    pub record_ids: Vec<String>,
}

/// One name of a zone take-over, with the records shown for it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareTakeOverName)]
pub struct TakeOverName {
    /// The name in conflict.
    pub hostname: String,
    /// The IDs of the records shown for it (`conflicts[].id`).
    pub record_ids: Vec<String>,
}

/// Take over every conflict in one zone of a connection.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareZoneTakeOver)]
pub struct ZoneTakeOverRequest {
    /// The zone's name.
    pub zone: String,
    /// The names shown, each with the IDs of the records shown for it:
    /// only those are taken over, and only while each name's conflict
    /// still lists exactly those records (else `409`, nothing taken over).
    pub names: Vec<TakeOverName>,
}

/// The conflicts in a connection's zones.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CloudflareZoneConflicts)]
pub struct ZoneConflicts {
    /// Names in conflict (with the records Kubeify did not create).
    pub names: Vec<NameView>,
    /// Names whose DNS-only records Kubeify adopted and keeps DNS only
    /// ("DNS only – adopted, switch to proxied?").
    pub adopted: Vec<NameView>,
}

/// The record IDs to take over: `ids` must be exactly the records the
/// row lists as conflicts now (the database checks it again in the same
/// statement that approves them).
fn approved_ids(n: &db::DnsName, ids: &[String]) -> Result<Vec<String>, ApiError> {
    let listed: std::collections::BTreeSet<String> = n
        .conflicts
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let shown: std::collections::BTreeSet<String> = ids.iter().cloned().collect();
    if shown.is_empty() || shown != listed {
        return Err(changed_since(&n.hostname));
    }
    Ok(shown.into_iter().collect())
}

fn changed_since(host: &str) -> ApiError {
    crate::auth::with_reason(
        CoreError::Conflict(format!(
            "the records at {host} changed since they were listed; review them again"
        )),
        "records_changed",
    )
}

/// The origin domains customer domains use (their trust label, Sol R2-13).
async fn origins(state: &AppState) -> Result<std::collections::BTreeSet<String>, ApiError> {
    Ok(kubeify_db::custom_hostnames::origin_hostnames(&state.pool)
        .await?
        .into_iter()
        .collect())
}

/// Managed records of the instance's own names.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstanceCloudflareDns {
    /// The panel domain's proxy.
    pub panel: ProxyChoice,
    /// The ingress host name's proxy (`auto`: DNS only, names outside
    /// Cloudflare may point at it).
    pub ingress: ProxyChoice,
    /// The generated names' wildcard (`*.base`) proxy.
    pub base: ProxyChoice,
    /// The instance's managed names (panel, ingress, wildcard base and
    /// names under the instance's base).
    pub names: Vec<NameView>,
    /// The instance connections' zones Kubeify works in.
    pub zones: Vec<ZoneStateView>,
    /// Fallback origins of the instance connections kept for review.
    pub fallback_reviews: Vec<FallbackReviewView>,
}

/// A customer domains fallback origin kept for review (Sol r5): no
/// resource uses the zone any more, and the setting names Kubeify's
/// record, but Kubeify never got Cloudflare's answer proving it made the
/// setting (someone may have set the same one since). Kubeify never
/// removes it by itself: the connection's managers say "This is ours —
/// remove it" or "Not ours — forget it".
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CloudflareFallbackReview)]
pub struct FallbackReviewView {
    /// Connection that set up the zone.
    pub connection_id: Uuid,
    /// Zone ID.
    pub zone_id: String,
    /// Zone name.
    pub zone_name: String,
    /// The fallback origin (Kubeify's record name): send it back with the
    /// choice.
    pub fallback_origin: String,
}

async fn fallback_reviews(
    state: &AppState,
    conns: &[Uuid],
) -> Result<Vec<FallbackReviewView>, ApiError> {
    Ok(crate::cloudflare::saas::fallback_reviews(state)
        .await?
        .into_iter()
        .filter(|z| conns.contains(&z.connection_id))
        .map(|z| FallbackReviewView {
            connection_id: z.connection_id,
            zone_id: z.zone_id,
            zone_name: z.zone_name,
            fallback_origin: z.fallback_origin.unwrap_or_default(),
        })
        .collect())
}

/// Change the instance names' proxy settings (omitted ones stay).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateInstanceCloudflareDns {
    /// Panel domain.
    #[serde(default)]
    pub panel: Option<ProxyChoice>,
    /// Ingress host name.
    #[serde(default)]
    pub ingress: Option<ProxyChoice>,
    /// Wildcard of the generated names.
    #[serde(default)]
    pub base: Option<ProxyChoice>,
}

/// Managed records of an organization's names.
#[derive(Debug, Serialize, ToSchema)]
pub struct OrgCloudflareDns {
    /// The organization's managed names.
    pub names: Vec<NameView>,
    /// The organization's connections' zones Kubeify works in.
    pub zones: Vec<ZoneStateView>,
    /// Fallback origins of the organization's connections kept for review.
    pub fallback_reviews: Vec<FallbackReviewView>,
}

fn not_in_conflict(host: &str) -> ApiError {
    CoreError::Conflict(format!(
        "{host} has no records to take over (it is not in conflict)"
    ))
    .into()
}

async fn instance_view(state: &AppState) -> Result<InstanceCloudflareDns, ApiError> {
    let prefs = db::name_prefs(&state.pool).await?;
    let zones = db::list_zone_states(&state.pool).await?;
    let instance_conns: Vec<Uuid> = kubeify_db::cloudflare::list_connections(&state.pool, None)
        .await?
        .into_iter()
        .map(|c| c.id)
        .collect();
    let origins = origins(state).await?;
    let names = db::list_names(&state.pool)
        .await?
        .iter()
        .filter(|n| n.org_id.is_none())
        .map(|n| name_view(n, &zones, origins.contains(&n.hostname)))
        .collect();
    let fallback_reviews = fallback_reviews(state, &instance_conns).await?;
    Ok(InstanceCloudflareDns {
        panel: ProxyChoice::from_pref(prefs.panel),
        ingress: ProxyChoice::from_pref(prefs.ingress),
        base: ProxyChoice::from_pref(prefs.base),
        fallback_reviews,
        names,
        zones: zones
            .iter()
            .filter(|z| instance_conns.contains(&z.connection_id))
            .map(zone_view)
            .collect(),
    })
}

/// The instance's own names at Cloudflare (instance admins).
#[utoipa::path(
    get, path = "/api/v1/instance/cloudflare/dns", tag = "cloudflare", operation_id = "getInstanceCloudflareDns",
    responses(
        (status = 200, description = "Proxy settings, managed names and zones.", body = InstanceCloudflareDns),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_instance(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<InstanceCloudflareDns>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    Ok(Json(instance_view(&state).await?))
}

/// Changes the proxy settings of the panel domain, the ingress host name
/// and the generated names' wildcard (audited).
#[utoipa::path(
    put, path = "/api/v1/instance/cloudflare/dns", tag = "cloudflare", operation_id = "updateInstanceCloudflareDns",
    request_body = UpdateInstanceCloudflareDns,
    responses(
        (status = 200, description = "Saved; records follow within seconds.", body = InstanceCloudflareDns),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn put_instance(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<UpdateInstanceCloudflareDns>,
) -> Result<Json<InstanceCloudflareDns>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let before = db::name_prefs(&mut *m.conn()).await?;
    let after = db::NamePrefs {
        panel: req.panel.map_or(before.panel, ProxyChoice::to_pref),
        ingress: req.ingress.map_or(before.ingress, ProxyChoice::to_pref),
        base: req.base.map_or(before.base, ProxyChoice::to_pref),
    };
    db::put_name_prefs(m.conn(), &after).await?;
    let show = |p: &db::NamePrefs| {
        json!({
            "panel": ProxyChoice::from_pref(p.panel),
            "ingress": ProxyChoice::from_pref(p.ingress),
            "base": ProxyChoice::from_pref(p.base),
        })
    };
    m.commit(
        AuditEntry::new(
            "instance.cloudflare_dns.update",
            AuditTarget::instance("cloudflare_dns", None, "Cloudflare DNS"),
        )
        .diff(Some(&show(&before)), Some(&show(&after))),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    Ok(Json(instance_view(&state).await?))
}

/// Lets Kubeify manage an instance name whose records it did not create
/// (they are rewritten to point at Kubeify; audited).
#[utoipa::path(
    post, path = "/api/v1/instance/cloudflare/dns/take-over", tag = "cloudflare", operation_id = "takeOverInstanceCloudflareName",
    request_body = TakeOverRequest,
    responses(
        (status = 200, description = "Taken over; records follow within seconds.", body = InstanceCloudflareDns),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such managed instance name.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The name is not in conflict, or its records changed since they were listed (`reason: records_changed`: review them again).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn take_over_instance(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<TakeOverRequest>,
) -> Result<Json<InstanceCloudflareDns>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let host = req
        .hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let n = db::get_name(&state.pool, &host)
        .await?
        .filter(|n| n.org_id.is_none())
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_dns_name",
            id: host.clone(),
        })?;
    if n.state != "conflict" {
        return Err(not_in_conflict(&host));
    }
    let ids = approved_ids(&n, &req.record_ids)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::set_take_over(&mut *m.conn(), &host, &ids).await? {
        return Err(changed_since(&host));
    }
    m.commit(
        AuditEntry::new(
            "instance.cloudflare_dns.take_over",
            AuditTarget::instance("cloudflare_dns_name", Some(host.clone()), host.clone()),
        )
        .metadata(json!({"zone": n.zone_name, "records": n.conflicts, "record_ids": ids})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    Ok(Json(instance_view(&state).await?))
}

/// An organization's names at Cloudflare (`provider:manage`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/cloudflare/dns", tag = "cloudflare", operation_id = "getOrgCloudflareDns",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Managed names and zones.", body = OrgCloudflareDns),
        (status = 403, description = "Missing provider:manage.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_org(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<OrgCloudflareDns>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    authorize_providers(&caller, Owner::Org(org.id))?;
    let zones = db::list_zone_states(&state.pool).await?;
    let conns: Vec<Uuid> = kubeify_db::cloudflare::list_connections(&state.pool, Some(org.id))
        .await?
        .into_iter()
        .map(|c| c.id)
        .collect();
    let origins = origins(&state).await?;
    let names = db::list_names(&state.pool)
        .await?
        .iter()
        .filter(|n| n.org_id == Some(org.id))
        .map(|n| name_view(n, &zones, origins.contains(&n.hostname)))
        .collect();
    let fallback_reviews = fallback_reviews(&state, &conns).await?;
    Ok(Json(OrgCloudflareDns {
        fallback_reviews,
        names,
        zones: zones
            .iter()
            .filter(|z| conns.contains(&z.connection_id))
            .map(zone_view)
            .collect(),
    }))
}

/// Lets Kubeify manage a domain's name (or its www alias) whose records it
/// did not create: they are rewritten to point at Kubeify (audited).
#[utoipa::path(
    post, path = "/api/v1/domains/{domain_id}/cloudflare/take-over", tag = "routing", operation_id = "takeOverDomainCloudflareRecords",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    request_body = TakeOverRequest,
    responses(
        (status = 200, description = "Taken over; records follow within seconds.", body = crate::routing::domains::DomainView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain or managed name.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The name is not in conflict, or its records changed since they were listed (`reason: records_changed`: review them again).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn take_over_domain(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<TakeOverRequest>,
) -> Result<Json<crate::routing::domains::DomainView>, ApiError> {
    let (d, _) =
        super::routing::load_domain(&state, &caller, domain_id, Permission::DomainManage).await?;
    let host = req
        .hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let n = db::get_name(&state.pool, &host)
        .await?
        .filter(|n| n.domain_id == Some(d.id))
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_dns_name",
            id: host.clone(),
        })?;
    if n.state != "conflict" {
        return Err(not_in_conflict(&host));
    }
    let ids = approved_ids(&n, &req.record_ids)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::set_take_over(&mut *m.conn(), &host, &ids).await? {
        return Err(changed_since(&host));
    }
    m.commit(
        AuditEntry::new(
            "domain.cloudflare.take_over",
            super::routing::domain_audit(&d),
        )
        .metadata(json!({"hostname": host, "zone": n.zone_name, "records": n.conflicts, "record_ids": ids})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    let mut view = crate::routing::domains::DomainView::from(&d);
    crate::routing::domains::with_middlewares(&state.pool, std::slice::from_mut(&mut view)).await?;
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    crate::routing::domains::with_cloudflare(&mut conn, std::slice::from_mut(&mut view)).await?;
    Ok(Json(view))
}

/// The names in conflict in a connection's zones (what "Take over all"
/// would take over; the connection's managers).
#[utoipa::path(
    get, path = "/api/v1/cloudflare-connections/{id}/conflicts", tag = "cloudflare", operation_id = "listCloudflareConflicts",
    params(("id" = Uuid, Path, description = "Connection ID")),
    responses(
        (status = 200, description = "Names in conflict.", body = ZoneConflicts),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_conflicts(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ZoneConflicts>, ApiError> {
    let c = super::cloudflare::load(&state, &caller, id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_connection",
            id: id.to_string(),
        })?;
    Ok(Json(conflicts_of(&state, c.id).await?))
}

async fn conflicts_of(state: &AppState, connection: Uuid) -> Result<ZoneConflicts, ApiError> {
    let zones = db::list_zone_states(&state.pool).await?;
    let origins = origins(state).await?;
    let rows: Vec<db::DnsName> = db::list_names(&state.pool)
        .await?
        .into_iter()
        .filter(|n| n.connection_id == connection)
        .collect();
    let view = |n: &db::DnsName| name_view(n, &zones, origins.contains(&n.hostname));
    Ok(ZoneConflicts {
        names: rows
            .iter()
            .filter(|n| n.state == "conflict")
            .map(view)
            .collect(),
        adopted: rows
            .iter()
            .filter(|n| n.adopted_grey && n.state != "released")
            .map(view)
            .collect(),
    })
}

/// Takes over the records Kubeify did not create at the listed names of
/// one zone (each name's records as listed then, once; audited per name
/// and for the zone). The connection's managers (`provider:manage`, or
/// instance admins for an instance connection).
#[utoipa::path(
    post, path = "/api/v1/cloudflare-connections/{id}/take-over", tag = "cloudflare", operation_id = "takeOverCloudflareZone",
    params(("id" = Uuid, Path, description = "Connection ID")),
    request_body = ZoneTakeOverRequest,
    responses(
        (status = 200, description = "Taken over; records follow within seconds. The names still in conflict.", body = ZoneConflicts),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A listed name is not in conflict any more, or its records changed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn take_over_zone(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ZoneTakeOverRequest>,
) -> Result<Json<ZoneConflicts>, ApiError> {
    let c = super::cloudflare::load(&state, &caller, id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_connection",
            id: id.to_string(),
        })?;
    let zone = req.zone.trim().trim_end_matches('.').to_ascii_lowercase();
    if req.names.is_empty() {
        return Err(ApiError::invalid_field(
            "names",
            "empty",
            "list the names to take over",
        ));
    }
    let rows: Vec<db::DnsName> = db::list_names(&state.pool)
        .await?
        .into_iter()
        .filter(|n| n.connection_id == c.id && n.zone_name == zone)
        .collect();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let mut taken = Vec::new();
    for want in &req.names {
        let h = want
            .hostname
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let Some(n) = rows.iter().find(|n| n.hostname == h) else {
            return Err(CoreError::NotFound {
                kind: "cloudflare_dns_name",
                id: h.clone(),
            }
            .into());
        };
        if n.state != "conflict" {
            return Err(not_in_conflict(&h));
        }
        let ids = approved_ids(n, &want.record_ids)?;
        // Checked again by the same statement that approves them: one name
        // whose records changed refuses the whole take-over (nothing is
        // committed).
        if !db::set_take_over(&mut *m.conn(), &h, &ids).await? {
            return Err(changed_since(&h));
        }
        taken.push(json!({"hostname": h, "records": n.conflicts, "record_ids": ids}));
    }
    m.commit(
        AuditEntry::new("cloudflare.dns.take_over_zone", connection_target(&c))
            .metadata(json!({"zone": zone, "names": taken})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    Ok(Json(conflicts_of(&state, c.id).await?))
}

fn connection_target(c: &kubeify_db::cloudflare::Connection) -> AuditTarget {
    match c.org_id {
        Some(o) => AuditTarget::org(o, "cloudflare_connection", c.id, c.name.clone()),
        None => AuditTarget::instance(
            "cloudflare_connection",
            Some(c.id.to_string()),
            c.name.clone(),
        ),
    }
}

/// Switch adopted DNS-only names to the automatic proxy.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareProxyAdopted)]
pub struct ProxyAdoptedRequest {
    /// The names shown (`adopted[].hostname`).
    pub hostnames: Vec<String>,
}

/// Lets the automatic proxy setting apply to names whose DNS-only records
/// Kubeify adopted (they stay DNS only until switched; audited). The
/// connection's managers.
#[utoipa::path(
    post, path = "/api/v1/cloudflare-connections/{id}/proxy-adopted", tag = "cloudflare", operation_id = "proxyAdoptedCloudflareNames",
    params(("id" = Uuid, Path, description = "Connection ID")),
    request_body = ProxyAdoptedRequest,
    responses(
        (status = 200, description = "Switched; records follow within seconds (each name is proxied once Cloudflare checks its origin strictly and its certificate is in place).", body = ZoneConflicts),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn proxy_adopted(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ProxyAdoptedRequest>,
) -> Result<Json<ZoneConflicts>, ApiError> {
    let c = super::cloudflare::load(&state, &caller, id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_connection",
            id: id.to_string(),
        })?;
    let hosts: Vec<String> = req
        .hostnames
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let switched = db::proxy_adopted(&mut *m.conn(), c.id, &hosts).await?;
    m.commit(
        AuditEntry::new("cloudflare.dns.proxy_adopted", connection_target(&c))
            .metadata(json!({"hostnames": switched})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    Ok(Json(conflicts_of(&state, c.id).await?))
}

/// Accept an explicit wildcard route's SSL rule over names Kubeify does
/// not manage.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareWildcardRule)]
pub struct WildcardRuleRequest {
    /// The wildcard (`*.x.example.com`).
    pub hostname: String,
    /// The names shown (`wildcard_overlap`): exactly those listed now, or
    /// `409` (look again).
    pub names: Vec<String>,
}

/// Applies an explicit wildcard route's SSL Full (strict) rule although
/// names under its base that Kubeify does not manage would get it too
/// (Cloudflare's wildcard operator matches every depth; audited, listing
/// them). Names found there later need approval again.
#[utoipa::path(
    post, path = "/api/v1/domains/{domain_id}/cloudflare/wildcard-rule", tag = "routing", operation_id = "approveDomainCloudflareWildcardRule",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    request_body = WildcardRuleRequest,
    responses(
        (status = 200, description = "Accepted; the rule follows within seconds.", body = crate::routing::domains::DomainView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain or managed wildcard.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The names under the base changed since they were listed (`reason: records_changed`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn approve_wildcard_rule(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<WildcardRuleRequest>,
) -> Result<Json<crate::routing::domains::DomainView>, ApiError> {
    let (d, _) =
        super::routing::load_domain(&state, &caller, domain_id, Permission::DomainManage).await?;
    let host = req
        .hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let n = db::get_name(&state.pool, &host)
        .await?
        .filter(|n| n.domain_id == Some(d.id) && host.starts_with("*."))
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_dns_name",
            id: host.clone(),
        })?;
    let names: Vec<String> = req
        .names
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::approve_wildcard(&mut *m.conn(), &host, &names).await? {
        return Err(changed_since(&host));
    }
    m.commit(
        AuditEntry::new(
            "domain.cloudflare.wildcard_rule",
            super::routing::domain_audit(&d),
        )
        .metadata(json!({"hostname": host, "zone": n.zone_name, "also_covers": names})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    let mut view = crate::routing::domains::DomainView::from(&d);
    crate::routing::domains::with_middlewares(&state.pool, std::slice::from_mut(&mut view)).await?;
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    crate::routing::domains::with_cloudflare(&mut conn, std::slice::from_mut(&mut view)).await?;
    Ok(Json(view))
}

/// Replace someone else's origin-pull association of a name with
/// Kubeify's.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareOriginPullTakeOver)]
pub struct OriginPullTakeOverRequest {
    /// The name (`hostname` of the domain's Cloudflare state).
    pub hostname: String,
    /// The other certificate's ID shown (`foreign_origin_pull_certificate`):
    /// exactly that association is replaced, or `409` (look again).
    pub certificate_id: String,
}

/// Lets Kubeify take over a name's per-hostname origin-pull association
/// that uses someone else's client certificate (Sol H4): Kubeify then
/// associates its own, and its servers require it again. Whoever relied
/// on the other certificate for this name loses it there. Explicit and
/// audited; one-shot (an association changed since it was shown is left
/// alone and needs approval again).
#[utoipa::path(
    post, path = "/api/v1/domains/{domain_id}/cloudflare/origin-pull-take-over", tag = "routing", operation_id = "takeOverDomainCloudflareOriginPull",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    request_body = OriginPullTakeOverRequest,
    responses(
        (status = 200, description = "Approved; Kubeify replaces the association within seconds.", body = crate::routing::domains::DomainView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain or managed name.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The name has no such association any more (`reason: records_changed`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn take_over_origin_pull(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<OriginPullTakeOverRequest>,
) -> Result<Json<crate::routing::domains::DomainView>, ApiError> {
    let (d, _) =
        super::routing::load_domain(&state, &caller, domain_id, Permission::DomainManage).await?;
    let host = req
        .hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let n = db::get_name(&state.pool, &host)
        .await?
        .filter(|n| n.domain_id == Some(d.id))
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_dns_name",
            id: host.clone(),
        })?;
    let zones = db::list_zone_states(&state.pool).await?;
    let shown = zones
        .iter()
        .find(|z| z.zone_id == n.zone_id && z.connection_id == n.connection_id)
        .and_then(|z| crate::cloudflare::aop::foreign_hosts(z).remove(&host))
        .flatten();
    if shown.as_deref() != Some(req.certificate_id.as_str()) {
        return Err(changed_since(&host));
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_aop_take_over(&mut *m.conn(), &host, &req.certificate_id).await?;
    m.commit(
        AuditEntry::new(
            "domain.cloudflare.origin_pull_take_over",
            super::routing::domain_audit(&d),
        )
        .metadata(json!({"hostname": host, "zone": n.zone_name,
                         "replaced_certificate": req.certificate_id})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    let mut view = crate::routing::domains::DomainView::from(&d);
    crate::routing::domains::with_middlewares(&state.pool, std::slice::from_mut(&mut view)).await?;
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    crate::routing::domains::with_cloudflare(&mut conn, std::slice::from_mut(&mut view)).await?;
    Ok(Json(view))
}

/// Set a zone's own SSL mode to Full (strict).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareZoneStrict)]
pub struct ZoneStrictRequest {
    /// The zone's name, typed to confirm (it changes the SSL mode of every
    /// site in the zone).
    pub confirm: String,
}

/// The zone's SSL mode after the change.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CloudflareZoneStrictResult)]
pub struct ZoneStrictResult {
    /// Zone.
    pub zone: String,
    /// Its SSL mode now, as Cloudflare answered.
    pub ssl_mode: String,
}

/// Sets a zone's own SSL mode to Full (strict): the fix for names that
/// wait because the token cannot write Configuration Rules (Sol R2-8). It
/// affects every site in the zone, so the zone's name must be typed;
/// audited. Needs the token's Zone Settings permission. The connection's
/// managers.
#[utoipa::path(
    post, path = "/api/v1/cloudflare-connections/{id}/zones/{zone_id}/ssl-strict", tag = "cloudflare", operation_id = "setCloudflareZoneStrict",
    params(("id" = Uuid, Path, description = "Connection ID"), ("zone_id" = String, Path, description = "Cloudflare zone ID")),
    request_body = ZoneStrictRequest,
    responses(
        (status = 200, description = "Set; waiting names follow within seconds.", body = ZoneStrictResult),
        (status = 404, description = "No such connection or zone (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The token lacks Zone Settings Edit on the zone, or Cloudflare refused the change.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_zone_strict(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((id, zone_id)): ApiPath<(Uuid, String)>,
    ApiJson(req): ApiJson<ZoneStrictRequest>,
) -> Result<Json<ZoneStrictResult>, ApiError> {
    use crate::cloudflare::check::{Capability, parse_zones};
    let c = super::cloudflare::load(&state, &caller, id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_connection",
            id: id.to_string(),
        })?;
    let zone = parse_zones(&c.zones)
        .into_iter()
        .find(|z| z.id == zone_id)
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_zone",
            id: zone_id.clone(),
        })?;
    super::common::check_confirm(&req.confirm, &zone.name)?;
    if !crate::cloudflare::plan::may(&zone, Capability::ZoneSettings) {
        return Err(CoreError::Conflict(crate::cloudflare::plan::missing(
            &zone,
            Capability::ZoneSettings,
        ))
        .into());
    }
    let client = crate::cloudflare::connections::client_for(&state, &c)
        .await
        .map_err(CoreError::from)?;
    let before = client
        .zone_setting(&zone.id, "ssl")
        .await
        .ok()
        .and_then(|s| s.value.as_str().map(str::to_owned));
    let after = client
        .set_zone_setting(&zone.id, "ssl", &json!("strict"))
        .await
        .map_err(|e| CoreError::Conflict(format!("Cloudflare refused the change: {e}")))?;
    let mode = after.value.as_str().unwrap_or_default().to_owned();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if let Some(mut zs) = db::list_zone_states(&mut *m.conn())
        .await?
        .into_iter()
        .find(|z| z.zone_id == zone.id && z.connection_id == c.id)
    {
        zs.ssl_mode = Some(mode.clone());
        zs.refreshed_at = Some(time::OffsetDateTime::now_utc());
        db::put_zone_state(&mut *m.conn(), &zs).await?;
    }
    m.commit(
        AuditEntry::new("cloudflare.zone.ssl_strict", connection_target(&c)).diff(
            Some(&json!({"zone": zone.name, "ssl": before})),
            Some(&json!({"zone": zone.name, "ssl": mode})),
        ),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    Ok(Json(ZoneStrictResult {
        zone: zone.name,
        ssl_mode: mode,
    }))
}

/// The owner's choice for a fallback origin kept for review.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareFallbackReviewChoice)]
pub struct FallbackReviewRequest {
    /// `ours`: Kubeify made this setting; it is removed at Cloudflare (while
    /// it still names the record shown), then Kubeify removes its record.
    /// `not_ours`: someone else's; Kubeify forgets the setting and its
    /// record, both stay at Cloudflare.
    pub decision: String,
    /// The `fallback_origin` shown: the choice applies only while it is
    /// unchanged (else `409`).
    pub fallback_origin: String,
}

/// Resolves a fallback origin kept for review (Sol r5): Kubeify cannot tell
/// whether it made the setting, so it never removes it by itself. "This is
/// ours — remove it" removes it at Cloudflare and then Kubeify's record;
/// "Not ours — forget it" leaves the setting and the record at Cloudflare
/// and forgets both. The connection's managers; audited.
#[utoipa::path(
    post, path = "/api/v1/cloudflare-connections/{id}/zones/{zone_id}/fallback-origin", tag = "cloudflare", operation_id = "resolveCloudflareFallbackReview",
    params(("id" = Uuid, Path, description = "Connection ID"), ("zone_id" = String, Path, description = "Cloudflare zone ID")),
    request_body = FallbackReviewRequest,
    responses(
        (status = 204, description = "Resolved."),
        (status = 404, description = "No such connection (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Not kept for review (any more), the fallback origin changed since it was shown, Cloudflare refused or cannot be read (`ours`), or a Cloudflare pass is running (`reason: operation_running`, `not_ours`; try again).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid decision.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn resolve_fallback_review(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((id, zone_id)): ApiPath<(Uuid, String)>,
    ApiJson(req): ApiJson<FallbackReviewRequest>,
) -> Result<axum::http::StatusCode, ApiError> {
    let c = super::cloudflare::load(&state, &caller, id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "cloudflare_connection",
            id: id.to_string(),
        })?;
    let ours = match req.decision.as_str() {
        "ours" => true,
        "not_ours" => false,
        _ => {
            return Err(ApiError::invalid_field(
                "decision",
                "invalid",
                "`ours` or `not_ours`",
            ));
        }
    };
    let z = crate::cloudflare::saas::review_row(&state, &c, &zone_id, &req.fallback_origin).await?;
    let meta = |left: bool| {
        json!({"zone_id": z.zone_id, "zone": z.zone_name, "fallback_origin": req.fallback_origin,
               "left_at_cloudflare": left})
    };
    if ours {
        crate::cloudflare::saas::remove_reviewed_fallback(&state, &c, &z).await?;
        let m = Mutation::begin(&state.pool, &caller).await?;
        m.commit(
            AuditEntry::new("cloudflare.fallback_origin.remove", connection_target(&c))
                .metadata(meta(false)),
        )
        .await?;
        return Ok(axum::http::StatusCode::NO_CONTENT);
    }
    // Not ours: the record is released (Kubeify stops changing it and
    // forgets it, it stays at Cloudflare) and the zone row goes, with no
    // DNS pass in between (one could otherwise see the record no longer
    // wanted and remove it).
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::fence_exclusive(m.conn()).await? {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(
                "Kubeify is talking to Cloudflare right now (a DNS or customer domains pass); nothing changed. Try again in a minute.".into(),
            ),
            "operation_running",
        ));
    }
    db::release_name(
        m.conn(),
        &req.fallback_origin,
        "a fallback origin someone else set names this record (the owner said so): Kubeify left both at Cloudflare",
    )
    .await?;
    kubeify_db::custom_hostnames::delete_zone(&mut *m.conn(), &z.zone_id).await?;
    m.commit(
        AuditEntry::new("cloudflare.fallback_origin.forget", connection_target(&c))
            .metadata(meta(true)),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// Reset this installation's Cloudflare ownership.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareOwnershipResetRequest)]
pub struct OwnershipResetRequest {
    /// `reset cloudflare ownership`, typed to confirm.
    pub confirm: String,
}

/// What a reset forgot.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CloudflareOwnershipReset)]
pub struct OwnershipResetView {
    /// Managed names forgotten (their records stay at Cloudflare).
    pub names: u64,
    /// Zones whose rules and client certificates were forgotten.
    pub zones: u64,
    /// Origin CA certificates Kubeify no longer revokes.
    pub certificates: u64,
    /// Customer domains whose Cloudflare objects were forgotten (now
    /// conflicts: their owner says whether the custom hostname at
    /// Cloudflare is the app's).
    pub custom_hostnames: u64,
    /// Customer domains being removed that were forgotten (never removed
    /// from here: their custom hostnames are the original's).
    pub custom_hostnames_dropped: u64,
    /// Records of SSL Full rules for customer domains forgotten.
    pub full_rules: u64,
}

/// What must be typed to reset the installation's Cloudflare ownership.
pub const RESET_CONFIRM: &str = "reset cloudflare ownership";

/// Gives this installation a new marker and forgets every Cloudflare
/// object ID it stored (Opus L-e): for a database cloned from another
/// installation (a staging copy of production), so it never changes or
/// deletes the original's records, rules, certificates or custom
/// hostnames. A restore of the same installation does not need it.
/// Instance admins; audited.
#[utoipa::path(
    post, path = "/api/v1/instance/cloudflare/reset-ownership", tag = "cloudflare", operation_id = "resetCloudflareOwnership",
    request_body = OwnershipResetRequest,
    responses(
        (status = 200, description = "Reset; Kubeify starts over and treats what it finds at Cloudflare as someone else's.", body = OwnershipResetView),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A Cloudflare pass or a customer domain operation is talking to Cloudflare right now (`reason: operation_running`; the reset waits up to 20 s for passes); nothing changed, try again in a few minutes.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reset_ownership(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<OwnershipResetRequest>,
) -> Result<Json<OwnershipResetView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    super::common::check_confirm(&req.confirm, RESET_CONFIRM)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let Some(r) = db::reset_ownership(m.conn()).await? else {
        return Err(crate::auth::with_reason(
            CoreError::Conflict(format!(
                "Kubeify is talking to Cloudflare right now (a DNS or customer domains pass, or a customer domain operation); nothing changed. Try again in {} minutes.",
                db::OPERATION_LEASE_SECS.div_ceil(60)
            )),
            "operation_running",
        ));
    };
    m.commit(
        AuditEntry::new(
            "instance.cloudflare.reset_ownership",
            AuditTarget::instance("cloudflare_dns", None, "Cloudflare ownership"),
        )
        .metadata(json!({"forgot": crate::cloudflare::dns::ownership_reset_json(&r)})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    crate::cloudflare::saas::wake();
    Ok(Json(OwnershipResetView {
        names: r.names,
        zones: r.zones,
        certificates: r.certificates,
        custom_hostnames: r.custom_hostnames,
        custom_hostnames_dropped: r.custom_hostnames_dropped,
        full_rules: r.full_rules,
    }))
}
