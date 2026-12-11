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
    /// The IDs of the records shown (`conflicts[].id`). Exactly these are
    /// taken over, once; records found later at the name are a conflict
    /// again. Omitted: the records listed now.
    #[serde(default)]
    pub record_ids: Option<Vec<String>>,
}

/// Take over every conflict in one zone of a connection.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CloudflareZoneTakeOver)]
pub struct ZoneTakeOverRequest {
    /// The zone's name.
    pub zone: String,
    /// The names shown (`hostname` of each conflict listed by `GET`): only
    /// those are taken over, with the records listed for them then.
    pub hostnames: Vec<String>,
}

/// The conflicts in a connection's zones.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = CloudflareZoneConflicts)]
pub struct ZoneConflicts {
    /// Names in conflict (with the records Kubeify did not create).
    pub names: Vec<NameView>,
}

/// The record IDs to take over: those `ids` the row lists as conflicts
/// (all of them when `ids` is None). A record not listed any more means
/// the dashboard showed something else: refused.
fn approved_ids(n: &db::DnsName, ids: Option<&[String]>) -> Result<serde_json::Value, ApiError> {
    let listed: Vec<String> = n
        .conflicts
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let ids: Vec<String> = match ids {
        None => listed.clone(),
        Some(ids) => ids.to_vec(),
    };
    if ids.is_empty() || ids.iter().any(|i| !listed.contains(i)) {
        return Err(CoreError::Conflict(format!(
            "the records at {} changed since they were listed; look at them again",
            n.hostname
        ))
        .into());
    }
    Ok(json!(ids))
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
    let names = db::list_names(&state.pool)
        .await?
        .iter()
        .filter(|n| n.org_id.is_none())
        .map(|n| name_view(n, &zones))
        .collect();
    Ok(InstanceCloudflareDns {
        panel: ProxyChoice::from_pref(prefs.panel),
        ingress: ProxyChoice::from_pref(prefs.ingress),
        base: ProxyChoice::from_pref(prefs.base),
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
        (status = 409, description = "The name is not in conflict.", body = Problem, content_type = "application/problem+json"),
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
    let ids = approved_ids(&n, req.record_ids.as_deref())?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::set_take_over(&mut *m.conn(), &host, &ids).await? {
        return Err(not_in_conflict(&host));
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
    let names = db::list_names(&state.pool)
        .await?
        .iter()
        .filter(|n| n.org_id == Some(org.id))
        .map(|n| name_view(n, &zones))
        .collect();
    Ok(Json(OrgCloudflareDns {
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
        (status = 409, description = "The name is not in conflict.", body = Problem, content_type = "application/problem+json"),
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
    let ids = approved_ids(&n, req.record_ids.as_deref())?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !db::set_take_over(&mut *m.conn(), &host, &ids).await? {
        return Err(not_in_conflict(&host));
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
    let zones = db::list_zone_states(&state.pool).await?;
    let names = db::list_names(&state.pool)
        .await?
        .iter()
        .filter(|n| n.connection_id == c.id && n.state == "conflict")
        .map(|n| name_view(n, &zones))
        .collect();
    Ok(Json(ZoneConflicts { names }))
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
    let wanted: Vec<String> = req
        .hostnames
        .iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    if wanted.is_empty() {
        return Err(ApiError::invalid_field(
            "hostnames",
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
    for h in &wanted {
        let Some(n) = rows.iter().find(|n| &n.hostname == h) else {
            return Err(CoreError::NotFound {
                kind: "cloudflare_dns_name",
                id: h.clone(),
            }
            .into());
        };
        if n.state != "conflict" {
            return Err(not_in_conflict(h));
        }
        let ids = approved_ids(n, None)?;
        if !db::set_take_over(&mut *m.conn(), h, &ids).await? {
            return Err(not_in_conflict(h));
        }
        taken.push(json!({"hostname": h, "records": n.conflicts, "record_ids": ids}));
    }
    let target = match c.org_id {
        Some(o) => AuditTarget::org(o, "cloudflare_connection", c.id, c.name.clone()),
        None => AuditTarget::instance(
            "cloudflare_connection",
            Some(c.id.to_string()),
            c.name.clone(),
        ),
    };
    m.commit(
        AuditEntry::new("cloudflare.dns.take_over_zone", target)
            .metadata(json!({"zone": zone, "names": taken})),
    )
    .await?;
    crate::cloudflare::dns::changed(&state);
    let zones = db::list_zone_states(&state.pool).await?;
    let names = db::list_names(&state.pool)
        .await?
        .iter()
        .filter(|n| n.connection_id == c.id && n.state == "conflict")
        .map(|n| name_view(n, &zones))
        .collect();
    Ok(Json(ZoneConflicts { names }))
}
