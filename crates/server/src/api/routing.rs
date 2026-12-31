//! Routing (Phase 5): domains of resources, DNS hints, the panel domain
//! and bootstrap port (D8), preview domains, and each server's routing
//! state.
//!
//! Every write is validated (host names, path prefixes, headers, CIDRs,
//! rate limits, basic-auth users), checked for instance-wide conflicts
//! under a per-name lock, audited, and then pushed to the affected
//! servers in the background ([`crate::routing::kick`]); the response does
//! not wait for the edge.

use std::net::IpAddr;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, Permission};
use kubeify_core::routing::model::{DomainAccess, is_reserved_hostname, parse_hostname};
use kubeify_core::validate::domain::{DomainName, DomainPolicy};
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ResourceId, ServerId};
use kubeify_db::routing as db;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::{environment_target, load_environment, load_org};
use super::resources::{load_authorized, load_resource, resource_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::routing::dns::{self, DnsCheck};
use crate::routing::domains::{self, DomainRequest, DomainView};
use crate::state::AppState;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

fn unique_conflict(e: kubeify_db::DbError) -> ApiError {
    if e.unique_violation().is_some() {
        CoreError::Conflict("This domain and path are in use. Choose another combination.".into())
            .into()
    } else {
        e.into()
    }
}

pub(crate) fn domain_audit(d: &db::Domain) -> AuditTarget {
    AuditTarget::org(d.org_id, "domain", d.id, &d.hostname)
        .in_project(d.project_id)
        .in_environment(d.environment_id)
}

/// The routing state of the server a resource is placed on.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerRoutingView {
    /// Server.
    pub server_id: Uuid,
    /// Public address (override, else observed) used for DNS hints.
    pub public_address: Option<String>,
    /// Whether the address is an override.
    pub public_address_override: bool,
    /// Last revision pushed.
    pub revision: i64,
    /// Revision the edge confirmed.
    pub applied_revision: i64,
    /// The edge serves the latest routing.
    pub in_sync: bool,
    /// When the edge confirmed it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub applied_at: Option<time::OffsetDateTime>,
    /// Last push failure.
    pub last_error: Option<String>,
    /// HTTPS reaches the edge through the installer's Traefik (control-plane
    /// host).
    pub front_door: bool,
    /// Warnings from the agent.
    pub warnings: Vec<String>,
    /// Host ports the edge publishes.
    pub published: Vec<String>,
}

async fn server_routing_view(
    state: &AppState,
    server: ServerId,
) -> Result<ServerRoutingView, ApiError> {
    let row = db::server_routing(&state.pool, server).await?;
    let addr = crate::routing::public_address(state, server).await;
    Ok(match row {
        Some(r) => ServerRoutingView {
            server_id: server.as_uuid(),
            public_address: addr.map(|a| a.to_string()),
            public_address_override: r.public_address.is_some(),
            revision: r.revision,
            applied_revision: r.applied_revision,
            in_sync: r.applied_revision >= r.revision && r.last_error.is_none(),
            applied_at: r.applied_at,
            last_error: r.last_error,
            front_door: r.front_door,
            warnings: r.warnings,
            published: r.published,
        },
        None => ServerRoutingView {
            server_id: server.as_uuid(),
            public_address: addr.map(|a| a.to_string()),
            public_address_override: false,
            revision: 0,
            applied_revision: 0,
            in_sync: true,
            applied_at: None,
            last_error: None,
            front_door: false,
            warnings: Vec::new(),
            published: Vec::new(),
        },
    })
}

/// A resource's domains.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DomainList {
    /// Domains (host name, path order).
    pub domains: Vec<DomainView>,
    /// Container ports a domain can target (empty for compose stacks:
    /// any port of the chosen service).
    pub ports: Vec<u16>,
    /// The resource is a compose stack (domains name a service).
    pub compose: bool,
    /// Routing state of the resource's server (null until placed).
    pub routing: Option<ServerRoutingView>,
    /// A generated name can be made for this resource now
    /// (`POST /resources/{id}/domains/generate`): it is an app or service
    /// placed on a server, has a TCP port, is not a compose stack, and its
    /// org has a base (a wildcard base, or sslip.io-style names and a
    /// public address for its server).
    pub generated_available: bool,
    /// Why a generated name cannot be made now, when it cannot: the
    /// `reason` the generate endpoint would answer with (`no_generated_base`,
    /// `no_public_address`, `no_port`, `not_placed`, `compose`,
    /// `kind_not_routed`, `tailscale_instant_address`). `null` when
    /// `generated_available`.
    pub generated_unavailable: Option<String>,
    /// Its environment gives apps a generated name automatically (an
    /// explicit opt-in; off for every new environment).
    pub auto_domains: bool,
    /// Every server's edge answers every domain (decision n60): DNS may
    /// point at any Kubeify server.
    pub route_from_any_server: bool,
    /// The instance's ingress host name: point domains at it with a CNAME
    /// (null: not set).
    pub ingress_hostname: Option<String>,
    /// Tailscale on the resource's server: what a Tailscale-only domain
    /// points at (decision n94).
    pub tailscale: crate::tailscale::DomainTailscaleView,
}

fn generate_refused(reason: &str, message: impl Into<String>) -> ApiError {
    ApiError::new(kubeify_core::ErrorCode::Conflict, message)
        .with_extension("reason", serde_json::Value::String(reason.to_owned()))
}

/// Why no generated name can be made for `r` (a stable reason and a
/// message), or the base and port it would get.
async fn generated_blocker(
    state: &AppState,
    r: &kubeify_db::deploy::Resource,
) -> Result<Result<(kubeify_core::routing::names::Base, u16), (&'static str, String)>, ApiError> {
    use kubeify_core::deploy::ResourceKind;
    let kind = r.kind()?;
    if !matches!(kind, ResourceKind::App | ResourceKind::Service) {
        return Ok(Err((
            "kind_not_routed",
            format!(
                "Kubeify can’t generate an address for this resource type ({}).",
                kind.as_str()
            ),
        )));
    }
    let Some(server) = r.server_id else {
        return Ok(Err((
            "not_placed",
            format!("Deploy {} first so Kubeify can choose a server.", r.name),
        )));
    };
    let spec: kubeify_core::deploy::ResourceSpec =
        serde_json::from_value(r.spec.clone()).map_err(ApiError::internal)?;
    if matches!(spec.source, Some(kubeify_core::deploy::Source::Compose(_))) {
        return Ok(Err((
            "compose",
            "For Compose, add a domain and choose the service it should reach.".to_owned(),
        )));
    }
    let Some(port) = crate::routing::generated_port(&spec) else {
        return Ok(Err((
            "no_port",
            format!(
                "Add a TCP port in the settings for {} before sending traffic to it.",
                r.name
            ),
        )));
    };
    match crate::routing::generated_base(state, r.org_id, server).await? {
        // They always lead to the server's public address (n94).
        Some(kubeify_core::routing::names::Base::Sslip { suffix, .. })
            if kubeify_db::tailscale::project_only(&state.pool, r.project_id).await? =>
        {
            Ok(Err((
                "tailscale_instant_address",
                format!(
                    "This project is Tailscale only, and instant addresses ({suffix}) are always public. Ask an organization admin to choose a domain for generated addresses in Settings → Domains and certificates, or add your own."
                ),
            )))
        }
        Some(base) => Ok(Ok((base, port))),
        // sslip.io-style names are on, but they are made from the server's
        // public IP address and this server has none Kubeify can use.
        None if db::settings(&state.pool).await?.sslip_enabled => Ok(Err((
            "no_public_address",
            format!(
                "Instant addresses (sslip.io) need a public IP address. Ask a Kubeify admin to set the public address on the server running {} or choose a domain for generated addresses.",
                r.name
            ),
        ))),
        None => Ok(Err((
            "no_generated_base",
            "Generated addresses aren’t set up. Ask an organization admin to choose a domain in Settings → Domains and certificates, or a Kubeify admin to set up a shared domain or instant addresses (sslip.io)."
                .to_owned(),
        ))),
    }
}

#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/domains", tag = "routing", operation_id = "listDomains",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "The resource's domains.", body = DomainList),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_domains(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<DomainList>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    let list = db::list_for_resource(&state.pool, r.id).await?;
    let (ports, compose) = domains::target_ports(&r);
    let routing = match r.server_id {
        Some(s) => Some(server_routing_view(&state, s).await?),
        None => None,
    };
    let generated_unavailable = generated_blocker(&state, &r)
        .await?
        .err()
        .map(|(reason, _)| reason.to_owned());
    let mut views: Vec<DomainView> = list.iter().map(DomainView::from).collect();
    domains::with_middlewares(&state.pool, &mut views).await?;
    fill_details(&state, &mut views).await?;
    let tailscale = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        crate::tailscale::of_server(&mut conn, r.server_id).await?
    };
    let settings = db::settings(&state.pool).await?;
    Ok(Json(DomainList {
        domains: views,
        ports,
        compose,
        routing,
        generated_available: generated_unavailable.is_none(),
        generated_unavailable,
        auto_domains: db::auto_domains(&state.pool, r.environment_id).await?,
        route_from_any_server: settings.route_from_any_server,
        ingress_hostname: settings.ingress_hostname,
        tailscale,
    }))
}

#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/domains/generate", tag = "routing", operation_id = "generateDomain",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 201, description = "Generated; the edge is updated in the background.", body = DomainView),
        (status = 200, description = "It already has a generated (or preview) name: that one.", body = DomainView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "No name can be generated: `no_generated_base` (no wildcard base or sslip.io-style names), `no_public_address` (sslip.io-style names, but the resource's server has no usable public IP address), `no_port`, `not_placed`, `compose`, `kind_not_routed`, `tailscale_instant_address` (a Tailscale-only project and only sslip.io-style names), or `name_taken`.", body = Problem, content_type = "application/problem+json"),
    ),
)]
/// Gives one app or service a generated name now (decision n55), whatever
/// its environment's setting: `<resource>-<environment>-<project>` under
/// the org's or instance's wildcard base, or an sslip.io-style name. It
/// also undoes an earlier removal (automatic names apply to it again).
pub async fn generate_domain(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse as _;
    // Nothing changed: the name it already has, not audited.
    let existing = async |d: &db::Domain| -> Result<axum::response::Response, ApiError> {
        let mut view = DomainView::from(d);
        domains::with_middlewares(&state.pool, std::slice::from_mut(&mut view)).await?;
        fill_details(&state, std::slice::from_mut(&mut view)).await?;
        let mut res = (StatusCode::OK, Json(view)).into_response();
        res.extensions_mut().insert(crate::audit::AuditExempt);
        Ok(res)
    };
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::DomainManage,
    )
    .await?;
    if let Some(d) = db::list_for_resource(&state.pool, r.id)
        .await?
        .into_iter()
        .find(|d| d.kind != "custom")
    {
        return existing(&d).await;
    }
    let (base, port) = generated_blocker(&state, &r)
        .await?
        .map_err(|(code, message)| generate_refused(code, message))?;
    let Some(c) = db::generated_candidate(&state.pool, r.id).await? else {
        return Err(not_found("resource", r.id));
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Named first, then the resource row: naming a preview's resource
    // updates the preview's row, and closing a preview locks the preview
    // before its resources (`github::preview::close_previews`).
    let Some(g) = crate::routing::insert_generated(&state, m.conn(), &c, &base, port).await? else {
        drop(m);
        if let Some(d) = db::list_for_resource(&state.pool, r.id)
            .await?
            .into_iter()
            .find(|d| d.kind != "custom")
        {
            return existing(&d).await;
        }
        return Err(generate_refused(
            "name_taken",
            format!(
                "The generated addresses for {} are taken. Add a custom domain.",
                r.name
            ),
        ));
    };
    db::set_generated_declined(m.conn(), r.id, false).await?;
    let d = db::get(&mut *m.conn(), g.id)
        .await?
        .ok_or_else(|| not_found("domain", g.id))?;
    let mut view = DomainView::from(&d);
    crate::tailscale::with_problems(m.conn(), std::slice::from_mut(&mut view)).await?;
    m.commit(
        AuditEntry::new("domain.generate", domain_audit(&d))
            .diff(None::<&DomainView>, Some(&view))
            .metadata(serde_json::json!({
                "resource_id": r.id, "hostname": g.host, "kind": g.kind,
            })),
    )
    .await?;
    if let Some(s) = r.server_id {
        crate::routing::kick(&state, s);
    }
    database_domain_changed(&state, &r).await;
    Ok((StatusCode::CREATED, Json(view)).into_response())
}

#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/domains", tag = "routing", operation_id = "createDomain",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = DomainRequest,
    responses(
        (status = 201, description = "Created; the edge is updated in the background.", body = DomainView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The name (and path) is already in use, it is the panel domain, or a control-plane instance is too old for `access: tailscale` (`tailscale_needs_upgrade`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input. On `access`: `tailscale_kubernetes`, `tailscale_database`, `tailscale_customer_domains`, `tailscale_instant_address`, `tailscale_mixed_access`, `tailscale_split_servers`; on `cloudflare_proxy`: `tailscale_only`.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_domain(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DomainRequest>,
) -> Result<(StatusCode, Json<DomainView>), ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::DomainManage,
    )
    .await?;
    let id = Uuid::now_v7();
    let attach = req.middlewares.clone();
    let proxy = check_proxy_choice(&r, req.cloudflare_proxy)?;
    let access = req.access;
    if access == Some(DomainAccess::Tailscale) {
        crate::tailscale::check_control_planes(&state).await?;
    }
    let mut w = domains::prepare(&state, &r, id, None, req).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if access == Some(DomainAccess::Tailscale) {
        crate::tailscale::check_no_replacement(m.conn()).await?;
    }
    let project_only = kubeify_db::tailscale::share_project(m.conn(), r.project_id).await?;
    domains::lock_database_domain(m.conn(), &r, id).await?;
    if let Some(list) = &attach {
        domains::check_middleware_list(m.conn(), r.org_id, r.kind == "database", list).await?;
    }
    let public_host = crate::routing::public_base_host(&state);
    domains::check_conflicts(m.conn(), r.org_id, id, &w, public_host.as_deref()).await?;
    domains::check_access(
        m.conn(),
        &r,
        id,
        &mut w,
        domains::AccessWrite {
            existing: None,
            requested: access,
            proxy,
        },
        project_only,
        |_| false,
    )
    .await?;
    db::insert(
        m.conn(),
        id,
        r.org_id,
        r.project_id,
        r.environment_id,
        r.id,
        "custom",
        &w,
        caller.user_id(),
    )
    .await
    .map_err(unique_conflict)?;
    if let Some(list) = &attach {
        kubeify_db::middlewares::set_for_domain(m.conn(), id, list).await?;
    }
    if let Some(p) = proxy {
        kubeify_db::cloudflare_dns::set_domain_proxied(&mut *m.conn(), id, p.to_pref()).await?;
    }
    let d = db::get(&mut *m.conn(), id)
        .await?
        .ok_or_else(|| not_found("domain", id))?;
    let mut view = DomainView::from(&d);
    domains::with_middlewares(m.conn(), std::slice::from_mut(&mut view)).await?;
    domains::with_cloudflare(m.conn(), std::slice::from_mut(&mut view)).await?;
    crate::tailscale::with_problems(m.conn(), std::slice::from_mut(&mut view)).await?;
    m.commit(
        AuditEntry::new("domain.create", domain_audit(&d))
            .diff(None::<&DomainView>, Some(&view))
            .metadata(serde_json::json!({"resource_id": r.id})),
    )
    .await?;
    if let Some(s) = r.server_id {
        crate::routing::kick(&state, s);
    }
    database_domain_changed(&state, &r).await;
    Ok((StatusCode::CREATED, Json(view)))
}

/// The Cloudflare views of domains (n78) and what is wrong with
/// Tailscale-only ones now (n94).
pub(crate) async fn fill_details(
    state: &AppState,
    views: &mut [DomainView],
) -> Result<(), ApiError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    domains::with_cloudflare(&mut conn, views).await?;
    crate::tailscale::with_problems(&mut conn, views).await?;
    Ok(())
}

/// A database's domain is always DNS only (Cloudflare's proxy carries no
/// database connections).
fn check_proxy_choice(
    r: &kubeify_db::deploy::Resource,
    p: Option<crate::cloudflare::dns::ProxyChoice>,
) -> Result<Option<crate::cloudflare::dns::ProxyChoice>, ApiError> {
    if r.kind == "database" && p == Some(crate::cloudflare::dns::ProxyChoice::On) {
        return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: "cloudflare_proxy".into(),
            code: "database_domain".into(),
            message: "Use Direct (DNS only) for a database. Cloudflare can’t forward database connections.".into(),
        }])
        .into());
    }
    Ok(p)
}

/// A database's domain changed: its certificate is checked now (names,
/// the domain's public certificate) instead of at the next hourly pass.
async fn database_domain_changed(state: &AppState, r: &kubeify_db::deploy::Resource) {
    if r.kind != "database" {
        return;
    }
    let key = format!(
        "domain:{}",
        time::OffsetDateTime::now_utc().unix_timestamp_nanos()
    );
    if let Err(e) = crate::ops::database_tls::enqueue(state, r.id.as_uuid(), &key, false).await {
        tracing::warn!(resource = %r.id, error = %e, "queueing a database certificate check");
    }
}

/// Loads a domain and authorizes `permission` on its resource.
pub(crate) async fn load_domain(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    permission: Permission,
) -> Result<(db::Domain, kubeify_db::deploy::Resource), ApiError> {
    let d = db::get(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("domain", id))?;
    let r = load_resource(state, caller, d.resource_id, false)
        .await
        .map_err(|_| not_found("domain", id))?;
    caller.authorize(permission, &resource_target(&r))?;
    Ok((d, r))
}

#[utoipa::path(
    get, path = "/api/v1/domains/{domain_id}", tag = "routing", operation_id = "getDomain",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    responses(
        (status = 200, description = "The domain.", body = DomainView),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_domain(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
) -> Result<Json<DomainView>, ApiError> {
    let (d, _) = load_domain(&state, &caller, domain_id, Permission::ResourceRead).await?;
    let mut view = DomainView::from(&d);
    domains::with_middlewares(&state.pool, std::slice::from_mut(&mut view)).await?;
    fill_details(&state, std::slice::from_mut(&mut view)).await?;
    Ok(Json(view))
}

#[utoipa::path(
    put, path = "/api/v1/domains/{domain_id}", tag = "routing", operation_id = "updateDomain",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    request_body = DomainRequest,
    responses(
        (status = 200, description = "Updated; the edge is updated in the background.", body = DomainView),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The name (and path) is already in use, or `cloudflare_proxy: off` on the origin of the resource's customer domains.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input. On `access`: `tailscale_kubernetes`, `tailscale_database`, `tailscale_customer_domains`, `tailscale_instant_address`, `tailscale_mixed_access`, `tailscale_split_servers`; on `cloudflare_proxy`: `tailscale_only`.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_domain(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DomainRequest>,
) -> Result<Json<DomainView>, ApiError> {
    let (before, r) = load_domain(&state, &caller, domain_id, Permission::DomainManage).await?;
    let attach = req.middlewares.clone();
    let proxy = check_proxy_choice(&r, req.cloudflare_proxy)?;
    let access = req.access;
    let becomes_private = access == Some(DomainAccess::Tailscale) && before.access == "public";
    if becomes_private {
        crate::tailscale::check_control_planes(&state).await?;
    }
    let access_kept = access.is_none();
    let mut w = domains::prepare(&state, &r, before.id, Some(&before), req).await?;
    // Generated and preview names belong to Kubeify (the preview URL, the
    // label under the wildcard base): their routing options can change,
    // their name cannot. Add a custom domain for another name.
    if before.kind != "custom" && w.hostname != before.hostname {
        return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: "hostname".into(),
            code: "generated_hostname".into(),
            message: format!(
                "You can’t rename a {} domain. Add a custom domain instead.",
                before.kind
            ),
        }])
        .into());
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if becomes_private {
        crate::tailscale::check_no_replacement(m.conn()).await?;
    }
    let project_only = kubeify_db::tailscale::share_project(m.conn(), r.project_id).await?;
    domains::lock_database_domain(m.conn(), &r, before.id).await?;
    if let Some(list) = &attach {
        domains::check_middleware_list(m.conn(), r.org_id, r.kind == "database", list).await?;
    }
    domains::check_origin_kept(m.conn(), &before, Some((&w.hostname, &w.path_prefix))).await?;
    domains::check_origin_proxy(m.conn(), &before, proxy).await?;
    let public_host = crate::routing::public_base_host(&state);
    domains::check_conflicts(m.conn(), r.org_id, before.id, &w, public_host.as_deref()).await?;
    // A request that leaves `access` out keeps what is stored now (another
    // write may have changed it since it was read).
    if access_kept && let Some(now) = db::get(&mut *m.conn(), before.id).await? {
        w.access = now.access;
    }
    let others = domains::check_access(
        m.conn(),
        &r,
        before.id,
        &mut w,
        domains::AccessWrite {
            existing: Some(&before),
            requested: access,
            proxy,
        },
        project_only,
        |t| {
            caller
                .authorize(Permission::DomainManage, &resource_target(t))
                .is_ok()
        },
    )
    .await?;
    let mut old = DomainView::from(&before);
    domains::with_middlewares(m.conn(), std::slice::from_mut(&mut old)).await?;
    domains::with_cloudflare(m.conn(), std::slice::from_mut(&mut old)).await?;
    db::update(m.conn(), before.id, &w)
        .await
        .map_err(unique_conflict)?;
    if let Some(list) = &attach {
        kubeify_db::middlewares::set_for_domain(m.conn(), before.id, list).await?;
    }
    if let Some(p) = proxy {
        kubeify_db::cloudflare_dns::set_domain_proxied(&mut *m.conn(), before.id, p.to_pref())
            .await?;
    }
    let d = db::get(&mut *m.conn(), before.id)
        .await?
        .ok_or_else(|| not_found("domain", before.id))?;
    let mut view = DomainView::from(&d);
    domains::with_middlewares(m.conn(), std::slice::from_mut(&mut view)).await?;
    domains::with_cloudflare(m.conn(), std::slice::from_mut(&mut view)).await?;
    crate::tailscale::with_problems(m.conn(), std::slice::from_mut(&mut view)).await?;
    let mut meta = serde_json::json!({"resource_id": r.id});
    if before.basic_auth_sealed != d.basic_auth_sealed {
        meta["basic_auth_changed"] = serde_json::Value::Bool(true);
    }
    let mut entries = vec![
        AuditEntry::new("domain.update", domain_audit(&d))
            .diff(Some(&old), Some(&view))
            .metadata(meta),
    ];
    // The other paths of the name changed with it (n94).
    for (o, _) in &others {
        entries.push(
            AuditEntry::new("domain.update", domain_audit(o))
                .diff(
                    Some(&serde_json::json!({"access": o.access})),
                    Some(&serde_json::json!({"access": w.access})),
                )
                .metadata(serde_json::json!({
                    "resource_id": o.resource_id, "path_prefix": o.path_prefix,
                    "changed_with": d.id,
                })),
        );
    }
    m.commit_many(entries).await?;
    let mut servers: Vec<ServerId> = others
        .iter()
        .filter_map(|(_, t)| t.server_id)
        .chain(r.server_id)
        .collect();
    servers.sort_unstable();
    servers.dedup();
    for s in servers {
        crate::routing::kick(&state, s);
    }
    database_domain_changed(&state, &r).await;
    Ok(Json(view))
}

#[utoipa::path(
    delete, path = "/api/v1/domains/{domain_id}", tag = "routing", operation_id = "deleteDomain",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    responses(
        (status = 204, description = "Deleted; the edge stops routing it in the background."),
        (status = 403, description = "Missing domain:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_domain(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (d, r) = load_domain(&state, &caller, domain_id, Permission::DomainManage).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    domains::check_origin_kept(m.conn(), &d, None).await?;
    let mut old = DomainView::from(&d);
    domains::with_middlewares(m.conn(), std::slice::from_mut(&mut old)).await?;
    db::delete(m.conn(), d.id).await?;
    // A generated or preview name removed by hand stays removed (n55):
    // automatic names skip the resource until one is generated on request
    // (for a preview too: the name came back within seconds otherwise, so
    // a preview's app could not be taken offline). The preview's URL must
    // not keep naming the removed host: it moves to the environment's next
    // generated name, or is cleared.
    //
    // The preview row before the resource row: closing a preview locks
    // them in that order (`github::preview::close_previews`).
    if d.kind != "custom" {
        db::repoint_preview_url(m.conn(), d.environment_id, &d.hostname).await?;
        db::set_generated_declined(m.conn(), r.id, true).await?;
    }
    m.commit(
        AuditEntry::new("domain.delete", domain_audit(&d)).diff(Some(&old), None::<&DomainView>),
    )
    .await?;
    if let Some(s) = r.server_id {
        crate::routing::kick(&state, s);
    }
    database_domain_changed(&state, &r).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn expected_addresses(state: &AppState, server: Option<ServerId>) -> Vec<IpAddr> {
    match server {
        Some(s) => crate::routing::public_address(state, s)
            .await
            .into_iter()
            .collect(),
        None => Vec::new(),
    }
}

/// The hint for a name whose record Kubeify manages at Cloudflare (its
/// own row, or the generated names' wildcard covering it).
pub(crate) async fn managed_dns_check(
    state: &AppState,
    hostname: &str,
) -> Result<Option<DnsCheck>, ApiError> {
    let host = hostname.trim_end_matches('.').to_ascii_lowercase();
    let row = match kubeify_db::cloudflare_dns::get_name(&state.pool, &host).await? {
        Some(r) => Some(r),
        None => match host.split_once('.') {
            Some((_, parent)) => {
                kubeify_db::cloudflare_dns::get_name(&state.pool, &format!("*.{parent}")).await?
            }
            None => None,
        },
    };
    Ok(row.as_ref().and_then(dns::managed))
}

/// The DNS check of a Tailscale-only domain (decision n94): its records
/// must name the server's tailnet addresses.
pub(crate) async fn tailscale_dns_check(
    state: &AppState,
    hostname: &str,
    server: Option<ServerId>,
) -> Result<DnsCheck, ApiError> {
    let host = hostname.trim_end_matches('.').to_ascii_lowercase();
    // Only a record of its own: the generated names' wildcard leads to the
    // public addresses.
    if let Some(row) = kubeify_db::cloudflare_dns::get_name(&state.pool, &host).await?
        && let Some(check) = dns::managed(&row)
        && check.status == "ok"
    {
        return Ok(check);
    }
    let expected = match server {
        Some(s) => crate::tailscale::addresses(state, s).await?,
        None => Vec::new(),
    };
    let cf = crate::cloudflare::ranges::current(&state.pool).await;
    Ok(dns::check_tailscale(&cf, hostname, &expected).await)
}

/// A DNS check of `hostname` routed on `server` for a resource of
/// `environment`: with route from any server (n60) any Kubeify server's
/// public address, or the ingress host name's addresses, is fine. Not for
/// a Kubernetes environment: Docker edges do not forward to clusters, so
/// its names must point at the cluster (the per-target check).
pub(crate) async fn dns_check(
    state: &AppState,
    hostname: &str,
    server: Option<ServerId>,
    environment: kubeify_core::EnvironmentId,
) -> Result<DnsCheck, ApiError> {
    // A record Kubeify manages at Cloudflare (n78): its state is known.
    if let Some(check) = managed_dns_check(state, hostname).await? {
        return Ok(check);
    }
    let own = expected_addresses(state, server).await;
    let settings = db::settings(&state.pool).await?;
    let cluster = server.is_none()
        || crate::k8s::deploy::target(state, environment)
            .await?
            .is_some();
    let cf = crate::cloudflare::ranges::current(&state.pool).await;
    if !settings.route_from_any_server || cluster {
        return Ok(dns::check(&cf, hostname, &own).await);
    }
    let mut any = own.clone();
    for s in crate::routing::ingress_servers(state).await? {
        any.extend(crate::routing::public_address(state, s).await);
    }
    any.sort();
    any.dedup();
    Ok(dns::check_any(
        &cf,
        hostname,
        &own,
        &any,
        settings.ingress_hostname.as_deref(),
    )
    .await)
}

#[utoipa::path(
    get, path = "/api/v1/domains/{domain_id}/dns", tag = "routing", operation_id = "checkDomainDns",
    params(("domain_id" = Uuid, Path, description = "Domain ID")),
    responses(
        (status = 200, description = "Whether the name resolves to the resource's server (a hint, never a blocker).", body = DnsCheck),
        (status = 404, description = "No such domain (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_domain_dns(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(domain_id): ApiPath<Uuid>,
) -> Result<Json<DnsCheck>, ApiError> {
    let (d, r) = load_domain(&state, &caller, domain_id, Permission::ResourceRead).await?;
    if d.tailscale() {
        return Ok(Json(
            tailscale_dns_check(&state, &d.hostname, r.server_id).await?,
        ));
    }
    Ok(Json(
        dns_check(&state, &d.hostname, r.server_id, r.environment_id).await?,
    ))
}

/// A host name to check before saving.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct DnsCheckRequest {
    /// Host name (`app.example.com` or `*.example.com`).
    pub hostname: String,
    /// Who it will be for (decision n94): a `tailscale` name is compared
    /// with the server's tailnet addresses. Omitted: public, or Tailscale
    /// only when the project is.
    #[serde(default)]
    pub access: Option<DomainAccess>,
}

#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/domains/dns-check", tag = "routing", operation_id = "checkHostnameDns",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = DnsCheckRequest,
    responses(
        (status = 200, description = "Whether the name resolves to the resource's server.", body = DnsCheck),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not a valid host name.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_hostname_dns(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DnsCheckRequest>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse as _;
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    let host = parse_hostname(&req.hostname).map_err(|(code, message)| {
        CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: "hostname".into(),
            code,
            message,
        }])
    })?;
    let private = req.access == Some(DomainAccess::Tailscale)
        || kubeify_db::tailscale::project_only(&state.pool, r.project_id).await?;
    let check = if private {
        tailscale_dns_check(&state, host.as_str(), r.server_id).await?
    } else {
        dns_check(&state, host.as_str(), r.server_id, r.environment_id).await?
    };
    // A lookup, not a change (POST only to carry the host name).
    let mut res = Json(check).into_response();
    res.extensions_mut().insert(crate::audit::AuditExempt);
    Ok(res)
}

// ------------------------------------------------- what a base publishes

/// What giving generated names a base would publish within seconds: the
/// resources waiting for a name (apps of environments that publish every
/// app, apps and services of active pull request previews, with a port
/// and no name yet) that have no base now (decision n56).
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct WouldPublish {
    /// How many resources would get a public name.
    pub resources: usize,
    /// In how many environments.
    pub environments: usize,
    /// The first ten the caller may read, by slug.
    pub examples: Vec<WouldPublishItem>,
}

/// One resource that would be published.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WouldPublishItem {
    /// Its org's slug (instance-wide settings only).
    pub org: Option<String>,
    /// Project slug.
    pub project: String,
    /// Environment slug.
    pub environment: String,
    /// Resource slug.
    pub resource: String,
}

/// What each instance-wide setting would publish now.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InstanceWouldPublish {
    /// Turning on sslip.io-style names.
    pub sslip: WouldPublish,
    /// Setting a wildcard base.
    pub base: WouldPublish,
}

async fn would_publish(
    state: &AppState,
    caller: &Caller,
    scope: crate::routing::PublishScope,
) -> Result<WouldPublish, ApiError> {
    let found = crate::routing::would_publish(state, scope).await?;
    let instance = !matches!(scope, crate::routing::PublishScope::Org(_));
    let environments: std::collections::BTreeSet<_> =
        found.iter().map(|c| c.environment_id).collect();
    let mut examples = Vec::new();
    for c in &found {
        if examples.len() == 10 {
            break;
        }
        // Names only of resources the caller may read (instance admins
        // read every org's).
        let target = kubeify_core::authz::Target::Resource {
            org_id: c.org_id,
            project_id: c.project_id,
            environment_id: c.environment_id,
            resource_id: c.resource_id,
        };
        if !instance && caller.authorize(Permission::ResourceRead, &target).is_err() {
            continue;
        }
        let org = if instance {
            kubeify_db::tenancy::get_org(&state.pool, c.org_id)
                .await?
                .map(|o| o.slug)
        } else {
            None
        };
        examples.push(WouldPublishItem {
            org,
            project: c.project_slug.clone(),
            environment: c.environment_slug.clone(),
            resource: c.resource_slug.clone(),
        });
    }
    Ok(WouldPublish {
        resources: found.len(),
        environments: environments.len(),
        examples,
    })
}

// ------------------------------------------------------ instance settings

/// Instance routing settings.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RoutingSettingsView {
    /// Panel domain: the dashboard and API on 443 (D8). Null: only the
    /// bootstrap port.
    pub panel_domain: Option<String>,
    /// A new panel domain being prepared while the bootstrap port is
    /// closed: served next to the current one (its certificate is ordered)
    /// until it passes the readiness check; save it again to switch. Null:
    /// none.
    pub panel_domain_pending: Option<String>,
    /// The bootstrap port no longer serves the dashboard (it still carries
    /// the agents' join endpoint).
    pub bootstrap_disabled: bool,
    /// Wildcard base for generated names (`apps.example.com` → names like
    /// `web-production-shop.apps.example.com`; needs a `*.apps.example.com`
    /// DNS record).
    pub preview_base_domain: Option<String>,
    /// Fall back to sslip.io-style names (`<name>.<ip-dashed>.sslip.io`)
    /// without a wildcard base. Off by default: a third-party DNS service
    /// sees every lookup, and names are guessable from the server's IP.
    pub sslip_enabled: bool,
    /// DNS suffix of sslip.io-style names.
    pub sslip_suffix: String,
    /// Every server's edge answers every domain and forwards it over the
    /// mesh to the server running the app (decision n60). On by default.
    pub route_from_any_server: bool,
    /// The host name app domains point at with a CNAME (e.g.
    /// `ingress.example.com`, whose A/AAAA records list one or more
    /// Kubeify servers). Shown in domain setup instructions and accepted by
    /// DNS checks; Kubeify does not manage its records. Null: not set.
    pub ingress_hostname: Option<String>,
    /// The instance is behind Cloudflare's proxy (decision n77): the edges
    /// trust `X-Forwarded-For` from Cloudflare's ranges (allowlists, rate
    /// limits and apps see the visitor), the panel reads
    /// `CF-Connecting-IP` from them, and servers whose Cloudflare-only
    /// firewall is `auto` admit only Cloudflare on 80/443 when every name
    /// they answer is proxied (`GET /instance/origin`). Off by default.
    pub behind_cloudflare: bool,
    /// Things to know about the saved settings (for example custom domains
    /// of organizations already one label under a new wildcard base: they
    /// keep their names, and generated names avoid them).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// What turning on sslip.io-style names, or setting a wildcard base,
    /// would publish now, across every org (only on `GET`; null in the
    /// `PUT` answer, which does not wait for the names to be given out).
    pub would_publish: Option<InstanceWouldPublish>,
}

impl From<db::RoutingSettings> for RoutingSettingsView {
    fn from(s: db::RoutingSettings) -> Self {
        Self {
            panel_domain: s.panel_domain,
            panel_domain_pending: s.panel_domain_pending,
            bootstrap_disabled: s.bootstrap_disabled,
            preview_base_domain: s.preview_base_domain,
            sslip_enabled: s.sslip_enabled,
            sslip_suffix: s.sslip_suffix,
            route_from_any_server: s.route_from_any_server,
            ingress_hostname: s.ingress_hostname,
            behind_cloudflare: s.behind_cloudflare,
            warnings: Vec::new(),
            would_publish: None,
        }
    }
}

#[utoipa::path(
    get, path = "/api/v1/instance/routing", tag = "routing", operation_id = "getRoutingSettings",
    responses(
        (status = 200, description = "Instance routing settings.", body = RoutingSettingsView),
        (status = 403, description = "Instance admins only.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_routing_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<RoutingSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let mut view = RoutingSettingsView::from(db::settings(&state.pool).await?);
    view.would_publish = Some(InstanceWouldPublish {
        sslip: would_publish(&state, &caller, crate::routing::PublishScope::Sslip).await?,
        base: would_publish(&state, &caller, crate::routing::PublishScope::InstanceBase).await?,
    });
    Ok(Json(view))
}

/// Changes instance routing settings (omitted fields unchanged; an empty
/// string clears a name).
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct RoutingSettingsRequest {
    /// Panel domain ("" to remove; removing it re-enables the bootstrap
    /// port). While the bootstrap port is closed a new name replaces the
    /// current one only once it passes the panel check (DNS, a valid
    /// certificate on every control-plane Traefik, HTTPS answering);
    /// until then it is kept as `panel_domain_pending` (served and
    /// certified next to the current name) and the request fails with
    /// `412`. Sending the current name cancels a pending change.
    #[serde(default)]
    pub panel_domain: Option<String>,
    /// Disable the bootstrap port for the dashboard. Needs `confirm` (the
    /// panel domain) and a passing panel check (valid certificate, HTTPS
    /// answering) — otherwise `412 panel_not_ready`.
    #[serde(default)]
    pub bootstrap_disabled: Option<bool>,
    /// Wildcard base ("" to remove).
    #[serde(default)]
    pub preview_base_domain: Option<String>,
    /// sslip.io-style fallback.
    #[serde(default)]
    pub sslip_enabled: Option<bool>,
    /// Route from any server (n60).
    #[serde(default)]
    pub route_from_any_server: Option<bool>,
    /// Ingress host name ("" to remove).
    #[serde(default)]
    pub ingress_hostname: Option<String>,
    /// Behind Cloudflare (n77).
    #[serde(default)]
    pub behind_cloudflare: Option<bool>,
    /// Typed panel domain, required to disable the bootstrap port.
    #[serde(default)]
    pub confirm: Option<String>,
}

fn name_field(field: &str, input: &str) -> Result<Option<String>, ApiError> {
    let t = input.trim();
    if t.is_empty() {
        return Ok(None);
    }
    let fail = |code: &str, message: String| {
        ApiError::from(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: field.into(),
            code: code.into(),
            message,
        }]))
    };
    let d = DomainName::parse(t, DomainPolicy::HOSTNAME).map_err(|e| {
        fail(
            kubeify_core::error::ValidationFailure::code(&e),
            e.to_string(),
        )
    })?;
    if is_reserved_hostname(d.as_str()) {
        return Err(fail(
            "domain_reserved",
            "Choose another name. This one is reserved for internal or special use.".into(),
        ));
    }
    Ok(Some(d.as_str().to_owned()))
}

#[utoipa::path(
    put, path = "/api/v1/instance/routing", tag = "routing", operation_id = "updateRoutingSettings",
    request_body = RoutingSettingsRequest,
    responses(
        (status = 200, description = "Saved; control-plane hosts are updated in the background.", body = RoutingSettingsView),
        (status = 403, description = "Instance admins only.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The panel domain is used by an app's domain.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "The panel domain does not work yet over HTTPS with a valid certificate: the bootstrap port stays open, or (bootstrap port closed) the new name is kept as `panel_domain_pending` next to the current one.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input or missing confirmation.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_routing_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<RoutingSettingsRequest>,
) -> Result<Json<RoutingSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let before = db::settings(&state.pool).await?;
    let mut next = before.clone();
    // Set when a new panel name is kept pending (bootstrap closed, not
    // ready yet): saved, then answered with 412.
    let mut not_ready: Option<String> = None;
    if let Some(p) = &req.panel_domain {
        let want = name_field("panel_domain", p)?;
        match want {
            Some(w) if Some(&w) != before.panel_domain.as_ref() && before.bootstrap_disabled => {
                // The bootstrap port is closed: switching to a name that does
                // not work yet would lock administrators out. Keep serving
                // the current name until the new one passes the same check
                // that closing the bootstrap port needs.
                let check = panel_check_for(&state, &w).await;
                if check.ready {
                    next.panel_domain = Some(w);
                    next.panel_domain_pending = None;
                } else {
                    not_ready = Some(format!(
                        "{w} isn’t ready. {} The dashboard stays at {} while Kubeify requests a certificate and serves {w} alongside it. Save again after the check passes.",
                        check.message,
                        before.panel_domain.as_deref().unwrap_or_default()
                    ));
                    next.panel_domain_pending = Some(w);
                }
            }
            want => {
                if want.is_none() {
                    next.bootstrap_disabled = false;
                }
                next.panel_domain = want;
                next.panel_domain_pending = None;
            }
        }
    }
    if let Some(b) = &req.preview_base_domain {
        next.preview_base_domain = name_field("preview_base_domain", b)?;
    }
    if let Some(s) = req.sslip_enabled {
        next.sslip_enabled = s;
    }
    if let Some(s) = req.route_from_any_server {
        next.route_from_any_server = s;
    }
    if let Some(h) = &req.ingress_hostname {
        next.ingress_hostname = name_field("ingress_hostname", h)?;
    }
    if let Some(b) = req.behind_cloudflare {
        next.behind_cloudflare = b;
    }
    if let Some(off) = req.bootstrap_disabled {
        if off && !before.bootstrap_disabled {
            let Some(panel) = next.panel_domain.clone() else {
                return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
                    field: "bootstrap_disabled".into(),
                    code: "panel_domain_required".into(),
                    message: "Set a dashboard domain first.".into(),
                }])
                .into());
            };
            super::common::check_confirm(req.confirm.as_deref().unwrap_or(""), &panel)?;
            if next.panel_domain != before.panel_domain {
                return Err(CoreError::PreconditionFailed(
                    "Save and check the dashboard domain before turning off the setup port.".into(),
                )
                .into());
            }
            let check = panel_check_for(&state, &panel).await;
            if !check.ready {
                return Err(CoreError::PreconditionFailed(format!(
                    "The dashboard domain isn’t ready. Details: {}",
                    check.message
                ))
                .into());
            }
        }
        next.bootstrap_disabled = off && next.panel_domain.is_some();
    }
    if next.preview_base_domain.is_some()
        && (next.panel_domain == next.preview_base_domain
            || next.panel_domain_pending == next.preview_base_domain)
    {
        return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: "preview_base_domain".into(),
            code: "same_as_panel".into(),
            message: "Use a different domain for generated addresses and the dashboard.".into(),
        }])
        .into());
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // The same instance-name checks (and hostname locks) as domain writes:
    // no org may already own or serve a name the instance takes.
    let panels: Vec<&String> = [
        next.panel_domain
            .as_ref()
            .filter(|_| next.panel_domain != before.panel_domain),
        next.panel_domain_pending
            .as_ref()
            .filter(|_| next.panel_domain_pending != before.panel_domain_pending),
    ]
    .into_iter()
    .flatten()
    .collect();
    let base = next
        .preview_base_domain
        .as_ref()
        .filter(|_| next.preview_base_domain != before.preview_base_domain);
    // Every hostname lock of this write, taken up front in one sorted order
    // (the checks below take them again; advisory locks are re-entrant):
    // two separately sorted sets could deadlock with an org's base write
    // (DS 5 #5).
    let mut locks: Vec<String> = panels
        .iter()
        .flat_map(|p| std::iter::once((*p).clone()).chain(domains::covering_wildcard(p)))
        .chain(base.into_iter().flat_map(|b| [b.clone(), format!("*.{b}")]))
        .collect();
    locks.sort_unstable();
    locks.dedup();
    for n in &locks {
        db::lock_hostname(m.conn(), n).await?;
    }
    for p in panels {
        domains::check_instance_name(m.conn(), p).await?;
    }
    let mut warnings = Vec::new();
    if let Some(b) = base {
        warnings = domains::check_instance_base(m.conn(), b).await?;
    }
    db::put_settings(m.conn(), &next, caller.user_id()).await?;
    let (old, mut new) = (
        RoutingSettingsView::from(before.clone()),
        RoutingSettingsView::from(next.clone()),
    );
    m.commit(
        AuditEntry::new(
            "instance.routing.update",
            AuditTarget::instance("routing_settings", None, "routing"),
        )
        .diff(Some(&old), Some(&new)),
    )
    .await?;
    new.warnings = warnings;
    // Absolute links follow the panel domain at once here; other instances
    // on the `put_settings` notification (`public_url::listen`).
    if next.panel_domain != before.panel_domain
        && let Err(e) = crate::public_url::refresh(&state).await
    {
        tracing::warn!(error = %e, "cannot read the panel domain");
    }
    crate::routing::kick_control_plane(&state);
    if next.behind_cloudflare != before.behind_cloudflare {
        // This instance's panel at once; the others within
        // `origin::TRUST_REFRESH`.
        if let Err(e) = crate::routing::origin::refresh_trust(&state).await {
            tracing::warn!(error = %e, "Cloudflare trust");
        }
    }
    if next.route_from_any_server != before.route_from_any_server
        || next.panel_domain != before.panel_domain
        || next.panel_domain_pending != before.panel_domain_pending
        || next.behind_cloudflare != before.behind_cloudflare
    {
        // Every server's forwarding (and the panel's names on them).
        crate::routing::kick_all(&state);
    }
    if let Some(msg) = not_ready {
        return Err(CoreError::PreconditionFailed(msg).into());
    }
    if next.preview_base_domain != before.preview_base_domain || next.sslip_enabled {
        let s = state.clone();
        tokio::spawn(async move {
            match crate::routing::ensure_generated(&s).await {
                Ok(servers) => {
                    for server in servers {
                        crate::routing::kick(&s, server);
                    }
                }
                Err(e) => tracing::warn!(error = %e, "generated domains"),
            }
        });
    }
    Ok(Json(new))
}

/// Whether the panel domain works.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PanelCheck {
    /// The panel domain.
    pub panel_domain: String,
    /// DNS hint (expected: the control-plane hosts' addresses).
    pub dns: DnsCheck,
    /// Certificate state (`valid`, `expiring`, `issuing`, `failed`,
    /// `pending`, `none`).
    pub certificate: String,
    /// `GET https://<panel>/api/v1/ready` succeeded with a trusted
    /// certificate.
    pub https_ok: bool,
    /// That answer came from this installation (a one-time probe only its
    /// database can answer), not from another server the name reaches.
    pub instance_ok: bool,
    /// Ready to disable the bootstrap port.
    pub ready: bool,
    /// What is missing, in plain words.
    pub message: String,
}

/// 32 random hex characters (`None` without a random source).
fn probe_token() -> Option<String> {
    let mut b = [0_u8; 16];
    getrandom::fill(&mut b).ok()?;
    Some(b.iter().map(|x| format!("{x:02x}")).collect())
}

async fn panel_check_for(state: &AppState, panel: &str) -> PanelCheck {
    let mut expected = Vec::new();
    if let Ok(servers) = db::control_plane_servers(&state.pool).await {
        for s in servers {
            expected.extend(crate::routing::public_address(state, s).await);
        }
    }
    // Route from any server (n60): every app server's edge forwards the
    // panel domain to the control plane too.
    let settings = db::settings(&state.pool).await.ok();
    let cf = crate::cloudflare::ranges::current(&state.pool).await;
    let managed = managed_dns_check(state, panel).await.ok().flatten();
    let mut dns = match settings.filter(|s| s.route_from_any_server) {
        _ if managed.is_some() => managed.clone().unwrap_or_default(),
        Some(s) => {
            let mut any = expected.clone();
            if let Ok(list) = crate::routing::ingress_servers(state).await {
                for srv in list {
                    any.extend(crate::routing::public_address(state, srv).await);
                }
            }
            any.sort();
            any.dedup();
            dns::check_any(&cf, panel, &expected, &any, s.ingress_hostname.as_deref()).await
        }
        None => dns::check(&cf, panel, &expected).await,
    };
    // Valid for the switch: a valid (or expiring) certificate that every
    // control-plane Traefik confirmed it serves.
    let (certificate, delivered) =
        match crate::certs::status::for_hostnames(&state.pool, None, &[panel.to_owned()]).await {
            Ok(list) => list.first().map_or_else(
                || ("none".to_owned(), false),
                |s| {
                    let cp: Vec<_> = s
                        .deliveries
                        .iter()
                        .filter(|d| d.target == "control_plane")
                        .collect();
                    (
                        serde_json::to_value(s.state)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                        !cp.is_empty() && cp.iter().all(|d| d.applied),
                    )
                },
            ),
            Err(_) => ("unknown".to_owned(), false),
        };
    // The panel is served on the public HTTPS port: the installer's
    // Traefik on 443, or the edge (`deploy.edge_websecure_port`) passing it
    // through when the installer's Traefik does not publish 443.
    let base = crate::public_url::panel_base_url(panel, state.config.deploy.edge_websecure_port);
    // A one-time probe only this installation's database answers: a valid
    // certificate and a 200 from `/api/v1/ready` alone could come from any
    // server the name (or a stale DNS record) points to.
    let (nonce, answer) = probe_token().zip(probe_token()).unwrap_or_default();
    let stored = !nonce.is_empty()
        && db::put_panel_probe(&state.pool, &nonce, &answer, 120)
            .await
            .is_ok();
    let (https, instance) = async {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?;
        let r = client
            .get(format!("{base}/api/v1/ready?probe={nonce}"))
            .send()
            .await
            .ok()?;
        let ok = r.status().is_success();
        let body: serde_json::Value = r.json().await.unwrap_or_default();
        Some((
            ok,
            stored && body["probe"].as_str() == Some(answer.as_str()),
        ))
    }
    .await
    .unwrap_or((false, false));
    let _ = db::delete_panel_probe(&state.pool, &nonce).await;
    if instance {
        dns::confirm_proxied(&mut dns);
    }
    let cert_ok = matches!(certificate.as_str(), "valid" | "expiring") && delivered;
    let ready = cert_ok && https && instance;
    let message = if ready {
        "The dashboard domain works over HTTPS with a trusted certificate.".to_owned()
    } else if cert_ok && https {
        format!(
            "{base} responds, but the address points elsewhere. Check the DNS record at your domain provider or wait for an old record to expire. {}",
            dns.message
        )
    } else if !cert_ok {
        format!(
            "The main Kubeify server doesn’t have a valid HTTPS certificate for {panel} yet ({certificate}{}). {}",
            if delivered { "" } else { ", not delivered" },
            dns.message
        )
    } else {
        format!(
            "The main Kubeify server couldn’t reach {base}/api/v1/ready. {}",
            dns.message
        )
    };
    PanelCheck {
        panel_domain: panel.to_owned(),
        dns,
        certificate,
        https_ok: https,
        instance_ok: instance,
        ready,
        message,
    }
}

#[utoipa::path(
    post, path = "/api/v1/instance/routing/panel-check", tag = "routing", operation_id = "checkPanelDomain",
    responses(
        (status = 200, description = "DNS, certificate and HTTPS checks of the panel domain.", body = PanelCheck),
        (status = 403, description = "Instance admins only.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "No panel domain set.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn check_panel_domain(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<PanelCheck>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let Some(panel) = db::settings(&state.pool).await?.panel_domain else {
        return Err(CoreError::Conflict("Set a dashboard domain first.".into()).into());
    };
    Ok(Json(panel_check_for(&state, &panel).await))
}

// ------------------------------------------------------- org settings

/// An org's preview-domain settings.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OrgRoutingSettings {
    /// Wildcard base for this org's generated names (null: the instance's).
    pub preview_base_domain: Option<String>,
}

/// An org's preview-domain settings, and what setting a base would do.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OrgRoutingView {
    /// Wildcard base for this org's generated names (null: the instance's).
    pub preview_base_domain: Option<String>,
    /// What setting a base would publish now in this org (examples only of
    /// resources the caller may read). Only on `GET`, and only for callers
    /// who may change the org's settings; null otherwise.
    pub would_publish: Option<WouldPublish>,
}

#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/routing", tag = "routing", operation_id = "getOrgRouting",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "The org's routing settings.", body = OrgRoutingView),
        (status = 404, description = "No such org (or not a member).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_org_routing(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<OrgRoutingView>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    // Only for those who can set the base: the counts cover the whole org,
    // including projects a member may not read.
    let manages = caller
        .authorize(
            Permission::SettingsManage,
            &kubeify_core::authz::Target::Org { org_id: org.id },
        )
        .is_ok();
    Ok(Json(OrgRoutingView {
        preview_base_domain: db::org_base(&state.pool, org.id).await?,
        would_publish: if manages {
            Some(would_publish(&state, &caller, crate::routing::PublishScope::Org(org.id)).await?)
        } else {
            None
        },
    }))
}

#[utoipa::path(
    put, path = "/api/v1/orgs/{org_id}/routing", tag = "routing", operation_id = "updateOrgRouting",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = OrgRoutingSettings,
    responses(
        (status = 200, description = "Saved (existing generated names keep their host).", body = OrgRoutingView),
        (status = 403, description = "Missing settings:manage on the org.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Names under this base are used by another organization or the instance.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_org_routing(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<OrgRoutingSettings>,
) -> Result<Json<OrgRoutingView>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(
        Permission::SettingsManage,
        &kubeify_core::authz::Target::Org { org_id: org.id },
    )?;
    let base = match &req.preview_base_domain {
        Some(b) => name_field("preview_base_domain", b)?,
        None => None,
    };
    let before = OrgRoutingSettings {
        preview_base_domain: db::org_base(&state.pool, org.id).await?,
    };
    let after = OrgRoutingSettings {
        preview_base_domain: base.clone(),
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if let Some(b) = base.as_deref()
        && before.preview_base_domain.as_deref() != Some(b)
    {
        // The org's generated names live under `*.b`: the shared
        // instance-name check of both the wildcard and its apex (no other
        // org's names or wildcard, not the instance's base, panel domain or
        // public address), under the same hostname locks as domain writes.
        let wildcard = format!("*.{b}");
        let mut locks: Vec<String> = vec![wildcard.clone(), b.to_owned()];
        locks.extend(domains::covering_wildcard(b));
        locks.sort_unstable();
        locks.dedup();
        for n in &locks {
            db::lock_hostname(m.conn(), n).await?;
        }
        let settings = db::settings(&mut *m.conn()).await?;
        let public_host = crate::routing::public_base_host(&state);
        let taken = |e: CoreError| match e {
            CoreError::Conflict(msg) => CoreError::Conflict(format!(
                "Another organization or this Kubeify already uses addresses under “{b}”. Details: {msg}"
            )),
            other => other,
        };
        domains::check_org_base(
            m.conn(),
            org.id,
            &wildcard,
            &settings,
            public_host.as_deref(),
        )
        .await
        .map_err(taken)?;
        domains::check_ownership(m.conn(), org.id, b, &settings, public_host.as_deref())
            .await
            .map_err(taken)?;
        if db::by_hostname(&mut *m.conn(), &wildcard)
            .await?
            .iter()
            .any(|d| d.org_id != org.id)
        {
            return Err(taken(CoreError::Conflict(format!(
                "Another organization uses the wildcard domain “{wildcard}”."
            )))
            .into());
        }
    }
    db::put_org_base(m.conn(), org.id, base.as_deref()).await?;
    m.commit(
        AuditEntry::new(
            "org.routing.update",
            AuditTarget::org(org.id, "org_routing", org.id, &org.slug),
        )
        .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(OrgRoutingView {
        preview_base_domain: after.preview_base_domain,
        would_publish: None,
    }))
}

// --------------------------------------------------- environment settings

/// Generated domains of an environment.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EnvironmentRouting {
    /// Every app with a TCP port gets a generated name (under the wildcard
    /// base, or an sslip.io-style name when enabled), except one whose
    /// generated name was removed by hand. Services get one only on
    /// request. Off for every new environment: apps are private until
    /// someone generates or adds a domain, or turns this on (decision n56).
    pub auto_domains: bool,
    /// Read-only (ignored on `PUT`): the org has a base for generated
    /// names (its own or the instance's wildcard base, or sslip.io-style
    /// names turned on). Without one, nothing is generated.
    #[serde(default)]
    pub base_available: bool,
}

#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/routing", tag = "routing", operation_id = "getEnvironmentRouting",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "The environment's routing settings.", body = EnvironmentRouting),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_environment_routing(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<EnvironmentRouting>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    Ok(Json(EnvironmentRouting {
        auto_domains: db::auto_domains(&state.pool, env.id).await?,
        base_available: db::base_available(&state.pool, env.org_id).await?,
    }))
}

#[utoipa::path(
    put, path = "/api/v1/environments/{environment_id}/routing", tag = "routing", operation_id = "updateEnvironmentRouting",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = EnvironmentRouting,
    responses(
        (status = 200, description = "Saved; generated names appear within seconds (turning it off keeps existing ones).", body = EnvironmentRouting),
        (status = 403, description = "Missing domain:manage on the environment.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_environment_routing(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<EnvironmentRouting>,
) -> Result<Json<EnvironmentRouting>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::DomainManage, &environment_target(&env))?;
    let base_available = db::base_available(&state.pool, env.org_id).await?;
    let before = EnvironmentRouting {
        auto_domains: db::auto_domains(&state.pool, env.id).await?,
        base_available,
    };
    let req = EnvironmentRouting {
        auto_domains: req.auto_domains,
        base_available,
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::put_auto_domains(m.conn(), env.id, req.auto_domains).await?;
    m.commit(
        AuditEntry::new(
            "environment.routing.update",
            AuditTarget::org(env.org_id, "environment", env.id, &env.slug)
                .in_project(env.project_id)
                .in_environment(env.id),
        )
        .diff(Some(&before), Some(&req)),
    )
    .await?;
    if req.auto_domains {
        let s = state.clone();
        tokio::spawn(async move {
            match crate::routing::ensure_generated(&s).await {
                Ok(servers) => {
                    for server in servers {
                        crate::routing::kick(&s, server);
                    }
                }
                Err(e) => tracing::warn!(error = %e, "generated domains"),
            }
        });
    }
    Ok(Json(req))
}

// ------------------------------------------------------- server routing

async fn load_server(state: &AppState, id: Uuid) -> Result<kubeify_db::servers::Server, ApiError> {
    kubeify_db::servers::get_server(&state.pool, ServerId::from_uuid(id))
        .await?
        .filter(|s| s.status != kubeify_db::servers::ServerStatus::Removed)
        .ok_or_else(|| not_found("server", id))
}

#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/routing", tag = "routing", operation_id = "getServerRouting",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    responses(
        (status = 200, description = "What the server's edge routes and whether it is in sync.", body = ServerRoutingView),
        (status = 403, description = "Missing instance:servers.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_server_routing(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<ServerRoutingView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = load_server(&state, server_id).await?;
    Ok(Json(server_routing_view(&state, s.id).await?))
}

/// Server routing settings.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ServerRoutingRequest {
    /// Public IP address for DNS hints and sslip.io-style names (null:
    /// what Kubeify observes).
    pub public_address: Option<String>,
}

#[utoipa::path(
    put, path = "/api/v1/servers/{server_id}/routing", tag = "routing", operation_id = "updateServerRouting",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    request_body = ServerRoutingRequest,
    responses(
        (status = 200, description = "Saved.", body = ServerRoutingView),
        (status = 403, description = "Missing instance:servers.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not an IP address.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_server_routing(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ServerRoutingRequest>,
) -> Result<Json<ServerRoutingView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let s = load_server(&state, server_id).await?;
    let addr = match req.public_address.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(a) => Some(
            a.parse::<IpAddr>()
                .map_err(|_| {
                    ApiError::from(CoreError::InvalidInput(vec![kubeify_core::FieldError {
                        field: "public_address".into(),
                        code: "ip_invalid".into(),
                        message: "Enter an IPv4 or IPv6 address.".into(),
                    }]))
                })?
                .to_string(),
        ),
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_public_address(m.conn(), s.id, addr.as_deref()).await?;
    m.commit(
        AuditEntry::new(
            "server.routing.update",
            AuditTarget::instance("server", Some(s.id.to_string()), &s.name),
        )
        .metadata(serde_json::json!({"public_address": addr})),
    )
    .await?;
    Ok(Json(server_routing_view(&state, s.id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_validated() {
        assert_eq!(
            name_field("p", " Panel.Example.COM ").unwrap().as_deref(),
            Some("panel.example.com")
        );
        assert!(name_field("p", "").unwrap().is_none());
        assert!(name_field("p", "*.example.com").is_err());
        assert!(name_field("p", "x.kubeify.internal").is_err());
    }
}
