//! Origin protection behind Cloudflare (decision n77): each server's
//! Cloudflare-only firewall setting, and what still reveals the servers'
//! addresses ("origin exposure"), per server and for the instance.
//!
//! Whether the instance is behind Cloudflare is an instance routing
//! setting (`PUT /instance/routing`, `behind_cloudflare`).

use axum::Json;
use axum::extract::State;
use kubeify_core::authz::InstancePermission;
use kubeify_core::routing::origin::{CloudflareOnly, OriginFinding};
use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::routing as db;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::routing::origin::{self, ServerOrigin};
use crate::state::AppState;

/// A server's origin protection.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerOriginView {
    /// Server.
    pub server_id: Uuid,
    /// Its name.
    pub server_name: String,
    /// The setting: `auto` (default: on when the instance is behind
    /// Cloudflare and every name this server answers is proxied), `on`,
    /// `off`.
    pub cloudflare_only: CloudflareOnly,
    /// The edge reads visitors from Cloudflare's `X-Forwarded-For` (the
    /// instance is behind Cloudflare, or the setting is `on`).
    pub trusts_cloudflare: bool,
    /// Ports 80/443 of the edge accept only Cloudflare's ranges (asked of
    /// the agent; it applies it when Kubeify manages the host firewall).
    pub cloudflare_only_active: bool,
    /// Why it is not active (empty when it is).
    pub blockers: Vec<OriginFinding>,
    /// Why `on` cannot be chosen on this server (a control-plane host whose
    /// join endpoint shares port 443, a Kubernetes node), if it cannot.
    pub on_refused: Option<OriginFinding>,
    /// What reveals this server's address.
    pub exposures: Vec<OriginFinding>,
    /// The agent confirmed the current routing document (with this
    /// setting).
    pub in_sync: bool,
}

async fn load_server(state: &AppState, id: Uuid) -> Result<kubeify_db::servers::Server, ApiError> {
    kubeify_db::servers::get_server(&state.pool, ServerId::from_uuid(id))
        .await?
        .filter(|s| s.status != kubeify_db::servers::ServerStatus::Removed)
        .ok_or_else(|| {
            CoreError::NotFound {
                kind: "server",
                id: id.to_string(),
            }
            .into()
        })
}

fn view(srv: &kubeify_db::servers::Server, o: &ServerOrigin, in_sync: bool) -> ServerOriginView {
    ServerOriginView {
        server_id: srv.id.as_uuid(),
        server_name: srv.name.clone(),
        cloudflare_only: o.inputs.mode,
        trusts_cloudflare: o.section.is_some(),
        cloudflare_only_active: o.section.as_ref().is_some_and(|c| c.firewall_only),
        blockers: o.plan.blockers.clone(),
        on_refused: kubeify_core::routing::origin::on_refused(&o.inputs),
        exposures: o.plan.exposures.clone(),
        in_sync,
    }
}

async fn server_view(
    state: &AppState,
    srv: &kubeify_db::servers::Server,
) -> Result<ServerOriginView, ApiError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let doc = crate::routing::document(state, &mut conn, srv.id).await?;
    let hash = crate::routing::hash(&doc.spec);
    let in_sync = db::server_routing(&mut *conn, srv.id)
        .await?
        .is_some_and(|r| {
            r.spec_hash == hash && r.applied_revision >= r.revision && r.last_error.is_none()
        });
    Ok(view(srv, &doc.origin, in_sync))
}

#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/origin", tag = "routing", operation_id = "getServerOrigin",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    responses(
        (status = 200, description = "The server's Cloudflare-only firewall and what reveals its address.", body = ServerOriginView),
        (status = 403, description = "Missing instance:servers.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_server_origin(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<ServerOriginView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let srv = load_server(&state, server_id).await?;
    Ok(Json(server_view(&state, &srv).await?))
}

/// Changes a server's Cloudflare-only firewall setting.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ServerOriginRequest {
    /// `auto`, `on` or `off`.
    pub cloudflare_only: CloudflareOnly,
}

#[utoipa::path(
    put, path = "/api/v1/servers/{server_id}/origin", tag = "routing", operation_id = "updateServerOrigin",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    request_body = ServerOriginRequest,
    responses(
        (status = 200, description = "Saved; the server's edge and firewall follow in the background.", body = ServerOriginView),
        (status = 403, description = "Missing instance:servers.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`on` cannot be set on this server (`reason`: `join_endpoint` — a control-plane host whose join endpoint and mesh relay share port 443; `edge_unknown`; `kubernetes_node`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_server_origin(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ServerOriginRequest>,
) -> Result<Json<ServerOriginView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let srv = load_server(&state, server_id).await?;
    if req.cloudflare_only == CloudflareOnly::On
        && let Some(f) = origin::refuse_on(&state, srv.id).await?
    {
        return Err(ApiError::from(CoreError::Conflict(f.message))
            .with_extension("reason", serde_json::json!(f.kind)));
    }
    let before = db::server_cloudflare_only(&state.pool, srv.id)
        .await?
        .unwrap_or_default();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_server_cloudflare_only(m.conn(), srv.id, req.cloudflare_only.as_str()).await?;
    m.commit(
        AuditEntry::new(
            "server.origin.update",
            AuditTarget::instance("server", Some(srv.id.to_string()), &srv.name),
        )
        .metadata(serde_json::json!({
            "cloudflare_only": req.cloudflare_only.as_str(),
            "before": before,
        })),
    )
    .await?;
    crate::routing::kick(&state, srv.id);
    Ok(Json(server_view(&state, &srv).await?))
}

/// The instance's origin protection.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct InstanceOriginView {
    /// The instance is behind Cloudflare: a record Kubeify manages is
    /// proxied through a Cloudflare connection (n78), or the instance
    /// setting is on (`setting_behind_cloudflare`).
    pub behind_cloudflare: bool,
    /// The instance setting (`PUT /instance/routing`, `behind_cloudflare`):
    /// an explicit override that also counts names whose DNS Kubeify does
    /// not manage as proxied.
    pub setting_behind_cloudflare: bool,
    /// Some record Kubeify manages is proxied at Cloudflare.
    pub managed_proxied: bool,
    /// Cloudflare's ranges the edges trust and firewalls admit.
    pub cloudflare_ranges: Vec<String>,
    /// Where they come from: `fetched` (Cloudflare's `/ips`, refreshed
    /// daily) or `built_in` (Kubeify's list, until a fetch succeeded).
    pub ranges_source: crate::cloudflare::ranges::Source,
    /// What reveals the instance (panel domain or ingress host name not
    /// proxied, sslip.io-style names on).
    pub exposures: Vec<OriginFinding>,
    /// Every server.
    pub servers: Vec<ServerOriginView>,
}

#[utoipa::path(
    get, path = "/api/v1/instance/origin", tag = "routing", operation_id = "getInstanceOrigin",
    responses(
        (status = 200, description = "Origin exposure of the instance and of every server.", body = InstanceOriginView),
        (status = 403, description = "Instance admins only (settings and servers).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_instance_origin(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<InstanceOriginView>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    caller.authorize_instance(InstancePermission::Servers)?;
    let settings = db::settings(&state.pool).await?;
    let mut servers = Vec::new();
    for srv in kubeify_db::servers::list_servers(&state.pool, false).await? {
        servers.push(server_view(&state, &srv).await?);
    }
    // The same in-memory list the documents and the panel's trust use.
    let ranges = state.cloudflare_ranges.get();
    let proxied = {
        let mut conn = state
            .pool
            .acquire()
            .await
            .map_err(kubeify_db::DbError::from)?;
        crate::cloudflare::proxied::Proxied::load_all(&mut conn).await?
    };
    Ok(Json(InstanceOriginView {
        behind_cloudflare: origin::behind_cloudflare(&settings, &proxied),
        setting_behind_cloudflare: settings.behind_cloudflare,
        managed_proxied: proxied.any_live(),
        cloudflare_ranges: kubeify_core::routing::origin::document_ranges(&ranges.nets),
        ranges_source: ranges.source,
        exposures: origin::instance_findings(&settings, &proxied),
        servers,
    }))
}
