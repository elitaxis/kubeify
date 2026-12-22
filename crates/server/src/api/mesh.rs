//! The private mesh and host firewall (spec §1 "Private networking", D7):
//! instance mesh settings, per-server mesh and firewall status, key
//! rotation.
//!
//! Everything here needs `instance:servers`. Secrets are write-only: the
//! Tailscale auth key is accepted, stored encrypted and reported only as
//! `auth_key_set`.

use std::collections::HashMap;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use http::StatusCode;
use kubeify_core::authz::InstancePermission;
use kubeify_core::mesh::{self as core_mesh, Provider, RotationStage};
use kubeify_core::{Error as CoreError, SecretString, ServerId};
use kubeify_db::mesh::{self as db, SettingsChange};
use kubeify_db::servers as servers_db;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::common::Fields;
use crate::actor::Caller;
use crate::agents::AgentHub;
use crate::agents::mesh::sync::{FirewallReport, MeshReport};
use crate::agents::mesh::{rotation, tailscale_key_context, wireguard};
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, Problem};
use crate::state::AppState;

/// Shortest rotation interval accepted (1 hour); 0 disables rotation.
pub const MIN_ROTATION_SECS: i64 = 3600;
/// Longest rotation interval accepted (1 year).
pub const MAX_ROTATION_SECS: i64 = 366 * 86_400;

fn hub(state: &AppState) -> Result<&AgentHub, ApiError> {
    state.agents.as_ref().ok_or_else(|| {
        CoreError::Unavailable(
            "Server connections are off. Ask a Kubeify admin to check agent.enabled and the master key for secrets."
                .into(),
        )
        .into()
    })
}

/// Tailscale / Headscale settings (secrets are write-only).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TailscaleSettingsView {
    /// Headscale (or other control server) URL; `null` = Tailscale's own.
    pub login_server: Option<String>,
    /// ACL tags nodes advertise.
    pub tags: Vec<String>,
    /// Whether an auth key is stored (never returned).
    pub auth_key_set: bool,
}

/// Instance mesh settings.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MeshSettingsView {
    /// `none`, `wireguard` or `tailscale` (chosen at install; cannot change).
    pub provider: String,
    /// WireGuard overlay CIDR.
    pub overlay_cidr: Option<String>,
    /// The CIDR can no longer change (a node has an address).
    pub cidr_locked: bool,
    /// WireGuard UDP port.
    pub listen_port: u16,
    /// Key rotation interval in seconds (0 = never).
    pub rotation_interval_secs: i64,
    /// Current mesh revision.
    pub revision: i64,
    /// Control endpoints agents use (mesh addresses of control-plane nodes).
    pub control_endpoints: Vec<String>,
    /// The agent control endpoint (`control.kubeify.internal`) is routed
    /// on the public entrypoints (the join address and the bootstrap
    /// port). This is the route `kubeify install` last put in place and
    /// reported (`control_route`): the installer keeps the public route
    /// until it has verified, live, that the control-plane host's agent
    /// connects through the mesh endpoint, and restores it on any failure.
    /// When no route was ever reported (installs from before this was
    /// recorded, dev setups) it falls back to: no control-plane host's
    /// agent reports its mesh working (an allocated but never-applied
    /// address does not count), or there is no mesh. A bootstrap fallback
    /// until the mesh is up (`docs/decisions.md`, D7 note). `false` with a
    /// mesh that is down means agents cannot reach the control endpoint
    /// at all (the route is mesh-only); re-run `kubeify install` there.
    pub control_endpoint_public: bool,
    /// The route `kubeify install` last reported (`public` or `mesh`;
    /// `null`: never reported).
    pub control_route: Option<String>,
    /// `false` when the route is mesh-only but no control-plane host's
    /// agent recently reported its mesh working (its latest report has an
    /// error, or is older than five metrics intervals, at least five
    /// minutes): agents may not reach the control endpoint. The route is
    /// still reported as it is (`control_endpoint_public` stays `false`);
    /// `control_route_problem` says why. `true` otherwise.
    pub control_route_healthy: bool,
    /// Why `control_route_healthy` is `false`.
    pub control_route_problem: Option<String>,
    /// When it was reported.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub control_route_reported_at: Option<OffsetDateTime>,
    /// Relay endpoint for nodes that cannot reach each other directly.
    pub relay_endpoint: Option<String>,
    /// Tailscale settings (Tailscale provider only).
    pub tailscale: Option<TailscaleSettingsView>,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

/// The agent control route as the views report it.
struct RouteState {
    /// `MeshSettingsView.control_endpoint_public`.
    public: bool,
    /// What the installer reported.
    reported: Option<kubeify_db::activity::ControlRoute>,
    /// `MeshSettingsView.control_route_problem` (`None`: healthy).
    problem: Option<String>,
}

/// Shortest age at which a control-plane host's mesh report no longer
/// shows the mesh-only control route alive.
const MIN_REPORT_STALE: Duration = Duration::from_secs(300);

/// Why a mesh-only control route may be unreachable (`None`: some
/// control-plane host's latest mesh report, no older than `stale_after`,
/// shows its mesh working). Other routes: `None`.
fn control_route_problem(
    route: Option<&str>,
    reports: &[db::ControlPlaneMeshReport],
    now: OffsetDateTime,
    stale_after: Duration,
) -> Option<String> {
    if route != Some("mesh") {
        return None;
    }
    let working = |r: &&db::ControlPlaneMeshReport| {
        crate::agents::mesh::working_address(&r.overlay_address, &r.error).is_some()
    };
    let age = |r: &db::ControlPlaneMeshReport| (now - r.reported_at).whole_seconds().max(0);
    let limit = i64::try_from(stale_after.as_secs()).unwrap_or(i64::MAX);
    if reports.iter().filter(working).any(|r| age(r) <= limit) {
        return None;
    }
    Some(match (reports.iter().find(working), reports.first()) {
        (Some(r), _) => format!(
            "The main Kubeify server last reported its private network status {} seconds ago. Its Kubeify agent may be unable to connect over the private network.",
            age(r)
        ),
        (None, Some(r)) if !r.error.trim().is_empty() => format!(
            "Other servers may be unable to connect over the private network. Run `kubeify install` again on the main Kubeify server. Details: {}",
            r.error.trim()
        ),
        (None, Some(_)) => "The main Kubeify server hasn’t reported a private address. Other servers may be unable to connect. Run `kubeify install` again on the main Kubeify server."
            .to_owned(),
        (None, None) => "No main Kubeify server has reported its private network status yet. Kubeify can’t confirm that other servers can connect privately."
            .to_owned(),
    })
}

/// Whether the agent control endpoint is routed publicly (see
/// `MeshSettingsView.control_endpoint_public`): the route the installer
/// reported, else the hub's view (refreshed from the latest reports
/// first). Without the agent subsystem: `true` (the conservative answer).
/// A mesh-only route is also checked against the control-plane hosts'
/// latest mesh reports (`control_route_healthy`).
async fn control_route_state(state: &AppState) -> RouteState {
    let reported = match kubeify_db::activity::control_route(&state.pool).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "cannot read the reported control route");
            None
        }
    };
    let Some(hub) = state.agents.as_ref() else {
        return RouteState {
            public: true,
            reported,
            problem: None,
        };
    };
    // Current reported state, not the cache of the last push.
    if let Err(e) = hub.mesh().refresh(&state.pool).await {
        tracing::warn!(error = %e, "cannot refresh the mesh control endpoints");
    }
    let public = match &reported {
        Some(r) => r.route == "public",
        None => hub.mesh().control_endpoints().is_empty(),
    };
    let route = reported.as_ref().map(|r| r.route.as_str());
    let problem = if route == Some("mesh") {
        match db::control_plane_mesh_reports(&state.pool).await {
            Ok(reports) => control_route_problem(
                route,
                &reports,
                OffsetDateTime::now_utc(),
                (state.config.agent.metrics_interval * 5).max(MIN_REPORT_STALE),
            ),
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the control-plane mesh reports");
                Some(format!(
                    "Kubeify couldn’t check the main server’s private network. Details: {e}"
                ))
            }
        }
    } else {
        None
    };
    RouteState {
        public,
        reported,
        problem,
    }
}

async fn settings_view(state: &AppState, hub: &AgentHub) -> Result<MeshSettingsView, ApiError> {
    // Refreshes the hub's view too.
    let RouteState {
        public,
        reported: route,
        problem,
    } = control_route_state(state).await;
    let s = db::settings(&state.pool).await?.ok_or_else(|| {
        ApiError::from(CoreError::Unavailable(
            "The private network isn’t set up yet.".into(),
        ))
    })?;
    let locked = db::active_address_count(&state.pool).await? > 0;
    let provider = Provider::parse(&s.provider).unwrap_or_default();
    Ok(MeshSettingsView {
        provider: s.provider.clone(),
        overlay_cidr: s.overlay_cidr.clone(),
        cidr_locked: locked,
        listen_port: u16::try_from(s.listen_port).unwrap_or(0),
        rotation_interval_secs: s.rotation_interval_secs,
        revision: s.revision,
        control_endpoints: hub.mesh().control_endpoints(),
        control_endpoint_public: public,
        control_route: route.as_ref().map(|r| r.route.clone()),
        control_route_healthy: problem.is_none(),
        control_route_problem: problem,
        control_route_reported_at: route.map(|r| r.reported_at),
        relay_endpoint: (provider == Provider::Wireguard)
            .then(|| hub.default_join_address())
            .flatten(),
        tailscale: (provider == Provider::Tailscale).then(|| TailscaleSettingsView {
            login_server: s.tailscale_login_server.clone(),
            tags: s.tailscale_tags.clone(),
            auth_key_set: s.tailscale_auth_key.is_some(),
        }),
        updated_at: s.updated_at,
    })
}

/// The instance's mesh settings (`instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/mesh", tag = "servers", operation_id = "getMeshSettings",
    responses(
        (status = 200, description = "Settings.", body = MeshSettingsView),
        (status = 403, description = "Missing `instance:servers`.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Agent endpoints are disabled.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_mesh_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<MeshSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let hub = hub(&state)?;
    Ok(Json(settings_view(&state, hub).await?))
}

/// Changes to the mesh settings. Omitted fields stay as they are.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateMeshSettingsRequest {
    /// Must equal the current provider if given (changing providers after
    /// installation is not supported).
    #[serde(default)]
    pub provider: Option<String>,
    /// New overlay CIDR (WireGuard; only while no node has an address).
    #[serde(default)]
    pub overlay_cidr: Option<String>,
    /// Key rotation interval in seconds: 0 (never) or 3600–31622400.
    #[serde(default)]
    pub rotation_interval_secs: Option<i64>,
    /// Headscale URL (`https://...`); an empty string means Tailscale's own.
    #[serde(default)]
    pub tailscale_login_server: Option<String>,
    /// ACL tags (`tag:name`).
    #[serde(default)]
    pub tailscale_tags: Option<Vec<String>>,
    /// New auth key (write-only); an empty string removes the stored key.
    #[serde(default)]
    #[schema(format = Password)]
    pub tailscale_auth_key: Option<String>,
}

#[derive(Debug, Serialize)]
struct SettingsSnapshot {
    overlay_cidr: Option<String>,
    rotation_interval_secs: i64,
    tailscale_login_server: Option<String>,
    tailscale_tags: Vec<String>,
    tailscale_auth_key_set: bool,
}

/// Updates the mesh settings (`instance:servers`). Pushes new assignments
/// to every node.
#[utoipa::path(
    patch, path = "/api/v1/mesh", tag = "servers", operation_id = "updateMeshSettings",
    request_body = UpdateMeshSettingsRequest,
    responses(
        (status = 200, description = "Updated.", body = MeshSettingsView),
        (status = 403, description = "Missing `instance:servers`.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Provider change, or CIDR change after the first node joined.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_mesh_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<UpdateMeshSettingsRequest>,
) -> Result<Json<MeshSettingsView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let hub = hub(&state)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let current = db::lock_settings(m.conn()).await?.ok_or_else(|| {
        ApiError::from(CoreError::Unavailable(
            "The private network isn’t set up yet.".into(),
        ))
    })?;
    let provider = Provider::parse(&current.provider).unwrap_or_default();
    if let Some(p) = &req.provider
        && p != &current.provider
    {
        return Err(CoreError::Conflict(format!(
            "This private network uses {}. You can’t change providers after installation.",
            current.provider
        ))
        .into());
    }
    let mut fields = Fields::default();
    let mut cidr = None;
    if let Some(c) = &req.overlay_cidr {
        if provider != Provider::Wireguard {
            fields.push(
                "overlay_cidr",
                "not_applicable",
                "Only WireGuard lets you set the private address range.",
            );
        } else {
            let avoid: Vec<(ipnet::Ipv4Net, &'static str)> = state
                .config
                .agent
                .mesh
                .avoid_cidrs
                .iter()
                .map(|n| (*n, "the internal Docker network"))
                .collect();
            match core_mesh::parse_overlay_cidr(c, &avoid) {
                Ok(n) => cidr = Some(n.to_string()),
                Err(e) => fields.push("overlay_cidr", "invalid", e.to_string()),
            }
        }
    }
    if let Some(r) = req.rotation_interval_secs
        && r != 0
        && !(MIN_ROTATION_SECS..=MAX_ROTATION_SECS).contains(&r)
    {
        fields.push(
            "rotation_interval_secs",
            "out_of_range",
            format!(
                "Enter 0 for never or a value from {MIN_ROTATION_SECS} to {MAX_ROTATION_SECS}."
            ),
        );
    }
    let touches_tailscale = req.tailscale_login_server.is_some()
        || req.tailscale_tags.is_some()
        || req.tailscale_auth_key.is_some();
    if touches_tailscale && provider != Provider::Tailscale {
        fields.push(
            "tailscale",
            "not_applicable",
            "Use these settings only when Tailscale provides the private network.",
        );
    }
    let login_server = match req.tailscale_login_server.as_deref().map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(u) => match url::Url::parse(u) {
            Ok(p) if matches!(p.scheme(), "https" | "http") && p.host_str().is_some() => {
                Some(Some(u.trim_end_matches('/').to_owned()))
            }
            _ => {
                fields.push(
                    "tailscale_login_server",
                    "invalid",
                    "Enter a web address such as https://headscale.example.com.",
                );
                None
            }
        },
    };
    if let Some(tags) = &req.tailscale_tags
        && (tags.is_empty() || tags.len() > 16 || !tags.iter().all(|t| core_mesh::valid_tag(t)))
    {
        fields.push(
            "tailscale_tags",
            "invalid",
            "Enter 1 to 16 tags like tag:name using letters, numbers and hyphens.",
        );
    }
    if let Some(k) = &req.tailscale_auth_key
        && (k.len() > 512 || k.chars().any(char::is_whitespace))
    {
        fields.push(
            "tailscale_auth_key",
            "invalid",
            "Enter the key on one line without spaces.",
        );
    }
    fields.finish()?;
    if cidr.is_some()
        && cidr != current.overlay_cidr
        && db::active_address_count(&mut *m.conn()).await? > 0
    {
        return Err(CoreError::Conflict(
            "You can’t change the private address range after servers receive addresses.".into(),
        )
        .into());
    }
    let encrypted = match req.tailscale_auth_key.as_deref() {
        None => None,
        Some("") => Some(None),
        Some(k) => Some(Some(
            state
                .keyring
                .encrypt_str(&tailscale_key_context(), &SecretString::new(k))
                .await
                .map_err(ApiError::internal)?,
        )),
    };
    let before = SettingsSnapshot {
        overlay_cidr: current.overlay_cidr.clone(),
        rotation_interval_secs: current.rotation_interval_secs,
        tailscale_login_server: current.tailscale_login_server.clone(),
        tailscale_tags: current.tailscale_tags.clone(),
        tailscale_auth_key_set: current.tailscale_auth_key.is_some(),
    };
    let after = SettingsSnapshot {
        overlay_cidr: cidr.clone().or_else(|| current.overlay_cidr.clone()),
        rotation_interval_secs: req
            .rotation_interval_secs
            .unwrap_or(current.rotation_interval_secs),
        tailscale_login_server: login_server
            .clone()
            .unwrap_or_else(|| current.tailscale_login_server.clone()),
        tailscale_tags: req
            .tailscale_tags
            .clone()
            .unwrap_or_else(|| current.tailscale_tags.clone()),
        tailscale_auth_key_set: match &encrypted {
            None => current.tailscale_auth_key.is_some(),
            Some(k) => k.is_some(),
        },
    };
    db::update_settings(
        m.conn(),
        &SettingsChange {
            overlay_cidr: cidr.as_deref(),
            rotation_interval_secs: req.rotation_interval_secs,
            tailscale_login_server: login_server.as_ref().map(|o| o.as_deref()),
            tailscale_tags: req.tailscale_tags.as_deref(),
            tailscale_auth_key: encrypted.as_ref().map(|o| o.as_deref()),
            by: caller.user_id(),
        },
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "mesh.update",
            AuditTarget::instance("mesh", None, "private network settings"),
        )
        .diff(Some(&before), Some(&after))
        .metadata(serde_json::json!({
            "auth_key_changed": encrypted.is_some(),
        })),
    )
    .await?;
    Ok(Json(settings_view(&state, hub).await?))
}

/// A peer of a server, as that server sees it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MeshPeerView {
    /// Peer server ID.
    pub server_id: String,
    /// Peer server name.
    pub name: Option<String>,
    /// Public key of this entry (base64).
    pub public_key: String,
    /// Current endpoint (a loopback address while relayed).
    pub endpoint: String,
    /// Last handshake.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_handshake: Option<OffsetDateTime>,
    /// Seconds since the last handshake at report time.
    pub handshake_age_secs: Option<i64>,
    /// Traffic goes through the relay.
    pub relayed: bool,
    /// Allowed IPs (empty: a staged rotation key).
    pub allowed_ips: Vec<String>,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Bytes sent.
    pub tx_bytes: u64,
}

/// A server's mesh membership and the state its agent reported.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerMeshView {
    /// `none`, `wireguard`, `tailscale`.
    pub provider: String,
    /// Mesh address.
    pub overlay_ip: Option<String>,
    /// Public key the control plane expects the node to use (base64).
    pub public_key: Option<String>,
    /// Key rotation stage (`prepared`, `committed`) or `null`.
    pub rotation_stage: Option<String>,
    /// A rotation was requested and starts at the next leader tick.
    pub rotation_requested: bool,
    /// Last finished key rotation.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_rotated_at: Option<OffsetDateTime>,
    /// Candidate endpoints reported by the node.
    pub endpoints: Vec<String>,
    /// Public addresses the control plane saw the node connect from.
    pub observed_ips: Vec<String>,
    /// Current mesh revision.
    pub revision: i64,
    /// Revision the node applied last.
    pub applied_revision: i64,
    /// The node has the current configuration.
    pub in_sync: bool,
    /// Any peer is relayed.
    pub relay_in_use: bool,
    /// When the node last reported.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub reported_at: Option<OffsetDateTime>,
    /// The node's report (interface, key, endpoints, error).
    pub report: Option<MeshReport>,
    /// Agents still reach the control plane over the public route (see
    /// `MeshSettings.control_endpoint_public`). Also `true` when this
    /// control plane runs without the agent subsystem (no master key):
    /// there is then no mesh control endpoint at all, so "public" is the
    /// conservative answer rather than a statement that agents connect.
    pub control_endpoint_public: bool,
    /// See `MeshSettings.control_route_healthy`.
    pub control_route_healthy: bool,
    /// See `MeshSettings.control_route_problem`.
    pub control_route_problem: Option<String>,
    /// Peers with handshake age.
    pub peers: Vec<MeshPeerView>,
}

fn unix(t: Option<i64>) -> Option<OffsetDateTime> {
    t.and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
}

async fn live_server(state: &AppState, id: Uuid) -> Result<servers_db::Server, ApiError> {
    servers_db::get_server(&state.pool, ServerId::from_uuid(id))
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| {
            CoreError::NotFound {
                kind: "server",
                id: id.to_string(),
            }
            .into()
        })
}

/// A server's mesh status (`instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/mesh", tag = "servers", operation_id = "getServerMesh",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "Mesh status.", body = ServerMeshView),
        (status = 403, description = "Missing `instance:servers`.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_server_mesh(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<ServerMeshView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let server = live_server(&state, server_id).await?;
    let revision = db::settings(&state.pool).await?.map_or(0, |s| s.revision);
    let status = db::network_status(&state.pool, server.id).await?;
    let report: Option<MeshReport> = status
        .as_ref()
        .and_then(|s| s.mesh_status.clone())
        .and_then(|v| serde_json::from_value(v).ok());
    let reported_at = status.as_ref().and_then(|s| s.mesh_reported_at);
    let applied = status.as_ref().map_or(0, |s| s.applied_revision);
    let route = control_route_state(&state).await;
    let names: HashMap<String, String> = servers_db::list_servers(&state.pool, false)
        .await?
        .into_iter()
        .map(|s| (s.id.to_string(), s.name))
        .collect();
    let provider = server
        .mesh
        .get("provider")
        .and_then(|p| p.as_str())
        .unwrap_or("none")
        .to_owned();
    let mut view = ServerMeshView {
        provider: provider.clone(),
        overlay_ip: None,
        public_key: None,
        rotation_stage: None,
        rotation_requested: false,
        last_rotated_at: None,
        endpoints: Vec::new(),
        observed_ips: Vec::new(),
        revision,
        applied_revision: applied,
        in_sync: applied >= revision,
        relay_in_use: report
            .as_ref()
            .is_some_and(|r| r.peers.iter().any(|p| p.relayed)),
        reported_at,
        report: report.clone(),
        control_endpoint_public: route.public,
        control_route_healthy: route.problem.is_none(),
        control_route_problem: route.problem,
        peers: Vec::new(),
    };
    match provider.as_str() {
        "wireguard" => {
            let node = wireguard::Stored::parse(&server.mesh)
                .map_err(ApiError::internal)?
                .node;
            view.overlay_ip = Some(node.overlay_ip.to_string());
            view.public_key = node.active_key().map(|k| k.to_base64());
            view.rotation_stage = node.rotation.map(|r| {
                match r {
                    RotationStage::Prepared => "prepared",
                    RotationStage::Committed => "committed",
                }
                .to_owned()
            });
            view.rotation_requested = node.rotate_requested;
            view.last_rotated_at = unix(node.last_rotated_at);
            view.endpoints = node.endpoints;
            view.observed_ips = node.observed_ips.iter().map(ToString::to_string).collect();
        }
        "tailscale" => {
            view.overlay_ip = server
                .mesh
                .get("address")
                .and_then(|a| a.as_str())
                .map(str::to_owned);
        }
        _ => {}
    }
    if let Some(r) = &report {
        let at = reported_at.unwrap_or_else(OffsetDateTime::now_utc);
        view.peers = r
            .peers
            .iter()
            .map(|p| MeshPeerView {
                server_id: p.server_id.clone(),
                name: names.get(&p.server_id).cloned(),
                public_key: p.public_key.clone(),
                endpoint: p.endpoint.clone(),
                last_handshake: p.last_handshake,
                handshake_age_secs: p.last_handshake.map(|t| (at - t).whole_seconds().max(0)),
                relayed: p.relayed,
                allowed_ips: p.allowed_ips.clone(),
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
            })
            .collect();
    }
    Ok(Json(view))
}

/// Result of a rotation request.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RotationRequested {
    /// The rotation starts at the next leader tick (within ~15 s).
    pub requested: bool,
}

/// Rotates a server's mesh key now (`instance:servers`). WireGuard: the
/// `agents` leader runs the staged rotation (new key generated on the
/// node, peers accept both keys, then switch) without dropping tunnels.
/// Tailscale: no key is rotated (Tailscale manages node keys itself);
/// instead the node's recorded tailnet address is released so it may
/// report a new one, and for an hour the control plane may hand it the
/// stored auth key again (to re-join after a logout).
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/mesh/rotate", tag = "servers", operation_id = "rotateServerMeshKey",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 202, description = "Rotation requested.", body = RotationRequested),
        (status = 403, description = "Missing `instance:servers`.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Not a mesh node.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn rotate_server_mesh_key(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<(StatusCode, Json<RotationRequested>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let hub = hub(&state)?;
    let server = live_server(&state, server_id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let ok = rotation::request(hub, m.conn(), server.id)
        .await
        .map_err(ApiError::internal)?;
    if !ok {
        return Err(
            CoreError::Conflict("This server hasn’t joined the private network.".into()).into(),
        );
    }
    m.commit(AuditEntry::new(
        "server.mesh_rotate",
        AuditTarget::instance("server", Some(server.id.to_string()), server.name.clone()),
    ))
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RotationRequested { requested: true }),
    ))
}

/// A server's host firewall as its agent reported it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServerFirewallView {
    /// When the agent last reported.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub reported_at: Option<OffsetDateTime>,
    /// The report (`null` until the agent reported once).
    pub report: Option<FirewallReport>,
    /// Why the agent's last firewall apply failed (it keeps the previous
    /// rules and retries every 30 s); `null` when the last apply worked.
    pub last_error: Option<String>,
    /// Agents still reach the control plane over the public route (see
    /// `MeshSettings.control_endpoint_public`). Also `true` when this
    /// control plane runs without the agent subsystem (no master key):
    /// there is then no mesh control endpoint at all, so "public" is the
    /// conservative answer rather than a statement that agents connect.
    pub control_endpoint_public: bool,
}

/// A server's firewall status (`instance:servers`): applied rule set,
/// when, whether the live rules drifted, and why the last apply failed.
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/firewall", tag = "servers", operation_id = "getServerFirewall",
    params(("server_id" = Uuid, Path, description = "Server ID.")),
    responses(
        (status = 200, description = "Firewall status.", body = ServerFirewallView),
        (status = 403, description = "Missing `instance:servers`.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown or removed server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_server_firewall(
    State(state): State<AppState>,
    caller: Caller,
    Path(server_id): Path<Uuid>,
) -> Result<Json<ServerFirewallView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let server = live_server(&state, server_id).await?;
    let status = db::network_status(&state.pool, server.id).await?;
    let report: Option<FirewallReport> = status
        .as_ref()
        .and_then(|s| s.firewall_status.clone())
        .and_then(|v| serde_json::from_value(v).ok());
    Ok(Json(ServerFirewallView {
        reported_at: status.as_ref().and_then(|s| s.firewall_reported_at),
        last_error: report
            .as_ref()
            .map(|r| r.error.clone())
            .filter(|e| !e.is_empty()),
        report,
        control_endpoint_public: control_route_state(&state).await.public,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(
        addr: &str,
        error: &str,
        age_secs: i64,
        now: OffsetDateTime,
    ) -> db::ControlPlaneMeshReport {
        db::ControlPlaneMeshReport {
            server_id: ServerId::from_uuid(Uuid::nil()),
            overlay_address: addr.into(),
            error: error.into(),
            reported_at: now - time::Duration::seconds(age_secs),
        }
    }

    /// GLM R4: a mesh-only control route is reported as it is, but flagged
    /// unhealthy when the control-plane host's latest mesh report has an
    /// error, no address, or is stale.
    #[test]
    fn a_mesh_route_without_a_live_mesh_report_is_unhealthy() {
        let now = OffsetDateTime::now_utc();
        let stale = Duration::from_secs(300);
        let ok = report("10.213.128.1/17", "", 30, now);
        assert_eq!(
            control_route_problem(Some("mesh"), std::slice::from_ref(&ok), now, stale),
            None
        );
        // Other routes are not checked.
        for route in [None, Some("public")] {
            assert_eq!(control_route_problem(route, &[], now, stale), None);
        }
        let none = control_route_problem(Some("mesh"), &[], now, stale).unwrap();
        assert!(none.contains("No main Kubeify server"), "{none}");
        let err = report("10.213.128.1/17", "Cannot find device", 5, now);
        let p =
            control_route_problem(Some("mesh"), std::slice::from_ref(&err), now, stale).unwrap();
        assert!(p.contains("Cannot find device"), "{p}");
        let old = report("10.213.128.1/17", "", 900, now);
        let p = control_route_problem(Some("mesh"), &[old], now, stale).unwrap();
        assert!(p.contains("900 seconds ago"), "{p}");
        let p = control_route_problem(Some("mesh"), &[report("", "", 5, now)], now, stale).unwrap();
        assert!(p.contains("hasn’t reported a private address"), "{p}");
        // One working, fresh control-plane host is enough.
        assert_eq!(
            control_route_problem(Some("mesh"), &[err, ok], now, stale),
            None
        );
    }
}
