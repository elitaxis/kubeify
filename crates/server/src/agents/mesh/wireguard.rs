//! The built-in WireGuard mesh allocator.
//!
//! - **Allocation** happens inside the enrollment transaction while the
//!   `mesh_settings` row is locked: the lowest address of the overlay CIDR
//!   that was never handed out ([`kubeify_core::mesh::allocate`]); retired
//!   addresses of removed servers are only reused once the range is
//!   exhausted.
//! - **Keys** are generated on the node; enrollment carries only the public
//!   key (`wireguard.public_key`) and candidate endpoints.
//! - **Node state** (`servers.mesh`) is a [`WgNode`] plus `"provider":
//!   "wireguard"`; every node's peer list is derived from all of them.
//! - **Keys are unique**: an advertised (enrollment) or prepared (rotation)
//!   key equal to any other node's current or prepared key is refused under
//!   the `mesh_settings` lock; `mesh_keys` enforces it in the database and
//!   peer lists drop (and flag) duplicates as a last resort.
//! - **The UDP port** is the control plane's (`mesh_settings.listen_port`,
//!   from `agent.mesh.listen_port` at install): every node is told to
//!   listen on it, peers dial it, and firewall allow-lists follow it; what
//!   a node advertises or reports never changes it.
//! - **Endpoints** a node advertises are kept only if they are public, on
//!   an address the control plane saw the node connect from, or inside
//!   `agent.mesh.endpoint_networks`; others are dropped and recorded as a
//!   `mesh_endpoint_rejected` server event, so a node cannot point its peers'
//!   WireGuard traffic at arbitrary internal addresses.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::RwLock;

use async_trait::async_trait;
use ipnet::{IpNet, Ipv4Net};
use kubeify_core::ServerId;
use kubeify_core::mesh::{
    self as core_mesh, MESH_CONTROL_PORT, PublicKey, RELAY_SERVER_NAME, RelayInfo, WgNode, keys,
};
use kubeify_db::PgPool;
use kubeify_db::mesh::{self as db, MeshMember, MeshSettings};
use kubeify_proto::agent::v1::{MeshAdvertisement, MeshAssignment, MeshStatus};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{Assignment, MeshAllocator, MeshError};

/// Most candidate endpoints kept per node.
const MAX_ENDPOINTS: usize = 8;
/// Most observed addresses kept per node.
const MAX_OBSERVED: usize = 4;

/// `servers.mesh` of a WireGuard node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored {
    /// Always `wireguard`.
    pub provider: String,
    /// The node.
    #[serde(flatten)]
    pub node: WgNode,
    /// Advertised endpoints that were refused last time (flagged once per
    /// change).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_endpoints: Vec<String>,
}

impl Stored {
    /// Parses `servers.mesh`.
    pub fn parse(v: &serde_json::Value) -> Result<Self, MeshError> {
        Ok(serde_json::from_value(v.clone())?)
    }

    /// JSON for `servers.mesh`.
    pub fn to_json(&self) -> Result<serde_json::Value, MeshError> {
        Ok(serde_json::to_value(self)?)
    }
}

/// Parsed members (unreadable rows are skipped with a warning).
#[must_use]
pub fn nodes_of(members: &[MeshMember]) -> Vec<(MeshMember, WgNode)> {
    members
        .iter()
        .filter_map(|m| match Stored::parse(&m.mesh) {
            Ok(s) => {
                let mut node = s.node;
                node.name.clone_from(&m.name);
                Some((m.clone(), node))
            }
            Err(e) => {
                tracing::warn!(server = %m.server_id, error = %e, "skipping a mesh node");
                None
            }
        })
        .collect()
}

/// The built-in WireGuard allocator.
#[derive(Debug)]
pub struct WireguardMesh {
    net: Ipv4Net,
    listen_port: u16,
    relay: Option<RelayInfo>,
    endpoint_networks: Vec<IpNet>,
    endpoints: RwLock<Vec<String>>,
    /// Nodes already flagged for sharing a key (one event per node).
    flagged: Mutex<BTreeSet<String>>,
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Valid `ip:port` endpoints from an advertisement or status (bounded).
#[must_use]
pub fn sanitize_endpoints<'a>(items: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in items {
        // IPv4-mapped IPv6 is stored as the IPv4 address it carries.
        if let Ok(a) = e
            .trim()
            .parse::<SocketAddr>()
            .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
            && a.port() != 0
            && !a.ip().is_unspecified()
            && !a.ip().is_loopback()
            && !a.ip().is_multicast()
        {
            let s = a.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
        if out.len() >= MAX_ENDPOINTS {
            break;
        }
    }
    out
}

/// Splits sanitized endpoints into the ones peers may use and the refused
/// ones: an endpoint is usable if its address is public unicast, is an
/// address the control plane saw the node connect from (`seen`), or lies
/// in an explicitly allowed network (`agent.mesh.endpoint_networks`).
#[must_use]
pub fn screen_endpoints(
    endpoints: Vec<String>,
    seen: &[IpAddr],
    allowed: &[IpNet],
) -> (Vec<String>, Vec<String>) {
    endpoints.into_iter().partition(|e| {
        e.parse::<SocketAddr>().is_ok_and(|a| {
            let ip = a.ip().to_canonical();
            core_mesh::is_public(ip)
                || seen.contains(&ip)
                || allowed.iter().any(|n| n.contains(&ip))
        })
    })
}

/// Records refused endpoints as a server event when they changed.
async fn flag_endpoints(
    conn: &mut PgConnection,
    server: ServerId,
    stored: &mut Stored,
    rejected: Vec<String>,
) -> Result<bool, MeshError> {
    if stored.rejected_endpoints == rejected {
        return Ok(false);
    }
    if !rejected.is_empty() {
        tracing::warn!(server = %server, endpoints = ?rejected,
            "ignoring advertised WireGuard endpoints that are neither public, observed nor allowed");
        kubeify_db::servers::insert_event(
            &mut *conn,
            server,
            "mesh_endpoint_rejected",
            &format!(
                "ignored advertised WireGuard endpoints {} (not public, not the address the \
                 server connects from, not in agent.mesh.endpoint_networks)",
                rejected.join(", ")
            ),
            None,
        )
        .await?;
    }
    stored.rejected_endpoints = rejected;
    Ok(true)
}

impl WireguardMesh {
    /// From the stored settings. `relay_endpoint` is the public relay
    /// address (the control plane's join address).
    pub fn new(
        settings: &MeshSettings,
        relay_endpoint: Option<String>,
        endpoint_networks: Vec<IpNet>,
    ) -> Result<Self, MeshError> {
        let cidr = settings
            .overlay_cidr
            .as_deref()
            .unwrap_or(core_mesh::DEFAULT_OVERLAY_CIDR);
        let net: Ipv4Net = cidr
            .parse()
            .map_err(|_| MeshError::Settings(format!("stored overlay CIDR '{cidr}' is invalid")))?;
        Ok(Self {
            net,
            listen_port: u16::try_from(settings.listen_port)
                .unwrap_or(core_mesh::DEFAULT_LISTEN_PORT),
            relay: relay_endpoint.map(|endpoint| RelayInfo {
                endpoint,
                server_name: RELAY_SERVER_NAME.to_owned(),
            }),
            endpoint_networks,
            endpoints: RwLock::new(Vec::new()),
            flagged: Mutex::new(BTreeSet::new()),
        })
    }

    /// The overlay network.
    #[must_use]
    pub fn network(&self) -> Ipv4Net {
        self.net
    }

    /// Caches the control endpoints: control-plane nodes whose agent
    /// reported the mesh working on their allocated address (an allocation
    /// alone is not advertised).
    fn set_endpoints(&self, nodes: &[(MeshMember, WgNode)], reports: &[db::ControlPlaneReport]) {
        let eps: Vec<String> = nodes
            .iter()
            .filter(|(m, n)| {
                m.is_control_plane && super::reported_up(reports, m.server_id, n.overlay_ip)
            })
            .map(|(_, n)| format!("{}:{MESH_CONTROL_PORT}", n.overlay_ip))
            .collect();
        if let Ok(mut e) = self.endpoints.write() {
            *e = eps;
        }
    }

    /// The overlay network as currently stored (the API may change it
    /// until the first node has an address).
    fn net_of(&self, settings: &MeshSettings) -> Ipv4Net {
        settings
            .overlay_cidr
            .as_deref()
            .and_then(|c| c.parse::<Ipv4Net>().ok())
            .unwrap_or(self.net)
    }

    async fn allocate(&self, conn: &mut PgConnection, net: Ipv4Net) -> Result<Ipv4Addr, MeshError> {
        let all = db::addresses(&mut *conn).await?;
        let taken: BTreeSet<Ipv4Addr> = all
            .iter()
            .filter_map(|(a, _)| a.parse().ok())
            .filter(|a| net.contains(a))
            .collect();
        if let Some(a) = core_mesh::allocate(net, &taken) {
            return Ok(a);
        }
        match db::oldest_released(&mut *conn).await? {
            Some(a) => a.parse().map_err(|_| {
                MeshError::Settings(format!("stored overlay address '{a}' is invalid"))
            }),
            None => Err(MeshError::Exhausted(net)),
        }
    }

    /// Builds the assignment of `server` from the current members.
    pub async fn build(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
    ) -> Result<Option<Assignment>, MeshError> {
        let Some(settings) = db::settings(&mut *conn).await? else {
            return Ok(None);
        };
        let members = db::members(&mut *conn, "wireguard").await?;
        let nodes = nodes_of(&members);
        let reports = db::control_plane_reports(&mut *conn).await?;
        self.set_endpoints(&nodes, &reports);
        // The configured port is authoritative for every node.
        let port = u16::try_from(settings.listen_port).unwrap_or(self.listen_port);
        let plain: Vec<WgNode> = nodes
            .iter()
            .map(|(_, n)| core_mesh::with_listen_port(n.clone(), port))
            .collect();
        self.flag_duplicates(conn, &plain).await;
        let me = server.to_string();
        let revision = u64::try_from(settings.revision).unwrap_or(0);
        let net = self.net_of(&settings);
        let Some(cfg) = core_mesh::config_for(&me, &plain, net, revision, self.relay.clone())
        else {
            return Ok(None);
        };
        let json = serde_json::to_vec(&cfg)?;
        let mut provider_data = std::collections::HashMap::new();
        provider_data.insert(keys::WG_CONFIG.to_owned(), json);
        Ok(Some(Assignment {
            proto: MeshAssignment {
                provider: "wireguard".to_owned(),
                overlay_address: cfg.address.clone(),
                provider_data,
            },
            revision: settings.revision,
        }))
    }

    /// Records (once per node) that nodes share a WireGuard key; they are
    /// left out of every peer list ([`core_mesh::duplicate_key_nodes`]).
    async fn flag_duplicates(&self, conn: &mut PgConnection, nodes: &[WgNode]) {
        let dup = core_mesh::duplicate_key_nodes(nodes);
        let new: Vec<String> = match self.flagged.lock() {
            Ok(mut f) => {
                f.retain(|id| dup.contains(id));
                dup.iter()
                    .filter(|id| f.insert((*id).clone()))
                    .cloned()
                    .collect()
            }
            Err(_) => Vec::new(),
        };
        for id in new {
            tracing::error!(server = %id, "mesh nodes share a WireGuard key; left out of every peer list");
            if let Ok(sid) = id.parse::<ServerId>() {
                let _ = kubeify_db::servers::insert_event(
                    &mut *conn,
                    sid,
                    "mesh_key_rejected",
                    "this server's WireGuard key is also held by another server; both are left \
                     out of every peer list until the duplicate is removed",
                    None,
                )
                .await;
            }
        }
    }

    /// Updates one node under its row lock. `f` returns whether it changed
    /// anything; then the node is stored and the revision bumped (returned).
    pub async fn update_node(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        f: impl FnOnce(&mut Stored) -> bool + Send,
    ) -> Result<Option<i64>, MeshError> {
        let Some(v) = db::lock_member(&mut *conn, server).await? else {
            return Ok(None);
        };
        if v.get("provider").and_then(|p| p.as_str()) != Some("wireguard") {
            return Ok(None);
        }
        let mut stored = Stored::parse(&v)?;
        if !f(&mut stored) {
            return Ok(None);
        }
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
        Ok(Some(db::bump_revision(conn).await?))
    }

    /// Refuses `key` if any other node holds it as its current or prepared
    /// key. Call with the `mesh_settings` row locked.
    pub async fn ensure_unique_key(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        key: PublicKey,
    ) -> Result<(), MeshError> {
        if let Some(owner) = db::wireguard_key_owner(&mut *conn, &[key.0.to_vec()], server).await? {
            return Err(MeshError::DuplicateKey { owner });
        }
        // Also nodes whose rows predate `mesh_keys` or were skipped by its
        // backfill.
        let members = db::members(&mut *conn, "wireguard").await?;
        for (m, n) in nodes_of(&members) {
            if m.server_id != server
                && (n.public_key == Some(key) || n.next_public_key == Some(key))
            {
                return Err(MeshError::DuplicateKey { owner: m.server_id });
            }
        }
        Ok(())
    }

    /// Addresses the control plane saw `server` connect from (enrollment
    /// address and observed public addresses).
    async fn seen_addresses(
        conn: &mut PgConnection,
        server: ServerId,
        observed: &[IpAddr],
    ) -> Result<Vec<IpAddr>, MeshError> {
        let mut seen: Vec<IpAddr> = observed.iter().map(|ip| ip.to_canonical()).collect();
        if let Some(ip) = db::enrolled_from(&mut *conn, server)
            .await?
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        {
            seen.push(ip);
        }
        Ok(seen)
    }
}

fn advertised_key(adv: Option<&MeshAdvertisement>) -> Option<PublicKey> {
    adv?.provider_data
        .get(keys::WG_PUBLIC_KEY)
        .and_then(|b| PublicKey::from_slice(b))
}

#[async_trait]
impl MeshAllocator for WireguardMesh {
    fn provider(&self) -> &'static str {
        "wireguard"
    }

    async fn on_enroll(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        advertisement: Option<&MeshAdvertisement>,
    ) -> Result<Option<MeshAssignment>, MeshError> {
        let key = advertised_key(advertisement).ok_or(MeshError::MissingKey)?;
        let settings = db::lock_settings(&mut *conn)
            .await?
            .ok_or_else(|| MeshError::Settings("mesh settings missing".into()))?;
        self.ensure_unique_key(&mut *conn, server, key).await?;
        let net = self.net_of(&settings);
        let address = self.allocate(&mut *conn, net).await?;
        db::assign_address(&mut *conn, &address.to_string(), server).await?;
        let advertised = advertisement
            .and_then(|a| a.provider_data.get(keys::WG_ENDPOINTS))
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|s| sanitize_endpoints(s.split(',')))
            .unwrap_or_default();
        // The node listens where the control plane says (the assignment
        // carries the port); endpoints it derived from its own default
        // port move to the configured one.
        let advertised_port = advertisement
            .and_then(|a| a.provider_data.get(keys::WG_LISTEN_PORT))
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|p| *p != 0);
        let listen_port = u16::try_from(settings.listen_port).unwrap_or(self.listen_port);
        let advertised = core_mesh::move_endpoint_port(advertised, advertised_port, listen_port);
        let observed_ips: Vec<IpAddr> = db::enrolled_from(&mut *conn, server)
            .await?
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .filter(|ip| core_mesh::is_public(*ip))
            .into_iter()
            .collect();
        let seen = Self::seen_addresses(&mut *conn, server, &observed_ips).await?;
        let (endpoints, rejected) = screen_endpoints(advertised, &seen, &self.endpoint_networks);
        let now = now_unix();
        let mut stored = Stored {
            provider: "wireguard".to_owned(),
            rejected_endpoints: Vec::new(),
            node: WgNode {
                server_id: server.to_string(),
                name: String::new(),
                overlay_ip: address,
                public_key: Some(key),
                next_public_key: None,
                rotation: None,
                endpoints,
                observed_ips,
                listen_port,
                key_since: Some(now),
                last_rotated_at: None,
                rotation_revision: None,
                rotation_stage_at: None,
                rotate_requested: false,
            },
        };
        flag_endpoints(&mut *conn, server, &mut stored, rejected).await?;
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
        db::bump_revision(&mut *conn).await?;
        tracing::info!(server = %server, address = %address, "allocated a mesh address");
        Ok(self.build(conn, server).await?.map(|a| a.proto))
    }

    async fn on_remove(&self, conn: &mut PgConnection, server: ServerId) -> Result<(), MeshError> {
        let released = db::release_address(&mut *conn, server).await?;
        if let Some(a) = &released {
            tracing::info!(server = %server, address = %a, "retired a mesh address");
        }
        db::bump_revision(&mut *conn).await?;
        // Refresh the cached control endpoints (a removed control plane).
        let members = db::members(&mut *conn, "wireguard").await?;
        let nodes: Vec<_> = nodes_of(&members)
            .into_iter()
            .filter(|(m, _)| m.server_id != server)
            .collect();
        let reports = db::control_plane_reports(&mut *conn).await?;
        self.set_endpoints(&nodes, &reports);
        Ok(())
    }

    fn control_endpoints(&self) -> Vec<String> {
        self.endpoints.read().map(|e| e.clone()).unwrap_or_default()
    }

    async fn assignment(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
    ) -> Result<Option<Assignment>, MeshError> {
        self.build(conn, server).await
    }

    async fn observe(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        status: &MeshStatus,
    ) -> Result<bool, MeshError> {
        if status.provider != "wireguard" {
            return Ok(false);
        }
        let reported = sanitize_endpoints(status.endpoints.iter().map(String::as_str));
        let reported_port = u16::try_from(status.listen_port).ok().filter(|p| *p != 0);
        // The port is the control plane's; a node still on another one
        // (before it applied its assignment) reports endpoints with it.
        let advertised = core_mesh::move_endpoint_port(reported, reported_port, self.listen_port);
        let Some(v) = db::lock_member(&mut *conn, server).await? else {
            return Ok(false);
        };
        if v.get("provider").and_then(|p| p.as_str()) != Some("wireguard") {
            return Ok(false);
        }
        let mut stored = Stored::parse(&v)?;
        let seen = Self::seen_addresses(&mut *conn, server, &stored.node.observed_ips).await?;
        let (endpoints, rejected) = screen_endpoints(advertised, &seen, &self.endpoint_networks);
        let flagged = flag_endpoints(&mut *conn, server, &mut stored, rejected).await?;
        let mut changed = false;
        let n = &mut stored.node;
        if !endpoints.is_empty() && n.endpoints != endpoints {
            n.endpoints.clone_from(&endpoints);
            changed = true;
        }
        if n.listen_port != self.listen_port {
            n.listen_port = self.listen_port;
            changed = true;
        }
        if !(changed || flagged) {
            return Ok(false);
        }
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
        if !changed {
            return Ok(false);
        }
        db::bump_revision(conn).await?;
        Ok(true)
    }

    async fn observe_address(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        ip: IpAddr,
    ) -> Result<bool, MeshError> {
        // A dual-stack listener reports IPv4 clients as `::ffff:a.b.c.d`.
        let ip = ip.to_canonical();
        if !core_mesh::is_public(ip) {
            return Ok(false);
        }
        let bumped = self
            .update_node(conn, server, |s| {
                let n = &mut s.node;
                if n.observed_ips.contains(&ip) {
                    return false;
                }
                n.observed_ips.insert(0, ip);
                n.observed_ips.truncate(MAX_OBSERVED);
                true
            })
            .await?;
        Ok(bumped.is_some())
    }

    async fn refresh(&self, pool: &PgPool) -> Result<(), MeshError> {
        let members = db::members(pool, "wireguard").await?;
        let reports = db::control_plane_reports(pool).await?;
        self.set_endpoints(&nodes_of(&members), &reports);
        Ok(())
    }

    fn wireguard(&self) -> Option<&WireguardMesh> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_sanitized() {
        let e = sanitize_endpoints([
            "203.0.113.5:51820",
            "203.0.113.5:51820",
            "0.0.0.0:51820",
            "127.0.0.1:51820",
            "[2001:db8::1]:51820",
            "nonsense",
            "10.0.0.1:0",
        ]);
        assert_eq!(e, vec!["203.0.113.5:51820", "[2001:db8::1]:51820"]);
        // IPv4-mapped IPv6: canonical form; mapped loopback dropped.
        assert_eq!(
            sanitize_endpoints(["[::ffff:203.0.113.5]:51820", "[::ffff:127.0.0.1]:51820"]),
            vec!["203.0.113.5:51820"]
        );
        // Screening judges the carried IPv4 address.
        let (ok, refused) = screen_endpoints(
            vec!["10.0.0.1:51820".into()],
            &["::ffff:10.0.0.1".parse::<IpAddr>().unwrap().to_canonical()],
            &[],
        );
        assert_eq!((ok.len(), refused.len()), (1, 0));
        let many: Vec<String> = (1..20).map(|i| format!("10.0.0.{i}:51820")).collect();
        assert_eq!(
            sanitize_endpoints(many.iter().map(String::as_str)).len(),
            MAX_ENDPOINTS
        );
    }

    #[test]
    fn stored_roundtrip_keeps_the_provider_tag() {
        let s = Stored {
            provider: "wireguard".into(),
            rejected_endpoints: Vec::new(),
            node: WgNode {
                server_id: "x".into(),
                name: String::new(),
                overlay_ip: Ipv4Addr::new(10, 213, 128, 9),
                public_key: Some(PublicKey([3; 32])),
                next_public_key: None,
                rotation: None,
                endpoints: vec![],
                observed_ips: vec![],
                listen_port: 51820,
                key_since: Some(1),
                last_rotated_at: None,
                rotation_revision: None,
                rotation_stage_at: None,
                rotate_requested: false,
            },
        };
        let j = s.to_json().unwrap();
        assert_eq!(j["provider"], "wireguard");
        assert_eq!(j["overlay_ip"], "10.213.128.9");
        let back = Stored::parse(&j).unwrap();
        assert_eq!(back.node, s.node);
    }
}
