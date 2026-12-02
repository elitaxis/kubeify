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

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::RwLock;

use async_trait::async_trait;
use ipnet::Ipv4Net;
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
}

impl Stored {
    /// Parses `servers.mesh`.
    pub fn parse(v: &serde_json::Value) -> Result<Self, MeshError> {
        serde_json::from_value(v.clone())
            .map_err(|e| MeshError(format!("unreadable WireGuard node state: {e}")))
    }

    /// JSON for `servers.mesh`.
    pub fn to_json(&self) -> Result<serde_json::Value, MeshError> {
        serde_json::to_value(self).map_err(|e| MeshError(e.to_string()))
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
    endpoints: RwLock<Vec<String>>,
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Valid `ip:port` endpoints from an advertisement or status (bounded).
#[must_use]
pub fn sanitize_endpoints<'a>(items: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in items {
        if let Ok(a) = e.trim().parse::<SocketAddr>()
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

impl WireguardMesh {
    /// From the stored settings. `relay_endpoint` is the public relay
    /// address (the control plane's join address).
    pub fn new(settings: &MeshSettings, relay_endpoint: Option<String>) -> Result<Self, MeshError> {
        let cidr = settings
            .overlay_cidr
            .as_deref()
            .unwrap_or(core_mesh::DEFAULT_OVERLAY_CIDR);
        let net: Ipv4Net = cidr
            .parse()
            .map_err(|_| MeshError(format!("stored overlay CIDR '{cidr}' is invalid")))?;
        Ok(Self {
            net,
            listen_port: u16::try_from(settings.listen_port)
                .unwrap_or(core_mesh::DEFAULT_LISTEN_PORT),
            relay: relay_endpoint.map(|endpoint| RelayInfo {
                endpoint,
                server_name: RELAY_SERVER_NAME.to_owned(),
            }),
            endpoints: RwLock::new(Vec::new()),
        })
    }

    /// The overlay network.
    #[must_use]
    pub fn network(&self) -> Ipv4Net {
        self.net
    }

    fn set_endpoints(&self, nodes: &[(MeshMember, WgNode)]) {
        let eps: Vec<String> = nodes
            .iter()
            .filter(|(m, _)| m.is_control_plane)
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
            Some(a) => a
                .parse()
                .map_err(|_| MeshError(format!("stored overlay address '{a}' is invalid"))),
            None => Err(MeshError(format!(
                "the overlay network {net} has no free address left; remove unused servers"
            ))),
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
        self.set_endpoints(&nodes);
        let plain: Vec<WgNode> = nodes.iter().map(|(_, n)| n.clone()).collect();
        let me = server.to_string();
        let revision = u64::try_from(settings.revision).unwrap_or(0);
        let net = self.net_of(&settings);
        let Some(cfg) = core_mesh::config_for(&me, &plain, net, revision, self.relay.clone())
        else {
            return Ok(None);
        };
        let json = serde_json::to_vec(&cfg).map_err(|e| MeshError(e.to_string()))?;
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

    /// Updates one node under its row lock. `f` returns whether it changed
    /// anything; then the node is stored and the revision bumped (returned).
    pub async fn update_node(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        f: impl FnOnce(&mut WgNode) -> bool + Send,
    ) -> Result<Option<i64>, MeshError> {
        let Some(v) = db::lock_member(&mut *conn, server).await? else {
            return Ok(None);
        };
        if v.get("provider").and_then(|p| p.as_str()) != Some("wireguard") {
            return Ok(None);
        }
        let mut stored = Stored::parse(&v)?;
        if !f(&mut stored.node) {
            return Ok(None);
        }
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
        Ok(Some(db::bump_revision(conn).await?))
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
        let key = advertised_key(advertisement).ok_or_else(|| {
            MeshError(
                "this installation uses the WireGuard mesh, but the agent offered no WireGuard \
                 key; update kubeify-agent on the new server"
                    .into(),
            )
        })?;
        let settings = db::lock_settings(&mut *conn)
            .await?
            .ok_or_else(|| MeshError("mesh settings missing".into()))?;
        let net = self.net_of(&settings);
        let address = self.allocate(&mut *conn, net).await?;
        db::assign_address(&mut *conn, &address.to_string(), server).await?;
        let endpoints = advertisement
            .and_then(|a| a.provider_data.get(keys::WG_ENDPOINTS))
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|s| sanitize_endpoints(s.split(',')))
            .unwrap_or_default();
        let listen_port = advertisement
            .and_then(|a| a.provider_data.get(keys::WG_LISTEN_PORT))
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|p| *p != 0)
            .unwrap_or(self.listen_port);
        let observed_ips: Vec<IpAddr> = db::enrolled_from(&mut *conn, server)
            .await?
            .and_then(|s| s.parse::<IpAddr>().ok())
            .filter(|ip| core_mesh::is_public(*ip))
            .into_iter()
            .collect();
        let now = now_unix();
        let stored = Stored {
            provider: "wireguard".to_owned(),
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
        self.set_endpoints(&nodes);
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
        let endpoints = sanitize_endpoints(status.endpoints.iter().map(String::as_str));
        let port = u16::try_from(status.listen_port).unwrap_or(0);
        let bumped = self
            .update_node(conn, server, |n| {
                let mut changed = false;
                if !endpoints.is_empty() && n.endpoints != endpoints {
                    n.endpoints.clone_from(&endpoints);
                    changed = true;
                }
                if port != 0 && n.listen_port != port {
                    n.listen_port = port;
                    changed = true;
                }
                changed
            })
            .await?;
        Ok(bumped.is_some())
    }

    async fn observe_address(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        ip: IpAddr,
    ) -> Result<bool, MeshError> {
        if !core_mesh::is_public(ip) {
            return Ok(false);
        }
        let bumped = self
            .update_node(conn, server, |n| {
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
        self.set_endpoints(&nodes_of(&members));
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
