//! Tailscale / Headscale as the mesh provider.
//!
//! The administrator supplies an auth key (stored encrypted by the
//! keyring) and optionally a Headscale login server URL. Each node runs
//! `tailscale up` with that key and the configured tags, then reports its
//! tailnet IPv4 address, which becomes its mesh address; control-plane
//! nodes' tailnet addresses become the agents' control endpoints.
//!
//! The auth key is only sent to a node (inside its assignment, over the
//! mTLS control channel or the enrollment response) while it has not
//! reported a tailnet address yet.

use std::net::Ipv4Addr;
use std::sync::RwLock;

use async_trait::async_trait;
use kubeify_core::ServerId;
use kubeify_core::mesh::{MESH_CONTROL_PORT, TsConfig, TsPeer, keys};
use kubeify_db::PgPool;
use kubeify_db::mesh as db;
use kubeify_proto::agent::v1::{MeshAdvertisement, MeshAssignment, MeshStatus};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{Assignment, MeshAllocator, MeshError};
use crate::secrets::Keyring;

/// `servers.mesh` of a Tailscale node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    /// Always `tailscale`.
    pub provider: String,
    /// Tailnet IPv4 address once reported.
    #[serde(default)]
    pub address: Option<Ipv4Addr>,
    /// `tailscale version` of the node.
    #[serde(default)]
    pub version: Option<String>,
}

/// The Tailscale allocator.
#[derive(Debug)]
pub struct TailscaleMesh {
    keyring: Keyring,
    endpoints: RwLock<Vec<String>>,
}

impl TailscaleMesh {
    /// New allocator.
    #[must_use]
    pub fn new(keyring: Keyring) -> Self {
        Self {
            keyring,
            endpoints: RwLock::new(Vec::new()),
        }
    }

    fn parse(v: &serde_json::Value) -> Option<Stored> {
        serde_json::from_value(v.clone()).ok()
    }

    fn set_endpoints(&self, members: &[db::MeshMember]) {
        let eps: Vec<String> = members
            .iter()
            .filter(|m| m.is_control_plane)
            .filter_map(|m| Self::parse(&m.mesh)?.address)
            .map(|a| format!("{a}:{MESH_CONTROL_PORT}"))
            .collect();
        if let Ok(mut e) = self.endpoints.write() {
            *e = eps;
        }
    }

    async fn build(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
    ) -> Result<Option<Assignment>, MeshError> {
        let Some(settings) = db::settings(&mut *conn).await? else {
            return Ok(None);
        };
        let members = db::members(&mut *conn, "tailscale").await?;
        self.set_endpoints(&members);
        let Some(me) = members.iter().find(|m| m.server_id == server) else {
            return Ok(None);
        };
        let mine = Self::parse(&me.mesh);
        let peers: Vec<TsPeer> = members
            .iter()
            .filter(|m| m.server_id != server)
            .filter_map(|m| {
                Some(TsPeer {
                    server_id: m.server_id.to_string(),
                    name: m.name.clone(),
                    address: Self::parse(&m.mesh)?.address?,
                })
            })
            .collect();
        let cfg = TsConfig {
            revision: u64::try_from(settings.revision).unwrap_or(0),
            login_server: settings.tailscale_login_server.clone(),
            tags: settings.tailscale_tags.clone(),
            hostname: format!("kubeify-{}", sanitize_host(&me.name)),
            peers,
        };
        let mut provider_data = std::collections::HashMap::new();
        provider_data.insert(
            keys::TS_CONFIG.to_owned(),
            serde_json::to_vec(&cfg).map_err(|e| MeshError(e.to_string()))?,
        );
        let address = mine.as_ref().and_then(|m| m.address);
        if address.is_none()
            && let Some(ct) = &settings.tailscale_auth_key
        {
            let key = self
                .keyring
                .decrypt_str(&super::tailscale_key_context(), ct)
                .await
                .map_err(|e| MeshError(format!("cannot decrypt the Tailscale auth key: {e}")))?;
            provider_data.insert(
                keys::TS_AUTH_KEY.to_owned(),
                key.expose().as_bytes().to_vec(),
            );
        }
        Ok(Some(Assignment {
            proto: MeshAssignment {
                provider: "tailscale".to_owned(),
                overlay_address: address.map(|a| format!("{a}/32")).unwrap_or_default(),
                provider_data,
            },
            revision: settings.revision,
        }))
    }
}

/// A server name usable as a tailnet host name.
#[must_use]
pub fn sanitize_host(name: &str) -> String {
    let s: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(50)
        .collect();
    let s = s.trim_matches('-').to_owned();
    if s.is_empty() { "node".to_owned() } else { s }
}

#[async_trait]
impl MeshAllocator for TailscaleMesh {
    fn provider(&self) -> &'static str {
        "tailscale"
    }

    async fn on_enroll(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        advertisement: Option<&MeshAdvertisement>,
    ) -> Result<Option<MeshAssignment>, MeshError> {
        let version = advertisement
            .and_then(|a| a.provider_data.get(keys::TS_VERSION))
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|s| s.chars().take(64).collect());
        let stored = Stored {
            provider: "tailscale".to_owned(),
            address: None,
            version,
        };
        db::set_member(
            &mut *conn,
            server,
            &serde_json::to_value(&stored).map_err(|e| MeshError(e.to_string()))?,
        )
        .await?;
        db::bump_revision(&mut *conn).await?;
        Ok(self.build(conn, server).await?.map(|a| a.proto))
    }

    async fn on_remove(&self, conn: &mut PgConnection, _server: ServerId) -> Result<(), MeshError> {
        db::bump_revision(&mut *conn).await?;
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
        if status.provider != "tailscale" {
            return Ok(false);
        }
        let Some(addr) = status
            .overlay_address
            .split('/')
            .next()
            .and_then(|a| a.parse::<Ipv4Addr>().ok())
        else {
            return Ok(false);
        };
        let Some(v) = db::lock_member(&mut *conn, server).await? else {
            return Ok(false);
        };
        let Some(mut stored) = Self::parse(&v) else {
            return Ok(false);
        };
        if stored.address == Some(addr) {
            return Ok(false);
        }
        stored.address = Some(addr);
        db::set_member(
            &mut *conn,
            server,
            &serde_json::to_value(&stored).map_err(|e| MeshError(e.to_string()))?,
        )
        .await?;
        db::bump_revision(&mut *conn).await?;
        tracing::info!(server = %server, address = %addr, "recorded a tailnet address");
        Ok(true)
    }

    async fn refresh(&self, pool: &PgPool) -> Result<(), MeshError> {
        let members = db::members(pool, "tailscale").await?;
        self.set_endpoints(&members);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names() {
        assert_eq!(sanitize_host("Web_1.example"), "web-1-example");
        assert_eq!(sanitize_host("--"), "node");
    }
}
