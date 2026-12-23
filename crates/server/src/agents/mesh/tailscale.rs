//! Tailscale / Headscale as the mesh provider.
//!
//! The administrator supplies an auth key (stored encrypted by the
//! keyring) and optionally a Headscale login server URL. Each node runs
//! `tailscale up` with that key and the configured tags, then reports its
//! tailnet IPv4 address, which becomes its mesh address; control-plane
//! nodes' tailnet addresses become the agents' control endpoints.
//!
//! **Auth key.** Sent to a node (inside its assignment: the enrollment
//! response, or later over the mTLS control channel) **once** per key
//! window: the window opens at enrollment or when an administrator re-keys
//! the node (`POST /servers/{id}/mesh/rotate`), lasts [`KEY_WINDOW_SECS`],
//! and closes after the first delivery. Every delivery is audited
//! (`server.mesh_auth_key_send`) and recorded as a server event.
//!
//! **Addresses.** A reported tailnet address must lie inside
//! `agent.mesh.tailscale_prefixes` (100.64.0.0/10 by default) and must not
//! belong to another server (also enforced by a unique index). Once a node
//! has an address, a different one is refused (`mesh_address_rejected`)
//! until an administrator re-keys the node.

use std::net::Ipv4Addr;
use std::sync::RwLock;

use async_trait::async_trait;
use ipnet::IpNet;
use kubeify_core::ServerId;
use kubeify_core::mesh::{MESH_CONTROL_PORT, TsConfig, TsPeer, keys};
use kubeify_db::PgPool;
use kubeify_db::mesh as db;
use kubeify_proto::agent::v1::{MeshAdvertisement, MeshAssignment, MeshStatus};
use serde::{Deserialize, Serialize};
use sqlx::{Connection, PgConnection};

use super::{Assignment, MeshAllocator, MeshError};
use crate::audit::{self, AuditEntry, AuditTarget};
use crate::secrets::Keyring;

/// How long after enrollment (or a re-key) the auth key may be delivered.
pub const KEY_WINDOW_SECS: i64 = 3600;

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
    /// When the current auth-key window opened (enrollment or re-key; unix
    /// seconds). `None` for nodes enrolled before windows existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_window_opened_at: Option<i64>,
    /// When the auth key was last delivered (unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key_sent_at: Option<i64>,
    /// A refused address report (flagged once per distinct address).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_address: Option<Ipv4Addr>,
}

impl Stored {
    /// Whether the auth key may be delivered at `now`: no address yet, the
    /// current window is open and the key was not delivered in it.
    #[must_use]
    pub fn key_deliverable(&self, now: i64) -> bool {
        if self.address.is_some() {
            return false;
        }
        let in_window = self
            .key_window_opened_at
            .is_none_or(|o| now.saturating_sub(o) <= KEY_WINDOW_SECS);
        let unsent = match (self.auth_key_sent_at, self.key_window_opened_at) {
            (None, _) => true,
            (Some(sent), Some(opened)) => opened > sent,
            (Some(_), None) => false,
        };
        in_window && unsent
    }

    fn to_json(&self) -> Result<serde_json::Value, MeshError> {
        Ok(serde_json::to_value(self)?)
    }
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// The Tailscale allocator.
#[derive(Debug)]
pub struct TailscaleMesh {
    keyring: Keyring,
    prefixes: Vec<IpNet>,
    endpoints: RwLock<Vec<String>>,
}

impl TailscaleMesh {
    /// New allocator accepting tailnet addresses inside `prefixes`.
    #[must_use]
    pub fn new(keyring: Keyring, prefixes: Vec<IpNet>) -> Self {
        Self {
            keyring,
            prefixes,
            endpoints: RwLock::new(Vec::new()),
        }
    }

    fn parse(v: &serde_json::Value) -> Option<Stored> {
        serde_json::from_value(v.clone()).ok()
    }

    /// Caches the control endpoints: control-plane nodes whose recorded
    /// tailnet address their agent currently reports working.
    fn set_endpoints(&self, members: &[db::MeshMember], reports: &[db::ControlPlaneReport]) {
        let eps: Vec<String> = members
            .iter()
            .filter(|m| m.is_control_plane)
            .filter_map(|m| {
                Self::parse(&m.mesh)?
                    .address
                    .filter(|a| super::reported_up(reports, m.server_id, *a))
            })
            .map(|a| format!("{a}:{MESH_CONTROL_PORT}"))
            .collect();
        if let Ok(mut e) = self.endpoints.write() {
            *e = eps;
        }
    }

    /// Whether `addr` may be a tailnet address.
    #[must_use]
    pub fn in_prefixes(&self, addr: Ipv4Addr) -> bool {
        self.prefixes
            .iter()
            .any(|n| n.contains(&std::net::IpAddr::V4(addr)))
    }

    /// Decides (under the node's row lock) whether this assignment carries
    /// the auth key, and records the delivery.
    async fn take_auth_key(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        name: &str,
    ) -> Result<bool, MeshError> {
        // Inside a caller's transaction (enrollment) sqlx makes this a
        // savepoint (`SAVEPOINT` / `RELEASE SAVEPOINT`), so the delivery
        // stays part of — and rolls back with — the outer transaction;
        // outside one (Welcome, pushes) it is its own transaction.
        let mut tx = conn.begin().await.map_err(kubeify_db::DbError::from)?;
        let Some(v) = db::lock_member(&mut tx, server).await? else {
            return Ok(false);
        };
        let Some(mut stored) = Self::parse(&v) else {
            return Ok(false);
        };
        let now = now_unix();
        if !stored.key_deliverable(now) {
            return Ok(false);
        }
        stored.auth_key_sent_at = Some(now);
        db::set_member(&mut *tx, server, &stored.to_json()?).await?;
        kubeify_db::servers::insert_event(
            &mut *tx,
            server,
            "mesh_auth_key_sent",
            "Kubeify sent the Tailscale key to the server. It sends the key once when a server joins or gets a new key.",
            None,
        )
        .await?;
        audit::record_system(
            &mut tx,
            AuditEntry::new(
                "server.mesh_auth_key_send",
                AuditTarget::instance("server", Some(server.to_string()), name),
            ),
        )
        .await?;
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
        Ok(true)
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
        let reports = db::control_plane_reports(&mut *conn).await?;
        self.set_endpoints(&members, &reports);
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
        provider_data.insert(keys::TS_CONFIG.to_owned(), serde_json::to_vec(&cfg)?);
        let address = mine.as_ref().and_then(|m| m.address);
        if let Some(ct) = &settings.tailscale_auth_key
            && mine.as_ref().is_some_and(|m| m.key_deliverable(now_unix()))
            && self.take_auth_key(conn, server, &me.name).await?
        {
            let key = self
                .keyring
                .decrypt_str(&super::tailscale_key_context(), ct)
                .await?;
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

    /// Re-keys a node (administrator request): opens a new auth-key window
    /// and forgets its tailnet address, so it may receive the key once
    /// more and report a new address. Returns false for non-Tailscale
    /// nodes.
    pub async fn rekey(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
    ) -> Result<bool, MeshError> {
        rekey_node(conn, server).await
    }

    async fn reject_address(
        conn: &mut PgConnection,
        server: ServerId,
        mut stored: Stored,
        addr: Ipv4Addr,
        why: &str,
    ) -> Result<bool, MeshError> {
        if stored.rejected_address == Some(addr) {
            return Ok(false);
        }
        tracing::warn!(server = %server, address = %addr, reason = why, "refused a reported tailnet address");
        kubeify_db::servers::insert_event(
            &mut *conn,
            server,
            "mesh_address_rejected",
            &format!("Kubeify rejected the Tailscale address {addr}. Details: {why}"),
            None,
        )
        .await?;
        stored.rejected_address = Some(addr);
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
        Ok(false)
    }
}

/// Re-keys a Tailscale node (see [`TailscaleMesh::rekey`]): opens a new
/// auth-key window and forgets its tailnet address. Also used by
/// `kubeify-server agent mesh-rekey` (the installer, when this host left
/// the tailnet on uninstall and is reinstalled with its data).
pub async fn rekey_node(conn: &mut PgConnection, server: ServerId) -> Result<bool, MeshError> {
    let Some(v) = db::lock_member(&mut *conn, server).await? else {
        return Ok(false);
    };
    let Some(mut stored) = TailscaleMesh::parse(&v).filter(|s| s.provider == "tailscale") else {
        return Ok(false);
    };
    stored.address = None;
    stored.rejected_address = None;
    // Strictly after any earlier delivery, even within the same second.
    let now = now_unix().max(stored.auth_key_sent_at.map_or(0, |s| s + 1));
    stored.key_window_opened_at = Some(now);
    db::set_member(&mut *conn, server, &stored.to_json()?).await?;
    db::bump_revision(&mut *conn).await?;
    Ok(true)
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
            key_window_opened_at: Some(now_unix()),
            auth_key_sent_at: None,
            rejected_address: None,
        };
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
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
        if !self.in_prefixes(addr) {
            return Self::reject_address(
                conn,
                server,
                stored,
                addr,
                "outside agent.mesh.tailscale_prefixes",
            )
            .await;
        }
        if let Some(old) = stored.address {
            return Self::reject_address(
                conn,
                server,
                stored,
                addr,
                &format!("The server already uses {old}. Give it a new key to change its address."),
            )
            .await;
        }
        if let Some(owner) =
            db::tailnet_address_owner(&mut *conn, &addr.to_string(), server).await?
        {
            return Self::reject_address(
                conn,
                server,
                stored,
                addr,
                &format!("server {owner} already has it"),
            )
            .await;
        }
        stored.address = Some(addr);
        stored.rejected_address = None;
        db::set_member(&mut *conn, server, &stored.to_json()?).await?;
        db::bump_revision(&mut *conn).await?;
        tracing::info!(server = %server, address = %addr, "recorded a tailnet address");
        Ok(true)
    }

    async fn refresh(&self, pool: &PgPool) -> Result<(), MeshError> {
        let members = db::members(pool, "tailscale").await?;
        let reports = db::control_plane_reports(pool).await?;
        self.set_endpoints(&members, &reports);
        Ok(())
    }

    fn tailscale(&self) -> Option<&TailscaleMesh> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_key_is_deliverable_once_per_window() {
        let mut s = Stored {
            provider: "tailscale".into(),
            address: None,
            version: None,
            key_window_opened_at: Some(1_000),
            auth_key_sent_at: None,
            rejected_address: None,
        };
        assert!(s.key_deliverable(1_000));
        assert!(
            !s.key_deliverable(1_000 + KEY_WINDOW_SECS + 1),
            "window closed"
        );
        s.auth_key_sent_at = Some(1_010);
        assert!(!s.key_deliverable(1_020), "already sent in this window");
        // A re-key opens a new window.
        s.key_window_opened_at = Some(1_011);
        assert!(s.key_deliverable(1_020));
        // Never once the node has an address.
        s.address = Some(Ipv4Addr::new(100, 64, 0, 7));
        assert!(!s.key_deliverable(1_020));
        // Nodes enrolled before windows existed get it once.
        let legacy = Stored {
            key_window_opened_at: None,
            address: None,
            auth_key_sent_at: None,
            ..s.clone()
        };
        assert!(legacy.key_deliverable(9_999_999));
        let legacy_sent = Stored {
            auth_key_sent_at: Some(5),
            ..legacy
        };
        assert!(!legacy_sent.key_deliverable(10));
    }

    #[test]
    fn host_names() {
        assert_eq!(sanitize_host("Web_1.example"), "web-1-example");
        assert_eq!(sanitize_host("--"), "node");
    }
}
