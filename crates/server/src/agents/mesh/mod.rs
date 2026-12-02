//! The private mesh on the control-plane side (spec §1 "Private
//! networking", decision D7).
//!
//! A [`MeshAllocator`] per provider plugs into enrollment, removal, the
//! agent session and the leader:
//!
//! - [`wireguard::WireguardMesh`] (built in, default): allocates overlay
//!   addresses from the configured CIDR inside the enrollment transaction,
//!   stores each node's public key and candidate endpoints in
//!   `servers.mesh`, builds every node's peer list
//!   ([`kubeify_core::mesh::config_for`]) and stages key rotations
//!   ([`rotation`]).
//! - [`tailscale::TailscaleMesh`]: hands nodes the (encrypted-at-rest)
//!   auth key / Headscale URL and records the tailnet addresses they report.
//! - [`NoMesh`]: agents keep the address they joined through.
//!
//! Every change that alters any node's assignment bumps
//! `mesh_settings.revision` and `NOTIFY kubeify_mesh`; each control-plane
//! instance then pushes the new assignment to the agents it holds
//! ([`sync`]). `Welcome` also carries the full assignment, so a
//! reconnecting agent converges even if it missed pushes. Nodes that
//! cannot reach each other directly tunnel WireGuard packets through the
//! [`relay`].
//!
//! Once a control-plane node's agent reports its mesh working on its
//! address (the latest `MeshStatus` carries that overlay address and no
//! error, see [`reported_up`]), agents connect to the control endpoint on
//! that address ([`MeshAllocator::control_endpoints`]) and the installer
//! removes the public `control.kubeify.internal` route. A stored
//! allocation alone (a node that never brought its interface up) is never
//! advertised.

pub mod relay;
pub mod rotation;
pub mod sync;
pub mod tailscale;
pub mod wireguard;

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kubeify_core::ServerId;
use kubeify_core::mesh::Provider;
use kubeify_db::PgPool;
use kubeify_db::mesh::{self as db, NewMeshSettings};
use kubeify_proto::agent::v1::{MeshAdvertisement, MeshAssignment, MeshStatus};
use sqlx::PgConnection;

use crate::config::Config;
use crate::secrets::{Keyring, SecretContext};

/// Mesh allocator failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MeshError {
    /// Database error.
    #[error("mesh: {0}")]
    Db(#[from] kubeify_db::DbError),
    /// A stored node or assignment could not be (de)serialized.
    #[error("mesh: unreadable node state: {0}")]
    State(#[from] serde_json::Error),
    /// Stored or configured settings are invalid or inconsistent.
    #[error("mesh: {0}")]
    Settings(String),
    /// The overlay network has no address left.
    #[error("mesh: the overlay network {0} has no free address left; remove unused servers")]
    Exhausted(ipnet::Ipv4Net),
    /// WireGuard mesh, but the agent offered no key.
    #[error(
        "mesh: this installation uses the WireGuard mesh, but the agent offered no WireGuard \
         key; update kubeify-agent on the new server"
    )]
    MissingKey,
    /// The advertised WireGuard key is already used by another server.
    #[error("mesh: this WireGuard key is already used by server {owner}")]
    DuplicateKey {
        /// The server holding the key.
        owner: ServerId,
    },
    /// The Tailscale auth key could not be encrypted or decrypted.
    #[error("mesh: Tailscale auth key: {0}")]
    AuthKey(#[from] crate::secrets::CryptoError),
    /// A rotation step failed on the node.
    #[error("mesh: {0}")]
    Node(String),
}

/// An assignment and the mesh revision it was built at.
#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    /// What the agent applies.
    pub proto: MeshAssignment,
    /// `mesh_settings.revision`.
    pub revision: i64,
}

/// The control plane's view of the mesh provider.
#[async_trait]
pub trait MeshAllocator: Send + Sync + fmt::Debug {
    /// Provider name (`none`, `wireguard`, `tailscale`).
    fn provider(&self) -> &'static str;

    /// Called inside the enrollment transaction after the server row is
    /// inserted: allocate the node's overlay address (store it in
    /// `servers.mesh`) and return its assignment. `None` = no mesh.
    async fn on_enroll(
        &self,
        conn: &mut PgConnection,
        server: ServerId,
        advertisement: Option<&MeshAdvertisement>,
    ) -> Result<Option<MeshAssignment>, MeshError>;

    /// Called inside the removal transaction: release the server's overlay
    /// address and peer entries.
    async fn on_remove(&self, conn: &mut PgConnection, server: ServerId) -> Result<(), MeshError>;

    /// Control endpoints reachable over the mesh, preferred over the
    /// configured `agent.control_endpoints`: control-plane nodes whose
    /// agent reported the mesh working on their address ([`reported_up`]).
    /// Empty = none.
    fn control_endpoints(&self) -> Vec<String>;

    /// The server's current assignment (for `Welcome` and pushes).
    async fn assignment(
        &self,
        _conn: &mut PgConnection,
        _server: ServerId,
    ) -> Result<Option<Assignment>, MeshError> {
        Ok(None)
    }

    /// An agent reported its mesh state (endpoints, tailnet address):
    /// update the stored node. Returns whether the revision was bumped.
    async fn observe(
        &self,
        _conn: &mut PgConnection,
        _server: ServerId,
        _status: &MeshStatus,
    ) -> Result<bool, MeshError> {
        Ok(false)
    }

    /// The control plane saw the node connect from `ip` (relay, enrollment):
    /// remember public addresses for the firewall allow-list.
    async fn observe_address(
        &self,
        _conn: &mut PgConnection,
        _server: ServerId,
        _ip: std::net::IpAddr,
    ) -> Result<bool, MeshError> {
        Ok(false)
    }

    /// Re-reads cached state (control endpoints) from the database.
    async fn refresh(&self, _pool: &PgPool) -> Result<(), MeshError> {
        Ok(())
    }

    /// The WireGuard allocator, for key rotation.
    fn wireguard(&self) -> Option<&wireguard::WireguardMesh> {
        None
    }

    /// The Tailscale allocator, for re-keying.
    fn tailscale(&self) -> Option<&tailscale::TailscaleMesh> {
        None
    }
}

/// No mesh: agents keep using the address they joined through.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoMesh;

#[async_trait]
impl MeshAllocator for NoMesh {
    fn provider(&self) -> &'static str {
        "none"
    }

    async fn on_enroll(
        &self,
        _conn: &mut PgConnection,
        _server: ServerId,
        _advertisement: Option<&MeshAdvertisement>,
    ) -> Result<Option<MeshAssignment>, MeshError> {
        Ok(None)
    }

    async fn on_remove(
        &self,
        _conn: &mut PgConnection,
        _server: ServerId,
    ) -> Result<(), MeshError> {
        Ok(())
    }

    fn control_endpoints(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The overlay address a mesh report shows working: the reported address
/// (CIDR notation) when the report carries no error.
#[must_use]
pub fn working_address(overlay_address: &str, error: &str) -> Option<std::net::Ipv4Addr> {
    if !error.trim().is_empty() {
        return None;
    }
    overlay_address.split('/').next()?.trim().parse().ok()
}

/// Whether `server`'s latest report shows its mesh working on `address`.
#[must_use]
pub fn reported_up(
    reports: &[db::ControlPlaneReport],
    server: ServerId,
    address: std::net::Ipv4Addr,
) -> bool {
    reports.iter().any(|r| {
        r.server_id == server && working_address(&r.overlay_address, &r.error) == Some(address)
    })
}

/// Keyring context of the stored Tailscale auth key.
#[must_use]
pub fn tailscale_key_context() -> SecretContext {
    SecretContext::instance("mesh.tailscale_auth_key").for_object("mesh_settings")
}

/// Selects the allocator for this installation: records the configured
/// provider on first start (`mesh_settings`) and refuses a different one
/// afterwards (changing providers is not supported).
pub async fn from_config(
    pool: &PgPool,
    config: &Config,
    keyring: &Keyring,
    relay_endpoint: Option<String>,
) -> Result<Arc<dyn MeshAllocator>, MeshError> {
    let m = &config.agent.mesh;
    let mut tx = pool.begin().await.map_err(kubeify_db::DbError::from)?;
    let stored = match db::lock_settings(&mut tx).await? {
        Some(mut s) => {
            let port = i32::from(m.listen_port);
            if m.provider == Provider::Wireguard
                && s.provider == Provider::Wireguard.as_str()
                && s.listen_port != port
            {
                // `--mesh-port` given (or changed) after the settings were
                // recorded: fine until a node applied an address; after that
                // the port is fixed (peers and firewalls use it).
                if db::applied_address_count(&mut *tx).await? > 0 {
                    return Err(MeshError::Settings(format!(
                        "agent.mesh.listen_port is {}, but the WireGuard mesh already runs on \
                         UDP port {} and servers have applied mesh addresses; the port cannot \
                         change any more (set agent.mesh.listen_port / --mesh-port back to {})",
                        m.listen_port, s.listen_port, s.listen_port
                    )));
                }
                s.revision = db::set_listen_port(&mut tx, port).await?;
                tracing::info!(
                    from = s.listen_port,
                    to = port,
                    "the WireGuard port changed before any node applied an address; using the configured one"
                );
                s.listen_port = port;
            }
            s
        }
        None => {
            let auth_key = match &m.tailscale_auth_key {
                Some(k) if m.provider == Provider::Tailscale => {
                    Some(keyring.encrypt_str(&tailscale_key_context(), k).await?)
                }
                _ => None,
            };
            let cidr = (m.provider == Provider::Wireguard).then_some(m.cidr.as_str());
            let s = db::init_settings(
                &mut tx,
                &NewMeshSettings {
                    provider: m.provider.as_str(),
                    overlay_cidr: cidr,
                    listen_port: i32::from(m.listen_port),
                    rotation_interval_secs: i64::try_from(m.rotation_interval.as_secs())
                        .unwrap_or(i64::MAX),
                    tailscale_login_server: m.tailscale_login_server.as_deref(),
                    tailscale_auth_key: auth_key.as_deref(),
                },
            )
            .await?;
            tracing::info!(provider = %s.provider, cidr = ?s.overlay_cidr, "mesh settings recorded");
            s
        }
    };
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    let provider = Provider::parse(&stored.provider).ok_or_else(|| {
        MeshError::Settings(format!(
            "unknown stored mesh provider '{}'",
            stored.provider
        ))
    })?;
    if provider != m.provider {
        return Err(MeshError::Settings(format!(
            "this installation uses the {} mesh, but agent.mesh.provider is {}; changing the \
             mesh provider after installation is not supported (set it back to {})",
            provider, m.provider, provider
        )));
    }
    let alloc: Arc<dyn MeshAllocator> = match provider {
        Provider::None => Arc::new(NoMesh),
        Provider::Wireguard => {
            let w = wireguard::WireguardMesh::new(
                &stored,
                relay_endpoint,
                m.endpoint_networks.clone(),
            )?;
            w.refresh(pool).await?;
            Arc::new(w)
        }
        Provider::Tailscale => {
            let t = tailscale::TailscaleMesh::new(keyring.clone(), m.tailscale_prefixes.clone());
            t.refresh(pool).await?;
            Arc::new(t)
        }
    };
    Ok(alloc)
}
