//! The private mesh on the agent side (decision D7).
//!
//! A mesh provider implements [`MeshAgent`]: it advertises what this host
//! can offer at enrollment (a WireGuard public key generated locally,
//! candidate endpoints, the Tailscale version) and applies the assignment
//! the control plane returns or pushes (overlay address, peers, rotation
//! stages). [`MeshManager`] is the agent's implementation: it routes the
//! assignment to the provider driver ([`wireguard`], [`tailscale`]),
//! persists it so `kubeify-agent mesh up` (systemd, before Docker) restores
//! the interface after a reboot, and lets the host firewall follow the
//! peer set. [`NoMesh`] does nothing.

pub mod keys;
pub mod relay;
pub mod tailscale;
pub mod wg;
pub mod wireguard;

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use kubeify_core::SecretString;
use kubeify_core::mesh::{INTERFACE, TAILSCALE_INTERFACE, TsConfig, WgConfig, keys as pkeys};
use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::{MeshAdvertisement, MeshAssignment};
use prost::Message;

use crate::config::{Paths, write_private};
use crate::firewall::{self, MeshInputs};

/// Mesh failures.
#[derive(Debug, thiserror::Error)]
#[error("mesh: {0}")]
pub struct MeshError(pub String);

/// The agent's view of the mesh provider.
#[async_trait]
pub trait MeshAgent: Send + Sync + fmt::Debug {
    /// Capabilities announced in `Hello` (e.g. `wireguard`).
    fn capabilities(&self) -> Vec<String>;

    /// What to send at enrollment (`None`: nothing).
    async fn advertisement(&self) -> Result<Option<MeshAdvertisement>, MeshError>;

    /// Applies the control plane's assignment (bring the interface up,
    /// configure peers). Called after enrollment and whenever the control
    /// plane sends a new assignment.
    async fn apply(&self, assignment: &MeshAssignment) -> Result<(), MeshError>;

    /// Tears the mesh down (decommissioning, uninstall).
    async fn teardown(&self) -> Result<(), MeshError>;

    /// The mesh interface state (`None`: no mesh).
    async fn status(&self) -> Option<pb::MeshStatus> {
        None
    }

    /// Key rotation stage 1 (WireGuard only).
    async fn prepare_key(&self) -> Result<pb::MeshStatus, MeshError> {
        Err(MeshError("this node has no WireGuard mesh".into()))
    }

    /// Re-applies the persisted assignment (agent start, boot).
    async fn restore(&self) -> Result<bool, MeshError> {
        Ok(false)
    }
}

/// No mesh.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoMesh;

#[async_trait]
impl MeshAgent for NoMesh {
    fn capabilities(&self) -> Vec<String> {
        Vec::new()
    }

    async fn advertisement(&self) -> Result<Option<MeshAdvertisement>, MeshError> {
        Ok(None)
    }

    async fn apply(&self, _assignment: &MeshAssignment) -> Result<(), MeshError> {
        Ok(())
    }

    async fn teardown(&self) -> Result<(), MeshError> {
        Ok(())
    }
}

/// Parses the WireGuard config of an assignment.
pub fn wg_config(a: &MeshAssignment) -> Result<WgConfig, MeshError> {
    let raw = a
        .provider_data
        .get(pkeys::WG_CONFIG)
        .ok_or_else(|| MeshError("the assignment has no WireGuard configuration".into()))?;
    serde_json::from_slice(raw)
        .map_err(|e| MeshError(format!("invalid WireGuard configuration: {e}")))
}

/// Parses the Tailscale config of an assignment.
pub fn ts_config(a: &MeshAssignment) -> Result<TsConfig, MeshError> {
    let raw = a
        .provider_data
        .get(pkeys::TS_CONFIG)
        .ok_or_else(|| MeshError("the assignment has no Tailscale configuration".into()))?;
    serde_json::from_slice(raw)
        .map_err(|e| MeshError(format!("invalid Tailscale configuration: {e}")))
}

/// Firewall inputs of an assignment.
#[must_use]
pub fn firewall_inputs(a: &MeshAssignment) -> MeshInputs {
    match a.provider.as_str() {
        "wireguard" => match wg_config(a) {
            Ok(c) => MeshInputs {
                interface: Some(INTERFACE.to_owned()),
                wg_port: Some(c.listen_port),
                wg_sources: c
                    .allowed_sources
                    .iter()
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .collect(),
                wg_open: c.open_port,
            },
            Err(_) => MeshInputs::default(),
        },
        "tailscale" => MeshInputs {
            interface: Some(TAILSCALE_INTERFACE.to_owned()),
            ..MeshInputs::default()
        },
        _ => MeshInputs::default(),
    }
}

/// The agent's mesh: provider routing, persistence, firewall follow-up.
pub struct MeshManager {
    paths: Paths,
    wg: Arc<wireguard::WireguardDriver>,
    ts: Arc<tailscale::TailscaleDriver>,
    firewall: Option<Arc<firewall::Manager>>,
}

impl fmt::Debug for MeshManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshManager")
            .field("wireguard", &self.wg)
            .finish_non_exhaustive()
    }
}

impl MeshManager {
    /// A manager from its drivers.
    #[must_use]
    pub fn new(
        paths: &Paths,
        wg: Arc<wireguard::WireguardDriver>,
        ts: Arc<tailscale::TailscaleDriver>,
        firewall: Option<Arc<firewall::Manager>>,
    ) -> Self {
        Self {
            paths: paths.clone(),
            wg,
            ts,
            firewall,
        }
    }

    /// The WireGuard driver.
    #[must_use]
    pub fn wireguard(&self) -> &Arc<wireguard::WireguardDriver> {
        &self.wg
    }

    /// Where the last assignment is kept.
    #[must_use]
    pub fn assignment_file(paths: &Paths) -> PathBuf {
        paths.config_dir.join("mesh-assignment.pb")
    }

    /// The persisted assignment.
    #[must_use]
    pub fn persisted(paths: &Paths) -> Option<MeshAssignment> {
        let b = std::fs::read(Self::assignment_file(paths)).ok()?;
        MeshAssignment::decode(b.as_slice()).ok()
    }

    fn persist(&self, a: &MeshAssignment) -> Result<(), MeshError> {
        let mut a = a.clone();
        // Never keep the Tailscale auth key on disk.
        a.provider_data.remove(pkeys::TS_AUTH_KEY);
        crate::config::ensure_private_dir(&self.paths.config_dir)
            .map_err(|e| MeshError(e.to_string()))?;
        write_private(&Self::assignment_file(&self.paths), &a.encode_to_vec())
            .map_err(|e| MeshError(e.to_string()))
    }

    fn provider(&self) -> Option<String> {
        Self::persisted(&self.paths).map(|a| a.provider)
    }

    async fn apply_inner(&self, a: &MeshAssignment, persist: bool) -> Result<(), MeshError> {
        match a.provider.as_str() {
            "wireguard" => self.wg.apply(&wg_config(a)?).await?,
            "tailscale" => {
                let key = a
                    .provider_data
                    .get(pkeys::TS_AUTH_KEY)
                    .and_then(|b| String::from_utf8(b.clone()).ok())
                    .map(SecretString::new);
                self.ts.apply(&ts_config(a)?, key.as_ref()).await?;
            }
            "" | "none" => return Ok(()),
            other => return Err(MeshError(format!("unknown mesh provider '{other}'"))),
        }
        if persist {
            self.persist(a)?;
        }
        if let Some(fw) = &self.firewall
            && let Err(e) = fw.update_mesh(&firewall_inputs(a)).await
        {
            tracing::warn!(error = %e, "cannot update the firewall for the mesh");
        }
        Ok(())
    }

    /// Removes the interface but keeps keys and the assignment (`mesh down`).
    pub async fn down(&self) -> Result<(), MeshError> {
        self.wg.down().await
    }
}

#[async_trait]
impl MeshAgent for MeshManager {
    fn capabilities(&self) -> Vec<String> {
        let mut c = vec!["wireguard".to_owned()];
        if self.firewall.is_some() {
            c.push("firewall".to_owned());
        }
        c
    }

    async fn advertisement(&self) -> Result<Option<MeshAdvertisement>, MeshError> {
        let mut data = self.wg.advertise().await?;
        let mut providers = vec!["wireguard".to_owned()];
        if let Some(v) = self.ts.version().await {
            providers.push("tailscale".to_owned());
            data.insert(pkeys::TS_VERSION.to_owned(), v.into_bytes());
        }
        Ok(Some(MeshAdvertisement {
            supported_providers: providers,
            provider_data: data,
        }))
    }

    async fn apply(&self, assignment: &MeshAssignment) -> Result<(), MeshError> {
        self.apply_inner(assignment, true).await
    }

    async fn teardown(&self) -> Result<(), MeshError> {
        let wg = self.wg.teardown().await;
        let ts = self.ts.teardown().await;
        let _ = std::fs::remove_file(Self::assignment_file(&self.paths));
        wg.and(ts)
    }

    async fn status(&self) -> Option<pb::MeshStatus> {
        let persisted = Self::persisted(&self.paths);
        if let Some(a) = &persisted
            && a.provider == "wireguard"
            && self.wg.current().await.is_none()
            && let Ok(cfg) = wg_config(a)
        {
            self.wg.remember(cfg).await;
        }
        match persisted.map(|a| a.provider).as_deref() {
            Some("wireguard") => Some(self.wg.status().await),
            Some("tailscale") => Some(self.ts.status().await),
            _ => None,
        }
    }

    async fn prepare_key(&self) -> Result<pb::MeshStatus, MeshError> {
        if self.provider().as_deref() != Some("wireguard") {
            return Err(MeshError("this node has no WireGuard mesh".into()));
        }
        self.wg.prepare_key().await
    }

    async fn restore(&self) -> Result<bool, MeshError> {
        let Some(a) = Self::persisted(&self.paths) else {
            return Ok(false);
        };
        self.apply_inner(&a, false).await?;
        Ok(true)
    }
}

/// The real host's mesh and firewall: `ip`/`wg`, `tailscale`, the relay
/// through the control plane (mTLS with the node identity) and the host
/// firewall, configured from `agent.toml` when it exists.
#[must_use]
pub fn host_network(paths: &Paths) -> (Arc<MeshManager>, Arc<firewall::Manager>) {
    let cfg = crate::config::AgentConfig::load(paths).ok();
    let fw = Arc::new(firewall::Manager::new(
        paths,
        Arc::new(firewall::HostExec),
        cfg.as_ref().map(|c| c.firewall.clone()).unwrap_or_default(),
    ));
    let p = paths.clone();
    let connector: wireguard::RelayConnector = Arc::new(move |info| {
        let p = p.clone();
        Box::pin(async move {
            let id = crate::identity::Identity::load(&p).map_err(|e| e.to_string())?;
            let tls = crate::tls::control_config(&id).map_err(|e| e.to_string())?;
            crate::tls::connect(
                &info.endpoint,
                &info.server_name,
                tls,
                std::time::Duration::from_secs(15),
            )
            .await
            .map_err(|e| e.to_string())
        })
    });
    let wgd = Arc::new(wireguard::WireguardDriver::new(
        paths,
        Arc::new(wg::WgTools),
        Some(connector),
        cfg.as_ref().and_then(|c| c.mesh_endpoint.clone()),
        cfg.as_ref()
            .and_then(|c| c.mesh_listen_port)
            .unwrap_or(kubeify_core::mesh::DEFAULT_LISTEN_PORT),
    ));
    let ts = Arc::new(tailscale::TailscaleDriver::new(
        paths,
        Arc::new(tailscale::TailscaleCli),
    ));
    (
        Arc::new(MeshManager::new(paths, wgd, ts, Some(fw.clone()))),
        fw,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::mesh::{PublicKey, WgPeer};
    use wg::WgBackend as _;

    #[tokio::test]
    async fn manager_persists_restores_and_strips_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let fake = Arc::new(wg::FakeWg::default());
        let wgd = Arc::new(wireguard::WireguardDriver::new(
            &paths,
            fake.clone(),
            None,
            None,
            51820,
        ));
        let ts = Arc::new(tailscale::TailscaleDriver::new(
            &paths,
            Arc::new(tailscale::FakeTailscale::default()),
        ));
        let m = MeshManager::new(&paths, wgd.clone(), ts, None);
        let adv = m.advertisement().await.unwrap().unwrap();
        assert!(adv.supported_providers.contains(&"wireguard".to_owned()));
        let me = PublicKey::from_slice(&adv.provider_data[pkeys::WG_PUBLIC_KEY]).unwrap();
        let cfg = WgConfig {
            revision: 4,
            server_id: "me".into(),
            self_public_key: me,
            address: "10.213.128.3/17".into(),
            listen_port: 51820,
            mtu: 1420,
            peers: vec![WgPeer {
                server_id: "cp".into(),
                name: "cp".into(),
                public_key: PublicKey([5; 32]),
                allowed_ips: vec!["10.213.128.1/32".into()],
                endpoint: Some("203.0.113.1:51820".into()),
                persistent_keepalive: Some(25),
                relay: false,
            }],
            relay: None,
            allowed_sources: vec!["203.0.113.1".into()],
            open_port: false,
        };
        let mut a = MeshAssignment {
            provider: "wireguard".into(),
            overlay_address: cfg.address.clone(),
            provider_data: [(
                pkeys::WG_CONFIG.to_owned(),
                serde_json::to_vec(&cfg).unwrap(),
            )]
            .into(),
        };
        a.provider_data
            .insert(pkeys::TS_AUTH_KEY.into(), b"secret".to_vec());
        m.apply(&a).await.unwrap();
        let saved = MeshManager::persisted(&paths).unwrap();
        assert!(!saved.provider_data.contains_key(pkeys::TS_AUTH_KEY));
        let inputs = firewall_inputs(&saved);
        assert_eq!(inputs.wg_port, Some(51820));
        assert_eq!(
            inputs.wg_sources,
            vec!["203.0.113.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(m.status().await.unwrap().applied_revision, 4);

        // Another process (`kubeify-agent mesh status`) sees the address.
        let reader = MeshManager::new(
            &paths,
            Arc::new(wireguard::WireguardDriver::new(
                &paths,
                fake.clone(),
                None,
                None,
                51820,
            )),
            Arc::new(tailscale::TailscaleDriver::new(
                &paths,
                Arc::new(tailscale::FakeTailscale::default()),
            )),
            None,
        );
        let st = reader.status().await.unwrap();
        assert_eq!(st.overlay_address, "10.213.128.3/17");
        assert_eq!(st.peers[0].server_id, "cp");

        // After a "reboot" (interface gone), restore brings it back.
        fake.delete_link(INTERFACE).await.unwrap();
        let wgd2 = Arc::new(wireguard::WireguardDriver::new(
            &paths,
            fake.clone(),
            None,
            None,
            51820,
        ));
        let m2 = MeshManager::new(
            &paths,
            wgd2,
            Arc::new(tailscale::TailscaleDriver::new(
                &paths,
                Arc::new(tailscale::FakeTailscale::default()),
            )),
            None,
        );
        assert!(m2.restore().await.unwrap());
        assert_eq!(fake.dump(INTERFACE).await.unwrap().peers.len(), 1);
        m2.teardown().await.unwrap();
        assert!(MeshManager::persisted(&paths).is_none());
    }
}
