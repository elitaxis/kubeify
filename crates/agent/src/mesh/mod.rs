//! The private mesh on the agent side (decision D7).
//!
//! A mesh provider implements [`MeshAgent`]: it advertises what this host
//! can offer at enrollment (a WireGuard public key generated locally,
//! candidate endpoints, the Tailscale version) and applies the assignment
//! the control plane returns or pushes (overlay address, peers, rotation
//! stages). [`MeshManager`] is the agent's implementation: it routes the
//! assignment to the provider driver ([`wireguard`], [`tailscale`]),
//! persists it **before** applying it — so a failed first apply (missing
//! WireGuard module, `tailscale` not installed) is retried by the service
//! with backoff ([`restore_or_retry`]) and at boot (`kubeify-agent network
//! up`, systemd, before Docker) instead of stranding the server — records
//! the last failure (`mesh-error.json`, shown by `mesh status` and
//! self-check, reported to the control plane), and lets the host firewall
//! follow the peer set. [`NoMesh`] does nothing.

pub mod keys;
pub mod relay;
pub mod serve;
pub mod tailscale;
pub mod wg;
pub mod wireguard;

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kubeify_core::SecretString;
use kubeify_core::mesh::{INTERFACE, TAILSCALE_INTERFACE, TsConfig, WgConfig, keys as pkeys};
use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::{MeshAdvertisement, MeshAssignment};
use prost::Message;
use tokio_util::sync::CancellationToken;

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

    /// Persists the control endpoints the control plane pushed with an
    /// assignment (`ApplyMesh`).
    async fn store_control_endpoints(&self, _endpoints: &[String]) {}

    /// This host's `tailscale serve` handlers, whatever the mesh is: they
    /// bring Tailscale-only domains to the edge ([`serve`], decision n94).
    fn tailscale_serve(&self) -> Option<serve::Serve> {
        None
    }
}

/// Restores the persisted assignment; when that fails, keeps retrying in
/// the background (5 s doubling to 5 min, until it works or `stop`).
/// Returns the first failure, if any.
pub async fn restore_or_retry(mesh: Arc<dyn MeshAgent>, stop: CancellationToken) -> Option<String> {
    match mesh.restore().await {
        Ok(true) => {
            tracing::info!("restored the mesh from the last assignment");
            None
        }
        Ok(false) => None,
        Err(e) => {
            let first = e.to_string();
            tracing::warn!(error = %first, "cannot bring the mesh up; retrying in the background");
            tokio::spawn(async move {
                let mut wait = Duration::from_secs(5);
                loop {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(wait) => {}
                    }
                    match mesh.restore().await {
                        Ok(_) => {
                            tracing::info!("the mesh is up");
                            return;
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, retry_in = ?wait, "the mesh is still down");
                        }
                    }
                    wait = (wait * 2).min(Duration::from_secs(300));
                }
            });
            Some(first)
        }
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

/// What to do about a mesh error, when it is a known host problem.
#[must_use]
pub fn hint(error: &str) -> Option<&'static str> {
    let e = error.to_ascii_lowercase();
    if e.contains("cannot run wg") || e.contains("`wg`") && e.contains("no such file") {
        Some(
            "install wireguard-tools (apt-get install wireguard-tools / dnf install wireguard-tools)",
        )
    } else if e.contains("unknown device type")
        || e.contains("operation not supported")
        || e.contains("wireguard module")
        || e.contains("protocol not supported")
    {
        Some(
            "the WireGuard kernel module is missing: run `modprobe wireguard` (install the kernel's wireguard module or a newer kernel)",
        )
    } else if e.contains("tailscale is not installed") {
        Some("install Tailscale (https://tailscale.com/download/linux)")
    } else if e.contains(ADDRESS_GONE) {
        Some("re-apply the mesh: `kubeify-agent network up` (or `systemctl restart kubeify-agent`)")
    } else {
        None
    }
}

/// Part of the error [`MeshManager`]'s status reports when the mesh
/// address is not on this host ([`address_gone`]).
const ADDRESS_GONE: &str = "is not on this host";

/// Whether `ip` is assigned to this host: a socket can be bound to it.
/// Docker can publish ports only on such an address (the edge leaves the
/// mesh entrypoints out without it), and an established connection or the
/// recorded assignment do not tell.
#[must_use]
pub fn address_is_local(ip: IpAddr) -> bool {
    std::net::TcpListener::bind((ip, 0)).is_ok()
}

/// Why a mesh status whose overlay address `is_local` does not find on
/// this host is down (`None`: no address, or it is there).
fn address_gone(s: &pb::MeshStatus, is_local: impl Fn(IpAddr) -> bool) -> Option<String> {
    let ip: IpAddr = s.overlay_address.split('/').next()?.parse().ok()?;
    (!is_local(ip)).then(|| {
        format!(
            "the mesh address {ip} {ADDRESS_GONE} (it is no longer on the {} interface), so \
             the mesh is down here",
            s.interface
        )
    })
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
                overlay: firewall::plan::network_of(&c.address).into_iter().collect(),
            },
            Err(_) => MeshInputs::default(),
        },
        // Tailscale's address ranges (CGNAT and its IPv6 ULA prefix).
        "tailscale" => MeshInputs {
            interface: Some(TAILSCALE_INTERFACE.to_owned()),
            overlay: vec!["100.64.0.0/10".to_owned(), "fd7a:115c:a1e0::/48".to_owned()],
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
    /// [`address_is_local`] (replaced by [`Self::with_local_check`] in
    /// tests).
    is_local: fn(IpAddr) -> bool,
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
            is_local: address_is_local,
        }
    }

    /// Replaces the check of whether the mesh address is on this host
    /// ([`address_is_local`]), which the reported mesh status depends on.
    /// For tests and fake drivers only: their overlay addresses are never
    /// on a real interface, so the real check would report the mesh down.
    #[must_use]
    pub fn with_local_check(mut self, is_local: fn(IpAddr) -> bool) -> Self {
        self.is_local = is_local;
        self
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

    /// Where the last apply failure is kept (cleared on success).
    #[must_use]
    pub fn error_file(paths: &Paths) -> PathBuf {
        paths.state_dir.join("mesh-error.json")
    }

    /// The last apply failure (`(message, unix time)`), while the mesh is
    /// not up because of it.
    #[must_use]
    pub fn last_error(paths: &Paths) -> Option<(String, i64)> {
        let b = std::fs::read(Self::error_file(paths)).ok()?;
        let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
        Some((v.get("error")?.as_str()?.to_owned(), v.get("at")?.as_i64()?))
    }

    fn record_error(&self, e: Option<&MeshError>) {
        let file = Self::error_file(&self.paths);
        match e {
            None => {
                let _ = std::fs::remove_file(file);
            }
            Some(e) => {
                let v = serde_json::json!({
                    "error": e.0,
                    "at": time::OffsetDateTime::now_utc().unix_timestamp(),
                });
                let r = crate::config::ensure_private_dir(&self.paths.state_dir)
                    .and_then(|()| write_private(&file, v.to_string().as_bytes()));
                if let Err(e) = r {
                    tracing::debug!(error = %e, "cannot record the mesh error");
                }
            }
        }
    }

    /// Keeps `agent.toml`'s WireGuard port equal to the assigned one (the
    /// control plane's port is authoritative), so later advertisements and
    /// status reports use it.
    fn remember_port(&self, a: &MeshAssignment) {
        let Some(port) = (a.provider == "wireguard")
            .then(|| wg_config(a).ok())
            .flatten()
            .map(|c| c.listen_port)
        else {
            return;
        };
        if let Ok(mut c) = crate::config::AgentConfig::load(&self.paths)
            && c.mesh_listen_port != Some(port)
        {
            c.mesh_listen_port = Some(port);
            if let Err(e) = c.save(&self.paths) {
                tracing::warn!(error = %e, "cannot store the WireGuard port");
            }
        }
    }

    async fn apply_inner(&self, a: &MeshAssignment, persist: bool) -> Result<(), MeshError> {
        // Persist first: an assignment that cannot be applied yet (missing
        // kernel module, tailscale not installed) is retried from it.
        if persist {
            self.persist(a)?;
            self.remember_port(a);
        }
        let r = self.apply_provider(a).await;
        self.record_error(r.as_ref().err());
        r?;
        if let Some(fw) = &self.firewall
            && let Err(e) = fw.update_mesh(&firewall_inputs(a)).await
        {
            tracing::warn!(error = %e, "cannot update the firewall for the mesh");
        }
        Ok(())
    }

    async fn apply_provider(&self, a: &MeshAssignment) -> Result<(), MeshError> {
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
            "" | "none" => {}
            other => return Err(MeshError(format!("unknown mesh provider '{other}'"))),
        }
        Ok(())
    }

    /// Takes the mesh down (`network down`, uninstall): removes the
    /// WireGuard interface (keys and assignment stay) and leaves the
    /// tailnet if Kubeify joined it. Both parts run even if the other
    /// fails; the report has what was done *and* what failed, so a failed
    /// interface removal does not hide a tailnet logout (or the other way
    /// round).
    pub async fn down(&self) -> MeshDown {
        let mut out = MeshDown::default();
        match self.wg.down().await {
            Ok(()) => out
                .actions
                .push(format!("removed the {INTERFACE} interface")),
            Err(e) => out
                .errors
                .push(format!("cannot remove the {INTERFACE} interface: {e}")),
        }
        // Before leaving the tailnet: `tailscale serve` cannot be changed
        // after it.
        match self.ts.clear_serve().await {
            Ok(true) => out
                .actions
                .push("Stopped sending Tailscale web traffic to Kubeify.".to_owned()),
            Ok(false) => {}
            Err(e) => out.errors.push(format!(
                "cannot remove Kubeify's `tailscale serve` handlers: {e}"
            )),
        }
        match self.ts.down().await {
            Ok(true) => out
                .actions
                .push("Left the private network (tailscale logout).".to_owned()),
            Ok(false) => {}
            Err(e) => out.errors.push(format!("cannot leave the tailnet: {e}")),
        }
        out
    }

    /// `network up`: a running agent may serve Tailscale-only domains again
    /// ([`Self::down`] ended that).
    pub fn reopen_serve(&self) {
        self.ts.serve().reopen();
    }

    async fn status_inner(&self) -> Option<pb::MeshStatus> {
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
        // The edge goes with the server: nothing may keep pointing at it.
        if let Err(e) = self.ts.clear_serve().await {
            tracing::warn!(error = %e, "cannot remove Kubeify's `tailscale serve` handlers");
        }
        let ts = self.ts.teardown().await;
        let _ = std::fs::remove_file(Self::assignment_file(&self.paths));
        self.record_error(None);
        wg.and(ts)
    }

    async fn store_control_endpoints(&self, endpoints: &[String]) {
        if endpoints.is_empty() {
            return;
        }
        if let Ok(mut c) = crate::config::AgentConfig::load(&self.paths)
            && c.control_endpoints != endpoints
        {
            endpoints.clone_into(&mut c.control_endpoints);
            match c.save(&self.paths) {
                Ok(()) => tracing::info!(?endpoints, "stored the pushed control endpoints"),
                Err(e) => tracing::warn!(error = %e, "cannot store the control endpoints"),
            }
        }
    }

    fn tailscale_serve(&self) -> Option<serve::Serve> {
        Some(self.ts.serve())
    }

    async fn status(&self) -> Option<pb::MeshStatus> {
        let mut s = self.status_inner().await?;
        if s.error.is_empty()
            && let Some((e, _)) = Self::last_error(&self.paths)
        {
            s.error = e;
        }
        // The assignment and the interface's peers say nothing about the
        // address itself: removed from the interface (`ip addr del`, a
        // network manager), the mesh is down although an established
        // connection over it may outlive it. Same check as the edge's.
        if s.error.is_empty()
            && let Some(e) = address_gone(&s, self.is_local)
        {
            s.error = e;
        }
        Some(s)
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
        Arc::new(tailscale::TailscaleCli::default()),
    ));
    (
        Arc::new(MeshManager::new(paths, wgd, ts, Some(fw.clone()))),
        fw,
    )
}

/// What [`MeshManager::down`] did and what failed (each part on its own).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeshDown {
    /// Actions taken.
    pub actions: Vec<String>,
    /// Parts that failed.
    pub errors: Vec<String>,
}

impl MeshDown {
    /// Whether every part succeeded.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// The failures as one message (`None` when every part succeeded).
    #[must_use]
    pub fn error(&self) -> Option<String> {
        (!self.errors.is_empty()).then(|| self.errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::mesh::{PublicKey, WgPeer};
    use wg::WgBackend as _;

    /// The mesh is down when its address is no longer on this host
    /// (removed from the interface): `kubeify-agent mesh status` and the
    /// status sent to the control plane say so, with a hint; while the
    /// address is there nothing changes.
    #[tokio::test]
    async fn status_reports_a_mesh_address_gone_from_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let manager = |is_local: fn(IpAddr) -> bool| {
            MeshManager::new(
                &paths,
                Arc::new(wireguard::WireguardDriver::new(
                    &paths,
                    Arc::new(wg::FakeWg::default()),
                    None,
                    None,
                    51820,
                )),
                Arc::new(tailscale::TailscaleDriver::new(
                    &paths,
                    Arc::new(tailscale::FakeTailscale::default()),
                )),
                None,
            )
            .with_local_check(is_local)
        };
        let m = manager(|_| true);
        let adv = m.advertisement().await.unwrap().unwrap();
        let cfg = WgConfig {
            revision: 1,
            server_id: "me".into(),
            self_public_key: PublicKey::from_slice(&adv.provider_data[pkeys::WG_PUBLIC_KEY])
                .unwrap(),
            address: "10.213.128.3/17".into(),
            listen_port: 51820,
            mtu: 1420,
            peers: vec![],
            relay: None,
            allowed_sources: vec![],
            open_port: false,
        };
        m.apply(&MeshAssignment {
            provider: "wireguard".into(),
            overlay_address: cfg.address.clone(),
            provider_data: [(
                pkeys::WG_CONFIG.to_owned(),
                serde_json::to_vec(&cfg).unwrap(),
            )]
            .into(),
        })
        .await
        .unwrap();
        let up = m.status().await.unwrap();
        assert_eq!(up.overlay_address, "10.213.128.3/17");
        assert!(up.error.is_empty(), "{}", up.error);

        fn only_loopback(ip: IpAddr) -> bool {
            ip.is_loopback()
        }
        let gone = manager(only_loopback).status().await.unwrap();
        assert!(
            gone.error.contains("10.213.128.3 is not on this host"),
            "{}",
            gone.error
        );
        assert!(gone.error.contains(INTERFACE), "{}", gone.error);
        assert!(hint(&gone.error).is_some_and(|h| h.contains("network up")));
        // The address is still reported (what the assignment says).
        assert_eq!(gone.overlay_address, "10.213.128.3/17");

        // Nothing to check without an address; Tailscale's is checked too.
        let none = pb::MeshStatus::default();
        assert_eq!(address_gone(&none, |_| false), None);
        let other = pb::MeshStatus {
            overlay_address: "100.64.0.7/32".into(),
            interface: TAILSCALE_INTERFACE.into(),
            ..pb::MeshStatus::default()
        };
        assert!(address_gone(&other, |_| true).is_none());
        assert!(
            address_gone(&other, |_| false)
                .is_some_and(|e| e.contains("100.64.0.7") && e.contains(TAILSCALE_INTERFACE))
        );
    }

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

    /// `network down`: the interface removal fails but the tailnet logout
    /// works; the report has both.
    #[tokio::test]
    async fn partial_teardown_reports_the_logout_and_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        // Kubeify joined the tailnet earlier.
        std::fs::write(paths.config_dir.join("tailscale-joined"), "x").unwrap();
        let fake_ts = Arc::new(tailscale::FakeTailscale::default());
        *fake_ts.address.lock().unwrap() = Some("100.64.0.4".into());
        let fake = Arc::new(wg::FakeWg::default());
        fake.fail_delete(Some("RTNETLINK answers: Operation not permitted"));
        let m = MeshManager::new(
            &paths,
            Arc::new(wireguard::WireguardDriver::new(
                &paths,
                fake.clone(),
                None,
                None,
                51820,
            )),
            Arc::new(tailscale::TailscaleDriver::new(&paths, fake_ts.clone())),
            None,
        );
        let d = m.down().await;
        assert!(!d.ok());
        assert_eq!(
            d.actions,
            vec!["Left the private network (tailscale logout)."]
        );
        assert!(
            d.error()
                .is_some_and(|e| e.contains("kubeify0") && e.contains("not permitted")),
            "{d:?}"
        );
        assert!(
            fake_ts
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == &["logout"])
        );
        // Everything works: no error.
        fake.fail_delete(None);
        let d = m.down().await;
        assert!(d.ok() && d.error().is_none(), "{d:?}");
        assert_eq!(d.actions, vec!["removed the kubeify0 interface"]);
    }

    /// The first apply fails (no WireGuard kernel module): the assignment
    /// is kept, the failure recorded, and a later restore brings it up.
    #[tokio::test]
    async fn a_failed_first_apply_is_kept_and_retried() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        crate::config::AgentConfig {
            server_id: "me".into(),
            server_name: "me".into(),
            join_address: "cp:443".into(),
            control_endpoints: vec![],
            control_server_name: "control.kubeify.internal".into(),
            ca_fingerprint: String::new(),
            docker_socket: "/var/run/docker.sock".into(),
            docker_certs_dir: None,
            mesh_endpoint: None,
            mesh_listen_port: None,
            firewall: firewall::Settings::default(),
            allow_host_shell: true,
            allow_privileged_workloads: true,
        }
        .save(&paths)
        .unwrap();
        let fake = Arc::new(wg::FakeWg::default());
        fake.fail_link(Some(
            "Cannot find device \"kubeify0\": the wireguard module is not loaded",
        ));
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
        let m: Arc<dyn MeshAgent> = Arc::new(MeshManager::new(&paths, wgd, ts, None));
        let me = PublicKey::from_slice(
            &m.advertisement().await.unwrap().unwrap().provider_data[pkeys::WG_PUBLIC_KEY],
        )
        .unwrap();
        let cfg = WgConfig {
            revision: 1,
            server_id: "me".into(),
            self_public_key: me,
            address: "10.213.128.5/17".into(),
            listen_port: 51999,
            mtu: 1420,
            peers: vec![],
            relay: None,
            allowed_sources: vec![],
            open_port: false,
        };
        let a = MeshAssignment {
            provider: "wireguard".into(),
            overlay_address: cfg.address.clone(),
            provider_data: [(
                pkeys::WG_CONFIG.to_owned(),
                serde_json::to_vec(&cfg).unwrap(),
            )]
            .into(),
        };
        assert!(m.apply(&a).await.is_err());
        // Kept for the retry, the port remembered, the failure visible.
        assert!(MeshManager::persisted(&paths).is_some());
        assert_eq!(
            crate::config::AgentConfig::load(&paths)
                .unwrap()
                .mesh_listen_port,
            Some(51999)
        );
        let (err, _) = MeshManager::last_error(&paths).unwrap();
        assert!(err.contains("wireguard module"), "{err}");
        assert!(m.status().await.unwrap().error.contains("wireguard module"));

        // The service retries in the background until it works.
        let stop = CancellationToken::new();
        let first = restore_or_retry(m.clone(), stop.clone()).await;
        assert!(first.is_some());
        fake.fail_link(None);
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while !fake.link_exists(INTERFACE).await.unwrap() {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the retry brought the mesh up");
        stop.cancel();
        assert!(MeshManager::last_error(&paths).is_none());
        assert_eq!(fake.dump(INTERFACE).await.unwrap().listen_port, 51999);

        // Pushed control endpoints are persisted.
        m.store_control_endpoints(&["10.213.128.1:8445".to_owned()])
            .await;
        assert_eq!(
            crate::config::AgentConfig::load(&paths)
                .unwrap()
                .control_endpoints,
            vec!["10.213.128.1:8445"]
        );
    }
}
