//! k3s on this host (Phase 6): install, upgrade, uninstall, status.
//!
//! - **Install**: the binary of a version in the agent's own pinned
//!   catalogue (`kubeify_core::cluster::k3s::RELEASES`) is downloaded next to
//!   its destination, checked against the catalogue's SHA-256 (the control
//!   plane's value must agree) and renamed into place. Configuration
//!   (`config.yaml`, `registries.yaml`), token files (0600) and the systemd
//!   unit are written; tokens are never on a command line. The unit starts
//!   without blocking and the agent waits for local readiness (`/readyz` on
//!   servers, the kubelet's health check on agents).
//! - **Upgrade**: same, keeping configuration and data; the binary it
//!   replaces is kept (`k3s.kubeify-previous`) so a rollback needs no
//!   download.
//! - **Uninstall**: stop the unit, kill k3s's container shims (only those
//!   under k3s's data directory — Docker's are untouched), unmount, delete
//!   CNI interfaces and k3s's iptables chains (`KUBE-`, `CNI-`, `FLANNEL`),
//!   remove files.
//! - The host firewall learns the CNI interfaces from `<state>/k3s.json`.
//! - The admin kubeconfig of a server node goes back **sealed** to the
//!   control plane's one-time X25519 key; it never appears in plaintext in
//!   command results.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kubeify_core::cluster::NodeRole;
use kubeify_core::cluster::k3s::{self, Arch, NodeConfig, RegistryConfig};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::firewall::Exec;

/// State file the firewall reads (`<state>/k3s.json`).
pub const STATE_FILE: &str = "k3s.json";
/// The binary kept for a rollback.
pub const PREVIOUS_BINARY: &str = "/usr/local/bin/k3s.kubeify-previous";
/// Domain separation of the kubeconfig sealing key.
const SEAL_INFO: &[u8] = b"kubeify k3s kubeconfig v1";
/// Largest k3s binary accepted (they are ~70 MB).
const MAX_BINARY: u64 = 512 * 1024 * 1024;
/// Mount points under these are unmounted on uninstall.
const MOUNT_PREFIXES: [&str; 5] = [
    "/run/k3s",
    "/var/lib/kubelet/pods",
    "/var/lib/kubelet/plugins",
    "/var/lib/rancher/k3s",
    "/run/netns/cni-",
];
/// Interfaces k3s's networking creates.
const LINKS: [&str; 6] = [
    "cni0",
    "flannel.1",
    "flannel-v6.1",
    "flannel-wg",
    "flannel-wg-v6",
    "kube-ipvs0",
];
/// cgroups (v2) of k3s's units and its pods, killed on uninstall.
const KILL_CGROUPS: [&str; 5] = [
    "/sys/fs/cgroup/system.slice/k3s.service",
    "/sys/fs/cgroup/system.slice/k3s-agent.service",
    "/sys/fs/cgroup/kubepods.slice",
    "/sys/fs/cgroup/kubepods",
    "/sys/fs/cgroup/kubepods-besteffort.slice",
];
/// Paths removed on uninstall (besides the units and the binary).
const REMOVE: [&str; 7] = [
    "/etc/rancher/k3s",
    // k3s's node password (the node's identity towards the servers).
    "/etc/rancher/node",
    "/var/lib/rancher/k3s",
    "/var/lib/kubelet",
    "/run/k3s",
    "/run/flannel",
    "/var/lib/cni",
];

/// What the firewall needs to know about k3s on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostState {
    /// `server` or `agent`.
    pub role: String,
    /// The version installed.
    pub version: String,
    /// Interfaces of pod networking (treated like container bridges).
    pub interfaces: Vec<String>,
    /// Mesh ports pods may reach directly (API server, kubelet, the
    /// HTTP-01 relay).
    pub mesh_ports: Vec<u16>,
    /// The node's mesh address (the HTTP-01 relay listens there).
    #[serde(default)]
    pub node_ip: Option<std::net::IpAddr>,
    /// The control plane's HTTP-01 responders on the mesh (`ip:port`); the
    /// relay runs only when there is at least one.
    #[serde(default)]
    pub acme_upstreams: Vec<String>,
    /// Ports the cluster's resources publish (`(port, "tcp" | "udp")`):
    /// the firewall lets DNATed connections to them through.
    #[serde(default)]
    pub public_ports: Vec<(u16, String)>,
    /// The cluster's Service network (the firewall keeps Docker workloads
    /// off it); `None` in state written before it was recorded (k3s's
    /// default then).
    #[serde(default)]
    pub service_cidr: Option<String>,
}

/// Validates the published ports (`5432/tcp`, `31053/udp`).
fn public_ports(raw: &[String]) -> Result<Vec<(u16, String)>, K3sError> {
    raw.iter()
        .map(|p| {
            let bad = || {
                err(
                    "invalid_command",
                    format!("published port {p:?} is not <port>/tcp or <port>/udp"),
                )
            };
            let (port, proto) = p.split_once('/').ok_or_else(bad)?;
            let port: u16 = port.parse().map_err(|_| bad())?;
            if port == 0 || !matches!(proto, "tcp" | "udp") {
                return Err(bad());
            }
            Ok((port, proto.to_owned()))
        })
        .collect()
}

/// Validates the relay's upstreams: `ip:port` literals only (the relay
/// never resolves names).
fn acme_upstreams(raw: &[String]) -> Result<Vec<String>, K3sError> {
    raw.iter()
        .map(|u| {
            u.parse::<std::net::SocketAddr>()
                .map(|a| a.to_string())
                .map_err(|_| {
                    err(
                        "invalid_command",
                        format!("ACME upstream {u:?} is not ip:port"),
                    )
                })
        })
        .collect()
}

/// Reads `<state>/k3s.json` (`None`: no k3s installed by Kubeify).
#[must_use]
pub fn host_state(state_dir: &Path) -> Option<HostState> {
    let raw = std::fs::read(state_dir.join(STATE_FILE)).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// A failure with a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K3sError {
    /// Stable code (`k3s_checksum_mismatch`, ...).
    pub code: &'static str,
    /// What happened (no secrets).
    pub message: String,
}

fn err(code: &'static str, message: impl Into<String>) -> K3sError {
    K3sError {
        code,
        message: message.into(),
    }
}

/// Downloads a URL into a file, returning the SHA-256 of what was written.
#[async_trait::async_trait]
pub trait Fetch: Send + Sync + std::fmt::Debug {
    /// Streams `url` into `dest` (created/truncated, mode 0700).
    async fn fetch(
        &self,
        url: &str,
        dest: &Path,
        cancel: &CancellationToken,
    ) -> Result<[u8; 32], String>;
}

/// HTTPS (and `file://` for air-gapped mirrors) downloads.
#[derive(Debug, Clone, Default)]
pub struct HttpFetch;

fn copy_hashing(mut from: impl std::io::Read, dest: &Path) -> Result<[u8; 32], String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o700)
        .open(dest)
        .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = from
            .read(&mut buf)
            .map_err(|e| format!("download interrupted: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_BINARY {
            return Err("the download is larger than any k3s binary".into());
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])
            .map_err(|e| format!("cannot write {}: {e}", dest.display()))?;
    }
    out.sync_all().map_err(|e| e.to_string())?;
    Ok(hasher.finalize().into())
}

#[async_trait::async_trait]
impl Fetch for HttpFetch {
    async fn fetch(
        &self,
        url: &str,
        dest: &Path,
        cancel: &CancellationToken,
    ) -> Result<[u8; 32], String> {
        let url = url.to_owned();
        let dest = dest.to_owned();
        let work = tokio::task::spawn_blocking(move || {
            if let Some(path) = url.strip_prefix("file://") {
                let f =
                    std::fs::File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
                return copy_hashing(f, &dest);
            }
            if !url.starts_with("https://") {
                return Err(
                    "k3s downloads must use https:// (or file:// for a local mirror)".into(),
                );
            }
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(900)))
                .user_agent(format!("kubeify-agent/{}", crate::VERSION))
                .build()
                .into();
            let resp = agent
                .get(&url)
                .call()
                .map_err(|e| format!("download failed: {e}"))?;
            copy_hashing(resp.into_body().into_reader(), &dest)
        });
        tokio::select! {
            r = work => r.map_err(|e| e.to_string())?,
            () = cancel.cancelled() => Err("cancelled".into()),
        }
    }
}

/// k3s on this host.
#[derive(Debug, Clone)]
pub struct K3sHost {
    exec: Arc<dyn Exec>,
    fetch: Arc<dyn Fetch>,
    state_dir: PathBuf,
    /// Prefix of every host path (tests use a temporary directory).
    root: PathBuf,
    arch: Option<Arch>,
    poll: Duration,
    firewall: Option<Arc<crate::firewall::Manager>>,
}

/// Progress reporting (the executor forwards it to the control plane).
pub trait Progress: Send + Sync {
    /// A step.
    fn step(&self, percent: u32, message: &str);
}

impl K3sHost {
    /// The real host.
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            exec: Arc::new(crate::firewall::HostExec),
            fetch: Arc::new(HttpFetch),
            state_dir,
            root: PathBuf::from("/"),
            arch: Arch::parse(std::env::consts::ARCH),
            poll: Duration::from_secs(2),
            firewall: None,
        }
    }

    /// The host firewall to refresh when pod interfaces appear or go.
    #[must_use]
    pub fn with_firewall(mut self, fw: Option<Arc<crate::firewall::Manager>>) -> Self {
        self.firewall = fw;
        self
    }

    async fn refresh_firewall(&self) -> Result<(), K3sError> {
        if let Some(fw) = &self.firewall {
            fw.refresh().await.map_err(|e| {
                err(
                    "firewall_refresh_failed",
                    format!("cannot update the host firewall: {e}"),
                )
            })?;
        }
        Ok(())
    }

    /// A host with fakes (tests).
    #[must_use]
    pub fn with_parts(
        exec: Arc<dyn Exec>,
        fetch: Arc<dyn Fetch>,
        state_dir: PathBuf,
        root: PathBuf,
        arch: Arch,
    ) -> Self {
        Self {
            exec,
            fetch,
            state_dir,
            root,
            arch: Some(arch),
            poll: Duration::from_millis(10),
            firewall: None,
        }
    }

    fn host(&self, p: &str) -> PathBuf {
        self.root.join(p.trim_start_matches('/'))
    }

    fn write(&self, p: &str, content: &[u8], mode: u32) -> Result<bool, K3sError> {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let path = self.host(p);
        if let Ok(existing) = std::fs::read(&path)
            && existing == content
        {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
            return Ok(false);
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| {
                err(
                    "k3s_write_failed",
                    format!("cannot create {}: {e}", dir.display()),
                )
            })?;
        }
        let tmp = path.with_extension("kubeify-tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)
            .map_err(|e| err("k3s_write_failed", format!("cannot write {p}: {e}")))?;
        f.write_all(content)
            .and_then(|()| f.sync_all())
            .map_err(|e| err("k3s_write_failed", format!("cannot write {p}: {e}")))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
            .map_err(|e| err("k3s_write_failed", e.to_string()))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| err("k3s_write_failed", format!("cannot write {p}: {e}")))?;
        Ok(true)
    }

    fn sha256_of(&self, p: &str) -> Option<[u8; 32]> {
        let bytes = std::fs::read(self.host(p)).ok()?;
        Some(Sha256::digest(&bytes).into())
    }

    async fn run(&self, argv: &[&str]) -> Result<String, String> {
        let argv: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        self.exec.run(&argv, None).await
    }

    /// Installs or upgrades k3s.
    ///
    /// # Errors
    ///
    /// A coded failure (nothing secret in it).
    pub async fn install(
        &self,
        cmd: &pb::K3sInstall,
        progress: &dyn Progress,
        cancel: &CancellationToken,
    ) -> Result<pb::K3sInstalled, K3sError> {
        let arch = self
            .arch
            .ok_or_else(|| err("k3s_unsupported_arch", "k3s is not available for this CPU"))?;
        let release = k3s::release(&cmd.version).ok_or_else(|| {
            err(
                "k3s_unknown_version",
                format!(
                    "this agent does not know k3s {} (update the agent)",
                    cmd.version
                ),
            )
        })?;
        let expected = release.sha256(arch);
        if !cmd.sha256.eq_ignore_ascii_case(expected) {
            return Err(err(
                "k3s_checksum_mismatch",
                "The main Kubeify server and this server disagree on the file’s fingerprint.",
            ));
        }
        let config: NodeConfig = serde_json::from_slice(&cmd.node_config).map_err(|e| {
            err(
                "invalid_command",
                format!("Kubeify couldn’t read the server settings. Details: {e}"),
            )
        })?;
        if let Some(p) = k3s::config_problem(&config) {
            return Err(err("invalid_command", p));
        }
        let registries: RegistryConfig = if cmd.registries.is_empty() {
            RegistryConfig::default()
        } else {
            serde_json::from_slice(&cmd.registries)
                .map_err(|e| err("invalid_command", format!("registries: {e}")))?
        };
        if cmd.want_kubeconfig && cmd.result_public_key.len() != 32 {
            return Err(err("invalid_command", "the result key must be 32 bytes"));
        }
        let acme_upstreams = acme_upstreams(&cmd.acme_upstreams)?;
        let public_ports = public_ports(&cmd.public_ports)?;
        // Reconfiguring (registry credential rotation, relay upstreams)
        // keeps the binary, tokens and `config.yaml` as they are.
        let keep = cmd.upgrade || cmd.reconfigure;
        if cmd.reconfigure && !self.host(k3s::BINARY_PATH).exists() {
            return Err(err(
                "k3s_not_installed",
                "k3s is not installed on this server",
            ));
        }
        let mut changed = false;

        // 1. The binary.
        if !cmd.reconfigure {
            progress.step(5, &format!("Fetching k3s {}", cmd.version));
            changed |= self
                .ensure_binary(release, arch, &cmd.download_url, cmd.upgrade, cancel)
                .await?;
        }

        // 2. Configuration, tokens, registries, unit.
        progress.step(40, "Writing configuration");
        if !keep || !self.host(k3s::TOKEN_FILE).exists() {
            let server_token = Zeroizing::new(cmd.server_token.clone());
            let agent_token = Zeroizing::new(cmd.agent_token.clone());
            match config.role {
                NodeRole::Server => {
                    if server_token.is_empty() || agent_token.is_empty() {
                        return Err(err(
                            "invalid_command",
                            "A cluster manager needs both tokens.",
                        ));
                    }
                    changed |= self.write(k3s::TOKEN_FILE, server_token.as_bytes(), 0o600)?;
                    changed |= self.write(k3s::AGENT_TOKEN_FILE, agent_token.as_bytes(), 0o600)?;
                }
                NodeRole::Agent => {
                    if agent_token.is_empty() {
                        return Err(err(
                            "invalid_command",
                            "A worker server needs the agent token.",
                        ));
                    }
                    changed |= self.write(k3s::TOKEN_FILE, agent_token.as_bytes(), 0o600)?;
                }
            }
        }
        if !keep || !self.host("/etc/rancher/k3s/config.yaml").exists() {
            changed |= self.write(
                "/etc/rancher/k3s/config.yaml",
                config.render().as_bytes(),
                0o600,
            )?;
        } else if config.role == NodeRole::Server
            && let Ok(current) = std::fs::read_to_string(self.host("/etc/rancher/k3s/config.yaml"))
        {
            // Servers installed before the admission plugins were
            // configured get them (DenyServiceExternalIPs) on their next
            // reconfigure or upgrade. A hand-edited file they cannot be
            // added to fails the operation (GLM 6 N3).
            match k3s::with_admission_plugins(&current) {
                Ok(Some(updated)) => {
                    changed |=
                        self.write("/etc/rancher/k3s/config.yaml", updated.as_bytes(), 0o600)?;
                }
                Ok(None) => {}
                Err(why) => {
                    return Err(err(
                        "invalid_config",
                        format!(
                            "/etc/rancher/k3s/config.yaml cannot get the admission plugins \
                             ({ADMISSION}): {why}; fix the file and retry",
                            ADMISSION = k3s::ADMISSION_PLUGINS
                        ),
                    ));
                }
            }
        }
        let mut registries = registries;
        for ca in &cmd.registry_cas {
            let safe: String = ca
                .host
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect();
            let file = format!("/etc/rancher/k3s/kubeify-registry-{safe}.pem");
            changed |= self.write(&file, &ca.ca_pem, 0o644)?;
            registries.ca_files.insert(ca.host.clone(), file);
        }
        for a in &cmd.registry_auths {
            if a.host.is_empty() || a.username.is_empty() || a.password.is_empty() {
                return Err(err("invalid_command", "incomplete registry login"));
            }
            registries.auths.insert(
                a.host.clone(),
                k3s::RegistryLogin {
                    username: a.username.clone(),
                    password: a.password.clone(),
                },
            );
        }
        if registries.is_empty() {
            let p = self.host("/etc/rancher/k3s/registries.yaml");
            if p.exists() {
                let _ = std::fs::remove_file(p);
                changed = true;
            }
        } else {
            changed |= self.write(
                "/etc/rancher/k3s/registries.yaml",
                registries.render().as_bytes(),
                0o600,
            )?;
        }
        let unit = config.unit();
        changed |= self.write(
            &format!("/etc/systemd/system/{unit}.service"),
            k3s::unit_file(config.role).as_bytes(),
            0o644,
        )?;
        // The other role's unit must not exist (a node changing role is
        // reinstalled from scratch by the control plane).
        let other = k3s::unit_name(match config.role {
            NodeRole::Server => NodeRole::Agent,
            NodeRole::Agent => NodeRole::Server,
        });
        let other_unit = self.host(&format!("/etc/systemd/system/{other}.service"));
        if other_unit.exists() {
            let _ = self.run(&["systemctl", "disable", "--now", other]).await;
            let _ = std::fs::remove_file(other_unit);
        }

        // 3. The firewall learns the pod interfaces before they exist.
        let state = HostState {
            role: config.role.as_str().to_owned(),
            version: cmd.version.clone(),
            interfaces: k3s::CNI_INTERFACES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            mesh_ports: vec![k3s::API_PORT, k3s::KUBELET_PORT, k3s::ACME_RELAY_PORT],
            node_ip: Some(config.node_ip),
            acme_upstreams,
            public_ports,
            service_cidr: Some(config.service_cidr.clone()).filter(|c| !c.is_empty()),
        };
        let state_json =
            serde_json::to_vec_pretty(&state).map_err(|e| err("internal", e.to_string()))?;
        std::fs::create_dir_all(&self.state_dir)
            .map_err(|e| err("k3s_write_failed", e.to_string()))?;
        std::fs::write(self.state_dir.join(STATE_FILE), state_json)
            .map_err(|e| err("k3s_write_failed", e.to_string()))?;
        self.refresh_firewall().await?;

        // 4. Start (or restart after a change).
        progress.step(55, "Starting k3s");
        self.run(&["systemctl", "daemon-reload"])
            .await
            .map_err(|e| err("k3s_start_failed", e))?;
        self.run(&["systemctl", "enable", unit])
            .await
            .map_err(|e| err("k3s_start_failed", e))?;
        let verb = if changed { "restart" } else { "start" };
        self.run(&["systemctl", verb, "--no-block", unit])
            .await
            .map_err(|e| err("k3s_start_failed", e))?;

        // 5. Wait for local readiness.
        progress.step(65, "Waiting for the server");
        let timeout = cmd
            .ready_timeout
            .as_ref()
            .and_then(|d| u64::try_from(d.seconds).ok())
            .map_or(Duration::from_secs(600), Duration::from_secs);
        self.wait_ready(&config, timeout, cancel).await?;

        // 6. Report.
        progress.step(95, "Collecting results");
        let version = self
            .installed_version()
            .await
            .unwrap_or_else(|| cmd.version.clone());
        let mut out = pb::K3sInstalled {
            version,
            node_name: config.node_name.clone(),
            changed,
            ..Default::default()
        };
        if config.role == NodeRole::Server {
            out.ca_sha256 = self.sha256_of(k3s::SERVER_CA).map(hex).unwrap_or_default();
            let api = api_url(&config);
            if cmd.want_kubeconfig {
                let kc = self.admin_kubeconfig(&api)?;
                let key: [u8; 32] = cmd
                    .result_public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| err("invalid_command", "the result key must be 32 bytes"))?;
                out.sealed_kubeconfig =
                    seal_to(&key, kc.as_bytes()).map_err(|e| err("internal", e))?;
            }
            out.api_url = api;
        }
        Ok(out)
    }

    async fn ensure_binary(
        &self,
        release: &k3s::Release,
        arch: Arch,
        url: &str,
        upgrade: bool,
        cancel: &CancellationToken,
    ) -> Result<bool, K3sError> {
        let expected = release.sha256(arch);
        let current = self.sha256_of(k3s::BINARY_PATH).map(hex);
        if current.as_deref() == Some(expected) {
            return Ok(false);
        }
        let dest = self.host(k3s::BINARY_PATH);
        let previous = self.host(PREVIOUS_BINARY);
        // A rollback: the kept binary is the one asked for.
        if self.sha256_of(PREVIOUS_BINARY).map(hex).as_deref() == Some(expected) {
            if dest.exists() {
                let tmp = self.host("/usr/local/bin/.k3s.kubeify-swap");
                std::fs::rename(&dest, &tmp)
                    .map_err(|e| err("k3s_install_failed", e.to_string()))?;
                std::fs::rename(&previous, &dest)
                    .map_err(|e| err("k3s_install_failed", e.to_string()))?;
                std::fs::rename(&tmp, &previous)
                    .map_err(|e| err("k3s_install_failed", e.to_string()))?;
            } else {
                std::fs::rename(&previous, &dest)
                    .map_err(|e| err("k3s_install_failed", e.to_string()))?;
            }
            return Ok(true);
        }
        if url.is_empty() {
            return Err(err("invalid_command", "no download URL"));
        }
        let dir = dest.parent().map(Path::to_path_buf).unwrap_or_default();
        std::fs::create_dir_all(&dir).map_err(|e| err("k3s_install_failed", e.to_string()))?;
        // Next to the destination, so the final rename is atomic.
        let part = dir.join(".k3s.kubeify-download");
        let got = self.fetch.fetch(url, &part, cancel).await.map_err(|e| {
            let _ = std::fs::remove_file(&part);
            err("k3s_download_failed", e)
        })?;
        if hex(got) != expected {
            let _ = std::fs::remove_file(&part);
            return Err(err(
                "k3s_checksum_mismatch",
                format!(
                    "the downloaded k3s {} does not match its pinned SHA-256; nothing was installed",
                    release.version
                ),
            ));
        }
        if upgrade && dest.exists() {
            std::fs::rename(&dest, &previous)
                .map_err(|e| err("k3s_install_failed", e.to_string()))?;
        }
        std::fs::rename(&part, &dest).map_err(|e| err("k3s_install_failed", e.to_string()))?;
        Ok(true)
    }

    async fn wait_ready(
        &self,
        config: &NodeConfig,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<(), K3sError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let api = api_url(config);
        let kubeconfig = self.host(k3s::ADMIN_KUBECONFIG);
        let kubeconfig = kubeconfig.to_string_lossy().into_owned();
        let binary = self.host(k3s::BINARY_PATH).to_string_lossy().into_owned();
        let mut last = String::new();
        loop {
            let ok = match config.role {
                NodeRole::Server => match self
                    .run(&[
                        &binary,
                        "kubectl",
                        "--kubeconfig",
                        &kubeconfig,
                        "--server",
                        &api,
                        "get",
                        "--raw",
                        "/readyz",
                    ])
                    .await
                {
                    Ok(out) if out.trim() == "ok" => true,
                    Ok(out) => {
                        last = out.trim().chars().take(200).collect();
                        false
                    }
                    Err(e) => {
                        last = e.chars().take(300).collect();
                        false
                    }
                },
                NodeRole::Agent => match kubelet_healthy(&self.exec).await {
                    Ok(()) => true,
                    Err(e) => {
                        last = e;
                        false
                    }
                },
            };
            if ok {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                let unit = config.unit();
                let journal = self
                    .run(&[
                        "journalctl",
                        "-u",
                        unit,
                        "-n",
                        "15",
                        "--no-pager",
                        "-o",
                        "cat",
                    ])
                    .await
                    .unwrap_or_default();
                return Err(err(
                    "k3s_not_ready",
                    format!(
                        "k3s did not become ready within {} s ({last}); recent log:\n{}",
                        timeout.as_secs(),
                        scrub(&journal)
                    ),
                ));
            }
            tokio::select! {
                () = cancel.cancelled() => return Err(err("cancelled", "cancelled")),
                () = tokio::time::sleep(self.poll) => {}
            }
        }
    }

    async fn installed_version(&self) -> Option<String> {
        let binary = self.host(k3s::BINARY_PATH).to_string_lossy().into_owned();
        let out = self.run(&[&binary, "--version"]).await.ok()?;
        parse_version_output(&out)
    }

    fn admin_kubeconfig(&self, api: &str) -> Result<Zeroizing<String>, K3sError> {
        let raw = Zeroizing::new(
            std::fs::read_to_string(self.host(k3s::ADMIN_KUBECONFIG)).map_err(|e| {
                err(
                    "k3s_kubeconfig_missing",
                    format!("cannot read the admin kubeconfig: {e}"),
                )
            })?,
        );
        let mut v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&raw).map_err(|_| {
            err(
                "k3s_kubeconfig_invalid",
                "the admin kubeconfig is not valid YAML",
            )
        })?;
        if let Some(clusters) = v.get_mut("clusters").and_then(|c| c.as_sequence_mut()) {
            for c in clusters {
                if let Some(cluster) = c.get_mut("cluster").and_then(|c| c.as_mapping_mut()) {
                    cluster.insert("server".into(), api.into());
                }
            }
        }
        serde_yaml_ng::to_string(&v)
            .map(Zeroizing::new)
            .map_err(|_| {
                err(
                    "k3s_kubeconfig_invalid",
                    "cannot rewrite the admin kubeconfig",
                )
            })
    }

    /// Removes k3s from this host.
    ///
    /// # Errors
    ///
    /// A coded failure; best effort otherwise (missing pieces are fine).
    pub async fn uninstall(
        &self,
        cmd: &pb::K3sUninstall,
        progress: &dyn Progress,
    ) -> Result<pb::K3sNodeStatus, K3sError> {
        progress.step(5, "Stopping k3s");
        for unit in ["k3s", "k3s-agent"] {
            let _ = self.run(&["systemctl", "disable", "--now", unit]).await;
        }
        progress.step(25, "Stopping k3s's containers");
        // The units use KillMode=process: stopping them leaves k3s's
        // containerd, the shims and the pods' processes running. Kill the
        // units' and the pods' cgroups (cgroup v2 `cgroup.kill`; Docker's
        // containers live in other cgroups), then any leftover started
        // from k3s's data directory (Docker's shims live in /usr/bin).
        for cg in KILL_CGROUPS {
            let file = self.host(&format!("{cg}/cgroup.kill"));
            if file.exists()
                && let Err(e) = std::fs::write(&file, b"1")
            {
                tracing::warn!(cgroup = cg, error = %e, "cannot kill a cgroup");
            }
        }
        // pkill exits 1 when nothing matched.
        let _ = self
            .run(&["pkill", "-9", "-f", "/var/lib/rancher/k3s/data/"])
            .await;
        if self.root == Path::new("/") {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        progress.step(40, "Unmounting");
        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
        let mut points: Vec<String> = mounts
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .map(unescape_mount)
            .filter(|m| MOUNT_PREFIXES.iter().any(|p| m.starts_with(p)))
            .collect();
        // Deepest first.
        points.sort_by_key(|p| std::cmp::Reverse(p.len()));
        points.dedup();
        if self.root == Path::new("/") {
            for m in &points {
                let _ = self.run(&["umount", "-l", m]).await;
            }
        }
        progress.step(55, "Removing pod networking");
        for link in LINKS {
            if self.root == Path::new("/") && !Path::new(&format!("/sys/class/net/{link}")).exists()
            {
                continue;
            }
            let _ = self.run(&["ip", "link", "delete", link]).await;
        }
        for (save, restore) in [
            ("iptables-save", "iptables-restore"),
            ("ip6tables-save", "ip6tables-restore"),
        ] {
            if !self.exec.which(save) || !self.exec.which(restore) {
                continue;
            }
            let Ok(rules) = self.run(&[save]).await else {
                continue;
            };
            let kept = strip_k3s_rules(&rules);
            if kept != rules {
                let argv = vec![restore.to_owned()];
                if let Err(e) = self.exec.run(&argv, Some(kept.as_bytes())).await {
                    tracing::warn!(error = %e, "cannot remove k3s's iptables rules");
                }
            }
        }
        progress.step(75, "Removing files");
        let mut remove: Vec<String> = REMOVE.iter().map(|s| (*s).to_owned()).collect();
        remove.push("/etc/systemd/system/k3s.service".into());
        remove.push("/etc/systemd/system/k3s-agent.service".into());
        remove.push(PREVIOUS_BINARY.into());
        if !cmd.keep_binary {
            remove.push(k3s::BINARY_PATH.into());
        }
        let mut left = Vec::new();
        for p in remove {
            let path = self.host(&p);
            let mut last = None;
            // Lazily unmounted mounts and dying processes can hold files for
            // a moment: retry before giving up.
            for attempt in 0..5u32 {
                let r = if path.is_dir() {
                    std::fs::remove_dir_all(&path)
                } else {
                    std::fs::remove_file(&path)
                };
                match r {
                    Ok(()) => {
                        last = None;
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        last = None;
                        break;
                    }
                    Err(e) => last = Some(e.to_string()),
                }
                if self.root == Path::new("/") {
                    tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt + 1))).await;
                }
            }
            if let Some(e) = last {
                tracing::warn!(path = %p, error = %e, "cannot remove");
                left.push(format!("{p} ({e})"));
            }
        }
        // /var/lib/rancher if k3s was its only user.
        let _ = std::fs::remove_dir(self.host("/var/lib/rancher"));
        let _ = std::fs::remove_dir(self.host("/etc/rancher"));
        let _ = std::fs::remove_file(self.state_dir.join(STATE_FILE));
        let _ = self.run(&["systemctl", "daemon-reload"]).await;
        if let Err(e) = self.refresh_firewall().await {
            tracing::warn!(error = %e.message, "cannot update the firewall after removing k3s");
        }
        progress.step(95, "Checking");
        if !left.is_empty() {
            return Err(err(
                "k3s_uninstall_incomplete",
                format!(
                    "k3s is stopped but these could not be removed: {}",
                    left.join(", ")
                ),
            ));
        }
        Ok(self.status().await)
    }

    /// k3s on this host.
    pub async fn status(&self) -> pb::K3sNodeStatus {
        let state = host_state(&self.state_dir);
        let binary = self.host(k3s::BINARY_PATH);
        let mut out = pb::K3sNodeStatus {
            installed: state.is_some() && binary.exists(),
            role: state.as_ref().map(|s| s.role.clone()).unwrap_or_default(),
            ..Default::default()
        };
        if binary.exists() {
            out.version = self.installed_version().await.unwrap_or_default();
        }
        if !out.role.is_empty() {
            let unit = if out.role == "server" {
                "k3s"
            } else {
                "k3s-agent"
            };
            out.active = self
                .run(&["systemctl", "is-active", unit])
                .await
                .is_ok_and(|s| s.trim() == "active");
        }
        if let Ok(ss) = self.run(&["ss", "-Hltnp"]).await {
            out.listening = k3s_listeners(&ss);
        }
        out.ca_sha256 = self.sha256_of(k3s::SERVER_CA).map(hex).unwrap_or_default();
        if state.is_none() && binary.exists() {
            out.warnings
                .push("a k3s binary exists that Kubeify did not install".into());
        }
        out
    }
}

/// `https://<node ip>:6443` (IPv6 in brackets).
#[must_use]
pub fn api_url(config: &NodeConfig) -> String {
    match config.node_ip {
        std::net::IpAddr::V4(a) => format!("https://{a}:{}", k3s::API_PORT),
        std::net::IpAddr::V6(a) => format!("https://[{a}]:{}", k3s::API_PORT),
    }
}

/// The kubelet's local health check (`http://127.0.0.1:10248/healthz`).
async fn kubelet_healthy(_exec: &Arc<dyn Exec>) -> Result<(), String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut s = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect("127.0.0.1:10248"),
    )
    .await
    .map_err(|_| "the kubelet does not answer yet".to_owned())?
    .map_err(|_| "the kubelet does not answer yet".to_owned())?;
    s.write_all(b"GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.take(4096).read_to_end(&mut buf))
        .await
        .map_err(|_| "the kubelet health check timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    if text.starts_with("HTTP/1.") && text.contains(" 200 ") && text.trim_end().ends_with("ok") {
        Ok(())
    } else {
        Err("the kubelet is not healthy yet".into())
    }
}

/// `k3s version v1.36.6+k3s1 (abcdef)` → `v1.36.6+k3s1`.
#[must_use]
pub fn parse_version_output(out: &str) -> Option<String> {
    out.lines()
        .next()?
        .split_whitespace()
        .find(|w| w.starts_with('v') && k3s::Version::parse(w).is_some())
        .map(ToOwned::to_owned)
}

/// Removes k3s's chains and rules from `iptables-save` output.
#[must_use]
pub fn strip_k3s_rules(rules: &str) -> String {
    let mut out = String::with_capacity(rules.len());
    for line in rules.lines() {
        if line.contains("KUBE-")
            || line.contains("CNI-")
            || line.contains("FLANNEL")
            || line.contains("flannel")
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// TCP listeners of k3s processes from `ss -Hltnp`.
#[must_use]
pub fn k3s_listeners(ss: &str) -> Vec<String> {
    let mut out: Vec<String> = ss
        .lines()
        .filter(|l| l.contains("\"k3s"))
        .filter_map(|l| l.split_whitespace().nth(3).map(ToOwned::to_owned))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn unescape_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Drops lines that could carry secrets from journal output.
fn scrub(text: &str) -> String {
    text.lines()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            !(l.contains("token") || l.contains("password") || l.contains("secret"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn hex(b: [u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// Derives the sealing key: SHA-256(info ‖ shared ‖ ephemeral ‖ recipient).
#[must_use]
pub fn seal_key(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(SEAL_INFO);
    h.update(shared);
    h.update(ephemeral);
    h.update(recipient);
    Zeroizing::new(h.finalize().into())
}

/// Seals `plaintext` to an X25519 public key: ephemeral public key (32) ‖
/// nonce (24) ‖ XChaCha20-Poly1305 ciphertext.
///
/// # Errors
///
/// Randomness or encryption failures.
pub fn seal_to(recipient: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use curve25519_dalek::montgomery::MontgomeryPoint;
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).map_err(|e| e.to_string())?;
    let ephemeral = MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
    let shared = Zeroizing::new(MontgomeryPoint(*recipient).mul_clamped(*secret).to_bytes());
    if shared.iter().all(|b| *b == 0) {
        return Err("invalid recipient key".into());
    }
    let key = seal_key(&shared, &ephemeral, recipient);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let ct = cipher
        .encrypt(&XNonce::from(nonce), plaintext)
        .map_err(|_| "encryption failed".to_owned())?;
    let mut out = Vec::with_capacity(56 + ct.len());
    out.extend_from_slice(&ephemeral);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::FakeExec;
    use std::sync::Mutex;

    #[derive(Debug)]
    struct FakeFetch {
        body: Vec<u8>,
        calls: Mutex<u32>,
    }

    #[async_trait::async_trait]
    impl Fetch for FakeFetch {
        async fn fetch(
            &self,
            _url: &str,
            dest: &Path,
            _c: &CancellationToken,
        ) -> Result<[u8; 32], String> {
            *self.calls.lock().unwrap() += 1;
            std::fs::write(dest, &self.body).unwrap();
            Ok(Sha256::digest(&self.body).into())
        }
    }

    struct NoProgress;
    impl Progress for NoProgress {
        fn step(&self, _: u32, _: &str) {}
    }

    fn cmd(role: NodeRole) -> pb::K3sInstall {
        let r = k3s::release(k3s::DEFAULT_VERSION).unwrap();
        let cfg = NodeConfig {
            role,
            cluster_init: role == NodeRole::Server,
            server_url: (role == NodeRole::Agent).then(|| "https://10.213.128.1:6443".into()),
            node_name: "n1".into(),
            node_ip: "10.213.128.2".parse().unwrap(),
            flannel_iface: "kubeify0".into(),
            tls_sans: vec![],
            disable: vec!["traefik".into()],
            cluster_cidr: k3s::DEFAULT_CLUSTER_CIDR.into(),
            service_cidr: k3s::DEFAULT_SERVICE_CIDR.into(),
            labels: Default::default(),
            taints: vec![],
        };
        pb::K3sInstall {
            version: r.version.into(),
            sha256: r.sha256_amd64.into(),
            download_url: "https://example.invalid/k3s".into(),
            node_config: serde_json::to_vec(&cfg).unwrap(),
            server_token: "srv-secret".into(),
            agent_token: "agt-secret".into(),
            ..Default::default()
        }
    }

    fn host(fetch_body: &[u8]) -> (tempfile::TempDir, K3sHost, Arc<FakeExec>, Arc<FakeFetch>) {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec::default());
        let fetch = Arc::new(FakeFetch {
            body: fetch_body.to_vec(),
            calls: Mutex::new(0),
        });
        let h = K3sHost::with_parts(
            exec.clone(),
            fetch.clone(),
            dir.path().join("state"),
            dir.path().join("root"),
            Arch::Amd64,
        );
        (dir, h, exec, fetch)
    }

    #[tokio::test]
    async fn refuses_a_binary_that_does_not_match_the_catalogue() {
        let (dir, h, exec, fetch) = host(b"not k3s");
        let e = h
            .install(
                &cmd(NodeRole::Agent),
                &NoProgress,
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, "k3s_checksum_mismatch");
        assert_eq!(*fetch.calls.lock().unwrap(), 1);
        // Nothing installed, nothing started, no partial download left.
        assert!(!dir.path().join("root/usr/local/bin/k3s").exists());
        assert!(
            !dir.path()
                .join("root/usr/local/bin/.k3s.kubeify-download")
                .exists()
        );
        assert!(
            exec.log
                .lock()
                .unwrap()
                .iter()
                .all(|l| !l.starts_with("systemctl"))
        );
    }

    #[tokio::test]
    async fn refuses_unknown_versions_and_disagreeing_checksums() {
        let (_d, h, _e, fetch) = host(b"x");
        let mut c = cmd(NodeRole::Agent);
        c.version = "v1.20.0+k3s1".into();
        let e = h
            .install(&c, &NoProgress, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.code, "k3s_unknown_version");
        let mut c = cmd(NodeRole::Agent);
        c.sha256 = "00".repeat(32);
        let e = h
            .install(&c, &NoProgress, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.code, "k3s_checksum_mismatch");
        assert_eq!(
            *fetch.calls.lock().unwrap(),
            0,
            "checked before downloading"
        );
    }

    /// A server installed before the admission plugins existed gets
    /// `DenyServiceExternalIPs` on its next reconfigure (and a restart);
    /// malformed published ports are refused.
    #[tokio::test]
    async fn reconfigure_adds_admission_plugins_to_servers() {
        let (dir, h, exec, _) = host(b"");
        let root = dir.path().join("root");
        for (p, body) in [
            ("usr/local/bin/k3s", "old-binary"),
            ("etc/rancher/k3s/config.yaml", "node-name: \"n1\"\n"),
            ("etc/rancher/k3s/kubeify-token", "tok"),
        ] {
            let p = root.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        let mut c = cmd(NodeRole::Server);
        c.reconfigure = true;
        c.server_token = String::new();
        c.agent_token = String::new();
        c.public_ports = vec!["5432".into()];
        let e = h
            .install(&c, &NoProgress, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.code, "invalid_command", "{e:?}");
        c.public_ports = vec!["30432/tcp".into()];
        c.ready_timeout = Some(prost_types::Duration {
            seconds: 0,
            nanos: 50_000_000,
        });
        let _ = h.install(&c, &NoProgress, &CancellationToken::new()).await;
        let cfg = std::fs::read_to_string(root.join("etc/rancher/k3s/config.yaml")).unwrap();
        assert!(cfg.starts_with("node-name: \"n1\"\n"), "{cfg}");
        assert!(
            cfg.contains("enable-admission-plugins=NodeRestriction,DenyServiceExternalIPs"),
            "{cfg}"
        );
        assert!(
            exec.log
                .lock()
                .unwrap()
                .iter()
                .any(|l| l == "systemctl restart --no-block k3s"),
            "{:?}",
            exec.log.lock().unwrap()
        );
    }

    /// Credential rotation: `reconfigure` rewrites `registries.yaml` (with
    /// the node credential, 0600) and the relay state, keeps the binary,
    /// tokens and `config.yaml`, and restarts k3s because a file changed.
    #[tokio::test]
    async fn reconfigure_rewrites_registries_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, h, exec, fetch) = host(b"");
        let root = dir.path().join("root");
        for (p, body) in [
            ("usr/local/bin/k3s", "old-binary"),
            ("etc/rancher/k3s/config.yaml", "original"),
            ("etc/rancher/k3s/kubeify-token", "tok"),
        ] {
            let p = root.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        let mut c = cmd(NodeRole::Agent);
        c.reconfigure = true;
        c.server_token = String::new();
        c.agent_token = String::new();
        c.registry_cas = vec![pb::K3sRegistryCa {
            host: "10.213.128.1:8447".into(),
            ca_pem: b"-----BEGIN CERTIFICATE-----\n".to_vec(),
        }];
        c.registry_auths = vec![pb::K3sRegistryAuth {
            host: "10.213.128.1:8447".into(),
            username: "cluster-0190".into(),
            password: "s3cret-node-credential".into(),
        }];
        c.acme_upstreams = vec!["10.213.128.1:8445".into()];
        c.public_ports = vec!["30432/tcp".into(), "31053/udp".into()];
        c.ready_timeout = Some(prost_types::Duration {
            seconds: 0,
            nanos: 50_000_000,
        });
        // The fake host has no kubelet: readiness times out after the files
        // were written and k3s restarted.
        let e = h
            .install(&c, &NoProgress, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.code, "k3s_not_ready");
        assert!(!e.message.contains("s3cret"));
        assert_eq!(*fetch.calls.lock().unwrap(), 0, "no download");
        let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
        assert_eq!(read("usr/local/bin/k3s"), "old-binary");
        assert_eq!(read("etc/rancher/k3s/config.yaml"), "original");
        assert_eq!(read("etc/rancher/k3s/kubeify-token"), "tok");
        let reg = read("etc/rancher/k3s/registries.yaml");
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&reg).unwrap();
        let cfg = &v["configs"]["10.213.128.1:8447"];
        assert_eq!(cfg["auth"]["username"].as_str(), Some("cluster-0190"));
        assert_eq!(
            cfg["auth"]["password"].as_str(),
            Some("s3cret-node-credential")
        );
        assert!(cfg["tls"]["ca_file"].is_string());
        let mode = std::fs::metadata(root.join("etc/rancher/k3s/registries.yaml"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let st = host_state(&dir.path().join("state")).unwrap();
        assert_eq!(st.acme_upstreams, ["10.213.128.1:8445"]);
        assert_eq!(
            st.public_ports,
            [(30432, "tcp".to_owned()), (31053, "udp".to_owned())]
        );
        assert_eq!(st.node_ip, Some("10.213.128.2".parse().unwrap()));
        assert!(st.mesh_ports.contains(&k3s::ACME_RELAY_PORT));
        assert!(
            exec.log
                .lock()
                .unwrap()
                .iter()
                .any(|l| l == "systemctl restart --no-block k3s-agent"),
            "{:?}",
            exec.log.lock().unwrap()
        );
        // Not installed: refused before touching anything.
        let (_d2, h2, _e2, _f2) = host(b"");
        let e = h2
            .install(&c, &NoProgress, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.code, "k3s_not_installed");
        // Upstreams are IP literals only.
        let mut bad = c.clone();
        bad.acme_upstreams = vec!["cp.example:8445".into()];
        let e = h
            .install(&bad, &NoProgress, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.code, "invalid_command");
    }

    #[test]
    fn helpers() {
        assert_eq!(
            parse_version_output("k3s version v1.36.6+k3s1 (abc123)\ngo version go1.24\n")
                .as_deref(),
            Some("v1.36.6+k3s1")
        );
        assert_eq!(parse_version_output("garbage"), None);
        let rules = "*filter\n:INPUT ACCEPT [0:0]\n:KUBE-FORWARD - [0:0]\n-A FORWARD -j KUBE-FORWARD\n-A FORWARD -j DOCKER-USER\n-A FLANNEL-FWD -s 10.42.0.0/16 -j ACCEPT\n-A POSTROUTING -m comment --comment \"flanneld masq\" -j FLANNEL-POSTRTG\n:CNI-HOSTPORT-DNAT - [0:0]\nCOMMIT\n";
        let kept = strip_k3s_rules(rules);
        assert_eq!(
            kept,
            "*filter\n:INPUT ACCEPT [0:0]\n-A FORWARD -j DOCKER-USER\nCOMMIT\n"
        );
        let ss = "LISTEN 0 4096 10.213.128.1:6443 0.0.0.0:* users:((\"k3s-server\",pid=1,fd=3))\nLISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=2,fd=3))\nLISTEN 0 4096 127.0.0.1:10248 0.0.0.0:* users:((\"k3s-server\",pid=1,fd=9))\n";
        assert_eq!(k3s_listeners(ss), ["10.213.128.1:6443", "127.0.0.1:10248"]);
        assert_eq!(scrub("ok\njoin token abc\nfine"), "ok\nfine");
        assert_eq!(unescape_mount("/run/a\\040b"), "/run/a b");
    }

    #[test]
    fn sealing_produces_distinct_ciphertexts() {
        use curve25519_dalek::montgomery::MontgomeryPoint;
        let secret = [7u8; 32];
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        let a = seal_to(&public, b"kubeconfig").unwrap();
        let b = seal_to(&public, b"kubeconfig").unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32 + 24 + 10 + 16);
        // The recipient derives the same key.
        let eph: [u8; 32] = a[..32].try_into().unwrap();
        let shared = MontgomeryPoint(eph).mul_clamped(secret).to_bytes();
        let key = seal_key(&shared, &eph, &public);
        use chacha20poly1305::aead::{Aead, KeyInit};
        let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
        let pt = c
            .decrypt(
                &chacha20poly1305::XNonce::from(<[u8; 24]>::try_from(&a[32..56]).unwrap()),
                &a[56..],
            )
            .unwrap();
        assert_eq!(pt, b"kubeconfig");
        assert!(seal_to(&[0u8; 32], b"x").is_err(), "low-order key refused");
    }

    #[tokio::test]
    async fn uninstall_removes_files_and_state() {
        let (dir, h, exec, _f) = host(b"");
        let root = dir.path().join("root");
        for p in [
            "etc/rancher/node/password",
            "etc/rancher/k3s/config.yaml",
            "var/lib/rancher/k3s/server/x",
            "usr/local/bin/k3s",
            "etc/systemd/system/k3s.service",
        ] {
            let p = root.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"x").unwrap();
        }
        std::fs::create_dir_all(dir.path().join("state")).unwrap();
        std::fs::write(dir.path().join("state/k3s.json"), b"{}").unwrap();
        let s = h
            .uninstall(&pb::K3sUninstall::default(), &NoProgress)
            .await
            .unwrap();
        assert!(!s.installed);
        assert!(!root.join("etc/rancher").exists());
        assert!(!root.join("var/lib/rancher").exists());
        assert!(!root.join("usr/local/bin/k3s").exists());
        assert!(!root.join("etc/systemd/system/k3s.service").exists());
        assert!(!dir.path().join("state/k3s.json").exists());
        let log = exec.log.lock().unwrap().join("\n");
        assert!(log.contains("systemctl disable --now k3s"));
        assert!(log.contains("pkill -9 -f /var/lib/rancher/k3s/data/"));
    }
}
