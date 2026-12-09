//! Read-only fact gathering for the preflight.
//!
//! Everything the preflight looks at goes through [`Probe`] so evaluation
//! ([`super::evaluate`]) is a pure function of [`Facts`] and can be tested
//! for every distribution and failure mode without touching a host.
//! [`SystemProbe`] is the real implementation: it reads `/proc`, `/sys` and
//! `/etc`, runs a few read-only commands (`systemctl is-active`,
//! `timedatectl show`, `wg --version`, ...) with a timeout, and asks the
//! Docker Engine API for its version.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Serialize;

use super::distro::{self, OsRelease};
use crate::docker::DockerApi;
use crate::extdb::{self, DbInfo};
use crate::stack::Names;

/// Output of a probe command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    /// Exit status (`-1` when killed).
    pub status: i32,
    /// Standard output.
    pub stdout: String,
}

impl CmdOutput {
    /// Exit status 0.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.status == 0
    }
    /// First non-empty stdout line.
    #[must_use]
    pub fn first_line(&self) -> String {
        self.stdout
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or_default()
            .to_owned()
    }
}

/// Docker Engine as seen through its API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EngineState {
    /// The API answered.
    Running {
        /// Engine version.
        version: String,
        /// API version.
        api_version: String,
    },
    /// The socket exists but this user may not use it.
    PermissionDenied,
    /// No answer.
    Unreachable {
        /// Why.
        reason: String,
    },
}

/// Docker facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DockerFacts {
    /// `dockerd` on `PATH`.
    pub binary: Option<PathBuf>,
    /// The Engine API.
    pub engine: EngineState,
    /// `systemctl is-active docker` said `active`.
    pub service_active: Option<bool>,
    /// `containerd --version`.
    pub containerd: Option<String>,
    /// This install's Traefik container exists (it may hold the port).
    pub kubeify_traefik: bool,
    /// The bundled database volume exists.
    pub kubeify_db_volume: bool,
}

/// State of the WireGuard kernel module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleState {
    /// Loaded right now.
    Loaded,
    /// Compiled into the kernel.
    Builtin,
    /// Installed as a module, loaded on demand.
    Available,
    /// Not found in the kernel's module directory.
    Missing,
    /// Cannot tell (no `/lib/modules` for this kernel, e.g. in a container).
    Unknown,
}

/// Time synchronization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct TimeFacts {
    /// `timedatectl`: NTP enabled.
    pub ntp_enabled: Option<bool>,
    /// `timedatectl`: clock synchronized.
    pub synchronized: Option<bool>,
    /// Active time service (`chronyd`, `systemd-timesyncd`, ...).
    pub active_service: Option<String>,
    /// Installed but inactive services.
    pub installed: Vec<String>,
}

/// A firewall front end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FirewallTool {
    /// `nft`, `ufw`, `firewalld`.
    pub name: String,
    /// Whether it is enforcing rules (when known).
    pub active: Option<bool>,
}

/// Kubeconfig reachability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KubeconfigFacts {
    /// File given with `--kubeconfig`.
    pub path: PathBuf,
    /// API server URL from the file.
    pub server: Option<String>,
    /// TCP reachability of the API server (`Err`: why not).
    pub reachable: Result<(), String>,
}

/// External database probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DatabaseFacts {
    /// URL with the password removed.
    pub redacted_url: String,
    /// Result of connecting (`Err`: why not, password never included).
    pub result: Result<DbInfo, String>,
    /// How well the URL protects the connection in transit.
    pub tls: kubeify_core::pgtls::TlsVerdict,
}

/// Everything the preflight evaluates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Facts {
    /// Effective user is root.
    pub root: bool,
    /// `/etc/os-release`.
    pub os: Option<OsRelease>,
    /// CPU architecture (`x86_64`, `aarch64`, ...).
    pub arch: String,
    /// Kernel release (`uname -r`).
    pub kernel: Option<String>,
    /// Running inside a container (`systemd-detect-virt --container`,
    /// `/.dockerenv`, `/run/.containerenv`).
    pub container: Option<String>,
    /// systemd is PID 1.
    pub systemd: bool,
    /// Unified cgroup v2 hierarchy.
    pub cgroup2: bool,
    /// Logical CPUs.
    pub cpus: usize,
    /// `MemTotal`.
    pub mem_total_bytes: Option<u64>,
    /// Path whose filesystem was measured and its free bytes.
    pub disk: Option<(String, u64)>,
    /// Time synchronization.
    pub time: TimeFacts,
    /// Docker.
    pub docker: DockerFacts,
    /// WireGuard kernel support.
    pub wireguard_module: ModuleState,
    /// `wg --version`.
    pub wg_tool: Option<String>,
    /// `tailscale version`.
    pub tailscale: Option<String>,
    /// TCP listeners `(address, port)`.
    pub listening: Vec<(IpAddr, u16)>,
    /// Firewall front ends.
    pub firewalls: Vec<FirewallTool>,
    /// `k3s --version`.
    pub k3s: Option<String>,
    /// The k3s here was installed by Kubeify's agent (Phase 6).
    pub k3s_managed: bool,
    /// `--kubeconfig` probe.
    pub kubeconfig: Option<KubeconfigFacts>,
    /// `--database-url` probe.
    pub database: Option<DatabaseFacts>,
}

/// Read-only access to the host.
#[async_trait]
pub trait Probe: Send + Sync {
    /// Reads a text file.
    fn read(&self, path: &str) -> Option<String>;
    /// Whether a path exists.
    fn exists(&self, path: &str) -> bool;
    /// Finds an executable on `PATH` (plus the sbin directories).
    fn which(&self, bin: &str) -> Option<PathBuf>;
    /// Runs a read-only command with a short timeout. `None` if it could
    /// not be started.
    fn run(&self, argv: &[&str]) -> Option<CmdOutput>;
    /// Free bytes on the filesystem holding `path`.
    fn available_bytes(&self, path: &str) -> Option<u64>;
    /// Logical CPUs.
    fn cpus(&self) -> usize;
    /// Effective user is root.
    fn is_root(&self) -> bool;
    /// TCP connect test.
    fn tcp_reachable(&self, host: &str, port: u16) -> Result<(), String>;
    /// Docker Engine API facts for install `prefix`.
    async fn engine(&self, prefix: &str) -> (EngineState, bool, bool);
    /// Connects to an external Postgres.
    async fn postgres(&self, url: &str) -> Result<DbInfo, String>;
}

/// What to gather.
#[derive(Debug, Clone, Default)]
pub struct GatherOptions {
    /// Docker object name prefix.
    pub prefix: String,
    /// `--kubeconfig`.
    pub kubeconfig: Option<PathBuf>,
    /// `--database-url` (secret).
    pub database_url: Option<String>,
}

/// Collects all facts.
pub async fn gather(p: &dyn Probe, opts: &GatherOptions) -> Facts {
    let kernel = p
        .read("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let (engine, kubeify_traefik, kubeify_db_volume) = p.engine(&opts.prefix).await;
    let docker = DockerFacts {
        // The daemon, not the CLI: `docker` alone may be a client or the
        // podman-docker shim.
        binary: p.which("dockerd"),
        engine,
        service_active: p
            .which("systemctl")
            .and_then(|_| p.run(&["systemctl", "is-active", "docker"]))
            .map(|o| o.first_line() == "active"),
        containerd: p
            .run(&["containerd", "--version"])
            .filter(CmdOutput::ok)
            .map(|o| containerd_version(&o.first_line())),
        kubeify_traefik,
        kubeify_db_volume,
    };
    let kubeconfig = opts
        .kubeconfig
        .as_ref()
        .map(|path| probe_kubeconfig(p, path));
    let database = match &opts.database_url {
        Some(url) => Some(DatabaseFacts {
            redacted_url: extdb::redact(url),
            result: p.postgres(url).await,
            tls: kubeify_core::pgtls::assess(url),
        }),
        None => None,
    };
    let disk_path = ["/var/lib/docker", "/var/lib", "/"]
        .into_iter()
        .find(|d| p.exists(d))
        .unwrap_or("/");
    Facts {
        root: p.is_root(),
        os: p
            .read("/etc/os-release")
            .or_else(|| p.read("/usr/lib/os-release"))
            .and_then(|t| distro::parse_os_release(&t)),
        arch: std::env::consts::ARCH.to_owned(),
        wireguard_module: wireguard_module(p, kernel.as_deref()),
        kernel,
        container: detect_container(p),
        systemd: p.exists("/run/systemd/system"),
        cgroup2: p.exists("/sys/fs/cgroup/cgroup.controllers"),
        cpus: p.cpus(),
        mem_total_bytes: p.read("/proc/meminfo").and_then(|m| parse_meminfo(&m)),
        disk: p
            .available_bytes(disk_path)
            .map(|b| (disk_path.to_owned(), b)),
        time: time_facts(p),
        docker,
        wg_tool: p
            .run(&["wg", "--version"])
            .filter(CmdOutput::ok)
            .map(|o| o.first_line()),
        tailscale: p
            .run(&["tailscale", "version"])
            .filter(CmdOutput::ok)
            .map(|o| o.first_line()),
        listening: ["/proc/net/tcp", "/proc/net/tcp6"]
            .into_iter()
            .filter_map(|f| p.read(f))
            .flat_map(|t| parse_proc_net_tcp(&t))
            .collect(),
        firewalls: firewalls(p),
        k3s: p
            .which("k3s")
            .and_then(|_| p.run(&["k3s", "--version"]))
            .filter(CmdOutput::ok)
            .map(|o| o.first_line()),
        k3s_managed: p.exists("/var/lib/kubeify-agent/k3s.json"),
        kubeconfig,
        database,
    }
}

fn detect_container(p: &dyn Probe) -> Option<String> {
    if let Some(o) = p.run(&["systemd-detect-virt", "--container"]) {
        let v = o.first_line();
        return (o.ok() && !v.is_empty() && v != "none").then_some(v);
    }
    if p.exists("/.dockerenv") {
        return Some("docker".into());
    }
    if p.exists("/run/.containerenv") {
        return Some("podman".into());
    }
    None
}

fn containerd_version(line: &str) -> String {
    // "containerd containerd.io 1.7.27 05044ec..." or
    // "containerd github.com/containerd/containerd/v2 v2.1.4 75cb2b7..."
    line.split_whitespace()
        .nth(2)
        .map_or_else(|| line.to_owned(), |v| v.trim_start_matches('v').to_owned())
}

/// `MemTotal` in bytes.
#[must_use]
pub fn parse_meminfo(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

/// Listening TCP sockets from `/proc/net/tcp` or `/proc/net/tcp6`.
#[must_use]
pub fn parse_proc_net_tcp(text: &str) -> Vec<(IpAddr, u16)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let local = cols.nth(1)?;
            let state = cols.nth(1)?;
            if state != "0A" {
                return None;
            }
            let (addr, port) = local.split_once(':')?;
            let port = u16::from_str_radix(port, 16).ok()?;
            Some((parse_proc_addr(addr)?, port))
        })
        .collect()
}

/// `/proc/net/tcp*` addresses are 32-bit words in host (little-endian on
/// x86_64/aarch64) byte order.
fn parse_proc_addr(hex_addr: &str) -> Option<IpAddr> {
    let words: Vec<u32> = (0..hex_addr.len() / 8)
        .map(|i| u32::from_str_radix(hex_addr.get(i * 8..i * 8 + 8)?, 16).ok())
        .collect::<Option<_>>()?;
    match words.as_slice() {
        [w] => Some(IpAddr::from(w.to_le_bytes())),
        [a, b, c, d] => {
            let mut bytes = [0u8; 16];
            for (i, w) in [a, b, c, d].iter().enumerate() {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            Some(IpAddr::from(bytes))
        }
        _ => None,
    }
}

fn wireguard_module(p: &dyn Probe, kernel: Option<&str>) -> ModuleState {
    if p.exists("/sys/module/wireguard") {
        return ModuleState::Loaded;
    }
    let Some(kernel) = kernel else {
        return ModuleState::Unknown;
    };
    let dir = format!("/lib/modules/{kernel}");
    if !p.exists(&dir) {
        return ModuleState::Unknown;
    }
    if p.read(&format!("{dir}/modules.builtin"))
        .is_some_and(|b| b.lines().any(|l| l.ends_with("/wireguard.ko")))
    {
        return ModuleState::Builtin;
    }
    match p.read(&format!("{dir}/modules.dep")) {
        Some(dep) if dep.lines().any(|l| l.contains("/wireguard.ko")) => ModuleState::Available,
        Some(_) => ModuleState::Missing,
        None => ModuleState::Unknown,
    }
}

const TIME_SERVICES: [&str; 6] = [
    "chronyd",
    "chrony",
    "systemd-timesyncd",
    "ntpsec",
    "ntpd",
    "ntp",
];

fn time_facts(p: &dyn Probe) -> TimeFacts {
    let mut t = TimeFacts::default();
    if let Some(o) = p.run(&["timedatectl", "show", "-p", "NTP", "-p", "NTPSynchronized"])
        && o.ok()
    {
        for line in o.stdout.lines() {
            match line.trim().split_once('=') {
                Some(("NTP", v)) => t.ntp_enabled = Some(v == "yes"),
                Some(("NTPSynchronized", v)) => t.synchronized = Some(v == "yes"),
                _ => {}
            }
        }
    }
    if p.which("systemctl").is_some() {
        for svc in TIME_SERVICES {
            if p.run(&["systemctl", "is-active", svc])
                .is_some_and(|o| o.first_line() == "active")
            {
                t.active_service = Some(svc.to_owned());
                break;
            }
        }
    }
    let installed = [
        ("chronyd", p.which("chronyd").is_some()),
        (
            "systemd-timesyncd",
            p.exists("/usr/lib/systemd/systemd-timesyncd")
                || p.exists("/lib/systemd/systemd-timesyncd"),
        ),
        ("ntpd", p.which("ntpd").is_some()),
    ];
    t.installed = installed
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(n, _)| n.to_owned())
        .collect();
    t
}

fn firewalls(p: &dyn Probe) -> Vec<FirewallTool> {
    let mut out = Vec::new();
    if p.which("nft").is_some() {
        out.push(FirewallTool {
            name: "nft".into(),
            active: None,
        });
    }
    if p.which("ufw").is_some() {
        out.push(FirewallTool {
            name: "ufw".into(),
            active: p
                .run(&["ufw", "status"])
                .filter(CmdOutput::ok)
                .map(|o| o.first_line().ends_with(": active")),
        });
    }
    if p.which("firewall-cmd").is_some() {
        out.push(FirewallTool {
            name: "firewalld".into(),
            active: p
                .run(&["systemctl", "is-active", "firewalld"])
                .map(|o| o.first_line() == "active"),
        });
    }
    out
}

/// The API server URL(s) in a kubeconfig. A full YAML parser is not needed
/// for this reachability check: `server:` keys only appear under clusters.
#[must_use]
pub fn kubeconfig_servers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("server:"))
        .map(|v| v.trim().trim_matches(['"', '\'']).to_owned())
        .filter(|v| !v.is_empty())
        .collect()
}

/// Host and port of an `https://host:port` URL (default 443).
#[must_use]
pub fn url_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .map_or(Some(443), |p| p.parse().ok())?;
        return Some((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Some((h.to_owned(), p.parse().ok()?)),
        None => Some((authority.to_owned(), 443)),
    }
}

fn probe_kubeconfig(p: &dyn Probe, path: &Path) -> KubeconfigFacts {
    let Some(text) = p.read(&path.to_string_lossy()) else {
        return KubeconfigFacts {
            path: path.to_path_buf(),
            server: None,
            reachable: Err("cannot read the file".into()),
        };
    };
    let server = kubeconfig_servers(&text).into_iter().next();
    let reachable = match server.as_deref().and_then(url_host_port) {
        Some((host, port)) => p.tcp_reachable(&host, port),
        None => Err("no cluster server URL in the file".into()),
    };
    KubeconfigFacts {
        path: path.to_path_buf(),
        server,
        reachable,
    }
}

/// The real host.
#[derive(Debug, Default)]
pub struct SystemProbe;

const SEARCH_PATH: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

#[async_trait]
impl Probe for SystemProbe {
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn which(&self, bin: &str) -> Option<PathBuf> {
        let env_path = std::env::var("PATH").unwrap_or_default();
        env_path
            .split(':')
            .filter(|d| !d.is_empty())
            .chain(SEARCH_PATH)
            .map(|d| Path::new(d).join(bin))
            .find(|p| {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(p)
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
    }

    fn run(&self, argv: &[&str]) -> Option<CmdOutput> {
        let (bin, args) = argv.split_first()?;
        let path = self.which(bin)?;
        run_with_timeout(&path, args, Duration::from_secs(10))
    }

    fn available_bytes(&self, path: &str) -> Option<u64> {
        let s = rustix::fs::statvfs(path).ok()?;
        s.f_bavail.checked_mul(s.f_frsize)
    }

    fn cpus(&self) -> usize {
        std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
    }

    fn is_root(&self) -> bool {
        crate::host::is_root()
    }

    fn tcp_reachable(&self, host: &str, port: u16) -> Result<(), String> {
        use std::net::ToSocketAddrs;
        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host}: {e}"))?
            .collect();
        let mut last = format!("{host} has no addresses");
        for a in addrs {
            match std::net::TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
                Ok(_) => return Ok(()),
                Err(e) => last = format!("{a}: {e}"),
            }
        }
        Err(last)
    }

    async fn engine(&self, prefix: &str) -> (EngineState, bool, bool) {
        let engine = match crate::docker::Engine::connect() {
            Ok(e) => e,
            Err(e) => {
                return (
                    EngineState::Unreachable {
                        reason: e.to_string(),
                    },
                    false,
                    false,
                );
            }
        };
        let info = match tokio::time::timeout(Duration::from_secs(10), engine.version()).await {
            Ok(Ok(info)) => info,
            Ok(Err(e)) => {
                let msg = e.to_string();
                let state = if msg.to_ascii_lowercase().contains("permission denied") {
                    EngineState::PermissionDenied
                } else {
                    EngineState::Unreachable { reason: msg }
                };
                return (state, false, false);
            }
            Err(_) => {
                return (
                    EngineState::Unreachable {
                        reason: "the Engine API did not answer within 10s".into(),
                    },
                    false,
                    false,
                );
            }
        };
        let names = Names::new(prefix);
        let traefik = engine
            .container(&names.container("traefik"))
            .await
            .ok()
            .flatten()
            .is_some();
        let volume = engine
            .volume(&names.postgres_volume())
            .await
            .ok()
            .flatten()
            .is_some();
        (
            EngineState::Running {
                version: info.version,
                api_version: info.api_version,
            },
            traefik,
            volume,
        )
    }

    async fn postgres(&self, url: &str) -> Result<DbInfo, String> {
        extdb::probe(url).await
    }
}

/// Runs a command, capturing stdout, killing it after `timeout`.
fn run_with_timeout(bin: &Path, args: &[&str], timeout: Duration) -> Option<CmdOutput> {
    let mut child = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Some(CmdOutput {
                    status: -1,
                    stdout: String::new(),
                });
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    Some(CmdOutput {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    /// Scriptable probe.
    #[derive(Debug, Default, Clone)]
    pub(crate) struct FakeProbe {
        pub(crate) files: BTreeMap<String, String>,
        pub(crate) paths: BTreeSet<String>,
        pub(crate) bins: BTreeSet<String>,
        pub(crate) commands: BTreeMap<String, CmdOutput>,
        pub(crate) root: bool,
        pub(crate) engine: Option<EngineState>,
        pub(crate) db: Option<Result<DbInfo, String>>,
        pub(crate) reachable: bool,
    }

    impl FakeProbe {
        pub(crate) fn file(mut self, path: &str, text: &str) -> Self {
            self.files.insert(path.into(), text.into());
            self
        }
        pub(crate) fn path(mut self, path: &str) -> Self {
            self.paths.insert(path.into());
            self
        }
        pub(crate) fn bin(mut self, bin: &str) -> Self {
            self.bins.insert(bin.into());
            self
        }
        pub(crate) fn cmd(mut self, argv: &str, status: i32, stdout: &str) -> Self {
            if let Some(bin) = argv.split_whitespace().next() {
                self.bins.insert(bin.into());
            }
            self.commands.insert(
                argv.into(),
                CmdOutput {
                    status,
                    stdout: stdout.into(),
                },
            );
            self
        }
    }

    #[async_trait]
    impl Probe for FakeProbe {
        fn read(&self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }
        fn exists(&self, path: &str) -> bool {
            self.paths.contains(path) || self.files.contains_key(path)
        }
        fn which(&self, bin: &str) -> Option<PathBuf> {
            self.bins
                .contains(bin)
                .then(|| PathBuf::from(format!("/usr/bin/{bin}")))
        }
        fn run(&self, argv: &[&str]) -> Option<CmdOutput> {
            self.which(argv.first()?)?;
            Some(
                self.commands
                    .get(&argv.join(" "))
                    .cloned()
                    .unwrap_or(CmdOutput {
                        status: 3,
                        stdout: "inactive\n".into(),
                    }),
            )
        }
        fn available_bytes(&self, _path: &str) -> Option<u64> {
            Some(50 << 30)
        }
        fn cpus(&self) -> usize {
            4
        }
        fn is_root(&self) -> bool {
            self.root
        }
        fn tcp_reachable(&self, host: &str, port: u16) -> Result<(), String> {
            if self.reachable {
                Ok(())
            } else {
                Err(format!("{host}:{port}: connection refused"))
            }
        }
        async fn engine(&self, _prefix: &str) -> (EngineState, bool, bool) {
            (
                self.engine.clone().unwrap_or(EngineState::Unreachable {
                    reason: "no such file or directory".into(),
                }),
                false,
                false,
            )
        }
        async fn postgres(&self, _url: &str) -> Result<DbInfo, String> {
            self.db.clone().unwrap_or(Err("connection refused".into()))
        }
    }

    pub(crate) const DEBIAN13: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\nID=debian\n";
    pub(crate) const ROCKY9: &str = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.6\"\nPRETTY_NAME=\"Rocky Linux 9.6 (Blue Onyx)\"\n";

    /// A fresh Debian 13 VM without Docker.
    pub(crate) fn fresh_debian() -> FakeProbe {
        FakeProbe {
            root: true,
            ..FakeProbe::default()
        }
        .file("/etc/os-release", DEBIAN13)
        .file("/proc/sys/kernel/osrelease", "6.12.48+deb13-amd64\n")
        .file("/proc/meminfo", "MemTotal:        8040188 kB\nMemFree: 1 kB\n")
        .path("/run/systemd/system")
        .path("/sys/fs/cgroup/cgroup.controllers")
        .path("/lib/modules/6.12.48+deb13-amd64")
        .file(
            "/lib/modules/6.12.48+deb13-amd64/modules.dep",
            "kernel/drivers/net/wireguard/wireguard.ko.xz: kernel/lib/crypto/libchacha20poly1305.ko.xz\n",
        )
        .bin("systemctl")
        .cmd("systemd-detect-virt --container", 1, "none\n")
        .cmd(
            "timedatectl show -p NTP -p NTPSynchronized",
            0,
            "NTP=yes\nNTPSynchronized=yes\n",
        )
        .cmd("systemctl is-active systemd-timesyncd", 0, "active\n")
        .path("/usr/lib/systemd/systemd-timesyncd")
        .bin("nft")
        .file(
            "/proc/net/tcp",
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n",
        )
    }

    #[test]
    fn parses_proc_net_tcp() {
        let v4 = "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A 0\n   1: 00000000:0016 00000000:0000 0A 0\n   2: 0100007F:A000 0100007F:1F90 01 0\n";
        assert_eq!(
            parse_proc_net_tcp(v4),
            vec![
                ("127.0.0.1".parse().unwrap(), 8080),
                ("0.0.0.0".parse().unwrap(), 22)
            ]
        );
        let v6 = "  sl  local_address                         remote_address                        st\n   0: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 0A 0\n   1: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0\n";
        assert_eq!(
            parse_proc_net_tcp(v6),
            vec![("::".parse().unwrap(), 8443), ("::1".parse().unwrap(), 80)]
        );
    }

    #[test]
    fn parses_meminfo_and_urls() {
        assert_eq!(
            parse_meminfo("MemTotal:        2048 kB\n"),
            Some(2048 * 1024)
        );
        assert_eq!(parse_meminfo("nothing"), None);
        assert_eq!(
            url_host_port("https://10.0.0.1:6443"),
            Some(("10.0.0.1".into(), 6443))
        );
        assert_eq!(
            url_host_port("https://[fd00::1]:6443/x"),
            Some(("fd00::1".into(), 6443))
        );
        assert_eq!(
            url_host_port("https://k8s.example"),
            Some(("k8s.example".into(), 443))
        );
        assert_eq!(url_host_port("ftp://x"), None);
        let kc = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: AAA\n    server: https://127.0.0.1:6443\n  name: default\n";
        assert_eq!(kubeconfig_servers(kc), ["https://127.0.0.1:6443"]);
    }

    #[tokio::test]
    async fn gathers_a_fresh_debian_vm() {
        let f = gather(&fresh_debian(), &GatherOptions::default()).await;
        assert_eq!(f.os.as_ref().unwrap().id, "debian");
        assert_eq!(f.kernel.as_deref(), Some("6.12.48+deb13-amd64"));
        assert!(f.cgroup2 && f.systemd && f.root);
        assert_eq!(f.container, None);
        assert_eq!(f.mem_total_bytes, Some(8_040_188 * 1024));
        assert_eq!(f.wireguard_module, ModuleState::Available);
        assert_eq!(f.time.synchronized, Some(true));
        assert_eq!(f.time.active_service.as_deref(), Some("systemd-timesyncd"));
        assert_eq!(f.docker.binary, None);
        assert_eq!(f.firewalls[0].name, "nft");
        assert_eq!(f.listening, vec![("0.0.0.0".parse().unwrap(), 22)]);
        assert_eq!(f.disk.as_ref().unwrap().0, "/");
    }

    #[test]
    fn containerd_versions() {
        assert_eq!(
            containerd_version(
                "containerd containerd.io 1.7.27 05044ec0a9a75232cad458027ca83437aae3f4da"
            ),
            "1.7.27"
        );
        assert_eq!(
            containerd_version("containerd github.com/containerd/containerd/v2 v2.1.4 75cb2b7"),
            "2.1.4"
        );
    }
}
