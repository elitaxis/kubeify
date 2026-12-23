//! k3s: the pinned release catalogue and node configuration.
//!
//! Kubeify never runs `curl | sh`. The agent downloads the single k3s
//! binary of a catalogued version (GitHub releases, or a mirror with the
//! same layout), checks its SHA-256 against this catalogue (compiled into
//! both the control plane and the agent) and installs it with a systemd
//! unit and a `config.yaml` rendered here. Join tokens are written to
//! files (`token-file`), never passed on a command line.
//!
//! Network placement (D7): the API server, the kubelet, etcd and flannel
//! bind to the node's **mesh address**; flannel's VXLAN runs over the mesh
//! interface, so pod traffic between nodes is encrypted by the mesh. The
//! kube-proxy health and metrics endpoints stay on localhost.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::NodeRole;

/// Where k3s binaries come from by default (`<base>/<version>/k3s`).
pub const DEFAULT_DOWNLOAD_BASE: &str = "https://github.com/k3s-io/k3s/releases/download";
/// Directory of k3s's configuration on a node.
pub const CONFIG_DIR: &str = "/etc/rancher/k3s";
/// k3s's data directory.
pub const DATA_DIR: &str = "/var/lib/rancher/k3s";
/// Where the binary is installed.
pub const BINARY_PATH: &str = "/usr/local/bin/k3s";
/// Server (cluster-join) token file, mode 0600.
pub const TOKEN_FILE: &str = "/etc/rancher/k3s/kubeify-token";
/// Agent-join token file (servers: the token agents must present), 0600.
pub const AGENT_TOKEN_FILE: &str = "/etc/rancher/k3s/kubeify-agent-token";
/// The k3s server CA, whose hash the secure join tokens pin.
pub const SERVER_CA: &str = "/var/lib/rancher/k3s/server/tls/server-ca.crt";
/// Admin kubeconfig k3s writes on server nodes (mode 0600).
pub const ADMIN_KUBECONFIG: &str = "/etc/rancher/k3s/k3s.yaml";
/// API server port.
pub const API_PORT: u16 = 6443;
/// Kubelet port (metrics-server and `kubectl logs/exec` reach it).
pub const KUBELET_PORT: u16 = 10250;
/// The agent's HTTP-01 relay on each node's mesh address: the cluster's
/// Traefik sends `/.well-known/acme-challenge/<token>` there and the agent
/// forwards exactly that request to the control plane over the mesh.
pub const ACME_RELAY_PORT: u16 = 8448;
/// Default pod network.
pub const DEFAULT_CLUSTER_CIDR: &str = "10.42.0.0/16";
/// Default service network.
pub const DEFAULT_SERVICE_CIDR: &str = "10.43.0.0/16";
/// Admission plugins every server node enables: k3s's own default
/// (`NodeRestriction`; a configured value for the flag replaces it) and
/// `DenyServiceExternalIPs`, so no Service can claim an address the nodes
/// route (CVE-2020-8554: traffic to it, e.g. a node's token request to the
/// control plane on the mesh, would be intercepted by kube-proxy).
pub const ADMISSION_PLUGINS: &str = "NodeRestriction,DenyServiceExternalIPs";

/// `config.yaml` of a server installed before the admission plugins were
/// configured, with them added (`Ok(None)`: the file already sets
/// `enable-admission-plugins`, which is left alone). API server arguments
/// of the file's own are kept: the flag joins their list.
///
/// # Errors
///
/// A `kube-apiserver-arg` value that is neither a string nor a list of
/// strings (a hand edit): the plugins cannot be added safely, so the
/// caller fails instead of running without them (GLM 6 N3).
pub fn with_admission_plugins(config_yaml: &str) -> Result<Option<String>, String> {
    if config_yaml.contains("enable-admission-plugins=") {
        return Ok(None);
    }
    let arg = format!("enable-admission-plugins={ADMISSION_PLUGINS}");
    let lines: Vec<&str> = config_yaml.lines().collect();
    let key = "kube-apiserver-arg:";
    let Some(at) = lines.iter().position(|l| l.starts_with(key)) else {
        let mut o = config_yaml.to_owned();
        if !o.is_empty() && !o.ends_with('\n') {
            o.push('\n');
        }
        yaml_list(&mut o, "kube-apiserver-arg", &[arg]);
        return Ok(Some(o));
    };
    let rest = lines[at][key.len()..].trim();
    let mut out: Vec<String> = lines[..at].iter().map(|l| (*l).to_owned()).collect();
    if rest.is_empty() || rest.starts_with('#') {
        // A block list: the flag becomes its first item, indented like the
        // items that follow.
        let indent = lines
            .get(at + 1)
            .filter(|l| l.trim_start().starts_with('-'))
            .map_or("  ", |l| &l[..l.len() - l.trim_start().len()]);
        out.push(lines[at].to_owned());
        out.push(format!("{indent}- {}", yaml_str(&arg)));
    } else {
        // A scalar or a flow list on the key's line: rewritten as a block
        // list with the flag added.
        let existing: Vec<String> = match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(rest) {
            Ok(serde_yaml_ng::Value::Sequence(items)) => items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
            Ok(serde_yaml_ng::Value::String(s)) => vec![s],
            _ => {
                return Err(format!(
                    "its kube-apiserver-arg value ({rest}) is neither a string nor a list of \
                     strings"
                ));
            }
        };
        out.push(key.to_owned());
        for item in std::iter::once(&arg).chain(existing.iter()) {
            out.push(format!("  - {}", yaml_str(item)));
        }
    }
    out.extend(lines[at + 1..].iter().map(|l| (*l).to_owned()));
    let mut o = out.join("\n");
    o.push('\n');
    Ok(Some(o))
}

/// Network interfaces k3s's flannel CNI creates (pods' bridge and the
/// VXLAN device). The host firewall treats them like container bridges.
pub const CNI_INTERFACES: [&str; 2] = ["cni0", "flannel.1"];

/// A pinned k3s release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    /// Version tag, e.g. `v1.36.6+k3s1`.
    pub version: &'static str,
    /// SHA-256 (hex) of the `k3s` binary (x86_64).
    pub sha256_amd64: &'static str,
    /// SHA-256 (hex) of the `k3s-arm64` binary (aarch64).
    pub sha256_arm64: &'static str,
}

/// Every k3s release Kubeify installs, oldest first. Checksums are the
/// release's own `sha256sum-<arch>.txt` entries.
pub const RELEASES: &[Release] = &[
    Release {
        version: "v1.35.10+k3s1",
        sha256_amd64: "5cd49f0faca5b2ea4355d4761e7b1445b8aa05cd50e612fd9c370551db49e5e2",
        sha256_arm64: "0c780ef4b6275bd27c77ed64a647fa1d859b1bd60597ad420f3243c261e5ffb6",
    },
    Release {
        version: "v1.36.6+k3s1",
        sha256_amd64: "66ceb8e67edfa547195135d74783bfadc2ecc04a91059e90ae5f70a3dbc98c15",
        sha256_arm64: "49dcecdb4f64f5e92bdc52d204d407fb39729e492f09074488125ee58b6f2895",
    },
    Release {
        version: "v1.37.2+k3s1",
        sha256_amd64: "265b3ee6a3198ef14033c63ef46cbb32370d83795199fb6d1b01f21575eddbda",
        sha256_arm64: "a779ccf1e5e2e33a62f5a29c2f1c0bbf99431e100579d4c10f0aa0742a6aa84b",
    },
];

/// The version new clusters get unless another catalogued one is chosen.
pub const DEFAULT_VERSION: &str = "v1.36.6+k3s1";

/// A catalogued release by version.
#[must_use]
pub fn release(version: &str) -> Option<&'static Release> {
    RELEASES.iter().find(|r| r.version == version)
}

/// CPU architecture of a node (as reported by the agent's host facts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// x86_64.
    Amd64,
    /// aarch64.
    Arm64,
}

impl Arch {
    /// From `uname -m` style names (`x86_64`, `amd64`, `aarch64`, `arm64`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "x86_64" | "amd64" => Some(Self::Amd64),
            "aarch64" | "arm64" => Some(Self::Arm64),
            _ => None,
        }
    }

    /// Release asset name.
    #[must_use]
    pub const fn asset(self) -> &'static str {
        match self {
            Self::Amd64 => "k3s",
            Self::Arm64 => "k3s-arm64",
        }
    }
}

impl Release {
    /// Expected SHA-256 for `arch`.
    #[must_use]
    pub const fn sha256(&self, arch: Arch) -> &'static str {
        match arch {
            Arch::Amd64 => self.sha256_amd64,
            Arch::Arm64 => self.sha256_arm64,
        }
    }

    /// Download URL below `base` (`+` in the tag is percent-encoded).
    #[must_use]
    pub fn url(&self, base: &str, arch: Arch) -> String {
        format!(
            "{}/{}/{}",
            base.trim_end_matches('/'),
            self.version.replace('+', "%2B"),
            arch.asset()
        )
    }
}

/// A parsed k3s version (`v1.36.6+k3s1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Kubernetes major.
    pub major: u32,
    /// Kubernetes minor.
    pub minor: u32,
    /// Kubernetes patch.
    pub patch: u32,
    /// k3s build (`k3s1` → 1).
    pub build: u32,
}

impl Version {
    /// Parses `v1.36.6+k3s1`, `v1.36.6-k3s1` or a plain Kubernetes version
    /// (`v1.36.6`, build 0, as kubelets of imported clusters report).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
        let (core, build) = match s.split_once(['+', '-']) {
            Some((c, b)) => {
                let digits: String = b
                    .strip_prefix("k3s")
                    .unwrap_or(b)
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                (c, digits.parse().unwrap_or(0))
            }
            None => (s, 0),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next().map_or(Some(0), |p| p.parse().ok())?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            build,
        })
    }

    /// Same Kubernetes minor line.
    #[must_use]
    pub const fn same_minor(&self, other: &Self) -> bool {
        self.major == other.major && self.minor == other.minor
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}.{}.{}", self.major, self.minor, self.patch)?;
        if self.build > 0 {
            write!(f, "+k3s{}", self.build)?;
        }
        Ok(())
    }
}

/// Whether going from `from` to `to` is a supported k3s change: newer,
/// and at most one minor version ahead (Kubernetes' version skew policy).
/// Downgrades are refused here; a rollback after a failed upgrade is the
/// only path back (see `plan::upgrade`).
///
/// # Errors
///
/// A sentence explaining why the change is refused.
pub fn check_upgrade(from: &Version, to: &Version) -> Result<(), String> {
    if to == from {
        return Err(format!("The cluster already runs {to}."));
    }
    if to < from {
        return Err(format!(
            "{to} is older than {from}. Kubeify does not downgrade clusters."
        ));
    }
    if to.major != from.major || to.minor > from.minor + 1 {
        return Err(format!(
            "Updating from {from} to {to} skips a minor version. Update one minor version at a time."
        ));
    }
    Ok(())
}

/// The secure join token (`K10<CA hash>::<user>:<secret>`): a joining
/// node verifies the cluster's CA against the hash before trusting it.
/// `user` is `server` for the server token and `node` for the agent token.
#[must_use]
pub fn secure_token(ca_sha256_hex: &str, user: &str, secret: &str) -> String {
    format!("K10{ca_sha256_hex}::{user}:{secret}")
}

/// Whether a CA hash looks like a SHA-256 hex digest.
#[must_use]
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A registry the node's containerd pulls through or trusts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryConfig {
    /// Pull-through mirrors per upstream registry host (`docker.io` →
    /// `https://mirror.gcr.io`).
    #[serde(default)]
    pub mirrors: BTreeMap<String, Vec<String>>,
    /// Registry host[:port] → PEM CA file path on the node (Kubeify's
    /// managed registry uses the internal CA).
    #[serde(default)]
    pub ca_files: BTreeMap<String, String>,
    /// Registry host[:port] → the node credential containerd exchanges at
    /// the registry's token endpoint. Never serialized: it travels in its
    /// own (sealed) command field and lands only in the 0600 file.
    #[serde(skip)]
    pub auths: BTreeMap<String, RegistryLogin>,
}

/// A registry login (basic credentials) written into `registries.yaml`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RegistryLogin {
    /// User name.
    pub username: String,
    /// Password (secret).
    pub password: String,
}

impl fmt::Debug for RegistryLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryLogin")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl RegistryConfig {
    /// Whether there is nothing to write.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mirrors.is_empty() && self.ca_files.is_empty() && self.auths.is_empty()
    }

    /// `registries.yaml`.
    #[must_use]
    pub fn render(&self) -> String {
        let mut o = String::from("# Managed by Kubeify. Changes are overwritten.\n");
        if !self.mirrors.is_empty() {
            o.push_str("mirrors:\n");
            for (host, endpoints) in &self.mirrors {
                let _ = writeln!(o, "  {}:", yaml_str(host));
                o.push_str("    endpoint:\n");
                for e in endpoints {
                    let _ = writeln!(o, "      - {}", yaml_str(e));
                }
            }
        }
        let hosts: std::collections::BTreeSet<&String> =
            self.ca_files.keys().chain(self.auths.keys()).collect();
        if !hosts.is_empty() {
            o.push_str("configs:\n");
            for host in hosts {
                let _ = writeln!(o, "  {}:", yaml_str(host));
                if let Some(a) = self.auths.get(host) {
                    o.push_str("    auth:\n");
                    let _ = writeln!(o, "      username: {}", yaml_str(&a.username));
                    let _ = writeln!(o, "      password: {}", yaml_str(&a.password));
                }
                if let Some(file) = self.ca_files.get(host) {
                    o.push_str("    tls:\n");
                    let _ = writeln!(o, "      ca_file: {}", yaml_str(file));
                }
            }
        }
        o
    }
}

/// Everything that goes into one node's `config.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Server (control plane) or agent (worker).
    pub role: NodeRole,
    /// First server of a new cluster: initialise embedded etcd.
    pub cluster_init: bool,
    /// Joining nodes: `https://<server mesh address>:6443`.
    pub server_url: Option<String>,
    /// Kubernetes node name.
    pub node_name: String,
    /// The node's mesh address (node IP, API/kubelet/etcd bind address).
    pub node_ip: IpAddr,
    /// The mesh interface flannel's VXLAN uses (`kubeify0`, `tailscale0`).
    pub flannel_iface: String,
    /// Extra names/addresses on the API server certificate (servers).
    pub tls_sans: Vec<String>,
    /// Packaged components to disable (servers): Kubeify brings its own
    /// Traefik; ServiceLB goes when MetalLB is chosen.
    pub disable: Vec<String>,
    /// Pod network (servers).
    pub cluster_cidr: String,
    /// Service network (servers).
    pub service_cidr: String,
    /// Node labels (`key=value`).
    pub labels: BTreeMap<String, String>,
    /// Node taints (`key=value:Effect` or `key:Effect`).
    pub taints: Vec<String>,
}

fn yaml_str(s: &str) -> String {
    // JSON strings are valid YAML double-quoted scalars.
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

fn yaml_list(o: &mut String, key: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(o, "{key}:");
    for i in items {
        let _ = writeln!(o, "  - {}", yaml_str(i));
    }
}

/// Why a node configuration is refused (`None`: fine).
#[must_use]
pub fn config_problem(c: &NodeConfig) -> Option<String> {
    if !super::is_dns_subdomain(&c.node_name) {
        return Some(format!(
            "Choose a valid server name instead of “{}”.",
            c.node_name
        ));
    }
    if c.flannel_iface.is_empty()
        || c.flannel_iface.len() > 15
        || !c
            .flannel_iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Some("Enter a valid name for the private network interface.".to_owned());
    }
    if c.cluster_init && (c.role != NodeRole::Server || c.server_url.is_some()) {
        return Some("Only the first server can start a new cluster.".to_owned());
    }
    if !c.cluster_init && c.server_url.is_none() {
        return Some("Enter a cluster manager’s address to join this server.".to_owned());
    }
    if let Some(u) = &c.server_url
        && !(u.starts_with("https://") && !u.contains(char::is_whitespace))
    {
        return Some("Use a server address starting with “https://”.".to_owned());
    }
    for (k, v) in &c.labels {
        if k.is_empty() || k.contains(['=', ',', ' ']) || v.contains([',', ' ', '=']) {
            return Some(format!("Check the server label “{k}”."));
        }
    }
    for t in &c.taints {
        if !t.contains(':') || t.contains([',', ' ']) {
            return Some(format!(
                "Check the scheduling restriction “{t}”. Use key[=value]:Effect."
            ));
        }
        let effect = t.rsplit(':').next().unwrap_or_default();
        if !matches!(effect, "NoSchedule" | "PreferNoSchedule" | "NoExecute") {
            return Some(format!(
                "The scheduling restriction “{t}” has an unknown effect."
            ));
        }
    }
    None
}

impl NodeConfig {
    /// `/etc/rancher/k3s/config.yaml`. Tokens are referenced by file.
    #[must_use]
    pub fn render(&self) -> String {
        let ip = self.node_ip.to_string();
        let mut o = String::from("# Managed by Kubeify. Changes are overwritten.\n");
        let _ = writeln!(o, "token-file: {}", yaml_str(TOKEN_FILE));
        if let Some(u) = &self.server_url {
            let _ = writeln!(o, "server: {}", yaml_str(u));
        }
        let _ = writeln!(o, "node-name: {}", yaml_str(&self.node_name));
        let _ = writeln!(o, "node-ip: {}", yaml_str(&ip));
        let _ = writeln!(o, "flannel-iface: {}", yaml_str(&self.flannel_iface));
        let labels: Vec<String> = self
            .labels
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        yaml_list(&mut o, "node-label", &labels);
        yaml_list(&mut o, "node-taint", &self.taints);
        // The kubelet serves on the mesh address only.
        yaml_list(&mut o, "kubelet-arg", &[format!("address={ip}")]);
        yaml_list(
            &mut o,
            "kube-proxy-arg",
            &[
                "healthz-bind-address=127.0.0.1:10256".to_owned(),
                "metrics-bind-address=127.0.0.1:10249".to_owned(),
            ],
        );
        if self.role == NodeRole::Server {
            let _ = writeln!(o, "agent-token-file: {}", yaml_str(AGENT_TOKEN_FILE));
            if self.cluster_init {
                o.push_str("cluster-init: true\n");
            }
            let _ = writeln!(o, "advertise-address: {}", yaml_str(&ip));
            let _ = writeln!(o, "bind-address: {}", yaml_str(&ip));
            o.push_str("flannel-backend: \"vxlan\"\n");
            o.push_str("write-kubeconfig-mode: \"0600\"\n");
            o.push_str("secrets-encryption: true\n");
            // The kubelet serves on the mesh address only: the API server
            // reaches kubelets there directly instead of through k3s's agent
            // tunnel (which dials the kubelet on loopback).
            o.push_str("egress-selector-mode: \"disabled\"\n");
            let _ = writeln!(o, "cluster-cidr: {}", yaml_str(&self.cluster_cidr));
            let _ = writeln!(o, "service-cidr: {}", yaml_str(&self.service_cidr));
            let mut sans = vec![ip.clone()];
            sans.extend(self.tls_sans.iter().filter(|s| **s != ip).cloned());
            yaml_list(&mut o, "tls-san", &sans);
            yaml_list(&mut o, "disable", &self.disable);
            yaml_list(
                &mut o,
                "kube-apiserver-arg",
                &[format!("enable-admission-plugins={ADMISSION_PLUGINS}")],
            );
        }
        o
    }

    /// The systemd unit's name.
    #[must_use]
    pub const fn unit(&self) -> &'static str {
        unit_name(self.role)
    }
}

/// The systemd unit of a role (`k3s` / `k3s-agent`, as upstream names
/// them).
#[must_use]
pub const fn unit_name(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Server => "k3s",
        NodeRole::Agent => "k3s-agent",
    }
}

/// The systemd unit file of a role.
#[must_use]
pub fn unit_file(role: NodeRole) -> String {
    let (description, cmd, kind) = match role {
        NodeRole::Server => ("k3s server (managed by Kubeify)", "server", "notify"),
        NodeRole::Agent => ("k3s agent (managed by Kubeify)", "agent", "notify"),
    };
    format!(
        "# Managed by Kubeify. Changes are overwritten.\n\
         [Unit]\n\
         Description={description}\n\
         Documentation=https://docs.k3s.io\n\
         Wants=network-online.target kubeify-network.service\n\
         After=network-online.target kubeify-network.service\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n\
         \n\
         [Service]\n\
         Type={kind}\n\
         KillMode=process\n\
         Delegate=yes\n\
         LimitNOFILE=1048576\n\
         LimitNPROC=infinity\n\
         LimitCORE=infinity\n\
         TasksMax=infinity\n\
         TimeoutStartSec=0\n\
         Restart=always\n\
         RestartSec=5s\n\
         ExecStartPre=-/sbin/modprobe br_netfilter\n\
         ExecStartPre=-/sbin/modprobe overlay\n\
         ExecStart={BINARY_PATH} {cmd}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> NodeConfig {
        NodeConfig {
            role: NodeRole::Server,
            cluster_init: true,
            server_url: None,
            node_name: "vps3".into(),
            node_ip: "10.213.128.1".parse().unwrap(),
            flannel_iface: "kubeify0".into(),
            tls_sans: vec!["10.213.128.2".into(), "10.213.128.1".into()],
            disable: vec!["traefik".into()],
            cluster_cidr: DEFAULT_CLUSTER_CIDR.into(),
            service_cidr: DEFAULT_SERVICE_CIDR.into(),
            labels: [("kubeify.dev/server-id".to_owned(), "abc".to_owned())].into(),
            taints: vec![],
        }
    }

    #[test]
    fn catalogue_is_consistent() {
        assert!(release(DEFAULT_VERSION).is_some());
        let mut prev: Option<Version> = None;
        for r in RELEASES {
            assert!(is_sha256_hex(r.sha256_amd64), "{}", r.version);
            assert!(is_sha256_hex(r.sha256_arm64), "{}", r.version);
            assert_ne!(r.sha256_amd64, r.sha256_arm64);
            let v = Version::parse(r.version).unwrap();
            assert_eq!(v.to_string(), r.version);
            if let Some(p) = prev {
                assert!(p < v, "oldest first");
            }
            prev = Some(v);
        }
        let r = release("v1.36.6+k3s1").unwrap();
        assert_eq!(
            r.url(DEFAULT_DOWNLOAD_BASE, Arch::Arm64),
            "https://github.com/k3s-io/k3s/releases/download/v1.36.6%2Bk3s1/k3s-arm64"
        );
        assert_eq!(
            r.url("https://m.example/k3s/", Arch::Amd64),
            "https://m.example/k3s/v1.36.6%2Bk3s1/k3s"
        );
        assert_eq!(Arch::parse("x86_64"), Some(Arch::Amd64));
        assert_eq!(Arch::parse("riscv64"), None);
    }

    #[test]
    fn versions_parse_and_compare() {
        let a = Version::parse("v1.35.10+k3s1").unwrap();
        let b = Version::parse("v1.36.6+k3s1").unwrap();
        let c = Version::parse("v1.37.2+k3s1").unwrap();
        assert!(a < b && b < c);
        assert_eq!(Version::parse("v1.36.6").unwrap().build, 0);
        assert_eq!(Version::parse("v1.36.6-k3s2").unwrap().build, 2);
        assert!(Version::parse("1.2.3.4").is_none());
        assert!(Version::parse("vx").is_none());
        assert!(check_upgrade(&a, &b).is_ok());
        assert!(check_upgrade(&a, &c).unwrap_err().contains("skips a minor"));
        assert!(
            check_upgrade(&b, &a)
                .unwrap_err()
                .contains("does not downgrade")
        );
        assert!(check_upgrade(&b, &b).unwrap_err().contains("already runs"));
        let patch = Version::parse("v1.36.7+k3s1").unwrap();
        assert!(check_upgrade(&b, &patch).is_ok());
    }

    #[test]
    fn first_server_config_binds_to_the_mesh() {
        let c = server();
        assert_eq!(config_problem(&c), None);
        let y = c.render();
        for line in [
            "token-file: \"/etc/rancher/k3s/kubeify-token\"",
            "agent-token-file: \"/etc/rancher/k3s/kubeify-agent-token\"",
            "cluster-init: true",
            "node-ip: \"10.213.128.1\"",
            "advertise-address: \"10.213.128.1\"",
            "bind-address: \"10.213.128.1\"",
            "flannel-iface: \"kubeify0\"",
            "  - \"address=10.213.128.1\"",
            "  - \"healthz-bind-address=127.0.0.1:10256\"",
            "secrets-encryption: true",
            "egress-selector-mode: \"disabled\"",
            "  - \"traefik\"",
            "  - \"kubeify.dev/server-id=abc\"",
            "kube-apiserver-arg:",
            "  - \"enable-admission-plugins=NodeRestriction,DenyServiceExternalIPs\"",
        ] {
            assert!(y.contains(line), "missing {line:?} in\n{y}");
        }
        // The node's own address appears once in the SANs.
        assert_eq!(y.matches("  - \"10.213.128.1\"").count(), 1, "{y}");
        assert!(!y.contains("server:"), "{y}");
        // Nothing secret is ever rendered.
        assert!(!y.contains("token:"));
        // The rendered file is valid YAML.
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&y).unwrap();
        assert_eq!(v["tls-san"].as_sequence().unwrap().len(), 2);
    }

    #[test]
    fn agent_config_has_no_server_flags() {
        let c = NodeConfig {
            role: NodeRole::Agent,
            cluster_init: false,
            server_url: Some("https://10.213.128.1:6443".into()),
            taints: vec!["dedicated=db:NoSchedule".into()],
            ..server()
        };
        assert_eq!(config_problem(&c), None);
        let y = c.render();
        assert!(y.contains("server: \"https://10.213.128.1:6443\""));
        assert!(y.contains("  - \"dedicated=db:NoSchedule\""));
        for absent in [
            "cluster-init",
            "bind-address:",
            "advertise-address",
            "disable:",
            "agent-token-file",
            "tls-san",
            "egress-selector-mode",
            "kube-apiserver-arg",
        ] {
            assert!(
                !y.lines().any(|l| l.starts_with(absent)),
                "{absent} in\n{y}"
            );
        }
        let _: serde_yaml_ng::Value = serde_yaml_ng::from_str(&y).unwrap();
    }

    #[test]
    fn bad_configs_are_refused() {
        let mut c = server();
        c.cluster_init = false;
        assert!(
            config_problem(&c)
                .unwrap()
                .contains("Enter a cluster manager’s address")
        );
        let mut c = server();
        c.flannel_iface = "eth0; rm -rf".into();
        assert!(config_problem(&c).is_some());
        let mut c = server();
        c.taints = vec!["a=b:Sometimes".into()];
        assert!(config_problem(&c).unwrap().contains("unknown effect"));
        let mut c = server();
        c.labels.insert("a b".into(), "c".into());
        assert!(config_problem(&c).is_some());
        let mut c = server();
        c.node_name = "Bad_Name".into();
        assert!(config_problem(&c).is_some());
        let mut c = server();
        c.role = NodeRole::Agent;
        assert!(config_problem(&c).unwrap().contains("first server"));
        let mut c = server();
        c.cluster_init = false;
        c.server_url = Some("http://x:6443".into());
        assert!(config_problem(&c).unwrap().contains("https"));
    }

    #[test]
    fn tokens_and_registries() {
        let t = secure_token(&"ab".repeat(32), "node", "s3cret");
        assert_eq!(t, format!("K10{}::node:s3cret", "ab".repeat(32)));
        assert!(!is_sha256_hex("xyz"));
        let mut r = RegistryConfig::default();
        assert!(r.is_empty());
        r.mirrors
            .insert("docker.io".into(), vec!["https://mirror.gcr.io".into()]);
        r.ca_files.insert(
            "10.213.128.1:8447".into(),
            "/etc/rancher/k3s/kubeify-registry-ca.pem".into(),
        );
        let y = r.render();
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&y).unwrap();
        assert_eq!(
            v["mirrors"]["docker.io"]["endpoint"][0].as_str(),
            Some("https://mirror.gcr.io")
        );
        assert_eq!(
            v["configs"]["10.213.128.1:8447"]["tls"]["ca_file"].as_str(),
            Some("/etc/rancher/k3s/kubeify-registry-ca.pem")
        );
        assert!(v["configs"]["10.213.128.1:8447"]["auth"].is_null());
        // A node credential: next to the CA, quoted (no YAML injection),
        // never serialized into the command's JSON, never in Debug.
        r.auths.insert(
            "10.213.128.1:8447".into(),
            RegistryLogin {
                username: "cluster-abc".into(),
                password: "p\"w\n: x".into(),
            },
        );
        let y = r.render();
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&y).unwrap();
        let c = &v["configs"]["10.213.128.1:8447"];
        assert_eq!(c["auth"]["username"].as_str(), Some("cluster-abc"));
        assert_eq!(c["auth"]["password"].as_str(), Some("p\"w\n: x"));
        assert!(c["tls"]["ca_file"].is_string());
        assert!(!serde_json::to_string(&r).unwrap().contains("cluster-abc"));
        assert!(!format!("{r:?}").contains("p\"w"));
        let mut only_auth = RegistryConfig::default();
        only_auth
            .auths
            .insert("reg:1".into(), RegistryLogin::default());
        assert!(!only_auth.is_empty());
    }

    /// Servers installed before the admission plugins get them added on
    /// their next reconfigure/upgrade; files with API server arguments of
    /// their own are left alone.
    #[test]
    fn admission_plugins_added_to_old_configs() {
        let old = "# Managed by Kubeify.\nnode-name: \"n\"\ndisable:\n  - \"traefik\"";
        let new = with_admission_plugins(old).unwrap().unwrap();
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&new).unwrap();
        assert_eq!(
            v["kube-apiserver-arg"][0].as_str(),
            Some("enable-admission-plugins=NodeRestriction,DenyServiceExternalIPs")
        );
        assert_eq!(v["disable"][0].as_str(), Some("traefik"));
        assert_eq!(with_admission_plugins(&new), Ok(None));
        assert_eq!(with_admission_plugins(&server().render()), Ok(None));
        // Arguments of the file's own: the flag joins them (block list,
        // flow list, scalar); a file that sets the plugins itself is kept.
        let plugins = "enable-admission-plugins=NodeRestriction,DenyServiceExternalIPs";
        for (input, others) in [
            (
                "kube-apiserver-arg:\n  - \"x=y\"\nnode-name: n\n",
                vec!["x=y"],
            ),
            ("kube-apiserver-arg:\n- x=y\n- a=b\n", vec!["x=y", "a=b"]),
            (
                "kube-apiserver-arg: [\"x=y\", \"a=b\"]\n",
                vec!["x=y", "a=b"],
            ),
            ("kube-apiserver-arg: \"x=y\"\n", vec!["x=y"]),
        ] {
            let out = with_admission_plugins(input).unwrap().unwrap();
            let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&out).unwrap();
            let args: Vec<&str> = v["kube-apiserver-arg"]
                .as_sequence()
                .unwrap()
                .iter()
                .filter_map(|x| x.as_str())
                .collect();
            assert!(args.contains(&plugins), "{input}: {out}");
            for o in others {
                assert!(args.contains(&o), "{input}: {out}");
            }
            assert_eq!(args.len(), others_len(input), "{input}");
            assert_eq!(with_admission_plugins(&out), Ok(None));
        }
        assert_eq!(
            with_admission_plugins("kube-apiserver-arg:\n  - \"enable-admission-plugins=X\"\n"),
            Ok(None)
        );
        // Council R2 (GLM 6 N3): an unreadable value fails, it is not
        // silently left without the plugins.
        let e = with_admission_plugins("kube-apiserver-arg: {a: b}\n").unwrap_err();
        assert!(e.contains("kube-apiserver-arg"), "{e}");
    }

    fn others_len(input: &str) -> usize {
        1 + input.matches("=").count()
    }

    #[test]
    fn unit_files() {
        let u = unit_file(NodeRole::Agent);
        assert!(u.contains("ExecStart=/usr/local/bin/k3s agent"));
        assert_eq!(unit_name(NodeRole::Server), "k3s");
        assert!(unit_file(NodeRole::Server).contains("k3s server"));
    }
}
