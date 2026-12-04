//! Agent configuration and file locations.
//!
//! ```text
//! /etc/kubeify-agent/              0700 root   (config_dir)
//!   agent.toml                     0600        server ID, endpoints
//!   identity/                      0700
//!     node.key                     0600        PKCS#8 private key (never leaves the host)
//!     node.crt                     0600        certificate chain (PEM, leaf first)
//!     ca.pem                       0600        trusted roots (PEM)
//!     mesh-keys.json               0600        WireGuard private keys (never leave the host)
//!   mesh-assignment.pb             0600        last mesh assignment (restored at boot)
//! /var/lib/kubeify-agent/          0700 root   (state_dir)
//!   status.json                    0600        written by the running agent
//!   firewall.json                  0600        what the agent applied (for revert / drift)
//! ```
//!
//! The configuration is written by `kubeify-agent enroll` and updated when
//! the control plane announces new control endpoints; operators normally
//! never edit it.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::AgentError;

/// Default configuration directory.
pub const DEFAULT_CONFIG_DIR: &str = "/etc/kubeify-agent";
/// Default state directory.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/kubeify-agent";

/// Where the agent keeps its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Configuration directory.
    pub config_dir: PathBuf,
    /// State directory.
    pub state_dir: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            config_dir: PathBuf::from(DEFAULT_CONFIG_DIR),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
        }
    }
}

impl Paths {
    /// `agent.toml`.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("agent.toml")
    }
    /// Identity directory.
    #[must_use]
    pub fn identity_dir(&self) -> PathBuf {
        self.config_dir.join("identity")
    }
    /// Private key.
    #[must_use]
    pub fn key_file(&self) -> PathBuf {
        self.identity_dir().join("node.key")
    }
    /// Certificate chain.
    #[must_use]
    pub fn cert_file(&self) -> PathBuf {
        self.identity_dir().join("node.crt")
    }
    /// CA bundle.
    #[must_use]
    pub fn ca_file(&self) -> PathBuf {
        self.identity_dir().join("ca.pem")
    }
    /// Status file.
    #[must_use]
    pub fn status_file(&self) -> PathBuf {
        self.state_dir.join("status.json")
    }
}

/// `agent.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Server ID assigned at enrollment.
    pub server_id: String,
    /// Server name in Kubeify.
    #[serde(default)]
    pub server_name: String,
    /// The address this agent enrolled through (always tried last).
    pub join_address: String,
    /// Control endpoints announced by the control plane, in preference order.
    #[serde(default)]
    pub control_endpoints: Vec<String>,
    /// TLS server name the control endpoints present.
    #[serde(default = "default_control_name")]
    pub control_server_name: String,
    /// SHA-256 of the CA root pinned at enrollment (`AB:CD:...`).
    #[serde(default)]
    pub ca_fingerprint: String,
    /// Path of the Docker Engine socket.
    #[serde(default = "default_docker_socket")]
    pub docker_socket: String,
    /// Where the Docker Engine reads per-registry CA certificates (the
    /// managed registry's CA is written there). Default
    /// `/etc/docker/certs.d`.
    #[serde(default)]
    pub docker_certs_dir: Option<String>,
    /// Mesh endpoint to advertise first (`ip:port`, e.g. a public address
    /// the host cannot see because of 1:1 NAT).
    #[serde(default)]
    pub mesh_endpoint: Option<String>,
    /// WireGuard UDP port to offer (default 51820).
    #[serde(default)]
    pub mesh_listen_port: Option<u16>,
    /// Host firewall settings (written by `kubeify install` / `kubeify join`
    /// after the admin agreed).
    #[serde(default)]
    pub firewall: crate::firewall::Settings,
    /// Whether instance admins may open a root shell on this host from the
    /// dashboard (default `true`). Set `false` on servers that run
    /// untrusted tenants' work (`docs/security.md`, agent hardening).
    #[serde(default = "yes")]
    pub allow_host_shell: bool,
    /// Whether workloads may run `privileged`, mount host paths or use the
    /// host's network (default `true`, when org policy allows them). Set
    /// `false` on servers shared by orgs that must not get root on the
    /// host: the agent then refuses such workloads whatever the control
    /// plane sends.
    #[serde(default = "yes")]
    pub allow_privileged_workloads: bool,
}

const fn yes() -> bool {
    true
}

/// What this agent refuses to do, whatever the control plane asks
/// (defence in depth: `agent.toml`'s `allow_host_shell` and
/// `allow_privileged_workloads`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restrictions {
    /// Host shells allowed.
    pub allow_host_shell: bool,
    /// Privileged workloads, host path mounts and host networking allowed.
    pub allow_privileged_workloads: bool,
}

impl Default for Restrictions {
    fn default() -> Self {
        Self {
            allow_host_shell: true,
            allow_privileged_workloads: true,
        }
    }
}

impl Restrictions {
    /// Why this agent refuses `kind` (`None`: allowed).
    #[must_use]
    pub fn refusal(&self, kind: &kubeify_proto::agent::v1::command::Kind) -> Option<String> {
        use kubeify_proto::agent::v1 as pb;
        use pb::command::Kind;
        match kind {
            Kind::OpenChannel(o)
                if !self.allow_host_shell
                    && o.kind == pb::open_channel::Kind::HostShell as i32 =>
            {
                Some("host shells are turned off on this server (agent.toml: allow_host_shell = false)".to_owned())
            }
            Kind::DockerRollout(r) => r.workload.as_ref().and_then(|w| self.workload_refusal(w)),
            Kind::DockerRunJob(j) => j.workload.as_ref().and_then(|w| self.workload_refusal(w)),
            _ => None,
        }
    }

    fn workload_refusal(&self, w: &kubeify_proto::agent::v1::Workload) -> Option<String> {
        if self.allow_privileged_workloads {
            return None;
        }
        let what = if w.privileged {
            "privileged containers"
        } else if !w.host_mounts.is_empty() {
            "host path mounts"
        } else if w.host_network {
            "the host's network"
        } else {
            return None;
        };
        Some(format!(
            "{what} are turned off on this server (agent.toml: allow_privileged_workloads = false)"
        ))
    }
}

fn default_control_name() -> String {
    kubeify_core::node::CONTROL_SERVER_NAME.to_owned()
}

fn default_docker_socket() -> String {
    "/var/run/docker.sock".to_owned()
}

impl AgentConfig {
    /// Endpoints to try, in order: announced ones, then the join address.
    #[must_use]
    pub fn endpoints(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for e in self.control_endpoints.iter().chain([&self.join_address]) {
            if !e.is_empty() && !out.contains(e) {
                out.push(e.clone());
            }
        }
        out
    }

    /// Points the agent at a control plane that moved (disaster recovery
    /// on a new machine): `server` becomes the join address and the
    /// announced endpoints are forgotten, so the next start connects there
    /// (and learns the new endpoints from it). The identity, the pinned CA
    /// and everything else are kept. `server` is `host[:port]` (default
    /// port 443).
    pub fn repoint(&mut self, server: &str) -> Result<String, AgentError> {
        let s = server.trim();
        let bad = || AgentError::Config(format!("--server '{server}': expected host[:port]"));
        if s.is_empty() || s.contains(['/', ' ', '@']) || s.len() > 260 {
            return Err(bad());
        }
        let with_port = match s.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && (!h.contains(':') || h.ends_with(']')) => {
                p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(bad)?;
                s.to_owned()
            }
            // A bare IPv6 address needs brackets to carry a port.
            Some(_) if s.starts_with('[') => return Err(bad()),
            Some(_) => format!("[{s}]:443"),
            None => format!("{s}:443"),
        };
        self.join_address.clone_from(&with_port);
        self.control_endpoints.clear();
        Ok(with_port)
    }

    /// The restrictions `agent.toml` sets.
    #[must_use]
    pub fn restrictions(&self) -> Restrictions {
        Restrictions {
            allow_host_shell: self.allow_host_shell,
            allow_privileged_workloads: self.allow_privileged_workloads,
        }
    }

    /// Loads `agent.toml`.
    pub fn load(paths: &Paths) -> Result<Self, AgentError> {
        let path = paths.config_file();
        let text = fs::read_to_string(&path).map_err(|e| AgentError::io(&path, e))?;
        toml::from_str(&text)
            .map_err(|e| AgentError::Config(format!("{}: {}", path.display(), e.message())))
    }

    /// Writes `agent.toml` (0600, atomically).
    pub fn save(&self, paths: &Paths) -> Result<(), AgentError> {
        let text = toml::to_string(self).map_err(|e| AgentError::Config(e.to_string()))?;
        ensure_private_dir(&paths.config_dir)?;
        write_private(
            &paths.config_file(),
            format!(
                "# Written by kubeify-agent. Change only the keys docs/install.md describes\n\
                 # (allow_host_shell, allow_privileged_workloads, mesh_endpoint), then restart it.\n{text}"
            )
            .as_bytes(),
        )
    }
}

/// Creates `dir` (and parents) with mode 0700.
pub fn ensure_private_dir(dir: &Path) -> Result<(), AgentError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| AgentError::io(dir, e))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| AgentError::io(dir, e))
}

/// Atomically writes `contents` with mode 0600 (temp file + fsync + rename).
pub fn write_private(path: &Path, contents: &[u8]) -> Result<(), AgentError> {
    let parent = path.parent().unwrap_or(Path::new("/"));
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(AgentError::io(path, e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sec review B #6: the agent's own switches refuse host shells and
    /// privileged workloads whatever the control plane sends.
    #[test]
    fn restrictions_refuse_host_shells_and_privileged_workloads() {
        use kubeify_proto::agent::v1 as pb;
        use pb::command::Kind;
        let shell = Kind::OpenChannel(pb::OpenChannel {
            kind: pb::open_channel::Kind::HostShell.into(),
            ..Default::default()
        });
        let exec = Kind::OpenChannel(pb::OpenChannel {
            kind: pb::open_channel::Kind::Exec.into(),
            ..Default::default()
        });
        let rollout = |w: pb::Workload| {
            Kind::DockerRollout(pb::DockerRollout {
                workload: Some(w),
                ..Default::default()
            })
        };
        let job = |w: pb::Workload| {
            Kind::DockerRunJob(pb::DockerRunJob {
                workload: Some(w),
                ..Default::default()
            })
        };
        let privileged = pb::Workload {
            privileged: true,
            ..Default::default()
        };
        let host_path = pb::Workload {
            host_mounts: vec![pb::HostMountSpec {
                host_path: "/proc/1/root".into(),
                path: "/host".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let host_net = pb::Workload {
            host_network: true,
            ..Default::default()
        };
        let plain = pb::Workload::default();
        let open = Restrictions::default();
        for k in [
            &shell,
            &rollout(privileged.clone()),
            &job(host_path.clone()),
            &rollout(host_net.clone()),
        ] {
            assert!(open.refusal(k).is_none(), "defaults keep today's behaviour");
        }
        let hardened = Restrictions {
            allow_host_shell: false,
            allow_privileged_workloads: false,
        };
        assert!(
            hardened
                .refusal(&shell)
                .unwrap()
                .contains("allow_host_shell")
        );
        assert!(hardened.refusal(&exec).is_none());
        for k in [
            rollout(privileged.clone()),
            rollout(host_path.clone()),
            rollout(host_net.clone()),
            job(privileged),
            job(host_path),
            job(host_net),
        ] {
            assert!(
                hardened
                    .refusal(&k)
                    .unwrap()
                    .contains("allow_privileged_workloads"),
                "{k:?}"
            );
        }
        assert!(hardened.refusal(&rollout(plain.clone())).is_none());
        assert!(hardened.refusal(&job(plain)).is_none());
        // Older agent.toml files (no switches): today's behaviour.
        let old: AgentConfig =
            toml::from_str("server_id = \"s\"\njoin_address = \"cp:443\"\n").unwrap();
        assert_eq!(old.restrictions(), Restrictions::default());
    }

    #[test]
    fn config_roundtrip_with_private_modes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let cfg = AgentConfig {
            server_id: "s".into(),
            server_name: "web-1".into(),
            join_address: "cp.example:443".into(),
            control_endpoints: vec!["10.0.0.1:8445".into(), "cp.example:443".into()],
            control_server_name: default_control_name(),
            ca_fingerprint: "AB".into(),
            docker_socket: default_docker_socket(),
            docker_certs_dir: None,
            mesh_endpoint: Some("203.0.113.9:51820".into()),
            mesh_listen_port: None,
            firewall: crate::firewall::Settings {
                managed: true,
                public_tcp: vec![80, 443],
                ..crate::firewall::Settings::default()
            },
            allow_host_shell: false,
            allow_privileged_workloads: true,
        };
        cfg.save(&paths).unwrap();
        assert_eq!(AgentConfig::load(&paths).unwrap(), cfg);
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&paths.config_dir), 0o700);
        assert_eq!(mode(&paths.config_file()), 0o600);
        assert_eq!(cfg.endpoints(), vec!["10.0.0.1:8445", "cp.example:443"]);
        let mut moved = cfg.clone();
        assert_eq!(
            moved.repoint("new-cp.example").unwrap(),
            "new-cp.example:443"
        );
        assert_eq!(moved.endpoints(), vec!["new-cp.example:443"]);
        assert_eq!(moved.server_id, cfg.server_id);
        assert_eq!(
            moved.repoint("203.0.113.9:8443").unwrap(),
            "203.0.113.9:8443"
        );
        assert_eq!(moved.repoint("2001:db8::1").unwrap(), "[2001:db8::1]:443");
        assert_eq!(
            moved.repoint("[2001:db8::1]:443").unwrap(),
            "[2001:db8::1]:443"
        );
        for bad in ["", "https://x", "h:0", "h:x", "a b"] {
            assert!(moved.repoint(bad).is_err(), "{bad}");
        }
    }
}
