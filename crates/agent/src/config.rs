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
            format!("# Written by kubeify-agent. Do not edit.\n{text}").as_bytes(),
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
