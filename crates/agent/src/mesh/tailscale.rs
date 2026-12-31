//! Tailscale / Headscale as the mesh on a node.
//!
//! The node joins the tailnet with `tailscale up` (auth key passed as a
//! `file:` path, never on the command line), the configured tags and
//! optional Headscale login server, then reports its tailnet IPv4 address
//! (`tailscale ip -4`) as its mesh address. Tailscale handles NAT
//! traversal and relaying (DERP) itself.

use std::sync::Arc;

use async_trait::async_trait;
use kubeify_core::SecretString;
use kubeify_core::mesh::{TAILSCALE_INTERFACE, TsConfig};
use kubeify_proto::agent::v1 as pb;
use tokio::sync::Mutex;

use super::MeshError;
use crate::config::{Paths, write_private};

/// The `tailscale` command line, behind a trait for tests.
#[async_trait]
pub trait TsCli: Send + Sync + std::fmt::Debug {
    /// `tailscale version` (first line), `None` when not installed.
    async fn version(&self) -> Option<String>;
    /// `tailscale ip -4`.
    async fn ip4(&self) -> Result<Option<String>, MeshError>;
    /// `tailscale up ...`.
    async fn up(&self, args: &[String]) -> Result<(), MeshError>;
    /// `tailscale status --json`.
    async fn status_json(&self) -> Result<serde_json::Value, MeshError>;
    /// `tailscale logout` (decommissioning).
    async fn logout(&self) -> Result<(), MeshError>;
    /// `tailscale status --json --peers=false`: this device only.
    async fn self_json(&self) -> Result<serde_json::Value, MeshError>;
    /// `tailscale serve status --json` (decision n94).
    async fn serve_json(&self) -> Result<serde_json::Value, MeshError>;
    /// Forwards the tailnet address's TCP `port` to `target`
    /// (`127.0.0.1:<port>`) in the background, with PROXY protocol v2 and
    /// without ending TLS.
    async fn serve_tcp(&self, port: u16, target: &str) -> Result<(), MeshError>;
    /// Stops forwarding the tailnet address's TCP `port`.
    async fn serve_off(&self, port: u16) -> Result<(), MeshError>;
}

/// The real CLI.
#[derive(Debug, Clone)]
pub struct TailscaleCli {
    /// The program and what comes before Tailscale's own arguments.
    command: Vec<String>,
}

impl Default for TailscaleCli {
    fn default() -> Self {
        Self::via(&["tailscale"])
    }
}

impl TailscaleCli {
    /// Runs `command` instead of `tailscale` (end-to-end tests: a
    /// `tailscale` in a container, `docker exec <container> tailscale`).
    #[must_use]
    pub fn via(command: &[&str]) -> Self {
        Self {
            command: command.iter().map(|c| (*c).to_owned()).collect(),
        }
    }

    async fn ts(&self, args: &[&str]) -> Result<String, MeshError> {
        ts(&self.command, args).await
    }

    /// [`Self::ts`] for commands that only talk to the local `tailscaled`:
    /// a hung one never blocks the caller.
    async fn quick(&self, args: &[&str]) -> Result<String, MeshError> {
        tokio::time::timeout(std::time::Duration::from_secs(15), self.ts(args))
            .await
            .map_err(|_| MeshError(format!("`tailscale {}` did not answer", args[0])))?
    }

    /// [`Self::quick`] for commands printing JSON (`null` and nothing are
    /// empty).
    async fn json(&self, args: &[&str]) -> Result<serde_json::Value, MeshError> {
        let out = self.quick(args).await?;
        if out.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&out).map_err(|e| MeshError(format!("tailscale {}: {e}", args[0])))
    }
}

async fn ts(command: &[String], args: &[&str]) -> Result<String, MeshError> {
    let (program, before) = command
        .split_first()
        .ok_or_else(|| MeshError("no tailscale command".into()))?;
    let out = tokio::process::Command::new(program)
        .args(before)
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| MeshError(format!("cannot run tailscale: {e}")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(MeshError(format!(
            "`tailscale {}` failed: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[async_trait]
impl TsCli for TailscaleCli {
    async fn version(&self) -> Option<String> {
        self.quick(&["version"])
            .await
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.trim().to_owned()))
    }
    async fn ip4(&self) -> Result<Option<String>, MeshError> {
        match self.ts(&["ip", "-4"]).await {
            Ok(s) => Ok(s
                .lines()
                .next()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())),
            Err(_) => Ok(None),
        }
    }
    async fn up(&self, args: &[String]) -> Result<(), MeshError> {
        let mut a: Vec<&str> = vec!["up"];
        a.extend(args.iter().map(String::as_str));
        self.ts(&a).await.map(|_| ())
    }
    async fn status_json(&self) -> Result<serde_json::Value, MeshError> {
        let s = self.ts(&["status", "--json"]).await?;
        serde_json::from_str(&s).map_err(|e| MeshError(format!("tailscale status: {e}")))
    }
    async fn logout(&self) -> Result<(), MeshError> {
        self.ts(&["logout"]).await.map(|_| ())
    }
    async fn self_json(&self) -> Result<serde_json::Value, MeshError> {
        self.json(&["status", "--json", "--peers=false"]).await
    }
    async fn serve_json(&self) -> Result<serde_json::Value, MeshError> {
        self.json(&["serve", "status", "--json"]).await
    }
    async fn serve_tcp(&self, port: u16, target: &str) -> Result<(), MeshError> {
        self.quick(&[
            "serve",
            "--bg",
            "--yes",
            &format!("--tcp={port}"),
            "--proxy-protocol=2",
            &format!("tcp://{target}"),
        ])
        .await
        .map(|_| ())
    }
    async fn serve_off(&self, port: u16) -> Result<(), MeshError> {
        self.quick(&["serve", "--yes", &format!("--tcp={port}"), "off"])
            .await
            .map(|_| ())
    }
}

/// The Tailscale driver.
#[derive(Debug)]
pub struct TailscaleDriver {
    cli: Arc<dyn TsCli>,
    serve: super::serve::Serve,
    paths: Paths,
    state: Mutex<Option<TsConfig>>,
    error: Mutex<Option<String>>,
}

/// `tailscale up` arguments (the auth key is referenced by file).
#[must_use]
pub fn up_args(cfg: &TsConfig, key_file: Option<&str>) -> Vec<String> {
    let mut a = vec![
        format!("--hostname={}", cfg.hostname),
        "--accept-dns=false".to_owned(),
        "--accept-routes=false".to_owned(),
    ];
    if !cfg.tags.is_empty() {
        a.push(format!("--advertise-tags={}", cfg.tags.join(",")));
    }
    if let Some(u) = &cfg.login_server {
        a.push(format!("--login-server={u}"));
    }
    if let Some(f) = key_file {
        a.push(format!("--auth-key=file:{f}"));
    }
    a
}

impl TailscaleDriver {
    /// A driver.
    #[must_use]
    pub fn new(paths: &Paths, cli: Arc<dyn TsCli>) -> Self {
        Self {
            serve: super::serve::Serve::new(cli.clone(), &paths.state_dir),
            cli,
            paths: paths.clone(),
            state: Mutex::new(None),
            error: Mutex::new(None),
        }
    }

    /// The reconciler of its `tailscale serve` handlers (decision n94),
    /// which [`Self::clear_serve`] ends.
    #[must_use]
    pub fn serve(&self) -> super::serve::Serve {
        self.serve.clone()
    }

    /// `tailscale version`, if installed.
    pub async fn version(&self) -> Option<String> {
        self.cli.version().await
    }

    /// Joins the tailnet if needed.
    pub async fn apply(
        &self,
        cfg: &TsConfig,
        auth_key: Option<&SecretString>,
    ) -> Result<(), MeshError> {
        let r = self.apply_inner(cfg, auth_key).await;
        *self.error.lock().await = r.as_ref().err().map(ToString::to_string);
        r
    }

    async fn apply_inner(
        &self,
        cfg: &TsConfig,
        auth_key: Option<&SecretString>,
    ) -> Result<(), MeshError> {
        if self.cli.version().await.is_none() {
            return Err(MeshError(
                "tailscale is not installed on this server; install it (see docs/install.md) and \
                 the agent joins the tailnet automatically"
                    .into(),
            ));
        }
        if self.cli.ip4().await?.is_none() {
            let Some(key) = auth_key else {
                return Err(MeshError(
                    "This server needs a Tailscale key to join the private network. Add one in the private network settings."
                        .into(),
                ));
            };
            let dir = self.paths.config_dir.join("identity");
            crate::config::ensure_private_dir(&dir).map_err(|e| MeshError(e.to_string()))?;
            let file = dir.join(".tailscale-auth-key");
            write_private(&file, key.expose().as_bytes()).map_err(|e| MeshError(e.to_string()))?;
            let r = self
                .cli
                .up(&up_args(cfg, Some(&file.display().to_string())))
                .await;
            let _ = std::fs::remove_file(&file);
            r?;
            // Kubeify joined it, so `network down` / uninstall leaves it.
            write_private(&self.joined_marker(), b"kubeify joined the tailnet\n")
                .map_err(|e| MeshError(e.to_string()))?;
            let _ = std::fs::remove_file(left_marker(&self.paths));
            tracing::info!("joined the tailnet");
        }
        *self.state.lock().await = Some(cfg.clone());
        Ok(())
    }

    /// Current state.
    pub async fn status(&self) -> pb::MeshStatus {
        let cfg = self.state.lock().await.clone();
        let mut s = pb::MeshStatus {
            provider: "tailscale".to_owned(),
            interface: TAILSCALE_INTERFACE.to_owned(),
            applied_revision: cfg.as_ref().map_or(0, |c| c.revision),
            error: self.error.lock().await.clone().unwrap_or_default(),
            ..pb::MeshStatus::default()
        };
        match self.cli.ip4().await {
            Ok(Some(ip)) => s.overlay_address = format!("{ip}/32"),
            Ok(None) => {}
            Err(e) => s.error = e.to_string(),
        }
        let ids: std::collections::HashMap<String, String> = cfg
            .iter()
            .flat_map(|c| {
                c.peers
                    .iter()
                    .map(|p| (p.address.to_string(), p.server_id.clone()))
            })
            .collect();
        if let Ok(v) = self.cli.status_json().await
            && let Some(peers) = v.get("Peer").and_then(|p| p.as_object())
        {
            for p in peers.values() {
                let addr = p
                    .get("TailscaleIPs")
                    .and_then(|a| a.as_array())
                    .and_then(|a| a.first())
                    .and_then(|a| a.as_str())
                    .unwrap_or_default();
                let Some(id) = ids.get(addr) else { continue };
                let cur = p
                    .get("CurAddr")
                    .and_then(|c| c.as_str())
                    .unwrap_or_default();
                let relay = p.get("Relay").and_then(|c| c.as_str()).unwrap_or_default();
                let hs = p
                    .get("LastHandshake")
                    .and_then(|h| h.as_str())
                    .and_then(|h| {
                        time::OffsetDateTime::parse(
                            h,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .ok()
                    })
                    .filter(|t| t.year() > 2000);
                s.peers.push(pb::MeshPeerStatus {
                    server_id: id.clone(),
                    public_key: Vec::new(),
                    endpoint: if cur.is_empty() {
                        format!("derp:{relay}")
                    } else {
                        cur.to_owned()
                    },
                    last_handshake: hs.map(|t| prost_types::Timestamp {
                        seconds: t.unix_timestamp(),
                        nanos: 0,
                    }),
                    rx_bytes: p
                        .get("RxBytes")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                    tx_bytes: p
                        .get("TxBytes")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                    relayed: cur.is_empty() && !relay.is_empty(),
                    allowed_ips: vec![format!("{addr}/32")],
                });
            }
        }
        s
    }

    /// Marker: Kubeify ran `tailscale up` on this host (it then also
    /// leaves the tailnet on `network down` / uninstall; a tailnet the
    /// admin joined outside Kubeify is left alone).
    fn joined_marker(&self) -> std::path::PathBuf {
        self.paths.config_dir.join("tailscale-joined")
    }

    /// Leaves the tailnet if Kubeify joined it (decommissioning, `network
    /// down`, uninstall) — also from a process that did not apply the
    /// assignment itself. Returns whether it logged out.
    pub async fn down(&self) -> Result<bool, MeshError> {
        let left = self.leave().await?;
        if left {
            // Kept with the identity (uninstall with data kept): a reinstall
            // sees that the control plane still has this node's old tailnet
            // address and re-keys it, so the node can rejoin.
            write_private(
                &left_marker(&self.paths),
                b"kubeify left the tailnet (network down)\n",
            )
            .map_err(|e| MeshError(e.to_string()))?;
        }
        Ok(left)
    }

    /// Logs out only when the `tailscale-joined` marker exists (written
    /// only after Kubeify itself ran `tailscale up`). Having applied an
    /// assignment is not enough: on a host the administrator joined
    /// before installing Kubeify, the agent applies its assignment
    /// without running `up`, and decommissioning must not log that host
    /// out of the administrator's tailnet.
    async fn leave(&self) -> Result<bool, MeshError> {
        let joined = self.joined_marker().exists();
        let mut out = false;
        if joined && self.cli.version().await.is_some() && self.cli.ip4().await?.is_some() {
            self.cli.logout().await?;
            tracing::info!("left the tailnet");
            out = true;
        }
        let _ = std::fs::remove_file(self.joined_marker());
        *self.state.lock().await = None;
        Ok(out)
    }

    /// Removes Kubeify's `tailscale serve` handlers (decision n94), whoever
    /// joined the tailnet. Returns whether there were any.
    pub async fn clear_serve(&self) -> Result<bool, MeshError> {
        self.serve.clear().await
    }

    /// Leaves the tailnet (decommissioning).
    pub async fn teardown(&self) -> Result<(), MeshError> {
        self.leave().await.map(|_| ())
    }
}

/// Marker: `network down` (uninstall) logged this host out of the tailnet
/// Kubeify had joined. Removed when Kubeify joins again.
#[must_use]
pub fn left_marker(paths: &Paths) -> std::path::PathBuf {
    paths.config_dir.join(TAILSCALE_LEFT_MARKER)
}

/// File name of [`left_marker`] in the agent's configuration directory.
pub const TAILSCALE_LEFT_MARKER: &str = "tailscale-left";

/// A fake `tailscale` for tests.
#[derive(Debug, Default)]
pub struct FakeTailscale {
    /// Calls made (`up` arguments; `["logout"]` for a logout).
    pub calls: std::sync::Mutex<Vec<Vec<String>>>,
    /// The address after `up`.
    pub address: std::sync::Mutex<Option<String>>,
    /// Address to assign on `up`.
    pub assign: String,
    /// What `tailscale serve status --json` shows (changed by the serve
    /// calls the way `tailscaled` does).
    pub serve: std::sync::Mutex<serde_json::Value>,
    /// `tailscale version` instead of the default (`Some("")`: not
    /// installed).
    pub installed: std::sync::Mutex<Option<String>>,
    /// `BackendState` instead of the one the address implies.
    pub backend: std::sync::Mutex<Option<String>>,
    /// The running daemon's version instead of [`Self::installed`]'s.
    pub daemon: std::sync::Mutex<Option<String>>,
    /// `tailscale serve` accepts `--proxy-protocol` but does not store it.
    pub drops_proxy: std::sync::atomic::AtomicBool,
    /// How long `tailscale serve` takes to store a handler.
    pub serve_delay: std::time::Duration,
}

#[async_trait]
impl TsCli for FakeTailscale {
    async fn version(&self) -> Option<String> {
        let set = self.installed.lock().ok().and_then(|v| v.clone());
        Some(set.unwrap_or_else(|| "1.98.1".into())).filter(|v| !v.is_empty())
    }
    async fn ip4(&self) -> Result<Option<String>, MeshError> {
        Ok(self.address.lock().ok().and_then(|a| a.clone()))
    }
    async fn up(&self, args: &[String]) -> Result<(), MeshError> {
        if let Ok(mut c) = self.calls.lock() {
            c.push(args.to_vec());
        }
        if let Ok(mut a) = self.address.lock() {
            *a = Some(self.assign.clone());
        }
        Ok(())
    }
    async fn status_json(&self) -> Result<serde_json::Value, MeshError> {
        Ok(serde_json::json!({"Peer": {}}))
    }
    async fn logout(&self) -> Result<(), MeshError> {
        if let Ok(mut c) = self.calls.lock() {
            c.push(vec!["logout".to_owned()]);
        }
        if let Ok(mut a) = self.address.lock() {
            *a = None;
        }
        Ok(())
    }
    async fn self_json(&self) -> Result<serde_json::Value, MeshError> {
        let ip = self.address.lock().ok().and_then(|a| a.clone());
        let state = self.backend.lock().ok().and_then(|b| b.clone());
        let state = state.unwrap_or_else(|| {
            if ip.is_some() {
                "Running"
            } else {
                "NeedsLogin"
            }
            .to_owned()
        });
        let daemon = self.daemon.lock().ok().and_then(|v| v.clone());
        Ok(serde_json::json!({
            "Version": match daemon {
                Some(v) => Some(v),
                None => self.version().await,
            },
            "BackendState": state,
            "Self": {"DNSName": "node.tail1234.ts.net.",
                     "TailscaleIPs": ip.into_iter().collect::<Vec<_>>()},
        }))
    }
    async fn serve_json(&self) -> Result<serde_json::Value, MeshError> {
        Ok(self.serve.lock().map(|s| s.clone()).unwrap_or_default())
    }
    async fn serve_tcp(&self, port: u16, target: &str) -> Result<(), MeshError> {
        if let Ok(mut c) = self.calls.lock() {
            c.push(vec!["serve".into(), port.to_string(), target.to_owned()]);
        }
        tokio::time::sleep(self.serve_delay).await;
        let proxy = !self.drops_proxy.load(std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut s) = self.serve.lock() {
            if !s.is_object() {
                *s = serde_json::json!({});
            }
            s["TCP"][port.to_string()] =
                serde_json::json!({"TCPForward": target, "ProxyProtocol": 2});
            if !proxy && let Some(h) = s["TCP"][port.to_string()].as_object_mut() {
                h.remove("ProxyProtocol");
            }
        }
        Ok(())
    }
    async fn serve_off(&self, port: u16) -> Result<(), MeshError> {
        if let Ok(mut c) = self.calls.lock() {
            c.push(vec!["serve-off".into(), port.to_string()]);
        }
        if let Ok(mut s) = self.serve.lock()
            && let Some(t) = s.get_mut("TCP").and_then(|t| t.as_object_mut())
        {
            t.remove(&port.to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> TsConfig {
        TsConfig {
            revision: 3,
            login_server: Some("https://hs.example".into()),
            tags: vec!["tag:kubeify".into()],
            hostname: "kubeify-web-1".into(),
            peers: vec![],
        }
    }

    #[test]
    fn up_arguments_reference_the_key_by_file() {
        let a = up_args(&cfg(), Some("/etc/kubeify-agent/identity/.k"));
        assert!(a.contains(&"--login-server=https://hs.example".to_owned()));
        assert!(a.contains(&"--advertise-tags=tag:kubeify".to_owned()));
        assert!(a.contains(&"--auth-key=file:/etc/kubeify-agent/identity/.k".to_owned()));
        assert!(a.contains(&"--hostname=kubeify-web-1".to_owned()));
    }

    #[tokio::test]
    async fn joins_once_and_reports_the_tailnet_address() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let fake = Arc::new(FakeTailscale {
            assign: "100.64.0.7".into(),
            ..FakeTailscale::default()
        });
        let d = TailscaleDriver::new(&paths, fake.clone());
        // Without a key a fresh node cannot join.
        assert!(d.apply(&cfg(), None).await.is_err());
        let key = SecretString::new("tskey-auth-secret");
        d.apply(&cfg(), Some(&key)).await.unwrap();
        // Already on the tailnet: no second `up`, no key needed.
        d.apply(&cfg(), None).await.unwrap();
        let calls = fake.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].iter().any(|a| a.contains("tskey-auth-secret")));
        // The key file is removed after use.
        assert!(
            !paths
                .config_dir
                .join("identity/.tailscale-auth-key")
                .exists()
        );
        let s = d.status().await;
        assert_eq!(s.overlay_address, "100.64.0.7/32");
        assert_eq!(s.applied_revision, 3);
        assert!(s.error.is_empty());

        // `network down` in another process (no applied state there):
        // Kubeify joined, so it leaves the tailnet.
        let other = TailscaleDriver::new(&paths, fake.clone());
        assert!(other.down().await.unwrap());
        assert!(fake.address.lock().unwrap().is_none());
        assert!(fake.calls.lock().unwrap().iter().any(|c| c == &["logout"]));
        // It says so for a later reinstall, until it joins again.
        assert!(left_marker(&paths).exists());
        d.apply(&cfg(), Some(&key)).await.unwrap();
        assert!(!left_marker(&paths).exists());
    }

    #[tokio::test]
    async fn a_tailnet_joined_outside_kubeify_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let fake = Arc::new(FakeTailscale::default());
        *fake.address.lock().unwrap() = Some("100.64.0.9".into());
        // Already on the tailnet: no `up`, and `down` does not log out.
        let d = TailscaleDriver::new(&paths, fake.clone());
        let other = TailscaleDriver::new(&paths, fake.clone());
        d.apply(&cfg(), None).await.unwrap();
        drop(d);
        assert!(!other.down().await.unwrap());
        assert_eq!(fake.address.lock().unwrap().as_deref(), Some("100.64.0.9"));
    }

    #[tokio::test]
    async fn decommissioning_a_pre_joined_host_does_not_log_it_out() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let fake = Arc::new(FakeTailscale::default());
        *fake.address.lock().unwrap() = Some("100.64.0.9".into());
        // The same process applies an assignment (no `up`: already on the
        // tailnet), then the server is removed.
        let d = TailscaleDriver::new(&paths, fake.clone());
        d.apply(&cfg(), None).await.unwrap();
        d.teardown().await.unwrap();
        assert!(
            !fake.calls.lock().unwrap().iter().any(|c| c == &["logout"]),
            "no logout without the tailscale-joined marker"
        );
        assert_eq!(fake.address.lock().unwrap().as_deref(), Some("100.64.0.9"));

        // A host Kubeify joined is still left on decommission.
        let joined = Arc::new(FakeTailscale {
            assign: "100.64.0.10".into(),
            ..FakeTailscale::default()
        });
        let d = TailscaleDriver::new(&paths, joined.clone());
        let key = SecretString::new("tskey-auth-secret");
        d.apply(&cfg(), Some(&key)).await.unwrap();
        d.teardown().await.unwrap();
        assert!(
            joined
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == &["logout"])
        );
        assert!(joined.address.lock().unwrap().is_none());
    }
}
