//! Tailscale-only domains on the host (decision n94): what Tailscale can do
//! here, and the two `tailscale serve` handlers that bring the tailnet's web
//! traffic to the edge.
//!
//! ```text
//!  device ─(tailnet)─▶ 100.x.y.z:443 ─ tailscaled ─(PROXY v2, still encrypted)─▶ 127.0.0.1:8453 ─▶ edge `tailsecure`
//!                      100.x.y.z:80  ─ tailscaled ─(PROXY v2)──────────────────▶ 127.0.0.1:8452 ─▶ edge `tailweb`
//! ```
//!
//! `tailscaled` answers these ports itself, so Docker's NAT never sees the
//! connection and the edge learns the device's address. The handlers exist
//! only while the server has Tailscale-only domains. Kubeify touches nothing
//! else: a handler on 80 or 443 that is not its own, or Funnel on those
//! ports, stays as it is and is reported as a conflict. It never logs in or
//! out for this and never asks for credentials.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kubeify_core::routing::model::{TAIL_WEB_PORT, TAIL_WEBSECURE_PORT};
use kubeify_proto::agent::v1 as pb;
use serde_json::Value;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::MeshError;
use super::tailscale::TsCli;
use crate::docker::edge::{self, TailState};

/// The first Tailscale release whose `serve` sends the PROXY protocol.
pub const MIN_VERSION: (u32, u32) = (1, 92);

/// The tailnet address's ports and the edge's ports they lead to.
pub const PORTS: [(u16, u16); 2] = [(80, TAIL_WEB_PORT), (443, TAIL_WEBSECURE_PORT)];

/// How often Tailscale is looked at while the server has Tailscale-only
/// domains, and while it has none (then also at the start and on every
/// routing change).
const POLL_WANTED: Duration = Duration::from_secs(15);
const POLL_IDLE: Duration = Duration::from_secs(5 * 60);

/// How long the edge keeps going without its Tailscale entrypoints after it
/// failed to start with them: each attempt recreates it.
const EDGE_RETRY: Duration = Duration::from_secs(10 * 60);

/// How long until Tailscale is looked at again.
const fn poll(wanted: bool) -> Duration {
    if wanted { POLL_WANTED } else { POLL_IDLE }
}

/// Wakes [`watch`] (the edge's routing just changed).
static KICK: Notify = Notify::const_new();
/// The last status [`watch`] reached (sent again on every new stream).
static LAST: Mutex<Option<pb::TailscaleStatus>> = Mutex::new(None);

/// Looks at Tailscale now.
pub fn kick() {
    KICK.notify_one();
}

/// The last status reached, if Tailscale was looked at yet.
#[must_use]
pub fn last_status() -> Option<pb::TailscaleStatus> {
    LAST.lock().ok().and_then(|s| s.clone())
}

/// Where the handler of a tailnet port must lead.
#[must_use]
pub fn target(edge_port: u16) -> String {
    format!("{}:{edge_port}", edge::TAIL_HOST)
}

/// What `tailscale serve` does with one of the tailnet address's ports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortUse {
    /// A handler leading to the edge's entrypoint; `Some(false)`: without
    /// the PROXY protocol, or ending TLS (Kubeify's, to be corrected).
    pub ours: Option<bool>,
    /// A handler that leads elsewhere (background or foreground).
    pub foreign: bool,
    /// Funnel is on for the port: the internet reaches it.
    pub funnel: bool,
}

impl PortUse {
    /// Kubeify must leave the port alone.
    #[must_use]
    pub const fn conflict(self) -> bool {
        self.foreign || self.funnel
    }
}

/// Reads `port` out of a serve configuration.
#[must_use]
pub fn port_use(cfg: &Value, port: u16, target: &str) -> PortUse {
    let key = port.to_string();
    let suffix = format!(":{port}");
    let funnel = |c: &Value| {
        c["AllowFunnel"].as_object().is_some_and(|m| {
            m.iter()
                .any(|(hp, on)| hp.ends_with(&suffix) && on.as_bool() == Some(true))
        })
    };
    let mut out = PortUse {
        funnel: funnel(cfg),
        ..PortUse::default()
    };
    if let Some(h) = cfg["TCP"].get(&key).filter(|h| !h.is_null()) {
        if h["TCPForward"].as_str() == Some(target) {
            out.ours = Some(
                h["ProxyProtocol"].as_u64() == Some(2)
                    && h["TerminateTLS"].as_str().is_none_or(str::is_empty),
            );
        } else {
            out.foreign = true;
        }
    }
    // `tailscale serve` without `--bg`: someone's running command, which
    // wins over the background configuration while it runs.
    for fg in cfg["Foreground"].as_object().into_iter().flatten() {
        out.foreign |= fg.1["TCP"].get(&key).is_some_and(|h| !h.is_null());
        out.funnel |= funnel(fg.1);
    }
    out
}

/// Whether a `tailscale version` can send the PROXY protocol.
#[must_use]
pub fn supported(version: &str) -> bool {
    let mut parts = version.trim().trim_start_matches('v').split(['.', '-']);
    let mut n = || parts.next().and_then(|p| p.parse::<u32>().ok());
    match (n(), n()) {
        (Some(major), Some(minor)) => (major, minor) >= MIN_VERSION,
        _ => false,
    }
}

/// Whether every configured handler was removed for good, and the lock that
/// makes removing them the last word: `clear` may run while a reconcile is
/// under way, in this process (decommissioning) or in another
/// (`kubeify-agent network down` next to the running service).
#[derive(Debug)]
struct Gate {
    here: tokio::sync::Mutex<()>,
    closed: AtomicBool,
    /// Holds the file lock and the marker other processes see.
    dir: PathBuf,
}

/// Marker: `network down` removed the handlers. The agent's next start takes
/// it away.
const CLOSED_FILE: &str = "tailscale-serve.closed";
const LOCK_FILE: &str = "tailscale-serve.lock";

/// [`Gate`] held: here, and by a lock on its file.
struct Held<'a> {
    _here: tokio::sync::MutexGuard<'a, ()>,
    _file: Option<std::fs::File>,
}

impl Gate {
    async fn hold(&self) -> Held<'_> {
        let here = self.here.lock().await;
        let _ = std::fs::create_dir_all(&self.dir);
        let path = self.dir.join(LOCK_FILE);
        let locked = tokio::task::spawn_blocking(move || {
            let f = std::fs::File::create(path)?;
            f.lock()?;
            Ok::<_, std::io::Error>(f)
        })
        .await
        .map_err(std::io::Error::other)
        .and_then(|r| r);
        let file = match locked {
            Ok(f) => Some(f),
            Err(e) => {
                // Still safe within this process.
                tracing::warn!(error = %e, "cannot lock Kubeify's `tailscale serve` handlers");
                None
            }
        };
        Held {
            _here: here,
            _file: file,
        }
    }

    fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.dir.join(CLOSED_FILE).exists()
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Err(e) = std::fs::write(self.dir.join(CLOSED_FILE), b"") {
            tracing::warn!(error = %e, "cannot remember that the `tailscale serve` handlers are gone");
        }
    }
}

/// The reconciler of Kubeify's `tailscale serve` handlers.
#[derive(Debug, Clone)]
pub struct Serve {
    cli: Arc<dyn TsCli>,
    gate: Arc<Gate>,
}

impl Serve {
    /// Over `cli`, with its lock and marker in `dir` (the agent's state
    /// directory).
    #[must_use]
    pub fn new(cli: Arc<dyn TsCli>, dir: &Path) -> Self {
        Self {
            cli,
            gate: Arc::new(Gate {
                here: tokio::sync::Mutex::new(()),
                closed: AtomicBool::new(false),
                dir: dir.to_owned(),
            }),
        }
    }

    /// Forgets that `network down` removed the handlers: the agent runs
    /// again, or `network up` turned it on ([`watch`] sees that at once).
    pub fn reopen(&self) {
        let _ = std::fs::remove_file(self.gate.dir.join(CLOSED_FILE));
    }

    /// Ends when `network down` or `network up` in another process changed
    /// [`Self::closed`] from `was` (a look at a file, not at Tailscale).
    async fn turned(&self, was: bool) {
        while self.closed() == was {
            tokio::time::sleep(POLL_WANTED).await;
        }
    }

    /// Whether [`Self::clear`] ended this.
    #[must_use]
    pub fn closed(&self) -> bool {
        self.gate.closed()
    }

    /// Brings the handlers to what the edge offers and says whether the
    /// tailnet reaches Tailscale-only domains here. After [`Self::clear`]
    /// nothing is touched, and it says that they were removed.
    pub async fn reconcile(&self, edge: &TailState) -> pb::TailscaleStatus {
        let _held = self.gate.hold().await;
        self.reconcile_held(edge).await
    }

    async fn reconcile_held(&self, edge: &TailState) -> pb::TailscaleStatus {
        let mut s = pb::TailscaleStatus::default();
        let done = |mut s: pb::TailscaleStatus, state: &str, message: String| {
            s.state = state.to_owned();
            s.message = message;
            s
        };
        let Some(version) = self.cli.version().await else {
            return done(
                s,
                "not_installed",
                "Install Tailscale on this server, then run `tailscale up`.".to_owned(),
            );
        };
        s.version = version.trim().to_owned();
        let me = match self.cli.self_json().await {
            Ok(v) => v,
            Err(e) => {
                return done(
                    s,
                    "logged_out",
                    format!(
                        "Tailscale is installed but doesn’t answer. Check that its service runs. Details: {}",
                        e.0
                    ),
                );
            }
        };
        // What runs is the daemon: an update of the package leaves the old
        // one running until it restarts, and only it sends the PROXY header.
        if let Some(v) = me["Version"].as_str().filter(|v| !v.is_empty()) {
            s.version = v.split('-').next().unwrap_or(v).to_owned();
        }
        s.addresses = me["Self"]["TailscaleIPs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str()?.parse::<std::net::IpAddr>().ok())
            .map(|a| a.to_string())
            .collect();
        s.dns_name = me["Self"]["DNSName"]
            .as_str()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_owned();
        match me["BackendState"].as_str().unwrap_or_default() {
            "Running" if !s.addresses.is_empty() => {}
            "Stopped" => {
                return done(
                    s,
                    "logged_out",
                    "Tailscale is turned off on this server. Run `tailscale up`.".to_owned(),
                );
            }
            "Starting" | "Running" => {
                return done(
                    s,
                    "logged_out",
                    "Tailscale is still connecting on this server.".to_owned(),
                );
            }
            _ => {
                return done(
                    s,
                    "logged_out",
                    "This server isn’t signed in to Tailscale. Run `tailscale up`.".to_owned(),
                );
            }
        }
        if !supported(&s.version) {
            let message = if supported(&version) {
                format!(
                    "Version {} is installed, but {} is still running. Restart it with `systemctl restart tailscaled`.",
                    version.trim(),
                    s.version
                )
            } else {
                format!(
                    "This server runs version {}. Run `tailscale update` on it to get {}.{} or newer.",
                    s.version, MIN_VERSION.0, MIN_VERSION.1
                )
            };
            return done(s, "too_old", message);
        }
        if self.gate.closed() {
            return done(
                s,
                "conflict",
                "Kubeify’s network was turned off on this server with `kubeify-agent network down`, which also ends Tailscale-only domains here. Run `kubeify-agent network up` to turn it on again.".to_owned(),
            );
        }
        match self.handlers(edge).await {
            Ok(None) => done(s, "ready", String::new()),
            Ok(Some(problem)) => done(s, "conflict", problem),
            Err(e) => done(
                s,
                "conflict",
                format!(
                    "Kubeify couldn’t change `tailscale serve`. Details: {}",
                    e.0
                ),
            ),
        }
    }

    /// Applies or removes the handlers. Returns what is in the way.
    async fn handlers(&self, edge: &TailState) -> Result<Option<String>, MeshError> {
        let cfg = self.cli.serve_json().await?;
        let mut wrote = false;
        let mut foreign = Vec::new();
        let mut funnel = Vec::new();
        for (port, to) in PORTS {
            let target = target(to);
            let u = port_use(&cfg, port, &target);
            if !edge.wanted {
                // Only what leads to the edge's entrypoints is Kubeify's.
                if u.ours.is_some() {
                    self.cli.serve_off(port).await?;
                    tracing::info!(port, "removed the `tailscale serve` handler");
                }
            } else if edge.ready && !u.conflict() && u.ours != Some(true) {
                self.cli.serve_tcp(port, &target).await?;
                wrote = true;
                tracing::info!(port, target = %target, "added the `tailscale serve` handler");
            }
            if u.funnel {
                funnel.push(port.to_string());
            } else if u.foreign {
                foreign.push(port.to_string());
            }
        }
        if !funnel.is_empty() {
            return Ok(Some(format!(
                "Tailscale Funnel is on for port {} of this server, so the internet reaches it. Turn it off with `tailscale funnel --https=443 off`, or `tailscale funnel reset` to turn off everything.",
                funnel.join(" and ")
            )));
        }
        if !foreign.is_empty() {
            return Ok(Some(format!(
                "Something else already uses `tailscale serve` on port {} of this server. Move it to another port. `tailscale serve status` shows it.",
                foreign.join(" and ")
            )));
        }
        // Without the PROXY header the edge sees no device address and
        // answers nobody: what Tailscale stored counts, not what was asked.
        if wrote {
            let now = self.cli.serve_json().await?;
            for (port, to) in PORTS {
                let u = port_use(&now, port, &target(to));
                if u.ours != Some(true) || u.conflict() {
                    return Ok(Some(format!(
                        "Tailscale didn’t keep the settings Kubeify needs on port {port} of this server (PROXY protocol). Update Tailscale, restart it with `systemctl restart tailscaled`, then check `tailscale serve status`."
                    )));
                }
            }
        }
        Ok(edge.problem.clone().filter(|_| edge.wanted && !edge.ready))
    }

    /// Removes Kubeify's handlers (decommissioning, uninstall, `network
    /// down`): waits for a reconcile under way, and none after it adds them
    /// back until [`Self::reopen`]. Returns whether there were any.
    pub async fn clear(&self) -> Result<bool, MeshError> {
        let _held = self.gate.hold().await;
        self.gate.close();
        KICK.notify_one();
        if self.cli.version().await.is_none() {
            return Ok(false);
        }
        // No `tailscaled`, no handlers in effect; nothing can be changed.
        let Ok(cfg) = self.cli.serve_json().await else {
            return Ok(false);
        };
        let mut any = false;
        for (port, to) in PORTS {
            if port_use(&cfg, port, &target(to)).ours.is_some() {
                self.cli.serve_off(port).await?;
                any = true;
            }
        }
        Ok(any)
    }
}

/// Keeps the handlers and the control plane's view of Tailscale current
/// until `stop`: right after a routing change ([`kick`]) and on a schedule.
/// `send` gets every status that differs from the one before, `send_edge`
/// the edge's when its Tailscale entrypoints were repaired.
pub async fn watch(
    rt: crate::docker::Runtime,
    serve: Serve,
    send: impl Fn(pb::TailscaleStatus) + Send + 'static,
    send_edge: impl Fn(pb::EdgeRoutingStatus) + Send + 'static,
    stop: CancellationToken,
) {
    serve.reopen();
    let edge_dir = rt.edge_dir();
    let mut edge_retry: Option<tokio::time::Instant> = None;
    loop {
        let mut state = edge::tail_state(&edge_dir);
        if state.wanted
            && !serve.closed()
            && edge_retry.is_none_or(|t| t <= tokio::time::Instant::now())
            && let Ok(docker) = rt.client()
        {
            let checked = edge::tail_check(&docker, &edge_dir, &crate::docker::ops::Quiet).await;
            state = edge::tail_state(&edge_dir);
            edge_retry = match checked {
                Ok(None) => None,
                Ok(Some(status)) => {
                    send_edge(status);
                    (!state.ready).then(|| tokio::time::Instant::now() + EDGE_RETRY)
                }
                Err(e) => {
                    tracing::warn!(error = %e.message, "cannot repair the edge's Tailscale entrypoints");
                    Some(tokio::time::Instant::now() + EDGE_RETRY)
                }
            };
        }
        let closed = serve.closed();
        let status = serve.reconcile(&state).await;
        let changed = LAST.lock().is_ok_and(|mut last| {
            let changed = last.as_ref() != Some(&status);
            *last = Some(status.clone());
            changed
        });
        if changed {
            send(status);
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = KICK.notified() => {}
            () = serve.turned(closed) => {}
            () = tokio::time::sleep(poll(state.wanted)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tailscale::FakeTailscale;
    use super::*;

    fn on() -> TailState {
        TailState {
            wanted: true,
            ready: true,
            problem: None,
        }
    }

    fn fake(serve: Value) -> Arc<FakeTailscale> {
        let f = FakeTailscale::default();
        *f.address.lock().unwrap() = Some("100.64.0.7".into());
        *f.serve.lock().unwrap() = serve;
        Arc::new(f)
    }

    /// The reconciler over `f` and its directory.
    fn serve(f: &Arc<FakeTailscale>) -> (Serve, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (Serve::new(f.clone(), dir.path()), dir)
    }

    fn calls(f: &FakeTailscale) -> Vec<Vec<String>> {
        std::mem::take(&mut *f.calls.lock().unwrap())
    }

    fn ours() -> Value {
        json!({"TCP": {
            "80": {"TCPForward": "127.0.0.1:8452", "ProxyProtocol": 2},
            "443": {"TCPForward": "127.0.0.1:8453", "ProxyProtocol": 2},
        }})
    }

    #[tokio::test]
    async fn missing_handlers_are_added_and_ours_left_alone() {
        let f = fake(Value::Null);
        let (s, _dir) = serve(&f);
        let st = s.reconcile(&on()).await;
        assert_eq!((st.state.as_str(), st.message.as_str()), ("ready", ""));
        assert_eq!(st.addresses, ["100.64.0.7"]);
        assert_eq!(st.dns_name, "node.tail1234.ts.net");
        assert_eq!(
            calls(&f),
            [
                ["serve", "80", "127.0.0.1:8452"],
                ["serve", "443", "127.0.0.1:8453"]
            ]
        );
        assert_eq!(*f.serve.lock().unwrap(), ours());
        // In place: nothing to do. One went missing: only it comes back.
        assert_eq!(s.reconcile(&on()).await.state, "ready");
        assert!(calls(&f).is_empty());
        f.serve.lock().unwrap()["TCP"]
            .as_object_mut()
            .unwrap()
            .remove("443");
        s.reconcile(&on()).await;
        assert_eq!(calls(&f), [["serve", "443", "127.0.0.1:8453"]]);
        // Without the PROXY protocol the edge would see no device address.
        f.serve.lock().unwrap()["TCP"]["80"] = json!({"TCPForward": "127.0.0.1:8452"});
        s.reconcile(&on()).await;
        assert_eq!(calls(&f), [["serve", "80", "127.0.0.1:8452"]]);
    }

    #[tokio::test]
    async fn foreign_handlers_and_funnel_are_never_touched() {
        let web = json!({"TCP": {"443": {"HTTPS": true}},
                         "Web": {"node.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3000"}}}}});
        let f = fake(web.clone());
        let (s, _dir) = serve(&f);
        let st = s.reconcile(&on()).await;
        assert_eq!(st.state, "conflict");
        assert!(st.message.contains("port 443"), "{}", st.message);
        // The free port is still used; the other one is as it was.
        assert_eq!(calls(&f), [["serve", "80", "127.0.0.1:8452"]]);
        assert_eq!(f.serve.lock().unwrap()["TCP"]["443"], web["TCP"]["443"]);
        // Nothing wanted: the foreign one stays, ours goes.
        s.reconcile(&TailState::default()).await;
        assert_eq!(calls(&f), [["serve-off", "80"]]);
        assert_eq!(f.serve.lock().unwrap()["TCP"]["443"], web["TCP"]["443"]);

        // Another forward on the same port, and one of a running command.
        for cfg in [
            json!({"TCP": {"443": {"TCPForward": "127.0.0.1:9999"}}}),
            json!({"Foreground": {"abc": {"TCP": {"443": {"HTTPS": true}}}}}),
        ] {
            let f = fake(cfg.clone());
            let st = serve(&f).0.reconcile(&on()).await;
            assert_eq!(st.state, "conflict", "{cfg}");
            assert!(!calls(&f).iter().any(|c| c[1] == "443"), "{cfg}");
        }

        // Funnel, also over Kubeify's own handler: reported, not changed.
        let mut cfg = ours();
        cfg["AllowFunnel"] =
            json!({"node.tail1234.ts.net:443": true, "node.tail1234.ts.net:80": false});
        let f = fake(cfg.clone());
        let st = serve(&f).0.reconcile(&on()).await;
        assert_eq!(st.state, "conflict");
        assert!(st.message.contains("Funnel"), "{}", st.message);
        assert!(calls(&f).is_empty());
        assert_eq!(*f.serve.lock().unwrap(), cfg);
    }

    #[tokio::test]
    async fn too_old_logged_out_and_missing_are_told_apart() {
        let f = fake(Value::Null);
        let (s, _dir) = serve(&f);
        *f.installed.lock().unwrap() = Some("1.90.8".into());
        let st = s.reconcile(&on()).await;
        assert_eq!(
            (st.state.as_str(), st.version.as_str()),
            ("too_old", "1.90.8")
        );
        assert!(st.message.contains("1.92"), "{}", st.message);
        *f.installed.lock().unwrap() = Some(String::new());
        assert_eq!(s.reconcile(&on()).await.state, "not_installed");
        *f.installed.lock().unwrap() = None;
        *f.backend.lock().unwrap() = Some("Stopped".into());
        assert_eq!(s.reconcile(&on()).await.state, "logged_out");
        *f.backend.lock().unwrap() = None;
        *f.address.lock().unwrap() = None;
        assert_eq!(s.reconcile(&on()).await.state, "logged_out");
        // None of them changed `tailscale serve`.
        assert!(calls(&f).is_empty());
        for (v, ok) in [
            ("1.92.0", true),
            ("1.98.1-t1234", true),
            ("2.0.1", true),
            ("1.91.9", false),
            ("dev", false),
        ] {
            assert_eq!(supported(v), ok, "{v}");
        }
    }

    #[tokio::test]
    async fn an_edge_without_entrypoints_gets_no_handler() {
        let f = fake(Value::Null);
        let (s, _dir) = serve(&f);
        let st = s
            .reconcile(&TailState {
                wanted: true,
                ready: false,
                problem: Some("Port 8453/tcp is busy".into()),
            })
            .await;
        assert_eq!(
            (st.state.as_str(), st.message.as_str()),
            ("conflict", "Port 8453/tcp is busy")
        );
        assert!(calls(&f).is_empty());
    }

    #[tokio::test]
    async fn removal_takes_only_kubeifys_handlers() {
        let mut cfg = ours();
        cfg["TCP"]["22000"] = json!({"TCPForward": "127.0.0.1:22"});
        let f = fake(cfg);
        let (s, _dir) = serve(&f);
        assert!(s.clear().await.unwrap());
        assert_eq!(calls(&f), [["serve-off", "80"], ["serve-off", "443"]]);
        assert_eq!(
            f.serve.lock().unwrap()["TCP"],
            json!({"22000": {"TCPForward": "127.0.0.1:22"}})
        );
        assert!(!s.clear().await.unwrap());
        *f.installed.lock().unwrap() = Some(String::new());
        assert!(!s.clear().await.unwrap());
    }

    /// The daemon that runs counts: an updated package leaves the old one
    /// running, which cannot send the PROXY header.
    #[tokio::test]
    async fn the_running_daemons_version_counts() {
        let f = fake(Value::Null);
        *f.daemon.lock().unwrap() = Some("1.90.8-t1234-g5678".into());
        let (s, _dir) = serve(&f);
        let st = s.reconcile(&on()).await;
        assert_eq!(
            (st.state.as_str(), st.version.as_str()),
            ("too_old", "1.90.8")
        );
        assert!(
            st.message.contains("systemctl restart tailscaled"),
            "{}",
            st.message
        );
        assert!(calls(&f).is_empty());
        *f.daemon.lock().unwrap() = Some("1.98.1-t1234".into());
        assert_eq!(s.reconcile(&on()).await.state, "ready");
    }

    /// `ready` only when Tailscale stored what was asked for.
    #[tokio::test]
    async fn a_handler_without_its_proxy_setting_is_never_ready() {
        let f = fake(Value::Null);
        f.drops_proxy.store(true, Ordering::SeqCst);
        let (s, _dir) = serve(&f);
        for _ in 0..2 {
            let st = s.reconcile(&on()).await;
            assert_eq!(st.state, "conflict");
            assert!(st.message.contains("PROXY"), "{}", st.message);
        }
        f.drops_proxy.store(false, Ordering::SeqCst);
        assert_eq!(s.reconcile(&on()).await.state, "ready");
    }

    /// Removing the handlers has the last word over a reconcile under way:
    /// in this process, and from another one (`network down`).
    #[tokio::test]
    async fn a_teardown_outlasts_a_reconcile_under_way() {
        for other_process in [false, true] {
            let f = Arc::new(FakeTailscale {
                address: Mutex::new(Some("100.64.0.7".into())),
                serve_delay: Duration::from_millis(200),
                ..FakeTailscale::default()
            });
            let (s, dir) = serve(&f);
            let running = tokio::spawn({
                let s = s.clone();
                async move { s.reconcile(&on()).await }
            });
            while f.calls.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // The first handler is being stored now.
            let teardown = if other_process {
                Serve::new(f.clone(), dir.path())
            } else {
                s.clone()
            };
            teardown.clear().await.unwrap();
            assert_eq!(running.await.unwrap().state, "ready");
            assert_eq!(f.serve.lock().unwrap()["TCP"], json!({}));
            // Nor does a later one add them back, or say that all is well.
            let st = s.reconcile(&on()).await;
            assert_eq!(st.state, "conflict");
            assert!(st.message.contains("network up"), "{}", st.message);
            assert_eq!(st.addresses, ["100.64.0.7"]);
            assert_eq!(f.serve.lock().unwrap()["TCP"], json!({}));
            // Until `network up`, or the agent's next start. A decommissioned
            // agent itself never resumes.
            Serve::new(f.clone(), dir.path()).reopen();
            let st = s.reconcile(&on()).await;
            assert_eq!(st.state, if other_process { "ready" } else { "conflict" });
        }
    }

    /// The running agent notices `network down` and `network up` of another
    /// process without waiting for its next look at Tailscale.
    #[tokio::test(start_paused = true)]
    async fn the_running_agent_notices_network_down_and_up() {
        let f = fake(ours());
        let (s, dir) = serve(&f);
        let other = Serve::new(f.clone(), dir.path());
        std::fs::write(dir.path().join(CLOSED_FILE), b"").unwrap();
        tokio::time::timeout(Duration::from_secs(20), s.turned(false))
            .await
            .expect("network down");
        other.reopen();
        tokio::time::timeout(Duration::from_secs(20), s.turned(true))
            .await
            .expect("network up");
        assert!(
            tokio::time::timeout(Duration::from_secs(60), s.turned(false))
                .await
                .is_err()
        );
    }

    #[test]
    fn tailscale_is_looked_at_rarely_without_private_domains() {
        assert_eq!(poll(true), Duration::from_secs(15));
        assert_eq!(poll(false), Duration::from_secs(300));
    }
}
