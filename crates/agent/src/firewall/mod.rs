//! Host firewall managed by the agent (spec §1, decision D7).
//!
//! - [`plan`]: the policy and its rules per backend (pure, unit-tested).
//! - [`Manager`]: detects the backend and SSH ports, applies the plan
//!   idempotently, records what it added (`/var/lib/kubeify-agent/
//!   firewall.json`) so [`Manager::revert`] restores the host exactly
//!   (nftables: delete Kubeify's own table; ufw/firewalld: delete only the
//!   rules Kubeify added), reports drift, and re-applies when the mesh
//!   peer set changes.
//!
//! **Never locking the admin out.** Interactive applies (`kubeify install`,
//! `kubeify join`, `kubeify-agent firewall apply --confirm-within`) arm a
//! revert timer first (a transient systemd timer, or a detached process
//! without systemd) that restores the previous policy (or, if there was
//! none, the host's own rules) unless `kubeify-agent firewall confirm`
//! runs in time — e.g. because the SSH session that ran the installer
//! died. SSH ports are detected from `sshd -T`, `sshd_config`, listening
//! `sshd` sockets, socket-activated sshd (`ssh.socket` / `sshd.socket`:
//! `systemctl show -p Listen` and the units' `ListenStream=`) and the
//! current `SSH_CONNECTION`, and always allowed. Once an apply is confirmed
//! its SSH ports are stored in `agent.toml` (`firewall.confirmed_ssh_ports`)
//! and every later apply — mesh changes, the boot-time re-apply — keeps
//! them (and the ports of the last applied policy), even when detection
//! finds less (no `SSH_CONNECTION` in a service, sshd not running yet).

pub mod plan;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

pub use self::plan::{Backend, MeshInputs, Policy};
use crate::config::{Paths, write_private};

/// Unit name of the revert timer.
pub const REVERT_UNIT: &str = "kubeify-firewall-revert";

/// Firewall failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FirewallError {
    /// A host command failed (its output).
    #[error("firewall: {0}")]
    Command(String),
    /// No supported firewall front end is installed.
    #[error(
        "firewall: no firewall tool found: install nftables (apt-get install nftables / dnf \
         install nftables)"
    )]
    NoBackend,
    /// The revert timer could not be armed (nothing was applied).
    #[error("firewall: cannot arm the revert timer: {0}")]
    RevertTimer(String),
    /// The state file or `agent.toml` could not be written.
    #[error("firewall: {0}")]
    State(#[from] crate::AgentError),
    /// The state could not be serialized.
    #[error("firewall: {0}")]
    Encode(#[from] serde_json::Error),
}

/// What [`Manager::revert`] reverts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevertMode<'a> {
    /// The unconfirmed apply with this token, if it still is unconfirmed
    /// (the revert timer).
    Token(&'a str),
    /// Whichever apply is unconfirmed (the installer rolling back).
    Pending,
    /// Everything Kubeify applied (uninstall, `firewall revert`).
    All,
}

/// What [`Manager::revert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reverted {
    /// Nothing to revert (already confirmed, or nothing pending).
    Nothing,
    /// The policy applied before the unconfirmed one is back.
    Restored,
    /// Kubeify's rules are gone; the host's own rules are in effect.
    Removed,
}

/// Runs host commands (replaced in tests).
#[async_trait]
pub trait Exec: Send + Sync + std::fmt::Debug {
    /// Runs `argv` with optional stdin; stdout on success, stderr on failure.
    async fn run(&self, argv: &[String], stdin: Option<&[u8]>) -> Result<String, String>;
    /// Whether `prog` is on `PATH`.
    fn which(&self, prog: &str) -> bool;
    /// Reads a file.
    fn read(&self, path: &str) -> Option<String>;
    /// An environment variable.
    fn env(&self, key: &str) -> Option<String>;
    /// Files in a directory (full paths; empty if it does not exist).
    fn list_dir(&self, dir: &str) -> Vec<String>;
    /// Bridge interfaces of Docker's bridge networks (via the Docker API on
    /// `socket`); `None` when Docker cannot be asked.
    async fn docker_bridges(&self, socket: &str) -> Option<BTreeSet<String>>;
}

/// The real host.
#[derive(Debug, Clone, Default)]
pub struct HostExec;

#[async_trait]
impl Exec for HostExec {
    async fn run(&self, argv: &[String], stdin: Option<&[u8]>) -> Result<String, String> {
        use tokio::io::AsyncWriteExt;
        let (prog, args) = argv.split_first().ok_or("empty command")?;
        let mut child = tokio::process::Command::new(prog)
            .args(args)
            .stdin(if stdin.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("cannot run {prog}: {e}"))?;
        if let (Some(d), Some(mut si)) = (stdin, child.stdin.take()) {
            si.write_all(d).await.map_err(|e| e.to_string())?;
            drop(si);
        }
        let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "`{}` failed: {}{}",
                plan::shell_join(argv),
                String::from_utf8_lossy(&out.stderr).trim(),
                String::from_utf8_lossy(&out.stdout).trim()
            ))
        }
    }

    fn which(&self, prog: &str) -> bool {
        std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file()))
            || ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
                .iter()
                .any(|d| std::path::Path::new(d).join(prog).is_file())
    }

    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn env(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }

    fn list_dir(&self, dir: &str) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.path().display().to_string())
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    async fn docker_bridges(&self, socket: &str) -> Option<BTreeSet<String>> {
        if !std::path::Path::new(socket).exists() {
            return None;
        }
        let client =
            bollard::Docker::connect_with_unix(socket, 10, bollard::API_DEFAULT_VERSION).ok()?;
        let opts = bollard::query_parameters::ListNetworksOptions {
            filters: Some([("driver".to_owned(), vec!["bridge".to_owned()])].into()),
        };
        let nets = tokio::time::timeout(Duration::from_secs(10), client.list_networks(Some(opts)))
            .await
            .ok()?
            .ok()?;
        Some(
            nets.iter()
                .filter(|n| n.driver.as_deref() == Some("bridge"))
                .filter_map(|n| {
                    plan::docker_bridge_name(
                        n.id.as_deref().unwrap_or_default(),
                        &n.options.clone().unwrap_or_default(),
                    )
                })
                .collect(),
        )
    }
}

/// Local firewall settings (`agent.toml`, `[firewall]`), written by the
/// installer / `kubeify join` after the admin agreed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Kubeify manages the firewall on this host.
    #[serde(default)]
    pub managed: bool,
    /// Public TCP ports (Traefik 80/443, bootstrap and join ports,
    /// explicitly published ports).
    #[serde(default)]
    pub public_tcp: Vec<u16>,
    /// Public UDP ports.
    #[serde(default)]
    pub public_udp: Vec<u16>,
    /// SSH ports in addition to the detected ones.
    #[serde(default)]
    pub ssh_ports: Vec<u16>,
    /// SSH ports of confirmed applies (detected ones included, e.g. the
    /// port the installer's SSH session used). Every later apply keeps
    /// them; remove one here by hand if sshd no longer listens on it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_ssh_ports: Vec<u16>,
    /// Force a backend (`nftables`, `ufw`, `firewalld`); default: detect.
    #[serde(default)]
    pub backend: Option<String>,
}

/// What was applied (`firewall.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Applied {
    backend: Option<Backend>,
    policy: Option<Policy>,
    ruleset: String,
    applied_at: Option<i64>,
    /// `nft list table inet kubeify` right after applying (drift baseline).
    baseline: String,
    /// ufw rules / firewalld changes Kubeify added (exact arguments).
    added: Vec<Vec<String>>,
    /// Kubeify's nft table exists (nftables backend or forward table).
    table: bool,
    /// An unconfirmed apply's token (revert timer armed).
    pending: Option<String>,
    /// What was applied before the unconfirmed apply (restored by the
    /// revert timer); `None` = Kubeify managed nothing before.
    #[serde(default)]
    previous: Option<Box<Applied>>,
}

/// A plan ready to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Backend.
    pub backend: Backend,
    /// Policy.
    pub policy: Policy,
    /// The rule set, as text.
    pub ruleset: String,
    /// Notes for the admin (fallbacks, missing tools).
    pub notes: Vec<String>,
}

/// The firewall manager.
#[derive(Debug)]
pub struct Manager {
    exec: Arc<dyn Exec>,
    paths: Paths,
    state_file: PathBuf,
    settings: Mutex<Settings>,
    /// Settings were given explicitly ([`Manager::set_settings`]): do not
    /// re-read `agent.toml`.
    pinned: std::sync::atomic::AtomicBool,
    lock: Mutex<()>,
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

/// `nft list` output without counters and blank lines (drift comparison).
#[must_use]
pub fn normalize_listing(t: &str) -> String {
    t.lines()
        .map(|l| {
            let mut out = Vec::new();
            let mut w = l.split_whitespace().peekable();
            while let Some(x) = w.next() {
                if x == "counter" && w.peek() == Some(&"packets") {
                    // counter packets N bytes M
                    for _ in 0..4 {
                        w.next();
                    }
                    out.push("counter");
                    continue;
                }
                out.push(x);
            }
            out.join(" ")
        })
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

impl Manager {
    /// A manager for this host.
    #[must_use]
    pub fn new(paths: &Paths, exec: Arc<dyn Exec>, settings: Settings) -> Self {
        Self {
            exec,
            paths: paths.clone(),
            state_file: paths.state_dir.join("firewall.json"),
            settings: Mutex::new(settings),
            pinned: std::sync::atomic::AtomicBool::new(false),
            lock: Mutex::new(()),
        }
    }

    /// Current settings: `agent.toml` when it exists (the CLI may have
    /// changed them while the agent runs), else the ones given.
    pub async fn settings(&self) -> Settings {
        let mut s = self.settings.lock().await;
        if !self.pinned.load(std::sync::atomic::Ordering::Relaxed)
            && let Ok(c) = crate::config::AgentConfig::load(&self.paths)
        {
            *s = c.firewall;
        }
        s.clone()
    }

    /// Replaces the settings (in memory; the caller persists them).
    pub async fn set_settings(&self, s: Settings) {
        *self.settings.lock().await = s;
        self.pinned
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn load(&self) -> Applied {
        std::fs::read(&self.state_file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, a: &Applied) -> Result<(), FirewallError> {
        if let Some(d) = self.state_file.parent() {
            crate::config::ensure_private_dir(d)?;
        }
        let b = serde_json::to_vec_pretty(a)?;
        Ok(write_private(&self.state_file, &b)?)
    }

    /// Adds `ports` to `firewall.confirmed_ssh_ports` in `agent.toml` (and
    /// the in-memory settings).
    fn persist_confirmed_ssh(&self, ports: &BTreeSet<u16>) -> Result<(), FirewallError> {
        let Ok(mut c) = crate::config::AgentConfig::load(&self.paths) else {
            return Ok(());
        };
        let mut all: BTreeSet<u16> = c.firewall.confirmed_ssh_ports.iter().copied().collect();
        let before = all.len();
        all.extend(ports.iter().copied().filter(|p| *p != 0));
        if all.len() == before {
            return Ok(());
        }
        c.firewall.confirmed_ssh_ports = all.into_iter().collect();
        c.save(&self.paths)?;
        if let Ok(mut s) = self.settings.try_lock() {
            s.confirmed_ssh_ports
                .clone_from(&c.firewall.confirmed_ssh_ports);
        }
        tracing::info!(ports = ?c.firewall.confirmed_ssh_ports, "stored the confirmed SSH ports");
        Ok(())
    }

    /// The active firewall front end.
    pub async fn detect_backend(&self) -> Result<Backend, FirewallError> {
        if let Some(b) = self
            .settings()
            .await
            .backend
            .as_deref()
            .and_then(Backend::parse)
        {
            return Ok(b);
        }
        if self.exec.which("ufw")
            && self
                .exec
                .run(&s(&["ufw", "status"]), None)
                .await
                .is_ok_and(|o| o.contains("Status: active"))
        {
            return Ok(Backend::Ufw);
        }
        if self.exec.which("firewall-cmd")
            && self
                .exec
                .run(&s(&["firewall-cmd", "--state"]), None)
                .await
                .is_ok_and(|o| o.trim() == "running")
        {
            return Ok(Backend::Firewalld);
        }
        if self.exec.which("nft") {
            return Ok(Backend::Nftables);
        }
        Err(FirewallError::NoBackend)
    }

    /// SSH ports to keep open: detected, configured, confirmed earlier and
    /// (for the service) those of the last applied policy, so a background
    /// re-apply never drops one.
    pub async fn ssh_ports(&self) -> BTreeSet<u16> {
        let settings = self.settings().await;
        let mut out: BTreeSet<u16> = settings.ssh_ports.iter().copied().collect();
        out.extend(settings.confirmed_ssh_ports.iter().copied());
        // The service never drops a port it applied before; an explicit
        // apply by the admin (`kubeify-agent firewall apply`, settings given)
        // starts from agent.toml and what is detected now.
        if !self.pinned.load(std::sync::atomic::Ordering::Relaxed)
            && let Some(p) = self.load().policy
        {
            out.extend(p.ssh_ports);
        }
        if let Ok(t) = self.exec.run(&s(&["sshd", "-T"]), None).await {
            out.extend(plan::ssh_ports_from_sshd_t(&t));
        } else {
            if let Some(t) = self.exec.read("/etc/ssh/sshd_config") {
                out.extend(plan::ssh_ports_from_config(&t));
            }
            for f in self.exec.list_dir("/etc/ssh/sshd_config.d") {
                if let Some(t) = self.exec.read(&f) {
                    out.extend(plan::ssh_ports_from_config(&t));
                }
            }
        }
        if let Ok(t) = self.exec.run(&s(&["ss", "-Hltnp"]), None).await {
            out.extend(plan::ssh_ports_from_ss(&t));
        }
        out.extend(self.socket_activated_ssh_ports().await);
        if let Some(p) = self
            .exec
            .env("SSH_CONNECTION")
            .and_then(|v| plan::ssh_port_from_connection(&v))
        {
            out.insert(p);
        }
        out.remove(&0);
        if out.is_empty() {
            out.insert(22);
        }
        out
    }

    /// Ports of a socket-activated sshd: what systemd listens on for
    /// `ssh.socket` / `sshd.socket`, and the units' `ListenStream=` (unit
    /// files, drop-ins and the sshd socket generator's output).
    async fn socket_activated_ssh_ports(&self) -> BTreeSet<u16> {
        let mut out = BTreeSet::new();
        for unit in ["ssh.socket", "sshd.socket"] {
            if let Ok(t) = self
                .exec
                .run(
                    &s(&["systemctl", "show", "-p", "Listen", "--value", unit]),
                    None,
                )
                .await
            {
                out.extend(plan::ssh_ports_from_socket_listen(&t));
            }
            for dir in [
                "/etc/systemd/system",
                "/run/systemd/system",
                "/run/systemd/generator",
                "/usr/local/lib/systemd/system",
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
            ] {
                if let Some(t) = self.exec.read(&format!("{dir}/{unit}")) {
                    out.extend(plan::ssh_ports_from_socket_unit(&t));
                }
                for f in self.exec.list_dir(&format!("{dir}/{unit}.d")) {
                    if f.ends_with(".conf")
                        && let Some(t) = self.exec.read(&f)
                    {
                        out.extend(plan::ssh_ports_from_socket_unit(&t));
                    }
                }
            }
        }
        out
    }

    /// Docker's bridge interfaces: asked from Docker, else the ones of the
    /// last applied policy (Docker not running yet at boot).
    async fn bridges(&self) -> BTreeSet<String> {
        let socket = crate::config::AgentConfig::load(&self.paths)
            .map_or_else(|_| "/var/run/docker.sock".to_owned(), |c| c.docker_socket);
        let mut out = match self.exec.docker_bridges(&socket).await {
            Some(b) => b,
            None => self.load().policy.map(|p| p.bridges).unwrap_or_default(),
        };
        out.insert(plan::DOCKER0.to_owned());
        out
    }

    /// Builds the plan for the current settings and mesh.
    pub async fn plan(&self, mesh: &MeshInputs) -> Result<Plan, FirewallError> {
        let backend = self.detect_backend().await?;
        let settings = self.settings().await;
        let policy = Policy {
            ssh_ports: self.ssh_ports().await,
            public_tcp: settings.public_tcp.iter().copied().collect(),
            public_udp: settings.public_udp.iter().copied().collect(),
            mesh: mesh.clone(),
            bridges: self.bridges().await,
        }
        .normalized();
        let mut notes = Vec::new();
        if backend != Backend::Nftables && !self.exec.which("nft") {
            notes.push(
                "nft is not installed: Docker-published ports are not governed by the policy \
                 (install nftables)"
                    .to_owned(),
            );
        }
        if policy.mesh.wg_open {
            notes.push(format!(
                "a mesh peer has no known public address, so the WireGuard port is open to \
                 everyone (rate limited to {})",
                plan::WG_OPEN_RATE
            ));
        }
        Ok(Plan {
            backend,
            ruleset: policy.describe(backend),
            policy,
            notes,
        })
    }

    async fn nft_apply(&self, table: &str) -> Result<String, FirewallError> {
        let script = Policy::nft_script(table);
        self.exec
            .run(&s(&["nft", "-f", "-"]), Some(script.as_bytes()))
            .await
            .map_err(FirewallError::Command)?;
        self.exec
            .run(&s(&["nft", "list", "table", "inet", plan::TABLE]), None)
            .await
            .map_err(FirewallError::Command)
    }

    /// Applies `plan`. With `revert_after`, a timer restores the previous
    /// state unless [`Self::confirm`] is called in time; the returned token
    /// identifies that apply. Without it the apply counts as confirmed
    /// (its SSH ports are stored, see the module docs).
    pub async fn apply(
        &self,
        plan: &Plan,
        revert_after: Option<Duration>,
    ) -> Result<Option<String>, FirewallError> {
        let _g = self.lock.lock().await;
        let mut st = self.load();
        if revert_after.is_some() {
            // What the revert timer restores: the last confirmed state.
            st.previous = if st.pending.is_some() {
                st.previous.take()
            } else if st.backend.is_some() {
                let mut prev = st.clone();
                prev.previous = None;
                prev.pending = None;
                Some(Box::new(prev))
            } else {
                None
            };
        }
        // Switching backends: undo the old one first.
        if st.backend.is_some_and(|b| b != plan.backend) {
            self.undo(&mut st).await?;
        }
        let token = match revert_after {
            Some(after) => {
                let t = uuid::Uuid::now_v7().to_string();
                self.arm_revert(after, &t).await?;
                st.pending = Some(t.clone());
                self.save(&st)?;
                Some(t)
            }
            None => None,
        };
        let r = self.apply_rules(plan, &mut st).await;
        st.backend = Some(plan.backend);
        st.policy = Some(plan.policy.clone());
        st.ruleset.clone_from(&plan.ruleset);
        st.applied_at = Some(now_unix());
        self.save(&st)?;
        r?;
        if token.is_none() && st.pending.is_none() {
            self.persist_confirmed_ssh(&plan.policy.ssh_ports)?;
        }
        Ok(token)
    }

    async fn apply_rules(&self, plan: &Plan, st: &mut Applied) -> Result<(), FirewallError> {
        match plan.backend {
            Backend::Nftables => {
                st.baseline = self.nft_apply(&plan.policy.nft_table()).await?;
                st.table = true;
            }
            Backend::Ufw => {
                let wanted = plan.policy.ufw_rules();
                // Remove rules Kubeify added that the policy no longer has.
                let stale: Vec<Vec<String>> = st
                    .added
                    .iter()
                    .filter(|r| !wanted.contains(r))
                    .cloned()
                    .collect();
                for r in stale {
                    self.ufw_delete(&r).await;
                    st.added.retain(|x| x != &r);
                }
                for r in wanted {
                    if st.added.contains(&r) {
                        continue;
                    }
                    let mut argv = vec!["ufw".to_owned()];
                    argv.extend(r.iter().cloned());
                    let out = self
                        .exec
                        .run(&argv, None)
                        .await
                        .map_err(FirewallError::Command)?;
                    // Rules the admin already had are not ours to remove later.
                    if !out.contains("Skipping") {
                        st.added.push(r);
                    }
                }
                self.forward_table(plan, st).await?;
                st.baseline = self.ufw_listing().await;
            }
            Backend::Firewalld => {
                let wanted = plan.policy.firewalld_rules();
                let stale: Vec<Vec<String>> = st
                    .added
                    .iter()
                    .filter(|r| !wanted.contains(r))
                    .cloned()
                    .collect();
                for r in stale {
                    let _ = self.firewalld(&r, false).await;
                    st.added.retain(|x| x != &r);
                }
                for r in wanted {
                    if st.added.contains(&r) {
                        continue;
                    }
                    if self.firewalld_query(&r).await {
                        continue;
                    }
                    self.firewalld(&r, true).await?;
                    st.added.push(r);
                }
                self.exec
                    .run(&s(&["firewall-cmd", "--reload"]), None)
                    .await
                    .map_err(FirewallError::Command)?;
                self.forward_table(plan, st).await?;
                st.baseline = self
                    .exec
                    .run(&s(&["firewall-cmd", "--list-all"]), None)
                    .await
                    .unwrap_or_default();
            }
        }
        Ok(())
    }

    async fn forward_table(&self, plan: &Plan, st: &mut Applied) -> Result<(), FirewallError> {
        if self.exec.which("nft") {
            self.nft_apply(&plan.policy.nft_forward_table()).await?;
            st.table = true;
        }
        Ok(())
    }

    async fn ufw_listing(&self) -> String {
        self.exec
            .run(&s(&["ufw", "show", "added"]), None)
            .await
            .map(|o| {
                o.lines()
                    .filter(|l| l.contains("kubeify"))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }

    async fn ufw_delete(&self, rule: &[String]) {
        // `ufw delete <rule>` matches the rule without its comment.
        let spec: Vec<String> = match rule.iter().position(|a| a == "comment") {
            Some(i) => rule[..i].to_vec(),
            None => rule.to_vec(),
        };
        let mut argv = s(&["ufw", "--force", "delete"]);
        argv.extend(spec);
        if let Err(e) = self.exec.run(&argv, None).await {
            tracing::warn!(error = %e, "cannot delete a ufw rule");
        }
    }

    async fn firewalld(&self, change: &[String], add: bool) -> Result<(), FirewallError> {
        let mut argv = s(&["firewall-cmd", "--permanent"]);
        for a in change {
            argv.push(if add {
                a.clone()
            } else {
                a.replacen("--add-", "--remove-", 1)
            });
        }
        self.exec
            .run(&argv, None)
            .await
            .map(|_| ())
            .map_err(FirewallError::Command)
    }

    async fn firewalld_query(&self, change: &[String]) -> bool {
        let mut argv = s(&["firewall-cmd", "--permanent"]);
        for a in change {
            argv.push(a.replacen("--add-", "--query-", 1));
        }
        self.exec
            .run(&argv, None)
            .await
            .is_ok_and(|o| o.trim() == "yes")
    }

    async fn arm_revert(&self, after: Duration, token: &str) -> Result<(), FirewallError> {
        let exe = std::env::current_exe().map_or_else(
            |_| "/usr/local/bin/kubeify-agent".to_owned(),
            |p| p.display().to_string(),
        );
        let secs = after.as_secs().max(10).to_string();
        let _ = self
            .exec
            .run(
                &s(&["systemctl", "stop", &format!("{REVERT_UNIT}.timer")]),
                None,
            )
            .await;
        let _ = self
            .exec
            .run(
                &s(&[
                    "systemctl",
                    "reset-failed",
                    &format!("{REVERT_UNIT}.service"),
                ]),
                None,
            )
            .await;
        let state_dir = self
            .state_file
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let systemd = self
            .exec
            .run(
                &[
                    "systemd-run".to_owned(),
                    format!("--unit={REVERT_UNIT}"),
                    format!("--on-active={secs}"),
                    "--timer-property=AccuracySec=1s".to_owned(),
                    exe.clone(),
                    "--state-dir".to_owned(),
                    state_dir.clone(),
                    "firewall".to_owned(),
                    "revert".to_owned(),
                    "--if-unconfirmed".to_owned(),
                    token.to_owned(),
                ],
                None,
            )
            .await;
        if systemd.is_ok() {
            return Ok(());
        }
        // No systemd: a detached process does the same.
        let script = format!(
            "sleep {secs}; exec '{exe}' --state-dir '{state_dir}' firewall revert --if-unconfirmed {token}"
        );
        self.exec
            .run(&s(&["setsid", "-f", "sh", "-c", &script]), None)
            .await
            .map(|_| ())
            .map_err(FirewallError::RevertTimer)
    }

    /// Confirms the pending apply (disarms the revert timer) and stores its
    /// SSH ports as confirmed.
    pub async fn confirm(&self) -> Result<bool, FirewallError> {
        let _g = self.lock.lock().await;
        let mut st = self.load();
        let had = st.pending.take().is_some();
        st.previous = None;
        self.save(&st)?;
        let _ = self
            .exec
            .run(
                &s(&["systemctl", "stop", &format!("{REVERT_UNIT}.timer")]),
                None,
            )
            .await;
        if let Some(p) = &st.policy {
            self.persist_confirmed_ssh(&p.ssh_ports)?;
        }
        Ok(had)
    }

    /// Reverts (see [`RevertMode`]). An unconfirmed apply is rolled back to
    /// the policy applied before it (with the current mesh inputs and
    /// every SSH port of both), or removed if there was none.
    pub async fn revert(&self, mode: RevertMode<'_>) -> Result<Reverted, FirewallError> {
        let _g = self.lock.lock().await;
        let mut st = self.load();
        match mode {
            RevertMode::Token(t) if st.pending.as_deref() != Some(t) => {
                return Ok(Reverted::Nothing);
            }
            RevertMode::Pending if st.pending.is_none() => return Ok(Reverted::Nothing),
            RevertMode::All => {
                self.undo(&mut st).await?;
                self.save(&Applied::default())?;
                return Ok(Reverted::Removed);
            }
            _ => {}
        }
        let previous = st.previous.take();
        let Some(prev) = previous.filter(|p| p.backend.is_some() && p.policy.is_some()) else {
            self.undo(&mut st).await?;
            self.save(&Applied::default())?;
            return Ok(Reverted::Removed);
        };
        let (Some(backend), Some(mut policy)) = (prev.backend, prev.policy.clone()) else {
            return Ok(Reverted::Nothing);
        };
        if let Some(cur) = &st.policy {
            policy.mesh = cur.mesh.clone();
            policy.ssh_ports.extend(cur.ssh_ports.iter().copied());
            policy.bridges.extend(cur.bridges.iter().cloned());
        }
        let policy = policy.normalized();
        if st.backend.is_some_and(|b| b != backend) {
            self.undo(&mut st).await?;
        }
        let plan = Plan {
            backend,
            ruleset: policy.describe(backend),
            policy,
            notes: Vec::new(),
        };
        let r = self.apply_rules(&plan, &mut st).await;
        st.backend = Some(plan.backend);
        st.policy = Some(plan.policy.clone());
        st.ruleset.clone_from(&plan.ruleset);
        st.applied_at = Some(now_unix());
        st.pending = None;
        self.save(&st)?;
        r?;
        tracing::info!(
            backend = backend.as_str(),
            "restored the previous firewall policy"
        );
        Ok(Reverted::Restored)
    }

    async fn undo(&self, st: &mut Applied) -> Result<(), FirewallError> {
        match st.backend {
            Some(Backend::Ufw) => {
                for r in std::mem::take(&mut st.added) {
                    self.ufw_delete(&r).await;
                }
            }
            Some(Backend::Firewalld) => {
                for r in std::mem::take(&mut st.added) {
                    let _ = self.firewalld(&r, false).await;
                }
                let _ = self.exec.run(&s(&["firewall-cmd", "--reload"]), None).await;
            }
            _ => {}
        }
        if st.table || st.backend == Some(Backend::Nftables) {
            let exists = self
                .exec
                .run(&s(&["nft", "list", "table", "inet", plan::TABLE]), None)
                .await
                .is_ok();
            if exists {
                self.exec
                    .run(&s(&["nft", "delete", "table", "inet", plan::TABLE]), None)
                    .await
                    .map_err(FirewallError::Command)?;
            }
            st.table = false;
        }
        st.backend = None;
        Ok(())
    }

    /// Re-applies after a mesh change when the firewall is managed and the
    /// rules differ.
    pub async fn update_mesh(&self, mesh: &MeshInputs) -> Result<bool, FirewallError> {
        if !self.settings().await.managed {
            return Ok(false);
        }
        let plan = self.plan(mesh).await?;
        let st = self.load();
        if st.backend == Some(plan.backend) && st.policy.as_ref() == Some(&plan.policy) {
            return Ok(false);
        }
        self.apply(&plan, None).await?;
        tracing::info!(
            backend = plan.backend.as_str(),
            "re-applied the firewall after a mesh change"
        );
        Ok(true)
    }

    /// Re-applies with the last mesh inputs if anything else changed (new
    /// Docker networks, sshd ports, settings). Run periodically by the
    /// service.
    pub async fn refresh(&self) -> Result<bool, FirewallError> {
        let mesh = self.last_mesh().unwrap_or_default();
        self.update_mesh(&mesh).await
    }

    /// The last applied mesh inputs.
    #[must_use]
    pub fn last_mesh(&self) -> Option<MeshInputs> {
        self.load().policy.map(|p| p.mesh)
    }

    /// Status for the control plane (with drift detection).
    pub async fn status(&self) -> pb::FirewallStatus {
        let st = self.load();
        let managed = self.settings().await.managed;
        let mut out = pb::FirewallStatus {
            managed,
            backend: st
                .backend
                .map(|b| b.as_str().to_owned())
                .unwrap_or_default(),
            ruleset: st.ruleset.clone(),
            applied_at: st.applied_at.map(|t| prost_types::Timestamp {
                seconds: t,
                nanos: 0,
            }),
            ..pb::FirewallStatus::default()
        };
        let Some(backend) = st.backend else {
            return out;
        };
        let live = match backend {
            Backend::Nftables => self
                .exec
                .run(&s(&["nft", "list", "table", "inet", plan::TABLE]), None)
                .await
                .map_err(|_| "the inet kubeify table is missing".to_owned()),
            Backend::Ufw => Ok(self.ufw_listing().await),
            Backend::Firewalld => {
                self.exec
                    .run(&s(&["firewall-cmd", "--list-all"]), None)
                    .await
            }
        };
        match live {
            Ok(l) if normalize_listing(&l) == normalize_listing(&st.baseline) => {}
            Ok(l) => {
                out.drift = true;
                out.drift_detail = diff_summary(&st.baseline, &l);
            }
            Err(e) => {
                out.drift = true;
                out.drift_detail = e;
            }
        }
        out
    }
}

fn diff_summary(expected: &str, live: &str) -> String {
    let e: BTreeSet<String> = normalize_listing(expected)
        .lines()
        .map(str::to_owned)
        .collect();
    let l: BTreeSet<String> = normalize_listing(live).lines().map(str::to_owned).collect();
    let mut out = Vec::new();
    for x in e.difference(&l).take(20) {
        out.push(format!("- {x}"));
    }
    for x in l.difference(&e).take(20) {
        out.push(format!("+ {x}"));
    }
    out.join("\n")
}

/// A fake host for tests: records commands, simulates nft/ufw state.
#[derive(Debug, Default)]
pub struct FakeExec {
    /// Commands run.
    pub log: std::sync::Mutex<Vec<String>>,
    /// Programs present.
    pub programs: Vec<String>,
    /// `ufw status` reports active.
    pub ufw_active: bool,
    /// Current nft table listing (`None`: no table).
    pub table: std::sync::Mutex<Option<String>>,
    /// Environment.
    pub vars: std::collections::HashMap<String, String>,
    /// `sshd -T` output.
    pub sshd_t: Option<String>,
    /// Files (path → content) for `read` / `list_dir`.
    pub files: std::collections::HashMap<String, String>,
    /// `systemctl show -p Listen --value <unit>` output per unit.
    pub socket_listen: std::collections::HashMap<String, String>,
    /// Docker's bridge interfaces (`None`: Docker unreachable).
    pub bridges: Option<BTreeSet<String>>,
}

#[async_trait]
impl Exec for FakeExec {
    async fn run(&self, argv: &[String], stdin: Option<&[u8]>) -> Result<String, String> {
        let line = argv.join(" ");
        if let Ok(mut l) = self.log.lock() {
            l.push(line.clone());
        }
        match argv
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["ufw", "status"] => Ok(if self.ufw_active {
                "Status: active\n".into()
            } else {
                "Status: inactive\n".into()
            }),
            ["sshd", "-T"] => self.sshd_t.clone().ok_or_else(|| "no sshd".into()),
            ["nft", "-f", "-"] => {
                let script = String::from_utf8_lossy(stdin.unwrap_or_default()).into_owned();
                let table = script
                    .split_once("delete table inet kubeify\n")
                    .map(|(_, t)| t.to_owned())
                    .unwrap_or_default();
                if let Ok(mut t) = self.table.lock() {
                    *t = Some(table);
                }
                Ok(String::new())
            }
            ["nft", "list", "table", "inet", "kubeify"] => self
                .table
                .lock()
                .ok()
                .and_then(|t| t.clone())
                .ok_or_else(|| "No such file or directory".into()),
            ["nft", "delete", "table", "inet", "kubeify"] => {
                if let Ok(mut t) = self.table.lock() {
                    *t = None;
                }
                Ok(String::new())
            }
            ["systemctl", "show", "-p", "Listen", "--value", unit] => {
                Ok(self.socket_listen.get(*unit).cloned().unwrap_or_default())
            }
            ["systemd-run", ..] | ["systemctl", ..] | ["ss", ..] | ["setsid", ..] => {
                Ok(String::new())
            }
            ["ufw", ..] => Ok("Rule added\n".into()),
            _ => Err(format!("unexpected command {line}")),
        }
    }
    fn which(&self, prog: &str) -> bool {
        self.programs.iter().any(|p| p == prog)
    }
    fn read(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }
    fn env(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
    }
    fn list_dir(&self, dir: &str) -> Vec<String> {
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        let mut out: Vec<String> = self
            .files
            .keys()
            .filter(|k| k.starts_with(&prefix) && !k[prefix.len()..].contains('/'))
            .cloned()
            .collect();
        out.sort();
        out
    }
    async fn docker_bridges(&self, _socket: &str) -> Option<BTreeSet<String>> {
        self.bridges.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(dir: &std::path::Path) -> Paths {
        Paths {
            config_dir: dir.join("etc"),
            state_dir: dir.join("var"),
        }
    }

    fn mesh() -> MeshInputs {
        MeshInputs {
            interface: Some("kubeify0".into()),
            wg_port: Some(51820),
            wg_sources: vec!["203.0.113.5".parse().unwrap()],
            wg_open: false,
        }
    }

    fn settings() -> Settings {
        Settings {
            managed: true,
            public_tcp: vec![80, 443, 8443],
            ..Settings::default()
        }
    }

    #[tokio::test]
    async fn nftables_apply_is_idempotent_reports_drift_and_reverts() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            sshd_t: Some("port 2222\n".into()),
            vars: [(
                "SSH_CONNECTION".to_owned(),
                "198.51.100.1 5000 203.0.113.7 22".to_owned(),
            )]
            .into(),
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        assert_eq!(plan.backend, Backend::Nftables);
        // SSH: sshd -T and the current session's port.
        assert_eq!(plan.policy.ssh_ports, [22, 2222].into());
        assert!(plan.ruleset.contains("tcp dport { 22, 2222 } accept"));
        let token = m
            .apply(&plan, Some(Duration::from_secs(120)))
            .await
            .unwrap();
        assert!(token.is_some());
        let log = exec.log.lock().unwrap().join("\n");
        assert!(log.contains("systemd-run --unit=kubeify-firewall-revert --on-active=120"));
        let st = m.status().await;
        assert!(st.managed && !st.drift, "{st:?}");
        assert_eq!(st.backend, "nftables");

        // Same mesh: nothing to do. New peer: re-applied.
        assert!(!m.update_mesh(&mesh()).await.unwrap());
        let mut more = mesh();
        more.wg_sources.push("203.0.113.6".parse().unwrap());
        assert!(m.update_mesh(&more).await.unwrap());
        assert!(
            exec.table
                .lock()
                .unwrap()
                .clone()
                .unwrap()
                .contains("203.0.113.6")
        );

        // Someone edits the table: drift.
        *exec.table.lock().unwrap() = Some("table inet kubeify {\n}\n".into());
        let st = m.status().await;
        assert!(st.drift);
        assert!(st.drift_detail.contains("- "));

        // The revert timer only fires for its own, unconfirmed apply.
        assert_eq!(
            m.revert(RevertMode::Token("other-token")).await.unwrap(),
            Reverted::Nothing
        );
        let t = token.unwrap();
        // Nothing was managed before this apply: the table goes away.
        assert_eq!(
            m.revert(RevertMode::Token(&t)).await.unwrap(),
            Reverted::Removed
        );
        assert!(exec.table.lock().unwrap().is_none(), "table removed");
        assert_eq!(m.status().await.backend, "");
    }

    #[tokio::test]
    async fn confirmation_disarms_the_timer() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        let t = m
            .apply(&plan, Some(Duration::from_secs(60)))
            .await
            .unwrap()
            .unwrap();
        assert!(m.confirm().await.unwrap());
        assert_eq!(
            m.revert(RevertMode::Token(&t)).await.unwrap(),
            Reverted::Nothing,
            "confirmed: the timer does nothing"
        );
        assert!(exec.table.lock().unwrap().is_some());
        // An explicit revert (uninstall) still restores.
        assert_eq!(m.revert(RevertMode::All).await.unwrap(), Reverted::Removed);
        assert!(exec.table.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn ufw_backend_tracks_only_its_own_rules() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["ufw".into(), "nft".into()],
            ufw_active: true,
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        assert_eq!(plan.backend, Backend::Ufw);
        m.apply(&plan, None).await.unwrap();
        let log = exec.log.lock().unwrap().join("\n");
        assert!(log.contains("ufw allow 22/tcp comment kubeify: ssh"));
        assert!(log.contains("ufw allow in on kubeify0"));
        // Docker coexistence through the forward-only table.
        let table = exec.table.lock().unwrap().clone().unwrap();
        assert!(table.contains("chain forward") && !table.contains("chain input"));
        m.revert(RevertMode::All).await.unwrap();
        let log = exec.log.lock().unwrap().join("\n");
        assert!(log.contains("ufw --force delete allow 22/tcp"));
        assert!(exec.table.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn explicit_settings_win_over_agent_toml() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        // agent.toml exists with no public ports (as right after join).
        crate::config::AgentConfig {
            server_id: "s".into(),
            server_name: "n".into(),
            join_address: "cp:443".into(),
            control_endpoints: vec![],
            control_server_name: "control.kubeify.internal".into(),
            ca_fingerprint: String::new(),
            docker_socket: "/var/run/docker.sock".into(),
            mesh_endpoint: None,
            mesh_listen_port: None,
            firewall: Settings::default(),
        }
        .save(&p)
        .unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&p, exec, Settings::default());
        m.set_settings(settings()).await;
        let plan = m.plan(&mesh()).await.unwrap();
        assert!(
            plan.ruleset.contains("tcp dport { 80, 443, 8443 } accept"),
            "{}",
            plan.ruleset
        );
        assert!(
            plan.ruleset
                .contains("ct original proto-dst { 80, 443, 8443 } accept")
        );
        // The service (not pinned) follows agent.toml.
        let svc = Manager::new(
            &p,
            Arc::new(FakeExec {
                programs: vec!["nft".into()],
                ..FakeExec::default()
            }),
            settings(),
        );
        assert!(!svc.settings().await.managed);
    }

    fn agent_toml(p: &Paths) {
        crate::config::AgentConfig {
            server_id: "s".into(),
            server_name: "n".into(),
            join_address: "cp:443".into(),
            control_endpoints: vec![],
            control_server_name: "control.kubeify.internal".into(),
            ca_fingerprint: String::new(),
            docker_socket: "/var/run/docker.sock".into(),
            mesh_endpoint: None,
            mesh_listen_port: None,
            firewall: settings(),
        }
        .save(p)
        .unwrap();
    }

    fn table(exec: &FakeExec) -> String {
        exec.table.lock().unwrap().clone().unwrap_or_default()
    }

    /// The installer applies over SSH on a custom, socket-activated port;
    /// later the service re-applies after a peer change and after a reboot,
    /// where neither SSH_CONNECTION nor any sshd detection is available.
    #[tokio::test]
    async fn confirmed_ssh_ports_survive_later_reapplies() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        agent_toml(&p);
        // Socket-activated sshd on 2200: no sshd -T, no sshd_config; only
        // systemd's listener and the socket unit's drop-in know the port.
        let installer = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            vars: [(
                "SSH_CONNECTION".to_owned(),
                "198.51.100.1 5000 203.0.113.7 2200".to_owned(),
            )]
            .into(),
            socket_listen: [("ssh.socket".to_owned(), "[::]:2200 (Stream)\n".to_owned())].into(),
            files: [(
                "/etc/systemd/system/ssh.socket.d/port.conf".to_owned(),
                "[Socket]\nListenStream=\nListenStream=2200\n".to_owned(),
            )]
            .into(),
            ..FakeExec::default()
        });
        let m = Manager::new(&p, installer.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        assert!(
            plan.policy.ssh_ports.contains(&2200),
            "{:?}",
            plan.policy.ssh_ports
        );
        m.apply(&plan, Some(Duration::from_secs(120)))
            .await
            .unwrap();
        assert!(m.confirm().await.unwrap());
        let cfg = crate::config::AgentConfig::load(&p).unwrap();
        assert!(cfg.firewall.confirmed_ssh_ports.contains(&2200), "{cfg:?}");

        // The service (no SSH_CONNECTION; here even sshd detection fails):
        // a peer change re-applies and keeps 2200.
        let service = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let svc = Manager::new(&p, service.clone(), Settings::default());
        let mut more = mesh();
        more.wg_sources.push("203.0.113.9".parse().unwrap());
        assert!(svc.update_mesh(&more).await.unwrap());
        let t = table(&service);
        assert!(t.contains("203.0.113.9"), "{t}");
        assert!(t.contains("tcp dport { 2200 } accept"), "{t}");

        // A reboot (kubeify-network.service re-applies before sshd and
        // Docker run); even with firewall.json lost, the confirmed ports
        // come from agent.toml.
        std::fs::remove_file(p.state_dir.join("firewall.json")).unwrap();
        let boot = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let after_boot = Manager::new(&p, boot.clone(), Settings::default());
        assert!(after_boot.update_mesh(&mesh()).await.unwrap());
        assert!(table(&boot).contains("2200"), "{}", table(&boot));
    }

    /// The revert timer of a second apply restores the first (confirmed)
    /// policy instead of disabling the firewall.
    #[tokio::test]
    async fn revert_restores_the_previous_policy() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&p, exec.clone(), settings());
        let first = m.plan(&mesh()).await.unwrap();
        m.apply(&first, Some(Duration::from_secs(60)))
            .await
            .unwrap();
        m.confirm().await.unwrap();
        let confirmed = table(&exec);

        // A new apply opening 9000 (unconfirmed), then the timer fires.
        m.set_settings(Settings {
            public_tcp: vec![80, 443, 8443, 9000],
            ..settings()
        })
        .await;
        let second = m.plan(&mesh()).await.unwrap();
        let t = m
            .apply(&second, Some(Duration::from_secs(60)))
            .await
            .unwrap()
            .unwrap();
        assert!(table(&exec).contains("9000"));
        assert_eq!(
            m.revert(RevertMode::Token(&t)).await.unwrap(),
            Reverted::Restored
        );
        assert_eq!(table(&exec), confirmed, "the confirmed policy is back");
        let st = m.status().await;
        assert_eq!(st.backend, "nftables");
        assert!(!st.drift);
        // Rolled back once; nothing pending any more.
        assert_eq!(
            m.revert(RevertMode::Pending).await.unwrap(),
            Reverted::Nothing
        );

        // Two unconfirmed applies in a row: the revert goes back to the
        // last *confirmed* one, not to the first unconfirmed one.
        let a = m
            .apply(&second, Some(Duration::from_secs(60)))
            .await
            .unwrap();
        assert!(a.is_some());
        m.set_settings(Settings {
            public_tcp: vec![80, 443, 8443, 9001],
            ..settings()
        })
        .await;
        let third = m.plan(&mesh()).await.unwrap();
        m.apply(&third, Some(Duration::from_secs(60)))
            .await
            .unwrap();
        assert_eq!(
            m.revert(RevertMode::Pending).await.unwrap(),
            Reverted::Restored
        );
        assert_eq!(table(&exec), confirmed);
    }

    /// Only Docker's own bridges are trusted; when Docker cannot be asked
    /// the last known set is kept.
    #[tokio::test]
    async fn only_docker_bridges_are_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            bridges: Some(["docker0".to_owned(), "br-0123456789ab".to_owned()].into()),
            ..FakeExec::default()
        });
        let m = Manager::new(&p, exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        assert!(
            plan.ruleset
                .contains("iifname { \"br-0123456789ab\", \"docker0\" } accept")
        );
        assert!(!plan.ruleset.contains("br-*"));
        m.apply(&plan, None).await.unwrap();
        // Docker down at boot: the known bridges stay trusted.
        let boot = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m2 = Manager::new(&p, boot, settings());
        let plan = m2.plan(&mesh()).await.unwrap();
        assert!(plan.policy.bridges.contains("br-0123456789ab"));
    }

    #[test]
    fn listing_normalization_ignores_counters() {
        let a = "table inet kubeify {\n\tct status dnat counter packets 3 bytes 180 drop\n}\n";
        let b = "table inet kubeify {\n  ct status dnat counter packets 9 bytes 999 drop\n\n}";
        assert_eq!(normalize_listing(a), normalize_listing(b));
    }
}
