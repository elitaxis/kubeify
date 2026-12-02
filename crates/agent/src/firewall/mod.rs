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
//! without systemd) that restores the previous state unless
//! `kubeify-agent firewall confirm` runs in time — e.g. because the SSH
//! session that ran the installer died. SSH ports are detected from
//! `sshd -T`, `sshd_config`, listening `sshd` sockets and the current
//! `SSH_CONNECTION`, and always allowed.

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
#[error("firewall: {0}")]
pub struct FirewallError(pub String);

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
            crate::config::ensure_private_dir(d).map_err(|e| FirewallError(e.to_string()))?;
        }
        let b = serde_json::to_vec_pretty(a).map_err(|e| FirewallError(e.to_string()))?;
        write_private(&self.state_file, &b).map_err(|e| FirewallError(e.to_string()))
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
        Err(FirewallError(
            "no firewall tool found: install nftables (apt-get install nftables / dnf install \
             nftables)"
                .into(),
        ))
    }

    /// SSH ports to keep open: detected plus configured.
    pub async fn ssh_ports(&self) -> BTreeSet<u16> {
        let mut out: BTreeSet<u16> = self.settings().await.ssh_ports.iter().copied().collect();
        if let Ok(t) = self.exec.run(&s(&["sshd", "-T"]), None).await {
            out.extend(plan::ssh_ports_from_sshd_t(&t));
        } else {
            if let Some(t) = self.exec.read("/etc/ssh/sshd_config") {
                out.extend(plan::ssh_ports_from_config(&t));
            }
            if let Ok(entries) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
                for e in entries.flatten() {
                    if let Some(t) = self.exec.read(&e.path().display().to_string()) {
                        out.extend(plan::ssh_ports_from_config(&t));
                    }
                }
            }
        }
        if let Ok(t) = self.exec.run(&s(&["ss", "-Hltnp"]), None).await {
            out.extend(plan::ssh_ports_from_ss(&t));
        }
        if let Some(p) = self
            .exec
            .env("SSH_CONNECTION")
            .and_then(|v| plan::ssh_port_from_connection(&v))
        {
            out.insert(p);
        }
        if out.is_empty() {
            out.insert(22);
        }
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
            .map_err(FirewallError)?;
        self.exec
            .run(&s(&["nft", "list", "table", "inet", plan::TABLE]), None)
            .await
            .map_err(FirewallError)
    }

    /// Applies `plan`. With `revert_after`, a timer restores the previous
    /// state unless [`Self::confirm`] is called in time; the returned token
    /// identifies that apply.
    pub async fn apply(
        &self,
        plan: &Plan,
        revert_after: Option<Duration>,
    ) -> Result<Option<String>, FirewallError> {
        let _g = self.lock.lock().await;
        let mut st = self.load();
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
                    let out = self.exec.run(&argv, None).await.map_err(FirewallError)?;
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
                    .map_err(FirewallError)?;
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
            .map_err(FirewallError)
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
            .map_err(|e| FirewallError(format!("cannot arm the revert timer: {e}")))
    }

    /// Confirms the pending apply (disarms the revert timer).
    pub async fn confirm(&self) -> Result<bool, FirewallError> {
        let _g = self.lock.lock().await;
        let mut st = self.load();
        let had = st.pending.take().is_some();
        self.save(&st)?;
        let _ = self
            .exec
            .run(
                &s(&["systemctl", "stop", &format!("{REVERT_UNIT}.timer")]),
                None,
            )
            .await;
        Ok(had)
    }

    /// Restores the host to its state before Kubeify. With `only_if`, only
    /// when that apply is still unconfirmed (the revert timer).
    pub async fn revert(&self, only_if: Option<&str>) -> Result<bool, FirewallError> {
        let _g = self.lock.lock().await;
        let mut st = self.load();
        if let Some(t) = only_if
            && st.pending.as_deref() != Some(t)
        {
            return Ok(false);
        }
        self.undo(&mut st).await?;
        self.save(&Applied::default())?;
        Ok(true)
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
                    .map_err(FirewallError)?;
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
    fn read(&self, _path: &str) -> Option<String> {
        None
    }
    fn env(&self, key: &str) -> Option<String> {
        self.vars.get(key).cloned()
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
        assert!(!m.revert(Some("other-token")).await.unwrap());
        let t = token.unwrap();
        assert!(m.revert(Some(&t)).await.unwrap());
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
        assert!(
            !m.revert(Some(&t)).await.unwrap(),
            "confirmed: the timer does nothing"
        );
        assert!(exec.table.lock().unwrap().is_some());
        // An explicit revert (uninstall) still restores.
        assert!(m.revert(None).await.unwrap());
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
        m.revert(None).await.unwrap();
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

    #[test]
    fn listing_normalization_ignores_counters() {
        let a = "table inet kubeify {\n\tct status dnat counter packets 3 bytes 180 drop\n}\n";
        let b = "table inet kubeify {\n  ct status dnat counter packets 9 bytes 999 drop\n\n}";
        assert_eq!(normalize_listing(a), normalize_listing(b));
    }
}
