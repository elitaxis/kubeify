//! Host firewall managed by the agent (spec §1, decision D7).
//!
//! - [`plan`]: the policy and its rules per backend (pure, unit-tested).
//! - [`Manager`]: detects the backend and SSH ports, applies the plan
//!   idempotently, records what it added (`/var/lib/kubeify-agent/
//!   firewall.json`) so [`Manager::revert`] restores the host exactly
//!   (nftables: delete Kubeify's own table; ufw/firewalld: delete only the
//!   rules Kubeify added), reports drift, and re-applies when the mesh
//!   peer set changes. A failed apply is **not** recorded as applied: the
//!   previous policy stays the reference, the error is kept (`last_error`,
//!   reported to the control plane) and the next refresh retries.
//!
//! **Default deny.** The nftables backend drops everything not allowed. ufw
//! and firewalld only add allow rules, so the policy holds only if their
//! default rejects: ufw's default incoming policy must be `deny`/`reject`
//! (the installer asks to set it — `firewall apply --ufw-default-deny`;
//! otherwise the apply is refused), and firewalld's default zone must not
//! accept everything (`trusted` or target `ACCEPT` is refused). Docker-
//! published ports bypass both (they are DNATed before ufw/firewalld see
//! them), so the `forward` table needs `nft`: without it the apply is
//! refused instead of silently leaving those ports open.
//!
//! **Never locking the admin out.** Interactive applies (`kubeify install`,
//! `kubeify join`, `kubeify-agent firewall apply --confirm-within`) arm a
//! revert timer first (a transient systemd timer, or a detached process
//! without systemd) that restores the previous policy (or, if there was
//! none, the host's own rules) unless `kubeify-agent firewall confirm`
//! runs in time — e.g. because the SSH session that ran the installer
//! died. The timer is transient (gone after a reboot) and the detached
//! process can die, so the agent never relies on it alone: the pending
//! apply's deadline is recorded, and at start-up, in `network up` (boot)
//! and on every refresh ([`Manager::settle_pending`]) an overdue pending
//! apply is reverted and one whose timer is gone is re-armed for the time
//! left. SSH ports are detected from `sshd -T`, `sshd_config`, listening
//! `sshd` sockets, socket-activated sshd (`ssh.socket` / `sshd.socket`:
//! `systemctl show -p Listen` and the units' `ListenStream=`) and the
//! current `SSH_CONNECTION`, and always allowed. Once an apply is confirmed
//! its SSH ports are stored in `agent.toml` (`firewall.confirmed_ssh_ports`)
//! and every later apply — mesh changes, the boot-time re-apply — keeps
//! them (and the ports of the last applied policy), even when detection
//! finds less (no `SSH_CONNECTION` in a service, sshd not running yet).

pub mod plan;
/// When the service re-checks the policy.
pub mod watch;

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

/// Unit name prefix of the revert timers (one per unconfirmed apply:
/// [`revert_unit`]).
pub const REVERT_UNIT: &str = "kubeify-firewall-revert";

/// The transient unit of `token`'s revert timer. Per apply, so a stale
/// timer of an earlier apply can never pass for a newer pending apply's
/// (F4).
#[must_use]
pub fn revert_unit(token: &str) -> String {
    let safe: String = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(64)
        .collect();
    format!("{REVERT_UNIT}-{safe}")
}

/// Shortest revert timer.
const MIN_REVERT_SECS: u64 = 10;
/// How long after its deadline a pending apply is left to its own revert
/// timer before [`Manager::settle_pending`] reverts it (no race with a
/// timer that fires right now).
pub const PENDING_GRACE_SECS: i64 = 30;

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
    /// ufw/firewalld is active but `nft` is missing: Docker-published
    /// ports could not be governed.
    #[error(
        "firewall: {0} is active, but nft is not installed: Docker-published ports bypass {0} \
         and are only governed by Kubeify's nftables forward rules. Install nftables (apt-get \
         install nftables / dnf install nftables) and apply again"
    )]
    NftRequired(&'static str),
    /// ufw's default incoming policy lets everything in.
    #[error(
        "firewall: ufw's default incoming policy is '{0}', so everything not explicitly blocked \
         stays reachable; let Kubeify set it to deny (kubeify-agent firewall apply \
         --ufw-default-deny, or answer yes in the installer) or run `ufw default deny incoming`"
    )]
    UfwDefaultAllows(String),
    /// firewalld's default zone accepts everything.
    #[error(
        "firewall: firewalld's default zone '{0}' accepts all traffic, so the policy would not \
         block anything; choose a restrictive default zone (firewall-cmd \
         --set-default-zone=public) and apply again"
    )]
    FirewalldZoneAccepts(String),
    /// The front end's default policy could not be read, so whether the
    /// policy would hold cannot be checked: refuse (fail closed); the next
    /// refresh retries.
    #[error(
        "firewall: cannot read the current default policy ({0}); not applying until it can be \
         checked (retried on the next refresh)"
    )]
    PolicyUnreadable(String),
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
    /// Bridge interfaces of Kubeify's own networks, classified by label.
    /// `None` when Docker cannot be asked.
    async fn kubeify_bridges(&self, socket: &str) -> Option<KubeifyBridges> {
        let _ = socket;
        None
    }
}

/// Docker bridge interfaces grouped by the traffic they need.
#[derive(Debug, Default)]
pub struct KubeifyBridges {
    /// Environment and compose-stack networks.
    pub workload: BTreeSet<String>,
    /// Deployment builders that push to the managed registry.
    pub build: BTreeSet<String>,
    /// GitHub Actions workers and their job-local builders.
    pub runner: BTreeSet<String>,
}

/// Splits Kubeify's bridge networks by their labels (`(id, labels, options)`).
#[must_use]
pub fn classify_bridges<'a>(
    nets: impl IntoIterator<
        Item = (
            &'a str,
            &'a std::collections::HashMap<String, String>,
            &'a std::collections::HashMap<String, String>,
        ),
    >,
) -> KubeifyBridges {
    use kubeify_core::deploy::naming;
    let mut bridges = KubeifyBridges::default();
    for (id, labels, options) in nets {
        if labels.get(naming::LABEL_MANAGED).map(String::as_str) != Some("true") {
            continue;
        }
        let Some(name) = plan::docker_bridge_name(id, options) else {
            continue;
        };
        match labels.get(naming::LABEL_ROLE).map(String::as_str) {
            Some(naming::ROLE_BUILDKIT) => {
                bridges.build.insert(name);
            }
            Some(crate::docker::github_runner::ROLE) => {
                bridges.runner.insert(name);
            }
            Some(_) => {}
            None if labels.contains_key(naming::LABEL_ENVIRONMENT)
                || labels.contains_key(naming::LABEL_RESOURCE) =>
            {
                bridges.workload.insert(name);
            }
            None => {}
        }
    }
    bridges
}

/// File (agent state directory) recording the managed registry's port as
/// builds last pushed to it (the build network may reach the mesh on it).
pub const REGISTRY_PORT_FILE: &str = "registry-push-port";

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
        if !crate::docker::docker_socket_present(socket) {
            return None;
        }
        let client = crate::docker::shared_client(socket)
            .ok()?
            .with_timeout(Duration::from_secs(10));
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

    async fn kubeify_bridges(&self, socket: &str) -> Option<KubeifyBridges> {
        if !crate::docker::docker_socket_present(socket) {
            return None;
        }
        let client = crate::docker::shared_client(socket)
            .ok()?
            .with_timeout(Duration::from_secs(10));
        let opts = bollard::query_parameters::ListNetworksOptions {
            filters: Some(
                [
                    ("driver".to_owned(), vec!["bridge".to_owned()]),
                    (
                        "label".to_owned(),
                        vec![format!(
                            "{}=true",
                            kubeify_core::deploy::naming::LABEL_MANAGED
                        )],
                    ),
                ]
                .into(),
            ),
        };
        let nets = tokio::time::timeout(Duration::from_secs(10), client.list_networks(Some(opts)))
            .await
            .ok()?
            .ok()?;
        let rows: Vec<(
            String,
            std::collections::HashMap<String, String>,
            std::collections::HashMap<String, String>,
        )> = nets
            .into_iter()
            .filter(|n| n.driver.as_deref() == Some("bridge"))
            .map(|n| {
                (
                    n.id.unwrap_or_default(),
                    n.labels.unwrap_or_default(),
                    n.options.unwrap_or_default(),
                )
            })
            .collect();
        Some(classify_bridges(
            rows.iter().map(|(i, l, o)| (i.as_str(), l, o)),
        ))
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
    /// The admin agreed that Kubeify sets ufw's default incoming policy to
    /// `deny` (restored on revert).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ufw_default_deny: bool,
}

/// The class a bridge must have in the applied policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeClass {
    /// A GitHub runner's own bridge.
    Runner,
    /// A build network (an org's, its untrusted one, the system one).
    Build,
}

/// Whether the applied state positively classifies `bridge` as `class`:
/// Kubeify's table is up, no unconfirmed apply is pending, the last apply
/// did not fail, and the applied policy lists the bridge in that class (a
/// build bridge also among the Docker bridges whose metadata rules apply;
/// the live rules are compared with the applied ones separately).
fn bridge_confirmed(state: &Applied, bridge: &str, class: BridgeClass) -> bool {
    state.table
        && state.pending.is_none()
        && state.last_error.is_none()
        && state.policy.as_ref().is_some_and(|p| match class {
            BridgeClass::Runner => p.runner_bridges.contains(bridge),
            // Both memberships: the build rules (`build_bridges`) and the
            // metadata/forwarding rules of every Docker bridge (`bridges`);
            // incomplete discovery can leave it in only one.
            BridgeClass::Build => p.build_bridges.contains(bridge) && p.bridges.contains(bridge),
        })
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
    /// With ufw/firewalld, `baseline` is the front end's own listing.
    /// Keep the nft listing too so a CI worker can verify its live rules.
    #[serde(default)]
    forward_baseline: String,
    /// ufw rules / firewalld changes Kubeify added (exact arguments).
    added: Vec<Vec<String>>,
    /// Kubeify's nft table exists (nftables backend or forward table).
    table: bool,
    /// An unconfirmed apply's token (revert timer armed).
    pending: Option<String>,
    /// When the unconfirmed apply's revert timer fires (unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_deadline: Option<i64>,
    /// The unconfirmed apply's confirmation window (seconds): a re-armed
    /// timer never runs longer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_window: Option<u64>,
    /// What was applied before the unconfirmed apply (restored by the
    /// revert timer); `None` = Kubeify managed nothing before.
    #[serde(default)]
    previous: Option<Box<Applied>>,
    /// The mesh inputs of the latest apply attempt, recorded before
    /// applying: a failed apply (even the first one) is retried with them
    /// by the next refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    desired_mesh: Option<MeshInputs>,
    /// Why the last apply failed (cleared by the next successful one).
    #[serde(default)]
    last_error: Option<String>,
    /// When it failed (unix seconds).
    #[serde(default)]
    last_error_at: Option<i64>,
    /// ufw's default incoming policy before Kubeify set it to `deny`
    /// (restored on revert).
    #[serde(default)]
    ufw_default_before: Option<String>,
    /// The firewall settings (`agent.toml`) from before an unconfirmed
    /// apply: its revert puts them back, so the service does not re-apply
    /// the rolled-back change (and an apply that made the firewall managed
    /// leaves it unmanaged again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_settings: Option<Settings>,
}

/// What SSH detection found, by source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEvidence {
    /// The server port of the current SSH session (`SSH_CONNECTION`).
    pub session: Option<u16>,
    /// Ports from `sshd -T`.
    pub sshd_t: BTreeSet<u16>,
    /// Ports sshd listens on (`ss -ltnp`).
    pub listening: BTreeSet<u16>,
}

impl SshEvidence {
    /// Whether an apply allowing `allowed` provably keeps SSH reachable:
    /// the current session's port is allowed, or (no session) `sshd -T`
    /// and the listening sockets agree and are all allowed.
    #[must_use]
    pub fn proves(&self, allowed: &BTreeSet<u16>) -> bool {
        if let Some(p) = self.session {
            return allowed.contains(&p);
        }
        !self.sshd_t.is_empty() && self.sshd_t == self.listening && self.sshd_t.is_subset(allowed)
    }
}

/// An unconfirmed apply waiting for `kubeify-agent firewall confirm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pending {
    /// Its token.
    pub token: String,
    /// When its revert timer fires (unix seconds); `None`: recorded by an
    /// agent from before deadlines were kept.
    pub deadline: Option<i64>,
}

/// What [`Manager::settle_pending`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// No unconfirmed apply.
    Nothing,
    /// Unconfirmed, and its revert timer is armed.
    Armed,
    /// Unconfirmed, its timer was gone: re-armed for this many seconds.
    Rearmed(u64),
    /// Overdue (or its timer gone without a known deadline): reverted.
    Reverted(Reverted),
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
    /// ufw only: its current default incoming policy (`deny`, `allow`,
    /// `reject`), when it could be read.
    pub ufw_default_incoming: Option<String>,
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
    /// Serialize discovery through apply. An older network snapshot
    /// must never remove a concurrent runner's newly installed rules.
    refresh_lock: Mutex<()>,
    /// The backend detected last, and when (see [`BACKEND_RECHECK`]).
    detected: std::sync::Mutex<Option<(std::time::Instant, Backend)>>,
}

/// How long an automatically detected backend is reused before it is
/// detected again (detection runs `ufw status` and `firewall-cmd --state`).
pub const BACKEND_RECHECK: Duration = Duration::from_secs(600);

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
            refresh_lock: Mutex::new(()),
            detected: std::sync::Mutex::new(None),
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
        if let Some((at, b)) = self.detected.lock().ok().and_then(|d| *d)
            && at.elapsed() < BACKEND_RECHECK
        {
            return Ok(b);
        }
        let b = self.detect_backend_now().await?;
        if let Ok(mut d) = self.detected.lock() {
            *d = Some((std::time::Instant::now(), b));
        }
        Ok(b)
    }

    async fn detect_backend_now(&self) -> Result<Backend, FirewallError> {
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

    /// How sure the SSH detection is (for `kubeify install|join --yes`,
    /// which confirms an apply on its own only with proof that the admin's
    /// SSH port stays open).
    pub async fn ssh_evidence(&self) -> SshEvidence {
        let sshd_t = match self.exec.run(&s(&["sshd", "-T"]), None).await {
            Ok(t) => plan::ssh_ports_from_sshd_t(&t),
            Err(_) => BTreeSet::new(),
        };
        let listening = match self.exec.run(&s(&["ss", "-Hltnp"]), None).await {
            Ok(t) => plan::ssh_ports_from_ss(&t),
            Err(_) => BTreeSet::new(),
        };
        SshEvidence {
            session: self
                .exec
                .env("SSH_CONNECTION")
                .and_then(|v| plan::ssh_port_from_connection(&v)),
            sshd_t,
            listening,
        }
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

    /// Retain all three classes from the last applied policy if Docker
    /// cannot be queried. A runner needs positive confirmation to start.
    async fn kubeify_bridges(&self) -> KubeifyBridges {
        let socket = crate::config::AgentConfig::load(&self.paths)
            .map_or_else(|_| "/var/run/docker.sock".to_owned(), |c| c.docker_socket);
        match self.exec.kubeify_bridges(&socket).await {
            Some(b) => b,
            None => self
                .load()
                .policy
                .map(|p| KubeifyBridges {
                    workload: p.workload_bridges,
                    build: p.build_bridges,
                    runner: p.runner_bridges,
                })
                .unwrap_or_default(),
        }
    }

    /// Builds the plan for the current settings and mesh.
    pub async fn plan(&self, mesh: &MeshInputs) -> Result<Plan, FirewallError> {
        let backend = self.detect_backend().await?;
        let settings = self.settings().await;
        // Ports workloads publish through the edge router (Phase 3) are
        // public by the user's explicit choice (spec §1).
        let mut public_tcp: BTreeSet<u16> = settings.public_tcp.iter().copied().collect();
        let mut public_udp: BTreeSet<u16> = settings.public_udp.iter().copied().collect();
        // Plus the edge's `web`/`websecure` host ports once domains are
        // routed here (Phase 5).
        for (port, proto) in
            crate::docker::edge::published_host_ports(&self.paths.state_dir.join("edge"))
        {
            if proto == "udp" {
                public_udp.insert(port);
            } else {
                public_tcp.insert(port);
            }
        }
        let bridges = self.kubeify_bridges().await;
        let mut runner_dns = BTreeSet::new();
        if !bridges.runner.is_empty() {
            // Docker's embedded DNS forwards to non-loopback upstreams
            // from the container network. Handle systemd-resolved's stub.
            for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
                if let Some(file) = self.exec.read(path) {
                    for line in file.lines() {
                        let mut fields = line.split_whitespace();
                        if fields.next() == Some("nameserver")
                            && let Some(ip) = fields
                                .next()
                                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                            && !ip.is_loopback()
                            && !ip.is_unspecified()
                            && !ip.is_multicast()
                        {
                            runner_dns.insert(ip);
                        }
                    }
                }
                if !runner_dns.is_empty() {
                    break;
                }
            }
        }
        let registry_ports: BTreeSet<u16> = self
            .exec
            .read(
                &self
                    .paths
                    .state_dir
                    .join(REGISTRY_PORT_FILE)
                    .to_string_lossy(),
            )
            .and_then(|t| t.trim().parse().ok())
            .into_iter()
            .chain([plan::DEFAULT_REGISTRY_PORT])
            .collect();
        // k3s pod networking (Phase 6), when Kubeify installed k3s here.
        let k3s_state = crate::k3s::host_state(&self.paths.state_dir);
        // Ports the cluster's resources publish (ServiceLB, MetalLB and
        // node ports DNAT them to pods): public by the user's choice, like
        // Docker-published ports.
        for (port, proto) in k3s_state.iter().flat_map(|k| k.public_ports.iter()) {
            if proto == "udp" {
                public_udp.insert(*port);
            } else {
                public_tcp.insert(*port);
            }
        }
        let (cluster_bridges, cluster_mesh_ports, cluster_service_cidrs): (
            BTreeSet<String>,
            BTreeSet<u16>,
            BTreeSet<String>,
        ) = match k3s_state {
            Some(k) => (
                k.interfaces.into_iter().collect(),
                k.mesh_ports.into_iter().collect(),
                [k.service_cidr.unwrap_or_else(|| {
                    kubeify_core::cluster::k3s::DEFAULT_SERVICE_CIDR.to_owned()
                })]
                .into(),
            ),
            None => Default::default(),
        };
        // Behind Cloudflare with a Cloudflare-only firewall (decision n77,
        // from the routing document the control plane pushed): the edge's
        // own web ports accept only Cloudflare's ranges. Re-planned on
        // every routing apply, so new ranges or a change of the setting
        // follow at once.
        let edge_dir = self.paths.state_dir.join("edge");
        let origin_only = crate::docker::edge::load_routing(&edge_dir)
            .cloudflare
            .filter(|c| c.firewall_only && c.validate().is_ok())
            .map(|c| plan::OriginOnly {
                tcp: crate::docker::edge::web_host_ports(&edge_dir),
                v4: c.v4(),
                v6: c.v6(),
            });
        let policy = Policy {
            ssh_ports: self.ssh_ports().await,
            public_tcp,
            public_udp,
            mesh: mesh.clone(),
            bridges: self.bridges().await,
            workload_bridges: bridges.workload,
            build_bridges: bridges.build,
            runner_bridges: bridges.runner,
            runner_dns,
            registry_ports,
            cluster_bridges,
            cluster_mesh_ports,
            cluster_service_cidrs,
            origin_only,
        }
        .normalized();
        let mut notes = Vec::new();
        if backend != Backend::Nftables && !self.exec.which("nft") {
            return Err(FirewallError::NftRequired(backend.as_str()));
        }
        let mut ufw_default_incoming = None;
        match backend {
            Backend::Ufw => {
                let d = Some(self.ufw_default_incoming().await?);
                if let Some(d) = d.as_deref().filter(|d| !ufw_denies(d)) {
                    notes.push(if settings.ufw_default_deny {
                        format!("ufw's default incoming policy is '{d}'; Kubeify sets it to deny")
                    } else {
                        format!(
                            "ufw's default incoming policy is '{d}': it must be deny for this \
                             policy to hold (Kubeify can set it)"
                        )
                    });
                }
                ufw_default_incoming = d;
            }
            Backend::Firewalld => {
                if let Some(zone) = self.firewalld_accepting_zone().await? {
                    return Err(FirewallError::FirewalldZoneAccepts(zone));
                }
            }
            Backend::Nftables => {}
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
            ufw_default_incoming,
        })
    }

    /// ufw's default incoming policy (`ufw status verbose`: `Default: deny
    /// (incoming), ...`). Unreadable = error (fail closed).
    async fn ufw_default_incoming(&self) -> Result<String, FirewallError> {
        let out = self
            .exec
            .run(&s(&["ufw", "status", "verbose"]), None)
            .await
            .map_err(|e| FirewallError::PolicyUnreadable(format!("ufw status verbose: {e}")))?;
        plan::ufw_default_incoming(&out).ok_or_else(|| {
            FirewallError::PolicyUnreadable(
                "`ufw status verbose` shows no default incoming policy".into(),
            )
        })
    }

    /// The default firewalld zone if it accepts everything (`trusted`, or
    /// target `ACCEPT`). Unreadable = error (fail closed).
    async fn firewalld_accepting_zone(&self) -> Result<Option<String>, FirewallError> {
        let zone = self
            .exec
            .run(&s(&["firewall-cmd", "--get-default-zone"]), None)
            .await
            .map_err(|e| {
                FirewallError::PolicyUnreadable(format!("firewall-cmd --get-default-zone: {e}"))
            })?
            .trim()
            .to_owned();
        if zone.is_empty() {
            return Err(FirewallError::PolicyUnreadable(
                "firewalld reports no default zone".into(),
            ));
        }
        if zone == "trusted" {
            return Ok(Some(zone));
        }
        let target = self
            .exec
            .run(
                &s(&[
                    "firewall-cmd",
                    "--permanent",
                    &format!("--zone={zone}"),
                    "--get-target",
                ]),
                None,
            )
            .await
            .map_err(|e| {
                FirewallError::PolicyUnreadable(format!(
                    "firewall-cmd --zone={zone} --get-target: {e}"
                ))
            })?;
        if target.trim().is_empty() {
            return Err(FirewallError::PolicyUnreadable(format!(
                "firewalld reports no target for zone {zone}"
            )));
        }
        Ok((target.trim() == "ACCEPT").then_some(zone))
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
        st.desired_mesh = Some(plan.policy.mesh.clone());
        if revert_after.is_none() && st.pending.is_none() {
            // A confirmed apply: no revert puts settings back.
            st.previous_settings = None;
        }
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
                let secs = self.arm_revert(after, &t).await?;
                st.pending = Some(t.clone());
                st.pending_deadline = Some(now_unix().saturating_add_unsigned(secs));
                st.pending_window = Some(secs);
                self.save(&st)?;
                Some(t)
            }
            None => None,
        };
        // ufw: check (and refuse) before changing anything, add the allow
        // rules, and only then switch the default incoming policy to deny,
        // so the host never denies by default without its allow rules.
        let mut next = st.clone();
        let r = match self.check_default_deny(plan).await {
            Ok(set_from) => match self.apply_rules(plan, &mut next).await {
                Ok(()) => match set_from {
                    Some(current) => self.set_default_deny(current, &mut next).await,
                    None => Ok(()),
                },
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => {
                next.backend = Some(plan.backend);
                next.policy = Some(plan.policy.clone());
                next.ruleset.clone_from(&plan.ruleset);
                next.applied_at = Some(now_unix());
                next.last_error = None;
                next.last_error_at = None;
                self.save(&next)?;
                if token.is_none() && next.pending.is_none() {
                    self.persist_confirmed_ssh(&plan.policy.ssh_ports)?;
                }
                Ok(token)
            }
            Err(e) => {
                // Not applied: the previous policy stays the reference (the
                // next refresh retries). Keep track of what did reach the
                // host so a revert still removes it.
                st.added = next.added;
                st.table |= next.table;
                st.ufw_default_before = next.ufw_default_before;
                st.last_error = Some(e.to_string());
                st.last_error_at = Some(now_unix());
                self.save(&st)?;
                tracing::warn!(error = %e, backend = plan.backend.as_str(), "the firewall apply failed; keeping the previous policy");
                Err(e)
            }
        }
    }

    /// ufw: the default incoming policy must reject. Refuses (before
    /// anything changes) when it does not and the admin did not agree to
    /// change it, or when it cannot be read; returns the current policy
    /// when Kubeify must set it to deny ([`Self::set_default_deny`], after
    /// the allow rules are in place).
    async fn check_default_deny(&self, plan: &Plan) -> Result<Option<String>, FirewallError> {
        if plan.backend != Backend::Ufw {
            return Ok(None);
        }
        let current = self.ufw_default_incoming().await?;
        if ufw_denies(&current) {
            return Ok(None);
        }
        if !self.settings().await.ufw_default_deny {
            return Err(FirewallError::UfwDefaultAllows(current));
        }
        Ok(Some(current))
    }

    /// ufw: sets the default incoming policy to deny (remembering the
    /// previous one for revert).
    async fn set_default_deny(
        &self,
        current: String,
        st: &mut Applied,
    ) -> Result<(), FirewallError> {
        self.exec
            .run(&s(&["ufw", "default", "deny", "incoming"]), None)
            .await
            .map_err(FirewallError::Command)?;
        if st.ufw_default_before.is_none() {
            st.ufw_default_before = Some(current);
        }
        tracing::info!("set ufw's default incoming policy to deny");
        Ok(())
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
            st.forward_baseline = self.nft_apply(&plan.policy.nft_forward_table()).await?;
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

    /// Arms the revert timer for `token`; returns its duration (seconds).
    async fn arm_revert(&self, after: Duration, token: &str) -> Result<u64, FirewallError> {
        let exe = std::env::current_exe().map_or_else(
            |_| "/usr/local/bin/kubeify-agent".to_owned(),
            |p| p.display().to_string(),
        );
        let n = after.as_secs().max(MIN_REVERT_SECS);
        let secs = n.to_string();
        // Earlier timers (any apply, and the unit name older agents used).
        let _ = self
            .exec
            .run(
                &s(&["systemctl", "stop", &format!("{REVERT_UNIT}*.timer")]),
                None,
            )
            .await;
        let _ = self
            .exec
            .run(
                &s(&[
                    "systemctl",
                    "reset-failed",
                    &format!("{REVERT_UNIT}*.service"),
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
                    format!("--unit={}", revert_unit(token)),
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
            return Ok(n);
        }
        // No systemd: a detached process does the same.
        let script = format!(
            "sleep {secs}; exec '{exe}' --state-dir '{state_dir}' firewall revert --if-unconfirmed {token}"
        );
        self.exec
            .run(&s(&["setsid", "-f", "sh", "-c", &script]), None)
            .await
            .map(|_| n)
            .map_err(FirewallError::RevertTimer)
    }

    /// Whether the revert timer of `token` still exists: its own transient
    /// systemd timer (or its service, firing right now), else the detached
    /// process (its command line carries the token). Another apply's timer
    /// never counts.
    async fn revert_timer_alive(&self, token: &str) -> bool {
        let unit_name = revert_unit(token);
        for unit in ["timer", "service"] {
            if self
                .exec
                .run(
                    &s(&[
                        "systemctl",
                        "is-active",
                        "--quiet",
                        &format!("{unit_name}.{unit}"),
                    ]),
                    None,
                )
                .await
                .is_ok()
            {
                return true;
            }
        }
        self.exec.list_dir("/proc").iter().any(|p| {
            self.exec
                .read(&format!("{p}/cmdline"))
                .is_some_and(|c| c.contains(token))
        })
    }

    /// The unconfirmed apply, if any.
    #[must_use]
    pub fn pending(&self) -> Option<Pending> {
        let st = self.load();
        st.pending.map(|token| Pending {
            token,
            deadline: st.pending_deadline,
        })
    }

    /// Makes sure an unconfirmed apply never outlives its revert timer
    /// (lost on reboot — the timer is transient — or a dead detached
    /// process): past its deadline (plus [`PENDING_GRACE_SECS`]) it is
    /// reverted; before it, a missing timer is re-armed for the time left
    /// (never longer than the original window). Without a recorded
    /// deadline (an older agent's apply) a missing timer means revert.
    /// Run at start-up, by `network up` and before every refresh.
    pub async fn settle_pending(&self) -> Result<Settled, FirewallError> {
        let (token, deadline, window) = {
            let st = self.load();
            let Some(t) = st.pending else {
                return Ok(Settled::Nothing);
            };
            (t, st.pending_deadline, st.pending_window)
        };
        let now = now_unix();
        match deadline {
            Some(d) if now < d.saturating_add(PENDING_GRACE_SECS) => {
                if self.revert_timer_alive(&token).await {
                    return Ok(Settled::Armed);
                }
                let left = u64::try_from(d.saturating_sub(now))
                    .unwrap_or(0)
                    .min(window.unwrap_or(u64::MAX))
                    .max(MIN_REVERT_SECS);
                let _g = self.lock.lock().await;
                // Confirmed or reverted meanwhile: nothing to re-arm.
                if self.load().pending.as_deref() != Some(token.as_str()) {
                    return Ok(Settled::Nothing);
                }
                self.arm_revert(Duration::from_secs(left), &token).await?;
                tracing::warn!(
                    secs = left,
                    "the revert timer of the unconfirmed firewall apply was gone; re-armed it"
                );
                return Ok(Settled::Rearmed(left));
            }
            Some(_) => {}
            None => {
                if self.revert_timer_alive(&token).await {
                    return Ok(Settled::Armed);
                }
            }
        }
        let r = self.revert(RevertMode::Token(&token)).await?;
        if r != Reverted::Nothing {
            tracing::warn!("an unconfirmed firewall apply outlived its revert timer; reverted it");
        }
        Ok(Settled::Reverted(r))
    }

    /// Confirms the pending apply (disarms the revert timer) and stores its
    /// SSH ports as confirmed.
    pub async fn confirm(&self) -> Result<bool, FirewallError> {
        let _g = self.lock.lock().await;
        let mut st = self.load();
        let had = st.pending.take().is_some();
        st.pending_deadline = None;
        st.pending_window = None;
        st.previous = None;
        st.previous_settings = None;
        self.save(&st)?;
        let _ = self
            .exec
            .run(
                &s(&["systemctl", "stop", &format!("{REVERT_UNIT}*.timer")]),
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
        let previous_settings = st.previous_settings.take();
        let Some(prev) = previous.filter(|p| p.backend.is_some() && p.policy.is_some()) else {
            self.undo(&mut st).await?;
            self.save(&Applied::default())?;
            self.restore_settings(previous_settings.as_ref(), false)?;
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
        // The newest mesh inputs (a mesh change while the apply was
        // pending was only recorded, see `update_mesh`).
        if let Some(m) = &st.desired_mesh {
            policy.mesh = m.clone();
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
            ufw_default_incoming: None,
        };
        let r = self.apply_rules(&plan, &mut st).await;
        st.pending = None;
        st.pending_deadline = None;
        st.pending_window = None;
        // The rolled-back apply is no longer wanted: the restored policy's
        // inputs and settings are (the service's refresh follows them).
        st.desired_mesh = Some(plan.policy.mesh.clone());
        self.restore_settings(previous_settings.as_ref(), true)?;
        if let Err(e) = r {
            st.last_error = Some(e.to_string());
            st.last_error_at = Some(now_unix());
            self.save(&st)?;
            return Err(e);
        }
        st.backend = Some(plan.backend);
        st.policy = Some(plan.policy.clone());
        st.ruleset.clone_from(&plan.ruleset);
        st.applied_at = Some(now_unix());
        st.last_error = None;
        st.last_error_at = None;
        self.save(&st)?;
        tracing::info!(
            backend = backend.as_str(),
            "restored the previous firewall policy"
        );
        Ok(Reverted::Restored)
    }

    /// `kubeify-agent firewall revert` without a mode (`kubeify install
    /// --firewall=skip` runs it, n83): stops managing the firewall, then
    /// restores the host's own rules ([`RevertMode::All`]). "Not managed"
    /// is written to `agent.toml` first: the service reads it before every
    /// refresh, so neither a refresh nor its drift watcher (which re-applies
    /// a missing table while the firewall is managed) puts back what this
    /// removes. If the revert fails, the earlier setting is restored.
    pub async fn stop_managing(&self) -> Result<Reverted, FirewallError> {
        let before = self.set_managed(false)?;
        let r = self.revert(RevertMode::All).await;
        if r.is_err()
            && let Some(m) = before
        {
            let _ = self.set_managed(m);
        }
        r
    }

    /// Sets `firewall.managed` in `agent.toml` and in memory; returns the
    /// value it had (`None`: no `agent.toml`, only memory changed).
    fn set_managed(&self, managed: bool) -> Result<Option<bool>, FirewallError> {
        let was = match crate::config::AgentConfig::load(&self.paths) {
            Ok(mut c) => {
                let was = c.firewall.managed;
                if was != managed {
                    c.firewall.managed = managed;
                    c.save(&self.paths)?;
                }
                Some(was)
            }
            Err(_) => None,
        };
        if let Ok(mut s) = self.settings.try_lock() {
            s.managed = managed;
        }
        Ok(was)
    }

    async fn undo(&self, st: &mut Applied) -> Result<(), FirewallError> {
        if let Some(before) = st.ufw_default_before.take() {
            let r = self
                .exec
                .run(&s(&["ufw", "default", &before, "incoming"]), None)
                .await;
            if let Err(e) = r {
                tracing::warn!(error = %e, "cannot restore ufw's default incoming policy");
            }
        }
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
    /// While an unconfirmed apply is pending nothing is applied: the
    /// mesh inputs are only recorded (its confirmation or revert decides,
    /// and the next refresh after that uses them). Re-applying here would
    /// make the unconfirmed change permanent without its revert timer.
    /// A pending apply that outlived its timer is settled first
    /// ([`Self::settle_pending`]), so it can never freeze the firewall.
    pub async fn update_mesh(&self, mesh: &MeshInputs) -> Result<bool, FirewallError> {
        self.reapply(mesh, false).await
    }

    /// [`Self::update_mesh`]; with `force`, the policy is applied even when
    /// it equals the last applied one (the live rules went missing).
    async fn reapply(&self, mesh: &MeshInputs, force: bool) -> Result<bool, FirewallError> {
        let _refresh = self.refresh_lock.lock().await;
        if let Err(e) = self.settle_pending().await {
            let _g = self.lock.lock().await;
            let mut st = self.load();
            st.desired_mesh = Some(mesh.clone());
            st.last_error = Some(e.to_string());
            st.last_error_at = Some(now_unix());
            let _ = self.save(&st);
            return Err(e);
        }
        {
            let _g = self.lock.lock().await;
            let mut st = self.load();
            if st.pending.is_some() {
                if st.desired_mesh.as_ref() != Some(mesh) {
                    st.desired_mesh = Some(mesh.clone());
                    self.save(&st)?;
                }
                return Ok(false);
            }
        }
        if !self.settings().await.managed {
            return Ok(false);
        }
        let plan = match self.plan(mesh).await {
            Ok(p) => p,
            Err(e) => {
                let _g = self.lock.lock().await;
                let mut st = self.load();
                st.desired_mesh = Some(mesh.clone());
                st.last_error = Some(e.to_string());
                st.last_error_at = Some(now_unix());
                let _ = self.save(&st);
                return Err(e);
            }
        };
        let st = self.load();
        if !force
            && st.last_error.is_none()
            && st.backend == Some(plan.backend)
            && st.policy.as_ref() == Some(&plan.policy)
        {
            return Ok(false);
        }
        self.apply(&plan, None).await?;
        tracing::info!(
            backend = plan.backend.as_str(),
            forced = force,
            "re-applied the firewall"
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

    /// Managed hosts must have applied rules for this exact CI bridge.
    /// A stale Docker snapshot, pending apply, missing table or changed
    /// ruleset cannot authorize launching a job.
    pub(crate) async fn runner_bridge_ready(&self, network_id: &str) -> bool {
        if !self.settings().await.managed {
            return true;
        }
        let Some(bridge) = plan::docker_bridge_name(network_id, &Default::default()) else {
            return false;
        };
        self.bridge_applied(&bridge, BridgeClass::Runner).await
    }

    /// Managed hosts must have applied the build rules (mesh closed but the
    /// registry, no metadata) for this exact build bridge before untrusted
    /// code (a fork's pull request, an uploaded context, n88) builds on it:
    /// a refresh reports success with the last applied policy when Docker
    /// cannot be enumerated, which may predate the bridge. Hosts where
    /// Kubeify does not manage the firewall: always ready.
    pub(crate) async fn build_bridge_ready(
        &self,
        network_id: &str,
        options: &std::collections::HashMap<String, String>,
    ) -> bool {
        if !self.settings().await.managed {
            return true;
        }
        let Some(bridge) = plan::docker_bridge_name(network_id, options) else {
            return false;
        };
        self.bridge_applied(&bridge, BridgeClass::Build).await
    }

    /// Whether the applied policy classifies `bridge` as `class` and the
    /// live rules are those applied.
    async fn bridge_applied(&self, bridge: &str, class: BridgeClass) -> bool {
        let _g = self.lock.lock().await;
        let state = self.load();
        if !bridge_confirmed(&state, bridge, class) {
            return false;
        }
        let baseline = match state.backend {
            Some(Backend::Nftables) => state.baseline,
            Some(Backend::Ufw | Backend::Firewalld) => state.forward_baseline,
            None => return false,
        };
        !baseline.is_empty()
            && self
                .exec
                .run(&s(&["nft", "list", "table", "inet", plan::TABLE]), None)
                .await
                .is_ok_and(|live| normalize_listing(&live) == normalize_listing(&baseline))
    }

    /// Whether Kubeify's nft table should be live but is gone (`nft flush
    /// ruleset`, a firewall service restarting): one `nft list tables
    /// inet`, no other process. A refresh does not notice that on its own
    /// (it compares the planned policy with the last applied one, not with
    /// the live rules). `false` while an unconfirmed apply is pending, when
    /// nothing was applied, or when `nft` cannot tell.
    pub async fn table_missing(&self) -> bool {
        let st = self.load();
        if !st.table || st.pending.is_some() {
            return false;
        }
        match self
            .exec
            .run(&s(&["nft", "list", "tables", "inet"]), None)
            .await
        {
            Ok(out) => !out
                .lines()
                .any(|l| l.split_whitespace().eq(["table", "inet", plan::TABLE])),
            Err(_) => false,
        }
    }

    /// Re-applies the last policy although it is unchanged: Kubeify's
    /// table went missing ([`Self::table_missing`]).
    pub async fn heal(&self) -> Result<bool, FirewallError> {
        let mesh = self.last_mesh().unwrap_or_default();
        self.reapply(&mesh, true).await
    }

    /// The mesh inputs of the latest apply attempt (recorded before
    /// applying, so a failed first apply is retried with them), else those
    /// of the last applied policy.
    #[must_use]
    pub fn last_mesh(&self) -> Option<MeshInputs> {
        let st = self.load();
        st.desired_mesh.or(st.policy.map(|p| p.mesh))
    }

    /// Persists `settings` (Kubeify manages the firewall, ports) to
    /// `agent.toml` before an explicit apply, so the running service keeps
    /// retrying when the apply fails; SSH ports confirmed so far are kept.
    pub fn persist_settings(&self, settings: &Settings) -> Result<(), FirewallError> {
        let Ok(mut c) = crate::config::AgentConfig::load(&self.paths) else {
            return Ok(());
        };
        // Before an unconfirmed apply (revert timer): remember the settings
        // it replaces unless an earlier unconfirmed apply already did (the
        // revert goes back to the last confirmed state).
        let mut st = self.load();
        if st.pending.is_none() {
            st.previous_settings = Some(c.firewall.clone());
            self.save(&st)?;
        }
        let mut confirmed = c.firewall.confirmed_ssh_ports.clone();
        confirmed.extend(settings.confirmed_ssh_ports.iter().copied());
        confirmed.sort_unstable();
        confirmed.dedup();
        c.firewall = Settings {
            confirmed_ssh_ports: confirmed,
            ..settings.clone()
        };
        c.save(&self.paths)?;
        Ok(())
    }

    /// Puts back the settings from before a reverted unconfirmed apply
    /// (`None`: from before this was recorded — then only "managed" is
    /// cleared when nothing remains applied). Confirmed SSH ports are kept.
    fn restore_settings(
        &self,
        previous: Option<&Settings>,
        still_applied: bool,
    ) -> Result<(), FirewallError> {
        let Ok(mut c) = crate::config::AgentConfig::load(&self.paths) else {
            return Ok(());
        };
        let next = match previous {
            Some(p) => {
                let mut confirmed = c.firewall.confirmed_ssh_ports.clone();
                confirmed.extend(p.confirmed_ssh_ports.iter().copied());
                confirmed.sort_unstable();
                confirmed.dedup();
                Settings {
                    confirmed_ssh_ports: confirmed,
                    ..p.clone()
                }
            }
            None if !still_applied => Settings {
                managed: false,
                ..c.firewall.clone()
            },
            None => return Ok(()),
        };
        if next != c.firewall {
            c.firewall = next.clone();
            c.save(&self.paths)?;
        }
        if let Ok(mut s) = self.settings.try_lock() {
            *s = next;
        }
        Ok(())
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
            error: st
                .last_error
                .as_ref()
                .map(|e| match st.last_error_at {
                    Some(at) => format!("{e} (last attempt at {at} unix time; retried every 30 s)"),
                    None => e.clone(),
                })
                .unwrap_or_default(),
            pending: st.pending.is_some(),
            pending_deadline: st
                .pending
                .and(st.pending_deadline)
                .map(|t| prost_types::Timestamp {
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

/// Whether a ufw default policy rejects unsolicited traffic.
fn ufw_denies(policy: &str) -> bool {
    matches!(policy, "deny" | "reject")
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
    /// ufw's default incoming policy (`None`: `deny`).
    pub ufw_default: std::sync::Mutex<Option<String>>,
    /// firewalld's default zone and its target (`None`: `public`/`default`).
    pub firewalld_zone: Option<(String, String)>,
    /// Commands (prefixes) that fail.
    pub fail: std::sync::Mutex<Vec<String>>,
}

#[async_trait]
impl Exec for FakeExec {
    async fn run(&self, argv: &[String], stdin: Option<&[u8]>) -> Result<String, String> {
        let line = argv.join(" ");
        if let Ok(mut l) = self.log.lock() {
            l.push(line.clone());
        }
        if self
            .fail
            .lock()
            .is_ok_and(|f| f.iter().any(|p| line.starts_with(p.as_str())))
        {
            return Err(format!("`{line}` failed: simulated failure"));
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
            ["ufw", "status", "verbose"] => {
                let d = self
                    .ufw_default
                    .lock()
                    .ok()
                    .and_then(|d| d.clone())
                    .unwrap_or_else(|| "deny".into());
                Ok(format!(
                    "Status: active\nLogging: on (low)\nDefault: {d} (incoming), allow (outgoing), deny (routed)\n"
                ))
            }
            ["ufw", "default", policy, "incoming"] => {
                if let Ok(mut d) = self.ufw_default.lock() {
                    *d = Some((*policy).to_owned());
                }
                Ok(String::new())
            }
            ["firewall-cmd", "--get-default-zone"] => Ok(self
                .firewalld_zone
                .as_ref()
                .map_or_else(|| "public".to_owned(), |z| z.0.clone())),
            ["firewall-cmd", "--permanent", zone, "--get-target"]
                if zone.starts_with("--zone=") =>
            {
                Ok(self
                    .firewalld_zone
                    .as_ref()
                    .map_or_else(|| "default".to_owned(), |z| z.1.clone()))
            }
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
            ["nft", "list", "tables", "inet"] => Ok(self
                .table
                .lock()
                .ok()
                .and_then(|t| t.as_ref().map(|_| "table inet kubeify\n".to_owned()))
                .unwrap_or_default()),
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
            overlay: Vec::new(),
        }
    }

    #[test]
    fn kubeify_bridges_are_classified_by_label() {
        use std::collections::HashMap;
        let l = |kv: &[(&str, &str)]| -> HashMap<String, String> {
            kv.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        let none = HashMap::new();
        let env = l(&[("kubeify.managed", "true"), ("kubeify.environment", "e")]);
        let stack = l(&[("kubeify.managed", "true"), ("kubeify.resource", "r")]);
        let build = l(&[("kubeify.managed", "true"), ("kubeify.role", "buildkit")]);
        let runner = l(&[
            ("kubeify.managed", "true"),
            ("kubeify.role", "github_runner"),
        ]);
        let foreign = l(&[("kubeify.environment", "e")]);
        let plain = l(&[("kubeify.managed", "true")]);
        let bridges = classify_bridges([
            ("aaaaaaaaaaaa0000", &env, &none),
            ("bbbbbbbbbbbb0000", &stack, &none),
            ("cccccccccccc0000", &build, &none),
            ("dddddddddddd0000", &foreign, &none),
            ("eeeeeeeeeeee0000", &plain, &none),
            ("ffffffffffff0000", &runner, &none),
        ]);
        assert_eq!(
            bridges.workload,
            ["br-aaaaaaaaaaaa".to_owned(), "br-bbbbbbbbbbbb".to_owned()].into()
        );
        assert_eq!(bridges.build, ["br-cccccccccccc".to_owned()].into());
        assert_eq!(bridges.runner, ["br-ffffffffffff".to_owned()].into());
    }

    /// Sec review B #3: every org's own build network (and the system one)
    /// is a build bridge (the mesh is closed to it but the registry port).
    #[test]
    fn per_org_build_networks_are_build_bridges() {
        use std::collections::HashMap;
        let l = |kv: &[(&str, &str)]| -> HashMap<String, String> {
            kv.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        let none = HashMap::new();
        let org_a = l(&[
            ("kubeify.managed", "true"),
            ("kubeify.role", "buildkit"),
            ("kubeify.build-org", "a"),
        ]);
        let org_b = l(&[
            ("kubeify.managed", "true"),
            ("kubeify.role", "buildkit"),
            ("kubeify.build-org", "b"),
        ]);
        let system = l(&[("kubeify.managed", "true"), ("kubeify.role", "buildkit")]);
        let bridges = classify_bridges([
            ("aaaaaaaaaaaa0000", &org_a, &none),
            ("bbbbbbbbbbbb0000", &org_b, &none),
            ("cccccccccccc0000", &system, &none),
        ]);
        assert!(bridges.workload.is_empty());
        assert!(bridges.runner.is_empty());
        assert_eq!(
            bridges.build,
            [
                "br-aaaaaaaaaaaa".to_owned(),
                "br-bbbbbbbbbbbb".to_owned(),
                "br-cccccccccccc".to_owned()
            ]
            .into()
        );
        // Distinct per org; never the shared network of earlier releases.
        use kubeify_core::deploy::naming;
        let (x, y) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        assert_ne!(naming::build_network(x), naming::build_network(y));
        assert_ne!(naming::build_network(x), naming::LEGACY_BUILD_NETWORK);
        assert!(naming::build_network(x).len() <= 64);
    }

    fn settings() -> Settings {
        Settings {
            managed: true,
            public_tcp: vec![80, 443, 8443],
            ..Settings::default()
        }
    }

    /// Round 4 (U1): a build bridge counts only when the applied policy
    /// lists it as a build bridge, the table is up, no apply is pending
    /// and the last one did not fail; a refresh that kept an older policy
    /// (Docker could not be enumerated) does not.
    #[test]
    fn build_bridges_need_positive_confirmation() {
        let mut policy = Policy::default();
        policy.build_bridges.insert("br-aaaaaaaaaaaa".into());
        policy.bridges.insert("br-aaaaaaaaaaaa".into());
        policy.runner_bridges.insert("br-ffffffffffff".into());
        policy.bridges.insert("br-ffffffffffff".into());
        // Incomplete discovery: in one collection but not the other.
        policy.build_bridges.insert("br-cccccccccccc".into());
        policy.bridges.insert("br-dddddddddddd".into());
        let ok = Applied {
            table: true,
            policy: Some(policy),
            ..Applied::default()
        };
        assert!(bridge_confirmed(&ok, "br-aaaaaaaaaaaa", BridgeClass::Build));
        // A bridge the applied policy predates, or of another class.
        assert!(!bridge_confirmed(
            &ok,
            "br-bbbbbbbbbbbb",
            BridgeClass::Build
        ));
        assert!(!bridge_confirmed(
            &ok,
            "br-ffffffffffff",
            BridgeClass::Build
        ));
        assert!(!bridge_confirmed(
            &ok,
            "br-aaaaaaaaaaaa",
            BridgeClass::Runner
        ));
        // Round 5 (C5): a build bridge needs both memberships.
        assert!(!bridge_confirmed(
            &ok,
            "br-cccccccccccc",
            BridgeClass::Build
        ));
        assert!(!bridge_confirmed(
            &ok,
            "br-dddddddddddd",
            BridgeClass::Build
        ));
        for broken in [
            Applied {
                table: false,
                ..ok.clone()
            },
            Applied {
                pending: Some("token".into()),
                ..ok.clone()
            },
            Applied {
                last_error: Some("apply failed".into()),
                ..ok.clone()
            },
            Applied {
                policy: None,
                ..ok.clone()
            },
        ] {
            assert!(!bridge_confirmed(
                &broken,
                "br-aaaaaaaaaaaa",
                BridgeClass::Build
            ));
        }
    }

    #[tokio::test]
    async fn managed_runners_require_live_rules_for_the_exact_bridge() {
        for ufw_active in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let exec = Arc::new(FakeExec {
                programs: vec!["nft".into(), "ufw".into()],
                ufw_active,
                sshd_t: Some("port 22\n".into()),
                files: [
                    ("/etc/resolv.conf".into(), "nameserver 127.0.0.53\n".into()),
                    (
                        "/run/systemd/resolve/resolv.conf".into(),
                        "nameserver 192.168.1.1\n".into(),
                    ),
                ]
                .into(),
                ..FakeExec::default()
            });
            let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
            let network = "ffffffffffff0000";
            assert!(!m.runner_bridge_ready(network).await);
            let mut plan = m.plan(&mesh()).await.unwrap();
            plan.policy.runner_bridges.insert("br-ffffffffffff".into());
            m.apply(&plan, None).await.unwrap();
            assert!(m.runner_bridge_ready(network).await);
            assert!(!m.runner_bridge_ready("aaaaaaaaaaaa0000").await);
            // Docker is unreachable; preserve the last known CI interfaces
            // and recover upstream DNS from behind systemd-resolved.
            let retained = m.plan(&mesh()).await.unwrap();
            assert_eq!(retained.policy.runner_bridges, plan.policy.runner_bridges);
            assert_eq!(
                retained.policy.runner_dns,
                ["192.168.1.1".parse::<std::net::IpAddr>().unwrap()].into()
            );
            *exec.table.lock().unwrap() = Some("table inet kubeify { }".into());
            assert!(!m.runner_bridge_ready(network).await);
            *exec.table.lock().unwrap() = None;
            assert!(!m.runner_bridge_ready(network).await);
            m.set_settings(Settings {
                managed: false,
                ..settings()
            })
            .await;
            assert!(m.runner_bridge_ready(network).await);
        }
    }

    /// A flushed ruleset (or a firewall service restart) removes Kubeify's
    /// table: a refresh does not notice (same policy), the presence check
    /// does, and healing re-applies the unchanged policy.
    #[tokio::test]
    async fn a_missing_table_is_detected_and_healed() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            sshd_t: Some("port 22\n".into()),
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        assert!(!m.table_missing().await, "nothing applied yet");
        let plan = m.plan(&mesh()).await.unwrap();
        m.apply(&plan, None).await.unwrap();
        let applied = exec.table.lock().unwrap().clone().unwrap();
        assert!(!m.table_missing().await);

        // `nft flush ruleset`.
        *exec.table.lock().unwrap() = None;
        assert!(
            !m.refresh().await.unwrap(),
            "a refresh compares policies only"
        );
        assert!(m.table_missing().await);
        assert!(m.heal().await.unwrap());
        assert_eq!(exec.table.lock().unwrap().clone(), Some(applied));
        assert!(!m.table_missing().await);
        assert!(!m.status().await.drift);

        // `nft` failing is not taken for a missing table.
        exec.fail.lock().unwrap().push("nft list tables".into());
        *exec.table.lock().unwrap() = None;
        assert!(!m.table_missing().await);
    }

    /// n83: `kubeify-agent firewall revert` (what `kubeify install
    /// --firewall=skip` runs) stops managing before it removes the table,
    /// so the running service neither heals nor refreshes it back — not
    /// even after a restart (a new manager reads `agent.toml`).
    #[tokio::test]
    async fn stop_managing_keeps_the_table_removed() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        crate::config::AgentConfig {
            server_id: "s".into(),
            server_name: "n".into(),
            join_address: "cp:443".into(),
            control_endpoints: vec![],
            control_server_name: "control.kubeify.internal".into(),
            ca_fingerprint: String::new(),
            docker_socket: "/var/run/docker.sock".into(),
            docker_certs_dir: None,
            mesh_endpoint: None,
            mesh_listen_port: None,
            firewall: settings(),
            allow_host_shell: true,
            allow_privileged_workloads: true,
        }
        .save(&p)
        .unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            sshd_t: Some("port 22\n".into()),
            ..FakeExec::default()
        });
        // The service applied the firewall.
        let svc = Manager::new(&p, exec.clone(), Settings::default());
        assert!(svc.settings().await.managed);
        assert!(svc.update_mesh(&mesh()).await.unwrap());
        assert!(exec.table.lock().unwrap().is_some());

        // The CLI process reverts.
        let cli = Manager::new(&p, exec.clone(), Settings::default());
        assert_eq!(cli.stop_managing().await.unwrap(), Reverted::Removed);
        assert!(exec.table.lock().unwrap().is_none());
        assert!(
            !crate::config::AgentConfig::load(&p)
                .unwrap()
                .firewall
                .managed
        );

        // The running service: no heal, no refresh brings it back.
        assert!(!svc.table_missing().await);
        assert!(!svc.heal().await.unwrap());
        assert!(!svc.refresh().await.unwrap());
        assert!(!svc.update_mesh(&mesh()).await.unwrap());
        assert!(exec.table.lock().unwrap().is_none());
        let st = svc.status().await;
        assert!(!st.managed && st.backend.is_empty(), "{st:?}");
        // After a restart either.
        let restarted = Manager::new(&p, exec.clone(), Settings::default());
        assert!(!restarted.refresh().await.unwrap());
        assert!(exec.table.lock().unwrap().is_none());
        // Nothing left: a second revert is a no-op that succeeds.
        assert_eq!(cli.stop_managing().await.unwrap(), Reverted::Removed);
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
        assert!(log.contains(&format!(
            "systemd-run --unit=kubeify-firewall-revert-{} --on-active=120",
            token.as_deref().unwrap_or_default()
        )));
        let st = m.status().await;
        assert!(st.managed && !st.drift, "{st:?}");
        assert_eq!(st.backend, "nftables");

        // Same mesh: nothing to do. A new peer while the apply is still
        // unconfirmed is only recorded (the confirmation or revert
        // decides; the next refresh after it uses it).
        assert!(!m.update_mesh(&mesh()).await.unwrap());
        let mut more = mesh();
        more.wg_sources.push("203.0.113.6".parse().unwrap());
        assert!(!m.update_mesh(&more).await.unwrap());
        assert!(
            !exec
                .table
                .lock()
                .unwrap()
                .clone()
                .unwrap()
                .contains("203.0.113.6")
        );
        assert_eq!(m.last_mesh(), Some(more.clone()));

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

    /// Rewrites `firewall.json` (tests: simulate what a reboot or a dead
    /// timer process leaves behind).
    fn edit_state(dir: &std::path::Path, f: impl FnOnce(&mut serde_json::Value)) {
        let p = dir.join("var/firewall.json");
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        f(&mut v);
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    }

    /// N1: an unconfirmed apply whose revert timer is gone (transient timer
    /// lost on reboot) and whose deadline passed is reverted by a fresh
    /// manager (agent start-up, `network up`), not kept forever.
    #[tokio::test]
    async fn a_pending_apply_that_outlived_its_timer_is_reverted() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        m.apply(&plan, Some(Duration::from_secs(60)))
            .await
            .unwrap()
            .unwrap();
        let p = m.pending().unwrap();
        let d = p.deadline.unwrap();
        assert!((d - now_unix() - 60).abs() <= 2, "deadline {d}");
        // "Reboot": the deadline is long past, the timer is gone.
        edit_state(dir.path(), |v| {
            v["pending_deadline"] = (now_unix() - 3600).into()
        });
        exec.fail.lock().unwrap().push("systemctl is-active".into());
        let fresh = Manager::new(&paths(dir.path()), exec.clone(), settings());
        assert_eq!(
            fresh.settle_pending().await.unwrap(),
            Settled::Reverted(Reverted::Removed)
        );
        assert!(fresh.pending().is_none());
        assert!(exec.table.lock().unwrap().is_none(), "rules removed");
        assert_eq!(fresh.settle_pending().await.unwrap(), Settled::Nothing);

        // Past the deadline, even a timer that still looks armed does not
        // keep it (the grace period is over).
        exec.fail.lock().unwrap().clear();
        fresh
            .apply(&plan, Some(Duration::from_secs(60)))
            .await
            .unwrap();
        edit_state(dir.path(), |v| {
            v["pending_deadline"] = (now_unix() - PENDING_GRACE_SECS - 1).into();
        });
        assert_eq!(
            fresh.settle_pending().await.unwrap(),
            Settled::Reverted(Reverted::Removed)
        );

        // An older agent's pending apply (no deadline): reverted only once
        // its timer is gone.
        fresh
            .apply(&plan, Some(Duration::from_secs(60)))
            .await
            .unwrap();
        edit_state(dir.path(), |v| {
            v.as_object_mut().unwrap().remove("pending_deadline");
        });
        assert_eq!(fresh.pending().unwrap().deadline, None);
        assert_eq!(fresh.settle_pending().await.unwrap(), Settled::Armed);
        exec.fail.lock().unwrap().push("systemctl is-active".into());
        assert_eq!(
            fresh.settle_pending().await.unwrap(),
            Settled::Reverted(Reverted::Removed)
        );
    }

    /// N1: a pending apply with time left whose timer is gone is re-armed
    /// for the remaining time (bounded by its window); a live timer is left
    /// alone (systemd timer, or the detached process without systemd).
    #[tokio::test]
    async fn a_pending_apply_without_its_timer_is_rearmed() {
        let dir = tempfile::tempdir().unwrap();
        let mut exec = FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        };
        // A process list (`/proc/<pid>` entries) without the timer's process.
        exec.files.insert("/proc/4242".into(), String::new());
        exec.files
            .insert("/proc/4242/cmdline".into(), "sleep\0".into());
        let exec = Arc::new(exec);
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        let token = m
            .apply(&plan, Some(Duration::from_secs(120)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m.settle_pending().await.unwrap(), Settled::Armed);
        exec.fail.lock().unwrap().push("systemctl is-active".into());
        exec.log.lock().unwrap().clear();
        let fresh = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let Settled::Rearmed(left) = fresh.settle_pending().await.unwrap() else {
            panic!("not re-armed");
        };
        assert!((110..=120).contains(&left), "{left}");
        let log = exec.log.lock().unwrap().join("\n");
        assert!(
            log.contains(&format!(
                "systemd-run --unit=kubeify-firewall-revert-{token} --on-active={left}"
            )) && log.contains(&format!("--if-unconfirmed {token}")),
            "{log}"
        );
        // Still pending with its rules; the deadline is unchanged.
        assert_eq!(fresh.pending().unwrap().token, token);
        assert!(exec.table.lock().unwrap().is_some());
        // A clock that jumped back never stretches the window.
        edit_state(dir.path(), |v| {
            v["pending_deadline"] = (now_unix() + 86_400).into();
        });
        assert_eq!(fresh.settle_pending().await.unwrap(), Settled::Rearmed(120));
        // Without systemd: the detached process (its command line carries
        // the token) counts as the timer; without it, it is re-armed.
        exec.fail.lock().unwrap().push("systemd-run".into());
        exec.log.lock().unwrap().clear();
        assert!(matches!(
            fresh.settle_pending().await.unwrap(),
            Settled::Rearmed(_)
        ));
        assert!(
            exec.log
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("setsid -f sh -c sleep") && l.contains(&token))
        );
        let mut with_child = FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        };
        with_child.files.insert("/proc/4243".into(), String::new());
        with_child.files.insert(
            "/proc/4243/cmdline".into(),
            format!(
                "sh\0-c\0sleep 120; exec kubeify-agent firewall revert --if-unconfirmed {token}\0"
            ),
        );
        with_child
            .fail
            .lock()
            .unwrap()
            .push("systemctl is-active".into());
        let child = Manager::new(&paths(dir.path()), Arc::new(with_child), settings());
        assert_eq!(child.settle_pending().await.unwrap(), Settled::Armed);
        // Confirming clears the deadline.
        assert!(fresh.confirm().await.unwrap());
        assert!(fresh.pending().is_none());
        assert_eq!(fresh.settle_pending().await.unwrap(), Settled::Nothing);
    }

    /// F4 (P2 R5): another apply's timer (still active) never passes for
    /// the pending apply's own: its timer is looked up by its token, so a
    /// missing one is re-armed.
    #[tokio::test]
    async fn a_stale_timer_does_not_mask_a_newer_pending_apply() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        let token = m
            .apply(&plan, Some(Duration::from_secs(120)))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(revert_unit(&token), revert_unit("an-older-token"));
        assert!(revert_unit(&token).starts_with("kubeify-firewall-revert-"));
        // Every other unit (the older apply's timer) is active; this
        // apply's own timer and service are gone.
        for unit in ["timer", "service"] {
            exec.fail.lock().unwrap().push(format!(
                "systemctl is-active --quiet {}.{unit}",
                revert_unit(&token)
            ));
        }
        exec.log.lock().unwrap().clear();
        assert!(matches!(
            m.settle_pending().await.unwrap(),
            Settled::Rearmed(_)
        ));
        let log = exec.log.lock().unwrap().join("\n");
        assert!(
            log.contains(&format!("systemd-run --unit={}", revert_unit(&token))),
            "{log}"
        );
        // The control plane sees the pending apply and its deadline.
        let st = m.status().await;
        assert!(st.pending && st.pending_deadline.is_some(), "{st:?}");
        assert!(m.confirm().await.unwrap());
        let st = m.status().await;
        assert!(!st.pending && st.pending_deadline.is_none(), "{st:?}");
    }

    /// N1: a refresh never stays frozen behind a pending apply that
    /// outlived its timer: it is reverted, then the refresh goes on with
    /// the newest mesh inputs.
    #[tokio::test]
    async fn a_refresh_settles_a_stale_pending_apply() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        m.apply(&plan, Some(Duration::from_secs(60))).await.unwrap();
        let mut more = mesh();
        more.wg_sources.push("203.0.113.6".parse().unwrap());
        // Pending and in time: only recorded.
        assert!(!m.update_mesh(&more).await.unwrap());
        assert!(m.pending().is_some());
        edit_state(dir.path(), |v| {
            v["pending_deadline"] = (now_unix() - 3600).into()
        });
        exec.fail.lock().unwrap().push("systemctl is-active".into());
        // Overdue: reverted, and (managed here, as no agent.toml restores
        // the settings) the newest inputs are applied as usual.
        m.refresh().await.unwrap();
        assert!(m.pending().is_none());
        let table = exec.table.lock().unwrap().clone().unwrap();
        assert!(table.contains("203.0.113.6"), "{table}");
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
        // A peer joins while the apply is pending: recorded, applied by
        // the first refresh after the confirmation.
        let mut more = mesh();
        more.wg_sources.push("203.0.113.8".parse().unwrap());
        assert!(!m.update_mesh(&more).await.unwrap());
        assert!(m.confirm().await.unwrap());
        assert!(m.refresh().await.unwrap());
        assert!(
            exec.table
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_default()
                .contains("203.0.113.8")
        );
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
            docker_certs_dir: None,
            mesh_endpoint: None,
            mesh_listen_port: None,
            firewall: Settings::default(),
            allow_host_shell: true,
            allow_privileged_workloads: true,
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
            docker_certs_dir: None,
            mesh_endpoint: None,
            mesh_listen_port: None,
            firewall: settings(),
            allow_host_shell: true,
            allow_privileged_workloads: true,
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

    /// Ports a k3s cluster's resources publish (ServiceLB / node ports)
    /// are let through like Docker-published ports.
    #[tokio::test]
    async fn k3s_published_ports_are_public() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        std::fs::create_dir_all(&p.state_dir).unwrap();
        let st = crate::k3s::HostState {
            role: "server".into(),
            interfaces: vec!["cni0".into(), "flannel.1".into()],
            public_ports: vec![(30432, "tcp".into()), (31053, "udp".into())],
            ..crate::k3s::HostState::default()
        };
        std::fs::write(
            p.state_dir.join("k3s.json"),
            serde_json::to_vec(&st).unwrap(),
        )
        .unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&p, exec, settings());
        let plan = m.plan(&mesh()).await.unwrap();
        assert!(plan.policy.public_tcp.contains(&30432), "{:?}", plan.policy);
        assert!(plan.policy.public_udp.contains(&31053));
        assert!(!plan.policy.public_tcp.contains(&31053));
        // State written before the Service network was recorded: k3s's
        // default.
        assert_eq!(
            plan.policy.cluster_service_cidrs,
            ["10.43.0.0/16".to_owned()].into()
        );
        assert!(
            plan.ruleset
                .contains("ct original proto-dst { 80, 443, 8443, 30432 }")
                || plan.ruleset.contains("30432"),
            "{}",
            plan.ruleset
        );
    }

    /// Cloudflare only (n77): the firewall follows the routing document the
    /// control plane pushed (and the edge's own web ports): restricted when
    /// asked, open again when not, untouched by a document whose section is
    /// invalid.
    #[tokio::test]
    async fn the_cloudflare_section_of_the_routing_document_restricts_the_web_ports() {
        use kubeify_core::routing::origin::{CloudflareOrigin, document_ranges};
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let edge = p.state_dir.join("edge");
        std::fs::create_dir_all(&edge).unwrap();
        std::fs::write(edge.join("web-ports.json"), b"[80,443]").unwrap();
        let write = |cf: Option<CloudflareOrigin>| {
            let doc = kubeify_core::routing::ServerRouting {
                cloudflare: cf,
                ..kubeify_core::routing::ServerRouting::default()
            };
            std::fs::write(edge.join("routing.json"), serde_json::to_vec(&doc).unwrap()).unwrap();
        };
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&p, exec, settings());
        let ranges = document_ranges(&kubeify_core::routing::cloudflare_ips::builtin_ranges());
        write(Some(CloudflareOrigin {
            ranges: ranges.clone(),
            firewall_only: true,
            ..CloudflareOrigin::default()
        }));
        let plan = m.plan(&mesh()).await.unwrap();
        let o = plan.policy.origin_only.clone().unwrap();
        assert_eq!(o.tcp, BTreeSet::from([80, 443]));
        assert!(o.v4.contains(&"173.245.48.0/20".to_owned()));
        assert!(o.v6.contains(&"2400:cb00::/32".to_owned()));
        assert!(
            plan.ruleset.contains("tcp dport { 8443 } accept"),
            "{}",
            plan.ruleset
        );
        assert!(plan.ruleset.contains("ip saddr @cloudflare4 accept"));
        // Trusted for headers, but the firewall not restricted.
        write(Some(CloudflareOrigin {
            ranges: ranges.clone(),
            firewall_only: false,
            ..CloudflareOrigin::default()
        }));
        assert!(m.plan(&mesh()).await.unwrap().policy.origin_only.is_none());
        // A section that fails validation restricts nothing.
        write(Some(CloudflareOrigin {
            ranges: vec!["10.0.0.0/8".into()],
            firewall_only: true,
            ..CloudflareOrigin::default()
        }));
        assert!(m.plan(&mesh()).await.unwrap().policy.origin_only.is_none());
        // On a front-door control-plane host the edge does not own 443:
        // only 80 is restricted, the join endpoint on 443 stays public.
        std::fs::write(edge.join("web-ports.json"), b"[80]").unwrap();
        write(Some(CloudflareOrigin {
            ranges,
            firewall_only: true,
            ..CloudflareOrigin::default()
        }));
        let plan = m.plan(&mesh()).await.unwrap();
        assert_eq!(plan.policy.origin_only.unwrap().tcp, BTreeSet::from([80]));
        assert!(
            plan.ruleset.contains("tcp dport { 443, 8443 } accept"),
            "{}",
            plan.ruleset
        );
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

    /// A failed apply is not recorded as applied: the error is reported
    /// and the next refresh retries.
    #[tokio::test]
    async fn a_failed_apply_keeps_the_previous_state_and_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        agent_toml(&p);
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        exec.fail.lock().unwrap().push("nft -f -".into());
        let m = Manager::new(&p, exec.clone(), Settings::default());
        assert!(m.update_mesh(&mesh()).await.is_err());
        let st = m.status().await;
        assert_eq!(st.backend, "", "nothing counts as applied: {st:?}");
        assert!(st.applied_at.is_none());
        assert!(st.error.contains("simulated failure"), "{st:?}");
        // The host recovers: the periodic refresh applies and clears it.
        exec.fail.lock().unwrap().clear();
        assert!(m.refresh().await.unwrap() || m.update_mesh(&mesh()).await.unwrap());
        let st = m.status().await;
        assert_eq!(st.backend, "nftables");
        assert!(st.error.is_empty(), "{st:?}");
        // A later failure keeps the applied policy as the reference.
        let applied = st.ruleset.clone();
        exec.fail.lock().unwrap().push("nft -f -".into());
        let mut more = mesh();
        more.wg_sources.push("203.0.113.77".parse().unwrap());
        assert!(m.update_mesh(&more).await.is_err());
        let st = m.status().await;
        assert_eq!(st.ruleset, applied);
        assert!(!st.error.is_empty());
        exec.fail.lock().unwrap().clear();
        assert!(m.update_mesh(&more).await.unwrap());
        assert!(m.status().await.ruleset.contains("203.0.113.77"));
    }

    /// ufw must deny by default; Kubeify sets it only when asked, and
    /// restores it on revert.
    #[tokio::test]
    async fn ufw_default_allow_is_refused_unless_kubeify_may_change_it() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["ufw".into(), "nft".into()],
            ufw_active: true,
            ufw_default: std::sync::Mutex::new(Some("allow".into())),
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let plan = m.plan(&mesh()).await.unwrap();
        assert_eq!(plan.ufw_default_incoming.as_deref(), Some("allow"));
        let err = m.apply(&plan, None).await.unwrap_err();
        assert!(
            matches!(err, FirewallError::UfwDefaultAllows(ref d) if d == "allow"),
            "{err}"
        );
        let log = exec.log.lock().unwrap().join("\n");
        assert!(!log.contains("ufw allow"), "nothing changed: {log}");
        assert_eq!(m.status().await.backend, "");

        m.set_settings(Settings {
            ufw_default_deny: true,
            ..settings()
        })
        .await;
        let plan = m.plan(&mesh()).await.unwrap();
        m.apply(&plan, None).await.unwrap();
        assert_eq!(exec.ufw_default.lock().unwrap().as_deref(), Some("deny"));
        assert_eq!(m.status().await.backend, "ufw");
        m.revert(RevertMode::All).await.unwrap();
        assert_eq!(exec.ufw_default.lock().unwrap().as_deref(), Some("allow"));
    }

    /// Docker-published ports bypass ufw/firewalld: without nft the apply
    /// is refused; a firewalld default zone that accepts everything too.
    #[tokio::test]
    async fn ufw_without_nft_and_accepting_firewalld_zones_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let ufw_only = Arc::new(FakeExec {
            programs: vec!["ufw".into()],
            ufw_active: true,
            ..FakeExec::default()
        });
        let m = Manager::new(&paths(dir.path()), ufw_only, settings());
        let err = m.plan(&mesh()).await.unwrap_err();
        assert!(matches!(err, FirewallError::NftRequired("ufw")), "{err}");
        assert!(err.to_string().contains("install nftables"));

        let trusted = Arc::new(FakeExec {
            programs: vec!["firewall-cmd".into(), "nft".into()],
            firewalld_zone: Some(("trusted".into(), "ACCEPT".into())),
            ..FakeExec::default()
        });
        let m = Manager::new(
            &paths(dir.path()),
            trusted,
            Settings {
                backend: Some("firewalld".into()),
                ..settings()
            },
        );
        let err = m.plan(&mesh()).await.unwrap_err();
        assert!(
            matches!(err, FirewallError::FirewalldZoneAccepts(ref z) if z == "trusted"),
            "{err}"
        );
        let accept = Arc::new(FakeExec {
            programs: vec!["firewall-cmd".into(), "nft".into()],
            firewalld_zone: Some(("public".into(), "ACCEPT".into())),
            ..FakeExec::default()
        });
        let m = Manager::new(
            &paths(dir.path()),
            accept,
            Settings {
                backend: Some("firewalld".into()),
                ..settings()
            },
        );
        assert!(matches!(
            m.plan(&mesh()).await.unwrap_err(),
            FirewallError::FirewalldZoneAccepts(_)
        ));
        let fine = Arc::new(FakeExec {
            programs: vec!["firewall-cmd".into(), "nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(
            &paths(dir.path()),
            fine,
            Settings {
                backend: Some("firewalld".into()),
                ..settings()
            },
        );
        assert_eq!(m.plan(&mesh()).await.unwrap().backend, Backend::Firewalld);
    }

    /// An unreadable ufw default policy or firewalld zone refuses the
    /// apply (fail closed) instead of assuming it denies; a refresh retries.
    #[tokio::test]
    async fn unreadable_default_policies_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["ufw".into(), "nft".into()],
            ufw_active: true,
            ..FakeExec::default()
        });
        exec.fail.lock().unwrap().push("ufw status verbose".into());
        let m = Manager::new(&paths(dir.path()), exec.clone(), settings());
        let err = m.plan(&mesh()).await.unwrap_err();
        assert!(matches!(err, FirewallError::PolicyUnreadable(_)), "{err}");
        // Even with a plan made earlier, apply re-reads and refuses before
        // changing anything.
        exec.fail.lock().unwrap().clear();
        let plan = m.plan(&mesh()).await.unwrap();
        exec.fail.lock().unwrap().push("ufw status verbose".into());
        let err = m.apply(&plan, None).await.unwrap_err();
        assert!(matches!(err, FirewallError::PolicyUnreadable(_)), "{err}");
        let log = exec.log.lock().unwrap().join("\n");
        assert!(!log.contains("ufw allow"), "nothing changed: {log}");
        assert!(m.status().await.error.contains("cannot read"));
        // Readable again: the next refresh applies.
        exec.fail.lock().unwrap().clear();
        assert!(m.refresh().await.unwrap());
        assert_eq!(m.status().await.backend, "ufw");

        let fw = |fail: &str| {
            let e = Arc::new(FakeExec {
                programs: vec!["firewall-cmd".into(), "nft".into()],
                ..FakeExec::default()
            });
            e.fail.lock().unwrap().push(fail.to_owned());
            e
        };
        for fail in [
            "firewall-cmd --get-default-zone",
            "firewall-cmd --permanent",
        ] {
            let m = Manager::new(
                &paths(dir.path()),
                fw(fail),
                Settings {
                    backend: Some("firewalld".into()),
                    ..settings()
                },
            );
            let err = m.plan(&mesh()).await.unwrap_err();
            assert!(
                matches!(err, FirewallError::PolicyUnreadable(_)),
                "{fail}: {err}"
            );
        }
    }

    /// Service-initiated ufw applies add the allow rules before switching
    /// the default incoming policy to deny.
    #[tokio::test]
    async fn ufw_default_deny_is_set_after_the_allow_rules() {
        let dir = tempfile::tempdir().unwrap();
        let exec = Arc::new(FakeExec {
            programs: vec!["ufw".into(), "nft".into()],
            ufw_active: true,
            ufw_default: std::sync::Mutex::new(Some("allow".into())),
            ..FakeExec::default()
        });
        let m = Manager::new(
            &paths(dir.path()),
            exec.clone(),
            Settings {
                ufw_default_deny: true,
                ..settings()
            },
        );
        assert!(m.update_mesh(&mesh()).await.unwrap());
        let log = exec.log.lock().unwrap().clone();
        let deny = log
            .iter()
            .position(|l| l == "ufw default deny incoming")
            .expect("default deny set");
        let last_allow = log
            .iter()
            .rposition(|l| l.starts_with("ufw allow"))
            .expect("allow rules added");
        assert!(last_allow < deny, "{log:?}");
        assert!(log.iter().any(|l| l.starts_with("ufw allow 22/tcp")));
        assert_eq!(exec.ufw_default.lock().unwrap().as_deref(), Some("deny"));
        // Revert restores the previous default.
        m.revert(RevertMode::All).await.unwrap();
        assert_eq!(exec.ufw_default.lock().unwrap().as_deref(), Some("allow"));
    }

    fn applies(exec: &FakeExec) -> usize {
        exec.log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("nft -f -"))
            .count()
    }

    /// An unconfirmed first apply (installer, revert timer armed) fails:
    /// the service does not retry it while it is pending, and after the
    /// revert timer rolled it back the firewall is unmanaged again and
    /// nothing re-applies it.
    #[tokio::test]
    async fn a_failed_unconfirmed_first_apply_is_not_retried_after_its_revert() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let mut cfg = crate::config::AgentConfig::load(&{
            agent_toml(&p);
            p.clone()
        })
        .unwrap();
        cfg.firewall = Settings::default();
        cfg.save(&p).unwrap();

        let cli_exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        cli_exec.fail.lock().unwrap().push("nft -f -".into());
        let cli = Manager::new(&p, cli_exec, Settings::default());
        cli.set_settings(settings()).await;
        let plan = cli.plan(&mesh()).await.unwrap();
        cli.persist_settings(&settings()).unwrap();
        assert!(
            cli.apply(&plan, Some(Duration::from_secs(120)))
                .await
                .is_err()
        );

        let svc_exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let svc = Manager::new(&p, svc_exec.clone(), Settings::default());
        assert!(svc.settings().await.managed);
        // Pending: neither a refresh nor a mesh change applies anything.
        assert!(!svc.refresh().await.unwrap());
        let mut more = mesh();
        more.wg_sources.push("203.0.113.66".parse().unwrap());
        assert!(!svc.update_mesh(&more).await.unwrap());
        assert_eq!(applies(&svc_exec), 0);

        // The revert timer (another process) rolls it back.
        let timer = Manager::new(
            &p,
            Arc::new(FakeExec {
                programs: vec!["nft".into()],
                ..FakeExec::default()
            }),
            Settings::default(),
        );
        assert_eq!(
            timer.revert(RevertMode::Pending).await.unwrap(),
            Reverted::Removed
        );
        assert!(
            !crate::config::AgentConfig::load(&p)
                .unwrap()
                .firewall
                .managed
        );
        assert!(!svc.refresh().await.unwrap());
        assert!(!svc.update_mesh(&mesh()).await.unwrap());
        assert_eq!(
            applies(&svc_exec),
            0,
            "nothing re-applied the reverted change"
        );
    }

    /// A managed host: an unconfirmed apply opening another port fails,
    /// its revert restores the confirmed policy and settings, and the
    /// service keeps that policy (the extra port never comes back).
    #[tokio::test]
    async fn a_reverted_unconfirmed_change_is_not_reapplied() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        agent_toml(&p);
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let m = Manager::new(&p, exec.clone(), Settings::default());
        assert!(m.update_mesh(&mesh()).await.unwrap());
        assert!(!table(&exec).contains("9999"));

        // `firewall apply --public-tcp 80,443,8443,9999 --confirm-within`.
        let cli = Manager::new(&p, exec.clone(), Settings::default());
        let wider = Settings {
            public_tcp: vec![80, 443, 8443, 9999],
            ..settings()
        };
        cli.set_settings(wider.clone()).await;
        let plan = cli.plan(&mesh()).await.unwrap();
        cli.persist_settings(&wider).unwrap();
        exec.fail.lock().unwrap().push("nft -f -".into());
        assert!(
            cli.apply(&plan, Some(Duration::from_secs(120)))
                .await
                .is_err()
        );
        exec.fail.lock().unwrap().clear();

        let svc = Manager::new(&p, exec.clone(), Settings::default());
        let before = applies(&exec);
        assert!(!svc.refresh().await.unwrap(), "pending: not retried");
        assert_eq!(applies(&exec), before);

        assert_eq!(
            svc.revert(RevertMode::Pending).await.unwrap(),
            Reverted::Restored
        );
        let cfg = crate::config::AgentConfig::load(&p).unwrap();
        assert!(cfg.firewall.managed);
        assert_eq!(cfg.firewall.public_tcp, vec![80, 443, 8443]);
        assert_eq!(svc.last_mesh(), Some(mesh()));
        svc.refresh().await.unwrap();
        assert!(!table(&exec).contains("9999"), "{}", table(&exec));
        assert!(!svc.refresh().await.unwrap(), "stable");
    }

    /// `kubeify-agent firewall apply` persists "managed" and the mesh
    /// inputs before applying: when even the first apply fails, the
    /// service's refresh retries it with those inputs.
    #[tokio::test]
    async fn a_failed_first_apply_is_retried_by_the_service() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        // Right after join: not managed.
        crate::config::AgentConfig {
            server_id: "s".into(),
            server_name: "n".into(),
            join_address: "cp:443".into(),
            control_endpoints: vec![],
            control_server_name: "control.kubeify.internal".into(),
            ca_fingerprint: String::new(),
            docker_socket: "/var/run/docker.sock".into(),
            docker_certs_dir: None,
            mesh_endpoint: None,
            mesh_listen_port: None,
            firewall: Settings::default(),
            allow_host_shell: true,
            allow_privileged_workloads: true,
        }
        .save(&p)
        .unwrap();
        let cli_exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        cli_exec.fail.lock().unwrap().push("nft -f -".into());
        let cli = Manager::new(&p, cli_exec, Settings::default());
        cli.set_settings(settings()).await;
        let plan = cli.plan(&mesh()).await.unwrap();
        cli.persist_settings(&settings()).unwrap();
        assert!(cli.apply(&plan, None).await.is_err());

        // The service process (follows agent.toml).
        let svc_exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            ..FakeExec::default()
        });
        let svc = Manager::new(&p, svc_exec.clone(), Settings::default());
        assert!(svc.settings().await.managed);
        assert!(!svc.status().await.error.is_empty());
        assert!(svc.refresh().await.unwrap(), "retried");
        let st = svc.status().await;
        assert_eq!(st.backend, "nftables");
        assert!(st.error.is_empty(), "{st:?}");
        // With the mesh inputs of the failed attempt.
        assert!(
            table(&svc_exec).contains("203.0.113.5"),
            "{}",
            table(&svc_exec)
        );
        assert_eq!(svc.last_mesh(), Some(mesh()));
    }

    #[test]
    fn ssh_proof_needs_the_session_port_or_agreeing_detection() {
        let allowed: BTreeSet<u16> = [22, 2222].into();
        let e = |session: Option<u16>, t: &[u16], l: &[u16]| SshEvidence {
            session,
            sshd_t: t.iter().copied().collect(),
            listening: l.iter().copied().collect(),
        };
        assert!(e(Some(2222), &[], &[]).proves(&allowed));
        // The session's port is the one that matters.
        assert!(!e(Some(2200), &[22], &[22]).proves(&allowed));
        // No session: sshd -T and the sockets must agree.
        assert!(e(None, &[22], &[22]).proves(&allowed));
        assert!(!e(None, &[22], &[]).proves(&allowed));
        assert!(!e(None, &[22, 2200], &[22, 2200]).proves(&allowed));
        assert!(!e(None, &[], &[]).proves(&allowed));
    }

    #[test]
    fn listing_normalization_ignores_counters() {
        let a = "table inet kubeify {\n\tct status dnat counter packets 3 bytes 180 drop\n}\n";
        let b = "table inet kubeify {\n  ct status dnat counter packets 9 bytes 999 drop\n\n}";
        assert_eq!(normalize_listing(a), normalize_listing(b));
    }
}
