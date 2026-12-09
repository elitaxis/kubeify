//! Kubeify self-update on the agent (Phase 8).
//!
//! - **Release files** (`ReleaseFetch`): the control plane reads channel
//!   pointers, manifests and signatures through the control-plane host's
//!   agent when the release source is a `file://` mirror on that host (the
//!   server container cannot see host paths). Only those four file kinds
//!   are served, never arbitrary paths.
//! - **Control-plane host update** (`SelfUpdateHost`): the agent verifies
//!   the signed manifest with its own trusted key (decision D6), stores it,
//!   and starts `kubeify update` (or `kubeify rollback`) as a transient
//!   systemd unit, so the update survives the agent and the server being
//!   restarted underneath it. `SelfUpdateHostStatus` reads the status file
//!   the CLI keeps.
//! - **Agent update** (`SelfUpdateAgent`): verify the manifest, download the
//!   agent binary for this platform, check its SHA-256 against the signed
//!   manifest, keep the running binary as the previous one, swap atomically
//!   (rename) and restart through systemd. A *pending* marker makes the new
//!   binary prove itself: unless it reaches the control plane (`Welcome`)
//!   within [`CONFIRM_WITHIN`], the previous binary comes back and the old
//!   agent reports the rollback in its next `Hello`. Two independent
//!   guards do that: the new binary's in-process watchdog (armed first
//!   thing in `main`), and — for a new binary that crashes before it gets
//!   that far — a transient systemd timer the *old* binary arms before it
//!   swaps (`systemd-run --on-active`), which runs the kept previous binary
//!   as `kubeify-agent update-guard` and restores it if the marker is still
//!   `pending` ([`guard`]). Older releases are refused
//!   (`SelfUpdateAgentRollback` restores the previous binary on request).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use kubeify_proto::agent::v1 as pb;
use kubeify_release::manifest::{self, MANIFEST_FILE, MAX_MANIFEST_BYTES, SIGNATURE_FILE};
use kubeify_release::source::{MAX_SMALL_FILE_BYTES, ReleaseSource};
use kubeify_release::trust;
use semver::Version;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::config::Paths;

/// Version of this agent.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// A new agent binary must reach the control plane within this time, or
/// the previous binary comes back.
pub const CONFIRM_WITHIN: Duration = Duration::from_secs(300);
/// Where `kubeify` (the CLI) lives on control-plane hosts.
pub const CLI_PATH: &str = "/usr/local/bin/kubeify";
/// Development trust key (development builds only), in the config dir.
pub const DEV_TRUST_KEY_FILE: &str = "dev-trust.pub";
/// Delay between answering an agent update and restarting, so the result
/// reaches the control plane first.
const RESTART_DELAY: Duration = Duration::from_secs(3);

/// The self-update directory in the agent's state directory.
#[must_use]
pub fn dir(paths: &Paths) -> PathBuf {
    paths.state_dir.join("self-update")
}

fn marker_path(paths: &Paths) -> PathBuf {
    dir(paths).join("pending.json")
}

fn previous_path(paths: &Paths) -> PathBuf {
    dir(paths).join("kubeify-agent.previous")
}

/// Rust target triple of release agent binaries for this host.
#[must_use]
pub fn target_triple() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64-unknown-linux-musl"),
        "aarch64" => Some("aarch64-unknown-linux-musl"),
        _ => None,
    }
}

/// The pending (or rolled back) agent update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    /// Version before.
    pub from: String,
    /// Version installed.
    pub to: String,
    /// Unix time by which the new binary must have connected.
    pub deadline: i64,
    /// `pending` or `rolled_back`.
    pub state: String,
    /// Why it was rolled back.
    #[serde(default)]
    pub error: String,
    /// The new binary runs but cannot reach the control plane (none of
    /// its endpoints accepts a connection): it keeps running until this
    /// unix time instead of being rolled back for an outage that is not
    /// its fault ([`CONTROL_PLANE_GRACE`]).
    #[serde(default)]
    pub deferred_until: i64,
    /// Last time the new binary's watchdog wrote this marker (its local
    /// health signal for the external guard).
    #[serde(default)]
    pub alive_at: i64,
}

/// How much longer a new agent binary that runs but cannot reach any
/// control endpoint (a control-plane outage, not the binary's fault) may
/// wait before it is rolled back anyway.
pub const CONTROL_PLANE_GRACE: Duration = Duration::from_secs(30 * 60);

/// Whether a pending update past its deadline is rolled back now:
/// immediately when the control plane is reachable (the new binary had
/// its chance), else only after [`CONTROL_PLANE_GRACE`] more.
#[must_use]
pub fn roll_back_now(now: i64, deadline: i64, control_plane_reachable: bool) -> bool {
    let grace = i64::try_from(CONTROL_PLANE_GRACE.as_secs()).unwrap_or(1800);
    if control_plane_reachable {
        now >= deadline
    } else {
        now >= deadline + grace
    }
}

/// Whether any control endpoint accepts a TCP connection (5 s each).
async fn control_plane_reachable(paths: &Paths) -> bool {
    let Ok(cfg) = crate::config::AgentConfig::load(paths) else {
        // No configuration: nothing to wait for.
        return true;
    };
    let endpoints = cfg.endpoints();
    if endpoints.is_empty() {
        return true;
    }
    for ep in endpoints {
        if let Ok(Ok(_)) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect(ep.as_str()),
        )
        .await
        {
            return true;
        }
    }
    false
}

fn read_marker(paths: &Paths) -> Option<Marker> {
    let bytes = std::fs::read(marker_path(paths)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_marker(paths: &Paths, m: &Marker) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?;
    crate::config::ensure_private_dir(&dir(paths)).map_err(|e| e.to_string())?;
    crate::config::write_private(&marker_path(paths), &bytes).map_err(|e| e.to_string())
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// State directories whose watchdog is armed in this process (agents in
/// tests share a process; production has one).
static ARMED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Arms the watchdog of a pending update (this binary is the new one),
/// first thing in `main`, before anything that could crash or hang. A
/// second call for the same state directory does nothing.
pub fn arm_early(paths: &Paths, stop: CancellationToken) {
    if let Some(m) = read_marker(paths)
        && m.state == "pending"
        && m.to == VERSION
    {
        arm_watchdog(paths, stop);
    }
}

/// Called when the agent starts: arms the watchdog of a pending update
/// (this binary is the new one; no-op when [`arm_early`] did) and returns a
/// warning for the next `Hello` when an update was rolled back.
pub fn on_start(paths: &Paths, stop: CancellationToken) -> Option<String> {
    let m = read_marker(paths)?;
    if m.state == "rolled_back" || m.to != VERSION {
        let _ = std::fs::remove_file(marker_path(paths));
        let why = if m.error.is_empty() {
            String::new()
        } else {
            format!(": {}", m.error)
        };
        return Some(format!(
            "the agent update from {} to {} was rolled back; the agent runs {VERSION} again{why}",
            m.from, m.to
        ));
    }
    arm_watchdog(paths, stop);
    None
}

fn arm_watchdog(paths: &Paths, stop: CancellationToken) {
    {
        let Ok(mut armed) = ARMED.lock() else {
            return;
        };
        if !armed.insert(paths.state_dir.clone()) {
            return;
        }
    }
    let paths = paths.clone();
    tokio::spawn(async move {
        let disarm = |p: &Paths| {
            if let Ok(mut a) = ARMED.lock() {
                a.remove(&p.state_dir);
            }
        };
        loop {
            tokio::select! {
                () = stop.cancelled() => return disarm(&paths),
                () = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
            let Some(m) = read_marker(&paths) else {
                return disarm(&paths); // confirmed
            };
            if now_unix() < m.deadline {
                continue;
            }
            // A control-plane outage is not this binary's fault: keep
            // running (and tell the external guard so) for a while.
            if !roll_back_now(
                now_unix(),
                m.deadline,
                control_plane_reachable(&paths).await,
            ) {
                if m.deferred_until == 0 {
                    tracing::warn!(
                        "no control endpoint accepts connections; the new agent keeps running \
                         (rolled back after {} more minutes without the control plane)",
                        CONTROL_PLANE_GRACE.as_secs() / 60
                    );
                }
                let grace = i64::try_from(CONTROL_PLANE_GRACE.as_secs()).unwrap_or(1800);
                let _ = write_marker(
                    &paths,
                    &Marker {
                        deferred_until: m.deadline + grace,
                        alive_at: now_unix(),
                        ..m
                    },
                );
                continue;
            }
            let error = format!(
                "the new agent did not reach the control plane within {} s",
                CONFIRM_WITHIN.as_secs()
            );
            tracing::error!("{error}; restoring the previous agent binary");
            match restore_previous(&paths, &current_binary()) {
                Ok(()) => {
                    let _ = write_marker(
                        &paths,
                        &Marker {
                            state: "rolled_back".into(),
                            error,
                            ..m
                        },
                    );
                    // systemd (Restart=always) starts the previous binary.
                    std::process::exit(75);
                }
                Err(e) => {
                    tracing::error!(error = %e, "cannot restore the previous agent binary");
                    let _ = std::fs::remove_file(marker_path(&paths));
                    return disarm(&paths);
                }
            }
        }
    });
}

/// What [`guard`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardOutcome {
    /// No pending update (confirmed, or already rolled back).
    Nothing,
    /// The update is pending but its deadline has not passed.
    NotYet,
    /// The previous binary was restored and the agent restarted.
    RolledBack,
}

/// `kubeify-agent update-guard` (run by the transient timer the old binary
/// armed, as the *kept previous* binary): when the update to the new
/// binary is still `pending` after its deadline — the new binary never
/// confirmed it, e.g. because it crashes at start — restore the previous
/// binary over `binary` and restart the service through `restart`.
pub fn guard(
    paths: &Paths,
    binary: &Path,
    restart: &dyn Fn() -> Result<(), String>,
) -> Result<GuardOutcome, String> {
    let Some(m) = read_marker(paths) else {
        return Ok(GuardOutcome::Nothing);
    };
    if m.state != "pending" {
        return Ok(GuardOutcome::Nothing);
    }
    if now_unix() < m.deadline {
        return Ok(GuardOutcome::NotYet);
    }
    // The new binary runs (its watchdog wrote the marker moments ago) and
    // only the control plane is unreachable: its own watchdog decides.
    if m.alive_at >= now_unix() - 60 && now_unix() < m.deferred_until {
        return Ok(GuardOutcome::NotYet);
    }
    restore_previous(paths, binary)?;
    write_marker(
        paths,
        &Marker {
            state: "rolled_back".into(),
            error: format!(
                "the new agent did not reach the control plane within {} s (it may crash at \
                 start); the update guard restored the previous binary",
                CONFIRM_WITHIN.as_secs()
            ),
            ..m
        },
    )?;
    restart()?;
    Ok(GuardOutcome::RolledBack)
}

/// Restarts the agent service (resetting a crash loop's start limit).
pub fn restart_service() -> Result<(), String> {
    let _ = Command::new("systemctl")
        .args(["reset-failed", "kubeify-agent.service"])
        .status();
    match Command::new("systemctl")
        .args(["--no-block", "restart", "kubeify-agent.service"])
        .status()
    {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("systemctl restart exited with {s}")),
        Err(e) => Err(format!("systemctl: {e}")),
    }
}

/// When the transient guard fires after the swap: the confirm window, the
/// restart delay and a margin.
const GUARD_AFTER: Duration = Duration::from_secs(CONFIRM_WITHIN.as_secs() + 60);

/// The `systemd-run` arguments that arm the update guard: a transient
/// timer that runs `previous` (the kept, known-good binary) as
/// `update-guard` once [`GUARD_AFTER`] has passed.
#[must_use]
pub fn guard_unit_args(paths: &Paths, previous: &Path, binary: &Path, to: &str) -> Vec<String> {
    let unit: String = format!("kubeify-agent-update-guard-{to}-{}", now_unix())
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    vec![
        format!("--unit={unit}"),
        "--collect".into(),
        format!("--on-active={}s", GUARD_AFTER.as_secs()),
        "--timer-property=AccuracySec=5s".into(),
        "--description=Kubeify agent update guard".into(),
        "--".into(),
        previous.display().to_string(),
        "--config-dir".into(),
        paths.config_dir.display().to_string(),
        "--state-dir".into(),
        paths.state_dir.display().to_string(),
        "update-guard".into(),
        "--binary".into(),
        binary.display().to_string(),
    ]
}

/// Called on every `Welcome`: the running binary works, so a pending
/// update is confirmed (its marker removed).
pub fn confirm(paths: &Paths) {
    if let Some(m) = read_marker(paths)
        && m.state == "pending"
        && m.to == VERSION
    {
        let _ = std::fs::remove_file(marker_path(paths));
        tracing::info!(from = %m.from, to = %m.to, "agent update confirmed");
    }
}

/// The running binary's path (`/usr/local/bin/kubeify-agent`).
#[must_use]
pub fn current_binary() -> PathBuf {
    std::env::current_exe()
        .ok()
        .map(|p| {
            let s = p.to_string_lossy();
            PathBuf::from(s.trim_end_matches(" (deleted)"))
        })
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin/kubeify-agent"))
}

fn restore_previous(paths: &Paths, binary: &Path) -> Result<(), String> {
    let prev = previous_path(paths);
    let bytes = std::fs::read(&prev).map_err(|e| format!("{}: {e}", prev.display()))?;
    install_binary(binary, &bytes)
}

/// Writes `bytes` next to `binary` and renames it over it (atomic).
fn install_binary(binary: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = binary.with_file_name(format!(
        ".{}.new",
        binary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, binary).map_err(|e| format!("{}: {e}", binary.display()))
}

/// Executes the self-update commands.
#[derive(Debug, Clone)]
pub struct SelfUpdater {
    paths: Paths,
    binary: PathBuf,
    cli: PathBuf,
    systemd: bool,
}

/// A failed self-update command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// Stable code.
    pub code: &'static str,
    /// Message (no secrets).
    pub message: String,
}

fn fail(code: &'static str, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

impl SelfUpdater {
    /// The updater for this agent.
    #[must_use]
    pub fn new(paths: &Paths) -> Self {
        Self {
            paths: paths.clone(),
            binary: current_binary(),
            cli: PathBuf::from(CLI_PATH),
            systemd: Path::new("/run/systemd/system").is_dir(),
        }
    }

    /// Test constructor.
    #[doc(hidden)]
    #[must_use]
    pub fn with_layout(paths: &Paths, binary: PathBuf, cli: PathBuf, systemd: bool) -> Self {
        Self {
            paths: paths.clone(),
            binary,
            cli,
            systemd,
        }
    }

    fn key(&self, source: Option<&str>) -> Result<minisign_verify::PublicKey, Failure> {
        let embedded = trust::embedded();
        let dev_file = self.paths.config_dir.join(DEV_TRUST_KEY_FILE);
        let dev = match embedded.kind {
            trust::BuildKind::Development => std::fs::read_to_string(&dev_file).ok(),
            trust::BuildKind::Release => None,
        };
        let label = dev_file.display().to_string();
        trust::resolve(
            embedded,
            source,
            dev.as_deref().map(|t| (label.as_str(), t)),
        )
        .map(|(k, dev)| {
            if dev {
                tracing::warn!(
                    "DEVELOPMENT BUILD: verifying a release with the development key {label}"
                );
            }
            k
        })
        .map_err(|e| fail("release_untrusted", e.0))
    }

    /// Verifies a signed manifest for `version` from `source`.
    pub fn verify(
        &self,
        bytes: &[u8],
        signature: &str,
        version: &str,
        source: &str,
    ) -> Result<manifest::Manifest, Failure> {
        let version: Version = version
            .parse()
            .map_err(|_| fail("invalid_command", format!("'{version}' is not a version")))?;
        let key = self.key(Some(source))?;
        manifest::verify(bytes, signature, &key, Some(&version))
            .map_err(|e| fail("release_untrusted", e.to_string()))
    }

    /// `ReleaseFetch`: a release file from a `file://` mirror on this host.
    /// The control plane fetches HTTP(S) sources itself and only asks an
    /// agent for host paths its container cannot see, so anything but
    /// `file://` is refused (the agent never makes requests to URLs it is
    /// handed).
    pub async fn release_fetch(&self, c: &pb::ReleaseFetch) -> Result<pb::ReleaseFile, Failure> {
        if !release_fetch_base_allowed(&c.base_url) {
            return Err(fail(
                "invalid_command",
                "release files are only read from a file:// mirror on this host",
            ));
        }
        let limit = allowed_release_path(&c.path)
            .ok_or_else(|| fail("invalid_command", "not a release manifest path"))?;
        let src =
            ReleaseSource::new(&c.base_url).with_user_agent(format!("kubeify-agent/{VERSION}"));
        let url = format!("{}/download/{}", src.base(), c.path);
        let data = tokio::task::spawn_blocking(move || src.fetch(&url, limit))
            .await
            .map_err(|e| fail("internal", e.to_string()))?
            .map_err(|e| {
                if e.is_not_found() {
                    fail("not_found", e.to_string())
                } else {
                    fail("download_failed", e.to_string())
                }
            })?;
        Ok(pb::ReleaseFile { data })
    }

    fn run_dir(&self, run_id: &str) -> Result<PathBuf, Failure> {
        let ok = !run_id.is_empty()
            && run_id.len() <= 64
            && run_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !ok {
            return Err(fail("invalid_command", "invalid run ID"));
        }
        Ok(dir(&self.paths).join("runs").join(run_id))
    }

    fn unit_name(run_id: &str) -> String {
        format!("kubeify-self-update-{run_id}")
    }

    /// `SelfUpdateHost`: verify, then start the CLI detached (or, for
    /// `ContractApplied`, record it in the host's update state).
    pub async fn host(&self, c: &pb::SelfUpdateHost) -> Result<pb::SelfUpdateHostReport, Failure> {
        if c.action == i32::from(pb::self_update_host::Action::ContractApplied) {
            return self.contract_applied(c).await;
        }
        let run_dir = self.run_dir(&c.run_id)?;
        // A repeat of the same command (reconnect, retry) reports.
        if run_dir.join("started").exists() {
            return Ok(self.host_status(&c.run_id));
        }
        if !self.systemd {
            return Err(fail(
                "unsupported",
                "this host has no systemd: run `kubeify update` on it instead",
            ));
        }
        if !self.cli.is_file() {
            return Err(fail(
                "cli_missing",
                format!(
                    "{} is not installed on this host (install it with install.sh), so the \
                     control plane cannot be updated from here",
                    self.cli.display()
                ),
            ));
        }
        let action = pb::self_update_host::Action::try_from(c.action)
            .unwrap_or(pb::self_update_host::Action::Unspecified);
        let mut args: Vec<String> = Vec::new();
        crate::config::ensure_private_dir(&dir(&self.paths))
            .map_err(|e| fail("io", e.to_string()))?;
        crate::config::ensure_private_dir(&dir(&self.paths).join("runs"))
            .map_err(|e| fail("io", e.to_string()))?;
        crate::config::ensure_private_dir(&run_dir).map_err(|e| fail("io", e.to_string()))?;
        let status = run_dir.join("status.json");
        match action {
            pb::self_update_host::Action::Update => {
                if !(c.download_url.starts_with("https://")
                    || c.download_url.starts_with("http://")
                    || c.download_url.starts_with("file://"))
                {
                    return Err(fail("invalid_command", "invalid release source"));
                }
                self.verify(&c.manifest, &c.signature, &c.version, &c.download_url)?;
                crate::config::write_private(&run_dir.join(MANIFEST_FILE), &c.manifest)
                    .map_err(|e| fail("io", e.to_string()))?;
                crate::config::write_private(&run_dir.join(SIGNATURE_FILE), c.signature.as_bytes())
                    .map_err(|e| fail("io", e.to_string()))?;
                args.extend([
                    "update".into(),
                    "--version".into(),
                    c.version.clone(),
                    "--yes".into(),
                    "--manifest-dir".into(),
                    run_dir.display().to_string(),
                    "--download-url".into(),
                    c.download_url.clone(),
                ]);
                if !c.contract {
                    args.push("--no-contract".into());
                }
            }
            pb::self_update_host::Action::Rollback => {
                args.extend(["rollback".into(), "--yes".into()]);
            }
            pb::self_update_host::Action::Unspecified
            | pb::self_update_host::Action::ContractApplied => {
                return Err(fail("invalid_command", "no action"));
            }
        }
        args.extend([
            "--run-id".into(),
            c.run_id.clone(),
            "--status-file".into(),
            status.display().to_string(),
        ]);
        let unit = Self::unit_name(&c.run_id);
        let cli = self.cli.clone();
        let out = tokio::task::spawn_blocking(move || {
            Command::new("systemd-run")
                .arg(format!("--unit={unit}"))
                .arg("--collect")
                .arg("--description=Kubeify self-update")
                .arg("--property=KillMode=process")
                .arg("--")
                .arg(cli)
                .args(&args)
                .output()
        })
        .await
        .map_err(|e| fail("internal", e.to_string()))?
        .map_err(|e| fail("spawn_failed", format!("systemd-run: {e}")))?;
        if !out.status.success() {
            return Err(fail(
                "spawn_failed",
                format!(
                    "systemd-run failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        let _ = crate::config::write_private(&run_dir.join("started"), b"");
        tracing::info!(run = %c.run_id, "started the control-plane host update");
        let mut r = self.host_status(&c.run_id);
        if r.state == "unknown" {
            r.state = "starting".into();
        }
        Ok(r)
    }

    /// `ContractApplied`: `kubeify update-stage contract-applied --version
    /// <v>` (synchronous), so `kubeify rollback` on this host knows the
    /// control plane ran the contract migrations.
    async fn contract_applied(
        &self,
        c: &pb::SelfUpdateHost,
    ) -> Result<pb::SelfUpdateHostReport, Failure> {
        let v: Version = c
            .version
            .parse()
            .map_err(|_| fail("invalid_command", "invalid version"))?;
        if !self.cli.is_file() {
            return Err(fail(
                "cli_missing",
                format!("{} is not installed on this host", self.cli.display()),
            ));
        }
        let cli = self.cli.clone();
        let version = v.to_string();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(cli)
                .args(["update-stage", "contract-applied", "--version", &version])
                .output()
        })
        .await
        .map_err(|e| fail("internal", e.to_string()))?
        .map_err(|e| fail("spawn_failed", e.to_string()))?;
        if !out.status.success() {
            return Err(fail(
                "contract_record_failed",
                format!(
                    "kubeify update-stage contract-applied: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        Ok(pb::SelfUpdateHostReport {
            run_id: c.run_id.clone(),
            state: "succeeded".into(),
            detail: format!("recorded that the contract migrations of {v} ran"),
            version: v.to_string(),
            ..Default::default()
        })
    }

    /// `SelfUpdateHostStatus`.
    #[must_use]
    pub fn host_status(&self, run_id: &str) -> pb::SelfUpdateHostReport {
        let mut r = pb::SelfUpdateHostReport {
            run_id: run_id.to_owned(),
            state: "unknown".into(),
            ..Default::default()
        };
        let Ok(run_dir) = self.run_dir(run_id) else {
            return r;
        };
        if let Ok(bytes) = std::fs::read(run_dir.join("status.json"))
            && let Ok(s) = serde_json::from_slice::<HostStatusFile>(&bytes)
        {
            r.state = s.state;
            r.stage = s.stage;
            r.detail = s.detail;
            r.log_tail = s.log_tail;
            r.version = s.version;
        } else if run_dir.join("started").exists() {
            r.state = "starting".into();
        }
        r.unit_active = self.systemd
            && Command::new("systemctl")
                .args(["is-active", "--quiet", &Self::unit_name(run_id)])
                .status()
                .is_ok_and(|s| s.success());
        // The CLI died without a final state: report it as failed.
        if !r.unit_active && matches!(r.state.as_str(), "running" | "starting") {
            let started_long_ago = std::fs::metadata(run_dir.join("started"))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|e| e > Duration::from_secs(30));
            if started_long_ago {
                r.state = "failed".into();
                if r.detail.is_empty() {
                    r.detail = "the update process ended without reporting a result".into();
                }
            }
        }
        r
    }

    /// `SelfUpdateAgent`: returns the result; the restart follows
    /// [`RESTART_DELAY`] later.
    pub async fn agent(
        &self,
        c: &pb::SelfUpdateAgent,
    ) -> Result<pb::SelfUpdateAgentResult, Failure> {
        let m = self.verify(&c.manifest, &c.signature, &c.version, &c.download_url)?;
        if m.version.to_string() == VERSION {
            return Ok(pb::SelfUpdateAgentResult {
                previous_version: VERSION.into(),
                version: VERSION.into(),
                restarting: false,
            });
        }
        check_not_older(&m.version)?;
        let target =
            target_triple().ok_or_else(|| fail("unsupported", "unsupported CPU architecture"))?;
        let src =
            ReleaseSource::new(&c.download_url).with_user_agent(format!("kubeify-agent/{VERSION}"));
        let bin =
            tokio::task::spawn_blocking(move || src.fetch_binary(&m, "kubeify-agent", target))
                .await
                .map_err(|e| fail("internal", e.to_string()))?
                .map_err(|e| fail("download_failed", e.to_string()))?;
        self.swap(&bin, &c.version)?;
        if self.systemd {
            schedule_restart();
        }
        Ok(pb::SelfUpdateAgentResult {
            previous_version: VERSION.into(),
            version: c.version.clone(),
            restarting: self.systemd,
        })
    }

    /// Serializes swaps and rollbacks on this host: an exclusive `flock`
    /// on `<state dir>/self-update/lock`, held until the returned file is
    /// dropped. A second update or rollback meanwhile is refused.
    fn lock(&self) -> Result<std::fs::File, Failure> {
        use std::os::unix::fs::OpenOptionsExt;
        crate::config::ensure_private_dir(&dir(&self.paths))
            .map_err(|e| fail("io", e.to_string()))?;
        let path = dir(&self.paths).join("lock");
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|e| fail("io", format!("{}: {e}", path.display())))?;
        // A process spawned elsewhere in this process holds a copy of a
        // just-released lock's descriptor until it execs, so a lock dropped
        // a moment ago can still look held: retry briefly before "busy".
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
            if std::time::Instant::now() >= deadline {
                return Err(fail(
                    "busy",
                    "another agent update or rollback is in progress on this host",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok(f)
    }

    /// Keeps the running binary as the previous one, writes the pending
    /// marker and swaps in `bin`. Refused while another update is pending
    /// (its new binary has not confirmed yet): keeping the on-disk binary
    /// as "previous" then would keep the *new* one, and a failing update
    /// could no longer roll back.
    fn swap(&self, bin: &[u8], to: &str) -> Result<(), Failure> {
        let _lock = self.lock()?;
        if let Some(m) = read_marker(&self.paths)
            && m.state == "pending"
        {
            return Err(fail(
                "busy",
                format!(
                    "the agent update from {} to {} has not confirmed yet (the new agent \
                     confirms when it reaches the control plane, or the previous one comes back \
                     within {} s); try again after that",
                    m.from,
                    m.to,
                    CONFIRM_WITHIN.as_secs()
                ),
            ));
        }
        let current = std::fs::read(&self.binary)
            .map_err(|e| fail("io", format!("{}: {e}", self.binary.display())))?;
        crate::config::ensure_private_dir(&dir(&self.paths))
            .map_err(|e| fail("io", e.to_string()))?;
        // Kept executable: the update guard runs it.
        install_binary(&previous_path(&self.paths), &current).map_err(|e| fail("io", e))?;
        write_marker(
            &self.paths,
            &Marker {
                from: VERSION.into(),
                to: to.to_owned(),
                deadline: now_unix()
                    + i64::try_from(CONFIRM_WITHIN.as_secs()).unwrap_or(300)
                    + i64::try_from(RESTART_DELAY.as_secs()).unwrap_or(3),
                state: "pending".into(),
                error: String::new(),
                deferred_until: 0,
                alive_at: 0,
            },
        )
        .map_err(|e| fail("io", e))?;
        // Before the swap: a new binary that crashes at start never arms
        // its own watchdog, so the old one arms an external guard first.
        if let Err(e) = self.arm_guard(to) {
            let _ = std::fs::remove_file(marker_path(&self.paths));
            return Err(e);
        }
        install_binary(&self.binary, bin).map_err(|e| {
            let _ = std::fs::remove_file(marker_path(&self.paths));
            fail("io", e)
        })?;
        tracing::info!(
            from = VERSION,
            to,
            "installed a new agent binary; restarting"
        );
        Ok(())
    }

    fn arm_guard(&self, to: &str) -> Result<(), Failure> {
        if !self.systemd {
            return Ok(());
        }
        let args = guard_unit_args(&self.paths, &previous_path(&self.paths), &self.binary, to);
        let out = Command::new("systemd-run")
            .args(&args)
            .output()
            .map_err(|e| fail("spawn_failed", format!("systemd-run: {e}")))?;
        if !out.status.success() {
            return Err(fail(
                "spawn_failed",
                format!(
                    "cannot arm the update guard (systemd-run: {}); the update was not applied",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        Ok(())
    }

    /// `SelfUpdateAgentRollback`.
    pub fn rollback(&self) -> Result<pb::SelfUpdateAgentResult, Failure> {
        let _lock = self.lock()?;
        let prev = previous_path(&self.paths);
        if !prev.is_file() {
            return Err(fail(
                "not_found",
                "no previous agent binary is kept on this host",
            ));
        }
        restore_previous(&self.paths, &self.binary).map_err(|e| fail("io", e))?;
        let _ = std::fs::remove_file(marker_path(&self.paths));
        if self.systemd {
            schedule_restart();
        }
        Ok(pb::SelfUpdateAgentResult {
            previous_version: VERSION.into(),
            version: String::new(),
            restarting: self.systemd,
        })
    }
}

/// A signed but older release is refused: going back is the explicit
/// rollback command's job (`SelfUpdateAgentRollback`), never an update.
fn check_not_older(to: &Version) -> Result<(), Failure> {
    let running: Version = VERSION
        .parse()
        .map_err(|_| fail("internal", "this agent has an invalid version"))?;
    if *to < running {
        return Err(fail(
            "downgrade_refused",
            format!(
                "release {to} is older than this agent ({running}); an agent update never \
                 installs an older release (roll back with the explicit rollback command)"
            ),
        ));
    }
    Ok(())
}

fn schedule_restart() {
    tokio::spawn(async {
        tokio::time::sleep(RESTART_DELAY).await;
        // Queued in systemd (`--no-block`), so stopping this process does
        // not cancel it.
        match tokio::process::Command::new("systemctl")
            .args(["--no-block", "restart", "kubeify-agent.service"])
            .status()
            .await
        {
            Ok(s) if s.success() => {}
            other => {
                tracing::warn!(
                    ?other,
                    "systemctl restart failed; exiting so systemd restarts us"
                );
                std::process::exit(75);
            }
        }
    });
}

/// The status file `kubeify update --status-file` keeps (also read by the
/// CLI's own tests; keep the field names stable).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostStatusFile {
    /// Run ID.
    pub run_id: String,
    /// `running`, `succeeded`, `failed`, `rolled_back`.
    pub state: String,
    /// Current stage.
    pub stage: String,
    /// One line.
    pub detail: String,
    /// Newest output lines.
    pub log_tail: String,
    /// Version the host runs now.
    pub version: String,
}

/// Whether `ReleaseFetch` may read from `base`: a local `file://` mirror
/// only (an absolute path, no host part).
fn release_fetch_base_allowed(base: &str) -> bool {
    base.strip_prefix("file://")
        .is_some_and(|p| p.starts_with('/') && !p.split('/').any(|s| s == ".."))
}

/// The size limit for an allowed release path, `None` when not allowed.
#[must_use]
pub fn allowed_release_path(path: &str) -> Option<u64> {
    if path == "channel/stable.json" || path == "channel/beta.json" {
        return Some(MAX_SMALL_FILE_BYTES);
    }
    let (dir, file) = path.split_once('/')?;
    let version = dir.strip_prefix('v')?;
    if version.parse::<Version>().is_err() || version.contains('/') {
        return None;
    }
    match file {
        MANIFEST_FILE => Some(MAX_MANIFEST_BYTES),
        SIGNATURE_FILE => Some(MAX_SMALL_FILE_BYTES),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(dir: &Path) -> Paths {
        Paths {
            config_dir: dir.join("etc"),
            state_dir: dir.join("var"),
        }
    }

    /// Security review (info): the agent reads release files only from a
    /// local mirror; the control plane fetches HTTP(S) sources itself.
    #[test]
    fn release_fetch_reads_local_mirrors_only() {
        assert!(release_fetch_base_allowed("file:///srv/kubeify-mirror"));
        for bad in [
            "https://github.com/elitaxis/kubeify/releases",
            "http://169.254.169.254/latest",
            "file://host/srv/mirror",
            "file:///srv/../etc",
            "ftp://x/y",
            "",
        ] {
            assert!(!release_fetch_base_allowed(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn release_fetch_refuses_remote_bases() {
        let dir = tempfile::tempdir().unwrap();
        let u = SelfUpdater::with_layout(
            &paths(dir.path()),
            dir.path().join("bin/kubeify-agent"),
            dir.path().join("kubeify"),
            false,
        );
        let e = u
            .release_fetch(&pb::ReleaseFetch {
                base_url: "https://example.com/releases".into(),
                path: "channel/stable.json".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(e.code, "invalid_command");
    }

    #[test]
    fn only_release_metadata_paths_are_served() {
        assert!(allowed_release_path("channel/stable.json").is_some());
        assert!(allowed_release_path("channel/beta.json").is_some());
        assert_eq!(
            allowed_release_path("v1.2.3-rc.1/manifest.json"),
            Some(MAX_MANIFEST_BYTES)
        );
        assert!(allowed_release_path("v1.2.3/manifest.json.minisig").is_some());
        for bad in [
            "../../etc/shadow",
            "v1.2.3/../../../etc/shadow",
            "v1.2.3/kubeify-agent-x86_64-unknown-linux-musl",
            "channel/other.json",
            "vlatest/manifest.json",
            "/etc/passwd",
            "",
        ] {
            assert!(allowed_release_path(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn swap_keeps_the_previous_binary_and_rollback_restores_it() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let bin = dir.path().join("bin/kubeify-agent");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"old agent").unwrap();
        let u = SelfUpdater::with_layout(&p, bin.clone(), dir.path().join("kubeify"), false);
        u.swap(b"new agent", "9.9.9").unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"new agent");
        let m = read_marker(&p).unwrap();
        assert_eq!(
            (m.from.as_str(), m.to.as_str(), m.state.as_str()),
            (VERSION, "9.9.9", "pending")
        );
        assert!(m.deadline > now_unix());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&bin).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let r = u.rollback().unwrap();
        assert!(!r.restarting);
        assert_eq!(std::fs::read(&bin).unwrap(), b"old agent");
        assert!(read_marker(&p).is_none());
    }

    /// Council R1 (GLM low 4): a control-plane outage does not roll a
    /// running new agent back at once (fleet-wide); the external guard
    /// leaves a new binary alone while its watchdog reports it alive.
    #[test]
    fn a_control_plane_outage_defers_the_rollback() {
        let grace = i64::try_from(CONTROL_PLANE_GRACE.as_secs()).unwrap();
        assert!(!roll_back_now(100, 200, true));
        assert!(roll_back_now(200, 200, true));
        assert!(!roll_back_now(200, 200, false));
        assert!(!roll_back_now(200 + grace - 1, 200, false));
        assert!(roll_back_now(200 + grace, 200, false));

        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let bin = dir.path().join("bin/kubeify-agent");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"old").unwrap();
        let u = SelfUpdater::with_layout(&p, bin.clone(), dir.path().join("kubeify"), false);
        u.swap(b"new", "9.9.9").unwrap();
        let restart = || Ok(());
        // Past the deadline, but the new binary's watchdog deferred and
        // wrote the marker just now: the guard waits.
        let mut m = read_marker(&p).unwrap();
        m.deadline = now_unix() - 10;
        m.deferred_until = now_unix() + 600;
        m.alive_at = now_unix();
        write_marker(&p, &m).unwrap();
        assert_eq!(guard(&p, &bin, &restart).unwrap(), GuardOutcome::NotYet);
        assert_eq!(std::fs::read(&bin).unwrap(), b"new");
        // The watchdog went silent (the binary died): the guard acts.
        m.alive_at = now_unix() - 120;
        write_marker(&p, &m).unwrap();
        assert_eq!(guard(&p, &bin, &restart).unwrap(), GuardOutcome::RolledBack);
        assert_eq!(std::fs::read(&bin).unwrap(), b"old");
    }

    /// Council R1 (GLM M4): a second update while the first is pending
    /// (and a concurrent swap or rollback) is refused, so the kept previous
    /// binary is never replaced by the new one.
    #[test]
    fn a_second_swap_while_pending_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let bin = dir.path().join("bin/kubeify-agent");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"old agent").unwrap();
        let u = SelfUpdater::with_layout(&p, bin.clone(), dir.path().join("kubeify"), false);
        u.swap(b"new agent", "9.9.9").unwrap();
        let e = u.swap(b"newer agent", "9.9.10").unwrap_err();
        assert_eq!(e.code, "busy", "{e:?}");
        assert_eq!(std::fs::read(&bin).unwrap(), b"new agent");
        assert_eq!(std::fs::read(previous_path(&p)).unwrap(), b"old agent");
        assert_eq!(read_marker(&p).unwrap().to, "9.9.9");

        // While another process holds the lock, swap and rollback refuse.
        let held = u.lock().unwrap();
        let other = SelfUpdater::with_layout(&p, bin.clone(), dir.path().join("kubeify"), false);
        assert_eq!(other.lock().unwrap_err().code, "busy");
        assert_eq!(other.rollback().unwrap_err().code, "busy");
        drop(held);
        // The rollback restores the original (not the new) binary.
        other.rollback().unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"old agent");
        assert!(read_marker(&p).is_none());
        // Once nothing is pending, an update works again.
        u.swap(b"newer agent", "9.9.10").unwrap();
        assert_eq!(std::fs::read(&bin).unwrap(), b"newer agent");
    }

    /// M2: a new binary that exits at once never arms its own watchdog;
    /// the guard the old binary armed brings the previous binary back.
    #[test]
    fn the_update_guard_restores_a_crashing_new_binary() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let bin = dir.path().join("bin/kubeify-agent");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, b"#!/bin/sh\necho old-agent\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let u = SelfUpdater::with_layout(&p, bin.clone(), dir.path().join("kubeify"), false);
        u.swap(b"#!/bin/sh\nexit 1\n", "9.9.9").unwrap();
        // The kept previous binary is executable (the guard runs it).
        assert_eq!(
            std::fs::metadata(previous_path(&p))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0o111
        );
        // The new binary crashes immediately.
        let run = |b: &Path| std::process::Command::new(b).output().unwrap();
        assert_eq!(run(&bin).status.code(), Some(1));
        let restarts = std::cell::Cell::new(0);
        let restart = || {
            restarts.set(restarts.get() + 1);
            Ok(())
        };
        // Before the deadline: nothing.
        assert_eq!(guard(&p, &bin, &restart).unwrap(), GuardOutcome::NotYet);
        let mut m = read_marker(&p).unwrap();
        m.deadline = now_unix() - 1;
        write_marker(&p, &m).unwrap();
        assert_eq!(guard(&p, &bin, &restart).unwrap(), GuardOutcome::RolledBack);
        assert_eq!(restarts.get(), 1);
        let out = run(&bin);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "old-agent");
        let m = read_marker(&p).unwrap();
        assert_eq!(m.state, "rolled_back");
        // Reported once by the old agent; a second guard run does nothing.
        assert_eq!(guard(&p, &bin, &restart).unwrap(), GuardOutcome::Nothing);
        assert_eq!(restarts.get(), 1);
        // The guard unit runs the kept previous binary, after the window.
        let a = guard_unit_args(&p, &previous_path(&p), &bin, "9.9.9");
        assert!(a.iter().any(|x| x == "--collect"));
        let on_active = format!("--on-active={}s", GUARD_AFTER.as_secs());
        assert!(a.contains(&on_active), "{a:?}");
        assert!(GUARD_AFTER > CONFIRM_WITHIN);
        let tail: Vec<&str> = a
            .iter()
            .skip_while(|x| *x != "--")
            .map(String::as_str)
            .collect();
        assert_eq!(tail[1], previous_path(&p).display().to_string());
        assert!(tail.contains(&"update-guard") && tail.contains(&"--binary"));
        assert!(
            a[0].starts_with("--unit=kubeify-agent-update-guard-9-9-9-"),
            "{a:?}"
        );
    }

    /// L1: older releases are refused by the update command.
    #[test]
    fn older_releases_are_refused() {
        let running: Version = VERSION.parse().unwrap();
        let older = Version::new(0, 0, 0);
        assert!(older < running);
        assert_eq!(
            check_not_older(&older).unwrap_err().code,
            "downgrade_refused"
        );
        assert!(check_not_older(&running).is_ok());
        let newer = Version::new(running.major + 1, 0, 0);
        assert!(check_not_older(&newer).is_ok());
    }

    #[tokio::test]
    async fn early_arming_is_not_repeated() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        write_marker(
            &p,
            &Marker {
                from: "0.0.1".into(),
                to: VERSION.into(),
                deadline: now_unix() + 600,
                state: "pending".into(),
                error: String::new(),
                deferred_until: 0,
                alive_at: 0,
            },
        )
        .unwrap();
        let stop = CancellationToken::new();
        arm_early(&p, stop.clone());
        assert!(ARMED.lock().unwrap().contains(&p.state_dir));
        // `on_start` later in the same process does not arm a second one.
        assert!(on_start(&p, stop.clone()).is_none());
        assert_eq!(
            ARMED
                .lock()
                .unwrap()
                .iter()
                .filter(|d| **d == p.state_dir)
                .count(),
            1
        );
        stop.cancel();
    }

    #[tokio::test]
    async fn markers_are_confirmed_or_reported() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        // This binary is the new one: confirmed by the first Welcome.
        write_marker(
            &p,
            &Marker {
                from: "0.0.1".into(),
                to: VERSION.into(),
                deadline: now_unix() + 600,
                state: "pending".into(),
                error: String::new(),
                deferred_until: 0,
                alive_at: 0,
            },
        )
        .unwrap();
        let stop = CancellationToken::new();
        assert!(on_start(&p, stop.clone()).is_none());
        confirm(&p);
        assert!(read_marker(&p).is_none());
        stop.cancel();
        // The previous binary came back: reported once.
        write_marker(
            &p,
            &Marker {
                from: VERSION.into(),
                to: "9.9.9".into(),
                deadline: now_unix(),
                state: "rolled_back".into(),
                error: "did not connect".into(),
                deferred_until: 0,
                alive_at: 0,
            },
        )
        .unwrap();
        let note = on_start(&p, CancellationToken::new()).unwrap();
        assert!(
            note.contains("rolled back") && note.contains("did not connect"),
            "{note}"
        );
        assert!(read_marker(&p).is_none());
        assert!(on_start(&p, CancellationToken::new()).is_none());
    }

    #[tokio::test]
    async fn host_updates_need_systemd_the_cli_and_a_trusted_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let p = paths(dir.path());
        let cli = dir.path().join("kubeify");
        let u = SelfUpdater::with_layout(&p, dir.path().join("a"), cli.clone(), false);
        let cmd = pb::SelfUpdateHost {
            run_id: "0192-abc".into(),
            action: pb::self_update_host::Action::Update.into(),
            version: "1.0.0".into(),
            manifest: b"{}".to_vec(),
            signature: "x".into(),
            download_url: "file:///srv/mirror".into(),
            contract: false,
        };
        assert_eq!(u.host(&cmd).await.unwrap_err().code, "unsupported");
        let u = SelfUpdater::with_layout(&p, dir.path().join("a"), cli.clone(), true);
        assert_eq!(u.host(&cmd).await.unwrap_err().code, "cli_missing");
        std::fs::write(&cli, b"#!/bin/sh\n").unwrap();
        // Development build without a development key: untrusted.
        assert_eq!(u.host(&cmd).await.unwrap_err().code, "release_untrusted");
        let bad = pb::SelfUpdateHost {
            run_id: "../x".into(),
            ..cmd
        };
        assert_eq!(u.host(&bad).await.unwrap_err().code, "invalid_command");
        assert_eq!(u.host_status("nope").state, "unknown");
    }
}
