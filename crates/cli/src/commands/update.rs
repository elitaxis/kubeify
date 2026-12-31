//! `kubeify update` and `kubeify rollback` on the control-plane host
//! (Phase 8), for single-host installs, recovery, and as the host half of
//! the dashboard's rolling update (the control-plane host's agent starts
//! `kubeify update --run-id … --status-file …` detached).
//!
//! `kubeify update` (as the installed CLI, release A):
//!
//! 1. **verify**: the signed manifest of the target X (channel head,
//!    `--version`, or `--manifest-dir` for an uploaded/air-gapped one),
//!    with the same trust rules as `install`; X must be newer than A,
//!    A ≥ X's `min_compatible_version`, same Postgres major.
//! 2. **download**: X's `kubeify` binary (SHA-256 from the signed
//!    manifest) into `releases/X/`; A's binary and manifest stay in
//!    `releases/A/` for a rollback.
//! 3. **expand** (`kubeify-X update-stage expand`): X pulls its images by
//!    digest and applies X's *expand* migrations in a one-off container of
//!    X's server image while A keeps serving.
//! 4. **swap** (`kubeify-X install --yes`): X's installer reconciles the
//!    stack (readiness-gated container replacement, the dashboard checked
//!    through Traefik, X's agent on this host).
//! 5. **verify**: a live control-plane instance on X and this host's agent
//!    back on X.
//! 6. **contract** (unless `--no-contract`): X's contract migrations — the
//!    point after which A can no longer run against the database.
//!
//! Any failure in 4–5 rolls back automatically: A's own installer
//! (`releases/A/kubeify install`, allowed because X's contract migrations
//! did not run) brings A's containers back. Expand migrations are backward
//! compatible by convention, so A works against the expanded schema.
//!
//! `kubeify rollback` does the same return to the recorded previous
//! release on request (refused once the contract migrations ran).

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use base64::Engine as _;
use semver::Version;
use serde::{Deserialize, Serialize};

use super::admin::{SERVER_BIN, run_json};
use crate::cli::{Cli, RollbackArgs, UpdateArgs, UpdateStage, UpdateStageArgs};
use crate::docker::DockerApi;
use crate::error::{Error, Result};
use crate::host::{FileWriter, Ownership};
use crate::manifest::{self, Channel, MANIFEST_FILE, Manifest, SIGNATURE_FILE};
use crate::prompt::{self, Answer};
use crate::release::ReleaseSource;
use crate::selfupdate::{self as su, Progress};
use crate::stack::{Images, Layout, Names};
use crate::state::{self, InstallState, Status};
use crate::{trust, ui};

/// How long the new release may take to show a live instance and this
/// host's agent after the swap.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(300);

/// `kubeify-server update status --json`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerStatus {
    /// Server version answering.
    pub version: String,
    /// Applied migration versions.
    pub applied: Vec<i64>,
    /// Live control-plane instances.
    pub instances: Vec<InstanceRow>,
    /// Control-plane hosts' agents.
    pub agents: Vec<AgentRow>,
    /// Newest successful self-backup (unix seconds).
    pub last_backup_at: Option<i64>,
    /// Settings: a recent self-backup is required.
    pub require_backup: bool,
    /// Settings: how recent (hours).
    pub backup_max_age_hours: i64,
    /// Settings: channel.
    pub channel: String,
    /// The control plane ran the running release's contract migrations.
    pub contract_applied: bool,
    /// Why the answering release's contract migrations must wait (the
    /// control plane's own rule); `None` from a server that predates it.
    pub contract_blockers: Option<Vec<String>>,
    /// Control-plane hosts (`None`: an older server; count `agents`).
    pub control_plane_hosts: Option<usize>,
    /// The active update run, if any.
    pub active_run: Option<String>,
    /// Who holds the control-plane replacement lease.
    pub replacement_lease: Option<String>,
    /// Something is Tailscale only: why a release that does not know it
    /// cannot be rolled back to.
    pub tailscale_only: Option<String>,
    /// The releases that ran here and know Tailscale-only domains.
    pub tailscale_releases: Vec<String>,
}

impl ServerStatus {
    pub(crate) fn hosts(&self) -> usize {
        self.control_plane_hosts.unwrap_or(self.agents.len())
    }
}

/// Whether contract migrations may run after a plain upgrade
/// (`install.sh` / `kubeify install` with a newer release, not managed by
/// `kubeify update`): only on a single-host control plane whose gate
/// (the control plane's `contract_blockers`) is clear. With more hosts the
/// control plane (or the next `kubeify update`) runs them once every host
/// runs the release.
pub(crate) fn unmanaged_contract_gate(s: &ServerStatus) -> std::result::Result<(), String> {
    if s.hosts() > 1 {
        return Err(format!(
            "{} control-plane hosts: they run once every host runs this release",
            s.hosts()
        ));
    }
    match &s.contract_blockers {
        None => Err("the control plane cannot report its contract gate".into()),
        Some(b) if !b.is_empty() => Err(b.join("; ")),
        Some(_) => Ok(()),
    }
}

/// A live instance.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct InstanceRow {
    /// Version.
    pub version: String,
    /// Container host name.
    pub hostname: String,
}

/// A control-plane host's agent.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct AgentRow {
    /// Server ID.
    pub id: String,
    /// Agent version.
    pub version: String,
    /// Connected.
    pub online: bool,
}

pub(crate) async fn server_status(docker: &dyn DockerApi, prefix: &str) -> Result<ServerStatus> {
    let argv = [SERVER_BIN, "update", "status", "--json"].map(String::from);
    run_json(docker, prefix, &argv).await
}

fn writer() -> FileWriter {
    FileWriter {
        ownership: if crate::host::is_root() {
            Ownership::Strict
        } else {
            Ownership::Relaxed
        },
    }
}

/// The trust key for `url`, with the stored development key for
/// development builds.
fn key_for(
    layout: &Layout,
    url: &str,
    explicit: Option<&Path>,
) -> Result<(minisign_verify::PublicKey, Option<PathBuf>)> {
    let dev_path = match (trust::embedded().kind, explicit) {
        (_, Some(p)) => Some(p.to_path_buf()),
        (trust::BuildKind::Development, None) => {
            let p = su::dev_key_path(layout);
            p.is_file().then_some(p)
        }
        (trust::BuildKind::Release, None) => None,
    };
    let text = match &dev_path {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| Error::io(p, e))?),
        None => None,
    };
    let (key, dev) = trust::resolve(
        trust::embedded(),
        url,
        dev_path.as_deref().zip(text.as_deref()),
    )?;
    if dev {
        ui::warn(
            "DEVELOPMENT BUILD: verifying with a development key. This must never be used for \
             real installations.",
        );
    }
    Ok((key, dev_path))
}

/// Reads and verifies `manifest.json` + `.minisig` from `dir`.
fn manifest_from_dir(
    dir: &Path,
    key: &minisign_verify::PublicKey,
    version: Option<&Version>,
) -> Result<(Manifest, Vec<u8>, String)> {
    let m = dir.join(MANIFEST_FILE);
    let s = dir.join(SIGNATURE_FILE);
    let bytes = std::fs::read(&m).map_err(|e| Error::io(&m, e))?;
    let sig = std::fs::read_to_string(&s).map_err(|e| Error::io(&s, e))?;
    let manifest = manifest::verify(&bytes, &sig, key, version)?;
    Ok((manifest, bytes, sig))
}

fn installed(layout: &Layout) -> Result<InstallState> {
    let st = state::load(layout)?.ok_or_else(|| {
        Error::Conflict("Kubeify is not installed on this host (no install.json)".into())
    })?;
    if st.status != Status::Installed {
        return Err(Error::Conflict(format!(
            "the last install run did not finish ({:?}{}); repair it with `kubeify install` first",
            st.status,
            st.failed_step
                .as_deref()
                .map(|s| format!(" in step \"{s}\""))
                .unwrap_or_default()
        )));
    }
    Ok(st)
}

/// A lock so two updates never run at once on a host.
struct Lock(PathBuf);

impl Lock {
    fn take(layout: &Layout) -> Result<Self> {
        let p = layout.base.join("update.lock");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
        {
            Ok(_) => Ok(Self(p)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = std::fs::metadata(&p)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(3 * 3600));
                if stale {
                    let _ = std::fs::remove_file(&p);
                    return Self::take(layout);
                }
                Err(Error::Conflict(format!(
                    "another `kubeify update`/`rollback` is running on this host ({} exists)",
                    p.display()
                )))
            }
            Err(e) => Err(Error::io(&p, e)),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn plan_text(from: &Manifest, to: &Manifest, applied: &[i64], registry: Option<&str>) -> String {
    let mut out = format!(
        "Update Kubeify {} -> {} ({} channel, released {})\nRelease notes: {}\n",
        from.version,
        to.version,
        to.channel,
        to.released_at.date(),
        to.notes_url()
    );
    let a = Images::from_manifest(from, registry).ok();
    let b = Images::from_manifest(to, registry).ok();
    if let (Some(a), Some(b)) = (a, b) {
        for (name, x, y) in [
            ("server", a.server, b.server),
            ("traefik", a.traefik, b.traefik),
            ("postgres", a.postgres, b.postgres),
        ] {
            if x == y {
                out.push_str(&format!("  = {name:<9} {y}\n"));
            } else {
                out.push_str(&format!("  ~ {name:<9} {y}\n"));
            }
        }
    }
    let applied: std::collections::BTreeSet<i64> = applied.iter().copied().collect();
    for (phase, label) in [
        (
            manifest::MigrationPhase::Expand,
            "expand (while the current release serves)",
        ),
        (
            manifest::MigrationPhase::Contract,
            "contract (after the swap; no rollback after these)",
        ),
    ] {
        let list = to.pending_migrations(&applied, phase);
        if !list.is_empty() {
            out.push_str(&format!("  Migrations, {label}:\n"));
            for m in list {
                out.push_str(&format!("    {} {}\n", m.version, m.description));
            }
        }
    }
    out
}

/// `kubeify update`.
#[allow(clippy::too_many_lines)]
pub async fn run(cli: &Cli, args: &UpdateArgs) -> Result<ExitCode> {
    crate::host::check_platform()?;
    if !crate::host::is_root() && !args.check {
        return Err(Error::NotRoot("update"));
    }
    if !args.check {
        crate::logging::init(Some(&cli.log_file), cli.verbose)?;
    }
    let layout = Layout::new(&cli.state_dir);
    let st = installed(&layout)?;
    let current: Version = crate::VERSION
        .parse()
        .map_err(|e| Error::Invalid(format!("this binary has an invalid version: {e}")))?;
    if st.version != current {
        return Err(Error::Conflict(format!(
            "this kubeify binary is {current} but Kubeify {} is installed; run the installed \
             release's CLI ({})",
            st.version,
            su::CLI_PATH
        )));
    }
    let download_url = args
        .download_url
        .clone()
        .unwrap_or_else(|| st.download_url.clone());
    let (key, dev_key) = key_for(&layout, &download_url, args.dev_trust_key.as_deref())?;
    let source = ReleaseSource::new(&download_url);

    // 1. verify
    let (target, bytes, sig) = if let Some(dir) = &args.manifest_dir {
        manifest_from_dir(dir, &key, args.version.as_ref())?
    } else {
        let version = match &args.version {
            Some(v) => v.clone(),
            None => {
                let channel = args.channel.unwrap_or(Channel::Stable);
                let s = source.clone();
                let head = tokio::task::spawn_blocking(move || s.newest_for(channel))
                    .await
                    .map_err(|e| Error::Invalid(format!("check task failed: {e}")))??;
                match head {
                    Some(v) if kubeify_release::update::offered(&current, channel, &v) => v,
                    _ => {
                        ui::out(&format!(
                            "Kubeify {current} is up to date on the {channel} channel."
                        ));
                        return Ok(ExitCode::SUCCESS);
                    }
                }
            }
        };
        let s = source.clone();
        let k = key.clone();
        tokio::task::spawn_blocking(move || s.fetch_manifest(&version, &k))
            .await
            .map_err(|e| Error::Invalid(format!("download task failed: {e}")))??
    };
    let pg_major = (st.database == state::DatabaseState::Bundled).then_some(st.postgres_major);
    kubeify_release::update::check_upgrade(&current, &target, pg_major)
        .map_err(|e| Error::Conflict(e.to_string()))?;
    let (engine, _) = super::connect_docker().await?;
    let status = server_status(&engine, &st.prefix).await.ok();
    let from_manifest = manifest_from_dir(&layout.release_dir(), &key, Some(&current))
        .map(|(m, _, _)| m)
        .ok();
    match &from_manifest {
        Some(from) => ui::out(&plan_text(
            from,
            &target,
            status.as_ref().map(|s| s.applied.as_slice()).unwrap_or(&[]),
            st.registry.as_deref(),
        )),
        None => ui::out(&format!("Update Kubeify {current} -> {}", target.version)),
    }
    if args.check {
        return Ok(ExitCode::SUCCESS);
    }
    // Self-backup policy (the control plane checked it already when it
    // started this run).
    if args.run_id.is_none()
        && let Some(s) = &status
        && s.require_backup
    {
        let max_age = s.backup_max_age_hours.max(1) * 3600;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let fresh = s.last_backup_at.is_some_and(|t| now - t <= max_age);
        if !fresh && !args.skip_backup_check {
            return Err(Error::Conflict(format!(
                "no successful self-backup in the last {} h (required before updates, see \
                 Settings → Updates). Run `kubeify backup create`, or pass \
                 --skip-backup-check to update anyway",
                s.backup_max_age_hours
            )));
        }
        if !fresh {
            ui::warn("updating without a recent self-backup (--skip-backup-check)");
        }
    }
    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    if !prompt::confirm(answer, "Proceed with the update?")? {
        return Err(Error::Aborted("cancelled; nothing was changed".into()));
    }
    let _lock = Lock::take(&layout)?;
    // One control-plane host replacement at a time, never during the
    // control plane's own update run (whose host half passes --run-id).
    let lease = if args.run_id.is_none() {
        take_lease(&engine, &st.prefix, status.as_ref(), args).await?
    } else {
        None
    };
    let mut p = Progress::new(
        args.status_file.clone(),
        args.run_id.as_deref().unwrap_or("cli"),
        &current.to_string(),
    );
    let outcome = update(
        &layout,
        &st,
        &engine,
        &source,
        &target,
        &bytes,
        &sig,
        dev_key.as_deref(),
        args,
        &mut p,
    )
    .await;
    if args.run_id.is_none() {
        // Also the one the new release reserved when this one got none.
        release_lease(&engine, &st.prefix, &lease.unwrap_or_else(lease_holder)).await;
    }
    match outcome {
        Ok(()) => {
            p.finish(
                "succeeded",
                &format!("Kubeify {} runs on this host", target.version),
                &target.version.to_string(),
            );
            if args.run_id.is_none() {
                // Roll the other servers' agents (the control plane does it
                // in batches; best effort).
                let argv = [
                    SERVER_BIN.to_owned(),
                    "update".to_owned(),
                    "agents".to_owned(),
                    "--from".to_owned(),
                    current.to_string(),
                    "--manifest".to_owned(),
                    base64::engine::general_purpose::STANDARD.encode(&bytes),
                    "--signature".to_owned(),
                    base64::engine::general_purpose::STANDARD.encode(sig.as_bytes()),
                    "--json".to_owned(),
                ];
                match run_json::<serde_json::Value>(&engine, &st.prefix, &argv).await {
                    Ok(_) => ui::out(
                        "The other servers' agents are updated by the control plane in batches \
                         (Settings → Updates).",
                    ),
                    Err(e) => ui::warn(&format!("could not start the agent rollout: {e}")),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(Failure::NothingChanged(e)) => {
            p.finish("failed", &e.to_string(), &current.to_string());
            Err(*e)
        }
        Err(Failure::RolledBack(e)) => {
            p.finish(
                "rolled_back",
                &format!("{e}; Kubeify {current} runs again"),
                &current.to_string(),
            );
            ui::error(
                &format!(
                    "the update to {} failed and was rolled back: {e}",
                    target.version
                ),
                None,
            );
            Ok(ExitCode::FAILURE)
        }
        Err(Failure::RollbackFailed(b)) => {
            let (e, r) = *b;
            let msg = format!(
                "the update to {} failed ({e}) and the automatic rollback to {current} failed \
                 too ({r}). Run `kubeify rollback` or `kubeify install` to repair",
                target.version
            );
            p.finish("failed", &msg, &target.version.to_string());
            Err(Error::Conflict(msg))
        }
    }
}

/// `kubeify-server update lease acquire` answer.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct LeaseReply {
    pub(crate) acquired: bool,
    pub(crate) reason: String,
}

/// Who holds this host's lease.
fn lease_holder() -> String {
    format!(
        "cli:{}",
        crate::host::hostname().unwrap_or_else(|| "unknown-host".into())
    )
}

/// Takes the control-plane replacement lease (`Some(holder)`), or decides
/// that this update may go ahead without one (`None`).
async fn take_lease(
    engine: &dyn DockerApi,
    prefix: &str,
    status: Option<&ServerStatus>,
    args: &UpdateArgs,
) -> Result<Option<String>> {
    let holder = lease_holder();
    let mut argv: Vec<String> = [
        SERVER_BIN, "update", "lease", "acquire", "--holder", &holder, "--json",
    ]
    .map(String::from)
    .to_vec();
    if args.force {
        argv.push("--force".into());
        argv.push("--reason".into());
        argv.push(args.reason.clone().unwrap_or_default());
    }
    match run_json::<LeaseReply>(engine, prefix, &argv).await {
        Ok(r) if r.acquired => {
            if args.force {
                ui::warn("replacing this host with --force (recorded in the audit log)");
            }
            Ok(Some(holder))
        }
        Ok(r) => Err(Error::Conflict(format!(
            "{}; nothing was changed (override with --force --reason \"…\", audited)",
            r.reason
        ))),
        Err(e) => lease_fallback(status, args.force, &e.to_string()).map(|()| None),
    }
}

/// When the lease cannot be asked for (the server is down, or predates the
/// lease): only a single-host control plane with no update run in progress
/// goes ahead. When the host count and the run state are unknown (the
/// control plane cannot be asked at all), or a run is active, or there are
/// more hosts, only --force --reason (DS 7–8 N3).
fn lease_fallback(status: Option<&ServerStatus>, force: bool, why: &str) -> Result<()> {
    if force {
        ui::warn(&format!(
            "cannot take the control-plane replacement lease ({why}); going ahead (--force)"
        ));
        return Ok(());
    }
    match status {
        None => Err(Error::Conflict(format!(
            "the control plane cannot be asked ({why}): whether other control-plane hosts or an \
             update run exist is unknown; nothing was changed (if this host's control plane is \
             down and needs this, pass --force --reason \"…\")"
        ))),
        Some(ServerStatus {
            active_run: Some(run),
            ..
        }) => Err(Error::Conflict(format!(
            "an update run is in progress ({run}); the control plane replaces the hosts itself. \
             Nothing was changed (override with --force --reason \"…\")"
        ))),
        Some(s) if s.hosts() <= 1 => Ok(()),
        Some(s) => Err(Error::Conflict(format!(
            "cannot take the control-plane replacement lease ({why}) on a control plane with {} \
             hosts: update from the dashboard (Settings → Updates), or pass --force --reason \
             \"…\" (audited)",
            s.hosts()
        ))),
    }
}

impl Failure {
    fn nothing(e: Error) -> Self {
        Self::NothingChanged(Box::new(e))
    }
}

enum Failure {
    /// Failed before the swap: the current release keeps running.
    NothingChanged(Box<Error>),
    /// The new release failed its checks; the previous one runs again.
    RolledBack(Box<Error>),
    /// The rollback failed too.
    RollbackFailed(Box<(Error, Error)>),
}

fn dev_flag(cmd: &mut Command, dev_key: Option<&Path>) {
    if let Some(k) = dev_key {
        cmd.arg("--dev-trust-key").arg(k);
    }
}

#[allow(clippy::too_many_arguments)]
async fn update(
    layout: &Layout,
    st: &InstallState,
    engine: &crate::docker::Engine,
    source: &ReleaseSource,
    target: &Manifest,
    bytes: &[u8],
    sig: &str,
    dev_key: Option<&Path>,
    args: &UpdateArgs,
    p: &mut Progress,
) -> std::result::Result<(), Failure> {
    let w = writer();
    let current = st.version.clone();
    let x = target.version.clone();
    // 2. download
    p.stage("download", &format!("Downloading the kubeify {x} binary"));
    let triple = su::target_triple().ok_or_else(|| {
        Failure::nothing(Error::UnsupportedPlatform(std::env::consts::ARCH.into()))
    })?;
    let s = source.clone();
    let m = target.clone();
    let bin = tokio::task::spawn_blocking(move || s.fetch_binary(&m, "kubeify", triple))
        .await
        .map_err(|e| Failure::nothing(Error::Invalid(e.to_string())))?
        .map_err(Failure::nothing)?;
    // Keep the running release for a rollback (its own installer).
    let own = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::read(p).ok());
    let cur_manifest = std::fs::read(layout.release_dir().join(MANIFEST_FILE));
    let cur_sig = std::fs::read_to_string(layout.release_dir().join(SIGNATURE_FILE));
    let (Ok(cur_manifest), Ok(cur_sig)) = (cur_manifest, cur_sig) else {
        return Err(Failure::nothing(Error::Conflict(
            "the installed release's manifest is missing from /etc/kubeify/release; repair \
             with `kubeify install` first"
                .into(),
        )));
    };
    su::keep_release(
        &w,
        layout,
        &current,
        own.as_deref(),
        &cur_manifest,
        &cur_sig,
        None,
    )
    .map_err(Failure::nothing)?;
    su::keep_release(&w, layout, &x, Some(&bin), bytes, sig, Some(&current))
        .map_err(Failure::nothing)?;
    let new_dir = su::release_dir(layout, &x);
    let new_cli = new_dir.join("kubeify");
    p.line(&format!("kubeify {x}: SHA-256 matches the signed manifest"));

    // 3. expand
    p.stage(
        "expand",
        &format!(
            "Pulling {x} images and applying expand migrations (Kubeify {current} keeps serving)"
        ),
    );
    let mut cmd = Command::new(&new_cli);
    cmd.arg("--state-dir")
        .arg(&layout.base)
        .args(["update-stage", "expand", "--manifest-dir"])
        .arg(&new_dir);
    dev_flag(&mut cmd, dev_key);
    su::run_logged(&mut cmd, p).map_err(Failure::nothing)?;

    // 4. swap
    p.stage(
        "swap",
        &format!("Replacing the control plane with {x} (readiness-gated)"),
    );
    let mut cmd = Command::new(&new_cli);
    cmd.arg("--state-dir")
        .arg(&layout.base)
        .args(["install", "--yes", "--download-url", &source_base(args, st)])
        .env(su::ENV_MANIFEST_DIR, &new_dir)
        .env(su::ENV_MANAGED, "1");
    dev_flag(&mut cmd, dev_key);
    let swapped = su::run_logged(&mut cmd, p);

    // 5. verify
    let verified = match swapped {
        Ok(()) => {
            p.stage(
                "verify",
                "Checking the new release (instances, this host's agent)",
            );
            verify(engine, &st.prefix, &x, st.local_agent.as_deref(), p).await
        }
        Err(e) => Err(e),
    };
    if let Err(e) = verified {
        p.stage("rollback", &format!("Rolling back to {current}: {e}"));
        return match rollback_to(layout, &current, &x, dev_key, args, st, p) {
            Ok(()) => Err(Failure::RolledBack(Box::new(e))),
            Err(r) => Err(Failure::RollbackFailed(Box::new((e, r)))),
        };
    }

    // 6. contract
    if args.no_contract {
        p.line("contract migrations are left to the control plane");
    } else {
        p.stage(
            "contract",
            "Applying contract migrations (no rollback after this)",
        );
        let argv = [SERVER_BIN, "migrate", "--phase", "contract"].map(String::from);
        let name = Names::new(&st.prefix).container("server");
        // The control plane's own gate (same rows as its contract step);
        // a server without it: the local rule over the reported rows.
        let blockers = match server_status(engine, &st.prefix).await {
            Ok(s) => s
                .contract_blockers
                .clone()
                .unwrap_or_else(|| contract_blockers(&s, &x.to_string())),
            Err(e) => vec![format!("the control plane cannot be asked ({e})")],
        };
        if !blockers.is_empty() {
            p.line(&format!(
                "contract migrations wait until every control-plane host runs {x}: {}; the \
                 control plane (or the next update) runs them",
                blockers.join("; ")
            ));
        } else {
            match engine.exec(&name, &argv).await {
                Ok(o) if o.exit_code == 0 => {
                    su::mark_contract_applied(&w, layout).map_err(Failure::nothing)?;
                    p.line("contract migrations applied");
                }
                Ok(o) => p.line(&format!(
                    "warning: contract migrations failed ({}); the next update retries them",
                    o.stderr.trim()
                )),
                Err(e) => p.line(&format!(
                    "warning: contract migrations failed ({e}); the next update retries them"
                )),
            }
        }
    }
    // The CLI on PATH follows the release.
    if Path::new(su::CLI_PATH).is_file() {
        su::install_executable(&new_cli, Path::new(su::CLI_PATH)).map_err(Failure::nothing)?;
        p.line(&format!("{} is now kubeify {x}", su::CLI_PATH));
    }
    Ok(())
}

fn source_base(args: &UpdateArgs, st: &InstallState) -> String {
    args.download_url
        .clone()
        .unwrap_or_else(|| st.download_url.clone())
}

/// Whether the swap on *this* host worked: the answering server and a
/// live instance run `want`, and this host's own agent (by server ID) is
/// connected on `want`. Other control-plane hosts are updated one at a
/// time and still run the old release, so they are not waited for here.
fn swap_verified(s: &ServerStatus, want: &str, local_agent: Option<&str>) -> Result<(), String> {
    let instance = s.instances.iter().any(|i| i.version == want);
    let agent_ok = local_agent.is_none_or(|id| {
        s.agents
            .iter()
            .any(|a| a.id == id && a.online && a.version == want)
    });
    if s.version == want && instance && agent_ok {
        Ok(())
    } else {
        Err(format!(
            "server {}, instance on {want}: {instance}, this host's agent{} on {want} and \
             connected: {agent_ok}",
            s.version,
            local_agent.map(|a| format!(" ({a})")).unwrap_or_default()
        ))
    }
}

/// Why contract migrations must wait: a live instance or a control-plane
/// host (its agent, which a host update replaces with the control plane)
/// on another release than `want`.
fn contract_blockers(s: &ServerStatus, want: &str) -> Vec<String> {
    let mut out: Vec<String> = s
        .instances
        .iter()
        .filter(|i| i.version != want)
        .map(|i| format!("instance {} runs {}", i.hostname, i.version))
        .collect();
    out.extend(
        s.agents
            .iter()
            .filter(|a| a.version != want)
            .map(|a| format!("control-plane host {} runs {}", a.id, a.version)),
    );
    out
}

async fn verify(
    engine: &crate::docker::Engine,
    prefix: &str,
    x: &Version,
    local_agent: Option<&str>,
    p: &mut Progress,
) -> Result<()> {
    let started = Instant::now();
    let want = x.to_string();
    let mut last = String::new();
    while started.elapsed() < VERIFY_TIMEOUT {
        match server_status(engine, prefix).await {
            Ok(s) => match swap_verified(&s, &want, local_agent) {
                Ok(()) => {
                    p.line(&format!(
                        "instance on {want} is live; this host's agent is connected on {want}"
                    ));
                    return Ok(());
                }
                Err(why) => last = why,
            },
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Err(Error::Conflict(format!(
        "the new release did not become healthy within {} s ({last})",
        VERIFY_TIMEOUT.as_secs()
    )))
}

/// Brings `previous` back with its own installer.
fn rollback_to(
    layout: &Layout,
    previous: &Version,
    from: &Version,
    dev_key: Option<&Path>,
    args: &UpdateArgs,
    st: &InstallState,
    p: &mut Progress,
) -> Result<()> {
    let dir = su::release_dir(layout, previous);
    let cli = dir.join("kubeify");
    if !cli.is_file() {
        return Err(Error::Conflict(format!(
            "the {previous} CLI is not kept in {}",
            dir.display()
        )));
    }
    let mut cmd = Command::new(&cli);
    cmd.arg("--state-dir")
        .arg(&layout.base)
        .args(["install", "--yes", "--download-url", &source_base(args, st)])
        .env(su::ENV_MANIFEST_DIR, &dir)
        .env(su::ENV_ROLLBACK_FROM, from.to_string())
        .env(su::ENV_MANAGED, "1");
    dev_flag(&mut cmd, dev_key);
    su::run_logged(&mut cmd, p)?;
    if Path::new(su::CLI_PATH).is_file() {
        su::install_executable(&cli, Path::new(su::CLI_PATH))?;
    }
    Ok(())
}

/// Whether `kubeify rollback` may go on, given what the control plane
/// says about the contract migrations (`Err`: it could not be asked).
fn rollback_gate(
    applied: Result<bool>,
    force: bool,
    current: &Version,
    previous: &Version,
) -> Result<()> {
    match applied {
        Ok(false) => Ok(()),
        Ok(true) => Err(Error::Conflict(format!(
            "the contract migrations of {current} already ran: the database no longer supports \
             {previous}. Restore a Kubeify self-backup instead (`kubeify restore`)"
        ))),
        Err(_) if force => {
            ui::warn(
                "--force: rolling back without asking the control plane whether the contract \
                 migrations already ran",
            );
            Ok(())
        }
        Err(e) => Err(Error::Conflict(format!(
            "cannot ask the control plane whether the contract migrations of {current} already \
             ran ({e}); after them {previous} cannot use the database. Start Kubeify and retry, \
             or pass --force --reason \"…\" if you are sure they did not run"
        ))),
    }
}

/// Refuses going back to a release that would open Tailscale-only domains
/// to the internet (it does not know them). Not even `--force` skips it
/// while the control plane answers: turning the setting off does.
fn tailscale_gate(status: Option<&ServerStatus>, previous: &Version) -> Result<()> {
    let Some(s) = status else {
        ui::warn(&format!(
            "--force: rolling back without asking the control plane whether anything is \
             Tailscale only. If Kubeify {previous} doesn't know Tailscale-only domains, the \
             database refuses its web traffic settings while there are any: they stay private, \
             but no domain can be changed until you update again"
        ));
        return Ok(());
    };
    match &s.tailscale_only {
        Some(why) if !s.tailscale_releases.contains(&previous.to_string()) => {
            Err(Error::Conflict(format!("Kubeify {previous} {why}")))
        }
        _ => Ok(()),
    }
}

/// `kubeify rollback` replaces this host's control plane like an update,
/// so it takes the control-plane replacement lease the same way (DS 7–8
/// N9): refused while an update run is active or another host holds it,
/// and, when the lease cannot be asked for, only a known single-host
/// control plane without a run goes ahead; `--force --reason` overrides
/// (audited by the control plane when it answers). A dashboard rollback's
/// host half (`--run-id`) takes none: the run holds the lock.
async fn take_rollback_lease(
    engine: Option<&dyn DockerApi>,
    prefix: &str,
    status: Option<&ServerStatus>,
    args: &RollbackArgs,
) -> Result<Option<String>> {
    if args.run_id.is_some() {
        return Ok(None);
    }
    let lease_args = UpdateArgs {
        force: args.force && args.reason.is_some(),
        reason: args.reason.clone(),
        ..UpdateArgs::default()
    };
    match engine {
        Some(engine) => take_lease(engine, prefix, status, &lease_args).await,
        None => lease_fallback(None, lease_args.force, "Docker is not reachable").map(|()| None),
    }
}

/// Gives back the lease [`take_lease`] took (best effort: it expires by
/// itself).
async fn release_lease(engine: &dyn DockerApi, prefix: &str, holder: &str) {
    let argv = [
        SERVER_BIN, "update", "lease", "release", "--holder", holder, "--json",
    ]
    .map(String::from);
    if let Err(e) = run_json::<serde_json::Value>(engine, prefix, &argv).await {
        ui::warn(&format!(
            "could not give back the control-plane replacement lease ({e}); it expires by itself"
        ));
    }
}

/// `kubeify rollback`.
pub async fn rollback(cli: &Cli, args: &RollbackArgs) -> Result<ExitCode> {
    crate::host::check_platform()?;
    if !crate::host::is_root() {
        return Err(Error::NotRoot("rollback"));
    }
    crate::logging::init(Some(&cli.log_file), cli.verbose)?;
    let layout = Layout::new(&cli.state_dir);
    let st = state::load(&layout)?
        .ok_or_else(|| Error::Conflict("Kubeify is not installed on this host".into()))?;
    let us = su::load(&layout)?
        .ok_or_else(|| Error::Conflict("no update history on this host".into()))?;
    let previous = us
        .previous
        .clone()
        .ok_or_else(|| Error::Conflict("no previous release is recorded on this host".into()))?;
    su::check_rollback(&layout, &us.current, &previous)?;
    // The control plane may have run the contract migrations itself (a
    // dashboard update leaves them to it; its agent also records that in
    // update.json, which `check_rollback` read). Fail closed when it cannot
    // be asked.
    let (engine, status) = match super::connect_docker().await {
        Ok((engine, _)) => {
            let status = server_status(&engine, &st.prefix).await;
            (Some(engine), status)
        }
        Err(e) => (None, Err(e)),
    };
    let applied = match &status {
        Ok(s) => Ok(s.contract_applied),
        Err(e) => Err(Error::Conflict(e.to_string())),
    };
    rollback_gate(applied, args.force, &us.current, &previous)?;
    tailscale_gate(status.as_ref().ok(), &previous)?;
    ui::out(&format!(
        "Roll back Kubeify {} -> {previous} (the contract migrations of {} have not run, so \
         {previous} works with the database).",
        us.current, us.current
    ));
    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    if !prompt::confirm(answer, "Proceed with the rollback?")? {
        return Err(Error::Aborted("cancelled; nothing was changed".into()));
    }
    let _lock = Lock::take(&layout)?;
    let docker = engine.as_ref().map(|e| e as &dyn DockerApi);
    let lease = take_rollback_lease(docker, &st.prefix, status.as_ref().ok(), args).await?;
    // Again now that nothing can become Tailscale only any more (the lease,
    // or the dashboard's run, refuses it).
    if let Some(engine) = &engine {
        let now = server_status(engine, &st.prefix).await;
        if let Err(e) = tailscale_gate(now.as_ref().ok().or(status.as_ref().ok()), &previous) {
            if let Some(holder) = &lease {
                release_lease(engine, &st.prefix, holder).await;
            }
            return Err(e);
        }
    }
    let mut p = Progress::new(
        args.status_file.clone(),
        args.run_id.as_deref().unwrap_or("cli"),
        &us.current.to_string(),
    );
    p.stage("rollback", &format!("Rolling back to {previous}"));
    let dev_key = matches!(trust::embedded().kind, trust::BuildKind::Development)
        .then(|| su::dev_key_path(&layout))
        .filter(|p| p.is_file());
    let fake = UpdateArgs {
        download_url: None,
        ..UpdateArgs::default()
    };
    let outcome = rollback_to(
        &layout,
        &previous,
        &us.current,
        dev_key.as_deref(),
        &fake,
        &st,
        &mut p,
    );
    if let (Some(engine), Some(holder)) = (docker, &lease) {
        release_lease(engine, &st.prefix, holder).await;
    }
    match outcome {
        Ok(()) => {
            p.finish(
                "succeeded",
                &format!("Kubeify {previous} runs on this host"),
                &previous.to_string(),
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            p.finish("failed", &e.to_string(), &us.current.to_string());
            Err(e)
        }
    }
}

/// `kubeify update-stage` (internal; run as the *new* release's CLI).
pub async fn stage(cli: &Cli, args: &UpdateStageArgs) -> Result<ExitCode> {
    let layout = Layout::new(&cli.state_dir);
    let st = installed(&layout)?;
    match args.stage {
        UpdateStage::Expand => {
            let dir = args
                .manifest_dir
                .as_deref()
                .ok_or_else(|| Error::Invalid("update-stage expand needs --manifest-dir".into()))?;
            let (key, _) = key_for(&layout, &st.download_url, args.dev_trust_key.as_deref())?;
            let own: Version = crate::VERSION
                .parse()
                .map_err(|e| Error::Invalid(format!("invalid version: {e}")))?;
            let (m, _, _) = manifest_from_dir(dir, &key, Some(&own))?;
            let images = Images::from_manifest(&m, st.registry.as_deref())?;
            let (engine, _) = super::connect_docker().await?;
            for img in [&images.server, &images.traefik, &images.postgres] {
                if engine.image_present(img).await? {
                    ui::detail(&format!("present: {img}"));
                } else {
                    ui::detail(&format!("pulling {img}"));
                    engine.pull_image(img).await?;
                }
            }
            su::run_migrate_container(&engine, &st.prefix, &images.server, "expand")
                .await
                .map(|logs| {
                    for l in logs.lines() {
                        ui::detail(l);
                    }
                })?;
            ui::detail("expand migrations applied");
            // The release that runs this update may have got no lease (its
            // server does not answer: `--force`). Without one, something
            // could become Tailscale only while the new release is being
            // checked, and an automatic rollback would bring back a release
            // that does not know it (n94).
            su::run_server_container(
                &engine,
                &st.prefix,
                &images.server,
                &su::reserve_args(&lease_holder()),
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }
        UpdateStage::ContractApplied => {
            let v: Version = args
                .version
                .as_deref()
                .ok_or_else(|| {
                    Error::Invalid("update-stage contract-applied needs --version".into())
                })?
                .parse()
                .map_err(|e| Error::Invalid(format!("--version: {e}")))?;
            let recorded = su::mark_contract_applied_for(&writer(), &layout, &v)?;
            ui::detail(&if recorded {
                format!("recorded: the contract migrations of {v} ran")
            } else {
                format!("this host does not run {v}; nothing recorded")
            });
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::sample;
    use crate::manifest::{MigrationInfo, MigrationPhase};

    #[test]
    fn plans_show_digests_and_migrations_by_phase() {
        let a = sample("1.0.0");
        let mut b = sample("1.1.0");
        b.images.get_mut("server").unwrap().digest = manifest::tests::D2.into();
        b.migrations = vec![
            MigrationInfo {
                version: 1,
                description: "old".into(),
                phase: MigrationPhase::Expand,
            },
            MigrationInfo {
                version: 2,
                description: "add probe".into(),
                phase: MigrationPhase::Expand,
            },
            MigrationInfo {
                version: 3,
                description: "drop legacy".into(),
                phase: MigrationPhase::Contract,
            },
        ];
        let text = plan_text(&a, &b, &[1], None);
        assert!(text.contains("1.0.0 -> 1.1.0"), "{text}");
        assert!(text.contains("~ server"), "{text}");
        assert!(
            text.contains("= traefik") && !text.contains("web"),
            "{text}"
        );
        assert!(
            text.contains("2 add probe") && !text.contains("1 old"),
            "{text}"
        );
        assert!(
            text.contains("contract") && text.contains("3 drop legacy"),
            "{text}"
        );
        assert!(text.contains("releases/tag/v1.1.0"), "{text}");
    }

    fn two_hosts(instances: &[(&str, &str)], agents: &[(&str, &str, bool)]) -> ServerStatus {
        ServerStatus {
            version: "1.1.0".into(),
            instances: instances
                .iter()
                .map(|(h, v)| InstanceRow {
                    hostname: (*h).into(),
                    version: (*v).into(),
                })
                .collect(),
            agents: agents
                .iter()
                .map(|(id, v, online)| AgentRow {
                    id: (*id).into(),
                    version: (*v).into(),
                    online: *online,
                })
                .collect(),
            ..ServerStatus::default()
        }
    }

    /// H3: on a two-host control plane, host A's swap verifies with host
    /// B still on the old release (B is updated next).
    #[test]
    fn swap_verifies_only_this_hosts_agent() {
        let s = two_hosts(
            &[("a-server", "1.1.0"), ("b-server", "1.0.0")],
            &[("host-a", "1.1.0", true), ("host-b", "1.0.0", true)],
        );
        assert!(swap_verified(&s, "1.1.0", Some("host-a")).is_ok());
        // B's agent does not matter for A, but A's does.
        let e = swap_verified(&s, "1.1.0", Some("host-b")).unwrap_err();
        assert!(e.contains("host-b"), "{e}");
        let offline = two_hosts(
            &[("a-server", "1.1.0")],
            &[("host-a", "1.1.0", false), ("host-b", "1.0.0", true)],
        );
        assert!(swap_verified(&offline, "1.1.0", Some("host-a")).is_err());
        // No instance on the new release yet.
        let none = two_hosts(&[("a", "1.0.0")], &[("host-a", "1.1.0", true)]);
        assert!(swap_verified(&none, "1.1.0", Some("host-a")).is_err());
        // Without a local agent only the instance counts.
        assert!(swap_verified(&s, "1.1.0", None).is_ok());
        // Contract: refused while B (instance or agent) is on 1.0.0.
        let b = contract_blockers(&s, "1.1.0");
        assert_eq!(b.len(), 2, "{b:?}");
        assert!(b.iter().any(|x| x.contains("b-server")));
        assert!(b.iter().any(|x| x.contains("host-b")));
        let done = two_hosts(
            &[("a", "1.1.0"), ("b", "1.1.0")],
            &[("host-a", "1.1.0", true), ("host-b", "1.1.0", false)],
        );
        assert!(contract_blockers(&done, "1.1.0").is_empty());
    }

    /// M1: rollback fails closed when the control plane cannot be asked.
    #[test]
    fn rollback_fails_closed_without_the_control_plane() {
        let cur: Version = "1.1.0".parse().unwrap();
        let prev: Version = "1.0.0".parse().unwrap();
        assert!(rollback_gate(Ok(false), false, &cur, &prev).is_ok());
        let e = rollback_gate(Ok(true), true, &cur, &prev).unwrap_err();
        assert!(e.to_string().contains("already ran"), "{e}");
        let down = || Err(Error::Invalid("docker is down".into()));
        let e = rollback_gate(down(), false, &cur, &prev).unwrap_err();
        assert!(e.to_string().contains("--force"), "{e}");
        assert!(e.to_string().contains("no longer") || e.to_string().contains("cannot use"));
        assert!(rollback_gate(down(), true, &cur, &prev).is_ok());
    }

    /// n94: a release that does not know Tailscale-only domains would open
    /// them to the internet.
    #[test]
    fn rollback_refuses_a_release_that_would_open_private_domains() {
        let prev: Version = "1.0.0".parse().unwrap();
        let mut s = two_hosts(&[("a", "1.1.0")], &[("host-a", "1.1.0", true)]);
        assert!(
            tailscale_gate(Some(&s), &prev).is_ok(),
            "nothing is private"
        );
        s.tailscale_only = Some("doesn't know them. First turn off X".into());
        s.tailscale_releases = vec!["1.1.0".into()];
        let e = tailscale_gate(Some(&s), &prev).unwrap_err().to_string();
        assert!(e.contains("1.0.0") && e.contains("First turn off X"), "{e}");
        assert!(tailscale_gate(Some(&s), &"1.1.0".parse().unwrap()).is_ok());
    }

    /// Council R1 (DS F3): without the lease, only a single-host control
    /// plane updates from the CLI (or --force).
    #[test]
    fn lease_fallback_allows_only_single_hosts() {
        let one = two_hosts(&[("a", "1.0.0")], &[("host-a", "1.0.0", true)]);
        assert!(lease_fallback(Some(&one), false, "x").is_ok());
        let two = two_hosts(
            &[("a", "1.0.0"), ("b", "1.0.0")],
            &[("host-a", "1.0.0", true), ("host-b", "1.0.0", true)],
        );
        let e = lease_fallback(Some(&two), false, "unknown subcommand").unwrap_err();
        assert!(e.to_string().contains("--force"), "{e}");
        assert!(lease_fallback(Some(&two), true, "x").is_ok());
        // Council R2 (DS 7–8 N3): the server cannot be asked, so the host
        // count and run state are unknown: only with --force.
        let e = lease_fallback(None, false, "down").unwrap_err();
        assert!(e.to_string().contains("--force"), "{e}");
        assert!(lease_fallback(None, true, "down").is_ok());
        // A known active run refuses even on a single host.
        let mut running = one.clone();
        running.active_run = Some("0.1.0 → 0.2.0".into());
        let e = lease_fallback(Some(&running), false, "x").unwrap_err();
        assert!(e.to_string().contains("in progress"), "{e}");
        // A newer server reports the host count itself.
        let mut counted = one.clone();
        counted.control_plane_hosts = Some(3);
        assert!(lease_fallback(Some(&counted), false, "x").is_err());
    }

    /// Council R1 (DS F2): a plain upgrade runs contract migrations only on
    /// a single host whose (server-side) gate is clear.
    #[test]
    fn unmanaged_contract_runs_only_on_a_clear_single_host() {
        let mut one = two_hosts(&[("a", "1.1.0")], &[("host-a", "1.1.0", true)]);
        assert!(
            unmanaged_contract_gate(&one).is_err(),
            "an older server without the gate"
        );
        one.contract_blockers = Some(Vec::new());
        assert!(unmanaged_contract_gate(&one).is_ok());
        one.contract_blockers = Some(vec!["instance x runs 1.0.0".into()]);
        assert!(
            unmanaged_contract_gate(&one)
                .unwrap_err()
                .contains("instance x")
        );
        let mut two = two_hosts(
            &[("a", "1.1.0"), ("b", "1.1.0")],
            &[("host-a", "1.1.0", true), ("host-b", "1.1.0", true)],
        );
        two.contract_blockers = Some(Vec::new());
        assert!(
            unmanaged_contract_gate(&two)
                .unwrap_err()
                .contains("2 control-plane hosts")
        );
    }

    /// Council R3 (DS 7–8 N9): a manual `kubeify rollback` takes the
    /// replacement lease like `kubeify update`: refused while a run is
    /// active or the lease is held elsewhere unless `--force --reason`
    /// (passed on, audited); without an answering control plane only a
    /// known single host goes ahead; a dashboard run's host half takes none.
    #[tokio::test]
    async fn rollbacks_take_the_replacement_lease() {
        use crate::docker::{ContainerInfo, ExecOutput, Health, RunState};
        use crate::reconcile::tests::FakeDocker;
        let docker = |stdout: &str| {
            let d = FakeDocker::default();
            {
                let mut s = d.0.lock().unwrap();
                s.containers.insert(
                    "kubeify-server".into(),
                    ContainerInfo {
                        name: "kubeify-server".into(),
                        image: "ghcr.io/elitaxis/kubeify-server@sha256:aa".into(),
                        labels: std::collections::BTreeMap::new(),
                        state: RunState::Running,
                        health: Health::Healthy,
                    },
                );
                s.exec_reply = Some(ExecOutput {
                    exit_code: 0,
                    stdout: stdout.into(),
                    stderr: String::new(),
                });
            }
            d
        };
        let args = |force: bool, reason: Option<&str>| RollbackArgs {
            force,
            reason: reason.map(str::to_owned),
            ..RollbackArgs::default()
        };
        let one = two_hosts(&[("a", "1.0.0")], &[("host-a", "1.0.0", true)]);

        // Granted: held, then given back.
        let d = docker(r#"{"acquired": true}"#);
        let holder = take_rollback_lease(Some(&d), "kubeify", Some(&one), &args(false, None))
            .await
            .unwrap()
            .unwrap();
        assert!(holder.starts_with("cli:"), "{holder}");
        release_lease(&d, "kubeify", &holder).await;
        let calls = d.calls();
        assert!(
            calls
                .iter()
                .any(|c| c.contains("update lease acquire") && !c.contains("--force")),
            "{calls:?}"
        );
        assert!(calls.iter().any(|c| c.contains("update lease release")));

        // Refused (a run is active): nothing changes, --force --reason named.
        let busy = r#"{"acquired": false, "reason": "an update run is in progress"}"#;
        let e = take_rollback_lease(
            Some(&docker(busy)),
            "kubeify",
            Some(&one),
            &args(false, None),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert!(e.to_string().contains("--force --reason"), "{e}");
        // --force alone (the contract-gate override) does not override it.
        let d = docker(busy);
        assert!(
            take_rollback_lease(Some(&d), "kubeify", Some(&one), &args(true, None))
                .await
                .is_err()
        );
        assert!(d.calls().iter().all(|c| !c.contains("--force")));
        // --force --reason reaches the control plane (which audits it).
        let d = docker(r#"{"acquired": true}"#);
        take_rollback_lease(Some(&d), "kubeify", Some(&one), &args(true, Some("repair")))
            .await
            .unwrap();
        assert!(
            d.calls()
                .iter()
                .any(|c| c.contains("--force --reason repair")),
            "{:?}",
            d.calls()
        );

        // The control plane cannot be asked for the lease: a known single
        // host without a run goes ahead; an active run, more hosts or an
        // unknown control plane need --force --reason.
        let down = FakeDocker::default();
        assert!(
            take_rollback_lease(Some(&down), "kubeify", Some(&one), &args(false, None))
                .await
                .unwrap()
                .is_none()
        );
        let mut running = one.clone();
        running.active_run = Some("0.1.0 → 0.2.0".into());
        assert!(
            take_rollback_lease(Some(&down), "kubeify", Some(&running), &args(false, None))
                .await
                .is_err()
        );
        let e = take_rollback_lease(None, "kubeify", None, &args(true, None))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("--force --reason"), "{e}");
        assert!(
            take_rollback_lease(None, "kubeify", None, &args(true, Some("down")))
                .await
                .unwrap()
                .is_none()
        );

        // A dashboard rollback's host half: the run holds the lock.
        let d = docker(busy);
        let managed = RollbackArgs {
            run_id: Some("run-1".into()),
            ..RollbackArgs::default()
        };
        assert!(
            take_rollback_lease(Some(&d), "kubeify", Some(&running), &managed)
                .await
                .unwrap()
                .is_none()
        );
        assert!(d.calls().is_empty());
    }

    #[test]
    fn server_status_parses_partial_json() {
        let s: ServerStatus =
            serde_json::from_str(r#"{"version":"1.0.0","applied":[1,2]}"#).unwrap();
        assert_eq!(s.applied, [1, 2]);
        assert!(s.instances.is_empty());
    }
}
