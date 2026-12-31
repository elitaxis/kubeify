//! Host side of Kubeify's self-update (Phase 8): what `kubeify update` and
//! `kubeify rollback` keep on the control-plane host, and the helpers they
//! share with `kubeify install`.
//!
//! Files under the state directory (`/etc/kubeify`):
//!
//! - `update.json` ([`UpdateState`]): the release that runs, the one before
//!   it (what `kubeify rollback` returns to) and whether the running
//!   release's **contract** migrations are still pending — while they are,
//!   the previous release still works against the database (expand/contract,
//!   `docs/migrations.md`), so a rollback is allowed; once they ran, it is
//!   refused.
//! - `releases/<version>/`: the `kubeify` binary and the signed manifest of
//!   each release this host ran (the newest few are kept), so a rollback
//!   needs no download and uses that release's own installer.
//! - `release/dev-trust.pub`: development builds only — the development key
//!   `kubeify install --dev-trust-key` was given, reused by `kubeify update`.
//!
//! `kubeify install` reads three internal environment variables that only
//! `kubeify update`/`rollback` set: [`ENV_MANIFEST_DIR`] (use the signed
//! manifest in that directory instead of downloading it — air-gapped
//! uploads and agent-driven updates), [`ENV_ROLLBACK_FROM`] (allow returning
//! to the recorded previous release) and [`ENV_MANAGED`] (the caller runs
//! the contract migrations itself).

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::{Error, Result};
use crate::host::FileWriter;
use crate::manifest::{MANIFEST_FILE, SIGNATURE_FILE};
use crate::stack::Layout;

/// `kubeify install`: read the signed manifest from this directory.
pub const ENV_MANIFEST_DIR: &str = "KUBEIFY_UPDATE_MANIFEST_DIR";
/// `kubeify install`: this run returns from the given (newer) version to
/// the recorded previous release.
pub const ENV_ROLLBACK_FROM: &str = "KUBEIFY_UPDATE_ROLLBACK_FROM";
/// `kubeify install`: run by `kubeify update`; leave contract migrations to
/// it.
pub const ENV_MANAGED: &str = "KUBEIFY_UPDATE_MANAGED";
/// Releases kept under `releases/`.
pub const KEEP_RELEASES: usize = 3;
/// Where the CLI lives.
pub const CLI_PATH: &str = "/usr/local/bin/kubeify";
/// Development trust key kept for `kubeify update` (development builds).
pub const DEV_TRUST_KEY: &str = "dev-trust.pub";

/// `update.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    /// Release running now.
    pub current: Version,
    /// Release before it (rollback target).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Version>,
    /// The current release's contract migrations have not run yet (a
    /// rollback to `previous` is still possible).
    #[serde(default)]
    pub contract_pending: bool,
    /// Last change.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// `<state>/update.json`.
#[must_use]
pub fn state_path(layout: &Layout) -> PathBuf {
    layout.base.join("update.json")
}

/// `<state>/releases`.
#[must_use]
pub fn releases_dir(layout: &Layout) -> PathBuf {
    layout.base.join("releases")
}

/// `<state>/releases/<version>`.
#[must_use]
pub fn release_dir(layout: &Layout, v: &Version) -> PathBuf {
    releases_dir(layout).join(v.to_string())
}

/// `<state>/release/dev-trust.pub`.
#[must_use]
pub fn dev_key_path(layout: &Layout) -> PathBuf {
    layout.release_dir().join(DEV_TRUST_KEY)
}

/// Reads `update.json`.
pub fn load(layout: &Layout) -> Result<Option<UpdateState>> {
    let path = state_path(layout);
    match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| Error::Invalid(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(&path, e)),
    }
}

/// Writes `update.json`.
pub fn save(writer: &FileWriter, layout: &Layout, s: &UpdateState) -> Result<()> {
    let mut json =
        serde_json::to_vec_pretty(s).map_err(|e| Error::Invalid(format!("update state: {e}")))?;
    json.push(b'\n');
    writer.write(&state_path(layout), &json, 0o600, Some((0, 0)))
}

/// Keeps `version`'s CLI binary and signed manifest under `releases/` and
/// drops the oldest beyond [`KEEP_RELEASES`] (never `keep_also`).
pub fn keep_release(
    writer: &FileWriter,
    layout: &Layout,
    version: &Version,
    binary: Option<&[u8]>,
    manifest: &[u8],
    signature: &str,
    keep_also: Option<&Version>,
) -> Result<()> {
    let dir = release_dir(layout, version);
    writer.ensure_dir(&releases_dir(layout), Some((0, 0)))?;
    writer.ensure_dir(&dir, Some((0, 0)))?;
    if let Some(bin) = binary {
        writer.write(&dir.join("kubeify"), bin, 0o700, Some((0, 0)))?;
    }
    writer.write(&dir.join(MANIFEST_FILE), manifest, 0o600, Some((0, 0)))?;
    writer.write(
        &dir.join(SIGNATURE_FILE),
        signature.as_bytes(),
        0o600,
        Some((0, 0)),
    )?;
    // Prune.
    let mut kept: Vec<Version> = std::fs::read_dir(releases_dir(layout))
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().to_string_lossy().parse::<Version>().ok())
                .collect()
        })
        .unwrap_or_default();
    kept.sort();
    kept.reverse();
    for (i, v) in kept.iter().enumerate() {
        if i >= KEEP_RELEASES && v != version && Some(v) != keep_also {
            let _ = std::fs::remove_dir_all(release_dir(layout, v));
        }
    }
    Ok(())
}

/// Records a successful install/upgrade of `version` (by `kubeify install`,
/// directly or for `kubeify update`): keeps the release and moves
/// `update.json` on. `contract_pending`: the caller leaves contract
/// migrations for later (only `kubeify update` does).
pub fn record_installed(
    writer: &FileWriter,
    layout: &Layout,
    version: &Version,
    manifest: &[u8],
    signature: &str,
    contract_pending: bool,
) -> Result<UpdateState> {
    let before = load(layout).ok().flatten();
    let binary = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .filter(|b| !b.is_empty());
    // The running binary is this release's CLI only when its version is
    // the installed one (a rollback runs the older release's own binary).
    let binary = (crate::VERSION == version.to_string())
        .then_some(binary)
        .flatten();
    let state = match before {
        Some(b) if b.current == *version => UpdateState {
            contract_pending: b.contract_pending && contract_pending,
            updated_at: OffsetDateTime::now_utc(),
            ..b
        },
        Some(b) => UpdateState {
            previous: Some(b.current.clone()),
            current: version.clone(),
            contract_pending,
            updated_at: OffsetDateTime::now_utc(),
        },
        None => UpdateState {
            current: version.clone(),
            previous: None,
            contract_pending,
            updated_at: OffsetDateTime::now_utc(),
        },
    };
    keep_release(
        writer,
        layout,
        version,
        binary.as_deref(),
        manifest,
        signature,
        state.previous.as_ref(),
    )?;
    save(writer, layout, &state)?;
    Ok(state)
}

/// Whether `kubeify install` may go back from `from` to `to`: only to the
/// recorded previous release, and only while `from`'s contract migrations
/// have not run.
pub fn check_rollback(layout: &Layout, from: &Version, to: &Version) -> Result<()> {
    let state = load(layout)?.ok_or_else(|| {
        Error::Conflict("no update history on this host (update.json is missing)".into())
    })?;
    // The update to `from` never completed here (its install failed, so it
    // was never recorded): `to` is still the recorded release, and nothing
    // of `from` beyond its expand migrations ran.
    if state.current == *to {
        return Ok(());
    }
    if state.current != *from || state.previous.as_ref() != Some(to) {
        return Err(Error::Conflict(format!(
            "this host runs {} (previous: {}); a rollback goes only from the running release \
             to the one recorded before it",
            state.current,
            state
                .previous
                .as_ref()
                .map_or_else(|| "none".to_owned(), ToString::to_string)
        )));
    }
    if !state.contract_pending {
        return Err(Error::Conflict(format!(
            "the contract migrations of {from} already ran: the database no longer supports \
             {to}. Restore a Kubeify self-backup instead (`kubeify restore`), or stay on {from}"
        )));
    }
    Ok(())
}

/// Marks the contract migrations of `version` as applied when it is the
/// release this host runs (recorded by the agent after the control plane
/// ran them). Returns whether anything was recorded.
pub fn mark_contract_applied_for(
    writer: &FileWriter,
    layout: &Layout,
    version: &Version,
) -> Result<bool> {
    match load(layout)? {
        Some(mut s) if s.current == *version => {
            s.contract_pending = false;
            s.updated_at = OffsetDateTime::now_utc();
            save(writer, layout, &s)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Marks the contract migrations of the running release as applied.
pub fn mark_contract_applied(writer: &FileWriter, layout: &Layout) -> Result<()> {
    if let Some(mut s) = load(layout)? {
        s.contract_pending = false;
        s.updated_at = OffsetDateTime::now_utc();
        save(writer, layout, &s)?;
    }
    Ok(())
}

/// Rust target triple of release CLI binaries for this host.
#[must_use]
pub fn target_triple() -> Option<&'static str> {
    crate::agent::target_triple()
}

// ------------------------------------------------------------ status

/// The status file the agent reads for the control plane
/// (`SelfUpdateHostReport`); field names are shared with the agent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFile {
    /// Run ID.
    pub run_id: String,
    /// `running`, `succeeded`, `failed`, `rolled_back`.
    pub state: String,
    /// Stage.
    pub stage: String,
    /// One line.
    pub detail: String,
    /// Newest output lines.
    pub log_tail: String,
    /// Version running now.
    pub version: String,
}

/// Progress of `kubeify update`/`rollback`: printed, and mirrored into the
/// status file when one was requested.
#[derive(Debug)]
pub struct Progress {
    path: Option<PathBuf>,
    file: StatusFile,
    lines: VecDeque<String>,
    last_write: Option<Instant>,
}

/// Lines kept in the status file.
const TAIL_LINES: usize = 200;

impl Progress {
    /// A progress writer (`path`: the status file, if any).
    #[must_use]
    pub fn new(path: Option<PathBuf>, run_id: &str, version: &str) -> Self {
        Self {
            path,
            file: StatusFile {
                run_id: run_id.to_owned(),
                state: "running".into(),
                version: version.to_owned(),
                ..StatusFile::default()
            },
            lines: VecDeque::new(),
            last_write: None,
        }
    }

    /// Enters a stage.
    pub fn stage(&mut self, stage: &str, detail: &str) {
        stage.clone_into(&mut self.file.stage);
        detail.clone_into(&mut self.file.detail);
        crate::ui::out(&format!("\n==> {detail}"));
        self.push(format!("==> {detail}"));
        self.flush(true);
    }

    /// One output line (printed and kept).
    pub fn line(&mut self, line: &str) {
        crate::ui::detail(line);
        self.push(line.to_owned());
        self.flush(false);
    }

    fn push(&mut self, line: String) {
        self.lines.push_back(line);
        while self.lines.len() > TAIL_LINES {
            self.lines.pop_front();
        }
    }

    /// Final state.
    pub fn finish(&mut self, state: &str, detail: &str, version: &str) {
        state.clone_into(&mut self.file.state);
        detail.clone_into(&mut self.file.detail);
        version.clone_into(&mut self.file.version);
        self.push(format!("==> {state}: {detail}"));
        self.flush(true);
    }

    /// The status as written.
    #[must_use]
    pub fn status(&self) -> StatusFile {
        let mut f = self.file.clone();
        f.log_tail = self.lines.iter().cloned().collect::<Vec<_>>().join("\n");
        f
    }

    fn flush(&mut self, force: bool) {
        let Some(path) = &self.path else { return };
        if !force
            && self
                .last_write
                .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.last_write = Some(Instant::now());
        if let Ok(json) = serde_json::to_vec(&self.status()) {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }
}

/// Runs a child process, streaming its output lines into `progress`.
pub fn run_logged(cmd: &mut Command, progress: &mut Progress) -> Result<()> {
    let program = format!("{:?}", cmd.get_program());
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Invalid(format!("cannot start {program}: {e}")))?;
    let (tx, rx) = mpsc::channel::<String>();
    let mut readers = Vec::new();
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for line in BufReader::new(out)
                .lines()
                .map_while(std::result::Result::ok)
            {
                let _ = tx.send(line);
            }
        }));
    }
    if let Some(err) = child.stderr.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for line in BufReader::new(err)
                .lines()
                .map_while(std::result::Result::ok)
            {
                let _ = tx.send(line);
            }
        }));
    }
    drop(tx);
    // The child's own error message ("error: …", then its continuation
    // lines) explains a failure better than its exit status.
    let mut error: Option<String> = None;
    for line in rx {
        if let Some(e) = line.trim_start().strip_prefix("error:") {
            error = Some(e.trim().to_owned());
        }
        progress.line(&line);
    }
    for r in readers {
        let _ = r.join();
    }
    let status = child
        .wait()
        .map_err(|e| Error::Invalid(format!("{program}: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Invalid(match error {
            Some(e) => e,
            None => format!("{program} exited with {status}"),
        }))
    }
}

/// Copies `src` over `dst` atomically (temp file in the same directory +
/// rename), mode 0755.
pub fn install_executable(src: &Path, dst: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let bytes = std::fs::read(src).map_err(|e| Error::io(src, e))?;
    let tmp = dst.with_file_name(format!(
        ".{}.new",
        dst.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    std::fs::write(&tmp, &bytes).map_err(|e| Error::io(&tmp, e))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| Error::io(&tmp, e))?;
    std::fs::rename(&tmp, dst).map_err(|e| Error::io(dst, e))
}

/// Reads and verifies `manifest.json` + `.minisig` from `dir` for
/// `version`.
pub fn read_manifest_dir(
    dir: &Path,
    key: &minisign_verify::PublicKey,
    version: &Version,
) -> Result<(crate::manifest::Manifest, Vec<u8>, String)> {
    let m = dir.join(MANIFEST_FILE);
    let s = dir.join(SIGNATURE_FILE);
    let bytes = std::fs::read(&m).map_err(|e| Error::io(&m, e))?;
    let sig = std::fs::read_to_string(&s).map_err(|e| Error::io(&s, e))?;
    let manifest = crate::manifest::verify(&bytes, &sig, key, Some(version))?;
    Ok((manifest, bytes, sig))
}

/// After a successful `kubeify install` (root): keep the release for
/// `kubeify update`/`rollback`, record it in `update.json`, keep a
/// development trust key where `kubeify update`, the server and this
/// host's agent find it (development builds only), and — for an upgrade
/// that `kubeify update` does not manage — apply the contract migrations
/// now that the new release runs. Best effort: problems are warnings.
#[allow(clippy::too_many_arguments)]
pub async fn after_install(
    engine: &dyn crate::docker::DockerApi,
    writer: &FileWriter,
    layout: &Layout,
    prefix: &str,
    previous: Option<&Version>,
    manifest: &crate::manifest::Manifest,
    bytes: &[u8],
    signature: &str,
    dev_key: Option<(&Path, &str)>,
) {
    let managed = std::env::var_os(ENV_MANAGED).is_some();
    let rollback = std::env::var_os(ENV_ROLLBACK_FROM).is_some();
    let upgrade = previous.is_some_and(|p| *p != manifest.version);
    if let Some((_, text)) = dev_key
        && crate::trust::embedded().kind == crate::trust::BuildKind::Development
    {
        let copies = [
            (dev_key_path(layout), (0, 0), 0o600),
            (
                layout.server_secrets().join(DEV_TRUST_KEY),
                (crate::stack::NONROOT_UID, crate::stack::NONROOT_UID),
                0o400,
            ),
            (
                crate::agent::AgentLayout::default()
                    .config_dir
                    .join(DEV_TRUST_KEY),
                (0, 0),
                0o600,
            ),
        ];
        for (path, owner, mode) in copies {
            if let Some(dir) = path.parent()
                && dir.is_dir()
                && let Err(e) = writer.write(&path, text.as_bytes(), mode, Some(owner))
            {
                crate::ui::warn(&format!("could not keep the development key: {e}"));
            }
        }
    }
    // Contract migrations of a plain upgrade (install.sh / `kubeify
    // install` with a newer CLI) run once the new release is up — only on a
    // single-host control plane whose contract gate is clear (council R1,
    // DS F2). Otherwise they stay pending for the control plane or the
    // next `kubeify update`, like a managed update with blockers.
    let mut contract_pending = managed && upgrade && !rollback;
    let gate = if upgrade && !managed {
        unmanaged_gate(engine, prefix).await
    } else {
        Ok(())
    };
    if let Err(why) = &gate {
        contract_pending = true;
        crate::ui::detail(&format!(
            "contract migrations wait ({why}); the control plane or the next `kubeify update` \
             applies them"
        ));
    }
    if upgrade && !managed && gate.is_ok() {
        let argv = [
            "/usr/local/bin/kubeify-server",
            "migrate",
            "--phase",
            "contract",
        ]
        .map(String::from);
        let name = crate::stack::Names::new(prefix).container("server");
        match engine.exec(&name, &argv).await {
            Ok(o) if o.exit_code == 0 => crate::ui::detail("applied the contract migrations"),
            Ok(o) => {
                contract_pending = true;
                crate::ui::warn(&format!(
                    "contract migrations failed ({}); `kubeify update` retries them",
                    o.stderr.trim()
                ));
            }
            Err(e) => {
                contract_pending = true;
                crate::ui::warn(&format!("contract migrations failed ({e})"));
            }
        }
    }
    let recorded_before = load(layout).ok().flatten().map(|s| s.current);
    match record_installed(
        writer,
        layout,
        &manifest.version,
        bytes,
        signature,
        contract_pending,
    ) {
        Ok(mut s) if rollback && recorded_before.as_ref() != Some(&manifest.version) => {
            // Back from a recorded newer release: nothing to roll back to
            // now. (Back from an update that never completed, the history
            // stays as it was.)
            s.previous = None;
            s.contract_pending = false;
            if let Err(e) = save(writer, layout, &s) {
                crate::ui::warn(&format!("could not record the rollback: {e}"));
            }
        }
        Ok(_) => {}
        Err(e) => crate::ui::warn(&format!("could not record the release for updates: {e}")),
    }
}

/// Before a plain upgrade (install.sh / `kubeify install` with another
/// release, not managed by `kubeify update`) replaces this host's control
/// plane: takes the control-plane replacement lease from the running
/// release, like `kubeify update` does (DS 7–8 N4). The control plane
/// refuses while an update run is active, while another host holds the
/// lease, and when no other healthy instance would keep serving; the
/// upgrade then changes nothing. When the running control plane cannot be
/// asked (it is down or not installed: the install is what repairs it) the
/// upgrade goes ahead without one, with a warning. Returns the lease holder
/// to give back with [`release_install_lease`].
pub async fn take_install_lease(
    engine: &dyn crate::docker::DockerApi,
    prefix: &str,
) -> Result<Option<String>> {
    use crate::commands::admin::{SERVER_BIN, run_json};
    let holder = format!(
        "install:{}",
        crate::host::hostname().unwrap_or_else(|| "unknown-host".into())
    );
    let argv = [
        SERVER_BIN, "update", "lease", "acquire", "--holder", &holder, "--json",
    ]
    .map(String::from);
    match run_json::<crate::commands::update::LeaseReply>(engine, prefix, &argv).await {
        Ok(r) if r.acquired => Ok(Some(holder)),
        Ok(r) => Err(Error::Conflict(format!(
            "{}; nothing was changed. Wait until it ends, or update from the dashboard \
             (Settings → Updates) or with `kubeify update`",
            r.reason
        ))),
        Err(e) => {
            crate::ui::warn(&format!(
                "cannot take the control-plane replacement lease ({e}); upgrading this host on \
                 its own"
            ));
            Ok(None)
        }
    }
}

/// Gives back the lease [`take_install_lease`] took (best effort: it
/// expires by itself).
pub async fn release_install_lease(
    engine: &dyn crate::docker::DockerApi,
    prefix: &str,
    holder: &str,
) {
    use crate::commands::admin::{SERVER_BIN, run_json};
    let argv = [
        SERVER_BIN, "update", "lease", "release", "--holder", holder, "--json",
    ]
    .map(String::from);
    if let Err(e) = run_json::<serde_json::Value>(engine, prefix, &argv).await {
        crate::ui::warn(&format!(
            "could not give back the control-plane replacement lease ({e}); it expires by itself"
        ));
    }
}

/// Asks the new release's control plane whether a plain upgrade may apply
/// its contract migrations; waits up to two minutes for this host's
/// replaced instance and agent to show up on the new release.
async fn unmanaged_gate(
    engine: &dyn crate::docker::DockerApi,
    prefix: &str,
) -> std::result::Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        let (r, final_answer) = match crate::commands::update::server_status(engine, prefix).await {
            // More hosts: waiting does not help.
            Ok(s) => (
                crate::commands::update::unmanaged_contract_gate(&s),
                s.hosts() > 1,
            ),
            Err(e) => (
                Err(format!("the control plane cannot be asked: {e}")),
                false,
            ),
        };
        match r {
            Ok(()) => return Ok(()),
            Err(why) if final_answer || std::time::Instant::now() >= deadline => return Err(why),
            Err(_) => tokio::time::sleep(std::time::Duration::from_secs(5)).await,
        }
    }
}

/// Runs `kubeify-server migrate --phase <phase>` from `image`
/// ([`run_server_container`]): the new release's migrations against the
/// same database while the current release keeps serving. Returns the
/// container's output.
pub async fn run_migrate_container(
    engine: &crate::docker::Engine,
    prefix: &str,
    image: &str,
    phase: &str,
) -> Result<String> {
    run_server_container(engine, prefix, image, &["migrate", "--phase", phase])
        .await
        .map_err(|e| {
            Error::Invalid(format!(
                "the {phase} migrations of {image} failed; the running release is untouched. {e}"
            ))
        })
}

/// The arguments with which the new release keeps anything from becoming
/// Tailscale only until this update is confirmed.
#[must_use]
pub fn reserve_args(holder: &str) -> [&str; 6] {
    ["update", "lease", "reserve", "--holder", holder, "--json"]
}

/// Runs `kubeify-server <args>` from `image` in a one-off container that
/// copies the server container's configuration (environment, mounts,
/// networks, user), whether that one runs or not. Returns its output.
pub async fn run_server_container(
    engine: &crate::docker::Engine,
    prefix: &str,
    image: &str,
    args: &[&str],
) -> Result<String> {
    use bollard::models::{
        ContainerCreateBody, EndpointSettings, HealthConfig, HostConfig, NetworkConnectRequest,
    };
    use bollard::query_parameters::{
        CreateContainerOptions, InspectContainerOptions, LogsOptions, RemoveContainerOptions,
        StartContainerOptions, WaitContainerOptions,
    };
    use futures::StreamExt;

    let docker = engine.client();
    let names = crate::stack::Names::new(prefix);
    let server = names.container("server");
    let name = names.container("migrate");
    let api = |what: &str, e: bollard::errors::Error| Error::Invalid(format!("{what}: {e}"));
    let info = docker
        .inspect_container(&server, None::<InspectContainerOptions>)
        .await
        .map_err(|e| api(&format!("inspect {server}"), e))?;
    let config = info.config.unwrap_or_default();
    let hc = info.host_config.unwrap_or_default();
    let mut networks: Vec<String> = info
        .network_settings
        .and_then(|n| n.networks)
        .map(|n| n.into_keys().collect())
        .unwrap_or_default();
    networks.sort();
    // The internal network (with the bundled database) first.
    if let Some(i) = networks.iter().position(|n| *n == names.internal_network()) {
        networks.swap(0, i);
    }
    let _ = docker
        .remove_container(
            &name,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;
    let labels = std::collections::HashMap::from([
        (crate::docker::LABEL_MANAGED.to_owned(), "true".to_owned()),
        (
            crate::docker::LABEL_COMPONENT.to_owned(),
            "migrate".to_owned(),
        ),
    ]);
    let body = ContainerCreateBody {
        image: Some(image.to_owned()),
        cmd: Some(args.iter().map(|a| (*a).to_owned()).collect()),
        env: config.env,
        user: config.user,
        labels: Some(labels),
        healthcheck: Some(HealthConfig {
            test: Some(vec!["NONE".into()]),
            ..Default::default()
        }),
        host_config: Some(HostConfig {
            binds: hc.binds,
            mounts: hc.mounts,
            tmpfs: hc.tmpfs,
            readonly_rootfs: hc.readonly_rootfs,
            cap_drop: hc.cap_drop,
            cap_add: hc.cap_add,
            security_opt: hc.security_opt,
            network_mode: networks.first().cloned(),
            ..Default::default()
        }),
        ..Default::default()
    };
    docker
        .create_container(
            Some(CreateContainerOptions {
                name: Some(name.clone()),
                ..Default::default()
            }),
            body,
        )
        .await
        .map_err(|e| api(&format!("create {name}"), e))?;
    let cleanup = || async {
        let _ = docker
            .remove_container(
                &name,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await;
    };
    for net in networks.iter().skip(1) {
        if let Err(e) = docker
            .connect_network(
                net,
                NetworkConnectRequest {
                    container: name.clone(),
                    endpoint_config: Some(EndpointSettings::default()),
                },
            )
            .await
        {
            cleanup().await;
            return Err(api(&format!("connect {name} to {net}"), e));
        }
    }
    if let Err(e) = docker
        .start_container(&name, None::<StartContainerOptions>)
        .await
    {
        cleanup().await;
        return Err(api(&format!("start {name}"), e));
    }
    let mut wait = docker.wait_container(&name, None::<WaitContainerOptions>);
    let code = match wait.next().await {
        Some(Ok(r)) => r.status_code,
        Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => code,
        Some(Err(e)) => {
            cleanup().await;
            return Err(api(&format!("wait for {name}"), e));
        }
        None => -1,
    };
    let mut logs = String::new();
    let mut stream = docker.logs(
        &name,
        Some(LogsOptions {
            stdout: true,
            stderr: true,
            tail: "200".into(),
            ..Default::default()
        }),
    );
    while let Some(Ok(chunk)) = stream.next().await {
        logs.push_str(&chunk.to_string());
    }
    cleanup().await;
    if code == 0 {
        Ok(logs)
    } else {
        Err(Error::Invalid(format!(
            "`{}` failed (exit {code}). Output:\n{}",
            args.join(" "),
            logs.trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Ownership;

    /// Council R2 (DS 7–8 N4): a plain upgrade takes the replacement lease
    /// and changes nothing when the control plane refuses it.
    #[tokio::test]
    async fn plain_upgrades_take_the_replacement_lease() {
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
        let d = docker(r#"{"acquired": true}"#);
        let holder = take_install_lease(&d, "kubeify").await.unwrap().unwrap();
        assert!(holder.starts_with("install:"), "{holder}");
        let calls = d.calls();
        assert!(
            calls
                .iter()
                .any(|c| c.contains("update lease acquire --holder install:")),
            "{calls:?}"
        );
        release_install_lease(&d, "kubeify", &holder).await;
        assert!(
            d.calls()
                .iter()
                .any(|c| c.contains("update lease release --holder install:")),
        );

        let d = docker(
            r#"{"acquired": false, "reason": "an update run is in progress (0.1.0 → 0.2.0, running)"}"#,
        );
        let e = take_install_lease(&d, "kubeify").await.unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert!(e.to_string().contains("update run is in progress"), "{e}");

        // No running control plane to ask: the install repairs it alone.
        let d = FakeDocker::default();
        assert!(take_install_lease(&d, "kubeify").await.unwrap().is_none());
    }

    fn v(s: &str) -> Version {
        s.parse().unwrap()
    }

    fn writer() -> FileWriter {
        FileWriter {
            ownership: Ownership::Relaxed,
        }
    }

    #[test]
    fn history_and_rollback_rules() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let w = writer();
        assert!(check_rollback(&layout, &v("1.1.0"), &v("1.0.0")).is_err());
        let s = record_installed(&w, &layout, &v("1.0.0"), b"{}", "sig", false).unwrap();
        assert_eq!((s.current.clone(), s.previous.clone()), (v("1.0.0"), None));
        // An update that leaves contract migrations for later.
        let s = record_installed(&w, &layout, &v("1.1.0"), b"{}", "sig", true).unwrap();
        assert_eq!(s.previous, Some(v("1.0.0")));
        assert!(s.contract_pending);
        assert!(check_rollback(&layout, &v("1.1.0"), &v("1.0.0")).is_ok());
        assert!(check_rollback(&layout, &v("1.1.0"), &v("0.9.0")).is_err());
        // An update to 1.2.0 that failed before it was recorded: back to
        // the recorded 1.1.0 is fine.
        assert!(check_rollback(&layout, &v("1.2.0"), &v("1.1.0")).is_ok());
        assert!(check_rollback(&layout, &v("1.2.0"), &v("1.0.0")).is_err());
        // A repair of the same release keeps the history.
        let s = record_installed(&w, &layout, &v("1.1.0"), b"{}", "sig", true).unwrap();
        assert_eq!(s.previous, Some(v("1.0.0")));
        // Contract migrations ran: no way back.
        mark_contract_applied(&w, &layout).unwrap();
        let err = check_rollback(&layout, &v("1.1.0"), &v("1.0.0")).unwrap_err();
        assert!(err.to_string().contains("contract"), "{err}");
        assert!(
            release_dir(&layout, &v("1.0.0"))
                .join(MANIFEST_FILE)
                .is_file()
        );
    }

    /// M1: a dashboard-run contract (recorded by the agent) blocks the
    /// host-side rollback too.
    #[test]
    fn contract_applied_by_the_control_plane_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let w = writer();
        record_installed(&w, &layout, &v("1.0.0"), b"{}", "sig", false).unwrap();
        record_installed(&w, &layout, &v("1.1.0"), b"{}", "sig", true).unwrap();
        assert!(check_rollback(&layout, &v("1.1.0"), &v("1.0.0")).is_ok());
        // Another release: nothing recorded.
        assert!(!mark_contract_applied_for(&w, &layout, &v("1.2.0")).unwrap());
        assert!(check_rollback(&layout, &v("1.1.0"), &v("1.0.0")).is_ok());
        assert!(mark_contract_applied_for(&w, &layout, &v("1.1.0")).unwrap());
        let e = check_rollback(&layout, &v("1.1.0"), &v("1.0.0")).unwrap_err();
        assert!(e.to_string().contains("contract"), "{e}");
    }

    #[test]
    fn only_the_newest_releases_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path());
        let w = writer();
        for ver in ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"] {
            keep_release(
                &w,
                &layout,
                &v(ver),
                Some(b"bin"),
                b"{}",
                "s",
                Some(&v("1.0.0")),
            )
            .unwrap();
        }
        let mut kept: Vec<String> = std::fs::read_dir(releases_dir(&layout))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        kept.sort();
        assert_eq!(kept, ["1.0.0", "1.2.0", "1.3.0", "1.4.0"]);
    }

    #[test]
    fn progress_mirrors_into_the_status_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let mut p = Progress::new(Some(path.clone()), "run-1", "1.0.0");
        p.stage("pull", "Pulling images");
        p.line("pulled server");
        p.finish("succeeded", "Kubeify 1.1.0 runs", "1.1.0");
        let s: StatusFile = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(s.state, "succeeded");
        assert_eq!(s.stage, "pull");
        assert_eq!(s.version, "1.1.0");
        assert!(s.log_tail.contains("pulled server"));
    }

    #[test]
    fn child_output_is_captured() {
        let mut p = Progress::new(None, "r", "1");
        run_logged(
            Command::new("sh").args(["-c", "echo one; echo two >&2"]),
            &mut p,
        )
        .unwrap();
        let tail = p.status().log_tail;
        assert!(tail.contains("one") && tail.contains("two"), "{tail}");
        assert!(run_logged(Command::new("sh").args(["-c", "exit 3"]), &mut p).is_err());
        let err = run_logged(
            Command::new("sh").args([
                "-c",
                "echo 'error: step \"x\" failed: not ready' >&2; exit 1",
            ]),
            &mut p,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not ready"), "{err}");
    }
}
