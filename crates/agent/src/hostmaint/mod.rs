//! Host maintenance (Phase 8): update detection, package updates with a
//! Docker-mode drain, local verification and rollback, health checks,
//! reboots (only when the control plane sends an explicitly confirmed
//! `HostReboot`) and the Docker prune.
//!
//! ```text
//!  apply:  snapshot every installed package (name + arch → versions) →
//!          resolve the transaction (refuse a downgrade, a runtime change or
//!          a removal / drain for a runtime change) → save package files of
//!          the versions it replaces or removes (a removal needs one) →
//!          download the packages into the cache → take the package
//!          manager's lock → dpkg not interrupted? → the installed packages
//!          still the snapshot? (no: unlock, resolve again, up to 3 times)
//!          → drain prerequisites, cancellation, [write deadline] →
//!          write_started → drain (stop apps, then databases) → install
//!          exactly the resolved transaction from the cache → nothing else
//!          changed? → Docker answers? → start (databases, then apps) and
//!          wait healthy
//!          failure → put every changed version back in one transaction
//!          (version, reinstall, remove) → verify the version sets match the
//!          snapshot → Docker → start again
//!  rollback (control plane): the same restore and verification for the
//!          state it names
//! ```
//!
//! A package operation that started always runs to completion: killing
//! dpkg or rpm half-way leaves a broken host, so cancellation, the command
//! timeout and the write deadline only take effect before the first change
//! (the drain); from then on the command reports `write_started` and gets
//! [`NEVER_INTERRUPT`]. `rolled_back` is reported only when every package
//! is verifiably back in its earlier state; otherwise `rollback_incomplete`
//! lists the ones that are not.

pub mod docker;
pub mod host;
pub mod pkg;
#[cfg(any(test, feature = "hostmaint-sim"))]
pub mod sim;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use self::host::{Host, PkgLock, SystemHost};
use self::pkg::{Action, Change, Delta, Manager, PkgKey, Snapshot, Target, Want, Wants};
use crate::docker::{Report, RuntimeError, stage};

/// Packages whose installed version is always reported.
const TRACKED: [&str; 10] = [
    "docker-ce",
    "docker-ce-cli",
    "containerd.io",
    "wireguard-tools",
    "tailscale",
    "containerd",
    // The Engine as distributions package it.
    "docker.io",
    "moby-engine",
    "moby-containerd",
    "runc",
];

/// Grace after cancellation/timeout (and the cleanup grace) for a
/// started package operation or restore write: effectively "let it
/// finish".
pub const NEVER_INTERRUPT: Duration = Duration::from_secs(6 * 3600);

/// How long saved rollback packages are kept.
const KEEP_SAVED: Duration = Duration::from_secs(7 * 86_400);
/// How long the Engine may take to answer after a change.
const ENGINE_WAIT: Duration = Duration::from_secs(120);
/// How long each drained resource may take to become healthy.
const START_WAIT: Duration = Duration::from_secs(180);

/// A successful apt exit or an empty simulation is not proof of an
/// upgrade. Check the exact versions the operator or policy selected.
fn missing_apt_target(targets: &[Target], snap: &Snapshot) -> Option<RuntimeError> {
    targets.iter().find_map(|t| {
        let expected = t.version.as_ref()?;
        let versions = pkg::versions_of(snap, &PkgKey::new(&t.name, ""));
        (!versions.contains(expected)).then(|| {
            RuntimeError::new(
                "package_verification_failed",
                format!(
                    "The package manager (apt) didn’t install {} at version {expected}.",
                    t.name
                ),
            )
        })
    })
}

/// Saved rollback state of a run (`saved.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    /// An earlier agent's saved files (`name:arch` → (version, file));
    /// read, never written.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    packages: BTreeMap<String, (String, PathBuf)>,
    /// Saved package files, per package, architecture and version (the
    /// first saved file of each: a resumed apply never replaces it).
    #[serde(default)]
    files: Vec<SavedFile>,
    /// Per forward apply (its sorted target names): what was installed
    /// when the attempt that changed the host took the lock, so a resumed
    /// apply reports and restores against the originals.
    #[serde(default)]
    scopes: BTreeMap<String, Scope>,
}

/// A saved package file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedFile {
    name: String,
    arch: String,
    version: String,
    file: PathBuf,
}

/// The state before one forward apply changed the host.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Scope {
    /// An earlier agent's snapshot (`name:arch` → version); read only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    before: BTreeMap<String, String>,
    /// Every installed package (`name:arch` → versions).
    #[serde(default)]
    installed: BTreeMap<String, BTreeSet<String>>,
    /// Names its transaction touches (a resumed apply reports changes of
    /// these only).
    watched: BTreeSet<String>,
}

impl Scope {
    fn new(snap: &Snapshot, watched: &BTreeSet<String>) -> Self {
        Self {
            before: BTreeMap::new(),
            installed: snap.iter().map(|(k, v)| (k.label(), v.clone())).collect(),
            watched: watched.clone(),
        }
    }

    fn snapshot(&self) -> Snapshot {
        if self.installed.is_empty() {
            self.before
                .iter()
                .filter_map(|(l, v)| Some((PkgKey::parse(l)?, BTreeSet::from([v.clone()]))))
                .collect()
        } else {
            self.installed
                .iter()
                .filter_map(|(l, v)| Some((PkgKey::parse(l)?, v.clone())))
                .collect()
        }
    }
}

impl Saved {
    /// The saved file of `key` at `version` (an empty architecture: any).
    fn file(&self, key: &PkgKey, version: &str) -> Option<&PathBuf> {
        let version = pkg::bare(version);
        self.files
            .iter()
            .find(|f| f.version == version && key.matches(&f.name, &f.arch))
            .map(|f| &f.file)
            .or_else(|| {
                self.packages.iter().find_map(|(label, (v, f))| {
                    let k = PkgKey::parse(label)?;
                    (v == version && key.matches(&k.name, &k.arch)).then_some(f)
                })
            })
    }

    /// Records a saved file (the first one of a version is kept).
    fn add(&mut self, key: &PkgKey, version: &str, file: PathBuf) {
        if self.file(key, version).is_none() {
            self.files.push(SavedFile {
                name: key.name.clone(),
                arch: key.arch.clone(),
                version: version.to_owned(),
                file,
            });
        }
    }

    /// Saved files for restoring `want` (per package and version).
    fn files_for(&self, want: &Wants) -> BTreeMap<(PkgKey, String), PathBuf> {
        let mut out = BTreeMap::new();
        for (k, ws) in want {
            for w in ws {
                if let Want::Exactly(v) | Want::Has(v) = w
                    && let Some(f) = self.file(k, v)
                {
                    out.insert((k.clone(), pkg::bare(v).to_owned()), f.clone());
                }
            }
        }
        out
    }
}

/// What a forward update was resolved to (one attempt).
#[derive(Debug)]
struct Plan {
    /// The transaction.
    touched: Vec<Change>,
    /// Resources drained around it.
    drain_ids: Vec<String>,
    /// Whether Docker is checked afterwards.
    verify_docker: bool,
    /// Versions it removes (explicitly, also an install-only version
    /// pruned, or obsoleted by another package).
    removals: Vec<(PkgKey, String)>,
    /// Names it touches, the named ones and the runtime packages.
    watched: BTreeSet<String>,
}

/// How often a forward update is resolved again because the installed
/// packages changed before it took the lock (Sol R4 K2).
const ATTEMPTS: usize = 3;

/// How long the package manager's lock is waited for without a deadline.
const LOCK_WAIT: Duration = Duration::from_secs(300);

/// Host maintenance on this agent.
#[derive(Debug, Clone)]
pub struct HostMaint {
    host: Arc<dyn Host>,
    state_dir: PathBuf,
}

/// The outcome of an apply.
#[derive(Debug)]
pub struct ApplyOutcome {
    /// `None`: succeeded; otherwise the failure (code, message).
    pub error: Option<RuntimeError>,
    /// What happened (also on failure).
    pub result: pb::HostUpdateApplied,
}

fn log_fn(report: &dyn Report) -> impl Fn(String) + Send + Sync + '_ {
    move |line: String| report.log(pb::log_chunk::Stream::System, &line)
}

fn safe_id(s: &str) -> String {
    let id: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(64)
        .collect();
    if id.is_empty() { "adhoc".into() } else { id }
}

impl HostMaint {
    /// The real host; state (saved packages) under `state_dir/hostmaint`.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        // Test builds (`hostmaint-sim`) only: a simulated host when
        // `hostmaint/simulate.json` exists. Release builds lack the feature.
        #[cfg(feature = "hostmaint-sim")]
        {
            let file = state_dir.join("hostmaint").join("simulate.json");
            if file.exists()
                && let Ok(sim) = sim::SimHost::from_file(&file)
            {
                tracing::warn!("host maintenance runs against a simulated host (test build)");
                return Self::with_host(Arc::new(sim), state_dir);
            }
        }
        Self::with_host(Arc::new(SystemHost), state_dir)
    }

    /// A given host (tests).
    #[must_use]
    pub fn with_host(host: Arc<dyn Host>, state_dir: &Path) -> Self {
        Self {
            host,
            state_dir: state_dir.join("hostmaint"),
        }
    }

    fn run_dir(&self, run_id: &str) -> PathBuf {
        self.state_dir.join(safe_id(run_id))
    }

    fn boot_id(&self) -> String {
        self.host
            .read(Path::new("/proc/sys/kernel/random/boot_id"))
            .unwrap_or_default()
            .trim()
            .to_owned()
    }

    /// Detects available updates.
    pub async fn scan(
        &self,
        docker: Option<&bollard::Docker>,
        refresh: bool,
        k3s_version: String,
    ) -> pb::HostUpdatesReport {
        let os = crate::facts::os_release();
        let mut out = pb::HostUpdatesReport {
            running_kernel: crate::facts::kernel_release(),
            k3s_version,
            scanned_at: Some(now()),
            os_id: os.id,
            ..Default::default()
        };
        let Some(m) = Manager::detect(self.host.as_ref()) else {
            out.warnings
                .push("This server needs apt or dnf to install updates.".into());
            return self.with_edge(docker, out).await;
        };
        out.package_manager = m.as_str().into();
        if refresh && let Err(e) = m.refresh(self.host.as_ref()).await {
            out.warnings.push(format!(
                "Kubeify couldn’t refresh the package lists. Results may be out of date. Details: {e}"
            ));
        }
        match m.upgradable(self.host.as_ref(), &mut out.warnings).await {
            Ok(list) => {
                out.packages = list
                    .into_iter()
                    .map(|u| pb::PackageUpdate {
                        name: u.name,
                        current: u.current,
                        candidate: u.candidate,
                        arch: u.arch,
                        origin: u.origin,
                        security: u.security,
                        advisories: u.advisories,
                    })
                    .collect();
            }
            Err(e) => out.warnings.push(e),
        }
        let tracked: Vec<String> = TRACKED.iter().map(|s| (*s).to_owned()).collect();
        out.installed = m
            .installed(self.host.as_ref(), &tracked)
            .await
            .into_iter()
            .collect();
        let (required, reasons, newest) = m
            .reboot_state(self.host.as_ref(), &out.running_kernel)
            .await;
        out.reboot_required = required;
        out.reboot_reasons = reasons;
        out.newest_kernel = newest;
        self.with_edge(docker, out).await
    }

    async fn with_edge(
        &self,
        docker: Option<&bollard::Docker>,
        mut out: pb::HostUpdatesReport,
    ) -> pb::HostUpdatesReport {
        if let Some(d) = docker {
            if let Some((image, id, digests)) = docker::edge_image(d).await {
                out.edge_image = image;
                out.edge_image_id = id;
                out.edge_repo_digests = digests;
            }
            if let Some(proxy) = crate::docker::edge::installer_traefik(d).await {
                out.control_plane_traefik_image =
                    proxy.config.and_then(|cfg| cfg.image).unwrap_or_default();
            }
        }
        out
    }

    fn prune_saved(&self) {
        let Ok(rd) = std::fs::read_dir(&self.state_dir) else {
            return;
        };
        for e in rd.flatten() {
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > KEEP_SAVED);
            if old {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }

    fn load_saved(&self, run_id: &str) -> Saved {
        std::fs::read(self.run_dir(run_id).join("saved.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Upgrades packages with an optional drain, verifies locally and
    /// restores the previous state on failure; or (`allow_downgrade`) puts
    /// packages back in an earlier state for the control plane.
    pub async fn apply(
        &self,
        docker: Option<&bollard::Docker>,
        cmd: &pb::HostUpdateApply,
        report: &dyn Report,
        cancel: &CancellationToken,
    ) -> ApplyOutcome {
        let result = pb::HostUpdateApplied::default();
        let Some(m) = Manager::detect(self.host.as_ref()) else {
            return failed(
                "no_package_manager",
                "This server needs apt or dnf to install updates.".into(),
                result,
            );
        };
        if cmd.allow_downgrade {
            self.rollback(docker, m, cmd, report, cancel).await
        } else {
            self.forward(docker, m, cmd, report, cancel).await
        }
    }

    /// Takes the package manager's lock, waiting until the write deadline
    /// (or [`LOCK_WAIT`]).
    async fn take_lock(&self, m: Manager, deadline: Option<i64>) -> Result<PkgLock, RuntimeError> {
        let wait = deadline.map_or(LOCK_WAIT, |d| {
            let left = d - time::OffsetDateTime::now_utc().unix_timestamp();
            Duration::from_secs(u64::try_from(left).unwrap_or(0))
        });
        match self.host.lock_packages(m == Manager::Apt, wait).await {
            Ok(Some(l)) => Ok(l),
            Ok(None) if deadline.is_some() => Err(RuntimeError::new(
                "window_closed",
                "Another program used the package manager until the maintenance window closed. Nothing changed.",
            )),
            Ok(None) => Err(RuntimeError::new(
                "package_manager_busy",
                format!(
                    "Another program used the package manager for {} minutes. Nothing changed.",
                    LOCK_WAIT.as_secs() / 60
                ),
            )),
            Err(e) => Err(RuntimeError::new(
                "package_lock_failed",
                format!(
                    "Kubeify couldn’t get exclusive access to the package manager. Nothing changed. Details: {e}"
                ),
            )),
        }
    }

    /// The last checks before the first write, in this order: the drain
    /// can run, nothing was cancelled, the deadline has not passed. Then
    /// `write_started` is reported: from here the host changes and the
    /// operation runs to completion even past cancellation or the
    /// command's timeout (DS 7–8 N14). A cancellation or deadline before it
    /// never reports a write (Sol R3 P1).
    fn begin_write(
        docker: Option<&bollard::Docker>,
        drain: bool,
        deadline: Option<i64>,
        report: &dyn Report,
        cancel: &CancellationToken,
    ) -> Result<(), RuntimeError> {
        if drain && docker.is_none() {
            return Err(RuntimeError::new(
                "docker_unavailable",
                "Kubeify couldn’t reach Docker to stop apps and databases. Nothing changed.",
            ));
        }
        if cancel.is_cancelled() {
            return Err(RuntimeError::new(
                "cancelled",
                "Cancelled before making changes.",
            ));
        }
        if let Some(e) = past_deadline(deadline) {
            return Err(e);
        }
        report.write_started();
        Ok(())
    }

    /// Stops the drained resources (`Err`: the failure, after starting
    /// whatever was stopped again; nothing else changed yet).
    async fn drain(
        docker: Option<&bollard::Docker>,
        drain_ids: &[String],
        report: &dyn Report,
        log: &(dyn Fn(String) + Send + Sync),
        result: &mut pb::HostUpdateApplied,
    ) -> Result<Vec<String>, RuntimeError> {
        let mut drained: Vec<String> = Vec::new();
        let Some(d) = docker.filter(|_| !drain_ids.is_empty()) else {
            return Ok(drained);
        };
        stage(
            report,
            15,
            "draining",
            "Stopping apps first, then databases",
        );
        match docker::stop_resources(d, drain_ids, log).await {
            Ok(stopped) => {
                for s in &stopped {
                    if !drained.contains(&s.resource_id) {
                        drained.push(s.resource_id.clone());
                    }
                }
            }
            Err(e) => {
                let order: Vec<String> = drain_ids.iter().rev().cloned().collect();
                result.workloads = docker::start_resources(d, &order, START_WAIT, log).await;
                return Err(RuntimeError::new("drain_failed", e));
            }
        }
        // Resources come back in reverse order (databases first); only the
        // ones this drain stopped count for verification.
        Ok(drain_ids
            .iter()
            .rev()
            .filter(|r| drained.contains(r))
            .cloned()
            .collect())
    }

    /// Puts `want` back and verifies it (Sol R3 B2): `rolled_back` only
    /// when every package is in its previous state, else
    /// `rollback_incomplete` lists the ones that are not. Not attempted
    /// while dpkg's journal says an earlier dpkg run was interrupted (apt's
    /// own check is off under the agent's lock, Sol R4 K4).
    #[allow(clippy::too_many_arguments)]
    async fn put_back(
        &self,
        m: Manager,
        lock: &PkgLock,
        dir: &Path,
        want: &Wants,
        saved: &Saved,
        log: &(dyn Fn(String) + Send + Sync),
        result: &mut pb::HostUpdateApplied,
    ) {
        let host = self.host.as_ref();
        let files = saved.files_for(want);
        let err = match m.interrupted(host, false).await {
            Ok(Some(why)) => Some(format!("Skipped. {why}")),
            _ => m.restore(host, lock, dir, want, &files, log).await.err(),
        };
        let missing = match m.snapshot(host).await {
            Ok(now) => pkg::mismatches(want, &now),
            Err(e) => want
                .keys()
                .map(|k| format!("{} unknown ({e})", k.display()))
                .collect(),
        };
        result.rolled_back = missing.is_empty();
        if missing.is_empty() {
            if let Some(e) = err {
                log(format!(
                    "All packages are back at their previous versions, but the restore reported a problem. Details: {e}"
                ));
            }
            log(format!(
                "restored: {}",
                want.iter()
                    .flat_map(|(k, ws)| ws.iter().map(move |w| format!(
                        "{} {}",
                        k.display(),
                        match w {
                            Want::Exactly(v) | Want::Has(v) => v.clone(),
                            Want::Lacks(v) => format!("without {v}"),
                            Want::Absent => "(removed)".into(),
                        }
                    )))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else {
            result.rollback_error = format!(
                "Kubeify couldn’t finish rolling back. Details: {}{}",
                missing.join("; "),
                err.map(|e| format!(" ({e})")).unwrap_or_default()
            );
            log(result.rollback_error.clone());
            result.rollback_incomplete = missing;
        }
    }

    /// Resolves a forward update and checks it against the command's
    /// rules (before any change).
    async fn plan(
        m: Manager,
        host: &dyn Host,
        cmd: &pb::HostUpdateApply,
        targets: &[Target],
        names: &[String],
        log: &(dyn Fn(String) + Send + Sync),
    ) -> Result<Plan, RuntimeError> {
        // What the transaction really changes (Sol R1 #2, R2 #3): a quiet
        // item can pull the Docker Engine or container runtime in as a
        // dependency, which restarts workloads. Refused for an automatic
        // run without the Docker opt-in; otherwise those workloads drain.
        // The update installs exactly this transaction afterwards.
        let touched = m.resolve(host, targets, false).await.map_err(|e| {
            RuntimeError::new(
                "transaction_unresolved",
                format!(
                    "Kubeify couldn’t check which packages would change. Nothing changed. Details: {e}"
                ),
            )
        })?;
        let down: Vec<&str> = touched
            .iter()
            .filter(|c| c.action == Action::Downgrade)
            .map(|c| c.name.as_str())
            .collect();
        if !down.is_empty() {
            return Err(RuntimeError::new(
                "transaction_unexpected",
                format!(
                    "This update would install an older version of {}. Nothing changed.",
                    down.join(", ")
                ),
            ));
        }
        // apt `Conf` rows (Sol R4 K4): dpkg configures only what the
        // transaction installs; any other package is one left unpacked or
        // half-configured, which this update does not touch.
        let configures: Vec<String> = touched
            .iter()
            .filter(|c| c.action == Action::Configure)
            .filter(|c| {
                !touched.iter().any(|i| {
                    i.installs() && PkgKey::new(&i.name, &i.arch).matches(&c.name, &c.arch)
                })
            })
            .map(|c| c.name.clone())
            .collect();
        if !configures.is_empty() {
            return Err(RuntimeError::new(
                "transaction_unexpected",
                format!(
                    "This update would also finish an earlier installation of {}. Nothing changed. Run `dpkg --configure -a` on the server first.",
                    configures.join(", ")
                ),
            ));
        }
        let mut drain_ids: Vec<String> = cmd.drain_resource_ids.clone();
        let mut verify_docker = cmd.verify_docker;
        let mut runtime =
            kubeify_core::hostmaint::packages::runtime_packages(touched.iter().map(|c| &c.name));
        runtime.sort();
        runtime.dedup();
        if !runtime.is_empty() {
            if cmd.refuse_runtime_changes {
                return Err(RuntimeError::new(
                    "runtime_change_refused",
                    format!(
                        "This update would also change {} and restart apps and databases. Run it manually to confirm the interruption.",
                        runtime.join(", ")
                    ),
                ));
            }
            // Pulled in as a dependency (a Docker item names them and
            // brings its own drain).
            let pulled = runtime.iter().any(|n| !names.contains(n));
            if drain_ids.is_empty() && pulled {
                log(format!(
                    "This update also changes {}. Apps and databases on this server will stop and start again.",
                    runtime.join(", ")
                ));
                drain_ids.clone_from(&cmd.runtime_drain_resource_ids);
                verify_docker = true;
            }
        }
        let removals = removed_packages(&touched);
        // An automatic run removes nothing, except an older version of an
        // install-only package (a kernel) that dnf prunes past
        // `installonly_limit` (Sol R4 K3); like any removal it needs a
        // saved package file.
        let refused: Vec<(PkgKey, String)> = removals
            .iter()
            .filter(|(k, _)| !pruned(&touched, k))
            .cloned()
            .collect();
        if !refused.is_empty() && cmd.refuse_removals {
            return Err(RuntimeError::new(
                "removal_refused",
                format!(
                    "This update would remove {}. Automatic updates never remove packages. Nothing changed. Run the update manually if you want to remove them.",
                    show_versions(&refused)
                ),
            ));
        }
        let mut watched: BTreeSet<String> = touched.iter().map(|c| c.name.clone()).collect();
        watched.extend(names.iter().cloned());
        watched.extend(runtime.iter().cloned());
        Ok(Plan {
            touched,
            drain_ids,
            verify_docker,
            removals,
            watched,
        })
    }

    /// Saves package files of what `plan` replaces or removes (from
    /// `base`, the state before), for a rollback; then checks that every
    /// removed version can come back.
    async fn save_for(
        &self,
        m: Manager,
        plan: &Plan,
        base: &Snapshot,
        dir: &Path,
        saved: &mut Saved,
        log: &(dyn Fn(String) + Send + Sync),
    ) -> Result<(), RuntimeError> {
        let host = self.host.as_ref();
        // A package with one version: that one (the update replaces it).
        // With several (install-only, kernels): the ones it removes only,
        // the others stay.
        let mut want: BTreeSet<(PkgKey, String)> = BTreeSet::new();
        for (k, vs) in base.iter().filter(|(k, _)| plan.watched.contains(&k.name)) {
            if vs.len() == 1 {
                want.extend(vs.iter().map(|v| (k.clone(), v.clone())));
            }
        }
        for (k, v) in &plan.removals {
            for x in pkg::versions_of(base, k) {
                if v.is_empty() || pkg::bare(&x) == v {
                    let key = base
                        .keys()
                        .find(|b| k.matches(&b.name, &b.arch) && base[*b].contains(&x))
                        .cloned()
                        .unwrap_or_else(|| k.clone());
                    want.insert((key, x));
                }
            }
        }
        // Not a cleanly installed version, or saved already.
        want.retain(|(k, v)| !v.contains(" [") && saved.file(k, v).is_none());
        let native = m.native_arch(host).await;
        for ((key, v), file) in m.save(host, dir, &want, &native, log).await {
            saved.add(&key, &v, file);
        }
        self.store_saved(dir, saved);
        // A removed version can only come back from its saved file (Sol R3
        // B2): without one the update does not start.
        if plan.removals.is_empty() {
            return Ok(());
        }
        let unrestorable: Vec<(PkgKey, String)> = plan
            .removals
            .iter()
            .filter(|(k, v)| {
                let have = pkg::versions_of(base, k);
                have.is_empty()
                    || have.iter().any(|x| {
                        (v.is_empty() || pkg::bare(x) == v)
                            && saved.file(k, x).is_none_or(|f| !host.exists(f))
                    })
            })
            .cloned()
            .collect();
        if !unrestorable.is_empty() {
            return Err(RuntimeError::new(
                "removal_unrestorable",
                format!(
                    "This update would remove {} without saving a copy for rollback. Nothing changed. Update manually if you want to remove it.",
                    show_versions(&unrestorable)
                ),
            ));
        }
        log(format!(
            "This update removes {}. Kubeify saved the current version for rollback.",
            show_versions(&plan.removals)
        ));
        Ok(())
    }

    fn store_saved(&self, dir: &Path, saved: &Saved) {
        if let Ok(json) = serde_json::to_vec_pretty(saved) {
            let _ = std::fs::create_dir_all(dir);
            let _ = std::fs::write(dir.join("saved.json"), json);
        }
    }

    /// A forward update.
    #[allow(clippy::too_many_lines)]
    async fn forward(
        &self,
        docker: Option<&bollard::Docker>,
        m: Manager,
        cmd: &pb::HostUpdateApply,
        report: &dyn Report,
        cancel: &CancellationToken,
    ) -> ApplyOutcome {
        let log = log_fn(report);
        let host = self.host.as_ref();
        let mut result = pb::HostUpdateApplied::default();
        let targets: Vec<Target> = cmd
            .packages
            .iter()
            .map(|t| Target {
                name: t.name.clone(),
                version: (!t.version.is_empty()).then(|| t.version.clone()),
            })
            .collect();
        if targets.is_empty() {
            return failed(
                "invalid_command",
                "Choose packages to update.".into(),
                result,
            );
        }
        if let Some(bad) = targets.iter().find(|t| {
            !pkg::valid_name(&t.name)
                || t.version.as_deref().is_some_and(|v| !pkg::valid_version(v))
        }) {
            return failed(
                "invalid_command",
                format!("Check the package name and version: {}", bad.name),
                result,
            );
        }
        let names: Vec<String> = targets.iter().map(|t| t.name.clone()).collect();
        let deadline = cmd.write_deadline.as_ref().map(|t| t.seconds);
        if let Some(e) = past_deadline(deadline) {
            return failed(e.code, e.message, result);
        }
        let present = m.installed(host, &names).await;
        let missing: Vec<&str> = names
            .iter()
            .filter(|n| !present.contains_key(*n))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return failed(
                "package_not_installed",
                format!(
                    "Kubeify can only update installed packages. These aren’t installed: {}",
                    missing.join(", ")
                ),
                result,
            );
        }
        self.prune_saved();
        let dir = self.run_dir(&cmd.run_id);
        let mut saved = self.load_saved(&cmd.run_id);
        let mut sorted = names.clone();
        sorted.sort();
        let scope_key = sorted.join(",");
        // A resumed apply (the control plane was interrupted after its
        // first attempt began writing) keeps that attempt's state.
        let resumed = saved.scopes.get(&scope_key).cloned();

        // Resolve, save and download, then take the lock and check under
        // it that nothing changed since the transaction was resolved (Sol
        // R4 K2: an unattended upgrade in between would otherwise be taken
        // for part of this update and undone by its rollback). Changed:
        // release the lock and resolve again, a bounded number of times.
        let mut attempt = 0;
        let (plan, lock, current) = loop {
            attempt += 1;
            // 0. The state the transaction is resolved against.
            let current = match m.snapshot(host).await {
                Ok(s) => s,
                Err(e) => {
                    return failed(
                        "packages_unreadable",
                        format!(
                            "Kubeify couldn’t list the installed packages. Nothing changed. Details: {e}"
                        ),
                        result,
                    );
                }
            };
            let plan = match Self::plan(m, host, cmd, &targets, &names, &log).await {
                Ok(p) => p,
                Err(e) => return failed(e.code, e.message, result),
            };
            if cancel.is_cancelled() {
                return failed(
                    "cancelled",
                    "Cancelled before making changes.".into(),
                    result,
                );
            }
            // 1. Package files of the versions it replaces or removes.
            stage(
                report,
                5,
                "saving",
                "Saving installed versions for rollback",
            );
            let base = resumed
                .as_ref()
                .map_or_else(|| current.clone(), Scope::snapshot);
            if let Err(e) = self.save_for(m, &plan, &base, &dir, &mut saved, &log).await {
                return failed(e.code, e.message, result);
            }

            // Nothing to install (a step done already): no write, no
            // drain; the changes against the first attempt's state are
            // still reported.
            if plan.touched.is_empty() {
                if m == Manager::Apt
                    && let Some(e) = missing_apt_target(&targets, &current)
                {
                    return failed(e.code, e.message, result);
                }
                log("These package versions are already installed.".into());
                let mut watched = plan.watched.clone();
                if let Some(sc) = &resumed {
                    watched.extend(sc.watched.iter().cloned());
                }
                let changed = restrict(pkg::diff(&base, &current), &watched);
                result.changes = change_list(&changed, &saved, host);
                let running = crate::facts::kernel_release();
                result.reboot_required = m.reboot_state(host, &running).await.0;
                result.health = Some(self.health(docker, &[], Duration::ZERO).await);
                stage(report, 100, "done", "");
                return ApplyOutcome {
                    error: None,
                    result,
                };
            }

            // 2. The packages, into the package manager's cache (Sol R4
            // P1): after the deadline check the install only reads them.
            stage(report, 10, "downloading", &names.join(", "));
            if let Err(e) = m.download(host, &plan.touched, &log).await {
                return failed(
                    "download_failed",
                    format!(
                        "Kubeify couldn’t download the packages. Nothing changed. Details: {e}"
                    ),
                    result,
                );
            }

            // 3. The package manager's lock; under it dpkg's state and the
            // installed packages are checked.
            let lock = match self.take_lock(m, deadline).await {
                Ok(l) => l,
                Err(e) => return failed(e.code, e.message, result),
            };
            match m.interrupted(host, true).await {
                Ok(None) => {}
                Ok(Some(why)) => {
                    return failed(
                        "dpkg_interrupted",
                        format!("Nothing changed. Details: {why}"),
                        result,
                    );
                }
                Err(e) => {
                    return failed(
                        "packages_unreadable",
                        format!(
                            "Kubeify couldn’t check the package manager (dpkg). Nothing changed. Details: {e}"
                        ),
                        result,
                    );
                }
            }
            let locked = match m.snapshot(host).await {
                Ok(s) => s,
                Err(e) => {
                    return failed(
                        "packages_unreadable",
                        format!(
                            "Kubeify couldn’t list the installed packages. Nothing changed. Details: {e}"
                        ),
                        result,
                    );
                }
            };
            if locked == current {
                break (plan, lock, locked);
            }
            drop(lock);
            let moved: Vec<String> = pkg::diff(&current, &locked)
                .keys()
                .take(8)
                .map(PkgKey::display)
                .collect();
            if attempt >= ATTEMPTS {
                return failed(
                    "state_changed",
                    format!(
                        "Another installation kept changing packages during the check. Kubeify made no changes. Details: {}",
                        moved.join(", ")
                    ),
                    result,
                );
            }
            log(format!(
                "Installed packages changed during the check ({}). Checking again.",
                moved.join(", ")
            ));
        };
        let Plan {
            touched,
            drain_ids,
            mut verify_docker,
            removals,
            mut watched,
        } = plan;
        // The state the rollback restores: this attempt's, under the lock
        // (a resumed apply: its first writing attempt's).
        let before: Snapshot = match &resumed {
            Some(sc) => {
                watched.extend(sc.watched.iter().cloned());
                sc.snapshot()
            }
            None => current.clone(),
        };

        // 4. The last checks, then the first write: the write deadline
        // (the maintenance window's end, Sol R2 #2) bounds the start of the
        // actual change, after any wait for the lock (Sol R3 P1).
        if let Err(e) = Self::begin_write(docker, !drain_ids.is_empty(), deadline, report, cancel) {
            return failed(e.code, e.message, result);
        }
        saved
            .scopes
            .insert(scope_key, Scope::new(&before, &watched));
        self.store_saved(&dir, &saved);

        // 5. Drain.
        let drain = !drain_ids.is_empty();
        let start_order = match Self::drain(docker, &drain_ids, report, &log, &mut result).await {
            Ok(o) => o,
            Err(e) => return failed(e.code, e.message, result),
        };

        // 6. Install exactly the resolved transaction, from the cache.
        stage(report, 30, "installing", &names.join(", "));
        let mut failure: Option<RuntimeError> = m
            .install_resolved(host, &lock, &touched, &log)
            .await
            .err()
            .map(|e| RuntimeError::new("package_install_failed", e));
        // What the package manager committed, against the state before
        // (Sol R2 #3, R3 B2): it may differ from what it resolved (the
        // repository changed in between). Anything else that changed, was
        // removed or is a runtime package fails the update and is restored
        // with the rest.
        let after = match m.snapshot(host).await {
            Ok(a) => Some(a),
            Err(e) => {
                let msg = format!(
                    "Kubeify couldn’t list installed packages after updating. Details: {e}"
                );
                log(msg.clone());
                failure.get_or_insert(RuntimeError::new("packages_unreadable", msg));
                None
            }
        };
        if m == Manager::Apt && failure.is_none() {
            failure = after
                .as_ref()
                .and_then(|snap| missing_apt_target(&targets, snap));
        }
        let changed = after.as_ref().map_or_else(BTreeMap::new, |a| {
            let d = pkg::diff(&before, a);
            if resumed.is_some() {
                restrict(d, &watched)
            } else {
                d
            }
        });
        if let Some((code, msg)) =
            unexpected(&changed, &watched, &removals, cmd.refuse_runtime_changes)
        {
            if code == "runtime_changed" {
                verify_docker = true;
            }
            log(msg.clone());
            failure = Some(RuntimeError::new(code, msg));
        }
        result.changes = change_list(&changed, &saved, host);

        // 7. Docker answers again, workloads come back healthy.
        if let Some(p) = self
            .verify(
                docker,
                verify_docker || drain,
                &start_order,
                report,
                &log,
                &mut result,
            )
            .await
            && failure.is_none()
        {
            failure = Some(p);
        }

        // 8. Roll back: every changed package to its state before.
        if let Some(err) = &failure
            && cmd.rollback_on_failure
            && (!changed.is_empty() || after.is_none())
        {
            log(format!("{}: restoring the previous versions", err.message));
            stage(report, 85, "rolling_back", "Restoring previous versions");
            if after.is_none() {
                result.rollback_error =
                    "Kubeify couldn’t list the installed packages, so nothing was restored.".into();
            } else {
                let want = pkg::wants_of(&changed);
                self.put_back(m, &lock, &dir, &want, &saved, &log, &mut result)
                    .await;
            }
            // Whatever happened, bring the workloads back.
            if let Some(p) = self
                .verify(
                    docker,
                    verify_docker || drain,
                    &start_order,
                    report,
                    &log,
                    &mut result,
                )
                .await
            {
                log(format!("after the rollback: {}", p.message));
            }
        } else if failure.is_some() && drain && result.workloads.is_empty() {
            // The verification never started them (no Docker client).
            log("Apps and databases didn’t restart. Start them from the dashboard.".into());
        }
        drop(lock);
        self.finish(docker, m, report, failure, result).await
    }

    /// A rollback the control plane asked for (its own verification
    /// failed): every listed package back in its state before the update,
    /// also when it is missing now (Sol R3 B2), verified afterwards.
    #[allow(clippy::too_many_lines)]
    async fn rollback(
        &self,
        docker: Option<&bollard::Docker>,
        m: Manager,
        cmd: &pb::HostUpdateApply,
        report: &dyn Report,
        cancel: &CancellationToken,
    ) -> ApplyOutcome {
        let log = log_fn(report);
        let host = self.host.as_ref();
        let mut result = pb::HostUpdateApplied::default();
        let mut want: Wants = BTreeMap::new();
        if cmd.restore.is_empty() {
            // An older control plane: by name, to the named versions.
            for t in cmd.packages.iter().filter(|t| !t.version.is_empty()) {
                want.entry(PkgKey::new(&t.name, ""))
                    .or_default()
                    .push(Want::Exactly(t.version.clone()));
            }
        } else {
            for p in &cmd.restore {
                want.entry(PkgKey::new(&p.name, &p.arch))
                    .or_default()
                    .push(pkg::want_of(&p.version, &p.updated_version));
            }
        }
        if want.is_empty() {
            return failed(
                "invalid_command",
                "Choose packages to update.".into(),
                result,
            );
        }
        if let Some((bad, _)) = want.iter().find(|(k, ws)| {
            !pkg::valid_name(&k.name)
                || (!k.arch.is_empty() && !pkg::valid_name(&k.arch))
                || ws.iter().any(|w| match w {
                    Want::Exactly(v) | Want::Has(v) | Want::Lacks(v) => {
                        !pkg::valid_version(pkg::bare(v))
                    }
                    Want::Absent => false,
                })
        }) {
            return failed(
                "invalid_command",
                format!("invalid package or version: {}", bad.display()),
                result,
            );
        }
        let deadline = cmd.write_deadline.as_ref().map(|t| t.seconds);
        let current = match m.snapshot(host).await {
            Ok(s) => s,
            Err(e) => {
                return failed(
                    "packages_unreadable",
                    format!(
                        "Kubeify couldn’t list the installed packages. Nothing changed. Details: {e}"
                    ),
                    result,
                );
            }
        };
        if pkg::mismatches(&want, &current).is_empty() {
            log("The previous package versions are already in place.".into());
            result.rolled_back = true;
            return self.finish(docker, m, report, None, result).await;
        }
        // Restoring a runtime package (pulled in by the update) needs the
        // same drain as updating it.
        let mut drain_ids = cmd.drain_resource_ids.clone();
        let mut verify_docker = cmd.verify_docker;
        let runtime =
            kubeify_core::hostmaint::packages::runtime_packages(want.keys().map(|k| &k.name));
        if drain_ids.is_empty() && !cmd.runtime_drain_resource_ids.is_empty() && !runtime.is_empty()
        {
            log(format!(
                "Restoring {} will stop and restart apps and databases on this server.",
                runtime.join(", ")
            ));
            drain_ids.clone_from(&cmd.runtime_drain_resource_ids);
            verify_docker = true;
        }
        let lock = match self.take_lock(m, deadline).await {
            Ok(l) => l,
            Err(e) => return failed(e.code, e.message, result),
        };
        if let Ok(Some(why)) = m.interrupted(host, false).await {
            return failed(
                "dpkg_interrupted",
                format!("Nothing changed. Details: {why}"),
                result,
            );
        }
        if let Err(e) = Self::begin_write(docker, !drain_ids.is_empty(), deadline, report, cancel) {
            return failed(e.code, e.message, result);
        }
        let drain = !drain_ids.is_empty();
        let start_order = match Self::drain(docker, &drain_ids, report, &log, &mut result).await {
            Ok(o) => o,
            Err(e) => return failed(e.code, e.message, result),
        };
        stage(report, 30, "rolling_back", "Restoring previous versions");
        let saved = self.load_saved(&cmd.run_id);
        let dir = self.run_dir(&cmd.run_id);
        self.put_back(m, &lock, &dir, &want, &saved, &log, &mut result)
            .await;
        if let Ok(after) = m.snapshot(host).await {
            let names: BTreeSet<String> = want.keys().map(|k| k.name.clone()).collect();
            result.changes =
                change_list(&restrict(pkg::diff(&current, &after), &names), &saved, host);
        }
        let mut failure = (!result.rolled_back)
            .then(|| RuntimeError::new("rollback_incomplete", result.rollback_error.clone()));
        if let Some(p) = self
            .verify(
                docker,
                verify_docker || drain,
                &start_order,
                report,
                &log,
                &mut result,
            )
            .await
            && failure.is_none()
        {
            failure = Some(p);
        }
        drop(lock);
        self.finish(docker, m, report, failure, result).await
    }

    /// Reboot state and health, the final stage.
    async fn finish(
        &self,
        docker: Option<&bollard::Docker>,
        m: Manager,
        report: &dyn Report,
        failure: Option<RuntimeError>,
        mut result: pb::HostUpdateApplied,
    ) -> ApplyOutcome {
        let running = crate::facts::kernel_release();
        let (required, _, _) = m.reboot_state(self.host.as_ref(), &running).await;
        result.reboot_required = required;
        result.health = Some(self.health(docker, &[], Duration::ZERO).await);
        stage(
            report,
            100,
            if failure.is_some() { "failed" } else { "done" },
            "",
        );
        ApplyOutcome {
            error: failure,
            result,
        }
    }

    /// Docker answers again and the drained workloads come back healthy.
    async fn verify(
        &self,
        docker: Option<&bollard::Docker>,
        engine: bool,
        start_order: &[String],
        report: &dyn Report,
        log: &(dyn Fn(String) + Send + Sync),
        result: &mut pb::HostUpdateApplied,
    ) -> Option<RuntimeError> {
        let mut problem = None;
        if engine {
            stage(report, 70, "verifying", "Waiting for Docker");
            let up = match docker {
                Some(d) => self.engine_up(d, log).await,
                None => None,
            };
            if up.is_none() {
                problem = Some(RuntimeError::new(
                    "docker_not_running",
                    "Docker isn’t responding after the change.",
                ));
            }
        }
        if let Some(d) = docker
            && !start_order.is_empty()
        {
            stage(
                report,
                80,
                "starting",
                "Starting databases first, then apps",
            );
            result.workloads = docker::start_resources(d, start_order, START_WAIT, log).await;
            let bad: Vec<String> = result
                .workloads
                .iter()
                .filter(|w| matches!(w.state.as_str(), "exited" | "missing" | "unhealthy"))
                .map(|w| format!("{} ({})", w.container, w.state))
                .collect();
            if problem.is_none() && !bad.is_empty() {
                problem = Some(RuntimeError::new(
                    "workloads_unhealthy",
                    format!("Still unhealthy after the update: {}", bad.join(", ")),
                ));
            }
        }
        problem
    }

    async fn engine_up(
        &self,
        d: &bollard::Docker,
        log: &(dyn Fn(String) + Send + Sync),
    ) -> Option<String> {
        if let Some(v) = docker::wait_engine(d, ENGINE_WAIT).await {
            return Some(v);
        }
        log("Docker isn’t responding. Restarting it.".into());
        let _ = self
            .host
            .run(
                &host::Cmd::new(&["systemctl", "restart", "docker"])
                    .timeout(Duration::from_secs(180)),
            )
            .await;
        docker::wait_engine(d, Duration::from_secs(60)).await
    }

    /// Health for verification.
    pub async fn health(
        &self,
        docker: Option<&bollard::Docker>,
        resources: &[String],
        wait: Duration,
    ) -> pb::HostHealth {
        let mut out = pb::HostHealth {
            boot_id: self.boot_id(),
            uptime: Some(prost_types::Duration {
                seconds: i64::try_from(crate::facts::uptime()).unwrap_or(0),
                nanos: 0,
            }),
            running_kernel: crate::facts::kernel_release(),
            ..Default::default()
        };
        if let Some(m) = Manager::detect(self.host.as_ref()) {
            out.reboot_required = m
                .reboot_state(self.host.as_ref(), &out.running_kernel)
                .await
                .0;
        }
        let Some(d) = docker else {
            out.problems
                .push("The Kubeify agent can’t reach Docker on this server.".into());
            return out;
        };
        match docker::wait_engine(d, Duration::from_secs(5)).await {
            Some(v) => {
                out.docker_running = true;
                out.docker_version = v;
            }
            None => {
                out.problems.push("Docker isn’t responding.".into());
                return out;
            }
        }
        out.workloads = docker::wait_healthy(d, resources, wait).await;
        for w in &out.workloads {
            if !matches!(w.state.as_str(), "running" | "healthy") {
                out.problems.push(format!(
                    "{} is {}{}",
                    if w.container.is_empty() {
                        &w.resource_id
                    } else {
                        &w.container
                    },
                    w.state,
                    if w.detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", w.detail)
                    }
                ));
            }
        }
        let (present, running, serving) = docker::edge_state(d).await;
        out.edge_present = present;
        out.edge_running = running;
        out.edge_serving = serving;
        if present && !serving {
            out.problems.push(if running {
                "The web router isn’t accepting connections.".into()
            } else {
                "The web router isn’t running.".into()
            });
        }
        out
    }

    /// Ordered stop/start of workloads (around a reboot).
    pub async fn workloads(
        &self,
        docker: Option<&bollard::Docker>,
        cmd: &pb::HostWorkloads,
        report: &dyn Report,
    ) -> Result<pb::HostHealth, RuntimeError> {
        let log = log_fn(report);
        let Some(d) = docker else {
            return Err(RuntimeError::new(
                "docker_unavailable",
                "The Kubeify agent can’t reach Docker on this server.",
            ));
        };
        let wait = cmd.wait.as_ref().map_or(START_WAIT, |w| {
            Duration::from_secs(u64::try_from(w.seconds).unwrap_or(0))
        });
        let mut health = pb::HostHealth::default();
        match pb::host_workloads::Action::try_from(cmd.action) {
            Ok(pb::host_workloads::Action::Stop) => {
                health.workloads = docker::stop_resources(d, &cmd.resource_ids, &log)
                    .await
                    .map_err(|e| RuntimeError::new("drain_failed", e))?;
            }
            Ok(pb::host_workloads::Action::Start) => {
                health.workloads = docker::start_resources(d, &cmd.resource_ids, wait, &log).await;
            }
            _ => {
                return Err(RuntimeError::new(
                    "invalid_command",
                    "Kubeify doesn’t recognize this app action.",
                ));
            }
        }
        health.boot_id = self.boot_id();
        health.docker_running = true;
        Ok(health)
    }

    /// Schedules a reboot after `delay` (explicitly confirmed by an admin
    /// on the control plane; nothing else on the agent reboots).
    pub fn reboot(&self, cmd: &pb::HostReboot, report: &dyn Report) -> pb::HostRebootScheduled {
        let delay = cmd
            .delay
            .as_ref()
            .map_or(Duration::from_secs(10), |d| {
                Duration::from_secs(u64::try_from(d.seconds).unwrap_or(10))
            })
            .clamp(Duration::from_secs(5), Duration::from_secs(300));
        report.log(
            pb::log_chunk::Stream::System,
            &format!(
                "Restarting in {} seconds (run {}).",
                delay.as_secs(),
                safe_id(&cmd.run_id)
            ),
        );
        tracing::warn!(run = %safe_id(&cmd.run_id), delay_s = delay.as_secs(), "host reboot requested by the control plane");
        let host = self.host.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Err(e) = host.reboot().await {
                tracing::error!(error = %e, "reboot failed");
            }
        });
        let at = time::OffsetDateTime::now_utc()
            + time::Duration::try_from(delay).unwrap_or(time::Duration::ZERO);
        pb::HostRebootScheduled {
            boot_id: self.boot_id(),
            at: Some(prost_types::Timestamp {
                seconds: at.unix_timestamp(),
                nanos: 0,
            }),
        }
    }
}

/// Runs one host-maintenance command.
pub async fn execute(
    hm: &HostMaint,
    docker: Option<&bollard::Docker>,
    kind: pb::command::Kind,
    report: &dyn Report,
    cancel: &CancellationToken,
    k3s_version: String,
) -> pb::CommandResult {
    use pb::command::Kind;
    use pb::command_result::{Output, Status};
    let ok = |output| pb::CommandResult {
        status: Status::Succeeded.into(),
        error_message: String::new(),
        error_code: String::new(),
        output: Some(output),
    };
    let failed = |e: RuntimeError, output: Option<Output>| pb::CommandResult {
        status: if e.code == "cancelled" {
            Status::Cancelled
        } else {
            Status::Failed
        }
        .into(),
        error_message: e.message,
        error_code: e.code.to_owned(),
        output,
    };
    let need_docker = || {
        RuntimeError::new(
            "docker_unavailable",
            "The Kubeify agent can’t reach Docker on this server.",
        )
    };
    match kind {
        Kind::HostUpdatesScan(c) => ok(Output::HostUpdates(
            hm.scan(docker, c.refresh, k3s_version).await,
        )),
        Kind::HostUpdateApply(c) => {
            let out = hm.apply(docker, &c, report, cancel).await;
            match out.error {
                None => ok(Output::HostUpdateApplied(out.result)),
                Some(e) => failed(e, Some(Output::HostUpdateApplied(out.result))),
            }
        }
        Kind::HostHealthCheck(c) => {
            if let Some(e) = hm.host.injected_health_fault() {
                return failed(RuntimeError::new("health_unavailable", e), None);
            }
            let wait = c
                .wait
                .as_ref()
                .map_or(Duration::ZERO, |w| {
                    Duration::from_secs(u64::try_from(w.seconds).unwrap_or(0))
                })
                .min(Duration::from_secs(900));
            ok(Output::HostHealth(
                hm.health(docker, &c.resource_ids, wait).await,
            ))
        }
        Kind::HostWorkloads(c) => match hm.workloads(docker, &c, report).await {
            Ok(h) => ok(Output::HostHealth(h)),
            Err(e) => failed(e, None),
        },
        Kind::HostReboot(c) => ok(Output::HostReboot(hm.reboot(&c, report))),
        Kind::DockerInventory(_) => match docker {
            Some(d) => match docker::inventory(d).await {
                Ok(inv) => ok(Output::DockerInventory(inv)),
                Err(e) => failed(RuntimeError::new("docker_failed", e), None),
            },
            None => failed(need_docker(), None),
        },
        Kind::DockerPruneExecute(c) => match docker {
            Some(d) => {
                let log = log_fn(report);
                match docker::prune(d, &c, &log).await {
                    Ok(r) => ok(Output::DockerPrune(r)),
                    Err(e) => failed(RuntimeError::new("docker_failed", e), None),
                }
            }
            None => failed(need_docker(), None),
        },
        _ => failed(
            RuntimeError::new("unsupported_command", "not a host maintenance command"),
            None,
        ),
    }
}

fn now() -> prost_types::Timestamp {
    let t = time::OffsetDateTime::now_utc();
    prost_types::Timestamp {
        seconds: t.unix_timestamp(),
        nanos: 0,
    }
}

/// `window_closed` when the write deadline (Unix seconds) has passed.
fn past_deadline(deadline: Option<i64>) -> Option<RuntimeError> {
    let d = deadline?;
    (time::OffsetDateTime::now_utc().unix_timestamp() >= d).then(|| {
        RuntimeError::new(
            "window_closed",
            "The maintenance window closed before the update started. Nothing changed.",
        )
    })
}

fn failed(code: &'static str, msg: String, result: pb::HostUpdateApplied) -> ApplyOutcome {
    ApplyOutcome {
        error: Some(RuntimeError::new(code, msg)),
        result,
    }
}

/// Versions a transaction removes (Sol R4 K3): `Remove` rows (also an
/// install-only version dnf prunes past `installonly_limit`), and
/// `replacing` rows of a package the transaction does not also install
/// (obsoleted by another; a `replacing` row of a package it installs is
/// that package's old version, an upgrade).
fn removed_packages(tx: &[Change]) -> Vec<(PkgKey, String)> {
    let mut out: Vec<(PkgKey, String)> = tx
        .iter()
        .filter(|c| match c.action {
            Action::Remove => true,
            Action::Replaced => !tx.iter().any(|i| {
                i.installs()
                    && i.name == c.name
                    && (i.arch == c.arch || c.arch.is_empty() || i.arch.is_empty())
            }),
            _ => false,
        })
        .map(|c| (PkgKey::new(&c.name, &c.arch), c.previous.clone()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether removing a version of `key` is dnf pruning an install-only
/// package: the transaction installs another version of the same package
/// and architecture (a `Removing` row beside an `Installing` row).
fn pruned(tx: &[Change], key: &PkgKey) -> bool {
    tx.iter().any(|i| {
        i.action == Action::Install
            && i.name == key.name
            && !key.arch.is_empty()
            && i.arch == key.arch
    }) && tx
        .iter()
        .any(|r| r.action == Action::Remove && r.name == key.name && r.arch == key.arch)
}

/// `name:arch version, …` for messages.
fn show_versions(list: &[(PkgKey, String)]) -> String {
    list.iter()
        .map(|(k, v)| {
            if v.is_empty() {
                k.display()
            } else {
                format!("{} {v}", k.display())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the committed transaction did beyond the resolved one (`None`:
/// nothing): a runtime package changed outside it, a version removed that
/// it did not remove (also an install-only version pruned), or any other
/// package changed.
fn unexpected(
    changed: &BTreeMap<PkgKey, Delta>,
    watched: &BTreeSet<String>,
    removals: &[(PkgKey, String)],
    refuse_runtime: bool,
) -> Option<(&'static str, String)> {
    let list = |ks: &[String]| ks.join(", ");
    let outside: Vec<&PkgKey> = changed
        .keys()
        .filter(|k| !watched.contains(&k.name))
        .collect();
    let rt: Vec<String> = outside
        .iter()
        .filter(|k| !kubeify_core::hostmaint::packages::runtime_packages([&k.name]).is_empty())
        .map(|k| k.display())
        .collect();
    if !rt.is_empty() {
        return Some((
            "runtime_changed",
            format!(
                "The package manager also changed {} (part of Docker or the software that runs apps), which {}.",
                list(&rt),
                if refuse_runtime {
                    "this update wasn’t allowed to change"
                } else {
                    "wasn’t in the update plan"
                }
            ),
        ));
    }
    let planned = |k: &PkgKey, v: &str| {
        removals
            .iter()
            .any(|(rk, rv)| rk.matches(&k.name, &k.arch) && (rv.is_empty() || rv == pkg::bare(v)))
    };
    let gone: Vec<String> = changed
        .iter()
        .filter(|(_, d)| d.removes())
        .flat_map(|(k, d)| {
            d.before
                .difference(&d.after)
                .filter(|v| !planned(k, v))
                .map(|v| format!("{} {}", k.display(), pkg::bare(v)))
                .collect::<Vec<_>>()
        })
        .collect();
    if !gone.is_empty() {
        return Some((
            "removal_unexpected",
            format!(
                "The package manager also removed {} outside the update plan.",
                list(&gone)
            ),
        ));
    }
    if !outside.is_empty() {
        let names: Vec<String> = outside.iter().map(|k| k.display()).collect();
        return Some((
            "transaction_changed",
            format!(
                "The package manager also changed {} outside the update plan.",
                list(&names)
            ),
        ));
    }
    None
}

/// The part of a diff about packages named in `names`.
fn restrict(d: BTreeMap<PkgKey, Delta>, names: &BTreeSet<String>) -> BTreeMap<PkgKey, Delta> {
    d.into_iter()
        .filter(|(k, _)| names.contains(&k.name))
        .collect()
}

/// The reported changes: per package and architecture, from (empty: newly
/// installed) → to (empty: removed); an install-only package one row per
/// version added or removed.
fn change_list(
    changed: &BTreeMap<PkgKey, Delta>,
    saved: &Saved,
    host: &dyn Host,
) -> Vec<pb::PackageChange> {
    changed
        .iter()
        .flat_map(|(k, d)| {
            d.rows()
                .into_iter()
                .map(move |(from, to)| pb::PackageChange {
                    name: k.name.clone(),
                    arch: k.arch.clone(),
                    rollback_available: !from.is_empty()
                        && saved.file(k, &from).is_some_and(|f| host.exists(f)),
                    from_version: from,
                    to_version: to,
                })
        })
        .collect()
}

#[cfg(test)]
mod tests;
