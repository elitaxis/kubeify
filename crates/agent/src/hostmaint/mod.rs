//! Host maintenance (Phase 8): update detection, package updates with a
//! Docker-mode drain, local verification and rollback, health checks,
//! reboots (only when the control plane sends an explicitly confirmed
//! `HostReboot`) and the Docker prune.
//!
//! ```text
//!  apply:  resolve the transaction (refuse a runtime change or a removal /
//!          drain for a runtime change) → snapshot every installed package
//!          (name + arch) → save package files of the versions it replaces
//!          or removes (a removal needs one) → take the package manager's
//!          lock → drain prerequisites, cancellation, [write deadline] →
//!          write_started → drain (stop apps, then databases) → install
//!          exactly the resolved transaction → nothing else changed? →
//!          Docker answers? → start (databases, then apps) and wait healthy
//!          failure → put every changed package back (version, reinstall,
//!          remove) → verify the packages match the snapshot → Docker →
//!          start again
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
use self::pkg::{Change, Manager, PkgKey, Snapshot, Target};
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

/// Saved rollback state of a run (`saved.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    /// `name:arch` → (version, file): the first-seen (original) version
    /// only — a resumed apply of the same run never replaces it with the
    /// version it already installed.
    packages: BTreeMap<String, (String, PathBuf)>,
    /// Per forward apply (its sorted target names): what was installed
    /// before its first attempt, so a resumed apply reports and restores
    /// against the originals.
    #[serde(default)]
    scopes: BTreeMap<String, Scope>,
}

/// The state before one forward apply's first attempt.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Scope {
    /// Every installed package (`name:arch` → version).
    before: BTreeMap<String, String>,
    /// Names its transaction touches (a resumed apply reports changes of
    /// these only).
    watched: BTreeSet<String>,
}

impl Saved {
    /// The saved file of `key` at `version` (an empty architecture: any).
    fn file(&self, key: &PkgKey, version: &str) -> Option<&PathBuf> {
        self.packages.iter().find_map(|(label, (v, f))| {
            let k = PkgKey::parse(label)?;
            (v == version && key.matches(&k.name, &k.arch)).then_some(f)
        })
    }

    /// Saved files for restoring `want`.
    fn files_for(&self, want: &BTreeMap<PkgKey, Option<String>>) -> BTreeMap<PkgKey, PathBuf> {
        want.iter()
            .filter_map(|(k, v)| Some((k.clone(), self.file(k, v.as_deref()?)?.clone())))
            .collect()
    }
}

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
                .push("no supported package manager (apt or dnf) on this server".into());
            return self.with_edge(docker, out).await;
        };
        out.package_manager = m.as_str().into();
        if refresh && let Err(e) = m.refresh(self.host.as_ref()).await {
            out.warnings.push(format!(
                "refreshing the package lists failed (results may be stale): {e}"
            ));
        }
        match m.upgradable(self.host.as_ref()).await {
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
        if let Some(d) = docker
            && let Some((image, id, digests)) = docker::edge_image(d).await
        {
            out.edge_image = image;
            out.edge_image_id = id;
            out.edge_repo_digests = digests;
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
                "no supported package manager (apt or dnf) on this server".into(),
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
                "another program held the package manager's lock until the maintenance window closed; nothing was changed",
            )),
            Ok(None) => Err(RuntimeError::new(
                "package_manager_busy",
                format!(
                    "another program held the package manager's lock for {} minutes; nothing was changed",
                    LOCK_WAIT.as_secs() / 60
                ),
            )),
            Err(e) => Err(RuntimeError::new(
                "package_lock_failed",
                format!("cannot take the package manager's lock ({e}); nothing was changed"),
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
                "the drain needs Docker, which is not reachable; nothing was changed",
            ));
        }
        if cancel.is_cancelled() {
            return Err(RuntimeError::new(
                "cancelled",
                "cancelled before any change",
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
            "stopping workloads (apps first, databases last)",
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
    /// `rollback_incomplete` lists the ones that are not.
    async fn put_back(
        &self,
        m: Manager,
        lock: &PkgLock,
        want: &BTreeMap<PkgKey, Option<String>>,
        saved: &Saved,
        log: &(dyn Fn(String) + Send + Sync),
        result: &mut pb::HostUpdateApplied,
    ) {
        let files = saved.files_for(want);
        let err = m
            .restore(self.host.as_ref(), lock, want, &files, log)
            .await
            .err();
        let missing = match m.snapshot(self.host.as_ref()).await {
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
                    "restoring reported a problem, but every package is back: {e}"
                ));
            }
            log(format!(
                "restored: {}",
                want.iter()
                    .map(|(k, v)| format!(
                        "{} {}",
                        k.display(),
                        v.as_deref().unwrap_or("(removed)")
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else {
            result.rollback_error = format!(
                "the rollback is incomplete: {}{}",
                missing.join("; "),
                err.map(|e| format!(" ({e})")).unwrap_or_default()
            );
            log(result.rollback_error.clone());
            result.rollback_incomplete = missing;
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
            return failed("invalid_command", "no packages named".into(), result);
        }
        if let Some(bad) = targets.iter().find(|t| {
            !pkg::valid_name(&t.name)
                || t.version.as_deref().is_some_and(|v| !pkg::valid_version(v))
        }) {
            return failed(
                "invalid_command",
                format!("invalid package or version: {}", bad.name),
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
                    "not installed (Kubeify only updates installed packages): {}",
                    missing.join(", ")
                ),
                result,
            );
        }

        // 0. What the transaction really changes (Sol R1 #2, R2 #3): a
        // quiet item can pull the Docker Engine or container runtime in as
        // a dependency, which restarts workloads. Refused for an automatic
        // run without the Docker opt-in; otherwise those workloads drain.
        // The update installs exactly this transaction afterwards.
        let touched = match m.resolve(host, &targets, false).await {
            Ok(t) => t,
            Err(e) => {
                return failed(
                    "transaction_unresolved",
                    format!(
                        "cannot tell which packages this update changes ({e}); nothing was changed"
                    ),
                    result,
                );
            }
        };
        let down: Vec<&str> = touched
            .iter()
            .filter(|c| c.action == pkg::Action::Downgrade)
            .map(|c| c.name.as_str())
            .collect();
        if !down.is_empty() {
            return failed(
                "transaction_unexpected",
                format!(
                    "this update would downgrade {}; nothing was changed",
                    down.join(", ")
                ),
                result,
            );
        }
        let mut drain_ids: Vec<String> = cmd.drain_resource_ids.clone();
        let mut verify_docker = cmd.verify_docker;
        let mut runtime =
            kubeify_core::hostmaint::packages::runtime_packages(touched.iter().map(|c| &c.name));
        runtime.sort();
        runtime.dedup();
        if !runtime.is_empty() {
            if cmd.refuse_runtime_changes {
                return failed(
                    "runtime_change_refused",
                    format!(
                        "this update would also change {} (the Docker Engine or container runtime), which restarts workloads; automatic updates leave that to a person unless the policy includes Docker. Nothing was changed.",
                        runtime.join(", ")
                    ),
                    result,
                );
            }
            // Pulled in as a dependency (a Docker item names them and
            // brings its own drain).
            let pulled = runtime.iter().any(|n| !names.contains(n));
            if drain_ids.is_empty() && pulled {
                log(format!(
                    "the update also changes {}: workloads on this server stop and start again around it",
                    runtime.join(", ")
                ));
                drain_ids.clone_from(&cmd.runtime_drain_resource_ids);
                verify_docker = true;
            }
        }
        // Packages the transaction removes (a `replacing` row of a package
        // it also installs is its old version, not a removal).
        let removals = removed_packages(&touched);
        if !removals.is_empty() && cmd.refuse_removals {
            return failed(
                "removal_refused",
                format!(
                    "this update would remove {}; automatic updates never remove packages, so a person decides. Nothing was changed.",
                    removals
                        .iter()
                        .map(PkgKey::display)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                result,
            );
        }

        // 1. The installed packages, and package files of the versions the
        // transaction replaces or removes, for a rollback.
        let current = match m.snapshot(host).await {
            Ok(s) => s,
            Err(e) => {
                return failed(
                    "packages_unreadable",
                    format!("cannot list the installed packages ({e}); nothing was changed"),
                    result,
                );
            }
        };
        if cancel.is_cancelled() {
            return failed("cancelled", "cancelled before any change".into(), result);
        }
        self.prune_saved();
        let dir = self.run_dir(&cmd.run_id);
        let mut saved = self.load_saved(&cmd.run_id);
        let mut sorted = names.clone();
        sorted.sort();
        let scope_key = sorted.join(",");
        let mut watched: BTreeSet<String> = touched.iter().map(|c| c.name.clone()).collect();
        watched.extend(names.iter().cloned());
        watched.extend(runtime.iter().cloned());
        // A resumed apply (the control plane was interrupted after its
        // first attempt began) keeps the first attempt's state.
        let resumed = saved.scopes.get(&scope_key).cloned();
        let before: Snapshot = match &resumed {
            Some(sc) => {
                watched.extend(sc.watched.iter().cloned());
                sc.before
                    .iter()
                    .filter_map(|(l, v)| Some((PkgKey::parse(l)?, v.clone())))
                    .collect()
            }
            None => current.clone(),
        };
        saved.scopes.insert(
            scope_key,
            Scope {
                before: before.iter().map(|(k, v)| (k.label(), v.clone())).collect(),
                watched: watched.clone(),
            },
        );
        stage(
            report,
            5,
            "saving",
            "saving the installed versions for a rollback",
        );
        let unsaved: BTreeMap<PkgKey, String> = before
            .iter()
            .filter(|(k, v)| watched.contains(&k.name) && saved.file(k, v).is_none())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let native = m.native_arch(host).await;
        let files = m.save(host, &dir, &unsaved, &native, &log).await;
        for (key, file) in files {
            if let Some(v) = unsaved.get(&key) {
                saved
                    .packages
                    .entry(key.label())
                    .or_insert((v.clone(), file));
            }
        }
        if let Ok(json) = serde_json::to_vec_pretty(&saved) {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(dir.join("saved.json"), json);
        }
        // A removed package can only come back from its saved file (Sol R3
        // B2): without one the update does not start.
        if !removals.is_empty() {
            let unrestorable: Vec<String> = removals
                .iter()
                .filter(|k| {
                    pkg::state_of(&before, k)
                        .is_none_or(|v| saved.file(k, v).is_none_or(|f| !host.exists(f)))
                })
                .map(PkgKey::display)
                .collect();
            if !unrestorable.is_empty() {
                return failed(
                    "removal_unrestorable",
                    format!(
                        "this update would remove {}, whose installed version could not be saved for a rollback; nothing was changed. Update it by hand if the removal is intended.",
                        unrestorable.join(", ")
                    ),
                    result,
                );
            }
            log(format!(
                "the update removes {} (saved for a rollback)",
                removals
                    .iter()
                    .map(PkgKey::display)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        // Nothing to install (a step done already): no write, no drain;
        // the changes against the first attempt's state are still reported.
        if touched.is_empty() {
            log("nothing to install: the packages are at the requested versions".into());
            let changed = restrict(pkg::diff(&before, &current), &watched);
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

        // 2. The package manager's lock, then the last checks, then the
        // first write: the write deadline (the maintenance window's end,
        // Sol R2 #2) bounds the start of the actual change, after any wait
        // for the lock (Sol R3 P1).
        let lock = match self.take_lock(m, deadline).await {
            Ok(l) => l,
            Err(e) => return failed(e.code, e.message, result),
        };
        if let Err(e) = Self::begin_write(docker, !drain_ids.is_empty(), deadline, report, cancel) {
            return failed(e.code, e.message, result);
        }

        // 3. Drain.
        let drain = !drain_ids.is_empty();
        let start_order = match Self::drain(docker, &drain_ids, report, &log, &mut result).await {
            Ok(o) => o,
            Err(e) => return failed(e.code, e.message, result),
        };

        // 4. Install exactly the resolved transaction.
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
                let msg = format!("cannot list the installed packages after the update: {e}");
                log(msg.clone());
                failure.get_or_insert(RuntimeError::new("packages_unreadable", msg));
                None
            }
        };
        let changed = after.as_ref().map_or_else(BTreeMap::new, |a| {
            let d = pkg::diff(&before, a);
            if resumed.is_some() {
                restrict(d, &watched)
            } else {
                d
            }
        });
        // `watched`: the transaction's packages, the named ones and the
        // runtime packages it was allowed to change.
        let unexpected: Vec<&PkgKey> = changed
            .keys()
            .filter(|k| !watched.contains(&k.name))
            .collect();
        if !unexpected.is_empty() {
            let list = |ks: &[&PkgKey]| {
                ks.iter()
                    .map(|k| k.display())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let rt: Vec<&PkgKey> = unexpected
                .iter()
                .copied()
                .filter(|k| {
                    !kubeify_core::hostmaint::packages::runtime_packages([&k.name]).is_empty()
                })
                .collect();
            let gone: Vec<&PkgKey> = unexpected
                .iter()
                .copied()
                .filter(|k| matches!(changed.get(*k), Some((Some(_), None))))
                .collect();
            let (code, msg) = if !rt.is_empty() {
                verify_docker = true;
                (
                    "runtime_changed",
                    format!(
                        "the package manager also changed {} (the Docker Engine or container runtime), which {}",
                        list(&rt),
                        if cmd.refuse_runtime_changes {
                            "this update may not change"
                        } else {
                            "the checked transaction did not include"
                        }
                    ),
                )
            } else if !gone.is_empty() {
                (
                    "removal_unexpected",
                    format!(
                        "the package manager also removed {}, which the checked transaction did not include",
                        list(&gone)
                    ),
                )
            } else {
                (
                    "transaction_changed",
                    format!(
                        "the package manager also changed {}, which the checked transaction did not include",
                        list(&unexpected)
                    ),
                )
            };
            log(msg.clone());
            failure = Some(RuntimeError::new(code, msg));
        }
        result.changes = change_list(&changed, &saved, host);

        // 5. Docker answers again, workloads come back healthy.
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

        // 6. Roll back: every changed package to its state before.
        if let Some(err) = &failure
            && cmd.rollback_on_failure
            && (!changed.is_empty() || after.is_none())
        {
            log(format!("{}: restoring the previous versions", err.message));
            stage(
                report,
                85,
                "rolling_back",
                "restoring the previous versions",
            );
            if after.is_none() {
                result.rollback_error =
                    "the installed packages cannot be listed, so nothing could be restored".into();
            } else {
                let want: BTreeMap<PkgKey, Option<String>> = changed
                    .iter()
                    .map(|(k, (b, _))| (k.clone(), b.clone()))
                    .collect();
                self.put_back(m, &lock, &want, &saved, &log, &mut result)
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
            log("workloads were not restarted; start them from the dashboard".into());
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
        let want: BTreeMap<PkgKey, Option<String>> = if cmd.restore.is_empty() {
            // An older control plane: by name, to the named versions.
            cmd.packages
                .iter()
                .filter(|t| !t.version.is_empty())
                .map(|t| (PkgKey::new(&t.name, ""), Some(t.version.clone())))
                .collect()
        } else {
            cmd.restore
                .iter()
                .map(|p| {
                    (
                        PkgKey::new(&p.name, &p.arch),
                        (!p.version.is_empty()).then(|| p.version.clone()),
                    )
                })
                .collect()
        };
        if want.is_empty() {
            return failed("invalid_command", "no packages named".into(), result);
        }
        if let Some((bad, _)) = want.iter().find(|(k, v)| {
            !pkg::valid_name(&k.name)
                || (!k.arch.is_empty() && !pkg::valid_name(&k.arch))
                || v.as_deref().is_some_and(|v| !pkg::valid_version(v))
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
                    format!("cannot list the installed packages ({e}); nothing was changed"),
                    result,
                );
            }
        };
        if pkg::mismatches(&want, &current).is_empty() {
            log("the packages are in their previous state already".into());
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
                "restoring {}: workloads on this server stop and start again around it",
                runtime.join(", ")
            ));
            drain_ids.clone_from(&cmd.runtime_drain_resource_ids);
            verify_docker = true;
        }
        let lock = match self.take_lock(m, deadline).await {
            Ok(l) => l,
            Err(e) => return failed(e.code, e.message, result),
        };
        if let Err(e) = Self::begin_write(docker, !drain_ids.is_empty(), deadline, report, cancel) {
            return failed(e.code, e.message, result);
        }
        let drain = !drain_ids.is_empty();
        let start_order = match Self::drain(docker, &drain_ids, report, &log, &mut result).await {
            Ok(o) => o,
            Err(e) => return failed(e.code, e.message, result),
        };
        stage(
            report,
            30,
            "rolling_back",
            "restoring the previous versions",
        );
        let saved = self.load_saved(&cmd.run_id);
        self.put_back(m, &lock, &want, &saved, &log, &mut result)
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
            stage(report, 70, "verifying", "waiting for the Docker Engine");
            let up = match docker {
                Some(d) => self.engine_up(d, log).await,
                None => None,
            };
            if up.is_none() {
                problem = Some(RuntimeError::new(
                    "docker_not_running",
                    "the Docker Engine does not answer after the change",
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
                "starting workloads (databases first)",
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
                    format!("not healthy after the update: {}", bad.join(", ")),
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
        log("the Docker Engine does not answer; restarting it".into());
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
                .push("Docker is not available to the agent".into());
            return out;
        };
        match docker::wait_engine(d, Duration::from_secs(5)).await {
            Some(v) => {
                out.docker_running = true;
                out.docker_version = v;
            }
            None => {
                out.problems
                    .push("the Docker Engine does not answer".into());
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
                "the edge router does not accept connections".into()
            } else {
                "the edge router is not running".into()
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
                "Docker is not available on this agent",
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
                    "unknown workload action",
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
                "rebooting in {} s (run {})",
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
            "Docker is not available on this agent",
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
            "the maintenance window closed before the update could begin; nothing was changed",
        )
    })
}

fn failed(code: &'static str, msg: String, result: pb::HostUpdateApplied) -> ApplyOutcome {
    ApplyOutcome {
        error: Some(RuntimeError::new(code, msg)),
        result,
    }
}

/// Packages a transaction removes: `Remove` rows of names it does not also
/// install (dnf lists an upgraded package's old version as `replacing`).
fn removed_packages(tx: &[Change]) -> Vec<PkgKey> {
    let mut out: Vec<PkgKey> = tx
        .iter()
        .filter(|c| c.action == pkg::Action::Remove)
        .filter(|c| {
            !tx.iter().any(|i| {
                i.installs()
                    && i.name == c.name
                    && (i.arch == c.arch || c.arch.is_empty() || i.arch.is_empty())
            })
        })
        .map(|c| PkgKey::new(&c.name, &c.arch))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The part of a diff about packages named in `names`.
fn restrict(
    d: BTreeMap<PkgKey, (Option<String>, Option<String>)>,
    names: &BTreeSet<String>,
) -> BTreeMap<PkgKey, (Option<String>, Option<String>)> {
    d.into_iter()
        .filter(|(k, _)| names.contains(&k.name))
        .collect()
}

/// The reported changes: per package and architecture, from (empty: newly
/// installed) → to (empty: removed).
fn change_list(
    changed: &BTreeMap<PkgKey, (Option<String>, Option<String>)>,
    saved: &Saved,
    host: &dyn Host,
) -> Vec<pb::PackageChange> {
    changed
        .iter()
        .map(|(k, (from, to))| pb::PackageChange {
            name: k.name.clone(),
            arch: k.arch.clone(),
            from_version: from.clone().unwrap_or_default(),
            to_version: to.clone().unwrap_or_default(),
            rollback_available: from
                .as_deref()
                .and_then(|v| saved.file(k, v))
                .is_some_and(|f| host.exists(f)),
        })
        .collect()
}

#[cfg(test)]
mod tests;
