//! Host maintenance (Phase 8): update detection, package updates with a
//! Docker-mode drain, local verification and rollback, health checks,
//! reboots (only when the control plane sends an explicitly confirmed
//! `HostReboot`) and the Docker prune.
//!
//! ```text
//!  apply:  resolve the transaction (refuse / drain for a runtime change)
//!          → save installed versions (package files) → [write deadline]
//!          → drain (stop apps, then databases) → install exactly the
//!          resolved transaction → no runtime package changed unless
//!          allowed? → Docker answers? → start (databases, then apps) and
//!          wait healthy
//!          failure → install the saved versions → Docker → start again
//! ```
//!
//! A package operation that started always runs to completion: killing
//! dpkg or rpm half-way leaves a broken host, so cancellation and the
//! command timeout only take effect before the first change (the drain);
//! from then on the command reports `write_started` and gets
//! [`NEVER_INTERRUPT`].

pub mod docker;
pub mod host;
pub mod pkg;
#[cfg(any(test, feature = "hostmaint-sim"))]
pub mod sim;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use self::host::{Host, SystemHost};
use self::pkg::{Change, Manager, Target};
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

/// Saved rollback packages of a run (`saved.json`).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Saved {
    /// name → (version, file): the first-seen (original) version only — a
    /// resumed apply of the same run never replaces it with the version it
    /// already installed.
    packages: BTreeMap<String, (String, PathBuf)>,
    /// name → the version installed before this run first changed it
    /// (also for packages whose files could not be saved), so a resumed
    /// apply reports changes against the originals.
    #[serde(default)]
    originals: BTreeMap<String, String>,
}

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

    /// Upgrades (or rolls back) packages with an optional drain, verifies
    /// locally and restores the previous versions on failure.
    pub async fn apply(
        &self,
        docker: Option<&bollard::Docker>,
        cmd: &pb::HostUpdateApply,
        report: &dyn Report,
        cancel: &CancellationToken,
    ) -> ApplyOutcome {
        let log = log_fn(report);
        let mut result = pb::HostUpdateApplied::default();
        let fail = |code: &'static str, msg: String, result: pb::HostUpdateApplied| ApplyOutcome {
            error: Some(RuntimeError::new(code, msg)),
            result,
        };
        let Some(m) = Manager::detect(self.host.as_ref()) else {
            return fail(
                "no_package_manager",
                "no supported package manager (apt or dnf) on this server".into(),
                result,
            );
        };
        let targets: Vec<Target> = cmd
            .packages
            .iter()
            .map(|t| Target {
                name: t.name.clone(),
                version: (!t.version.is_empty()).then(|| t.version.clone()),
            })
            .collect();
        if targets.is_empty() {
            return fail("invalid_command", "no packages named".into(), result);
        }
        if let Some(bad) = targets.iter().find(|t| {
            !pkg::valid_name(&t.name)
                || t.version.as_deref().is_some_and(|v| !pkg::valid_version(v))
        }) {
            return fail(
                "invalid_command",
                format!("invalid package or version: {}", bad.name),
                result,
            );
        }
        let mut names: Vec<String> = targets.iter().map(|t| t.name.clone()).collect();
        let forward = !cmd.allow_downgrade;
        let deadline = cmd.write_deadline.as_ref().map(|t| t.seconds);
        if let Some(e) = past_deadline(deadline) {
            return fail(e.code, e.message, result);
        }
        let present = m.installed(self.host.as_ref(), &names).await;
        let missing: Vec<&str> = names
            .iter()
            .filter(|n| !present.contains_key(*n))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return fail(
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
        // run without the Docker opt-in; otherwise those workloads drain. A
        // forward update installs exactly this transaction afterwards.
        let mut drain_ids: Vec<String> = cmd.drain_resource_ids.clone();
        let mut verify_docker = cmd.verify_docker;
        let mut resolved: Option<Vec<Change>> = None;
        let mut allowed_runtime: Vec<String> = Vec::new();
        if forward {
            let touched = match m.resolve(self.host.as_ref(), &targets, false).await {
                Ok(t) => t,
                Err(e) => {
                    return fail(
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
                return fail(
                    "transaction_unexpected",
                    format!(
                        "this update would downgrade {}; nothing was changed",
                        down.join(", ")
                    ),
                    result,
                );
            }
            let mut runtime = kubeify_core::hostmaint::packages::runtime_packages(
                touched.iter().map(|c| &c.name),
            );
            runtime.sort();
            runtime.dedup();
            if !runtime.is_empty() {
                if cmd.refuse_runtime_changes {
                    return fail(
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
                let pulled: Vec<&String> = runtime.iter().filter(|n| !names.contains(n)).collect();
                if drain_ids.is_empty() && !pulled.is_empty() {
                    log(format!(
                        "the update also changes {}: workloads on this server stop and start again around it",
                        runtime.join(", ")
                    ));
                    drain_ids.clone_from(&cmd.runtime_drain_resource_ids);
                    verify_docker = true;
                }
                // Their previous versions are saved and restored too.
                for n in &runtime {
                    if !names.contains(n) {
                        names.push(n.clone());
                    }
                }
                allowed_runtime = runtime;
            }
            resolved = Some(touched);
        } else if drain_ids.is_empty() && !cmd.runtime_drain_resource_ids.is_empty() {
            // Restoring a runtime package (pulled in by the update) needs
            // the same drain as updating it.
            let runtime = kubeify_core::hostmaint::packages::runtime_packages(&names);
            if !runtime.is_empty() {
                log(format!(
                    "restoring {}: workloads on this server stop and start again around it",
                    runtime.join(", ")
                ));
                drain_ids.clone_from(&cmd.runtime_drain_resource_ids);
                verify_docker = true;
            }
        }

        let before = m.installed(self.host.as_ref(), &names).await;
        if cancel.is_cancelled() {
            return fail("cancelled", "cancelled before any change".into(), result);
        }

        // 1. Save the installed versions for a rollback (forward updates).
        self.prune_saved();
        let dir = self.run_dir(&cmd.run_id);
        let mut saved = self.load_saved(&cmd.run_id);
        if !cmd.allow_downgrade {
            stage(
                report,
                5,
                "saving",
                "saving the installed versions for a rollback",
            );
            for (name, v) in &before {
                saved
                    .originals
                    .entry(name.clone())
                    .or_insert_with(|| v.clone());
            }
            // Only packages without a saved original (a resumed apply of
            // this run keeps the first one).
            let unsaved: BTreeMap<String, String> = before
                .iter()
                .filter(|(n, _)| !saved.packages.contains_key(*n))
                .map(|(n, v)| (n.clone(), v.clone()))
                .collect();
            let files = m.save(self.host.as_ref(), &dir, &unsaved, &log).await;
            for (name, file) in files {
                if let Some(v) = unsaved.get(&name) {
                    saved.packages.entry(name).or_insert((v.clone(), file));
                }
            }
            if let Ok(json) = serde_json::to_vec_pretty(&saved) {
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::fs::write(dir.join("saved.json"), json);
            }
        }
        // Changes are reported against the run's original versions (a
        // forward apply resumed after an interruption sees the new versions
        // installed already).
        let from_versions: BTreeMap<String, String> = if cmd.allow_downgrade {
            before.clone()
        } else {
            before
                .iter()
                .map(|(n, v)| {
                    (
                        n.clone(),
                        saved.originals.get(n).cloned().unwrap_or_else(|| v.clone()),
                    )
                })
                .collect()
        };

        // Nothing to install (a step done already): no write, no drain;
        // the changes against the run's originals are still reported.
        if resolved.as_ref().is_some_and(Vec::is_empty) {
            log("nothing to install: the packages are at the requested versions".into());
            result.changes = changes(&from_versions, &before, &saved, self.host.as_ref());
            let running = crate::facts::kernel_release();
            result.reboot_required = m.reboot_state(self.host.as_ref(), &running).await.0;
            result.health = Some(self.health(docker, &[], Duration::ZERO).await);
            stage(report, 100, "done", "");
            return ApplyOutcome {
                error: None,
                result,
            };
        }
        // What the runtime packages are now (checked after the install).
        let runtime_names: Vec<String> = kubeify_core::hostmaint::packages::KNOWN_RUNTIME_PACKAGES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let runtime_before = if forward {
            m.installed(self.host.as_ref(), &runtime_names).await
        } else {
            BTreeMap::new()
        };

        // The first write must begin before the deadline (the maintenance
        // window's end, Sol R2 #2): resolving and saving took time.
        if let Some(e) = past_deadline(deadline) {
            return fail(e.code, e.message, result);
        }
        // From here the host changes (drain, packages): the operation runs
        // to completion even past cancellation or the command's timeout,
        // and the control plane is told so it waits for the answer too (DS
        // 7–8 N14). A cancellation that came first still stops it.
        report.write_started();
        if cancel.is_cancelled() {
            return fail("cancelled", "cancelled before any change".into(), result);
        }

        // 2. Drain.
        let drain = !drain_ids.is_empty();
        let mut drained: Vec<String> = Vec::new();
        if drain {
            let Some(d) = docker else {
                return fail(
                    "docker_unavailable",
                    "the drain needs Docker, which is not reachable".into(),
                    result,
                );
            };
            stage(
                report,
                15,
                "draining",
                "stopping workloads (apps first, databases last)",
            );
            match docker::stop_resources(d, &drain_ids, &log).await {
                Ok(stopped) => {
                    for s in &stopped {
                        if !drained.contains(&s.resource_id) {
                            drained.push(s.resource_id.clone());
                        }
                    }
                }
                Err(e) => {
                    // Bring back whatever was stopped; nothing changed yet.
                    let order: Vec<String> = drain_ids.iter().rev().cloned().collect();
                    result.workloads = docker::start_resources(d, &order, START_WAIT, &log).await;
                    return fail("drain_failed", e, result);
                }
            }
        }
        // Resources come back in reverse order (databases first); only the
        // ones this drain stopped count for verification.
        let start_order: Vec<String> = drain_ids
            .iter()
            .rev()
            .filter(|r| drained.contains(r))
            .cloned()
            .collect();

        // 3. Install.
        stage(report, 30, "installing", &names.join(", "));
        let files_for_downgrade: Vec<PathBuf> = if cmd.allow_downgrade {
            targets
                .iter()
                .filter_map(|t| {
                    let (v, f) = saved.packages.get(&t.name)?;
                    (t.version.as_deref() == Some(v.as_str()) && self.host.exists(f))
                        .then(|| f.clone())
                })
                .collect()
        } else {
            Vec::new()
        };
        let installed = if let Some(tx) = &resolved {
            m.install_resolved(self.host.as_ref(), tx, &log).await
        } else if !files_for_downgrade.is_empty() && files_for_downgrade.len() == targets.len() {
            m.install_files(self.host.as_ref(), &files_for_downgrade, &log)
                .await
        } else {
            m.install(self.host.as_ref(), &targets, cmd.allow_downgrade, &log)
                .await
        };
        let mut failure: Option<RuntimeError> = installed
            .err()
            .map(|e| RuntimeError::new("package_install_failed", e));
        let mut from_versions = from_versions;
        if forward {
            // What the package manager committed may differ from what it
            // resolved (the repository changed in between): a runtime
            // package that changed without being allowed fails the update,
            // and is restored with the rest (Sol R2 #3).
            let runtime_after = m.installed(self.host.as_ref(), &runtime_names).await;
            let unexpected = unexpected_runtime_changes(
                &runtime_before,
                &runtime_after,
                if cmd.refuse_runtime_changes {
                    &[]
                } else {
                    &allowed_runtime
                },
            );
            if !unexpected.is_empty() {
                let msg = format!(
                    "the package manager also changed {} (the Docker Engine or container runtime), which {}",
                    unexpected.join(", "),
                    if cmd.refuse_runtime_changes {
                        "this update may not change"
                    } else {
                        "the checked transaction did not include"
                    }
                );
                log(msg.clone());
                for n in &unexpected {
                    if let Some(v) = runtime_before.get(n) {
                        from_versions.entry(n.clone()).or_insert_with(|| v.clone());
                    }
                    if !names.contains(n) {
                        names.push(n.clone());
                    }
                }
                verify_docker = true;
                failure = Some(RuntimeError::new("runtime_changed", msg));
            }
        }
        let after = m.installed(self.host.as_ref(), &names).await;
        result.changes = changes(&from_versions, &after, &saved, self.host.as_ref());

        // 4. Docker answers again, workloads come back healthy.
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

        // 5. Roll back.
        if let Some(err) = &failure
            && cmd.rollback_on_failure
            && !result.changes.is_empty()
        {
            log(format!("{}: restoring the previous versions", err.message));
            stage(
                report,
                85,
                "rolling_back",
                "restoring the previous versions",
            );
            let back: Vec<Target> = result
                .changes
                .iter()
                .filter(|c| !c.from_version.is_empty())
                .map(|c| Target {
                    name: c.name.clone(),
                    version: Some(c.from_version.clone()),
                })
                .collect();
            let files: Vec<PathBuf> = back
                .iter()
                .filter_map(|t| {
                    let (v, f) = saved.packages.get(&t.name)?;
                    (t.version.as_deref() == Some(v.as_str()) && self.host.exists(f))
                        .then(|| f.clone())
                })
                .collect();
            let restored = if files.len() == back.len() {
                m.install_files(self.host.as_ref(), &files, &log).await
            } else {
                m.install(self.host.as_ref(), &back, true, &log).await
            };
            match restored {
                Ok(()) => {
                    result.rolled_back = true;
                    let now = m.installed(self.host.as_ref(), &names).await;
                    log(format!(
                        "restored: {}",
                        back.iter()
                            .map(|t| format!(
                                "{} {}",
                                t.name,
                                now.get(&t.name).map_or("?", String::as_str)
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                Err(e) => result.rollback_error = e,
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

        // 6. Reboot state and health.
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

/// Runtime packages whose installed version changed (or that appeared or
/// went away) and are not in `allowed`.
fn unexpected_runtime_changes(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
    allowed: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = before
        .keys()
        .chain(after.keys())
        .filter(|n| before.get(*n) != after.get(*n) && !allowed.contains(n))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

fn changes(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
    saved: &Saved,
    host: &dyn Host,
) -> Vec<pb::PackageChange> {
    before
        .iter()
        .filter_map(|(name, from)| {
            // Missing afterwards: removed (an empty `to_version`).
            let to = after.get(name).map_or("", String::as_str);
            (to != from).then(|| pb::PackageChange {
                name: name.clone(),
                from_version: from.clone(),
                to_version: to.to_owned(),
                rollback_available: saved
                    .packages
                    .get(name)
                    .is_some_and(|(v, f)| v == from && host.exists(f)),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
