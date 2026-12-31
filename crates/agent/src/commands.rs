//! Command execution on the agent.
//!
//! Commands run in their own tasks, independent of the control stream: a
//! reconnect does not interrupt them. Their frames (progress, output,
//! result) go through an outbox that holds them while disconnected and
//! sends them, in order, on the next stream (output beyond its byte budget
//! is dropped, oldest first; results and progress never are). `Hello` lists the request IDs
//! still running so the control plane can re-attach them.
//!
//! Every command honours its timeout (`TIMED_OUT`) and cooperative
//! cancellation (`CANCELLED`). Results of commands with an idempotency key
//! are remembered for an hour: a repeat with the same key gets the
//! remembered result instead of running again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::facts::{self, FactsSource};

/// Operations commands (Phase 3): terminals, container actions, volume
/// files, job runs, log shipping.
mod ops;
/// The outbox: frames held for the control plane.
mod outbox;

/// Longest `Sleep` honoured.
pub const MAX_SLEEP: Duration = Duration::from_secs(600);
/// How long idempotent results are remembered.
pub const REMEMBER_RESULTS: Duration = Duration::from_secs(3600);
/// Pause between firewall refresh attempts before containers start
/// (attempt `n` waits `n` times this).
pub(crate) const FIREWALL_RETRY: Duration = Duration::from_millis(500);

/// Refreshes the host firewall for new Docker networks, trying three
/// times; the last error otherwise. An unconfirmed apply still pending
/// afterwards is an error too: the refresh applied nothing then (the
/// pending apply's confirmation or revert decides), so the new networks'
/// bridges are not classified yet. (One that outlived its revert timer is
/// reverted by the refresh itself, see `Manager::settle_pending`.)
pub(crate) async fn refresh_for_networks(
    fw: &crate::firewall::Manager,
    pause: Duration,
) -> Result<(), String> {
    let mut last = String::new();
    for attempt in 1..=3u32 {
        match fw.refresh().await {
            Ok(_) if fw.pending().is_none() => return Ok(()),
            Ok(_) => {
                last = "an unconfirmed firewall change is pending (run `kubeify-agent firewall \
                        confirm` or wait for its automatic revert); new networks are classified \
                        after that"
                    .to_owned();
                tracing::warn!(attempt, "{last}");
            }
            Err(e) => {
                tracing::warn!(error = %e, attempt, "cannot update the firewall for new networks");
                last = e.to_string();
            }
        }
        if attempt < 3 {
            tokio::time::sleep(pause * attempt).await;
        }
    }
    Err(last)
}

type Sink = mpsc::Sender<pb::Envelope>;

struct Running {
    cancel: CancellationToken,
    /// Set once the command started writing something that must not be
    /// dropped half-way (a restore writing its target, DS 7–8 N2).
    write_started: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Default)]
struct State {
    running: HashMap<String, Running>,
    done: HashMap<String, (Instant, pb::CommandResult)>,
    /// Held through the gap between the command result and systemd restart.
    agent_updating: bool,
    /// Explicit cache eviction has exclusive runner access.
    runner_maintenance: bool,
}

/// Runs commands and routes their frames to the current stream.
#[derive(Clone)]
pub struct Executor {
    state: Arc<Mutex<State>>,
    outbox: outbox::Outbox,
    sink: Arc<watch::Sender<Option<Sink>>>,
    facts: FactsSource,
    mesh: Option<Arc<dyn crate::mesh::MeshAgent>>,
    firewall: Option<Arc<crate::firewall::Manager>>,
    docker: Option<crate::docker::Runtime>,
    runner_tasks: tokio_util::task::TaskTracker,
    pub(crate) runner_cache: Arc<watch::Sender<Option<crate::docker::github_runner::CacheClient>>>,
    /// Inputs of interactive channels (terminals) by request ID.
    channels: Arc<Mutex<HashMap<String, ops::ChannelSlot>>>,
    /// Acknowledgements of shipped log batches.
    log_acks: Arc<Mutex<Option<mpsc::UnboundedSender<u64>>>>,
    /// k3s on this host (Phase 6).
    k3s: Option<crate::k3s::K3sHost>,
    /// Backups (Phase 7).
    backup: Option<Arc<crate::backup::BackupAgent>>,
    /// Host maintenance (Phase 8).
    hostmaint: Option<crate::hostmaint::HostMaint>,
    /// Kubeify self-update (Phase 8).
    selfupdate: Option<crate::selfupdate::SelfUpdater>,
    /// What `agent.toml` turns off (host shells, privileged workloads).
    restrictions: crate::config::Restrictions,
}

/// How long a cooperative command (Docker rollouts) may keep running after
/// cancellation or its timeout to clean up after itself.
pub const CLEANUP_GRACE: Duration = Duration::from_secs(120);

/// How often a command that started a write that must finish repeats the
/// report while it runs, so a report lost or late at the deadline (or sent
/// to a stream that ended) is refreshed (DS 7–8 N13).
pub const WRITE_REPORT_EVERY: Duration = Duration::from_secs(60);

fn write_report(request_id: &str) -> pb::Envelope {
    envelope(
        request_id,
        Payload::Progress(pb::Progress {
            percent: None,
            message: String::new(),
            write_started: true,
        }),
    )
}

/// Resolves when a cancelled (or timed-out) command may be dropped: `grace`
/// after cancellation, unless the command latched `write_started` by then
/// (a restore writing its target): such a command is never dropped
/// mid-write, it gets [`crate::hostmaint::NEVER_INTERRUPT`] like a package
/// operation. Cancellation before the write still ends it (the restore
/// checks the token right after latching and returns `cancelled`).
async fn interruption(
    cancel: &CancellationToken,
    grace: Duration,
    write_started: &std::sync::atomic::AtomicBool,
) {
    cancel.cancelled().await;
    tokio::time::sleep(grace).await;
    if write_started.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(crate::hostmaint::NEVER_INTERRUPT).await;
    }
}

/// Routes Docker progress and output to the control plane.
struct ExecReport {
    exec: Executor,
    request_id: String,
    offset: Mutex<u64>,
}

impl crate::docker::Report for ExecReport {
    fn progress(&self, percent: Option<u32>, message: String) {
        self.exec.progress(&self.request_id, percent, message);
    }

    fn write_started(&self) {
        self.exec.latch_write_started(&self.request_id);
    }

    fn log(&self, stream: pb::log_chunk::Stream, line: &str) {
        let mut data = line.as_bytes().to_vec();
        data.push(b'\n');
        let len = u64::try_from(data.len()).unwrap_or(0);
        let offset = match self.offset.lock() {
            Ok(mut o) => {
                let cur = *o;
                *o += len;
                cur
            }
            Err(_) => 0,
        };
        self.exec.emit(envelope(
            &self.request_id,
            Payload::LogChunk(pb::LogChunk {
                stream: stream.into(),
                data,
                offset,
            }),
        ));
    }
}

impl std::fmt::Debug for Executor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Executor")
            .field("running", &self.running_count())
            .finish_non_exhaustive()
    }
}

/// A frame for the control plane.
#[must_use]
pub fn envelope(request_id: &str, payload: Payload) -> pb::Envelope {
    let now = time::OffsetDateTime::now_utc();
    pb::Envelope {
        message_id: uuid::Uuid::now_v7().to_string(),
        request_id: request_id.to_owned(),
        sent_at: Some(prost_types::Timestamp {
            seconds: now.unix_timestamp(),
            nanos: i32::try_from(now.nanosecond()).unwrap_or(0),
        }),
        payload: Some(payload),
    }
}

fn result(status: pb::command_result::Status, message: &str, code: &str) -> pb::CommandResult {
    pb::CommandResult {
        status: status.into(),
        error_message: message.to_owned(),
        error_code: code.to_owned(),
        output: None,
    }
}

fn duration(d: Option<&prost_types::Duration>) -> Option<Duration> {
    let d = d?;
    if d.seconds < 0 {
        return Some(Duration::ZERO);
    }
    Some(
        Duration::from_secs(u64::try_from(d.seconds).unwrap_or(0))
            + Duration::from_nanos(u64::try_from(d.nanos.max(0)).unwrap_or(0)),
    )
}

impl Executor {
    /// A new executor (spawns its outbox task).
    #[must_use]
    pub fn new(facts: FactsSource) -> Self {
        let (sink, sink_rx) = watch::channel(None);
        let outbox = outbox::Outbox::new(sink_rx);
        Self {
            state: Arc::new(Mutex::new(State::default())),
            outbox,
            sink: Arc::new(sink),
            facts,
            mesh: None,
            firewall: None,
            docker: None,
            runner_tasks: tokio_util::task::TaskTracker::new(),
            runner_cache: Arc::new(watch::channel(None).0),
            channels: Arc::new(Mutex::new(HashMap::new())),
            log_acks: Arc::new(Mutex::new(None)),
            k3s: None,
            backup: None,
            hostmaint: None,
            selfupdate: None,
            restrictions: crate::config::Restrictions::default(),
        }
    }

    /// What this agent refuses whatever the control plane asks
    /// (`agent.toml`).
    #[must_use]
    pub fn with_restrictions(mut self, restrictions: crate::config::Restrictions) -> Self {
        self.restrictions = restrictions;
        self
    }

    /// Kubeify self-update (Phase 8): release files, control-plane host
    /// updates, agent updates.
    #[must_use]
    pub fn with_selfupdate(mut self, updater: crate::selfupdate::SelfUpdater) -> Self {
        self.selfupdate = Some(updater);
        self
    }

    /// Host maintenance (Phase 8): updates, reboots, prune.
    #[must_use]
    pub fn with_hostmaint(mut self, hostmaint: crate::hostmaint::HostMaint) -> Self {
        self.hostmaint = Some(hostmaint);
        self
    }

    /// Backups (Phase 7): pipelines, restores and the mesh backup store.
    #[must_use]
    pub fn with_backup(mut self, paths: crate::config::Paths) -> Self {
        self.backup = Some(crate::backup::BackupAgent::new(paths));
        self
    }

    /// k3s management (Phase 6).
    #[must_use]
    pub fn with_k3s(mut self, k3s: crate::k3s::K3sHost) -> Self {
        self.k3s = Some(k3s);
        self
    }

    /// The Docker runtime for workload commands.
    #[must_use]
    pub fn with_docker(mut self, runtime: crate::docker::Runtime) -> Self {
        self.docker = Some(runtime);
        self
    }

    /// A configured socket alone does not mean Docker is available. Never
    /// delay the control connection indefinitely for a stalled Engine.
    pub(crate) async fn github_runner_available(&self) -> bool {
        let Some(docker) = self.docker.as_ref().and_then(|rt| rt.client().ok()) else {
            return false;
        };
        matches!(
            tokio::time::timeout(Duration::from_secs(2), docker.version()).await,
            Ok(Ok(v)) if v.os.as_deref() == Some("linux")
                && matches!(v.arch.as_deref(), Some("amd64" | "arm64"))
        )
    }

    /// Mesh and firewall for the network commands.
    #[must_use]
    pub fn with_network(
        mut self,
        mesh: Arc<dyn crate::mesh::MeshAgent>,
        firewall: Option<Arc<crate::firewall::Manager>>,
    ) -> Self {
        self.mesh = Some(mesh);
        self.firewall = firewall;
        self
    }

    /// Request IDs currently running.
    #[must_use]
    pub fn in_flight(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.running.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Number of running commands.
    #[must_use]
    pub fn running_count(&self) -> u32 {
        self.state
            .lock()
            .map(|s| u32::try_from(s.running.len()).unwrap_or(u32::MAX))
            .unwrap_or(0)
    }

    /// Routes frames to a new stream (after `Welcome`). Writes in flight
    /// are reported again to it (the control plane re-attaches them).
    pub fn attach(&self, sink: Sink) {
        let _ = self.sink.send(Some(sink));
        let writing: Vec<String> = self
            .state
            .lock()
            .map(|s| {
                s.running
                    .iter()
                    .filter(|(_, r)| r.write_started.load(std::sync::atomic::Ordering::SeqCst))
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default();
        for id in writing {
            self.emit(write_report(&id));
        }
    }

    /// Whether a running command started a write that must finish.
    fn writing(&self, request_id: &str) -> bool {
        self.state.lock().is_ok_and(|s| {
            s.running
                .get(request_id)
                .is_some_and(|r| r.write_started.load(std::sync::atomic::Ordering::SeqCst))
        })
    }

    /// The stream ended: hold frames until the next one. Interactive
    /// channels (terminals) end with the stream.
    pub fn detach(&self) {
        let _ = self.sink.send(None);
        self.close_channels();
    }

    /// Reports an edge status the agent reached on its own (the installer's
    /// Traefik moved the HTTPS port); held until a stream is up.
    pub fn report_edge_status(&self, status: pb::EdgeRoutingStatus) {
        self.emit(envelope("", Payload::EdgeStatus(status)));
    }

    /// Reports the last status the edge reached on a new stream (after
    /// `Welcome`), so the control plane's view of the front door never
    /// stays on a status lost with an earlier stream or agent process (the
    /// server re-syncs only when it changed).
    pub fn report_current_edge(&self) {
        let Some(rt) = &self.docker else {
            return;
        };
        if let Some(s) = crate::docker::edge::stored_status(&rt.edge_dir()) {
            self.report_edge_status(s);
        }
    }

    /// Reports what Tailscale can do on this host (decision n94). Not while
    /// disconnected: every new stream starts with the last one.
    pub fn report_tailscale(&self, status: pb::TailscaleStatus) {
        if self.connected() {
            self.emit(envelope("", Payload::TailscaleStatus(status)));
        }
    }

    /// Reports the last Tailscale status on a new stream (after `Welcome`).
    pub fn report_current_tailscale(&self) {
        if let Some(s) = crate::mesh::serve::last_status() {
            self.report_tailscale(s);
        }
    }

    /// Whether a control stream is up.
    #[must_use]
    pub fn connected(&self) -> bool {
        self.sink.borrow().is_some()
    }

    /// Reports host names visitors asked for that nothing is linked to
    /// ([`crate::not_found`]). Not while disconnected: nothing piles up.
    pub fn report_unlinked_hosts(&self, hostnames: Vec<String>) {
        self.emit(envelope(
            "",
            Payload::UnlinkedHosts(pb::UnlinkedHosts { hostnames }),
        ));
    }

    fn emit(&self, env: pb::Envelope) {
        self.outbox.send(env);
    }

    /// Starts a command (ignored if `request_id` is already running).
    pub fn start(&self, request_id: String, command: pb::Command) {
        // Terminal input may follow the command on the stream right away:
        // its channel exists before the command's task runs.
        if matches!(command.kind, Some(pb::command::Kind::OpenChannel(_))) {
            self.prepare_channel(&request_id);
        }
        let key = command.idempotency_key.clone();
        let cancel = CancellationToken::new();
        let write_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // A networkless probe has no persistent mounts. It can run with
        // ordinary jobs but, like any worker, excludes agent updates.
        let is_runner = matches!(command.kind, Some(pb::command::Kind::GithubRunner(_)))
            || matches!(&command.kind, Some(pb::command::Kind::GithubRunnerMaintenance(c)) if c.probe_buildkit || c.probe_services);
        let maintenance = matches!(
            &command.kind,
            Some(pb::command::Kind::GithubRunnerMaintenance(c)) if !c.probe_buildkit && !c.probe_services
        );
        let update = matches!(
            command.kind,
            Some(
                pb::command::Kind::SelfUpdateAgent(_)
                    | pb::command::Kind::SelfUpdateAgentRollback(_)
            )
        );
        let runner;
        {
            let Ok(mut s) = self.state.lock() else {
                return;
            };
            if s.running.contains_key(&request_id) {
                return;
            }
            s.done.retain(|_, (at, _)| at.elapsed() < REMEMBER_RESULTS);
            if !key.is_empty()
                && let Some((_, r)) = s.done.get(&key)
            {
                let r = r.clone();
                drop(s);
                self.emit(envelope(&request_id, Payload::CommandResult(r)));
                return;
            }
            // Admit the runner or the update while holding the same lock.
            // A runner includes pulling the image and its final cleanup.
            let busy = if (is_runner || maintenance || update) && s.runner_maintenance {
                Some("GitHub Actions runner maintenance is in progress.")
            } else if maintenance && !self.runner_tasks.is_empty() {
                Some("GitHub Actions runners are active. Retry maintenance after jobs finish.")
            } else if update && !self.runner_tasks.is_empty() {
                Some(
                    "GitHub Actions runners are active. Disable new assignments and retry the agent update after jobs finish.",
                )
            } else if (is_runner || maintenance || update) && s.agent_updating {
                Some("An agent update or rollback is in progress. Retry after it finishes.")
            } else {
                None
            };
            if let Some(why) = busy {
                drop(s);
                let r = result(pb::command_result::Status::Failed, why, "busy");
                self.emit(envelope(&request_id, Payload::CommandResult(r)));
                return;
            }
            runner = (is_runner || maintenance).then(|| self.runner_tasks.token());
            s.runner_maintenance |= maintenance;
            s.agent_updating |= update;
            s.running.insert(
                request_id.clone(),
                Running {
                    cancel: cancel.clone(),
                    write_started: write_started.clone(),
                },
            );
        }
        let exec = self.clone();
        tokio::spawn(async move {
            let timeout = duration(command.timeout.as_ref());
            // Docker workload commands observe cancellation themselves and
            // clean up (remove half-started replicas) before returning; they
            // get a grace period instead of being dropped mid-way.
            let cooperative = matches!(
                command.kind,
                Some(pb::command::Kind::DockerRollout(_))
                    | Some(pb::command::Kind::DockerPullImage(_))
                    | Some(pb::command::Kind::DockerRunJob(_))
                    | Some(pb::command::Kind::GithubRunner(_))
                    | Some(pb::command::Kind::GithubRunnerMaintenance(_))
                    | Some(pb::command::Kind::OpenChannel(_))
                    | Some(pb::command::Kind::BuildImage(_))
                    | Some(pb::command::Kind::GitResolve(_))
                    | Some(pb::command::Kind::SourceDetect(_))
                    | Some(pb::command::Kind::K3sInstall(_))
                    | Some(pb::command::Kind::BackupRun(_))
                    | Some(pb::command::Kind::BackupRestore(_))
            );
            // A package operation that started is never interrupted (a
            // half-run dpkg/rpm breaks the host): the apply latches
            // `write_started` before its first change, which gives it
            // `NEVER_INTERRUPT` past the grace (see `interruption`) and tells
            // the control plane to wait as long (DS 7–8 N14). Before that it
            // only reads and downloads.
            let host_update = matches!(command.kind, Some(pb::command::Kind::HostUpdateApply(_)));
            let grace = if cooperative || host_update {
                CLEANUP_GRACE
            } else {
                Duration::ZERO
            };
            let timed_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let timer = timeout.map(|t| {
                let cancel = cancel.clone();
                let flag = timed_out.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(t).await;
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    cancel.cancel();
                })
            });
            let work = exec.execute(&request_id, command, cancel.clone());
            let mut r = tokio::select! {
                r = work => r,
                () = interruption(&cancel, grace, &write_started) => {
                    result(pb::command_result::Status::Cancelled, "cancelled", "cancelled")
                }
            };
            if let Some(t) = timer {
                t.abort();
            }
            if timed_out.load(std::sync::atomic::Ordering::SeqCst)
                && r.status != i32::from(pb::command_result::Status::Succeeded)
            {
                r.status = pb::command_result::Status::TimedOut.into();
                r.error_code = "timed_out".to_owned();
                r.error_message = "The command timed out.".to_owned();
            }
            if let Ok(mut s) = exec.state.lock() {
                drop(runner);
                if maintenance {
                    s.runner_maintenance = false;
                }
                if update {
                    s.agent_updating = matches!(
                        &r.output,
                        Some(pb::command_result::Output::SelfUpdateAgent(out)) if out.restarting
                    );
                }
                s.running.remove(&request_id);
                if !key.is_empty() {
                    s.done.insert(key, (Instant::now(), r.clone()));
                }
            }
            exec.emit(envelope(&request_id, Payload::CommandResult(r)));
        });
    }

    /// A running command started a write that must finish (see
    /// [`interruption`]).
    /// The control plane is told right away, so it keeps waiting for the
    /// result past the command's deadline too (DS 7–8 N6), and again every
    /// [`WRITE_REPORT_EVERY`], with every progress report and on every new
    /// stream until the command ends (DS 7–8 N13).
    fn latch_write_started(&self, request_id: &str) {
        let first = match self.state.lock() {
            Ok(s) => s.running.get(request_id).is_some_and(|r| {
                !r.write_started
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
            }),
            Err(_) => false,
        };
        if first {
            self.emit(write_report(request_id));
            let exec = self.clone();
            let id = request_id.to_owned();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(WRITE_REPORT_EVERY).await;
                    if !exec.writing(&id) {
                        break;
                    }
                    exec.emit(write_report(&id));
                }
            });
        }
    }

    /// Requests cancellation of one command.
    pub fn cancel(&self, request_id: &str) {
        if let Ok(s) = self.state.lock()
            && let Some(r) = s.running.get(request_id)
        {
            r.cancel.cancel();
        }
    }

    /// Cancels everything (shutdown).
    pub fn cancel_all(&self) {
        if let Ok(s) = self.state.lock() {
            for r in s.running.values() {
                r.cancel.cancel();
            }
        }
    }

    /// The Docker daemon outlives the agent. On exit, give cancelled
    /// runners time to remove their containers and private networks.
    pub(crate) async fn shutdown(&self) {
        self.cancel_all();
        self.runner_tasks.close();
        if tokio::time::timeout(Duration::from_secs(15), self.runner_tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!("timed out cleaning up GitHub runners on shutdown");
        }
    }

    fn progress(&self, request_id: &str, percent: Option<u32>, message: String) {
        let write_started = self.writing(request_id);
        self.emit(envelope(
            request_id,
            Payload::Progress(pb::Progress {
                percent,
                message,
                write_started,
            }),
        ));
    }

    fn log(&self, request_id: &str, offset: &mut u64, line: String) {
        let data = line.into_bytes();
        let len = u64::try_from(data.len()).unwrap_or(0);
        self.emit(envelope(
            request_id,
            Payload::LogChunk(pb::LogChunk {
                stream: pb::log_chunk::Stream::System.into(),
                data,
                offset: *offset,
            }),
        ));
        *offset += len;
    }

    async fn execute(
        &self,
        request_id: &str,
        command: pb::Command,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        use pb::command::Kind;
        use pb::command_result::{Output, Status};
        let ok = |output| pb::CommandResult {
            status: Status::Succeeded.into(),
            error_message: String::new(),
            error_code: String::new(),
            output: Some(output),
        };
        if let Some(why) = command
            .kind
            .as_ref()
            .and_then(|k| self.restrictions.refusal(k))
        {
            return result(Status::Failed, &why, "refused_by_agent");
        }
        match command.kind {
            Some(Kind::Ping(_)) => ok(Output::Pong(pb::Pong {})),
            Some(Kind::GetHostFacts(_)) => {
                ok(Output::HostFacts(facts::host_facts(&self.facts).await))
            }
            Some(Kind::GetMetrics(m)) => {
                let window = duration(m.cpu_sample.as_ref())
                    .unwrap_or(Duration::from_secs(1))
                    .clamp(Duration::from_millis(100), Duration::from_secs(10));
                ok(Output::Metrics(
                    facts::metrics(&self.facts, window, m.include_docker_disk).await,
                ))
            }
            Some(Kind::Sleep(s)) => {
                let total = duration(s.duration.as_ref())
                    .unwrap_or_default()
                    .min(MAX_SLEEP);
                let secs = total.as_secs().max(1);
                let mut offset = 0;
                self.log(request_id, &mut offset, format!("sleeping for {secs} s\n"));
                for i in 1..=secs {
                    tokio::select! {
                        () = cancel.cancelled() => {
                            self.log(request_id, &mut offset, "cancelled\n".into());
                            return result(Status::Cancelled, "cancelled", "cancelled");
                        }
                        () = tokio::time::sleep(total / u32::try_from(secs).unwrap_or(1)) => {}
                    }
                    let percent = u32::try_from(i * 100 / secs).unwrap_or(100);
                    self.progress(request_id, Some(percent), format!("{i} of {secs} s"));
                    self.log(request_id, &mut offset, format!("{i}\n"));
                }
                ok(Output::Slept(pb::Pong {}))
            }
            Some(Kind::ApplyMesh(a)) => {
                let Some(mesh) = &self.mesh else {
                    return result(
                        Status::Failed,
                        "This server has no private network.",
                        "mesh_unavailable",
                    );
                };
                let Some(assignment) = a.assignment else {
                    return result(
                        Status::Failed,
                        "Kubeify didn’t receive private network settings.",
                        "invalid_command",
                    );
                };
                // Where the control plane is now (persisted even if the
                // assignment itself cannot be applied).
                mesh.store_control_endpoints(&a.control_endpoints).await;
                let applied = mesh.apply(&assignment).await;
                let status = mesh.status().await.unwrap_or_default();
                match applied {
                    Ok(()) => ok(Output::MeshStatus(status)),
                    Err(e) => pb::CommandResult {
                        status: Status::Failed.into(),
                        error_message: e.to_string(),
                        error_code: "mesh_apply_failed".to_owned(),
                        output: Some(Output::MeshStatus(status)),
                    },
                }
            }
            Some(Kind::GetMeshStatus(_)) => match &self.mesh {
                Some(m) => ok(Output::MeshStatus(m.status().await.unwrap_or_default())),
                None => ok(Output::MeshStatus(pb::MeshStatus::default())),
            },
            Some(Kind::PrepareMeshKey(_)) => match &self.mesh {
                Some(m) => match m.prepare_key().await {
                    Ok(s) => ok(Output::MeshStatus(s)),
                    Err(e) => result(Status::Failed, &e.to_string(), "mesh_unavailable"),
                },
                None => result(
                    Status::Failed,
                    "This server has no private network.",
                    "mesh_unavailable",
                ),
            },
            Some(Kind::GetFirewallStatus(_)) => match &self.firewall {
                Some(f) => ok(Output::FirewallStatus(f.status().await)),
                None => ok(Output::FirewallStatus(pb::FirewallStatus::default())),
            },
            Some(
                k @ (Kind::DockerPullImage(_)
                | Kind::DockerRollout(_)
                | Kind::DockerStopResource(_)
                | Kind::DockerRemoveResource(_)
                | Kind::DockerResourceStatus(_)
                | Kind::DockerRemoveImages(_)
                | Kind::GitResolve(_)
                | Kind::SourceDetect(_)
                | Kind::BuildImage(_)
                | Kind::GithubRunner(_)
                | Kind::GithubRunnerMaintenance(_)
                | Kind::BuildCacheClear(_)
                | Kind::RegistryEnsure(_)
                | Kind::RegistryGc(_)
                | Kind::PushImageIndex(_)
                | Kind::EdgeApplyRouting(_)),
            ) => {
                self.execute_docker(request_id, k, duration(command.timeout.as_ref()), cancel)
                    .await
            }
            Some(
                k @ (Kind::OpenChannel(_)
                | Kind::DockerContainerAction(_)
                | Kind::DockerVolumeFiles(_)
                | Kind::DockerReloadFiles(_)
                | Kind::DockerRunJob(_)),
            ) => self.execute_ops(request_id, k, cancel).await,
            Some(Kind::ApplyCertificates(c)) => self.apply_certificates(&c).await,
            Some(k @ (Kind::K3sInstall(_) | Kind::K3sUninstall(_) | Kind::K3sStatus(_))) => {
                self.execute_k3s(request_id, k, cancel).await
            }
            Some(
                k @ (Kind::BackupRun(_)
                | Kind::BackupRestore(_)
                | Kind::BackupStoreConfigure(_)
                | Kind::BackupPrune(_)
                | Kind::BackupDestinationTest(_)),
            ) => self.execute_backup(request_id, k, cancel).await,
            Some(
                k @ (Kind::HostUpdatesScan(_)
                | Kind::HostUpdateApply(_)
                | Kind::HostHealthCheck(_)
                | Kind::HostWorkloads(_)
                | Kind::HostReboot(_)
                | Kind::DockerInventory(_)
                | Kind::DockerPruneExecute(_)),
            ) => self.execute_hostmaint(request_id, k, cancel).await,
            Some(
                k @ (Kind::ReleaseFetch(_)
                | Kind::SelfUpdateHost(_)
                | Kind::SelfUpdateHostStatus(_)
                | Kind::SelfUpdateAgent(_)
                | Kind::SelfUpdateAgentRollback(_)),
            ) => self.execute_selfupdate(k).await,
            Some(Kind::ImageScan(c)) => self.execute_image_scan(request_id, &c, cancel).await,
            None => result(
                Status::Unsupported,
                "Update the Kubeify agent on this server to run this command.",
                "unsupported_command",
            ),
        }
    }

    /// Kubeify self-update (Phase 8).
    async fn execute_selfupdate(&self, kind: pb::command::Kind) -> pb::CommandResult {
        use pb::command::Kind;
        use pb::command_result::{Output, Status};
        let Some(u) = self.selfupdate.clone() else {
            return result(
                Status::Unsupported,
                "This server can’t update its own Kubeify agent.",
                "unsupported_command",
            );
        };
        let out = match kind {
            Kind::ReleaseFetch(c) => u.release_fetch(&c).await.map(Output::ReleaseFile),
            Kind::SelfUpdateHost(c) => u.host(&c).await.map(Output::SelfUpdateHost),
            Kind::SelfUpdateHostStatus(c) => Ok(Output::SelfUpdateHost(u.host_status(&c.run_id))),
            Kind::SelfUpdateAgent(c) => u.agent(&c).await.map(Output::SelfUpdateAgent),
            Kind::SelfUpdateAgentRollback(_) => u.rollback().map(Output::SelfUpdateAgent),
            _ => {
                return result(
                    Status::Unsupported,
                    "not a self-update command",
                    "unsupported_command",
                );
            }
        };
        match out {
            Ok(o) => pb::CommandResult {
                status: Status::Succeeded.into(),
                error_message: String::new(),
                error_code: String::new(),
                output: Some(o),
            },
            Err(e) => result(Status::Failed, &e.message, e.code),
        }
    }

    /// Host maintenance (Phase 8).
    async fn execute_hostmaint(
        &self,
        request_id: &str,
        kind: pb::command::Kind,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        let Some(hm) = self.hostmaint.clone() else {
            return result(
                pb::command_result::Status::Unsupported,
                "Maintenance is turned off on this server.",
                "unsupported_command",
            );
        };
        let report = ExecReport {
            exec: self.clone(),
            request_id: request_id.to_owned(),
            offset: Mutex::new(0),
        };
        let docker = self.docker.as_ref().and_then(|rt| rt.client().ok());
        let k3s_version = match (&kind, &self.k3s) {
            (pb::command::Kind::HostUpdatesScan(_), Some(k)) => k.status().await.version,
            _ => String::new(),
        };
        crate::hostmaint::execute(&hm, docker.as_ref(), kind, &report, &cancel, k3s_version).await
    }

    /// Image vulnerability scanning.
    async fn execute_image_scan(
        &self,
        request_id: &str,
        cmd: &pb::ImageScan,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        use pb::command_result::{Output, Status};
        let Some(rt) = &self.docker else {
            return result(
                Status::Failed,
                "The Kubeify agent can’t reach Docker on this server.",
                "docker_unavailable",
            );
        };
        let report = ExecReport {
            exec: self.clone(),
            request_id: request_id.to_owned(),
            offset: Mutex::new(0),
        };
        match crate::docker::vulnscan::scan(rt, cmd, &report, &cancel).await {
            Ok(r) => pb::CommandResult {
                status: Status::Succeeded.into(),
                error_message: String::new(),
                error_code: String::new(),
                output: Some(Output::ImageScan(r)),
            },
            Err(e) if e.code == "cancelled" => result(Status::Cancelled, &e.message, e.code),
            Err(e) => result(Status::Failed, &e.message, e.code),
        }
    }

    /// Backups (Phase 7). Never logs keys or credentials.
    async fn execute_backup(
        &self,
        request_id: &str,
        kind: pb::command::Kind,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        use pb::command::Kind;
        use pb::command_result::{Output, Status};
        let Some(backup) = self.backup.clone() else {
            return result(
                Status::Unsupported,
                "Backups are turned off on this server.",
                "unsupported_command",
            );
        };
        let report = ExecReport {
            exec: self.clone(),
            request_id: request_id.to_owned(),
            offset: Mutex::new(0),
        };
        let docker = self.docker.as_ref().and_then(|rt| rt.client().ok());
        let out = match kind {
            Kind::BackupRun(c) => match &docker {
                Some(d) => backup
                    .run(d, &c, &report, &cancel)
                    .await
                    .map(Output::BackupRun),
                None => Err(crate::docker::RuntimeError::new(
                    "docker_unavailable",
                    "The Kubeify agent can’t reach Docker on this server.",
                )),
            },
            Kind::BackupRestore(c) => backup
                .restore(docker.as_ref(), &c, &report, &cancel)
                .await
                .map(Output::BackupRestore),
            Kind::BackupStoreConfigure(c) => {
                backup.configure_store(&c).await.map(Output::BackupStore)
            }
            Kind::BackupPrune(c) => backup.prune(&c).await.map(Output::BackupPrune),
            Kind::BackupDestinationTest(c) => {
                backup.test(&c).await.map(Output::BackupDestinationTest)
            }
            _ => Err(crate::docker::RuntimeError::new(
                "unsupported_command",
                "not a backup command",
            )),
        };
        match out {
            Ok(o) => pb::CommandResult {
                status: Status::Succeeded.into(),
                error_message: String::new(),
                error_code: String::new(),
                output: Some(o),
            },
            Err(e) => pb::CommandResult {
                status: if e.code == "cancelled" {
                    Status::Cancelled
                } else {
                    Status::Failed
                }
                .into(),
                error_message: e.message,
                error_code: e.code.to_owned(),
                output: None,
            },
        }
    }

    /// k3s (Phase 6). Never logs tokens or the kubeconfig.
    async fn execute_k3s(
        &self,
        request_id: &str,
        kind: pb::command::Kind,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        use pb::command::Kind;
        use pb::command_result::{Output, Status};
        let Some(k3s) = &self.k3s else {
            return result(
                Status::Failed,
                "The Kubeify agent doesn’t manage k3s on this server.",
                "k3s_unavailable",
            );
        };
        let report = K3sReport {
            exec: self.clone(),
            request_id: request_id.to_owned(),
        };
        let ok = |output| pb::CommandResult {
            status: Status::Succeeded.into(),
            error_message: String::new(),
            error_code: String::new(),
            output: Some(output),
        };
        let failed = |e: crate::k3s::K3sError| {
            result(
                if e.code == "cancelled" {
                    Status::Cancelled
                } else {
                    Status::Failed
                },
                &e.message,
                e.code,
            )
        };
        match kind {
            Kind::K3sInstall(c) => match k3s.install(&c, &report, &cancel).await {
                Ok(out) => ok(Output::K3sInstalled(out)),
                Err(e) => failed(e),
            },
            Kind::K3sUninstall(c) => match k3s.uninstall(&c, &report).await {
                Ok(out) => ok(Output::K3sStatus(out)),
                Err(e) => failed(e),
            },
            Kind::K3sStatus(_) => ok(Output::K3sStatus(k3s.status().await)),
            _ => result(
                Status::Unsupported,
                "not a k3s command",
                "unsupported_command",
            ),
        }
    }

    /// TLS certificates for one Traefik (Phase 5). Never logs key material.
    async fn apply_certificates(&self, cmd: &pb::ApplyCertificates) -> pb::CommandResult {
        use pb::command_result::{Output, Status};
        let docker = self.docker.as_ref().and_then(|rt| rt.client().ok());
        let outcome = match &self.docker {
            Some(rt) => crate::tls_store::apply(docker.as_ref(), &rt.edge_dir(), cmd).await,
            // Without Docker only the control-plane Traefik's files can be
            // written (found at the installer's default path).
            None if cmd.target == i32::from(pb::TlsTarget::ControlPlane) => {
                match crate::tls_store::control_plane_config_dir(None).await {
                    Some(dir) => crate::tls_store::apply_control_plane(
                        &dir,
                        cmd,
                        Some(crate::tls_store::CP_TRAEFIK_UID),
                    ),
                    None => Err(crate::docker::RuntimeError::new(
                        "control_plane_traefik_missing",
                        "This server doesn’t have the main Kubeify web router.",
                    )),
                }
            }
            None => Err(crate::docker::RuntimeError::new(
                "docker_unavailable",
                "The Kubeify agent can’t reach Docker on this server.",
            )),
        };
        match outcome {
            Ok(out) => pb::CommandResult {
                status: Status::Succeeded.into(),
                error_message: String::new(),
                error_code: String::new(),
                output: Some(Output::CertificatesApplied(out)),
            },
            Err(e) => result(Status::Failed, &e.message, e.code),
        }
    }

    async fn execute_docker(
        &self,
        request_id: &str,
        kind: pb::command::Kind,
        timeout: Option<Duration>,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        // Published ports may have changed: the host firewall follows the
        // edge router's routes (when Kubeify manages it).
        let changes_ports = matches!(
            kind,
            pb::command::Kind::DockerRollout(_)
                | pb::command::Kind::DockerStopResource(_)
                | pb::command::Kind::DockerRemoveResource(_)
                | pb::command::Kind::EdgeApplyRouting(_)
        );
        // New workload or build networks: the firewall classifies their
        // bridges (workloads never reach the mesh) before containers start.
        // Fail closed: no container joins a network the firewall has not
        // classified.
        if let (Some(rt), Some(fw)) = (&self.docker, &self.firewall) {
            match crate::docker::prepare_networks(rt, &kind).await {
                Ok(true) => {
                    if let Err(e) = refresh_for_networks(fw, FIREWALL_RETRY).await {
                        return result(
                            pb::command_result::Status::Failed,
                            &format!(
                                "Kubeify couldn’t update the server firewall for the new network. Details: {e}"
                            ),
                            "firewall_refresh_failed",
                        );
                    }
                    // Untrusted code (a fork's pull request, an uploaded
                    // context) runs only once the applied rules positively
                    // classify its exact bridge: a refresh may have kept an
                    // older policy (Docker not enumerable) that predates it.
                    match crate::docker::untrusted_build_bridge(rt, &kind).await {
                        Ok(None) => {}
                        Ok(Some((id, options))) => {
                            if !fw.build_bridge_ready(&id, &options).await {
                                return result(
                                    pb::command_result::Status::Failed,
                                    "the managed firewall could not confirm its build rules for this build's network (Docker could not be listed, a change awaits `kubeify-agent firewall confirm`, or the last apply failed); the untrusted build does not run, retry once the firewall is applied",
                                    "firewall_refresh_failed",
                                );
                            }
                        }
                        Err(e) => {
                            return result(
                                pb::command_result::Status::Failed,
                                &format!(
                                    "Kubeify couldn’t check the firewall rules for the build network. Details: {e}"
                                ),
                                "firewall_refresh_failed",
                            );
                        }
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    return result(
                        pb::command_result::Status::Failed,
                        &format!("Kubeify couldn’t prepare the build network. Details: {e}"),
                        "firewall_refresh_failed",
                    );
                }
            }
        }
        let r = self.run_docker(request_id, kind, timeout, cancel).await;
        if changes_ports
            && let Some(fw) = &self.firewall
            && let Err(e) = fw.refresh().await
        {
            tracing::warn!(error = %e, "cannot update the firewall for published ports");
        }
        r
    }

    async fn run_docker(
        &self,
        request_id: &str,
        kind: pb::command::Kind,
        timeout: Option<Duration>,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        use pb::command::Kind;
        use pb::command_result::{Output, Status};
        let ok = |output| pb::CommandResult {
            status: Status::Succeeded.into(),
            error_message: String::new(),
            error_code: String::new(),
            output: Some(output),
        };
        let failed = |e: crate::docker::RuntimeError, output: Option<Output>| pb::CommandResult {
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
        let Some(rt) = &self.docker else {
            return result(
                Status::Failed,
                "The Kubeify agent can’t reach Docker on this server.",
                "docker_unavailable",
            );
        };
        let report = ExecReport {
            exec: self.clone(),
            request_id: request_id.to_owned(),
            offset: Mutex::new(0),
        };
        match kind {
            Kind::GithubRunnerMaintenance(cmd) => {
                let work = async {
                    if cmd.probe_services && cmd.probe_buildkit {
                        return Err(crate::docker::RuntimeError::new(
                            "invalid_command",
                            "Choose one GitHub runner probe",
                        ));
                    } else if cmd.probe_services {
                        crate::docker::github_runner::probe_services(
                            rt, request_id, &report, &cancel,
                        )
                        .await?;
                    } else if cmd.probe_buildkit {
                        crate::docker::github_runner::probe_buildkit(
                            rt, request_id, &report, &cancel,
                        )
                        .await?;
                    } else {
                        crate::docker::github_runner::reconcile_caches(rt, &cmd.keep).await?;
                    }
                    Ok(())
                }
                .await;
                match work {
                    Ok(()) => result(Status::Succeeded, "", ""),
                    Err(e) => failed(e, None),
                }
            }
            Kind::GithubRunner(r) => {
                match crate::docker::github_runner::run(
                    rt,
                    &self.runner_cache,
                    &r,
                    request_id,
                    timeout,
                    self.firewall.as_deref(),
                    &report,
                    &cancel,
                )
                .await
                {
                    Ok(()) => result(Status::Succeeded, "", ""),
                    Err(e) => failed(e, None),
                }
            }
            Kind::DockerPullImage(p) => {
                let docker = match rt.client() {
                    Ok(d) => d,
                    Err(e) => return failed(e, None),
                };
                let pull =
                    crate::docker::pull_trusted(rt, &docker, &p.image, p.auth.as_ref(), &report);
                tokio::select! {
                    r = pull => match r {
                        Ok(out) => ok(Output::DockerPulledImage(out)),
                        Err(e) => failed(e, None),
                    },
                    () = cancel.cancelled() => result(Status::Cancelled, "cancelled", "cancelled"),
                }
            }
            Kind::DockerRollout(r) => {
                match crate::docker::rollout::rollout(rt, &r, &report, &cancel).await {
                    Ok(out) => ok(Output::DockerRollout(out)),
                    Err((e, partial)) => failed(e, Some(Output::DockerRollout(partial))),
                }
            }
            Kind::DockerStopResource(s) => {
                match crate::docker::ops::stop_resource(rt, &s, &report).await {
                    Ok(out) => ok(Output::DockerRemoved(out)),
                    Err(e) => failed(e, None),
                }
            }
            Kind::DockerRemoveResource(r) => {
                match crate::docker::ops::remove_resource(rt, &r, &report).await {
                    Ok(out) => ok(Output::DockerRemoved(out)),
                    Err(e) => failed(e, None),
                }
            }
            Kind::DockerResourceStatus(s) => {
                let docker = match rt.client() {
                    Ok(d) => d,
                    Err(e) => return failed(e, None),
                };
                match crate::docker::ops::container_statuses_of(
                    &docker,
                    &s.resource_ids,
                    s.include_usage,
                    s.all_roles,
                )
                .await
                {
                    Ok(containers) => ok(Output::DockerResourceStatus(
                        pb::DockerResourceStatusReport { containers },
                    )),
                    Err(e) => failed(e, None),
                }
            }
            Kind::DockerRemoveImages(i) => {
                match crate::docker::ops::remove_images(rt, &i.images).await {
                    Ok(out) => ok(Output::DockerRemoved(out)),
                    Err(e) => failed(e, None),
                }
            }
            // Builds (Phase 3).
            Kind::GitResolve(g) => {
                match crate::docker::build::resolve(rt, &g, request_id, &report, &cancel).await {
                    Ok(out) => ok(Output::GitResolved(out)),
                    Err(e) => failed(e, None),
                }
            }
            Kind::SourceDetect(d) => {
                match crate::docker::build::detect(rt, &d, request_id, &report, &cancel).await {
                    Ok(out) => ok(Output::SourceDetected(out)),
                    Err(e) => failed(e, None),
                }
            }
            Kind::BuildImage(b) => {
                match crate::docker::build::build(rt, &b, &self.runner_cache, &report, &cancel)
                    .await
                {
                    Ok(out) => ok(Output::BuildImage(out)),
                    Err(e) => failed(e, None),
                }
            }
            Kind::BuildCacheClear(c) => {
                match crate::docker::build::clear_cache(rt, &c, &c.helper_image).await {
                    Ok(out) => ok(Output::DockerRemoved(out)),
                    Err(e) => failed(e, None),
                }
            }
            Kind::RegistryEnsure(r) => match crate::docker::registry::ensure(rt, &r, &report).await
            {
                Ok(out) => ok(Output::RegistryStatus(out)),
                Err(e) => failed(e, None),
            },
            Kind::RegistryGc(g) => match crate::docker::registry::gc(rt, &g).await {
                Ok(out) => ok(Output::RegistryGc(out)),
                Err(e) => failed(e, None),
            },
            Kind::PushImageIndex(i) => {
                let overrides = crate::docker::image_index::test_connect_overrides(rt.state_dir());
                match crate::docker::image_index::push_with(&i, overrides, &report, &cancel).await {
                    Ok(out) => ok(Output::ImageIndexPushed(out)),
                    Err(e) => failed(e, None),
                }
            }
            // Routing (Phase 5).
            Kind::EdgeApplyRouting(r) => {
                let docker = match rt.client() {
                    Ok(d) => d,
                    Err(e) => return failed(e, None),
                };
                match crate::docker::edge::apply_routing(&docker, &rt.edge_dir(), &r, &report).await
                {
                    Ok(out) => ok(Output::EdgeRouting(out)),
                    Err(e) => failed(e, None),
                }
            }
            _ => result(
                Status::Unsupported,
                "not a Docker command",
                "unsupported_command",
            ),
        }
    }
}

/// Routes k3s progress to the control plane.
struct K3sReport {
    exec: Executor,
    request_id: String,
}

impl crate::k3s::Progress for K3sReport {
    fn step(&self, percent: u32, message: &str) {
        self.exec
            .progress(&self.request_id, Some(percent), message.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(kind: pb::command::Kind, timeout: Option<u64>, key: &str) -> pb::Command {
        pb::Command {
            timeout: timeout.map(|s| prost_types::Duration {
                seconds: i64::try_from(s).unwrap(),
                nanos: 0,
            }),
            idempotency_key: key.into(),
            kind: Some(kind),
        }
    }

    async fn next_result(rx: &mut mpsc::Receiver<pb::Envelope>) -> (String, pb::CommandResult) {
        loop {
            let env = rx.recv().await.unwrap();
            if let Some(Payload::CommandResult(r)) = env.payload {
                return (env.request_id, r);
            }
        }
    }

    fn src() -> FactsSource {
        FactsSource {
            docker_socket: "/nonexistent".into(),
            root: "/".into(),
        }
    }

    #[tokio::test]
    async fn github_runner_requires_a_working_docker_engine() {
        let ex = Executor::new(src());
        assert!(!ex.github_runner_available().await);
        let ex = ex.with_docker(crate::docker::Runtime::new("/nonexistent", "/nonexistent"));
        assert!(!ex.github_runner_available().await);
    }

    // On the single-threaded test runtime neither spawned command runs
    // before both starts. The first holds admission even before its first
    // poll. These fixtures have no Docker or self-updater, so the first
    // command then fails without side effects and releases admission.
    #[tokio::test]
    async fn github_runner_maintenance_and_agent_restart_exclude_each_other() {
        use pb::command::Kind;
        let runner = Kind::GithubRunner(pb::GithubRunner::default());
        let maint = Kind::GithubRunnerMaintenance(pb::GithubRunnerMaintenance::default());
        let probe = Kind::GithubRunnerMaintenance(pb::GithubRunnerMaintenance {
            probe_buildkit: true,
            ..Default::default()
        });
        let service_probe = Kind::GithubRunnerMaintenance(pb::GithubRunnerMaintenance {
            probe_services: true,
            ..Default::default()
        });
        for (first, second) in [
            (&probe, &runner),
            (&runner, &probe),
            (&service_probe, &runner),
            (&runner, &service_probe),
        ] {
            let ex = Executor::new(src());
            let (tx, mut rx) = mpsc::channel(8);
            ex.attach(tx);
            ex.start("first".into(), cmd(first.clone(), None, ""));
            ex.start("second".into(), cmd(second.clone(), None, ""));
            assert_ne!(next_result(&mut rx).await.1.error_code, "busy");
            assert_ne!(next_result(&mut rx).await.1.error_code, "busy");
        }
        let update = Kind::SelfUpdateAgent(pb::SelfUpdateAgent::default());
        let rollback = Kind::SelfUpdateAgentRollback(pb::SelfUpdateAgentRollback {});
        for (left, right) in [
            (&runner, &update),
            (&runner, &rollback),
            (&probe, &update),
            (&probe, &maint),
            (&service_probe, &update),
            (&service_probe, &maint),
            (&maint, &runner),
            (&maint, &update),
            (&maint, &rollback),
            (&maint, &maint),
        ] {
            for (first, second) in [(left, right), (right, left)] {
                let ex = Executor::new(src());
                let (tx, mut rx) = mpsc::channel(8);
                ex.attach(tx);
                ex.start("first".into(), cmd(first.clone(), None, ""));
                ex.start("second".into(), cmd(second.clone(), None, "retry"));
                let mut results = [next_result(&mut rx).await, next_result(&mut rx).await];
                results.sort_by(|a, b| a.0.cmp(&b.0));
                assert_ne!(results[0].1.error_code, "busy");
                assert_eq!(results[1].1.error_code, "busy");
                ex.start("retry".into(), cmd(second.clone(), None, "retry"));
                assert_ne!(next_result(&mut rx).await.1.error_code, "busy");
            }
        }
    }

    /// A firewall refresh that keeps failing before containers start fails
    /// the command (closed), after retries; one that recovers passes.
    #[tokio::test]
    async fn firewall_refresh_before_containers_fails_closed() {
        use crate::config::Paths;
        use crate::firewall::{FakeExec, Manager, Settings};
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        let exec = Arc::new(FakeExec {
            programs: vec!["nft".into()],
            sshd_t: Some("port 22\n".into()),
            ..FakeExec::default()
        });
        exec.fail.lock().unwrap().push("nft".into());
        let fw = Manager::new(
            &paths,
            exec.clone(),
            Settings {
                managed: true,
                public_tcp: vec![80, 443],
                ..Settings::default()
            },
        );
        let e = refresh_for_networks(&fw, Duration::from_millis(1))
            .await
            .unwrap_err();
        assert!(e.contains("simulated failure"), "{e}");
        let attempts = exec
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.starts_with("nft -f"))
            .count();
        assert!(attempts >= 3, "retried: {:?}", exec.log.lock().unwrap());
        exec.fail.lock().unwrap().clear();
        refresh_for_networks(&fw, Duration::from_millis(1))
            .await
            .unwrap();

        // N1: an unconfirmed apply in its window applies nothing, so the
        // new networks are not classified: fail closed.
        let plan = fw
            .plan(&crate::firewall::MeshInputs::default())
            .await
            .unwrap();
        fw.apply(&plan, Some(Duration::from_secs(60)))
            .await
            .unwrap();
        let e = refresh_for_networks(&fw, Duration::from_millis(1))
            .await
            .unwrap_err();
        assert!(e.contains("unconfirmed firewall change"), "{e}");
        // One that outlived its revert timer is not "success" either: the
        // refresh reverts it first, then classifies the networks.
        let state = paths.state_dir.join("firewall.json");
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
        v["pending_deadline"] = (time::OffsetDateTime::now_utc().unix_timestamp() - 3600).into();
        std::fs::write(&state, serde_json::to_vec(&v).unwrap()).unwrap();
        exec.fail.lock().unwrap().push("systemctl is-active".into());
        refresh_for_networks(&fw, Duration::from_millis(1))
            .await
            .unwrap();
        assert!(fw.pending().is_none());
        assert!(exec.table.lock().unwrap().is_some(), "re-applied");
    }

    #[tokio::test]
    async fn ping_unsupported_and_buffering_while_detached() {
        let ex = Executor::new(src());
        ex.start(
            "r1".into(),
            cmd(pb::command::Kind::Ping(pb::Ping {}), None, ""),
        );
        ex.start(
            "r2".into(),
            pb::Command {
                kind: None,
                ..Default::default()
            },
        );
        // Not attached yet: frames are held, then delivered in order.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (tx, mut rx) = mpsc::channel(16);
        ex.attach(tx);
        let (id1, r1) = next_result(&mut rx).await;
        let (id2, r2) = next_result(&mut rx).await;
        let mut got = [(id1, r1.status), (id2, r2.status)];
        got.sort();
        assert_eq!(
            got[0],
            (
                "r1".into(),
                i32::from(pb::command_result::Status::Succeeded)
            )
        );
        assert_eq!(
            got[1],
            (
                "r2".into(),
                i32::from(pb::command_result::Status::Unsupported)
            )
        );
    }

    /// Council R2 (DS 7–8 N2): a cancelled restore that already started
    /// writing its target is not dropped after the cleanup grace; one
    /// cancelled before writing still is.
    #[tokio::test(start_paused = true)]
    async fn a_started_write_outlives_the_cleanup_grace() {
        use crate::docker::Report as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        // A slow restore: latches, ignores cancellation, writes for 10 min.
        let slow_restore = |latch: Arc<AtomicBool>| async move {
            latch.store(true, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(600)).await;
            "written"
        };
        let cancel = CancellationToken::new();
        let latch = Arc::new(AtomicBool::new(false));
        cancel.cancel();
        let r = tokio::select! {
            r = slow_restore(latch.clone()) => Some(r),
            () = interruption(&cancel, CLEANUP_GRACE, &latch) => None,
        };
        assert_eq!(r, Some("written"), "the write finished");

        // Not latched (still downloading, ignoring the token): dropped
        // after the grace.
        let latch = Arc::new(AtomicBool::new(false));
        let started = tokio::time::Instant::now();
        let r = tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(600)) => Some("written"),
            () = interruption(&cancel, CLEANUP_GRACE, &latch) => None,
        };
        assert_eq!(r, None);
        assert_eq!(started.elapsed().as_secs(), CLEANUP_GRACE.as_secs());

        // Through the executor: the report's latch reaches the wrapper, and
        // the control plane is told (council R3, DS 7–8 N6) — once per
        // latch here; repeats are covered by `write_reports_repeat`.
        let ex = Executor::new(src());
        let (tx, mut rx) = mpsc::channel(256);
        ex.attach(tx);
        let sleep = pb::command::Kind::Sleep(pb::Sleep {
            duration: Some(prost_types::Duration {
                seconds: 30,
                nanos: 0,
            }),
        });
        ex.start("w".into(), cmd(sleep, None, ""));
        tokio::task::yield_now().await;
        let report = ExecReport {
            exec: ex.clone(),
            request_id: "w".into(),
            offset: Mutex::new(0),
        };
        report.write_started();
        report.write_started();
        let flag = ex
            .state
            .lock()
            .unwrap()
            .running
            .get("w")
            .map(|r| r.write_started.load(Ordering::SeqCst));
        assert_eq!(flag, Some(true));
        ex.cancel("w");
        let mut reported = Vec::new();
        loop {
            let env = rx.recv().await.unwrap();
            match env.payload {
                Some(Payload::Progress(p)) if p.write_started => reported.push(env.request_id),
                Some(Payload::CommandResult(_)) => break,
                _ => {}
            }
        }
        assert_eq!(reported, vec!["w".to_owned()]);
    }

    /// DS 7–8 N13: a write report is repeated while the write runs — on a
    /// timer, with every progress report and on a new stream — so one lost
    /// or late at the deadline is refreshed; it stops with the command.
    #[tokio::test(start_paused = true)]
    async fn write_reports_repeat() {
        use crate::docker::Report as _;
        let ex = Executor::new(src());
        let (tx, mut rx) = mpsc::channel(256);
        ex.attach(tx);
        let sleep = pb::command::Kind::Sleep(pb::Sleep {
            duration: Some(prost_types::Duration {
                seconds: 3600,
                nanos: 0,
            }),
        });
        ex.start("w".into(), cmd(sleep, None, ""));
        tokio::task::yield_now().await;
        let report = ExecReport {
            exec: ex.clone(),
            request_id: "w".into(),
            offset: Mutex::new(0),
        };
        // (The sleep itself reports progress every second as well.)
        let drain = |rx: &mut mpsc::Receiver<pb::Envelope>| {
            std::iter::from_fn(|| rx.try_recv().ok())
                .filter_map(|e| match e.payload {
                    Some(Payload::Progress(p)) => Some(p),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let bare = |ps: &[pb::Progress]| {
            ps.iter()
                .filter(|p| p.write_started && p.percent.is_none() && p.message.is_empty())
                .count()
        };
        let settle = || async {
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
        };
        // Before the latch, progress carries no write report.
        report.progress(Some(1), "downloading".into());
        settle().await;
        let ps = drain(&mut rx);
        assert!(
            ps.iter()
                .any(|p| p.message == "downloading" && !p.write_started)
        );
        assert_eq!(bare(&ps), 0);
        report.write_started();
        settle().await;
        assert_eq!(bare(&drain(&mut rx)), 1);
        // Progress repeats it.
        report.progress(Some(50), "writing".into());
        settle().await;
        let ps = drain(&mut rx);
        assert!(ps.iter().any(|p| p.message == "writing" && p.write_started));
        // So does the timer.
        tokio::time::advance(WRITE_REPORT_EVERY + Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(bare(&drain(&mut rx)), 1);
        // And a new stream.
        ex.detach();
        let (tx2, mut rx2) = mpsc::channel(256);
        ex.attach(tx2);
        settle().await;
        assert_eq!(bare(&drain(&mut rx2)), 1);
        // Once the command ended, nothing more.
        if let Ok(mut st) = ex.state.lock() {
            st.running.remove("w");
        }
        tokio::time::advance(2 * WRITE_REPORT_EVERY).await;
        settle().await;
        let ps = drain(&mut rx2);
        assert_eq!(bare(&ps), 0);
        assert!(ps.iter().all(|p| !p.write_started));
        assert!(!ex.writing("w"));
    }

    #[tokio::test]
    async fn cancellation_timeout_and_idempotency() {
        let ex = Executor::new(src());
        let (tx, mut rx) = mpsc::channel(256);
        ex.attach(tx);
        let sleep = |s| {
            pb::command::Kind::Sleep(pb::Sleep {
                duration: Some(prost_types::Duration {
                    seconds: s,
                    nanos: 0,
                }),
            })
        };
        ex.start("long".into(), cmd(sleep(30), None, ""));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(ex.in_flight(), vec!["long".to_owned()]);
        ex.cancel("long");
        let (_, r) = next_result(&mut rx).await;
        assert_eq!(r.status, i32::from(pb::command_result::Status::Cancelled));
        assert!(ex.in_flight().is_empty());

        ex.start("t".into(), cmd(sleep(30), Some(1), ""));
        let (_, r) = next_result(&mut rx).await;
        assert_eq!(r.status, i32::from(pb::command_result::Status::TimedOut));

        ex.start(
            "a".into(),
            cmd(pb::command::Kind::Ping(pb::Ping {}), None, "k1"),
        );
        let (_, first) = next_result(&mut rx).await;
        ex.start(
            "b".into(),
            cmd(pb::command::Kind::Ping(pb::Ping {}), None, "k1"),
        );
        let (id, second) = next_result(&mut rx).await;
        assert_eq!(id, "b");
        assert_eq!(first, second);
    }
}
