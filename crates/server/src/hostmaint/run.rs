//! Running an update or reboot of one server (`host_update.run`).
//!
//! Durable and idempotent: every step is persisted on the run; agent
//! commands carry idempotency keys derived from the run and step, so a job
//! retried after a control-plane restart (a Docker update or reboot of the
//! control-plane host restarts Kubeify itself) re-attaches to the command
//! it had started instead of starting another one, and skips finished
//! steps. Cancellation takes effect between steps; a package operation
//! that started always finishes (the agent never interrupts dpkg/rpm).
//!
//! Runs started by this release are `host_update.guarded` jobs: a kind an
//! older control plane does not claim during a rolling upgrade (its worker
//! would send the apply without the runtime refusal and the write
//! deadline). `host_update.run` jobs an older leader queued are still run.
//!
//! Before the host first changes, each item is checked again
//! ([`super::auto::revalidate`]) and what that check decided goes into the
//! agent command. A step marked running is not the same as a step whose
//! agent started writing: the step data records `wrote`, and a step resumed
//! after an interruption looks at its command — one that started writing
//! is re-attached; one still pending or running without a write is
//! cancelled and, after the check, sent again as a new command.
//!
//! Verification compares against a **baseline** taken before the first
//! step: a workload that was healthy must be healthy again, Docker must
//! answer if it did, the edge must serve if it did, and the agent must be
//! back. Problems that existed before do not fail an update.

use std::collections::BTreeSet;
use std::time::Duration;

use kubeify_core::cluster::{ClusterId, ClusterOperationId};
use kubeify_core::{ServerId, UserId};
use kubeify_db::hostmaint as db;
use kubeify_db::queue::{Job, JobContext, JobError, JobHandler};
use kubeify_db::servers::{CommandState, Server, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::plan::{DrainPlan, RunItem, in_sentence, starts};
use super::{Membership, events, hub, membership};
use crate::agents::commands::{
    AgentCommand, CommandOutcome, CommandOutput, DispatchOptions, proto_duration,
};
use crate::state::AppState;

/// Runs one host update run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostUpdateJob {
    /// The run.
    pub run_id: Uuid,
}

impl Job for HostUpdateJob {
    const KIND: &'static str = "host_update.run";
    // Retried after a control-plane restart (resumes from its steps).
    const MAX_ATTEMPTS: u32 = 8;
}

/// Runs one host update run (queued by this release: a kind older control
/// planes do not claim, Sol R2 #1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardedHostUpdateJob {
    /// The run.
    pub run_id: Uuid,
}

impl Job for GuardedHostUpdateJob {
    const KIND: &'static str = "host_update.guarded";
    const MAX_ATTEMPTS: u32 = 8;
}

/// Handler of [`HostUpdateJob`] (queued by an older leader) and
/// [`GuardedHostUpdateJob`]: the same run.
#[derive(Debug, Clone)]
pub struct HostUpdateHandler {
    /// Server state.
    pub state: AppState,
}

/// Step data: whether the step's agent command started writing (or the
/// step otherwise changed the host).
const WROTE: &str = "wrote";
/// Step data: how many apply commands of the step were stopped before they
/// wrote (each new one gets its own idempotency key).
const GENERATION: &str = "dispatch";

/// One step of a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[schema(as = HostUpdateStep)]
pub struct Step {
    /// Stable key (`baseline`, `os`, `docker`, `drain`, `reboot`, ...).
    pub key: String,
    /// Display name.
    pub title: String,
    /// `pending`, `running`, `succeeded`, `failed`, `rolled_back`,
    /// `skipped`, `cancelled`.
    pub state: String,
    /// What happened.
    pub detail: String,
    /// Started.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Step data (baseline, boot ID).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub data: Value,
}

impl Step {
    /// A pending step.
    #[must_use]
    pub fn new(key: &str, title: &str) -> Self {
        Self {
            key: key.into(),
            title: title.into(),
            state: "pending".into(),
            detail: String::new(),
            started_at: None,
            finished_at: None,
            data: Value::Null,
        }
    }
}

/// The steps of an update run.
#[must_use]
pub fn update_steps(items: &[RunItem]) -> Vec<Step> {
    let mut v = vec![Step::new("baseline", "Check current health")];
    for i in items {
        v.push(Step::new(
            &i.component,
            &format!("Update {}", in_sentence(&i.label)),
        ));
    }
    v
}

/// The steps of a reboot run.
#[must_use]
pub fn reboot_steps(m: &Membership) -> Vec<Step> {
    let mut v = vec![Step::new("baseline", "Check current health")];
    if m.provisioned && m.node_name.is_some() {
        v.push(Step::new("cordon", "Move apps off this server"));
    }
    v.extend([
        Step::new("drain", "Stop apps, then databases"),
        Step::new("reboot", "Reboot"),
        Step::new("back", "Wait for the server to come back"),
        Step::new("start", "Start databases, then apps"),
    ]);
    if m.provisioned && m.node_name.is_some() {
        v.push(Step::new("uncordon", "Allow new apps again"));
    }
    v.push(Step::new("verify", "Check health"));
    v
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Finish {
    state: &'static str,
    code: Option<String>,
    message: Option<String>,
}

/// A package change recorded in a step's data (the original version;
/// empty `from`: newly installed, empty `to`: removed).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordedChange {
    name: String,
    /// Architecture (empty: an older agent's report).
    #[serde(default)]
    arch: String,
    from: String,
    to: String,
    #[serde(default)]
    rollback_available: bool,
}

/// The changes of a resumed package step: the recorded (first-seen)
/// originals win; changes of packages not recorded yet are added.
fn merge_recorded(
    recorded: &[RecordedChange],
    changes: Vec<pb::PackageChange>,
) -> Vec<pb::PackageChange> {
    // Per package and architecture; for a package with several rows (an
    // install-only kernel: one per version added or removed, Sol R4 K3)
    // also per version.
    let rows = |name: &str, arch: &str| {
        recorded
            .iter()
            .filter(|c| c.name == name && c.arch == arch)
            .count()
            .max(
                changes
                    .iter()
                    .filter(|n| n.name == name && n.arch == arch)
                    .count(),
            )
    };
    let same = |c: &RecordedChange, n: &pb::PackageChange| {
        c.name == n.name
            && c.arch == n.arch
            && (rows(&c.name, &c.arch) <= 1
                || if c.from.is_empty() || n.from_version.is_empty() {
                    c.from.is_empty() && n.from_version.is_empty() && c.to == n.to_version
                } else {
                    c.from == n.from_version
                })
    };
    let mut out: Vec<pb::PackageChange> = recorded
        .iter()
        .map(|c| {
            let now = changes.iter().find(|n| same(c, n));
            pb::PackageChange {
                name: c.name.clone(),
                arch: c.arch.clone(),
                from_version: c.from.clone(),
                to_version: now.map_or_else(|| c.to.clone(), |n| n.to_version.clone()),
                rollback_available: now.is_some_and(|n| n.rollback_available)
                    || c.rollback_available,
            }
        })
        .collect();
    out.extend(
        changes
            .iter()
            .filter(|n| !recorded.iter().any(|c| same(c, n)))
            .cloned(),
    );
    out
}

/// A step's outcome.
enum Outcome {
    Done(String),
    Skipped(String),
    RolledBack(String),
    Failed(String, &'static str),
    /// Did not begin (the agent refused its first write past the deadline):
    /// the run is cancelled with `(code, reason)`.
    Invalidated(&'static str, String),
}

/// The health a verification compares against.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Baseline {
    docker: bool,
    edge_serving: bool,
    healthy: BTreeSet<String>,
    boot_id: String,
}

impl Baseline {
    fn of(h: &pb::HostHealth) -> Self {
        Self {
            docker: h.docker_running,
            edge_serving: h.edge_present && h.edge_serving,
            healthy: h
                .workloads
                .iter()
                .filter(|w| matches!(w.state.as_str(), "running" | "healthy"))
                .map(|w| w.resource_id.clone())
                .collect(),
            boot_id: h.boot_id.clone(),
        }
    }

    /// Regressions of `h` against the baseline.
    fn regressions(&self, h: &pb::HostHealth) -> Vec<String> {
        let mut out = Vec::new();
        if self.docker && !h.docker_running {
            out.push("Docker isn’t responding".into());
        }
        if self.edge_serving && !h.edge_serving {
            out.push("The web router stopped responding".into());
        }
        for w in &h.workloads {
            if self.healthy.contains(&w.resource_id)
                && !matches!(w.state.as_str(), "running" | "healthy")
            {
                out.push(format!(
                    "{} is {}",
                    if w.container.is_empty() {
                        &w.resource_id
                    } else {
                        &w.container
                    },
                    w.state
                ));
            }
        }
        out
    }
}

struct Exec<'a> {
    state: &'a AppState,
    run: db::Run,
    server: Server,
    m: Membership,
    plan: DrainPlan,
    items: Vec<RunItem>,
    steps: Vec<Step>,
    reboot_required: bool,
}

impl JobHandler for HostUpdateHandler {
    type Job = HostUpdateJob;

    async fn handle(&self, job: HostUpdateJob, ctx: JobContext) -> Result<(), JobError> {
        self.run(job.run_id, ctx).await
    }
}

/// Handler of [`GuardedHostUpdateJob`].
#[derive(Debug, Clone)]
pub struct GuardedHostUpdateHandler(pub HostUpdateHandler);

impl JobHandler for GuardedHostUpdateHandler {
    type Job = GuardedHostUpdateJob;

    async fn handle(&self, job: GuardedHostUpdateJob, ctx: JobContext) -> Result<(), JobError> {
        self.0.run(job.run_id, ctx).await
    }
}

impl HostUpdateHandler {
    async fn run(&self, run_id: Uuid, ctx: JobContext) -> Result<(), JobError> {
        let Some(run) = db::run(&self.state.pool, run_id).await? else {
            return Ok(());
        };
        if run.state != "running" {
            return Ok(());
        }
        let server =
            kubeify_db::servers::get_server(&self.state.pool, ServerId::from_uuid(run.server_id))
                .await?;
        let Some(server) = server.filter(|s| s.removed_at.is_none()) else {
            finish(
                &self.state,
                &run,
                "",
                &Finish {
                    state: "failed",
                    code: Some("server_removed".into()),
                    message: Some("This server was removed.".into()),
                },
                false,
            )
            .await?;
            return Ok(());
        };
        let m = membership(&self.state, server.id)
            .await
            .map_err(JobError::retryable)?;
        let mut exec = Exec {
            state: &self.state,
            plan: serde_json::from_value(run.plan.clone()).unwrap_or_default(),
            items: serde_json::from_value(run.items.clone()).unwrap_or_default(),
            steps: serde_json::from_value(run.steps.clone()).unwrap_or_default(),
            reboot_required: run.reboot_required,
            run,
            server,
            m,
        };
        if exec.run.started_at.is_some() && ctx.attempt() > 1 {
            exec.log("Resuming after the main Kubeify server was interrupted.")
                .await;
        }
        let result = if exec.run.kind == "reboot" {
            exec.reboot(&ctx).await
        } else {
            exec.update(&ctx).await
        };
        match result {
            Ok(f) => {
                let name = exec.server.name.clone();
                finish(&self.state, &exec.run, &name, &f, exec.reboot_required).await?;
                // A failed or rolled-back run leaves the updates available:
                // announce them again on the next detection (GLM R1 low 14).
                if matches!(f.state, "failed" | "rolled_back") {
                    let _ = db::set_announced(&self.state.pool, exec.server.id.as_uuid(), "").await;
                }
                // Refresh the Updates list in the background.
                let (state, server) = (self.state.clone(), exec.server.clone());
                tokio::spawn(async move {
                    let _ = super::scan::detect(&state, &server, false, "host_update").await;
                });
                Ok(())
            }
            Err(JobError::Cancelled) => Err(JobError::Cancelled),
            Err(e) if ctx.is_final_attempt() => {
                let msg = e.to_string();
                let name = exec.server.name.clone();
                finish(
                    &self.state,
                    &exec.run,
                    &name,
                    &Finish {
                        state: "failed",
                        code: Some("run_interrupted".into()),
                        message: Some(msg),
                    },
                    exec.reboot_required,
                )
                .await?;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

async fn finish(
    state: &AppState,
    run: &db::Run,
    name: &str,
    f: &Finish,
    reboot_required: bool,
) -> Result<(), JobError> {
    let changed = db::finish_run(
        &state.pool,
        run.id,
        f.state,
        f.code.as_deref(),
        f.message.as_deref(),
        reboot_required,
    )
    .await?;
    if !changed {
        return Ok(());
    }
    // The group's slot is free: the next waiting run may start (the
    // leader may run on another instance).
    crate::wake::changed(state, crate::wake::Scheduler::HostMaint);
    let action = match f.state {
        "succeeded" => "update.succeeded",
        "cancelled" => return Ok(()),
        _ => "update.failed",
    };
    events::record(
        state,
        action,
        run.server_id,
        name,
        json!({
            "run_id": run.id,
            "kind": run.kind,
            "items": run.items,
            "state": f.state,
            "rolled_back": f.state == "rolled_back",
            "error_code": f.code,
            "error_message": f.message,
            "reboot_required": reboot_required,
        }),
    )
    .await;
    Ok(())
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// See `Exec::host_changed`.
fn host_changed(steps: &[Step]) -> bool {
    steps.iter().any(|s| {
        s.key != "baseline"
            && match s.state.as_str() {
                "pending" | "skipped" | "cancelled" => false,
                "running" => step_flag(s, WROTE) == Some(true),
                _ => step_flag(s, WROTE) != Some(false),
            }
    })
}

fn step_flag(s: &Step, key: &str) -> Option<bool> {
    s.data.get(key).and_then(Value::as_bool)
}

/// What became of a resumed step's earlier apply command.
enum Settled {
    /// It started writing: re-attach, nothing is checked again.
    Wrote,
    /// It ended without being stopped by a resume: its outcome is the
    /// step's.
    Ended,
    /// None was sent, or it was stopped before writing: check, then send.
    None,
}

impl Exec<'_> {
    async fn log(&self, line: &str) {
        let stamp = now()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let _ = db::append_log(&self.state.pool, self.run.id, &format!("{stamp} {line}\n")).await;
    }

    async fn save_steps(&self) -> Result<(), JobError> {
        let v = serde_json::to_value(&self.steps).map_err(JobError::permanent)?;
        db::set_steps(&self.state.pool, self.run.id, &v).await?;
        Ok(())
    }

    async fn set_step(&mut self, i: usize, state: &str, detail: &str) -> Result<(), JobError> {
        if let Some(s) = self.steps.get_mut(i) {
            s.state = state.into();
            s.detail = detail.into();
            if state == "running" {
                s.started_at.get_or_insert_with(now);
            } else {
                s.finished_at = Some(now());
            }
        }
        self.save_steps().await
    }

    async fn cancelled(&self, ctx: &JobContext) -> Result<bool, JobError> {
        ctx.check_cancelled()?;
        Ok(db::cancel_requested(&self.state.pool, self.run.id).await?)
    }

    /// Dispatches (or re-attaches to) a command and waits for it.
    async fn command(
        &self,
        key: &str,
        cmd: &AgentCommand,
        deliver_within: Duration,
        timeout: Duration,
    ) -> Result<CommandOutcome, String> {
        let hub = hub(self.state).map_err(|e| e.to_string())?;
        let opts = DispatchOptions {
            deliver_within,
            timeout: Some(timeout),
            idempotency_key: Some(format!("hostupdate:{}:{key}", self.run.id)),
            requested_by: format!("host_update:{}", self.run.id),
        };
        let rec = hub
            .dispatch(self.server.id, cmd, &opts)
            .await
            .map_err(|e| e.to_string())?;
        // A package apply that started changing the host is never
        // interrupted by the agent (6 h past its timeout): it reports that
        // and this waits for its answer within `agent.write_hold` instead
        // of recording it failed while dpkg/rpm still runs (DS 7–8 N14).
        let out = hub
            .wait_write(rec.id, timeout + Duration::from_secs(60))
            .await
            .map_err(|e| e.to_string());
        // Copy the agent's output into the run log.
        if let Ok(logs) = kubeify_db::servers::command_logs(&self.state.pool, rec.id, 0).await {
            let mut text = String::new();
            for l in logs {
                text.push_str(&String::from_utf8_lossy(&l.data));
                if !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            if !text.is_empty() {
                let _ = db::append_log(&self.state.pool, self.run.id, &text).await;
            }
        }
        out
    }

    /// Waits until the agent is connected again.
    async fn wait_online(&self, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if let Ok(Some(s)) =
                kubeify_db::servers::get_server(&self.state.pool, self.server.id).await
                && s.status == ServerStatus::Online
            {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    /// A health report (waiting up to `wait` for `resources`).
    async fn health(
        &self,
        key: &str,
        resources: &[String],
        wait: Duration,
    ) -> Result<pb::HostHealth, String> {
        let cmd = AgentCommand::HostHealthCheck(Box::new(pb::HostHealthCheck {
            resource_ids: resources.to_vec(),
            wait: (!wait.is_zero()).then(|| proto_duration(wait)),
        }));
        let o = self
            .command(
                key,
                &cmd,
                Duration::from_secs(600),
                wait + Duration::from_secs(120),
            )
            .await?;
        match (o.state, o.output) {
            (CommandState::Succeeded, Some(CommandOutput::HostHealth(h))) => Ok(*h),
            (s, _) => Err(o.error_message.unwrap_or_else(|| {
                format!("The health check ended with this result: {}", s.as_str())
            })),
        }
    }

    fn all_running(&self) -> Vec<String> {
        self.plan
            .stop_order
            .iter()
            .map(|r| r.id.to_string())
            .collect()
    }

    /// The baseline step (taken once; reused after a resume). `Err`: no
    /// baseline could be taken — the run must stop before changing
    /// anything, because nothing could be verified against it.
    async fn baseline(&mut self) -> Result<Result<Baseline, Finish>, JobError> {
        let i = self.steps.iter().position(|s| s.key == "baseline");
        if let Some(i) = i
            && self.steps[i].state == "succeeded"
            && let Ok(b) = serde_json::from_value::<Baseline>(self.steps[i].data.clone())
        {
            return Ok(Ok(b));
        }
        // Every running resource on the server counts (also for items
        // that do not stop them: an OS update must not break them either).
        let resources: Vec<String> = super::plan::affected(self.state, self.server.id.as_uuid())
            .await
            .map_err(JobError::retryable)?
            .into_iter()
            .map(|r| r.id.to_string())
            .collect();
        let b = match self.health("baseline", &resources, Duration::ZERO).await {
            Ok(h) => Baseline::of(&h),
            Err(e) => {
                // Verifying against an empty baseline would detect no
                // regression at all: refuse to change anything instead.
                let msg = format!(
                    "The server didn’t answer the health check. Nothing changed. Details: {e}"
                );
                self.log(&msg).await;
                for s in &mut self.steps {
                    if s.key == "baseline" {
                        s.state = "failed".into();
                        s.detail.clone_from(&msg);
                        s.finished_at = Some(now());
                    } else if s.state == "pending" {
                        s.state = "skipped".into();
                        s.detail =
                            "Skipped because there’s no earlier health check to compare with."
                                .into();
                    }
                }
                self.save_steps().await?;
                return Ok(Err(Finish {
                    state: "failed",
                    code: Some("baseline_unavailable".into()),
                    message: Some(msg),
                }));
            }
        };
        if let Some(i) = i {
            self.steps[i].data = serde_json::to_value(&b).unwrap_or(Value::Null);
            let detail = format!(
                "Docker: {}, web router: {}, healthy apps and databases: {}",
                if b.docker { "running" } else { "not running" },
                if b.edge_serving {
                    "serving"
                } else {
                    "unavailable or missing"
                },
                b.healthy.len()
            );
            self.set_step(i, "succeeded", &detail).await?;
        }
        Ok(Ok(b))
    }

    /// Server-side verification after a change.
    async fn verify(&self, key: &str, b: &Baseline) -> Result<(), String> {
        if !self.wait_online(Duration::from_secs(600)).await {
            return Err("The server didn’t reconnect within 10 minutes.".into());
        }
        let resources: Vec<String> = b.healthy.iter().cloned().collect();
        let h = self
            .health(
                &format!("verify:{key}:{}", now().unix_timestamp()),
                &resources,
                Duration::from_secs(120),
            )
            .await?;
        let problems = b.regressions(&h);
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    /// Right before a reboot run's first change (Sol R1 #1): a window run
    /// whose window closed meanwhile is cancelled with the reason instead
    /// of going ahead. Once a step past the baseline started, nothing is
    /// re-checked: a change that began always finishes (n31 (6)).
    async fn recheck_before_change(&mut self) -> Result<Option<Finish>, JobError> {
        if self
            .steps
            .iter()
            .any(|s| s.key != "baseline" && s.state != "pending")
        {
            return Ok(None);
        }
        match self.revalidate().await? {
            Ok(_) => Ok(None),
            Err(f) => Ok(Some(f)),
        }
    }

    /// [`super::auto::revalidate`] now; a run that must not go ahead is
    /// cancelled with the reason ([`super::auto::invalidate`]).
    async fn revalidate(&mut self) -> Result<Result<super::auto::Decision, Finish>, JobError> {
        match super::auto::revalidate(self.state, &self.run, now())
            .await
            .map_err(JobError::retryable)?
        {
            super::auto::Revalidation::Go(d) => Ok(Ok(d)),
            super::auto::Revalidation::Stop(code, why) => {
                Ok(Err(self.invalidate(code, why).await?))
            }
        }
    }

    async fn invalidate(&mut self, code: &'static str, why: String) -> Result<Finish, JobError> {
        super::auto::invalidate(self.state, &self.run, &mut self.steps, code, &why)
            .await
            .map_err(JobError::retryable)?;
        Ok(Finish {
            state: "cancelled",
            code: Some(code.into()),
            message: Some(why),
        })
    }

    /// Whether the run changed the host already: a step past the baseline
    /// whose command started writing (`wrote`), or one that finished
    /// without saying it did not (steps of earlier releases count as
    /// changes).
    fn host_changed(&self) -> bool {
        host_changed(&self.steps)
    }

    fn set_data(&mut self, i: usize, key: &str, v: Value) {
        if let Some(s) = self.steps.get_mut(i) {
            let mut data = match &s.data {
                Value::Object(m) => m.clone(),
                _ => serde_json::Map::new(),
            };
            data.insert(key.into(), v);
            s.data = Value::Object(data);
        }
    }

    /// The apply command's key of step `i` (a new one per generation).
    fn apply_key(&self, i: usize, component: &str) -> String {
        match self
            .steps
            .get(i)
            .and_then(|s| s.data.get(GENERATION))
            .and_then(Value::as_u64)
            .unwrap_or(0)
        {
            0 => format!("apply:{component}"),
            g => format!("apply:{component}:{g}"),
        }
    }

    /// The decision once the host changed: no deadline (a change that
    /// began finishes), the runtime refusal from the policy now.
    async fn decision_after_change(&self) -> Result<super::auto::Decision, JobError> {
        let refuse_runtime = super::auto::is_automatic(&self.run)
            && !super::auto::effective_for(self.state, self.run.server_id, self.m.cluster_id)
                .await
                .map_err(JobError::retryable)?
                .include_docker;
        Ok(super::auto::Decision {
            refuse_runtime,
            write_deadline: None,
        })
    }

    /// Before item `i` starts: while the host is unchanged, the run is
    /// checked again and the decision goes into the command (Sol R1 #1,
    /// R2 #2). A package step resumed after an interruption first settles
    /// its earlier command.
    async fn before_item(
        &mut self,
        i: usize,
        item: &RunItem,
    ) -> Result<Result<super::auto::Decision, Finish>, JobError> {
        if self.host_changed() {
            return Ok(Ok(self.decision_after_change().await?));
        }
        let package = !matches!(item.component.as_str(), "k3s" | "traefik");
        if package && self.steps[i].state == "running" {
            match self.settle(i, &item.component).await? {
                Settled::Wrote => {
                    self.set_data(i, WROTE, Value::Bool(true));
                    self.save_steps().await?;
                    return Ok(Ok(self.decision_after_change().await?));
                }
                // Its outcome is the step's (re-attached by key).
                Settled::Ended => return Ok(Ok(super::auto::Decision::default())),
                Settled::None => {}
            }
        }
        self.revalidate().await
    }

    /// The earlier apply command of a resumed step `i`.
    async fn settle(&mut self, i: usize, component: &str) -> Result<Settled, JobError> {
        let key = format!(
            "hostupdate:{}:{}",
            self.run.id,
            self.apply_key(i, component)
        );
        let pool = &self.state.pool;
        let Some(id) = kubeify_db::servers::command_id_by_key(pool, self.server.id, &key).await?
        else {
            return Ok(Settled::None);
        };
        if kubeify_db::servers::write_started(pool, id)
            .await?
            .is_some()
        {
            return Ok(Settled::Wrote);
        }
        let rec = kubeify_db::servers::get_command(pool, id)
            .await?
            .ok_or_else(|| JobError::retryable("Kubeify couldn’t find the previous command."))?;
        if rec.state.is_terminal() && rec.cancel_requested_at.is_none() {
            return Ok(Settled::Ended);
        }
        if !rec.state.is_terminal() {
            // Pending, or running without a write: stop it, so what the
            // agent gets is decided now (and it cannot begin later).
            let hub = hub(self.state).map_err(JobError::retryable)?;
            hub.cancel(
                id,
                "Checked again after the main Kubeify server was interrupted.",
            )
            .await
            .map_err(JobError::retryable)?;
            let _ = hub.wait(id, Duration::from_secs(900)).await;
            if kubeify_db::servers::write_started(pool, id)
                .await?
                .is_some()
            {
                return Ok(Settled::Wrote);
            }
            let rec = kubeify_db::servers::get_command(pool, id)
                .await?
                .ok_or_else(|| {
                    JobError::retryable("Kubeify couldn’t find the previous command.")
                })?;
            if !rec.state.is_terminal() {
                return Err(JobError::retryable(
                    "The server hasn’t confirmed whether the interrupted update started.",
                ));
            }
        }
        // Stopped before it wrote: the next dispatch is a new command.
        let g = self.steps[i]
            .data
            .get(GENERATION)
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.set_data(i, GENERATION, Value::from(g + 1));
        self.save_steps().await?;
        self.log(
            "The interrupted update hadn’t made changes. Kubeify will check again before starting.",
        )
        .await;
        Ok(Settled::None)
    }

    async fn update(&mut self, ctx: &JobContext) -> Result<Finish, JobError> {
        let b = match self.baseline().await? {
            Ok(b) => b,
            Err(f) => return Ok(f),
        };
        let mut final_state = "succeeded";
        let mut error: Option<(String, String)> = None;
        let items = self.items.clone();
        for item in &items {
            let Some(i) = self.steps.iter().position(|s| s.key == item.component) else {
                continue;
            };
            if matches!(
                self.steps[i].state.as_str(),
                "succeeded" | "skipped" | "rolled_back" | "failed"
            ) {
                if self.steps[i].state == "failed" || self.steps[i].state == "rolled_back" {
                    final_state = if self.steps[i].state == "rolled_back" {
                        "rolled_back"
                    } else {
                        "failed"
                    };
                    error = Some(("item_failed".into(), self.steps[i].detail.clone()));
                    break;
                }
                continue;
            }
            if self.cancelled(ctx).await? {
                return Ok(self.cancel_rest().await);
            }
            let decision = match self.before_item(i, item).await? {
                Ok(d) => d,
                Err(f) => return Ok(f),
            };
            let package = !matches!(item.component.as_str(), "k3s" | "traefik");
            if !package {
                // These change the host as soon as they start.
                self.set_data(i, WROTE, Value::Bool(true));
            }
            self.set_step(i, "running", "").await?;
            self.log(&format!("{}: starting", item.label)).await;
            let outcome = match item.component.as_str() {
                "k3s" => self.k3s(item, ctx).await,
                "traefik" => self.traefik(item, &b).await,
                _ => self.packages(i, item, &b, decision).await,
            };
            match outcome {
                Outcome::Done(d) => {
                    self.log(&format!("{}: {d}", item.label)).await;
                    self.set_step(i, "succeeded", &d).await?;
                }
                Outcome::Skipped(d) => {
                    self.log(&format!("{}: skipped: {d}", item.label)).await;
                    self.set_step(i, "skipped", &d).await?;
                }
                Outcome::RolledBack(d) => {
                    self.log(&format!("{} rolled back. {d}", item.label)).await;
                    self.set_step(i, "rolled_back", &d).await?;
                    final_state = "rolled_back";
                    error = Some(("update_rolled_back".into(), format!("{}: {d}", item.label)));
                    break;
                }
                Outcome::Failed(d, code) => {
                    self.log(&format!("{}: failed: {d}", item.label)).await;
                    self.set_step(i, "failed", &d).await?;
                    final_state = "failed";
                    error = Some((code.into(), format!("{}: {d}", item.label)));
                    break;
                }
                Outcome::Invalidated(code, why) => {
                    self.log(&format!("{}: {why}", item.label)).await;
                    return self.invalidate(code, why).await;
                }
            }
        }
        if final_state != "succeeded" {
            // Items after a failure do not run.
            for s in &mut self.steps {
                if s.state == "pending" {
                    s.state = "skipped".into();
                    s.detail = "Skipped because an earlier step failed.".into();
                }
            }
            self.save_steps().await?;
        }
        Ok(Finish {
            state: final_state,
            code: error.as_ref().map(|e| e.0.clone()),
            message: error.map(|e| e.1),
        })
    }

    async fn cancel_rest(&mut self) -> Finish {
        for s in &mut self.steps {
            if s.state == "pending" {
                s.state = "cancelled".into();
            }
        }
        let _ = self.save_steps().await;
        self.log("cancelled").await;
        Finish {
            state: "cancelled",
            code: Some("cancelled".into()),
            message: Some("Cancelled before the remaining updates.".into()),
        }
    }

    /// Records the changes of a package step in its data on first sight
    /// and returns them; later attempts (nothing left to change) get the
    /// recorded originals back.
    async fn remember_changes(
        &mut self,
        key: &str,
        changes: Vec<pb::PackageChange>,
    ) -> Vec<pb::PackageChange> {
        let Some(i) = self.steps.iter().position(|s| s.key == key) else {
            return changes;
        };
        let recorded: Vec<RecordedChange> = self.steps[i]
            .data
            .get("changes")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if !recorded.is_empty() {
            return merge_recorded(&recorded, changes);
        }
        if !changes.is_empty() {
            let rec: Vec<RecordedChange> = changes
                .iter()
                .map(|c| RecordedChange {
                    name: c.name.clone(),
                    arch: c.arch.clone(),
                    from: c.from_version.clone(),
                    to: c.to_version.clone(),
                    rollback_available: c.rollback_available,
                })
                .collect();
            let mut data = match &self.steps[i].data {
                Value::Object(m) => m.clone(),
                _ => serde_json::Map::new(),
            };
            data.insert(
                "changes".into(),
                serde_json::to_value(&rec).unwrap_or(Value::Null),
            );
            self.steps[i].data = Value::Object(data);
            let _ = self.save_steps().await;
        }
        changes
    }

    /// A package item: apply (agent drains, verifies locally and rolls
    /// back by itself), then verify from here; roll back on regressions.
    async fn packages(
        &mut self,
        i: usize,
        item: &RunItem,
        b: &Baseline,
        decision: super::auto::Decision,
    ) -> Outcome {
        if item.packages.is_empty() {
            return Outcome::Skipped("No packages selected.".into());
        }
        let docker = matches!(item.component.as_str(), "docker" | "containerd");
        let drain: Vec<String> = if docker {
            self.all_running()
        } else {
            Vec::new()
        };
        // Another item can still pull the Engine or runtime in as a
        // dependency (Sol R1 #2): the agent checks the resolved transaction
        // and then drains these first (or refuses, for an automatic run
        // without the Docker opt-in).
        let runtime_drain: Vec<String> = if docker {
            Vec::new()
        } else {
            match super::plan::affected(self.state, self.server.id.as_uuid()).await {
                Ok(r) => r.into_iter().map(|r| r.id.to_string()).collect(),
                Err(e) => {
                    return Outcome::Failed(
                        format!(
                            "Kubeify couldn’t list the apps and databases on this server. Nothing changed. Details: {e}"
                        ),
                        "plan_failed",
                    );
                }
            }
        };
        let targets: Vec<pb::host_update_apply::Target> = item
            .packages
            .iter()
            .map(|p| pb::host_update_apply::Target {
                name: p.name.clone(),
                version: p.to.clone(),
            })
            .collect();
        let cmd = AgentCommand::HostUpdateApply(Box::new(pb::HostUpdateApply {
            packages: targets,
            allow_downgrade: false,
            drain_resource_ids: drain.clone(),
            rollback_on_failure: true,
            run_id: self.run.id.to_string(),
            verify_docker: docker,
            refuse_runtime_changes: decision.refuse_runtime,
            runtime_drain_resource_ids: runtime_drain.clone(),
            write_deadline: decision.write_deadline.map(|t| prost_types::Timestamp {
                seconds: t.unix_timestamp(),
                nanos: 0,
            }),
            // Automatic runs never remove a package (Sol R3 B2); a person's
            // run removes one only with a saved package file of it.
            refuse_removals: super::auto::is_automatic(&self.run),
            restore: Vec::new(),
        }));
        if let Some(t) = decision.write_deadline {
            self.log(&format!(
                "{}: No changes will start after the maintenance window ends at {}.",
                item.label,
                t.format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default()
            ))
            .await;
        }
        if decision.refuse_runtime {
            self.log(&format!(
                "{}: Automatic updates exclude Docker and the software that runs apps.",
                item.label
            ))
            .await;
        }
        let key = self.apply_key(i, &item.component);
        let o = match self
            .command(
                &key,
                &cmd,
                Duration::from_secs(900),
                Duration::from_secs(2 * 3600),
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return Outcome::Failed(e, "agent_unavailable"),
        };
        // Whether the agent began changing the host (a step resumed later
        // must not be checked again or sent anew once it did).
        let wrote = matches!(
            kubeify_db::servers::write_started(&self.state.pool, o.id).await,
            Ok(Some(_))
        );
        let applied = match &o.output {
            Some(CommandOutput::HostUpdateApplied(a)) => Some((**a).clone()),
            _ => None,
        };
        if let Some(a) = &applied {
            self.reboot_required |= a.reboot_required;
        }
        let changes: Vec<pb::PackageChange> = applied
            .as_ref()
            .map(|a| a.changes.clone())
            .unwrap_or_default();
        // The original versions are kept in the step (DS F4): an apply
        // resumed after a control-plane restart must still roll back to
        // them, even if that attempt saw nothing left to change.
        let changes = self.remember_changes(&item.component, changes).await;
        self.set_data(i, WROTE, Value::Bool(wrote || !changes.is_empty()));
        if o.error_code.as_deref() == Some("window_closed") && !wrote && changes.is_empty() {
            return Outcome::Invalidated(
                "window_closed",
                "The maintenance window ended before the update started. Nothing changed.".into(),
            );
        }
        let summary = if changes.is_empty() {
            "Nothing changed.".to_owned()
        } else {
            changes
                .iter()
                .map(|c| {
                    if c.to_version.is_empty() {
                        format!("{} {} removed", c.name, c.from_version)
                    } else if c.from_version.is_empty() {
                        format!("{} {} installed", c.name, c.to_version)
                    } else {
                        format!("{} {} → {}", c.name, c.from_version, c.to_version)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        if o.state != CommandState::Succeeded {
            let msg = o.error_message.clone().unwrap_or_else(|| {
                format!("The update ended with this result: {}", o.state.as_str())
            });
            return match &applied {
                Some(a) if a.rolled_back => Outcome::RolledBack(format!(
                    "The update failed. Kubeify restored the previous versions. Details: {msg}"
                )),
                // Not every package is back (verified by the agent).
                Some(a) if !a.rollback_incomplete.is_empty() => Outcome::Failed(
                    format!(
                        "The update failed and Kubeify couldn’t finish rolling back. Changes still in place: {}. Update details: {msg}",
                        a.rollback_incomplete.join("; ")
                    ),
                    "rollback_incomplete",
                ),
                Some(a) if !a.rollback_error.is_empty() => Outcome::Failed(
                    format!(
                        "The update and rollback both failed. Update details: {msg}\nRollback details: {}",
                        a.rollback_error
                    ),
                    "rollback_failed",
                ),
                _ => Outcome::Failed(msg, "update_failed"),
            };
        }
        // Verify from the control plane.
        match self.verify(&item.component, b).await {
            Ok(()) => Outcome::Done(summary),
            Err(problem) if changes.is_empty() => Outcome::Failed(
                format!("The health check failed. Nothing changed. Details: {problem}"),
                "verification_failed",
            ),
            Err(problem) => {
                self.log(&format!(
                    "{}: The health check failed. Kubeify is restoring the previous versions. Details: {problem}",
                    item.label
                ))
                .await;
                let back = AgentCommand::HostUpdateApply(Box::new(pb::HostUpdateApply {
                    // For an agent before exact restores: the versions by
                    // name (it cannot remove a new package).
                    packages: changes
                        .iter()
                        .filter(|c| !c.from_version.is_empty())
                        .map(|c| pb::host_update_apply::Target {
                            name: c.name.clone(),
                            version: c.from_version.clone(),
                        })
                        .collect(),
                    // Every changed package back in its earlier state, by
                    // package and architecture: missing ones reinstalled,
                    // new ones removed (Sol R3 B2).
                    restore: changes
                        .iter()
                        .map(|c| pb::PackageState {
                            name: c.name.clone(),
                            arch: c.arch.clone(),
                            version: c.from_version.clone(),
                            updated_version: c.to_version.clone(),
                        })
                        .collect(),
                    refuse_removals: false,
                    allow_downgrade: true,
                    drain_resource_ids: drain,
                    rollback_on_failure: false,
                    run_id: self.run.id.to_string(),
                    verify_docker: docker,
                    refuse_runtime_changes: false,
                    runtime_drain_resource_ids: runtime_drain,
                    write_deadline: None,
                }));
                match self
                    .command(
                        &format!("rollback:{}", item.component),
                        &back,
                        Duration::from_secs(900),
                        Duration::from_secs(2 * 3600),
                    )
                    .await
                {
                    Ok(o) if o.state == CommandState::Succeeded => Outcome::RolledBack(format!(
                        "The health check failed. Kubeify restored the previous versions. Details: {problem}"
                    )),
                    Ok(o) if o.error_code.as_deref() == Some("rollback_incomplete") => {
                        Outcome::Failed(
                            format!(
                                "Kubeify couldn’t finish rolling back. Health check: {problem}\nRollback details: {}",
                                o.error_message.unwrap_or_default()
                            ),
                            "rollback_incomplete",
                        )
                    }
                    Ok(o) => Outcome::Failed(
                        format!(
                            "Kubeify couldn’t restore the previous versions. Health check: {problem}\nRollback details: {}",
                            o.error_message.unwrap_or_default()
                        ),
                        "rollback_failed",
                    ),
                    Err(e) => Outcome::Failed(
                        format!(
                            "Kubeify couldn’t restore the previous versions. Health check: {problem}\nRollback details: {e}"
                        ),
                        "rollback_failed",
                    ),
                }
            }
        }
    }

    /// k3s: the cluster's node-by-node upgrade (Phase 6 primitive).
    async fn k3s(&mut self, item: &RunItem, ctx: &JobContext) -> Outcome {
        let (Some(cluster), true) = (self.m.cluster_id, self.m.provisioned) else {
            return Outcome::Skipped(
                "This server doesn’t belong to a cluster set up by Kubeify.".into(),
            );
        };
        let Some(target) = item.to.clone() else {
            return Outcome::Skipped("Choose a version to install.".into());
        };
        let op = match self.run.cluster_operation_id {
            Some(op) => op,
            None => {
                match crate::clusters::upgrade::start(
                    self.state,
                    ClusterId::from_uuid(cluster),
                    &target,
                    false,
                    self.run.requested_by.map(UserId::from_uuid),
                )
                .await
                {
                    Ok((op, steps)) => {
                        let op = op.as_uuid();
                        let _ = db::set_cluster_operation(&self.state.pool, self.run.id, op).await;
                        self.run.cluster_operation_id = Some(op);
                        self.log(&format!(
                            "Started the cluster upgrade to {target}. Server updates planned: {}.",
                            steps.len()
                        ))
                        .await;
                        op
                    }
                    Err(e) => return Outcome::Failed(e.to_string(), "cluster_upgrade_refused"),
                }
            }
        };
        loop {
            match kubeify_db::clusters::get_operation(
                &self.state.pool,
                ClusterOperationId::from_uuid(op),
            )
            .await
            {
                Ok(Some(o)) => match o.state.as_str() {
                    "succeeded" => {
                        return Outcome::Done(format!("Upgraded the cluster to {target}."));
                    }
                    "failed" | "cancelled" => {
                        return Outcome::Failed(
                            format!(
                                "Cluster upgrade {}. Kubeify restores the previous k3s version on any server that fails. See cluster operations for details. {}",
                                o.state,
                                o.error.unwrap_or_default()
                            ),
                            "cluster_upgrade_failed",
                        );
                    }
                    _ => {}
                },
                Ok(None) => {
                    return Outcome::Failed(
                        "Kubeify couldn’t find this cluster upgrade.".into(),
                        "cluster_upgrade_failed",
                    );
                }
                Err(e) => tracing::warn!(error = %e, "cannot read the cluster operation"),
            }
            if ctx.is_cancelled() {
                return Outcome::Failed("the job was interrupted".into(), "cancelled");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    /// Traefik: push the routing again so the edge converges to the pinned
    /// image, then verify it serves.
    async fn traefik(&mut self, item: &RunItem, b: &Baseline) -> Outcome {
        let target = &self.state.config.deploy.edge_image;
        if item.to.as_ref() != Some(target) {
            return Outcome::Failed(
                "The selected web router version changed. Check for updates again.".into(),
                "edge_target_changed",
            );
        }
        if let Err(e) = crate::routing::repush(self.state, self.server.id).await {
            return Outcome::Failed(e.to_string(), "edge_update_failed");
        }
        match self.verify("traefik", b).await {
            // A healthy old edge can still be serving, e.g. if the agent
            // ignored a stale routing revision. Verify the image itself.
            Ok(()) => {
                match super::scan::detect(self.state, &self.server, false, "host_update:verify")
                    .await
                {
                    Ok(report)
                        if super::items::matches_image(
                            &report.edge_image,
                            &report.edge_repo_digests,
                            target,
                        ) =>
                    {
                        Outcome::Done("The web router is running the selected version.".into())
                    }
                    Ok(_) => Outcome::Failed(
                        "The web router didn’t switch to the selected version.".into(),
                        "edge_update_failed",
                    ),
                    Err(e) => Outcome::Failed(e.to_string(), "edge_update_failed"),
                }
            }
            Err(problem) => Outcome::Failed(
                format!(
                    "The health check failed. This version of Kubeify requires this web router, so you can’t roll it back. Check the server’s web traffic settings. Details: {problem}"
                ),
                "edge_update_failed",
            ),
        }
    }

    // ------------------------------------------------------------ reboot

    async fn reboot(&mut self, ctx: &JobContext) -> Result<Finish, JobError> {
        let b = match self.baseline().await? {
            Ok(b) => b,
            Err(f) => return Ok(f),
        };
        if let Some(f) = self.recheck_before_change().await? {
            return Ok(f);
        }
        let stop: Vec<String> = self.all_running();
        let start: Vec<String> = starts(&self.plan);
        let keys: Vec<String> = self.steps.iter().map(|s| s.key.clone()).collect();
        for (i, key) in keys.iter().enumerate() {
            if key == "baseline" || matches!(self.steps[i].state.as_str(), "succeeded" | "skipped")
            {
                continue;
            }
            // Cancellation only before the reboot itself.
            let before_reboot = matches!(key.as_str(), "cordon" | "drain" | "reboot");
            if before_reboot && self.cancelled(ctx).await? {
                self.undo_drain(&start).await;
                return Ok(self.cancel_rest().await);
            }
            self.set_step(i, "running", "").await?;
            let r: Result<String, String> = match key.as_str() {
                "cordon" => self.cordon(true, ctx).await,
                "drain" => self.stop_workloads(&stop).await,
                "reboot" => self.send_reboot(i).await,
                "back" => self.wait_back(i).await,
                "start" => self.start_workloads(&start).await,
                "uncordon" => self.cordon(false, ctx).await,
                "verify" => self
                    .verify(
                        "reboot",
                        &Baseline {
                            boot_id: String::new(),
                            ..b.clone()
                        },
                    )
                    .await
                    .map(|()| "healthy".to_owned()),
                _ => Ok(String::new()),
            };
            match r {
                Ok(d) => {
                    self.log(&format!("{}: {d}", self.steps[i].title)).await;
                    self.set_step(i, "succeeded", &d).await?;
                }
                Err(e) => {
                    self.log(&format!("{}: failed: {e}", self.steps[i].title))
                        .await;
                    self.set_step(i, "failed", &e).await?;
                    // Before the reboot: bring everything back.
                    if before_reboot {
                        self.undo_drain(&start).await;
                    }
                    for s in &mut self.steps {
                        if s.state == "pending" {
                            s.state = "skipped".into();
                        }
                    }
                    self.save_steps().await?;
                    return Ok(Finish {
                        state: "failed",
                        code: Some("reboot_failed".into()),
                        message: Some(format!("{}: {e}", self.steps[i].title)),
                    });
                }
            }
        }
        self.reboot_required = false;
        Ok(Finish {
            state: "succeeded",
            code: None,
            message: None,
        })
    }

    async fn undo_drain(&mut self, start: &[String]) {
        if self.steps.iter().any(|s| {
            s.key == "drain" && matches!(s.state.as_str(), "succeeded" | "failed" | "running")
        }) {
            let _ = self.start_workloads(start).await;
        }
        if self
            .steps
            .iter()
            .any(|s| s.key == "cordon" && s.state != "pending")
        {
            self.log("Allowing new apps on this server again.").await;
            let token = tokio_util::sync::CancellationToken::new();
            let _ = self.cordon_with(false, &token).await;
        }
    }

    async fn cordon(&self, on: bool, ctx: &JobContext) -> Result<String, String> {
        self.cordon_with(on, &ctx.cancellation_token()).await
    }

    async fn cordon_with(
        &self,
        on: bool,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<String, String> {
        let (Some(cluster), Some(node)) = (self.m.cluster_id, self.m.node_name.clone()) else {
            return Ok("This server isn’t in a cluster.".into());
        };
        let client = crate::kube_access::client(self.state, ClusterId::from_uuid(cluster))
            .await
            .map_err(|e| e.to_string())?;
        if on {
            let pool = self.state.pool.clone();
            let run = self.run.id;
            let report = move |m: String| {
                let pool = pool.clone();
                tokio::spawn(async move {
                    let _ = db::append_log(&pool, run, &format!("{m}\n")).await;
                });
            };
            crate::clusters::nodes::drain(
                &client,
                &node,
                false,
                Duration::from_secs(900),
                cancel,
                &report,
            )
            .await
            .map(|p| format!("Moved apps off {node}. Copies removed: {}.", p.evict.len()))
        } else {
            crate::clusters::nodes::set_unschedulable(&client, &node, false)
                .await
                .map_err(|e| format!("Kubeify couldn’t allow new apps on {node}. Details: {e}"))?;
            Ok(format!("{node} uncordoned"))
        }
    }

    async fn stop_workloads(&self, stop: &[String]) -> Result<String, String> {
        if stop.is_empty() {
            return Ok("No apps or databases to stop.".into());
        }
        let cmd = AgentCommand::HostWorkloads(Box::new(pb::HostWorkloads {
            action: pb::host_workloads::Action::Stop.into(),
            resource_ids: stop.to_vec(),
            wait: None,
        }));
        let o = self
            .command(
                "drain",
                &cmd,
                Duration::from_secs(300),
                Duration::from_secs(900),
            )
            .await?;
        if o.state == CommandState::Succeeded {
            Ok(format!("{} resource(s) stopped", stop.len()))
        } else {
            Err(o
                .error_message
                .unwrap_or_else(|| "Kubeify couldn’t stop all apps and databases.".into()))
        }
    }

    async fn start_workloads(&self, start: &[String]) -> Result<String, String> {
        if start.is_empty() {
            return Ok("No apps or databases to start.".into());
        }
        let cmd = AgentCommand::HostWorkloads(Box::new(pb::HostWorkloads {
            action: pb::host_workloads::Action::Start.into(),
            resource_ids: start.to_vec(),
            wait: Some(proto_duration(Duration::from_secs(180))),
        }));
        let o = self
            .command(
                "start",
                &cmd,
                Duration::from_secs(900),
                Duration::from_secs(3600),
            )
            .await?;
        match (o.state, o.output) {
            (CommandState::Succeeded, Some(CommandOutput::HostHealth(h))) => {
                let bad: Vec<String> = h
                    .workloads
                    .iter()
                    .filter(|w| !matches!(w.state.as_str(), "running" | "healthy"))
                    .map(|w| format!("{} ({})", w.container, w.state))
                    .collect();
                if bad.is_empty() {
                    Ok(format!("{} resource(s) started", start.len()))
                } else {
                    Err(format!(
                        "Still unhealthy after starting: {}",
                        bad.join(", ")
                    ))
                }
            }
            (s, _) => Err(o.error_message.unwrap_or_else(|| {
                format!(
                    "Starting apps and databases ended with this result: {}",
                    s.as_str()
                )
            })),
        }
    }

    async fn send_reboot(&mut self, i: usize) -> Result<String, String> {
        let cmd = AgentCommand::HostReboot(Box::new(pb::HostReboot {
            run_id: self.run.id.to_string(),
            delay: Some(proto_duration(Duration::from_secs(10))),
        }));
        let o = self
            .command(
                "reboot",
                &cmd,
                Duration::from_secs(120),
                Duration::from_secs(300),
            )
            .await?;
        match (o.state, o.output) {
            (CommandState::Succeeded, Some(CommandOutput::HostReboot(r))) => {
                self.steps[i].data = json!({ "boot_id": r.boot_id });
                Ok("Restart scheduled.".into())
            }
            (s, _) => Err(o.error_message.unwrap_or_else(|| {
                format!("The restart command ended with this result: {}", s.as_str())
            })),
        }
    }

    async fn wait_back(&mut self, _i: usize) -> Result<String, String> {
        let before = self
            .steps
            .iter()
            .find(|s| s.key == "reboot")
            .and_then(|s| s.data.get("boot_id"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25 * 60);
        // Give the host time to go down.
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut n = 0u32;
        loop {
            n += 1;
            if self.wait_online(Duration::from_secs(30)).await
                && let Ok(h) = self
                    .health(
                        &format!("back:{n}:{}", now().unix_timestamp()),
                        &[],
                        Duration::ZERO,
                    )
                    .await
                && !h.boot_id.is_empty()
                && h.boot_id != before
            {
                return Ok(format!(
                    "Server restarted with kernel {}.",
                    h.running_kernel
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("The server didn’t reconnect within 25 minutes.".into());
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(name: &str, from: &str, to: &str) -> pb::PackageChange {
        pb::PackageChange {
            name: name.into(),
            arch: String::new(),
            from_version: from.into(),
            to_version: to.into(),
            rollback_available: false,
        }
    }

    /// Sol R2 #2: a step marked running is not a change that began; only
    /// a command that started writing (or a finished step that did not
    /// record otherwise) is.
    #[test]
    fn running_is_not_writing() {
        let step = |key: &str, state: &str, data: Value| Step {
            state: state.into(),
            data,
            ..Step::new(key, key)
        };
        let base = step("baseline", "succeeded", Value::Null);
        assert!(!host_changed(&[
            base.clone(),
            step("os", "pending", Value::Null)
        ]));
        assert!(!host_changed(&[
            base.clone(),
            step("os", "running", Value::Null)
        ]));
        assert!(!host_changed(&[
            base.clone(),
            step("os", "running", json!({"wrote": false}))
        ]));
        assert!(host_changed(&[
            base.clone(),
            step("os", "running", json!({"wrote": true}))
        ]));
        // Finished without writing (nothing to install): still unchanged.
        assert!(!host_changed(&[
            base.clone(),
            step("os", "succeeded", json!({"wrote": false})),
            step("kernel", "pending", Value::Null),
        ]));
        // A finished step of an earlier release counts as a change.
        assert!(host_changed(&[
            base.clone(),
            step("os", "succeeded", Value::Null)
        ]));
        assert!(!host_changed(&[base, step("os", "skipped", Value::Null)]));
    }

    /// Council R1 (DS F4): a resumed package step rolls back to the
    /// versions recorded by its first attempt, even when the agent sees
    /// nothing left to change (or reports the new version as "before").
    #[test]
    fn resumed_steps_keep_the_recorded_originals() {
        let recorded = vec![RecordedChange {
            name: "docker-ce".into(),
            arch: String::new(),
            from: "29.0".into(),
            to: "29.1".into(),
            rollback_available: true,
        }];
        let out = merge_recorded(&recorded, Vec::new());
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0].from_version.as_str(), out[0].to_version.as_str()),
            ("29.0", "29.1")
        );
        assert!(out[0].rollback_available);
        let out = merge_recorded(
            &recorded,
            vec![
                change("docker-ce", "29.1", "29.1"),
                change("containerd.io", "2.1", "2.2"),
            ],
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].from_version, "29.0");
        assert_eq!(out[1].name, "containerd.io");
    }

    /// Sol R4 K3: an install-only kernel has one row per version added or
    /// removed; a resumed step keeps both, matched per version.
    #[test]
    fn install_only_rows_merge_per_version() {
        let rec = |from: &str, to: &str| RecordedChange {
            name: "kernel-core".into(),
            arch: String::new(),
            from: from.into(),
            to: to.into(),
            rollback_available: !from.is_empty(),
        };
        let recorded = vec![rec("1.el9", ""), rec("", "4.el9")];
        let out = merge_recorded(
            &recorded,
            vec![
                change("kernel-core", "1.el9", ""),
                change("kernel-core", "", "4.el9"),
            ],
        );
        assert_eq!(
            out.iter()
                .map(|c| (c.from_version.as_str(), c.to_version.as_str()))
                .collect::<Vec<_>>(),
            vec![("1.el9", ""), ("", "4.el9")]
        );
        assert!(out[0].rollback_available);
    }
}
