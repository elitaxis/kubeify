//! The rolling update job (`self_update.run`): durable and resumable. Each
//! step's state is in `self_update_steps`; a job interrupted by the very
//! instance it replaces is released back to the queue and resumes on the
//! next instance (normally the new release), re-reading the steps.
//!
//! Update runs: `preflight` → `control_plane:<server>` for each
//! control-plane host, one at a time → `contract` → `agents`.
//! Rollback runs: `rollback:<server>` for each host. Agent runs: `agents`.

use std::time::{Duration, Instant};

use kubeify_core::{Error, ServerId};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::self_update as db;
use kubeify_db::servers::{self as servers_db, ServerStatus};
use kubeify_db::{DbError, MigrationScope};
use kubeify_proto::agent::v1 as pb;
use kubeify_release::update::{
    self, AgentPolicy, AgentTarget, BatchVerdict, HealthVerdict, HostHealth, Step,
};
use semver::Version;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{current_version, discovery, plan, source_url};
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, AuditTarget};
use crate::state::AppState;

/// Poll interval of host updates and agent reconnects.
const POLL: Duration = Duration::from_secs(5);

/// Runs one self-update run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfUpdateJob {
    /// The `self_update_runs` row.
    pub run_id: Uuid,
}

impl Job for SelfUpdateJob {
    const KIND: &'static str = "self_update.run";
    // Resumable; retries cover database blips and "waiting for an instance
    // on the new release".
    const MAX_ATTEMPTS: u32 = 60;
}

/// Handler of [`SelfUpdateJob`].
#[derive(Debug, Clone)]
pub struct SelfUpdateHandler {
    /// Server state.
    pub state: AppState,
}

impl JobHandler for SelfUpdateHandler {
    type Job = SelfUpdateJob;

    async fn handle(&self, job: SelfUpdateJob, ctx: JobContext) -> Result<(), JobError> {
        drive(&self.state, job.run_id, &ctx).await
    }
}

fn target(id: Uuid) -> AuditTarget {
    AuditTarget::instance("self_update_run", Some(id.to_string()), id.to_string())
}

// ------------------------------------------------------------ starting

/// What a caller asks for.
#[derive(Debug, Clone, Default)]
pub struct StartRequest {
    /// Target version (update runs).
    pub version: String,
    /// `manual`, `auto`, `cli`.
    pub trigger: &'static str,
    /// Requester.
    pub requested_by: Option<Uuid>,
    /// Start although the self-backup is too old (audited).
    pub backup_override_reason: Option<String>,
}

fn steps_for(kind: &str, hosts: &[(Uuid, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match kind {
        "update" => {
            out.push((
                Step::Preflight.key().to_owned(),
                Step::Preflight.title().to_owned(),
            ));
            for (id, name) in hosts {
                out.push((
                    format!("control_plane:{id}"),
                    format!("Update the main Kubeify server {name}"),
                ));
            }
            out.push((
                Step::Contract.key().to_owned(),
                Step::Contract.title().to_owned(),
            ));
            out.push((
                Step::Agents.key().to_owned(),
                Step::Agents.title().to_owned(),
            ));
        }
        "rollback" => {
            for (id, name) in hosts {
                out.push((format!("rollback:{id}"), format!("Roll back: {name}")));
            }
        }
        _ => out.push((
            Step::Agents.key().to_owned(),
            Step::Agents.title().to_owned(),
        )),
    }
    out
}

async fn enqueue(
    pool: &kubeify_db::PgPool,
    run: &db::NewRun<'_>,
    steps: &[(String, String)],
) -> Result<Uuid, Error> {
    let queue = kubeify_db::queue::JobQueue::new(pool.clone());
    let mut tx = pool.begin().await.map_err(DbError::from)?;
    // Runs that replace control-plane hosts never overlap a `kubeify
    // update` on a host (same advisory lock as its lease).
    if run.kind != "agents" {
        db::lock_replacement(&mut tx).await?;
        if let Some(l) = db::replacement_lease(&mut *tx).await? {
            return Err(Error::Conflict(format!(
                "Wait for `kubeify update` on {} to finish replacing the server (reserved until {}).",
                l.holder, l.expires_at
            )));
        }
        // Under the lock that making something Tailscale only takes
        // (`tailscale::check_no_replacement`): none slips in after the check.
        if run.kind == "rollback"
            && let Some(why) = crate::tailscale::refuses_rollback(&mut tx, run.to_version).await?
        {
            return Err(Error::PreconditionFailed(why));
        }
    }
    if !db::insert_run(&mut tx, run).await? {
        let active = db::active_run(&mut *tx).await?;
        return Err(Error::Conflict(format!(
            "Wait for the current update to finish{}.",
            active
                .map(|r| format!(" ({} → {}, {})", r.from_version, r.to_version, r.state))
                .unwrap_or_default()
        )));
    }
    db::insert_steps(&mut tx, run.id, steps).await?;
    let job = queue
        .enqueue_in(
            &mut tx,
            &SelfUpdateJob { run_id: run.id },
            EnqueueOptions::new().idempotency_key(format!("self-update:{}", run.id)),
        )
        .await?;
    db::set_job(&mut *tx, run.id, job.id().as_uuid()).await?;
    crate::audit::record_system(
        &mut tx,
        AuditEntry::new(format!("self_update.{}_started", run.kind), target(run.id)).metadata(
            serde_json::json!({
                "from_version": run.from_version,
                "to_version": run.to_version,
                "trigger": run.trigger,
                "requested_by": run.requested_by,
                "backup_override_reason": run.backup_override_reason,
            }),
        ),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(run.id)
}

/// Starts an update to a stored, verified release.
pub async fn start_update(state: &AppState, req: StartRequest) -> Result<Uuid, Error> {
    let (m, _) = discovery::verified_release(state, &req.version).await?;
    let p = plan::build(state, &m).await?;
    if let Some(b) = p.blockers.first() {
        return Err(Error::PreconditionFailed(b.clone()));
    }
    if p.backup.required && !p.backup.fresh && req.trigger == "manual" {
        let reason = req
            .backup_override_reason
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty());
        if reason.is_none() {
            return Err(Error::PreconditionFailed(format!(
                "Kubeify hasn’t completed a backup in the last {} hours. Take one first or give a reason to update without it.",
                p.backup.max_age_hours
            )));
        }
    }
    let hosts: Vec<(Uuid, String)> = p
        .control_plane
        .iter()
        .map(|h| (h.server_id, h.name.clone()))
        .collect();
    let plan_json = serde_json::to_value(&p).unwrap_or_default();
    let id = Uuid::now_v7();
    let from = current_version().to_string();
    enqueue(
        &state.pool,
        &db::NewRun {
            id,
            kind: "update",
            from_version: &from,
            to_version: &req.version,
            trigger: req.trigger,
            requested_by: req.requested_by,
            backup_override_reason: req.backup_override_reason.as_deref(),
            plan: &plan_json,
        },
        &steps_for("update", &hosts),
    )
    .await
}

/// The release a rollback returns to (the newest successful update's
/// source), and why it is not possible if it is not.
pub async fn rollback_target(state: &AppState) -> Result<Result<String, String>, Error> {
    let Some(last) = db::last_succeeded_update(&state.pool).await? else {
        return Ok(Err("This Kubeify hasn’t completed an update yet.".into()));
    };
    if last.kind != "update" {
        return Ok(Err(format!(
            "The last rollback already restored version {}.",
            last.to_version
        )));
    }
    if last.to_version != current_version().to_string() {
        return Ok(Err(format!(
            "This Kubeify runs version {}. To roll back, it must still be running the last update ({}).",
            current_version(),
            last.to_version
        )));
    }
    if let Some(at) = last.contract_applied_at {
        return Ok(Err(format!(
            "Version {} changed the database at {at}. It no longer supports version {}, so you can’t roll back. Restore a backup of Kubeify instead.",
            last.to_version, last.from_version
        )));
    }
    let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
    if let Some(why) = crate::tailscale::refuses_rollback(&mut conn, &last.from_version).await? {
        return Ok(Err(why));
    }
    Ok(Ok(last.from_version))
}

/// Starts a rollback of the control plane to the previous release.
pub async fn start_rollback(state: &AppState, by: Option<Uuid>) -> Result<Uuid, Error> {
    let to = rollback_target(state)
        .await?
        .map_err(Error::PreconditionFailed)?;
    let hosts: Vec<(Uuid, String)> = super::control_plane_hosts(state)
        .await?
        .into_iter()
        .map(|s| (s.id.as_uuid(), s.name))
        .collect();
    if hosts.is_empty() {
        return Err(Error::PreconditionFailed(
            "No main Kubeify server is connected. Run `kubeify rollback` on the main Kubeify server.".into(),
        ));
    }
    let id = Uuid::now_v7();
    let from = current_version().to_string();
    let plan = serde_json::json!({});
    enqueue(
        &state.pool,
        &db::NewRun {
            id,
            kind: "rollback",
            from_version: &from,
            to_version: &to,
            trigger: "manual",
            requested_by: by,
            backup_override_reason: None,
            plan: &plan,
        },
        &steps_for("rollback", &hosts),
    )
    .await
}

/// Starts an agent-only rollout to `version` (after a `kubeify update` on
/// the host). The release must be stored and verified by the caller.
pub async fn start_agents(
    pool: &kubeify_db::PgPool,
    from: &str,
    version: &str,
    trigger: &'static str,
    by: Option<Uuid>,
) -> Result<Uuid, Error> {
    let id = Uuid::now_v7();
    let plan = serde_json::json!({});
    enqueue(
        pool,
        &db::NewRun {
            id,
            kind: "agents",
            from_version: from,
            to_version: version,
            trigger,
            requested_by: by,
            backup_override_reason: None,
            plan: &plan,
        },
        &steps_for("agents", &[]),
    )
    .await
}

/// Requests cancellation; refused after the point of no return.
pub async fn cancel(state: &AppState, id: Uuid) -> Result<(), Error> {
    let run = db::run(&state.pool, id)
        .await?
        .ok_or_else(|| Error::NotFound {
            kind: "update run",
            id: id.to_string(),
        })?;
    if !matches!(run.state.as_str(), "queued" | "running") {
        return Err(Error::Conflict(format!(
            "This update is already {}.",
            run.state
        )));
    }
    if !db::request_cancel(&state.pool, id).await? {
        return Err(Error::Conflict(
            "Kubeify has started replacing the main server. You can’t cancel now. Wait for the update to finish, then roll back if needed."
                .into(),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------- running

enum Outcome {
    /// The step finished (`succeeded`, `skipped`).
    Done(&'static str, String),
    /// The run ends: run state, step state, message.
    End(&'static str, &'static str, String),
}

fn retry(e: impl std::fmt::Display) -> JobError {
    JobError::retry_after(e, Duration::from_secs(10))
}

async fn nap(ctx: &JobContext, d: Duration) -> Result<(), JobError> {
    tokio::select! {
        () = ctx.cancelled() => Err(JobError::Cancelled),
        () = tokio::time::sleep(d) => Ok(()),
    }
}

/// Drives a run until it ends (or this worker stops).
pub async fn drive(state: &AppState, run_id: Uuid, ctx: &JobContext) -> Result<(), JobError> {
    loop {
        let Some(run) = db::run(&state.pool, run_id).await? else {
            return Ok(());
        };
        if !matches!(run.state.as_str(), "queued" | "running") {
            return Ok(());
        }
        db::mark_running(&state.pool, run_id).await?;
        if run.cancel_requested_at.is_some() && run.point_of_no_return_at.is_none() {
            finish(
                state,
                &run,
                "cancelled",
                "Cancelled before Kubeify started replacing servers.",
            )
            .await?;
            return Ok(());
        }
        let steps = db::steps(&state.pool, run_id).await?;
        let Some(step) = steps
            .iter()
            .find(|s| matches!(s.state.as_str(), "pending" | "running"))
            .cloned()
        else {
            finish(state, &run, "succeeded", "").await?;
            return Ok(());
        };
        db::set_current_step(&state.pool, run_id, &step.key).await?;
        if step.state == "pending" {
            db::set_step(&state.pool, run_id, &step.key, "running", "").await?;
        }
        let outcome = execute(state, &run, &step, &steps, ctx).await?;
        match outcome {
            Outcome::Done(s, detail) => {
                db::set_step(&state.pool, run_id, &step.key, s, &detail).await?;
            }
            Outcome::End(run_state, step_state, msg) => {
                db::set_step(&state.pool, run_id, &step.key, step_state, &msg).await?;
                finish(state, &run, run_state, &msg).await?;
                return Ok(());
            }
        }
    }
}

async fn finish(state: &AppState, run: &db::Run, s: &str, error: &str) -> Result<(), JobError> {
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let err = (!error.is_empty()).then_some(error);
    if db::finish(&mut *tx, run.id, s, err).await? {
        db::close_pending_steps(
            &mut *tx,
            run.id,
            if s == "cancelled" {
                "cancelled"
            } else {
                "skipped"
            },
        )
        .await?;
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(format!("self_update.{s}"), target(run.id)).metadata(
                serde_json::json!({
                    "kind": run.kind,
                    "from_version": run.from_version,
                    "to_version": run.to_version,
                    "error": err,
                }),
            ),
        )
        .await?;
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}

async fn execute(
    state: &AppState,
    run: &db::Run,
    step: &db::Step,
    all: &[db::Step],
    ctx: &JobContext,
) -> Result<Outcome, JobError> {
    let key = step.key.as_str();
    if key == Step::Preflight.key() {
        return preflight(state, run, ctx).await;
    }
    if key == Step::Contract.key() {
        return contract(state, run, ctx).await;
    }
    if key == Step::Agents.key() {
        return agents(state, run, ctx).await;
    }
    if let Some(server) = key
        .strip_prefix("control_plane:")
        .and(super::step_server(key))
    {
        return control_plane(state, run, step, all, server, ctx).await;
    }
    if let Some(server) = key.strip_prefix("rollback:").and(super::step_server(key)) {
        return rollback_host(state, run, step, server, ctx).await;
    }
    Ok(Outcome::End(
        "failed",
        "failed",
        format!("unknown step '{key}'"),
    ))
}

// ------------------------------------------------------------ preflight

async fn preflight(state: &AppState, run: &db::Run, ctx: &JobContext) -> Result<Outcome, JobError> {
    let m = match discovery::verified_release(state, &run.to_version).await {
        Ok((m, _)) => m,
        Err(e) => return Ok(Outcome::End("failed", "failed", e.public_message())),
    };
    let from: Version = run
        .from_version
        .parse()
        .unwrap_or_else(|_| current_version());
    if let Err(e) = update::check_upgrade(&from, &m, None) {
        return Ok(Outcome::End("failed", "failed", e.to_string()));
    }
    let settings = db::settings(&state.pool).await?;
    let max_age = time::Duration::hours(i64::from(settings.backup_max_age_hours.max(1)));
    let fresh =
        |at: Option<OffsetDateTime>| at.is_some_and(|t| OffsetDateTime::now_utc() - t <= max_age);
    let last = kubeify_db::self_backup::last_outcome(&state.pool).await?;
    let mut notes = vec![format!(
        "Kubeify verified the signature and checked that you can update from {} to {}.",
        run.from_version, run.to_version
    )];
    if settings.require_backup && !fresh(last.last_success_at) {
        if run.backup_override_reason.is_some() {
            notes.push("Started without a recent backup. Kubeify recorded the exception.".into());
        } else if run.trigger == "manual" {
            return Ok(Outcome::End(
                "failed",
                "failed",
                format!(
                    "Kubeify hasn’t completed a backup in the last {} hours.",
                    settings.backup_max_age_hours
                ),
            ));
        } else {
            // Automatic updates take the backup themselves.
            if let Err(e) = crate::selfbackup::run_now(state, "self_update", None).await
                && !matches!(e, Error::Conflict(_))
            {
                return Ok(Outcome::End(
                    "failed",
                    "failed",
                    format!(
                        "Kubeify couldn’t start the required backup. Details: {}",
                        e.public_message()
                    ),
                ));
            }
            let started = Instant::now();
            loop {
                nap(ctx, Duration::from_secs(10)).await?;
                let l = kubeify_db::self_backup::last_outcome(&state.pool).await?;
                if fresh(l.last_success_at) {
                    notes.push("Kubeify made a new backup.".into());
                    break;
                }
                if kubeify_db::self_backup::active(&state.pool)
                    .await?
                    .is_none()
                    || started.elapsed() > Duration::from_secs(4 * 3600)
                {
                    return Ok(Outcome::End(
                        "failed",
                        "failed",
                        "The required backup didn’t finish. Check the backup before updating."
                            .into(),
                    ));
                }
            }
        }
    } else if fresh(last.last_success_at) {
        notes.push("Kubeify found a recent backup.".into());
    }
    for h in super::control_plane_hosts(state).await.map_err(retry)? {
        if h.status != ServerStatus::Online {
            return Ok(Outcome::End(
                "failed",
                "failed",
                format!(
                    "The main Kubeify server {} isn’t connected. Check its Kubeify agent.",
                    h.name
                ),
            ));
        }
    }
    Ok(Outcome::Done("succeeded", notes.join(" ")))
}

// ------------------------------------------------------- control plane

async fn host_command(
    state: &AppState,
    server: ServerId,
    cmd: AgentCommand,
    key: Option<String>,
) -> Result<pb::SelfUpdateHostReport, String> {
    let out = super::agent_run(
        state,
        server,
        cmd,
        DispatchOptions {
            deliver_within: Duration::from_secs(20),
            timeout: Some(Duration::from_secs(60)),
            idempotency_key: key,
            requested_by: "self-update".into(),
        },
    )
    .await?;
    match out.output {
        Some(CommandOutput::SelfUpdateHost(r)) => Ok(*r),
        _ => Err(out.error_message.unwrap_or_else(|| {
            format!(
                "The server finished the command with this result: {}",
                out.state
            )
        })),
    }
}

async fn host_status(
    state: &AppState,
    server: ServerId,
    run_id: &str,
) -> Option<pb::SelfUpdateHostReport> {
    host_command(
        state,
        server,
        AgentCommand::SelfUpdateHostStatus(Box::new(pb::SelfUpdateHostStatus {
            run_id: run_id.to_owned(),
        })),
        None,
    )
    .await
    .ok()
}

async fn live_on(state: &AppState, version: &str) -> Result<u32, JobError> {
    let since = OffsetDateTime::now_utc()
        - time::Duration::try_from(super::LIVE_WITHIN).unwrap_or(time::Duration::seconds(30));
    let live = db::live_instances(&state.pool, since).await?;
    Ok(u32::try_from(live.iter().filter(|i| i.version == version).count()).unwrap_or(0))
}

async fn agent_on(state: &AppState, server: ServerId, version: &str) -> Result<bool, JobError> {
    Ok(servers_db::get_server(&state.pool, server)
        .await?
        .is_some_and(|s| s.status == ServerStatus::Online && s.agent_version == version))
}

#[allow(clippy::too_many_lines)]
async fn control_plane(
    state: &AppState,
    run: &db::Run,
    step: &db::Step,
    all: &[db::Step],
    server: ServerId,
    ctx: &JobContext,
) -> Result<Outcome, JobError> {
    let to = run.to_version.clone();
    let done_before: Vec<ServerId> = all
        .iter()
        .take_while(|s| s.key != step.key)
        .filter(|s| s.key.starts_with("control_plane:") && s.state == "succeeded")
        .filter_map(|s| super::step_server(&s.key))
        .collect();
    let hosts = u32::try_from(
        all.iter()
            .filter(|s| s.key.starts_with("control_plane:"))
            .count(),
    )
    .unwrap_or(1);
    // Never take the last healthy instance away in a multi-host control
    // plane (a single host swaps readiness-gated and rolls back itself).
    // The target host's own instance does not count — but only while that
    // host is up: a host that is down has no live instance to subtract
    // (instances do not record their host; its agent's state stands in).
    let healthy_elsewhere = {
        let since = OffsetDateTime::now_utc() - time::Duration::seconds(30);
        let live = u32::try_from(db::live_instances(&state.pool, since).await?.len()).unwrap_or(0);
        let target_up = servers_db::get_server(&state.pool, server)
            .await?
            .is_some_and(|s| s.status == ServerStatus::Online);
        if target_up {
            live.saturating_sub(1)
        } else {
            live
        }
    };
    if step.started_at.is_none() {
        if !update::may_replace(healthy_elsewhere, hosts) {
            db::set_step(
                &state.pool,
                run.id,
                &step.key,
                "pending",
                "Waiting for another main Kubeify server to pass its health checks",
            )
            .await?;
            nap(ctx, POLL).await?;
            return Err(retry(
                "Waiting for another main Kubeify server to pass its health checks.",
            ));
        }
        if !db::pass_point_of_no_return(&state.pool, run.id).await? {
            return Ok(Outcome::End(
                "cancelled",
                "cancelled",
                "Cancelled before Kubeify started replacing servers.".into(),
            ));
        }
    }
    let release = match discovery::verified_release(state, &to).await {
        Ok((_, r)) => r,
        Err(e) => return Ok(Outcome::End("failed", "failed", e.public_message())),
    };
    let download_url = source_url(state).await;
    let run_key = run.id.to_string();
    let started = host_command(
        state,
        server,
        AgentCommand::SelfUpdateHost(Box::new(pb::SelfUpdateHost {
            run_id: run_key.clone(),
            action: pb::self_update_host::Action::Update.into(),
            version: to.clone(),
            manifest: release.manifest.clone(),
            signature: release.signature.clone(),
            download_url,
            contract: false,
        })),
        Some(format!("self-update:{}:{}", run.id, server.as_uuid())),
    )
    .await;
    let step_started = step.started_at.unwrap_or_else(OffsetDateTime::now_utc);
    match started {
        Ok(r) => {
            db::set_step(&state.pool, run.id, &step.key, "running", &host_detail(&r)).await?;
        }
        Err(e) if done_before.is_empty() && step.started_at.is_none() => {
            // Nothing changed anywhere: the agent refused (untrusted
            // manifest, no CLI, no systemd) or is unreachable.
            return Ok(Outcome::End(
                "failed",
                "failed",
                format!("Kubeify couldn’t start the update on the server. Details: {e}"),
            ));
        }
        Err(e) => {
            db::append_log(
                &state.pool,
                run.id,
                &step.key,
                &format!("\nThe server isn’t responding. Details: {e}"),
            )
            .await?;
        }
    }
    let host_timeout = time::Duration::try_from(state.config.updates.host_timeout)
        .unwrap_or(time::Duration::minutes(45));
    let health_timeout = state.config.updates.health_timeout;
    let mut success_seen: Option<Instant> = None;
    loop {
        nap(ctx, POLL).await?;
        let report = host_status(state, server, &run_key).await;
        if let Some(r) = &report {
            db::set_log(&state.pool, run.id, &step.key, &r.log_tail).await?;
            db::set_step(&state.pool, run.id, &step.key, "running", &host_detail(r)).await?;
        }
        let success = report.as_ref().is_some_and(|r| r.state == "succeeded");
        let failure = report
            .as_ref()
            .is_some_and(|r| matches!(r.state.as_str(), "failed" | "rolled_back"));
        if success && success_seen.is_none() {
            success_seen = Some(Instant::now());
        }
        if !success && !failure && OffsetDateTime::now_utc() - step_started > host_timeout {
            return abort_hosts(
                state,
                run,
                &step.key,
                server,
                &done_before,
                true,
                "The server didn’t finish updating in time.".into(),
                ctx,
            )
            .await;
        }
        let health = HostHealth {
            host_reported_success: success,
            host_reported_failure: failure,
            instances_on_target: live_on(state, &to).await?,
            instances_expected: u32::try_from(done_before.len() + 1).unwrap_or(1),
            agent_connected: agent_on(state, server, &to).await?,
        };
        let waited = success_seen.map_or(Duration::ZERO, |t| t.elapsed());
        match update::host_verdict(health, waited, health_timeout) {
            HealthVerdict::Healthy => {
                return Ok(Outcome::Done(
                    "succeeded",
                    format!("This server is running Kubeify {to} and has reconnected."),
                ));
            }
            HealthVerdict::Waiting(_) => {}
            HealthVerdict::Failed(why) => {
                let host_rolled_back = report.as_ref().is_some_and(|r| r.state == "rolled_back");
                let detail = report
                    .as_ref()
                    .map(|r| r.detail.clone())
                    .unwrap_or_default();
                let why = if detail.is_empty() {
                    why
                } else {
                    format!("{why} Details: {}", detail.trim_end())
                };
                // The host restored the previous release itself (or never
                // swapped); otherwise roll it back now.
                // The host restored the previous release itself, or failed
                // before swapping: only earlier hosts need a rollback.
                let outcome = abort_hosts(
                    state,
                    run,
                    &step.key,
                    server,
                    &done_before,
                    !failure,
                    why,
                    ctx,
                )
                .await?;
                return Ok(if failure && !host_rolled_back {
                    outcome.with_step_state("failed")
                } else {
                    outcome
                });
            }
        }
    }
}

impl Outcome {
    fn with_step_state(self, s: &'static str) -> Self {
        match self {
            Self::End(run, _, msg) => Self::End(run, s, msg),
            other => other,
        }
    }
}

fn host_detail(r: &pb::SelfUpdateHostReport) -> String {
    match (r.stage.is_empty(), r.detail.is_empty()) {
        (_, false) => r.detail.trim_end().trim_end_matches('.').to_owned(),
        (false, true) => format!("{} ({})", r.state, r.stage),
        _ => r.state.clone(),
    }
}

/// Ends a failed control-plane step: rolls back this host (when it did not
/// do so itself) and every host updated before it.
#[allow(clippy::too_many_arguments)]
async fn abort_hosts(
    state: &AppState,
    run: &db::Run,
    key: &str,
    server: ServerId,
    done_before: &[ServerId],
    roll_back_this: bool,
    why: String,
    ctx: &JobContext,
) -> Result<Outcome, JobError> {
    let mut targets: Vec<ServerId> = done_before.to_vec();
    if roll_back_this {
        targets.push(server);
    }
    let mut failures = Vec::new();
    for (i, host) in targets.iter().enumerate() {
        db::append_log(
            &state.pool,
            run.id,
            key,
            &format!("\nRolling back the server (ID {}).", host.as_uuid()),
        )
        .await?;
        let rb_id = format!("{}-rb{i}", run.id);
        if let Err(e) = rollback_one(state, *host, &rb_id, ctx).await? {
            failures.push(e);
        }
    }
    let why = why.trim_end().trim_end_matches('.');
    let msg = if failures.is_empty() {
        format!("{why}. Rolled back to {}.", run.from_version)
    } else {
        format!(
            "{why}. The rollback failed. Details: {}",
            failures.join("; ")
        )
    };
    let run_state = if failures.is_empty() {
        "rolled_back"
    } else {
        "failed"
    };
    Ok(Outcome::End(run_state, "rolled_back", msg))
}

/// Rolls one host back with `kubeify rollback` and waits for it.
async fn rollback_one(
    state: &AppState,
    server: ServerId,
    rb_id: &str,
    ctx: &JobContext,
) -> Result<Result<(), String>, JobError> {
    let start = host_command(
        state,
        server,
        AgentCommand::SelfUpdateHost(Box::new(pb::SelfUpdateHost {
            run_id: rb_id.to_owned(),
            action: pb::self_update_host::Action::Rollback.into(),
            ..Default::default()
        })),
        Some(format!("self-update:{rb_id}")),
    )
    .await;
    if let Err(e) = start {
        return Ok(Err(e));
    }
    let deadline = Instant::now() + state.config.updates.host_timeout;
    while Instant::now() < deadline {
        nap(ctx, POLL).await?;
        if let Some(r) = host_status(state, server, rb_id).await {
            match r.state.as_str() {
                "succeeded" => return Ok(Ok(())),
                "failed" | "rolled_back" => return Ok(Err(r.detail)),
                _ => {}
            }
        }
    }
    Ok(Err("The rollback didn’t finish in time.".into()))
}

async fn rollback_host(
    state: &AppState,
    run: &db::Run,
    step: &db::Step,
    server: ServerId,
    ctx: &JobContext,
) -> Result<Outcome, JobError> {
    match rollback_one(state, server, &run.id.to_string(), ctx).await? {
        Ok(()) => {
            let started = Instant::now();
            while started.elapsed() < state.config.updates.health_timeout {
                if live_on(state, &run.to_version).await? > 0 {
                    return Ok(Outcome::Done(
                        "succeeded",
                        format!("This server is running Kubeify {} again.", run.to_version),
                    ));
                }
                nap(ctx, POLL).await?;
            }
            Ok(Outcome::End(
                "failed",
                "failed",
                format!(
                    "The server rolled back, but Kubeify {} didn’t start.",
                    run.to_version
                ),
            ))
        }
        Err(e) => {
            db::append_log(&state.pool, run.id, &step.key, &e).await?;
            Ok(Outcome::End(
                "failed",
                "failed",
                format!("The rollback failed. Details: {e}"),
            ))
        }
    }
}

// ------------------------------------------------------------- contract

/// How long the contract step waits for every control-plane host to run
/// the new release before it leaves the contract migrations for later.
const CONTRACT_WAIT: Duration = Duration::from_secs(30 * 60);

/// Instance rows whose heartbeat is older than this are ignored by the
/// contract gate: such an instance stopped long ago (a live one heartbeats
/// every few seconds) and only lingers because no leader purged its row.
/// Shorter than this, a stale row still blocks contract migrations.
pub const CONTRACT_INSTANCE_GRACE: Duration = Duration::from_secs(10 * 60);

/// The instance rows the contract gate looks at (heartbeat within
/// [`CONTRACT_INSTANCE_GRACE`]); shared by the control plane's contract
/// step and `kubeify update`/`install` on a host (`update status`).
pub async fn contract_instances(
    pool: &kubeify_db::PgPool,
) -> Result<Vec<db::LiveInstance>, DbError> {
    let grace = time::Duration::try_from(CONTRACT_INSTANCE_GRACE).unwrap_or(time::Duration::ZERO);
    db::live_instances(pool, OffsetDateTime::now_utc() - grace).await
}

/// A control-plane host an admin declared permanently gone for a run's
/// contract step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoredHost {
    /// Server ID.
    pub server_id: Uuid,
    /// Why (audited).
    pub reason: String,
    /// Who.
    pub by: Option<Uuid>,
    /// When (Unix seconds).
    pub at: i64,
}

/// The run's contract exceptions.
#[must_use]
pub fn ignored_hosts(run: &db::Run) -> Vec<IgnoredHost> {
    serde_json::from_value(run.contract_ignored_hosts.clone()).unwrap_or_default()
}

/// What keeps the contract migrations of `to` from running: any instance
/// row (stale heartbeats within [`CONTRACT_INSTANCE_GRACE`] included:
/// see [`contract_instances`]) on another release, and
/// any control-plane host whose agent (replaced with the control plane by
/// a host update) reports another release, unless an admin declared it
/// gone (`Server::gone`, until it reports in again; `ignored`: on the run,
/// by a release that records it nowhere else).
#[must_use]
pub fn contract_blockers(
    instances: &[db::LiveInstance],
    servers: &[servers_db::Server],
    ignored: &[Uuid],
    to: &str,
) -> Vec<String> {
    let mut out: Vec<String> = instances
        .iter()
        .filter(|i| i.version != to)
        .map(|i| format!("Kubeify on {} runs version {}", i.hostname, i.version))
        .collect();
    out.extend(
        servers
            .iter()
            .filter(|s| s.is_control_plane && s.removed_at.is_none() && !s.gone)
            .filter(|s| s.agent_version != to && !ignored.contains(&s.id.as_uuid()))
            .map(|s| {
                format!(
                    "Main Kubeify server {} (ID {}) runs {}{}",
                    s.name,
                    s.id.as_uuid(),
                    if s.agent_version.is_empty() {
                        "an unknown version"
                    } else {
                        s.agent_version.as_str()
                    },
                    if s.status == ServerStatus::Online {
                        ""
                    } else {
                        " and is offline"
                    }
                )
            }),
    );
    out
}

async fn contract(state: &AppState, run: &db::Run, ctx: &JobContext) -> Result<Outcome, JobError> {
    if run.kind != "update" {
        return Ok(Outcome::Done("skipped", String::new()));
    }
    // Only the new release knows its contract migrations.
    if current_version().to_string() != run.to_version {
        nap(ctx, POLL).await?;
        return Err(retry(format!(
            "Waiting for Kubeify {} to finish the database changes.",
            run.to_version
        )));
    }
    let deadline = Instant::now() + CONTRACT_WAIT;
    loop {
        let now = db::run(&state.pool, run.id).await?;
        let instances = contract_instances(&state.pool).await?;
        let servers = servers_db::list_servers(&state.pool, false).await?;
        let ignored: Vec<Uuid> = now
            .as_ref()
            .map(ignored_hosts)
            .unwrap_or_default()
            .iter()
            .filter(|h| {
                // Not one that reported in since.
                servers.iter().any(|s| {
                    s.id.as_uuid() == h.server_id
                        && s.last_seen_at.is_none_or(|t| t.unix_timestamp() <= h.at)
                })
            })
            .map(|h| h.server_id)
            .collect();
        let blockers = contract_blockers(&instances, &servers, &ignored, &run.to_version);
        if blockers.is_empty() {
            break;
        }
        let why = blockers.join(". ");
        if Instant::now() >= deadline {
            return Ok(Outcome::Done(
                "skipped",
                format!(
                    "Kubeify postponed the final database changes. {why}. You can still roll back to {}. The changes will run with the next update once all main Kubeify servers have updated. Mark a main server that is gone for good as gone in its settings (Servers).",
                    run.from_version
                ),
            ));
        }
        db::set_step(
            &state.pool,
            run.id,
            Step::Contract.key(),
            "running",
            &format!(
                "Waiting for all main Kubeify servers to run version {}. {why}",
                run.to_version
            ),
        )
        .await?;
        nap(ctx, POLL).await?;
    }
    let report = kubeify_db::run_migrations_scoped(
        &state.pool,
        state.config.database.migration_lock_timeout,
        MigrationScope::All,
    )
    .await
    .map_err(retry)?;
    if report.applied.is_empty() {
        return Ok(Outcome::Done(
            "succeeded",
            "No final database changes needed.".into(),
        ));
    }
    db::mark_contract_applied(&state.pool, run.id).await?;
    // Tell each control-plane host (its `kubeify rollback` refuses from now
    // on). Best effort: the CLI also asks the control plane.
    for s in super::control_plane_hosts(state).await.unwrap_or_default() {
        let r = host_command(
            state,
            s.id,
            AgentCommand::SelfUpdateHost(Box::new(pb::SelfUpdateHost {
                run_id: run.id.to_string(),
                action: pb::self_update_host::Action::ContractApplied.into(),
                version: run.to_version.clone(),
                ..Default::default()
            })),
            Some(format!(
                "self-update-contract:{}:{}",
                run.id,
                s.id.as_uuid()
            )),
        )
        .await;
        let line = match r {
            Ok(_) => format!("{}: Recorded the final database changes.\n", s.name),
            Err(e) => format!(
                "{}: Kubeify couldn’t record the database changes on this server. The `kubeify rollback` command still checks with the main Kubeify server. Details: {e}\n",
                s.name
            ),
        };
        db::append_log(&state.pool, run.id, Step::Contract.key(), &line).await?;
    }
    Ok(Outcome::Done(
        "succeeded",
        format!(
            "Applied {}. You can no longer roll back to {}.",
            report
                .applied
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            run.from_version
        ),
    ))
}

/// Declares a control-plane host permanently gone, in `conn`'s transaction
/// (the caller audits it with the returned metadata): nothing waits for it
/// any more, neither contract migrations nor Tailscale-only domains (n94),
/// until its agent reports in again. It must be offline.
pub async fn declare_host_gone(
    conn: &mut sqlx::PgConnection,
    server: ServerId,
    reason: &str,
    by: Option<Uuid>,
) -> Result<serde_json::Value, Error> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(Error::InvalidInput(vec![kubeify_core::FieldError {
            field: "reason".into(),
            code: "required".into(),
            message: "Explain why this server won’t return in 1 to 500 characters.".into(),
        }]));
    }
    let s = servers_db::lock_server(&mut *conn, server)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| Error::NotFound {
            kind: "server",
            id: server.as_uuid().to_string(),
        })?;
    if !s.is_control_plane {
        return Err(Error::PreconditionFailed(
            "Only a main Kubeify server can be marked as gone. Remove any other server instead."
                .into(),
        ));
    }
    if s.status == ServerStatus::Online
        || !servers_db::declare_gone(&mut *conn, server, reason, by).await?
    {
        return Err(Error::PreconditionFailed(format!(
            "{} is online. Update it instead of marking it as gone.",
            s.name
        )));
    }
    Ok(serde_json::json!({
        "server_id": server.as_uuid(),
        "server_name": s.name,
        "agent_version": s.agent_version,
        "reason": reason,
    }))
}

/// [`declare_host_gone`] for an active update run waiting for its contract
/// step, recorded on the run too.
pub async fn ignore_contract_host(
    conn: &mut sqlx::PgConnection,
    run_id: Uuid,
    server: ServerId,
    reason: &str,
    by: Option<Uuid>,
) -> Result<serde_json::Value, Error> {
    let mut meta = declare_host_gone(&mut *conn, server, reason, by).await?;
    let entry = serde_json::to_value(IgnoredHost {
        server_id: server.as_uuid(),
        reason: reason.trim().to_owned(),
        by,
        at: OffsetDateTime::now_utc().unix_timestamp(),
    })
    .map_err(Error::internal)?;
    if !db::ignore_contract_host(&mut *conn, run_id, &entry).await? {
        return Err(Error::Conflict(
            "This update isn’t waiting for final database changes.".into(),
        ));
    }
    meta["run_id"] = serde_json::json!(run_id);
    Ok(meta)
}

async fn agents(state: &AppState, run: &db::Run, ctx: &JobContext) -> Result<Outcome, JobError> {
    let to: Version = match run.to_version.parse() {
        Ok(v) => v,
        Err(_) => {
            return Ok(Outcome::End(
                "failed",
                "failed",
                "Choose a valid version.".into(),
            ));
        }
    };
    let release = match discovery::verified_release(state, &run.to_version).await {
        Ok((_, r)) => r,
        Err(e) => return Ok(Outcome::End("failed", "failed", e.public_message())),
    };
    let settings = db::settings(&state.pool).await?;
    let policy = AgentPolicy {
        batch_size: u32::try_from(settings.agent_batch_size).unwrap_or(5),
        pause_seconds: u32::try_from(settings.agent_batch_pause_seconds).unwrap_or(30),
        failure_threshold: u32::try_from(settings.agent_failure_threshold).unwrap_or(0),
    };
    let servers = servers_db::list_servers(&state.pool, false).await?;
    let targets: Vec<AgentTarget<ServerId>> = servers
        .iter()
        .map(|s| AgentTarget {
            id: s.id,
            name: s.name.clone(),
            version: s.agent_version.parse().ok(),
            online: s.status == ServerStatus::Online,
            control_plane: s.is_control_plane,
        })
        .collect();
    let rollout = update::plan_agents(&targets, &to, policy);
    let total = rollout.batches.len();
    let download_url = source_url(state).await;
    let mut failed: u32 = 0;
    let mut updated: u32 = 0;
    for (i, batch) in rollout.batches.iter().enumerate() {
        let failed_before = failed;
        db::set_step(
            &state.pool,
            run.id,
            Step::Agents.key(),
            "running",
            &format!(
                "Group {} of {total}, servers in this group: {}",
                i + 1,
                batch.len()
            ),
        )
        .await?;
        let mut tasks = Vec::new();
        for id in batch {
            let state = state.clone();
            let release = release.clone();
            let download_url = download_url.clone();
            let run_id = run.id;
            let id = *id;
            tasks.push(tokio::spawn(async move {
                update_agent(&state, id, Some(run_id), &release, &download_url, None).await
            }));
        }
        for (id, t) in batch.iter().zip(tasks) {
            let name = servers
                .iter()
                .find(|s| s.id == *id)
                .map_or_else(|| id.as_uuid().to_string(), |s| s.name.clone());
            let line = match t.await {
                Ok(Ok(())) => {
                    updated += 1;
                    format!("{name}: updated to {to}\n")
                }
                Ok(Err(e)) => {
                    failed += 1;
                    format!("{name}: FAILED: {e}\n")
                }
                Err(e) => {
                    failed += 1;
                    format!("{name}: FAILED: {e}\n")
                }
            };
            db::append_log(&state.pool, run.id, Step::Agents.key(), &line).await?;
        }
        if ctx.is_cancelled() {
            return Err(JobError::Cancelled);
        }
        if update::after_batch(i, failed - failed_before, failed, policy) == BatchVerdict::Stop {
            return Ok(Outcome::End(
                "failed",
                "failed",
                format!(
                    "Agent updates stopped after group {} of {total}{}. Failed updates: {failed}. Those servers keep their previous agent. The main Kubeify server runs {to}.",
                    i + 1,
                    if i == 0 { " (the trial group)" } else { "" }
                ),
            ));
        }
        if i + 1 < total {
            nap(ctx, Duration::from_secs(u64::from(policy.pause_seconds))).await?;
        }
    }
    let skipped = rollout.offline.len();
    let detail = format!(
        "{updated} updated, {} already current{}{}",
        rollout.up_to_date.len(),
        if failed > 0 {
            format!(", {failed} failed")
        } else {
            String::new()
        },
        if skipped > 0 {
            format!(", {skipped} offline (not updated)")
        } else {
            String::new()
        },
    );
    Ok(Outcome::Done("succeeded", detail))
}

/// Updates one agent and waits for it to come back on the new version.
/// Records the per-server state ([`db::AgentUpdate`]).
pub async fn update_agent(
    state: &AppState,
    server: ServerId,
    run: Option<Uuid>,
    release: &db::Release,
    download_url: &str,
    by: Option<Uuid>,
) -> Result<(), String> {
    let s = servers_db::get_server(&state.pool, server)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Kubeify couldn’t find this server.".to_owned())?;
    let claimed = db::start_agent_update(
        &state.pool,
        server.as_uuid(),
        run,
        &s.agent_version,
        &release.version,
        by,
    )
    .await
    .map_err(|e| e.to_string())?;
    if !claimed {
        return Err(format!(
            "The Kubeify agent on {} is already updating. Kubeify skipped the duplicate update.",
            s.name
        ));
    }
    update_claimed_agent(state, &s, run, release, download_url).await
}

/// [`update_agent`] after the server's agent record was claimed
/// ([`db::start_agent_update`] returned true).
pub async fn update_claimed_agent(
    state: &AppState,
    s: &servers_db::Server,
    run: Option<Uuid>,
    release: &db::Release,
    download_url: &str,
) -> Result<(), String> {
    let server = s.id;
    let result = update_agent_inner(state, server, release, download_url).await;
    let (st, err) = match &result {
        Ok(()) => ("succeeded", None),
        Err(e) => ("failed", Some(e.as_str())),
    };
    let _ = db::finish_agent_update(&state.pool, server.as_uuid(), st, err).await;
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(_) => return result,
    };
    let _ = crate::audit::record_system(
        &mut tx,
        AuditEntry::new(
            if result.is_ok() {
                "agent.update.succeeded"
            } else {
                "agent.update.failed"
            },
            AuditTarget::instance("server", Some(server.as_uuid().to_string()), s.name.clone()),
        )
        .metadata(serde_json::json!({
            "from_version": s.agent_version,
            "to_version": release.version,
            "run_id": run,
            "error": err,
        })),
    )
    .await;
    let _ = tx.commit().await;
    result
}

async fn update_agent_inner(
    state: &AppState,
    server: ServerId,
    release: &db::Release,
    download_url: &str,
) -> Result<(), String> {
    let out = super::agent_run(
        state,
        server,
        AgentCommand::SelfUpdateAgent(Box::new(pb::SelfUpdateAgent {
            version: release.version.clone(),
            manifest: release.manifest.clone(),
            signature: release.signature.clone(),
            download_url: download_url.to_owned(),
        })),
        DispatchOptions {
            deliver_within: Duration::from_secs(60),
            timeout: Some(Duration::from_secs(900)),
            idempotency_key: None,
            requested_by: "self-update".into(),
        },
    )
    .await?;
    match out.output {
        Some(CommandOutput::SelfUpdateAgent(r)) if !r.restarting => {
            if r.version == release.version {
                return Ok(());
            }
            return Err("The Kubeify agent needs systemd to restart itself.".into());
        }
        Some(CommandOutput::SelfUpdateAgent(_)) => {}
        _ if out.error_code.as_deref() == Some("unsupported_command") => {
            return Err(
                "This Kubeify agent is too old to update itself. Run the join command again on the server."
                    .into(),
            );
        }
        _ => {
            return Err(out.error_message.unwrap_or_else(|| {
                format!(
                    "The server finished the command with this result: {}",
                    out.state
                )
            }));
        }
    }
    let deadline = Instant::now() + state.config.updates.agent_timeout;
    // Give the restart time to happen before reading the version.
    tokio::time::sleep(Duration::from_secs(4)).await;
    while Instant::now() < deadline {
        if let Ok(Some(s)) = servers_db::get_server(&state.pool, server).await
            && s.status == ServerStatus::Online
            && s.agent_version == release.version
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Err(format!(
        "The Kubeify agent on {} didn’t reconnect within {} seconds. It restores the previous version.",
        release.version,
        state.config.updates.agent_timeout.as_secs()
    ))
}
