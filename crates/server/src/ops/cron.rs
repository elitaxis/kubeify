//! Scheduled jobs (cron) per app.
//!
//! **Model**: a cron job belongs to an app (or service) resource — "per
//! app" in the spec — and runs a command in a one-off container from the
//! app's **current release** (its pinned image, resolved environment,
//! secret files, volumes and environment network) on the app's server.
//! There is no separate image, deploy or placement: deploying the app
//! updates what its jobs run. (The `cron` resource kind stays reserved for
//! standalone scheduled containers.)
//!
//! **Scheduling**: the `scheduler` leader (one control-plane instance at a
//! time) wakes every [`TICK`], locks due jobs (`FOR UPDATE SKIP LOCKED`),
//! applies the missed-run policy ([`kubeify_core::ops::cron::plan_due`]),
//! records the run and enqueues a durable `cron.run` job with an
//! idempotency key per run — a slot runs at most once even if leadership
//! changes mid-tick (`cron_runs` also has a unique key per scheduled
//! slot). Schedules are evaluated in the job's IANA time zone: a time
//! skipped by a DST change runs at the first instant after the gap, a time
//! repeated by a DST change runs once (first occurrence).
//!
//! **Missed runs**: after downtime only the latest missed slot runs, and
//! only if it is at most `starting_deadline_seconds` late; the others are
//! recorded as one `skipped` run with their count.
//!
//! **Concurrency** (checked when the run starts): `forbid` skips the new
//! run while another one runs, `allow` runs both, `replace` cancels the
//! running one(s) (their container is stopped) and runs.

use std::time::Duration;

use kubeify_core::deploy::naming;
use kubeify_core::ops::cron::{self as core_cron, Civil, Concurrency, Decision};
use kubeify_core::validate::CronSchedule;
use kubeify_core::{AgentCommandId, DeploymentId, ResourceId};
use kubeify_db::deploy as ddb;
use kubeify_db::ops as db;
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::servers::CommandState;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::deploy::snapshot;
use crate::state::AppState;

/// Longest the scheduler sleeps between passes: it wakes at the earliest
/// `next_run_at` and when a cron job changes on any instance
/// ([`crate::wake`]; a lost notification is seen within this).
pub const TICK: Duration = Duration::from_secs(60);
/// Shortest pause between two passes.
const MIN_TICK: Duration = Duration::from_secs(1);
/// How often runs whose job died are failed.
const HOUSEKEEPING: Duration = Duration::from_secs(60);
/// How often the log store (partitions, retention, size caps) and terminal
/// sessions (lost ones closed, recordings past retention) are maintained:
/// all day- or minutes-scale limits.
const STORE_HOUSEKEEPING: Duration = Duration::from_secs(300);

fn scheduler_wake() -> &'static tokio::sync::Notify {
    static W: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// Wakes this instance's scheduler (a cron job was created, changed or
/// deleted).
pub fn wake_scheduler() {
    scheduler_wake().notify_one();
}
/// Runs kept per job.
pub const KEEP_RUNS: i64 = 100;

/// A time zone by IANA name.
pub fn time_zone(name: &str) -> Option<jiff::tz::TimeZone> {
    if name.is_empty() || name.len() > 64 {
        return None;
    }
    jiff::tz::TimeZone::get(name).ok()
}

/// The first slot of `schedule` strictly after `after`, in `tz`.
#[must_use]
pub fn next_run(
    schedule: &CronSchedule,
    tz: &jiff::tz::TimeZone,
    after: OffsetDateTime,
) -> Option<OffsetDateTime> {
    let ts = jiff::Timestamp::from_second(after.unix_timestamp()).ok()?;
    let local = ts.to_zoned_datetime(tz.clone()).datetime();
    let mut civil = Civil {
        year: i32::from(local.year()),
        month: u8::try_from(local.month()).ok()?,
        day: u8::try_from(local.day()).ok()?,
        hour: u8::try_from(local.hour()).ok()?,
        minute: u8::try_from(local.minute()).ok()?,
    };
    for _ in 0..4 {
        let next = core_cron::next_after(schedule, civil)?;
        let dt = jiff::civil::DateTime::new(
            i16::try_from(next.year).ok()?,
            i8::try_from(next.month).ok()?,
            i8::try_from(next.day).ok()?,
            i8::try_from(next.hour).ok()?,
            i8::try_from(next.minute).ok()?,
            0,
            0,
        )
        .ok()?;
        let secs = tz
            .to_ambiguous_zoned_datetime(dt)
            .compatible()
            .ok()?
            .timestamp()
            .as_second();
        if secs > after.unix_timestamp() {
            return OffsetDateTime::from_unix_timestamp(secs).ok();
        }
        civil = next;
    }
    None
}

/// The next slot of a stored job after `after`.
#[must_use]
pub fn next_of(job: &db::CronJob, after: OffsetDateTime) -> Option<OffsetDateTime> {
    let schedule = CronSchedule::parse(&job.schedule).ok()?;
    let tz = time_zone(&job.timezone)?;
    next_run(&schedule, &tz, after)
}

/// Runs one recorded run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronRunJob {
    /// The run.
    pub run_id: Uuid,
}

impl Job for CronRunJob {
    const KIND: &'static str = "cron.run";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Handler of [`CronRunJob`].
#[derive(Debug, Clone)]
pub struct CronRunHandler {
    /// Server state.
    pub state: AppState,
}

/// Records a run and queues it (in `conn`'s transaction). Returns the
/// run, or `None` when the slot already had one.
pub async fn queue_run(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    job: &db::CronJob,
    slot: OffsetDateTime,
    trigger: &str,
    missed: i32,
    requested_by: Option<Uuid>,
) -> Result<Option<Uuid>, kubeify_db::DbError> {
    let id = Uuid::now_v7();
    if !db::insert_cron_run(
        &mut *conn,
        id,
        job.id,
        slot,
        trigger,
        "queued",
        "",
        missed,
        requested_by,
    )
    .await?
    {
        return Ok(None);
    }
    let queued = state
        .queue
        .enqueue_in(
            conn,
            &CronRunJob { run_id: id },
            EnqueueOptions::new()
                .idempotency_key(format!("cron-run:{id}"))
                .fairness_key(crate::jobs::org_key(job.org_id)),
        )
        .await?;
    db::set_cron_run_job(&mut *conn, id, queued.id().as_uuid()).await?;
    Ok(Some(id))
}

/// One scheduler pass. Returns runs queued.
pub async fn tick(state: &AppState) -> Result<usize, kubeify_db::DbError> {
    let now = OffsetDateTime::now_utc();
    let mut tx = state.pool.begin().await?;
    let due = db::lock_due_cron_jobs(&mut tx, now, 100).await?;
    let mut queued = 0;
    for job in due {
        let Some(next_at) = job.next_run_at else {
            continue;
        };
        // Kubernetes mode: the cluster runs the job (a CronJob rendered
        // with the app); the scheduler only keeps the next slot current.
        if kubeify_db::k8s::get(
            &mut *tx,
            kubeify_core::ResourceId::from_uuid(job.resource_id),
        )
        .await?
        .is_some()
        {
            let next = next_of(&job, now);
            db::set_next_run(&mut *tx, job.id, next).await?;
            continue;
        }
        let plan = core_cron::plan_due(
            next_at.unix_timestamp(),
            now.unix_timestamp(),
            i64::from(job.starting_deadline_seconds),
            |t| {
                OffsetDateTime::from_unix_timestamp(t)
                    .ok()
                    .and_then(|t| next_of(&job, t))
                    .map(OffsetDateTime::unix_timestamp)
            },
        );
        if plan.missed > 0 {
            let message = format!(
                "Missed runs: {}. The main Kubeify server was unavailable or the scheduled time was more than {} seconds ago.",
                plan.missed, job.starting_deadline_seconds
            );
            db::insert_cron_run(
                &mut *tx,
                Uuid::now_v7(),
                job.id,
                next_at,
                "schedule",
                "skipped",
                &message,
                i32::try_from(plan.missed).unwrap_or(i32::MAX),
                None,
            )
            .await?;
        }
        if let Some(slot) = plan
            .run
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
        {
            let missed = if plan.missed > 0 && slot != next_at {
                0
            } else {
                i32::try_from(plan.missed).unwrap_or(0)
            };
            if queue_run(state, &mut tx, &job, slot, "schedule", missed, None)
                .await?
                .is_some()
            {
                queued += 1;
            }
        }
        let next = plan
            .next
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok());
        db::set_next_run(&mut *tx, job.id, next).await?;
    }
    tx.commit().await?;
    Ok(queued)
}

/// Fails runs whose durable job ended without finishing them (crashes).
pub async fn fail_stuck_runs(state: &AppState) -> Result<(), kubeify_db::DbError> {
    for id in db::stuck_cron_runs(&state.pool).await? {
        db::finish_cron_run(
            &state.pool,
            id,
            "failed",
            None,
            "The scheduled job was interrupted.",
        )
        .await?;
    }
    Ok(())
}

/// The scheduler loop (run while holding the `scheduler` leader role).
pub async fn run_scheduler(state: AppState, leadership: kubeify_db::Leadership) {
    let mut last_housekeeping: Option<tokio::time::Instant> = None;
    let mut last_store: Option<tokio::time::Instant> = None;
    // The first pass (taking the role) and every wake-up run the pass
    // whatever the next slot says; otherwise it runs only when one is due.
    let mut woken = true;
    loop {
        let mut next_due = db::next_cron_due(&state.pool).await;
        let due = match &next_due {
            Ok(at) => at.is_some_and(|at| at <= OffsetDateTime::now_utc()),
            Err(_) => true,
        };
        if woken || due {
            if let Err(e) = tick(&state).await {
                tracing::warn!(error = %e, "cron scheduler pass failed");
            }
            next_due = db::next_cron_due(&state.pool).await;
        }
        // Every minute: stuck runs; every 5 minutes: log store and
        // terminal housekeeping.
        if last_housekeeping.is_none_or(|t| t.elapsed() >= HOUSEKEEPING) {
            last_housekeeping = Some(tokio::time::Instant::now());
            if let Err(e) = fail_stuck_runs(&state).await {
                tracing::warn!(error = %e, "cron stuck-run check failed");
            }
        }
        if last_store.is_none_or(|t| t.elapsed() >= STORE_HOUSEKEEPING) {
            last_store = Some(tokio::time::Instant::now());
            if let Err(e) = super::logs::maintain(&state.pool).await {
                tracing::warn!(error = %e, "log store housekeeping failed");
            }
            if let Err(e) = super::terminal::maintain(&state).await {
                tracing::warn!(error = %e, "terminal housekeeping failed");
            }
        }
        // Until the next slot, the next housekeeping, or TICK.
        let mut wait = TICK;
        if let Some(t) = last_housekeeping {
            wait = wait.min(HOUSEKEEPING.saturating_sub(t.elapsed()));
        }
        match next_due {
            Ok(Some(at)) => {
                let left = Duration::try_from(at - OffsetDateTime::now_utc()).unwrap_or_default();
                wait = wait.min(left);
            }
            Ok(None) => {}
            Err(e) => tracing::debug!(error = %e, "cron: next due slot"),
        }
        let wait = wait.max(MIN_TICK);
        woken = false;
        tokio::select! {
            () = leadership.lost() => return,
            () = scheduler_wake().notified() => woken = true,
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// Pull credentials for a run's image, scoped exactly like a deploy's: the
/// managed registry (a token for the resource's own repositories), the
/// org's external registry, or the resource's own credentials — each only
/// for the registry the image is in. `Err(message)`: the image is in a
/// repository the resource may not pull.
pub async fn run_pull_auth(
    state: &AppState,
    r: &ddb::Resource,
    image: &str,
) -> Result<Result<Option<pb::RegistryAuth>, String>, kubeify_core::Error> {
    let own = crate::deploy::build::own_auth_for(state, r, image).await?;
    match crate::deploy::build::pull_auth(state, r, image, own).await {
        Ok(a) => Ok(Ok(a)),
        Err(e @ kubeify_core::Error::InvalidInput(_)) => {
            Ok(Err(crate::deploy::registry_refusal(&e)))
        }
        Err(e) => Err(e),
    }
}

/// Container name of a run: `<app>-cron-<job>-<8 hex>`.
#[must_use]
pub fn container_name(app: &str, job: &str, run: Uuid) -> String {
    let hex = run.simple().to_string();
    let short = &hex[hex.len() - 8..];
    let mut name = format!("{app}-cron-{job}");
    name.truncate(110);
    format!("{name}-{short}")
}

impl JobHandler for CronRunHandler {
    type Job = CronRunJob;

    async fn handle(&self, job: CronRunJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(run) = db::get_cron_run(&state.pool, job.run_id).await? else {
            return Ok(());
        };
        if !matches!(run.state.as_str(), "queued" | "running") {
            return Ok(());
        }
        let fail = |msg: String| {
            let pool = state.pool.clone();
            async move {
                db::finish_cron_run(&pool, run.id, "failed", None, &msg).await?;
                Ok::<(), JobError>(())
            }
        };
        let Some(cron) = db::get_cron_job(&state.pool, run.cron_job_id).await? else {
            return Ok(());
        };
        let Some(hub) = state.agents.clone() else {
            return fail(
                "Server connections are turned off. Ask a Kubeify admin to enable them.".into(),
            )
            .await;
        };
        let Some(resource) =
            ddb::get_resource(&state.pool, ResourceId::from_uuid(cron.resource_id)).await?
        else {
            return fail("The app no longer exists.".into()).await;
        };
        if resource.deleted_at.is_some() {
            db::finish_cron_run(
                &state.pool,
                run.id,
                "cancelled",
                None,
                "The app was deleted.",
            )
            .await?;
            return Ok(());
        }
        // A retried attempt of a run already started: wait for its command.
        let command_id = if run.state == "running" {
            run.agent_command_id.map(AgentCommandId::from_uuid)
        } else {
            None
        };
        let command_id = match command_id {
            Some(c) => c,
            None => {
                // Concurrency policy.
                let active = db::active_cron_runs(&state.pool, cron.id, run.id).await?;
                let policy = Concurrency::parse(&cron.concurrency).unwrap_or_default();
                match policy.decide(active.len()) {
                    Decision::Run => {}
                    Decision::Skip => {
                        db::finish_cron_run(
                            &state.pool,
                            run.id,
                            "skipped",
                            None,
                            "Kubeify skipped this run because the previous run is still going and only one can run at a time.",
                        )
                        .await?;
                        return Ok(());
                    }
                    Decision::ReplaceThenRun => {
                        for a in active {
                            if let Some(c) = a.agent_command_id {
                                let _ = hub
                                    .cancel(
                                        AgentCommandId::from_uuid(c),
                                        "A newer run replaced this one.",
                                    )
                                    .await;
                            }
                            db::finish_cron_run(
                                &state.pool,
                                a.id,
                                "cancelled",
                                None,
                                "A newer run replaced this one.",
                            )
                            .await?;
                        }
                    }
                }
                let Some(current) = resource.current_deployment_id else {
                    return fail("Deploy the app before running this job.".into()).await;
                };
                let Some(d) = ddb::get_deployment(&state.pool, current).await? else {
                    return fail("Kubeify can’t find the current version of the app.".into()).await;
                };
                let Some(server) = resource.server_id else {
                    return fail("Choose a server for the app first.".into()).await;
                };
                // Never on a server dedicated to another org (final
                // council round 2, Sol #1).
                match crate::deploy::dedication::foreign_dedication(
                    &state.pool,
                    resource.org_id,
                    resource.environment_id,
                    Some(server),
                )
                .await
                {
                    Ok(None) => {}
                    Ok(Some(msg)) => return fail(msg).await,
                    Err(e) => return Err(JobError::retryable(e.to_string())),
                }
                let spec =
                    snapshot::spec_of(&d.config).map_err(|e| JobError::permanent(e.to_string()))?;
                // Runtime policy (spec §4): checked before every run, so a
                // tightened policy stops scheduled runs of an older release.
                if let Err(e) =
                    crate::deploy::policy::enforce_resource(&state.pool, &resource, &spec).await
                {
                    return fail(format!("Safety rules blocked this job. Details: {e}")).await;
                }
                let Some(ct) = d.secrets_ciphertext.as_ref() else {
                    return fail("The current version has no saved settings.".into()).await;
                };
                let bundle = snapshot::open_bundle(&state.keyring, d.org_id, d.resource_id, ct)
                    .await
                    .map_err(|e| JobError::permanent(e.to_string()))?;
                let Some(image) = d.image_digest.clone().or_else(|| d.image.clone()) else {
                    return fail("The current version has no app image.".into()).await;
                };
                let registry_auth = match run_pull_auth(state, &resource, &image)
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?
                {
                    Ok(a) => a,
                    Err(msg) => return fail(msg).await,
                };
                let mut workload = crate::deploy::workload(&resource, &d, &spec, &bundle, &image);
                workload.replicas = 1;
                workload.pre_deploy = None;
                workload.post_deploy = None;
                let name = container_name(&resource.slug, &cron.slug, run.id);
                let cmd = AgentCommand::DockerRunJob(Box::new(pb::DockerRunJob {
                    workload: Some(workload),
                    command: cron.command.clone(),
                    timeout_seconds: u32::try_from(cron.timeout_seconds).unwrap_or(600),
                    name,
                    registry_auth,
                    labels: [
                        (naming::LABEL_CRON_JOB.to_owned(), cron.id.to_string()),
                        (naming::LABEL_CRON_RUN.to_owned(), run.id.to_string()),
                    ]
                    .into_iter()
                    .collect(),
                }));
                let timeout =
                    Duration::from_secs(u64::try_from(cron.timeout_seconds).unwrap_or(600) + 300);
                let rec = hub
                    .dispatch(
                        server,
                        &cmd,
                        &DispatchOptions {
                            deliver_within: Duration::from_secs(120),
                            timeout: Some(timeout),
                            idempotency_key: Some(format!("cron-run:{}", run.id)),
                            requested_by: format!("cron-run:{}", run.id),
                        },
                    )
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?;
                db::start_cron_run(
                    &state.pool,
                    run.id,
                    DeploymentId::as_uuid(&d.release_id.unwrap_or(d.id)),
                    &image,
                    Some(rec.id.as_uuid()),
                )
                .await?;
                rec.id
            }
        };
        let wait_for =
            Duration::from_secs(u64::try_from(cron.timeout_seconds).unwrap_or(600) + 420);
        let outcome = tokio::select! {
            o = hub.wait(command_id, wait_for) => o,
            () = ctx.cancelled() => {
                let _ = hub.cancel(command_id, "The scheduled job was cancelled.").await;
                db::finish_cron_run(&state.pool, run.id, "cancelled", None, "cancelled").await?;
                return Err(JobError::Cancelled);
            }
        };
        let (st, code, msg) = match outcome {
            Ok(o) => match (o.state, &o.output) {
                (CommandState::Succeeded, Some(CommandOutput::DockerJob(j))) => {
                    if j.timed_out {
                        (
                            "timed_out",
                            Some(j.exit_code),
                            format!("The job timed out after {} seconds.", cron.timeout_seconds),
                        )
                    } else if j.exit_code == 0 {
                        ("succeeded", Some(0), String::new())
                    } else {
                        (
                            "failed",
                            Some(j.exit_code),
                            format!("Finished with an error (code {}).", j.exit_code),
                        )
                    }
                }
                (CommandState::Cancelled, _) => ("cancelled", None, "cancelled".to_owned()),
                (CommandState::TimedOut, _) => (
                    "timed_out",
                    None,
                    "The job didn’t finish in time.".to_owned(),
                ),
                _ => (
                    "failed",
                    None,
                    o.error_message.unwrap_or_else(|| {
                        format!(
                            "The server finished the command with this result: {}",
                            o.state.as_str()
                        )
                    }),
                ),
            },
            Err(e) => ("failed", None, e.to_string()),
        };
        db::finish_cron_run(&state.pool, run.id, st, code, &msg).await?;
        db::prune_cron_runs(&state.pool, cron.id, KEEP_RUNS).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    #[test]
    fn time_zones_and_dst() {
        let s = CronSchedule::parse("30 2 * * *").unwrap();
        let utc = time_zone("UTC").unwrap();
        assert_eq!(
            next_run(&s, &utc, at("2026-12-02T10:00:00Z")),
            Some(at("2026-12-03T02:30:00Z"))
        );
        let berlin = time_zone("Europe/Berlin").unwrap();
        // Winter: UTC+1.
        assert_eq!(
            next_run(&s, &berlin, at("2026-12-02T10:00:00Z")),
            Some(at("2026-12-03T01:30:00Z"))
        );
        // 2027-03-28 02:30 does not exist in Berlin (spring forward): runs
        // at the first instant after the gap (03:30 local = 01:30 UTC).
        assert_eq!(
            next_run(&s, &berlin, at("2027-03-27T12:00:00Z")),
            Some(at("2027-03-28T01:30:00Z"))
        );
        // 2027-10-31 02:30 happens twice (fall back): once, the first one.
        let first = next_run(&s, &berlin, at("2027-10-30T12:00:00Z")).unwrap();
        assert_eq!(first, at("2027-10-31T00:30:00Z"));
        let after = next_run(&s, &berlin, first).unwrap();
        assert_eq!(after, at("2027-11-01T01:30:00Z"));
        assert!(time_zone("Mars/Olympus").is_none());
        assert!(time_zone("").is_none());
    }

    #[test]
    fn run_container_names() {
        let id = Uuid::now_v7();
        let n = container_name("web", "nightly", id);
        assert!(n.starts_with("web-cron-nightly-"));
        assert_eq!(n.len(), "web-cron-nightly-".len() + 8);
        assert!(container_name(&"a".repeat(200), "j", id).len() <= 128);
    }
}
