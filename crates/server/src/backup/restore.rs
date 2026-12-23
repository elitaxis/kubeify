//! Restores and automatic restore tests.
//!
//! **Restore** (`backup.restore`): pick a stored copy the target's server
//! can read, optionally take a safety backup of the target first, unwrap
//! the content key, and send `BackupRestore` to the target's agent. The
//! agent downloads the ciphertext, checks the manifest MAC (and that it is
//! the manifest recorded at backup time), the stored SHA-256, every
//! frame's authentication tag and the plaintext SHA-256 **before** it
//! touches the target; only then does it restore:
//!
//! - SQL databases and MongoDB: the engine's restore tool inside the
//!   running target (`pg_restore --clean`, `mysql`, `mongorestore --drop`);
//! - Redis/Valkey and volumes: the target's containers are stopped, the
//!   data volume is rewritten by a helper container, the containers start
//!   again.
//!
//! **Restore test** (`backup.restore_test`): the same verification, then
//! a restore into a throwaway container (pinned engine image, generated
//! credentials, no network, its own volume) and an engine-specific check
//! (`SELECT 1` and a table count, `DBSIZE`, a collection count, a file
//! count); the container and volume are removed afterwards.
//!
//! **Kubernetes mode** ([`super::kube_run`]): the runner agent restores
//! through `pods/exec` with a per-run token; claims are rewritten from a
//! helper pod after their workloads were scaled to zero, and restore tests
//! run in a throwaway namespace. CSI snapshot backups restore inside the
//! cluster without an agent.

use std::collections::HashMap;
use std::time::Duration;

use kubeify_backup::artifact::Manifest;
use kubeify_core::deploy::naming;
use kubeify_core::ops::database::Engine;
use kubeify_core::{AgentCommandId, Error as CoreError, ResourceId, ServerId};
use kubeify_db::backups::{self as db, Backup, Restore};
use kubeify_db::deploy::{self as ddb, Resource};
use kubeify_db::queue::{CancelReason, EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::servers::{self as sdb, CommandState};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::{destinations, engines, events, run};
use crate::agents::commands::{AgentCommand, CommandOutcome, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, record_system};
use crate::state::AppState;

/// Runs one restore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreJob {
    /// The restore row.
    pub restore_id: Uuid,
    /// Back the target up first (restoring over existing data).
    #[serde(default)]
    pub safety_backup: bool,
    /// Volume restores into another resource: its mount name.
    #[serde(default)]
    pub target_volume: Option<String>,
}

impl Job for RestoreJob {
    const KIND: &'static str = "backup.restore";
    // Never re-run a restore blindly: a failed attempt is reported. A job
    // released at a control-plane restart runs again and takes over the
    // command its first attempt dispatched (DS 7–8 N12).
    const MAX_ATTEMPTS: u32 = 1;
}

/// The idempotency key of a restore's agent command.
fn restore_key(id: Uuid) -> String {
    format!("backup-restore:{id}")
}

/// The idempotency key of a restore test's agent command: one per test
/// (`run`, the job queued for it, `backups.restore_test_run`), so testing
/// the same backup on the same server again dispatches a new command
/// instead of returning the last test's finished one. Tests queued by an
/// older release have no run.
fn restore_test_key(backup: Uuid, run: Option<Uuid>) -> String {
    match run {
        Some(run) => format!("backup-restore-test:{backup}:{run}"),
        None => format!("backup-restore-test:{backup}"),
    }
}

/// What another control-plane instance needs to take a restore over
/// (`backup_restores.run_state`), recorded before the command is
/// dispatched (DS 7–8 N12): the server the command goes to and, in
/// Kubernetes mode, what to clean up once the agent answered.
///
/// Kubernetes restores record their plan before the first change to the
/// cluster and each step after it ([`super::kube_run::Journal`], final
/// council Sol #2); CSI snapshot restores have no server.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunState {
    #[serde(default)]
    server_id: Option<Uuid>,
    #[serde(default)]
    kubernetes: Option<super::kube_run::CleanupRecord>,
    /// A CSI snapshot restore that started changing the target and has not
    /// converged (final council round 2, Sol #3). Never written as
    /// `null` (final council round 3, Sol note).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<Recovering>,
}

/// A restore that keeps retrying to complete its recorded claim
/// replacement (`run_state.recovery`): it stays `running`, so the target
/// stays locked and the reconciler leaves its workloads alone, until the
/// replacement claim is there and checked and the workloads are scaled
/// back — or someone abandons it (audited). Retried by the scheduler's
/// sweep with backoff.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recovering {
    /// Why it is not done yet (the last attempt).
    pub reason: String,
    /// The restore's own failure before it became pending (recorded as
    /// its error if the original claim turns out to be intact).
    #[serde(default)]
    pub error: Option<String>,
    /// Attempts so far.
    #[serde(default)]
    pub attempts: u32,
    /// Not retried before (Unix seconds).
    #[serde(default)]
    pub next_at: i64,
}

/// Backoff after `attempts` recovery attempts: 15 s, doubling, at most
/// 10 minutes.
fn recovery_backoff(attempts: u32) -> i64 {
    15_i64
        .saturating_mul(1_i64 << attempts.saturating_sub(1).min(6))
        .min(600)
}

/// The pending recovery of a restore ([`Recovering`]), if any.
pub async fn recovery_of(
    state: &AppState,
    id: Uuid,
) -> Result<Option<Recovering>, kubeify_db::DbError> {
    Ok(run_state(state, id).await?.and_then(|rs| rs.recovery))
}

/// Records that a restore is pending recovery (one more attempt, the next
/// one after the backoff). The row stays `running`.
async fn note_pending(
    state: &AppState,
    id: Uuid,
    reason: &str,
    error: Option<&str>,
) -> Result<(), kubeify_db::DbError> {
    let prior = recovery_of(state, id).await?.unwrap_or_default();
    let attempts = prior.attempts.saturating_add(1);
    let next = Recovering {
        reason: reason.to_owned(),
        error: prior.error.or_else(|| error.map(str::to_owned)),
        attempts,
        next_at: time::OffsetDateTime::now_utc().unix_timestamp() + recovery_backoff(attempts),
    };
    tracing::warn!(restore = %id, attempts, reason,
        "the restore replaced its claim and cannot complete it yet; retrying later");
    let v = serde_json::to_value(&next).map_err(|e| kubeify_db::DbError::Decode(e.to_string()))?;
    db::set_restore_recovery(&state.pool, id, &v).await
}

async fn run_state(state: &AppState, id: Uuid) -> Result<Option<RunState>, kubeify_db::DbError> {
    Ok(db::restore_run_state(&state.pool, id)
        .await?
        .and_then(|v| serde_json::from_value(v).ok()))
}

/// The agent command an earlier attempt of the restore dispatched: the one
/// recorded on the row, else one found by its idempotency key (that
/// attempt died between dispatching and recording it).
async fn dispatched(
    state: &AppState,
    r: &Restore,
) -> Result<Option<AgentCommandId>, kubeify_db::DbError> {
    if let Some(c) = r.agent_command_id {
        return Ok(Some(AgentCommandId::from_uuid(c)));
    }
    let key = restore_key(r.id);
    if let Some(c) = sdb::live_command_by_key(&state.pool, &key).await? {
        return Ok(Some(c));
    }
    match run_state(state, r.id).await?.and_then(|rs| rs.server_id) {
        Some(server) => {
            sdb::command_id_by_key(&state.pool, ServerId::from_uuid(server), &key).await
        }
        None => Ok(None),
    }
}

/// Runs the cleanup an attempt of the restore recorded (helper pod, exec
/// grant, scaled-down workloads back to their recorded replicas; a claim
/// replacement whose original is gone is completed). Idempotent.
/// `restored`: the target now holds the restored claim (a CSI snapshot
/// restore that got that far); `pending`: such a restore has not
/// converged (the cluster cannot be reached, the replacement is not
/// there, or its workloads are not scaled back).
async fn recorded_cleanup(state: &AppState, id: Uuid) -> super::kube_run::Settled {
    let rs = match run_state(state, id).await {
        Ok(rs) => rs,
        Err(e) => {
            tracing::warn!(restore = %id, error = %e, "cannot read the restore's cleanup state");
            return super::kube_run::Settled {
                restored: false,
                pending: Some(format!(
                    "Kubeify couldn’t read the saved restore plan. Details: {e}"
                )),
            };
        }
    };
    match rs.and_then(|rs| rs.kubernetes) {
        Some(k) => match super::kube_run::Cleanup::from_record(state, &k).await {
            Some(c) => c.run().await,
            None => super::kube_run::Settled {
                restored: false,
                pending: k.claim_started().then(|| {
                    "Kubeify can’t reach the cluster to finish restoring the backup.".to_owned()
                }),
            },
        },
        None => super::kube_run::Settled::default(),
    }
}

/// The one volume (mount name) a restore backs up and overwrites:
/// resolved and checked when it was requested
/// (`backup_restores.target_volume`, final council Sol #3); restores
/// queued by older releases carry it in their job. Database backups
/// (Redis/Valkey rewrite the `data` volume) have none of their own.
fn restore_volume(
    source_kind: &str,
    backed_up: Option<&str>,
    recorded: Option<String>,
    job: Option<&str>,
) -> String {
    if source_kind != "volume" {
        return "data".to_owned();
    }
    recorded
        .or_else(|| job.or(backed_up).map(str::to_owned))
        .unwrap_or_else(|| "data".to_owned())
}

/// Checks, in Kubernetes mode, that the claim a restore replaces belongs
/// to the target (before the safety backup reads it): the claim's name
/// alone can match another resource's.
async fn check_target_claim(
    state: &AppState,
    b: &Backup,
    target: &Resource,
    volume: &str,
) -> Result<(), String> {
    let claim_backed =
        b.source_kind == "volume" || matches!(b.engine.as_deref(), Some("redis" | "valkey"));
    if !claim_backed {
        return Ok(());
    }
    // Docker mode: the agent checks the volume's labels before it reads
    // or writes it.
    let Some(site) = super::kube::site(state, target.environment_id).await? else {
        return Ok(());
    };
    super::kube::owned_claim(
        &site.client,
        site.ns(),
        &super::kube::claim_of(target, volume),
        target,
    )
    .await
    .map(|_| ())
}

/// Restore-tests one backup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreTestJob {
    /// The backup.
    pub backup_id: Uuid,
}

impl Job for RestoreTestJob {
    const KIND: &'static str = "backup.restore_test";
    const MAX_ATTEMPTS: u32 = 2;
}

/// Handler of [`RestoreJob`].
#[derive(Debug, Clone)]
pub struct RestoreHandler {
    /// Server state.
    pub state: AppState,
}

/// Handler of [`RestoreTestJob`].
#[derive(Debug, Clone)]
pub struct RestoreTestHandler {
    /// Server state.
    pub state: AppState,
}

/// Queues a restore test of a backup and records it as the backup's
/// current test. It counts against its org's share of the `backup` class
/// (`org`: the backup's org, DeepSeek final F1).
pub async fn queue_restore_test(
    state: &AppState,
    backup_id: Uuid,
    org: Uuid,
) -> Result<(), CoreError> {
    let q = state
        .queue
        .enqueue(
            &RestoreTestJob { backup_id },
            EnqueueOptions::new()
                .idempotency_key(format!("backup-restore-test:{backup_id}"))
                .fairness_key(crate::jobs::org_key(org)),
        )
        .await?;
    db::set_restore_test_run(&state.pool, backup_id, q.id().as_uuid()).await?;
    Ok(())
}

/// Queues a restore (in `conn`'s transaction).
pub async fn queue_restore(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Restore,
    job: &RestoreJob,
) -> Result<(), CoreError> {
    let q = state
        .queue
        .enqueue_in(
            &mut *conn,
            job,
            EnqueueOptions::new()
                .idempotency_key(format!("backup-restore:{}", r.id))
                .fairness_key(crate::jobs::org_key(r.org_id)),
        )
        .await?;
    db::set_restore_job(&mut *conn, r.id, q.id().as_uuid()).await?;
    Ok(())
}

fn manifest_of(b: &Backup) -> Result<Manifest, String> {
    let m = b.manifest.clone().ok_or_else(|| {
        "This backup didn’t finish and has no file list. Choose another backup.".to_owned()
    })?;
    serde_json::from_value(m)
        .map_err(|e| format!("Kubeify couldn’t read the backup file list. Details: {e}"))
}

/// The stored copy to read from: `prefer` when given, else the first one
/// usable from `server` (local disk on that server first, then the mesh,
/// then object storage and SFTP).
pub async fn pick_copy(
    state: &AppState,
    b: &Backup,
    prefer: Option<Uuid>,
    server: ServerId,
) -> Result<db::Destination, String> {
    let copies = db::list_copies(&state.pool, &[b.id])
        .await
        .map_err(|e| e.to_string())?;
    let mut candidates = Vec::new();
    for c in copies.iter().filter(|c| c.status == "stored") {
        if prefer.is_some_and(|p| p != c.destination_id) {
            continue;
        }
        if let Some(d) = db::get_destination(&state.pool, c.destination_id)
            .await
            .map_err(|e| e.to_string())?
            && destinations::usable_from(&d, server).is_ok()
        {
            candidates.push(d);
        }
    }
    let rank = |d: &db::Destination| match d.kind.as_str() {
        "local" => 0,
        "mesh" => 1,
        _ => 2,
    };
    candidates.sort_by_key(rank);
    candidates.into_iter().next().ok_or_else(|| {
        if prefer.is_some() {
            "The server can’t read this backup at the chosen destination. Choose another destination.".to_owned()
        } else {
            "The server can’t read any saved copies of this backup.".to_owned()
        }
    })
}

/// The restore target of a backup in `target` (`volume`: the restore's
/// one target volume).
async fn target_for(
    state: &AppState,
    b: &Backup,
    target: &Resource,
    volume: &str,
) -> Result<pb::BackupRestoreArtifact, String> {
    let manifest = manifest_of(b)?;
    match b.source_kind.as_str() {
        "database" => {
            let engine = b
                .engine
                .as_deref()
                .and_then(Engine::parse)
                .ok_or_else(|| "The backup doesn’t list a database type.".to_owned())?;
            let t = kubeify_db::ops::get_database(&state.pool, target.id.as_uuid())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Choose a database to restore into.".to_owned())?;
            if Engine::parse(&t.engine) != Some(engine) {
                return Err(format!(
                    "This backup contains a {} database export. The selected database runs {}. Choose a matching database.",
                    engine.label(),
                    t.engine
                ));
            }
            let target_res = target.id.to_string();
            match engines::restore(engine) {
                Some(cmd) => {
                    let source_db = manifest
                        .meta
                        .labels
                        .get("database")
                        .cloned()
                        .unwrap_or_default();
                    Ok(pb::BackupRestoreArtifact {
                        name: engines::DATABASE_ARTIFACT.into(),
                        target: Some(pb::backup_restore_artifact::Target::Exec(
                            pb::BackupExecTarget {
                                container: String::new(),
                                resource_id: target_res,
                                command: cmd,
                                env: engines::restore_env(engine, &source_db),
                            },
                        )),
                    })
                }
                None => Ok(pb::BackupRestoreArtifact {
                    name: engines::DATABASE_ARTIFACT.into(),
                    target: Some(pb::backup_restore_artifact::Target::Volume(
                        pb::BackupVolumeTarget {
                            volume: naming::private_volume(target.id.as_uuid(), "data"),
                            resource_id: target_res,
                            helper_image: super::HELPER_IMAGE.into(),
                            mode: "script".into(),
                            script: engines::REDIS_RESTORE_SCRIPT.into(),
                            stop_containers: true,
                            ..Default::default()
                        },
                    )),
                }),
            }
        }
        "volume" => Ok(pb::BackupRestoreArtifact {
            name: engines::VOLUME_ARTIFACT.into(),
            target: Some(pb::backup_restore_artifact::Target::Volume(
                pb::BackupVolumeTarget {
                    volume: run::docker_volume(target, volume),
                    resource_id: target.id.to_string(),
                    helper_image: super::HELPER_IMAGE.into(),
                    mode: "tar".into(),
                    stop_containers: true,
                    ..Default::default()
                },
            )),
        }),
        other => Err(format!(
            "Kubeify doesn’t recognize this backup source ({other})."
        )),
    }
}

/// Waits until a freshly created resource has a running release.
async fn wait_ready(
    state: &AppState,
    id: ResourceId,
    timeout: Duration,
) -> Result<Resource, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let r = ddb::get_resource(&state.pool, id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "The resource you chose to restore into no longer exists.".to_owned())?;
        // Docker mode places it at creation; Kubernetes mode has no server.
        if r.current_deployment_id.is_some() {
            return Ok(r);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("The new resource didn’t finish its first deploy in time.".into());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn dispatch_restore(
    state: &AppState,
    server: ServerId,
    b: &Backup,
    source: &db::Destination,
    artifacts: Vec<pb::BackupRestoreArtifact>,
    verify_only: bool,
    key: &str,
) -> Result<AgentCommandId, String> {
    let manifest = manifest_of(b)?;
    // The agent binds the restore to the manifest recorded when the backup
    // was made; never dispatch without it (GLM R1 low 8).
    let expected_mac = b
        .manifest_mac
        .clone()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| {
            "Kubeify can’t verify the backup’s file list, so it can’t safely restore this copy. Choose another backup."
                .to_owned()
        })?;
    let cek = run::unwrap_cek(state, Some(b.org_id), b.id, &manifest.key_wraps)
        .await
        .map_err(|e| e.to_string())?;
    let spec = destinations::synced_spec(state, source, server)
        .await
        .map_err(|e| e.to_string())?;
    let cmd = AgentCommand::BackupRestore(Box::new(pb::BackupRestore {
        backup_id: b.id.to_string(),
        dir: b.dir.clone(),
        cek: cek.as_bytes().to_vec(),
        source: Some(spec),
        artifacts,
        expected_manifest_mac: expected_mac,
        verify_only,
    }));
    let rec = super::hub(state)
        .map_err(|e| e.to_string())?
        .dispatch(
            server,
            &cmd,
            &DispatchOptions {
                deliver_within: Duration::from_secs(120),
                timeout: Some(super::RUN_TIMEOUT),
                idempotency_key: Some(key.to_owned()),
                requested_by: key.to_owned(),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(rec.id)
}

/// Waits for a restore command's answer. `None`: this worker is stopping
/// (or lost the job); the command keeps running and whoever runs the job
/// next — or the scheduler's sweep — takes it over, so nothing it uses is
/// torn down here (DS 7–8 N12).
async fn await_restore(
    state: &AppState,
    command: AgentCommandId,
    ctx: &JobContext,
) -> Option<Result<pb::BackupRestoreResult, String>> {
    let hub = match super::hub(state) {
        Ok(h) => h,
        Err(e) => return Some(Err(e.to_string())),
    };
    // Once the agent reported that the write started, wait for its answer
    // past this bound (the agent never drops the write): the caller's
    // cleanup (helper pod, exec grant, scaled-down workloads), the restore
    // row and the resource lock must outlive it (DS 7–8 N6).
    let wait = hub.wait_write(command, super::RUN_TIMEOUT + Duration::from_secs(600));
    tokio::pin!(wait);
    let o = tokio::select! {
        o = &mut wait => o,
        () = ctx.cancelled() => {
            if matches!(
                ctx.cancel_reason(),
                Some(CancelReason::Shutdown | CancelReason::LeaseLost)
            ) {
                tracing::info!(command = %command,
                    "leaving the restore command running for the next attempt");
                return None;
            }
            // The agent stops only before it writes to the target (then
            // the command ends cancelled); a write that started finishes.
            // Wait for what really happened.
            let _ = hub.cancel(command, "Cancelled the restore.").await;
            wait.await
        }
    };
    Some(o.map_err(|e| e.to_string()).and_then(restore_result))
}

/// The restore result of a finished command.
fn restore_result(o: CommandOutcome) -> Result<pb::BackupRestoreResult, String> {
    match (o.state, o.output) {
        (CommandState::Succeeded, Some(CommandOutput::BackupRestore(r))) => Ok(*r),
        (CommandState::Cancelled, _) => Err("cancelled".into()),
        (st, _) => Err(o.error_message.unwrap_or_else(|| {
            format!(
                "The server finished the command with this result: {}",
                st.as_str()
            )
        })),
    }
}

async fn restore_event(
    state: &AppState,
    r: &Restore,
    b: &Backup,
    action: &str,
    meta: serde_json::Value,
) {
    let target = crate::audit::AuditTarget::org(
        kubeify_core::OrgId::from_uuid(r.org_id),
        "resource",
        r.target_resource_id.unwrap_or(r.id),
        &r.target_resource_name,
    );
    let target = match r.target_resource_id {
        Some(id) => match ddb::get_resource(&state.pool, ResourceId::from_uuid(id)).await {
            Ok(Some(t)) => target
                .in_project(t.project_id)
                .in_environment(t.environment_id),
            _ => target,
        },
        None => target,
    };
    let mut meta = meta;
    if let Some(o) = meta.as_object_mut() {
        o.insert("restore_id".into(), json!(r.id));
        o.insert("backup_id".into(), json!(b.id));
        o.insert("mode".into(), json!(r.mode));
        o.insert("source_resource".into(), json!(b.resource_name));
    }
    // The audit entry and its notification (Phase 9) commit together.
    let event = crate::notify::sources::restore(action, r, b, &target, &meta);
    let res = async {
        let mut tx = state.pool.begin().await?;
        record_system(&mut tx, AuditEntry::new(action, target).metadata(meta)).await?;
        if let Some(ev) = event {
            crate::notify::emit(&mut tx, ev).await?;
        }
        tx.commit().await?;
        Ok::<(), kubeify_db::DbError>(())
    }
    .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, "cannot record the restore event");
    }
}

/// Finishes a restore row from its outcome (once) and records the event.
async fn finalize(
    state: &AppState,
    r: &Restore,
    b: &Backup,
    outcome: Result<pb::BackupRestoreResult, String>,
) -> Result<(), kubeify_db::DbError> {
    let fresh = db::get_restore(&state.pool, r.id)
        .await?
        .unwrap_or_else(|| r.clone());
    match outcome {
        Ok(res) => {
            if db::finish_restore(&state.pool, fresh.id, "succeeded", None).await? {
                let bytes: u64 = res.artifacts.iter().map(|a| a.bytes).sum();
                restore_event(
                    state,
                    &fresh,
                    b,
                    "restore.succeeded",
                    json!({"bytes": bytes}),
                )
                .await;
            }
        }
        Err(e) => {
            let st = if e == "cancelled" {
                "cancelled"
            } else {
                "failed"
            };
            if db::finish_restore(&state.pool, fresh.id, st, Some(&e)).await? {
                restore_event(
                    state,
                    &fresh,
                    b,
                    &format!("restore.{st}"),
                    json!({"error": e}),
                )
                .await;
            }
        }
    }
    if let Some(t) = fresh.target_resource_id {
        crate::deploy::status::refresh(state, ResourceId::from_uuid(t)).await;
    }
    Ok(())
}

/// A restore whose job ended without finishing it (its instance died, or
/// the job was failed by the lease reaper): finished from its agent
/// command once that command answered, after the cleanup its attempt
/// recorded. While the command is live the row stays `running`: the agent
/// may be writing the target, which stays locked (no backup, restore or
/// reconciler scale-up) until it answers (DS 7–8 N12). Without a command
/// nothing was written: it failed.
pub async fn finish_stuck(state: &AppState, id: Uuid) -> Result<(), kubeify_db::DbError> {
    let Some(r) = db::get_restore(&state.pool, id).await? else {
        return Ok(());
    };
    // Pending recovery: retried after its backoff.
    let recovering = recovery_of(state, id).await?;
    if recovering
        .as_ref()
        .is_some_and(|p| p.next_at > time::OffsetDateTime::now_utc().unix_timestamp())
    {
        return Ok(());
    }
    let outcome = match dispatched(state, &r).await? {
        Some(c) => match sdb::get_command(&state.pool, c).await? {
            Some(rec) if !rec.state.is_terminal() => {
                tracing::debug!(restore = %id, command = %c,
                    "the interrupted restore's command is still running; waiting for it");
                return Ok(());
            }
            Some(rec) => restore_result(CommandOutcome::from_record(&rec)),
            // Pruned long ago.
            None => Err("The restore was interrupted.".to_owned()),
        },
        None => Err("The restore was interrupted.".to_owned()),
    };
    let settled = recorded_cleanup(state, id).await;
    // A CSI snapshot restore past the deletion of its original claim that
    // cannot complete yet stays running (final council round 2, Sol #3).
    if let Some(why) = &settled.pending {
        return note_pending(state, id, why, None).await;
    }
    // No command: a CSI snapshot restore whose original claim was already
    // replaced (the cleanup completed it) did restore the target; one that
    // converged without replacing it failed with its own error.
    let outcome = match outcome {
        Err(_) if settled.restored => Ok(pb::BackupRestoreResult::default()),
        Err(e) => Err(recovering.and_then(|p| p.error).unwrap_or(e)),
        o => o,
    };
    match db::get_backup(&state.pool, r.backup_id).await? {
        Some(b) => finalize(state, &r, &b, outcome).await,
        None => db::finish_restore(
            &state.pool,
            id,
            "failed",
            Some("This backup no longer exists."),
        )
        .await
        .map(|_| ()),
    }
}

/// Cancels a restore whose job is gone (taken over after a crash). A
/// command an attempt left running is asked to stop (it stops only before
/// it writes the target) and the row is left to [`finish_stuck`], which
/// records what really happened. A command that already answered (or was
/// pruned) is finished now by [`finish_stuck`]: its real result, after the
/// cleanup the attempt recorded (DS 7–8 R5 note 2). False when no command
/// was dispatched: nothing reached the agent, the caller cancels the row
/// (after this ran the recorded cleanup of a prepare that got that far).
pub async fn cancel_orphaned(state: &AppState, r: &Restore) -> Result<bool, kubeify_db::DbError> {
    let Some(c) = dispatched(state, r).await? else {
        // A CSI snapshot restore past the deletion of the original claim
        // cannot be stopped: the cleanup completes it, and that is what
        // gets recorded — or, while it cannot, it stays running (pending
        // recovery, retried by the sweep).
        let settled = recorded_cleanup(state, r.id).await;
        if let Some(why) = &settled.pending {
            note_pending(state, r.id, why, None).await?;
            return Ok(true);
        }
        if settled.restored
            && let Some(b) = db::get_backup(&state.pool, r.backup_id).await?
        {
            finalize(state, r, &b, Ok(pb::BackupRestoreResult::default())).await?;
            return Ok(true);
        }
        return Ok(false);
    };
    match sdb::get_command(&state.pool, c).await? {
        Some(rec) if !rec.state.is_terminal() => {
            match super::hub(state) {
                Ok(hub) => {
                    let _ = hub.cancel(c, "Cancelled through the API.").await;
                }
                Err(e) => {
                    tracing::warn!(restore = %r.id, error = %e,
                        "cannot ask the agent to stop the restore");
                }
            }
            Ok(true)
        }
        _ => {
            finish_stuck(state, r.id).await?;
            Ok(true)
        }
    }
}

impl JobHandler for RestoreHandler {
    type Job = RestoreJob;

    async fn handle(&self, job: RestoreJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(r) = db::get_restore(&state.pool, job.restore_id).await? else {
            return Ok(());
        };
        if !matches!(r.status.as_str(), "queued" | "running") {
            return Ok(());
        }
        let Some(b) = db::get_backup(&state.pool, r.backup_id).await? else {
            db::finish_restore(
                &state.pool,
                r.id,
                "failed",
                Some("This backup no longer exists."),
            )
            .await?;
            return Ok(());
        };
        // An earlier attempt (released at a control-plane restart) already
        // dispatched the agent command: never prepare again — that would
        // take a safety backup of a half-written target and delete the
        // helper pod and exec grant the agent writes through. Wait for
        // that command, then clean up what the attempt recorded (DS 7–8
        // N12).
        if let Some(cmd) = dispatched(state, &r).await? {
            db::start_restore(&state.pool, r.id, Some(cmd.as_uuid()), None).await?;
            let Some(outcome) = await_restore(state, cmd, &ctx).await else {
                return Err(JobError::Cancelled);
            };
            recorded_cleanup(state, r.id).await;
            finalize(state, &r, &b, outcome).await?;
            return Ok(());
        }
        let prior = run_state(state, r.id).await?.and_then(|rs| rs.kubernetes);
        let journal = super::kube_run::Journal {
            state,
            restore: r.id,
            server: None,
        };
        // A CSI snapshot restore that started changing the target finishes
        // from its record: the replacement claim recorded before the
        // original was touched, the original replica counts (final council
        // Sol #2).
        if let Some(k) = prior.as_ref().filter(|k| k.claim_started()) {
            db::start_restore(&state.pool, r.id, None, None).await?;
            let outcome = match super::kube_run::resume_snapshot(state, k, &journal).await {
                Ok(super::kube_run::Recovery::Done) => Ok(pb::BackupRestoreResult::default()),
                Ok(super::kube_run::Recovery::Pending { reason, error }) => {
                    note_pending(state, r.id, &reason, error.as_deref()).await?;
                    return Ok(());
                }
                Err(e) => Err(e),
            };
            finalize(state, &r, &b, outcome).await?;
            return Ok(());
        }
        // An earlier attempt that prepared but never dispatched: undo what
        // it set up (it wrote nothing) before preparing again; the replica
        // counts it recorded still win over what runs now.
        recorded_cleanup(state, r.id).await;
        let volume = restore_volume(
            &b.source_kind,
            b.volume.as_deref(),
            db::restore_target_volume(&state.pool, r.id).await?,
            job.target_volume.as_deref(),
        );
        let mut interrupted = false;
        let mut pending: Option<(String, Option<String>)> = None;
        let outcome: Result<pb::BackupRestoreResult, String> = async {
            let target_id = r.target_resource_id.ok_or_else(|| {
                "The resource you chose to restore into no longer exists.".to_owned()
            })?;
            // A new volume resource has no deployment to wait for.
            let target = if r.mode == "new" && b.source_kind == "database" {
                wait_ready(
                    state,
                    ResourceId::from_uuid(target_id),
                    Duration::from_secs(900),
                )
                .await?
            } else {
                ddb::get_resource(&state.pool, ResourceId::from_uuid(target_id))
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| {
                        "The resource you chose to restore into no longer exists.".to_owned()
                    })?
            };
            if target.deleted_at.is_some() {
                return Err("The resource you chose to restore into was deleted.".into());
            }
            if r.mode != "new" {
                check_target_claim(state, &b, &target, &volume).await?;
            }
            // CSI snapshots restore inside the cluster (no agent, no data
            // through Kubeify): a safety snapshot first, then the claim is
            // replaced by one restored from the snapshot.
            if b.method == "snapshot" {
                if job.safety_backup && r.mode != "new" {
                    let sb = safety_backup(state, &b, &target, Vec::new(), &r, &volume).await?;
                    db::start_restore(&state.pool, r.id, None, Some(sb))
                        .await
                        .map_err(|e| e.to_string())?;
                }
                if let super::kube_run::Recovery::Pending { reason, error } =
                    super::kube_run::restore_snapshot(state, &b, &target, &volume, &journal).await?
                {
                    pending = Some((reason, error));
                }
                return Ok(pb::BackupRestoreResult::default());
            }
            // Kubernetes mode: the pipeline runs on a runner agent.
            let site = super::kube::site(state, target.environment_id).await?;
            let server = match &site {
                Some(s) => {
                    super::kube::runner(state, s.cluster(), target.org_id, Some(&target)).await?
                }
                None => target.server_id.ok_or_else(|| {
                    "Choose a server for the resource you’re restoring into.".to_owned()
                })?,
            };
            let source = pick_copy(state, &b, r.destination_id, server).await?;
            // Safety backup of the data about to be replaced (while the
            // target still runs).
            let mut safety = None;
            if job.safety_backup && r.mode != "new" {
                let sb = safety_backup(state, &b, &target, vec![source.id], &r, &volume).await?;
                safety = Some(sb);
            }
            let (artifact, cleanup) = match &site {
                Some(site) => {
                    if r.mode == "new" && b.source_kind == "volume" {
                        let size = b
                            .kubernetes
                            .as_ref()
                            .and_then(|k| k["claim_size"].as_str())
                            .map(str::to_owned);
                        super::kube_run::ensure_new_claim(&target, site, size.as_deref()).await?;
                    }
                    let source_db = manifest_of(&b)?
                        .meta
                        .labels
                        .get("database")
                        .cloned()
                        .unwrap_or_default();
                    let p = super::kube_run::prepare_restore(
                        state,
                        &b,
                        &source_db,
                        &target,
                        &volume,
                        site,
                        r.id,
                        &super::kube_run::Journal {
                            server: Some(server.as_uuid()),
                            ..journal
                        },
                        prior.as_ref(),
                    )
                    .await?;
                    (p.artifact, Some(p.cleanup))
                }
                None => (target_for(state, &b, &target, &volume).await?, None),
            };
            let res = async {
                // Recorded before the dispatch, so any instance can take
                // the restore over and clean up (DS 7–8 N12).
                let rs = RunState {
                    server_id: Some(server.as_uuid()),
                    kubernetes: cleanup.as_ref().and_then(super::kube_run::Cleanup::record),
                    recovery: None,
                };
                let rs = serde_json::to_value(&rs).map_err(|e| e.to_string())?;
                db::set_restore_run_state(&state.pool, r.id, &rs)
                    .await
                    .map_err(|e| e.to_string())?;
                let cmd = dispatch_restore(
                    state,
                    server,
                    &b,
                    &source,
                    vec![artifact],
                    false,
                    &restore_key(r.id),
                )
                .await?;
                db::start_restore(&state.pool, r.id, Some(cmd.as_uuid()), safety)
                    .await
                    .map_err(|e| e.to_string())?;
                match await_restore(state, cmd, &ctx).await {
                    Some(o) => o,
                    None => {
                        interrupted = true;
                        Err("interrupted".to_owned())
                    }
                }
            }
            .await;
            // Interrupted: the command and what it uses stay for the next
            // attempt.
            if !interrupted && let Some(c) = cleanup {
                c.run().await;
            }
            res
        }
        .await;
        if interrupted {
            return Err(JobError::Cancelled);
        }
        // The original claim is gone and the replacement is not complete:
        // the restore stays running and the sweep retries it.
        if let Some((reason, error)) = pending {
            note_pending(state, r.id, &reason, error.as_deref()).await?;
            return Ok(());
        }
        finalize(state, &r, &b, outcome).await?;
        Ok(())
    }
}

/// Gives up on a restore pending recovery ([`Recovering`]): finished as
/// failed with what is left to do, so the target is unlocked (its
/// workloads then come back with whatever claim is there; the snapshot
/// still holds the data). `None` when it was not pending.
pub async fn abandon_recovery(
    state: &AppState,
    r: &Restore,
) -> Result<Option<Recovering>, kubeify_db::DbError> {
    let Some(p) = recovery_of(state, r.id).await? else {
        return Ok(None);
    };
    let msg = format!(
        "Recovery stopped before Kubeify finished restoring storage ({}). The snapshot still holds the data.",
        p.reason
    );
    match db::get_backup(&state.pool, r.backup_id).await? {
        Some(b) => finalize(state, r, &b, Err(msg)).await?,
        None => {
            db::finish_restore(&state.pool, r.id, "failed", Some(&msg)).await?;
        }
    }
    Ok(Some(p))
}

/// Backs the target up (to the destination the restore reads from; a
/// snapshot for snapshot restores) before it is overwritten: the same
/// volume the restore writes (`volume`, final council Sol #3). Returns the
/// safety backup's ID.
async fn safety_backup(
    state: &AppState,
    b: &Backup,
    target: &Resource,
    destinations: Vec<Uuid>,
    r: &Restore,
    volume: &str,
) -> Result<Uuid, String> {
    let nb = run::NewBackup {
        trigger: "pre_restore",
        policy_id: None,
        source_kind: b.source_kind.clone(),
        volume: if b.source_kind == "volume" {
            Some(volume.to_owned())
        } else {
            b.volume.clone()
        },
        destinations,
        scheduled_for: None,
        requested_by: r.requested_by,
        restore_test: false,
        method: b.method.clone(),
    };
    let mut conn = state.pool.acquire().await.map_err(|e| e.to_string())?;
    let sb = run::insert_backup_row(&mut conn, target, &nb)
        .await
        .map_err(|e| e.to_string())?;
    drop(conn);
    db::start_restore(&state.pool, r.id, None, Some(sb.id))
        .await
        .map_err(|e| e.to_string())?;
    let done = run::perform(state, &sb, None)
        .await
        .map_err(|e| e.to_string())?;
    if done.status != "succeeded" {
        return Err(format!(
            "Kubeify couldn’t back up the current data, so nothing was restored. Details: {}",
            done.error.unwrap_or_default()
        ));
    }
    Ok(sb.id)
}

impl JobHandler for RestoreTestHandler {
    type Job = RestoreTestJob;

    async fn handle(&self, job: RestoreTestJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(b) = db::get_backup(&state.pool, job.backup_id).await? else {
            return Ok(());
        };
        if !matches!(b.status.as_str(), "succeeded" | "partial") {
            return Ok(());
        }
        // One command per test: keyed by this test's job, which a re-run
        // of the job (released at a restart) shares.
        let run = ctx.id().as_uuid();
        let recorded = db::restore_test_run(&state.pool, b.id).await?;
        match recorded {
            Some(r) if r != run => {
                tracing::info!(backup = %b.id, job = %run,
                    "a newer restore test of the backup was requested; skipping this one");
                return Ok(());
            }
            Some(_) => {}
            None => db::set_restore_test_run(&state.pool, b.id, run).await?,
        }
        db::set_restore_test(&state.pool, b.id, "running", None, None).await?;
        let key = restore_test_key(b.id, Some(run));
        let mut interrupted = false;
        let outcome: Result<pb::BackupRestoreResult, String> = async {
            if b.method == "snapshot" {
                return Err(
                    "Snapshots stay in the cluster and don’t support restore tests.".into(),
                );
            }
            // Kubernetes mode: a throwaway namespace in the backup's cluster.
            let site = super::kube::site(
                state,
                kubeify_core::EnvironmentId::from_uuid(b.environment_id),
            )
            .await?;
            // An earlier attempt (released at a control-plane restart) left
            // its command running: wait for it instead of recreating the
            // namespace it restores into (DS 7–8 N12).
            let mut live = sdb::live_command_by_key(&state.pool, &key)
                .await
                .map_err(|e| e.to_string())?;
            if live.is_none() && recorded.is_none() {
                // Queued by an older release, whose commands are keyed
                // by the backup only.
                live = sdb::live_command_by_key(&state.pool, &restore_test_key(b.id, None))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if let Some(cmd) = live {
                let Some(res) = await_restore(state, cmd, &ctx).await else {
                    interrupted = true;
                    return Err("interrupted".to_owned());
                };
                if let Some(site) = &site {
                    super::kube_run::restore_test_cleanup(site, b.id)
                        .run()
                        .await;
                }
                return res;
            }
            // The test runs where the backup ran (its engine image is there).
            let server = match &site {
                Some(s) => {
                    let res = match b.resource_id {
                        Some(id) => ddb::get_resource(&state.pool, ResourceId::from_uuid(id))
                            .await
                            .ok()
                            .flatten(),
                        None => None,
                    };
                    super::kube::runner(
                        state,
                        s.cluster(),
                        kubeify_core::OrgId::from_uuid(b.org_id),
                        res.as_ref(),
                    )
                    .await?
                }
                None => b
                    .server_id
                    .map(ServerId::from_uuid)
                    .ok_or_else(|| "No server is assigned to this backup.".to_owned())?,
            };
            let source = pick_copy(state, &b, None, server).await?;
            let name = format!("kubeify-restoretest-{}", &b.id.simple().to_string()[..12]);
            let labels = HashMap::from([
                (naming::LABEL_MANAGED.to_owned(), "true".to_owned()),
                (naming::LABEL_ROLE.to_owned(), "restore-test".to_owned()),
                (
                    naming::LABEL_RESOURCE.to_owned(),
                    b.resource_id.unwrap_or(b.id).to_string(),
                ),
                ("kubeify.backup".to_owned(), b.id.to_string()),
            ]);
            let target = match b.source_kind.as_str() {
                "database" => {
                    let resource = b
                        .resource_id
                        .ok_or_else(|| "This resource was deleted.".to_owned())?;
                    let (engine, image) = run::database_image(state, resource)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| {
                            "Kubeify couldn’t identify the database image.".to_owned()
                        })?;
                    let manifest = manifest_of(&b)?;
                    let source_db = manifest
                        .meta
                        .labels
                        .get("database")
                        .cloned()
                        .unwrap_or_default();
                    engines::scratch(
                        engine,
                        &image,
                        &source_db,
                        &name,
                        super::HELPER_IMAGE,
                        labels,
                    )
                }
                _ => engines::volume_scratch(&name, super::HELPER_IMAGE, labels),
            };
            let (artifact, cleanup) = match &site {
                Some(site) => {
                    let p = super::kube_run::prepare_restore_test(state, &b, site, &target).await?;
                    (p.artifact, Some(p.cleanup))
                }
                None => (
                    pb::BackupRestoreArtifact {
                        name: if b.source_kind == "database" {
                            engines::DATABASE_ARTIFACT.into()
                        } else {
                            engines::VOLUME_ARTIFACT.into()
                        },
                        target: Some(pb::backup_restore_artifact::Target::Scratch(target)),
                    },
                    None,
                ),
            };
            let res = async {
                let cmd = dispatch_restore(state, server, &b, &source, vec![artifact], false, &key)
                    .await?;
                match await_restore(state, cmd, &ctx).await {
                    Some(o) => o,
                    None => {
                        interrupted = true;
                        Err("interrupted".to_owned())
                    }
                }
            }
            .await;
            if !interrupted && let Some(c) = cleanup {
                c.run().await;
            }
            res
        }
        .await;
        if interrupted {
            return Err(JobError::Cancelled);
        }
        let (status, msg, output) = test_verdict(&b, outcome);
        db::set_restore_test(&state.pool, b.id, status, Some(&msg), output.as_deref()).await?;
        test_event(state, &b, status, &msg, output.as_deref()).await;
        Ok(())
    }
}

/// What a restore test's outcome records: status, message and the
/// verification output.
fn test_verdict(
    b: &Backup,
    outcome: Result<pb::BackupRestoreResult, String>,
) -> (&'static str, String, Option<String>) {
    match outcome {
        Ok(res) => {
            let a = res.artifacts.first().cloned().unwrap_or_default();
            let passed = a.exit_code == 0;
            let output = a.verify_output.trim().to_owned();
            let msg = if passed {
                format!(
                    "Restored {} bytes to a temporary {} and checked the data.",
                    a.bytes,
                    if b.kubernetes.is_some() {
                        "copy in an isolated part of the cluster"
                    } else {
                        "container"
                    }
                )
            } else {
                format!("the verification exited with status {}", a.exit_code)
            };
            (if passed { "passed" } else { "failed" }, msg, Some(output))
        }
        Err(e) => ("failed", e, None),
    }
}

async fn test_event(state: &AppState, b: &Backup, status: &str, msg: &str, output: Option<&str>) {
    let (action, meta) = match (status, output) {
        ("passed", Some(o)) => (
            "backup.restore_test_passed",
            json!({"message": msg, "output": o}),
        ),
        (_, Some(o)) => (
            "backup.restore_test_failed",
            json!({"message": msg, "output": o}),
        ),
        (_, None) => ("backup.restore_test_failed", json!({"message": msg})),
    };
    let _ = events::record(state, action, b, meta).await;
}

/// A restore test whose job ended without finishing it (control-plane
/// crash): finished from its agent command once that answered — its real
/// result, after removing the scratch namespace (Kubernetes) — like
/// [`finish_stuck`] does for restores (DS 7–8 R5 note 1). Left alone while
/// the command is live (the agent may still read the backup); without a
/// command it failed.
pub async fn finish_stuck_test(state: &AppState, backup: Uuid) -> Result<(), kubeify_db::DbError> {
    let Some(b) = db::get_backup(&state.pool, backup).await? else {
        return Ok(());
    };
    let run = db::restore_test_run(&state.pool, b.id).await?;
    let key = restore_test_key(b.id, run);
    let outcome = match sdb::last_command_by_key(&state.pool, &key).await? {
        Some(rec) if !rec.state.is_terminal() => return Ok(()),
        Some(rec) => restore_result(CommandOutcome::from_record(&rec)),
        None => Err("The restore test was interrupted.".to_owned()),
    };
    match super::kube::site(
        state,
        kubeify_core::EnvironmentId::from_uuid(b.environment_id),
    )
    .await
    {
        Ok(Some(site)) => {
            let _ = super::kube_run::restore_test_cleanup(&site, b.id)
                .run()
                .await;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::warn!(backup = %b.id, error = %e,
                "cannot reach the cluster to remove the restore test's namespace");
        }
    }
    let (status, msg, output) = test_verdict(&b, outcome);
    if db::finish_restore_test(&state.pool, b.id, status, Some(&msg), output.as_deref()).await? {
        tracing::warn!(backup = %b.id, status, "finished an interrupted restore test");
        test_event(state, &b, status, &msg, output.as_deref()).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_volume_per_restore() {
        let up = Some("uploads");
        // Recorded on the restore row: that one, whatever else says.
        assert_eq!(
            restore_volume("volume", up, Some("cache".into()), Some("x")),
            "cache"
        );
        // Queued by an older release: the job's, else the backup's.
        assert_eq!(restore_volume("volume", up, None, Some("logs")), "logs");
        assert_eq!(restore_volume("volume", up, None, None), "uploads");
        assert_eq!(restore_volume("volume", None, None, None), "data");
        // Redis/Valkey dumps rewrite the `data` volume.
        assert_eq!(
            restore_volume("database", None, Some("x".into()), None),
            "data"
        );
    }

    #[test]
    fn recovery_backs_off_to_ten_minutes() {
        assert_eq!(recovery_backoff(1), 15);
        assert_eq!(recovery_backoff(2), 30);
        assert_eq!(recovery_backoff(5), 240);
        assert_eq!(recovery_backoff(6), 480);
        assert_eq!(recovery_backoff(7), 600);
        assert_eq!(recovery_backoff(u32::MAX), 600);
    }

    #[test]
    fn run_states_of_older_releases_still_read() {
        let server = Uuid::now_v7();
        let old: RunState = serde_json::from_value(json!({
            "server_id": server,
            "kubernetes": {"cluster_id": Uuid::nil(), "namespace": "ns", "grant": "g",
                           "helper": "g", "scaled": [["StatefulSet", "db", 1]]},
        }))
        .unwrap();
        assert_eq!(old.server_id, Some(server));
        let k = old.kubernetes.unwrap();
        assert!(k.steps.is_empty() && k.claim.is_none() && !k.claim_started());
        // A CSI restore has no server.
        let csi: RunState = serde_json::from_value(json!({
            "server_id": null,
            "kubernetes": {"cluster_id": Uuid::nil(), "namespace": "ns",
                           "steps": ["scaled"],
                           "claim": {"name": "c", "object": {}, "replace": true}},
        }))
        .unwrap();
        assert!(csi.recovery.is_none(), "not pending");
        let k = csi.kubernetes.unwrap();
        assert!(csi.server_id.is_none() && k.claim_started());
        // Plans of older releases have no original UID.
        assert!(k.claim.unwrap().original_uid.is_none());
    }

    #[test]
    fn no_pending_recovery_is_not_written() {
        // Final council round 3 (Sol note): `"recovery": null` read as a
        // pending recovery held every deploy of the environment.
        let rs = RunState {
            server_id: Some(Uuid::now_v7()),
            kubernetes: None,
            recovery: None,
        };
        let v = serde_json::to_value(&rs).unwrap();
        assert!(v.get("recovery").is_none(), "{v}");
        let back: RunState = serde_json::from_value(v).unwrap();
        assert!(back.recovery.is_none());
    }
}
