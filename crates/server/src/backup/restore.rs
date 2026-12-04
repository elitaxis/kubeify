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
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::servers::CommandState;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::{destinations, engines, events, run};
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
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
    // Never re-run a restore blindly: a failed attempt is reported.
    const MAX_ATTEMPTS: u32 = 1;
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

/// Queues a restore test of a backup.
pub async fn queue_restore_test(state: &AppState, backup_id: Uuid) -> Result<(), CoreError> {
    state
        .queue
        .enqueue(
            &RestoreTestJob { backup_id },
            EnqueueOptions::new().idempotency_key(format!("backup-restore-test:{backup_id}")),
        )
        .await?;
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
    let m = b
        .manifest
        .clone()
        .ok_or_else(|| "the backup has no manifest (it did not succeed)".to_owned())?;
    serde_json::from_value(m).map_err(|e| format!("the recorded manifest is unreadable: {e}"))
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
            "the chosen destination has no stored copy of this backup that the target's server can read".to_owned()
        } else {
            "no stored copy of this backup can be read from the target's server".to_owned()
        }
    })
}

/// The restore target of a backup in `target`.
async fn target_for(
    state: &AppState,
    b: &Backup,
    target: &Resource,
    target_volume: Option<&str>,
) -> Result<pb::BackupRestoreArtifact, String> {
    let manifest = manifest_of(b)?;
    match b.source_kind.as_str() {
        "database" => {
            let engine = b
                .engine
                .as_deref()
                .and_then(Engine::parse)
                .ok_or_else(|| "the backup has no engine".to_owned())?;
            let t = kubeify_db::ops::get_database(&state.pool, target.id.as_uuid())
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "the target is not a database".to_owned())?;
            if Engine::parse(&t.engine) != Some(engine) {
                return Err(format!(
                    "the backup is a {} dump; the target runs {}",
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
        "volume" => {
            let v = target_volume
                .or(b.volume.as_deref())
                .unwrap_or("data")
                .to_owned();
            Ok(pb::BackupRestoreArtifact {
                name: engines::VOLUME_ARTIFACT.into(),
                target: Some(pb::backup_restore_artifact::Target::Volume(
                    pb::BackupVolumeTarget {
                        volume: run::docker_volume(target, &v),
                        resource_id: target.id.to_string(),
                        helper_image: super::HELPER_IMAGE.into(),
                        mode: "tar".into(),
                        stop_containers: true,
                        ..Default::default()
                    },
                )),
            })
        }
        other => Err(format!("unknown backup source {other}")),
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
            .ok_or_else(|| "the target resource no longer exists".to_owned())?;
        // Docker mode places it at creation; Kubernetes mode has no server.
        if r.current_deployment_id.is_some() {
            return Ok(r);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("the new resource did not finish its first deployment in time".into());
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
            "the backup has no recorded manifest MAC, so its copy cannot be checked; it cannot \
             be restored"
                .to_owned()
        })?;
    let cek = run::unwrap_cek(state, Some(b.org_id), b.id, &manifest.key_wraps)
        .await
        .map_err(|e| e.to_string())?;
    let spec = destinations::spec(state, source)
        .await
        .map_err(|e| e.to_string())?;
    if source.kind == "mesh"
        && let destinations::Site::Agent(store) = destinations::site(source)
    {
        let _ = destinations::sync_store(state, store).await;
    }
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

async fn await_restore(
    state: &AppState,
    command: AgentCommandId,
    ctx: &JobContext,
) -> Result<pb::BackupRestoreResult, String> {
    let hub = super::hub(state).map_err(|e| e.to_string())?;
    // Once the agent reported that the write started, wait for its answer
    // past this bound (the agent never drops the write): the caller's
    // cleanup (helper pod, exec grant, scaled-down workloads), the restore
    // row and the resource lock must outlive it (DS 7–8 N6).
    let wait = hub.wait_write(command, super::RUN_TIMEOUT + Duration::from_secs(600));
    tokio::pin!(wait);
    let o = tokio::select! {
        o = &mut wait => o.map_err(|e| e.to_string())?,
        () = ctx.cancelled() => {
            // The agent stops only before it writes to the target (then
            // the command ends cancelled); a write that started finishes.
            // Wait for what really happened.
            let _ = hub.cancel(command, "the restore was cancelled").await;
            wait.await.map_err(|e| e.to_string())?
        }
    };
    match (o.state, o.output) {
        (CommandState::Succeeded, Some(CommandOutput::BackupRestore(r))) => Ok(*r),
        (CommandState::Cancelled, _) => Err("cancelled".into()),
        (st, _) => Err(o
            .error_message
            .unwrap_or_else(|| format!("the agent command ended {}", st.as_str()))),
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
                Some("the backup no longer exists"),
            )
            .await?;
            return Ok(());
        };
        let outcome: Result<pb::BackupRestoreResult, String> = async {
            let target_id = r
                .target_resource_id
                .ok_or_else(|| "the target resource no longer exists".to_owned())?;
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
                    .ok_or_else(|| "the target resource no longer exists".to_owned())?
            };
            if target.deleted_at.is_some() {
                return Err("the target resource was deleted".into());
            }
            // CSI snapshots restore inside the cluster (no agent, no data
            // through Kubeify): a safety snapshot first, then the claim is
            // replaced by one restored from the snapshot.
            if b.method == "snapshot" {
                if job.safety_backup && r.mode != "new" {
                    let sb = safety_backup(state, &b, &target, Vec::new(), &r).await?;
                    db::start_restore(&state.pool, r.id, None, Some(sb))
                        .await
                        .map_err(|e| e.to_string())?;
                }
                super::kube_run::restore_snapshot(state, &b, &target, job.target_volume.as_deref())
                    .await?;
                return Ok(pb::BackupRestoreResult::default());
            }
            // Kubernetes mode: the pipeline runs on a runner agent.
            let site = super::kube::site(state, target.environment_id).await?;
            let server = match &site {
                Some(s) => super::kube::runner(state, s.cluster(), Some(&target)).await?,
                None => target
                    .server_id
                    .ok_or_else(|| "the target is not placed on a server".to_owned())?,
            };
            let source = pick_copy(state, &b, r.destination_id, server).await?;
            // Safety backup of the data about to be replaced (while the
            // target still runs).
            let mut safety = None;
            if job.safety_backup && r.mode != "new" {
                let sb = safety_backup(state, &b, &target, vec![source.id], &r).await?;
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
                        job.target_volume.as_deref(),
                        site,
                        r.id,
                    )
                    .await?;
                    (p.artifact, Some(p.cleanup))
                }
                None => (
                    target_for(state, &b, &target, job.target_volume.as_deref()).await?,
                    None,
                ),
            };
            let res = async {
                let cmd = dispatch_restore(
                    state,
                    server,
                    &b,
                    &source,
                    vec![artifact],
                    false,
                    &format!("backup-restore:{}", r.id),
                )
                .await?;
                db::start_restore(&state.pool, r.id, Some(cmd.as_uuid()), safety)
                    .await
                    .map_err(|e| e.to_string())?;
                await_restore(state, cmd, &ctx).await
            }
            .await;
            if let Some(c) = cleanup {
                c.run().await;
            }
            res
        }
        .await;
        let fresh = db::get_restore(&state.pool, r.id).await?.unwrap_or(r);
        match outcome {
            Ok(res) => {
                db::finish_restore(&state.pool, fresh.id, "succeeded", None).await?;
                let bytes: u64 = res.artifacts.iter().map(|a| a.bytes).sum();
                restore_event(
                    state,
                    &fresh,
                    &b,
                    "restore.succeeded",
                    json!({"bytes": bytes}),
                )
                .await;
            }
            Err(e) => {
                let st = if e == "cancelled" {
                    "cancelled"
                } else {
                    "failed"
                };
                db::finish_restore(&state.pool, fresh.id, st, Some(&e)).await?;
                restore_event(
                    state,
                    &fresh,
                    &b,
                    &format!("restore.{st}"),
                    json!({"error": e}),
                )
                .await;
            }
        }
        if let Some(t) = fresh.target_resource_id {
            crate::deploy::status::refresh(state, ResourceId::from_uuid(t)).await;
        }
        Ok(())
    }
}

/// Backs the target up (to the destination the restore reads from; a
/// snapshot for snapshot restores) before it is overwritten. Returns the
/// safety backup's ID.
async fn safety_backup(
    state: &AppState,
    b: &Backup,
    target: &Resource,
    destinations: Vec<Uuid>,
    r: &Restore,
) -> Result<Uuid, String> {
    let nb = run::NewBackup {
        trigger: "pre_restore",
        policy_id: None,
        source_kind: b.source_kind.clone(),
        volume: b.volume.clone(),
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
            "the safety backup of the target failed, nothing was restored: {}",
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
        db::set_restore_test(&state.pool, b.id, "running", None, None).await?;
        let outcome: Result<pb::BackupRestoreResult, String> = async {
            if b.method == "snapshot" {
                return Err("snapshots stay in the cluster and are not restore-tested".into());
            }
            // Kubernetes mode: a throwaway namespace in the backup's cluster.
            let site = super::kube::site(
                state,
                kubeify_core::EnvironmentId::from_uuid(b.environment_id),
            )
            .await?;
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
                    super::kube::runner(state, s.cluster(), res.as_ref()).await?
                }
                None => b
                    .server_id
                    .map(ServerId::from_uuid)
                    .ok_or_else(|| "the backup has no server".to_owned())?,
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
                        .ok_or_else(|| "the resource was deleted".to_owned())?;
                    let (engine, image) = run::database_image(state, resource)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| "the database's engine image is unknown".to_owned())?;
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
                let cmd = dispatch_restore(
                    state,
                    server,
                    &b,
                    &source,
                    vec![artifact],
                    false,
                    &format!("backup-restore-test:{}", b.id),
                )
                .await?;
                await_restore(state, cmd, &ctx).await
            }
            .await;
            if let Some(c) = cleanup {
                c.run().await;
            }
            res
        }
        .await;
        match outcome {
            Ok(res) => {
                let a = res.artifacts.first().cloned().unwrap_or_default();
                let passed = a.exit_code == 0;
                let output = a.verify_output.trim().to_owned();
                let msg = if passed {
                    format!(
                        "restored {} bytes into a throwaway {} and verified it",
                        a.bytes,
                        if b.kubernetes.is_some() {
                            "pod (own namespace)"
                        } else {
                            "container"
                        }
                    )
                } else {
                    format!("the verification exited with status {}", a.exit_code)
                };
                db::set_restore_test(
                    &state.pool,
                    b.id,
                    if passed { "passed" } else { "failed" },
                    Some(&msg),
                    Some(&output),
                )
                .await?;
                let action = if passed {
                    "backup.restore_test_passed"
                } else {
                    "backup.restore_test_failed"
                };
                let _ =
                    events::record(state, action, &b, json!({"message": msg, "output": output}))
                        .await;
            }
            Err(e) => {
                db::set_restore_test(&state.pool, b.id, "failed", Some(&e), None).await?;
                let _ = events::record(
                    state,
                    "backup.restore_test_failed",
                    &b,
                    json!({"message": e}),
                )
                .await;
            }
        }
        Ok(())
    }
}
