//! Running a backup: the `backup.run` job, content keys and their wraps,
//! and the agent round trip ([`run_on_agent`], also used by Kubeify
//! self-backups).

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use kubeify_backup::artifact::{self, Cek, KeyWrap, Manifest};
use kubeify_core::deploy::naming;
use kubeify_core::ops::database::{self as catalogue, Engine};
use kubeify_core::{AgentCommandId, Error as CoreError, OrgId, ResourceId, ServerId};
use kubeify_db::backups::{self as db, Backup, BackupFinish};
use kubeify_db::deploy::{self as ddb, Resource, VarOwner};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::servers::CommandState;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{destinations, engines, events};
use crate::agents::commands::{
    AgentCommand, CommandOutcome, CommandOutput, DispatchOptions, proto_time,
};
use crate::secrets::SecretContext;
use crate::state::AppState;

/// Secret purpose of wrapped content keys.
pub const CEK_PURPOSE: &str = "backup.cek";

/// Runs one backup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupJob {
    /// The backup row.
    pub backup_id: Uuid,
}

impl Job for BackupJob {
    const KIND: &'static str = "backup.run";
    const MAX_ATTEMPTS: u32 = 2;
}

/// Handler of [`BackupJob`].
#[derive(Debug, Clone)]
pub struct BackupHandler {
    /// Server state.
    pub state: AppState,
}

// ------------------------------------------------------------------ keys

fn key_id_of(ciphertext: &[u8]) -> String {
    // Keyring format v1: 0x01 ‖ DEK id (16 bytes) ‖ ...
    ciphertext
        .get(1..17)
        .and_then(|b| Uuid::from_slice(b).ok())
        .map(|u| u.to_string())
        .unwrap_or_default()
}

fn cek_context(org: Option<Uuid>, backup_id: Uuid) -> SecretContext {
    match org {
        Some(o) => SecretContext::org(OrgId::from_uuid(o), CEK_PURPOSE),
        None => SecretContext::instance(CEK_PURPOSE),
    }
    .for_object(backup_id)
}

/// Wraps a CEK with an org's data key (workload backups).
pub async fn wrap_cek_for_org(
    state: &AppState,
    org: Uuid,
    backup_id: Uuid,
    cek: &Cek,
) -> Result<KeyWrap, CoreError> {
    let ct = state
        .keyring
        .encrypt(&cek_context(Some(org), backup_id), cek.as_bytes())
        .await?;
    Ok(KeyWrap {
        kind: KeyWrap::ORG.into(),
        key_id: key_id_of(&ct),
        wrapped: base64::engine::general_purpose::STANDARD.encode(ct),
    })
}

/// Wraps a CEK with the instance data key (self-backups).
pub async fn wrap_cek_for_instance(
    state: &AppState,
    backup_id: Uuid,
    cek: &Cek,
) -> Result<KeyWrap, CoreError> {
    let ct = state
        .keyring
        .encrypt(&cek_context(None, backup_id), cek.as_bytes())
        .await?;
    Ok(KeyWrap {
        kind: KeyWrap::INSTANCE.into(),
        key_id: key_id_of(&ct),
        wrapped: base64::engine::general_purpose::STANDARD.encode(ct),
    })
}

/// The instance's recovery public key, when one is set (self-backup
/// settings).
pub async fn recovery_public_key(
    state: &AppState,
) -> Option<kubeify_backup::recovery::RecoveryPublicKey> {
    let text = kubeify_db::self_backup::recovery_public_key(&state.pool)
        .await
        .ok()
        .flatten();
    text.and_then(|t| kubeify_backup::recovery::RecoveryPublicKey::parse(&t).ok())
}

/// The recovery wrap of a CEK, when a recovery key is set.
pub async fn wrap_cek_for_recovery_if_set(
    state: &AppState,
    backup_id: Uuid,
    cek: &Cek,
) -> Result<Option<KeyWrap>, CoreError> {
    match recovery_public_key(state).await {
        Some(pk) => Ok(Some(
            kubeify_backup::recovery::wrap_cek(&pk, backup_id, cek).map_err(CoreError::internal)?,
        )),
        None => Ok(None),
    }
}

/// Unwraps a backup's CEK with the org (or instance) data key.
pub async fn unwrap_cek(
    state: &AppState,
    org: Option<Uuid>,
    backup_id: Uuid,
    wraps: &[KeyWrap],
) -> Result<Cek, CoreError> {
    let kind = if org.is_some() {
        KeyWrap::ORG
    } else {
        KeyWrap::INSTANCE
    };
    let w = wraps.iter().find(|w| w.kind == kind).ok_or_else(|| {
        CoreError::Conflict("This backup has no key that the main Kubeify server can use.".into())
    })?;
    let ct = base64::engine::general_purpose::STANDARD
        .decode(&w.wrapped)
        .map_err(|_| {
            CoreError::Conflict("Kubeify can’t read this backup’s encryption key.".into())
        })?;
    let raw = state
        .keyring
        .decrypt(&cek_context(org, backup_id), &ct)
        .await?;
    Cek::from_slice(raw.expose()).ok_or_else(|| {
        CoreError::Conflict("Kubeify can’t read this backup’s encryption key.".into())
    })
}

// ------------------------------------------------------------- the agent

/// A backup for an agent to run.
#[derive(Debug)]
pub struct AgentBackupPlan {
    /// Where it runs.
    pub server_id: ServerId,
    /// Backup ID.
    pub backup_id: Uuid,
    /// `workload` or `self`.
    pub scope: &'static str,
    /// Directory on the destinations.
    pub dir: String,
    /// Content key.
    pub cek: Cek,
    /// Wraps for the manifest.
    pub key_wraps: Vec<KeyWrap>,
    /// Plaintext labels.
    pub labels: BTreeMap<String, String>,
    /// Data already sealed to the recovery key.
    pub recovery_sealed: BTreeMap<String, Vec<u8>>,
    /// `backup_destinations` IDs.
    pub destinations: Vec<Uuid>,
    /// Sources, in order.
    pub artifacts: Vec<pb::BackupArtifactSource>,
    /// Overall deadline.
    pub timeout: Duration,
    /// Who asked (command log label).
    pub requested_by: String,
    /// Idempotency key of the agent command.
    pub idempotency_key: Option<String>,
    /// Signs the manifest (self-backups).
    pub manifest_signing_key: Option<kubeify_backup::recovery::ManifestSigningKey>,
}

/// One destination's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestOutcome {
    /// Destination ID.
    pub id: Uuid,
    /// The backup is complete there.
    pub ok: bool,
    /// Why not.
    pub error: String,
    /// Bytes stored there.
    pub stored_bytes: u64,
}

/// What an agent backup produced.
#[derive(Debug, Clone)]
pub struct AgentBackupOutcome {
    /// The manifest written.
    pub manifest: Manifest,
    /// Per destination (failures included).
    pub destinations: Vec<DestOutcome>,
    /// Plaintext bytes.
    pub plaintext_size: u64,
    /// Bytes stored per copy.
    pub stored_size: u64,
}

/// A dispatched backup: the command and the destinations refused before
/// dispatch.
#[derive(Debug, Clone)]
pub struct Dispatched {
    /// Agent command.
    pub command: AgentCommandId,
    /// Destinations that could not be used at all.
    pub refused: Vec<DestOutcome>,
}

/// Sends a backup to its agent.
pub async fn dispatch_backup(
    state: &AppState,
    plan: &AgentBackupPlan,
) -> Result<Dispatched, CoreError> {
    let hub = super::hub(state)?;
    let mut specs = Vec::new();
    let mut refused = Vec::new();
    for id in &plan.destinations {
        let Some(d) = db::get_destination(&state.pool, *id).await? else {
            refused.push(DestOutcome {
                id: *id,
                ok: false,
                error: "The destination was deleted.".into(),
                stored_bytes: 0,
            });
            continue;
        };
        if let Err(e) = destinations::usable_from(&d, plan.server_id) {
            refused.push(DestOutcome {
                id: *id,
                ok: false,
                error: e,
                stored_bytes: 0,
            });
            continue;
        }
        specs.push(destinations::synced_spec(state, &d, plan.server_id).await?);
    }
    if specs.is_empty() {
        return Err(CoreError::Conflict(format!(
            "No backup destination is available. Details: {}",
            refused
                .iter()
                .map(|r| r.error.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    let cmd = AgentCommand::BackupRun(Box::new(pb::BackupRun {
        backup_id: plan.backup_id.to_string(),
        scope: plan.scope.to_owned(),
        dir: plan.dir.clone(),
        cek: plan.cek.as_bytes().to_vec(),
        key_wraps_json: serde_json::to_string(&plan.key_wraps).map_err(CoreError::internal)?,
        labels: plan.labels.clone().into_iter().collect(),
        recovery_sealed: plan.recovery_sealed.clone().into_iter().collect(),
        destinations: specs,
        artifacts: plan.artifacts.clone(),
        created_at: Some(proto_time(OffsetDateTime::now_utc())),
        manifest_signing_key: plan
            .manifest_signing_key
            .as_ref()
            .map(|k| k.as_bytes().to_vec())
            .unwrap_or_default(),
    }));
    let rec = hub
        .dispatch(
            plan.server_id,
            &cmd,
            &DispatchOptions {
                deliver_within: Duration::from_secs(120),
                timeout: Some(plan.timeout),
                idempotency_key: plan.idempotency_key.clone(),
                requested_by: plan.requested_by.clone(),
            },
        )
        .await
        .map_err(|e| CoreError::Unavailable(e.to_string()))?;
    Ok(Dispatched {
        command: rec.id,
        refused,
    })
}

/// Decodes a finished backup command.
pub fn backup_outcome(
    o: &CommandOutcome,
    refused: &[DestOutcome],
) -> Result<AgentBackupOutcome, String> {
    match (&o.state, &o.output) {
        (CommandState::Succeeded, Some(CommandOutput::BackupRun(r))) => {
            let manifest: Manifest = serde_json::from_str(&r.manifest_json).map_err(|e| {
                format!("The server returned an unreadable backup file list. Details: {e}")
            })?;
            let mut destinations: Vec<DestOutcome> = r
                .destinations
                .iter()
                .filter_map(|d| {
                    Some(DestOutcome {
                        id: d.id.parse().ok()?,
                        ok: d.ok,
                        error: d.error.clone(),
                        stored_bytes: d.stored_bytes,
                    })
                })
                .collect();
            destinations.extend(refused.iter().cloned());
            Ok(AgentBackupOutcome {
                manifest,
                destinations,
                plaintext_size: r.plaintext_size,
                stored_size: r.stored_size,
            })
        }
        (CommandState::Cancelled, _) => Err("cancelled".into()),
        (CommandState::TimedOut, _) => Err("The backup didn’t finish in time.".into()),
        _ => Err(o.error_message.clone().unwrap_or_else(|| {
            format!(
                "The server finished the command with this result: {}",
                o.state.as_str()
            )
        })),
    }
}

/// Runs a backup on an agent and waits for it.
pub async fn run_on_agent(
    state: &AppState,
    plan: AgentBackupPlan,
) -> Result<AgentBackupOutcome, CoreError> {
    let d = dispatch_backup(state, &plan).await?;
    let o = super::hub(state)?
        .wait(d.command, plan.timeout + Duration::from_secs(300))
        .await
        .map_err(|e| CoreError::Unavailable(e.to_string()))?;
    backup_outcome(&o, &d.refused).map_err(CoreError::Conflict)
}

/// Deletes backup directories from a destination through an agent.
pub async fn prune_on_agent_spec(
    state: &AppState,
    server: ServerId,
    spec: pb::BackupDestinationSpec,
    dirs: &[String],
) -> Result<pb::BackupPruneResult, CoreError> {
    let cmd = AgentCommand::BackupPrune(Box::new(pb::BackupPrune {
        destination: Some(spec),
        dirs: dirs.to_vec(),
    }));
    let o = super::hub(state)?
        .run(
            server,
            &cmd,
            &DispatchOptions {
                deliver_within: Duration::from_secs(120),
                timeout: Some(Duration::from_secs(1800)),
                idempotency_key: None,
                requested_by: "backup-prune".into(),
            },
        )
        .await
        .map_err(|e| CoreError::Unavailable(e.to_string()))?;
    match o.output {
        Some(CommandOutput::BackupPrune(r)) => Ok(*r),
        _ => Err(CoreError::Unavailable(o.error_message.unwrap_or_else(
            || {
                format!(
                    "The server finished the command with this result: {}",
                    o.state.as_str()
                )
            },
        ))),
    }
}

/// Deletes `dirs` from each destination (through `server`'s agent for
/// every kind; S3/SFTP could also go from the control plane, see
/// [`destinations::delete_dirs`]). Missing backups are fine.
pub async fn prune_on_agent(
    state: &AppState,
    server: ServerId,
    destination_ids: &[Uuid],
    dirs: &[String],
) -> Result<(), CoreError> {
    let mut errors = Vec::new();
    for id in destination_ids {
        let Some(d) = db::get_destination(&state.pool, *id).await? else {
            continue;
        };
        let at = match destinations::site(&d) {
            destinations::Site::Agent(s) => s,
            destinations::Site::ControlPlane => server,
        };
        let r = prune_on_agent_spec(
            state,
            at,
            destinations::synced_spec(state, &d, at).await?,
            dirs,
        )
        .await?;
        errors.extend(
            r.errors
                .into_iter()
                .map(|(k, v)| format!("{}: {k}: {v}", d.name)),
        );
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Conflict(errors.join("; ")))
    }
}

// --------------------------------------------------------- workload jobs

/// What to back up.
#[derive(Debug, Clone)]
pub struct NewBackup {
    /// `schedule`, `manual`, `pre_restore`.
    pub trigger: &'static str,
    /// Policy (scheduled and policy-run backups).
    pub policy_id: Option<Uuid>,
    /// `database` or `volume`.
    pub source_kind: String,
    /// Volume mount name (volume backups).
    pub volume: Option<String>,
    /// Destinations.
    pub destinations: Vec<Uuid>,
    /// Scheduled slot.
    pub scheduled_for: Option<OffsetDateTime>,
    /// Requester.
    pub requested_by: Option<Uuid>,
    /// Run a restore test afterwards.
    pub restore_test: bool,
    /// `archive` or `snapshot` (CSI, Kubernetes-mode volumes).
    pub method: String,
}

/// Records a backup (queued, copies pending) and queues its job, in
/// `conn`'s transaction.
pub async fn queue_backup(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    nb: &NewBackup,
) -> Result<Backup, CoreError> {
    let b = insert_backup_row(conn, r, nb).await?;
    let job = state
        .queue
        .enqueue_in(
            &mut *conn,
            &BackupJob { backup_id: b.id },
            EnqueueOptions::new()
                .idempotency_key(format!("backup-run:{}", b.id))
                .fairness_key(crate::jobs::org_key(r.org_id.as_uuid())),
        )
        .await?;
    db::set_backup_job(&mut *conn, b.id, job.id().as_uuid()).await?;
    Ok(b)
}

/// Records a backup (queued, copies pending) without queueing a job (the
/// caller runs it with [`perform`]).
pub async fn insert_backup_row(
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    nb: &NewBackup,
) -> Result<Backup, CoreError> {
    let id = Uuid::now_v7();
    let engine = if nb.source_kind == "database" {
        kubeify_db::ops::get_database(&mut *conn, r.id.as_uuid())
            .await?
            .map(|d| d.engine)
    } else {
        None
    };
    let b = Backup {
        id,
        org_id: r.org_id.as_uuid(),
        project_id: r.project_id.as_uuid(),
        environment_id: r.environment_id.as_uuid(),
        resource_id: Some(r.id.as_uuid()),
        resource_name: r.slug.clone(),
        policy_id: nb.policy_id,
        server_id: r.server_id.map(|s| s.as_uuid()),
        trigger: nb.trigger.to_owned(),
        source_kind: nb.source_kind.clone(),
        engine,
        volume: nb.volume.clone(),
        method: nb.method.clone(),
        kubernetes: None,
        status: "queued".into(),
        dir: artifact::workload_dir(r.id.as_uuid(), id),
        scheduled_for: nb.scheduled_for,
        started_at: None,
        finished_at: None,
        plaintext_size: None,
        stored_size: None,
        manifest: None,
        manifest_mac: None,
        error: None,
        job_id: None,
        agent_command_id: None,
        requested_by: nb.requested_by,
        // Snapshots stay in the cluster: nothing to restore-test.
        restore_test_status: (nb.restore_test && nb.method != "snapshot")
            .then(|| "pending".to_owned()),
        restore_test_message: None,
        restore_test_output: None,
        restore_test_at: None,
        pruned_at: None,
        created_at: OffsetDateTime::now_utc(),
    };
    db::insert_backup(&mut *conn, &b).await?;
    for d in &nb.destinations {
        db::upsert_copy(&mut *conn, id, *d, "pending", 0, "").await?;
    }
    Ok(b)
}

/// The source database's name (the `DATABASE_NAME` variable).
pub async fn database_name(state: &AppState, r: &Resource) -> Result<String, CoreError> {
    let vars = ddb::list_variables(&state.pool, VarOwner::Resource(r.id)).await?;
    Ok(vars
        .into_iter()
        .find(|v| v.name == "DATABASE_NAME")
        .and_then(|v| v.value)
        .unwrap_or_default())
}

/// The Docker volume and owning resource of a volume source.
#[must_use]
pub fn docker_volume(r: &Resource, volume: &str) -> String {
    if r.kind == "volume" {
        naming::shared_volume(r.id.as_uuid())
    } else {
        naming::private_volume(r.id.as_uuid(), volume)
    }
}

/// The artifact source and labels of a backup of `r`.
pub async fn source(
    state: &AppState,
    r: &Resource,
    source_kind: &str,
    volume: Option<&str>,
) -> Result<(pb::BackupArtifactSource, BTreeMap<String, String>), CoreError> {
    let mut labels = BTreeMap::from([
        ("org".to_owned(), r.org_id.to_string()),
        ("project".to_owned(), r.project_id.to_string()),
        ("environment".to_owned(), r.environment_id.to_string()),
        ("resource".to_owned(), r.id.to_string()),
        ("resource_name".to_owned(), r.slug.clone()),
        ("source".to_owned(), source_kind.to_owned()),
        (
            "kubeify_version".to_owned(),
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
    ]);
    match source_kind {
        "database" => {
            let settings = kubeify_db::ops::get_database(&state.pool, r.id.as_uuid())
                .await?
                .ok_or_else(|| CoreError::Conflict("Choose a database to export.".into()))?;
            let engine = Engine::parse(&settings.engine).ok_or_else(|| {
                CoreError::Conflict("Kubeify doesn’t recognize this database type.".into())
            })?;
            labels.insert("engine".into(), engine.as_str().into());
            labels.insert("version".into(), settings.version.clone());
            labels.insert("database".into(), database_name(state, r).await?);
            Ok((
                pb::BackupArtifactSource {
                    name: engines::DATABASE_ARTIFACT.into(),
                    content_type: engines::content_type(engine).into(),
                    source: Some(pb::backup_artifact_source::Source::Exec(
                        pb::BackupExecSource {
                            container: String::new(),
                            resource_id: r.id.to_string(),
                            command: engines::dump(engine),
                        },
                    )),
                },
                labels,
            ))
        }
        "volume" => {
            let v = volume.unwrap_or("data");
            labels.insert("volume".into(), v.to_owned());
            Ok((
                pb::BackupArtifactSource {
                    name: engines::VOLUME_ARTIFACT.into(),
                    content_type: engines::TAR.into(),
                    source: Some(pb::backup_artifact_source::Source::Volume(
                        pb::BackupVolumeSource {
                            volume: docker_volume(r, v),
                            resource_id: r.id.to_string(),
                            helper_image: super::HELPER_IMAGE.into(),
                        },
                    )),
                },
                labels,
            ))
        }
        other => Err(CoreError::Conflict(format!(
            "Kubeify doesn’t recognize this backup source ({other})."
        ))),
    }
}

/// Performs a queued backup end to end (also used inline for safety
/// backups before a restore). Returns the final row.
pub async fn perform(
    state: &AppState,
    b: &Backup,
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Backup, CoreError> {
    if b.method == "snapshot" {
        let outcome = super::kube_run::snapshot(state, b).await;
        return super::kube_run::finish_snapshot(state, b, outcome).await;
    }
    let outcome = async {
        let resource_id = b
            .resource_id
            .ok_or_else(|| "This resource no longer exists.".to_owned())?;
        let r = ddb::get_resource(&state.pool, ResourceId::from_uuid(resource_id))
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "This resource no longer exists.".to_owned())?;
        if r.deleted_at.is_some() {
            return Err("This resource was deleted.".to_owned());
        }
        // Kubernetes mode: the cluster's side, then the same pipeline.
        if let Some(site) = super::kube::site(state, r.environment_id).await? {
            return super::kube_run::archive(state, b, &r, &site, cancel).await;
        }
        let server = r
            .server_id
            .ok_or_else(|| "Choose a server for this resource first.".to_owned())?;
        let (src, labels) = source(state, &r, &b.source_kind, b.volume.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        let copies = db::list_copies(&state.pool, &[b.id])
            .await
            .map_err(|e| e.to_string())?;
        let (cek, wraps) = content_key(state, b).await?;
        let plan = AgentBackupPlan {
            server_id: server,
            backup_id: b.id,
            scope: "workload",
            dir: b.dir.clone(),
            cek,
            key_wraps: wraps,
            labels,
            recovery_sealed: BTreeMap::new(),
            destinations: copies.iter().map(|c| c.destination_id).collect(),
            artifacts: vec![src],
            timeout: super::RUN_TIMEOUT,
            requested_by: format!("backup:{}", b.id),
            idempotency_key: Some(format!("backup-run:{}", b.id)),
            manifest_signing_key: None,
        };
        let d = dispatch_backup(state, &plan)
            .await
            .map_err(|e| e.to_string())?;
        db::start_backup(
            &state.pool,
            b.id,
            server.as_uuid(),
            Some(d.command.as_uuid()),
        )
        .await
        .map_err(|e| e.to_string())?;
        for r in &d.refused {
            db::upsert_copy(&state.pool, b.id, r.id, "failed", 0, &r.error)
                .await
                .map_err(|e| e.to_string())?;
        }
        await_command(state, d.command, &d.refused, cancel).await
    }
    .await;
    finish(state, b, outcome).await
}

/// A fresh content key of a workload backup and its wraps (org key,
/// recovery key when set).
pub async fn content_key(state: &AppState, b: &Backup) -> Result<(Cek, Vec<KeyWrap>), String> {
    let cek = Cek::generate().map_err(|e| e.to_string())?;
    let mut wraps = vec![
        wrap_cek_for_org(state, b.org_id, b.id, &cek)
            .await
            .map_err(|e| e.to_string())?,
    ];
    if let Some(w) = wrap_cek_for_recovery_if_set(state, b.id, &cek)
        .await
        .map_err(|e| e.to_string())?
    {
        wraps.push(w);
    }
    Ok((cek, wraps))
}

/// Waits for a dispatched backup command (cancels it when `cancel` fires).
pub async fn await_command(
    state: &AppState,
    command: AgentCommandId,
    refused: &[DestOutcome],
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Result<AgentBackupOutcome, String> {
    let hub = super::hub(state).map_err(|e| e.to_string())?;
    let wait = hub.wait(command, super::RUN_TIMEOUT + Duration::from_secs(600));
    let o = match cancel {
        Some(c) => tokio::select! {
            o = wait => o,
            () = c.cancelled() => {
                let _ = hub.cancel(command, "Cancelled the backup.").await;
                return Err("cancelled".into());
            }
        },
        None => wait.await,
    }
    .map_err(|e| e.to_string())?;
    backup_outcome(&o, refused)
}

/// Records a backup's outcome, its copies and its event; queues the
/// restore test and retention. Returns the final row.
pub async fn finish(
    state: &AppState,
    b: &Backup,
    outcome: Result<AgentBackupOutcome, String>,
) -> Result<Backup, CoreError> {
    let (f, action, meta) = match &outcome {
        Ok(o) => {
            for d in &o.destinations {
                db::upsert_copy(
                    &state.pool,
                    b.id,
                    d.id,
                    if d.ok { "stored" } else { "failed" },
                    i64::try_from(d.stored_bytes).unwrap_or(i64::MAX),
                    &d.error,
                )
                .await?;
            }
            let ok = o.destinations.iter().filter(|d| d.ok).count();
            let status = if ok == 0 {
                "failed"
            } else if ok == o.destinations.len() {
                "succeeded"
            } else {
                "partial"
            };
            let failed: Vec<String> = o
                .destinations
                .iter()
                .filter(|d| !d.ok)
                .map(|d| format!("{}: {}", d.id, d.error))
                .collect();
            (
                BackupFinish {
                    status: status.into(),
                    plaintext_size: i64::try_from(o.plaintext_size).ok(),
                    stored_size: i64::try_from(o.stored_size).ok(),
                    manifest: serde_json::to_value(&o.manifest).ok(),
                    manifest_mac: Some(o.manifest.mac.clone()),
                    error: (!failed.is_empty()).then(|| failed.join("; ")),
                },
                format!("backup.{status}"),
                json!({"plaintext_size": o.plaintext_size, "stored_size": o.stored_size,
                "destinations_ok": ok, "destinations": o.destinations.len(),
                "trigger": b.trigger,
                // The failed copies' category (DS 9 D): safe to
                // notify, unlike their raw errors.
                "error_code": (!failed.is_empty()).then(|| {
                    crate::api::activity::error_category(&failed.join("; "))
                })}),
            )
        }
        Err(e) => {
            let status = if e == "cancelled" {
                "cancelled"
            } else {
                "failed"
            };
            for c in db::list_copies(&state.pool, &[b.id]).await? {
                if c.status == "pending" {
                    db::upsert_copy(&state.pool, b.id, c.destination_id, "failed", 0, e).await?;
                }
            }
            (
                BackupFinish {
                    status: status.into(),
                    error: Some(e.clone()),
                    ..BackupFinish::default()
                },
                format!("backup.{status}"),
                json!({"error": e, "trigger": b.trigger}),
            )
        }
    };
    if !db::finish_backup(&state.pool, b.id, &f).await? {
        // Already finished (a retried attempt).
        return db::get_backup(&state.pool, b.id)
            .await?
            .ok_or_else(|| CoreError::NotFound {
                kind: "backup",
                id: b.id.to_string(),
            });
    }
    let fresh = db::get_backup(&state.pool, b.id)
        .await?
        .ok_or_else(|| CoreError::NotFound {
            kind: "backup",
            id: b.id.to_string(),
        })?;
    if action != "backup.cancelled"
        && let Err(e) = events::record(state, &action, &fresh, meta).await
    {
        tracing::warn!(error = %e, "cannot record the backup event");
    }
    if matches!(fresh.status.as_str(), "succeeded" | "partial") {
        if fresh.restore_test_status.as_deref() == Some("pending") {
            super::restore::queue_restore_test(state, fresh.id, fresh.org_id).await?;
        }
        if let Some(p) = fresh.policy_id {
            super::schedule::queue_prune(state, p).await?;
        }
    }
    Ok(fresh)
}

impl JobHandler for BackupHandler {
    type Job = BackupJob;

    async fn handle(&self, job: BackupJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(b) = db::get_backup(&state.pool, job.backup_id).await? else {
            return Ok(());
        };
        if !matches!(b.status.as_str(), "queued" | "running") {
            return Ok(());
        }
        // A retried attempt of a dispatched backup: wait for its command.
        if b.status == "running"
            && let Some(cmd) = b.agent_command_id
        {
            let refused: Vec<DestOutcome> = db::list_copies(&state.pool, &[b.id])
                .await?
                .into_iter()
                .filter(|c| c.status == "failed")
                .map(|c| DestOutcome {
                    id: c.destination_id,
                    ok: false,
                    error: c.error,
                    stored_bytes: 0,
                })
                .collect();
            let out = await_command(
                state,
                AgentCommandId::from_uuid(cmd),
                &refused,
                Some(&ctx.cancellation_token()),
            )
            .await;
            super::kube_run::cleanup_recorded(state, &b).await;
            finish(state, &b, out)
                .await
                .map_err(|e| JobError::retryable(e.to_string()))?;
            return Ok(());
        }
        perform(state, &b, Some(&ctx.cancellation_token()))
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        Ok(())
    }
}

/// The catalogue image of a database resource (restore tests).
pub async fn database_image(
    state: &AppState,
    resource: Uuid,
) -> Result<Option<(Engine, String)>, CoreError> {
    let Some(d) = kubeify_db::ops::get_database(&state.pool, resource).await? else {
        return Ok(None);
    };
    let Some(engine) = Engine::parse(&d.engine) else {
        return Ok(None);
    };
    Ok(catalogue::lookup(engine, Some(&d.version)).map(|v| (engine, v.image.to_owned())))
}
