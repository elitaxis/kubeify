//! Kubernetes-mode runs: backups (archives through an agent, CSI
//! snapshots in the cluster), restores and restore tests, on top of the
//! cluster primitives in [`super::kube`]. See that module for the design
//! and the trust model.

use std::time::Duration;

use kubeify_core::ResourceId;
use kubeify_core::ops::database::Engine;
use kubeify_db::backups::{self as db, Backup, BackupFinish};
use kubeify_db::deploy::{self as ddb, Resource};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::kube::{self, Grant, Quiesced, Site};
use super::run::{self, AgentBackupOutcome, AgentBackupPlan};
use super::{engines, events};
use crate::state::AppState;

/// How long a CSI snapshot may take to become ready.
pub const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(1800);

fn s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The cluster and namespace a cleanup works in.
#[derive(Clone)]
struct Place {
    client: ::kube::Client,
    cluster: Uuid,
    ns: String,
}

/// Cluster objects of a run to remove afterwards (and workloads to scale
/// back, a claim replacement to complete).
#[derive(Default)]
pub struct Cleanup {
    place: Option<Place>,
    grant: Option<Grant>,
    helper: Option<String>,
    quiesced: Option<Quiesced>,
    namespace: Option<String>,
    claim: Option<ClaimPlan>,
    steps: Vec<String>,
    /// Server state: workloads of stopped resources are not scaled back
    /// ([`kube::without_stopped`]; without it, all are).
    state: Option<AppState>,
}

impl std::fmt::Debug for Cleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cleanup")
            .field("cluster", &self.place.as_ref().map(|p| p.cluster))
            .field("grant", &self.grant)
            .field("helper", &self.helper)
            .field("quiesced", &self.quiesced)
            .field("namespace", &self.namespace)
            .field("claim", &self.claim.as_ref().map(|c| &c.name))
            .field("steps", &self.steps)
            .finish()
    }
}

/// Steps of a Kubernetes restore, recorded as they complete (final
/// council Sol #2): the claim's workloads were scaled to zero, the helper
/// pod and the exec grant were created, the original claim was deleted,
/// the replacement claim was created.
pub mod step {
    /// Workloads scaled to zero.
    pub const SCALED: &str = "scaled";
    /// Helper pod created.
    pub const HELPER: &str = "helper";
    /// Exec grant created.
    pub const GRANT: &str = "grant";
    /// Original claim deleted (CSI snapshot restores).
    pub const CLAIM_DELETED: &str = "claim_deleted";
    /// Replacement claim created (CSI snapshot restores).
    pub const CLAIM_CREATED: &str = "claim_created";
}

/// A CSI snapshot restore's claim replacement, recorded before the
/// original claim is touched: the claim to create (spec, labels, the
/// snapshot as its data source), so a re-run never has to read a claim
/// the first attempt deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimPlan {
    /// Claim name.
    pub name: String,
    /// The claim to create (`PersistentVolumeClaim`).
    pub object: serde_json::Value,
    /// Replaces an existing claim (else creates the claim of a new
    /// resource).
    pub replace: bool,
    /// The UID of the claim it replaces: only that claim is deleted, and a
    /// claim with that UID is still the original (final council round 2,
    /// Sol #4). Plans of older releases have none.
    #[serde(default)]
    pub original_uid: Option<String>,
}

/// Where a CSI snapshot restore's claim replacement stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimState {
    /// No replacement planned.
    NoPlan,
    /// The original claim is still there (never deleted).
    Original,
    /// The target holds the replacement restored from the snapshot.
    Restored,
}

/// What running a recorded cleanup achieved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settled {
    /// The target now holds the restored claim (a CSI snapshot restore
    /// that got past the deletion of the original).
    pub restored: bool,
    /// A CSI snapshot restore that started changing the target has not
    /// converged — the replacement claim is not there (and verified) or
    /// its workloads are not scaled back: why. The restore stays running
    /// (the target locked) and is retried (final council round 2, Sol #3).
    pub pending: Option<String>,
}

/// How a CSI snapshot restore ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    /// Restored and scaled back.
    Done,
    /// Started changing the target and not converged yet (retried from
    /// the record).
    Pending {
        /// Why.
        reason: String,
        /// The attempt's own failure, if it had one.
        error: Option<String>,
    },
}

/// Where a restore records its progress (`backup_restores.run_state`).
#[derive(Debug, Clone, Copy)]
pub struct Journal<'a> {
    /// Server state.
    pub state: &'a AppState,
    /// The restore.
    pub restore: Uuid,
    /// The runner agent's server (archive restores).
    pub server: Option<Uuid>,
}

impl Journal<'_> {
    /// Records a cleanup and its steps (before the mutation it covers).
    pub async fn save(&self, c: &Cleanup) -> Result<(), String> {
        let v = json!({"server_id": self.server, "kubernetes": c.record()});
        db::set_restore_run_state(&self.state.pool, self.restore, &v)
            .await
            .map_err(s)
    }
}

/// A [`Cleanup`] as recorded on a restore row, so any control-plane
/// instance can run it once the agent answered (DS 7–8 N12).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupRecord {
    /// Cluster.
    pub cluster_id: Uuid,
    /// Namespace of the grant, helper pod and workloads.
    pub namespace: String,
    /// Grant (ServiceAccount/Role/RoleBinding) name.
    #[serde(default)]
    pub grant: Option<String>,
    /// Helper pod.
    #[serde(default)]
    pub helper: Option<String>,
    /// Workloads scaled to zero: `(kind, name, replicas before)`.
    #[serde(default)]
    pub scaled: Vec<(String, String, i32)>,
    /// Throwaway namespace to delete.
    #[serde(default)]
    pub scratch_namespace: Option<String>,
    /// Steps done so far ([`step`]).
    #[serde(default)]
    pub steps: Vec<String>,
    /// A CSI snapshot restore's claim replacement.
    #[serde(default)]
    pub claim: Option<ClaimPlan>,
}

impl CleanupRecord {
    /// A CSI snapshot restore that started changing the target: a re-run
    /// resumes it from its steps instead of starting over.
    #[must_use]
    pub fn claim_started(&self) -> bool {
        self.claim.is_some() && !self.steps.is_empty()
    }
}

impl Cleanup {
    fn for_site(site: &Site) -> Self {
        Self {
            place: Some(Place {
                client: site.client.clone(),
                cluster: site.cluster(),
                ns: site.ns().to_owned(),
            }),
            ..Self::default()
        }
    }

    /// What to record so another instance can run this cleanup (`None`:
    /// nothing to do).
    #[must_use]
    pub fn record(&self) -> Option<CleanupRecord> {
        let p = self.place.as_ref()?;
        Some(CleanupRecord {
            cluster_id: p.cluster,
            namespace: p.ns.clone(),
            grant: self.grant.as_ref().map(|g| g.name.clone()),
            helper: self.helper.clone(),
            scaled: self
                .quiesced
                .as_ref()
                .map(|q| q.scaled.clone())
                .unwrap_or_default(),
            scratch_namespace: self.namespace.clone(),
            steps: self.steps.clone(),
            claim: self.claim.clone(),
        })
    }

    fn done(&self, step: &str) -> bool {
        self.steps.iter().any(|x| x == step)
    }

    async fn mark(&mut self, step: &str, journal: Option<&Journal<'_>>) -> Result<(), String> {
        if !self.done(step) {
            self.steps.push(step.to_owned());
        }
        match journal {
            Some(j) => j.save(self).await,
            None => Ok(()),
        }
    }

    /// Rebuilds a recorded cleanup (`None` when the cluster is gone or
    /// unreachable; its objects then expire by themselves).
    pub async fn from_record(state: &AppState, r: &CleanupRecord) -> Option<Self> {
        let client = match crate::k8s::deploy::client(state, r.cluster_id).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(cluster = %r.cluster_id, error = %e,
                    "cannot reach the cluster to clean up after a restore");
                return None;
            }
        };
        Some(Self {
            place: Some(Place {
                client,
                cluster: r.cluster_id,
                ns: r.namespace.clone(),
            }),
            grant: r.grant.as_ref().map(|name| Grant {
                namespace: r.namespace.clone(),
                name: name.clone(),
            }),
            helper: r.helper.clone(),
            quiesced: (!r.scaled.is_empty()).then(|| Quiesced {
                scaled: r.scaled.clone(),
            }),
            namespace: r.scratch_namespace.clone(),
            claim: r.claim.clone(),
            steps: r.steps.clone(),
            state: Some(state.clone()),
        })
    }

    /// Removes the run's objects and scales back what was stopped.
    /// Idempotent (a takeover may run it again). A claim replacement
    /// whose original claim is gone is completed first (the workloads
    /// would otherwise come back without their data); while it cannot be,
    /// the workloads stay stopped and the result is pending.
    pub async fn run(self) -> Settled {
        let Some(p) = self.place.clone() else {
            return Settled::default();
        };
        let claim = self.complete_claim(&p).await;
        if let Some(g) = &self.grant {
            kube::revoke(&p.client, g).await;
        }
        if let Some(h) = &self.helper {
            kube::delete_pod(&p.client, &p.ns, h).await;
        }
        if let Some(ns) = &self.namespace {
            kube::delete_namespace(&p.client, ns).await;
        }
        // A plan that started changing the target must converge; anything
        // else is best effort (the reconciler re-applies replicas).
        let must_converge = self.claim.is_some() && !self.steps.is_empty();
        let mut pending = None;
        match &claim {
            Err(e) => {
                tracing::warn!(claim = ?self.claim.as_ref().map(|c| &c.name), error = %e,
                    "cannot complete the restored claim");
                if must_converge {
                    // Not scaled back: the workloads would start without
                    // the restored data.
                    pending = Some(e.clone());
                } else if let Some(q) = &self.quiesced {
                    kube::resume(&p.client, &p.ns, &self.awake(&p, q).await).await;
                }
            }
            Ok(_) => {
                if let Some(q) = &self.quiesced {
                    // The helper must be gone before a ReadWriteOnce claim
                    // can be mounted elsewhere; the workloads wait for that
                    // themselves.
                    if let Err(e) =
                        kube::try_resume(&p.client, &p.ns, &self.awake(&p, q).await).await
                    {
                        tracing::warn!(error = %e, "cannot scale back after a restore");
                        if must_converge {
                            pending = Some(format!(
                                "Kubeify couldn’t restore the previous number of copies. Details: {e}"
                            ));
                        }
                    }
                }
            }
        }
        Settled {
            restored: matches!(claim, Ok(ClaimState::Restored)),
            pending,
        }
    }

    /// The workloads of `q` to scale back: not those of resources stopped
    /// meanwhile (a stop during the restore scaled them down for good).
    async fn awake(&self, p: &Place, q: &Quiesced) -> Quiesced {
        match &self.state {
            Some(state) => kube::without_stopped(&state.pool, &p.client, &p.ns, q).await,
            None => q.clone(),
        }
    }

    /// Creates the recorded replacement claim when the original is gone
    /// (its deletion started) and checks it is the restore's
    /// ([`kube::check_replacement`]); leaves an original that is still
    /// there. Errors: the cluster is unreachable, or a claim that is
    /// neither holds the name.
    async fn complete_claim(&self, p: &Place) -> Result<ClaimState, String> {
        let Some(plan) = &self.claim else {
            return Ok(ClaimState::NoPlan);
        };
        if self.done(step::CLAIM_CREATED) {
            return Ok(ClaimState::Restored);
        }
        let wanted: k8s_openapi::api::core::v1::PersistentVolumeClaim =
            serde_json::from_value(plan.object.clone()).map_err(s)?;
        let original = plan.original_uid.as_deref();
        let found = kube::current_claim(&p.client, &p.ns, &plan.name).await?;
        if let Some(c) = &found {
            let is_original =
                plan.replace && original.is_some() && c.metadata.uid.as_deref() == original;
            if is_original || (plan.replace && !self.done(step::SCALED)) {
                return Ok(ClaimState::Original);
            }
            if plan.replace && original.is_none() && !self.done(step::CLAIM_DELETED) {
                // An older plan (no UID of the original) that may have
                // deleted the original without recording it: the claim
                // there may be the original, the replacement or another
                // one; nothing identifies it (final council round 3,
                // Sol #3).
                return Err(format!(
                    "This older restore plan can’t tell whether storage volume {0} is the original or the restored copy. Check it before removing it. Kubeify can then recreate {0} from the snapshot. You can also stop recovery.",
                    plan.name
                ));
            }
            return kube::check_replacement(c, &wanted, original)
                .map(|()| ClaimState::Restored)
                .map_err(|e| {
                    format!(
                        "Check the storage volume before removing it so Kubeify can recreate {} from the snapshot, or stop recovery. Details: {e}",
                        plan.name
                    )
                });
        }
        if plan.replace && !self.done(step::SCALED) {
            // Never touched (the claim went away by itself).
            return Ok(ClaimState::Original);
        }
        kube::create_claim(&p.client, &p.ns, &wanted).await?;
        let created = kube::current_claim(&p.client, &p.ns, &plan.name)
            .await?
            .ok_or_else(|| {
                format!(
                    "Storage volume {} disappeared after Kubeify created it.",
                    plan.name
                )
            })?;
        kube::check_replacement(&created, &wanted, original).map_err(|e| {
            format!(
                "Another storage volume took this name during the restore. Check it before removing it so Kubeify can recreate {} from the snapshot, or stop recovery. Details: {e}",
                plan.name
            )
        })?;
        Ok(ClaimState::Restored)
    }
}

/// The Kubernetes details recorded on a backup.
fn details(site: &Site) -> serde_json::Value {
    json!({"cluster_id": site.cluster(), "namespace": site.ns()})
}

async fn record(state: &AppState, b: &Backup, v: &serde_json::Value) -> Result<(), String> {
    db::set_backup_kubernetes(&state.pool, b.id, v)
        .await
        .map_err(s)
}

/// Removes what a backup run recorded (a retried job, or after the
/// command): its access objects and helper pod. Best effort.
pub async fn cleanup_recorded(state: &AppState, b: &Backup) {
    let Ok(Some(fresh)) = db::get_backup(&state.pool, b.id).await else {
        return;
    };
    let Some(k) = fresh.kubernetes else {
        return;
    };
    let (Some(cluster), Some(ns)) = (
        k["cluster_id"]
            .as_str()
            .and_then(|c| c.parse::<Uuid>().ok()),
        k["namespace"].as_str(),
    ) else {
        return;
    };
    let Ok(client) = crate::k8s::deploy::client(state, cluster).await else {
        return;
    };
    if let Some(name) = k["grant"].as_str() {
        kube::revoke(
            &client,
            &Grant {
                namespace: ns.to_owned(),
                name: name.to_owned(),
            },
        )
        .await;
    }
    if let Some(h) = k["helper"].as_str() {
        kube::delete_pod(&client, ns, h).await;
    }
}

/// An archive of a Kubernetes-mode database (dump in its pod) or claim
/// (tar in a read-only helper pod), through the runner's pipeline.
pub async fn archive(
    state: &AppState,
    b: &Backup,
    r: &Resource,
    site: &Site,
    cancel: Option<&CancellationToken>,
) -> Result<AgentBackupOutcome, String> {
    let runner = kube::runner(state, site.cluster(), r.org_id, Some(r)).await?;
    let endpoint = kube::endpoint(state, site.cluster()).await?;
    let (mut src, mut labels) = run::source(state, r, &b.source_kind, b.volume.as_deref())
        .await
        .map_err(s)?;
    let ns = site.ns().to_owned();
    labels.insert("mode".into(), "kubernetes".into());
    labels.insert("namespace".into(), ns.clone());
    let name = kube::run_name(b.id);
    let mut rec = details(site);
    rec["grant"] = json!(name);
    let mut cleanup = Cleanup::for_site(site);
    let (pod, container, command) = match &src.source {
        Some(pb::backup_artifact_source::Source::Exec(e)) => (
            kube::database_pod(&site.client, &ns, r).await?,
            kube::APP_CONTAINER,
            e.command.clone(),
        ),
        Some(pb::backup_artifact_source::Source::Volume(_)) => {
            let claim = kube::claim_of(r, b.volume.as_deref().unwrap_or("data"));
            // Never another resource's claim of the same name (Sol #3).
            kube::owned_claim(&site.client, &ns, &claim, r).await?;
            rec["claim"] = json!(claim);
            rec["helper"] = json!(name);
            record(state, b, &rec).await?;
            let h = kube::helper_pod(&site.client, &ns, &claim, None, b.id).await?;
            cleanup.helper = Some(h.clone());
            (
                h,
                kube::HELPER_CONTAINER,
                vec![
                    "tar".into(),
                    "-C".into(),
                    kube::HELPER_MOUNT.into(),
                    "-cf".into(),
                    "-".into(),
                    ".".into(),
                ],
            )
        }
        _ => return Err("Kubeify doesn’t recognize this backup source.".into()),
    };
    if let Some(size) = claim_size(site, rec["claim"].as_str()).await {
        rec["claim_size"] = json!(size);
    }
    let res = async {
        record(state, b, &rec).await?;
        let (g, token) =
            kube::grant(&site.client, &ns, &name, std::slice::from_ref(&pod), b.id).await?;
        cleanup.grant = Some(g);
        src.source = Some(pb::backup_artifact_source::Source::KubeExec(
            pb::BackupKubeExecSource {
                cluster: Some(kube::agent_endpoint(&endpoint, &token)),
                namespace: ns.clone(),
                pod: pod.clone(),
                container: container.to_owned(),
                command,
            },
        ));
        let copies = db::list_copies(&state.pool, &[b.id]).await.map_err(s)?;
        let (cek, wraps) = run::content_key(state, b).await?;
        let plan = AgentBackupPlan {
            server_id: runner,
            backup_id: b.id,
            scope: "workload",
            dir: b.dir.clone(),
            cek,
            key_wraps: wraps,
            labels,
            recovery_sealed: std::collections::BTreeMap::new(),
            destinations: copies.iter().map(|c| c.destination_id).collect(),
            artifacts: vec![src],
            timeout: super::RUN_TIMEOUT,
            requested_by: format!("backup:{}", b.id),
            idempotency_key: Some(format!("backup-run:{}", b.id)),
            manifest_signing_key: None,
        };
        let d = run::dispatch_backup(state, &plan).await.map_err(s)?;
        db::start_backup(
            &state.pool,
            b.id,
            runner.as_uuid(),
            Some(d.command.as_uuid()),
        )
        .await
        .map_err(s)?;
        for r in &d.refused {
            db::upsert_copy(&state.pool, b.id, r.id, "failed", 0, &r.error)
                .await
                .map_err(s)?;
        }
        run::await_command(state, d.command, &d.refused, cancel).await
    }
    .await;
    cleanup.run().await;
    res
}

async fn claim_size(site: &Site, claim: Option<&str>) -> Option<String> {
    let claim = claim?;
    let api: ::kube::Api<k8s_openapi::api::core::v1::PersistentVolumeClaim> =
        ::kube::Api::namespaced(site.client.clone(), site.ns());
    let c = api.get_opt(claim).await.ok().flatten()?;
    c.status
        .and_then(|st| st.capacity)
        .and_then(|cap| cap.get("storage").map(|q| q.0.clone()))
        .or_else(|| {
            c.spec
                .and_then(|sp| sp.resources)
                .and_then(|r| r.requests)
                .and_then(|r| r.get("storage").map(|q| q.0.clone()))
        })
}

/// What a snapshot produced.
#[derive(Debug, Clone)]
pub struct SnapshotOutcome {
    /// VolumeSnapshot name.
    pub name: String,
    /// Its class.
    pub class: String,
    /// Restore size (`1Gi`).
    pub size: Option<String>,
}

/// A CSI snapshot of a Kubernetes-mode claim (no agent, no destinations).
pub async fn snapshot(state: &AppState, b: &Backup) -> Result<SnapshotOutcome, String> {
    let rid = b
        .resource_id
        .ok_or_else(|| "The resource no longer exists.".to_owned())?;
    let r = ddb::get_resource(&state.pool, ResourceId::from_uuid(rid))
        .await
        .map_err(s)?
        .filter(|r| r.deleted_at.is_none())
        .ok_or_else(|| "The resource no longer exists.".to_owned())?;
    let site = kube::site(state, r.environment_id).await?.ok_or_else(|| {
        "To take a snapshot, connect this environment to a Kubernetes cluster.".to_owned()
    })?;
    let claim = kube::claim_of(&r, b.volume.as_deref().unwrap_or("data"));
    let mut rec = details(&site);
    rec["claim"] = json!(claim);
    record(state, b, &rec).await?;
    db::start_cluster_backup(&state.pool, b.id)
        .await
        .map_err(s)?;
    // Claim names can collide; the label says whose data it holds (final
    // council round 2, Sol #4). Checked again once the snapshot is ready:
    // the claim it was taken of must still be this one.
    let uid = kube::owned_claim(&site.client, site.ns(), &claim, &r)
        .await?
        .metadata
        .uid;
    rec["claim_uid"] = json!(uid);
    let class = kube::snapshot_class(&site.client, site.ns(), &claim).await?;
    rec["snapshot_class"] = json!(class);
    rec["snapshot"] = json!(kube::snapshot_name(&claim, b.id));
    record(state, b, &rec).await?;
    let (name, size) = kube::take_snapshot(
        &site.client,
        site.ns(),
        &claim,
        &class,
        b.id,
        SNAPSHOT_TIMEOUT,
    )
    .await?;
    let after = kube::owned_claim(&site.client, site.ns(), &claim, &r).await;
    if after.as_ref().map(|c| &c.metadata.uid) != Ok(&uid) {
        let _ = kube::delete_snapshot(&site.client, site.ns(), &name).await;
        return Err(format!(
            "Kubeify discarded the snapshot because storage volume {claim} was replaced while the snapshot was being taken."
        ));
    }
    Ok(SnapshotOutcome { name, class, size })
}

/// Records a snapshot's outcome (and its event, retention).
pub async fn finish_snapshot(
    state: &AppState,
    b: &Backup,
    outcome: Result<SnapshotOutcome, String>,
) -> Result<Backup, kubeify_core::Error> {
    let (f, action, meta) = match &outcome {
        Ok(o) => {
            db::set_backup_kubernetes(
                &state.pool,
                b.id,
                &json!({"snapshot": o.name, "snapshot_class": o.class, "restore_size": o.size}),
            )
            .await?;
            let bytes = o
                .size
                .as_deref()
                .map(kube::bytes_of)
                .and_then(|v| i64::try_from(v).ok());
            (
                BackupFinish {
                    status: "succeeded".into(),
                    stored_size: bytes,
                    ..BackupFinish::default()
                },
                "backup.succeeded",
                json!({"method": "snapshot", "snapshot": o.name, "restore_size": o.size,
                       "trigger": b.trigger}),
            )
        }
        Err(e) => (
            BackupFinish {
                status: "failed".into(),
                error: Some(e.clone()),
                ..BackupFinish::default()
            },
            "backup.failed",
            json!({"method": "snapshot", "error": e, "trigger": b.trigger}),
        ),
    };
    let finished = db::finish_backup(&state.pool, b.id, &f).await?;
    let fresh =
        db::get_backup(&state.pool, b.id)
            .await?
            .ok_or_else(|| kubeify_core::Error::NotFound {
                kind: "backup",
                id: b.id.to_string(),
            })?;
    if finished {
        if let Err(e) = events::record(state, action, &fresh, meta).await {
            tracing::warn!(error = %e, "cannot record the backup event");
        }
        if fresh.status == "succeeded"
            && let Some(p) = fresh.policy_id
        {
            super::schedule::queue_prune(state, p).await?;
        }
    }
    Ok(fresh)
}

/// Deletes a snapshot backup's VolumeSnapshot (retention, deletion).
pub async fn delete_snapshot(state: &AppState, b: &Backup) -> Result<(), String> {
    let Some(k) = &b.kubernetes else {
        return Ok(());
    };
    let (Some(cluster), Some(ns), Some(name)) = (
        k["cluster_id"]
            .as_str()
            .and_then(|c| c.parse::<Uuid>().ok()),
        k["namespace"].as_str(),
        k["snapshot"].as_str(),
    ) else {
        return Ok(());
    };
    let client = crate::k8s::deploy::client(state, cluster)
        .await
        .map_err(s)?;
    kube::delete_snapshot(&client, ns, name).await
}

// ---------------------------------------------------------------- restores

/// A prepared Kubernetes restore target.
#[derive(Debug)]
pub struct Prepared {
    /// What the agent restores into.
    pub artifact: pb::BackupRestoreArtifact,
    /// What to undo afterwards.
    pub cleanup: Cleanup,
}

const TAR_RESTORE: &str =
    "cd /v && find . -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + && tar -xf - -C /v";

/// Stops the workloads of `claim` and starts a writable helper pod on it,
/// recording each step: the plan (original replica counts, the helper and
/// grant names) is recorded before the first change, so a crash at any
/// point leaves what any instance needs to undo it (final council Sol
/// #2). `prior`: replica counts an earlier attempt recorded.
#[allow(clippy::too_many_arguments)]
async fn stop_and_mount(
    cleanup: &mut Cleanup,
    journal: &Journal<'_>,
    site: &Site,
    claim: &str,
    target: &Resource,
    prior: &[(String, String, i32)],
    write_hold: Duration,
    run: Uuid,
) -> Result<String, String> {
    let ns = site.ns();
    kube::owned_claim(&site.client, ns, claim, target).await?;
    let plan = kube::quiesce_plan(&site.client, ns, claim, prior).await?;
    cleanup.quiesced = Some(plan.clone());
    cleanup.helper = Some(kube::helper_name(run));
    cleanup.grant = Some(Grant {
        namespace: ns.to_owned(),
        name: kube::run_name(run),
    });
    journal.save(cleanup).await?;
    kube::quiesce_apply(&site.client, ns, claim, &plan).await?;
    cleanup.mark(step::SCALED, Some(journal)).await?;
    let h = kube::helper_pod(&site.client, ns, claim, Some(write_hold), run).await?;
    cleanup.helper = Some(h.clone());
    cleanup.mark(step::HELPER, Some(journal)).await?;
    Ok(h)
}

/// Prepares a restore into a Kubernetes-mode resource: SQL engines and
/// MongoDB restore through their tool in the running pod; Redis/Valkey
/// and volumes stop the claim's workloads and rewrite the claim from a
/// read-write helper pod. `run` names the cluster objects; `volume` is
/// the restore's one target volume (mount name), whose claim must carry
/// the target's ownership label. Each step is recorded through `journal`
/// before it changes the cluster; `prior` is what an earlier attempt
/// recorded (its replica counts win over what runs now).
#[allow(clippy::too_many_arguments)]
pub async fn prepare_restore(
    state: &AppState,
    b: &Backup,
    manifest_db: &str,
    target: &Resource,
    volume: &str,
    site: &Site,
    run: Uuid,
    journal: &Journal<'_>,
    prior: Option<&CleanupRecord>,
) -> Result<Prepared, String> {
    let endpoint = kube::endpoint(state, site.cluster()).await?;
    let ns = site.ns().to_owned();
    let name = kube::run_name(run);
    // The writable helper outlives the control plane's wait for a write
    // that started (`agent.write_hold`, DS 7–8 N15).
    let write_hold = super::hub(state).map_err(s)?.config().write_hold;
    let mut cleanup = Cleanup::for_site(site);
    cleanup.state = Some(state.clone());
    let prior: Vec<(String, String, i32)> = prior
        .filter(|p| p.cluster_id == site.cluster() && p.namespace == ns)
        .map(|p| p.scaled.clone())
        .unwrap_or_default();
    let res = async {
        let (artifact_name, pod, container, command) = match b.source_kind.as_str() {
            "database" => {
                let engine = b
                    .engine
                    .as_deref()
                    .and_then(Engine::parse)
                    .ok_or_else(|| "The backup doesn’t say which database software it used.".to_owned())?;
                let t = kubeify_db::ops::get_database(&state.pool, target.id.as_uuid())
                    .await
                    .map_err(s)?
                    .ok_or_else(|| "Choose a database to restore to.".to_owned())?;
                if Engine::parse(&t.engine) != Some(engine) {
                    return Err(format!(
                        "This database export is for {}. The destination runs {}. Choose a matching database.",
                        engine.label(),
                        t.engine
                    ));
                }
                match engines::restore(engine) {
                    Some(cmd) => {
                        let pod = kube::database_pod(&site.client, &ns, target).await?;
                        let env = engines::restore_env(engine, manifest_db);
                        let command = if env.is_empty() {
                            cmd
                        } else {
                            // exec has no environment: `env` sets it.
                            std::iter::once("env".to_owned())
                                .chain(env)
                                .chain(cmd)
                                .collect()
                        };
                        (
                            engines::DATABASE_ARTIFACT,
                            pod,
                            kube::APP_CONTAINER,
                            command,
                        )
                    }
                    None => {
                        let claim = kube::claim_of(target, "data");
                        let h = stop_and_mount(
                            &mut cleanup,
                            journal,
                            site,
                            &claim,
                            target,
                            &prior,
                            write_hold,
                            run,
                        )
                        .await?;
                        (
                            engines::DATABASE_ARTIFACT,
                            h,
                            kube::HELPER_CONTAINER,
                            vec![
                                "sh".into(),
                                "-c".into(),
                                engines::REDIS_RESTORE_SCRIPT.into(),
                            ],
                        )
                    }
                }
            }
            "volume" => {
                let claim = kube::claim_of(target, volume);
                let h = stop_and_mount(
                    &mut cleanup,
                    journal,
                    site,
                    &claim,
                    target,
                    &prior,
                    write_hold,
                    run,
                )
                .await?;
                (
                    engines::VOLUME_ARTIFACT,
                    h,
                    kube::HELPER_CONTAINER,
                    vec!["sh".into(), "-c".into(), TAR_RESTORE.into()],
                )
            }
            other => return Err(format!("Kubeify doesn’t recognize the backup source {other}.")),
        };
        if cleanup.grant.is_none() {
            cleanup.grant = Some(Grant {
                namespace: ns.clone(),
                name: name.clone(),
            });
            journal.save(&cleanup).await?;
        }
        let (g, token) =
            kube::grant(&site.client, &ns, &name, std::slice::from_ref(&pod), run).await?;
        cleanup.grant = Some(g);
        cleanup.mark(step::GRANT, Some(journal)).await?;
        Ok(pb::BackupRestoreArtifact {
            name: artifact_name.into(),
            target: Some(pb::backup_restore_artifact::Target::KubeExec(
                pb::BackupKubeExecTarget {
                    cluster: Some(kube::agent_endpoint(&endpoint, &token)),
                    namespace: ns.clone(),
                    pod,
                    container: container.into(),
                    command,
                },
            )),
        })
    }
    .await;
    match res {
        Ok(artifact) => Ok(Prepared { artifact, cleanup }),
        Err(e) => {
            cleanup.run().await;
            Err(e)
        }
    }
}

/// Restores a snapshot backup over `target`'s claim `volume` (same
/// namespace): scale down, replace the claim by one restored from the
/// snapshot, scale back. The plan — original replica counts and the
/// replacement claim (spec, labels, the snapshot as its source) — is
/// recorded through `journal` before anything changes, and each step
/// after it is done; [`resume_snapshot`] finishes a plan an interrupted
/// attempt left (final council Sol #2).
pub async fn restore_snapshot(
    state: &AppState,
    b: &Backup,
    target: &Resource,
    volume: &str,
    journal: &Journal<'_>,
) -> Result<Recovery, String> {
    let k = b
        .kubernetes
        .clone()
        .ok_or_else(|| "The snapshot details are missing.".to_owned())?;
    let snap = k["snapshot"]
        .as_str()
        .ok_or_else(|| "The snapshot name is missing.".to_owned())?
        .to_owned();
    let site = kube::site(state, target.environment_id)
        .await?
        .ok_or_else(|| {
            "You can only restore snapshots to resources running in Kubernetes.".to_owned()
        })?;
    if k["cluster_id"].as_str() != Some(site.cluster().to_string().as_str())
        || k["namespace"].as_str() != Some(site.ns())
    {
        return Err(
            "Restore the snapshot in its original part of the cluster. To restore to another environment, use a copy of the files."
                .into(),
        );
    }
    let claim = kube::claim_of(target, volume);
    // The claim's lock while it is read and the plan recorded: an apply
    // that renders the claim (a rollout, a stop, the reconciler — of any
    // resource mounting it) holds it from its restore check through its
    // apply, so it finished before (the claim read here is what it left)
    // or sees the plan and never creates the claim (final council round
    // 4, Sol).
    let lock = crate::k8s::lock::ResourceLock::claims(
        &state.pool,
        target.environment_id.as_uuid(),
        &[claim.as_str()],
        crate::k8s::lock::CLAIM_WAIT,
    )
    .await
    .map_err(s)?
    .ok_or_else(|| {
        format!(
            "A deploy kept updating storage volume {claim}. Nothing changed. Try the restore again after the deploy finishes."
        )
    })?;
    let planned = plan_claim(state, target, &site, &k, &snap, claim, journal).await;
    lock.release().await;
    run_claim_plan(planned?, journal).await
}

/// Reads the claim a snapshot restore replaces (or creates) and records
/// the plan ([`ClaimPlan`], the replica counts) before anything changes.
async fn plan_claim(
    state: &AppState,
    target: &Resource,
    site: &Site,
    k: &serde_json::Value,
    snap: &str,
    claim: String,
    journal: &Journal<'_>,
) -> Result<Cleanup, String> {
    let size = k["restore_size"].as_str().map(str::to_owned);
    let claims: ::kube::Api<k8s_openapi::api::core::v1::PersistentVolumeClaim> =
        ::kube::Api::namespaced(site.client.clone(), site.ns());
    let mut cleanup = Cleanup::for_site(site);
    cleanup.state = Some(state.clone());
    match claims.get_opt(&claim).await.map_err(s)? {
        None => {
            // A new volume resource: its claim from the snapshot, shaped
            // like the source claim, labelled as the new resource's.
            let source = k["claim"].as_str().ok_or_else(|| {
                "Kubeify can’t tell which storage volume the snapshot came from.".to_owned()
            })?;
            let mut template = claims.get_opt(source).await.map_err(s)?.ok_or_else(|| {
                format!(
                    "The original storage volume {source} is gone. Restore the snapshot over an existing storage volume."
                )
            })?;
            template.metadata.labels = Some(crate::k8s::labels::resource(
                target.org_id.as_uuid(),
                target.project_id.as_uuid(),
                target.environment_id.as_uuid(),
                target.id.as_uuid(),
                &target.slug,
            ));
            let fresh =
                kube::claim_from_snapshot(&claim, site.ns(), &template, snap, size.as_deref());
            cleanup.claim = Some(ClaimPlan {
                name: claim,
                object: serde_json::to_value(&fresh).map_err(s)?,
                replace: false,
                original_uid: None,
            });
        }
        Some(current) => {
            if !kube::claim_owned_by(&current, target.id.as_uuid()) {
                return Err(format!(
                    "Storage volume {claim} belongs to another resource, not {}. Nothing changed.",
                    target.slug
                ));
            }
            let fresh =
                kube::claim_from_snapshot(&claim, site.ns(), &current, snap, size.as_deref());
            cleanup.quiesced =
                Some(kube::quiesce_plan(&site.client, site.ns(), &claim, &[]).await?);
            cleanup.claim = Some(ClaimPlan {
                name: claim,
                object: serde_json::to_value(&fresh).map_err(s)?,
                replace: true,
                original_uid: current.metadata.uid.clone(),
            });
        }
    }
    journal.save(&cleanup).await?;
    Ok(cleanup)
}

/// Carries a recorded claim replacement on from its steps: scale down,
/// delete the original (by its recorded UID), create the replacement and
/// check it is the one planned, scale back. Never reads the original
/// claim's spec (it may be gone): the replacement is the recorded object.
/// Once the original is deleted, the restore is pending until the
/// replacement is there and the workloads run again ([`Recovery`]).
async fn run_claim_plan(mut c: Cleanup, journal: &Journal<'_>) -> Result<Recovery, String> {
    let (Some(p), Some(plan)) = (c.place.clone(), c.claim.clone()) else {
        return Err("Kubeify has no record of which storage volume to restore.".into());
    };
    let q = c.quiesced.clone().unwrap_or_default();
    let res = async {
        if plan.replace && !c.done(step::CLAIM_DELETED) {
            match plan.original_uid.as_deref() {
                Some(uid) => {
                    kube::quiesce_apply(&p.client, &p.ns, &plan.name, &q).await?;
                    c.mark(step::SCALED, Some(journal)).await?;
                    kube::delete_claim(&p.client, &p.ns, &plan.name, Some(uid)).await?;
                    c.mark(step::CLAIM_DELETED, Some(journal)).await?;
                }
                // Never by name only (final council round 3, Sol #3): an
                // older plan without the original's UID deletes nothing.
                // [`Cleanup::complete_claim`] creates the replacement once
                // the claim is gone, and keeps the restore pending while a
                // claim it cannot identify holds the name.
                None if c.done(step::SCALED) => {}
                None => {
                    return Err(format!(
                        "This older restore plan can’t identify the original storage volume. Nothing changed on {}.",
                        plan.name
                    ));
                }
            }
        }
        if !c.done(step::CLAIM_CREATED) {
            match c.complete_claim(&p).await? {
                ClaimState::Restored => c.mark(step::CLAIM_CREATED, Some(journal)).await?,
                ClaimState::Original | ClaimState::NoPlan => {
                    return Err(format!("Kubeify didn’t replace storage volume {}.", plan.name));
                }
            }
        }
        kube::try_resume(&p.client, &p.ns, &c.awake(&p, &q).await)
            .await
            .map_err(|e| format!("Kubeify couldn’t restore the previous number of copies. Details: {e}"))
    }
    .await;
    match res {
        Ok(()) => Ok(Recovery::Done),
        // The cleanup completes a replacement whose original is gone and
        // scales back; an original still there is left as it was.
        Err(e) => {
            let settled = c.run().await;
            match settled.pending {
                Some(reason) => Ok(Recovery::Pending {
                    reason,
                    error: Some(e),
                }),
                None if settled.restored => Ok(Recovery::Done),
                None => Err(e),
            }
        }
    }
}

/// Finishes a CSI snapshot restore an interrupted attempt started
/// ([`CleanupRecord::claim_started`]) from its record. Pending while the
/// cluster cannot be reached.
pub async fn resume_snapshot(
    state: &AppState,
    record: &CleanupRecord,
    journal: &Journal<'_>,
) -> Result<Recovery, String> {
    match Cleanup::from_record(state, record).await {
        Some(c) => run_claim_plan(c, journal).await,
        None => Ok(Recovery::Pending {
            reason: "Kubeify can’t reach the cluster to finish the restore.".into(),
            error: None,
        }),
    }
}

/// Creates the claim of a new `volume` resource in a Kubernetes
/// environment (archive restores into a new claim): the cluster's default
/// class, ReadWriteOnce, at least the source claim's size.
pub async fn ensure_new_claim(
    target: &Resource,
    site: &Site,
    min_size: Option<&str>,
) -> Result<(), String> {
    use k8s_openapi::api::core::v1::{
        PersistentVolumeClaim, PersistentVolumeClaimSpec, VolumeResourceRequirements,
    };
    let claim = kube::claim_of(target, "data");
    let api: ::kube::Api<PersistentVolumeClaim> =
        ::kube::Api::namespaced(site.client.clone(), site.ns());
    if api.get_opt(&claim).await.map_err(s)?.is_some() {
        return Ok(());
    }
    let size = min_size.unwrap_or("1Gi").to_owned();
    let pvc = PersistentVolumeClaim {
        metadata: k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some(claim.clone()),
            namespace: Some(site.ns().to_owned()),
            labels: Some(crate::k8s::labels::resource(
                target.org_id.as_uuid(),
                target.project_id.as_uuid(),
                target.environment_id.as_uuid(),
                target.id.as_uuid(),
                &target.slug,
            )),
            ..Default::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            access_modes: Some(vec!["ReadWriteOnce".into()]),
            storage_class_name: site.target.cluster.default_storage_class.clone(),
            resources: Some(VolumeResourceRequirements {
                requests: Some(
                    [(
                        "storage".to_owned(),
                        k8s_openapi::apimachinery::pkg::api::resource::Quantity(size),
                    )]
                    .into_iter()
                    .collect(),
                ),
                ..VolumeResourceRequirements::default()
            }),
            ..PersistentVolumeClaimSpec::default()
        }),
        ..PersistentVolumeClaim::default()
    };
    api.create(&::kube::api::PostParams::default(), &pvc)
        .await
        .map_err(s)?;
    Ok(())
}

// ------------------------------------------------------------ restore tests

/// The cleanup of a restore test in `site` (its throwaway namespace,
/// which holds its grant): what [`prepare_restore_test`] returns, for a
/// job that takes over an earlier attempt's live command.
#[must_use]
pub fn restore_test_cleanup(site: &Site, backup: Uuid) -> Cleanup {
    Cleanup {
        namespace: Some(kube::scratch_namespace_name(backup)),
        ..Cleanup::for_site(site)
    }
}

/// Prepares a restore test in the backup's cluster: a throwaway
/// namespace with the engine pod (or a busybox for volumes), and a grant
/// to exec into it. The cleanup deletes the namespace.
pub async fn prepare_restore_test(
    state: &AppState,
    b: &Backup,
    site: &Site,
    scratch: &pb::BackupScratchTarget,
) -> Result<Prepared, String> {
    let endpoint = kube::endpoint(state, site.cluster()).await?;
    let mut t = kube::start_scratch(&site.client, scratch, b.id).await?;
    let ns = t.namespace.clone();
    let cleanup = Cleanup {
        namespace: Some(ns.clone()),
        ..Cleanup::for_site(site)
    };
    match kube::grant(
        &site.client,
        &ns,
        &kube::run_name(b.id),
        &[kube::SCRATCH_POD.to_owned()],
        b.id,
    )
    .await
    {
        Ok((_, token)) => {
            t.cluster = Some(kube::agent_endpoint(&endpoint, &token));
            Ok(Prepared {
                artifact: pb::BackupRestoreArtifact {
                    name: if b.source_kind == "database" {
                        engines::DATABASE_ARTIFACT.into()
                    } else {
                        engines::VOLUME_ARTIFACT.into()
                    },
                    target: Some(pb::backup_restore_artifact::Target::KubeScratch(t)),
                },
                cleanup,
            })
        }
        Err(e) => {
            cleanup.run().await;
            Err(e)
        }
    }
}
