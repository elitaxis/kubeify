//! Server-side apply, prune and readiness waits.
//!
//! **Apply**: every object is applied with field manager `kubeify` and
//! `force: true`. Forcing only takes over the fields Kubeify sends — the
//! rendered (and override-patched) fields, which Kubeify owns by
//! definition; fields it leaves out stay with whoever set them (the
//! HorizontalPodAutoscaler's replica count, annotations other controllers
//! add, a cluster admin's extra labels).
//!
//! **Claims** are created once and never patched: Kubernetes refuses to
//! shrink a claim or change its class, and data must never be at stake
//! in an apply.
//!
//! **Prune**: after a successful apply, objects of the resource (selected
//! by `kubeify.dev/resource-id` and `app.kubernetes.io/managed-by=kubeify`)
//! of the pruned kinds that were not rendered are deleted. Nothing without
//! both labels is ever touched; claims, hook Jobs and the namespace are
//! never pruned.

use std::collections::BTreeSet;
use std::time::Duration;

use k8s_openapi::api::apps::v1::{Deployment, ReplicaSet, StatefulSet};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, DeleteParams, DynamicObject, ListParams, Patch, PatchParams, PostParams};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::labels::FIELD_MANAGER;
use super::render::{Kind, Object};

/// The dynamic API of an object's kind.
#[must_use]
pub fn api_for(client: &kube::Client, kind: Kind, ns: Option<&str>) -> Api<DynamicObject> {
    let ar = kind.api_resource();
    match (kind.namespaced(), ns) {
        (true, Some(ns)) => Api::namespaced_with(client.clone(), ns, &ar),
        _ => Api::all_with(client.clone(), &ar),
    }
}

fn params(dry_run: bool) -> PatchParams {
    let mut p = PatchParams::apply(FIELD_MANAGER).force();
    p.dry_run = dry_run;
    p
}

/// What an apply did to one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// Created or updated (`changed`: its resourceVersion moved).
    Applied {
        /// The object changed.
        changed: bool,
    },
    /// A claim that already existed (left alone).
    Kept,
}

async fn current_version(api: &Api<DynamicObject>, name: &str) -> Option<String> {
    api.get_opt(name)
        .await
        .ok()
        .flatten()
        .and_then(|o| o.metadata.resource_version)
}

/// Applies one object (claims: create once).
pub async fn apply_one(
    client: &kube::Client,
    obj: &Object,
    dry_run: bool,
) -> Result<Applied, kube::Error> {
    let api = api_for(client, obj.kind, obj.namespace.as_deref());
    if obj.kind == Kind::PersistentVolumeClaim {
        if let Some(existing) = api.get_opt(&obj.name).await? {
            // Only a larger request (an override patch growing the claim)
            // is ever sent; Kubernetes refuses to shrink.
            const PTR: &str = "/spec/resources/requests/storage";
            let size = |v: Option<&Value>| {
                v.and_then(Value::as_str)
                    .and_then(super::overrides::quantity)
            };
            let want = obj.body.pointer(PTR);
            if let (Some(w), Some(h)) = (size(want), size(existing.data.pointer(PTR)))
                && w > h
            {
                let pp = PatchParams {
                    field_manager: Some(FIELD_MANAGER.into()),
                    dry_run,
                    ..PatchParams::default()
                };
                let body =
                    serde_json::json!({"spec": {"resources": {"requests": {"storage": want}}}});
                return match api.patch(&obj.name, &pp, &Patch::Merge(&body)).await {
                    Ok(_) => Ok(Applied::Applied { changed: true }),
                    // A validation (dry run) shows why; a deploy keeps the
                    // claim as it is (e.g. a class without expansion).
                    Err(e) if dry_run => Err(e),
                    Err(e) => {
                        tracing::warn!(claim = %obj.name, error = %e, "claim not expanded");
                        Ok(Applied::Kept)
                    }
                };
            }
            return Ok(Applied::Kept);
        }
        let o: DynamicObject =
            serde_json::from_value(obj.body.clone()).map_err(kube::Error::SerdeError)?;
        let pp = PostParams {
            field_manager: Some(FIELD_MANAGER.into()),
            dry_run,
        };
        return match api.create(&pp, &o).await {
            Ok(_) => Ok(Applied::Applied { changed: true }),
            // Raced with another apply.
            Err(kube::Error::Api(e)) if e.code == 409 => Ok(Applied::Kept),
            Err(e) => Err(e),
        };
    }
    let before = if dry_run {
        None
    } else {
        current_version(&api, &obj.name).await
    };
    let after = api
        .patch(&obj.name, &params(dry_run), &Patch::Apply(&obj.body))
        .await?;
    Ok(Applied::Applied {
        changed: before != after.metadata.resource_version,
    })
}

/// The PriorityClasses above the cluster's default priority (the
/// `globalDefault` class's value, else 0), the system ones always
/// included: tenant pods may not use them (the namespace's
/// `kubeify-priority` quota). Listing errors give the system ones only.
pub async fn high_priority_classes(client: &kube::Client) -> Vec<String> {
    let mut out: Vec<String> = super::render::SYSTEM_PRIORITY_CLASSES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let api: Api<k8s_openapi::api::scheduling::v1::PriorityClass> = Api::all(client.clone());
    let Ok(list) = api.list(&ListParams::default()).await else {
        return out;
    };
    let default = list
        .items
        .iter()
        .find(|p| p.global_default == Some(true))
        .map_or(0, |p| p.value);
    for p in &list.items {
        if let Some(name) = &p.metadata.name
            && p.value > default
            && !out.contains(name)
        {
            out.push(name.clone());
        }
    }
    out.sort();
    out
}

/// Applies objects in order; returns how many changed.
pub async fn apply_all(
    client: &kube::Client,
    objects: &[Object],
    dry_run: bool,
) -> Result<usize, (String, kube::Error)> {
    let mut sorted: Vec<&Object> = objects.iter().collect();
    sorted.sort_by_key(|o| {
        Kind::ALL
            .iter()
            .position(|k| *k == o.kind)
            .unwrap_or(usize::MAX)
    });
    let mut changed = 0;
    for o in sorted {
        match apply_one(client, o, dry_run).await {
            Ok(Applied::Applied { changed: true }) => changed += 1,
            Ok(_) => {}
            Err(e) => return Err((o.key(), e)),
        }
    }
    Ok(changed)
}

/// Deletes the resource's (or environment's) objects of the pruned kinds
/// that `keep` does not contain. Returns the deleted `Kind/name` keys.
///
/// Kinds go in the reverse of the apply order, so an object goes before
/// the objects it uses: when a name changes (the 1.4.6 object names), the
/// old IngressRoute is gone before its old Middlewares and TLS Secret,
/// and the new ones were applied, Secrets first, before anything is
/// pruned.
///
/// A CronJob under the name a kept one had until 1.4.5 that still has a
/// run in progress is suspended instead (deleting it would delete its
/// running Jobs and kill the run); a later pass deletes it once the run
/// is over ([`hold_renamed_cron_jobs`]). `held` names the old CronJobs
/// whose new one this pass applied suspended: they stay even when their
/// run ended since, so the pass that deletes one also resumes its new one.
pub async fn prune(
    client: &kube::Client,
    namespace: &str,
    selector: &str,
    kinds: &[Kind],
    keep: &[Object],
    held: &BTreeSet<String>,
) -> Result<Vec<String>, kube::Error> {
    // The names kept CronJobs had until 1.4.5.
    let renamed: BTreeSet<String> = keep
        .iter()
        .filter(|o| o.kind == Kind::CronJob)
        .filter_map(|o| o.legacy_name.clone())
        .collect();
    let keep: BTreeSet<String> = keep.iter().map(Object::key).collect();
    let mut deleted = Vec::new();
    for kind in prune_order(kinds) {
        let api = api_for(client, kind, Some(namespace));
        let list = match api.list(&ListParams::default().labels(selector)).await {
            Ok(l) => l,
            // A CRD that is not installed (Traefik's): nothing to prune.
            Err(kube::Error::Api(e)) if e.code == 404 => continue,
            Err(e) => return Err(e),
        };
        for o in list.items {
            let Some(name) = o.metadata.name.clone() else {
                continue;
            };
            let key = format!("{}/{name}", kind.as_str());
            if keep.contains(&key) {
                continue;
            }
            if kind == Kind::CronJob && old_cron_waits(&name, &o.data, &renamed, held) {
                if !cron_suspended(&o.data) {
                    let body = serde_json::json!({"spec": {"suspend": true}});
                    match api
                        .patch(&name, &PatchParams::default(), &Patch::Merge(&body))
                        .await
                    {
                        Ok(_) => {}
                        Err(kube::Error::Api(e)) if e.code == 404 => {}
                        Err(e) => return Err(e),
                    }
                }
                continue;
            }
            let dp = DeleteParams::background();
            match api.delete(&name, &dp).await {
                Ok(_) => deleted.push(key),
                Err(kube::Error::Api(e)) if e.code == 404 => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(deleted)
}

/// CronJobs were renamed in 1.4.6 ([`super::labels::short_id`]). While
/// the CronJob under a cron's old name still has a run in progress, its
/// new CronJob is applied suspended when the cron forbids concurrent runs
/// (a CronJob does not see the old one's Jobs, so it would start a second
/// run): [`prune`] keeps the old one (suspended) until the run is over,
/// and the reconciler's next pass after that applies the new one as
/// rendered and deletes the old one. Changes `objects` in place, so the
/// applied set's hash is the held one (resuming is not drift). Returns the
/// old names it held for, for [`prune`].
///
/// # Errors
///
/// API errors.
pub async fn hold_renamed_cron_jobs(
    client: &kube::Client,
    namespace: &str,
    objects: &mut [Object],
) -> Result<BTreeSet<String>, kube::Error> {
    let api = api_for(client, Kind::CronJob, Some(namespace));
    let mut held = BTreeSet::new();
    for o in objects.iter_mut().filter(|o| o.kind == Kind::CronJob) {
        let Some(legacy) = o.legacy_name.clone().filter(|n| *n != o.name) else {
            continue;
        };
        if !forbids_concurrent_runs(&o.body) {
            continue;
        }
        let Some(old) = api.get_opt(&legacy).await? else {
            continue;
        };
        let label = |labels: Option<&std::collections::BTreeMap<String, String>>| {
            labels.and_then(|l| l.get(super::labels::RESOURCE)).cloned()
        };
        let mine = o
            .body
            .pointer("/metadata/labels")
            .and_then(|l| l.get(super::labels::RESOURCE))
            .and_then(Value::as_str)
            .map(str::to_owned);
        if mine.is_none() || label(old.metadata.labels.as_ref()) != mine {
            continue;
        }
        if cron_running(&old.data)
            && let Some(spec) = o.body.get_mut("spec").and_then(Value::as_object_mut)
        {
            spec.insert("suspend".into(), Value::Bool(true));
            held.insert(legacy);
        }
    }
    Ok(held)
}

/// The CronJob `name`, not in the kept set, stays for now: it is the old
/// name of a kept one and has a run in progress, or had one when this pass
/// applied its new CronJob suspended (`held`).
fn old_cron_waits(
    name: &str,
    cron: &Value,
    renamed: &BTreeSet<String>,
    held: &BTreeSet<String>,
) -> bool {
    held.contains(name) || (renamed.contains(name) && cron_running(cron))
}

/// A CronJob (its body, or a listed object's `data`) has active Jobs.
fn cron_running(cron: &Value) -> bool {
    cron.pointer("/status/active")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
}

/// A CronJob is suspended.
fn cron_suspended(cron: &Value) -> bool {
    cron.pointer("/spec/suspend")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// A rendered CronJob that runs on its schedule with `Forbid`.
fn forbids_concurrent_runs(cron: &Value) -> bool {
    !cron_suspended(cron)
        && cron
            .pointer("/spec/concurrencyPolicy")
            .and_then(Value::as_str)
            == Some("Forbid")
}

/// `kinds` in the reverse of [`Kind::ALL`] (the apply order).
fn prune_order(kinds: &[Kind]) -> Vec<Kind> {
    let mut out = kinds.to_vec();
    out.sort_by_key(|k| {
        std::cmp::Reverse(Kind::ALL.iter().position(|a| a == k).unwrap_or(usize::MAX))
    });
    out
}

/// Rendered objects of `resource` whose names another resource of the
/// namespace already owns (`Kind/name`): applying them would take that
/// resource's object over (its selector, its routes). Objects rendered
/// with another resource's labels (shared volume claims) are not checked.
///
/// # Errors
///
/// API errors.
pub async fn foreign(
    client: &kube::Client,
    namespace: &str,
    resource: uuid::Uuid,
    objects: &[Object],
) -> Result<Vec<String>, kube::Error> {
    let own = resource.to_string();
    let mine = owned_by(objects, &own);
    let mut kinds: Vec<Kind> = mine.iter().map(|o| o.kind).collect();
    kinds.sort_by_key(|k| k.as_str());
    kinds.dedup();
    let selector = format!("{key},{key}!={own}", key = super::labels::RESOURCE);
    let mut out = Vec::new();
    for kind in kinds {
        let api = api_for(client, kind, Some(namespace));
        let list = match api
            .list_metadata(&ListParams::default().labels(&selector))
            .await
        {
            Ok(l) => l,
            Err(kube::Error::Api(e)) if e.code == 404 => continue,
            Err(e) => return Err(e),
        };
        out.extend(clashes(
            &mine,
            kind,
            list.items.into_iter().filter_map(|o| o.metadata.name),
        ));
    }
    Ok(out)
}

/// The namespaced objects rendered with `resource`'s label.
fn owned_by<'a>(objects: &'a [Object], resource: &str) -> Vec<&'a Object> {
    objects
        .iter()
        .filter(|o| o.kind.namespaced())
        .filter(|o| {
            o.body
                .pointer("/metadata/labels")
                .and_then(|l| l.get(super::labels::RESOURCE))
                .and_then(Value::as_str)
                == Some(resource)
        })
        .collect()
}

/// `Kind/name` of `mine` that the `kind` objects named `taken` (owned by
/// other resources) already use.
fn clashes(mine: &[&Object], kind: Kind, taken: impl Iterator<Item = String>) -> Vec<String> {
    taken
        .filter(|name| mine.iter().any(|m| m.kind == kind && &m.name == name))
        .map(|name| format!("{}/{name}", kind.as_str()))
        .collect()
}

/// Deletes every object of a resource (teardown); claims only with
/// `volumes`.
pub async fn remove_all(
    client: &kube::Client,
    namespace: &str,
    resource: uuid::Uuid,
    volumes: bool,
) -> Result<Vec<String>, kube::Error> {
    let selector = super::labels::resource_selector(resource);
    let mut kinds: Vec<Kind> = Kind::PRUNED.to_vec();
    kinds.push(Kind::Job);
    if volumes {
        kinds.push(Kind::PersistentVolumeClaim);
    }
    prune(client, namespace, &selector, &kinds, &[], &BTreeSet::new()).await
}

/// Hash of an object set (sorted keys and bodies; drift detection).
#[must_use]
pub fn set_hash(objects: &[Object]) -> String {
    let mut keyed: Vec<(String, &Value)> = objects.iter().map(|o| (o.key(), &o.body)).collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    for (k, v) in keyed {
        h.update(k.as_bytes());
        h.update(v.to_string().as_bytes());
    }
    hex::encode(h.finalize())
}

/// How a workload is doing during a rollout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// Every replica of the new template is available.
    Ready,
    /// Still rolling (plain-language detail).
    Waiting(String),
    /// Cannot succeed (plain-language reason).
    Failed(String),
}

/// Whether an image pull failed for a reason that usually passes: the
/// registry rate-limited the node (HTTP 429, Docker Hub's and Artifact
/// Registry's quotas), answered 5xx, or the network timed out. Missing
/// images, bad names and refused credentials are not transient.
#[must_use]
pub fn transient_pull_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    if m.contains("not found")
        || m.contains("manifest unknown")
        || m.contains("unauthorized")
        || m.contains("denied")
        || m.contains("invalid reference")
    {
        return false;
    }
    [
        "429",
        "too many requests",
        "toomanyrequests",
        "rate limit",
        "quota exceeded",
        " 500 ",
        " 502 ",
        " 503 ",
        " 504 ",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
        "i/o timeout",
        "tls handshake timeout",
        "context deadline exceeded",
        "connection reset",
        "connection refused",
        "temporary failure in name resolution",
    ]
    .iter()
    .any(|p| m.contains(p))
}

/// Why a pod of the workload is not becoming ready, if it clearly will
/// not (crash loops, image pull errors, unschedulable, OOM).
fn pod_problem(pods: &[Pod]) -> Option<String> {
    for p in pods {
        let Some(st) = &p.status else { continue };
        for c in st.container_statuses.iter().flatten() {
            if let Some(w) = c.state.as_ref().and_then(|s| s.waiting.as_ref()) {
                let reason = w.reason.as_deref().unwrap_or_default();
                let msg = w.message.clone().unwrap_or_default();
                match reason {
                    // A rate-limited or briefly unavailable registry: the
                    // kubelet retries with backoff, so the rollout waits
                    // (until its deadline) instead of failing at once.
                    "ImagePullBackOff" | "ErrImagePull" if transient_pull_error(&msg) => {}
                    "ImagePullBackOff" | "ErrImagePull" | "InvalidImageName" => {
                        return Some(format!("cannot pull the image: {msg}"));
                    }
                    "CrashLoopBackOff" if c.restart_count >= 3 => {
                        let last = c
                            .last_state
                            .as_ref()
                            .and_then(|s| s.terminated.as_ref())
                            .map(|t| {
                                format!(
                                    " (last exit code {}{})",
                                    t.exit_code,
                                    t.reason
                                        .as_deref()
                                        .map(|r| format!(", {r}"))
                                        .unwrap_or_default()
                                )
                            })
                            .unwrap_or_default();
                        return Some(format!(
                            "the container keeps crashing: restarted {} times{last}",
                            c.restart_count
                        ));
                    }
                    "CreateContainerConfigError" | "CreateContainerError" => {
                        return Some(format!("cannot start the container: {msg}"));
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

async fn pods_of(client: &kube::Client, ns: &str, selector: &str) -> Vec<Pod> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    api.list(&ListParams::default().labels(selector))
        .await
        .map(|l| l.items)
        .unwrap_or_default()
}

/// Which pods belong to the revision a workload is rolling out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Revision {
    /// A Deployment (its UID and `deployment.kubernetes.io/revision`).
    Deployment {
        uid: String,
        revision: Option<String>,
    },
    /// A StatefulSet (its UID and `status.updateRevision`).
    StatefulSet {
        uid: String,
        update_revision: Option<String>,
    },
}

const DEPLOYMENT_REVISION: &str = "deployment.kubernetes.io/revision";
const CONTROLLER_REVISION_HASH: &str = "controller-revision-hash";

fn owned_by_uid(meta: &kube::api::ObjectMeta, uid: &str) -> bool {
    meta.owner_references
        .iter()
        .flatten()
        .any(|o| o.uid == uid && o.controller == Some(true))
}

/// The ReplicaSet of a Deployment's current revision: the one the
/// Deployment's revision annotation names, else its newest.
fn current_replica_set<'a>(
    sets: &'a [ReplicaSet],
    deployment_uid: &str,
    revision: Option<&str>,
) -> Option<&'a ReplicaSet> {
    let rev = |r: &ReplicaSet| {
        r.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(DEPLOYMENT_REVISION))
            .cloned()
    };
    let owned = || {
        sets.iter()
            .filter(move |r| owned_by_uid(&r.metadata, deployment_uid))
    };
    revision
        .and_then(|want| owned().find(|r| rev(r).as_deref() == Some(want)))
        .or_else(|| owned().max_by_key(|r| rev(r).and_then(|v| v.parse::<u64>().ok())))
}

/// The pods of the revision being rolled out that are not on their way
/// out. A workload's label selector also matches pods of its earlier
/// revisions and of a deleted workload of the same name (an aborted canary's
/// pods, killed after their grace period, keep their crash-loop status while
/// they terminate); none of those say anything about this rollout.
fn current_pods(pods: Vec<Pod>, owner_uid: &str, revision_hash: Option<&str>) -> Vec<Pod> {
    pods.into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .filter(|p| owned_by_uid(&p.metadata, owner_uid))
        .filter(|p| {
            revision_hash.is_none_or(|want| {
                p.metadata
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(CONTROLLER_REVISION_HASH))
                    .map(String::as_str)
                    == Some(want)
            })
        })
        .collect()
}

/// The pods of `revision` (see [`current_pods`]).
async fn revision_pods(
    client: &kube::Client,
    ns: &str,
    selector: &str,
    revision: &Revision,
) -> Vec<Pod> {
    match revision {
        Revision::Deployment { uid, revision } => {
            let api: Api<ReplicaSet> = Api::namespaced(client.clone(), ns);
            let Ok(sets) = api.list(&ListParams::default().labels(selector)).await else {
                return Vec::new();
            };
            let Some(rs_uid) = current_replica_set(&sets.items, uid, revision.as_deref())
                .and_then(|r| r.metadata.uid.clone())
            else {
                return Vec::new();
            };
            current_pods(pods_of(client, ns, selector).await, &rs_uid, None)
        }
        Revision::StatefulSet {
            uid,
            update_revision,
        } => current_pods(
            pods_of(client, ns, selector).await,
            uid,
            update_revision.as_deref(),
        ),
    }
}

/// The progress of a Deployment or StatefulSet rollout.
pub async fn workload_progress(
    client: &kube::Client,
    ns: &str,
    kind: Kind,
    name: &str,
    resource: uuid::Uuid,
) -> Result<Progress, kube::Error> {
    observe(client, ns, kind, name, resource)
        .await
        .map(|(p, _)| p)
}

/// The pod counts in a workload's status (terminating pods are in none).
#[derive(Debug, Clone, Copy)]
struct Replicas {
    /// Wanted.
    desired: i32,
    /// Of every revision.
    total: i32,
    /// Of the revision being rolled out.
    updated: i32,
    /// Available, of every revision.
    available: i32,
    /// Ready, of every revision.
    ready: i32,
}

impl Replicas {
    /// Whether the rollout is done (as `kubectl rollout status` decides
    /// it). Kubernetes counts the pods of the previous revision as ready and
    /// available too, so those counts say something about the new one only
    /// once no older pod is left; until then an update that never starts
    /// would look finished. Pods that already terminate do not count.
    fn progress(self) -> Progress {
        let Self {
            desired,
            total,
            updated,
            available,
            ready,
        } = self;
        if updated >= desired && total > updated {
            return Progress::Waiting(format!(
                "{} of the previous version still running",
                total - updated
            ));
        }
        if updated >= desired && available >= desired && ready >= desired {
            return Progress::Ready;
        }
        Progress::Waiting(format!("{ready} of {desired} ready ({updated} updated)"))
    }
}

/// How often the containers of `pods` restarted, all together.
fn restarts(pods: &[Pod]) -> i32 {
    pods.iter()
        .filter_map(|p| p.status.as_ref()?.container_statuses.as_ref())
        .flatten()
        .map(|c| c.restart_count)
        .sum()
}

/// [`workload_progress`], and the restarts of the pods it judged.
async fn observe(
    client: &kube::Client,
    ns: &str,
    kind: Kind,
    name: &str,
    resource: uuid::Uuid,
) -> Result<(Progress, i32), kube::Error> {
    let selector = format!(
        "{}={resource},{}={name}",
        super::labels::RESOURCE,
        super::labels::WORKLOAD
    );
    let (generation, observed, replicas, deadline, revision) = match kind {
        Kind::StatefulSet => {
            let api: Api<StatefulSet> = Api::namespaced(client.clone(), ns);
            let s = api.get(name).await?;
            let st = s.status.clone().unwrap_or_default();
            let desired = s.spec.as_ref().and_then(|x| x.replicas).unwrap_or(1);
            let same_rev = st.current_revision == st.update_revision;
            (
                s.metadata.generation.unwrap_or(0),
                st.observed_generation.unwrap_or(0),
                Replicas {
                    desired,
                    // Both revisions are the same once every pod is updated.
                    total: st.updated_replicas.unwrap_or(0),
                    updated: if same_rev {
                        st.updated_replicas.unwrap_or(0)
                    } else {
                        0
                    },
                    available: st.available_replicas.unwrap_or(0),
                    ready: st.ready_replicas.unwrap_or(0),
                },
                false,
                Revision::StatefulSet {
                    uid: s.metadata.uid.clone().unwrap_or_default(),
                    update_revision: st.update_revision.clone(),
                },
            )
        }
        _ => {
            let api: Api<Deployment> = Api::namespaced(client.clone(), ns);
            let d = api.get(name).await?;
            let st = d.status.clone().unwrap_or_default();
            let desired = d.spec.as_ref().and_then(|x| x.replicas).unwrap_or(1);
            let deadline = st.conditions.iter().flatten().any(|c| {
                c.type_ == "Progressing" && c.reason.as_deref() == Some("ProgressDeadlineExceeded")
            });
            (
                d.metadata.generation.unwrap_or(0),
                st.observed_generation.unwrap_or(0),
                Replicas {
                    desired,
                    total: st.replicas.unwrap_or(0),
                    updated: st.updated_replicas.unwrap_or(0),
                    available: st.available_replicas.unwrap_or(0),
                    ready: st.ready_replicas.unwrap_or(0),
                },
                deadline,
                Revision::Deployment {
                    uid: d.metadata.uid.clone().unwrap_or_default(),
                    revision: d
                        .metadata
                        .annotations
                        .as_ref()
                        .and_then(|a| a.get(DEPLOYMENT_REVISION))
                        .cloned(),
                },
            )
        }
    };
    // Until the controller has seen this generation, its current revision
    // (and so its pods) may still be the previous one.
    let pods = if observed < generation {
        Vec::new()
    } else {
        revision_pods(client, ns, &selector, &revision).await
    };
    let restarts = restarts(&pods);
    let progress = if let Some(p) = pod_problem(&pods) {
        Progress::Failed(p)
    } else if deadline {
        Progress::Failed("The update timed out without making progress.".into())
    } else if observed < generation {
        Progress::Waiting("waiting for the controller".into())
    } else {
        replicas.progress()
    };
    Ok((progress, restarts))
}

/// Whether a workload seen ready with `restarts` restarts was also ready,
/// with as many, the last time it was looked at (`last`: `None` when it was
/// not ready then).
///
/// Without a health check a pod is ready as soon as its container runs, and
/// Kubernetes learns only a moment later that it exited. A container that
/// exits at once can therefore count as available for a few seconds, also
/// right after each restart, so one look is not enough.
fn still_ready(last: &mut Option<i32>, restarts: i32) -> bool {
    last.replace(restarts) == Some(restarts)
}

/// Waits until a workload is ready (on two looks in a row, see
/// [`still_ready`]), fails, or `timeout` passes. `tick` is called with
/// plain-language progress.
#[allow(clippy::too_many_arguments, reason = "plain parameters of one wait")]
pub async fn wait_workload(
    client: &kube::Client,
    ns: &str,
    kind: Kind,
    name: &str,
    resource: uuid::Uuid,
    timeout: Duration,
    cancel: &tokio_util::sync::CancellationToken,
    mut tick: impl FnMut(&str),
) -> Progress {
    let started = tokio::time::Instant::now();
    let mut last = String::new();
    let mut last_ready = None;
    loop {
        let mut first_look = false;
        let (p, restarts) = match observe(client, ns, kind, name, resource).await {
            Ok(seen) => seen,
            Err(e) => (
                Progress::Waiting(format!(
                    "Kubeify couldn’t read the app settings. Details: {e}"
                )),
                0,
            ),
        };
        match &p {
            Progress::Failed(_) => return p,
            Progress::Ready => {
                first_look = last_ready.is_none();
                if still_ready(&mut last_ready, restarts) {
                    return p;
                }
                "ready, but it keeps restarting".clone_into(&mut last);
            }
            Progress::Waiting(msg) => {
                last_ready = None;
                if *msg != last {
                    tick(msg);
                    last.clone_from(msg);
                }
            }
        }
        // Ready for the first time right at the deadline: look once more.
        if !first_look && started.elapsed() >= timeout {
            return Progress::Failed(format!("not ready after {} s ({last})", timeout.as_secs()));
        }
        tokio::select! {
            () = cancel.cancelled() => return Progress::Failed("cancelled".into()),
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

/// How a Job ended.
pub async fn wait_job(
    client: &kube::Client,
    ns: &str,
    name: &str,
    timeout: Duration,
    cancel: &tokio_util::sync::CancellationToken,
) -> Progress {
    let api: Api<Job> = Api::namespaced(client.clone(), ns);
    let started = tokio::time::Instant::now();
    loop {
        match api.get(name).await {
            Ok(j) => {
                let st = j.status.unwrap_or_default();
                for c in st.conditions.iter().flatten() {
                    if c.status == "True"
                        && (c.type_ == "Complete" || c.type_ == "SuccessCriteriaMet")
                    {
                        return Progress::Ready;
                    }
                    if c.status == "True" && (c.type_ == "Failed" || c.type_ == "FailureTarget") {
                        return Progress::Failed(format!(
                            "the hook failed: {}",
                            c.message.clone().or(c.reason.clone()).unwrap_or_default()
                        ));
                    }
                }
                if st.succeeded.unwrap_or(0) > 0 {
                    return Progress::Ready;
                }
                if st.failed.unwrap_or(0) > 0 {
                    return Progress::Failed("the hook failed".into());
                }
            }
            Err(e) => {
                if started.elapsed() >= timeout {
                    return Progress::Failed(format!("cannot read the hook job: {e}"));
                }
            }
        }
        if started.elapsed() >= timeout {
            return Progress::Failed(format!(
                "the hook did not finish within {} s",
                timeout.as_secs()
            ));
        }
        tokio::select! {
            () = cancel.cancelled() => return Progress::Failed("cancelled".into()),
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

/// The last log lines of a Job's pod (hook output for the deployment
/// log).
pub async fn job_logs(client: &kube::Client, ns: &str, job: &str) -> Vec<String> {
    let pods = pods_of(client, ns, &format!("job-name={job}")).await;
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut out = Vec::new();
    for p in pods {
        let Some(name) = p.metadata.name else {
            continue;
        };
        let lp = kube::api::LogParams {
            tail_lines: Some(200),
            ..kube::api::LogParams::default()
        };
        if let Ok(text) = api.logs(&name, &lp).await {
            out.extend(text.lines().map(str::to_owned));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A renamed CronJob's old run is waited for (1.4.6 names).
    #[test]
    fn renamed_cron_jobs_wait_for_a_running_job() {
        let running = serde_json::json!({"spec": {"concurrencyPolicy": "Forbid"},
            "status": {"active": [{"name": "web-c-019b2a6e-29000000"}]}});
        assert!(cron_running(&running));
        assert!(!cron_running(
            &serde_json::json!({"status": {"active": []}})
        ));
        assert!(!cron_running(&serde_json::json!({"status": {}})));
        assert!(forbids_concurrent_runs(&running));
        assert!(!forbids_concurrent_runs(&serde_json::json!({
            "spec": {"concurrencyPolicy": "Allow"}})));
        let disabled =
            serde_json::json!({"spec": {"concurrencyPolicy": "Forbid", "suspend": true}});
        assert!(cron_suspended(&disabled));
        assert!(!forbids_concurrent_runs(&disabled));
    }

    /// The run ending between the hold and the prune of one pass does not
    /// delete the old CronJob: its new one was just applied suspended, and
    /// only the next pass resumes it.
    #[test]
    fn an_old_cron_job_held_for_stays_until_the_next_pass() {
        let names = |n: &[&str]| n.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
        let running = serde_json::json!({"status": {"active": [{"name": "run"}]}});
        let ended = serde_json::json!({"status": {}});
        let (renamed, none) = (names(&["old"]), names(&[]));
        assert!(old_cron_waits("old", &ended, &renamed, &names(&["old"])));
        assert!(old_cron_waits("old", &running, &renamed, &none));
        assert!(!old_cron_waits("old", &ended, &renamed, &none));
        assert!(!old_cron_waits("other", &running, &renamed, &none));
    }

    /// An IngressRoute is pruned before the Middlewares and the TLS
    /// Secret it may still reference.
    #[test]
    fn prune_removes_users_before_what_they_use() {
        let order = prune_order(&Kind::PRUNED);
        let at = |k: Kind| order.iter().position(|o| *o == k).unwrap();
        assert_eq!(order.len(), Kind::PRUNED.len());
        assert!(at(Kind::IngressRoute) < at(Kind::Middleware));
        assert!(at(Kind::Middleware) < at(Kind::Secret));
        assert!(at(Kind::CronJob) < at(Kind::ConfigMap));
    }

    /// Council R2 (DS 6 N5): an object another resource of the namespace
    /// owns under the same name is reported, not taken over; objects
    /// rendered with another resource's label (shared claims) are skipped.
    #[test]
    fn foreign_objects_are_reported() {
        let me = uuid::Uuid::from_u128(1).to_string();
        let other = uuid::Uuid::from_u128(2).to_string();
        let obj = |kind: Kind, name: &str, owner: &str| Object {
            kind,
            name: name.into(),
            namespace: Some("ns".into()),
            body: serde_json::json!({"metadata": {"name": name,
                "labels": {super::super::labels::RESOURCE: owner}}}),
            sensitive: false,
            legacy_name: None,
        };
        let rendered = [
            obj(Kind::Deployment, "web", &me),
            obj(Kind::Service, "web", &me),
            obj(Kind::PersistentVolumeClaim, "data", &other),
        ];
        let mine = owned_by(&rendered, &me);
        assert_eq!(mine.len(), 2);
        // Another resource already owns a Deployment named `web`.
        assert_eq!(
            clashes(
                &mine,
                Kind::Deployment,
                ["web".to_owned(), "api".to_owned()].into_iter()
            ),
            ["Deployment/web"]
        );
        assert!(clashes(&mine, Kind::Service, ["api".to_owned()].into_iter()).is_empty());
        // The shared claim is not ours to check.
        assert!(
            clashes(
                &mine,
                Kind::PersistentVolumeClaim,
                ["data".to_owned()].into_iter()
            )
            .is_empty()
        );
    }

    use k8s_openapi::api::core::v1::{
        ContainerState, ContainerStateTerminated, ContainerStateWaiting, ContainerStatus, PodStatus,
    };

    fn pod(reason: &str, restarts: i32) -> Pod {
        Pod {
            status: Some(PodStatus {
                container_statuses: Some(vec![ContainerStatus {
                    name: "app".into(),
                    restart_count: restarts,
                    state: Some(ContainerState {
                        waiting: Some(ContainerStateWaiting {
                            reason: Some(reason.into()),
                            message: Some("details".into()),
                        }),
                        ..ContainerState::default()
                    }),
                    last_state: Some(ContainerState {
                        terminated: Some(ContainerStateTerminated {
                            exit_code: 137,
                            reason: Some("OOMKilled".into()),
                            ..ContainerStateTerminated::default()
                        }),
                        ..ContainerState::default()
                    }),
                    ..ContainerStatus::default()
                }]),
                ..PodStatus::default()
            }),
            ..Pod::default()
        }
    }

    #[test]
    fn an_update_is_not_done_while_only_the_previous_version_is_ready() {
        let replicas = |desired, total, updated, available, ready| Replicas {
            desired,
            total,
            updated,
            available,
            ready,
        };
        // A new pod that does not start, next to the old one still serving.
        assert_eq!(
            replicas(1, 2, 1, 1, 1).progress(),
            Progress::Waiting("1 of the previous version still running".into())
        );
        // Both ready: done once the old one is on its way out.
        assert!(matches!(
            replicas(1, 2, 1, 2, 2).progress(),
            Progress::Waiting(_)
        ));
        assert_eq!(replicas(1, 1, 1, 1, 1).progress(), Progress::Ready);
        // Half way, and a first release that is not up yet.
        assert_eq!(
            replicas(4, 5, 2, 4, 4).progress(),
            Progress::Waiting("4 of 4 ready (2 updated)".into())
        );
        assert_eq!(
            replicas(1, 1, 1, 0, 0).progress(),
            Progress::Waiting("0 of 1 ready (1 updated)".into())
        );
        assert_eq!(replicas(0, 0, 0, 0, 0).progress(), Progress::Ready);
    }

    #[test]
    fn ready_counts_on_the_second_look_without_a_restart_in_between() {
        let mut last = None;
        assert!(!still_ready(&mut last, 0), "one look is not enough");
        assert!(still_ready(&mut last, 0));

        // Crash-looping: ready each time it was looked at, but restarting.
        let mut last = None;
        for restarts in 0..5 {
            assert!(!still_ready(&mut last, restarts), "{restarts}");
        }
        // One that recovers after a few crashes deploys.
        assert!(still_ready(&mut last, 4));

        assert_eq!(restarts(&[pod("x", 2), Pod::default(), pod("x", 1)]), 3);
    }

    #[test]
    fn pod_problems_in_plain_language() {
        assert_eq!(
            pod_problem(&[pod("ErrImagePull", 0)]).as_deref(),
            Some("cannot pull the image: details")
        );
        assert_eq!(
            pod_problem(&[pod("CrashLoopBackOff", 1)]),
            None,
            "give it a few tries"
        );
        assert_eq!(
            pod_problem(&[pod("CrashLoopBackOff", 4)]).as_deref(),
            Some("the container keeps crashing: restarted 4 times (last exit code 137, OOMKilled)")
        );
        assert_eq!(pod_problem(&[pod("ContainerCreating", 0)]), None);
    }

    #[test]
    fn transient_pull_errors_keep_the_rollout_waiting() {
        let quota = "failed to pull and unpack image \"mirror.gcr.io/library/redis@sha256:5af8\": failed to copy: httpReadSeeker: failed open: unexpected status from GET request to https://mirror.gcr.io/v2/library/redis/blobs/sha256:d64e: 429 Too Many Requests\ntoomanyrequests: Quota exceeded";
        assert!(transient_pull_error(quota));
        assert!(transient_pull_error("dial tcp 1.2.3.4:443: i/o timeout"));
        assert!(!transient_pull_error(
            "failed to resolve reference \"x/y:z\": x/y:z: not found"
        ));
        assert!(!transient_pull_error(
            "pull access denied, repository does not exist or may require authorization"
        ));
        let mut p = pod("ErrImagePull", 0);
        if let Some(st) = p.status.as_mut()
            && let Some(cs) = st.container_statuses.as_mut()
            && let Some(w) = cs[0].state.as_mut().and_then(|s| s.waiting.as_mut())
        {
            w.message = Some(quota.into());
        }
        assert_eq!(pod_problem(&[p]), None, "retried by the kubelet");
    }

    #[test]
    fn set_hash_ignores_order() {
        let a = Object {
            kind: Kind::ConfigMap,
            name: "a".into(),
            namespace: Some("n".into()),
            body: serde_json::json!({"data": {"x": "1"}}),
            sensitive: false,
            legacy_name: None,
        };
        let b = Object {
            name: "b".into(),
            ..a.clone()
        };
        assert_eq!(
            set_hash(&[a.clone(), b.clone()]),
            set_hash(&[b.clone(), a.clone()])
        );
        let mut c = b;
        c.body["data"]["x"] = "2".into();
        assert_ne!(set_hash(&[a.clone(), c]), set_hash(&[a.clone(), a]));
    }

    fn owner(uid: &str) -> Vec<k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference> {
        vec![
            k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference {
                uid: uid.into(),
                controller: Some(true),
                ..Default::default()
            },
        ]
    }

    fn replica_set(uid: &str, owner_uid: &str, revision: &str) -> ReplicaSet {
        ReplicaSet {
            metadata: kube::api::ObjectMeta {
                uid: Some(uid.into()),
                owner_references: Some(owner(owner_uid)),
                annotations: Some(
                    [(DEPLOYMENT_REVISION.to_owned(), revision.to_owned())]
                        .into_iter()
                        .collect(),
                ),
                ..Default::default()
            },
            ..ReplicaSet::default()
        }
    }

    #[test]
    fn the_current_replica_set_is_the_deployments_revision() {
        let sets = [
            replica_set("rs-1", "dep", "1"),
            replica_set("rs-2", "dep", "2"),
            replica_set("rs-gone", "deleted-dep", "9"),
        ];
        let uid = |r: Option<&ReplicaSet>| r.and_then(|r| r.metadata.uid.clone());
        assert_eq!(
            uid(current_replica_set(&sets, "dep", Some("1"))).as_deref(),
            Some("rs-1")
        );
        assert_eq!(
            uid(current_replica_set(&sets, "dep", None)).as_deref(),
            Some("rs-2"),
            "newest when the annotation is missing"
        );
        assert_eq!(
            uid(current_replica_set(&sets, "dep", Some("7"))).as_deref(),
            Some("rs-2")
        );
        assert_eq!(current_replica_set(&sets, "new-dep", Some("1")), None);
    }

    /// CI run 47854766530: a canary redeployed right after an aborted one
    /// failed in 0.5 s on the old canary's terminating pods (same name and
    /// labels, `CrashLoopBackOff` after 3 restarts).
    #[test]
    fn only_the_rolled_out_revisions_live_pods_are_judged() {
        let with = |owner_uid: &str, hash: Option<&str>, terminating: bool| {
            let mut p = pod("CrashLoopBackOff", 3);
            p.metadata.owner_references = Some(owner(owner_uid));
            p.metadata.labels = hash.map(|h| {
                [(CONTROLLER_REVISION_HASH.to_owned(), h.to_owned())]
                    .into_iter()
                    .collect()
            });
            if terminating {
                p.metadata.deletion_timestamp = Some(
                    k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(Default::default()),
                );
            }
            p
        };
        // The aborted canary's pods: an older ReplicaSet, terminating.
        let stale = vec![with("rs-old", None, true), with("rs-old", None, false)];
        assert!(current_pods(stale.clone(), "rs-new", None).is_empty());
        assert!(pod_problem(&current_pods(stale, "rs-new", None)).is_none());
        // Its own crash-looping pod still fails the rollout.
        let own = vec![with("rs-new", None, false), with("rs-new", None, true)];
        assert_eq!(current_pods(own.clone(), "rs-new", None).len(), 1);
        assert!(pod_problem(&current_pods(own, "rs-new", None)).is_some());
        // StatefulSets: only the update revision's pods.
        let sts = vec![
            with("sts", Some("web-1"), false),
            with("sts", Some("web-2"), false),
            with("other-sts", Some("web-2"), false),
        ];
        assert_eq!(current_pods(sts.clone(), "sts", Some("web-2")).len(), 1);
        assert_eq!(current_pods(sts, "sts", None).len(), 2);
    }
}
