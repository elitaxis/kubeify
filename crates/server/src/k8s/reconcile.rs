//! The drift reconciler (leader role `k8s`).
//!
//! Every `clusters.reconcile_interval` ([`INTERVAL`] by default) the leader
//! visits each cluster and, for every resource deployed there with no
//! deployment in flight, re-renders its current release (the recorded
//! layout: color, replicas, restart nonce, overrides of the release) and
//! server-side applies it. Applying is idempotent: unchanged objects keep
//! their resourceVersion. When the desired set is the one last applied but
//! objects changed anyway, someone edited Kubeify's fields in the cluster
//! (or deleted an object) — that is drift: it is corrected, counted and
//! logged. Objects of the resource that are no longer rendered are pruned.
//! Finally the pods' status is observed and stored in plain language.
//!
//! Between passes the same leader collects pod logs every five seconds
//! ([`super::logs`]).
//!
//! The pass is a controller loop over Postgres state rather than a watch:
//! the desired state lives in Kubeify, and a periodic full apply also
//! repairs deleted objects, which watches of existing objects cannot see.

use std::time::Duration;

use kubeify_db::{LeaderConfig, LeaderElection, Leadership};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::apply;
use super::labels as l;
use super::render::Kind;
use crate::state::AppState;

/// Leader role.
pub const ROLE: &str = "k8s";
/// Default pass interval (`clusters.reconcile_interval`).
pub const INTERVAL: Duration = Duration::from_secs(60);

/// How long a pass waits for a restore that holds a resource's claims
/// (it holds them only while it records its plan) before it skips it.
const CLAIM_WAIT: Duration = Duration::from_secs(10);

/// What a pass did for one resource.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassResult {
    /// Objects whose resourceVersion moved.
    pub changed: usize,
    /// Counted as drift (the desired set did not change).
    pub drift: bool,
    /// Objects pruned.
    pub pruned: Vec<String>,
}

/// Reconciles one resource now (and its environment's objects).
pub async fn reconcile_resource(
    state: &AppState,
    resource: &kubeify_db::deploy::Resource,
) -> Result<PassResult, String> {
    reconcile_one(state, resource, true).await
}

/// Reconciles one resource; `environment`: also re-apply the environment's
/// objects (once per environment and pass is enough).
async fn reconcile_one(
    state: &AppState,
    resource: &kubeify_db::deploy::Resource,
    environment: bool,
) -> Result<PassResult, String> {
    let Some(target) = super::deploy::target(state, resource.environment_id)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(PassResult::default());
    };
    let w = kubeify_db::k8s::get(&state.pool, resource.id)
        .await
        .map_err(|e| e.to_string())?;
    let client = super::deploy::client(state, target.cluster.cluster_id)
        .await
        .map_err(|e| e.to_string())?;
    // Boxed: these futures are large (rendering inputs, certificates).
    let (ctx, _, mut objects) = Box::pin(super::deploy::current_objects(
        state,
        resource,
        target.clone(),
        None,
    ))
    .await
    .map_err(|e| e.to_string())?;
    // A cron's CronJob under its 1.4.5 name still running: the new one
    // waits (resumed by the first pass after the run).
    let held = apply::hold_renamed_cron_jobs(&client, &target.namespace, &mut objects)
        .await
        .map_err(|e| format!("checking renamed cron jobs: {e}"))?;
    if environment {
        let env = ctx.environment_objects();
        apply::apply_all(&client, &env, false)
            .await
            .map_err(|(k, e)| format!("applying {k}: {e}"))?;
    }
    super::deploy::check_foreign(&client, &target.namespace, resource.id.as_uuid(), &objects)
        .await?;
    // The claims' locks from the restore check through the apply: a CSI
    // restore records its plan to replace a claim under its lock, so the
    // pass either applied before or sees the restore (final council round
    // 4, Sol). Held by a restore: skip this pass.
    let environment_id = resource.environment_id.as_uuid();
    let Ok(lock) =
        super::deploy::claim_locks(&state.pool, environment_id, &objects, CLAIM_WAIT).await
    else {
        return Ok(PassResult::default());
    };
    let changed = async {
        if !matches!(
            kubeify_db::backups::restore_active_in_environment(&state.pool, environment_id).await,
            Ok(false)
        ) {
            return Ok(None);
        }
        apply::apply_all(&client, &objects, false)
            .await
            .map(Some)
            .map_err(|(k, e)| format!("applying {k}: {e}"))
    }
    .await;
    lock.release().await;
    let Some(changed) = changed? else {
        return Ok(PassResult::default());
    };
    let hash = apply::set_hash(&objects);
    let pruned = apply::prune(
        &client,
        &target.namespace,
        &l::resource_selector(resource.id.as_uuid()),
        &Kind::PRUNED,
        &objects,
        &held,
    )
    .await
    .map_err(|e| format!("pruning: {e}"))?;
    let same_desired = w.as_ref().and_then(|w| w.applied_hash.as_deref()) == Some(hash.as_str());
    let drift = same_desired && changed > 0;
    let _ = kubeify_db::k8s::record_pass(&state.pool, resource.id, Some(&hash), drift, None).await;
    if drift {
        tracing::info!(resource = %resource.id, changed, "Kubernetes drift corrected");
        if let Ok(mut conn) = state.pool.acquire().await {
            let _ = crate::audit::record_system(
                &mut conn,
                crate::audit::AuditEntry::new(
                    "resource.kubernetes_drift",
                    crate::deploy::ops::resource_audit(resource),
                )
                .metadata(serde_json::json!({"changed_objects": changed})),
            )
            .await;
        }
    }
    super::status::record(state, &client, &target.namespace, resource).await;
    Ok(PassResult {
        changed,
        drift,
        pruned,
    })
}

/// One pass over every cluster.
pub async fn pass(state: &AppState) {
    let Some(access) = state.k8s.access() else {
        return;
    };
    match access.clusters().await {
        Ok(c) => pass_over(state, &c).await,
        Err(e) => tracing::warn!(error = %e, "k8s reconcile: listing clusters"),
    }
}

/// One pass over `clusters` (those that run workloads).
async fn pass_over(state: &AppState, clusters: &[crate::k8s::access::ClusterTarget]) {
    for c in clusters {
        // The cluster's HTTP-01 route and routed TLS names.
        if c.provisioned
            && let Ok(client) = super::deploy::client(state, c.cluster_id).await
        {
            super::edge::cluster_pass(state, c, &client).await;
        }
        // Objects of purged resources and environments.
        if let Ok(client) = super::deploy::client(state, c.cluster_id).await {
            purge_pass(state, c.cluster_id, &client).await;
        }
        let Ok(workloads) = kubeify_db::k8s::list_for_cluster(&state.pool, c.cluster_id).await
        else {
            continue;
        };
        // Environment objects are applied once per environment and pass.
        let mut environments_done = std::collections::BTreeSet::new();
        for w in workloads {
            let Ok(Some(r)) = kubeify_db::deploy::get_resource(&state.pool, w.resource_id).await
            else {
                continue;
            };
            // A deployment in flight owns the resource's objects.
            if matches!(
                kubeify_db::deploy::active_deployment(&state.pool, r.id).await,
                Ok(Some(_)) | Err(_)
            ) {
                continue;
            }
            // A restore scales the resource's workloads to zero while it
            // rewrites a claim; it scales them back itself.
            // (A claim may be mounted by several resources of the
            // environment: they all wait.)
            if !matches!(
                kubeify_db::backups::restore_active_in_environment(
                    &state.pool,
                    r.environment_id.as_uuid()
                )
                .await,
                Ok(false)
            ) {
                continue;
            }
            // The deploy run holds the resource's lock from before its
            // first apply until it recorded the outcome: skip, never wait.
            let lock = match super::lock::ResourceLock::try_acquire(&state.pool, r.id.as_uuid())
                .await
            {
                Ok(Some(l)) => l,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(resource = %r.id, error = %e, "k8s reconcile: resource lock");
                    continue;
                }
            };
            // Re-checked under the lock: a deploy may have started (and
            // finished) since the check above.
            if !matches!(
                kubeify_db::deploy::active_deployment(&state.pool, r.id).await,
                Ok(None)
            ) {
                lock.release().await;
                continue;
            }
            let first = environments_done.insert(r.environment_id.as_uuid());
            let result = Box::pin(reconcile_one(state, &r, first)).await;
            lock.release().await;
            if let Err(e) = result {
                tracing::warn!(resource = %r.id, error = %e, "k8s reconcile failed");
                let _ =
                    kubeify_db::k8s::record_pass(&state.pool, r.id, None, false, Some(&e)).await;
            }
        }
    }
}

async fn run(state: AppState, leadership: Leadership) {
    let mut cursors = super::logs::Cursors::default();
    let mut next_pass = tokio::time::Instant::now();
    let mut next_logs = tokio::time::Instant::now();
    loop {
        let now = tokio::time::Instant::now();
        let (pass_due, logs_due) = (now >= next_pass, now >= next_logs);
        // One cluster list serves both passes when they fall together
        // (always while no cluster runs workloads: both wait 60 s).
        let clusters = match state.k8s.access() {
            Some(access) if pass_due || logs_due => match access.clusters().await {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!(error = %e, "k8s reconcile: listing clusters");
                    None
                }
            },
            _ => None,
        };
        if pass_due {
            if let Some(c) = &clusters {
                pass_over(&state, c).await;
            }
            next_pass = tokio::time::Instant::now() + state.config.clusters.reconcile_interval;
        }
        if logs_due {
            // With no cluster to read from, look again only now and then.
            // A failed listing counts as "some" (retry at the fast pace).
            let any = match &clusters {
                Some(c) => super::logs::pass_over(&state, &mut cursors, c).await,
                None => state.k8s.access().is_some(),
            };
            next_logs = tokio::time::Instant::now()
                + if any {
                    super::logs::INTERVAL
                } else {
                    super::logs::IDLE_INTERVAL
                };
        }
        tokio::select! {
            () = leadership.lost() => return,
            () = tokio::time::sleep_until(next_pass.min(next_logs)) => {}
        }
    }
}

/// Starts the leader-elected reconciler.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| run(s.clone(), leadership),
        )),
    ]
}

/// Attempts after which a purge that keeps failing is given up (logged).
const PURGE_ATTEMPTS: i32 = 100;

/// Removes what purged resources and environments left in a cluster
/// (`k8s_purges`, written by the database when the rows are deleted): a
/// resource's objects and claims, or an environment's whole namespace. A
/// namespace is deleted only when it is Kubeify's and labelled with that
/// environment.
pub async fn purge_pass(state: &AppState, cluster: uuid::Uuid, client: &kube::Client) {
    let Ok(purges) = kubeify_db::k8s::list_purges(&state.pool, cluster, 50).await else {
        return;
    };
    for p in purges {
        let outcome = purge_one(client, &p).await;
        let done = match &outcome {
            Ok(what) => {
                if !what.is_empty() {
                    tracing::info!(cluster = %cluster, namespace = %p.namespace, "{what}");
                }
                true
            }
            Err(e) if p.attempts + 1 >= PURGE_ATTEMPTS => {
                tracing::warn!(cluster = %cluster, namespace = %p.namespace, error = %e,
                    "giving up removing the objects of a purged resource or environment");
                true
            }
            Err(e) => {
                let _ = kubeify_db::k8s::fail_purge(&state.pool, p.id, e).await;
                false
            }
        };
        if done {
            let _ = kubeify_db::k8s::finish_purge(&state.pool, p.id).await;
        }
    }
}

/// Whether a namespace may be removed for a purged environment: Kubeify
/// manages it and it carries that environment's label.
#[must_use]
pub fn namespace_is_environments(
    labels: Option<&std::collections::BTreeMap<String, String>>,
    env: uuid::Uuid,
) -> bool {
    labels.is_some_and(|l| {
        l.get(l::MANAGED_BY).map(String::as_str) == Some("kubeify")
            && l.get(l::ENVIRONMENT) == Some(&env.to_string())
    })
}

async fn purge_one(client: &kube::Client, p: &kubeify_db::k8s::Purge) -> Result<String, String> {
    use k8s_openapi::api::core::v1::Namespace;
    let ns_api: kube::Api<Namespace> = kube::Api::all(client.clone());
    let Some(ns) = ns_api
        .get_opt(&p.namespace)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(String::new());
    };
    if ns.metadata.deletion_timestamp.is_some() {
        return Ok(String::new());
    }
    match p.resource_id {
        Some(resource) => {
            let removed = apply::remove_all(client, &p.namespace, resource, true)
                .await
                .map_err(|e| e.to_string())?;
            Ok(if removed.is_empty() {
                String::new()
            } else {
                format!("purged resource {resource}: removed {}", removed.join(", "))
            })
        }
        None => {
            if !namespace_is_environments(ns.metadata.labels.as_ref(), p.environment_id) {
                return Ok(format!(
                    "namespace {} is not the purged environment's; left in place",
                    p.namespace
                ));
            }
            ns_api
                .delete(&p.namespace, &kube::api::DeleteParams::background())
                .await
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "purged environment {}: namespace {} deleted",
                p.environment_id, p.namespace
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DS F12: only Kubeify's namespace of that very environment is
    /// deleted.
    #[test]
    fn namespaces_are_deleted_only_for_their_environment() {
        let env = uuid::Uuid::now_v7();
        let mut labels = std::collections::BTreeMap::new();
        labels.insert(l::MANAGED_BY.to_owned(), "kubeify".to_owned());
        labels.insert(l::ENVIRONMENT.to_owned(), env.to_string());
        assert!(namespace_is_environments(Some(&labels), env));
        assert!(!namespace_is_environments(
            Some(&labels),
            uuid::Uuid::now_v7()
        ));
        labels.insert(l::MANAGED_BY.to_owned(), "someone".to_owned());
        assert!(!namespace_is_environments(Some(&labels), env));
        assert!(!namespace_is_environments(None, env));
    }
}
