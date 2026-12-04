//! The drift reconciler (leader role `k8s`).
//!
//! Every [`INTERVAL`] the leader visits each cluster and, for every
//! resource deployed there with no deployment in flight, re-renders its
//! current release (the recorded layout: color, replicas, restart nonce,
//! overrides of the release) and server-side applies it. Applying is
//! idempotent: unchanged objects keep their resourceVersion. When the
//! desired set is the one last applied but objects changed anyway, someone
//! edited Kubeify's fields in the cluster (or deleted an object) — that is
//! drift: it is corrected, counted and logged. Objects of the resource that
//! are no longer rendered are pruned. Finally the pods' status is observed
//! and stored in plain language.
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
/// Pass interval.
pub const INTERVAL: Duration = Duration::from_secs(60);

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

/// Reconciles one resource now.
pub async fn reconcile_resource(
    state: &AppState,
    resource: &kubeify_db::deploy::Resource,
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
    let (mut ctx, _, objects) = Box::pin(super::deploy::current_objects(
        state,
        resource,
        target.clone(),
        None,
    ))
    .await
    .map_err(|e| e.to_string())?;
    ctx.priority_classes = apply::high_priority_classes(&client).await;
    let env = ctx.environment_objects();
    apply::apply_all(&client, &env, false)
        .await
        .map_err(|(k, e)| format!("applying {k}: {e}"))?;
    let changed = apply::apply_all(&client, &objects, false)
        .await
        .map_err(|(k, e)| format!("applying {k}: {e}"))?;
    let hash = apply::set_hash(&objects);
    let pruned = apply::prune(
        &client,
        &target.namespace,
        &l::resource_selector(resource.id.as_uuid()),
        &Kind::PRUNED,
        &objects,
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
    let clusters = match access.clusters().await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "k8s reconcile: listing clusters");
            return;
        }
    };
    for c in clusters {
        // The cluster's HTTP-01 route and routed TLS names.
        if c.provisioned
            && let Ok(client) = super::deploy::client(state, c.cluster_id).await
        {
            super::edge::cluster_pass(state, &c, &client).await;
        }
        let Ok(workloads) = kubeify_db::k8s::list_for_cluster(&state.pool, c.cluster_id).await
        else {
            continue;
        };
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
            let result = Box::pin(reconcile_resource(state, &r)).await;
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
    loop {
        if tokio::time::Instant::now() >= next_pass {
            pass(&state).await;
            next_pass = tokio::time::Instant::now() + INTERVAL;
        }
        super::logs::pass(&state, &mut cursors).await;
        tokio::select! {
            () = leadership.lost() => return,
            () = tokio::time::sleep(super::logs::INTERVAL) => {}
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
