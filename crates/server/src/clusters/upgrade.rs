//! k3s upgrades, node by node — the primitive Phase 8's update UI calls
//! ([`plan`] for the preview, [`start`] to run it).
//!
//! ```text
//!  plan: every node Ready, target ≤ oldest + 1 minor, control plane first
//!  per node: drain (PDBs hold) → new binary (agent keeps the old one)
//!            → Ready on the new version → uncordon
//!  on failure: reinstall the previous binary (no download), wait Ready,
//!              uncordon; stop, cluster `degraded`, error event (alert)
//! ```

use k8s_openapi::api::core::v1::Node;
use kube::api::{Api, ListParams};
use kubeify_core::cluster::k3s::{self, Version};
use kubeify_core::cluster::plan::{self, PlanNode, UpgradeStep};
use kubeify_core::cluster::{ClusterId, ClusterKind, ClusterOperationId, NodeRole};
use kubeify_core::{Error as CoreError, UserId};
use kubeify_db::clusters as db;

use super::provision::{DRAIN_TIMEOUT, READY_TIMEOUT, reinstall_binary};
use super::{OpError, OpRequest, Run, nodes, queue_operation};
use crate::kube_access;
use crate::state::AppState;

/// The upgrade plan of a cluster to `version` (dry run).
///
/// # Errors
///
/// `404`/`409` (imported clusters, unknown version) and refusals from the
/// planner as `412`.
pub async fn plan(
    state: &AppState,
    cluster: ClusterId,
    version: &str,
    allow_not_ready: bool,
) -> Result<Vec<UpgradeStep>, CoreError> {
    let c = db::get_cluster(&state.pool, cluster)
        .await?
        .filter(|c| c.deleted_at.is_none())
        .ok_or_else(|| CoreError::NotFound {
            kind: "cluster",
            id: cluster.to_string(),
        })?;
    if ClusterKind::parse(&c.kind) != Some(ClusterKind::K3s) {
        return Err(CoreError::Conflict(
            "Upgrade an imported cluster where it runs. Kubeify can only view its servers.".into(),
        ));
    }
    if k3s::release(version).is_none() {
        return Err(CoreError::InvalidInput(vec![kubeify_core::FieldError {
            field: "version".into(),
            code: "unknown_k3s_version".into(),
            message: format!(
                "{version} is not a k3s version this Kubeify installs ({})",
                k3s::RELEASES
                    .iter()
                    .map(|r| r.version)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }]));
    }
    let target =
        Version::parse(version).ok_or_else(|| CoreError::Conflict("bad version".into()))?;
    let client = kube_access::client(state, cluster).await?;
    let api: Api<Node> = Api::all(client);
    let live = api
        .list(&ListParams::default())
        .await
        .map_err(|e| crate::k8s::access::kube_error(&e))?;
    let records = db::list_nodes(&state.pool, cluster).await?;
    let mut planned = Vec::new();
    for n in &live.items {
        let name = n.metadata.name.clone().unwrap_or_default();
        let role = records
            .iter()
            .find(|r| r.name == name)
            .and_then(|r| NodeRole::parse(&r.role))
            .unwrap_or(if nodes::is_control_plane(n) {
                NodeRole::Server
            } else {
                NodeRole::Agent
            });
        planned.push(PlanNode {
            name,
            role,
            version: nodes::kubelet_version(n)
                .as_deref()
                .and_then(Version::parse),
            ready: nodes::is_ready(n),
        });
    }
    plan::upgrade(&planned, &target, allow_not_ready).map_err(CoreError::PreconditionFailed)
}

/// Plans and queues an upgrade (`409` while another operation runs).
///
/// # Errors
///
/// As [`plan`], plus conflicts.
pub async fn start(
    state: &AppState,
    cluster: ClusterId,
    version: &str,
    allow_not_ready: bool,
    requested_by: Option<UserId>,
) -> Result<(ClusterOperationId, Vec<UpgradeStep>), CoreError> {
    let steps = plan(state, cluster, version, allow_not_ready).await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let id = queue_operation(
        state,
        &mut tx,
        cluster,
        &OpRequest::Upgrade {
            version: version.to_owned(),
            steps: steps.clone(),
        },
        requested_by,
    )
    .await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok((id, steps))
}

/// The `upgrade` operation.
///
/// # Errors
///
/// The node where it stopped (after a rollback attempt).
pub async fn run(run: &Run, version: &str, steps: &[UpgradeStep]) -> Result<(), OpError> {
    let pool = &run.state.pool;
    db::set_status(
        pool,
        run.cluster,
        "upgrading",
        &format!("Updating to {version}"),
    )
    .await?;
    let total = steps.len().max(1);
    for (i, step) in steps.iter().enumerate() {
        run.check_cancelled()?;
        let percent = u8::try_from(5 + 90 * i / total).unwrap_or(95);
        let cluster = db::get_cluster(pool, run.cluster)
            .await?
            .ok_or_else(|| OpError("the cluster no longer exists".into()))?;
        let rec = db::get_node(pool, run.cluster, &step.node)
            .await?
            .ok_or_else(|| OpError(format!("Kubeify couldn’t find server {}.", step.node)))?;
        let client = kube_access::client(&run.state, run.cluster).await?;
        // Already there (a resumed upgrade).
        let api: Api<Node> = Api::all(client.clone());
        if let Some(n) = api.get_opt(&step.node).await?
            && nodes::kubelet_version(&n).as_deref() == Some(version)
            && nodes::is_ready(&n)
        {
            continue;
        }
        run.step(
            Some(percent),
            Some(&step.node),
            &format!("Moving apps off {}", step.node),
        )
        .await;
        let cancel = run.cancel_token();
        if let Err(e) =
            nodes::drain(&client, &step.node, false, DRAIN_TIMEOUT, &cancel, &|_| {}).await
        {
            let _ = nodes::set_unschedulable(&client, &step.node, false).await;
            return Err(stop(
                run,
                &step.node,
                &format!("Kubeify couldn’t move apps off {}. Details: {e}", step.node),
            )
            .await);
        }
        db::set_node_state(pool, rec.id, "upgrading", version).await?;
        run.step(
            None,
            Some(&step.node),
            &format!("Installing k3s {version} on {}", step.node),
        )
        .await;
        let upgraded = async {
            reinstall_binary(run, &cluster, &rec, version).await?;
            nodes::wait_ready(&client, &step.node, Some(version), READY_TIMEOUT, &cancel)
                .await
                .map_err(OpError)
        }
        .await;
        if let Err(e) = upgraded {
            let rolled = rollback(run, &cluster, &rec, step.from.as_deref()).await;
            let msg = match rolled {
                Ok(v) => format!(
                    "{}: {}. Rolled back to {v}.",
                    step.node,
                    e.0.trim_end().trim_end_matches('.')
                ),
                Err(r) => format!(
                    "{}: {}. The rollback also failed. Details: {}",
                    step.node,
                    e.0.trim_end().trim_end_matches('.'),
                    r.0
                ),
            };
            return Err(stop(run, &step.node, &msg).await);
        }
        nodes::set_unschedulable(&client, &step.node, false).await?;
        db::set_node_state(pool, rec.id, "active", "").await?;
        run.event(
            Some(&step.node),
            "info",
            &format!("{} upgraded to {version}", step.node),
        )
        .await;
    }
    db::set_k3s_version(pool, run.cluster, version).await?;
    db::set_status(pool, run.cluster, "ready", "").await?;
    Ok(())
}

async fn rollback(
    run: &Run,
    cluster: &db::Cluster,
    rec: &db::ClusterNode,
    from: Option<&str>,
) -> Result<String, OpError> {
    let from = from
        .filter(|v| k3s::release(v).is_some())
        .ok_or_else(|| OpError("the previous version is unknown".into()))?;
    run.step(
        None,
        Some(&rec.name),
        &format!("Rolling {} back to {from}", rec.name),
    )
    .await;
    reinstall_binary(run, cluster, rec, from).await?;
    let client = kube_access::client(&run.state, run.cluster).await?;
    nodes::wait_ready(
        &client,
        &rec.name,
        Some(from),
        READY_TIMEOUT,
        &run.cancel_token(),
    )
    .await
    .map_err(OpError)?;
    nodes::set_unschedulable(&client, &rec.name, false).await?;
    db::set_node_state(&run.state.pool, rec.id, "active", "").await?;
    Ok(from.to_owned())
}

async fn stop(run: &Run, node: &str, msg: &str) -> OpError {
    let _ = db::set_status(
        &run.state.pool,
        run.cluster,
        "degraded",
        &format!("Update stopped: {msg}"),
    )
    .await;
    run.event(
        Some(node),
        "error",
        &format!("Upgrade stopped at {node}: {msg}"),
    )
    .await;
    OpError(msg.to_owned())
}
