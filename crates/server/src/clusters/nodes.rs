//! Node operations through the Kubernetes API: cordon/uncordon, drain
//! (Eviction API: PodDisruptionBudgets hold), readiness waits, and how a
//! node is recorded.

use std::time::Duration;

use k8s_openapi::api::core::v1::{Node, Pod};
use kube::api::{Api, DeleteParams, EvictParams, ListParams, Patch, PatchParams};
use kubeify_core::cluster::plan::{self, DrainPlan, PodInfo};
use kubeify_core::cluster::status::{Condition, summarize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::{OpError, Run};

/// Pause between eviction retries while a PodDisruptionBudget refuses.
const EVICT_RETRY: Duration = Duration::from_secs(5);

/// Cordons (`true`) or uncordons a node.
///
/// # Errors
///
/// API errors.
pub async fn set_unschedulable(
    client: &kube::Client,
    node: &str,
    unschedulable: bool,
) -> Result<(), kube::Error> {
    let api: Api<Node> = Api::all(client.clone());
    api.patch(
        node,
        &PatchParams::default(),
        &Patch::Merge(json!({ "spec": { "unschedulable": unschedulable } })),
    )
    .await?;
    Ok(())
}

/// Sets or removes a node label.
///
/// # Errors
///
/// API errors.
pub async fn set_label(
    client: &kube::Client,
    node: &str,
    key: &str,
    value: Option<&str>,
) -> Result<(), kube::Error> {
    let api: Api<Node> = Api::all(client.clone());
    api.patch(
        node,
        &PatchParams::default(),
        &Patch::Merge(json!({ "metadata": { "labels": { key: value } } })),
    )
    .await?;
    Ok(())
}

/// Deletes the Node object (k3s removes an etcd member with it).
///
/// # Errors
///
/// API errors other than "not found".
pub async fn delete_node(client: &kube::Client, node: &str) -> Result<(), kube::Error> {
    let api: Api<Node> = Api::all(client.clone());
    match api.delete(node, &DeleteParams::default()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(s)) if s.code == 404 => Ok(()),
        Err(e) => Err(e),
    }
}

/// Pods on a node, as the drain planner sees them.
///
/// # Errors
///
/// API errors.
pub async fn pods_on(client: &kube::Client, node: &str) -> Result<Vec<PodInfo>, kube::Error> {
    let api: Api<Pod> = Api::all(client.clone());
    let pods = api
        .list(&ListParams::default().fields(&format!("spec.nodeName={node}")))
        .await?;
    Ok(pods.items.iter().map(pod_info).collect())
}

fn pod_info(p: &Pod) -> PodInfo {
    let meta = &p.metadata;
    let controller_kind = meta
        .owner_references
        .as_ref()
        .and_then(|o| o.iter().find(|r| r.controller == Some(true)))
        .map(|r| r.kind.clone());
    let mirror = meta
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key("kubernetes.io/config.mirror"));
    let local_storage = p
        .spec
        .as_ref()
        .and_then(|s| s.volumes.as_ref())
        .is_some_and(|v| v.iter().any(|v| v.empty_dir.is_some()));
    PodInfo {
        namespace: meta.namespace.clone().unwrap_or_default(),
        name: meta.name.clone().unwrap_or_default(),
        controller_kind,
        mirror,
        phase: p
            .status
            .as_ref()
            .and_then(|s| s.phase.clone())
            .unwrap_or_default(),
        local_storage,
    }
}

/// The drain plan for a node right now (dry run; nothing changes).
///
/// # Errors
///
/// API errors.
pub async fn drain_plan(
    client: &kube::Client,
    node: &str,
    force: bool,
) -> Result<DrainPlan, kube::Error> {
    Ok(plan::drain(&pods_on(client, node).await?, force))
}

/// Cordons a node and evicts its pods (PodDisruptionBudgets are honoured:
/// a refused eviction is retried until `timeout` — unless no other node
/// can run the pod, then it is deleted with a warning so a single-node
/// upgrade never stalls). Pods no controller recreates stop the drain
/// unless `force` (then they are deleted).
///
/// # Errors
///
/// Blockers, timeout, cancellation, API errors. The node stays cordoned.
pub async fn drain(
    client: &kube::Client,
    node: &str,
    force: bool,
    timeout: Duration,
    cancel: &CancellationToken,
    report: &(dyn Fn(String) + Send + Sync),
) -> Result<DrainPlan, String> {
    set_unschedulable(client, node, true)
        .await
        .map_err(|e| format!("Kubeify couldn’t pause new apps on {node}. Details: {e}"))?;
    let plan = drain_plan(client, node, force)
        .await
        .map_err(|e| format!("Kubeify couldn’t list the copies on {node}. Details: {e}"))?;
    if !plan.blockers.is_empty() {
        let pods: Vec<&str> = plan.blockers.iter().map(|b| b.pod.as_str()).collect();
        return Err(format!(
            "Moving apps off {node} would permanently delete {} copies ({}). Nothing will recreate them. Force the move only if you can lose these copies.",
            pods.len(),
            pods.join(", ")
        ));
    }
    report(format!(
        "Moving apps off {node}. Copies to move: {}. Skipped: {}.",
        plan.evict.len(),
        plan.skipped.len()
    ));
    let deadline = tokio::time::Instant::now() + timeout;
    let mut pending: Vec<String> = plan.evict.clone();
    // With no other node to move to (a single-node cluster, or every other
    // node cordoned or not ready), a PodDisruptionBudget would refuse
    // evictions until the timeout and stall upgrades: such pods are
    // deleted instead, with a warning. Re-evaluated on every round: nodes
    // join, become Ready or get cordoned while a drain waits.
    // Evict, retrying the ones a PodDisruptionBudget refuses (429).
    while !pending.is_empty() {
        let elsewhere = Api::<Node>::all(client.clone())
            .list(&ListParams::default())
            .await
            .map_or(true, |l| can_reschedule_elsewhere(&l.items, node));
        let mut refused = Vec::new();
        for id in pending {
            let (ns, name) = id.split_once('/').unwrap_or(("default", id.as_str()));
            let api: Api<Pod> = Api::namespaced(client.clone(), ns);
            match api.evict(name, &EvictParams::default()).await {
                Ok(_) => {}
                Err(kube::Error::Api(s)) if s.code == 404 => {}
                Err(kube::Error::Api(s)) if s.code == 429 && !elsewhere => {
                    report(format!(
                        "Warning: No other server can run {id}. Removing this copy briefly interrupts the app despite its availability protection."
                    ));
                    match api.delete(name, &DeleteParams::default()).await {
                        Ok(_) => {}
                        Err(kube::Error::Api(s)) if s.code == 404 => {}
                        Err(e) => return Err(format!("cannot delete {id}: {e}")),
                    }
                }
                Err(kube::Error::Api(s)) if s.code == 429 => refused.push(id.clone()),
                Err(e) => return Err(format!("cannot evict {id}: {e}")),
            }
        }
        if refused.is_empty() {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for enough copies to stay available before moving these apps: {}",
                refused.join(", ")
            ));
        }
        report(format!(
            "Waiting for enough copies to stay available before moving apps: {}",
            refused.join(", ")
        ));
        tokio::select! {
            () = cancel.cancelled() => return Err("cancelled".into()),
            () = tokio::time::sleep(EVICT_RETRY) => {}
        }
        pending = refused;
    }
    // Wait until the evicted pods are gone from the node.
    loop {
        let left: Vec<String> = pods_on(client, node)
            .await
            .map_err(|e| format!("Kubeify couldn’t list the copies on {node}. Details: {e}"))?
            .into_iter()
            .map(|p| format!("{}/{}", p.namespace, p.name))
            .filter(|id| plan.evict.contains(id))
            .collect();
        if left.is_empty() {
            return Ok(plan);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "These copies didn’t stop in time: {}",
                left.join(", ")
            ));
        }
        tokio::select! {
            () = cancel.cancelled() => return Err("cancelled".into()),
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
}

/// Whether pods drained from `draining` can run on another node: a Ready,
/// schedulable node other than it exists.
#[must_use]
pub fn can_reschedule_elsewhere(nodes: &[Node], draining: &str) -> bool {
    nodes.iter().any(|n| {
        n.metadata.name.as_deref() != Some(draining)
            && is_ready(n)
            && !n
                .spec
                .as_ref()
                .and_then(|s| s.unschedulable)
                .unwrap_or(false)
    })
}

/// Conditions of a node.
#[must_use]
pub fn conditions_of(n: &Node) -> Vec<Condition> {
    n.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .map(|cs| {
            cs.iter()
                .map(|c| Condition {
                    kind: c.type_.clone(),
                    status: c.status.clone(),
                    reason: c.reason.clone().unwrap_or_default(),
                    message: c.message.clone().unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a node is Ready.
#[must_use]
pub fn is_ready(n: &Node) -> bool {
    conditions_of(n)
        .iter()
        .any(|c| c.kind == "Ready" && c.status == "True")
}

/// The kubelet version a node reports.
#[must_use]
pub fn kubelet_version(n: &Node) -> Option<String> {
    n.status
        .as_ref()
        .and_then(|s| s.node_info.as_ref())
        .map(|i| i.kubelet_version.clone())
}

/// Whether a node is a control-plane node (k3s and kubeadm labels).
#[must_use]
pub fn is_control_plane(n: &Node) -> bool {
    n.metadata.labels.as_ref().is_some_and(|l| {
        l.get("node-role.kubernetes.io/control-plane")
            .is_some_and(|v| v == "true" || v.is_empty())
            || l.contains_key("node-role.kubernetes.io/master")
    })
}

/// The JSON parts of a node record: labels, taints, conditions, capacity.
#[must_use]
pub fn observed_json(n: &Node) -> (Value, Value, Value, Value) {
    let labels = serde_json::to_value(n.metadata.labels.clone().unwrap_or_default())
        .unwrap_or_else(|_| json!({}));
    let taints: Vec<Value> = n
        .spec
        .as_ref()
        .and_then(|s| s.taints.as_ref())
        .map(|t| {
            t.iter()
                .map(|t| json!({ "key": t.key, "value": t.value, "effect": t.effect }))
                .collect()
        })
        .unwrap_or_default();
    let conditions = serde_json::to_value(conditions_of(n)).unwrap_or_else(|_| json!([]));
    let capacity: serde_json::Map<String, Value> = n
        .status
        .as_ref()
        .and_then(|s| s.capacity.as_ref())
        .map(|c| {
            c.iter()
                .filter(|(k, _)| {
                    matches!(k.as_str(), "cpu" | "memory" | "pods" | "ephemeral-storage")
                })
                .map(|(k, v)| (k.clone(), Value::String(v.0.clone())))
                .collect()
        })
        .unwrap_or_default();
    (
        labels,
        Value::Array(taints),
        conditions,
        Value::Object(capacity),
    )
}

/// The internal IP of a node.
#[must_use]
pub fn internal_ip(n: &Node) -> Option<String> {
    n.status
        .as_ref()
        .and_then(|s| s.addresses.as_ref())
        .and_then(|a| a.iter().find(|a| a.type_ == "InternalIP"))
        .map(|a| a.address.clone())
}

/// Plain-language status of a node.
#[must_use]
pub fn status_label(n: &Node) -> String {
    let unschedulable = n
        .spec
        .as_ref()
        .and_then(|s| s.unschedulable)
        .unwrap_or(false);
    summarize(&conditions_of(n), unschedulable).label
}

/// Waits until `node` is Ready (and, with `version`, runs it).
///
/// # Errors
///
/// Timeout (with the last status) or cancellation.
pub async fn wait_ready(
    client: &kube::Client,
    node: &str,
    version: Option<&str>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let api: Api<Node> = Api::all(client.clone());
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = "The server hasn’t joined yet.".to_owned();
    loop {
        match api.get_opt(node).await {
            Ok(Some(n)) => {
                let kv = kubelet_version(&n);
                let version_ok = version.is_none_or(|v| kv.as_deref() == Some(v));
                if is_ready(&n) && version_ok {
                    return Ok(());
                }
                last = format!(
                    "{} (kubelet {})",
                    status_label(&n),
                    kv.unwrap_or_else(|| "?".into())
                );
            }
            Ok(None) => {}
            Err(e) => last = format!("API: {e}"),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "Server {node} wasn’t ready{} within {} seconds. Details: {last}",
                version.map(|v| format!(" on {v}")).unwrap_or_default(),
                timeout.as_secs()
            ));
        }
        tokio::select! {
            () = cancel.cancelled() => return Err("cancelled".into()),
            () = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
}

/// The `drain` operation: the node stays cordoned afterwards.
///
/// # Errors
///
/// The drain's failure.
pub async fn drain_op(
    run: &Run,
    node: &str,
    force: bool,
    timeout: Duration,
) -> Result<(), OpError> {
    let client = crate::kube_access::client(&run.state, run.cluster).await?;
    run.step(Some(10), Some(node), &format!("Moving apps off {node}"))
        .await;
    let cancel = run.cancel_token();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let report = move |m: String| {
        let _ = tx.send(m);
    };
    let drained = drain(&client, node, force, timeout, &cancel, &report);
    tokio::pin!(drained);
    let plan = loop {
        tokio::select! {
            r = &mut drained => break r,
            Some(m) = rx.recv() => run.step(None, Some(node), &m).await,
        }
    }
    .map_err(OpError)?;
    while let Ok(m) = rx.try_recv() {
        run.step(None, Some(node), &m).await;
    }
    for w in &plan.warnings {
        run.event(Some(node), "warning", &format!("{}: {}", w.pod, w.reason))
            .await;
    }
    run.step(
        Some(95),
        Some(node),
        &format!(
            "Moved apps off {node}. Copies removed: {}. New apps are still paused.",
            plan.evict.len()
        ),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, ready: bool, unschedulable: bool) -> Node {
        serde_json::from_value(json!({
            "metadata": {"name": name},
            "spec": {"unschedulable": unschedulable},
            "status": {"conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]}
        }))
        .unwrap_or_default()
    }

    /// A PodDisruptionBudget can only be waited out when another node can
    /// take the pods (single-node clusters delete instead).
    #[test]
    fn reschedule_targets() {
        assert!(!can_reschedule_elsewhere(&[node("a", true, true)], "a"));
        assert!(!can_reschedule_elsewhere(
            &[
                node("a", true, true),
                node("b", false, false),
                node("c", true, true)
            ],
            "a"
        ));
        assert!(can_reschedule_elsewhere(
            &[node("a", true, true), node("b", true, false)],
            "a"
        ));
    }
}
