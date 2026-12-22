//! Upgrade ordering and drain planning.
//!
//! **Upgrades** (the primitive Phase 8's update UI calls): control-plane
//! nodes first, then workers, one node at a time; per node drain → install
//! the new binary → wait until the node is Ready on the new version →
//! uncordon. Nodes already on the target are skipped, so a failed upgrade
//! can be resumed. Every node must be Ready before the upgrade starts
//! (unless forced), and the target may be at most one minor version ahead
//! of the oldest node.
//!
//! **Drains** evict through the Eviction API so PodDisruptionBudgets hold.
//! DaemonSet pods and static (mirror) pods are skipped, finished pods are
//! ignored; pods no controller would recreate block the drain unless it is
//! forced (they would be lost).

use serde::{Deserialize, Serialize};

use super::NodeRole;
use super::k3s::{Version, check_upgrade};

/// A node as the upgrade planner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanNode {
    /// Node name.
    pub name: String,
    /// Role.
    pub role: NodeRole,
    /// Version the node runs (`None`: unknown).
    pub version: Option<Version>,
    /// Ready condition is true.
    pub ready: bool,
}

/// One node to upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpgradeStep {
    /// Node name.
    pub node: String,
    /// Role.
    pub role: NodeRole,
    /// Version before the step (`v1.35.10+k3s1`), if known.
    pub from: Option<String>,
    /// Version after the step.
    pub to: String,
}

/// The ordered steps of an upgrade to `target`.
///
/// # Errors
///
/// A sentence when the upgrade is refused (unknown or not-Ready nodes,
/// unsupported version jump, nothing to do).
pub fn upgrade(
    nodes: &[PlanNode],
    target: &Version,
    allow_not_ready: bool,
) -> Result<Vec<UpgradeStep>, String> {
    if nodes.is_empty() {
        return Err("Add servers to the cluster first.".to_owned());
    }
    if !nodes.iter().any(|n| n.role == NodeRole::Server) {
        return Err("Add a manager to the cluster first.".to_owned());
    }
    if !allow_not_ready && let Some(n) = nodes.iter().find(|n| !n.ready) {
        return Err(format!(
            "Server {} isn’t ready. Fix or remove it before upgrading.",
            n.name
        ));
    }
    let mut oldest: Option<Version> = None;
    for n in nodes {
        let v = n.version.ok_or_else(|| {
            format!(
                "Kubeify couldn’t determine the version on server {}.",
                n.name
            )
        })?;
        if v > *target {
            return Err(format!(
                "Server {} already runs {v}, which is newer than {target}.",
                n.name
            ));
        }
        oldest = Some(oldest.map_or(v, |o| o.min(v)));
    }
    let oldest = oldest.ok_or("Add servers to the cluster first.")?;
    if oldest == *target {
        return Err(format!("All servers already run {target}."));
    }
    check_upgrade(&oldest, target)?;
    let mut todo: Vec<&PlanNode> = nodes
        .iter()
        .filter(|n| n.version.as_ref() != Some(target))
        .collect();
    // Control plane first (Kubernetes' skew policy: API servers are never
    // older than kubelets), then workers; stable by name.
    todo.sort_by(|a, b| a.role.cmp(&b.role).then_with(|| a.name.cmp(&b.name)));
    Ok(todo
        .into_iter()
        .map(|n| UpgradeStep {
            node: n.name.clone(),
            role: n.role,
            from: n.version.map(|v| v.to_string()),
            to: target.to_string(),
        })
        .collect())
}

/// A pod on a node being drained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodInfo {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// Kind of the controlling owner (`ReplicaSet`, `DaemonSet`, ...).
    pub controller_kind: Option<String>,
    /// A static pod's mirror (annotation `kubernetes.io/config.mirror`).
    pub mirror: bool,
    /// `status.phase`.
    pub phase: String,
    /// Uses `emptyDir` volumes (their data is lost on eviction).
    pub local_storage: bool,
}

/// What a drain does.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DrainPlan {
    /// Pods to evict (`namespace/name`).
    pub evict: Vec<String>,
    /// Pods left alone, with the reason.
    pub skipped: Vec<DrainNote>,
    /// Pods that stop the drain unless it is forced.
    pub blockers: Vec<DrainNote>,
    /// Pods evicted although something is lost (emptyDir data, bare pods
    /// of a forced drain).
    pub warnings: Vec<DrainNote>,
}

/// A pod and why it is listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DrainNote {
    /// `namespace/name`.
    pub pod: String,
    /// Plain-language reason.
    pub reason: String,
}

/// Plans a drain.
#[must_use]
pub fn drain(pods: &[PodInfo], force: bool) -> DrainPlan {
    let mut plan = DrainPlan::default();
    for p in pods {
        let id = format!("{}/{}", p.namespace, p.name);
        let note = |reason: &str| DrainNote {
            pod: id.clone(),
            reason: reason.to_owned(),
        };
        if p.mirror {
            plan.skipped
                .push(note("The server manages this copy directly."));
            continue;
        }
        if matches!(p.phase.as_str(), "Succeeded" | "Failed") {
            plan.skipped.push(note("This copy has already finished."));
            continue;
        }
        if p.controller_kind.as_deref() == Some("DaemonSet") {
            plan.skipped.push(note("One copy runs on every server."));
            continue;
        }
        if p.controller_kind.is_none() {
            if force {
                plan.warnings.push(note(
                    "Moving apps off this server permanently deletes this copy. Nothing will recreate it.",
                ));
            } else {
                plan.blockers.push(note(
                    "Nothing will recreate this copy. Force the move to delete it permanently.",
                ));
                continue;
            }
        } else if p.local_storage {
            plan.warnings
                .push(note("Moving this copy deletes its local data (emptyDir)."));
        }
        plan.evict.push(id);
    }
    plan
}

/// Whether a control-plane size is sound: 1 (no HA) or 3+ (embedded etcd
/// keeps quorum when one fails). Two servers are refused: losing either
/// loses quorum, which is worse than one.
///
/// # Errors
///
/// A sentence explaining the refusal.
pub fn check_control_plane_size(servers: usize) -> Result<(), String> {
    match servers {
        0 => Err("Keep at least one manager in the cluster.".to_owned()),
        2 => Err(
            "With two managers, the cluster can’t make decisions if one fails. Use one or at least three. To go from one to three, add two together."
                .to_owned(),
        ),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(name: &str, role: NodeRole, v: &str, ready: bool) -> PlanNode {
        PlanNode {
            name: name.into(),
            role,
            version: Version::parse(v),
            ready,
        }
    }

    #[test]
    fn upgrade_orders_control_plane_first_one_at_a_time() {
        let target = Version::parse("v1.36.6+k3s1").unwrap();
        let nodes = [
            n("w2", NodeRole::Agent, "v1.35.10+k3s1", true),
            n("cp2", NodeRole::Server, "v1.35.10+k3s1", true),
            n("w1", NodeRole::Agent, "v1.35.10+k3s1", true),
            n("cp1", NodeRole::Server, "v1.35.10+k3s1", true),
            n("cp3", NodeRole::Server, "v1.35.10+k3s1", true),
        ];
        let steps = upgrade(&nodes, &target, false).unwrap();
        let order: Vec<&str> = steps.iter().map(|s| s.node.as_str()).collect();
        assert_eq!(order, ["cp1", "cp2", "cp3", "w1", "w2"]);
        assert_eq!(steps[0].from.as_deref(), Some("v1.35.10+k3s1"));
        assert_eq!(steps[0].to, "v1.36.6+k3s1");
    }

    #[test]
    fn upgrade_resumes_and_refuses() {
        let target = Version::parse("v1.36.6+k3s1").unwrap();
        // Resume: cp1 already upgraded.
        let nodes = [
            n("cp1", NodeRole::Server, "v1.36.6+k3s1", true),
            n("w1", NodeRole::Agent, "v1.35.10+k3s1", true),
        ];
        let steps = upgrade(&nodes, &target, false).unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].node, "w1");
        // Not ready.
        let nodes = [
            n("cp1", NodeRole::Server, "v1.35.10+k3s1", true),
            n("w1", NodeRole::Agent, "v1.35.10+k3s1", false),
        ];
        assert!(
            upgrade(&nodes, &target, false)
                .unwrap_err()
                .contains("isn’t ready")
        );
        assert_eq!(upgrade(&nodes, &target, true).unwrap().len(), 2);
        // Skipping a minor, done already, newer node, no server, unknown.
        let skip = Version::parse("v1.37.2+k3s1").unwrap();
        let nodes = [n("cp1", NodeRole::Server, "v1.35.10+k3s1", true)];
        assert!(upgrade(&nodes, &skip, false).unwrap_err().contains("skips"));
        let nodes = [n("cp1", NodeRole::Server, "v1.36.6+k3s1", true)];
        assert!(
            upgrade(&nodes, &target, false)
                .unwrap_err()
                .contains("All servers already run")
        );
        let nodes = [
            n("cp1", NodeRole::Server, "v1.35.10+k3s1", true),
            n("w1", NodeRole::Agent, "v1.37.2+k3s1", true),
        ];
        assert!(
            upgrade(&nodes, &target, false)
                .unwrap_err()
                .contains("newer")
        );
        let nodes = [n("w1", NodeRole::Agent, "v1.35.10+k3s1", true)];
        assert!(
            upgrade(&nodes, &target, false)
                .unwrap_err()
                .contains("manager")
        );
        let nodes = [n("cp1", NodeRole::Server, "garbage", true)];
        assert!(
            upgrade(&nodes, &target, false)
                .unwrap_err()
                .contains("couldn’t determine")
        );
        assert!(upgrade(&[], &target, false).is_err());
    }

    fn pod(name: &str, kind: Option<&str>) -> PodInfo {
        PodInfo {
            namespace: "ns".into(),
            name: name.into(),
            controller_kind: kind.map(Into::into),
            mirror: false,
            phase: "Running".into(),
            local_storage: false,
        }
    }

    #[test]
    fn drain_skips_daemonsets_and_static_pods_and_blocks_bare_pods() {
        let mut mirror = pod("etcd", Some("Node"));
        mirror.mirror = true;
        let mut done = pod("job-x", Some("Job"));
        done.phase = "Succeeded".into();
        let mut cache = pod("cache", Some("ReplicaSet"));
        cache.local_storage = true;
        let pods = vec![
            pod("web", Some("ReplicaSet")),
            pod("agent", Some("DaemonSet")),
            mirror,
            done,
            pod("bare", None),
            cache,
            pod("db-0", Some("StatefulSet")),
        ];
        let plan = drain(&pods, false);
        assert_eq!(plan.evict, ["ns/web", "ns/cache", "ns/db-0"]);
        assert_eq!(plan.skipped.len(), 3);
        assert_eq!(plan.blockers.len(), 1);
        assert_eq!(plan.blockers[0].pod, "ns/bare");
        assert_eq!(plan.warnings.len(), 1);
        let forced = drain(&pods, true);
        assert!(forced.blockers.is_empty());
        assert!(forced.evict.contains(&"ns/bare".to_owned()));
        assert_eq!(forced.warnings.len(), 2);
    }

    #[test]
    fn control_plane_sizes() {
        assert!(check_control_plane_size(0).is_err());
        assert!(check_control_plane_size(1).is_ok());
        assert!(
            check_control_plane_size(2)
                .unwrap_err()
                .contains("can’t make decisions")
        );
        assert!(check_control_plane_size(3).is_ok());
        assert!(check_control_plane_size(4).is_ok());
    }
}
