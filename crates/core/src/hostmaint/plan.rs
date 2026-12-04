//! Docker-mode drain planning for workload-affecting host updates.
//!
//! In Docker mode every app runs on exactly one server (D11), so there is
//! nowhere to migrate it: "drain" means a **planned, ordered outage** —
//! stop the server's workloads (apps first, databases last), apply the
//! update, start them again in reverse (databases first, apps after), and
//! verify each is healthy. Kubernetes nodes drain through the Eviction API
//! instead (pods move to other nodes; PodDisruptionBudgets hold).

use serde::{Deserialize, Serialize};

/// A resource on the server, as the planner sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainResource {
    /// Resource ID.
    pub id: String,
    /// Slug (shown in the plan).
    pub slug: String,
    /// `app`, `service`, `database`, `cron`, `volume`.
    pub kind: String,
    /// `running` or `stopped` (stopped ones are left alone).
    pub desired_state: String,
    /// Project and environment names (shown in the plan).
    pub location: String,
}

/// Stop tiers: lower stops first and starts last.
fn tier(kind: &str) -> u8 {
    match kind {
        // Things that call other things go down first.
        "app" | "service" | "cron" => 0,
        // Unknown kinds in the middle.
        "database" => 2,
        _ => 1,
    }
}

/// The ordered drain of a server: the order to stop in (start is the
/// reverse). Stopped resources and volumes are not part of it.
#[must_use]
pub fn stop_order(resources: &[DrainResource]) -> Vec<DrainResource> {
    let mut v: Vec<DrainResource> = resources
        .iter()
        .filter(|r| r.desired_state == "running" && r.kind != "volume")
        .cloned()
        .collect();
    v.sort_by(|a, b| {
        tier(&a.kind)
            .cmp(&tier(&b.kind))
            .then_with(|| a.slug.cmp(&b.slug))
            .then_with(|| a.id.cmp(&b.id))
    });
    v
}

/// The start order (reverse of [`stop_order`]: databases first).
#[must_use]
pub fn start_order(stop: &[DrainResource]) -> Vec<DrainResource> {
    stop.iter().rev().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(slug: &str, kind: &str, state: &str) -> DrainResource {
        DrainResource {
            id: format!("id-{slug}"),
            slug: slug.into(),
            kind: kind.into(),
            desired_state: state.into(),
            location: "p / e".into(),
        }
    }

    #[test]
    fn databases_go_down_last_and_come_up_first() {
        let resources = [
            r("pg", "database", "running"),
            r("web", "app", "running"),
            r("data", "volume", "running"),
            r("api", "app", "running"),
            r("old", "app", "stopped"),
            r("redis", "database", "running"),
            r("nightly", "cron", "running"),
        ];
        let stop: Vec<_> = stop_order(&resources).into_iter().map(|r| r.slug).collect();
        assert_eq!(stop, ["api", "nightly", "web", "pg", "redis"]);
        let start: Vec<_> = start_order(&stop_order(&resources))
            .into_iter()
            .map(|r| r.slug)
            .collect();
        assert_eq!(start, ["redis", "pg", "web", "nightly", "api"]);
    }
}
