//! Automatic placement in Docker mode (D11: each resource runs on exactly
//! one server; its replicas share it).
//!
//! A server qualifies when it is online, its Docker Engine is running and
//! it carries every requested label. Among those, the one with the most
//! memory left after the memory limits of the resources already placed
//! there wins (ties: fewer resources, then lowest ID, so the choice is
//! deterministic).

use std::collections::BTreeMap;

use crate::ServerId;

/// A server considered for placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Server.
    pub id: ServerId,
    /// Connected and reporting.
    pub online: bool,
    /// Docker Engine running (from host facts).
    pub docker_running: bool,
    /// Server labels.
    pub labels: BTreeMap<String, String>,
    /// Total memory (host facts).
    pub memory_total_bytes: u64,
    /// Memory reserved by resources already placed there.
    pub reserved_memory_bytes: u64,
    /// Resources already placed there.
    pub resources: u32,
}

/// Why no server could be picked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PlacementError {
    /// Nothing is online with Docker running.
    #[error("Connect a server with Docker running.")]
    NoServers,
    /// Nothing carries the labels.
    #[error(
        "No connected server has the labels {0}. Check the labels or connect a matching server."
    )]
    NoMatch(String),
    /// Not enough memory anywhere.
    #[error("No server has {0} MiB of memory available. Free up memory or add a server.")]
    NoCapacity(u64),
}

/// Picks a server for a workload needing `memory_bytes` (its limits ×
/// replicas; 0 when unlimited) on servers with `labels`.
pub fn pick(
    candidates: &[Candidate],
    labels: &BTreeMap<String, String>,
    memory_bytes: u64,
) -> Result<ServerId, PlacementError> {
    let usable: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| c.online && c.docker_running)
        .collect();
    if usable.is_empty() {
        return Err(PlacementError::NoServers);
    }
    let matching: Vec<&Candidate> = usable
        .into_iter()
        .filter(|c| labels.iter().all(|(k, v)| c.labels.get(k) == Some(v)))
        .collect();
    if matching.is_empty() {
        let l: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
        return Err(PlacementError::NoMatch(l.join(",")));
    }
    let free = |c: &Candidate| c.memory_total_bytes.saturating_sub(c.reserved_memory_bytes);
    matching
        .into_iter()
        .filter(|c| memory_bytes == 0 || c.memory_total_bytes == 0 || free(c) >= memory_bytes)
        .max_by(|a, b| {
            free(a)
                .cmp(&free(b))
                .then(b.resources.cmp(&a.resources))
                .then(b.id.cmp(&a.id))
        })
        .map(|c| c.id)
        .ok_or(PlacementError::NoCapacity(memory_bytes / (1024 * 1024)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(n: u128, mem_gib: u64, reserved_gib: u64, labels: &[(&str, &str)]) -> Candidate {
        Candidate {
            id: ServerId::from_uuid(uuid::Uuid::from_u128(n)),
            online: true,
            docker_running: true,
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            memory_total_bytes: mem_gib << 30,
            reserved_memory_bytes: reserved_gib << 30,
            resources: 0,
        }
    }

    #[test]
    fn picks_most_free_memory_matching_labels() {
        let servers = vec![
            c(1, 8, 6, &[("role", "web")]),
            c(2, 4, 0, &[("role", "web")]),
            c(3, 64, 0, &[("role", "db")]),
        ];
        let web = BTreeMap::from([("role".to_owned(), "web".to_owned())]);
        assert_eq!(pick(&servers, &web, 0).unwrap(), servers[1].id);
        assert_eq!(pick(&servers, &BTreeMap::new(), 0).unwrap(), servers[2].id);
        assert_eq!(
            pick(&servers, &web, 5 << 30),
            Err(PlacementError::NoCapacity(5 * 1024))
        );
        let gpu = BTreeMap::from([("gpu".to_owned(), "yes".to_owned())]);
        assert!(matches!(
            pick(&servers, &gpu, 0),
            Err(PlacementError::NoMatch(_))
        ));
        let mut offline = servers.clone();
        for s in &mut offline {
            s.online = false;
        }
        assert_eq!(
            pick(&offline, &BTreeMap::new(), 0),
            Err(PlacementError::NoServers)
        );
        // Ties break deterministically on fewer resources.
        let mut tie = vec![c(5, 4, 0, &[]), c(6, 4, 0, &[])];
        tie[0].resources = 3;
        assert_eq!(pick(&tie, &BTreeMap::new(), 0).unwrap(), tie[1].id);
    }
}
