//! Host port allocation (spec §6 "Port allocation").
//!
//! Every host port in use per server is tracked by the control plane
//! (`port_allocations`, unique per server/protocol/port, so two resources
//! can never hold the same port). Ports asked for explicitly must be free
//! and not reserved; otherwise the lowest free port of the server's range
//! is assigned.
//!
//! Besides the fixed [`RESERVED_HOST_PORTS`], the control plane passes the
//! ports in use on the host itself (`in_use`): what the agent reports as
//! listening there (another program, the bootstrap port, the registry, the
//! mesh) plus the configured WireGuard port and the managed registry port
//! of the server it runs on.

use std::collections::BTreeSet;

/// Host ports Kubeify itself (or the system) uses; never assigned to
/// workloads: SSH, DNS, HTTP/HTTPS (edge router), the Docker API, Postgres,
/// the Kubernetes API, the bootstrap/enrollment/control/relay ports, the
/// managed registry (8447), the k3s nodes' HTTP-01 relay (8448), the
/// agents' mesh backup store (8449), the edges' mesh entrypoints (8450,
/// 8451), the edges' Tailscale entrypoints (8452, 8453), the kubelet,
/// WireGuard and Swarm.
pub const RESERVED_HOST_PORTS: &[u16] = &[
    22, 53, 80, 443, 2375, 2376, 2377, 5432, 6443, 7946, 8443, 8444, 8445, 8446, 8447, 8448, 8449,
    8450, 8451, 8452, 8453, 10250, 51820,
];

/// Default port of the managed registry on the mesh address.
pub const REGISTRY_PORT: u16 = 8447;

/// Default port of an agent's mesh backup store on its mesh address. Not
/// the registry's: the registry host (by default the control-plane host)
/// is often a mesh backup destination too.
pub const MESH_BACKUP_STORE_PORT: u16 = 8449;

/// Default per-server range for assigned host ports.
pub const DEFAULT_RANGE: (u16, u16) = (20000, 29999);

/// Why a port cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PortAllocError {
    /// Reserved for Kubeify or the system.
    #[error("Kubeify reserves port {0}. Choose another port.")]
    Reserved(u16),
    /// Below 1024.
    #[error("Port {0} is reserved. Choose a port of 1024 or higher.")]
    Privileged(u16),
    /// Already allocated.
    #[error("Port {0} is already in use on this server. Choose another port.")]
    Taken(u16),
    /// Something else on the host listens on it (or Kubeify's own
    /// services do: WireGuard, the registry, the bootstrap port).
    #[error("Another program on this server uses port {0}. Choose another port.")]
    InUseOnHost(u16),
    /// The range is full.
    #[error("All ports from {0} to {1} are in use. Free a port or change the range.")]
    Exhausted(u16, u16),
    /// The range is invalid.
    #[error("Check the port range {0}–{1}.")]
    InvalidRange(u16, u16),
}

/// Validates a server port range (`1024 ≤ start ≤ end`, at most 50 000
/// ports, not overlapping reserved ports is fine: they are skipped).
pub fn check_range(start: u16, end: u16) -> Result<(), PortAllocError> {
    if start < 1024 || start > end || u32::from(end) - u32::from(start) >= 50_000 {
        return Err(PortAllocError::InvalidRange(start, end));
    }
    Ok(())
}

/// Checks an explicitly requested port.
pub fn check_explicit(port: u16, taken: &BTreeSet<u16>) -> Result<(), PortAllocError> {
    check_explicit_on_host(port, taken, &BTreeSet::new())
}

/// Checks an explicitly requested port against the allocations (`taken`)
/// and what is in use on the host (`in_use`).
pub fn check_explicit_on_host(
    port: u16,
    taken: &BTreeSet<u16>,
    in_use: &BTreeSet<u16>,
) -> Result<(), PortAllocError> {
    if port < 1024 {
        return Err(PortAllocError::Privileged(port));
    }
    if RESERVED_HOST_PORTS.contains(&port) {
        return Err(PortAllocError::Reserved(port));
    }
    if taken.contains(&port) {
        return Err(PortAllocError::Taken(port));
    }
    if in_use.contains(&port) {
        return Err(PortAllocError::InUseOnHost(port));
    }
    Ok(())
}

/// The lowest free, non-reserved port of `start..=end`.
pub fn pick(start: u16, end: u16, taken: &BTreeSet<u16>) -> Result<u16, PortAllocError> {
    pick_on_host(start, end, taken, &BTreeSet::new())
}

/// The lowest port of `start..=end` that is neither reserved, allocated
/// (`taken`) nor in use on the host (`in_use`).
pub fn pick_on_host(
    start: u16,
    end: u16,
    taken: &BTreeSet<u16>,
    in_use: &BTreeSet<u16>,
) -> Result<u16, PortAllocError> {
    check_range(start, end)?;
    (start..=end)
        .find(|p| !taken.contains(p) && !in_use.contains(p) && !RESERVED_HOST_PORTS.contains(p))
        .ok_or(PortAllocError::Exhausted(start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_listeners_are_skipped() {
        let taken = BTreeSet::from([20000]);
        let in_use = BTreeSet::from([20001, 20003]);
        assert_eq!(pick_on_host(20000, 20010, &taken, &in_use), Ok(20002));
        assert_eq!(
            check_explicit_on_host(20003, &taken, &in_use),
            Err(PortAllocError::InUseOnHost(20003))
        );
        assert_eq!(
            check_explicit_on_host(20000, &taken, &in_use),
            Err(PortAllocError::Taken(20000))
        );
        assert_eq!(check_explicit_on_host(20004, &taken, &in_use), Ok(()));
        assert_eq!(
            pick_on_host(20000, 20001, &taken, &in_use),
            Err(PortAllocError::Exhausted(20000, 20001))
        );
    }

    #[test]
    fn allocation() {
        let mut taken = BTreeSet::new();
        assert_eq!(pick(20000, 20002, &taken), Ok(20000));
        taken.insert(20000);
        assert_eq!(pick(20000, 20002, &taken), Ok(20001));
        taken.extend([20001, 20002]);
        assert_eq!(
            pick(20000, 20002, &taken),
            Err(PortAllocError::Exhausted(20000, 20002))
        );
        // Reserved ports inside a range are skipped.
        assert_eq!(pick(8443, 8454, &BTreeSet::new()), Ok(8454));
        assert_ne!(REGISTRY_PORT, MESH_BACKUP_STORE_PORT);
        assert_eq!(
            check_explicit(20000, &taken),
            Err(PortAllocError::Taken(20000))
        );
        assert_eq!(
            check_explicit(8443, &taken),
            Err(PortAllocError::Reserved(8443))
        );
        assert_eq!(
            check_explicit(80, &taken),
            Err(PortAllocError::Privileged(80))
        );
        assert_eq!(check_explicit(30000, &taken), Ok(()));
        assert!(check_range(100, 200).is_err());
        assert!(check_range(3000, 2000).is_err());
        assert!(check_range(10000, 65535).is_err());
        assert!(check_range(20000, 29999).is_ok());
    }
}
