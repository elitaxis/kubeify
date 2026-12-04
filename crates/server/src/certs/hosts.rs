//! The routing side's entry point (contract in `docs/architecture.md`,
//! "Contract with routing"): which names each Traefik serves over TLS.

use kubeify_core::{OrgId, ServerId};
use kubeify_db::DbError;
use kubeify_db::certs as db;
use sqlx::PgConnection;
use uuid::Uuid;

/// Which Traefik on a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EdgeTarget {
    /// The per-server `kubeify-edge`.
    Edge,
    /// The installer's Traefik on a control-plane host (panel domain).
    ControlPlane,
}

impl EdgeTarget {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::ControlPlane => "control_plane",
        }
    }

    /// Parses the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "edge" => Some(Self::Edge),
            "control_plane" => Some(Self::ControlPlane),
            _ => None,
        }
    }
}

/// A name one Traefik routes over TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedHost {
    /// Host name (lowercase ASCII/IDNA; may be `*.base`).
    pub hostname: String,
    /// Owning org (None: instance-owned, e.g. the panel domain).
    pub org_id: Option<OrgId>,
    /// Routing's domain row (for status lookups).
    pub domain_id: Option<Uuid>,
}

/// Normalizes a host name for comparison (lowercase, no trailing dot).
#[must_use]
pub fn normalize(hostname: &str) -> String {
    hostname.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Replaces the full set of TLS names `target` on `server_id` routes. Call
/// it in the transaction that changes the server's routes. Wakes the
/// certificate reconciler when anything changed.
pub async fn set_routed_hosts(
    conn: &mut PgConnection,
    server_id: ServerId,
    target: EdgeTarget,
    hosts: &[RoutedHost],
) -> Result<(), DbError> {
    let mut rows: Vec<(String, Option<OrgId>, Option<Uuid>)> = Vec::with_capacity(hosts.len());
    for h in hosts {
        let name = normalize(&h.hostname);
        if name.is_empty() || rows.iter().any(|r| r.0 == name) {
            continue;
        }
        rows.push((name, h.org_id, h.domain_id));
    }
    if db::replace_routed_hosts(conn, server_id, target.as_str(), &rows).await? {
        db::notify_changed(conn).await?;
    }
    Ok(())
}

/// Replaces the full set of TLS names a Kubernetes cluster routes (the
/// Kubernetes reconciler, every pass). The certificates leader issues them
/// like names routed on a server; delivery is the renderer's TLS Secrets
/// (no agent command). Wakes the certificate reconciler when anything
/// changed.
pub async fn set_cluster_routed_hosts(
    conn: &mut PgConnection,
    cluster_id: Uuid,
    hosts: &[RoutedHost],
) -> Result<(), DbError> {
    let mut rows: Vec<(String, Option<OrgId>, Option<Uuid>)> = Vec::with_capacity(hosts.len());
    for h in hosts {
        let name = normalize(&h.hostname);
        if name.is_empty() || rows.iter().any(|r| r.0 == name) {
            continue;
        }
        rows.push((name, h.org_id, h.domain_id));
    }
    if db::replace_cluster_routed_hosts(conn, cluster_id, &rows).await? {
        db::notify_changed(conn).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_roundtrip() {
        for t in [EdgeTarget::Edge, EdgeTarget::ControlPlane] {
            assert_eq!(EdgeTarget::parse(t.as_str()), Some(t));
        }
        assert_eq!(EdgeTarget::parse("x"), None);
        assert_eq!(normalize(" App.Example.COM. "), "app.example.com");
    }
}
