//! Kubernetes clusters (Phase 6, clusters half): the vocabulary shared by
//! the control plane and the agent.
//!
//! - [`k3s`]: the pinned k3s release catalogue (versions and SHA-256 of
//!   each binary), node configuration rendering (`config.yaml`,
//!   `registries.yaml`), join tokens.
//! - [`kubeconfig`]: validation of uploaded kubeconfigs (inline
//!   credentials only, no exec plugins, no local files, no proxies, TLS
//!   verification on) and the API server address check.
//! - [`plan`]: upgrade ordering (control plane first, one node at a time)
//!   and drain planning (what is evicted, what is skipped, what blocks).
//! - [`status`]: node and cluster status in plain language.
//!
//! Pure: no I/O.

pub mod k3s;
pub mod kubeconfig;
pub mod plan;
pub mod status;

use serde::{Deserialize, Serialize};

crate::define_id!(
    /// Identifier of a Kubernetes cluster (provisioned k3s or imported).
    ClusterId,
    "cluster"
);

crate::define_id!(
    /// Identifier of a node record of a cluster.
    ClusterNodeId,
    "cluster node"
);

crate::define_id!(
    /// Identifier of a cluster operation (provision, node change, upgrade).
    ClusterOperationId,
    "cluster operation"
);

/// Namespace of everything Kubeify installs cluster-wide (its Traefik, its
/// service account, MetalLB settings).
pub const SYSTEM_NAMESPACE: &str = "kubeify-system";
/// Ingress class of Kubeify's Traefik: it serves only `traefik.io` objects
/// annotated `kubernetes.io/ingress.class: kubeify` (and Traefik
/// controllers without that class skip them), so a cluster's own Traefik
/// and Kubeify's never serve the same routes.
pub const INGRESS_CLASS: &str = "kubeify";
/// The annotation Traefik's CRD provider filters on.
pub const INGRESS_CLASS_ANNOTATION: &str = "kubernetes.io/ingress.class";
/// Traefik entry point for HTTP (port 80).
pub const WEB_ENTRYPOINT: &str = "web";
/// Traefik entry point for HTTPS (port 443).
pub const WEBSECURE_ENTRYPOINT: &str = "websecure";
/// Label on every object Kubeify manages in a cluster.
pub const MANAGED_LABEL: &str = "app.kubernetes.io/managed-by";
/// Value of [`MANAGED_LABEL`].
pub const MANAGED_VALUE: &str = "kubeify";
/// Node label naming the Kubeify server of a provisioned node.
pub const SERVER_ID_LABEL: &str = "kubeify.dev/server-id";
/// Field manager of server-side apply for cluster-level installs.
pub const FIELD_MANAGER: &str = "kubeify-cluster";
/// Node label that lets k3s's ServiceLB run its pods on a node (only
/// labelled nodes answer for `LoadBalancer` Services once one node has it).
pub const SERVICELB_LABEL: &str = "svccontroller.k3s.cattle.io/enablelb";

/// How a cluster came to Kubeify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ClusterKind {
    /// k3s provisioned on Kubeify servers (full node lifecycle).
    K3s,
    /// An existing cluster imported with a kubeconfig (nodes read-only).
    Imported,
}

impl ClusterKind {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::K3s => "k3s",
            Self::Imported => "imported",
        }
    }

    /// Parses a database value.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "k3s" => Some(Self::K3s),
            "imported" => Some(Self::Imported),
            _ => None,
        }
    }
}

/// Role of a k3s node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum NodeRole {
    /// Control plane (API server, embedded etcd) that also runs workloads.
    Server,
    /// Worker.
    Agent,
}

impl NodeRole {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Agent => "agent",
        }
    }

    /// Parses a database value.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "server" => Some(Self::Server),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }
}

/// How `LoadBalancer` Services (Kubeify's Traefik among them) get
/// addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum LoadBalancer {
    /// k3s's ServiceLB: node addresses of ingress nodes (k3s only).
    Servicelb,
    /// MetalLB in L2 mode with an address pool (k3s only; installed by
    /// Kubeify through the k3s Helm controller).
    Metallb,
    /// Whatever the cluster has (imported clusters), or none.
    External,
}

impl LoadBalancer {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Servicelb => "servicelb",
            Self::Metallb => "metallb",
            Self::External => "external",
        }
    }

    /// Parses a database value.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "servicelb" => Some(Self::Servicelb),
            "metallb" => Some(Self::Metallb),
            "external" => Some(Self::External),
            _ => None,
        }
    }
}

/// Kubernetes object name rules (RFC 1123 label: lowercase alphanumerics
/// and `-`, starting and ending alphanumeric, at most 63 characters).
#[must_use]
pub fn is_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Kubernetes node names (RFC 1123 subdomain: labels separated by dots,
/// at most 253 characters).
#[must_use]
pub fn is_dns_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns_label)
}

/// A node name derived from a server name: lowercased, characters outside
/// `[a-z0-9.-]` replaced by `-`, trimmed to 63 characters. `None` when
/// nothing usable is left.
#[must_use]
pub fn node_name_for(server_name: &str) -> Option<String> {
    let mut out: String = server_name
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    out.truncate(63);
    let out = out
        .split('.')
        .map(|l| l.trim_matches('-'))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(".");
    is_dns_subdomain(&out).then_some(out)
}

/// The namespace of an environment: `<project>-<environment>` from the
/// slugs, cut so the whole stays a DNS label, plus a short suffix of the
/// environment ID so two environments practically never share one (the
/// database refuses a clash; [`environment_namespace_candidates`] gives
/// longer suffixes to try then).
#[must_use]
pub fn environment_namespace(project_slug: &str, env_slug: &str, env_id: uuid::Uuid) -> String {
    environment_namespace_with(project_slug, env_slug, env_id, 6)
}

/// Namespaces to try for an environment, in order: suffixes of 6, 12 and
/// 32 hex digits of the environment ID (the last one is unique).
#[must_use]
pub fn environment_namespace_candidates(
    project_slug: &str,
    env_slug: &str,
    env_id: uuid::Uuid,
) -> [String; 3] {
    [6, 12, 32].map(|n| environment_namespace_with(project_slug, env_slug, env_id, n))
}

fn environment_namespace_with(
    project_slug: &str,
    env_slug: &str,
    env_id: uuid::Uuid,
    suffix_len: usize,
) -> String {
    let clean = |s: &str| -> String {
        s.to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
    };
    let hex = env_id.simple().to_string();
    let suffix = &hex[hex.len() - suffix_len.min(hex.len())..];
    let mut base = format!("{}-{}", clean(project_slug), clean(env_slug));
    // 63 - "-" - suffix.
    base.truncate(62 - suffix.len());
    let base = base.trim_matches('-');
    let base = if base.is_empty() { "env" } else { base };
    format!("{base}-{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_names() {
        assert_eq!(node_name_for("vps3").as_deref(), Some("vps3"));
        assert_eq!(node_name_for("Web_01").as_deref(), Some("web-01"));
        assert_eq!(node_name_for("a.-b").as_deref(), Some("a.b"));
        assert_eq!(node_name_for("__"), None);
        assert!(is_dns_label("a-1"));
        assert!(!is_dns_label("-a"));
        assert!(!is_dns_label("A"));
        assert!(is_dns_subdomain("a.b-c"));
    }

    #[test]
    fn namespace_candidates_grow_their_suffix() {
        let id = uuid::Uuid::now_v7();
        let c = environment_namespace_candidates(&"x".repeat(40), &"y".repeat(40), id);
        assert_eq!(
            c[0],
            environment_namespace(&"x".repeat(40), &"y".repeat(40), id)
        );
        let hex = id.simple().to_string();
        assert!(c[1].ends_with(&hex[20..]));
        assert!(c[2].ends_with(&hex));
        for n in &c {
            assert!(is_dns_label(n), "{n}");
        }
        assert_ne!(c[0], c[1]);
        assert_ne!(c[1], c[2]);
    }

    #[test]
    fn namespaces_are_labels_and_unique() {
        let id = uuid::Uuid::now_v7();
        let ns = environment_namespace("Shop", "production", id);
        assert!(is_dns_label(&ns), "{ns}");
        assert!(ns.starts_with("shop-production-"));
        let long = environment_namespace(&"x".repeat(40), &"y".repeat(40), id);
        assert!(is_dns_label(&long) && long.len() <= 63, "{long}");
        let other = environment_namespace("Shop", "production", uuid::Uuid::now_v7());
        assert_ne!(ns, other);
        assert!(is_dns_label(&environment_namespace("--", "__", id)));
    }

    #[test]
    fn enums_roundtrip() {
        for k in [ClusterKind::K3s, ClusterKind::Imported] {
            assert_eq!(ClusterKind::parse(k.as_str()), Some(k));
        }
        for r in [NodeRole::Server, NodeRole::Agent] {
            assert_eq!(NodeRole::parse(r.as_str()), Some(r));
        }
        for l in [
            LoadBalancer::Servicelb,
            LoadBalancer::Metallb,
            LoadBalancer::External,
        ] {
            assert_eq!(LoadBalancer::parse(l.as_str()), Some(l));
        }
    }
}
