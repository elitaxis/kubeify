//! The contract with the clusters half of Phase 6 (`docs/architecture.md`,
//! "Kubernetes access contract"): which cluster an environment deploys to
//! and a client for it.

use std::fmt;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use kubeify_core::{EnvironmentId, Error as CoreError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A cluster workloads can run on, with what the renderer needs to know
/// about its installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ClusterTarget {
    /// The cluster.
    pub cluster_id: Uuid,
    /// Namespace of the cluster's Traefik (NetworkPolicies admit it).
    pub ingress_namespace: String,
    /// Traefik entry point of plain HTTP routes.
    pub web_entrypoint: String,
    /// Traefik entry point of HTTPS routes.
    pub websecure_entrypoint: String,
    /// StorageClass used when a resource names none (`None`: the cluster's
    /// default class).
    pub default_storage_class: Option<String>,
    /// Whether `LoadBalancer` Services get an address (MetalLB or the k3s
    /// ServiceLB).
    pub load_balancer: bool,
    /// Ingress class of the cluster's Traefik: rendered IngressRoutes carry
    /// it as `kubernetes.io/ingress.class` (`None`: no annotation, for a
    /// Traefik without a class filter).
    #[serde(default)]
    pub ingress_class: Option<String>,
    /// Kubeify provisioned the nodes (k3s on its servers): they pull built
    /// images from the managed registry with the cluster's node credential,
    /// and the cluster's Traefik routes HTTP-01 challenges to the control
    /// plane through the nodes' relay, so names routed only here get
    /// certificates automatically. `false` for imported clusters.
    #[serde(default)]
    pub provisioned: bool,
    /// Networks tenant pods may not open connections to (besides other
    /// namespaces' pods and cloud metadata, always refused): the cluster's
    /// pod and Service networks and Kubeify's mesh (node API server,
    /// kubelet, agents). The namespace's egress NetworkPolicy excepts them
    /// from "anywhere".
    #[serde(default)]
    pub egress_blocked: Vec<String>,
}

impl ClusterTarget {
    /// A target with k3s defaults (Traefik in `kube-system`, entry points
    /// `web` / `websecure`, ServiceLB).
    #[must_use]
    pub fn k3s(cluster_id: Uuid) -> Self {
        Self {
            cluster_id,
            ingress_namespace: "kube-system".into(),
            web_entrypoint: "web".into(),
            websecure_entrypoint: "websecure".into(),
            default_storage_class: None,
            load_balancer: true,
            ingress_class: None,
            provisioned: false,
            egress_blocked: vec![
                kubeify_core::cluster::k3s::DEFAULT_CLUSTER_CIDR.into(),
                kubeify_core::cluster::k3s::DEFAULT_SERVICE_CIDR.into(),
            ],
        }
    }
}

/// Where an environment's workloads run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EnvironmentTarget {
    /// The cluster.
    pub cluster: ClusterTarget,
    /// The environment's namespace (fixed when the environment was bound,
    /// `environments.cluster_namespace`).
    pub namespace: String,
}

/// Access to clusters (implemented by the clusters half).
#[async_trait]
pub trait ClusterAccess: Send + Sync + fmt::Debug + 'static {
    /// Where an environment deploys to; `None` = Docker mode.
    async fn environment_target(
        &self,
        env: EnvironmentId,
    ) -> Result<Option<EnvironmentTarget>, CoreError>;
    /// A client for a cluster.
    async fn client(&self, cluster: Uuid) -> Result<kube::Client, CoreError>;
    /// Every cluster that may run workloads (the reconciler visits them).
    async fn clusters(&self) -> Result<Vec<ClusterTarget>, CoreError>;
    /// Where an agent reaches a cluster's API server (Kubernetes-mode
    /// backups run on an agent with a short-lived, per-run token): the
    /// address Kubeify uses, its CA and TLS name — never credentials.
    async fn api_endpoint(&self, cluster: Uuid) -> Result<ApiEndpoint, CoreError> {
        let _ = cluster;
        Err(CoreError::Unavailable(
            "this cluster access cannot hand its API address to agents".into(),
        ))
    }
}

/// A cluster's API server as an agent reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiEndpoint {
    /// `https://host:port`.
    pub url: String,
    /// CA certificates (DER).
    pub ca_der: Vec<Vec<u8>>,
    /// TLS server name when `url` uses an address.
    pub tls_server_name: Option<String>,
}

impl ApiEndpoint {
    /// From a client configuration (its URL, CA and TLS name; the
    /// credentials are not taken).
    #[must_use]
    pub fn of_config(c: &kube::Config) -> Self {
        Self {
            url: c.cluster_url.to_string().trim_end_matches('/').to_owned(),
            ca_der: c.root_cert.clone().unwrap_or_default(),
            tls_server_name: c.tls_server_name.clone(),
        }
    }
}

/// The installed [`ClusterAccess`] (none: every environment is in Docker
/// mode).
#[derive(Debug, Default, Clone)]
pub struct AccessSlot(Arc<RwLock<Option<Arc<dyn ClusterAccess>>>>);

impl AccessSlot {
    /// Installs (or replaces) the implementation.
    pub fn install(&self, access: Arc<dyn ClusterAccess>) {
        if let Ok(mut g) = self.0.write() {
            *g = Some(access);
        }
    }

    /// The implementation, if one is installed.
    #[must_use]
    pub fn get(&self) -> Option<Arc<dyn ClusterAccess>> {
        self.0.read().ok().and_then(|g| g.clone())
    }
}

/// A client error in plain language.
pub fn kube_error(e: &kube::Error) -> CoreError {
    CoreError::Unavailable(format!("Kubernetes API: {e}"))
}
