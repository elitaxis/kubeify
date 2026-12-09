//! Cluster access (Phase 6, clusters half): the one place that turns a
//! cluster ID into a `kube::Client`.
//!
//! ```text
//!  kube_access::client(&state, cluster)          (any module, any instance)
//!    ├─ credentials revision unchanged? → cached client
//!    ├─ decrypt the kubeconfig (instance data key, bound to the cluster ID)
//!    ├─ validate it again (inline material only, no exec/files/proxy)
//!    ├─ resolve the API host; refuse loopback, link-local/metadata and the
//!    │  control plane's internal network unless allowlisted
//!    │  (`deploy.allowed_internal_hosts`)
//!    └─ connect to the checked address, verifying TLS against the original
//!       host name (`tls_server_name`): DNS cannot be rebound in between
//! ```
//!
//! The workloads half uses this through [`ClusterAccessImpl`] (the
//! `crate::k8s::ClusterAccess` contract in `docs/architecture.md`); the
//! clusters half (`crate::clusters`) uses [`client`] directly. Tests get a
//! throwaway k3s in Docker from [`testing`] (feature `test-cluster`).

#[cfg(any(test, feature = "test-cluster"))]
pub mod testing;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use kube::config::{KubeConfigOptions, Kubeconfig};
use kubeify_core::cluster::kubeconfig::{self, Validated};
use kubeify_core::cluster::{self as core_cluster, ClusterId, LoadBalancer};
use kubeify_core::validate::net;
use kubeify_core::{EnvironmentId, Error as CoreError};
use kubeify_db::PgPool;
use kubeify_db::clusters as db;
use uuid::Uuid;

use crate::k8s::access::{ClusterAccess, ClusterTarget, EnvironmentTarget};
use crate::secrets::{Keyring, SecretContext};
use crate::state::AppState;

/// How long connecting to an API server may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Encryption context of a cluster's kubeconfig.
#[must_use]
pub fn kubeconfig_context(cluster: ClusterId) -> SecretContext {
    SecretContext::instance("cluster.kubeconfig").for_object(cluster)
}

/// Where API servers may be.
#[derive(Debug, Clone, Default)]
pub struct AddressPolicy {
    /// `host` or `host:port` entries allowed even on loopback or the
    /// control plane's internal network (`deploy.allowed_internal_hosts`).
    pub allowed: Vec<String>,
    /// Networks refused unless allowlisted: the control plane's internal
    /// Docker network (`agent.mesh.avoid_cidrs`). The mesh itself is
    /// allowed: it is where provisioned clusters' API servers live (D7).
    pub internal: Vec<String>,
}

impl AddressPolicy {
    /// The policy of this control plane.
    #[must_use]
    pub fn of(config: &crate::config::Config) -> Self {
        Self {
            allowed: config.deploy.allowed_internal_hosts.clone(),
            internal: config
                .agent
                .mesh
                .avoid_cidrs
                .iter()
                .map(ToString::to_string)
                .collect(),
        }
    }

    /// Why `ip` is refused for `host:port` (`None`: allowed).
    #[must_use]
    pub fn refusal(&self, host: &str, port: u16, ip: IpAddr) -> Option<&'static str> {
        if net::host_allowed(host, port, &self.allowed)
            || net::host_allowed(&ip.to_string(), port, &self.allowed)
        {
            return None;
        }
        net::refused_reason(ip, &self.internal)
    }
}

/// Why a cluster cannot be reached.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AccessError {
    /// No such (live) cluster.
    #[error("cluster {0} does not exist")]
    NotFound(ClusterId),
    /// The cluster has no credentials yet (still provisioning).
    #[error("the cluster has no credentials yet")]
    NoCredentials,
    /// The stored or uploaded kubeconfig is refused.
    #[error("{field}: {message}")]
    Kubeconfig {
        /// Offending field.
        field: String,
        /// Why.
        message: String,
    },
    /// The API server address is refused.
    #[error("{0}")]
    Address(String),
    /// Building the client failed.
    #[error("cannot build a Kubernetes client: {0}")]
    Client(String),
    /// Decryption or storage failed.
    #[error(transparent)]
    Internal(#[from] Box<dyn std::error::Error + Send + Sync>),
}

impl From<AccessError> for CoreError {
    fn from(e: AccessError) -> Self {
        match e {
            AccessError::NotFound(id) => Self::NotFound {
                kind: "cluster",
                id: id.to_string(),
            },
            AccessError::NoCredentials => {
                Self::PreconditionFailed("the cluster has no credentials yet".into())
            }
            AccessError::Kubeconfig { field, message } => {
                Self::InvalidInput(vec![kubeify_core::FieldError {
                    field: format!("kubeconfig.{field}"),
                    code: "invalid_kubeconfig".into(),
                    message,
                }])
            }
            AccessError::Address(m) => Self::InvalidInput(vec![kubeify_core::FieldError {
                field: "kubeconfig".into(),
                code: "api_server_not_allowed".into(),
                message: m,
            }]),
            AccessError::Client(m) => Self::Unavailable(m),
            AccessError::Internal(e) => Self::Internal(e),
        }
    }
}

/// Validates a kubeconfig (see `kubeify_core::cluster::kubeconfig`).
///
/// # Errors
///
/// [`AccessError::Kubeconfig`] naming the field.
pub fn validate(text: &str, context: Option<&str>) -> Result<Validated, AccessError> {
    kubeconfig::validate(text, context).map_err(|p| AccessError::Kubeconfig {
        field: p.field,
        message: p.message,
    })
}

/// Resolves the API server host and checks every address. Returns the
/// address to connect to.
///
/// # Errors
///
/// [`AccessError::Address`] when the host does not resolve or any address
/// is refused.
pub async fn check_address(
    host: &str,
    port: u16,
    policy: &AddressPolicy,
) -> Result<IpAddr, AccessError> {
    let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| AccessError::Address(format!("resolving {host} timed out")))?
        .map_err(|e| AccessError::Address(format!("cannot resolve {host}: {e}")))?
        .map(|a| a.ip())
        .collect(),
    };
    let first = *addrs
        .first()
        .ok_or_else(|| AccessError::Address(format!("{host} has no addresses")))?;
    for ip in &addrs {
        if let Some(reason) = policy.refusal(host, port, *ip) {
            return Err(AccessError::Address(format!(
                "the API server {host} ({ip}) is {reason}, where Kubeify does not connect; ask \
                 an instance admin to allow private hosts"
            )));
        }
    }
    Ok(first)
}

/// Builds a client from a validated kubeconfig, connecting to `ip` (the
/// checked address of the API host) and verifying TLS against the host
/// name in the kubeconfig.
///
/// # Errors
///
/// [`AccessError::Client`].
pub async fn build_client(v: &Validated, ip: IpAddr) -> Result<kube::Client, AccessError> {
    ensure_crypto_provider();
    let config = config_for(v, ip).await?;
    kube::Client::try_from(config).map_err(|e| AccessError::Client(e.to_string()))
}

/// kube's rustls client uses the process-wide crypto provider; the
/// dependency graph enables both `ring` and `aws-lc-rs`, so none is
/// implied. Kubeify uses `ring` everywhere (explicitly elsewhere); this
/// makes it the default once (a no-op when one is already installed).
pub fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// The client configuration [`build_client`] uses.
///
/// # Errors
///
/// [`AccessError::Client`].
pub async fn config_for(v: &Validated, ip: IpAddr) -> Result<kube::Config, AccessError> {
    let kc = Kubeconfig::from_yaml(&v.normalized)
        .map_err(|e| AccessError::Client(format!("kubeconfig: {e}")))?;
    let mut config = kube::Config::from_custom_kubeconfig(kc, &KubeConfigOptions::default())
        .await
        .map_err(|e| AccessError::Client(e.to_string()))?;
    if v.host.parse::<IpAddr>().is_err() {
        // Pin the checked address; TLS still verifies the name.
        let authority = match ip {
            IpAddr::V4(a) => format!("{a}:{}", v.port),
            IpAddr::V6(a) => format!("[{a}]:{}", v.port),
        };
        let path = config
            .cluster_url
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        config.cluster_url = format!("https://{authority}{path}")
            .parse()
            .map_err(|e: http::uri::InvalidUri| AccessError::Client(e.to_string()))?;
        if config.tls_server_name.is_none() {
            config.tls_server_name = Some(v.host.clone());
        }
    }
    config.proxy_url = None;
    config.root_cert_file = None;
    config.accept_invalid_certs = false;
    config.connect_timeout = Some(CONNECT_TIMEOUT);
    // kube's default policy retries 429/503/504 up to 15 times with up to
    // 1000 s between attempts, blocking the caller for minutes; a refused
    // eviction (PodDisruptionBudget) is a 429 the drain must see. Callers
    // retry at their own level.
    config.default_retry = false;
    Ok(config)
}

/// Validates, checks the address and builds a client in one go (imports,
/// tests).
///
/// # Errors
///
/// Any [`AccessError`].
pub async fn client_from_kubeconfig(
    text: &str,
    context: Option<&str>,
    policy: &AddressPolicy,
) -> Result<(kube::Client, Validated), AccessError> {
    let v = validate(text, context)?;
    let ip = check_address(&v.host, v.port, policy).await?;
    let client = build_client(&v, ip).await?;
    Ok((client, v))
}

type Cache = Mutex<HashMap<ClusterId, (i64, kube::Client)>>;

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drops the cached client of a cluster (credentials changed, deleted).
pub fn invalidate(cluster: ClusterId) {
    if let Ok(mut c) = cache().lock() {
        c.remove(&cluster);
    }
}

/// A client for a cluster, from its stored credentials.
///
/// # Errors
///
/// [`AccessError`] (no such cluster, no credentials, refused address, ...).
pub async fn client_with(
    pool: &PgPool,
    keyring: &Keyring,
    policy: &AddressPolicy,
    cluster: ClusterId,
) -> Result<kube::Client, AccessError> {
    let creds = db::credentials(pool, cluster)
        .await
        .map_err(|e| AccessError::Internal(Box::new(e)))?
        .ok_or(AccessError::NotFound(cluster))?;
    if let Ok(c) = cache().lock()
        && let Some((rev, client)) = c.get(&cluster)
        && *rev == creds.revision
    {
        return Ok(client.clone());
    }
    let sealed = creds.kubeconfig.ok_or(AccessError::NoCredentials)?;
    let text = keyring
        .decrypt_str(&kubeconfig_context(cluster), &sealed)
        .await
        .map_err(|e| AccessError::Internal(Box::new(e)))?;
    let (client, _) = client_from_kubeconfig(text.expose(), None, policy).await?;
    if let Ok(mut c) = cache().lock() {
        c.insert(cluster, (creds.revision, client.clone()));
    }
    Ok(client)
}

/// **The contract**: a `kube::Client` for a cluster, with the admin
/// credentials Kubeify holds for it. Cheap after the first call (cached
/// per credentials revision).
///
/// # Errors
///
/// `404` no such cluster, `412` no credentials yet, `422` refused
/// address, `503` client errors.
pub async fn client(state: &AppState, cluster: ClusterId) -> Result<kube::Client, CoreError> {
    client_with(
        &state.pool,
        &state.keyring,
        &AddressPolicy::of(&state.config),
        cluster,
    )
    .await
    .map_err(Into::into)
}

/// What the workloads half needs to know about a cluster.
#[must_use]
pub fn target_of(c: &db::Cluster) -> ClusterTarget {
    let lb = LoadBalancer::parse(&c.load_balancer).unwrap_or(LoadBalancer::External);
    let lb_available = match lb {
        LoadBalancer::Servicelb | LoadBalancer::Metallb => true,
        // Imported clusters: whether Kubeify's Traefik got an address.
        LoadBalancer::External => c
            .capabilities
            .get("ingress_address")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty()),
    };
    ClusterTarget {
        cluster_id: c.id.as_uuid(),
        // An imported cluster that keeps its own Traefik: its namespace
        // and class (checked at import).
        ingress_namespace: c
            .ingress_namespace
            .clone()
            .unwrap_or_else(|| core_cluster::SYSTEM_NAMESPACE.to_owned()),
        web_entrypoint: core_cluster::WEB_ENTRYPOINT.to_owned(),
        websecure_entrypoint: core_cluster::WEBSECURE_ENTRYPOINT.to_owned(),
        default_storage_class: c.default_storage_class.clone(),
        load_balancer: lb_available,
        // Kubeify's Traefik serves only its class; an imported cluster that
        // kept its own controller (Kubeify's not installed) gets plain
        // routes.
        ingress_class: c.ingress_class.clone().or_else(|| {
            (c.kind == "k3s" || c.addons_state == "installed")
                .then(|| core_cluster::INGRESS_CLASS.to_owned())
        }),
        provisioned: c.kind == "k3s",
        egress_blocked: egress_blocked(c),
    }
}

/// The cluster's pod and Service networks (k3s defaults for provisioned
/// clusters; imported clusters: the ones recorded at import, comma-separated
/// for dual-stack; clusters imported before they were recorded: none).
fn egress_blocked(c: &db::Cluster) -> Vec<String> {
    let k3s = c.kind == "k3s";
    [
        c.cluster_cidr
            .clone()
            .or_else(|| k3s.then(|| core_cluster::k3s::DEFAULT_CLUSTER_CIDR.to_owned())),
        c.service_cidr
            .clone()
            .or_else(|| k3s.then(|| core_cluster::k3s::DEFAULT_SERVICE_CIDR.to_owned())),
    ]
    .into_iter()
    .flatten()
    .flat_map(|v| {
        v.split(',')
            .map(str::trim)
            .filter(|s| s.parse::<ipnet::IpNet>().is_ok())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    })
    .collect()
}

/// Whether workloads may run on a cluster now.
#[must_use]
pub fn runs_workloads(c: &db::Cluster) -> bool {
    c.deleted_at.is_none()
        && c.has_credentials
        && matches!(
            c.status.as_str(),
            "ready" | "degraded" | "unreachable" | "upgrading"
        )
}

/// The [`ClusterAccess`] implementation installed at start-up.
#[derive(Debug, Clone)]
pub struct ClusterAccessImpl {
    pool: PgPool,
    keyring: Keyring,
    policy: AddressPolicy,
}

impl ClusterAccessImpl {
    /// For this control plane.
    #[must_use]
    pub fn new(state: &AppState) -> Self {
        Self {
            pool: state.pool.clone(),
            keyring: state.keyring.clone(),
            policy: AddressPolicy::of(&state.config),
        }
    }

    /// With explicit parts (tests).
    #[must_use]
    pub fn with_parts(pool: PgPool, keyring: Keyring, policy: AddressPolicy) -> Self {
        Self {
            pool,
            keyring,
            policy,
        }
    }
}

#[async_trait]
impl ClusterAccess for ClusterAccessImpl {
    async fn environment_target(
        &self,
        env: EnvironmentId,
    ) -> Result<Option<EnvironmentTarget>, CoreError> {
        let Some((cluster, namespace)) = db::environment_cluster(&self.pool, env).await? else {
            return Ok(None);
        };
        let c = db::get_cluster(&self.pool, cluster)
            .await?
            .filter(|c| c.deleted_at.is_none())
            .ok_or_else(|| CoreError::NotFound {
                kind: "cluster",
                id: cluster.to_string(),
            })?;
        let mut cluster = target_of(&c);
        // Kubeify's mesh: pods never reach the nodes' API server, kubelets
        // or agents there.
        if let Some(m) = kubeify_db::mesh::settings(&self.pool).await? {
            cluster.egress_blocked.extend(m.overlay_cidr);
            if m.provider == "tailscale" {
                cluster.egress_blocked.push("100.64.0.0/10".into());
                cluster.egress_blocked.push("fd7a:115c:a1e0::/48".into());
            }
        }
        Ok(Some(EnvironmentTarget { cluster, namespace }))
    }

    async fn client(&self, cluster: Uuid) -> Result<kube::Client, CoreError> {
        client_with(
            &self.pool,
            &self.keyring,
            &self.policy,
            ClusterId::from_uuid(cluster),
        )
        .await
        .map_err(Into::into)
    }

    async fn clusters(&self) -> Result<Vec<ClusterTarget>, CoreError> {
        Ok(db::list_clusters(&self.pool)
            .await?
            .iter()
            .filter(|c| runs_workloads(c))
            .map(target_of)
            .collect())
    }

    async fn api_endpoint(&self, cluster: Uuid) -> Result<crate::k8s::ApiEndpoint, CoreError> {
        let id = ClusterId::from_uuid(cluster);
        let creds = db::credentials(&self.pool, id)
            .await?
            .ok_or(AccessError::NotFound(id))
            .map_err(CoreError::from)?;
        let sealed = creds
            .kubeconfig
            .ok_or(AccessError::NoCredentials)
            .map_err(CoreError::from)?;
        let text = self
            .keyring
            .decrypt_str(&kubeconfig_context(id), &sealed)
            .await?;
        let v = validate(text.expose(), None)?;
        let ip = check_address(&v.host, v.port, &self.policy).await?;
        // The same pinned address and TLS name the control plane uses.
        let config = config_for(&v, ip).await?;
        Ok(crate::k8s::ApiEndpoint::of_config(&config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn address_policy_refuses_loopback_metadata_and_internal_unless_allowed() {
        let p = AddressPolicy {
            allowed: vec!["127.0.0.1:6550".into()],
            internal: vec!["172.30.0.0/16".into()],
        };
        let e = check_address("127.0.0.1", 6443, &p).await.unwrap_err();
        assert!(e.to_string().contains("loopback"), "{e}");
        assert_eq!(
            check_address("127.0.0.1", 6550, &p).await.unwrap(),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        for (host, frag) in [
            ("169.254.169.254", "link-local"),
            ("168.63.129.16", "metadata"),
            ("fd00:ec2::254", "metadata"),
            ("172.30.1.5", "private network"),
            ("::ffff:127.0.0.1", "loopback"),
            ("0.0.0.0", "non-unicast"),
        ] {
            let e = check_address(host, 6443, &p).await.unwrap_err();
            assert!(e.to_string().contains(frag), "{host}: {e}");
        }
        // The mesh and ordinary private networks are fine.
        for host in ["10.213.128.1", "192.168.1.10", "fd12:3456::1"] {
            assert!(check_address(host, 6443, &p).await.is_ok(), "{host}");
        }
        // A name resolving to loopback is refused too.
        let e = check_address("localhost", 6443, &p).await.unwrap_err();
        assert!(e.to_string().contains("loopback"), "{e}");
    }

    #[tokio::test]
    async fn clients_pin_the_checked_address_and_keep_the_tls_name() {
        let yaml = "apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters:\n- name: k\n  cluster:\n    server: https://api.example.test:6443/prefix\ncontexts:\n- name: c\n  context:\n    cluster: k\n    user: u\nusers:\n- name: u\n  user:\n    token: abc\n";
        let v = validate(yaml, None).unwrap();
        let config = config_for(&v, "10.213.128.9".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            config.cluster_url.to_string(),
            "https://10.213.128.9:6443/prefix"
        );
        assert_eq!(config.tls_server_name.as_deref(), Some("api.example.test"));
        assert!(config.proxy_url.is_none() && !config.accept_invalid_certs);
        assert!(!config.default_retry, "no hidden multi-minute retries");
        build_client(&v, "10.213.128.9".parse().unwrap())
            .await
            .unwrap();
        // IP-literal servers are used as written.
        let lit = validate(&yaml.replace("api.example.test", "10.213.128.1"), None).unwrap();
        let config = config_for(&lit, "10.213.128.1".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            config.cluster_url.to_string(),
            "https://10.213.128.1:6443/prefix"
        );
        assert!(config.tls_server_name.is_none());
        let e = validate(
            &yaml.replace("    token: abc\n", "    exec:\n      command: sh\n"),
            None,
        )
        .unwrap_err();
        let core: CoreError = e.into();
        assert!(matches!(core, CoreError::InvalidInput(_)));
    }
}
