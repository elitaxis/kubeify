//! The renderer: a resource's spec and resolved configuration → the
//! Kubernetes objects that run it. Pure (no I/O), so every option is
//! covered by unit tests; the reconciler applies its output with
//! server-side apply.
//!
//! Two scopes:
//!
//! - [`environment`]: the namespace of an environment and what isolates it
//!   (Pod Security labels, default-deny NetworkPolicies, ResourceQuota,
//!   LimitRange, a token-less ServiceAccount).
//! - [`resource`]: one resource: per *track* (a release running as a
//!   Deployment/StatefulSet — one track normally, two during blue-green
//!   and canary rollouts) its workload, environment and files; per
//!   resource its Services, IngressRoutes and Middlewares, TLS and pull
//!   Secrets, PersistentVolumeClaims, PodDisruptionBudget,
//!   HorizontalPodAutoscaler and CronJobs.
//!
//! Hook Jobs are rendered on demand by [`hook_job`].

use std::collections::BTreeMap;

use k8s_openapi::ByteString;
use k8s_openapi::api::apps::v1::{
    Deployment, DeploymentSpec, DeploymentStrategy, RollingUpdateDeployment, StatefulSet,
    StatefulSetSpec,
};
use k8s_openapi::api::autoscaling::v2::{
    CrossVersionObjectReference, HorizontalPodAutoscaler, HorizontalPodAutoscalerSpec,
    MetricIdentifier, MetricSpec, MetricTarget, PodsMetricSource, ResourceMetricSource,
};
use k8s_openapi::api::batch::v1::{CronJob, CronJobSpec, Job, JobSpec, JobTemplateSpec};
use k8s_openapi::api::core::v1::{
    Capabilities, ConfigMap, ConfigMapEnvSource, ConfigMapVolumeSource, Container, ContainerPort,
    EmptyDirVolumeSource, EnvFromSource, EnvVar, ExecAction, HTTPGetAction, HostPathVolumeSource,
    KeyToPath, LimitRange, LimitRangeItem, LimitRangeSpec, LocalObjectReference, Namespace,
    NodeAffinity, PersistentVolumeClaim, PersistentVolumeClaimSpec,
    PersistentVolumeClaimVolumeSource, PodAffinityTerm, PodAntiAffinity, PodSecurityContext,
    PodSpec, PodTemplateSpec, PreferredSchedulingTerm, Probe as KProbe, ResourceQuota,
    ResourceQuotaSpec, ResourceRequirements, SeccompProfile, Secret, SecretEnvSource,
    SecretVolumeSource, SecurityContext, Service, ServiceAccount, ServicePort, ServiceSpec,
    TCPSocketAction, Toleration as KToleration, TopologySpreadConstraint, Volume, VolumeMount,
    VolumeResourceRequirements, WeightedPodAffinityTerm,
};
use k8s_openapi::api::networking::v1::{
    IPBlock, NetworkPolicy, NetworkPolicyIngressRule, NetworkPolicyPeer, NetworkPolicyPort,
    NetworkPolicySpec,
};
use k8s_openapi::api::policy::v1::{PodDisruptionBudget, PodDisruptionBudgetSpec};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kubeify_core::deploy::kubernetes::{
    Autoscaling, KubernetesSettings, RolloutStrategy, Spread, TolerationOperator,
};
use kubeify_core::deploy::spec::{Probe, ResourceSpec, SecretEnvMode};
use kubeify_core::deploy::{ResourceKind, RuntimePolicy};
use kubeify_core::routing::HttpRoute;
use kubeify_core::routing::model::www_alias;
use kubeify_core::routing::traefik::{host_rule, priority};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::access::ClusterTarget;
use super::labels as l;
use super::policy::psa_levels;
use crate::deploy::snapshot::BundleFile;

/// Name of the ServiceAccount every workload pod uses.
pub const SERVICE_ACCOUNT: &str = "kubeify-workload";
/// Traefik's CRD API group/version.
pub const TRAEFIK_API: &str = "traefik.io/v1alpha1";
/// Where secret variables are mounted with `secret_env: file`.
pub const SECRETS_DIR: &str = "/run/secrets";

/// What kind of object (with its API coordinates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[allow(missing_docs, reason = "Kubernetes kind names")]
pub enum Kind {
    Namespace,
    NetworkPolicy,
    ResourceQuota,
    LimitRange,
    ServiceAccount,
    Secret,
    ConfigMap,
    PersistentVolumeClaim,
    Service,
    Deployment,
    StatefulSet,
    Job,
    CronJob,
    PodDisruptionBudget,
    HorizontalPodAutoscaler,
    Middleware,
    IngressRoute,
}

impl Kind {
    /// Every kind, in apply order (dependencies first).
    pub const ALL: [Self; 17] = [
        Self::Namespace,
        Self::NetworkPolicy,
        Self::ResourceQuota,
        Self::LimitRange,
        Self::ServiceAccount,
        Self::Secret,
        Self::ConfigMap,
        Self::PersistentVolumeClaim,
        Self::Service,
        Self::Deployment,
        Self::StatefulSet,
        Self::Job,
        Self::CronJob,
        Self::PodDisruptionBudget,
        Self::HorizontalPodAutoscaler,
        Self::Middleware,
        Self::IngressRoute,
    ];

    /// Kinds pruned when no longer rendered. Not pruned: the namespace
    /// (environment teardown), Jobs (hooks expire through their TTL) and
    /// PersistentVolumeClaims (data is only removed on request).
    pub const PRUNED: [Self; 14] = [
        Self::NetworkPolicy,
        Self::ResourceQuota,
        Self::LimitRange,
        Self::ServiceAccount,
        Self::Secret,
        Self::ConfigMap,
        Self::Service,
        Self::Deployment,
        Self::StatefulSet,
        Self::CronJob,
        Self::PodDisruptionBudget,
        Self::HorizontalPodAutoscaler,
        Self::Middleware,
        Self::IngressRoute,
    ];

    /// `kind`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "Namespace",
            Self::NetworkPolicy => "NetworkPolicy",
            Self::ResourceQuota => "ResourceQuota",
            Self::LimitRange => "LimitRange",
            Self::ServiceAccount => "ServiceAccount",
            Self::Secret => "Secret",
            Self::ConfigMap => "ConfigMap",
            Self::PersistentVolumeClaim => "PersistentVolumeClaim",
            Self::Service => "Service",
            Self::Deployment => "Deployment",
            Self::StatefulSet => "StatefulSet",
            Self::Job => "Job",
            Self::CronJob => "CronJob",
            Self::PodDisruptionBudget => "PodDisruptionBudget",
            Self::HorizontalPodAutoscaler => "HorizontalPodAutoscaler",
            Self::Middleware => "Middleware",
            Self::IngressRoute => "IngressRoute",
        }
    }

    /// Parses `kind`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// `apiVersion`.
    #[must_use]
    pub const fn api_version(self) -> &'static str {
        match self {
            Self::Namespace
            | Self::ResourceQuota
            | Self::LimitRange
            | Self::ServiceAccount
            | Self::Secret
            | Self::ConfigMap
            | Self::PersistentVolumeClaim
            | Self::Service => "v1",
            Self::NetworkPolicy => "networking.k8s.io/v1",
            Self::Deployment | Self::StatefulSet => "apps/v1",
            Self::Job | Self::CronJob => "batch/v1",
            Self::PodDisruptionBudget => "policy/v1",
            Self::HorizontalPodAutoscaler => "autoscaling/v2",
            Self::Middleware | Self::IngressRoute => TRAEFIK_API,
        }
    }

    /// The API resource (group, version, plural).
    #[must_use]
    pub fn api_resource(self) -> kube::discovery::ApiResource {
        let (group, version) = match self.api_version().split_once('/') {
            Some((g, v)) => (g.to_owned(), v.to_owned()),
            None => (String::new(), self.api_version().to_owned()),
        };
        let plural = match self {
            Self::NetworkPolicy => "networkpolicies".to_owned(),
            Self::HorizontalPodAutoscaler => "horizontalpodautoscalers".to_owned(),
            other => format!("{}s", other.as_str().to_ascii_lowercase()),
        };
        kube::discovery::ApiResource {
            group,
            version,
            api_version: self.api_version().to_owned(),
            kind: self.as_str().to_owned(),
            plural,
        }
    }

    /// Whether objects live in a namespace.
    #[must_use]
    pub const fn namespaced(self) -> bool {
        !matches!(self, Self::Namespace)
    }
}

/// One rendered object.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Object {
    /// Kind.
    pub kind: Kind,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.namespace` (None for the namespace itself).
    pub namespace: Option<String>,
    /// The full object (`apiVersion`, `kind`, `metadata`, …).
    pub body: Value,
    /// Holds secret values (masked in the YAML view).
    pub sensitive: bool,
    /// The name this object had until 1.4.5, when it differs: override
    /// patches saved against that name still find it.
    pub legacy_name: Option<String>,
}

impl Object {
    fn typed<T: Serialize>(kind: Kind, name: &str, ns: Option<&str>, obj: &T) -> Self {
        let mut body = serde_json::to_value(obj).unwrap_or(Value::Null);
        if let Some(m) = body.as_object_mut() {
            m.insert("apiVersion".into(), json!(kind.api_version()));
            m.insert("kind".into(), json!(kind.as_str()));
        }
        Self {
            kind,
            name: name.to_owned(),
            namespace: ns.map(str::to_owned),
            body,
            sensitive: false,
            legacy_name: None,
        }
    }

    fn raw(kind: Kind, meta: &ObjectMeta, spec: Value) -> Self {
        let body = json!({
            "apiVersion": kind.api_version(),
            "kind": kind.as_str(),
            "metadata": meta,
            "spec": spec,
        });
        Self {
            kind,
            name: meta.name.clone().unwrap_or_default(),
            namespace: meta.namespace.clone(),
            body,
            sensitive: false,
            legacy_name: None,
        }
    }

    /// `Kind/name` (stable key of overrides and the YAML view).
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}/{}", self.kind.as_str(), self.name)
    }

    /// `Kind/name` under the name used until 1.4.5 (`None`: unchanged).
    #[must_use]
    pub fn legacy_key(&self) -> Option<String> {
        self.legacy_name
            .as_ref()
            .map(|n| format!("{}/{n}", self.kind.as_str()))
    }

    /// The body with Secret values replaced by `<redacted>`.
    #[must_use]
    pub fn redacted(&self) -> Value {
        let mut b = self.body.clone();
        if self.sensitive {
            for field in ["data", "stringData"] {
                if let Some(Value::Object(m)) = b.get_mut(field) {
                    for v in m.values_mut() {
                        *v = json!("<redacted>");
                    }
                }
            }
        }
        b
    }
}

/// Namespace-wide quota (from the environment's, else the project's,
/// Kubeify quota).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NamespaceQuota {
    /// CPU limits in millicores.
    pub cpu_millicores: Option<i64>,
    /// Memory limits in MiB.
    pub memory_mb: Option<i64>,
    /// Requested storage in MiB.
    pub storage_mb: Option<i64>,
}

/// Input of [`environment`].
#[derive(Debug, Clone)]
pub struct EnvironmentInput<'a> {
    /// Org.
    pub org: Uuid,
    /// Project.
    pub project: Uuid,
    /// Environment.
    pub env: Uuid,
    /// Namespace name.
    pub namespace: &'a str,
    /// The project's effective runtime policy (Pod Security levels).
    pub policy: RuntimePolicy,
    /// Quota.
    pub quota: NamespaceQuota,
    /// The cluster.
    pub cluster: &'a ClusterTarget,
    /// PriorityClasses above the cluster's default priority: pods of the
    /// namespace may not use them (a quota of zero pods), so no workload
    /// preempts other tenants' pods or the cluster's own.
    pub blocked_priority_classes: &'a [String],
}

/// PriorityClasses every cluster has that tenants must never use.
pub const SYSTEM_PRIORITY_CLASSES: [&str; 2] = ["system-cluster-critical", "system-node-critical"];

/// Name of the namespace quota that blocks high PriorityClasses.
pub const PRIORITY_QUOTA: &str = "kubeify-priority";

fn meta(name: &str, ns: Option<&str>, labels: &BTreeMap<String, String>) -> ObjectMeta {
    ObjectMeta {
        name: Some(name.to_owned()),
        namespace: ns.map(str::to_owned),
        labels: Some(labels.clone()),
        ..ObjectMeta::default()
    }
}

/// Metadata of an IngressRoute: the cluster Traefik's ingress class as
/// `kubernetes.io/ingress.class`, so only Kubeify's Traefik serves it (a
/// cluster's own Traefik without that class skips it).
fn route_meta(
    name: &str,
    ns: Option<&str>,
    labels: &BTreeMap<String, String>,
    cluster: &ClusterTarget,
) -> ObjectMeta {
    let mut m = meta(name, ns, labels);
    if let Some(class) = &cluster.ingress_class {
        m.annotations = Some(
            [(
                kubeify_core::cluster::INGRESS_CLASS_ANNOTATION.to_owned(),
                class.clone(),
            )]
            .into_iter()
            .collect(),
        );
    }
    m
}

fn q(s: String) -> Quantity {
    Quantity(s)
}

/// Kubernetes' headroom over Kubeify's quotas (rolling surges and
/// blue-green run old and new pods side by side; Kubeify itself enforces
/// the exact quota before every deploy).
pub const QUOTA_HEADROOM: i64 = 2;

/// The objects of an environment's namespace.
#[must_use]
pub fn environment(i: &EnvironmentInput<'_>) -> Vec<Object> {
    let labels = l::environment(i.org, i.project, i.env);
    let ns = Some(i.namespace);
    let mut out = Vec::new();
    let (enforce, warn) = psa_levels(&i.policy);
    let mut ns_labels = labels.clone();
    for (k, v) in [
        ("pod-security.kubernetes.io/enforce", enforce),
        ("pod-security.kubernetes.io/enforce-version", "latest"),
        ("pod-security.kubernetes.io/warn", warn),
        ("pod-security.kubernetes.io/warn-version", "latest"),
        ("pod-security.kubernetes.io/audit", warn),
        ("pod-security.kubernetes.io/audit-version", "latest"),
    ] {
        ns_labels.insert(k.into(), v.into());
    }
    out.push(Object::typed(
        Kind::Namespace,
        i.namespace,
        None,
        &Namespace {
            metadata: meta(i.namespace, None, &ns_labels),
            ..Namespace::default()
        },
    ));
    let all_pods = LabelSelector::default();
    let policy = |name: &str, rules: Option<Vec<NetworkPolicyIngressRule>>| {
        Object::typed(
            Kind::NetworkPolicy,
            name,
            ns,
            &NetworkPolicy {
                metadata: meta(name, ns, &labels),
                spec: Some(NetworkPolicySpec {
                    pod_selector: Some(all_pods.clone()),
                    policy_types: Some(vec!["Ingress".into()]),
                    ingress: rules,
                    ..NetworkPolicySpec::default()
                }),
            },
        )
    };
    // Deny every inbound connection by default ...
    out.push(policy("kubeify-default-deny", None));
    // ... but allow pods of the same environment ...
    out.push(policy(
        "kubeify-allow-same-namespace",
        Some(vec![NetworkPolicyIngressRule {
            from: Some(vec![NetworkPolicyPeer {
                pod_selector: Some(LabelSelector::default()),
                ..NetworkPolicyPeer::default()
            }]),
            ports: None,
        }]),
    ));
    // ... and the cluster's ingress controller.
    out.push(policy(
        "kubeify-allow-ingress",
        Some(vec![NetworkPolicyIngressRule {
            from: Some(vec![NetworkPolicyPeer {
                namespace_selector: Some(LabelSelector {
                    match_labels: Some(
                        [(
                            "kubernetes.io/metadata.name".to_owned(),
                            i.cluster.ingress_namespace.clone(),
                        )]
                        .into_iter()
                        .collect(),
                    ),
                    ..LabelSelector::default()
                }),
                ..NetworkPolicyPeer::default()
            }]),
            ports: None,
        }]),
    ));
    out.push(egress_policy(&labels, ns, i.cluster));
    let mut hard = BTreeMap::new();
    if let Some(c) = i.quota.cpu_millicores {
        hard.insert(
            "limits.cpu".to_owned(),
            q(format!("{}m", c * QUOTA_HEADROOM)),
        );
    }
    if let Some(m) = i.quota.memory_mb {
        hard.insert(
            "limits.memory".to_owned(),
            q(format!("{}Mi", m * QUOTA_HEADROOM)),
        );
    }
    if let Some(s) = i.quota.storage_mb {
        hard.insert("requests.storage".to_owned(), q(format!("{s}Mi")));
    }
    if !hard.is_empty() {
        out.push(Object::typed(
            Kind::ResourceQuota,
            "kubeify-quota",
            ns,
            &ResourceQuota {
                metadata: meta("kubeify-quota", ns, &labels),
                spec: Some(ResourceQuotaSpec {
                    hard: Some(hard),
                    ..ResourceQuotaSpec::default()
                }),
                ..ResourceQuota::default()
            },
        ));
    }
    // No pod may run with a PriorityClass above the cluster's default
    // (preemption of other tenants' pods), whatever produced the pod.
    if !i.blocked_priority_classes.is_empty() {
        out.push(Object::typed(
            Kind::ResourceQuota,
            PRIORITY_QUOTA,
            ns,
            &ResourceQuota {
                metadata: meta(PRIORITY_QUOTA, ns, &labels),
                spec: Some(ResourceQuotaSpec {
                    hard: Some([("pods".to_owned(), q("0".into()))].into_iter().collect()),
                    scope_selector: Some(k8s_openapi::api::core::v1::ScopeSelector {
                        match_expressions: Some(vec![
                            k8s_openapi::api::core::v1::ScopedResourceSelectorRequirement {
                                scope_name: "PriorityClass".into(),
                                operator: "In".into(),
                                values: Some(i.blocked_priority_classes.to_vec()),
                            },
                        ]),
                    }),
                    ..ResourceQuotaSpec::default()
                }),
                ..ResourceQuota::default()
            },
        ));
    }
    // With a CPU or memory quota every container needs limits; Kubeify's
    // workloads set them, the LimitRange covers anything else.
    if i.quota.cpu_millicores.is_some() || i.quota.memory_mb.is_some() {
        let mut default = BTreeMap::new();
        let mut request = BTreeMap::new();
        if i.quota.cpu_millicores.is_some() {
            default.insert("cpu".to_owned(), q("500m".into()));
            request.insert("cpu".to_owned(), q("50m".into()));
        }
        if i.quota.memory_mb.is_some() {
            default.insert("memory".to_owned(), q("512Mi".into()));
            request.insert("memory".to_owned(), q("64Mi".into()));
        }
        out.push(Object::typed(
            Kind::LimitRange,
            "kubeify-limits",
            ns,
            &LimitRange {
                metadata: meta("kubeify-limits", ns, &labels),
                spec: Some(LimitRangeSpec {
                    limits: vec![LimitRangeItem {
                        type_: "Container".into(),
                        default: Some(default),
                        default_request: Some(request),
                        ..LimitRangeItem::default()
                    }],
                }),
            },
        ));
    }
    out.push(Object::typed(
        Kind::ServiceAccount,
        SERVICE_ACCOUNT,
        ns,
        &ServiceAccount {
            metadata: meta(SERVICE_ACCOUNT, ns, &labels),
            automount_service_account_token: Some(false),
            ..ServiceAccount::default()
        },
    ));
    out
}

/// Name of the namespace's egress NetworkPolicy.
pub const EGRESS_POLICY: &str = "kubeify-egress";

/// Destinations no tenant pod may reach, whatever the cluster: cloud
/// instance metadata and link-local addresses.
pub const EGRESS_ALWAYS_BLOCKED: [&str; 6] = [
    "169.254.0.0/16",
    "100.100.100.200/32",
    "168.63.129.16/32",
    "fe80::/10",
    "fd00:ec2::254/128",
    "fd20:ce::/48",
];

/// The namespace's egress policy: pods may open connections to pods of
/// their own namespace, to the cluster DNS (`kube-system`, `k8s-app:
/// kube-dns`, port 53) and to anywhere else **except** the cluster's pod and
/// Service networks (so other namespaces — other tenants, Longhorn's API,
/// the ingress controller's pods), Kubeify's mesh (the nodes' API server,
/// kubelets and agents) and cloud metadata ([`EGRESS_ALWAYS_BLOCKED`]).
/// LAN and VPC addresses stay reachable, Docker's address pools included:
/// pods and Docker-mode workloads on one node are kept apart by the host
/// firewall, not by this policy.
fn egress_policy(labels: &BTreeMap<String, String>, ns: Option<&str>, c: &ClusterTarget) -> Object {
    let (mut v4, mut v6): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for cidr in EGRESS_ALWAYS_BLOCKED
        .iter()
        .map(|s| (*s).to_owned())
        .chain(c.egress_blocked.iter().cloned())
    {
        match cidr.parse::<ipnet::IpNet>() {
            Ok(ipnet::IpNet::V4(n)) if n.prefix_len() > 0 => v4.push(n.trunc().to_string()),
            Ok(ipnet::IpNet::V6(n)) if n.prefix_len() > 0 => v6.push(n.trunc().to_string()),
            _ => {}
        }
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    let body = json!({
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": EGRESS_POLICY, "namespace": ns, "labels": labels},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Egress"],
            "egress": [
                {"to": [{"podSelector": {}}]},
                {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                         "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
                 "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
                {"to": [
                    {"ipBlock": {"cidr": "0.0.0.0/0", "except": v4}},
                    {"ipBlock": {"cidr": "::/0", "except": v6}},
                ]},
            ],
        },
    });
    Object {
        kind: Kind::NetworkPolicy,
        name: EGRESS_POLICY.to_owned(),
        namespace: ns.map(str::to_owned),
        body,
        sensitive: false,
        legacy_name: None,
    }
}

/// One release's configuration (from its sealed snapshot).
#[derive(Debug, Clone, Copy)]
pub struct Release<'a> {
    /// The release (deployment ID).
    pub release_id: Uuid,
    /// Its spec.
    pub spec: &'a ResourceSpec,
    /// Pinned image.
    pub image: &'a str,
    /// Runtime environment.
    pub env: &'a BTreeMap<String, String>,
    /// Names in `env` that are secret.
    pub secret_env: &'a [String],
    /// File mounts.
    pub files: &'a [BundleFile],
}

/// A release running as one workload.
#[derive(Debug, Clone)]
pub struct Track<'a> {
    /// Workload name (`<slug>`, `<slug>-blue`, `<slug>-canary`, …).
    pub workload: String,
    /// The release.
    pub release: Release<'a>,
    /// Replicas (`None`: left to the HorizontalPodAutoscaler).
    pub replicas: Option<u32>,
    /// Extra pod labels (color, track).
    pub labels: BTreeMap<String, String>,
}

/// A `volume` resource mounted with `shared: true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedVolume {
    /// The volume resource.
    pub resource_id: Uuid,
    /// Its slug.
    pub slug: String,
    /// Declared size.
    pub storage_mb: Option<u32>,
    /// Its settings (storage class, access mode).
    pub kubernetes: KubernetesSettings,
}

/// A certificate served for some of the resource's domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    /// Certificate ID (names the Secret).
    pub certificate_id: Uuid,
    /// Names it covers (`*.base` included).
    pub names: Vec<String>,
    /// Chain PEM.
    pub chain_pem: String,
    /// Key PEM.
    pub key_pem: String,
}

/// A registry login for image pulls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullAuth {
    /// Registry host.
    pub server: String,
    /// User.
    pub username: String,
    /// Password or token.
    pub password: String,
}

/// A scheduled job of the resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    /// ID.
    pub id: Uuid,
    /// Slug.
    pub slug: String,
    /// Five-field cron expression.
    pub schedule: String,
    /// IANA time zone.
    pub timezone: String,
    /// Program and arguments.
    pub command: Vec<String>,
    /// `forbid` / `allow` / `replace`.
    pub concurrency: String,
    /// Timeout.
    pub timeout_seconds: u32,
    /// Missed-run deadline.
    pub starting_deadline_seconds: u32,
    /// Enabled.
    pub enabled: bool,
}

/// Input of [`resource`].
#[derive(Debug, Clone)]
pub struct ResourceInput<'a> {
    /// Org.
    pub org: Uuid,
    /// Project.
    pub project: Uuid,
    /// Environment.
    pub env: Uuid,
    /// Resource.
    pub resource: Uuid,
    /// Slug.
    pub slug: &'a str,
    /// Kind.
    pub kind: ResourceKind,
    /// Namespace.
    pub namespace: &'a str,
    /// Runtime policy for this resource (per kind).
    pub policy: RuntimePolicy,
    /// The workloads (first: the one the main Service selects).
    pub tracks: Vec<Track<'a>>,
    /// Traffic split between Services for HTTP routes (`(service,
    /// weight)`); empty = all to the main Service.
    pub weights: Vec<(String, u32)>,
    /// Domains.
    pub routes: &'a [HttpRoute],
    /// Named middlewares the domains use (decision n61), by key.
    pub middlewares: &'a BTreeMap<String, kubeify_core::routing::MiddlewareConfig>,
    /// Certificates for them.
    pub tls: &'a [Tls],
    /// Shared volumes mounted.
    pub shared_volumes: &'a [SharedVolume],
    /// Registry logins for pulls.
    pub pull: &'a [PullAuth],
    /// Cron jobs.
    pub crons: &'a [Cron],
    /// Changed by "restart" (rolls the pods without a config change).
    pub restart_nonce: Option<&'a str>,
    /// The cluster.
    pub cluster: &'a ClusterTarget,
}

impl ResourceInput<'_> {
    fn labels(&self) -> BTreeMap<String, String> {
        l::resource(self.org, self.project, self.env, self.resource, self.slug)
    }

    fn ns(&self) -> Option<&str> {
        Some(self.namespace)
    }

    fn primary(&self) -> Option<&Track<'_>> {
        self.tracks.first()
    }
}

fn hash_parts(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    hex::encode(&h.finalize()[..8])
}

/// Names of a track's configuration objects.
#[must_use]
pub fn config_names(workload: &str) -> [String; 4] {
    [
        format!("{workload}-env"),
        format!("{workload}-secret-env"),
        format!("{workload}-files"),
        format!("{workload}-secret-files"),
    ]
}

/// The container port name (`p80`, `p53u`).
fn port_name(port: u16, protocol: &str) -> String {
    if protocol == "udp" {
        format!("p{port}u")
    } else {
        format!("p{port}")
    }
}

fn kube_protocol(p: &str) -> String {
    if p == "udp" { "UDP" } else { "TCP" }.to_owned()
}

fn probe(h: &kubeify_core::deploy::spec::HealthCheck, failure: u32) -> KProbe {
    let mut p = KProbe {
        period_seconds: Some(i32::try_from(h.interval_seconds).unwrap_or(5)),
        timeout_seconds: Some(i32::try_from(h.timeout_seconds).unwrap_or(3)),
        failure_threshold: Some(i32::try_from(failure.max(1)).unwrap_or(3)),
        success_threshold: Some(1),
        ..KProbe::default()
    };
    match &h.probe {
        Probe::Http { port, path } => {
            p.http_get = Some(HTTPGetAction {
                path: Some(path.clone()),
                port: IntOrString::Int(i32::from(*port)),
                ..HTTPGetAction::default()
            });
        }
        Probe::Tcp { port } => {
            p.tcp_socket = Some(TCPSocketAction {
                port: IntOrString::Int(i32::from(*port)),
                ..TCPSocketAction::default()
            });
        }
        Probe::Command { command } => {
            p.exec = Some(ExecAction {
                command: Some(command.clone()),
            });
        }
    }
    p
}

/// Parses `uid[:gid]` (numeric only).
fn numeric_user(u: &str) -> Option<(i64, Option<i64>)> {
    let (uid, gid) = match u.split_once(':') {
        Some((a, b)) => (a, Some(b)),
        None => (u, None),
    };
    let uid = uid.parse::<i64>().ok()?;
    let gid = match gid {
        Some(g) => Some(g.parse::<i64>().ok()?),
        None => None,
    };
    Some((uid, gid))
}

/// Builds the configuration objects and pod template of one track.
struct Built {
    objects: Vec<Object>,
    template: PodTemplateSpec,
}

fn file_key(i: usize) -> String {
    format!("f{i}")
}

fn pod_template(
    i: &ResourceInput<'_>,
    t: &Track<'_>,
    objects: &mut Vec<Object>,
) -> PodTemplateSpec {
    let spec = t.release.spec;
    let k = &spec.kubernetes;
    let ns = i.ns();
    let mut labels = i.labels();
    labels.insert(l::WORKLOAD.into(), t.workload.clone());
    let [env_cm, env_secret, files_cm, files_secret] = config_names(&t.workload);
    let mut obj_labels = labels.clone();
    obj_labels.extend(t.labels.clone());

    // Environment: plain values in a ConfigMap, secret ones in a Secret.
    let mut plain = BTreeMap::new();
    let mut secret = BTreeMap::new();
    for (name, value) in t.release.env {
        if t.release.secret_env.contains(name) {
            secret.insert(name.clone(), ByteString(value.clone().into_bytes()));
        } else {
            plain.insert(name.clone(), value.clone());
        }
    }
    let mut env_from = Vec::new();
    let mut env = Vec::new();
    let mut volumes = Vec::new();
    let mut mounts = Vec::new();
    if !plain.is_empty() {
        objects.push(Object::typed(
            Kind::ConfigMap,
            &env_cm,
            ns,
            &ConfigMap {
                metadata: meta(&env_cm, ns, &obj_labels),
                data: Some(plain.clone()),
                ..ConfigMap::default()
            },
        ));
        env_from.push(EnvFromSource {
            config_map_ref: Some(ConfigMapEnvSource {
                name: env_cm.clone(),
                optional: Some(false),
            }),
            ..EnvFromSource::default()
        });
    }
    if !secret.is_empty() {
        let mut o = Object::typed(
            Kind::Secret,
            &env_secret,
            ns,
            &Secret {
                metadata: meta(&env_secret, ns, &obj_labels),
                data: Some(secret.clone()),
                type_: Some("Opaque".into()),
                ..Secret::default()
            },
        );
        o.sensitive = true;
        objects.push(o);
        match spec.secret_env {
            SecretEnvMode::Env => env_from.push(EnvFromSource {
                secret_ref: Some(SecretEnvSource {
                    name: env_secret.clone(),
                    optional: Some(false),
                }),
                ..EnvFromSource::default()
            }),
            SecretEnvMode::File => {
                volumes.push(Volume {
                    name: "secret-env".into(),
                    secret: Some(SecretVolumeSource {
                        secret_name: Some(env_secret.clone()),
                        default_mode: Some(0o400),
                        ..SecretVolumeSource::default()
                    }),
                    ..Volume::default()
                });
                mounts.push(VolumeMount {
                    name: "secret-env".into(),
                    mount_path: SECRETS_DIR.into(),
                    read_only: Some(true),
                    ..VolumeMount::default()
                });
                for name in secret.keys() {
                    env.push(EnvVar {
                        name: format!("{name}_FILE"),
                        value: Some(format!("{SECRETS_DIR}/{name}")),
                        ..EnvVar::default()
                    });
                }
            }
        }
    }
    // Files: one key per file, mounted with subPath at its path.
    let mut plain_files = BTreeMap::new();
    let mut secret_files = BTreeMap::new();
    let mut plain_items = Vec::new();
    let mut secret_items = Vec::new();
    for (n, f) in t.release.files.iter().enumerate() {
        let key = file_key(n);
        let item = KeyToPath {
            key: key.clone(),
            path: key.clone(),
            mode: Some(i32::try_from(f.mode & 0o777).unwrap_or(0o444)),
        };
        let (vol, store, items) = if f.secret {
            ("secret-files", &mut secret_files, &mut secret_items)
        } else {
            ("files", &mut plain_files, &mut plain_items)
        };
        store.insert(key.clone(), ByteString(f.content.clone()));
        items.push(item);
        mounts.push(VolumeMount {
            name: vol.into(),
            mount_path: f.path.clone(),
            sub_path: Some(key),
            read_only: Some(true),
            ..VolumeMount::default()
        });
    }
    if !plain_files.is_empty() {
        objects.push(Object::typed(
            Kind::ConfigMap,
            &files_cm,
            ns,
            &ConfigMap {
                metadata: meta(&files_cm, ns, &obj_labels),
                binary_data: Some(plain_files.clone()),
                ..ConfigMap::default()
            },
        ));
        volumes.push(Volume {
            name: "files".into(),
            config_map: Some(ConfigMapVolumeSource {
                name: files_cm.clone(),
                items: Some(plain_items),
                ..ConfigMapVolumeSource::default()
            }),
            ..Volume::default()
        });
    }
    if !secret_files.is_empty() {
        let mut o = Object::typed(
            Kind::Secret,
            &files_secret,
            ns,
            &Secret {
                metadata: meta(&files_secret, ns, &obj_labels),
                data: Some(secret_files.clone()),
                type_: Some("Opaque".into()),
                ..Secret::default()
            },
        );
        o.sensitive = true;
        objects.push(o);
        volumes.push(Volume {
            name: "secret-files".into(),
            secret: Some(SecretVolumeSource {
                secret_name: Some(files_secret.clone()),
                items: Some(secret_items),
                ..SecretVolumeSource::default()
            }),
            ..Volume::default()
        });
    }
    // Volumes.
    for v in &spec.volumes {
        let claim = if v.shared {
            l::shared_claim(&v.name)
        } else {
            l::private_claim(i.slug, &v.name)
        };
        let vname = format!("v-{}", v.name);
        if !volumes.iter().any(|x: &Volume| x.name == vname) {
            volumes.push(Volume {
                name: vname.clone(),
                persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
                    claim_name: claim,
                    read_only: None,
                }),
                ..Volume::default()
            });
        }
        mounts.push(VolumeMount {
            name: vname,
            mount_path: v.path.clone(),
            read_only: Some(v.read_only),
            ..VolumeMount::default()
        });
    }
    for (n, m) in spec.host_mounts.iter().enumerate() {
        let vname = format!("host-{n}");
        volumes.push(Volume {
            name: vname.clone(),
            host_path: Some(HostPathVolumeSource {
                path: m.host_path.clone(),
                type_: None,
            }),
            ..Volume::default()
        });
        mounts.push(VolumeMount {
            name: vname,
            mount_path: m.path.clone(),
            read_only: Some(m.read_only),
            ..VolumeMount::default()
        });
    }
    if k.read_only_root_filesystem && !spec.volumes.iter().any(|v| v.path == "/tmp") {
        volumes.push(Volume {
            name: "tmp".into(),
            empty_dir: Some(EmptyDirVolumeSource {
                medium: Some("Memory".into()),
                size_limit: Some(q("64Mi".into())),
            }),
            ..Volume::default()
        });
        mounts.push(VolumeMount {
            name: "tmp".into(),
            mount_path: "/tmp".into(),
            ..VolumeMount::default()
        });
    }
    // Pods restart when what they mount changes.
    let mut parts: Vec<Vec<u8>> = vec![t.release.release_id.as_bytes().to_vec()];
    for (k2, v) in &plain {
        parts.push(k2.as_bytes().to_vec());
        parts.push(v.as_bytes().to_vec());
    }
    for (k2, v) in &secret {
        parts.push(k2.as_bytes().to_vec());
        parts.push(v.0.clone());
    }
    for f in t.release.files {
        parts.push(f.path.as_bytes().to_vec());
        parts.push(f.content.clone());
        parts.push(f.mode.to_be_bytes().to_vec());
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let config_hash = hash_parts(&refs);

    // Security context from the runtime policy.
    let restricted = i.policy.block_root_user;
    let user = spec.user.as_deref().and_then(numeric_user);
    let pod_sc = PodSecurityContext {
        run_as_non_root: restricted.then_some(true),
        run_as_user: user.map(|u| u.0),
        run_as_group: user.and_then(|u| u.1),
        seccomp_profile: Some(SeccompProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        }),
        ..PodSecurityContext::default()
    };
    let privileged = spec.privileged && !i.policy.block_privileged;
    let sc = SecurityContext {
        privileged: privileged.then_some(true),
        allow_privilege_escalation: Some(privileged),
        read_only_root_filesystem: k.read_only_root_filesystem.then_some(true),
        capabilities: restricted.then(|| Capabilities {
            drop: Some(vec!["ALL".into()]),
            add: None,
        }),
        ..SecurityContext::default()
    };
    let mut limits = BTreeMap::new();
    if let Some(c) = spec.limits.cpu_millicores {
        limits.insert("cpu".to_owned(), q(format!("{c}m")));
    }
    if let Some(m) = spec.limits.memory_mb {
        limits.insert("memory".to_owned(), q(format!("{m}Mi")));
    }
    let resources = (!limits.is_empty()).then(|| ResourceRequirements {
        limits: Some(limits.clone()),
        requests: Some(limits.clone()),
        ..ResourceRequirements::default()
    });
    let ports: Vec<ContainerPort> = spec
        .ports
        .iter()
        .map(|p| ContainerPort {
            container_port: i32::from(p.container_port),
            name: Some(port_name(p.container_port, &p.protocol)),
            protocol: Some(kube_protocol(&p.protocol)),
            ..ContainerPort::default()
        })
        .collect();
    let (readiness, liveness, startup) = match &spec.health_check {
        Some(h) => {
            let startup = (h.start_period_seconds > 0).then(|| {
                let extra = h.start_period_seconds.div_ceil(h.interval_seconds.max(1));
                probe(h, extra + h.retries)
            });
            (
                Some(probe(h, h.retries)),
                Some(probe(h, h.retries)),
                startup,
            )
        }
        None => (None, None, None),
    };
    let container = Container {
        name: "app".into(),
        image: Some(t.release.image.to_owned()),
        image_pull_policy: Some("IfNotPresent".into()),
        command: spec.entrypoint.clone(),
        args: spec.command.clone(),
        working_dir: spec.working_dir.clone(),
        env: (!env.is_empty()).then_some(env),
        env_from: (!env_from.is_empty()).then_some(env_from),
        ports: (!ports.is_empty()).then_some(ports),
        resources,
        readiness_probe: readiness,
        liveness_probe: liveness,
        startup_probe: startup,
        security_context: Some(sc),
        volume_mounts: (!mounts.is_empty()).then_some(mounts),
        ..Container::default()
    };
    let mut annotations = BTreeMap::new();
    annotations.insert(l::A_RELEASE.to_owned(), t.release.release_id.to_string());
    annotations.insert(l::A_CONFIG_HASH.to_owned(), config_hash);
    if let Some(n) = i.restart_nonce {
        annotations.insert("kubeify.dev/restarted-at".to_owned(), n.to_owned());
    }
    let mut pod_labels = labels.clone();
    pod_labels.extend(t.labels.clone());
    let pull_secrets = (!i.pull.is_empty()).then(|| {
        vec![LocalObjectReference {
            name: format!("{}-pull", i.slug),
        }]
    });
    PodTemplateSpec {
        metadata: Some(ObjectMeta {
            labels: Some(pod_labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        }),
        spec: Some(PodSpec {
            containers: vec![container],
            volumes: (!volumes.is_empty()).then_some(volumes),
            service_account_name: Some(SERVICE_ACCOUNT.into()),
            automount_service_account_token: Some(k.service_account_token),
            security_context: Some(pod_sc),
            host_network: (spec.host_network && !i.policy.block_host_network).then_some(true),
            termination_grace_period_seconds: Some(i64::from(spec.stop_grace_seconds)),
            image_pull_secrets: pull_secrets,
            enable_service_links: Some(false),
            ..PodSpec::default()
        }),
    }
}

fn scheduling(i: &ResourceInput<'_>, t: &Track<'_>, pod: &mut PodSpec) {
    let s = &t.release.spec.kubernetes.scheduling;
    if !s.node_selector.is_empty() {
        pod.node_selector = Some(s.node_selector.clone());
    }
    let mut affinity = k8s_openapi::api::core::v1::Affinity::default();
    if !s.preferred_node_labels.is_empty() {
        affinity.node_affinity = Some(NodeAffinity {
            preferred_during_scheduling_ignored_during_execution: Some(
                s.preferred_node_labels
                    .iter()
                    .map(|(k, v)| PreferredSchedulingTerm {
                        weight: 50,
                        preference: k8s_openapi::api::core::v1::NodeSelectorTerm {
                            match_expressions: Some(vec![
                                k8s_openapi::api::core::v1::NodeSelectorRequirement {
                                    key: k.clone(),
                                    operator: "In".into(),
                                    values: Some(vec![v.clone()]),
                                },
                            ]),
                            match_fields: None,
                        },
                    })
                    .collect(),
            ),
            ..NodeAffinity::default()
        });
    }
    let selector = LabelSelector {
        match_labels: Some(
            [
                (l::RESOURCE.to_owned(), i.resource.to_string()),
                (l::WORKLOAD.to_owned(), t.workload.clone()),
            ]
            .into_iter()
            .collect(),
        ),
        ..LabelSelector::default()
    };
    let term = PodAffinityTerm {
        label_selector: Some(selector.clone()),
        topology_key: "kubernetes.io/hostname".into(),
        ..PodAffinityTerm::default()
    };
    match s.spread {
        Spread::Preferred => {
            affinity.pod_anti_affinity = Some(PodAntiAffinity {
                preferred_during_scheduling_ignored_during_execution: Some(vec![
                    WeightedPodAffinityTerm {
                        weight: 100,
                        pod_affinity_term: term,
                    },
                ]),
                ..PodAntiAffinity::default()
            });
        }
        Spread::Required => {
            affinity.pod_anti_affinity = Some(PodAntiAffinity {
                required_during_scheduling_ignored_during_execution: Some(vec![term]),
                ..PodAntiAffinity::default()
            });
        }
        Spread::None => {}
    }
    if affinity.node_affinity.is_some() || affinity.pod_anti_affinity.is_some() {
        pod.affinity = Some(affinity);
    }
    if s.zone_spread {
        pod.topology_spread_constraints = Some(vec![TopologySpreadConstraint {
            max_skew: 1,
            topology_key: "topology.kubernetes.io/zone".into(),
            when_unsatisfiable: "ScheduleAnyway".into(),
            label_selector: Some(selector),
            ..TopologySpreadConstraint::default()
        }]);
    }
    if !s.tolerations.is_empty() {
        pod.tolerations = Some(
            s.tolerations
                .iter()
                .map(|t| KToleration {
                    key: (!t.key.is_empty()).then(|| t.key.clone()),
                    operator: Some(
                        match t.operator {
                            TolerationOperator::Equal => "Equal",
                            TolerationOperator::Exists => "Exists",
                        }
                        .into(),
                    ),
                    value: (!t.value.is_empty()).then(|| t.value.clone()),
                    effect: t.effect.map(|e| e.as_kube().to_owned()),
                    toleration_seconds: t.toleration_seconds.map(i64::from),
                })
                .collect(),
        );
    }
}

fn build_track(i: &ResourceInput<'_>, t: &Track<'_>) -> Built {
    let mut objects = Vec::new();
    let mut template = pod_template(i, t, &mut objects);
    if let Some(pod) = template.spec.as_mut() {
        scheduling(i, t, pod);
    }
    Built { objects, template }
}

fn workload_selector(i: &ResourceInput<'_>, workload: &str) -> LabelSelector {
    LabelSelector {
        match_labels: Some(
            [
                (l::RESOURCE.to_owned(), i.resource.to_string()),
                (l::WORKLOAD.to_owned(), workload.to_owned()),
            ]
            .into_iter()
            .collect(),
        ),
        ..LabelSelector::default()
    }
}

fn percent(p: u32) -> IntOrString {
    IntOrString::String(format!("{p}%"))
}

/// The resource's objects.
#[must_use]
pub fn resource(i: &ResourceInput<'_>) -> Vec<Object> {
    let ns = i.ns();
    let labels = i.labels();
    let mut out = Vec::new();
    let Some(primary) = i.primary() else {
        return out;
    };
    let spec = primary.release.spec;
    let k = &spec.kubernetes;

    // Workloads.
    for t in &i.tracks {
        let built = build_track(i, t);
        out.extend(built.objects);
        let mut wl_labels = labels.clone();
        wl_labels.insert(l::WORKLOAD.into(), t.workload.clone());
        wl_labels.extend(t.labels.clone());
        let mut m = meta(&t.workload, ns, &wl_labels);
        m.annotations = Some(
            [(l::A_RELEASE.to_owned(), t.release.release_id.to_string())]
                .into_iter()
                .collect(),
        );
        let replicas = t.replicas.map(|r| i32::try_from(r).unwrap_or(1));
        if i.kind == ResourceKind::Database {
            out.push(Object::typed(
                Kind::StatefulSet,
                &t.workload,
                ns,
                &StatefulSet {
                    metadata: m,
                    spec: Some(StatefulSetSpec {
                        replicas,
                        selector: workload_selector(i, &t.workload),
                        service_name: Some(i.slug.to_owned()),
                        template: built.template,
                        revision_history_limit: Some(3),
                        ..StatefulSetSpec::default()
                    }),
                    ..StatefulSet::default()
                },
            ));
        } else {
            let (surge, unavailable) = match &t.release.spec.kubernetes.rollout {
                RolloutStrategy::Rolling {
                    max_surge_percent,
                    max_unavailable_percent,
                } => (*max_surge_percent, *max_unavailable_percent),
                _ => (25, 0),
            };
            out.push(Object::typed(
                Kind::Deployment,
                &t.workload,
                ns,
                &Deployment {
                    metadata: m,
                    spec: Some(DeploymentSpec {
                        replicas,
                        selector: workload_selector(i, &t.workload),
                        template: built.template,
                        strategy: Some(DeploymentStrategy {
                            type_: Some("RollingUpdate".into()),
                            rolling_update: Some(RollingUpdateDeployment {
                                max_surge: Some(percent(surge)),
                                max_unavailable: Some(percent(unavailable)),
                            }),
                        }),
                        // Without a health check a replica counts as
                        // healthy after two seconds (as in Docker mode).
                        min_ready_seconds: spec.health_check.is_none().then_some(2),
                        revision_history_limit: Some(3),
                        progress_deadline_seconds: Some(600),
                        ..DeploymentSpec::default()
                    }),
                    ..Deployment::default()
                },
            ));
        }
    }

    // Services: the main one, one per extra track that receives weighted
    // traffic, and a LoadBalancer for published ports.
    if !spec.ports.is_empty() {
        let ports: Vec<ServicePort> = spec
            .ports
            .iter()
            .map(|p| ServicePort {
                name: Some(port_name(p.container_port, &p.protocol)),
                port: i32::from(p.container_port),
                target_port: Some(IntOrString::Int(i32::from(p.container_port))),
                protocol: Some(kube_protocol(&p.protocol)),
                ..ServicePort::default()
            })
            .collect();
        let service = |name: &str, workload: &str| {
            let selector: BTreeMap<String, String> = [
                (l::RESOURCE.to_owned(), i.resource.to_string()),
                (l::WORKLOAD.to_owned(), workload.to_owned()),
            ]
            .into_iter()
            .collect();
            Object::typed(
                Kind::Service,
                name,
                ns,
                &Service {
                    metadata: meta(name, ns, &labels),
                    spec: Some(ServiceSpec {
                        type_: Some("ClusterIP".into()),
                        selector: Some(selector),
                        ports: Some(ports.clone()),
                        session_affinity: Some(
                            if k.session_affinity {
                                "ClientIP"
                            } else {
                                "None"
                            }
                            .into(),
                        ),
                        ..ServiceSpec::default()
                    }),
                    ..Service::default()
                },
            )
        };
        out.push(service(i.slug, &primary.workload));
        for t in i.tracks.iter().skip(1) {
            if i.weights.iter().any(|(s, _)| *s == t.workload) {
                out.push(service(&t.workload, &t.workload));
            }
        }
        let published: Vec<ServicePort> = spec
            .ports
            .iter()
            .filter_map(|p| {
                p.publish.as_ref().map(|pb| {
                    let port = pb.host_port.unwrap_or(p.container_port);
                    ServicePort {
                        name: Some(port_name(p.container_port, &p.protocol)),
                        port: i32::from(port),
                        target_port: Some(IntOrString::Int(i32::from(p.container_port))),
                        protocol: Some(kube_protocol(&p.protocol)),
                        // In the node port range the node port is the
                        // published number itself, so the port answers on
                        // every node even where no load balancer serves
                        // (ServiceLB skips control-plane hosts); without a
                        // load balancer the deploy refuses other ports.
                        node_port: super::edge::NODE_PORT_RANGE
                            .contains(&port)
                            .then_some(i32::from(port)),
                        ..ServicePort::default()
                    }
                })
            })
            .collect();
        if !published.is_empty() {
            let name = format!("{}-public", i.slug);
            let selector: BTreeMap<String, String> = [
                (l::RESOURCE.to_owned(), i.resource.to_string()),
                (l::WORKLOAD.to_owned(), primary.workload.clone()),
            ]
            .into_iter()
            .collect();
            out.push(Object::typed(
                Kind::Service,
                &name,
                ns,
                &Service {
                    metadata: meta(&name, ns, &labels),
                    spec: Some(ServiceSpec {
                        type_: Some(
                            if i.cluster.load_balancer {
                                "LoadBalancer"
                            } else {
                                "NodePort"
                            }
                            .into(),
                        ),
                        selector: Some(selector),
                        ports: Some(published.clone()),
                        external_traffic_policy: Some("Local".into()),
                        ..ServiceSpec::default()
                    }),
                    ..Service::default()
                },
            ));
            // Published ports are reachable from outside the namespace.
            let np = format!("{}-public", i.slug);
            out.push(Object::typed(
                Kind::NetworkPolicy,
                &np,
                ns,
                &NetworkPolicy {
                    metadata: meta(&np, ns, &labels),
                    spec: Some(NetworkPolicySpec {
                        pod_selector: Some(LabelSelector {
                            match_labels: Some(
                                [(l::RESOURCE.to_owned(), i.resource.to_string())]
                                    .into_iter()
                                    .collect(),
                            ),
                            ..LabelSelector::default()
                        }),
                        policy_types: Some(vec!["Ingress".into()]),
                        ingress: Some(vec![NetworkPolicyIngressRule {
                            from: Some(vec![
                                NetworkPolicyPeer {
                                    ip_block: Some(IPBlock {
                                        cidr: "0.0.0.0/0".into(),
                                        except: None,
                                    }),
                                    ..NetworkPolicyPeer::default()
                                },
                                NetworkPolicyPeer {
                                    ip_block: Some(IPBlock {
                                        cidr: "::/0".into(),
                                        except: None,
                                    }),
                                    ..NetworkPolicyPeer::default()
                                },
                            ]),
                            ports: Some(
                                spec.ports
                                    .iter()
                                    .filter(|p| p.publish.is_some())
                                    .map(|p| NetworkPolicyPort {
                                        port: Some(IntOrString::Int(i32::from(p.container_port))),
                                        protocol: Some(kube_protocol(&p.protocol)),
                                        end_port: None,
                                    })
                                    .collect(),
                            ),
                        }]),
                        ..NetworkPolicySpec::default()
                    }),
                },
            ));
        }
    }

    // Pull secret.
    if !i.pull.is_empty() {
        use base64::Engine as _;
        let mut auths = serde_json::Map::new();
        for p in i.pull {
            let token = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", p.username, p.password));
            auths.insert(
                p.server.clone(),
                json!({"username": p.username, "password": p.password, "auth": token}),
            );
        }
        let cfg = json!({"auths": auths}).to_string();
        let name = format!("{}-pull", i.slug);
        let mut o = Object::typed(
            Kind::Secret,
            &name,
            ns,
            &Secret {
                metadata: meta(&name, ns, &labels),
                type_: Some("kubernetes.io/dockerconfigjson".into()),
                data: Some(
                    [(".dockerconfigjson".to_owned(), ByteString(cfg.into_bytes()))]
                        .into_iter()
                        .collect(),
                ),
                ..Secret::default()
            },
        );
        o.sensitive = true;
        out.push(o);
    }

    // Volumes: claims of private volumes (and of mounted volume resources,
    // labelled as theirs so they outlive this resource).
    let private: Vec<_> = spec.volumes.iter().filter(|v| !v.shared).collect();
    let per_volume = spec
        .storage_mb
        .map_or(kubeify_core::deploy::spec::DEFAULT_VOLUME_STORAGE_MB, |s| {
            (s / u32::try_from(private.len().max(1)).unwrap_or(1)).max(1)
        });
    for v in &private {
        let name = l::private_claim(i.slug, &v.name);
        out.push(claim(&name, ns, &labels, per_volume, k, i.cluster));
    }
    for sv in i.shared_volumes {
        let name = l::shared_claim(&sv.slug);
        let vl = l::resource(i.org, i.project, i.env, sv.resource_id, &sv.slug);
        out.push(claim(
            &name,
            ns,
            &vl,
            sv.storage_mb
                .unwrap_or(kubeify_core::deploy::spec::DEFAULT_VOLUME_STORAGE_MB),
            &sv.kubernetes,
            i.cluster,
        ));
    }

    // Disruption budget and autoscaling (main workload).
    let replicas = primary.replicas.unwrap_or(0);
    let autoscaled = k.autoscaling.as_ref();
    let at_least_two = autoscaled.map_or(replicas >= 2, |a| a.min_replicas >= 2);
    if k.disruption_budget && at_least_two && i.kind != ResourceKind::Database {
        let name = i.slug.to_owned();
        out.push(Object::typed(
            Kind::PodDisruptionBudget,
            &name,
            ns,
            &PodDisruptionBudget {
                metadata: meta(&name, ns, &labels),
                spec: Some(PodDisruptionBudgetSpec {
                    max_unavailable: Some(IntOrString::Int(1)),
                    // The serving workload's pods only: hook and cron job
                    // pods (no workload label) and a standby color never
                    // count, so they cannot block a drain.
                    selector: Some(workload_selector(i, &primary.workload)),
                    ..PodDisruptionBudgetSpec::default()
                }),
                ..PodDisruptionBudget::default()
            },
        ));
    }
    if let Some(a) = autoscaled {
        out.push(hpa(i, &primary.workload, a, &labels));
    }

    // Routes.
    out.extend(routes(i, &labels));

    // Cron jobs run the primary release.
    for c in i.crons {
        out.push(cron_job(i, primary, c));
    }
    out
}

fn claim(
    name: &str,
    ns: Option<&str>,
    labels: &BTreeMap<String, String>,
    size_mb: u32,
    k: &KubernetesSettings,
    cluster: &ClusterTarget,
) -> Object {
    Object::typed(
        Kind::PersistentVolumeClaim,
        name,
        ns,
        &PersistentVolumeClaim {
            metadata: meta(name, ns, labels),
            spec: Some(PersistentVolumeClaimSpec {
                access_modes: Some(vec![k.volume_access_mode.as_kube().into()]),
                storage_class_name: k
                    .storage_class
                    .clone()
                    .or_else(|| cluster.default_storage_class.clone()),
                resources: Some(VolumeResourceRequirements {
                    requests: Some(
                        [("storage".to_owned(), q(format!("{size_mb}Mi")))]
                            .into_iter()
                            .collect(),
                    ),
                    ..VolumeResourceRequirements::default()
                }),
                ..PersistentVolumeClaimSpec::default()
            }),
            ..PersistentVolumeClaim::default()
        },
    )
}

fn hpa(
    i: &ResourceInput<'_>,
    workload: &str,
    a: &Autoscaling,
    labels: &BTreeMap<String, String>,
) -> Object {
    let ns = i.ns();
    let mut metrics = Vec::new();
    for (name, v) in [("cpu", a.cpu_percent), ("memory", a.memory_percent)] {
        if let Some(v) = v {
            metrics.push(MetricSpec {
                type_: "Resource".into(),
                resource: Some(ResourceMetricSource {
                    name: name.into(),
                    target: MetricTarget {
                        type_: "Utilization".into(),
                        average_utilization: Some(i32::try_from(v).unwrap_or(80)),
                        ..MetricTarget::default()
                    },
                }),
                ..MetricSpec::default()
            });
        }
    }
    for m in &a.custom_metrics {
        metrics.push(MetricSpec {
            type_: "Pods".into(),
            pods: Some(PodsMetricSource {
                metric: MetricIdentifier {
                    name: m.name.clone(),
                    selector: None,
                },
                target: MetricTarget {
                    type_: "AverageValue".into(),
                    average_value: Some(q(m.target_average_value.clone())),
                    ..MetricTarget::default()
                },
            }),
            ..MetricSpec::default()
        });
    }
    Object::typed(
        Kind::HorizontalPodAutoscaler,
        i.slug,
        ns,
        &HorizontalPodAutoscaler {
            metadata: meta(i.slug, ns, labels),
            spec: Some(HorizontalPodAutoscalerSpec {
                scale_target_ref: CrossVersionObjectReference {
                    api_version: Some("apps/v1".into()),
                    kind: "Deployment".into(),
                    name: workload.to_owned(),
                },
                min_replicas: Some(i32::try_from(a.min_replicas).unwrap_or(1)),
                max_replicas: i32::try_from(a.max_replicas).unwrap_or(1),
                metrics: Some(metrics),
                ..HorizontalPodAutoscalerSpec::default()
            }),
            ..HorizontalPodAutoscaler::default()
        },
    )
}

fn middleware(
    name: &str,
    ns: Option<&str>,
    labels: &BTreeMap<String, String>,
    spec: Value,
) -> Object {
    Object::raw(Kind::Middleware, &meta(name, ns, labels), spec)
}

fn redirect_regex(target: &str, https: bool) -> Value {
    let scheme = if https { "https" } else { "http" };
    json!({"redirectRegex": {
        "regex": "^https?://[^/]+(.*)$",
        "replacement": format!("{scheme}://{target}${{1}}"),
        "permanent": true,
    }})
}

fn cert_for<'a>(tls: &'a [Tls], host: &str) -> Option<&'a Tls> {
    tls.iter().find(|c| {
        c.names.iter().any(|n| {
            n == host
                || n.strip_prefix("*.").is_some_and(|base| {
                    host.strip_suffix(base)
                        .and_then(|p| p.strip_suffix('.'))
                        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
                })
        })
    })
}

/// IngressRoutes, Middlewares and TLS Secrets of the resource's domains
/// (mirrors the Docker-mode edge: allowlist → rate limit → basic auth →
/// strip prefix → headers; HTTP→HTTPS and www↔apex redirects).
fn routes(i: &ResourceInput<'_>, labels: &BTreeMap<String, String>) -> Vec<Object> {
    let ns = i.ns();
    let mut out = Vec::new();
    let mut tls_used = BTreeMap::new();
    let services = |port: u16, https: bool| -> Vec<Value> {
        let sticky = i
            .primary()
            .is_some_and(|t| t.release.spec.kubernetes.session_affinity);
        let mk = |name: &str, weight: Option<u32>| {
            let mut s = json!({"name": name, "port": port});
            // An HTTPS backend (n62); certificates are verified
            // (skip-verify is refused in Kubernetes mode).
            if https {
                s["scheme"] = json!("https");
            }
            if let Some(w) = weight {
                s["weight"] = json!(w);
            }
            if sticky {
                s["sticky"] = json!({"cookie": {"name": format!("kb_{}", i.slug.replace('-', "_")),
                                               "secure": true, "httpOnly": true}});
            }
            s
        };
        if i.weights.len() > 1 {
            i.weights
                .iter()
                .map(|(svc, w)| {
                    let name = if Some(svc.as_str()) == i.primary().map(|t| t.workload.as_str()) {
                        i.slug
                    } else {
                        svc.as_str()
                    };
                    mk(name, Some(*w))
                })
                .collect()
        } else {
            vec![mk(i.slug, None)]
        }
    };
    for r in i.routes {
        // Only validated routes reach a rule or a middleware (host, path,
        // headers, auth lines, CIDRs: no backticks, braces or quotes).
        if r.validate().is_err() {
            continue;
        }
        let Ok(domain_id) = r.id.parse::<Uuid>() else {
            continue;
        };
        // Skip-verify needs a ServersTransport, which Kubernetes mode does
        // not render (decision n62); a middleware not given is not
        // silently dropped: either way the domain is left out.
        if r.upstream.insecure_skip_verify
            || r.middlewares.iter().any(|m| !i.middlewares.contains_key(m))
        {
            continue;
        }
        let https = r.upstream.scheme == kubeify_core::routing::UpstreamScheme::Https;
        let base = l::domain(i.slug, domain_id);
        let legacy_base = l::legacy_domain(i.slug, domain_id);
        let first = out.len();
        let mut chain = Vec::new();
        let mut add = |suffix: &str, spec: Value, out: &mut Vec<Object>| {
            let name = format!("{base}-{suffix}");
            out.push(middleware(&name, ns, labels, spec));
            chain.push(json!({"name": name}));
        };
        if !r.ip_allowlist.is_empty() {
            add(
                "allow",
                json!({"ipAllowList": {"sourceRange": r.ip_allowlist}}),
                &mut out,
            );
        }
        if let Some(rl) = r.rate_limit {
            add(
                "rl",
                json!({"rateLimit": {"average": rl.average, "burst": rl.burst, "period": "1s"}}),
                &mut out,
            );
        }
        if !r.basic_auth.is_empty() {
            let secret_name = format!("{base}-auth");
            let mut o = Object::typed(
                Kind::Secret,
                &secret_name,
                ns,
                &Secret {
                    metadata: meta(&secret_name, ns, labels),
                    type_: Some("Opaque".into()),
                    data: Some(
                        [(
                            "users".to_owned(),
                            ByteString(r.basic_auth.join("\n").into_bytes()),
                        )]
                        .into_iter()
                        .collect(),
                    ),
                    ..Secret::default()
                },
            );
            o.sensitive = true;
            out.push(o);
            add(
                "auth",
                json!({"basicAuth": {"secret": secret_name, "removeHeader": true,
                                     "realm": r.hostname}}),
                &mut out,
            );
        }
        for (n, key) in r.middlewares.iter().enumerate() {
            let Some(cfg) = i.middlewares.get(key) else {
                continue;
            };
            let spec = match cfg {
                kubeify_core::routing::MiddlewareConfig::BasicAuth { users } => {
                    let secret_name = format!("{base}-m{n}-auth");
                    let mut o = Object::typed(
                        Kind::Secret,
                        &secret_name,
                        ns,
                        &Secret {
                            metadata: meta(&secret_name, ns, labels),
                            type_: Some("Opaque".into()),
                            data: Some(
                                [(
                                    "users".to_owned(),
                                    ByteString(users.join("\n").into_bytes()),
                                )]
                                .into_iter()
                                .collect(),
                            ),
                            ..Secret::default()
                        },
                    );
                    o.sensitive = true;
                    out.push(o);
                    json!({"basicAuth": {"secret": secret_name, "removeHeader": true,
                                         "realm": "kubeify"}})
                }
                other => kubeify_core::routing::traefik::render_named(other, None),
            };
            add(&format!("m{n}"), spec, &mut out);
        }
        if r.strip_prefix && r.path_prefix != "/" {
            add(
                "strip",
                json!({"stripPrefix": {"prefixes": [r.path_prefix]}}),
                &mut out,
            );
        }
        if !r.request_headers.is_empty() || !r.response_headers.is_empty() {
            let mut h = serde_json::Map::new();
            if !r.request_headers.is_empty() {
                h.insert("customRequestHeaders".into(), json!(r.request_headers));
            }
            if !r.response_headers.is_empty() {
                h.insert("customResponseHeaders".into(), json!(r.response_headers));
            }
            add("hdr", json!({"headers": h}), &mut out);
        }
        let rule = if r.path_prefix == "/" {
            host_rule(&r.hostname)
        } else {
            format!(
                "{} && PathPrefix(`{}`)",
                host_rule(&r.hostname),
                r.path_prefix
            )
        };
        let prio = priority(&r.hostname, &r.path_prefix);
        let tls = cert_for(i.tls, &r.hostname).map(|c| {
            let name = l::tls_secret(i.slug, c.certificate_id);
            tls_used.insert(name.clone(), c);
            json!({"secretName": name})
        });
        let route = json!({"match": rule, "kind": "Rule", "priority": prio,
                           "middlewares": chain, "services": services(r.target_port, https)});
        out.push(Object::raw(
            Kind::IngressRoute,
            &route_meta(&base, ns, labels, i.cluster),
            json!({"entryPoints": [i.cluster.websecure_entrypoint],
                   "routes": [route.clone()],
                   "tls": tls.clone().unwrap_or_else(|| json!({}))}),
        ));
        let web_name = format!("{base}-web");
        let web_route = if r.https_redirect {
            let mw = format!("{base}-https");
            out.push(middleware(
                &mw,
                ns,
                labels,
                json!({"redirectScheme": {"scheme": "https", "permanent": true}}),
            ));
            json!({"match": rule, "kind": "Rule", "priority": prio,
                   "middlewares": [{"name": mw}], "services": services(r.target_port, https)})
        } else {
            route
        };
        out.push(Object::raw(
            Kind::IngressRoute,
            &route_meta(&web_name, ns, labels, i.cluster),
            json!({"entryPoints": [i.cluster.web_entrypoint], "routes": [web_route]}),
        ));
        if let Some(alias) = www_alias(&r.hostname, r.www_redirect) {
            let arule = if r.path_prefix == "/" {
                host_rule(&alias)
            } else {
                format!("{} && PathPrefix(`{}`)", host_rule(&alias), r.path_prefix)
            };
            let aprio = priority(&alias, &r.path_prefix);
            let www = format!("{base}-www");
            let www_web = format!("{base}-www-web");
            out.push(middleware(
                &www,
                ns,
                labels,
                redirect_regex(&r.hostname, true),
            ));
            out.push(middleware(
                &www_web,
                ns,
                labels,
                redirect_regex(&r.hostname, r.https_redirect),
            ));
            let alias_tls = cert_for(i.tls, &alias).map(|c| {
                let name = l::tls_secret(i.slug, c.certificate_id);
                tls_used.insert(name.clone(), c);
                json!({"secretName": name})
            });
            out.push(Object::raw(
                Kind::IngressRoute,
                &route_meta(&format!("{base}-alias"), ns, labels, i.cluster),
                json!({"entryPoints": [i.cluster.websecure_entrypoint],
                       "routes": [{"match": arule, "kind": "Rule", "priority": aprio,
                                   "middlewares": [{"name": www}],
                                   "services": [{"name": "noop@internal", "kind": "TraefikService"}]}],
                       "tls": alias_tls.unwrap_or_else(|| json!({}))}),
            ));
            out.push(Object::raw(
                Kind::IngressRoute,
                &route_meta(&format!("{base}-alias-web"), ns, labels, i.cluster),
                json!({"entryPoints": [i.cluster.web_entrypoint],
                       "routes": [{"match": arule, "kind": "Rule", "priority": aprio,
                                   "middlewares": [{"name": www_web}],
                                   "services": [{"name": "noop@internal", "kind": "TraefikService"}]}]}),
            ));
        }
        for o in &mut out[first..] {
            if let Some(rest) = o.name.strip_prefix(base.as_str()) {
                o.legacy_name = Some(format!("{legacy_base}{rest}"));
            }
        }
    }
    for (name, c) in tls_used {
        let mut o = Object::typed(
            Kind::Secret,
            &name,
            ns,
            &Secret {
                metadata: meta(&name, ns, labels),
                type_: Some("kubernetes.io/tls".into()),
                data: Some(
                    [
                        (
                            "tls.crt".to_owned(),
                            ByteString(c.chain_pem.clone().into_bytes()),
                        ),
                        (
                            "tls.key".to_owned(),
                            ByteString(c.key_pem.clone().into_bytes()),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                ),
                ..Secret::default()
            },
        );
        o.sensitive = true;
        o.legacy_name = Some(l::legacy_tls_secret(i.slug, c.certificate_id));
        out.push(o);
    }
    out
}

fn job_pod(template: &PodTemplateSpec, command: &[String], role: &str) -> PodTemplateSpec {
    let mut t = template.clone();
    if let Some(m) = t.metadata.as_mut()
        && let Some(l2) = m.labels.as_mut()
    {
        l2.remove(l::WORKLOAD);
        l2.insert(l::ROLE.into(), role.into());
    }
    if let Some(pod) = t.spec.as_mut() {
        pod.restart_policy = Some("Never".into());
        pod.affinity = None;
        pod.topology_spread_constraints = None;
        for c in &mut pod.containers {
            c.name = role.into();
            c.command = Some(command.to_vec());
            c.args = None;
            c.readiness_probe = None;
            c.liveness_probe = None;
            c.startup_probe = None;
            c.ports = None;
        }
    }
    t
}

fn cron_job(i: &ResourceInput<'_>, t: &Track<'_>, c: &Cron) -> Object {
    let ns = i.ns();
    let name = l::cron_job(i.slug, c.id);
    let mut objects = Vec::new();
    let mut template = pod_template(i, t, &mut objects);
    if let Some(pod) = template.spec.as_mut() {
        scheduling(i, t, pod);
    }
    let mut pod = job_pod(&template, &c.command, "cron");
    if let Some(m) = pod.metadata.as_mut()
        && let Some(lb) = m.labels.as_mut()
    {
        lb.insert(l::CRON.into(), c.id.to_string());
    }
    let mut labels = i.labels();
    labels.insert(l::CRON.into(), c.id.to_string());
    labels.insert(l::ROLE.into(), "cron".into());
    let mut o = Object::typed(
        Kind::CronJob,
        &name,
        ns,
        &CronJob {
            metadata: meta(&name, ns, &labels),
            spec: Some(CronJobSpec {
                schedule: c.schedule.clone(),
                time_zone: Some(c.timezone.clone()),
                suspend: Some(!c.enabled),
                concurrency_policy: Some(
                    match c.concurrency.as_str() {
                        "allow" => "Allow",
                        "replace" => "Replace",
                        _ => "Forbid",
                    }
                    .into(),
                ),
                starting_deadline_seconds: Some(i64::from(c.starting_deadline_seconds.max(10))),
                successful_jobs_history_limit: Some(10),
                failed_jobs_history_limit: Some(10),
                job_template: JobTemplateSpec {
                    metadata: Some(ObjectMeta {
                        labels: Some(labels.clone()),
                        ..ObjectMeta::default()
                    }),
                    spec: Some(JobSpec {
                        backoff_limit: Some(0),
                        active_deadline_seconds: Some(i64::from(c.timeout_seconds.max(1))),
                        template: pod,
                        ..JobSpec::default()
                    }),
                },
            }),
            ..CronJob::default()
        },
    );
    o.legacy_name = Some(l::legacy_cron_job(i.slug, c.id));
    o
}

/// A pre- or post-deploy hook Job of a release (`phase`: `pre` / `post`):
/// the release's pod (image, environment, files, volumes) running the
/// hook's command once, no retries, killed after the hook's timeout.
#[must_use]
pub fn hook_job(
    i: &ResourceInput<'_>,
    t: &Track<'_>,
    phase: &str,
    deployment: Uuid,
    hook: &kubeify_core::deploy::spec::Hook,
) -> (Vec<Object>, Object) {
    let ns = i.ns();
    let mut objects = Vec::new();
    let template = pod_template(i, t, &mut objects);
    let pod = job_pod(&template, &hook.command, "hook");
    let name = l::hook_job(i.slug, phase, deployment);
    let mut labels = i.labels();
    labels.insert(l::ROLE.into(), "hook".into());
    let job = Object::typed(
        Kind::Job,
        &name,
        ns,
        &Job {
            metadata: meta(&name, ns, &labels),
            spec: Some(JobSpec {
                backoff_limit: Some(0),
                active_deadline_seconds: Some(i64::from(hook.timeout_seconds.max(1))),
                ttl_seconds_after_finished: Some(3600),
                template: pod,
                ..JobSpec::default()
            }),
            ..Job::default()
        },
    );
    (objects, job)
}

#[cfg(test)]
#[path = "render_tests.rs"]
mod tests;
