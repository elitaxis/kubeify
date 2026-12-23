//! Kubernetes-mode settings of a resource (spec §7) and the pure parts of
//! rollouts: validation, canary step planning and the error-rate gate.
//!
//! A resource keeps one [`ResourceSpec`](super::ResourceSpec) in both
//! runtime modes. In Docker mode [`KubernetesSettings`] is ignored; in an
//! environment bound to a cluster it decides how the renderer
//! (`kubeify_server::k8s::render`) shapes the workload: rollout strategy,
//! autoscaling, disruption budget, scheduling, storage and service options.
//! Everything else (image, command, ports, limits, health check, volumes,
//! files, hooks) comes from the shared spec.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::spec::{MAX_REPLICAS, Problems, ResourceKind, ResourceSpec};

/// Most canary steps.
pub const MAX_CANARY_STEPS: usize = 10;
/// Longest pause of one canary step (one hour).
pub const MAX_CANARY_PAUSE_SECONDS: u32 = 3600;
/// Most tolerations / node selector entries / custom metrics.
pub const MAX_SCHEDULING_ENTRIES: usize = 32;

/// How a new release replaces the running one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RolloutStrategy {
    /// Replace pods gradually (the default): new pods must pass their
    /// readiness probe before old ones stop.
    Rolling {
        /// Extra pods allowed above the desired count during the rollout,
        /// in percent of it (0–100, default 25).
        #[serde(default = "default_surge")]
        max_surge_percent: u32,
        /// Pods allowed to be unavailable during the rollout, in percent
        /// (0–100, default 0: capacity never drops).
        #[serde(default)]
        max_unavailable_percent: u32,
    },
    /// Start the new release next to the old one (a second Deployment),
    /// switch the Service to it once every pod is ready, then scale the
    /// old one to zero (kept for an instant switch back).
    BlueGreen {},
    /// Send a growing share of requests to the new release through
    /// Traefik weights; roll back automatically when its pods fail or its
    /// error rate passes the threshold.
    Canary(Canary),
}

impl Default for RolloutStrategy {
    fn default() -> Self {
        Self::Rolling {
            max_surge_percent: default_surge(),
            max_unavailable_percent: 0,
        }
    }
}

impl RolloutStrategy {
    /// Stable name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Rolling { .. } => "rolling",
            Self::BlueGreen {} => "blue_green",
            Self::Canary(_) => "canary",
        }
    }
}

const fn default_surge() -> u32 {
    25
}

/// Canary settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Canary {
    /// Traffic steps, in increasing weight. After the last step the new
    /// release takes all traffic (default: 10 % for 60 s, 50 % for 60 s).
    #[serde(default = "default_steps")]
    pub steps: Vec<CanaryStep>,
    /// Roll back when the canary's share of 5xx answers in a step exceeds
    /// this percentage (1–100). Measured from the cluster Traefik's
    /// Prometheus metrics; when they cannot be read, only pod health gates
    /// the steps (the deployment log says so).
    #[serde(default)]
    pub max_error_rate_percent: Option<u32>,
    /// Fewest canary requests in a step before the error rate counts
    /// (default 20): a handful of requests says little.
    #[serde(default = "default_min_requests")]
    pub min_requests: u32,
}

impl Default for Canary {
    fn default() -> Self {
        Self {
            steps: default_steps(),
            max_error_rate_percent: None,
            min_requests: default_min_requests(),
        }
    }
}

fn default_steps() -> Vec<CanaryStep> {
    vec![
        CanaryStep {
            weight_percent: 10,
            pause_seconds: 60,
        },
        CanaryStep {
            weight_percent: 50,
            pause_seconds: 60,
        },
    ]
}

const fn default_min_requests() -> u32 {
    20
}

/// One canary step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CanaryStep {
    /// Share of requests sent to the new release (1–99).
    pub weight_percent: u32,
    /// Seconds to hold this weight before the next step (0–3600).
    pub pause_seconds: u32,
}

/// Horizontal autoscaling (a HorizontalPodAutoscaler).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Autoscaling {
    /// Fewest replicas (1–50).
    pub min_replicas: u32,
    /// Most replicas (`min_replicas`–50). Quotas count this number.
    pub max_replicas: u32,
    /// Target average CPU use in percent of the CPU limit (1–100).
    #[serde(default)]
    pub cpu_percent: Option<u32>,
    /// Target average memory use in percent of the memory limit (1–100).
    #[serde(default)]
    pub memory_percent: Option<u32>,
    /// Per-pod custom metrics (need a custom metrics adapter in the
    /// cluster, e.g. prometheus-adapter; without one the HPA reports them
    /// as unavailable and scales on the others).
    #[serde(default)]
    pub custom_metrics: Vec<CustomMetric>,
}

/// A per-pod custom metric target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CustomMetric {
    /// Metric name as the metrics adapter serves it.
    pub name: String,
    /// Target average value per pod (a Kubernetes quantity, e.g. `100` or
    /// `500m`).
    pub target_average_value: String,
}

/// How replicas spread over nodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Spread {
    /// Prefer different nodes (default; replicas still schedule when there
    /// are fewer nodes than replicas).
    #[default]
    Preferred,
    /// Require different nodes (replicas beyond the node count stay
    /// pending).
    Required,
    /// No spreading rule.
    None,
}

/// Toleration operator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TolerationOperator {
    /// The taint's value must equal `value`.
    #[default]
    Equal,
    /// Any value (or no key: every taint).
    Exists,
}

/// Taint effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TaintEffect {
    /// `NoSchedule`.
    NoSchedule,
    /// `PreferNoSchedule`.
    PreferNoSchedule,
    /// `NoExecute`.
    NoExecute,
}

impl TaintEffect {
    /// Kubernetes' name.
    #[must_use]
    pub const fn as_kube(self) -> &'static str {
        match self {
            Self::NoSchedule => "NoSchedule",
            Self::PreferNoSchedule => "PreferNoSchedule",
            Self::NoExecute => "NoExecute",
        }
    }
}

/// A toleration of node taints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Toleration {
    /// Taint key (empty with `exists`: every taint).
    #[serde(default)]
    pub key: String,
    /// Operator.
    #[serde(default)]
    pub operator: TolerationOperator,
    /// Value (with `equal`).
    #[serde(default)]
    pub value: String,
    /// Effect (all effects when absent).
    #[serde(default)]
    pub effect: Option<TaintEffect>,
    /// With `no_execute`: seconds the pod stays after the taint appears.
    #[serde(default)]
    pub toleration_seconds: Option<u32>,
}

/// Where pods may run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Scheduling {
    /// Node labels every pod's node must carry.
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    /// Node labels preferred (soft affinity).
    #[serde(default)]
    pub preferred_node_labels: BTreeMap<String, String>,
    /// Tolerated taints.
    #[serde(default)]
    pub tolerations: Vec<Toleration>,
    /// Spreading replicas over nodes (anti-affinity).
    #[serde(default)]
    pub spread: Spread,
    /// Also spread evenly over zones (`topology.kubernetes.io/zone`).
    #[serde(default)]
    pub zone_spread: bool,
}

/// Access mode of the resource's PersistentVolumeClaims.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum VolumeAccessMode {
    /// `ReadWriteOnce` (default): every pod mounting it runs on one node.
    #[default]
    ReadWriteOnce,
    /// `ReadWriteMany` (needs a StorageClass that supports it, e.g.
    /// Longhorn).
    ReadWriteMany,
}

impl VolumeAccessMode {
    /// Kubernetes' name.
    #[must_use]
    pub const fn as_kube(self) -> &'static str {
        match self {
            Self::ReadWriteOnce => "ReadWriteOnce",
            Self::ReadWriteMany => "ReadWriteMany",
        }
    }
}

/// Kubernetes-mode settings (ignored in Docker mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct KubernetesSettings {
    /// Rollout strategy (default rolling).
    #[serde(default)]
    pub rollout: RolloutStrategy,
    /// Horizontal autoscaling (replaces `replicas` while set).
    #[serde(default)]
    pub autoscaling: Option<Autoscaling>,
    /// A PodDisruptionBudget keeping all but one replica up during node
    /// drains, for workloads with 2+ replicas (default on).
    #[serde(default = "default_true")]
    pub disruption_budget: bool,
    /// Scheduling.
    #[serde(default)]
    pub scheduling: Scheduling,
    /// StorageClass of the resource's volumes (the cluster default when
    /// absent). Fixed once a volume exists: Kubernetes cannot move a claim.
    #[serde(default)]
    pub storage_class: Option<String>,
    /// Access mode of the resource's volumes.
    #[serde(default)]
    pub volume_access_mode: VolumeAccessMode,
    /// Send a client to the same pod (Service `ClientIP` affinity and a
    /// Traefik sticky cookie).
    #[serde(default)]
    pub session_affinity: bool,
    /// Mount the container's root filesystem read-only (writable paths need
    /// volumes; `/tmp` gets an in-memory volume).
    #[serde(default)]
    pub read_only_root_filesystem: bool,
    /// Mount a Kubernetes API token into pods (off: workloads do not talk
    /// to the cluster API).
    #[serde(default)]
    pub service_account_token: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for KubernetesSettings {
    fn default() -> Self {
        Self {
            rollout: RolloutStrategy::default(),
            autoscaling: None,
            disruption_budget: true,
            scheduling: Scheduling::default(),
            storage_class: None,
            volume_access_mode: VolumeAccessMode::default(),
            session_affinity: false,
            read_only_root_filesystem: false,
            service_account_token: false,
        }
    }
}

/// Whether `s` is a DNS-1123 label (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, ≤ 63).
#[must_use]
pub fn is_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Whether `s` is a DNS-1123 subdomain (dot-separated labels, ≤ 253).
#[must_use]
pub fn is_dns_subdomain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_dns_label)
}

fn is_label_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
}

/// Whether `k` is a valid Kubernetes label key (`[prefix/]name`).
#[must_use]
pub fn is_label_key(k: &str) -> bool {
    match k.split_once('/') {
        Some((prefix, name)) => is_dns_subdomain(prefix) && is_label_name(name),
        None => is_label_name(k),
    }
}

/// Whether `v` is a valid Kubernetes label value (may be empty).
#[must_use]
pub fn is_label_value(v: &str) -> bool {
    v.is_empty() || is_label_name(v)
}

/// Whether `q` looks like a Kubernetes quantity (`123`, `1.5`, `500m`,
/// `2Ki`, `1e3`).
#[must_use]
pub fn is_quantity(q: &str) -> bool {
    if q.is_empty() || q.len() > 32 {
        return false;
    }
    let num_end = q
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(q.len());
    let (num, suffix) = q.split_at(num_end);
    if num.is_empty() || num.matches('.').count() > 1 || num == "." {
        return false;
    }
    matches!(
        suffix,
        "" | "m" | "k" | "M" | "G" | "T" | "P" | "E" | "Ki" | "Mi" | "Gi" | "Ti" | "Pi" | "Ei"
    ) || (suffix.starts_with(['e', 'E'])
        && suffix[1..]
            .trim_start_matches(['+', '-'])
            .bytes()
            .all(|b| b.is_ascii_digit())
        && suffix.len() > 1)
}

impl KubernetesSettings {
    /// Whether every field has its default (omitted when serialized).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Validates the settings of a resource of `kind`.
    pub fn check(&self, kind: ResourceKind, spec: &ResourceSpec, p: &mut Problems) {
        let f = |s: &str| format!("kubernetes/{s}");
        if !matches!(self.rollout, RolloutStrategy::Rolling { .. })
            && !matches!(kind, ResourceKind::App | ResourceKind::Service)
        {
            p.push(
                &f("rollout"),
                "strategy_not_supported",
                "Only apps and background services support blue-green and canary updates.",
            );
        }
        match &self.rollout {
            RolloutStrategy::Rolling {
                max_surge_percent,
                max_unavailable_percent,
            } => {
                if *max_surge_percent > 100 {
                    p.push(&f("rollout/max_surge_percent"), "out_of_range", "0–100");
                }
                if *max_unavailable_percent > 100 {
                    p.push(
                        &f("rollout/max_unavailable_percent"),
                        "out_of_range",
                        "0–100",
                    );
                }
                if *max_surge_percent == 0 && *max_unavailable_percent == 0 {
                    p.push(
                        &f("rollout"),
                        "rollout_stuck",
                        "Set max_surge_percent or max_unavailable_percent above 0 so the update can start.",
                    );
                }
            }
            RolloutStrategy::BlueGreen {} => {}
            RolloutStrategy::Canary(c) => check_canary(c, spec, p),
        }
        if let Some(a) = &self.autoscaling {
            check_autoscaling(a, kind, spec, p);
        }
        check_scheduling(&self.scheduling, p);
        if let Some(sc) = &self.storage_class
            && !is_dns_subdomain(sc)
        {
            p.push(
                &f("storage_class"),
                "storage_class_invalid",
                "Enter a storage class name using lowercase letters, digits, hyphens and dots.",
            );
        }
    }
}

fn check_canary(c: &Canary, spec: &ResourceSpec, p: &mut Problems) {
    if c.steps.is_empty() || c.steps.len() > MAX_CANARY_STEPS {
        p.push(
            "kubernetes/rollout/steps",
            "steps_count",
            format!("Add 1 to {MAX_CANARY_STEPS} steps."),
        );
    }
    let mut last = 0;
    for (i, s) in c.steps.iter().enumerate() {
        let field = format!("kubernetes/rollout/steps/{i}");
        if !(1..=99).contains(&s.weight_percent) {
            p.push(
                &format!("{field}/weight_percent"),
                "out_of_range",
                "Choose a traffic share from 1% to 99%.",
            );
        } else if s.weight_percent <= last {
            p.push(
                &format!("{field}/weight_percent"),
                "weights_not_increasing",
                "Send more traffic to the new version at each step.",
            );
        }
        last = s.weight_percent;
        if s.pause_seconds > MAX_CANARY_PAUSE_SECONDS {
            p.push(
                &format!("{field}/pause_seconds"),
                "out_of_range",
                format!("Choose a pause of 0 to {MAX_CANARY_PAUSE_SECONDS} seconds."),
            );
        }
    }
    if let Some(t) = c.max_error_rate_percent
        && !(1..=100).contains(&t)
    {
        p.push(
            "kubernetes/rollout/max_error_rate_percent",
            "out_of_range",
            "Enter a percentage from 1 to 100.",
        );
    }
    if c.min_requests > 1_000_000 {
        p.push(
            "kubernetes/rollout/min_requests",
            "out_of_range",
            "Enter up to 1000000 requests.",
        );
    }
    if spec.ports.is_empty() {
        p.push(
            "kubernetes/rollout",
            "canary_needs_port",
            "To try a version with some web traffic, add a port and a domain.",
        );
    }
}

fn check_autoscaling(a: &Autoscaling, kind: ResourceKind, spec: &ResourceSpec, p: &mut Problems) {
    let f = |s: &str| format!("kubernetes/autoscaling/{s}");
    if !matches!(kind, ResourceKind::App | ResourceKind::Service) {
        p.push(
            "kubernetes/autoscaling",
            "autoscaling_not_supported",
            "Only apps and background services can change the number of copies automatically.",
        );
    }
    if !(1..=MAX_REPLICAS).contains(&a.min_replicas) {
        p.push(
            &f("min_replicas"),
            "out_of_range",
            format!("Choose 1 to {MAX_REPLICAS} copies."),
        );
    }
    if a.max_replicas < a.min_replicas || a.max_replicas > MAX_REPLICAS {
        p.push(
            &f("max_replicas"),
            "out_of_range",
            format!("Choose a value between the minimum number of copies and {MAX_REPLICAS}."),
        );
    }
    if a.cpu_percent.is_none() && a.memory_percent.is_none() && a.custom_metrics.is_empty() {
        p.push(
            "kubernetes/autoscaling",
            "no_metric",
            "Choose a CPU or memory target or a custom measurement.",
        );
    }
    for (name, v, limit) in [
        ("cpu_percent", a.cpu_percent, spec.limits.cpu_millicores),
        ("memory_percent", a.memory_percent, spec.limits.memory_mb),
    ] {
        if let Some(v) = v {
            if !(1..=100).contains(&v) {
                p.push(
                    &f(name),
                    "out_of_range",
                    "Enter a percentage from 1 to 100.",
                );
            }
            if limit.is_none() {
                p.push(
                    &f(name),
                    "limit_required",
                    "To use a percentage target, set the matching CPU or memory limit.",
                );
            }
        }
    }
    if a.custom_metrics.len() > MAX_SCHEDULING_ENTRIES {
        p.push(
            &f("custom_metrics"),
            "too_many",
            "Add up to 32 measurements.",
        );
    }
    for (i, m) in a.custom_metrics.iter().enumerate() {
        if !is_label_name(&m.name) && !is_dns_subdomain(&m.name) {
            p.push(
                &f(&format!("custom_metrics/{i}/name")),
                "metric_name_invalid",
                "Use letters, digits, hyphens, underscores and dots.",
            );
        }
        if !is_quantity(&m.target_average_value) {
            p.push(
                &f(&format!("custom_metrics/{i}/target_average_value")),
                "quantity_invalid",
                "Enter an amount in Kubernetes format, such as 100 or 500m.",
            );
        }
    }
}

fn check_labels(map: &BTreeMap<String, String>, field: &str, p: &mut Problems) {
    if map.len() > MAX_SCHEDULING_ENTRIES {
        p.push(field, "too_many", "Add up to 32 entries.");
    }
    for (k, v) in map {
        if !is_label_key(k) {
            p.push(
                &format!("{field}/{k}"),
                "label_key_invalid",
                "Enter a Kubernetes label name of up to 63 characters, with an optional prefix followed by /.",
            );
        }
        if !is_label_value(v) {
            p.push(
                &format!("{field}/{k}"),
                "label_value_invalid",
                "Use up to 63 letters, digits, hyphens, underscores or dots for the label value.",
            );
        }
    }
}

/// Node labels that name one node: a required selection on them pins pods
/// to a host (e.g. a control-plane server), like `nodeName`.
pub const NODE_IDENTITY_KEYS: [&str; 5] = [
    "kubernetes.io/hostname",
    "k3s.io/hostname",
    "k3s.io/internal-ip",
    "k3s.io/external-ip",
    crate::cluster::SERVER_ID_LABEL,
];

/// Why a tenant may not tolerate a taint (`None`: it may), for the
/// resource spec and override patches alike (decision n34). `key` empty
/// with `exists` tolerates every taint; control-plane, critical-addon,
/// cordoned and Kubeify taints keep their nodes to what they are for.
#[must_use]
pub fn refused_toleration(key: &str, exists: bool) -> Option<String> {
    if key.is_empty() {
        return exists.then(|| "Choose which scheduling restriction the app can ignore. You can’t ignore all restrictions.".to_owned());
    }
    let lower = key.to_ascii_lowercase();
    (lower.starts_with("node-role.kubernetes.io/")
        || lower == "criticaladdonsonly"
        || lower == "node.kubernetes.io/unschedulable"
        || lower.contains("kubeify"))
    .then(|| {
        format!(
            "You can’t override {key}. This protects cluster managers, essential services, paused servers and servers reserved by Kubeify."
        )
    })
}

/// Why a tenant may not select nodes by label `key` (`None`: it may), for
/// the resource spec and override patches alike (decision n34):
/// control-plane roles never, and node-identity keys
/// ([`NODE_IDENTITY_KEYS`]) not when the selection is `required` (a
/// node selector or required node affinity pins pods to one host; a
/// preferred one only leans).
#[must_use]
pub fn refused_node_key(key: &str, required: bool) -> Option<String> {
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("node-role.kubernetes.io/") || lower == "node-role.kubernetes.io" {
        return Some(format!("You can’t select cluster managers with {key}."));
    }
    (required && NODE_IDENTITY_KEYS.contains(&lower.as_str())).then(|| {
        format!(
            "Requiring {key} would restrict copies to specific servers. Set it as a preference instead."
        )
    })
}

fn check_scheduling(s: &Scheduling, p: &mut Problems) {
    check_labels(&s.node_selector, "kubernetes/scheduling/node_selector", p);
    check_labels(
        &s.preferred_node_labels,
        "kubernetes/scheduling/preferred_node_labels",
        p,
    );
    for (map, field, required) in [
        (&s.node_selector, "node_selector", true),
        (&s.preferred_node_labels, "preferred_node_labels", false),
    ] {
        for k in map.keys() {
            if let Some(why) = refused_node_key(k, required) {
                p.push(
                    &format!("kubernetes/scheduling/{field}/{k}"),
                    "node_key_refused",
                    why,
                );
            }
        }
    }
    if s.tolerations.len() > MAX_SCHEDULING_ENTRIES {
        p.push(
            "kubernetes/scheduling/tolerations",
            "too_many",
            "Allow up to 32 exceptions to scheduling restrictions.",
        );
    }
    for (i, t) in s.tolerations.iter().enumerate() {
        let field = format!("kubernetes/scheduling/tolerations/{i}");
        if let Some(why) = refused_toleration(&t.key, t.operator == TolerationOperator::Exists) {
            p.push(&field, "toleration_refused", why);
        }
        if !t.key.is_empty() && !is_label_key(&t.key) {
            p.push(
                &format!("{field}/key"),
                "label_key_invalid",
                "Enter the name of the scheduling restriction, with an optional prefix followed by /.",
            );
        }
        match t.operator {
            TolerationOperator::Exists if !t.value.is_empty() => p.push(
                &format!("{field}/value"),
                "value_with_exists",
                "Remove the value when using exists.",
            ),
            TolerationOperator::Equal if t.key.is_empty() => p.push(
                &format!("{field}/key"),
                "required",
                "Enter a key when using equal.",
            ),
            _ => {}
        }
        if !is_label_value(&t.value) {
            p.push(
                &format!("{field}/value"),
                "label_value_invalid",
                "Use up to 63 letters, digits, hyphens, underscores or dots for the scheduling restriction’s value.",
            );
        }
        if t.toleration_seconds.is_some() && t.effect != Some(TaintEffect::NoExecute) {
            p.push(
                &format!("{field}/toleration_seconds"),
                "needs_no_execute",
                "Set a time limit only when the effect is no_execute.",
            );
        }
    }
}

/// Where a canary rollout stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryPhase {
    /// Hold step `index` (its weight) for its pause.
    Step {
        /// Index into the steps.
        index: usize,
        /// Weight of the new release.
        weight: u32,
        /// Seconds to hold it.
        pause_seconds: u32,
    },
    /// Every step passed: move all traffic to the new release.
    Promote,
}

/// The phase after `completed` steps passed.
#[must_use]
pub fn canary_phase(c: &Canary, completed: usize) -> CanaryPhase {
    c.steps
        .get(completed)
        .map_or(CanaryPhase::Promote, |s| CanaryPhase::Step {
            index: completed,
            weight: s.weight_percent,
            pause_seconds: s.pause_seconds,
        })
}

/// Request counters of one Traefik service at a point in time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestCounters {
    /// Every request.
    pub total: u64,
    /// Answers with a 5xx status.
    pub errors: u64,
}

/// What the error-rate gate decided for one step.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ErrorRateVerdict {
    /// Below the threshold.
    Pass {
        /// Observed rate in percent.
        rate_percent: f64,
        /// Requests in the window.
        requests: u64,
    },
    /// Above the threshold: roll back.
    Fail {
        /// Observed rate in percent.
        rate_percent: f64,
        /// Requests in the window.
        requests: u64,
    },
    /// Too few requests to judge (the step passes on pod health).
    TooFewRequests {
        /// Requests in the window.
        requests: u64,
    },
}

/// Judges the canary's error rate between two counter readings.
/// Counters that went backwards (a Traefik restart) count from zero.
#[must_use]
pub fn judge_error_rate(
    before: RequestCounters,
    after: RequestCounters,
    max_percent: u32,
    min_requests: u32,
) -> ErrorRateVerdict {
    let (total, errors) = if after.total < before.total || after.errors < before.errors {
        (after.total, after.errors)
    } else {
        (after.total - before.total, after.errors - before.errors)
    };
    if total < u64::from(min_requests.max(1)) {
        return ErrorRateVerdict::TooFewRequests { requests: total };
    }
    #[allow(clippy::cast_precision_loss, reason = "a percentage for display")]
    let rate = errors as f64 * 100.0 / total as f64;
    if rate > f64::from(max_percent) {
        ErrorRateVerdict::Fail {
            rate_percent: rate,
            requests: total,
        }
    } else {
        ErrorRateVerdict::Pass {
            rate_percent: rate,
            requests: total,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec_with(k: KubernetesSettings) -> ResourceSpec {
        ResourceSpec {
            source: Some(super::super::Source::Image {
                image: "nginx:1.27".into(),
            }),
            ports: vec![super::super::spec::PortConfig {
                container_port: 80,
                protocol: "tcp".into(),
                publish: None,
                defaulted: false,
            }],
            kubernetes: k,
            ..ResourceSpec::default()
        }
    }

    fn codes(spec: &ResourceSpec, kind: ResourceKind) -> Vec<String> {
        spec.validate(kind, "spec")
            .into_iter()
            .map(|e| format!("{}:{}", e.field, e.code))
            .collect()
    }

    #[test]
    fn defaults_are_valid_and_omitted() {
        let spec = spec_with(KubernetesSettings::default());
        assert!(codes(&spec, ResourceKind::App).is_empty());
        let v = serde_json::to_value(&spec).unwrap();
        assert!(v.get("kubernetes").is_none(), "defaults are not serialized");
        let back: ResourceSpec = serde_json::from_value(v).unwrap();
        assert_eq!(back.kubernetes, KubernetesSettings::default());
    }

    #[test]
    fn parses_every_strategy() {
        for (json, name) in [
            (r#"{"type":"rolling"}"#, "rolling"),
            (r#"{"type":"blue_green"}"#, "blue_green"),
            (r#"{"type":"canary"}"#, "canary"),
            (
                r#"{"type":"canary","steps":[{"weight_percent":5,"pause_seconds":0}],"max_error_rate_percent":2}"#,
                "canary",
            ),
        ] {
            let s: RolloutStrategy = serde_json::from_str(json).unwrap();
            assert_eq!(s.as_str(), name);
        }
        assert!(serde_json::from_str::<RolloutStrategy>(r#"{"type":"recreate"}"#).is_err());
    }

    #[test]
    fn canary_steps_must_increase() {
        let spec = spec_with(KubernetesSettings {
            rollout: RolloutStrategy::Canary(Canary {
                steps: vec![
                    CanaryStep {
                        weight_percent: 50,
                        pause_seconds: 10,
                    },
                    CanaryStep {
                        weight_percent: 20,
                        pause_seconds: 7200,
                    },
                    CanaryStep {
                        weight_percent: 100,
                        pause_seconds: 0,
                    },
                ],
                max_error_rate_percent: Some(0),
                min_requests: 20,
            }),
            ..KubernetesSettings::default()
        });
        let c = codes(&spec, ResourceKind::App);
        assert!(
            c.contains(
                &"spec/kubernetes/rollout/steps/1/weight_percent:weights_not_increasing".into()
            ),
            "{c:?}"
        );
        assert!(c.contains(&"spec/kubernetes/rollout/steps/1/pause_seconds:out_of_range".into()));
        assert!(c.contains(&"spec/kubernetes/rollout/steps/2/weight_percent:out_of_range".into()));
        assert!(c.contains(&"spec/kubernetes/rollout/max_error_rate_percent:out_of_range".into()));
    }

    #[test]
    fn strategies_and_autoscaling_only_for_apps() {
        let spec = spec_with(KubernetesSettings {
            rollout: RolloutStrategy::BlueGreen {},
            autoscaling: Some(Autoscaling {
                min_replicas: 1,
                max_replicas: 3,
                cpu_percent: Some(70),
                memory_percent: None,
                custom_metrics: vec![],
            }),
            ..KubernetesSettings::default()
        });
        let c = codes(&spec, ResourceKind::Database);
        assert!(c.contains(&"spec/kubernetes/rollout:strategy_not_supported".into()));
        assert!(c.contains(&"spec/kubernetes/autoscaling:autoscaling_not_supported".into()));
        // CPU utilization needs a CPU limit.
        assert!(c.contains(&"spec/kubernetes/autoscaling/cpu_percent:limit_required".into()));
    }

    #[test]
    fn autoscaling_bounds_and_metrics() {
        let mut spec = spec_with(KubernetesSettings {
            autoscaling: Some(Autoscaling {
                min_replicas: 4,
                max_replicas: 2,
                cpu_percent: None,
                memory_percent: None,
                custom_metrics: vec![CustomMetric {
                    name: "requests per second".into(),
                    target_average_value: "ten".into(),
                }],
            }),
            ..KubernetesSettings::default()
        });
        spec.limits.cpu_millicores = Some(500);
        let c = codes(&spec, ResourceKind::App);
        assert!(c.contains(&"spec/kubernetes/autoscaling/max_replicas:out_of_range".into()));
        assert!(c.contains(
            &"spec/kubernetes/autoscaling/custom_metrics/0/name:metric_name_invalid".into()
        ));
        assert!(c.contains(&"spec/kubernetes/autoscaling/custom_metrics/0/target_average_value:quantity_invalid".into()));
    }

    #[test]
    fn scheduling_validation() {
        let spec = spec_with(KubernetesSettings {
            scheduling: Scheduling {
                node_selector: [("node-role/gpu".to_owned(), "yes please".to_owned())]
                    .into_iter()
                    .collect(),
                tolerations: vec![
                    Toleration {
                        key: String::new(),
                        operator: TolerationOperator::Equal,
                        value: "x".into(),
                        effect: None,
                        toleration_seconds: Some(5),
                    },
                    Toleration {
                        key: "dedicated".into(),
                        operator: TolerationOperator::Exists,
                        value: "x".into(),
                        effect: Some(TaintEffect::NoSchedule),
                        toleration_seconds: None,
                    },
                ],
                ..Scheduling::default()
            },
            storage_class: Some("Fast SSD".into()),
            ..KubernetesSettings::default()
        });
        let c = codes(&spec, ResourceKind::App);
        assert!(
            c.contains(
                &"spec/kubernetes/scheduling/node_selector/node-role/gpu:label_value_invalid"
                    .into()
            ),
            "{c:?}"
        );
        assert!(c.contains(&"spec/kubernetes/scheduling/tolerations/0/key:required".into()));
        assert!(c.contains(
            &"spec/kubernetes/scheduling/tolerations/0/toleration_seconds:needs_no_execute".into()
        ));
        assert!(
            c.contains(&"spec/kubernetes/scheduling/tolerations/1/value:value_with_exists".into())
        );
        assert!(c.contains(&"spec/kubernetes/storage_class:storage_class_invalid".into()));
    }

    fn scheduling_codes(s: Scheduling) -> Vec<String> {
        codes(
            &spec_with(KubernetesSettings {
                scheduling: s,
                ..KubernetesSettings::default()
            }),
            ResourceKind::App,
        )
    }

    fn toleration(key: &str, operator: TolerationOperator) -> Toleration {
        Toleration {
            key: key.into(),
            operator,
            value: String::new(),
            effect: None,
            toleration_seconds: None,
        }
    }

    #[test]
    fn scheduling_refuses_escapes() {
        // Every taint, control-plane, critical-addon, cordoned and Kubeify
        // taints (any case) are never tolerated.
        for (key, op) in [
            ("", TolerationOperator::Exists),
            (
                "node-role.kubernetes.io/control-plane",
                TolerationOperator::Exists,
            ),
            ("node-role.kubernetes.io/master", TolerationOperator::Equal),
            ("CriticalAddonsOnly", TolerationOperator::Exists),
            (
                "node.kubernetes.io/unschedulable",
                TolerationOperator::Exists,
            ),
            ("kubeify.dev/build", TolerationOperator::Exists),
            ("Node-Role.Kubernetes.io/etcd", TolerationOperator::Exists),
        ] {
            let c = scheduling_codes(Scheduling {
                tolerations: vec![toleration(key, op)],
                ..Scheduling::default()
            });
            assert!(
                c.contains(&"spec/kubernetes/scheduling/tolerations/0:toleration_refused".into()),
                "{key}: {c:?}"
            );
        }
        // Node selectors (required) on control-plane roles and node
        // identities are refused.
        for key in [
            "node-role.kubernetes.io/control-plane",
            "kubernetes.io/hostname",
            "k3s.io/hostname",
            "k3s.io/internal-ip",
            "k3s.io/external-ip",
            "kubeify.dev/server-id",
        ] {
            let c = scheduling_codes(Scheduling {
                node_selector: [(key.to_owned(), "x".to_owned())].into_iter().collect(),
                ..Scheduling::default()
            });
            assert!(
                c.contains(&format!(
                    "spec/kubernetes/scheduling/node_selector/{key}:node_key_refused"
                )),
                "{key}: {c:?}"
            );
        }
        // Preferred labels: control-plane roles are refused, identities
        // only lean and are allowed.
        let c = scheduling_codes(Scheduling {
            preferred_node_labels: [
                (
                    "node-role.kubernetes.io/master".to_owned(),
                    "true".to_owned(),
                ),
                ("kubernetes.io/hostname".to_owned(), "n1".to_owned()),
            ]
            .into_iter()
            .collect(),
            ..Scheduling::default()
        });
        assert_eq!(
            c,
            vec![
                "spec/kubernetes/scheduling/preferred_node_labels/node-role.kubernetes.io/master:node_key_refused".to_owned()
            ]
        );
        // Ordinary scheduling passes.
        let c = scheduling_codes(Scheduling {
            node_selector: [("disktype".to_owned(), "ssd".to_owned())]
                .into_iter()
                .collect(),
            tolerations: vec![
                toleration("dedicated", TolerationOperator::Exists),
                Toleration {
                    value: "gpu".into(),
                    ..toleration("pool", TolerationOperator::Equal)
                },
            ],
            ..Scheduling::default()
        });
        assert!(c.is_empty(), "{c:?}");
    }

    #[test]
    fn scheduling_rules_are_shared() {
        assert!(
            refused_toleration("", false).is_none(),
            "Equal with no key is a shape error"
        );
        assert!(refused_toleration("", true).is_some());
        assert!(refused_node_key("kubernetes.io/hostname", false).is_none());
        assert!(refused_node_key("Kubernetes.io/Hostname", true).is_some());
        assert!(refused_node_key("topology.kubernetes.io/zone", true).is_none());
    }

    #[test]
    fn quantities_and_names() {
        for ok in ["1", "500m", "1.5", "2Gi", "1e3", "100k"] {
            assert!(is_quantity(ok), "{ok}");
        }
        for bad in ["", "m", "1.2.3", "10 req", "5x", "e3"] {
            assert!(!is_quantity(bad), "{bad}");
        }
        assert!(is_label_key("kubernetes.io/hostname"));
        assert!(is_label_key("disktype"));
        assert!(!is_label_key("-bad"));
        assert!(is_dns_label("kb-shop-prod-1a2b3c"));
        assert!(!is_dns_label("Shop"));
    }

    #[test]
    fn canary_phases() {
        let c = Canary::default();
        assert_eq!(
            canary_phase(&c, 0),
            CanaryPhase::Step {
                index: 0,
                weight: 10,
                pause_seconds: 60
            }
        );
        assert_eq!(
            canary_phase(&c, 1),
            CanaryPhase::Step {
                index: 1,
                weight: 50,
                pause_seconds: 60
            }
        );
        assert_eq!(canary_phase(&c, 2), CanaryPhase::Promote);
    }

    #[test]
    fn error_rate_gate() {
        let b = RequestCounters {
            total: 100,
            errors: 1,
        };
        assert_eq!(
            judge_error_rate(
                b,
                RequestCounters {
                    total: 110,
                    errors: 1
                },
                5,
                20
            ),
            ErrorRateVerdict::TooFewRequests { requests: 10 }
        );
        assert!(matches!(
            judge_error_rate(
                b,
                RequestCounters {
                    total: 200,
                    errors: 11
                },
                5,
                20
            ),
            ErrorRateVerdict::Fail { requests: 100, .. }
        ));
        assert!(matches!(
            judge_error_rate(
                b,
                RequestCounters {
                    total: 200,
                    errors: 4
                },
                5,
                20
            ),
            ErrorRateVerdict::Pass { requests: 100, .. }
        ));
        // A Traefik restart resets the counters.
        assert!(matches!(
            judge_error_rate(
                b,
                RequestCounters {
                    total: 50,
                    errors: 50
                },
                5,
                20
            ),
            ErrorRateVerdict::Fail { requests: 50, .. }
        ));
    }
}
