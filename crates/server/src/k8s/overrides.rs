//! Per-resource override patches (spec §7 "add a validated override patch
//! per resource (advanced mode)").
//!
//! A resource holds a list of patches, each aimed at one rendered object
//! (`Kind/name`, as the YAML view lists them) and written either as a JSON
//! Patch (RFC 6902: precise list edits) or a JSON Merge Patch (RFC 7386:
//! nested maps; lists are replaced). Strategic merge patches are not
//! offered: they need the API server's schema, and JSON Patch covers list
//! edits explicitly.
//!
//! Patches are applied after rendering, on every apply (deploys and the
//! drift reconciler), and **validated** each time ([`apply`]) against an
//! **allow-list**: the patched object is compared with the rendered one
//! field by field, and every field that differs must be one of the
//! documented patchable fields of its kind ([`PATCHABLE`]). Anything else
//! — images, commands, environment, volumes, security contexts, service
//! accounts, scheduling outside the safe set, Service types, addresses and
//! ports, IngressRoute rules, TLS and services, Middleware and
//! NetworkPolicy and PodDisruptionBudget specs — is refused with the path
//! and the reason. Secrets, ConfigMaps, the namespace and its
//! ServiceAccount, quotas and limit ranges cannot be targeted at all.
//!
//! Patchable fields:
//!
//! | kind | fields |
//! |------|--------|
//! | every kind | `metadata.annotations` and `metadata.labels`, except reserved keys (Kubeify's, `kubernetes.io`, `k8s.io`, Traefik, k3s/ServiceLB, MetalLB prefixes; `app.kubernetes.io/*` labels are fine but `managed-by`) |
//! | Deployment, StatefulSet, CronJob | pod template annotations and labels (same key rules); per container `resources` and the probes' timing (`initialDelaySeconds`, `periodSeconds`, `timeoutSeconds`, `failureThreshold`, `successThreshold`); `terminationGracePeriodSeconds`; `affinity` (no `node-role` keys, no `matchFields`); `topologySpreadConstraints`; `tolerations` (none for every taint, `node-role`, `CriticalAddonsOnly` or `unschedulable`) |
//! | Deployment | `strategy.rollingUpdate.maxSurge` / `maxUnavailable`, `revisionHistoryLimit`, `minReadySeconds`, `progressDeadlineSeconds` |
//! | StatefulSet | `revisionHistoryLimit`, `minReadySeconds` |
//! | CronJob | `successfulJobsHistoryLimit`, `failedJobsHistoryLimit` |
//! | HorizontalPodAutoscaler | `metrics` (no `External` metrics), `behavior` |
//! | PersistentVolumeClaim | `resources.requests.storage`, increases only |
//!
//! On top of the allow-list, the patched objects pass the runtime policy
//! again ([`super::policy::check_object`]) and the final checks of the
//! rendered set ([`super::policy::check_rendered`]: images are the
//! release's pinned images, Services keep their type and addresses, pods
//! reference only the resource's own Secrets), and the API saves a patch
//! only after a server-side `dryRun=All` apply of the patched objects
//! succeeds (when the environment is bound to a cluster).
//!
//! Quotas: Kubeify's own quota check counts the spec (replicas, limits),
//! and the namespace ResourceQuota caps what a `resources` patch could add.

use kubeify_core::deploy::RuntimePolicy;
use kubeify_core::error::FieldError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::policy::check_object;
use super::render::{Kind, Object};

/// Most patches per resource.
pub const MAX_PATCHES: usize = 32;
/// Largest serialized patch.
pub const MAX_PATCH_BYTES: usize = 64 * 1024;

/// How a patch is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = KubernetesPatchType)]
pub enum PatchType {
    /// RFC 6902 JSON Patch (a list of operations).
    Json,
    /// RFC 7386 JSON Merge Patch (an object merged in; `null` removes).
    Merge,
}

/// One override patch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = KubernetesOverridePatch)]
pub struct OverridePatch {
    /// The object: `Kind/name` (e.g. `Deployment/web`).
    pub target: String,
    /// Patch format.
    #[serde(rename = "type")]
    pub patch_type: PatchType,
    /// The patch.
    #[schema(value_type = Object)]
    pub patch: Value,
}

fn err(field: String, code: &str, message: impl Into<String>) -> FieldError {
    FieldError {
        field,
        code: code.to_owned(),
        message: message.into(),
    }
}

/// Kinds a patch can never target, with the reason.
fn unpatchable_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "Secret" => Some(
            "Secrets are managed by Kubeify (variables, files, certificates) and cannot be patched",
        ),
        "ConfigMap" => {
            Some("ConfigMaps are managed by Kubeify (variables, files) and cannot be patched")
        }
        "Namespace" => Some("the namespace belongs to the environment and cannot be patched"),
        "ServiceAccount" => Some("the workload ServiceAccount cannot be patched"),
        "ResourceQuota" | "LimitRange" => {
            Some("quotas and limit ranges belong to the environment and cannot be patched")
        }
        "Job" => Some("hook Jobs are rendered per deployment and cannot be patched"),
        _ => None,
    }
}

/// Checks the patches' shape (before any rendering).
#[must_use]
pub fn check_shape(patches: &[OverridePatch]) -> Vec<FieldError> {
    let mut out = Vec::new();
    if patches.len() > MAX_PATCHES {
        out.push(err(
            "patches".into(),
            "too_many",
            format!("at most {MAX_PATCHES} patches"),
        ));
    }
    for (i, p) in patches.iter().enumerate() {
        let f = |s: &str| format!("patches/{i}/{s}");
        match p.target.split_once('/') {
            Some((kind, name)) if Kind::parse(kind).is_some() && !name.is_empty() => {
                if let Some(why) = unpatchable_kind(kind) {
                    let code = match kind {
                        "Secret" => "target_secret",
                        "Namespace" => "target_namespace",
                        _ => "target_not_patchable",
                    };
                    out.push(err(f("target"), code, why));
                }
            }
            _ => out.push(err(
                f("target"),
                "target_invalid",
                "Kind/name of a rendered object, e.g. Deployment/web",
            )),
        }
        if serde_json::to_vec(&p.patch).map_or(usize::MAX, |b| b.len()) > MAX_PATCH_BYTES {
            out.push(err(f("patch"), "too_large", "at most 64 KiB"));
        }
        match p.patch_type {
            PatchType::Json => {
                if serde_json::from_value::<json_patch::Patch>(p.patch.clone()).is_err() {
                    out.push(err(
                        f("patch"),
                        "json_patch_invalid",
                        "a list of RFC 6902 operations ({\"op\": \"add\", \"path\": \"/spec/...\", \"value\": ...})",
                    ));
                }
            }
            PatchType::Merge => {
                if !p.patch.is_object() {
                    out.push(err(
                        f("patch"),
                        "merge_patch_invalid",
                        "a JSON object (RFC 7386 merge patch)",
                    ));
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------ allow-list

/// What a patchable field's new value must satisfy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    /// Any value.
    Any,
    /// The last path segment is an annotation key that is not reserved.
    AnnotationKey,
    /// The last path segment is a label key that is not reserved.
    LabelKey,
    /// The whole list (checked once): no toleration of control-plane,
    /// critical-addon or unschedulable taints, none for every taint.
    Tolerations,
    /// The whole affinity (checked once): no `node-role` keys, no
    /// `matchFields` (node name pinning).
    Affinity,
    /// The whole metric list (checked once): no `External` metrics.
    Metrics,
    /// A storage request that may only grow.
    StorageIncrease,
}

/// One patchable field: a path pattern (`*` one segment, a trailing `**`
/// the field and anything below it) and its check.
struct Allowed {
    pattern: String,
    check: Check,
    /// The pointer the check reads (subtree checks), relative to the
    /// object.
    root: Option<String>,
}

const PROBES: [&str; 3] = ["readinessProbe", "livenessProbe", "startupProbe"];
const PROBE_TIMING: [&str; 5] = [
    "initialDelaySeconds",
    "periodSeconds",
    "timeoutSeconds",
    "failureThreshold",
    "successThreshold",
];

/// The pod template of a workload kind.
fn pod_template(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Deployment | Kind::StatefulSet => Some("spec/template"),
        Kind::CronJob => Some("spec/jobTemplate/spec/template"),
        _ => None,
    }
}

fn allowed_fields(kind: Kind) -> Vec<Allowed> {
    let a = |pattern: String, check: Check| Allowed {
        pattern,
        check,
        root: None,
    };
    let subtree = |root: String, check: Check| Allowed {
        pattern: format!("{root}/**"),
        check,
        root: Some(format!("/{root}")),
    };
    let mut out = vec![
        a("metadata/annotations/*".into(), Check::AnnotationKey),
        a("metadata/labels/*".into(), Check::LabelKey),
    ];
    if let Some(t) = pod_template(kind) {
        out.push(a(
            format!("{t}/metadata/annotations/*"),
            Check::AnnotationKey,
        ));
        out.push(a(format!("{t}/metadata/labels/*"), Check::LabelKey));
        out.push(a(format!("{t}/spec/containers/*/resources/**"), Check::Any));
        for p in PROBES {
            for f in PROBE_TIMING {
                out.push(a(format!("{t}/spec/containers/*/{p}/{f}"), Check::Any));
            }
        }
        out.push(a(
            format!("{t}/spec/terminationGracePeriodSeconds"),
            Check::Any,
        ));
        out.push(subtree(format!("{t}/spec/affinity"), Check::Affinity));
        out.push(a(
            format!("{t}/spec/topologySpreadConstraints/**"),
            Check::Any,
        ));
        out.push(subtree(format!("{t}/spec/tolerations"), Check::Tolerations));
    }
    match kind {
        Kind::Deployment => {
            for f in [
                "spec/strategy/rollingUpdate/maxSurge",
                "spec/strategy/rollingUpdate/maxUnavailable",
                "spec/revisionHistoryLimit",
                "spec/minReadySeconds",
                "spec/progressDeadlineSeconds",
            ] {
                out.push(a(f.into(), Check::Any));
            }
        }
        Kind::StatefulSet => {
            for f in ["spec/revisionHistoryLimit", "spec/minReadySeconds"] {
                out.push(a(f.into(), Check::Any));
            }
        }
        Kind::CronJob => {
            for f in [
                "spec/successfulJobsHistoryLimit",
                "spec/failedJobsHistoryLimit",
            ] {
                out.push(a(f.into(), Check::Any));
            }
        }
        Kind::HorizontalPodAutoscaler => {
            out.push(subtree("spec/metrics".into(), Check::Metrics));
            out.push(a("spec/behavior/**".into(), Check::Any));
        }
        Kind::PersistentVolumeClaim => {
            out.push(a(
                "spec/resources/requests/storage".into(),
                Check::StorageIncrease,
            ));
        }
        _ => {}
    }
    out
}

/// The patchable fields per kind, as documented (JSON pointers with `*`
/// for any list index or key). For the docs and the UI.
pub const PATCHABLE: &[(&str, &str)] = &[
    (
        "every kind",
        "/metadata/annotations/*, /metadata/labels/* (no reserved keys)",
    ),
    (
        "Deployment, StatefulSet, CronJob",
        "pod template /metadata/annotations/*, /metadata/labels/*; /spec/containers/*/resources; probe timing (initialDelaySeconds, periodSeconds, timeoutSeconds, failureThreshold, successThreshold); /spec/terminationGracePeriodSeconds; /spec/affinity; /spec/topologySpreadConstraints; /spec/tolerations",
    ),
    (
        "Deployment",
        "/spec/strategy/rollingUpdate/maxSurge, maxUnavailable; /spec/revisionHistoryLimit; /spec/minReadySeconds; /spec/progressDeadlineSeconds",
    ),
    (
        "StatefulSet",
        "/spec/revisionHistoryLimit; /spec/minReadySeconds",
    ),
    (
        "CronJob",
        "/spec/successfulJobsHistoryLimit; /spec/failedJobsHistoryLimit",
    ),
    (
        "HorizontalPodAutoscaler",
        "/spec/metrics (no External metrics); /spec/behavior",
    ),
    (
        "PersistentVolumeClaim",
        "/spec/resources/requests/storage (increases only)",
    ),
];

fn matches(pattern: &str, path: &[String]) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let mut i = 0;
    for (n, p) in pat.iter().enumerate() {
        if *p == "**" && n == pat.len() - 1 {
            return true;
        }
        match path.get(i) {
            Some(seg) if *p == "*" || *p == seg => i += 1,
            _ => return false,
        }
    }
    i == path.len()
}

/// The leaf paths where `before` and `after` differ (object keys and list
/// indexes as segments). Lists of different lengths differ as a whole.
fn diff(
    before: Option<&Value>,
    after: Option<&Value>,
    path: &mut Vec<String>,
    out: &mut Vec<Vec<String>>,
) {
    match (before, after) {
        (Some(a), Some(b)) if a == b => {}
        (None, None) => {}
        (Some(Value::Object(a)), Some(Value::Object(b))) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                path.push(k.clone());
                diff(a.get(k), b.get(k), path, out);
                path.pop();
            }
        }
        (Some(Value::Array(a)), Some(Value::Array(b))) if a.len() == b.len() => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                path.push(i.to_string());
                diff(Some(x), Some(y), path, out);
                path.pop();
            }
        }
        (None, Some(Value::Object(m))) | (Some(Value::Object(m)), None) if !m.is_empty() => {
            let added = before.is_none();
            for (k, v) in m {
                path.push(k.clone());
                if added {
                    diff(None, Some(v), path, out);
                } else {
                    diff(Some(v), None, path, out);
                }
                path.pop();
            }
        }
        _ => out.push(path.clone()),
    }
}

fn pointer(path: &[String]) -> String {
    path.iter()
        .map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1")))
        .collect()
}

/// Key prefixes (before `/`) that belong to Kubeify, Kubernetes, Traefik,
/// k3s/ServiceLB or MetalLB: annotations and labels under them change
/// behaviour (ingress class, ServiceLB pools, load balancer addresses,
/// AppArmor/seccomp, kube-proxy) and are refused.
const RESERVED_DOMAINS: [&str; 9] = [
    "kubeify.dev",
    "kubernetes.io",
    "k8s.io",
    "traefik.io",
    "containo.us",
    "cattle.io",
    "k3s.io",
    "metallb.universe.tf",
    "metallb.io",
];

/// Names a key without a prefix may not contain.
const RESERVED_BARE: [&str; 8] = [
    "kubeify",
    "kubernetes",
    "k8s",
    "traefik",
    "containo",
    "cattle",
    "k3s",
    "metallb",
];

/// Why an annotation or label key is reserved (`None`: free to use).
fn reserved_key(key: &str, label: bool) -> Option<String> {
    let Some((prefix, _)) = key.split_once('/') else {
        // A key without a prefix: refused when it names a reserved owner
        // (a controller reading `traefik-…` or `kubeify-…` keys).
        let bare = key.to_ascii_lowercase();
        return RESERVED_BARE.iter().any(|n| bare.contains(n)).then(|| {
            format!("{key} names a reserved owner; Kubeify, Kubernetes, Traefik, k3s and MetalLB keys cannot be patched")
        });
    };
    let prefix = prefix.to_ascii_lowercase();
    if label && prefix == "app.kubernetes.io" {
        return (key == super::labels::MANAGED_BY).then(|| format!("{key} is managed by Kubeify"));
    }
    let owned = RESERVED_DOMAINS
        .iter()
        .any(|d| prefix == *d || prefix.ends_with(&format!(".{d}")))
        || prefix.contains("traefik");
    owned.then(|| {
        format!("{key} uses a reserved prefix ({prefix}); Kubeify, Kubernetes, Traefik, k3s and MetalLB keys cannot be patched")
    })
}

fn str_at<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_default()
}

/// Why a toleration list is refused.
fn check_tolerations(v: Option<&Value>) -> Option<String> {
    for t in v.and_then(Value::as_array).into_iter().flatten() {
        let key = str_at(t, "key");
        let op = str_at(t, "operator");
        if key.is_empty() && op == "Exists" {
            return Some("a toleration of every taint is not allowed".into());
        }
        if key.starts_with("node-role.kubernetes.io/")
            || key == "CriticalAddonsOnly"
            || key == "node.kubernetes.io/unschedulable"
            || key.contains("kubeify")
        {
            return Some(format!(
                "tolerating {key} is not allowed (control-plane, critical-addon, cordoned and Kubeify taints)"
            ));
        }
    }
    None
}

/// Why an affinity is refused.
/// Node labels that name one node: a required affinity on them pins pods
/// to a host (e.g. a control-plane server), like `nodeName`.
const NODE_IDENTITY_KEYS: [&str; 5] = [
    "kubernetes.io/hostname",
    "k3s.io/hostname",
    "k3s.io/internal-ip",
    "k3s.io/external-ip",
    kubeify_core::cluster::SERVER_ID_LABEL,
];

fn check_affinity(v: Option<&Value>) -> Option<String> {
    let v = v?;
    if let Some(na) = v.get("nodeAffinity")
        && let Some(why) = check_node_affinity(na)
    {
        return Some(why);
    }
    for kind in ["podAffinity", "podAntiAffinity"] {
        if let Some(pa) = v.get(kind)
            && let Some(why) = check_pod_affinity(kind, pa)
        {
            return Some(why);
        }
    }
    None
}

fn check_node_affinity(na: &Value) -> Option<String> {
    let mut terms: Vec<(&Value, bool)> = Vec::new();
    if let Some(r) = na.pointer("/requiredDuringSchedulingIgnoredDuringExecution/nodeSelectorTerms")
    {
        terms.extend(r.as_array().into_iter().flatten().map(|t| (t, true)));
    }
    for p in na
        .get("preferredDuringSchedulingIgnoredDuringExecution")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(t) = p.get("preference") {
            terms.push((t, false));
        }
    }
    for (t, required) in terms {
        if t.get("matchFields")
            .is_some_and(|m| m.as_array().is_none_or(|a| !a.is_empty()))
        {
            return Some(
                "node affinity by matchFields (pinning a node by name) is not allowed".into(),
            );
        }
        for e in t
            .get("matchExpressions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let key = str_at(e, "key");
            if key.starts_with("node-role.kubernetes.io/") {
                return Some(format!(
                    "node affinity on {key} (control-plane placement) is not allowed"
                ));
            }
            if required && NODE_IDENTITY_KEYS.contains(&key) {
                return Some(format!(
                    "required node affinity on {key} pins pods to particular nodes and is not allowed (a preferred one is)"
                ));
            }
        }
    }
    None
}

/// Pod (anti-)affinity terms may only look at pods of the namespace itself:
/// `namespaces` or a `namespaceSelector` would probe or co-locate with other
/// tenants' pods.
fn check_pod_affinity(kind: &str, pa: &Value) -> Option<String> {
    let mut terms: Vec<&Value> = Vec::new();
    terms.extend(
        pa.get("requiredDuringSchedulingIgnoredDuringExecution")
            .and_then(Value::as_array)
            .into_iter()
            .flatten(),
    );
    for p in pa
        .get("preferredDuringSchedulingIgnoredDuringExecution")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(t) = p.get("podAffinityTerm") {
            terms.push(t);
        }
    }
    for t in terms {
        let named = t
            .get("namespaces")
            .is_some_and(|n| n.as_array().is_none_or(|a| !a.is_empty()));
        if named || t.get("namespaceSelector").is_some_and(|s| !s.is_null()) {
            return Some(format!(
                "{kind} terms may only select pods of the resource's own namespace (no namespaces or namespaceSelector)"
            ));
        }
    }
    None
}

/// Why an HPA metric list is refused.
fn check_metrics(v: Option<&Value>) -> Option<String> {
    for m in v.and_then(Value::as_array).into_iter().flatten() {
        let t = str_at(m, "type");
        if !matches!(t, "Resource" | "Pods" | "ContainerResource" | "Object") {
            return Some(format!(
                "metric type {t:?} is not allowed (Resource, Pods, ContainerResource, Object)"
            ));
        }
    }
    None
}

/// A Kubernetes quantity in base units (`512Mi`, `1G`, `1.5Gi`, `100`).
#[must_use]
pub fn quantity(s: &str) -> Option<f64> {
    let s = s.trim();
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (num, suffix) = s.split_at(split);
    let n: f64 = num.parse().ok()?;
    let mult = match suffix {
        "" => 1.0,
        "m" => 1e-3,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "P" => 1e15,
        "E" => 1e18,
        "Ki" => 1024.0,
        "Mi" => 1024.0_f64.powi(2),
        "Gi" => 1024.0_f64.powi(3),
        "Ti" => 1024.0_f64.powi(4),
        "Pi" => 1024.0_f64.powi(5),
        "Ei" => 1024.0_f64.powi(6),
        _ => return None,
    };
    Some(n * mult)
}

fn check_storage(before: Option<&Value>, after: Option<&Value>) -> Option<String> {
    let size = |v: Option<&Value>| v.and_then(Value::as_str).and_then(quantity);
    match (size(before), size(after)) {
        (Some(b), Some(a)) if a >= b => None,
        (Some(_), Some(_)) => Some("storage can only grow (claims cannot shrink)".into()),
        _ => Some("the storage request must be a quantity such as 20Gi".into()),
    }
}

/// Every field a patch changed that is not patchable, with the reason.
fn refusals(kind: Kind, before: &Value, after: &Value) -> Vec<(String, &'static str, String)> {
    let mut changed = Vec::new();
    diff(Some(before), Some(after), &mut Vec::new(), &mut changed);
    let rules = allowed_fields(kind);
    let mut out = Vec::new();
    let mut roots: Vec<(String, Check)> = Vec::new();
    for path in changed {
        let ptr = pointer(&path);
        let Some(rule) = rules.iter().find(|r| matches(&r.pattern, &path)) else {
            out.push((
                ptr.clone(),
                "field_not_patchable",
                format!(
                    "{ptr} cannot be patched on a {} (only documented fields are patchable: annotations, labels, resources, probe timing, scheduling and rollout settings)",
                    kind.as_str()
                ),
            ));
            continue;
        };
        let last = path.last().map(String::as_str).unwrap_or_default();
        match rule.check {
            Check::Any => {}
            Check::AnnotationKey => {
                if let Some(why) = reserved_key(last, false) {
                    out.push((ptr, "annotation_reserved", why));
                }
            }
            Check::LabelKey => {
                if let Some(why) = reserved_key(last, true) {
                    out.push((ptr, "label_reserved", why));
                }
            }
            Check::StorageIncrease => {
                if let Some(why) = check_storage(before.pointer(&ptr), after.pointer(&ptr)) {
                    out.push((ptr, "storage_shrink", why));
                }
            }
            Check::Tolerations | Check::Affinity | Check::Metrics => {
                if let Some(root) = &rule.root
                    && !roots.iter().any(|(r, _)| r == root)
                {
                    roots.push((root.clone(), rule.check));
                }
            }
        }
    }
    for (root, check) in roots {
        let v = after.pointer(&root);
        let (code, why) = match check {
            Check::Tolerations => ("toleration_refused", check_tolerations(v)),
            Check::Affinity => ("affinity_refused", check_affinity(v)),
            _ => ("metric_refused", check_metrics(v)),
        };
        if let Some(why) = why {
            out.push((root, code, why));
        }
    }
    out
}

/// Applies `patches` to `objects` and validates the result against the
/// allow-list and `policy`. Returns the patched objects, or every problem
/// found.
pub fn apply(
    objects: &[Object],
    patches: &[OverridePatch],
    policy: &RuntimePolicy,
) -> Result<Vec<Object>, Vec<FieldError>> {
    let mut problems = check_shape(patches);
    if !problems.is_empty() {
        return Err(problems);
    }
    let mut out = objects.to_vec();
    for (i, p) in patches.iter().enumerate() {
        let f = |s: &str| format!("patches/{i}/{s}");
        let Some(obj) = out.iter_mut().find(|o| o.key() == p.target) else {
            problems.push(err(
                f("target"),
                "target_unknown",
                format!(
                    "{} is not rendered for this resource (see the YAML view for the objects)",
                    p.target
                ),
            ));
            continue;
        };
        if let Some(why) = unpatchable_kind(obj.kind.as_str()) {
            problems.push(err(f("target"), "target_not_patchable", why));
            continue;
        }
        let before = obj.body.clone();
        let mut body = obj.body.clone();
        match p.patch_type {
            PatchType::Json => {
                let ops: json_patch::Patch = match serde_json::from_value(p.patch.clone()) {
                    Ok(ops) => ops,
                    Err(e) => {
                        problems.push(err(f("patch"), "json_patch_invalid", e.to_string()));
                        continue;
                    }
                };
                if let Err(e) = json_patch::patch(&mut body, &ops) {
                    problems.push(err(f("patch"), "patch_failed", e.to_string()));
                    continue;
                }
            }
            PatchType::Merge => json_patch::merge(&mut body, &p.patch),
        }
        let refused = refusals(obj.kind, &before, &body);
        let allowed = refused.is_empty();
        for (_, code, why) in refused {
            problems.push(err(f("patch"), code, why));
        }
        if !allowed {
            continue;
        }
        for v in check_object(obj.kind.as_str(), &body, policy) {
            problems.push(err(
                f("patch"),
                "policy_violation",
                format!("{} ({}: {})", v.message, v.rule, v.field),
            ));
        }
        obj.body = body;
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(problems)
    }
}

#[cfg(test)]
#[path = "overrides_tests.rs"]
mod tests;
