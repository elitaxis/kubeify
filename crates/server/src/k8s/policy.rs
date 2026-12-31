//! Runtime policies in Kubernetes mode (spec §4, §7 "Pod Security
//! Admission levels mapped from runtime policies").
//!
//! Two layers, so neither a bug in the renderer nor an override patch can
//! run what the policy blocks:
//!
//! 1. **Pod Security Admission** on the namespace ([`psa_levels`]): the
//!    API server itself refuses pods above the level.
//! 2. **Kubeify's own check** ([`check_object`]) of every object it
//!    applies, after override patches: the same rules as Docker mode,
//!    read from the pod spec (privileged, added capabilities, host
//!    namespaces and ports, hostPath and runtime sockets, root user).
//!
//! | runtime policy                                   | PSA `enforce` | PSA `warn`/`audit` |
//! |--------------------------------------------------|---------------|--------------------|
//! | the four host-escape rules on (default)          | `baseline`    | `baseline`         |
//! | … plus `block_root_user`                         | `baseline`    | `restricted`       |
//! | any of privileged/host network/host path/socket off | `privileged` | `privileged`      |
//!
//! `restricted` is never *enforced* on a namespace: one-click databases are
//! exempt from `block_root_user` (their images start as root and drop
//! privileges) and share the environment's namespace. Kubeify's check
//! enforces non-root per workload instead (`runAsNonRoot`, all
//! capabilities dropped).

use kubeify_core::deploy::RuntimePolicy;
use kubeify_core::deploy::Violation;
use kubeify_core::deploy::policy::exposes_runtime_socket;
use serde_json::Value;

/// Capabilities Pod Security `baseline` allows adding.
pub const BASELINE_CAPABILITIES: &[&str] = &[
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];

/// PSA levels of a namespace: `(enforce, warn_and_audit)`.
#[must_use]
pub fn psa_levels(p: &RuntimePolicy) -> (&'static str, &'static str) {
    let host_escape_blocked = p.block_privileged
        && p.block_host_network
        && p.block_host_path_mounts
        && p.block_docker_socket_mounts;
    if !host_escape_blocked {
        ("privileged", "privileged")
    } else if p.block_root_user {
        ("baseline", "restricted")
    } else {
        ("baseline", "baseline")
    }
}

fn v(rule: &str, field: String, message: &str) -> Violation {
    Violation {
        rule: rule.to_owned(),
        field,
        message: message.to_owned(),
    }
}

/// JSON pointer of the pod spec inside an object of `kind`.
#[must_use]
pub fn pod_spec_pointer(kind: &str) -> Option<&'static str> {
    match kind {
        "Pod" => Some("/spec"),
        "Deployment" | "StatefulSet" | "Job" | "ReplicaSet" | "DaemonSet" => {
            Some("/spec/template/spec")
        }
        "CronJob" => Some("/spec/jobTemplate/spec/template/spec"),
        _ => None,
    }
}

fn is_true(v: &Value, ptr: &str) -> bool {
    v.pointer(ptr).and_then(Value::as_bool) == Some(true)
}

fn is_root(v: &Value, ptr: &str) -> bool {
    v.pointer(ptr).and_then(Value::as_i64) == Some(0)
}

/// Checks one object (any kind; only pod templates carry rules) against
/// the policy. `require_non_root`: the workload must run as non-root
/// (`block_root_user`, not exempt).
#[must_use]
pub fn check_object(kind: &str, obj: &Value, policy: &RuntimePolicy) -> Vec<Violation> {
    let Some(ptr) = pod_spec_pointer(kind) else {
        return Vec::new();
    };
    let Some(pod) = obj.pointer(ptr) else {
        return Vec::new();
    };
    check_pod(pod, ptr, policy)
}

/// Checks a pod spec.
#[must_use]
pub fn check_pod(pod: &Value, base: &str, policy: &RuntimePolicy) -> Vec<Violation> {
    let mut out = Vec::new();
    if policy.block_host_network {
        for (field, what) in [
            ("hostNetwork", "the host network"),
            ("hostPID", "the host's process namespace"),
            ("hostIPC", "the host's IPC namespace"),
        ] {
            if is_true(pod, &format!("/{field}")) {
                out.push(v(
                    "block_host_network",
                    format!("{base}/{field}"),
                    &format!("{what} is blocked by the runtime policy"),
                ));
            }
        }
    }
    if let Some(vols) = pod.get("volumes").and_then(Value::as_array) {
        for (i, vol) in vols.iter().enumerate() {
            let Some(path) = vol.pointer("/hostPath/path").and_then(Value::as_str) else {
                continue;
            };
            let field = format!("{base}/volumes/{i}/hostPath");
            if policy.block_docker_socket_mounts && exposes_runtime_socket(path) {
                out.push(v(
                    "block_docker_socket_mounts",
                    field.clone(),
                    "mounting a container runtime socket is blocked by the runtime policy",
                ));
            }
            if policy.block_host_path_mounts {
                out.push(v(
                    "block_host_path_mounts",
                    field,
                    "host path mounts are blocked by the runtime policy",
                ));
            }
        }
    }
    if policy.block_root_user {
        if is_root(pod, "/securityContext/runAsUser") {
            out.push(v(
                "block_root_user",
                format!("{base}/securityContext/runAsUser"),
                "running as root is blocked by the runtime policy",
            ));
        }
        if pod
            .pointer("/securityContext/runAsNonRoot")
            .and_then(Value::as_bool)
            == Some(false)
        {
            out.push(v(
                "block_root_user",
                format!("{base}/securityContext/runAsNonRoot"),
                "running as root is blocked by the runtime policy",
            ));
        }
    }
    if policy.block_privileged {
        check_pod_privileges(pod, base, &mut out);
    }
    let pod_non_root = is_true(pod, "/securityContext/runAsNonRoot");
    for list in ["initContainers", "containers", "ephemeralContainers"] {
        let Some(cs) = pod.get(list).and_then(Value::as_array) else {
            continue;
        };
        for (i, c) in cs.iter().enumerate() {
            let cbase = format!("{base}/{list}/{i}");
            check_container(c, &cbase, policy, pod_non_root, &mut out);
        }
    }
    out
}

/// Final checks of a resource's rendered and patched objects, after the
/// override allow-list (defense in depth; the reasons name the object):
///
/// - every container image (init and ephemeral included) is one of
///   `images` (the releases' pinned images, which passed the allowed
///   sources at the deploy entry point), pinned by digest when
///   `require_digest`;
/// - pods reference only Secrets rendered for the resource (environment,
///   files, pull credentials): never another Secret of the namespace;
/// - Services keep a plain type (`ClusterIP`, `NodePort`, `LoadBalancer`)
///   and never carry `externalIPs`, an `externalName`, a requested load
///   balancer address or source ranges (CVE-2020-8554);
/// - pods are scheduled by the tenant rules of the spec and overrides
///   ([`scheduling_refusals`]): no `nodeName`, no node selector or
///   required node affinity on node identities, nothing on control-plane
///   roles, no tolerations of every taint or of control-plane,
///   critical-addon, cordoned or Kubeify taints, no pod affinity across
///   namespaces.
#[must_use]
pub fn check_rendered(
    objects: &[super::render::Object],
    images: &[&str],
    require_digest: bool,
) -> Vec<String> {
    use super::render::Kind;
    let secrets: Vec<&str> = objects
        .iter()
        .filter(|o| o.kind == Kind::Secret)
        .map(|o| o.name.as_str())
        .collect();
    let mut out = Vec::new();
    for o in objects {
        if o.kind == Kind::Service {
            let spec = o.body.get("spec").cloned().unwrap_or_default();
            let ty = spec
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("ClusterIP");
            if !matches!(ty, "ClusterIP" | "NodePort" | "LoadBalancer") {
                out.push(format!("{}: Service type {ty} is not allowed", o.key()));
            }
            for f in [
                "externalIPs",
                "externalName",
                "loadBalancerIP",
                "loadBalancerSourceRanges",
                "loadBalancerClass",
            ] {
                if spec.get(f).is_some_and(|v| !v.is_null()) {
                    out.push(format!("{}: Services never set {f}", o.key()));
                }
            }
        }
        let Some(ptr) = pod_spec_pointer(o.kind.as_str()) else {
            continue;
        };
        let Some(pod) = o.body.pointer(ptr) else {
            continue;
        };
        for list in ["initContainers", "containers", "ephemeralContainers"] {
            for c in pod
                .get(list)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let image = c.get("image").and_then(Value::as_str).unwrap_or_default();
                if !images.contains(&image) {
                    out.push(format!(
                        "{}: image {image:?} is not the release's image",
                        o.key()
                    ));
                } else if require_digest && !image.contains("@sha256:") {
                    out.push(format!(
                        "{}: Safety rules require an exact version of image {image} (require_pinned_digest).",
                        o.key()
                    ));
                }
            }
        }
        for why in scheduling_refusals(pod) {
            out.push(format!("{}: {why}", o.key()));
        }
        for name in secret_refs(pod) {
            if !secrets.contains(&name.as_str()) {
                out.push(format!(
                    "{}: the pod references Secret {name:?}, which is not the resource's own",
                    o.key()
                ));
            }
        }
    }
    out
}

/// Why a final pod spec's scheduling is refused (the rules of
/// [`kubeify_core::deploy::kubernetes::refused_node_key`] and
/// [`kubeify_core::deploy::kubernetes::refused_toleration`], applied
/// again after rendering and patching).
#[must_use]
pub fn scheduling_refusals(pod: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if pod.get("nodeName").is_some_and(|v| !v.is_null()) {
        out.push("pods never set nodeName".to_owned());
    }
    for k in pod
        .get("nodeSelector")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.keys())
    {
        if let Some(why) = kubeify_core::deploy::kubernetes::refused_node_key(k, true) {
            out.push(format!("Check the server selection. Details: {why}"));
        }
    }
    if let Some(why) = super::overrides::check_affinity(pod.get("affinity")) {
        out.push(why);
    }
    if let Some(why) = super::overrides::check_tolerations(pod.get("tolerations")) {
        out.push(why);
    }
    out
}

/// Every container image of a set of objects.
#[must_use]
pub fn images_of(objects: &[super::render::Object]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for o in objects {
        let Some(pod) = pod_spec_pointer(o.kind.as_str()).and_then(|p| o.body.pointer(p)) else {
            continue;
        };
        for list in ["initContainers", "containers", "ephemeralContainers"] {
            for c in pod
                .get(list)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(i) = c.get("image").and_then(Value::as_str)
                    && !out.iter().any(|x| x == i)
                {
                    out.push(i.to_owned());
                }
            }
        }
    }
    out
}

/// Sysctls the Pod Security baseline allows (namespaced, safe).
const SAFE_SYSCTLS: &[&str] = &[
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
];

/// Pod-level privileges `block_privileged` refuses (defense in depth next
/// to Pod Security Admission): an unconfined seccomp or AppArmor profile
/// for every container, sysctls outside the baseline's safe set, and
/// Windows host-process pods.
fn check_pod_privileges(pod: &Value, base: &str, out: &mut Vec<Violation>) {
    if pod
        .pointer("/securityContext/seccompProfile/type")
        .and_then(Value::as_str)
        == Some("Unconfined")
    {
        out.push(v(
            "block_privileged",
            format!("{base}/securityContext/seccompProfile"),
            "an unconfined seccomp profile is blocked by the runtime policy",
        ));
    }
    if pod
        .pointer("/securityContext/appArmorProfile/type")
        .and_then(Value::as_str)
        == Some("Unconfined")
    {
        out.push(v(
            "block_privileged",
            format!("{base}/securityContext/appArmorProfile"),
            "an unconfined AppArmor profile is blocked by the runtime policy",
        ));
    }
    if let Some(sysctls) = pod
        .pointer("/securityContext/sysctls")
        .and_then(Value::as_array)
    {
        for (i, s) in sysctls.iter().enumerate() {
            let name = s.get("name").and_then(Value::as_str).unwrap_or_default();
            if !SAFE_SYSCTLS.contains(&name) {
                out.push(v(
                    "block_privileged",
                    format!("{base}/securityContext/sysctls/{i}"),
                    &format!("the sysctl {name} is blocked by the runtime policy"),
                ));
            }
        }
    }
    if is_true(pod, "/securityContext/windowsOptions/hostProcess") {
        out.push(v(
            "block_privileged",
            format!("{base}/securityContext/windowsOptions/hostProcess"),
            "host-process pods are blocked by the runtime policy",
        ));
    }
}

/// Names of the Secrets a pod spec references (volumes, projected
/// volumes, volume plugins' credentials, environment, pull secrets).
fn secret_refs(pod: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |v: Option<&Value>| {
        if let Some(s) = v.and_then(Value::as_str) {
            out.push(s.to_owned());
        }
    };
    for v in pod
        .get("volumes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        push(v.pointer("/secret/secretName"));
        // Volume plugins that read credentials from a Secret of the
        // namespace.
        for ptr in [
            "/csi/nodePublishSecretRef/name",
            "/cephfs/secretRef/name",
            "/rbd/secretRef/name",
            "/flexVolume/secretRef/name",
            "/iscsi/secretRef/name",
            "/scaleIO/secretRef/name",
            "/storageos/secretRef/name",
            "/azureFile/secretName",
        ] {
            push(v.pointer(ptr));
        }
        for s in v
            .pointer("/projected/sources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            push(s.pointer("/secret/name"));
        }
    }
    for p in pod
        .get("imagePullSecrets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        push(p.get("name"));
    }
    for list in ["initContainers", "containers", "ephemeralContainers"] {
        for c in pod
            .get(list)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for e in c.get("env").and_then(Value::as_array).into_iter().flatten() {
                push(e.pointer("/valueFrom/secretKeyRef/name"));
            }
            for e in c
                .get("envFrom")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                push(e.pointer("/secretRef/name"));
            }
        }
    }
    out
}

fn check_container(
    c: &Value,
    base: &str,
    policy: &RuntimePolicy,
    pod_non_root: bool,
    out: &mut Vec<Violation>,
) {
    if policy.block_privileged {
        if is_true(c, "/securityContext/privileged") {
            out.push(v(
                "block_privileged",
                format!("{base}/securityContext/privileged"),
                "privileged containers are blocked by the runtime policy",
            ));
        }
        if let Some(add) = c
            .pointer("/securityContext/capabilities/add")
            .and_then(Value::as_array)
        {
            for cap in add.iter().filter_map(Value::as_str) {
                let name = cap.trim_start_matches("CAP_").to_ascii_uppercase();
                if !BASELINE_CAPABILITIES.contains(&name.as_str()) {
                    out.push(v(
                        "block_privileged",
                        format!("{base}/securityContext/capabilities/add"),
                        &format!("adding the {name} capability is blocked by the runtime policy"),
                    ));
                }
            }
        }
        if c.pointer("/securityContext/procMount")
            .and_then(Value::as_str)
            == Some("Unmasked")
        {
            out.push(v(
                "block_privileged",
                format!("{base}/securityContext/procMount"),
                "an unmasked /proc is blocked by the runtime policy",
            ));
        }
        if c.pointer("/securityContext/seccompProfile/type")
            .and_then(Value::as_str)
            == Some("Unconfined")
        {
            out.push(v(
                "block_privileged",
                format!("{base}/securityContext/seccompProfile"),
                "an unconfined seccomp profile is blocked by the runtime policy",
            ));
        }
        if c.pointer("/securityContext/appArmorProfile/type")
            .and_then(Value::as_str)
            == Some("Unconfined")
        {
            out.push(v(
                "block_privileged",
                format!("{base}/securityContext/appArmorProfile"),
                "an unconfined AppArmor profile is blocked by the runtime policy",
            ));
        }
        if is_true(c, "/securityContext/windowsOptions/hostProcess") {
            out.push(v(
                "block_privileged",
                format!("{base}/securityContext/windowsOptions/hostProcess"),
                "host-process containers are blocked by the runtime policy",
            ));
        }
    }
    if policy.block_host_network
        && let Some(ports) = c.get("ports").and_then(Value::as_array)
    {
        for (i, p) in ports.iter().enumerate() {
            if p.get("hostPort")
                .and_then(Value::as_i64)
                .is_some_and(|x| x > 0)
            {
                out.push(v(
                    "block_host_network",
                    format!("{base}/ports/{i}/hostPort"),
                    "host ports are blocked by the runtime policy (publish a port instead)",
                ));
            }
        }
    }
    if policy.block_root_user {
        if is_root(c, "/securityContext/runAsUser") {
            out.push(v(
                "block_root_user",
                format!("{base}/securityContext/runAsUser"),
                "running as root is blocked by the runtime policy",
            ));
        }
        let non_root = match c
            .pointer("/securityContext/runAsNonRoot")
            .and_then(Value::as_bool)
        {
            Some(b) => b,
            None => pod_non_root,
        };
        if !non_root {
            out.push(v(
                "block_root_user",
                format!("{base}/securityContext/runAsNonRoot"),
                "the runtime policy requires runAsNonRoot",
            ));
        }
        if is_true(c, "/securityContext/allowPrivilegeEscalation") {
            out.push(v(
                "block_root_user",
                format!("{base}/securityContext/allowPrivilegeEscalation"),
                "privilege escalation is blocked by the runtime policy",
            ));
        }
    }
}

/// The objects that let traffic in from outside the cluster (decision n94):
/// Services other than `ClusterIP`, and Traefik or Ingress routes.
#[must_use]
pub fn openings(objects: &[super::render::Object]) -> Vec<String> {
    objects
        .iter()
        .filter(|o| match o.body["kind"].as_str().unwrap_or_default() {
            "Service" => !matches!(o.body["spec"]["type"].as_str(), None | Some("ClusterIP")),
            k => k.starts_with("Ingress"),
        })
        .map(super::render::Object::key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rules(v: &[Violation]) -> Vec<String> {
        v.iter()
            .map(|x| format!("{}@{}", x.rule, x.field))
            .collect()
    }

    #[test]
    fn psa_mapping() {
        let d = RuntimePolicy::default();
        assert_eq!(psa_levels(&d), ("baseline", "baseline"));
        let strict = RuntimePolicy {
            block_root_user: true,
            ..d
        };
        assert_eq!(psa_levels(&strict), ("baseline", "restricted"));
        for loose in [
            RuntimePolicy {
                block_privileged: false,
                ..d
            },
            RuntimePolicy {
                block_host_network: false,
                ..d
            },
            RuntimePolicy {
                block_host_path_mounts: false,
                ..d
            },
            RuntimePolicy {
                block_docker_socket_mounts: false,
                ..d
            },
        ] {
            assert_eq!(psa_levels(&loose).0, "privileged");
        }
    }

    #[test]
    fn pod_checks() {
        let obj = json!({"spec": {"template": {"spec": {
            "hostNetwork": true,
            "hostPID": true,
            "volumes": [
                {"name": "a", "hostPath": {"path": "/var/run/docker.sock"}},
                {"name": "b", "emptyDir": {}}
            ],
            "containers": [{
                "name": "app",
                "ports": [{"containerPort": 80, "hostPort": 8080}],
                "securityContext": {
                    "privileged": true,
                    "capabilities": {"add": ["NET_BIND_SERVICE", "SYS_ADMIN"]},
                    "runAsUser": 0
                }
            }],
            "initContainers": [{"name": "i", "securityContext": {"capabilities": {"add": ["CAP_NET_ADMIN"]}}}]
        }}}});
        let strict = RuntimePolicy {
            block_root_user: true,
            ..RuntimePolicy::default()
        };
        let r = rules(&check_object("Deployment", &obj, &strict));
        for want in [
            "block_host_network@/spec/template/spec/hostNetwork",
            "block_host_network@/spec/template/spec/hostPID",
            "block_docker_socket_mounts@/spec/template/spec/volumes/0/hostPath",
            "block_host_path_mounts@/spec/template/spec/volumes/0/hostPath",
            "block_privileged@/spec/template/spec/containers/0/securityContext/privileged",
            "block_privileged@/spec/template/spec/containers/0/securityContext/capabilities/add",
            "block_privileged@/spec/template/spec/initContainers/0/securityContext/capabilities/add",
            "block_host_network@/spec/template/spec/containers/0/ports/0/hostPort",
            "block_root_user@/spec/template/spec/containers/0/securityContext/runAsUser",
            "block_root_user@/spec/template/spec/containers/0/securityContext/runAsNonRoot",
        ] {
            assert!(r.contains(&want.to_owned()), "missing {want} in {r:?}");
        }
        // Only SYS_ADMIN is outside the baseline set.
        assert_eq!(
            r.iter()
                .filter(|x| x.contains("containers/0/securityContext/capabilities"))
                .count(),
            1
        );
        // A permissive policy lets everything through.
        let open = RuntimePolicy {
            block_privileged: false,
            block_host_network: false,
            block_host_path_mounts: false,
            block_docker_socket_mounts: false,
            block_root_user: false,
            require_pinned_digest: false,
        };
        assert!(check_object("Deployment", &obj, &open).is_empty());
        // CronJobs are checked at their nested template.
        let cron = json!({"spec": {"jobTemplate": {"spec": {"template": {"spec": {
            "containers": [{"name": "x", "securityContext": {"privileged": true}}]
        }}}}}});
        assert_eq!(
            rules(&check_object("CronJob", &cron, &RuntimePolicy::default())),
            vec![
                "block_privileged@/spec/jobTemplate/spec/template/spec/containers/0/securityContext/privileged"
            ]
        );
        assert!(check_object("Service", &cron, &strict).is_empty());
    }

    /// Security review (info): pod-level privileges are refused like the
    /// container-level ones (defense in depth next to Pod Security).
    #[test]
    fn pod_level_privileges() {
        let obj = json!({"spec": {"template": {"spec": {
            "securityContext": {
                "seccompProfile": {"type": "Unconfined"},
                "appArmorProfile": {"type": "Unconfined"},
                "sysctls": [
                    {"name": "net.ipv4.tcp_syncookies", "value": "1"},
                    {"name": "kernel.msgmax", "value": "65536"}
                ],
                "windowsOptions": {"hostProcess": true}
            },
            "containers": [{"name": "app", "securityContext": {
                "appArmorProfile": {"type": "Unconfined"},
                "windowsOptions": {"hostProcess": true}
            }}]
        }}}});
        let r = rules(&check_object("Deployment", &obj, &RuntimePolicy::default()));
        let p = "block_privileged@/spec/template/spec";
        for want in [
            format!("{p}/securityContext/seccompProfile"),
            format!("{p}/securityContext/appArmorProfile"),
            format!("{p}/securityContext/sysctls/1"),
            format!("{p}/securityContext/windowsOptions/hostProcess"),
            format!("{p}/containers/0/securityContext/appArmorProfile"),
            format!("{p}/containers/0/securityContext/windowsOptions/hostProcess"),
        ] {
            assert!(r.contains(&want), "missing {want} in {r:?}");
        }
        // The safe sysctl passes.
        assert!(!r.iter().any(|x| x.ends_with("sysctls/0")), "{r:?}");
        // Runtime-default profiles pass.
        let ok = json!({"spec": {"template": {"spec": {
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"},
                                "appArmorProfile": {"type": "RuntimeDefault"}},
            "containers": [{"name": "app"}]
        }}}});
        assert!(check_object("Deployment", &ok, &RuntimePolicy::default()).is_empty());
    }

    /// Security review (info): Secrets named by volume plugins (CSI
    /// `nodePublishSecretRef` and the in-tree plugins) count as references.
    #[test]
    fn volume_plugin_secrets_are_references() {
        let pod = json!({"volumes": [
            {"name": "a", "csi": {"driver": "x", "nodePublishSecretRef": {"name": "other-csi"}}},
            {"name": "b", "cephfs": {"monitors": [], "secretRef": {"name": "other-ceph"}}},
            {"name": "c", "azureFile": {"secretName": "other-azure", "shareName": "s"}}
        ], "containers": [{"name": "app"}]});
        let refs = secret_refs(&pod);
        for n in ["other-csi", "other-ceph", "other-azure"] {
            assert!(refs.contains(&n.to_owned()), "{n} in {refs:?}");
        }
    }

    /// Final checks: foreign images, unpinned images, foreign Secrets and
    /// Service addresses are caught whatever produced them.
    #[test]
    fn rendered_set_checks() {
        use crate::k8s::render::{Kind, Object};
        let o = |kind: Kind, name: &str, body: Value| Object {
            kind,
            name: name.into(),
            namespace: Some("ns".into()),
            body,
            sensitive: false,
            legacy_name: None,
        };
        let good = vec![
            o(Kind::Secret, "web-secret-env", json!({})),
            o(
                Kind::Deployment,
                "web",
                json!({"spec": {"template": {"spec": {
                    "volumes": [{"name": "s", "secret": {"secretName": "web-secret-env"}}],
                    "containers": [{"name": "app", "image": "r/a@sha256:aa"}]}}}}),
            ),
            o(
                Kind::Service,
                "web",
                json!({"spec": {"type": "ClusterIP", "ports": []}}),
            ),
        ];
        assert!(check_rendered(&good, &["r/a@sha256:aa"], true).is_empty());
        let mut bad = good.clone();
        bad[1].body = json!({"spec": {"template": {"spec": {
            "volumes": [{"name": "s", "secret": {"secretName": "web-tls-instance"}}],
            "imagePullSecrets": [{"name": "other-pull"}],
            "initContainers": [{"name": "i", "image": "evil/miner"}],
            "containers": [{"name": "app", "image": "r/a:latest",
                            "envFrom": [{"secretRef": {"name": "db-secret-env"}}]}]}}}});
        bad[2].body = json!({"spec": {"type": "ExternalName", "externalName": "x",
                                      "externalIPs": ["10.213.128.1"]}});
        let v = check_rendered(&bad, &["r/a@sha256:aa", "r/a:latest"], true);
        for want in [
            "\"evil/miner\" is not the release's image",
            "require an exact version of image r/a:latest",
            "Secret \"web-tls-instance\"",
            "Secret \"other-pull\"",
            "Secret \"db-secret-env\"",
            "Service type ExternalName",
            "never set externalIPs",
            "never set externalName",
        ] {
            assert!(
                v.iter().any(|m| m.contains(want)),
                "{want} missing in {v:?}"
            );
        }
        // Without require_pinned_digest a tag is fine.
        assert!(
            !check_rendered(&bad, &["r/a:latest"], false)
                .iter()
                .any(|m| m.contains("require_pinned_digest"))
        );
    }

    /// Scheduling is checked again on the final pod specs, whatever
    /// produced them (a spec saved before the rules, a patch).
    #[test]
    fn rendered_scheduling_checks() {
        use crate::k8s::render::{Kind, Object};
        let deployment = |pod: Value| {
            let mut pod = pod;
            pod["containers"] = json!([{"name": "app", "image": "r/a@sha256:aa"}]);
            vec![Object {
                kind: Kind::Deployment,
                name: "web".into(),
                namespace: Some("ns".into()),
                body: json!({"spec": {"template": {"spec": pod}}}),
                sensitive: false,
                legacy_name: None,
            }]
        };
        let ok = deployment(json!({
            "nodeSelector": {"disktype": "ssd"},
            "tolerations": [{"key": "dedicated", "operator": "Exists"}],
            "affinity": {
                "nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
                    {"weight": 50, "preference": {"matchExpressions": [
                        {"key": "kubernetes.io/hostname", "operator": "In", "values": ["n1"]}]}}]},
                "podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
                    {"weight": 100, "podAffinityTerm": {"topologyKey": "kubernetes.io/hostname",
                        "labelSelector": {"matchLabels": {"a": "b"}}}}]}}
        }));
        assert!(check_rendered(&ok, &["r/a@sha256:aa"], true).is_empty());
        for (pod, want) in [
            (json!({"nodeName": "cp-1"}), "never set nodeName"),
            (
                json!({"nodeSelector": {"kubernetes.io/hostname": "cp-1"}}),
                "kubernetes.io/hostname",
            ),
            (
                json!({"nodeSelector": {"kubeify.dev/server-id": "x"}}),
                "kubeify.dev/server-id",
            ),
            (
                json!({"nodeSelector": {"node-role.kubernetes.io/control-plane": "true"}}),
                "can’t select cluster managers",
            ),
            (
                json!({"tolerations": [{"operator": "Exists"}]}),
                "You can’t ignore all restrictions.",
            ),
            (
                json!({"tolerations": [{"key": "node-role.kubernetes.io/control-plane",
                                        "operator": "Exists", "effect": "NoSchedule"}]}),
                "can’t override node-role.kubernetes.io/control-plane",
            ),
            (
                json!({"tolerations": [{"key": "CriticalAddonsOnly", "operator": "Exists"}]}),
                "can’t override CriticalAddonsOnly",
            ),
            (
                json!({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution":
                    {"nodeSelectorTerms": [{"matchExpressions": [
                        {"key": "k3s.io/internal-ip", "operator": "In", "values": ["10.0.0.1"]}]}]}}}}),
                "k3s.io/internal-ip",
            ),
            (
                json!({"affinity": {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
                    {"topologyKey": "kubernetes.io/hostname", "namespaces": ["other"],
                     "labelSelector": {}}]}}}),
                "own namespace",
            ),
        ] {
            let v = check_rendered(&deployment(pod.clone()), &["r/a@sha256:aa"], true);
            assert!(
                v.iter()
                    .any(|m| m.starts_with("Deployment/web: ") && m.contains(want)),
                "{pod}: {want} missing in {v:?}"
            );
        }
    }

    #[test]
    fn non_root_from_pod_level() {
        let strict = RuntimePolicy {
            block_root_user: true,
            ..RuntimePolicy::default()
        };
        let ok = json!({"securityContext": {"runAsNonRoot": true},
                        "containers": [{"name": "a"}]});
        assert!(check_pod(&ok, "/spec", &strict).is_empty());
        let overridden = json!({"securityContext": {"runAsNonRoot": true},
                        "containers": [{"name": "a", "securityContext": {"runAsNonRoot": false}}]});
        assert_eq!(check_pod(&overridden, "/spec", &strict).len(), 1);
    }
}
