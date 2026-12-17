#![allow(clippy::unwrap_used)]

use super::*;
use crate::k8s::render::SERVICE_ACCOUNT;
use serde_json::json;

fn obj(kind: Kind, name: &str, body: Value) -> Object {
    Object {
        kind,
        name: name.into(),
        namespace: Some("ns".into()),
        body,
        sensitive: false,
        legacy_name: None,
    }
}

fn deployment() -> Object {
    obj(
        Kind::Deployment,
        "web",
        json!({
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "ns",
                         "labels": {"app.kubernetes.io/managed-by": "kubeify",
                                    "kubeify.dev/resource-id": "r"},
                         "annotations": {"kubeify.dev/release": "1"}},
            "spec": {
                "replicas": 2,
                "revisionHistoryLimit": 3,
                "selector": {"matchLabels": {"kubeify.dev/workload": "web"}},
                "strategy": {"type": "RollingUpdate",
                             "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "0%"}},
                "template": {
                    "metadata": {"labels": {"kubeify.dev/workload": "web"},
                                 "annotations": {"kubeify.dev/release": "1"}},
                    "spec": {
                        "serviceAccountName": SERVICE_ACCOUNT,
                        "automountServiceAccountToken": false,
                        "volumes": [{"name": "secret-env", "secret": {"secretName": "web-secret-env"}}],
                        "containers": [{"name": "app", "image": "reg/app@sha256:aa",
                                        "env": [{"name": "A", "value": "1"}],
                                        "resources": {"limits": {"cpu": "200m"}, "requests": {"cpu": "200m"}},
                                        "readinessProbe": {"httpGet": {"path": "/", "port": 8080},
                                                           "periodSeconds": 5},
                                        "securityContext": {"allowPrivilegeEscalation": false}}]
                    }
                }
            }
        }),
    )
}

fn ingress_route() -> Object {
    obj(
        Kind::IngressRoute,
        "web-d-1",
        json!({
            "apiVersion": "traefik.io/v1alpha1", "kind": "IngressRoute",
            "metadata": {"name": "web-d-1", "namespace": "ns",
                         "annotations": {"kubernetes.io/ingress.class": "kubeify"},
                         "labels": {"app.kubernetes.io/managed-by": "kubeify"}},
            "spec": {"entryPoints": ["websecure"],
                     "routes": [{"match": "Host(`a.example.com`)", "kind": "Rule",
                                 "priority": 200_001, "middlewares": [],
                                 "services": [{"name": "web", "port": 8080}]}],
                     "tls": {"secretName": "web-tls-1"}}
        }),
    )
}

fn service(name: &str, ty: &str) -> Object {
    obj(
        Kind::Service,
        name,
        json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": name, "namespace": "ns",
                         "labels": {"app.kubernetes.io/managed-by": "kubeify"}},
            "spec": {"type": ty, "selector": {"kubeify.dev/resource-id": "r"},
                     "ports": [{"name": "p5432", "port": 5432, "targetPort": 5432, "protocol": "TCP"}],
                     "externalTrafficPolicy": "Local"}
        }),
    )
}

fn patch(target: &str, t: PatchType, p: Value) -> OverridePatch {
    OverridePatch {
        target: target.into(),
        patch_type: t,
        patch: p,
    }
}

fn json_patch(target: &str, ops: Value) -> OverridePatch {
    patch(target, PatchType::Json, ops)
}

fn merge(target: &str, p: Value) -> OverridePatch {
    patch(target, PatchType::Merge, p)
}

fn codes(r: Result<Vec<Object>, Vec<FieldError>>) -> Vec<String> {
    r.err()
        .unwrap_or_default()
        .into_iter()
        .map(|e| format!("{}:{}", e.field, e.code))
        .collect()
}

fn messages(r: Result<Vec<Object>, Vec<FieldError>>) -> String {
    r.err()
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.message)
        .collect::<Vec<_>>()
        .join(" | ")
}

fn all() -> Vec<Object> {
    vec![
        deployment(),
        ingress_route(),
        service("web", "ClusterIP"),
        service("web-public", "LoadBalancer"),
        obj(
            Kind::Middleware,
            "web-d-1-hdr",
            json!({"apiVersion": "traefik.io/v1alpha1", "kind": "Middleware",
                   "metadata": {"name": "web-d-1-hdr", "namespace": "ns"},
                   "spec": {"headers": {"customRequestHeaders": {"X-A": "1"}}}}),
        ),
        obj(
            Kind::NetworkPolicy,
            "web-public",
            json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                   "metadata": {"name": "web-public", "namespace": "ns"},
                   "spec": {"podSelector": {"matchLabels": {"kubeify.dev/resource-id": "r"}},
                            "policyTypes": ["Ingress"],
                            "ingress": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                                         "ports": [{"port": 5432, "protocol": "TCP"}]}]}}),
        ),
        obj(
            Kind::PodDisruptionBudget,
            "web",
            json!({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
                   "metadata": {"name": "web", "namespace": "ns"},
                   "spec": {"maxUnavailable": 1,
                            "selector": {"matchLabels": {"kubeify.dev/workload": "web"}}}}),
        ),
        obj(
            Kind::HorizontalPodAutoscaler,
            "web",
            json!({"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
                   "metadata": {"name": "web", "namespace": "ns"},
                   "spec": {"scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
                            "minReplicas": 2, "maxReplicas": 4,
                            "metrics": [{"type": "Resource", "resource": {"name": "cpu",
                                         "target": {"type": "Utilization", "averageUtilization": 80}}}]}}),
        ),
        obj(
            Kind::PersistentVolumeClaim,
            "web-data",
            json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                   "metadata": {"name": "web-data", "namespace": "ns"},
                   "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "local-path",
                            "resources": {"requests": {"storage": "1024Mi"}}}}),
        ),
    ]
}

fn refused_with(p: OverridePatch, code: &str) {
    let c = codes(apply(
        &all(),
        std::slice::from_ref(&p),
        &RuntimePolicy::default(),
    ));
    assert!(
        c.iter().any(|x| x.ends_with(&format!(":{code}"))),
        "expected {code} for {p:?}, got {c:?}"
    );
}

/// The documented fields apply.
#[test]
fn patchable_fields_apply() {
    let p = [
        json_patch(
            "Deployment/web",
            json!([
                {"op": "replace", "path": "/spec/template/spec/containers/0/resources/limits/cpu", "value": "500m"},
                {"op": "add", "path": "/spec/template/spec/containers/0/resources/limits/memory", "value": "256Mi"},
                {"op": "replace", "path": "/spec/template/spec/containers/0/readinessProbe/periodSeconds", "value": 10},
                {"op": "add", "path": "/spec/template/spec/containers/0/readinessProbe/initialDelaySeconds", "value": 3},
                {"op": "replace", "path": "/spec/revisionHistoryLimit", "value": 10},
                {"op": "add", "path": "/spec/minReadySeconds", "value": 5},
                {"op": "replace", "path": "/spec/strategy/rollingUpdate/maxSurge", "value": 1},
                {"op": "add", "path": "/spec/template/spec/terminationGracePeriodSeconds", "value": 60},
                {"op": "add", "path": "/spec/template/spec/tolerations", "value": [
                    {"key": "dedicated", "operator": "Equal", "value": "web", "effect": "NoSchedule"},
                    {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 30}]},
                {"op": "add", "path": "/spec/template/spec/affinity", "value": {"nodeAffinity": {
                    "preferredDuringSchedulingIgnoredDuringExecution": [{"weight": 10, "preference": {
                        "matchExpressions": [{"key": "topology.kubernetes.io/zone", "operator": "In", "values": ["a"]}]}}]}}},
                {"op": "add", "path": "/spec/template/spec/topologySpreadConstraints", "value": [
                    {"maxSkew": 1, "topologyKey": "kubernetes.io/hostname", "whenUnsatisfiable": "ScheduleAnyway"}]}
            ]),
        ),
        merge(
            "Deployment/web",
            json!({"metadata": {"annotations": {"team": "web", "example.com/owner": "a"},
                                "labels": {"team": "web", "app.kubernetes.io/name": "web"}},
                   "spec": {"template": {"metadata": {"annotations": {"prometheus.io/scrape": "true"},
                                                      "labels": {"tier": "front"}}}}}),
        ),
        merge(
            "IngressRoute/web-d-1",
            json!({"metadata": {"annotations": {"team": "web"}}}),
        ),
        merge(
            "Service/web",
            json!({"metadata": {"labels": {"team": "web"}}}),
        ),
        json_patch(
            "HorizontalPodAutoscaler/web",
            json!([
                {"op": "replace", "path": "/spec/metrics/0/resource/target/averageUtilization", "value": 60},
                {"op": "add", "path": "/spec/behavior", "value": {"scaleDown": {"stabilizationWindowSeconds": 120}}}
            ]),
        ),
        merge(
            "PersistentVolumeClaim/web-data",
            json!({"spec": {"resources": {"requests": {"storage": "2Gi"}}}}),
        ),
    ];
    let out = apply(&all(), &p, &RuntimePolicy::default()).unwrap();
    let b = &out[0].body;
    let c = &b["spec"]["template"]["spec"]["containers"][0];
    assert_eq!(c["resources"]["limits"]["cpu"], "500m");
    assert_eq!(c["readinessProbe"]["periodSeconds"], 10);
    assert_eq!(b["spec"]["revisionHistoryLimit"], 10);
    assert_eq!(b["metadata"]["annotations"]["team"], "web");
    assert_eq!(b["spec"]["template"]["metadata"]["labels"]["tier"], "front");
    assert_eq!(
        out[8].body["spec"]["resources"]["requests"]["storage"],
        "2Gi"
    );
}

/// Finding 1: a patch re-pointing a route at another org's domain (or its
/// TLS, entry points, services, priority) is refused.
#[test]
fn ingress_route_hijack_is_refused() {
    for ops in [
        json!([{"op": "replace", "path": "/spec/routes/0/match", "value": "Host(`victim.example.org`)"}]),
        json!([{"op": "add", "path": "/spec/routes/-", "value": {"match": "Host(`victim.example.org`)", "kind": "Rule",
                 "services": [{"name": "web", "port": 8080}]}}]),
        json!([{"op": "replace", "path": "/spec/tls", "value": {"secretName": "other"}}]),
        json!([{"op": "replace", "path": "/spec/entryPoints", "value": ["web", "websecure", "traefik"]}]),
        json!([{"op": "replace", "path": "/spec/routes/0/priority", "value": 1_000_000}]),
        json!([{"op": "replace", "path": "/spec/routes/0/services/0/name", "value": "kubeify-server"}]),
    ] {
        refused_with(
            json_patch("IngressRoute/web-d-1", ops),
            "field_not_patchable",
        );
    }
    refused_with(
        merge(
            "IngressRoute/web-d-1",
            json!({"spec": {"routes": [{"match": "Host(`victim.example.org`)", "kind": "Rule",
                                        "services": [{"name": "web", "port": 8080}]}]}}),
        ),
        "field_not_patchable",
    );
    // The ingress class (which Traefik serves it) is reserved.
    refused_with(
        merge(
            "IngressRoute/web-d-1",
            json!({"metadata": {"annotations": {"kubernetes.io/ingress.class": "traefik"}}}),
        ),
        "annotation_reserved",
    );
    refused_with(
        merge(
            "IngressRoute/web-d-1",
            json!({"metadata": {"annotations": {"kubernetes.io/ingress.class": null}}}),
        ),
        "annotation_reserved",
    );
    let m = messages(apply(
        &all(),
        &[json_patch(
            "IngressRoute/web-d-1",
            json!([{"op": "replace", "path": "/spec/routes/0/match", "value": "Host(`x`)"}]),
        )],
        &RuntimePolicy::default(),
    ));
    assert!(m.contains("/spec/routes/0/match"), "names the path: {m}");
}

/// Findings 2 and 11: Services keep their type, addresses, selector and
/// ports (CVE-2020-8554 externalIPs interception, widening `-public`).
#[test]
fn service_addresses_and_ports_are_refused() {
    for (target, p) in [
        (
            "Service/web",
            json!({"spec": {"externalIPs": ["10.213.128.1"]}}),
        ),
        ("Service/web", json!({"spec": {"type": "LoadBalancer"}})),
        (
            "Service/web",
            json!({"spec": {"type": "ExternalName", "externalName": "kubeify-server.kubeify-system"}}),
        ),
        (
            "Service/web",
            json!({"spec": {"selector": {"app": "other"}}}),
        ),
        (
            "Service/web-public",
            json!({"spec": {"loadBalancerIP": "203.0.113.9"}}),
        ),
        (
            "Service/web-public",
            json!({"spec": {"loadBalancerSourceRanges": ["0.0.0.0/0"]}}),
        ),
        (
            "Service/web-public",
            json!({"spec": {"externalTrafficPolicy": "Cluster"}}),
        ),
        (
            "Service/web-public",
            json!({"spec": {"ports": [{"port": 8445, "targetPort": 5432}]}}),
        ),
        (
            "NetworkPolicy/web-public",
            json!({"spec": {"podSelector": null}}),
        ),
        (
            "NetworkPolicy/web-public",
            json!({"spec": {"ingress": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]}}),
        ),
    ] {
        refused_with(merge(target, p), "field_not_patchable");
    }
    refused_with(
        json_patch(
            "Service/web-public",
            json!([{"op": "add", "path": "/spec/ports/0/nodePort", "value": 30080}]),
        ),
        "field_not_patchable",
    );
    // ServiceLB / MetalLB / kube-proxy annotations and labels.
    for (target, p, code) in [
        (
            "Service/web-public",
            json!({"metadata": {"annotations": {"metallb.universe.tf/loadBalancerIPs": "10.0.0.9"}}}),
            "annotation_reserved",
        ),
        (
            "Service/web-public",
            json!({"metadata": {"annotations": {"svccontroller.k3s.cattle.io/lbpool": "x"}}}),
            "annotation_reserved",
        ),
        (
            "Service/web",
            json!({"metadata": {"labels": {"service.kubernetes.io/service-proxy-name": "x"}}}),
            "label_reserved",
        ),
        (
            "Service/web",
            json!({"metadata": {"annotations": {"traefik.ingress.kubernetes.io/service.serversscheme": "h2c"}}}),
            "annotation_reserved",
        ),
    ] {
        refused_with(merge(target, p), code);
    }
}

/// Finding 3: no patch can mount or reference a Secret (e.g. a TLS key).
#[test]
fn secret_references_are_refused() {
    for ops in [
        json!([{"op": "add", "path": "/spec/template/spec/volumes/-",
                "value": {"name": "k", "secret": {"secretName": "web-tls-0190"}}}]),
        json!([{"op": "replace", "path": "/spec/template/spec/volumes/0/secret/secretName", "value": "web-tls-0190"}]),
        json!([{"op": "add", "path": "/spec/template/spec/containers/0/env/-",
                "value": {"name": "K", "valueFrom": {"secretKeyRef": {"name": "web-tls-0190", "key": "tls.key"}}}}]),
        json!([{"op": "add", "path": "/spec/template/spec/containers/0/envFrom",
                "value": [{"secretRef": {"name": "web-tls-0190"}}]}]),
        json!([{"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts",
                "value": [{"name": "secret-env", "mountPath": "/x"}]}]),
        json!([{"op": "add", "path": "/spec/template/spec/imagePullSecrets", "value": [{"name": "other-pull"}]}]),
    ] {
        refused_with(json_patch("Deployment/web", ops), "field_not_patchable");
    }
    for target in [
        "Secret/web-tls-1",
        "ConfigMap/web-env",
        "ServiceAccount/kubeify-workload",
        "Namespace/ns",
        "ResourceQuota/kubeify-quota",
    ] {
        let c = codes(apply(
            &all(),
            &[merge(target, json!({}))],
            &RuntimePolicy::default(),
        ));
        assert!(
            c.iter().any(|x| x.ends_with(":target_secret")
                || x.ends_with(":target_namespace")
                || x.ends_with(":target_not_patchable")),
            "{target}: {c:?}"
        );
    }
}

/// Finding 4: images (and commands) are never patchable.
#[test]
fn images_and_commands_are_refused() {
    for ops in [
        json!([{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "evil/miner:latest"}]),
        json!([{"op": "add", "path": "/spec/template/spec/containers/-", "value": {"name": "side", "image": "evil/miner"}}]),
        json!([{"op": "add", "path": "/spec/template/spec/initContainers", "value": [{"name": "i", "image": "evil/miner"}]}]),
        json!([{"op": "add", "path": "/spec/template/spec/ephemeralContainers", "value": [{"name": "e", "image": "evil/miner"}]}]),
        json!([{"op": "add", "path": "/spec/template/spec/containers/0/command", "value": ["sh"]}]),
        json!([{"op": "add", "path": "/spec/template/spec/containers/0/args", "value": ["-c"]}]),
        json!([{"op": "replace", "path": "/spec/template/spec/containers/0/env/0/value", "value": "2"}]),
    ] {
        refused_with(json_patch("Deployment/web", ops), "field_not_patchable");
    }
    // A merge patch replaces the container list (and so the image).
    refused_with(
        merge(
            "Deployment/web",
            json!({"spec": {"template": {"spec": {"containers": [{"name": "app",
                "resources": {"limits": {"cpu": "1"}}}]}}}}),
        ),
        "field_not_patchable",
    );
}

/// Finding 5: no preemption, node pinning or control-plane placement.
#[test]
fn scheduling_escapes_are_refused() {
    for p in [
        json!({"spec": {"template": {"spec": {"priorityClassName": "system-cluster-critical"}}}}),
        json!({"spec": {"template": {"spec": {"priority": 2_000_000_000}}}}),
        json!({"spec": {"template": {"spec": {"nodeName": "cp-1"}}}}),
        json!({"spec": {"template": {"spec": {"nodeSelector": {"node-role.kubernetes.io/control-plane": "true"}}}}}),
        json!({"spec": {"template": {"spec": {"runtimeClassName": "runc-privileged"}}}}),
        json!({"spec": {"template": {"spec": {"hostAliases": [{"ip": "10.0.0.1", "hostnames": ["x"]}]}}}}),
        json!({"spec": {"template": {"spec": {"dnsConfig": {"nameservers": ["10.0.0.1"]}, "dnsPolicy": "None"}}}}),
        json!({"spec": {"template": {"spec": {"securityContext": {"sysctls": [{"name": "net.core.somaxconn", "value": "1"}]}}}}}),
        json!({"spec": {"template": {"spec": {"serviceAccountName": "admin"}}}}),
        json!({"spec": {"template": {"spec": {"automountServiceAccountToken": true}}}}),
        json!({"spec": {"template": {"spec": {"hostNetwork": true}}}}),
        json!({"spec": {"replicas": 50}}),
        json!({"spec": {"selector": {"matchLabels": {"kubeify.dev/workload": "x"}}}}),
        json!({"metadata": {"name": "other"}}),
        json!({"metadata": {"namespace": "kube-system"}}),
        json!({"kind": "DaemonSet"}),
    ] {
        refused_with(merge("Deployment/web", p), "field_not_patchable");
    }
    for t in [
        json!([{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}]),
        json!([{"operator": "Exists"}]),
        json!([{"key": "CriticalAddonsOnly", "operator": "Exists"}]),
        json!([{"key": "node.kubernetes.io/unschedulable", "operator": "Exists"}]),
    ] {
        refused_with(
            json_patch(
                "Deployment/web",
                json!([{"op": "add", "path": "/spec/template/spec/tolerations", "value": t}]),
            ),
            "toleration_refused",
        );
    }
    for aff in [
        json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists"}]}]}}}),
        json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["cp-1"]}]}]}}}),
        // DS F11: pinning by node identity, and pod affinity across
        // namespaces.
        json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": ["cp1"]}]}]}}}),
        json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": "kubeify.dev/server-id", "operator": "In", "values": ["x"]}]}]}}}),
        json!({"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
            {"labelSelector": {"matchLabels": {"app": "db"}}, "topologyKey": "kubernetes.io/hostname",
             "namespaces": ["other-tenant"]}]}}),
        json!({"podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
            {"weight": 10, "podAffinityTerm": {"labelSelector": {}, "topologyKey": "kubernetes.io/hostname",
             "namespaceSelector": {}}}]}}),
    ] {
        refused_with(
            json_patch(
                "Deployment/web",
                json!([{"op": "add", "path": "/spec/template/spec/affinity", "value": aff}]),
            ),
            "affinity_refused",
        );
    }
}

/// Finding 5 (formerly `harmless_patches_apply`): the security-relevant
/// pod fields the old deny-list let through are refused now.
#[test]
fn privileged_and_host_path_are_refused() {
    let p = json_patch(
        "Deployment/web",
        json!([
            {"op": "add", "path": "/spec/template/spec/containers/0/securityContext/privileged", "value": true},
            {"op": "add", "path": "/spec/template/spec/volumes/-",
             "value": {"name": "root", "hostPath": {"path": "/"}}},
            {"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true}
        ]),
    );
    // Refused even under a permissive runtime policy.
    let open = RuntimePolicy {
        block_privileged: false,
        block_host_network: false,
        block_host_path_mounts: false,
        block_docker_socket_mounts: false,
        block_root_user: false,
        require_pinned_digest: false,
    };
    for policy in [RuntimePolicy::default(), open] {
        let c = codes(apply(&all(), std::slice::from_ref(&p), &policy));
        assert!(
            c.iter()
                .filter(|x| x.ends_with(":field_not_patchable"))
                .count()
                >= 3,
            "{c:?}"
        );
    }
}

/// Finding 6 and 9: Middleware, NetworkPolicy and PDB specs are not
/// patchable (forwardAuth SSRF, disruption budgets blocking drains).
#[test]
fn middleware_and_budget_specs_are_refused() {
    refused_with(
        merge(
            "Middleware/web-d-1-hdr",
            json!({"spec": {"forwardAuth": {"address": "http://kubeify-server.kubeify-system:8080/api"}}}),
        ),
        "field_not_patchable",
    );
    refused_with(
        merge(
            "PodDisruptionBudget/web",
            json!({"spec": {"maxUnavailable": 0}}),
        ),
        "field_not_patchable",
    );
    refused_with(
        merge(
            "PodDisruptionBudget/web",
            json!({"spec": {"selector": null}}),
        ),
        "field_not_patchable",
    );
}

#[test]
fn autoscaler_and_claims() {
    refused_with(
        merge(
            "HorizontalPodAutoscaler/web",
            json!({"spec": {"scaleTargetRef": {"name": "other"}}}),
        ),
        "field_not_patchable",
    );
    refused_with(
        merge(
            "HorizontalPodAutoscaler/web",
            json!({"spec": {"maxReplicas": 400}}),
        ),
        "field_not_patchable",
    );
    refused_with(
        json_patch(
            "HorizontalPodAutoscaler/web",
            json!([{"op": "add", "path": "/spec/metrics/-", "value": {"type": "External",
                    "external": {"metric": {"name": "queue"}, "target": {"type": "Value", "value": "1"}}}}]),
        ),
        "metric_refused",
    );
    refused_with(
        merge(
            "PersistentVolumeClaim/web-data",
            json!({"spec": {"resources": {"requests": {"storage": "512Mi"}}}}),
        ),
        "storage_shrink",
    );
    refused_with(
        merge(
            "PersistentVolumeClaim/web-data",
            json!({"spec": {"storageClassName": "fast"}}),
        ),
        "field_not_patchable",
    );
    assert_eq!(quantity("1Gi"), Some(1024.0 * 1024.0 * 1024.0));
    assert_eq!(quantity("1500M"), Some(1.5e9));
    assert_eq!(quantity("2.5Ki"), Some(2560.0));
    assert_eq!(quantity("12"), Some(12.0));
    assert_eq!(quantity("1Xi"), None);
    assert_eq!(quantity("Gi"), None);
}

#[test]
fn reserved_labels_and_annotations() {
    for (p, code) in [
        (
            json!({"metadata": {"labels": {"kubeify.dev/resource-id": null}}}),
            "label_reserved",
        ),
        (
            json!({"metadata": {"labels": {"app.kubernetes.io/managed-by": "me"}}}),
            "label_reserved",
        ),
        (
            json!({"metadata": {"annotations": {"kubeify.dev/release": "2"}}}),
            "annotation_reserved",
        ),
        (
            json!({"spec": {"template": {"metadata": {"annotations": {
            "container.apparmor.security.beta.kubernetes.io/app": "unconfined"}}}}}),
            "annotation_reserved",
        ),
        (
            json!({"spec": {"template": {"metadata": {"labels": {"kubeify.dev/workload": "x"}}}}}),
            "label_reserved",
        ),
        (
            json!({"spec": {"template": {"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": "now"}}}}}),
            "annotation_reserved",
        ),
        // Keys without a prefix that name a reserved owner (GLM F7).
        (
            json!({"metadata": {"annotations": {"traefik-ingress-class": "x"}}}),
            "annotation_reserved",
        ),
        (
            json!({"metadata": {"labels": {"kubeify-workload": "x"}}}),
            "label_reserved",
        ),
    ] {
        refused_with(merge("Deployment/web", p), code);
    }
}

#[test]
fn targets_and_shapes() {
    let objs = [deployment()];
    let c = codes(apply(
        &objs,
        &[
            patch("Deployment/api", PatchType::Merge, json!({})),
            patch("Secret/web-env", PatchType::Merge, json!({})),
            patch("web", PatchType::Merge, json!({})),
            patch("Deployment/web", PatchType::Json, json!({"op": "add"})),
            patch("Deployment/web", PatchType::Merge, json!([1])),
        ],
        &RuntimePolicy::default(),
    ));
    assert!(
        c.contains(&"patches/1/target:target_secret".into()),
        "{c:?}"
    );
    assert!(c.contains(&"patches/2/target:target_invalid".into()));
    assert!(c.contains(&"patches/3/patch:json_patch_invalid".into()));
    assert!(c.contains(&"patches/4/patch:merge_patch_invalid".into()));
    // Shape errors stop before targets are looked up.
    let c = codes(apply(
        &objs,
        &[patch("Deployment/api", PatchType::Merge, json!({}))],
        &RuntimePolicy::default(),
    ));
    assert_eq!(c, vec!["patches/0/target:target_unknown".to_owned()]);
    // A failing JSON Patch operation.
    let c = codes(apply(
        &objs,
        &[patch(
            "Deployment/web",
            PatchType::Json,
            json!([{"op": "replace", "path": "/spec/nope/deeper", "value": 1}]),
        )],
        &RuntimePolicy::default(),
    ));
    assert_eq!(c, vec!["patches/0/patch:patch_failed".to_owned()]);
    // An empty patch changes nothing and is fine.
    assert!(
        apply(
            &objs,
            &[merge("Deployment/web", json!({}))],
            &RuntimePolicy::default()
        )
        .is_ok()
    );
}

#[test]
fn diff_paths() {
    let mut out = Vec::new();
    diff(
        Some(&json!({"a": {"b": 1, "c": [1, 2]}, "d": "x"})),
        Some(&json!({"a": {"b": 2, "c": [1, 2, 3]}, "e": {"f": {"g": 1}}})),
        &mut Vec::new(),
        &mut out,
    );
    let ptrs: Vec<String> = out.iter().map(|p| pointer(p)).collect();
    assert_eq!(ptrs, vec!["/a/b", "/a/c", "/d", "/e/f/g"]);
    assert!(matches("x/*/y/**", &["x".into(), "1".into(), "y".into()]));
    assert!(matches(
        "x/*/y/**",
        &["x".into(), "1".into(), "y".into(), "z".into()]
    ));
    assert!(!matches("x/*/y", &["x".into(), "1".into()]));
    assert!(!matches("x/*", &["x".into(), "1".into(), "2".into()]));
    assert_eq!(pointer(&["a/b".into(), "c~d".into()]), "/a~1b/c~0d");
}

/// Plain keys without a prefix stay patchable.
#[test]
fn plain_keys_apply() {
    let p = merge(
        "Deployment/web",
        json!({"metadata": {"annotations": {"team": "shop"}, "labels": {"tier": "web"}}}),
    );
    assert!(apply(&all(), &[p], &RuntimePolicy::default()).is_ok());
}

/// DS F11: what stays allowed — preferred affinity on a hostname, and pod
/// anti-affinity within the namespace (spreading replicas).
#[test]
fn soft_and_same_namespace_affinity_is_allowed() {
    for aff in [
        json!({"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
            {"weight": 1, "preference": {"matchExpressions": [
                {"key": "kubernetes.io/hostname", "operator": "In", "values": ["n1"]}]}}]}}),
        json!({"podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
            {"weight": 50, "podAffinityTerm": {"labelSelector": {"matchLabels": {"kubeify.dev/workload": "web"}},
             "topologyKey": "kubernetes.io/hostname"}}]}}),
        json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": "topology.kubernetes.io/zone", "operator": "In", "values": ["a"]}]}]}}}),
    ] {
        let p = json_patch(
            "Deployment/web",
            json!([{"op": "add", "path": "/spec/template/spec/affinity", "value": aff}]),
        );
        assert!(
            apply(&all(), &[p], &RuntimePolicy::default()).is_ok(),
            "{aff}"
        );
    }
}
