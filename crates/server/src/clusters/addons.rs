//! Kubeify's cluster-level installs, and sealed agent results.
//!
//! - **Traefik** (every cluster, provisioned or imported): Kubeify installs
//!   and owns the ingress controller instead of using k3s's packaged one
//!   (disabled on provisioned nodes), so imported clusters get the same
//!   controller and the workloads half emits one kind of route. Namespace
//!   `kubeify-system` (Pod Security `restricted`), Traefik's CRDs (pinned,
//!   embedded), a `kubernetescrd` provider (same-namespace references only,
//!   ingress class `kubeify` only: an imported cluster's own Traefik and
//!   Kubeify's never serve the same routes),
//!   Prometheus metrics on :9100 (the canary gate), entry points `web` (80) and `websecure` (443), no
//!   dashboard, no ACME (D12: certificates arrive as Secrets), a
//!   `LoadBalancer` Service.
//! - **Load balancer**: k3s's ServiceLB (default; ingress nodes are labelled
//!   `svccontroller.k3s.cattle.io/enablelb=true`) or MetalLB (L2, an address
//!   pool) installed through k3s's Helm controller; imported clusters keep
//!   whatever they have (`external`).
//! - **Longhorn** (optional, k3s): installed through k3s's Helm controller;
//!   nodes need `open-iscsi`. Not the default StorageClass unless chosen.
//!
//! Everything is applied server-side with the field manager
//! `kubeify-cluster`, so re-running is idempotent.

use std::time::Duration;

use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{Namespace, Service, ServiceAccount};
use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, DynamicObject, Patch, PatchParams};
use kube::core::{ApiResource, GroupVersionKind};
use kubeify_core::cluster::{self as core_cluster, ClusterKind, LoadBalancer};
use kubeify_db::clusters as db;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{OpError, Run};
use crate::kube_access;

/// Traefik's CRDs (v3.5.6, `kubernetes-crd-definition-v1.yml`).
const TRAEFIK_CRDS: &str = include_str!("assets/traefik-crds-v3.5.6.yaml");
/// MetalLB chart version (k3s Helm controller).
pub const METALLB_CHART: &str = "0.16.2";
/// Longhorn chart version (k3s Helm controller).
pub const LONGHORN_CHART: &str = "1.12.2";
/// Name of Kubeify's Traefik objects.
pub const TRAEFIK: &str = "kubeify-traefik";

fn labels() -> Value {
    json!({
        core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE,
        "app.kubernetes.io/name": "traefik",
        "app.kubernetes.io/instance": TRAEFIK,
    })
}

/// The Traefik CRDs as objects.
///
/// # Errors
///
/// Unparseable embedded YAML (a build problem).
pub fn traefik_crds() -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for doc in serde_yaml_ng::Deserializer::from_str(TRAEFIK_CRDS) {
        let v: Value = serde::Deserialize::deserialize(doc).map_err(|e| e.to_string())?;
        if v.is_object() {
            out.push(v);
        }
    }
    Ok(out)
}

/// Traefik's arguments.
#[must_use]
pub fn traefik_args() -> Vec<String> {
    let class = format!(
        "--providers.kubernetescrd.ingressClass={}",
        core_cluster::INGRESS_CLASS
    );
    [
        "--entryPoints.web.address=:8000",
        "--entryPoints.websecure.address=:8443",
        "--entryPoints.websecure.http.tls=true",
        "--entryPoints.traefik.address=:9000",
        // Prometheus metrics for the canary error-rate gate (read through
        // the API server's pod proxy; not exposed by the Service).
        "--entryPoints.metrics.address=:9100",
        "--metrics.prometheus=true",
        "--metrics.prometheus.entryPoint=metrics",
        "--metrics.prometheus.addServicesLabels=true",
        "--ping=true",
        "--ping.entryPoint=traefik",
        "--providers.kubernetescrd=true",
        "--providers.kubernetescrd.allowCrossNamespace=false",
        "--providers.kubernetescrd.allowExternalNameServices=false",
        "--api.dashboard=false",
        "--global.checkNewVersion=false",
        "--global.sendAnonymousUsage=false",
        "--log.level=INFO",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .chain(std::iter::once(class))
    .collect()
}

/// Traefik's Deployment.
#[must_use]
pub fn traefik_deployment(image: &str, replicas: i32) -> Value {
    json!({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": { "name": TRAEFIK, "namespace": core_cluster::SYSTEM_NAMESPACE, "labels": labels() },
        "spec": {
            "replicas": replicas,
            "selector": { "matchLabels": { "app.kubernetes.io/instance": TRAEFIK } },
            "template": {
                "metadata": { "labels": labels() },
                "spec": {
                    "serviceAccountName": TRAEFIK,
                    "automountServiceAccountToken": true,
                    "securityContext": {
                        "runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
                        "seccompProfile": { "type": "RuntimeDefault" }
                    },
                    "affinity": { "podAntiAffinity": { "preferredDuringSchedulingIgnoredDuringExecution": [{
                        "weight": 100,
                        "podAffinityTerm": {
                            "topologyKey": "kubernetes.io/hostname",
                            "labelSelector": { "matchLabels": { "app.kubernetes.io/instance": TRAEFIK } }
                        }
                    }]}},
                    "containers": [{
                        "name": "traefik",
                        "image": image,
                        "args": traefik_args(),
                        "ports": [
                            { "name": "web", "containerPort": 8000 },
                            { "name": "websecure", "containerPort": 8443 },
                            { "name": "traefik", "containerPort": 9000 },
                            { "name": "metrics", "containerPort": 9100 }
                        ],
                        "readinessProbe": { "httpGet": { "path": "/ping", "port": 9000 }, "periodSeconds": 5 },
                        "livenessProbe": { "httpGet": { "path": "/ping", "port": 9000 }, "periodSeconds": 10, "failureThreshold": 6 },
                        "resources": { "requests": { "cpu": "50m", "memory": "64Mi" }, "limits": { "memory": "512Mi" } },
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "readOnlyRootFilesystem": true,
                            "capabilities": { "drop": ["ALL"] }
                        },
                        "volumeMounts": [{ "name": "tmp", "mountPath": "/tmp" }]
                    }],
                    "volumes": [{ "name": "tmp", "emptyDir": {} }]
                }
            }
        }
    })
}

/// Traefik's ClusterRole (the `kubernetescrd` provider's needs).
#[must_use]
pub fn traefik_cluster_role() -> Value {
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": { "name": TRAEFIK, "labels": labels() },
        "rules": [
            { "apiGroups": [""], "resources": ["services", "secrets", "nodes", "configmaps"], "verbs": ["get", "list", "watch"] },
            { "apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": ["list", "watch"] },
            { "apiGroups": ["traefik.io"], "resources": [
                "middlewares", "middlewaretcps", "ingressroutes", "traefikservices", "ingressroutetcps",
                "ingressrouteudps", "tlsoptions", "tlsstores", "serverstransports", "serverstransporttcps"
              ], "verbs": ["get", "list", "watch"] }
        ]
    })
}

/// Traefik's Service.
#[must_use]
pub fn traefik_service() -> Value {
    json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": { "name": TRAEFIK, "namespace": core_cluster::SYSTEM_NAMESPACE, "labels": labels() },
        "spec": {
            "type": "LoadBalancer",
            "selector": { "app.kubernetes.io/instance": TRAEFIK },
            "ports": [
                { "name": "web", "port": 80, "targetPort": "web", "protocol": "TCP" },
                { "name": "websecure", "port": 443, "targetPort": "websecure", "protocol": "TCP" }
            ]
        }
    })
}

fn helm_chart_resource() -> ApiResource {
    ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk("helm.cattle.io", "v1", "HelmChart"),
        "helmcharts",
    )
}

/// A k3s Helm controller chart.
#[must_use]
pub fn helm_chart(
    name: &str,
    repo: &str,
    chart: &str,
    version: &str,
    namespace: &str,
    values: &str,
) -> Value {
    json!({
        "apiVersion": "helm.cattle.io/v1", "kind": "HelmChart",
        "metadata": { "name": name, "namespace": "kube-system",
                      "labels": { core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE } },
        "spec": {
            "repo": repo, "chart": chart, "version": version,
            "targetNamespace": namespace, "createNamespace": true,
            "valuesContent": values
        }
    })
}

async fn apply<K>(api: &Api<K>, name: &str, obj: &Value) -> Result<(), OpError>
where
    K: kube::Resource + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let pp = PatchParams::apply(core_cluster::FIELD_MANAGER).force();
    api.patch(name, &pp, &Patch::Apply(obj))
        .await
        .map_err(|e| OpError(format!("applying {name}: {e}")))?;
    Ok(())
}

fn name_of(v: &Value) -> String {
    v.pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Applies Traefik (CRDs, RBAC, Deployment, Service).
///
/// # Errors
///
/// API errors.
pub async fn install_traefik(
    client: &kube::Client,
    image: &str,
    replicas: i32,
) -> Result<(), OpError> {
    let ns: Api<Namespace> = Api::all(client.clone());
    apply(
        &ns,
        core_cluster::SYSTEM_NAMESPACE,
        &json!({
            "apiVersion": "v1", "kind": "Namespace",
            "metadata": { "name": core_cluster::SYSTEM_NAMESPACE, "labels": {
                core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE,
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/enforce-version": "latest"
            } }
        }),
    )
    .await?;
    let crds: Api<CustomResourceDefinition> = Api::all(client.clone());
    for crd in traefik_crds().map_err(OpError)? {
        apply(&crds, &name_of(&crd), &crd).await?;
    }
    let sa: Api<ServiceAccount> = Api::namespaced(client.clone(), core_cluster::SYSTEM_NAMESPACE);
    apply(
        &sa,
        TRAEFIK,
        &json!({ "apiVersion": "v1", "kind": "ServiceAccount",
                 "metadata": { "name": TRAEFIK, "namespace": core_cluster::SYSTEM_NAMESPACE, "labels": labels() } }),
    )
    .await?;
    let cr: Api<ClusterRole> = Api::all(client.clone());
    apply(&cr, TRAEFIK, &traefik_cluster_role()).await?;
    let crb: Api<ClusterRoleBinding> = Api::all(client.clone());
    apply(
        &crb,
        TRAEFIK,
        &json!({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
            "metadata": { "name": TRAEFIK, "labels": labels() },
            "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": TRAEFIK },
            "subjects": [{ "kind": "ServiceAccount", "name": TRAEFIK, "namespace": core_cluster::SYSTEM_NAMESPACE }]
        }),
    )
    .await?;
    let dep: Api<Deployment> = Api::namespaced(client.clone(), core_cluster::SYSTEM_NAMESPACE);
    apply(&dep, TRAEFIK, &traefik_deployment(image, replicas)).await?;
    let svc: Api<Service> = Api::namespaced(client.clone(), core_cluster::SYSTEM_NAMESPACE);
    apply(&svc, TRAEFIK, &traefik_service()).await?;
    Ok(())
}

async fn wait_for_crd(client: &kube::Client, name: &str, timeout: Duration) -> Result<(), OpError> {
    let crds: Api<CustomResourceDefinition> = Api::all(client.clone());
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if crds.get_opt(name).await?.is_some() {
            return Ok(());
        }
        if tokio::time::Instant::now() > deadline {
            return Err(OpError(format!(
                "{name} did not appear within {} s",
                timeout.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Installs MetalLB (Helm controller) and its address pool.
///
/// # Errors
///
/// API errors, the chart not coming up in time.
pub async fn install_metallb(client: &kube::Client, addresses: &[String]) -> Result<(), OpError> {
    let charts: Api<DynamicObject> =
        Api::namespaced_with(client.clone(), "kube-system", &helm_chart_resource());
    apply(
        &charts,
        "kubeify-metallb",
        &helm_chart(
            "kubeify-metallb",
            "https://metallb.github.io/metallb",
            "metallb",
            METALLB_CHART,
            "metallb-system",
            "",
        ),
    )
    .await?;
    wait_for_crd(
        client,
        "ipaddresspools.metallb.io",
        Duration::from_secs(300),
    )
    .await?;
    let pool_res = ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk("metallb.io", "v1beta1", "IPAddressPool"),
        "ipaddresspools",
    );
    let adv_res = ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk("metallb.io", "v1beta1", "L2Advertisement"),
        "l2advertisements",
    );
    let pools: Api<DynamicObject> =
        Api::namespaced_with(client.clone(), "metallb-system", &pool_res);
    let advs: Api<DynamicObject> = Api::namespaced_with(client.clone(), "metallb-system", &adv_res);
    let pool = json!({
        "apiVersion": "metallb.io/v1beta1", "kind": "IPAddressPool",
        "metadata": { "name": "kubeify", "namespace": "metallb-system",
                      "labels": { core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE } },
        "spec": { "addresses": addresses }
    });
    let adv = json!({
        "apiVersion": "metallb.io/v1beta1", "kind": "L2Advertisement",
        "metadata": { "name": "kubeify", "namespace": "metallb-system",
                      "labels": { core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE } },
        "spec": { "ipAddressPools": ["kubeify"] }
    });
    // MetalLB's admission webhook needs a moment after its CRDs exist.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let r = async {
            apply(&pools, "kubeify", &pool).await?;
            apply(&advs, "kubeify", &adv).await
        }
        .await;
        match r {
            Ok(()) => return Ok(()),
            Err(e) if tokio::time::Instant::now() < deadline => {
                tracing::debug!(error = %e.0, "MetalLB not ready yet");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Longhorn's chart values: replica counts, and the chart's own
/// NetworkPolicies (`k3s` flavour) so its unauthenticated manager API
/// (`longhorn-backend:9500`) answers only Longhorn's own components and
/// the UI, never tenant pods (whose namespaces' egress policies refuse
/// other namespaces' pods too).
#[must_use]
pub fn longhorn_values(replicas: usize) -> String {
    format!(
        "persistence:\n  defaultClass: false\n  defaultClassReplicaCount: {r}\ndefaultSettings:\n  defaultReplicaCount: {r}\nnetworkPolicies:\n  enabled: true\n  type: k3s\n",
        r = replicas.clamp(1, 3)
    )
}

/// Asks the Helm controller to install Longhorn.
///
/// # Errors
///
/// API errors.
pub async fn install_longhorn(client: &kube::Client, replicas: usize) -> Result<(), OpError> {
    let charts: Api<DynamicObject> =
        Api::namespaced_with(client.clone(), "kube-system", &helm_chart_resource());
    let values = longhorn_values(replicas);
    apply(
        &charts,
        "kubeify-longhorn",
        &helm_chart(
            "kubeify-longhorn",
            "https://charts.longhorn.io",
            "longhorn",
            LONGHORN_CHART,
            "longhorn-system",
            &values,
        ),
    )
    .await
}

/// The `addons` operation (also the last step of provisioning).
///
/// # Errors
///
/// The first failing install (recorded on the cluster).
pub async fn install(run: &Run) -> Result<(), OpError> {
    let cluster = db::get_cluster(&run.state.pool, run.cluster)
        .await?
        .ok_or_else(|| OpError("the cluster no longer exists".into()))?;
    let result = install_all(run, &cluster).await;
    match &result {
        Ok(()) => {
            db::set_addons_state(&run.state.pool, run.cluster, "installed", "").await?;
            // Kubeify's Traefik serves the routes from now on (an import
            // that first kept its own controller).
            if cluster.ingress_namespace.is_some() || cluster.ingress_class.is_some() {
                db::set_ingress(&run.state.pool, run.cluster, None, None).await?;
            }
        }
        Err(e) => db::set_addons_state(&run.state.pool, run.cluster, "failed", &e.0).await?,
    }
    result
}

async fn install_all(run: &Run, cluster: &db::Cluster) -> Result<(), OpError> {
    let client = kube_access::client(&run.state, run.cluster).await?;
    let nodes = db::list_nodes(&run.state.pool, run.cluster).await?;
    let replicas = if nodes.len() >= 2 { 2 } else { 1 };
    run.step(None, None, "Installing Traefik (ingress controller)")
        .await;
    install_traefik(&client, &run.state.config.clusters.traefik_image, replicas).await?;
    let kind = ClusterKind::parse(&cluster.kind).unwrap_or(ClusterKind::Imported);
    let lb = LoadBalancer::parse(&cluster.load_balancer).unwrap_or(LoadBalancer::External);
    if kind == ClusterKind::K3s && lb == LoadBalancer::Metallb {
        let addresses: Vec<String> =
            serde_json::from_value(cluster.metallb_addresses.clone()).unwrap_or_default();
        run.step(None, None, "Installing MetalLB").await;
        install_metallb(&client, &addresses).await?;
    }
    if kind == ClusterKind::K3s && cluster.longhorn != "off" {
        run.step(None, None, "Installing Longhorn").await;
        install_longhorn(&client, nodes.len()).await?;
        if cluster.longhorn != "installed" {
            db::set_longhorn(&run.state.pool, run.cluster, "installing").await?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------- sealing

/// A one-time X25519 key pair for a sealed agent result.
///
/// # Errors
///
/// Randomness failures.
pub fn result_keypair() -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), OpError> {
    use curve25519_dalek::montgomery::MontgomeryPoint;
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).map_err(|e| OpError(e.to_string()))?;
    let public = MontgomeryPoint::mul_base_clamped(*secret).to_bytes();
    Ok((secret, public))
}

/// Opens a result sealed by the agent (`ephemeral ‖ nonce ‖ ciphertext`,
/// see `kubeify_agent::k3s::seal_to`).
///
/// # Errors
///
/// Malformed or forged input.
pub fn open_sealed(
    secret: &[u8; 32],
    public: &[u8; 32],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use curve25519_dalek::montgomery::MontgomeryPoint;
    use sha2::{Digest, Sha256};
    if sealed.len() < 32 + 24 + 16 {
        return Err("the sealed result is too short".into());
    }
    let (eph, rest) = sealed.split_at(32);
    let (nonce, ct) = rest.split_at(24);
    let eph: [u8; 32] = eph.try_into().map_err(|_| "bad key".to_owned())?;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| "bad nonce".to_owned())?;
    let shared = Zeroizing::new(MontgomeryPoint(eph).mul_clamped(*secret).to_bytes());
    let mut h = Sha256::new();
    h.update(b"kubeify k3s kubeconfig v1");
    h.update(shared.as_ref());
    h.update(eph);
    h.update(public);
    let key = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|e| e.to_string())?;
    cipher
        .decrypt(&XNonce::from(nonce), ct)
        .map(Zeroizing::new)
        .map_err(|_| "the sealed result does not open (wrong key or tampered)".to_owned())
}

#[cfg(test)]
mod tests {

    /// Sec B #2: Longhorn's API is closed by its own NetworkPolicies.
    #[test]
    fn longhorn_enables_its_network_policies() {
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&longhorn_values(5)).unwrap();
        assert_eq!(v["networkPolicies"]["enabled"].as_bool(), Some(true));
        assert_eq!(v["networkPolicies"]["type"].as_str(), Some("k3s"));
        assert_eq!(
            v["persistence"]["defaultClassReplicaCount"].as_u64(),
            Some(3)
        );
    }
    use super::*;

    /// The agent seals, the control plane opens; anything else fails.
    #[test]
    fn sealed_results_roundtrip_with_the_agent() {
        let (secret, public) = result_keypair().unwrap();
        let sealed = kubeify_agent::k3s::seal_to(&public, b"apiVersion: v1").unwrap();
        let plain = open_sealed(&secret, &public, &sealed).unwrap();
        assert_eq!(plain.as_slice(), b"apiVersion: v1");
        let (other, other_pub) = result_keypair().unwrap();
        assert!(open_sealed(&other, &other_pub, &sealed).is_err());
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(open_sealed(&secret, &public, &tampered).is_err());
        assert!(open_sealed(&secret, &public, &sealed[..40]).is_err());
    }

    #[test]
    fn traefik_manifests() {
        let crds = traefik_crds().unwrap();
        assert_eq!(crds.len(), 10);
        assert!(crds.iter().all(|c| c["kind"] == "CustomResourceDefinition"));
        assert!(
            crds.iter()
                .any(|c| name_of(c) == "ingressroutes.traefik.io")
        );
        let args = traefik_args();
        // Only objects of Kubeify's ingress class are served (the renderer
        // annotates every IngressRoute with it; another Traefik in the
        // cluster skips them).
        assert!(args.contains(&"--providers.kubernetescrd.ingressClass=kubeify".to_owned()));
        assert!(args.contains(&"--api.dashboard=false".to_owned()));
        // The canary gate reads `traefik_service_requests_total` on :9100
        // from pods labelled app.kubernetes.io/name=traefik.
        assert_eq!(
            crate::k8s::metrics::METRICS_PORT,
            9100,
            "the workloads half reads this port"
        );
        assert!(args.contains(&"--entryPoints.metrics.address=:9100".to_owned()));
        assert!(args.contains(&"--metrics.prometheus.addServicesLabels=true".to_owned()));
        assert_eq!(labels()["app.kubernetes.io/name"], "traefik");
        assert!(
            !args.iter().any(|a| a.contains("acme")),
            "D12: no ACME in Traefik"
        );
        let d = traefik_deployment("img@sha256:00", 2);
        assert_eq!(d["spec"]["replicas"], 2);
        let c = &d["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(c["securityContext"]["capabilities"]["drop"][0], "ALL");
        assert_eq!(
            d["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"],
            true
        );
        let s = traefik_service();
        assert_eq!(s["spec"]["type"], "LoadBalancer");
        assert_eq!(s["spec"]["ports"][1]["port"], 443);
        let h = helm_chart("x", "https://r", "c", "1.0.0", "ns", "a: 1\n");
        assert_eq!(h["metadata"]["namespace"], "kube-system");
        assert_eq!(h["spec"]["createNamespace"], true);
    }
}
