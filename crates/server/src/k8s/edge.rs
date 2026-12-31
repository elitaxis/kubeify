//! Cluster-level routing the reconciler keeps (Phase 6): the HTTP-01 route
//! through the cluster's Traefik, and the names the cluster routes over TLS
//! (so the certificates leader issues them).
//!
//! ```text
//!  CA ──80──▶ cluster Traefik (ingress namespace)
//!             IngressRoute kubeify-acme-http01: PathPrefix(/.well-known/acme-challenge/),
//!             entry point web, priority 1 000 000 (no app route outranks it)
//!               └─ Service kubeify-acme-http01 (no selector) + EndpointSlices:
//!                  every Ready node's mesh address :8448 (the agent's relay)
//!                     └─ relay ──mesh──▶ control-plane Traefik :8445 ──▶ responder
//! ```
//!
//! Only provisioned clusters get it (their nodes run the relay). The rule
//! is a constant and the upstreams are typed IP addresses: nothing a user
//! controls reaches it. Names a provisioned cluster routes are registered
//! in `tls_cluster_routed_hosts`; the certificates leader orders them like
//! names routed on a server, and the renderer delivers the certificates as
//! TLS Secrets in each resource's namespace (re-rendered every pass, so a
//! renewal re-delivers and an unrouted name's Secret is pruned).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use k8s_openapi::api::core::v1::Node;
use kube::api::{Api, DeleteParams, DynamicObject, ListParams, Patch, PatchParams};
use kube::core::{ApiResource, GroupVersionKind};
use kubeify_core::Error as CoreError;
use kubeify_core::routing::traefik::{ACME_PREFIX, PRIORITY_ACME};
use serde_json::{Value, json};
use uuid::Uuid;

use super::access::ClusterTarget;
use super::labels as l;
use crate::certs::RoutedHost;
use crate::state::AppState;

/// Name of the route, its Service, middleware and EndpointSlices.
pub const ACME_NAME: &str = "kubeify-acme-http01";
/// `kubeify.dev/scope` of these objects.
pub const SCOPE: &str = "cluster-acme";

fn labels() -> Value {
    json!({ l::MANAGED_BY: "kubeify", l::SCOPE: SCOPE })
}

fn route_meta(name: &str, cluster: &ClusterTarget) -> Value {
    let mut m = json!({"name": name, "namespace": cluster.ingress_namespace, "labels": labels()});
    if let Some(class) = &cluster.ingress_class {
        m["annotations"] = json!({ kubeify_core::cluster::INGRESS_CLASS_ANNOTATION: class });
    }
    m
}

/// The objects of the HTTP-01 route (pure): a Service without selector,
/// one EndpointSlice per address family and port, a rate limit and the
/// IngressRoute. Empty without upstreams.
#[must_use]
pub fn acme_objects(cluster: &ClusterTarget, upstreams: &[SocketAddr]) -> Vec<Value> {
    if upstreams.is_empty() {
        return Vec::new();
    }
    let ns = cluster.ingress_namespace.as_str();
    let mut out = vec![json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": ACME_NAME, "namespace": ns, "labels": labels()},
        "spec": {"type": "ClusterIP",
                 "ports": [{"name": "http", "port": 80, "protocol": "TCP"}]},
    })];
    let mut groups: BTreeMap<(&str, u16), BTreeSet<IpAddr>> = BTreeMap::new();
    for u in upstreams {
        let fam = if u.is_ipv4() { "IPv4" } else { "IPv6" };
        groups.entry((fam, u.port())).or_default().insert(u.ip());
    }
    for ((fam, port), ips) in groups {
        let mut lbl = labels();
        lbl["kubernetes.io/service-name"] = json!(ACME_NAME);
        lbl["endpointslice.kubernetes.io/managed-by"] = json!("kubeify.dev");
        out.push(json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"name": format!("{ACME_NAME}-{}-{port}", fam.to_ascii_lowercase()),
                         "namespace": ns, "labels": lbl},
            "addressType": fam,
            "ports": [{"name": "http", "port": port, "protocol": "TCP"}],
            "endpoints": ips.iter().map(|ip| json!({
                "addresses": [ip.to_string()], "conditions": {"ready": true},
            })).collect::<Vec<_>>(),
        }));
    }
    out.push(json!({
        "apiVersion": super::render::TRAEFIK_API, "kind": "Middleware",
        "metadata": {"name": format!("{ACME_NAME}-rl"), "namespace": ns, "labels": labels()},
        "spec": {"rateLimit": {"average": 50, "burst": 100, "period": "1s"}},
    }));
    out.push(json!({
        "apiVersion": super::render::TRAEFIK_API, "kind": "IngressRoute",
        "metadata": route_meta(ACME_NAME, cluster),
        "spec": {
            "entryPoints": [cluster.web_entrypoint],
            "routes": [{
                "match": format!("PathPrefix(`{ACME_PREFIX}`)"),
                "kind": "Rule",
                "priority": PRIORITY_ACME,
                "middlewares": [{"name": format!("{ACME_NAME}-rl")}],
                "services": [{"name": ACME_NAME, "port": 80}],
            }],
        },
    }));
    out
}

fn api_resource(v: &Value) -> Option<ApiResource> {
    let (group, version) = match v["apiVersion"].as_str()?.split_once('/') {
        Some((g, ver)) => (g.to_owned(), ver.to_owned()),
        None => (String::new(), v["apiVersion"].as_str()?.to_owned()),
    };
    let kind = v["kind"].as_str()?;
    let plural = match kind {
        "Service" => "services",
        "EndpointSlice" => "endpointslices",
        "Middleware" => "middlewares",
        "IngressRoute" => "ingressroutes",
        _ => return None,
    };
    Some(ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk(&group, &version, kind),
        plural,
    ))
}

/// The relay upstreams: `clusters.acme_upstreams` (tests), else every
/// Ready node's internal (mesh) address on the relay port.
///
/// # Errors
///
/// Kubernetes API errors.
pub async fn acme_upstreams(
    state: &AppState,
    client: &kube::Client,
) -> Result<Vec<SocketAddr>, kube::Error> {
    if !state.config.clusters.acme_upstreams.is_empty() {
        return Ok(state
            .config
            .clusters
            .acme_upstreams
            .iter()
            .filter_map(|u| u.parse().ok())
            .collect());
    }
    let nodes: Api<Node> = Api::all(client.clone());
    let mut out = Vec::new();
    for n in nodes.list(&ListParams::default()).await?.items {
        let status = n.status.unwrap_or_default();
        let ready = status
            .conditions
            .unwrap_or_default()
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True");
        if !ready {
            continue;
        }
        if let Some(ip) = status
            .addresses
            .unwrap_or_default()
            .iter()
            .find(|a| a.type_ == "InternalIP")
            .and_then(|a| a.address.parse::<IpAddr>().ok())
        {
            out.push(SocketAddr::new(
                ip,
                kubeify_core::cluster::k3s::ACME_RELAY_PORT,
            ));
        }
    }
    out.sort();
    Ok(out)
}

/// Applies the HTTP-01 route and removes EndpointSlices of upstreams that
/// are gone. Returns whether the route already existed before this call
/// (Traefik has had a pass interval to load it).
///
/// # Errors
///
/// Kubernetes API errors.
pub async fn apply_acme(
    client: &kube::Client,
    cluster: &ClusterTarget,
    upstreams: &[SocketAddr],
) -> Result<bool, kube::Error> {
    let objects = acme_objects(cluster, upstreams);
    let route_api: Api<DynamicObject> = Api::namespaced_with(
        client.clone(),
        &cluster.ingress_namespace,
        &ApiResource::from_gvk_with_plural(
            &GroupVersionKind::gvk("traefik.io", "v1alpha1", "IngressRoute"),
            "ingressroutes",
        ),
    );
    let existed = route_api.get_opt(ACME_NAME).await?.is_some();
    let pp = PatchParams::apply(l::FIELD_MANAGER).force();
    let mut slices = BTreeSet::new();
    for o in &objects {
        let (Some(ar), Some(name)) = (api_resource(o), o["metadata"]["name"].as_str()) else {
            continue;
        };
        if ar.kind == "EndpointSlice" {
            slices.insert(name.to_owned());
        }
        let api: Api<DynamicObject> =
            Api::namespaced_with(client.clone(), &cluster.ingress_namespace, &ar);
        api.patch(name, &pp, &Patch::Apply(o)).await?;
    }
    let ar = ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk("discovery.k8s.io", "v1", "EndpointSlice"),
        "endpointslices",
    );
    let api: Api<DynamicObject> =
        Api::namespaced_with(client.clone(), &cluster.ingress_namespace, &ar);
    let lp = ListParams::default().labels(&format!("{}={SCOPE}", l::SCOPE));
    for s in api.list(&lp).await?.items {
        if let Some(name) = s.metadata.name
            && !slices.contains(&name)
        {
            api.delete(&name, &DeleteParams::default()).await?;
        }
    }
    Ok(existed && !objects.is_empty())
}

/// The TLS names the resources deployed in a cluster route (their domains
/// and www aliases), as the renderer routes them.
///
/// # Errors
///
/// Database errors.
pub async fn routed_hosts(state: &AppState, cluster: Uuid) -> Result<Vec<RoutedHost>, CoreError> {
    let mut out: Vec<RoutedHost> = Vec::new();
    for w in kubeify_db::k8s::list_for_cluster(&state.pool, cluster).await? {
        let Some(r) = kubeify_db::deploy::get_resource(&state.pool, w.resource_id).await? else {
            continue;
        };
        if r.deleted_at.is_some() || r.kind == "database" {
            continue;
        }
        for d in kubeify_db::routing::list_for_resource(&state.pool, r.id).await? {
            // A cluster cannot serve a Tailscale-only name (decision n94):
            // it is left out, never served to everyone.
            if !d.component.is_empty() || d.tailscale() {
                continue;
            }
            let route = crate::routing::http_route(state, &d).await?;
            if route.validate().is_err() {
                continue;
            }
            for host in std::iter::once(route.hostname.clone()).chain(
                kubeify_core::routing::model::www_alias(&route.hostname, route.www_redirect),
            ) {
                if !out.iter().any(|h| h.hostname == host) {
                    out.push(RoutedHost {
                        hostname: host,
                        org_id: Some(r.org_id),
                        domain_id: Some(d.id),
                    });
                }
            }
        }
    }
    Ok(out)
}

/// The node ports Kubernetes allocates from by default.
pub const NODE_PORT_RANGE: std::ops::RangeInclusive<u16> = 30000..=32767;

/// The ports a resource publishes (`(port, "tcp" | "udp")`): the
/// `-public` Service's ports, i.e. the host port, else the container port.
#[must_use]
pub fn published_of(spec: &kubeify_core::deploy::spec::ResourceSpec) -> Vec<(u16, String)> {
    spec.ports
        .iter()
        .filter_map(|p| {
            p.publish.as_ref().map(|pb| {
                (
                    pb.host_port.unwrap_or(p.container_port),
                    if p.protocol == "udp" { "udp" } else { "tcp" }.to_owned(),
                )
            })
        })
        .collect()
}

/// Why one published port cannot be used on a cluster: a reserved or
/// privileged port, or a port outside the node port range on a cluster
/// without load balancer.
///
/// # Errors
///
/// The sentence shown to the user.
pub fn port_problem(port: u16, proto: &str, load_balancer: bool) -> Result<(), String> {
    if port < 1024 || kubeify_core::deploy::ports::RESERVED_HOST_PORTS.contains(&port) {
        return Err(format!(
            "port {port}/{proto} is reserved or privileged and cannot be published"
        ));
    }
    if !load_balancer && !NODE_PORT_RANGE.contains(&port) {
        return Err(format!(
            "This cluster has no load balancer. Choose a port from {} to {} instead of {port}/{proto}.",
            NODE_PORT_RANGE.start(),
            NODE_PORT_RANGE.end()
        ));
    }
    Ok(())
}

/// Why a resource's published ports cannot run on a cluster: a reserved
/// or privileged port, a port outside the node port range on a cluster
/// without load balancer, or a port another resource of the cluster
/// already publishes (`taken`: port → who).
///
/// # Errors
///
/// The sentence shown on the failed deployment.
pub fn check_published(
    spec: &kubeify_core::deploy::spec::ResourceSpec,
    load_balancer: bool,
    taken: &BTreeMap<(u16, String), String>,
) -> Result<(), String> {
    for (port, proto) in published_of(spec) {
        port_problem(port, &proto, load_balancer)?;
        if let Some(who) = taken.get(&(port, proto.clone())) {
            return Err(format!(
                "port {port}/{proto} is already published on this cluster by {who}"
            ));
        }
    }
    Ok(())
}

/// After a release was recorded: the published ports another resource of
/// the cluster now publishes too (two deploys checked at the same time and
/// both passed, `decisions.md` n38 (3)), one sentence each. One of the two
/// `-public` Services cannot get the port and stays pending.
#[must_use]
pub fn lost_races(mine: &[(u16, String)], taken: &BTreeMap<(u16, String), String>) -> Vec<String> {
    mine.iter()
        .filter_map(|p| {
            taken.get(p).map(|who| {
                format!(
                    "port {}/{} is also published on this cluster by {who}: two deploys published \
                     it at the same time, so one of the two public Services cannot get it and \
                     stays pending. Change or remove the port on one of them, then deploy again",
                    p.0, p.1
                )
            })
        })
        .collect()
}

/// Field errors of a spec saved in a Kubernetes environment: published
/// ports the cluster would refuse (checked again at deploy against the
/// other resources' ports).
#[must_use]
pub fn spec_problems(
    spec: &kubeify_core::deploy::spec::ResourceSpec,
    load_balancer: bool,
) -> Vec<kubeify_core::FieldError> {
    let mut out = Vec::new();
    for (i, p) in spec.ports.iter().enumerate() {
        let Some(pb) = &p.publish else { continue };
        let port = pb.host_port.unwrap_or(p.container_port);
        let proto = if p.protocol == "udp" { "udp" } else { "tcp" };
        if let Err(m) = port_problem(port, proto, load_balancer) {
            out.push(kubeify_core::FieldError {
                field: format!("spec/ports/{i}/publish"),
                code: "publish_refused".into(),
                message: m,
            });
        }
    }
    out
}

/// Published ports per release (GLM 6 N2): a release's snapshot never
/// changes, so the clusters leader reads and opens each one once instead of
/// on every pass. Bounded: cleared when it grows past [`RELEASE_PORTS_MAX`].
type ReleasePorts = std::sync::Arc<Vec<(u16, String)>>;
static RELEASE_PORTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<Uuid, ReleasePorts>>,
> = std::sync::LazyLock::new(Default::default);
const RELEASE_PORTS_MAX: usize = 4096;

fn release_ports_cached(release: Uuid) -> Option<ReleasePorts> {
    RELEASE_PORTS
        .lock()
        .ok()
        .and_then(|m| m.get(&release).cloned())
}

fn cache_release_ports(release: Uuid, ports: ReleasePorts) {
    if let Ok(mut m) = RELEASE_PORTS.lock() {
        if m.len() >= RELEASE_PORTS_MAX {
            m.clear();
        }
        m.insert(release, ports);
    }
}

/// The ports a resource's **deployed** release publishes on a cluster
/// (`None`: nothing deployed): what its `-public` Service holds, whatever
/// the saved (undeployed) spec says. Ports the cluster would refuse are
/// left out (they never reach the nodes' firewalls).
async fn deployed_ports(
    state: &AppState,
    w: &kubeify_db::k8s::Workload,
    load_balancer: bool,
) -> Result<Vec<(u16, String)>, CoreError> {
    let Some(release) = w.release_id else {
        return Ok(Vec::new());
    };
    let published = match release_ports_cached(release.into()) {
        Some(p) => p,
        None => {
            let Some(d) = kubeify_db::deploy::get_deployment(&state.pool, release).await? else {
                return Ok(Vec::new());
            };
            let Ok(spec) = crate::deploy::snapshot::spec_of(&d.config) else {
                return Ok(Vec::new());
            };
            let p = std::sync::Arc::new(published_of(&spec));
            cache_release_ports(release.into(), p.clone());
            p
        }
    };
    Ok(published
        .iter()
        .filter(
            |(port, proto)| match port_problem(*port, proto, load_balancer) {
                Ok(()) => true,
                Err(m) => {
                    tracing::warn!(resource = %w.resource_id, "published port left closed: {m}");
                    false
                }
            },
        )
        .cloned()
        .collect())
}

/// The ports resources deployed on a cluster publish (port → `resource
/// <id>`), `except` one, from each resource's deployed release. The nodes'
/// firewalls open them and two resources never publish the same one
/// (every node serves every published port). A stopped resource keeps its
/// `-public` Service (and so its node port), so its ports stay taken.
///
/// # Errors
///
/// Database errors.
pub async fn published_ports(
    state: &AppState,
    cluster: Uuid,
    except: Option<kubeify_core::ResourceId>,
) -> Result<BTreeMap<(u16, String), String>, CoreError> {
    let load_balancer = match kubeify_db::clusters::get_cluster(
        &state.pool,
        kubeify_core::cluster::ClusterId::from_uuid(cluster),
    )
    .await?
    {
        Some(c) => crate::kube_access::target_of(&c).load_balancer,
        None => return Ok(BTreeMap::new()),
    };
    let mut out = BTreeMap::new();
    for w in kubeify_db::k8s::list_for_cluster(&state.pool, cluster).await? {
        if Some(w.resource_id) == except {
            continue;
        }
        let Some(r) = kubeify_db::deploy::get_resource(&state.pool, w.resource_id).await? else {
            continue;
        };
        if r.deleted_at.is_some() {
            continue;
        }
        for p in deployed_ports(state, &w, load_balancer).await? {
            out.entry(p).or_insert_with(|| format!("resource {}", r.id));
        }
    }
    Ok(out)
}

/// Name prefix of the instance certificates' Secrets in the ingress
/// namespace.
pub const INSTANCE_TLS_PREFIX: &str = "kubeify-instance-tls-";
/// `kubeify.dev/scope` of the instance certificates' objects.
pub const TLS_SCOPE: &str = "instance-tls";

/// Material of an instance-owned certificate a cluster's Traefik serves.
#[derive(Clone, PartialEq, Eq)]
pub struct InstanceCert {
    /// Certificate ID (names the Secret).
    pub id: Uuid,
    /// Chain PEM.
    pub chain_pem: String,
    /// Key PEM (secret).
    pub key_pem: String,
}

impl std::fmt::Debug for InstanceCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceCert")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The Secret name of an instance certificate.
#[must_use]
pub fn instance_tls_secret(id: Uuid) -> String {
    format!("{INSTANCE_TLS_PREFIX}{}", id.simple())
}

fn tls_labels() -> Value {
    json!({ l::MANAGED_BY: "kubeify", l::SCOPE: TLS_SCOPE })
}

/// Instance-owned certificates (e.g. a wildcard for an instance-wide
/// preview base) never go into tenant namespaces, where a workload of any
/// org could mount the key. They live in the ingress namespace (Kubeify's
/// own, `kubeify-system` on provisioned clusters) as Secrets listed by
/// Traefik's `default` TLSStore; routes on those names carry `tls: {}` and
/// Traefik picks the certificate by SNI. Empty without certificates.
#[must_use]
pub fn instance_tls_objects(cluster: &ClusterTarget, certs: &[InstanceCert]) -> Vec<Value> {
    if certs.is_empty() {
        return Vec::new();
    }
    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    let ns = cluster.ingress_namespace.as_str();
    let mut out = Vec::new();
    let mut listed = Vec::new();
    for c in certs {
        let name = instance_tls_secret(c.id);
        out.push(json!({
            "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
            "metadata": {"name": name, "namespace": ns, "labels": tls_labels()},
            "data": {"tls.crt": b64(&c.chain_pem), "tls.key": b64(&c.key_pem)},
        }));
        listed.push(json!({"secretName": name}));
    }
    let mut meta = json!({"name": "default", "namespace": ns, "labels": tls_labels()});
    if let Some(class) = &cluster.ingress_class {
        meta["annotations"] = json!({ kubeify_core::cluster::INGRESS_CLASS_ANNOTATION: class });
    }
    out.push(json!({
        "apiVersion": super::render::TRAEFIK_API, "kind": "TLSStore",
        "metadata": meta,
        "spec": {"certificates": listed},
    }));
    out
}

fn tls_store_api(client: &kube::Client, ns: &str) -> Api<DynamicObject> {
    Api::namespaced_with(
        client.clone(),
        ns,
        &ApiResource::from_gvk_with_plural(
            &GroupVersionKind::gvk("traefik.io", "v1alpha1", "TLSStore"),
            "tlsstores",
        ),
    )
}

/// Applies the instance certificates' Secrets and TLSStore, removing the
/// ones no longer served.
///
/// # Errors
///
/// Kubernetes API errors.
pub async fn apply_instance_tls(
    client: &kube::Client,
    cluster: &ClusterTarget,
    certs: &[InstanceCert],
) -> Result<(), kube::Error> {
    let ns = cluster.ingress_namespace.as_str();
    let objects = instance_tls_objects(cluster, certs);
    let pp = PatchParams::apply(l::FIELD_MANAGER).force();
    let secrets: Api<k8s_openapi::api::core::v1::Secret> = Api::namespaced(client.clone(), ns);
    let stores = tls_store_api(client, ns);
    let mut keep = BTreeSet::new();
    for o in &objects {
        let Some(name) = o["metadata"]["name"].as_str() else {
            continue;
        };
        if o["kind"] == "Secret" {
            keep.insert(name.to_owned());
            secrets.patch(name, &pp, &Patch::Apply(o)).await?;
        } else {
            stores.patch(name, &pp, &Patch::Apply(o)).await?;
        }
    }
    if objects.is_empty()
        && let Some(s) = stores.get_opt("default").await?
        && s.metadata
            .labels
            .as_ref()
            .and_then(|m| m.get(l::SCOPE))
            .is_some_and(|v| v == TLS_SCOPE)
    {
        stores.delete("default", &DeleteParams::default()).await?;
    }
    let lp = ListParams::default().labels(&format!("{}={TLS_SCOPE}", l::SCOPE));
    for s in secrets.list(&lp).await?.items {
        if let Some(name) = s.metadata.name
            && !keep.contains(&name)
        {
            secrets.delete(&name, &DeleteParams::default()).await?;
        }
    }
    Ok(())
}

/// The instance-owned certificates that serve names routed in a cluster
/// (where no certificate of the name's org does), decrypted.
///
/// # Errors
///
/// Database and keyring failures.
pub async fn instance_certs(
    state: &AppState,
    hosts: &[RoutedHost],
) -> Result<Vec<InstanceCert>, CoreError> {
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    let all = kubeify_db::certs::list_all_certificates(&state.pool).await?;
    let now = time::OffsetDateTime::now_utc();
    let (org_owned, instance): (Vec<_>, Vec<_>) = all.into_iter().partition(|c| c.org_id.is_some());
    let mut out: Vec<InstanceCert> = Vec::new();
    for h in hosts {
        if crate::certs::select::best_for(&h.hostname, h.org_id, &org_owned, now).is_some() {
            continue;
        }
        let Some(c) = crate::certs::select::best_for(&h.hostname, h.org_id, &instance, now) else {
            continue;
        };
        if out.iter().any(|x| x.id == c.id) {
            continue;
        }
        let (Some(chain), Some(key_ct)) = (&c.chain_pem, &c.key_ciphertext) else {
            continue;
        };
        let key = state
            .keyring
            .decrypt(&crate::certs::acme::key_context(c.org_id, c.id), key_ct)
            .await
            .map_err(CoreError::from)?;
        out.push(InstanceCert {
            id: c.id,
            chain_pem: chain.clone(),
            key_pem: String::from_utf8_lossy(key.expose()).into_owned(),
        });
    }
    Ok(out)
}

/// One reconcile pass of a cluster's edge: the HTTP-01 route, the routed
/// names and the instance certificates (provisioned clusters only).
pub async fn cluster_pass(state: &AppState, target: &ClusterTarget, client: &kube::Client) {
    if !target.provisioned {
        return;
    }
    let hosts = match routed_hosts(state, target.cluster_id).await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(cluster = %target.cluster_id, error = %e, "routed names");
            return;
        }
    };
    // Instance certificates for the routed names, served from the ingress
    // namespace (never from tenant namespaces).
    match instance_certs(state, &hosts).await {
        Ok(certs) => {
            if let Err(e) = apply_instance_tls(client, target, &certs).await {
                tracing::warn!(cluster = %target.cluster_id, error = %e, "instance certificates in the cluster");
            }
        }
        Err(e) => tracing::warn!(cluster = %target.cluster_id, error = %e, "instance certificates"),
    }
    // Names are registered (and so ordered) only once the HTTP-01 route
    // existed before this pass: a challenge sent while Traefik has not
    // loaded a brand-new route would fail and back off for 10 minutes.
    let route_ready = match acme_upstreams(state, client).await {
        Ok(up) => match apply_acme(client, target, &up).await {
            Ok(ready) => ready,
            Err(e) => {
                tracing::warn!(cluster = %target.cluster_id, error = %e, "HTTP-01 route in the cluster");
                false
            }
        },
        Err(e) => {
            tracing::warn!(cluster = %target.cluster_id, error = %e, "listing nodes");
            false
        }
    };
    if !route_ready {
        return;
    }
    let r = async {
        let mut tx = state.pool.begin().await?;
        crate::certs::hosts::set_cluster_routed_hosts(&mut tx, target.cluster_id, &hosts).await?;
        tx.commit().await?;
        Ok::<(), kubeify_db::DbError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(cluster = %target.cluster_id, error = %e, "registering routed names");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Council R2 (GLM 6 N2): a release's published ports are read once.
    #[test]
    fn release_ports_are_cached_per_release() {
        let r = Uuid::now_v7();
        assert!(release_ports_cached(r).is_none());
        cache_release_ports(r, std::sync::Arc::new(vec![(8080, "tcp".into())]));
        assert_eq!(
            release_ports_cached(r).as_deref(),
            Some(&vec![(8080, "tcp".to_owned())])
        );
    }

    fn cluster() -> ClusterTarget {
        ClusterTarget {
            ingress_namespace: "kubeify-system".into(),
            ingress_class: Some("kubeify".into()),
            provisioned: true,
            ..ClusterTarget::k3s(Uuid::from_u128(1))
        }
    }

    #[test]
    fn acme_route_objects() {
        let up: Vec<SocketAddr> = vec![
            "10.213.128.5:8448".parse().unwrap(),
            "10.213.128.4:8448".parse().unwrap(),
            "[fd00::1]:8448".parse().unwrap(),
        ];
        let o = acme_objects(&cluster(), &up);
        let kinds: Vec<&str> = o.iter().map(|v| v["kind"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "Service",
                "EndpointSlice",
                "EndpointSlice",
                "Middleware",
                "IngressRoute"
            ]
        );
        assert!(
            o.iter()
                .all(|v| v["metadata"]["namespace"] == "kubeify-system")
        );
        assert!(o.iter().all(|v| v["metadata"]["labels"][l::SCOPE] == SCOPE));
        assert!(o[0]["spec"].get("selector").is_none(), "no selector");
        let v4 = &o[1];
        assert_eq!(v4["addressType"], "IPv4");
        assert_eq!(
            v4["metadata"]["labels"]["kubernetes.io/service-name"],
            ACME_NAME
        );
        assert_eq!(
            v4["ports"][0],
            json!({"name": "http", "port": 8448, "protocol": "TCP"})
        );
        assert_eq!(
            v4["endpoints"][0]["addresses"],
            json!(["10.213.128.4"]),
            "sorted, typed addresses"
        );
        assert_eq!(o[2]["addressType"], "IPv6");
        let ir = &o[4];
        assert_eq!(
            ir["metadata"]["annotations"]["kubernetes.io/ingress.class"],
            "kubeify"
        );
        assert_eq!(ir["spec"]["entryPoints"], json!(["web"]));
        let route = &ir["spec"]["routes"][0];
        assert_eq!(route["match"], "PathPrefix(`/.well-known/acme-challenge/`)");
        assert_eq!(route["priority"], PRIORITY_ACME);
        // Above every app route the renderer can produce.
        assert!(
            PRIORITY_ACME
                > kubeify_core::routing::traefik::priority("a.example", &"/x".repeat(2000))
        );
        assert!(acme_objects(&cluster(), &[]).is_empty());
        for v in &o {
            assert!(api_resource(v).is_some(), "{}", v["kind"]);
        }
        // No class configured: no annotation.
        let mut plain = cluster();
        plain.ingress_class = None;
        let o = acme_objects(&plain, &up);
        assert!(o[4]["metadata"].get("annotations").is_none());
    }

    #[test]
    fn published_port_rules() {
        let spec: kubeify_core::deploy::spec::ResourceSpec = serde_json::from_value(json!({
            "ports": [{"container_port": 5432, "publish": {"host_port": 30432}},
                      {"container_port": 53, "protocol": "udp", "publish": {"host_port": 31053}},
                      {"container_port": 8080}]
        }))
        .unwrap();
        assert_eq!(
            published_of(&spec),
            vec![(30432, "tcp".to_owned()), (31053, "udp".to_owned())]
        );
        let none = BTreeMap::new();
        assert!(check_published(&spec, true, &none).is_ok());
        assert!(check_published(&spec, false, &none).is_ok());
        let taken: BTreeMap<_, _> = [((30432, "tcp".to_owned()), "resource x".to_owned())].into();
        assert!(
            check_published(&spec, true, &taken)
                .unwrap_err()
                .contains("already published on this cluster by resource x")
        );
        // Same number, other protocol: fine.
        let udp: BTreeMap<_, _> = [((30432, "udp".to_owned()), "resource x".to_owned())].into();
        assert!(check_published(&spec, true, &udp).is_ok());
        // A concurrent deploy published the same port after the check
        // passed: the collision is named afterwards (GLM final F3).
        let mine = published_of(&spec);
        assert!(lost_races(&mine, &none).is_empty());
        assert!(lost_races(&mine, &udp).is_empty());
        let lost = lost_races(&mine, &taken);
        assert_eq!(lost.len(), 1);
        assert!(
            lost[0].contains("port 30432/tcp is also published on this cluster by resource x"),
            "{lost:?}"
        );
        let high: kubeify_core::deploy::spec::ResourceSpec = serde_json::from_value(
            json!({"ports": [{"container_port": 9000, "publish": {"host_port": 9000}}]}),
        )
        .unwrap();
        assert!(check_published(&high, true, &none).is_ok());
        assert!(
            check_published(&high, false, &none)
                .unwrap_err()
                .contains("Choose a port from")
        );
        for reserved in [8445, 6443, 443, 22, 80, 1023] {
            let s: kubeify_core::deploy::spec::ResourceSpec = serde_json::from_value(
                json!({"ports": [{"container_port": 8080, "publish": {"host_port": reserved}}]}),
            )
            .unwrap();
            assert!(
                check_published(&s, true, &none)
                    .unwrap_err()
                    .contains("reserved"),
                "{reserved}"
            );
        }
        // Without a host port the container port is published.
        let plain: kubeify_core::deploy::spec::ResourceSpec =
            serde_json::from_value(json!({"ports": [{"container_port": 8445, "publish": {}}]}))
                .unwrap();
        assert!(check_published(&plain, true, &none).is_err());
    }

    /// Instance certificates live in the ingress namespace behind the
    /// default TLSStore, never in a tenant namespace.
    #[test]
    fn instance_certificates_stay_in_the_ingress_namespace() {
        let id = Uuid::from_u128(7);
        let certs = [InstanceCert {
            id,
            chain_pem: "CHAIN".into(),
            key_pem: "KEY".into(),
        }];
        let o = instance_tls_objects(&cluster(), &certs);
        assert_eq!(o.len(), 2);
        assert!(
            o.iter()
                .all(|v| v["metadata"]["namespace"] == "kubeify-system")
        );
        assert!(
            o.iter()
                .all(|v| v["metadata"]["labels"][l::SCOPE] == TLS_SCOPE)
        );
        assert_eq!(o[0]["kind"], "Secret");
        assert_eq!(o[0]["type"], "kubernetes.io/tls");
        assert_eq!(o[0]["metadata"]["name"], instance_tls_secret(id));
        assert_eq!(o[0]["data"]["tls.key"], "S0VZ");
        assert_eq!(o[1]["kind"], "TLSStore");
        assert_eq!(o[1]["metadata"]["name"], "default");
        assert_eq!(
            o[1]["spec"]["certificates"],
            json!([{"secretName": instance_tls_secret(id)}])
        );
        assert!(instance_tls_objects(&cluster(), &[]).is_empty());
        assert!(!format!("{:?}", certs[0]).contains("KEY"));
    }
}
