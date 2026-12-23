//! The `clusters` leader: every `clusters.health_interval` it checks each
//! cluster (API reachable, version, nodes, what Kubeify may do there) and
//! records status, node observations and status-change events.

use std::collections::BTreeMap;
use std::time::Duration;

use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
};
use k8s_openapi::api::core::v1::{Node, Service};
use k8s_openapi::api::storage::v1::StorageClass;
use kube::api::{Api, ListParams, PostParams};
use kubeify_core::cluster::{self as core_cluster, ClusterKind};
use kubeify_db::clusters as db;
use serde_json::{Value, json};

use super::{addons, nodes};
use crate::kube_access::{self, AddressPolicy};
use crate::state::AppState;

/// Permissions Kubeify checks (`(label, group, resource, verb)`).
pub const CAPABILITIES: [(&str, &str, &str, &str); 9] = [
    ("nodes:list", "", "nodes", "list"),
    ("nodes:patch", "", "nodes", "patch"),
    ("namespaces:create", "", "namespaces", "create"),
    ("deployments:create", "apps", "deployments", "create"),
    ("pods:evict", "", "pods/eviction", "create"),
    ("secrets:create", "", "secrets", "create"),
    (
        "crds:create",
        "apiextensions.k8s.io",
        "customresourcedefinitions",
        "create",
    ),
    (
        "clusterrolebindings:create",
        "rbac.authorization.k8s.io",
        "clusterrolebindings",
        "create",
    ),
    // Only cluster-admin-like credentials may impersonate: the credential
    // scope shown on the cluster screen (Kubeify's scoped role never can).
    ("users:impersonate", "", "users", "impersonate"),
];

/// What Kubeify's credential for a cluster may do, from the self-check:
/// `full` (cluster-admin, e.g. a cluster provisioned before the scoped
/// role, or an imported admin kubeconfig), `scoped` (Kubeify's
/// `kubeify-control-plane` role or similar) or `unknown` (not checked yet).
#[must_use]
pub fn credential_scope(capabilities: &serde_json::Value) -> &'static str {
    match capabilities
        .get("users:impersonate")
        .and_then(serde_json::Value::as_bool)
    {
        Some(true) => "full",
        Some(false) => "scoped",
        None => "unknown",
    }
}

/// Round interval while no cluster exists (a cluster added through the
/// API is checked there at once; one cheap query per round meanwhile).
pub const IDLE_INTERVAL: Duration = Duration::from_secs(60);

/// Runs while this instance leads.
pub async fn run(state: AppState, leadership: kubeify_db::Leadership) {
    let interval = state.config.clusters.health_interval;
    let mut next = tokio::time::Instant::now();
    let mut round: u64 = 0;
    loop {
        tokio::select! {
            () = leadership.lost() => return,
            () = tokio::time::sleep_until(next) => {}
            () = super::registry::woken() => {
                // A release was recorded: its published ports reach the
                // nodes' firewalls now (DS 6 N2).
                if let Err(e) = super::registry::maintain(&state).await {
                    tracing::warn!(error = %e, "cluster registry refresh");
                }
                continue;
            }
        }
        let started = tokio::time::Instant::now();
        // Permissions change rarely: every 10th round.
        let rbac = round.is_multiple_of(10);
        round += 1;
        // One list serves the health checks and the registry round.
        let clusters = match db::list_clusters(&state.pool).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "cluster health round failed");
                next = started + interval;
                continue;
            }
        };
        if let Err(e) = check_clusters(&state, &clusters, rbac).await {
            tracing::warn!(error = %e, "cluster health round failed");
        }
        if let Err(e) = super::registry::maintain_clusters(&state, &clusters).await {
            tracing::warn!(error = %e, "cluster registry credentials");
        }
        if round.is_multiple_of(120) {
            let before = time::OffsetDateTime::now_utc() - time::Duration::days(30);
            let _ = db::prune_events(&state.pool, before).await;
        }
        let every = if clusters.is_empty() {
            interval.max(IDLE_INTERVAL)
        } else {
            interval
        };
        // Like a delayed interval: a slow round is not followed at once.
        next = (started + every).max(tokio::time::Instant::now());
    }
}

/// One round over every cluster.
///
/// # Errors
///
/// Database errors.
pub async fn check_all(state: &AppState, rbac: bool) -> Result<(), kubeify_db::DbError> {
    check_clusters(state, &db::list_clusters(&state.pool).await?, rbac).await
}

/// One round over `clusters` (as listed).
async fn check_clusters(
    state: &AppState,
    clusters: &[db::Cluster],
    rbac: bool,
) -> Result<(), kubeify_db::DbError> {
    for c in clusters {
        if !c.has_credentials || matches!(c.status.as_str(), "provisioning" | "deleting") {
            continue;
        }
        let busy = db::active_operation(&state.pool, c.id).await?.is_some();
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            check(
                state,
                c,
                rbac || c
                    .capabilities
                    .as_object()
                    .is_none_or(serde_json::Map::is_empty),
            ),
        )
        .await;
        let (status, message) = match outcome {
            Ok(Ok(Observed { not_ready })) if not_ready.is_empty() => ("ready", String::new()),
            Ok(Ok(Observed { not_ready })) => {
                ("degraded", format!("not ready: {}", not_ready.join(", ")))
            }
            Ok(Err(e)) => ("unreachable", e),
            Err(_) => (
                "unreachable",
                "the API server did not answer within 30 s".to_owned(),
            ),
        };
        // Operations own the status while they run (upgrading, ...); a
        // failed provisioning stays failed until retried.
        if busy || c.status == "failed" {
            continue;
        }
        if c.status != status || c.status_message != message {
            db::set_status(&state.pool, c.id, status, &message).await?;
            if c.status != status {
                let level = if status == "ready" { "info" } else { "warning" };
                let text = match status {
                    "ready" => "Cluster is healthy".to_owned(),
                    _ => format!("Cluster is {status}: {message}"),
                };
                db::insert_event(&state.pool, c.id, None, level, &text).await?;
            }
        }
    }
    Ok(())
}

struct Observed {
    not_ready: Vec<String>,
}

async fn check(state: &AppState, c: &db::Cluster, rbac: bool) -> Result<Observed, String> {
    let client = kube_access::client_with(
        &state.pool,
        &state.keyring,
        &AddressPolicy::of(&state.config),
        c.id,
    )
    .await
    .map_err(|e| e.to_string())?;
    let version = client
        .apiserver_version()
        .await
        .map_err(|e| format!("API server: {e}"))?;
    let api: Api<Node> = Api::all(client.clone());
    let list = api
        .list(&ListParams::default())
        .await
        .map_err(|e| format!("Kubeify couldn’t list the servers. Details: {e}"))?;
    let imported = ClusterKind::parse(&c.kind) == Some(ClusterKind::Imported);
    let mut not_ready = Vec::new();
    let mut names = Vec::new();
    let mut conn = state.pool.acquire().await.map_err(|e| e.to_string())?;
    for n in &list.items {
        let name = n.metadata.name.clone().unwrap_or_default();
        if !nodes::is_ready(n) {
            not_ready.push(name.clone());
        }
        let (labels, taints, conditions, capacity) = nodes::observed_json(n);
        let kv = nodes::kubelet_version(n);
        let ip = nodes::internal_ip(n);
        let role = if nodes::is_control_plane(n) {
            "server"
        } else {
            "agent"
        };
        db::observe_node(
            &mut conn,
            c.id,
            &db::ObservedNode {
                name: &name,
                role,
                unschedulable: n
                    .spec
                    .as_ref()
                    .and_then(|s| s.unschedulable)
                    .unwrap_or(false),
                kubelet_version: kv.as_deref(),
                internal_ip: ip.as_deref(),
                labels: &labels,
                taints: &taints,
                conditions: &conditions,
                capacity: &capacity,
            },
            imported,
        )
        .await
        .map_err(|e| e.to_string())?;
        names.push(name);
    }
    if imported {
        db::remove_unlisted_nodes(&mut *conn, c.id, &names)
            .await
            .map_err(|e| e.to_string())?;
    }
    let mut caps: serde_json::Map<String, Value> =
        c.capabilities.as_object().cloned().unwrap_or_default();
    if rbac {
        for (k, v) in capabilities(&client).await {
            caps.insert(k, Value::Bool(v));
        }
    }
    // Where Kubeify's Traefik answers (imported clusters' load balancer).
    let svc: Api<Service> = Api::namespaced(client.clone(), core_cluster::SYSTEM_NAMESPACE);
    let address = svc
        .get_opt(addons::TRAEFIK)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.status)
        .and_then(|s| s.load_balancer)
        .and_then(|lb| lb.ingress)
        .and_then(|i| i.into_iter().next())
        .and_then(|i| i.ip.or(i.hostname))
        .unwrap_or_default();
    caps.insert("ingress_address".into(), json!(address));
    db::set_observed(
        &mut *conn,
        c.id,
        Some(&version.git_version),
        &Value::Object(caps),
    )
    .await
    .map_err(|e| e.to_string())?;
    if c.longhorn == "installing" {
        let sc: Api<StorageClass> = Api::all(client.clone());
        if sc.get_opt("longhorn").await.ok().flatten().is_some() {
            let _ = db::set_longhorn(&mut *conn, c.id, "installed").await;
            let _ = db::insert_event(&mut *conn, c.id, None, "info", "Longhorn is installed").await;
        }
    }
    Ok(Observed { not_ready })
}

/// What Kubeify may do in a cluster (SelfSubjectAccessReview per check).
pub async fn capabilities(client: &kube::Client) -> BTreeMap<String, bool> {
    let api: Api<SelfSubjectAccessReview> = Api::all(client.clone());
    let mut out = BTreeMap::new();
    for (label, group, resource, verb) in CAPABILITIES {
        let (resource, subresource) = match resource.split_once('/') {
            Some((r, s)) => (r, Some(s.to_owned())),
            None => (resource, None),
        };
        let review = SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ResourceAttributes {
                    group: Some(group.to_owned()),
                    resource: Some(resource.to_owned()),
                    subresource,
                    verb: Some(verb.to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let allowed = api
            .create(&PostParams::default(), &review)
            .await
            .ok()
            .and_then(|r| r.status)
            .is_some_and(|s| s.allowed);
        out.insert(label.to_owned(), allowed);
    }
    out
}
