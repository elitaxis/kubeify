//! Kubernetes clusters (Phase 6): provisioned k3s and imported clusters,
//! their nodes, operations (provision, node changes, drains, upgrades),
//! events, and the environment ↔ cluster binding.
//!
//! Clusters belong to the server pool: reads need `instance:servers` or an
//! org-level `server:read`; every change needs `instance:servers`. Binding
//! an environment needs `settings:manage` on it (and pool read access).

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use http::StatusCode;
use kubeify_core::authz::{InstancePermission, Permission, authorize_pool_read};
use kubeify_core::cluster::k3s::{self, NodeConfig};
use kubeify_core::cluster::kubeconfig::AuthKind;
use kubeify_core::cluster::plan::{self, DrainPlan, UpgradeStep};
use kubeify_core::cluster::status::{Condition, NodeStatus, summarize};
use kubeify_core::cluster::{
    self as core_cluster, ClusterId, ClusterKind, ClusterOperationId, LoadBalancer, NodeRole,
};
use kubeify_core::{EnvironmentId, Error as CoreError, ServerId};
use kubeify_db::clusters::{self as db, Cluster, ClusterNode, Operation};
use kubeify_db::servers as servers_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{Fields, check_confirm, environment_target, load_environment};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::clusters::{NodeSpec, OpRequest, nodes, provision, queue_operation, upgrade};
use crate::error::{ApiError, ApiJson, ApiPath, Problem};
use crate::kube_access::{self, AddressPolicy};
use crate::state::AppState;

fn pool_read(caller: &Caller) -> Result<(), ApiError> {
    authorize_pool_read(&caller.actor).map_err(|d| CoreError::from(d).into())
}

fn not_found(id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind: "cluster",
        id: id.to_string(),
    }
    .into()
}

fn reason(code: kubeify_core::ErrorCode, message: impl Into<String>, reason: &str) -> ApiError {
    ApiError::new(code, message).with_extension("reason", Value::String(reason.into()))
}

async fn load(state: &AppState, id: Uuid) -> Result<Cluster, ApiError> {
    db::get_cluster(&state.pool, ClusterId::from_uuid(id))
        .await?
        .filter(|c| c.deleted_at.is_none())
        .ok_or_else(|| not_found(id))
}

fn target(c: &Cluster) -> AuditTarget {
    AuditTarget::instance("cluster", Some(c.id.to_string()), c.name.clone())
}

// ------------------------------------------------------------------ views

/// A cluster.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Cluster)]
pub struct ClusterView {
    /// ID.
    pub id: Uuid,
    /// Name (DNS label).
    pub name: String,
    /// `k3s` (provisioned by Kubeify) or `imported`.
    pub kind: ClusterKind,
    /// `provisioning`, `ready`, `degraded` (a node is not Ready),
    /// `unreachable`, `upgrading`, `failed` (provisioning failed),
    /// `deleting`.
    pub status: String,
    /// Detail for the status in plain language.
    pub status_message: String,
    /// k3s version new nodes get (k3s clusters).
    pub k3s_version: Option<String>,
    /// API server version last seen.
    pub kubernetes_version: Option<String>,
    /// API server URL (the mesh address for k3s clusters).
    pub api_url: String,
    /// `servicelb`, `metallb` or `external`.
    pub load_balancer: LoadBalancer,
    /// MetalLB address ranges.
    pub metallb_addresses: Vec<String>,
    /// Longhorn: `off`, `installing`, `installed`, `failed`.
    pub longhorn: String,
    /// StorageClass for volumes that name none (`None`: the cluster's
    /// default).
    pub default_storage_class: Option<String>,
    /// Kubeify's installs (Traefik, MetalLB): `pending`, `installed`,
    /// `failed`.
    pub addons_state: String,
    /// Detail for the installs.
    pub addons_message: String,
    /// Where the cluster's Traefik answers (its load balancer address).
    pub ingress_address: Option<String>,
    /// Pod network.
    pub cluster_cidr: Option<String>,
    /// Service network.
    pub service_cidr: Option<String>,
    /// Pull-through registry mirrors.
    pub registry_mirrors: BTreeMap<String, Vec<String>>,
    /// What Kubeify may do there (RBAC self-check).
    pub capabilities: BTreeMap<String, bool>,
    /// Nodes (not removed).
    pub node_count: usize,
    /// Ready nodes.
    pub ready_nodes: usize,
    /// Environments deploying here.
    pub environment_count: usize,
    /// Org the cluster is dedicated to (`None`: shared by every org).
    /// Only that org's environments bind to it, and only its workloads may
    /// loosen host-escape rules (privileged, host paths, host network).
    pub dedicated_org_id: Option<Uuid>,
    /// What Kubeify's credential may do: `full` (cluster-admin: clusters
    /// provisioned before the scoped role, or an admin kubeconfig given at
    /// import), `scoped` or `unknown` (not checked yet).
    pub credential_scope: String,
    /// When Kubeify's short-lived credential expires (provisioned
    /// clusters; rotated before then). `None`: imported, or a cluster that
    /// still holds the long-lived token (replaced on its next reconfigure).
    #[serde(with = "time::serde::rfc3339::option")]
    pub credential_expires_at: Option<OffsetDateTime>,
    /// Imported clusters that keep their own ingress controller: its
    /// namespace (`None`: Kubeify's Traefik in `kubeify-system`).
    pub ingress_namespace: Option<String>,
    /// Imported clusters that keep their own ingress controller: its
    /// ingress class.
    pub ingress_class: Option<String>,
    /// Last health check.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_checked_at: Option<OffsetDateTime>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn cluster_view(c: &Cluster, nodes: &[ClusterNode], envs: usize) -> ClusterView {
    let caps: BTreeMap<String, bool> = c
        .capabilities
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_bool().map(|b| (k.clone(), b)))
                .collect()
        })
        .unwrap_or_default();
    let ready = nodes
        .iter()
        .filter(|n| node_status(n).label.starts_with("Ready"))
        .count();
    ClusterView {
        id: c.id.as_uuid(),
        name: c.name.clone(),
        kind: ClusterKind::parse(&c.kind).unwrap_or(ClusterKind::Imported),
        status: c.status.clone(),
        status_message: c.status_message.clone(),
        k3s_version: c.k3s_version.clone(),
        kubernetes_version: c.kubernetes_version.clone(),
        api_url: c.api_url.clone(),
        load_balancer: LoadBalancer::parse(&c.load_balancer).unwrap_or(LoadBalancer::External),
        metallb_addresses: serde_json::from_value(c.metallb_addresses.clone()).unwrap_or_default(),
        longhorn: c.longhorn.clone(),
        default_storage_class: c.default_storage_class.clone(),
        addons_state: c.addons_state.clone(),
        addons_message: c.addons_message.clone(),
        ingress_address: c
            .capabilities
            .get("ingress_address")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        cluster_cidr: c.cluster_cidr.clone(),
        service_cidr: c.service_cidr.clone(),
        registry_mirrors: serde_json::from_value(c.registry_mirrors.clone()).unwrap_or_default(),
        capabilities: caps,
        node_count: nodes.len(),
        ready_nodes: ready,
        environment_count: envs,
        dedicated_org_id: c.dedicated_org_id.map(|o| o.as_uuid()),
        credential_scope: crate::clusters::health::credential_scope(&c.capabilities).to_owned(),
        credential_expires_at: c.credential_expires_at,
        ingress_namespace: c.ingress_namespace.clone(),
        ingress_class: c.ingress_class.clone(),
        last_checked_at: c.last_checked_at,
        created_at: c.created_at,
    }
}

fn node_status(n: &ClusterNode) -> NodeStatus {
    let conditions: Vec<Condition> =
        serde_json::from_value(n.conditions.clone()).unwrap_or_default();
    if n.observed_at.is_none() {
        let label = match n.state.as_str() {
            "pending" => "Waiting to install",
            "installing" => "Installing",
            "failed" => "Install failed",
            "removing" => "Leaving the cluster",
            _ => "No recent reports",
        };
        return NodeStatus {
            health: core_cluster::status::Health::Failing,
            label: label.into(),
        };
    }
    summarize(&conditions, n.unschedulable)
}

/// A node.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ClusterNode)]
pub struct NodeView {
    /// Kubernetes node name.
    pub name: String,
    /// `server` (control plane) or `agent` (worker).
    pub role: NodeRole,
    /// The Kubeify server (provisioned clusters).
    pub server_id: Option<Uuid>,
    /// Its name.
    pub server_name: Option<String>,
    /// Kubeify's lifecycle: `pending`, `installing`, `active`, `upgrading`,
    /// `removing`, `failed`.
    pub state: String,
    /// Detail for the state.
    pub state_message: String,
    /// Health and a plain-language label ("Ready", "Memory pressure",
    /// "Not ready", "Ready, cordoned").
    pub status: NodeStatus,
    /// Cordoned.
    pub unschedulable: bool,
    /// Kubelet version.
    pub kubelet_version: Option<String>,
    /// Internal IP (the mesh address for provisioned nodes).
    pub internal_ip: Option<String>,
    /// Runs ServiceLB's pods (answers on 80/443).
    pub ingress: bool,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Taints (`{key, value, effect}`).
    #[schema(value_type = Vec<Object>)]
    pub taints: Value,
    /// Conditions.
    pub conditions: Vec<Condition>,
    /// Capacity (`cpu`, `memory`, `pods`, `ephemeral-storage`).
    pub capacity: BTreeMap<String, String>,
    /// Last observation.
    #[serde(with = "time::serde::rfc3339::option")]
    pub observed_at: Option<OffsetDateTime>,
}

fn node_view(n: &ClusterNode, servers: &BTreeMap<ServerId, String>) -> NodeView {
    NodeView {
        name: n.name.clone(),
        role: NodeRole::parse(&n.role).unwrap_or(NodeRole::Agent),
        server_id: n.server_id.map(|s| s.as_uuid()),
        server_name: n.server_id.and_then(|s| servers.get(&s).cloned()),
        state: n.state.clone(),
        state_message: n.state_message.clone(),
        status: node_status(n),
        unschedulable: n.unschedulable,
        kubelet_version: n.kubelet_version.clone(),
        internal_ip: n.internal_ip.clone(),
        ingress: n.ingress,
        labels: serde_json::from_value(n.labels.clone()).unwrap_or_default(),
        taints: n.taints.clone(),
        conditions: serde_json::from_value(n.conditions.clone()).unwrap_or_default(),
        capacity: serde_json::from_value(n.capacity.clone()).unwrap_or_default(),
        observed_at: n.observed_at,
    }
}

/// An operation on a cluster.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ClusterOperation)]
pub struct OperationView {
    /// ID.
    pub id: Uuid,
    /// `provision`, `add_nodes`, `remove_node`, `drain`, `upgrade`,
    /// `addons`, `reconfigure` (the nodes' registry credential and HTTP-01
    /// relay settings; queued by Kubeify itself), `uninstall`.
    pub kind: String,
    /// `queued`, `running`, `succeeded`, `failed`, `cancelled`.
    pub state: String,
    /// What was asked (and the planned steps of an upgrade).
    #[schema(value_type = Object)]
    pub request: Value,
    /// Step log (`{at, node, message}`).
    #[schema(value_type = Vec<Object>)]
    pub steps: Value,
    /// Why it stopped.
    pub error: Option<String>,
    /// Who asked.
    pub requested_by: Option<Uuid>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Started.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

fn op_view(o: &Operation) -> OperationView {
    OperationView {
        id: o.id.as_uuid(),
        kind: o.kind.clone(),
        state: o.state.clone(),
        request: o.request.clone(),
        steps: o.steps.clone(),
        error: o.error.clone(),
        requested_by: o.requested_by.map(|u| u.as_uuid()),
        created_at: o.created_at,
        started_at: o.started_at,
        finished_at: o.finished_at,
    }
}

/// A cluster with its nodes and the operation in progress.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ClusterDetail {
    /// The cluster.
    pub cluster: ClusterView,
    /// Its nodes (control plane first).
    pub nodes: Vec<NodeView>,
    /// The queued or running operation.
    pub active_operation: Option<OperationView>,
    /// Node lifecycle is Kubeify's (k3s) or read-only (imported).
    pub manages_nodes: bool,
}

/// A queued operation.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OperationAccepted {
    /// The cluster.
    pub cluster_id: Uuid,
    /// The operation (poll `GET .../operations/{operation_id}`).
    pub operation_id: Uuid,
}

async fn server_names(state: &AppState) -> Result<BTreeMap<ServerId, String>, ApiError> {
    Ok(servers_db::list_servers(&state.pool, true)
        .await?
        .into_iter()
        .map(|s| (s.id, s.name))
        .collect())
}

// ------------------------------------------------------------------ reads

/// Lists clusters.
#[utoipa::path(
    get, path = "/api/v1/clusters", tag = "clusters", operation_id = "listClusters",
    responses(
        (status = 200, description = "Clusters.", body = [ClusterView]),
        (status = 403, description = "Missing `server:read` / `instance:servers`.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_clusters(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<Vec<ClusterView>>, ApiError> {
    pool_read(&caller)?;
    let mut out = Vec::new();
    for c in db::list_clusters(&state.pool).await? {
        let nodes = db::list_nodes(&state.pool, c.id).await?;
        let envs = db::environments_on_cluster(&state.pool, c.id).await?.len();
        out.push(cluster_view(&c, &nodes, envs));
    }
    Ok(Json(out))
}

/// Reads one cluster with its nodes.
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}", tag = "clusters", operation_id = "getCluster",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    responses(
        (status = 200, description = "Cluster.", body = ClusterDetail),
        (status = 404, description = "Unknown cluster.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_cluster(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
) -> Result<Json<ClusterDetail>, ApiError> {
    pool_read(&caller)?;
    let c = load(&state, cluster_id).await?;
    Ok(Json(detail(&state, &c).await?))
}

async fn detail(state: &AppState, c: &Cluster) -> Result<ClusterDetail, ApiError> {
    let nodes = db::list_nodes(&state.pool, c.id).await?;
    let envs = db::environments_on_cluster(&state.pool, c.id).await?.len();
    let names = server_names(state).await?;
    let active = db::active_operation(&state.pool, c.id).await?;
    Ok(ClusterDetail {
        cluster: cluster_view(c, &nodes, envs),
        nodes: nodes.iter().map(|n| node_view(n, &names)).collect(),
        active_operation: active.as_ref().map(op_view),
        manages_nodes: c.kind == "k3s",
    })
}

/// Listing limit.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LimitQuery {
    /// At most this many (default 50, max 200).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Recent operations, newest first.
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}/operations", tag = "clusters", operation_id = "listClusterOperations",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), LimitQuery),
    responses((status = 200, description = "Operations.", body = [OperationView])),
)]
pub async fn list_operations(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<Vec<OperationView>>, ApiError> {
    pool_read(&caller)?;
    let c = db::get_cluster(&state.pool, ClusterId::from_uuid(cluster_id))
        .await?
        .ok_or_else(|| not_found(cluster_id))?;
    let ops = db::list_operations(&state.pool, c.id, q.limit.unwrap_or(50).clamp(1, 200)).await?;
    Ok(Json(ops.iter().map(op_view).collect()))
}

/// One operation with its step log.
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}/operations/{operation_id}", tag = "clusters", operation_id = "getClusterOperation",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("operation_id" = Uuid, Path, description = "Operation ID.")),
    responses(
        (status = 200, description = "Operation.", body = OperationView),
        (status = 404, description = "Unknown operation.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_operation(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, operation_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<OperationView>, ApiError> {
    pool_read(&caller)?;
    let o = db::get_operation(&state.pool, ClusterOperationId::from_uuid(operation_id))
        .await?
        .filter(|o| o.cluster_id.as_uuid() == cluster_id)
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "cluster operation",
                id: operation_id.to_string(),
            })
        })?;
    Ok(Json(op_view(&o)))
}

/// A cluster event.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ClusterEvent)]
pub struct EventView {
    /// Node, when about one.
    pub node: Option<String>,
    /// `info`, `warning`, `error`.
    pub level: String,
    /// Message.
    pub message: String,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// Recent events, newest first.
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}/events", tag = "clusters", operation_id = "listClusterEvents",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), LimitQuery),
    responses((status = 200, description = "Events.", body = [EventView])),
)]
pub async fn list_events(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    Query(q): Query<LimitQuery>,
) -> Result<Json<Vec<EventView>>, ApiError> {
    pool_read(&caller)?;
    let c = load(&state, cluster_id).await?;
    let events = db::list_events(&state.pool, c.id, q.limit.unwrap_or(50).clamp(1, 200)).await?;
    Ok(Json(
        events
            .into_iter()
            .map(|e| EventView {
                node: e.node,
                level: e.level,
                message: e.message,
                at: e.at,
            })
            .collect(),
    ))
}

/// The k3s versions Kubeify installs.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct K3sVersions {
    /// Versions, oldest first.
    pub versions: Vec<String>,
    /// The default for new clusters.
    pub default: String,
}

/// The pinned k3s catalogue.
#[utoipa::path(
    get, path = "/api/v1/k3s-versions", tag = "clusters", operation_id = "listK3sVersions",
    responses((status = 200, description = "Catalogue.", body = K3sVersions)),
)]
pub async fn k3s_versions(caller: Caller) -> Result<Json<K3sVersions>, ApiError> {
    pool_read(&caller)?;
    Ok(Json(K3sVersions {
        versions: k3s::RELEASES.iter().map(|r| r.version.to_owned()).collect(),
        default: k3s::DEFAULT_VERSION.to_owned(),
    }))
}

// -------------------------------------------------------------- provision

/// Provision a k3s cluster on servers of the pool.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProvisionRequest {
    /// Name (lowercase letters, digits, `-`; at most 40).
    pub name: String,
    /// k3s version (default: the catalogue's default).
    #[serde(default)]
    pub version: Option<String>,
    /// Nodes: 1 or 3+ servers (embedded etcd; 3+ is highly available),
    /// any number of agents. The first server initialises the cluster.
    pub nodes: Vec<NodeSpec>,
    /// `servicelb` (default) or `metallb`.
    #[serde(default)]
    pub load_balancer: Option<LoadBalancer>,
    /// MetalLB: address ranges (`10.0.0.200-10.0.0.220` or CIDRs).
    #[serde(default)]
    pub metallb_addresses: Vec<String>,
    /// Install Longhorn (replicated storage; nodes need open-iscsi).
    #[serde(default)]
    pub longhorn: bool,
    /// StorageClass for volumes that name none.
    #[serde(default)]
    pub default_storage_class: Option<String>,
    /// Pod network (default 10.42.0.0/16).
    #[serde(default)]
    pub cluster_cidr: Option<String>,
    /// Service network (default 10.43.0.0/16).
    #[serde(default)]
    pub service_cidr: Option<String>,
    /// Pull-through mirrors per registry host (`{"docker.io":
    /// ["https://mirror.gcr.io"]}`).
    #[serde(default)]
    pub registry_mirrors: BTreeMap<String, Vec<String>>,
}

fn check_name(fields: &mut Fields, name: &str) {
    if !(core_cluster::is_dns_label(name) && name.len() <= 40) {
        fields.push(
            "name",
            "invalid_cluster_name",
            "Use up to 40 lowercase letters, numbers or hyphens.",
        );
    }
}

fn check_storage_class(fields: &mut Fields, sc: Option<&str>) {
    if let Some(sc) = sc
        && !core_cluster::is_dns_subdomain(sc)
    {
        fields.push(
            "default_storage_class",
            "invalid_name",
            "Enter a valid storage class name.",
        );
    }
}

fn check_cidr(fields: &mut Fields, field: &str, v: Option<&str>) -> Option<ipnet::IpNet> {
    let v = v?;
    match v.parse::<ipnet::IpNet>() {
        Ok(n) if n.prefix_len() <= 24 || n.addr().is_ipv6() => Some(n),
        _ => {
            fields.push(
                field,
                "invalid_cidr",
                "Enter a network range in CIDR format, /24 or larger.",
            );
            None
        }
    }
}

fn check_metallb(fields: &mut Fields, addresses: &[String]) {
    if addresses.is_empty() {
        fields.push(
            "metallb_addresses",
            "required",
            "Add at least one address range for MetalLB.",
        );
    }
    for a in addresses {
        let ok = a.parse::<ipnet::IpNet>().is_ok()
            || a.split_once('-').is_some_and(|(x, y)| {
                x.trim().parse::<std::net::IpAddr>().is_ok()
                    && y.trim().parse::<std::net::IpAddr>().is_ok()
            });
        if !ok {
            fields.push(
                "metallb_addresses",
                "invalid_address_range",
                format!("Replace “{a}” with a network range in CIDR format or two addresses separated by a hyphen (a.b.c.d-a.b.c.e)."),
            );
        }
    }
}

fn check_mirrors(fields: &mut Fields, mirrors: &BTreeMap<String, Vec<String>>) {
    for (host, endpoints) in mirrors {
        if host.is_empty() || host.contains(['/', ' ', '"']) || endpoints.is_empty() {
            fields.push(
                "registry_mirrors",
                "invalid_mirror",
                format!("Enter a server and connection addresses for “{host}”."),
            );
        }
        for e in endpoints {
            if !e.starts_with("https://") || e.contains([' ', '"']) {
                fields.push(
                    "registry_mirrors",
                    "invalid_mirror",
                    format!("Use an address starting with https:// instead of “{e}”."),
                );
            }
        }
    }
}

/// Validated node specs with their server rows and node names.
struct PlannedNode {
    spec: NodeSpec,
    name: String,
    ingress: bool,
}

async fn plan_nodes(
    state: &AppState,
    fields: &mut Fields,
    specs: &[NodeSpec],
    existing: &[ClusterNode],
) -> Result<Vec<PlannedNode>, ApiError> {
    let mut seen = std::collections::BTreeSet::new();
    let mut names: std::collections::BTreeSet<String> =
        existing.iter().map(|n| n.name.clone()).collect();
    let mut out = Vec::new();
    if specs.is_empty() {
        fields.push("nodes", "required", "Add at least one server.");
    }
    for (i, spec) in specs.iter().enumerate() {
        let field = format!("nodes[{i}]");
        if !seen.insert(spec.server_id) {
            fields.push(&field, "duplicate_server", "Add each server only once.");
            continue;
        }
        let Some(server) = servers_db::get_server(&state.pool, ServerId::from_uuid(spec.server_id))
            .await?
            .filter(|s| s.removed_at.is_none())
        else {
            fields.push(&field, "unknown_server", "Choose an available server.");
            continue;
        };
        if let Some(n) = db::node_of_server(&state.pool, server.id).await? {
            let cluster = db::get_cluster(&state.pool, n.cluster_id)
                .await?
                .map_or_else(String::new, |c| c.name);
            fields.push(
                &field,
                "server_in_cluster",
                format!("{} already belongs to cluster {cluster}.", server.name),
            );
            continue;
        }
        if server.status != servers_db::ServerStatus::Online {
            fields.push(
                &field,
                "server_offline",
                format!("{} is offline. Reconnect it first.", server.name),
            );
        }
        if k3s::Arch::parse(&server.arch).is_none() {
            fields.push(
                &field,
                "unsupported_arch",
                format!("You can’t run k3s on {}.", server.arch),
            );
        }
        let ingress = spec.ingress.unwrap_or(!server.is_control_plane);
        if ingress && server.is_control_plane {
            fields.push(
                &field,
                "control_plane_host_ingress",
                format!(
                    "{} runs the main Kubeify web router on port 443 and can’t handle the cluster’s web traffic.",
                    server.name
                ),
            );
        }
        let Some(mut name) = core_cluster::node_name_for(&server.name) else {
            fields.push(
                &field,
                "invalid_node_name",
                "Choose a server name that can be used in a cluster.",
            );
            continue;
        };
        if names.contains(&name) {
            name = format!("{name}-{}", &server.id.as_uuid().simple().to_string()[26..]);
        }
        names.insert(name.clone());
        // Labels and taints: the same checks the node config gets.
        let probe = NodeConfig {
            role: spec.role,
            cluster_init: true,
            server_url: None,
            node_name: name.clone(),
            node_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            flannel_iface: "kubeify0".into(),
            tls_sans: Vec::new(),
            disable: Vec::new(),
            cluster_cidr: k3s::DEFAULT_CLUSTER_CIDR.into(),
            service_cidr: k3s::DEFAULT_SERVICE_CIDR.into(),
            labels: spec.labels.clone(),
            taints: spec.taints.clone(),
        };
        let probe = NodeConfig {
            role: NodeRole::Server,
            ..probe
        };
        if let Some(p) = k3s::config_problem(&probe) {
            fields.push(&field, "invalid_node", p);
        }
        if spec.labels.keys().any(|k| {
            k.starts_with("kubeify.dev/")
                || k.starts_with("node-role.kubernetes.io/")
                || k == core_cluster::SERVICELB_LABEL
        }) {
            fields.push(
                &format!("{field}.labels"),
                "reserved_label",
                "Kubeify or Kubernetes manages this label. Choose another one.",
            );
        }
        out.push(PlannedNode {
            spec: spec.clone(),
            name,
            ingress,
        });
    }
    Ok(out)
}

/// The dedication the planned nodes take (final council Sol #1): an
/// existing cluster's (`cluster_org`), or for a new cluster (`None`) the
/// one org its servers are dedicated to. Checked under the servers' row
/// locks: each server must be dedicated to that org or shared, and a
/// shared server joining a dedicated cluster must host nothing of other
/// orgs (422 per node otherwise).
async fn node_dedication(
    m: &mut Mutation<'_>,
    planned: &[PlannedNode],
    cluster_org: Option<Option<kubeify_core::OrgId>>,
) -> Result<Option<kubeify_core::OrgId>, ApiError> {
    let mut servers = Vec::new();
    for p in planned {
        if let Some(s) =
            servers_db::lock_server(m.conn(), ServerId::from_uuid(p.spec.server_id)).await?
        {
            servers.push(s);
        }
    }
    let org = match cluster_org {
        Some(o) => o,
        None => {
            let orgs: std::collections::BTreeSet<_> =
                servers.iter().filter_map(|s| s.dedicated_org_id).collect();
            if orgs.len() > 1 {
                return Err(ApiError::invalid_field(
                    "nodes",
                    "servers_dedicated_to_different_orgs",
                    "Choose servers reserved for the same organization. All servers in a cluster must share this setting.",
                ));
            }
            orgs.into_iter().next()
        }
    };
    let mut fields = Fields::default();
    for (i, s) in servers.iter().enumerate() {
        // A dedicated build server runs builds only: pods would run there
        // (n54).
        if s.purpose == kubeify_core::deploy::build::ServerPurpose::Builds {
            fields.push(
                &format!("nodes[{i}]"),
                "server_builds_only",
                format!(
                    "Server {} only runs builds. Change its purpose in Servers before adding it to a cluster.",
                    s.name
                ),
            );
            continue;
        }
        if let Some((code, msg)) =
            crate::deploy::dedication::check_join(m.conn(), s.id, &s.name, s.dedicated_org_id, org)
                .await?
        {
            fields.push(&format!("nodes[{i}]"), code, msg);
        }
    }
    fields.finish()?;
    Ok(org)
}

async fn insert_nodes(
    m: &mut Mutation<'_>,
    cluster: ClusterId,
    planned: &[PlannedNode],
) -> Result<(), ApiError> {
    for p in planned {
        let labels = serde_json::to_value(&p.spec.labels).map_err(ApiError::internal)?;
        let taints = serde_json::to_value(&p.spec.taints).map_err(ApiError::internal)?;
        let r = db::insert_node(
            m.conn(),
            &db::NewNode {
                cluster_id: cluster,
                server_id: Some(ServerId::from_uuid(p.spec.server_id)),
                name: &p.name,
                role: p.spec.role.as_str(),
                state: "pending",
                ingress: p.ingress,
                labels: &labels,
                taints: &taints,
            },
        )
        .await;
        match r {
            Ok(_) => {}
            Err(e) if e.unique_violation().is_some() => {
                return Err(CoreError::Conflict(format!(
                    "Server {} just joined another cluster. Choose another server.",
                    p.spec.server_id
                ))
                .into());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Provisions a k3s cluster (`instance:servers`): queues the `provision`
/// operation (`202`). Every server must be online, on the mesh and in no
/// cluster; the API server, kubelet, etcd and flannel bind to the mesh.
#[utoipa::path(
    post, path = "/api/v1/clusters", tag = "clusters", operation_id = "provisionCluster",
    request_body = ProvisionRequest,
    responses(
        (status = 202, description = "Provisioning queued.", body = OperationAccepted),
        (status = 409, description = "Name taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (nodes, control-plane size, networks).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn provision_cluster(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<ProvisionRequest>,
) -> Result<(StatusCode, Json<OperationAccepted>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    if state.agents.is_none() {
        return Err(CoreError::Unavailable(
            "Server connections are turned off. Ask a Kubeify admin to enable them.".into(),
        )
        .into());
    }
    let mut fields = Fields::default();
    let name = req.name.trim().to_owned();
    check_name(&mut fields, &name);
    let version = req
        .version
        .clone()
        .unwrap_or_else(|| k3s::DEFAULT_VERSION.to_owned());
    if k3s::release(&version).is_none() {
        fields.push(
            "version",
            "unknown_k3s_version",
            "Choose a version from the available list.",
        );
    }
    let lb = req.load_balancer.unwrap_or(LoadBalancer::Servicelb);
    match lb {
        LoadBalancer::External => fields.push(
            "load_balancer",
            "invalid_load_balancer",
            "For clusters set up by Kubeify, choose ServiceLB or MetalLB.",
        ),
        LoadBalancer::Metallb => check_metallb(&mut fields, &req.metallb_addresses),
        LoadBalancer::Servicelb => {}
    }
    check_storage_class(&mut fields, req.default_storage_class.as_deref());
    let pods = check_cidr(&mut fields, "cluster_cidr", req.cluster_cidr.as_deref());
    let services = check_cidr(&mut fields, "service_cidr", req.service_cidr.as_deref());
    let pods_net = pods.unwrap_or_else(|| k3s::DEFAULT_CLUSTER_CIDR.parse().unwrap_or_default());
    let svc_net = services.unwrap_or_else(|| k3s::DEFAULT_SERVICE_CIDR.parse().unwrap_or_default());
    if pods_net.contains(&svc_net.network()) || svc_net.contains(&pods_net.network()) {
        fields.push(
            "service_cidr",
            "overlapping_networks",
            "Choose separate address ranges for app copies and services.",
        );
    }
    if let Some(mesh) = kubeify_db::mesh::settings(&state.pool)
        .await?
        .and_then(|m| m.overlay_cidr)
        .and_then(|c| c.parse::<ipnet::IpNet>().ok())
    {
        for (f, n) in [("cluster_cidr", pods_net), ("service_cidr", svc_net)] {
            if n.contains(&mesh.network()) || mesh.contains(&n.network()) {
                fields.push(
                    f,
                    "overlapping_networks",
                    format!("Choose a range outside the private network ({mesh})."),
                );
            }
        }
    }
    check_mirrors(&mut fields, &req.registry_mirrors);
    let planned = plan_nodes(&state, &mut fields, &req.nodes, &[]).await?;
    let servers = req
        .nodes
        .iter()
        .filter(|n| n.role == NodeRole::Server)
        .count();
    if let Err(e) = plan::check_control_plane_size(servers) {
        fields.push("nodes", "control_plane_size", e);
    }
    fields.finish()?;
    let id = ClusterId::generate();
    let server_token =
        provision::new_token().map_err(|e| ApiError::internal(std::io::Error::other(e)))?;
    let agent_token =
        provision::new_token().map_err(|e| ApiError::internal(std::io::Error::other(e)))?;
    let st = state
        .keyring
        .encrypt_str(&provision::server_token_context(id), &server_token)
        .await
        .map_err(ApiError::internal)?;
    let at = state
        .keyring
        .encrypt_str(&provision::agent_token_context(id), &agent_token)
        .await
        .map_err(ApiError::internal)?;
    let metallb = serde_json::to_value(&req.metallb_addresses).map_err(ApiError::internal)?;
    let mirrors = serde_json::to_value(&req.registry_mirrors).map_err(ApiError::internal)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if db::name_taken(&mut *m.conn(), &name).await? {
        return Err(CoreError::AlreadyExists {
            kind: "cluster",
            key: name,
        }
        .into());
    }
    let cluster_cidr = pods.map(|n| n.to_string());
    let service_cidr = services.map(|n| n.to_string());
    let r = db::insert_cluster(
        m.conn(),
        &db::NewCluster {
            id,
            name: &name,
            kind: "k3s",
            status: "provisioning",
            k3s_version: Some(&version),
            api_url: "",
            load_balancer: lb.as_str(),
            metallb_addresses: &metallb,
            longhorn: if req.longhorn { "installing" } else { "off" },
            default_storage_class: req.default_storage_class.as_deref(),
            cluster_cidr: cluster_cidr.as_deref(),
            service_cidr: service_cidr.as_deref(),
            registry_mirrors: &mirrors,
            kubeconfig: None,
            server_token: Some(&st),
            agent_token: Some(&at),
            created_by: caller.user_id(),
        },
    )
    .await;
    match r {
        Ok(()) => {}
        Err(e) if e.unique_violation().is_some() => {
            return Err(CoreError::AlreadyExists {
                kind: "cluster",
                key: name,
            }
            .into());
        }
        Err(e) => return Err(e.into()),
    }
    let dedicated = node_dedication(&mut m, &planned, None).await?;
    insert_nodes(&mut m, id, &planned).await?;
    if dedicated.is_some() {
        db::set_dedicated_org(&mut *m.conn(), id, dedicated).await?;
        kubeify_db::dedication::set_member_servers_dedication(&mut *m.conn(), id, dedicated)
            .await?;
    }
    let op = queue_operation(
        &state,
        m.conn(),
        id,
        &OpRequest::Provision {
            nodes: req.nodes.clone(),
        },
        caller.user_id(),
    )
    .await?;
    db::insert_event(
        &mut *m.conn(),
        id,
        None,
        "info",
        &format!("Setting up k3s {version}. Servers: {}.", planned.len()),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "cluster.provision",
            AuditTarget::instance("cluster", Some(id.to_string()), name.clone()),
        )
        .diff(
            None::<&Value>,
            Some(&json!({
                "name": name, "version": version, "load_balancer": lb.as_str(),
                "nodes": planned.iter().map(|p| json!({"server_id": p.spec.server_id, "name": p.name, "role": p.spec.role.as_str()})).collect::<Vec<_>>(),
                "longhorn": req.longhorn,
                "dedicated_org_id": dedicated,
            })),
        ),
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(OperationAccepted {
            cluster_id: id.as_uuid(),
            operation_id: op.as_uuid(),
        }),
    ))
}

/// Dedicates a cluster to one org, or returns it to the shared pool
/// (`instance:servers`). Only the dedicated org's environments bind to
/// it, and only there may its runtime policy loosen the host-escape rules
/// (privileged, host paths, host network): on a shared cluster any such
/// pod could take over the nodes and every org's namespaces. The
/// cluster's node servers take the same dedication (Docker placement and
/// builds on those hosts follow it). Refused (409) with a `reason`:
/// `other_orgs_present` while environments of another org are bound to it
/// or its node servers host another org's resources or builds;
/// `server_dedicated_elsewhere` when a node server is dedicated to
/// another org; `relaxed_workloads_present` while workloads of the
/// dedicated org that use host-level access run or are being deployed on
/// the cluster or its servers, `builds_running` while its builds run on
/// them (stop or move them first); `host_access_acknowledgement_required`
/// when the dedicated org's workloads could use host-level access there at
/// any time (confirm with `acknowledge_host_access` after reprovisioning
/// the nodes).
#[utoipa::path(
    put, path = "/api/v1/clusters/{cluster_id}/dedication", tag = "clusters", operation_id = "setClusterDedication",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = super::servers::DedicationRequest,
    responses(
        (status = 200, description = "Updated.", body = ClusterDetail),
        (status = 404, description = "Unknown cluster.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Another org uses the cluster or its servers, workloads or builds of the dedicated org run there, or host access needs acknowledging (`reason`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown org.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_cluster_dedication(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<super::servers::DedicationRequest>,
) -> Result<Json<ClusterDetail>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let org = super::servers::dedication_org(&state, req.org_id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let c = db::lock_cluster(m.conn(), ClusterId::from_uuid(cluster_id))
        .await?
        .filter(|c| c.deleted_at.is_none())
        .ok_or_else(|| not_found(cluster_id))?;
    // The node servers' rows too (after the cluster's, like a node join;
    // a server's own dedication change takes them).
    for (s, _, _) in kubeify_db::dedication::member_servers(&mut *m.conn(), c.id).await? {
        servers_db::lock_server(m.conn(), s).await?;
    }
    let change = crate::deploy::dedication::check_change(
        m.conn(),
        &crate::deploy::dedication::Target::Cluster {
            id: c.id,
            name: c.name.clone(),
        },
        c.dedicated_org_id,
        org,
        req.acknowledge_host_access,
    )
    .await?;
    db::set_dedicated_org(&mut *m.conn(), c.id, org).await?;
    kubeify_db::dedication::set_member_servers_dedication(&mut *m.conn(), c.id, org).await?;
    if change.acknowledged_host_access {
        kubeify_db::dedication::clear_cluster_host_access(&mut *m.conn(), c.id).await?;
        for (s, _, _) in kubeify_db::dedication::member_servers(&mut *m.conn(), c.id).await? {
            kubeify_db::dedication::clear_server_host_access(&mut *m.conn(), s).await?;
        }
    }
    let mut after = json!({"dedicated_org_id": org});
    if change.acknowledged_host_access {
        after["acknowledged_host_access"] = Value::Bool(true);
    }
    m.commit(
        AuditEntry::new(
            "cluster.dedicate",
            AuditTarget::instance("cluster", Some(c.id.to_string()), c.name.clone()),
        )
        .diff(
            Some(&json!({"dedicated_org_id": c.dedicated_org_id})),
            Some(&after),
        ),
    )
    .await?;
    let c = load(&state, cluster_id).await?;
    Ok(Json(detail(&state, &c).await?))
}

// ----------------------------------------------------------------- import

/// Import an existing cluster.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = ImportClusterRequest)]
pub struct ImportRequest {
    /// Name (lowercase letters, digits, `-`; at most 40).
    pub name: String,
    /// Kubeconfig (YAML). Inline credentials only: a token or a client
    /// certificate and key; no exec plugins, local files, proxies or
    /// disabled TLS verification. Encrypted at rest, never returned.
    pub kubeconfig: String,
    /// Context to use (default: `current-context`).
    #[serde(default)]
    pub context: Option<String>,
    /// StorageClass for volumes that name none.
    #[serde(default)]
    pub default_storage_class: Option<String>,
    /// Install Kubeify's Traefik as the ingress controller (default true).
    /// `false` keeps the cluster's own Traefik: then `ingress_namespace`
    /// and `ingress_class` are required, and the import is refused unless
    /// a Traefik with Kubeify-compatible CRDs (`traefik.io/v1alpha1`
    /// IngressRoutes and Middlewares) runs in that namespace.
    #[serde(default)]
    pub install_ingress: Option<bool>,
    /// Namespace of the cluster's own Traefik (with `install_ingress:
    /// false`): tenant NetworkPolicies admit its pods.
    #[serde(default)]
    pub ingress_namespace: Option<String>,
    /// Ingress class the cluster's own Traefik serves (with
    /// `install_ingress: false`): Kubeify's routes carry it as
    /// `kubernetes.io/ingress.class`. When that Traefik is configured by
    /// flags, its CRD provider's class and its entry points (`web` and
    /// `websecure`) are checked.
    #[serde(default)]
    pub ingress_class: Option<String>,
    /// The cluster's pod network(s) (CIDR, comma-separated for
    /// dual-stack), excluded by the tenant egress NetworkPolicy. Detected
    /// for k3s; required when Kubeify cannot tell it
    /// (`cluster_networks_required`); must contain every node's pod range.
    #[serde(default)]
    pub cluster_cidr: Option<String>,
    /// The cluster's Service network(s), like `cluster_cidr`. Detected from
    /// the `ServiceCIDR` objects (Kubernetes 1.33+) or for k3s.
    #[serde(default)]
    pub service_cidr: Option<String>,
}

/// Why the cluster's own Traefik cannot serve Kubeify's routes (`None`:
/// it can): the `traefik.io` IngressRoute and Middleware CRDs serve
/// `v1alpha1`, and a Traefik pod (`app.kubernetes.io/name=traefik`) runs
/// in `namespace`.
async fn own_ingress_problem(
    client: &kube::Client,
    namespace: &str,
    class: &str,
) -> Option<String> {
    use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
    let crds: kube::Api<CustomResourceDefinition> = kube::Api::all(client.clone());
    for name in ["ingressroutes.traefik.io", "middlewares.traefik.io"] {
        match crds.get_opt(name).await {
            Ok(Some(c))
                if c.spec
                    .versions
                    .iter()
                    .any(|v| v.name == "v1alpha1" && v.served) => {}
            Ok(Some(_)) => {
                return Some(format!(
                    "The cluster’s web router needs to support traefik.io/v1alpha1 for {name}"
                ));
            }
            Ok(None) => {
                return Some(format!(
                    "The cluster’s web router needs {name} from Traefik’s Kubernetes provider (traefik.io/v1alpha1)"
                ));
            }
            Err(e) => {
                return Some(format!(
                    "Kubeify couldn’t check the cluster’s web traffic support. Details: {e}"
                ));
            }
        }
    }
    let pods: kube::Api<k8s_openapi::api::core::v1::Pod> =
        kube::Api::namespaced(client.clone(), namespace);
    match pods
        .list(&kube::api::ListParams::default().labels(crate::k8s::metrics::TRAEFIK_SELECTOR))
        .await
    {
        Ok(l) if !l.items.is_empty() => l.items.iter().find_map(|p| {
            p.spec.as_ref()?.containers.iter().find_map(|c| {
                let args: Vec<String> = c
                    .command
                    .iter()
                    .flatten()
                    .chain(c.args.iter().flatten())
                    .cloned()
                    .collect();
                crate::clusters::import::traefik_args_problem(&args, class)
            })
        }),
        Ok(_) => Some(format!(
            "The cluster’s web router isn’t running in {namespace} with the label app.kubernetes.io/name=traefik"
        )),
        Err(e) => Some(format!(
            "Kubeify couldn’t list running copies in {namespace}. Details: {e}"
        )),
    }
}

/// An ingress class name (a DNS subdomain, like Kubernetes' class names).
fn valid_class(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 253
        && c.split('.').all(|p| {
            !p.is_empty()
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Validates an imported kubeconfig against the live cluster: reachable,
/// version, permissions. Returns the stored form, version and
/// capabilities.
async fn probe_import(
    state: &AppState,
    kubeconfig: &str,
    context: Option<&str>,
    own_ingress: Option<(&str, &str)>,
) -> Result<
    (
        String,
        String,
        String,
        BTreeMap<String, bool>,
        crate::clusters::import::Probed,
    ),
    ApiError,
> {
    let policy = AddressPolicy::of(&state.config);
    let (client, v) = kube_access::client_from_kubeconfig(kubeconfig, context, &policy)
        .await
        .map_err(|e| ApiError::from(CoreError::from(e)))?;
    let version = tokio::time::timeout(Duration::from_secs(15), client.apiserver_version())
        .await
        .map_err(|_| unreachable_field("The cluster didn’t respond within 15 seconds. Check the connection.".into()))?
        .map_err(|e| {
            unreachable_field(format!(
                "The cluster refused the connection. Check the address and sign-in details. Details: {e}"
            ))
        })?;
    let caps = crate::clusters::health::capabilities(&client).await;
    if !caps.get("nodes:list").copied().unwrap_or(false) {
        return Err(ApiError::invalid_field(
            "kubeconfig",
            "insufficient_permissions",
            "These sign-in details don’t let Kubeify list servers. Grant at least that permission. To deploy apps, cluster-admin is recommended.",
        ));
    }
    if let Some((ns, class)) = own_ingress
        && let Some(why) = own_ingress_problem(&client, ns, class).await
    {
        return Err(ApiError::invalid_field(
            "install_ingress",
            "ingress_not_compatible",
            format!(
                "Kubeify can’t use the cluster’s web router. Install Kubeify’s web router instead (install_ingress: true). Details: {why}"
            ),
        ));
    }
    if v.auth == AuthKind::ClientCertificate {
        tracing::info!(
            "imported cluster uses a client certificate (it expires; replace the kubeconfig before then)"
        );
    }
    let networks = crate::clusters::import::probe(&client).await;
    Ok((v.normalized, v.server, version.git_version, caps, networks))
}

fn unreachable_field(message: String) -> ApiError {
    ApiError::invalid_field("kubeconfig", "cluster_unreachable", message)
}

/// Imports an existing cluster (`instance:servers`): the kubeconfig is
/// validated, the API server address checked (no loopback, link-local or
/// metadata addresses, no control-plane internal network), connectivity,
/// version and permissions verified, then it is stored encrypted. Nodes
/// are read-only; Kubeify installs only its Traefik (optional).
#[utoipa::path(
    post, path = "/api/v1/clusters/import", tag = "clusters", operation_id = "importCluster",
    request_body = ImportRequest,
    responses(
        (status = 201, description = "Imported.", body = ClusterDetail),
        (status = 409, description = "Name taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Refused kubeconfig (`invalid_kubeconfig`, `api_server_not_allowed`, `cluster_unreachable`, `insufficient_permissions`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn import_cluster(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<ImportRequest>,
) -> Result<(StatusCode, Json<ClusterDetail>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let mut fields = Fields::default();
    let name = req.name.trim().to_owned();
    check_name(&mut fields, &name);
    check_storage_class(&mut fields, req.default_storage_class.as_deref());
    let install_ingress = req.install_ingress.unwrap_or(true);
    let own_ingress = if install_ingress {
        None
    } else {
        let ns = req.ingress_namespace.as_deref().unwrap_or_default().trim();
        let class = req.ingress_class.as_deref().unwrap_or_default().trim();
        if !core_cluster::is_dns_label(ns) {
            fields.push(
                "ingress_namespace",
                "required",
                "Enter the namespace for the cluster’s existing web router (Traefik).",
            );
        }
        if !valid_class(class) {
            fields.push(
                "ingress_class",
                "required",
                "Enter the ingress class for the cluster’s existing web router (Traefik).",
            );
        }
        Some((ns.to_owned(), class.to_owned()))
    };
    fields.finish()?;
    if db::name_taken(&state.pool, &name).await? {
        return Err(CoreError::AlreadyExists {
            kind: "cluster",
            key: name,
        }
        .into());
    }
    let (normalized, server, version, caps, probed) = probe_import(
        &state,
        &req.kubeconfig,
        req.context.as_deref(),
        own_ingress
            .as_ref()
            .map(|(ns, class)| (ns.as_str(), class.as_str())),
    )
    .await?;
    // The pod and Service networks the tenant egress policy excludes
    // (GLM 6 N1).
    let mut nets = crate::clusters::import::Fields::default();
    let (cluster_cidr, service_cidr) = crate::clusters::import::resolve_networks(
        &mut nets,
        req.cluster_cidr.as_deref(),
        req.service_cidr.as_deref(),
        &probed,
    );
    let mut fields = Fields::default();
    for (f, code, msg) in nets.0 {
        fields.push(f, code, msg);
    }
    fields.finish()?;
    let id = ClusterId::generate();
    let sealed = state
        .keyring
        .encrypt(&kube_access::kubeconfig_context(id), normalized.as_bytes())
        .await
        .map_err(ApiError::internal)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let empty = json!([]);
    let mirrors = json!({});
    let r = db::insert_cluster(
        m.conn(),
        &db::NewCluster {
            id,
            name: &name,
            kind: "imported",
            status: "ready",
            k3s_version: None,
            api_url: &server,
            load_balancer: LoadBalancer::External.as_str(),
            metallb_addresses: &empty,
            longhorn: "off",
            default_storage_class: req.default_storage_class.as_deref(),
            cluster_cidr: cluster_cidr.as_deref(),
            service_cidr: service_cidr.as_deref(),
            registry_mirrors: &mirrors,
            kubeconfig: Some(&sealed),
            server_token: None,
            agent_token: None,
            created_by: caller.user_id(),
        },
    )
    .await;
    match r {
        Ok(()) => {}
        Err(e) if e.unique_violation().is_some() => {
            return Err(CoreError::AlreadyExists {
                kind: "cluster",
                key: name,
            }
            .into());
        }
        Err(e) => return Err(e.into()),
    }
    let caps_json = serde_json::to_value(&caps).map_err(ApiError::internal)?;
    db::set_observed(&mut *m.conn(), id, Some(&version), &caps_json).await?;
    if let Some((ns, class)) = &own_ingress {
        db::set_ingress(&mut *m.conn(), id, Some(ns), Some(class)).await?;
        db::set_addons_state(
            &mut *m.conn(),
            id,
            "pending",
            &format!("This cluster uses its own web router (Traefik in {ns}, class {class})."),
        )
        .await?;
    } else {
        queue_operation(&state, m.conn(), id, &OpRequest::Addons, caller.user_id()).await?;
    }
    db::insert_event(
        &mut *m.conn(),
        id,
        None,
        "info",
        &format!("Imported ({version})"),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "cluster.import",
            AuditTarget::instance("cluster", Some(id.to_string()), name.clone()),
        )
        .diff(
            None::<&Value>,
            Some(&json!({ "name": name, "api_url": server, "version": version, "install_ingress": install_ingress,
                          "ingress_namespace": own_ingress.as_ref().map(|(ns, _)| ns),
                          "ingress_class": own_ingress.as_ref().map(|(_, c)| c) })),
        ),
    )
    .await?;
    // First observation now, so the nodes table is not empty.
    let _ = crate::clusters::health::check_all(&state, false).await;
    let c = load(&state, id.as_uuid()).await?;
    Ok((StatusCode::CREATED, Json(detail(&state, &c).await?)))
}

/// Replace an imported cluster's kubeconfig.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KubeconfigRequest {
    /// The new kubeconfig (same rules as an import).
    pub kubeconfig: String,
    /// Context (default: `current-context`).
    #[serde(default)]
    pub context: Option<String>,
}

/// Replaces an imported cluster's credentials (`instance:servers`), e.g.
/// before a client certificate expires. Checked like an import.
#[utoipa::path(
    put, path = "/api/v1/clusters/{cluster_id}/kubeconfig", tag = "clusters", operation_id = "replaceClusterKubeconfig",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = KubeconfigRequest,
    responses(
        (status = 200, description = "Replaced.", body = ClusterDetail),
        (status = 409, description = "Not an imported cluster.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Refused kubeconfig.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn replace_kubeconfig(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<KubeconfigRequest>,
) -> Result<Json<ClusterDetail>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    if c.kind != "imported" {
        return Err(CoreError::Conflict(
            "Kubeify manages sign-in details for clusters it sets up.".into(),
        )
        .into());
    }
    let (normalized, server, version, caps, _) = probe_import(
        &state,
        &req.kubeconfig,
        req.context.as_deref(),
        c.ingress_namespace
            .as_deref()
            .map(|ns| (ns, c.ingress_class.as_deref().unwrap_or_default())),
    )
    .await?;
    let sealed = state
        .keyring
        .encrypt(
            &kube_access::kubeconfig_context(c.id),
            normalized.as_bytes(),
        )
        .await
        .map_err(ApiError::internal)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_kubeconfig(&mut *m.conn(), c.id, &sealed, &server).await?;
    let caps_json = serde_json::to_value(&caps).map_err(ApiError::internal)?;
    db::set_observed(&mut *m.conn(), c.id, Some(&version), &caps_json).await?;
    m.commit(
        AuditEntry::new("cluster.kubeconfig.replace", target(&c)).diff(
            Some(&json!({ "api_url": c.api_url })),
            Some(&json!({ "api_url": server })),
        ),
    )
    .await?;
    kube_access::invalidate(c.id);
    let c = load(&state, cluster_id).await?;
    Ok(Json(detail(&state, &c).await?))
}

// --------------------------------------------------------------- settings

/// Change a cluster's settings (omitted fields unchanged).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateClusterRequest {
    /// StorageClass for volumes that name none (`""` clears it).
    #[serde(default)]
    pub default_storage_class: Option<String>,
    /// Install Longhorn (k3s; turning it off is not supported — removing
    /// Longhorn deletes its volumes).
    #[serde(default)]
    pub longhorn: Option<bool>,
    /// MetalLB address ranges (MetalLB clusters).
    #[serde(default)]
    pub metallb_addresses: Option<Vec<String>>,
}

/// Changes settings (`instance:servers`); installs follow through the
/// `addons` operation when needed (`202` then, else `200`).
#[utoipa::path(
    patch, path = "/api/v1/clusters/{cluster_id}", tag = "clusters", operation_id = "updateCluster",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = UpdateClusterRequest,
    responses(
        (status = 200, description = "Updated.", body = ClusterDetail),
        (status = 409, description = "Busy, or not possible for this cluster.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_cluster(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateClusterRequest>,
) -> Result<Json<ClusterDetail>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    let mut fields = Fields::default();
    let sc = match req.default_storage_class.as_deref().map(str::trim) {
        Some("") => None,
        Some(s) => Some(s.to_owned()),
        None => c.default_storage_class.clone(),
    };
    check_storage_class(&mut fields, sc.as_deref());
    let k3s_cluster = c.kind == "k3s";
    let longhorn = match req.longhorn {
        Some(true) if !k3s_cluster => {
            fields.push(
                "longhorn",
                "not_supported",
                "Install Longhorn yourself on imported clusters. Kubeify uses its storage class.",
            );
            c.longhorn.clone()
        }
        Some(true) if c.longhorn == "off" || c.longhorn == "failed" => "installing".to_owned(),
        Some(false) if c.longhorn != "off" => {
            fields.push(
                "longhorn",
                "not_supported",
                "Removing Longhorn deletes its storage volumes. You must uninstall it manually.",
            );
            c.longhorn.clone()
        }
        _ => c.longhorn.clone(),
    };
    let addresses = match &req.metallb_addresses {
        Some(a) if c.load_balancer == "metallb" => {
            check_metallb(&mut fields, a);
            serde_json::to_value(a).map_err(ApiError::internal)?
        }
        Some(_) => {
            fields.push(
                "metallb_addresses",
                "not_supported",
                "This cluster doesn’t use MetalLB.",
            );
            c.metallb_addresses.clone()
        }
        None => c.metallb_addresses.clone(),
    };
    fields.finish()?;
    let reinstall = longhorn != c.longhorn || addresses != c.metallb_addresses;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_settings(
        &mut *m.conn(),
        c.id,
        &db::ClusterSettings {
            load_balancer: &c.load_balancer,
            metallb_addresses: &addresses,
            longhorn: &longhorn,
            default_storage_class: sc.as_deref(),
        },
    )
    .await?;
    if reinstall {
        queue_operation(&state, m.conn(), c.id, &OpRequest::Addons, caller.user_id()).await?;
    }
    m.commit(AuditEntry::new("cluster.update", target(&c)).diff(
        Some(&json!({ "default_storage_class": c.default_storage_class, "longhorn": c.longhorn, "metallb_addresses": c.metallb_addresses })),
        Some(&json!({ "default_storage_class": sc, "longhorn": longhorn, "metallb_addresses": addresses })),
    ))
    .await?;
    let c = load(&state, cluster_id).await?;
    Ok(Json(detail(&state, &c).await?))
}

/// Re-applies Kubeify's installs (`instance:servers`).
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/addons", tag = "clusters", operation_id = "reinstallClusterAddons",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    responses(
        (status = 202, description = "Queued.", body = OperationAccepted),
        (status = 409, description = "Busy.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reinstall_addons(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
) -> Result<(StatusCode, Json<OperationAccepted>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let op = queue_operation(&state, m.conn(), c.id, &OpRequest::Addons, caller.user_id()).await?;
    m.commit(AuditEntry::new("cluster.addons.install", target(&c)))
        .await?;
    Ok(accepted(&c, op))
}

fn accepted(c: &Cluster, op: ClusterOperationId) -> (StatusCode, Json<OperationAccepted>) {
    (
        StatusCode::ACCEPTED,
        Json(OperationAccepted {
            cluster_id: c.id.as_uuid(),
            operation_id: op.as_uuid(),
        }),
    )
}

/// Delete a cluster.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteClusterRequest {
    /// Must equal the cluster's name.
    pub confirm: String,
}

/// Deletes a cluster (`instance:servers`; type its name). k3s clusters are
/// uninstalled from every node (`202`, operation `uninstall`); imported
/// clusters are forgotten at once (`204`; nothing in the cluster is
/// touched). Refused while environments deploy there (`409`, `reason:
/// cluster_in_use`).
#[utoipa::path(
    delete, path = "/api/v1/clusters/{cluster_id}", tag = "clusters", operation_id = "deleteCluster",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = DeleteClusterRequest,
    responses(
        (status = 202, description = "Uninstall queued (k3s).", body = OperationAccepted),
        (status = 204, description = "Forgotten (imported)."),
        (status = 409, description = "In use or busy.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_cluster(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<DeleteClusterRequest>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    check_confirm(&req.confirm, &c.name)?;
    let envs = db::environments_on_cluster(&state.pool, c.id).await?;
    if !envs.is_empty() {
        return Err(reason(
            kubeify_core::ErrorCode::Conflict,
            format!(
                "Move all environments using this cluster ({}) to Docker mode or another cluster first.",
                envs.len()
            ),
            "cluster_in_use",
        ));
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::lock_cluster(m.conn(), c.id).await?;
    if c.kind == "imported" {
        if let Some(op) = db::active_operation(&mut *m.conn(), c.id).await? {
            return Err(CoreError::Conflict(format!(
                "Wait for the current cluster operation ({}) to finish.",
                op.kind
            ))
            .into());
        }
        db::remove_all_nodes(&mut *m.conn(), c.id).await?;
        db::mark_deleted(&mut *m.conn(), c.id).await?;
        m.commit(AuditEntry::new("cluster.delete", target(&c)))
            .await?;
        kube_access::invalidate(c.id);
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let op = queue_operation(
        &state,
        m.conn(),
        c.id,
        &OpRequest::Uninstall,
        caller.user_id(),
    )
    .await?;
    m.commit(AuditEntry::new("cluster.uninstall", target(&c)))
        .await?;
    Ok(accepted(&c, op).into_response())
}

// ------------------------------------------------------------------ nodes

fn require_k3s(c: &Cluster) -> Result<(), ApiError> {
    if c.kind == "k3s" {
        Ok(())
    } else {
        Err(reason(
            kubeify_core::ErrorCode::Conflict,
            "Manage the servers of an imported cluster where it runs. Kubeify can only view them.",
            "imported_cluster",
        ))
    }
}

/// Add nodes.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddNodesRequest {
    /// Servers to join (online, on the mesh, in no cluster).
    pub nodes: Vec<NodeSpec>,
}

/// Joins servers to a k3s cluster (`instance:servers`, `202`). Going from
/// one control-plane node to HA means adding two at once.
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/nodes", tag = "clusters", operation_id = "addClusterNodes",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = AddNodesRequest,
    responses(
        (status = 202, description = "Queued.", body = OperationAccepted),
        (status = 409, description = "Imported cluster, or busy.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid nodes.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn add_nodes(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<AddNodesRequest>,
) -> Result<(StatusCode, Json<OperationAccepted>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    require_k3s(&c)?;
    if !c.has_credentials {
        return Err(CoreError::Conflict("Wait for cluster setup to finish.".into()).into());
    }
    let existing = db::list_nodes(&state.pool, c.id).await?;
    let mut fields = Fields::default();
    let planned = plan_nodes(&state, &mut fields, &req.nodes, &existing).await?;
    let servers = existing.iter().filter(|n| n.role == "server").count()
        + req
            .nodes
            .iter()
            .filter(|n| n.role == NodeRole::Server)
            .count();
    if let Err(e) = plan::check_control_plane_size(servers) {
        fields.push("nodes", "control_plane_size", e);
    }
    fields.finish()?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // The cluster's row lock orders this against a dedication change.
    let dedicated = db::lock_cluster(m.conn(), c.id)
        .await?
        .and_then(|c| c.dedicated_org_id);
    let dedicated = node_dedication(&mut m, &planned, Some(dedicated)).await?;
    insert_nodes(&mut m, c.id, &planned).await?;
    if dedicated.is_some() {
        kubeify_db::dedication::set_member_servers_dedication(&mut *m.conn(), c.id, dedicated)
            .await?;
    }
    let op = queue_operation(
        &state,
        m.conn(),
        c.id,
        &OpRequest::AddNodes {
            nodes: req.nodes.clone(),
        },
        caller.user_id(),
    )
    .await?;
    m.commit(AuditEntry::new("cluster.node.add", target(&c)).diff(
        None::<&Value>,
        Some(&json!({ "nodes": planned.iter().map(|p| json!({"server_id": p.spec.server_id, "name": p.name, "role": p.spec.role.as_str()})).collect::<Vec<_>>() })),
    ))
    .await?;
    Ok(accepted(&c, op))
}

async fn load_node(state: &AppState, c: &Cluster, name: &str) -> Result<ClusterNode, ApiError> {
    db::get_node(&state.pool, c.id, name).await?.ok_or_else(|| {
        CoreError::NotFound {
            kind: "node",
            id: name.to_owned(),
        }
        .into()
    })
}

async fn cordon(
    state: AppState,
    caller: Caller,
    cluster_id: Uuid,
    name: String,
    on: bool,
) -> Result<Json<NodeView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    require_k3s(&c)?;
    let node = load_node(&state, &c, &name).await?;
    let client = kube_access::client(&state, c.id).await?;
    nodes::set_unschedulable(&client, &node.name, on)
        .await
        .map_err(|e| ApiError::from(crate::k8s::access::kube_error(&e)))?;
    let action = if on {
        "cluster.node.cordon"
    } else {
        "cluster.node.uncordon"
    };
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(AuditEntry::new(action, target(&c)).metadata(json!({ "node": node.name })))
        .await?;
    db::insert_event(
        &state.pool,
        c.id,
        Some(&node.name),
        "info",
        &format!(
            "{} {}",
            node.name,
            if on { "cordoned" } else { "uncordoned" }
        ),
    )
    .await?;
    let _ = crate::clusters::health::check_all(&state, false).await;
    let node = load_node(&state, &c, &name).await?;
    Ok(Json(node_view(&node, &server_names(&state).await?)))
}

/// Cordons a node: no new pods are scheduled there (`instance:servers`).
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/nodes/{node}/cordon", tag = "clusters", operation_id = "cordonClusterNode",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("node" = String, Path, description = "Node name.")),
    responses(
        (status = 200, description = "Cordoned.", body = NodeView),
        (status = 409, description = "Imported cluster.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cordon_node(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, node)): ApiPath<(Uuid, String)>,
) -> Result<Json<NodeView>, ApiError> {
    cordon(state, caller, cluster_id, node, true).await
}

/// Uncordons a node (`instance:servers`).
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/nodes/{node}/uncordon", tag = "clusters", operation_id = "uncordonClusterNode",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("node" = String, Path, description = "Node name.")),
    responses(
        (status = 200, description = "Uncordoned.", body = NodeView),
        (status = 409, description = "Imported cluster.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn uncordon_node(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, node)): ApiPath<(Uuid, String)>,
) -> Result<Json<NodeView>, ApiError> {
    cordon(state, caller, cluster_id, node, false).await
}

/// Drain options.
#[derive(Debug, Clone, Default, Deserialize, ToSchema, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DrainRequest {
    /// Also delete pods no controller recreates (they are lost).
    #[serde(default)]
    pub force: bool,
    /// Give up after this many seconds (default 600, 30–3600).
    #[serde(default)]
    #[param(value_type = Option<u64>)]
    pub timeout_secs: Option<u64>,
}

/// What draining a node would do (dry run, `instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}/nodes/{node}/drain-plan", tag = "clusters", operation_id = "planClusterNodeDrain",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("node" = String, Path, description = "Node name."), DrainRequest),
    responses((status = 200, description = "Plan.", body = DrainPlan)),
)]
pub async fn drain_plan(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, name)): ApiPath<(Uuid, String)>,
    Query(q): Query<DrainRequest>,
) -> Result<Json<DrainPlan>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    require_k3s(&c)?;
    let node = load_node(&state, &c, &name).await?;
    let client = kube_access::client(&state, c.id).await?;
    Ok(Json(
        nodes::drain_plan(&client, &node.name, q.force)
            .await
            .map_err(|e| ApiError::from(crate::k8s::access::kube_error(&e)))?,
    ))
}

/// Drains a node: cordon, then evict its pods through the Eviction API
/// (PodDisruptionBudgets hold) (`instance:servers`, `202`). The node stays
/// cordoned; uncordon it afterwards.
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/nodes/{node}/drain", tag = "clusters", operation_id = "drainClusterNode",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("node" = String, Path, description = "Node name.")),
    request_body = DrainRequest,
    responses(
        (status = 202, description = "Queued.", body = OperationAccepted),
        (status = 409, description = "Imported cluster, or busy.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn drain_node(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, name)): ApiPath<(Uuid, String)>,
    ApiJson(req): ApiJson<DrainRequest>,
) -> Result<(StatusCode, Json<OperationAccepted>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    require_k3s(&c)?;
    let node = load_node(&state, &c, &name).await?;
    let timeout = req.timeout_secs.unwrap_or(600).clamp(30, 3600);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let op = queue_operation(
        &state,
        m.conn(),
        c.id,
        &OpRequest::Drain {
            node: node.name.clone(),
            force: req.force,
            timeout_secs: timeout,
        },
        caller.user_id(),
    )
    .await?;
    m.commit(
        AuditEntry::new("cluster.node.drain", target(&c))
            .metadata(json!({ "node": node.name, "force": req.force })),
    )
    .await?;
    Ok(accepted(&c, op))
}

/// Remove a node.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveNodeRequest {
    /// Must equal the node's name.
    pub confirm: String,
    /// Delete pods no controller recreates while draining.
    #[serde(default)]
    pub force: bool,
}

/// Removes a node (`instance:servers`, type its name, `202`): drain →
/// delete the Kubernetes node (k3s drops its etcd member) → uninstall k3s
/// on the server. The last control-plane node cannot go, nor one that
/// leaves two (no etcd quorum).
#[utoipa::path(
    delete, path = "/api/v1/clusters/{cluster_id}/nodes/{node}", tag = "clusters", operation_id = "removeClusterNode",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("node" = String, Path, description = "Node name.")),
    request_body = RemoveNodeRequest,
    responses(
        (status = 202, description = "Queued.", body = OperationAccepted),
        (status = 409, description = "Imported cluster, busy, or control-plane size.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn remove_node(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, name)): ApiPath<(Uuid, String)>,
    ApiJson(req): ApiJson<RemoveNodeRequest>,
) -> Result<(StatusCode, Json<OperationAccepted>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    require_k3s(&c)?;
    let node = load_node(&state, &c, &name).await?;
    check_confirm(&req.confirm, &node.name)?;
    if node.role == "server" {
        let servers = db::list_nodes(&state.pool, c.id)
            .await?
            .iter()
            .filter(|n| n.role == "server")
            .count();
        if let Err(e) = plan::check_control_plane_size(servers.saturating_sub(1)) {
            return Err(reason(
                kubeify_core::ErrorCode::Conflict,
                e,
                "control_plane_size",
            ));
        }
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // The server leaves with the cluster's dedication (its own column
    // already) and its record of host access: changing either later goes
    // through the server's dedication checks.
    if let Some(s) = node.server_id {
        kubeify_db::dedication::inherit_cluster_host_access(&mut *m.conn(), c.id, s).await?;
    }
    let op = queue_operation(
        &state,
        m.conn(),
        c.id,
        &OpRequest::RemoveNode {
            node: node.name.clone(),
            force: req.force,
        },
        caller.user_id(),
    )
    .await?;
    m.commit(
        AuditEntry::new("cluster.node.remove", target(&c))
            .metadata(json!({ "node": node.name, "server_id": node.server_id })),
    )
    .await?;
    Ok(accepted(&c, op))
}

/// Change a node.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateNodeRequest {
    /// Run ServiceLB's pods here (ServiceLB clusters).
    pub ingress: bool,
}

/// Changes whether a node answers for the cluster's ingress
/// (`instance:servers`; ServiceLB clusters).
#[utoipa::path(
    patch, path = "/api/v1/clusters/{cluster_id}/nodes/{node}", tag = "clusters", operation_id = "updateClusterNode",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("node" = String, Path, description = "Node name.")),
    request_body = UpdateNodeRequest,
    responses(
        (status = 200, description = "Updated.", body = NodeView),
        (status = 409, description = "Imported cluster or not ServiceLB.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A control-plane host.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_node(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, name)): ApiPath<(Uuid, String)>,
    ApiJson(req): ApiJson<UpdateNodeRequest>,
) -> Result<Json<NodeView>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    require_k3s(&c)?;
    if c.load_balancer != "servicelb" {
        return Err(CoreError::Conflict(
            "Only ServiceLB clusters let you choose servers for web traffic.".into(),
        )
        .into());
    }
    let node = load_node(&state, &c, &name).await?;
    if req.ingress
        && let Some(s) = node.server_id
        && servers_db::get_server(&state.pool, s)
            .await?
            .is_some_and(|s| s.is_control_plane)
    {
        return Err(ApiError::invalid_field(
            "ingress",
            "control_plane_host_ingress",
            "The main Kubeify web router already uses port 443 on this server.",
        ));
    }
    let client = kube_access::client(&state, c.id).await?;
    nodes::set_label(
        &client,
        &node.name,
        core_cluster::SERVICELB_LABEL,
        Some(if req.ingress { "true" } else { "false" }),
    )
    .await
    .map_err(|e| ApiError::from(crate::k8s::access::kube_error(&e)))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_node_ingress(&mut *m.conn(), node.id, req.ingress).await?;
    m.commit(
        AuditEntry::new("cluster.node.update", target(&c))
            .metadata(json!({ "node": node.name }))
            .diff(
                Some(&json!({ "ingress": node.ingress })),
                Some(&json!({ "ingress": req.ingress })),
            ),
    )
    .await?;
    let node = load_node(&state, &c, &name).await?;
    Ok(Json(node_view(&node, &server_names(&state).await?)))
}

// --------------------------------------------------------------- upgrades

/// Upgrade query / request.
#[derive(Debug, Clone, Deserialize, ToSchema, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct UpgradeRequest {
    /// Target k3s version (from `GET /k3s-versions`).
    pub version: String,
    /// Upgrade although a node is not Ready.
    #[serde(default)]
    pub allow_not_ready: bool,
}

/// An upgrade plan.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UpgradePlan {
    /// Target.
    pub version: String,
    /// Nodes in order (control plane first, one at a time).
    pub steps: Vec<UpgradeStep>,
}

/// Plans an upgrade (dry run, `instance:servers`).
#[utoipa::path(
    get, path = "/api/v1/clusters/{cluster_id}/upgrade-plan", tag = "clusters", operation_id = "planClusterUpgrade",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), UpgradeRequest),
    responses(
        (status = 200, description = "Plan.", body = UpgradePlan),
        (status = 409, description = "Imported cluster.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Refused (a node not Ready, a skipped minor version, nothing to do).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn upgrade_plan(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    Query(q): Query<UpgradeRequest>,
) -> Result<Json<UpgradePlan>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    let steps = upgrade::plan(&state, c.id, &q.version, q.allow_not_ready).await?;
    Ok(Json(UpgradePlan {
        version: q.version,
        steps,
    }))
}

/// Upgrades k3s node by node (`instance:servers`, `202`): control plane
/// first; per node drain → new binary → Ready on the new version →
/// uncordon. Stops at the first failure and rolls that node back.
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/upgrade", tag = "clusters", operation_id = "upgradeCluster",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID.")),
    request_body = UpgradeRequest,
    responses(
        (status = 202, description = "Queued.", body = OperationAccepted),
        (status = 409, description = "Imported cluster, or busy.", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "Refused by the planner.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn upgrade_cluster(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(cluster_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpgradeRequest>,
) -> Result<(StatusCode, Json<OperationAccepted>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    let (op, steps) = upgrade::start(
        &state,
        c.id,
        &req.version,
        req.allow_not_ready,
        caller.user_id(),
    )
    .await?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(AuditEntry::new("cluster.upgrade", target(&c)).diff(
        Some(&json!({ "version": c.k3s_version })),
        Some(&json!({ "version": req.version, "nodes": steps.iter().map(|s| s.node.clone()).collect::<Vec<_>>() })),
    ))
    .await?;
    Ok(accepted(&c, op))
}

/// Cancels a queued or running operation (`instance:servers`): it stops at
/// its next safe point (a node install in progress finishes).
#[utoipa::path(
    post, path = "/api/v1/clusters/{cluster_id}/operations/{operation_id}/cancel", tag = "clusters", operation_id = "cancelClusterOperation",
    params(("cluster_id" = Uuid, Path, description = "Cluster ID."), ("operation_id" = Uuid, Path, description = "Operation ID.")),
    responses(
        (status = 202, description = "Cancellation requested.", body = OperationView),
        (status = 409, description = "Already finished.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn cancel_operation(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((cluster_id, operation_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<(StatusCode, Json<OperationView>), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let c = load(&state, cluster_id).await?;
    let o = db::get_operation(&state.pool, ClusterOperationId::from_uuid(operation_id))
        .await?
        .filter(|o| o.cluster_id == c.id)
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "cluster operation",
                id: operation_id.to_string(),
            })
        })?;
    if !matches!(o.state.as_str(), "queued" | "running") {
        return Err(CoreError::Conflict("This operation has already finished.".into()).into());
    }
    if let Some(job) = o.job_id {
        state
            .queue
            .cancel(
                kubeify_core::JobId::from_uuid(job),
                Some("An administrator cancelled this operation."),
            )
            .await?;
    }
    if o.state == "queued" {
        db::finish_operation(
            &state.pool,
            o.id,
            "cancelled",
            Some("Cancelled before starting."),
        )
        .await?;
    }
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new("cluster.operation.cancel", target(&c))
            .metadata(json!({ "operation_id": o.id, "kind": o.kind })),
    )
    .await?;
    let o = db::get_operation(&state.pool, o.id).await?.ok_or_else(|| {
        ApiError::from(CoreError::NotFound {
            kind: "cluster operation",
            id: operation_id.to_string(),
        })
    })?;
    Ok((StatusCode::ACCEPTED, Json(op_view(&o))))
}

// ------------------------------------------------- environment binding

/// Where an environment's resources run.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EnvironmentRuntime {
    /// `docker` (each resource on one server, Phase 3) or `kubernetes`.
    pub mode: String,
    /// The cluster (Kubernetes mode).
    pub cluster_id: Option<Uuid>,
    /// Its name.
    pub cluster_name: Option<String>,
    /// The namespace Kubeify manages for the environment there.
    pub namespace: Option<String>,
    /// Live resources (the target can change only while there are none).
    pub resource_count: i64,
}

/// Change an environment's runtime target.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetEnvironmentRuntime {
    /// A cluster, or `null` for Docker mode.
    pub cluster_id: Option<Uuid>,
}

async fn runtime_view(
    state: &AppState,
    env: EnvironmentId,
) -> Result<EnvironmentRuntime, ApiError> {
    let binding = db::environment_cluster(&state.pool, env).await?;
    let count = db::environment_resource_count(&state.pool, env).await?;
    Ok(match binding {
        Some((cluster, ns)) => {
            let name = db::get_cluster(&state.pool, cluster).await?.map(|c| c.name);
            EnvironmentRuntime {
                mode: "kubernetes".into(),
                cluster_id: Some(cluster.as_uuid()),
                cluster_name: name,
                namespace: Some(ns),
                resource_count: count,
            }
        }
        None => EnvironmentRuntime {
            mode: "docker".into(),
            cluster_id: None,
            cluster_name: None,
            namespace: None,
            resource_count: count,
        },
    })
}

/// An environment's runtime target (`project:read` on it).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/runtime", tag = "clusters", operation_id = "getEnvironmentRuntime",
    params(("environment_id" = Uuid, Path, description = "Environment ID.")),
    responses((status = 200, description = "Target.", body = EnvironmentRuntime)),
)]
pub async fn get_environment_runtime(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<EnvironmentRuntime>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    Ok(Json(runtime_view(&state, env.id).await?))
}

/// Sets an environment's runtime target (`settings:manage` on it, plus
/// `server:read`): Docker mode or a cluster. Refused while the environment
/// has resources (`409`, `reason: environment_has_resources`): move them by
/// recreating them in a new environment (no in-place migration). The
/// namespace is fixed when bound (`<project>-<environment>-<id>`).
#[utoipa::path(
    put, path = "/api/v1/environments/{environment_id}/runtime", tag = "clusters", operation_id = "setEnvironmentRuntime",
    params(("environment_id" = Uuid, Path, description = "Environment ID.")),
    request_body = SetEnvironmentRuntime,
    responses(
        (status = 200, description = "Updated.", body = EnvironmentRuntime),
        (status = 403, description = "Missing settings:manage or server:read.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The environment has resources, or the cluster cannot run workloads.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_environment_runtime(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<SetEnvironmentRuntime>,
) -> Result<Json<EnvironmentRuntime>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::SettingsManage, &environment_target(&env))?;
    pool_read(&caller)?;
    let current = db::environment_cluster(&state.pool, env.id).await?;
    if current.as_ref().map(|(c, _)| c.as_uuid()) == req.cluster_id {
        return Ok(Json(runtime_view(&state, env.id).await?));
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Lock the environment so a resource cannot appear meanwhile.
    sqlx::query("SELECT id FROM environments WHERE id = $1 FOR UPDATE")
        .bind(env.id.as_uuid())
        .execute(&mut *m.conn())
        .await
        .map_err(|e| ApiError::from(kubeify_db::DbError::from(e)))?;
    let count = db::environment_resource_count(&mut *m.conn(), env.id).await?;
    if count > 0 {
        return Err(reason(
            kubeify_core::ErrorCode::Conflict,
            format!(
                "Only empty environments can change where apps run. Create an environment on the new target and move the resources there ({count} in total)."
            ),
            "environment_has_resources",
        ));
    }
    // Deleted resources in their recovery window keep their workload rows
    // and the environment's namespace; moving the environment now would
    // lose them from every purge path (DS 6 N1).
    let deleted = db::environment_deleted_resource_count(&mut *m.conn(), env.id).await?;
    if deleted > 0 {
        return Err(reason(
            kubeify_core::ErrorCode::Conflict,
            format!(
                "This environment still has {deleted} recoverable resources. Wait for the recovery period to end or permanently delete them before changing where apps run."
            ),
            "environment_has_deleted_resources",
        ));
    }
    let binding = match req.cluster_id {
        None => None,
        Some(id) => {
            let c = db::lock_cluster(m.conn(), ClusterId::from_uuid(id))
                .await?
                .filter(|c| c.deleted_at.is_none())
                .ok_or_else(|| not_found(id))?;
            if !kube_access::runs_workloads(&c) {
                return Err(reason(
                    kubeify_core::ErrorCode::Conflict,
                    format!("Cluster {} can’t run apps yet ({}).", c.name, c.status),
                    "cluster_not_ready",
                ));
            }
            // A cluster dedicated to an org runs only that org's
            // environments (its workloads may loosen host-escape rules).
            if c.dedicated_org_id.is_some_and(|o| o != env.org_id) {
                return Err(reason(
                    kubeify_core::ErrorCode::Conflict,
                    format!("Cluster {} is reserved for another organization.", c.name),
                    "cluster_dedicated",
                ));
            }
            let project = kubeify_db::tenancy::get_project(&mut *m.conn(), env.project_id)
                .await?
                .ok_or_else(|| not_found(env.project_id))?;
            // The short form unless another environment holds it on the
            // cluster (a unique index guards the choice).
            let mut chosen = None;
            for ns in core_cluster::environment_namespace_candidates(
                &project.slug,
                &env.slug,
                env.id.as_uuid(),
            ) {
                if !db::namespace_taken(&mut *m.conn(), c.id, &ns, env.id).await? {
                    chosen = Some(ns);
                    break;
                }
            }
            let ns = chosen.ok_or_else(|| {
                reason(
                    kubeify_core::ErrorCode::Conflict,
                    "The cluster has no available names for this environment.".to_owned(),
                    "namespace_taken",
                )
            })?;
            Some((c.id, ns))
        }
    };
    db::set_environment_cluster(
        &mut *m.conn(),
        env.id,
        binding.as_ref().map(|(c, ns)| (*c, ns.as_str())),
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "environment.runtime.update",
            AuditTarget::org(env.org_id, "environment", env.id, &env.slug)
                .in_project(env.project_id)
                .in_environment(env.id),
        )
        .diff(
            Some(&json!({ "cluster_id": current.as_ref().map(|(c, _)| c.as_uuid()) })),
            Some(&json!({ "cluster_id": req.cluster_id, "namespace": binding.as_ref().map(|(_, ns)| ns) })),
        ),
    )
    .await?;
    Ok(Json(runtime_view(&state, env.id).await?))
}
