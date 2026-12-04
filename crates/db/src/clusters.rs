//! Kubernetes clusters (Phase 6): clusters, their nodes, operations and
//! events, and the environment ↔ cluster binding.
//!
//! Credentials (kubeconfig, k3s join tokens) are stored as ciphertexts the
//! server's keyring produced; this module never sees plaintext.

use kubeify_core::cluster::{ClusterId, ClusterNodeId, ClusterOperationId};
use kubeify_core::{EnvironmentId, OrgId, ServerId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;

use crate::DbError;

/// A cluster row (credentials excluded; see [`credentials`]).
#[derive(Debug, Clone)]
pub struct Cluster {
    /// ID.
    pub id: ClusterId,
    /// Name (DNS label, unique among live clusters).
    pub name: String,
    /// `k3s` or `imported`.
    pub kind: String,
    /// `provisioning`, `ready`, `degraded`, `unreachable`, `upgrading`,
    /// `failed`, `deleting`.
    pub status: String,
    /// Detail for the status.
    pub status_message: String,
    /// k3s target version.
    pub k3s_version: Option<String>,
    /// Observed API server version.
    pub kubernetes_version: Option<String>,
    /// API server URL.
    pub api_url: String,
    /// `servicelb`, `metallb`, `external`.
    pub load_balancer: String,
    /// MetalLB address ranges.
    pub metallb_addresses: Value,
    /// `off`, `installing`, `installed`, `failed`.
    pub longhorn: String,
    /// StorageClass for resources that name none.
    pub default_storage_class: Option<String>,
    /// `pending`, `installed`, `failed`.
    pub addons_state: String,
    /// Detail for the add-on state.
    pub addons_message: String,
    /// Pod network.
    pub cluster_cidr: Option<String>,
    /// Service network.
    pub service_cidr: Option<String>,
    /// Registry mirrors (k3s).
    pub registry_mirrors: Value,
    /// Whether credentials are stored.
    pub has_credentials: bool,
    /// Credentials revision.
    pub credentials_revision: i64,
    /// k3s server CA hash.
    pub ca_hash: Option<String>,
    /// RBAC self-check results.
    pub capabilities: Value,
    /// Last health check.
    pub last_checked_at: Option<OffsetDateTime>,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
    /// Deleted (soft).
    pub deleted_at: Option<OffsetDateTime>,
    /// Org the cluster is dedicated to (`None`: the shared pool).
    pub dedicated_org_id: Option<OrgId>,
    /// Imported clusters keeping their own Traefik: its namespace.
    pub ingress_namespace: Option<String>,
    /// Imported clusters keeping their own Traefik: its ingress class.
    pub ingress_class: Option<String>,
    /// When Kubeify's TokenRequest credential expires (provisioned
    /// clusters; `None`: imported, or the legacy long-lived token).
    pub credential_expires_at: Option<OffsetDateTime>,
}

macro_rules! cluster_row {
    ($r:expr) => {
        Cluster {
            id: ClusterId::from_uuid($r.id),
            name: $r.name,
            kind: $r.kind,
            status: $r.status,
            status_message: $r.status_message,
            k3s_version: $r.k3s_version,
            kubernetes_version: $r.kubernetes_version,
            api_url: $r.api_url,
            load_balancer: $r.load_balancer,
            metallb_addresses: $r.metallb_addresses,
            longhorn: $r.longhorn,
            default_storage_class: $r.default_storage_class,
            addons_state: $r.addons_state,
            addons_message: $r.addons_message,
            cluster_cidr: $r.cluster_cidr,
            service_cidr: $r.service_cidr,
            registry_mirrors: $r.registry_mirrors,
            has_credentials: $r.has_credentials.unwrap_or(false),
            credentials_revision: $r.credentials_revision,
            ca_hash: $r.ca_hash,
            capabilities: $r.capabilities,
            last_checked_at: $r.last_checked_at,
            created_by: $r.created_by.map(UserId::from_uuid),
            created_at: $r.created_at,
            updated_at: $r.updated_at,
            deleted_at: $r.deleted_at,
            dedicated_org_id: $r.dedicated_org_id.map(OrgId::from_uuid),
            ingress_namespace: $r.ingress_namespace,
            ingress_class: $r.ingress_class,
            credential_expires_at: $r.credential_expires_at,
        }
    };
}

/// A new cluster.
#[derive(Debug)]
pub struct NewCluster<'a> {
    /// ID.
    pub id: ClusterId,
    /// Name.
    pub name: &'a str,
    /// `k3s` or `imported`.
    pub kind: &'a str,
    /// Initial status.
    pub status: &'a str,
    /// k3s version.
    pub k3s_version: Option<&'a str>,
    /// API server URL (known later for k3s).
    pub api_url: &'a str,
    /// Load balancer choice.
    pub load_balancer: &'a str,
    /// MetalLB ranges.
    pub metallb_addresses: &'a Value,
    /// Install Longhorn (`installing` when asked).
    pub longhorn: &'a str,
    /// Default StorageClass.
    pub default_storage_class: Option<&'a str>,
    /// Pod network.
    pub cluster_cidr: Option<&'a str>,
    /// Service network.
    pub service_cidr: Option<&'a str>,
    /// Registry mirrors.
    pub registry_mirrors: &'a Value,
    /// Encrypted kubeconfig (imports).
    pub kubeconfig: Option<&'a [u8]>,
    /// Encrypted server token (k3s).
    pub server_token: Option<&'a [u8]>,
    /// Encrypted agent token (k3s).
    pub agent_token: Option<&'a [u8]>,
    /// Creator.
    pub created_by: Option<UserId>,
}

/// Inserts a cluster.
pub async fn insert_cluster(conn: &mut PgConnection, c: &NewCluster<'_>) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO clusters (id, name, kind, status, k3s_version, api_url, load_balancer,
            metallb_addresses, longhorn, default_storage_class, cluster_cidr, service_cidr,
            kubeconfig, credentials_revision, server_token, agent_token, created_by,
            registry_mirrors)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                 CASE WHEN $13::bytea IS NULL THEN 0 ELSE 1 END, $14, $15, $16, $17)",
        c.id as ClusterId,
        c.name,
        c.kind,
        c.status,
        c.k3s_version,
        c.api_url,
        c.load_balancer,
        c.metallb_addresses,
        c.longhorn,
        c.default_storage_class,
        c.cluster_cidr,
        c.service_cidr,
        c.kubeconfig,
        c.server_token,
        c.agent_token,
        c.created_by.map(|u| u.as_uuid()),
        c.registry_mirrors,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether a live cluster has this name.
pub async fn name_taken<'e>(e: impl PgExecutor<'e>, name: &str) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT EXISTS (SELECT 1 FROM clusters WHERE name = $1 AND deleted_at IS NULL)",
        name
    )
    .fetch_one(e)
    .await?
    .unwrap_or(false))
}

/// Live clusters, by name.
pub async fn list_clusters<'e>(e: impl PgExecutor<'e>) -> Result<Vec<Cluster>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, name, kind, status, status_message, k3s_version, kubernetes_version, api_url,
                load_balancer, metallb_addresses, longhorn, default_storage_class, addons_state,
                addons_message, cluster_cidr, service_cidr, registry_mirrors,
                kubeconfig IS NOT NULL AS has_credentials,
                credentials_revision, ca_hash, capabilities, last_checked_at, created_by,
                created_at, updated_at, deleted_at, dedicated_org_id, ingress_namespace,
                ingress_class, credential_expires_at
         FROM clusters WHERE deleted_at IS NULL ORDER BY name"
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| cluster_row!(r)).collect())
}

/// One cluster (also soft-deleted ones).
pub async fn get_cluster<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
) -> Result<Option<Cluster>, DbError> {
    let r = sqlx::query!(
        "SELECT id, name, kind, status, status_message, k3s_version, kubernetes_version, api_url,
                load_balancer, metallb_addresses, longhorn, default_storage_class, addons_state,
                addons_message, cluster_cidr, service_cidr, registry_mirrors,
                kubeconfig IS NOT NULL AS has_credentials,
                credentials_revision, ca_hash, capabilities, last_checked_at, created_by,
                created_at, updated_at, deleted_at, dedicated_org_id, ingress_namespace,
                ingress_class, credential_expires_at
         FROM clusters WHERE id = $1",
        id as ClusterId
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| cluster_row!(r)))
}

/// One cluster, locked for update.
pub async fn lock_cluster(
    conn: &mut PgConnection,
    id: ClusterId,
) -> Result<Option<Cluster>, DbError> {
    let r = sqlx::query!(
        "SELECT id, name, kind, status, status_message, k3s_version, kubernetes_version, api_url,
                load_balancer, metallb_addresses, longhorn, default_storage_class, addons_state,
                addons_message, cluster_cidr, service_cidr, registry_mirrors,
                kubeconfig IS NOT NULL AS has_credentials,
                credentials_revision, ca_hash, capabilities, last_checked_at, created_by,
                created_at, updated_at, deleted_at, dedicated_org_id, ingress_namespace,
                ingress_class, credential_expires_at
         FROM clusters WHERE id = $1 FOR UPDATE",
        id as ClusterId
    )
    .fetch_optional(conn)
    .await?;
    Ok(r.map(|r| cluster_row!(r)))
}

/// Encrypted credentials of a cluster: the kubeconfig and its revision.
#[derive(Debug, Clone)]
pub struct Credentials {
    /// Ciphertext of the kubeconfig.
    pub kubeconfig: Option<Vec<u8>>,
    /// Revision.
    pub revision: i64,
    /// Ciphertext of the k3s server token.
    pub server_token: Option<Vec<u8>>,
    /// Ciphertext of the k3s agent token.
    pub agent_token: Option<Vec<u8>>,
}

/// The stored credentials of a live cluster.
pub async fn credentials<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
) -> Result<Option<Credentials>, DbError> {
    let r = sqlx::query!(
        "SELECT kubeconfig, credentials_revision, server_token, agent_token
         FROM clusters WHERE id = $1 AND deleted_at IS NULL",
        id as ClusterId
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| Credentials {
        kubeconfig: r.kubeconfig,
        revision: r.credentials_revision,
        server_token: r.server_token,
        agent_token: r.agent_token,
    }))
}

/// Replaces a provisioned cluster's kubeconfig with one for a TokenRequest
/// token that expires at `expires_at` (revision + 1).
pub async fn set_token_kubeconfig<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    kubeconfig: &[u8],
    api_url: &str,
    expires_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET kubeconfig = $2, api_url = $3, credential_expires_at = $4,
            credentials_revision = credentials_revision + 1, updated_at = now()
         WHERE id = $1",
        id as ClusterId,
        kubeconfig,
        api_url,
        expires_at
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Dedicates a cluster to an org (`None`: back to the shared pool).
pub async fn set_dedicated_org<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    org: Option<OrgId>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET dedicated_org_id = $2, updated_at = now() WHERE id = $1",
        id as ClusterId,
        org.map(|o| o.as_uuid())
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The ingress controller of an imported cluster that keeps its own.
pub async fn set_ingress<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    namespace: Option<&str>,
    class: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET ingress_namespace = $2, ingress_class = $3, updated_at = now()
         WHERE id = $1",
        id as ClusterId,
        namespace,
        class
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Orgs with environments bound to a cluster, deleted ones that can
/// still be restored included (final council round 2, Sol #1).
pub async fn orgs_on_cluster<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Vec<OrgId>, DbError> {
    let rows = sqlx::query_scalar!(
        r#"SELECT DISTINCT org_id AS "org_id!: OrgId" FROM environments
           WHERE cluster_id = $1"#,
        cluster as ClusterId
    )
    .fetch_all(e)
    .await?;
    Ok(rows)
}

/// The org a cluster is dedicated to (`None`: shared, or no such cluster).
pub async fn dedicated_org<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Option<OrgId>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT dedicated_org_id AS "org: OrgId" FROM clusters WHERE id = $1"#,
        cluster as ClusterId
    )
    .fetch_optional(e)
    .await?
    .flatten())
}

/// Replaces the kubeconfig (revision + 1).
pub async fn set_kubeconfig<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    kubeconfig: &[u8],
    api_url: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET kubeconfig = $2, api_url = $3,
            credentials_revision = credentials_revision + 1, updated_at = now()
         WHERE id = $1",
        id as ClusterId,
        kubeconfig,
        api_url
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records the k3s server CA hash.
pub async fn set_ca_hash<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    ca_hash: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET ca_hash = $2, updated_at = now() WHERE id = $1",
        id as ClusterId,
        ca_hash
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets status and message.
pub async fn set_status<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    status: &str,
    message: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET status = $2, status_message = $3, updated_at = now() WHERE id = $1",
        id as ClusterId,
        status,
        message
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Records a health check.
pub async fn set_observed<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    kubernetes_version: Option<&str>,
    capabilities: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET kubernetes_version = COALESCE($2, kubernetes_version),
            capabilities = $3, last_checked_at = now()
         WHERE id = $1",
        id as ClusterId,
        kubernetes_version,
        capabilities
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets the k3s target version.
pub async fn set_k3s_version<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    version: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET k3s_version = $2, updated_at = now() WHERE id = $1",
        id as ClusterId,
        version
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets the state of Kubeify's installs (Traefik, MetalLB).
pub async fn set_addons_state<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    state: &str,
    message: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET addons_state = $2, addons_message = $3, updated_at = now() WHERE id = $1",
        id as ClusterId,
        state,
        message
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Cluster settings that may change after creation.
#[derive(Debug)]
pub struct ClusterSettings<'a> {
    /// Load balancer.
    pub load_balancer: &'a str,
    /// MetalLB ranges.
    pub metallb_addresses: &'a Value,
    /// Longhorn state.
    pub longhorn: &'a str,
    /// Default StorageClass.
    pub default_storage_class: Option<&'a str>,
}

/// Updates the settings.
pub async fn set_settings<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    s: &ClusterSettings<'_>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET load_balancer = $2, metallb_addresses = $3, longhorn = $4,
            default_storage_class = $5, updated_at = now()
         WHERE id = $1",
        id as ClusterId,
        s.load_balancer,
        s.metallb_addresses,
        s.longhorn,
        s.default_storage_class
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Sets the Longhorn state.
pub async fn set_longhorn<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterId,
    state: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE clusters SET longhorn = $2, updated_at = now() WHERE id = $1",
        id as ClusterId,
        state
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Soft-deletes a cluster and forgets its credentials.
pub async fn mark_deleted<'e>(e: impl PgExecutor<'e>, id: ClusterId) -> Result<(), DbError> {
    // The nodes' registry credentials are revoked and the cluster's routed
    // TLS names forgotten in the same statement.
    sqlx::query!(
        "WITH creds AS (DELETE FROM cluster_registry_credentials WHERE cluster_id = $1),
              hosts AS (DELETE FROM tls_cluster_routed_hosts WHERE cluster_id = $1),
              purges AS (DELETE FROM k8s_purges WHERE cluster_id = $1)
         UPDATE clusters SET deleted_at = now(), kubeconfig = NULL, server_token = NULL,
            agent_token = NULL, credentials_revision = credentials_revision + 1,
            status = 'deleting', updated_at = now()
         WHERE id = $1",
        id as ClusterId
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ nodes

/// A node record.
#[derive(Debug, Clone)]
pub struct ClusterNode {
    /// ID.
    pub id: ClusterNodeId,
    /// Cluster.
    pub cluster_id: ClusterId,
    /// Kubeify server (provisioned clusters).
    pub server_id: Option<ServerId>,
    /// Kubernetes node name.
    pub name: String,
    /// `server` or `agent`.
    pub role: String,
    /// Kubeify lifecycle state.
    pub state: String,
    /// Detail.
    pub state_message: String,
    /// Runs ServiceLB pods.
    pub ingress: bool,
    /// Cordoned.
    pub unschedulable: bool,
    /// Kubelet version.
    pub kubelet_version: Option<String>,
    /// Internal IP.
    pub internal_ip: Option<String>,
    /// Labels.
    pub labels: Value,
    /// Taints.
    pub taints: Value,
    /// Conditions.
    pub conditions: Value,
    /// Capacity (cpu, memory, pods).
    pub capacity: Value,
    /// Last observation.
    pub observed_at: Option<OffsetDateTime>,
    /// Created.
    pub created_at: OffsetDateTime,
}

macro_rules! node_row {
    ($r:expr) => {
        ClusterNode {
            id: ClusterNodeId::from_uuid($r.id),
            cluster_id: ClusterId::from_uuid($r.cluster_id),
            server_id: $r.server_id.map(ServerId::from_uuid),
            name: $r.name,
            role: $r.role,
            state: $r.state,
            state_message: $r.state_message,
            ingress: $r.ingress,
            unschedulable: $r.unschedulable,
            kubelet_version: $r.kubelet_version,
            internal_ip: $r.internal_ip,
            labels: $r.labels,
            taints: $r.taints,
            conditions: $r.conditions,
            capacity: $r.capacity,
            observed_at: $r.observed_at,
            created_at: $r.created_at,
        }
    };
}

/// Live nodes of a cluster (not removed), servers first, by name.
pub async fn list_nodes<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Vec<ClusterNode>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, cluster_id, server_id, name, role, state, state_message, ingress,
                unschedulable, kubelet_version, internal_ip, labels, taints, conditions,
                capacity, observed_at, created_at
         FROM cluster_nodes WHERE cluster_id = $1 AND state <> 'removed'
         ORDER BY role DESC, name",
        cluster as ClusterId
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| node_row!(r)).collect())
}

/// One node by name (live).
pub async fn get_node<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    name: &str,
) -> Result<Option<ClusterNode>, DbError> {
    let r = sqlx::query!(
        "SELECT id, cluster_id, server_id, name, role, state, state_message, ingress,
                unschedulable, kubelet_version, internal_ip, labels, taints, conditions,
                capacity, observed_at, created_at
         FROM cluster_nodes WHERE cluster_id = $1 AND name = $2 AND state <> 'removed'",
        cluster as ClusterId,
        name
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| node_row!(r)))
}

/// The live node record of a server (in any cluster).
pub async fn node_of_server<'e>(
    e: impl PgExecutor<'e>,
    server: ServerId,
) -> Result<Option<ClusterNode>, DbError> {
    let r = sqlx::query!(
        "SELECT n.id, n.cluster_id, n.server_id, n.name, n.role, n.state, n.state_message,
                n.ingress, n.unschedulable, n.kubelet_version, n.internal_ip, n.labels,
                n.taints, n.conditions, n.capacity, n.observed_at, n.created_at
         FROM cluster_nodes n JOIN clusters c ON c.id = n.cluster_id
         WHERE n.server_id = $1 AND n.state <> 'removed' AND c.deleted_at IS NULL",
        server as ServerId
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| node_row!(r)))
}

/// A new node record.
#[derive(Debug)]
pub struct NewNode<'a> {
    /// Cluster.
    pub cluster_id: ClusterId,
    /// Server.
    pub server_id: Option<ServerId>,
    /// Node name.
    pub name: &'a str,
    /// Role.
    pub role: &'a str,
    /// Initial state.
    pub state: &'a str,
    /// Runs ServiceLB pods.
    pub ingress: bool,
    /// Labels.
    pub labels: &'a Value,
    /// Taints.
    pub taints: &'a Value,
}

/// Inserts a node record.
pub async fn insert_node(
    conn: &mut PgConnection,
    n: &NewNode<'_>,
) -> Result<ClusterNodeId, DbError> {
    let id = ClusterNodeId::generate();
    sqlx::query!(
        "INSERT INTO cluster_nodes (id, cluster_id, server_id, name, role, state, ingress, labels, taints)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        id as ClusterNodeId,
        n.cluster_id as ClusterId,
        n.server_id.map(|s| s.as_uuid()),
        n.name,
        n.role,
        n.state,
        n.ingress,
        n.labels,
        n.taints,
    )
    .execute(conn)
    .await?;
    Ok(id)
}

/// Sets a node's lifecycle state.
pub async fn set_node_state<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterNodeId,
    state: &str,
    message: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_nodes SET state = $2, state_message = $3, updated_at = now() WHERE id = $1",
        id as ClusterNodeId,
        state,
        message
    )
    .execute(e)
    .await?;
    Ok(())
}

/// What the API server says about a node.
#[derive(Debug)]
pub struct ObservedNode<'a> {
    /// Node name.
    pub name: &'a str,
    /// Role (from the control-plane label).
    pub role: &'a str,
    /// Cordoned.
    pub unschedulable: bool,
    /// Kubelet version.
    pub kubelet_version: Option<&'a str>,
    /// Internal IP.
    pub internal_ip: Option<&'a str>,
    /// Labels.
    pub labels: &'a Value,
    /// Taints.
    pub taints: &'a Value,
    /// Conditions.
    pub conditions: &'a Value,
    /// Capacity.
    pub capacity: &'a Value,
}

/// Records an observation: updates the live record of that name, or (for
/// imported clusters, `insert_missing`) creates an `active` one.
pub async fn observe_node(
    conn: &mut PgConnection,
    cluster: ClusterId,
    o: &ObservedNode<'_>,
    insert_missing: bool,
) -> Result<(), DbError> {
    let updated = sqlx::query!(
        "UPDATE cluster_nodes SET unschedulable = $3, kubelet_version = $4, internal_ip = $5,
            labels = $6, taints = $7, conditions = $8, capacity = $9, observed_at = now(),
            updated_at = now()
         WHERE cluster_id = $1 AND name = $2 AND state <> 'removed'",
        cluster as ClusterId,
        o.name,
        o.unschedulable,
        o.kubelet_version,
        o.internal_ip,
        o.labels,
        o.taints,
        o.conditions,
        o.capacity,
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if updated == 0 && insert_missing {
        sqlx::query!(
            "INSERT INTO cluster_nodes (id, cluster_id, name, role, state, unschedulable,
                kubelet_version, internal_ip, labels, taints, conditions, capacity, observed_at)
             VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, $8, $9, $10, $11, now())",
            ClusterNodeId::generate() as ClusterNodeId,
            cluster as ClusterId,
            o.name,
            o.role,
            o.unschedulable,
            o.kubelet_version,
            o.internal_ip,
            o.labels,
            o.taints,
            o.conditions,
            o.capacity,
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Imported clusters: marks records of nodes the API no longer lists as
/// removed.
pub async fn remove_unlisted_nodes<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    present: &[String],
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        "UPDATE cluster_nodes SET state = 'removed', updated_at = now()
         WHERE cluster_id = $1 AND state <> 'removed' AND server_id IS NULL
           AND NOT (name = ANY($2))",
        cluster as ClusterId,
        present
    )
    .execute(e)
    .await?
    .rows_affected())
}

/// Sets whether a node runs ServiceLB pods.
pub async fn set_node_ingress<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterNodeId,
    ingress: bool,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_nodes SET ingress = $2, updated_at = now() WHERE id = $1",
        id as ClusterNodeId,
        ingress
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Marks every node of a cluster removed.
pub async fn remove_all_nodes<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_nodes SET state = 'removed', updated_at = now()
         WHERE cluster_id = $1 AND state <> 'removed'",
        cluster as ClusterId
    )
    .execute(e)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- operations

/// An operation.
#[derive(Debug, Clone)]
pub struct Operation {
    /// ID.
    pub id: ClusterOperationId,
    /// Cluster.
    pub cluster_id: ClusterId,
    /// Kind.
    pub kind: String,
    /// State.
    pub state: String,
    /// Request and plan.
    pub request: Value,
    /// Step log.
    pub steps: Value,
    /// Error.
    pub error: Option<String>,
    /// Job.
    pub job_id: Option<uuid::Uuid>,
    /// Who asked.
    pub requested_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Started.
    pub started_at: Option<OffsetDateTime>,
    /// Finished.
    pub finished_at: Option<OffsetDateTime>,
}

macro_rules! op_row {
    ($r:expr) => {
        Operation {
            id: ClusterOperationId::from_uuid($r.id),
            cluster_id: ClusterId::from_uuid($r.cluster_id),
            kind: $r.kind,
            state: $r.state,
            request: $r.request,
            steps: $r.steps,
            error: $r.error,
            job_id: $r.job_id,
            requested_by: $r.requested_by.map(UserId::from_uuid),
            created_at: $r.created_at,
            started_at: $r.started_at,
            finished_at: $r.finished_at,
        }
    };
}

/// Inserts a queued operation. Fails with a unique violation while
/// another operation of the cluster is queued or running.
pub async fn insert_operation(
    conn: &mut PgConnection,
    id: ClusterOperationId,
    cluster: ClusterId,
    kind: &str,
    request: &Value,
    requested_by: Option<UserId>,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO cluster_operations (id, cluster_id, kind, request, requested_by)
         VALUES ($1, $2, $3, $4, $5)",
        id as ClusterOperationId,
        cluster as ClusterId,
        kind,
        request,
        requested_by.map(|u| u.as_uuid()),
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Links the job running an operation.
pub async fn set_operation_job<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterOperationId,
    job: uuid::Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_operations SET job_id = $2 WHERE id = $1",
        id as ClusterOperationId,
        job
    )
    .execute(e)
    .await?;
    Ok(())
}

/// One operation.
pub async fn get_operation<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterOperationId,
) -> Result<Option<Operation>, DbError> {
    let r = sqlx::query!(
        "SELECT id, cluster_id, kind, state, request, steps, error, job_id, requested_by,
                created_at, started_at, finished_at
         FROM cluster_operations WHERE id = $1",
        id as ClusterOperationId
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| op_row!(r)))
}

/// Recent operations of a cluster, newest first.
pub async fn list_operations<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    limit: i64,
) -> Result<Vec<Operation>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, cluster_id, kind, state, request, steps, error, job_id, requested_by,
                created_at, started_at, finished_at
         FROM cluster_operations WHERE cluster_id = $1 ORDER BY created_at DESC LIMIT $2",
        cluster as ClusterId,
        limit
    )
    .fetch_all(e)
    .await?;
    Ok(rows.into_iter().map(|r| op_row!(r)).collect())
}

/// The queued or running operation of a cluster.
pub async fn active_operation<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Option<Operation>, DbError> {
    let r = sqlx::query!(
        "SELECT id, cluster_id, kind, state, request, steps, error, job_id, requested_by,
                created_at, started_at, finished_at
         FROM cluster_operations WHERE cluster_id = $1 AND state IN ('queued', 'running')",
        cluster as ClusterId
    )
    .fetch_optional(e)
    .await?;
    Ok(r.map(|r| op_row!(r)))
}

/// Marks an operation running (idempotent across job retries).
pub async fn start_operation<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterOperationId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_operations SET state = 'running', started_at = COALESCE(started_at, now())
         WHERE id = $1 AND state IN ('queued', 'running')",
        id as ClusterOperationId
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Appends a step to the log (at most 500 kept).
pub async fn append_step<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterOperationId,
    step: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_operations
         SET steps = CASE WHEN jsonb_array_length(steps) >= 500 THEN steps
                          ELSE steps || jsonb_build_array($2::jsonb) END
         WHERE id = $1",
        id as ClusterOperationId,
        step
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Finishes an operation (`succeeded`, `failed`, `cancelled`).
pub async fn finish_operation<'e>(
    e: impl PgExecutor<'e>,
    id: ClusterOperationId,
    state: &str,
    error: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cluster_operations SET state = $2, error = $3, finished_at = now()
         WHERE id = $1 AND state IN ('queued', 'running')",
        id as ClusterOperationId,
        state,
        error
    )
    .execute(e)
    .await?;
    Ok(())
}

// ----------------------------------------------------------------- events

/// A cluster event.
#[derive(Debug, Clone)]
pub struct ClusterEvent {
    /// ID.
    pub id: i64,
    /// Node, if about one.
    pub node: Option<String>,
    /// `info`, `warning`, `error`.
    pub level: String,
    /// Message.
    pub message: String,
    /// When.
    pub at: OffsetDateTime,
}

/// Records an event.
pub async fn insert_event<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    node: Option<&str>,
    level: &str,
    message: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO cluster_events (cluster_id, node, level, message) VALUES ($1, $2, $3, $4)",
        cluster as ClusterId,
        node,
        level,
        message
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Whether the cluster has a warning event with exactly `message` from
/// the last day (a periodic report records it once a day).
pub async fn recent_warning<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    message: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM cluster_events
                          WHERE cluster_id = $1 AND level = 'warning' AND message = $2
                            AND at > now() - interval '1 day') AS "found!""#,
        cluster as ClusterId,
        message,
    )
    .fetch_one(e)
    .await?)
}

/// Recent events, newest first.
pub async fn list_events<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    limit: i64,
) -> Result<Vec<ClusterEvent>, DbError> {
    Ok(sqlx::query_as!(
        ClusterEvent,
        "SELECT id, node, level, message, at FROM cluster_events
         WHERE cluster_id = $1 ORDER BY at DESC, id DESC LIMIT $2",
        cluster as ClusterId,
        limit
    )
    .fetch_all(e)
    .await?)
}

/// Deletes events older than `before`.
pub async fn prune_events<'e>(
    e: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<u64, DbError> {
    Ok(
        sqlx::query!("DELETE FROM cluster_events WHERE at < $1", before)
            .execute(e)
            .await?
            .rows_affected(),
    )
}

// ------------------------------------------------ environment ↔ cluster

/// The cluster binding of an environment: `(cluster, namespace)`, `None`
/// in Docker mode.
pub async fn environment_cluster<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<Option<(ClusterId, String)>, DbError> {
    let r = sqlx::query!(
        "SELECT cluster_id, cluster_namespace FROM environments WHERE id = $1",
        env as EnvironmentId
    )
    .fetch_optional(e)
    .await?;
    Ok(r.and_then(|r| {
        r.cluster_id
            .zip(r.cluster_namespace)
            .map(|(c, ns)| (ClusterId::from_uuid(c), ns))
    }))
}

/// Whether an environment (live or soft-deleted) other than `env` holds
/// `namespace` on `cluster`.
pub async fn namespace_taken<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
    namespace: &str,
    env: EnvironmentId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM environments
                          WHERE cluster_id = $1 AND cluster_namespace = $2 AND id <> $3)
           AS "taken!""#,
        cluster as ClusterId,
        namespace,
        env as EnvironmentId
    )
    .fetch_one(e)
    .await?)
}

/// Binds an environment to a cluster (or back to Docker mode with `None`).
pub async fn set_environment_cluster<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
    binding: Option<(ClusterId, &str)>,
) -> Result<(), DbError> {
    let (cluster, ns) = match binding {
        Some((c, ns)) => (Some(c.as_uuid()), Some(ns)),
        None => (None, None),
    };
    sqlx::query!(
        "UPDATE environments SET cluster_id = $2, cluster_namespace = $3, updated_at = now()
         WHERE id = $1",
        env as EnvironmentId,
        cluster,
        ns
    )
    .execute(e)
    .await?;
    Ok(())
}

/// Live resources of an environment (any kind).
pub async fn environment_resource_count<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT count(*) FROM resources WHERE environment_id = $1 AND deleted_at IS NULL",
        env as EnvironmentId
    )
    .fetch_one(e)
    .await?
    .unwrap_or(0))
}

/// Deleted resources of an environment still in their recovery window
/// (restorable; their workload row and the environment's namespace stay
/// until they are purged).
pub async fn environment_deleted_resource_count<'e>(
    e: impl PgExecutor<'e>,
    env: EnvironmentId,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT count(*) FROM resources WHERE environment_id = $1 AND deleted_at IS NOT NULL",
        env as EnvironmentId
    )
    .fetch_one(e)
    .await?
    .unwrap_or(0))
}

/// Live environments bound to a cluster.
pub async fn environments_on_cluster<'e>(
    e: impl PgExecutor<'e>,
    cluster: ClusterId,
) -> Result<Vec<(EnvironmentId, String)>, DbError> {
    let rows = sqlx::query!(
        "SELECT id, cluster_namespace FROM environments
         WHERE cluster_id = $1 AND deleted_at IS NULL ORDER BY id",
        cluster as ClusterId
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                EnvironmentId::from_uuid(r.id),
                r.cluster_namespace.unwrap_or_default(),
            )
        })
        .collect())
}
