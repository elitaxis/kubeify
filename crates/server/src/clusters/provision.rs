//! Provisioning k3s on servers: the first server (cluster-init, embedded
//! etcd), Kubeify's own service account, joining servers and agents,
//! removing nodes, uninstalling.
//!
//! - **Tokens**: the cluster has a server token (joins control-plane
//!   nodes) and an agent token (joins workers only), random, encrypted
//!   with the instance data key. Joining nodes get the secure form
//!   (`K10<CA hash>::server:<secret>` / `::node:<secret>`), so they verify
//!   the cluster CA before trusting it. Tokens travel only inside sealed
//!   agent commands and land in 0600 files on the node.
//! - **Credentials**: the first server returns k3s's admin kubeconfig sealed
//!   to a one-time X25519 key held in this job's memory. Kubeify uses it
//!   once to create its own service account (`kubeify-system/
//!   kubeify-control-plane`, bound to the `kubeify-control-plane`
//!   ClusterRole: [`control_plane_cluster_role`]), requests a short-lived
//!   token for it (TokenRequest, [`TOKEN_LIFETIME`]; no token Secret in the
//!   cluster), stores a kubeconfig for that token (encrypted) and forgets
//!   the admin one. The clusters leader renews the token with itself before
//!   it expires ([`rotate_credential`]).
//! - **Network**: every node binds the API server, kubelet, etcd and flannel
//!   to its mesh address (asked from the agent at install time).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Namespace, Secret, ServiceAccount};
use k8s_openapi::api::rbac::v1::ClusterRoleBinding;
use kube::api::{Api, Patch, PatchParams};
use kubeify_core::cluster::k3s::{self, Arch, NodeConfig, RegistryConfig};
use kubeify_core::cluster::{self as core_cluster, ClusterId, LoadBalancer, NodeRole};
use kubeify_core::{SecretString, ServerId};
use kubeify_db::clusters::{self as db, ClusterNode};
use kubeify_db::servers as servers_db;
use kubeify_proto::agent::v1 as pb;
use serde_json::json;
use zeroize::Zeroizing;

use super::{NodeSpec, OpError, Run, addons, nodes};
use crate::agents::AgentHub;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::kube_access;
use crate::secrets::SecretContext;

/// Name of Kubeify's service account in every cluster it provisions.
pub const SERVICE_ACCOUNT: &str = "kubeify-control-plane";
/// How long one node install may take (download, start, join).
pub const INSTALL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long a node may take to report Ready after its install.
pub const READY_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Default drain timeout of node removals and upgrades.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Encryption context of the server token.
#[must_use]
pub fn server_token_context(cluster: ClusterId) -> SecretContext {
    SecretContext::instance("cluster.server_token").for_object(cluster)
}

/// Encryption context of the agent token.
#[must_use]
pub fn agent_token_context(cluster: ClusterId) -> SecretContext {
    SecretContext::instance("cluster.agent_token").for_object(cluster)
}

/// A new random token secret (32 bytes, hex).
///
/// # Errors
///
/// Randomness failures.
pub fn new_token() -> Result<SecretString, String> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(b.as_mut()).map_err(|e| e.to_string())?;
    Ok(SecretString::new(hex::encode(b.as_ref())))
}

fn hub(run: &Run) -> Result<&AgentHub, OpError> {
    run.state.agents.as_ref().ok_or_else(|| {
        OpError("Server connections are turned off. Ask a Kubeify admin to enable them.".into())
    })
}

/// The server's mesh interface and address (asked from its agent).
async fn mesh_of(
    hub: &AgentHub,
    server: ServerId,
    name: &str,
) -> Result<(String, IpAddr), OpError> {
    let out = hub
        .run(
            server,
            &AgentCommand::MeshStatus,
            &DispatchOptions {
                deliver_within: Duration::from_secs(30),
                timeout: Some(Duration::from_secs(60)),
                requested_by: "cluster".into(),
                ..DispatchOptions::default()
            },
        )
        .await?;
    let Some(CommandOutput::MeshStatus(m)) = out.output else {
        return Err(OpError(format!(
            "{name} didn’t report its private network status. Details: {}",
            out.error_message.unwrap_or_default()
        )));
    };
    let ip = m
        .overlay_address
        .split('/')
        .next()
        .and_then(|a| a.parse::<IpAddr>().ok());
    match ip {
        Some(ip) if !m.interface.is_empty() => Ok((m.interface.clone(), ip)),
        _ => Err(OpError(format!(
            "{name} has no private address{}. Connect the private network first. The cluster only communicates over that network.",
            if m.error.is_empty() {
                String::new()
            } else {
                format!(" ({})", m.error)
            }
        ))),
    }
}

/// Everything installing one node needs about its cluster.
struct ClusterSecrets {
    server_secret: SecretString,
    agent_secret: SecretString,
}

async fn secrets(run: &Run) -> Result<ClusterSecrets, OpError> {
    let creds = db::credentials(&run.state.pool, run.cluster)
        .await?
        .ok_or_else(|| OpError("the cluster no longer exists".into()))?;
    let (Some(s), Some(a)) = (creds.server_token, creds.agent_token) else {
        return Err(OpError("the cluster has no join tokens".into()));
    };
    Ok(ClusterSecrets {
        server_secret: run
            .state
            .keyring
            .decrypt_str(&server_token_context(run.cluster), &s)
            .await?,
        agent_secret: run
            .state
            .keyring
            .decrypt_str(&agent_token_context(run.cluster), &a)
            .await?,
    })
}

/// How a node joins.
#[derive(Debug, Clone)]
enum Join {
    /// The first server.
    Init,
    /// Through an existing server's API (`https://<mesh>:6443`), pinning the
    /// CA hash.
    Server { url: String, ca_hash: String },
}

/// What an install does on the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A new node (binary, configuration, tokens, unit).
    Install,
    /// Replace the binary; configuration and data stay.
    Upgrade,
    /// Only the registry configuration and the HTTP-01 relay settings.
    Reconfigure,
    /// [`Mode::Reconfigure`] on a server that also hands over the admin
    /// kubeconfig (sealed, as at install): a legacy cluster's move to
    /// short-lived tokens.
    ReconfigureWithAdmin,
}

impl Mode {
    fn reconfigure(self) -> bool {
        matches!(self, Self::Reconfigure | Self::ReconfigureWithAdmin)
    }
}

/// One node install's result.
struct Installed {
    out: pb::K3sInstalled,
    /// Admin kubeconfig (first server only).
    admin_kubeconfig: Option<Zeroizing<String>>,
}

#[allow(clippy::too_many_lines)]
async fn install_node(
    run: &Run,
    cluster: &db::Cluster,
    node: &ClusterNode,
    secrets: &ClusterSecrets,
    join: &Join,
    version: &str,
    mode: Mode,
) -> Result<Installed, OpError> {
    let hub = hub(run)?;
    let server_id = node
        .server_id
        .ok_or_else(|| OpError(format!("{} is not a Kubeify server", node.name)))?;
    let server = servers_db::get_server(&run.state.pool, server_id)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| OpError(format!("server of {} was removed", node.name)))?;
    let arch = Arch::parse(&server.arch).ok_or_else(|| {
        OpError(format!(
            "{} runs on {}, which k3s does not support",
            server.name, server.arch
        ))
    })?;
    let release = k3s::release(version)
        .ok_or_else(|| OpError(format!("k3s {version} is not in the catalogue")))?;
    let role = NodeRole::parse(&node.role).unwrap_or(NodeRole::Agent);
    let (iface, ip) = mesh_of(hub, server_id, &server.name).await?;
    let lb = LoadBalancer::parse(&cluster.load_balancer).unwrap_or(LoadBalancer::Servicelb);
    let mut labels: BTreeMap<String, String> =
        serde_json::from_value(node.labels.clone()).unwrap_or_default();
    labels.insert(core_cluster::SERVER_ID_LABEL.into(), server_id.to_string());
    if lb == LoadBalancer::Servicelb {
        // Explicit on every node: with the label on no node at all, k3s's
        // ServiceLB would answer on every node (a control-plane host's 443
        // belongs to the installer's Traefik).
        labels.insert(
            core_cluster::SERVICELB_LABEL.into(),
            if node.ingress { "true" } else { "false" }.into(),
        );
    }
    let taints: Vec<String> = serde_json::from_value(node.taints.clone()).unwrap_or_default();
    let mut disable = vec!["traefik".to_owned()];
    if lb != LoadBalancer::Servicelb {
        disable.push("servicelb".into());
    }
    let (cluster_init, server_url, server_token, agent_token) = match (join, role) {
        (Join::Init, _) => (
            true,
            None,
            secrets.server_secret.expose().to_owned(),
            secrets.agent_secret.expose().to_owned(),
        ),
        (Join::Server { url, ca_hash }, NodeRole::Server) => (
            false,
            Some(url.clone()),
            k3s::secure_token(ca_hash, "server", secrets.server_secret.expose()),
            secrets.agent_secret.expose().to_owned(),
        ),
        (Join::Server { url, ca_hash }, NodeRole::Agent) => (
            false,
            Some(url.clone()),
            String::new(),
            k3s::secure_token(ca_hash, "node", secrets.agent_secret.expose()),
        ),
    };
    let config = NodeConfig {
        role,
        cluster_init,
        server_url,
        node_name: node.name.clone(),
        node_ip: ip,
        flannel_iface: iface,
        tls_sans: Vec::new(),
        disable,
        cluster_cidr: cluster
            .cluster_cidr
            .clone()
            .unwrap_or_else(|| k3s::DEFAULT_CLUSTER_CIDR.into()),
        service_cidr: cluster
            .service_cidr
            .clone()
            .unwrap_or_else(|| k3s::DEFAULT_SERVICE_CIDR.into()),
        labels,
        taints,
    };
    if let Some(p) = k3s::config_problem(&config) {
        return Err(OpError(p));
    }
    let registries = RegistryConfig {
        mirrors: serde_json::from_value(cluster.registry_mirrors.clone()).unwrap_or_default(),
        ..RegistryConfig::default()
    };
    // Kubeify's managed registry (built images): the internal CA and the
    // cluster's node credential; the HTTP-01 relay's upstreams.
    let node_registry = crate::clusters::registry::node_registry(&run.state, run.cluster)
        .await
        .map_err(|e| {
            OpError(format!(
                "Kubeify couldn’t read the servers’ image registry settings. Details: {e}"
            ))
        })?;
    let (secret, public) = crate::clusters::addons::result_keypair()?;
    let want_kubeconfig = (matches!(join, Join::Init) && mode == Mode::Install)
        || (mode == Mode::ReconfigureWithAdmin && role == NodeRole::Server);
    let (server_token, agent_token) = if mode.reconfigure() {
        // The node keeps its tokens.
        (String::new(), String::new())
    } else {
        (server_token, agent_token)
    };
    let cmd = pb::K3sInstall {
        version: release.version.to_owned(),
        sha256: release.sha256(arch).to_owned(),
        download_url: release.url(&run.state.config.clusters_download_base(), arch),
        node_config: serde_json::to_vec(&config)?,
        server_token,
        agent_token,
        registries: serde_json::to_vec(&registries)?,
        registry_cas: node_registry.cas,
        registry_auths: node_registry.auths,
        acme_upstreams: node_registry.acme_upstreams,
        public_ports: node_registry.public_ports,
        result_public_key: if want_kubeconfig {
            public.to_vec()
        } else {
            Vec::new()
        },
        want_kubeconfig,
        upgrade: mode == Mode::Upgrade,
        reconfigure: mode.reconfigure(),
        ready_timeout: Some(crate::agents::commands::proto_duration(READY_TIMEOUT)),
    };
    let out = hub
        .run(
            server_id,
            &AgentCommand::K3sInstall(Box::new(cmd)),
            &DispatchOptions {
                deliver_within: Duration::from_secs(60),
                timeout: Some(INSTALL_TIMEOUT),
                idempotency_key: None,
                requested_by: format!("cluster_operation:{}", run.op),
            },
        )
        .await?;
    let installed = match out.output {
        Some(CommandOutput::K3sInstalled(i)) if out.error_code.is_none() => *i,
        _ => {
            return Err(OpError(format!(
                "installing k3s on {} failed: {}",
                node.name,
                out.error_message
                    .unwrap_or_else(|| format!("{:?}", out.state))
            )));
        }
    };
    let admin_kubeconfig = if want_kubeconfig {
        let plain =
            crate::clusters::addons::open_sealed(&secret, &public, &installed.sealed_kubeconfig)
                .map_err(OpError)?;
        Some(Zeroizing::new(String::from_utf8(plain.to_vec()).map_err(
            |_| OpError("the admin kubeconfig is not UTF-8".into()),
        )?))
    } else {
        None
    };
    Ok(Installed {
        out: installed,
        admin_kubeconfig,
    })
}

/// The ClusterRole of Kubeify's service account: the kinds it renders
/// into tenant namespaces ([`crate::k8s::render::Kind`]), namespaces,
/// nodes (cordon, labels, removal), pods with their logs, exec, attach,
/// eviction and proxy (terminal, file browser, backups, drains, canary
/// metrics), the cluster edge (EndpointSlices, Traefik's objects), the
/// add-ons (CRDs, Traefik's RBAC, k3s HelmCharts, MetalLB pools), the
/// RBAC of backup runners, and read access to storage and priority
/// classes, events and metrics.
///
/// Still broad by necessity (documented in `security.md`): Secrets
/// cluster-wide, CRDs, ClusterRoles and k3s HelmCharts (which the Helm
/// controller installs with its own cluster-admin rights), and service
/// account tokens (its own, rotated; the per-run backup accounts'). What
/// it does not have: everything else (`*` on `*`), `escalate`, `bind` and
/// `impersonate` (it can only grant what it holds), node proxy,
/// certificates and admission webhooks.
#[must_use]
pub fn control_plane_cluster_role() -> serde_json::Value {
    let all = [
        "get",
        "list",
        "watch",
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
    ];
    let read = ["get", "list", "watch"];
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": { "name": SERVICE_ACCOUNT,
                      "labels": { core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE } },
        "rules": [
            { "apiGroups": [""], "resources": [
                "namespaces", "pods", "services", "configmaps", "secrets", "serviceaccounts",
                "persistentvolumeclaims", "resourcequotas", "limitranges", "endpoints"
              ], "verbs": all },
            { "apiGroups": [""], "resources": ["nodes"],
              "verbs": ["get", "list", "watch", "patch", "update", "delete"] },
            { "apiGroups": [""], "resources": ["pods/log", "pods/proxy"], "verbs": ["get"] },
            { "apiGroups": [""], "resources": ["pods/exec", "pods/attach"], "verbs": ["get", "create"] },
            { "apiGroups": [""], "resources": ["pods/eviction"], "verbs": ["create"] },
            // Short-lived tokens: Kubeify's own (rotation) and the per-run
            // backup accounts' (Phase 7 grants).
            { "apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"] },
            { "apiGroups": [""], "resources": ["persistentvolumes", "events"], "verbs": read },
            { "apiGroups": ["apps"], "resources": ["deployments", "statefulsets"], "verbs": all },
            { "apiGroups": ["apps"], "resources": ["deployments/scale", "statefulsets/scale"],
              "verbs": ["get", "update", "patch"] },
            { "apiGroups": ["apps"], "resources": ["replicasets", "daemonsets", "controllerrevisions"],
              "verbs": read },
            { "apiGroups": ["batch"], "resources": ["jobs", "cronjobs"], "verbs": all },
            { "apiGroups": ["policy"], "resources": ["poddisruptionbudgets"], "verbs": all },
            { "apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"], "verbs": all },
            { "apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": all },
            { "apiGroups": ["networking.k8s.io"], "resources": ["ingressclasses"], "verbs": read },
            { "apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": all },
            { "apiGroups": ["traefik.io"], "resources": ["*"], "verbs": all },
            { "apiGroups": ["rbac.authorization.k8s.io"],
              "resources": ["roles", "rolebindings", "clusterroles", "clusterrolebindings"], "verbs": all },
            { "apiGroups": ["apiextensions.k8s.io"], "resources": ["customresourcedefinitions"], "verbs": all },
            { "apiGroups": ["helm.cattle.io"], "resources": ["helmcharts", "helmchartconfigs"], "verbs": all },
            { "apiGroups": ["metallb.io"], "resources": ["ipaddresspools", "l2advertisements"], "verbs": all },
            { "apiGroups": ["storage.k8s.io"], "resources": ["storageclasses"],
              "verbs": ["get", "list", "watch", "patch", "update"] },
            { "apiGroups": ["scheduling.k8s.io"], "resources": ["priorityclasses"], "verbs": read },
            { "apiGroups": ["metrics.k8s.io"], "resources": ["pods", "nodes"], "verbs": read },
            { "apiGroups": ["authorization.k8s.io"],
              "resources": ["selfsubjectaccessreviews", "subjectaccessreviews"], "verbs": ["create"] }
        ]
    })
}

/// Lifetime Kubeify asks for its own token (the API server may shorten
/// it; the expiry it grants is recorded).
pub const TOKEN_LIFETIME: Duration = Duration::from_secs(90 * 86_400);
/// The clusters leader mints a new token when less than this is left.
pub const TOKEN_RENEW_BEFORE: Duration = Duration::from_secs(30 * 86_400);
/// The long-lived `service-account-token` Secret of clusters provisioned
/// before TokenRequest credentials (removed by their next reconfigure).
pub const LEGACY_TOKEN_SECRET: &str = "kubeify-control-plane-token";
/// Role (and binding) that lets Kubeify's service account request tokens
/// for itself only.
pub const SELF_TOKEN_ROLE: &str = "kubeify-control-plane-token";

/// Kubeify's identity in a cluster, applied with the admin credentials:
/// the `kubeify-system` namespace, the service account, the scoped
/// [`control_plane_cluster_role`] and its binding (`scoped`: false keeps
/// a legacy cluster's binding, see `decisions.md`), and a Role allowing the
/// account to request tokens for itself only (rotation). No
/// `service-account-token` Secret exists afterwards: the ingress
/// controller reads Secrets cluster-wide, and a long-lived admin token
/// must not be among them.
///
/// # Errors
///
/// API errors.
pub async fn install_identity(admin: &kube::Client, scoped: bool) -> Result<(), OpError> {
    let pp = PatchParams::apply(core_cluster::FIELD_MANAGER).force();
    let labels = json!({ core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE });
    let ns: Api<Namespace> = Api::all(admin.clone());
    ns.patch(
        core_cluster::SYSTEM_NAMESPACE,
        &pp,
        &Patch::Apply(json!({
            "apiVersion": "v1", "kind": "Namespace",
            "metadata": { "name": core_cluster::SYSTEM_NAMESPACE,
                          "labels": { core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE,
                                      "pod-security.kubernetes.io/enforce": "privileged" } }
        })),
    )
    .await?;
    let sa: Api<ServiceAccount> = Api::namespaced(admin.clone(), core_cluster::SYSTEM_NAMESPACE);
    sa.patch(
        SERVICE_ACCOUNT,
        &pp,
        &Patch::Apply(json!({
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": { "name": SERVICE_ACCOUNT, "namespace": core_cluster::SYSTEM_NAMESPACE,
                          "labels": labels }
        })),
    )
    .await?;
    if scoped {
        let cr: Api<k8s_openapi::api::rbac::v1::ClusterRole> = Api::all(admin.clone());
        cr.patch(
            SERVICE_ACCOUNT,
            &pp,
            &Patch::Apply(control_plane_cluster_role()),
        )
        .await?;
        let crb: Api<ClusterRoleBinding> = Api::all(admin.clone());
        crb.patch(
            SERVICE_ACCOUNT,
            &pp,
            &Patch::Apply(json!({
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                "metadata": { "name": SERVICE_ACCOUNT, "labels": labels },
                "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": SERVICE_ACCOUNT },
                "subjects": [{ "kind": "ServiceAccount", "name": SERVICE_ACCOUNT, "namespace": core_cluster::SYSTEM_NAMESPACE }]
            })),
        )
        .await?;
    }
    let roles: Api<k8s_openapi::api::rbac::v1::Role> =
        Api::namespaced(admin.clone(), core_cluster::SYSTEM_NAMESPACE);
    roles
        .patch(SELF_TOKEN_ROLE, &pp, &Patch::Apply(self_token_role()))
        .await?;
    let bindings: Api<k8s_openapi::api::rbac::v1::RoleBinding> =
        Api::namespaced(admin.clone(), core_cluster::SYSTEM_NAMESPACE);
    bindings
        .patch(
            SELF_TOKEN_ROLE,
            &pp,
            &Patch::Apply(json!({
                "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": { "name": SELF_TOKEN_ROLE, "namespace": core_cluster::SYSTEM_NAMESPACE,
                              "labels": labels },
                "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": SELF_TOKEN_ROLE },
                "subjects": [{ "kind": "ServiceAccount", "name": SERVICE_ACCOUNT, "namespace": core_cluster::SYSTEM_NAMESPACE }]
            })),
        )
        .await?;
    Ok(())
}

/// The Role of [`SELF_TOKEN_ROLE`]: `create` on its own
/// `serviceaccounts/token`, nothing else.
#[must_use]
pub fn self_token_role() -> serde_json::Value {
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
        "metadata": { "name": SELF_TOKEN_ROLE, "namespace": core_cluster::SYSTEM_NAMESPACE,
                      "labels": { core_cluster::MANAGED_LABEL: core_cluster::MANAGED_VALUE } },
        "rules": [{ "apiGroups": [""], "resources": ["serviceaccounts/token"],
                    "resourceNames": [SERVICE_ACCOUNT], "verbs": ["create"] }]
    })
}

/// Deletes the legacy long-lived token Secret (if any). Its token stops
/// working with it.
///
/// # Errors
///
/// API errors other than "not found".
pub async fn remove_legacy_token(client: &kube::Client) -> Result<bool, OpError> {
    let secrets: Api<Secret> = Api::namespaced(client.clone(), core_cluster::SYSTEM_NAMESPACE);
    match secrets
        .delete(LEGACY_TOKEN_SECRET, &kube::api::DeleteParams::default())
        .await
    {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(e)) if e.code == 404 => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A short-lived token for Kubeify's service account (TokenRequest, no
/// Secret), requested with `client` (the admin credentials, or the account
/// itself when rotating). Returns the token and its expiry.
///
/// # Errors
///
/// API errors, or no token in the answer.
pub async fn mint_token(
    client: &kube::Client,
) -> Result<(Zeroizing<String>, time::OffsetDateTime), OpError> {
    use k8s_openapi::api::authentication::v1::{TokenRequest, TokenRequestSpec};
    let sa: Api<ServiceAccount> = Api::namespaced(client.clone(), core_cluster::SYSTEM_NAMESPACE);
    let req = TokenRequest {
        spec: TokenRequestSpec {
            audiences: Vec::new(),
            expiration_seconds: i64::try_from(TOKEN_LIFETIME.as_secs()).ok(),
            bound_object_ref: None,
        },
        ..TokenRequest::default()
    };
    let out = sa
        .create_token_request(SERVICE_ACCOUNT, &kube::api::PostParams::default(), &req)
        .await?;
    let status = out
        .status
        .ok_or_else(|| OpError("the API server returned no token".into()))?;
    if status.token.is_empty() {
        return Err(OpError("the API server returned an empty token".into()));
    }
    let expires =
        time::OffsetDateTime::from_unix_timestamp(status.expiration_timestamp.0.as_second())
            .map_err(|_| OpError("the token's expiry is not a valid time".into()))?;
    Ok((Zeroizing::new(status.token), expires))
}

/// A kubeconfig for Kubeify's token, proven to work, stored encrypted
/// (credentials revision + 1).
async fn store_token(
    state: &crate::state::AppState,
    cluster: ClusterId,
    api_url: &str,
    ca: Option<&str>,
    token: &str,
    expires: time::OffsetDateTime,
) -> Result<(), OpError> {
    let policy = kube_access::AddressPolicy::of(&state.config);
    let kubeconfig = Zeroizing::new(kubeify_core::cluster::kubeconfig::normalize(
        "kubeify",
        api_url,
        ca,
        None,
        Some(token),
        None,
    ));
    let (sa_client, _) = kube_access::client_from_kubeconfig(&kubeconfig, None, &policy)
        .await
        .map_err(|e| OpError(format!("Kubeify's service account cannot connect: {e}")))?;
    sa_client.apiserver_version().await?;
    let sealed = state
        .keyring
        .encrypt(
            &kube_access::kubeconfig_context(cluster),
            kubeconfig.as_bytes(),
        )
        .await?;
    db::set_token_kubeconfig(&state.pool, cluster, &sealed, api_url, expires).await?;
    kube_access::invalidate(cluster);
    Ok(())
}

/// Creates Kubeify's identity with the one-time admin kubeconfig, mints a
/// short-lived token for it and stores a kubeconfig for that token.
async fn bootstrap_credentials(
    run: &Run,
    admin_kubeconfig: &str,
    api_url: &str,
) -> Result<(), OpError> {
    let policy = kube_access::AddressPolicy::of(&run.state.config);
    let (client, validated) = kube_access::client_from_kubeconfig(admin_kubeconfig, None, &policy)
        .await
        .map_err(|e| {
            OpError(format!(
                "cannot use the new cluster's admin credentials: {e}"
            ))
        })?;
    let ca = ca_data_of(admin_kubeconfig)?;
    install_identity(&client, true).await?;
    let (token, expires) = mint_token(&client).await?;
    store_token(
        &run.state,
        run.cluster,
        api_url,
        ca.as_deref(),
        &token,
        expires,
    )
    .await?;
    drop(validated);
    Ok(())
}

/// A legacy cluster (long-lived Secret token) moves to TokenRequest
/// credentials with the admin kubeconfig its first server handed over on
/// this reconfigure: the self-token Role, a minted token, the Secret
/// deleted. Its role binding stays (`decisions.md`: no in-place RBAC
/// downgrade).
async fn migrate_credentials(
    run: &Run,
    admin_kubeconfig: &str,
    api_url: &str,
    why: AdminRecovery,
) -> Result<(), OpError> {
    let policy = kube_access::AddressPolicy::of(&run.state.config);
    let (client, validated) = kube_access::client_from_kubeconfig(admin_kubeconfig, None, &policy)
        .await
        .map_err(|e| OpError(format!("cannot use the cluster's admin credentials: {e}")))?;
    let ca = ca_data_of(admin_kubeconfig)?;
    // Clusters bound to the scoped role get its current rules; a legacy
    // `cluster-admin` binding stays as it is.
    let crb: Api<ClusterRoleBinding> = Api::all(client.clone());
    let scoped = crb
        .get_opt(SERVICE_ACCOUNT)
        .await?
        .is_some_and(|b| b.role_ref.kind == "ClusterRole" && b.role_ref.name == SERVICE_ACCOUNT);
    install_identity(&client, scoped).await?;
    let (token, expires) = mint_token(&client).await?;
    store_token(
        &run.state,
        run.cluster,
        api_url,
        ca.as_deref(),
        &token,
        expires,
    )
    .await?;
    let removed = remove_legacy_token(&client).await?;
    drop(validated);
    run.event(
        None,
        "info",
        match (why, removed) {
            (AdminRecovery::Expired, _) => {
                "Kubeify's access token had expired; a new one was issued with a server's \
                 admin credentials"
            }
            (AdminRecovery::Rejected, _) => {
                "The cluster rejected Kubeify's access token; a new one was issued with a \
                 server's admin credentials"
            }
            (AdminRecovery::Legacy, true) => {
                "Kubeify now uses short-lived tokens; the long-lived token Secret was deleted"
            }
            (AdminRecovery::Legacy, false) => "Kubeify now uses short-lived tokens",
        },
    )
    .await;
    Ok(())
}

/// Why a `reconfigure` must (re)issue Kubeify's token with the admin
/// kubeconfig a server hands over (sealed), instead of with the token
/// itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRecovery {
    /// Still on the long-lived token Secret (no expiry recorded).
    Legacy,
    /// The token expired (the control plane was down past its expiry, so
    /// the leader could not renew it).
    Expired,
    /// The API server answers `401` to the token (revoked, or the
    /// service account was recreated).
    Rejected,
}

/// Under this much remaining lifetime the stored token counts as expired
/// (a request started now may outlive it).
pub const TOKEN_EXPIRED_MARGIN: Duration = Duration::from_secs(300);

/// How long the `401` probe of [`admin_recovery`] waits for the API server.
const TOKEN_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Whether a token expiring at `expires` is (about to be) expired at `now`.
#[must_use]
pub fn token_expired(expires: time::OffsetDateTime, now: time::OffsetDateTime) -> bool {
    expires - now <= time::Duration::try_from(TOKEN_EXPIRED_MARGIN).unwrap_or_default()
}

/// Whether the API server rejects `client`'s credentials (`401`). Other
/// failures (unreachable, timeouts, `403`) are not a credential problem.
pub async fn token_rejected(client: &kube::Client) -> bool {
    match tokio::time::timeout(TOKEN_PROBE_TIMEOUT, client.apiserver_version()).await {
        Ok(Err(kube::Error::Api(e))) => e.code == 401,
        _ => false,
    }
}

/// Whether (and why) Kubeify's token must be reissued with a server's
/// admin kubeconfig: no expiry recorded (legacy Secret token), expired, or
/// rejected by the API server (`client` probes it; `None`: no client).
pub async fn admin_recovery(
    expires: Option<time::OffsetDateTime>,
    now: time::OffsetDateTime,
    client: Option<&kube::Client>,
) -> Option<AdminRecovery> {
    let Some(expires) = expires else {
        return Some(AdminRecovery::Legacy);
    };
    if token_expired(expires, now) {
        return Some(AdminRecovery::Expired);
    }
    match client {
        Some(c) if token_rejected(c).await => Some(AdminRecovery::Rejected),
        _ => None,
    }
}

/// Mints a new token with the current one (clusters leader, before it
/// expires) and stores it.
///
/// # Errors
///
/// Access, API and storage failures.
pub async fn rotate_credential(
    state: &crate::state::AppState,
    cluster: &db::Cluster,
) -> Result<(), OpError> {
    let client = kube_access::client(state, cluster.id).await?;
    let creds = db::credentials(&state.pool, cluster.id)
        .await?
        .and_then(|c| c.kubeconfig)
        .ok_or_else(|| OpError("the cluster has no credentials".into()))?;
    let text = state
        .keyring
        .decrypt_str(&kube_access::kubeconfig_context(cluster.id), &creds)
        .await?;
    let ca = ca_data_of(text.expose())?;
    let (token, expires) = mint_token(&client).await?;
    store_token(
        state,
        cluster.id,
        &cluster.api_url,
        ca.as_deref(),
        &token,
        expires,
    )
    .await
}

fn ca_data_of(kubeconfig: &str) -> Result<Option<String>, OpError> {
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(kubeconfig)
        .map_err(|_| OpError("the admin kubeconfig is not valid YAML".into()))?;
    Ok(v.get("clusters")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("cluster"))
        .and_then(|c| c.get("certificate-authority-data"))
        .and_then(serde_yaml_ng::Value::as_str)
        .map(ToOwned::to_owned))
}

async fn load(run: &Run) -> Result<db::Cluster, OpError> {
    db::get_cluster(&run.state.pool, run.cluster)
        .await?
        .filter(|c| c.deleted_at.is_none())
        .ok_or_else(|| OpError("the cluster no longer exists".into()))
}

async fn node_record(run: &Run, server: uuid::Uuid) -> Result<ClusterNode, OpError> {
    db::node_of_server(&run.state.pool, ServerId::from_uuid(server))
        .await?
        .filter(|n| n.cluster_id == run.cluster)
        .ok_or_else(|| OpError(format!("Server {server} isn’t listed in this cluster.")))
}

/// Installs one joining node and waits for it in the API.
async fn join_node(
    run: &Run,
    cluster: &db::Cluster,
    rec: &ClusterNode,
    secrets: &ClusterSecrets,
    version: &str,
    percent: u8,
) -> Result<(), OpError> {
    let (url, ca_hash) = match (&cluster.api_url, &cluster.ca_hash) {
        (u, Some(h)) if !u.is_empty() => (u.clone(), h.clone()),
        _ => {
            return Err(OpError(
                "the cluster has no API address or CA hash yet".into(),
            ));
        }
    };
    db::set_node_state(&run.state.pool, rec.id, "installing", "").await?;
    run.step(
        Some(percent),
        Some(&rec.name),
        &format!("Installing k3s {version} on {} ({})", rec.name, rec.role),
    )
    .await;
    let r = install_node(
        run,
        cluster,
        rec,
        secrets,
        &Join::Server { url, ca_hash },
        version,
        Mode::Install,
    )
    .await;
    if let Err(e) = r {
        db::set_node_state(&run.state.pool, rec.id, "failed", &e.0).await?;
        return Err(e);
    }
    let client = kube_access::client(&run.state, run.cluster).await?;
    run.step(
        None,
        Some(&rec.name),
        &format!("Waiting for {} to be Ready", rec.name),
    )
    .await;
    if let Err(e) =
        nodes::wait_ready(&client, &rec.name, None, READY_TIMEOUT, &run.cancel_token()).await
    {
        db::set_node_state(&run.state.pool, rec.id, "failed", &e).await?;
        return Err(OpError(e));
    }
    db::set_node_state(&run.state.pool, rec.id, "active", "").await?;
    run.event(
        Some(&rec.name),
        "info",
        &format!("{} joined the cluster", rec.name),
    )
    .await;
    Ok(())
}

/// The `provision` operation.
///
/// # Errors
///
/// The first failing step (nodes installed so far stay; re-run to
/// resume, or uninstall).
pub async fn provision(run: &Run, specs: &[NodeSpec]) -> Result<(), OpError> {
    let cluster = load(run).await?;
    let version = cluster
        .k3s_version
        .clone()
        .unwrap_or_else(|| k3s::DEFAULT_VERSION.to_owned());
    let secrets = secrets(run).await?;
    let first_spec = specs
        .iter()
        .find(|s| s.role == NodeRole::Server)
        .ok_or_else(|| OpError("Add a manager to the cluster first.".into()))?;
    let first = node_record(run, first_spec.server_id).await?;
    let total = specs.len().max(1);
    if cluster.ca_hash.is_none() || !cluster.has_credentials {
        db::set_node_state(&run.state.pool, first.id, "installing", "").await?;
        run.step(
            Some(5),
            Some(&first.name),
            &format!(
                "Installing k3s {version} on {} (first cluster manager)",
                first.name
            ),
        )
        .await;
        let installed = match install_node(
            run,
            &cluster,
            &first,
            &secrets,
            &Join::Init,
            &version,
            Mode::Install,
        )
        .await
        {
            Ok(i) => i,
            Err(e) => {
                db::set_node_state(&run.state.pool, first.id, "failed", &e.0).await?;
                return Err(e);
            }
        };
        if !k3s::is_sha256_hex(&installed.out.ca_sha256) {
            return Err(OpError("the first server did not report its CA".into()));
        }
        db::set_ca_hash(&run.state.pool, run.cluster, &installed.out.ca_sha256).await?;
        run.step(
            Some(25),
            Some(&first.name),
            "Creating Kubeify's service account",
        )
        .await;
        let admin = installed
            .admin_kubeconfig
            .ok_or_else(|| OpError("the first server returned no kubeconfig".into()))?;
        bootstrap_credentials(run, &admin, &installed.out.api_url).await?;
        let client = kube_access::client(&run.state, run.cluster).await?;
        nodes::wait_ready(
            &client,
            &first.name,
            None,
            READY_TIMEOUT,
            &run.cancel_token(),
        )
        .await
        .map_err(OpError)?;
        db::set_node_state(&run.state.pool, first.id, "active", "").await?;
        run.event(
            Some(&first.name),
            "info",
            &format!("{} initialised the cluster", first.name),
        )
        .await;
    }
    let cluster = load(run).await?;
    // Other servers first (control plane), then agents.
    let mut rest: Vec<&NodeSpec> = specs
        .iter()
        .filter(|s| s.server_id != first_spec.server_id)
        .collect();
    rest.sort_by_key(|s| s.role);
    for (i, spec) in rest.iter().enumerate() {
        run.check_cancelled()?;
        let rec = node_record(run, spec.server_id).await?;
        if rec.state == "active" {
            continue;
        }
        let percent = u8::try_from(30 + 50 * (i + 1) / total).unwrap_or(80);
        join_node(run, &cluster, &rec, &secrets, &version, percent).await?;
    }
    run.step(Some(85), None, "Installing Kubeify's cluster components")
        .await;
    addons::install(run).await?;
    // Every node got the current registry settings at install.
    if let Ok(r) = crate::clusters::registry::node_registry(&run.state, run.cluster).await {
        kubeify_db::cluster_registry::set_node_config_hash(&run.state.pool, run.cluster, &r.hash)
            .await?;
    }
    db::set_status(&run.state.pool, run.cluster, "ready", "").await?;
    Ok(())
}

/// The `add_nodes` operation.
///
/// # Errors
///
/// The first failing node.
pub async fn add_nodes(run: &Run, specs: &[NodeSpec]) -> Result<(), OpError> {
    let cluster = load(run).await?;
    let version = cluster
        .k3s_version
        .clone()
        .unwrap_or_else(|| k3s::DEFAULT_VERSION.to_owned());
    let secrets = secrets(run).await?;
    let mut sorted: Vec<&NodeSpec> = specs.iter().collect();
    sorted.sort_by_key(|s| s.role);
    let total = sorted.len().max(1);
    for (i, spec) in sorted.iter().enumerate() {
        run.check_cancelled()?;
        let rec = node_record(run, spec.server_id).await?;
        if rec.state == "active" {
            continue;
        }
        let percent = u8::try_from(5 + 85 * i / total).unwrap_or(90);
        join_node(run, &cluster, &rec, &secrets, &version, percent).await?;
    }
    Ok(())
}

async fn uninstall_on(run: &Run, rec: &ClusterNode) -> Result<(), OpError> {
    let Some(server) = rec.server_id else {
        return Ok(());
    };
    let hub = hub(run)?;
    let out = hub
        .run(
            server,
            &AgentCommand::K3sUninstall(Box::new(pb::K3sUninstall { keep_binary: false })),
            &DispatchOptions {
                deliver_within: Duration::from_secs(60),
                timeout: Some(Duration::from_secs(600)),
                idempotency_key: None,
                requested_by: format!("cluster_operation:{}", run.op),
            },
        )
        .await?;
    match out.output {
        Some(CommandOutput::K3sStatus(s)) if out.error_code.is_none() => {
            if s.installed || !s.listening.is_empty() {
                return Err(OpError(format!(
                    "k3s is still present on {} after the uninstall ({})",
                    rec.name,
                    s.listening.join(", ")
                )));
            }
            Ok(())
        }
        _ => Err(OpError(format!(
            "removing k3s from {} failed: {}",
            rec.name,
            out.error_message.unwrap_or_default()
        ))),
    }
}

/// The `remove_node` operation: drain → delete the node → uninstall k3s
/// on its server.
///
/// # Errors
///
/// Refusals (last control-plane node, quorum) and step failures.
pub async fn remove_node(run: &Run, name: &str, force: bool) -> Result<(), OpError> {
    let rec = db::get_node(&run.state.pool, run.cluster, name)
        .await?
        .ok_or_else(|| OpError(format!("Kubeify couldn’t find server {name}.")))?;
    let all = db::list_nodes(&run.state.pool, run.cluster).await?;
    if rec.role == "server" {
        let servers = all.iter().filter(|n| n.role == "server").count();
        kubeify_core::cluster::plan::check_control_plane_size(servers.saturating_sub(1))
            .map_err(|e| OpError(format!("removing {name} is refused: {e}")))?;
    }
    db::set_node_state(&run.state.pool, rec.id, "removing", "").await?;
    if let Ok(client) = kube_access::client(&run.state, run.cluster).await {
        if rec.state == "active" || rec.state == "failed" {
            run.step(Some(10), Some(name), &format!("Moving apps off {name}"))
                .await;
            let cancel = run.cancel_token();
            if let Err(e) =
                nodes::drain(&client, name, force, DRAIN_TIMEOUT, &cancel, &|_| {}).await
            {
                db::set_node_state(&run.state.pool, rec.id, "active", &e).await?;
                return Err(OpError(format!(
                    "Kubeify couldn’t move apps off {name}. Details: {e}"
                )));
            }
        }
        run.step(Some(40), Some(name), &format!("Removing server {name}"))
            .await;
        nodes::delete_node(&client, name).await?;
    }
    run.step(Some(60), Some(name), &format!("Removing k3s from {name}"))
        .await;
    uninstall_on(run, &rec).await?;
    db::set_node_state(&run.state.pool, rec.id, "removed", "").await?;
    run.event(Some(name), "info", &format!("{name} left the cluster"))
        .await;
    Ok(())
}

/// The `uninstall` operation: k3s leaves every server (agents first), the
/// cluster is forgotten (credentials deleted, environments must have been
/// unbound).
///
/// # Errors
///
/// The first server that could not be cleaned (the operation can be run
/// again).
pub async fn uninstall(run: &Run) -> Result<(), OpError> {
    db::set_status(&run.state.pool, run.cluster, "deleting", "").await?;
    let mut nodes = db::list_nodes(&run.state.pool, run.cluster).await?;
    nodes.sort_by_key(|n| n.role != "agent");
    let total = nodes.len().max(1);
    for (i, n) in nodes.iter().enumerate() {
        run.check_cancelled()?;
        let percent = u8::try_from(5 + 85 * i / total).unwrap_or(90);
        run.step(
            Some(percent),
            Some(&n.name),
            &format!("Removing k3s from {}", n.name),
        )
        .await;
        if n.server_id.is_some() {
            uninstall_on(run, n).await?;
        }
        db::set_node_state(&run.state.pool, n.id, "removed", "").await?;
    }
    db::remove_all_nodes(&run.state.pool, run.cluster).await?;
    db::mark_deleted(&run.state.pool, run.cluster).await?;
    kube_access::invalidate(run.cluster);
    Ok(())
}

/// Re-installs a node's binary for an upgrade or a rollback (keeps its
/// configuration).
///
/// # Errors
///
/// The install's failure.
pub async fn reinstall_binary(
    run: &Run,
    cluster: &db::Cluster,
    rec: &ClusterNode,
    version: &str,
) -> Result<pb::K3sInstalled, OpError> {
    let secrets = secrets(run).await?;
    let join = match (&cluster.api_url, &cluster.ca_hash) {
        (u, Some(h)) if !u.is_empty() => Join::Server {
            url: u.clone(),
            ca_hash: h.clone(),
        },
        _ => return Err(OpError("the cluster has no API address or CA hash".into())),
    };
    install_node(run, cluster, rec, &secrets, &join, version, Mode::Upgrade)
        .await
        .map(|i| i.out)
}

/// The `reconfigure` operation: every active node gets the current
/// registry configuration (node credential, CA) and HTTP-01 relay
/// settings, workers first, one node at a time (k3s restarts on a node
/// whose files changed; its pods keep running). Then the previous node
/// credential expires.
///
/// # Errors
///
/// The first node that failed (the previous credential stays valid; the
/// leader tries again later).
pub async fn reconfigure(run: &Run) -> Result<(), OpError> {
    let cluster = load(run).await?;
    if cluster.kind != "k3s" {
        return Ok(());
    }
    let desired = crate::clusters::registry::node_registry(&run.state, run.cluster)
        .await
        .map_err(|e| OpError(e.to_string()))?;
    let version = cluster
        .k3s_version
        .clone()
        .unwrap_or_else(|| k3s::DEFAULT_VERSION.to_owned());
    let secrets = secrets(run).await?;
    let join = match (&cluster.api_url, &cluster.ca_hash) {
        (u, Some(h)) if !u.is_empty() => Join::Server {
            url: u.clone(),
            ca_hash: h.clone(),
        },
        _ => return Err(OpError("the cluster has no API address or CA hash".into())),
    };
    let mut nodes: Vec<ClusterNode> = db::list_nodes(&run.state.pool, run.cluster)
        .await?
        .into_iter()
        .filter(|n| n.state == "active" && n.server_id.is_some())
        .collect();
    nodes.sort_by(|a, b| (a.role != "agent", &a.name).cmp(&(b.role != "agent", &b.name)));
    let total = nodes.len().max(1);
    // A cluster still on the long-lived token Secret moves to short-lived
    // tokens with the admin kubeconfig of its first server (once); an
    // expired or rejected token is reissued the same way (the control
    // plane was down past its expiry: renewing needs a valid token).
    let client = kube_access::client(&run.state, run.cluster).await.ok();
    let mut migrate = admin_recovery(
        cluster.credential_expires_at,
        time::OffsetDateTime::now_utc(),
        client.as_ref(),
    )
    .await;
    if migrate.is_some()
        && let Some(first) = nodes.iter().position(|n| n.role == "server")
    {
        // That server goes first: the readiness waits after the other
        // nodes' restarts need a working token.
        let server = nodes.remove(first);
        nodes.insert(0, server);
    }
    if let Some(why @ (AdminRecovery::Expired | AdminRecovery::Rejected)) = migrate {
        run.event(
            None,
            "warning",
            if why == AdminRecovery::Expired {
                "Kubeify's access token expired; recovering it with a server's admin credentials"
            } else {
                "The cluster rejects Kubeify's access token; recovering it with a server's \
                 admin credentials"
            },
        )
        .await;
    }
    for (i, rec) in nodes.iter().enumerate() {
        run.check_cancelled()?;
        let percent = u8::try_from(5 + 90 * i / total).unwrap_or(90);
        run.step(
            Some(percent),
            Some(&rec.name),
            &format!("Updating the registry settings of {}", rec.name),
        )
        .await;
        let mode = if migrate.is_some() && rec.role == "server" {
            Mode::ReconfigureWithAdmin
        } else {
            Mode::Reconfigure
        };
        let out = install_node(run, &cluster, rec, &secrets, &join, &version, mode)
            .await
            .map_err(|e| OpError(format!("{}: {}", rec.name, e.0)))?;
        if let Some(admin) = &out.admin_kubeconfig
            && let Some(why) = migrate.take()
        {
            migrate_credentials(run, admin, &cluster.api_url, why).await?;
        }
        if out.out.changed
            && let Ok(client) = kube_access::client(&run.state, run.cluster).await
        {
            nodes::wait_ready(&client, &rec.name, None, READY_TIMEOUT, &run.cancel_token())
                .await
                .map_err(|e| {
                    OpError(format!("{} is not Ready after the restart: {e}", rec.name))
                })?;
        }
    }
    if let Some(AdminRecovery::Expired | AdminRecovery::Rejected) = migrate {
        // Without a working token nothing else can reach the cluster: fail
        // so the leader queues another attempt.
        return Err(OpError(
            "no server handed over its admin credentials, so Kubeify's expired or rejected \
             access token could not be reissued"
                .into(),
        ));
    }
    kubeify_db::cluster_registry::set_node_config_hash(&run.state.pool, run.cluster, &desired.hash)
        .await?;
    crate::clusters::registry::retire_previous(&run.state, run.cluster)
        .await
        .map_err(|e| OpError(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s::render::Kind;

    /// A kube client whose API server answers every request with `status`.
    fn fake_api(status: u16) -> kube::Client {
        let svc = tower::service_fn(move |_req: http::Request<kube::client::Body>| async move {
            let body = if status == 200 {
                r#"{"major":"1","minor":"36","gitVersion":"v1.36.6+k3s1","gitCommit":"","gitTreeState":"","buildDate":"","goVersion":"","compiler":"","platform":"linux/amd64"}"#.to_owned()
            } else {
                format!(
                    r#"{{"kind":"Status","apiVersion":"v1","metadata":{{}},"status":"Failure","message":"m","reason":"Unauthorized","code":{status}}}"#
                )
            };
            http::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
        });
        kube::Client::new(svc, "default")
    }

    /// An expired or rejected token is recovered with a server's admin
    /// kubeconfig on the next reconfigure (not only a legacy Secret token):
    /// the control plane was down past the expiry recorded in the database.
    #[tokio::test]
    async fn expired_or_rejected_token_needs_admin_recovery() {
        let now = time::OffsetDateTime::now_utc();
        let day = time::Duration::days(1);
        assert_eq!(
            admin_recovery(None, now, None).await,
            Some(AdminRecovery::Legacy)
        );
        // Expiry recorded, in the past (and within the margin).
        assert_eq!(
            admin_recovery(Some(now - day), now, None).await,
            Some(AdminRecovery::Expired)
        );
        assert_eq!(
            admin_recovery(
                Some(now + time::Duration::minutes(2)),
                now,
                Some(&fake_api(200))
            )
            .await,
            Some(AdminRecovery::Expired)
        );
        // Still valid: a working client, or none to probe with.
        assert_eq!(admin_recovery(Some(now + day), now, None).await, None);
        assert_eq!(
            admin_recovery(Some(now + day), now, Some(&fake_api(200))).await,
            None
        );
        // Valid on paper but the API server answers 401 (revoked).
        assert_eq!(
            admin_recovery(Some(now + day), now, Some(&fake_api(401))).await,
            Some(AdminRecovery::Rejected)
        );
        // 403 / 5xx are not a credential problem.
        assert!(!token_rejected(&fake_api(403)).await);
        assert!(!token_rejected(&fake_api(503)).await);
    }

    fn allows(role: &serde_json::Value, group: &str, resource: &str, verb: &str) -> bool {
        role["rules"].as_array().into_iter().flatten().any(|r| {
            let has = |k: &str, v: &str| {
                r[k].as_array()
                    .into_iter()
                    .flatten()
                    .any(|x| x == v || x == "*")
            };
            has("apiGroups", group) && has("resources", resource) && has("verbs", verb)
        })
    }

    /// Kubeify's own ClusterRole covers what it manages, and nothing as
    /// broad as cluster-admin.
    #[test]
    fn control_plane_role_is_scoped() {
        let role = control_plane_cluster_role();
        for kind in Kind::ALL {
            let ar = kind.api_resource();
            for verb in ["get", "list", "create", "patch", "delete"] {
                assert!(
                    allows(&role, &ar.group, &ar.plural, verb),
                    "{verb} {}/{}",
                    ar.group,
                    ar.plural
                );
            }
        }
        for (g, r, v) in [
            ("", "nodes", "patch"),
            ("", "pods/eviction", "create"),
            ("", "pods/exec", "create"),
            ("", "pods/log", "get"),
            ("", "pods/proxy", "get"),
            ("discovery.k8s.io", "endpointslices", "create"),
            ("traefik.io", "tlsstores", "patch"),
            ("helm.cattle.io", "helmcharts", "create"),
            (
                "apiextensions.k8s.io",
                "customresourcedefinitions",
                "create",
            ),
            ("rbac.authorization.k8s.io", "clusterrolebindings", "create"),
            ("scheduling.k8s.io", "priorityclasses", "list"),
            ("authorization.k8s.io", "selfsubjectaccessreviews", "create"),
            ("", "serviceaccounts/token", "create"),
        ] {
            assert!(allows(&role, g, r, v), "{v} {g}/{r}");
        }
        // Nothing for every group, no escalation verbs, no node proxy.
        for rule in role["rules"].as_array().unwrap() {
            assert!(
                !rule["apiGroups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|g| g == "*")
            );
            for v in rule["verbs"].as_array().unwrap() {
                assert!(v != "*" && v != "escalate" && v != "bind" && v != "impersonate");
            }
        }
        assert!(!allows(&role, "", "nodes/proxy", "get"));
        assert!(!allows(
            &role,
            "certificates.k8s.io",
            "certificatesigningrequests",
            "create"
        ));
        assert!(!allows(
            &role,
            "admissionregistration.k8s.io",
            "validatingwebhookconfigurations",
            "create"
        ));
    }
}
