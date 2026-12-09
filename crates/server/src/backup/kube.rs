//! Backups of Kubernetes-mode resources (an environment bound to a
//! cluster): StatefulSet databases and PersistentVolumeClaims.
//!
//! ```text
//!  control plane (admin client)                     agent (the "runner")
//!  ─ per-run ServiceAccount + Role (pods/exec on     ─ connects to the API server
//!    the named pods only) + TokenRequest (≤ 5 h)       with that token only
//!  ─ database: its StatefulSet pod                   ─ exec dump │ tar → zstd →
//!    volume: read-only helper pod on the claim         encrypt → every destination
//!  ─ restore over data: scale the claim's            ─ verify everything, then exec
//!    workloads to 0, read-write helper                 restore tool │ tar -x
//!  ─ restore test: throwaway namespace + pod         ─ seed, ready, restore, verify
//!  ─ afterwards: delete the ServiceAccount (token revoked), helper, namespace;
//!    scale back
//! ```
//!
//! **Trust model.** The pipeline runs on an agent, exactly as in Docker
//! mode: the content key and the destination credentials go to that agent
//! in a sealed command and nowhere else; the control plane never sees
//! backup data. Nothing secret is stored in the cluster: dump credentials
//! stay in the database pod's own environment (`sh -c` expands them
//! there), and the only credential the agent receives for the cluster is a
//! TokenRequest token (not stored in a Secret) of a per-run ServiceAccount
//! whose Role allows `pods/exec` on the named pods and nothing else. The
//! control plane deletes the ServiceAccount when the run ends, which
//! revokes the token; a run that died is swept on the next run in that
//! namespace (`kubeify.dev/expires-at`) and the token expires on its own.
//! Restore tests use a generated password in a Secret of the throwaway
//! namespace, deleted with it.
//!
//! **Which agent runs it** ([`runner`]): a Kubeify server that is a node of
//! the cluster (provisioned clusters; k3s servers first), else the server
//! that pinned the resource's current release, else any online server. It
//! must reach the API server at the address Kubeify uses.
//!
//! **CSI snapshots** (`method: snapshot`, volumes only): a VolumeSnapshot
//! of the claim, when a VolumeSnapshotClass exists for the claim's CSI
//! driver. Snapshots stay **in the cluster** (usually on the same storage
//! system): they are fast restore points, not off-site backups, and have
//! no destinations, encryption or restore tests.

use std::collections::BTreeMap;
use std::time::Duration;

use k8s_openapi::api::apps::v1::{Deployment, StatefulSet};
use k8s_openapi::api::authentication::v1::{TokenRequest, TokenRequestSpec};
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec,
};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, EmptyDirVolumeSource, EnvFromSource, Namespace, PersistentVolumeClaim,
    PersistentVolumeClaimVolumeSource, Pod, PodSpec, ResourceRequirements, Secret, SecretEnvSource,
    SecurityContext, ServiceAccount, TypedLocalObjectReference, Volume, VolumeMount,
};
use k8s_openapi::api::networking::v1::{NetworkPolicy, NetworkPolicySpec};
use k8s_openapi::api::rbac::v1::{PolicyRule, Role, RoleBinding, RoleRef, Subject};
use k8s_openapi::api::storage::v1::StorageClass;
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta, OwnerReference};
use kube::api::{
    Api, ApiResource, DeleteParams, DynamicObject, ListParams, Patch, PatchParams, PostParams,
};
use kubeify_core::{EnvironmentId, OrgId, ServerId};
use kubeify_db::deploy::{self as ddb, Resource};
use kubeify_db::servers::ServerStatus;
use kubeify_proto::agent::v1 as pb;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::k8s::labels as l;
use crate::k8s::{ApiEndpoint, EnvironmentTarget};
use crate::state::AppState;

/// `kubeify.dev/role` of the per-run access objects.
pub const ROLE_ACCESS: &str = "backup-access";
/// `kubeify.dev/role` of helper pods.
pub const ROLE_HELPER: &str = "backup";
/// `kubeify.dev/role` of restore-test namespaces.
pub const ROLE_RESTORE_TEST: &str = "restore-test";
/// `kubeify.dev/role` of VolumeSnapshots.
pub const ROLE_SNAPSHOT: &str = "backup-snapshot";
/// Label naming the backup (or restore) a cluster object belongs to.
pub const RUN_LABEL: &str = "kubeify.dev/backup-run";
/// Annotation: when a per-run object may be swept (Unix seconds).
pub const EXPIRES: &str = "kubeify.dev/expires-at";
/// The container of a database pod (`k8s::render`).
pub const APP_CONTAINER: &str = "app";
/// The helper pod's container.
pub const HELPER_CONTAINER: &str = "helper";
/// Where a helper pod mounts the claim.
pub const HELPER_MOUNT: &str = "/v";
/// Lifetime of a per-run token (the backup deadline plus margin).
pub const TOKEN_TTL: Duration = Duration::from_secs(5 * 3600);
/// VolumeSnapshot API group.
pub const SNAPSHOT_GROUP: &str = "snapshot.storage.k8s.io";

fn kerr(what: &str, e: &kube::Error) -> String {
    format!("Kubernetes API ({what}): {e}")
}

fn short(id: Uuid) -> String {
    id.simple().to_string()[..12].to_owned()
}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// Where a resource's Kubernetes-mode backups run.
#[derive(Clone)]
pub struct Site {
    /// Cluster and namespace.
    pub target: EnvironmentTarget,
    /// Admin client of the cluster (control plane only).
    pub client: kube::Client,
}

impl std::fmt::Debug for Site {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Site")
            .field("cluster", &self.target.cluster.cluster_id)
            .field("namespace", &self.target.namespace)
            .finish_non_exhaustive()
    }
}

impl Site {
    /// The cluster.
    #[must_use]
    pub fn cluster(&self) -> Uuid {
        self.target.cluster.cluster_id
    }

    /// The namespace.
    #[must_use]
    pub fn ns(&self) -> &str {
        &self.target.namespace
    }
}

/// The cluster of an environment (`None`: Docker mode).
pub async fn site(state: &AppState, env: EnvironmentId) -> Result<Option<Site>, String> {
    let Some(target) = crate::k8s::deploy::target(state, env)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let client = crate::k8s::deploy::client(state, target.cluster.cluster_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Some(Site { target, client }))
}

/// How the runner reaches the cluster (no credentials).
pub async fn endpoint(state: &AppState, cluster: Uuid) -> Result<ApiEndpoint, String> {
    let access = state
        .k8s
        .access()
        .ok_or_else(|| "no Kubernetes cluster access is configured".to_owned())?;
    let e = access
        .api_endpoint(cluster)
        .await
        .map_err(|e| e.to_string())?;
    if !e.url.starts_with("https://") {
        return Err("the cluster's API server is not reached over https".into());
    }
    Ok(e)
}

/// The endpoint with a token, for the agent.
#[must_use]
pub fn agent_endpoint(e: &ApiEndpoint, token: &str) -> pb::KubeEndpoint {
    pb::KubeEndpoint {
        api_url: e.url.clone(),
        ca_der: e.ca_der.clone(),
        tls_server_name: e.tls_server_name.clone().unwrap_or_default(),
        token: token.to_owned(),
    }
}

/// Whether `s` may run `org`'s Kubernetes-mode backup pipeline: online,
/// not a dedicated build server (n54: those take builds only), and shared
/// or dedicated to `org` (the runner receives the org's backup content
/// key, the destination's credentials and a `pods/exec` token).
#[must_use]
pub fn may_run(s: &kubeify_db::servers::Server, org: OrgId) -> bool {
    s.status == ServerStatus::Online
        && s.purpose != kubeify_core::deploy::build::ServerPurpose::Builds
        && s.dedicated_org_id.is_none_or(|o| o == org)
}

async fn eligible(state: &AppState, id: ServerId, org: OrgId) -> bool {
    matches!(
        kubeify_db::servers::get_server(&state.pool, id).await,
        Ok(Some(s)) if may_run(&s, org)
    )
}

/// The agent that runs `org`'s Kubernetes-mode pipeline for `cluster`: a
/// node of the cluster that is a Kubeify server (k3s servers first), else
/// the server that pinned the resource's release, else any other server.
/// Only servers that [`may_run`] it: never one dedicated to another org or
/// a dedicated build server.
pub async fn runner(
    state: &AppState,
    cluster: Uuid,
    org: OrgId,
    resource: Option<&Resource>,
) -> Result<ServerId, String> {
    let mut nodes = kubeify_db::clusters::list_nodes(
        &state.pool,
        kubeify_core::cluster::ClusterId::from_uuid(cluster),
    )
    .await
    .map_err(|e| e.to_string())?;
    nodes.sort_by_key(|n| n.role != "server");
    for n in &nodes {
        if let Some(s) = n.server_id
            && n.state != "removed"
            && eligible(state, s, org).await
        {
            return Ok(s);
        }
    }
    if let Some(d) = resource.and_then(|r| r.current_deployment_id)
        && let Ok(Some(d)) = ddb::get_deployment(&state.pool, d).await
        && eligible(state, d.server_id, org).await
    {
        return Ok(d.server_id);
    }
    // Any other server that may run it (the org's own dedicated servers
    // first, then shared ones): a restore into a new resource or a
    // restore test has no release of its own, and an imported cluster's
    // nodes are not Kubeify servers.
    let servers = kubeify_db::servers::list_servers(&state.pool, false)
        .await
        .map_err(|e| e.to_string())?;
    let mut ready: Vec<_> = servers.iter().filter(|s| may_run(s, org)).collect();
    ready.sort_by_key(|s| s.dedicated_org_id.is_none());
    ready.first().map(|s| s.id).ok_or_else(|| {
        "no online Kubeify server can run the backup pipeline for this cluster: the runner \
         must be shared or dedicated to this org and not a dedicated build server; bring one \
         online"
            .to_owned()
    })
}

// ------------------------------------------------------------------ access

/// A per-run ServiceAccount (with its Role and RoleBinding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Namespace.
    pub namespace: String,
    /// ServiceAccount / Role / RoleBinding name.
    pub name: String,
}

fn access_labels(run: Uuid) -> BTreeMap<String, String> {
    BTreeMap::from([
        (l::MANAGED_BY.to_owned(), "kubeify".to_owned()),
        (l::ROLE.to_owned(), ROLE_ACCESS.to_owned()),
        (RUN_LABEL.to_owned(), run.to_string()),
    ])
}

/// The Role of a grant: `pods/exec` on `pods`, nothing else.
#[must_use]
pub fn exec_role(name: &str, ns: &str, pods: &[String], meta: ObjectMeta) -> Role {
    Role {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(ns.to_owned()),
            ..meta
        },
        rules: Some(vec![PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["pods/exec".into()]),
            // `create` (POST, and the WebSocket upgrade since 1.31) and
            // `get` (WebSocket upgrade on older API servers).
            verbs: vec!["create".into(), "get".into()],
            resource_names: Some(pods.to_vec()),
            ..PolicyRule::default()
        }]),
    }
}

/// Deletes per-run access objects and helper pods of `ns` whose
/// `kubeify.dev/expires-at` passed (runs whose job died).
pub async fn sweep(client: &kube::Client, ns: &str) {
    let now = now_unix();
    let expired = |m: &ObjectMeta| {
        m.annotations
            .as_ref()
            .and_then(|a| a.get(EXPIRES))
            .and_then(|v| v.parse::<i64>().ok())
            .is_some_and(|t| t < now)
    };
    let sel = format!("{}=kubeify,{}={ROLE_ACCESS}", l::MANAGED_BY, l::ROLE);
    let sas: Api<ServiceAccount> = Api::namespaced(client.clone(), ns);
    if let Ok(list) = sas.list(&ListParams::default().labels(&sel)).await {
        for sa in list.items.iter().filter(|s| expired(&s.metadata)) {
            if let Some(n) = &sa.metadata.name {
                revoke(
                    client,
                    &Grant {
                        namespace: ns.to_owned(),
                        name: n.clone(),
                    },
                )
                .await;
            }
        }
    }
    let sel = format!("{}=kubeify,{}={ROLE_HELPER}", l::MANAGED_BY, l::ROLE);
    let pods: Api<Pod> = Api::namespaced(client.clone(), ns);
    if let Ok(list) = pods.list(&ListParams::default().labels(&sel)).await {
        for p in list.items.iter().filter(|p| expired(&p.metadata)) {
            if let Some(n) = &p.metadata.name {
                let _ = pods.delete(n, &DeleteParams::background()).await;
            }
        }
    }
}

/// Creates a per-run ServiceAccount allowed to `exec` into `pods` and
/// returns it with a token (TokenRequest, [`TOKEN_TTL`]). The token is
/// returned only after the API server authorizes it.
pub async fn grant(
    client: &kube::Client,
    ns: &str,
    name: &str,
    pods: &[String],
    run: Uuid,
) -> Result<(Grant, String), String> {
    sweep(client, ns).await;
    let name = name.to_owned();
    // A previous attempt of the same run.
    revoke(
        client,
        &Grant {
            namespace: ns.to_owned(),
            name: name.clone(),
        },
    )
    .await;
    let expires = now_unix() + i64::try_from(TOKEN_TTL.as_secs()).unwrap_or(18_000);
    let meta = ObjectMeta {
        name: Some(name.clone()),
        namespace: Some(ns.to_owned()),
        labels: Some(access_labels(run)),
        annotations: Some(BTreeMap::from([(EXPIRES.to_owned(), expires.to_string())])),
        ..ObjectMeta::default()
    };
    let g = Grant {
        namespace: ns.to_owned(),
        name: name.clone(),
    };
    let res = async {
        let sas: Api<ServiceAccount> = Api::namespaced(client.clone(), ns);
        let sa = sas
            .create(
                &PostParams::default(),
                &ServiceAccount {
                    metadata: meta.clone(),
                    automount_service_account_token: Some(false),
                    ..ServiceAccount::default()
                },
            )
            .await
            .map_err(|e| kerr("creating the backup ServiceAccount", &e))?;
        // Owned by the ServiceAccount: deleting it removes everything.
        let owner = OwnerReference {
            api_version: "v1".into(),
            kind: "ServiceAccount".into(),
            name: name.clone(),
            uid: sa.metadata.uid.clone().unwrap_or_default(),
            ..OwnerReference::default()
        };
        let owned = ObjectMeta {
            owner_references: Some(vec![owner]),
            ..meta.clone()
        };
        let roles: Api<Role> = Api::namespaced(client.clone(), ns);
        roles
            .create(
                &PostParams::default(),
                &exec_role(&name, ns, pods, owned.clone()),
            )
            .await
            .map_err(|e| kerr("creating the backup Role", &e))?;
        let bindings: Api<RoleBinding> = Api::namespaced(client.clone(), ns);
        bindings
            .create(
                &PostParams::default(),
                &RoleBinding {
                    metadata: owned,
                    role_ref: RoleRef {
                        api_group: "rbac.authorization.k8s.io".into(),
                        kind: "Role".into(),
                        name: name.clone(),
                    },
                    subjects: Some(vec![Subject {
                        kind: "ServiceAccount".into(),
                        name: name.clone(),
                        namespace: Some(ns.to_owned()),
                        ..Subject::default()
                    }]),
                },
            )
            .await
            .map_err(|e| kerr("creating the backup RoleBinding", &e))?;
        let req = TokenRequest {
            spec: TokenRequestSpec {
                expiration_seconds: Some(i64::try_from(TOKEN_TTL.as_secs()).unwrap_or(18_000)),
                ..TokenRequestSpec::default()
            },
            ..TokenRequest::default()
        };
        let tr: TokenRequest = sas
            .create_subresource("token", &name, &PostParams::default(), &req)
            .await
            .map_err(|e| kerr("requesting the backup token", &e))?;
        let token = tr
            .status
            .map(|s| s.token)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "the API server returned no token".to_owned())?;
        // RBAC caches update asynchronously: wait until the grant is in
        // effect so the agent's first exec is not refused.
        let reviews: Api<SubjectAccessReview> = Api::all(client.clone());
        let user = format!("system:serviceaccount:{ns}:{name}");
        for pod in pods {
            let mut allowed = false;
            for _ in 0..40 {
                let r = reviews
                    .create(
                        &PostParams::default(),
                        &SubjectAccessReview {
                            spec: SubjectAccessReviewSpec {
                                user: Some(user.clone()),
                                groups: Some(vec![
                                    "system:serviceaccounts".into(),
                                    format!("system:serviceaccounts:{ns}"),
                                ]),
                                resource_attributes: Some(ResourceAttributes {
                                    namespace: Some(ns.to_owned()),
                                    verb: Some("create".into()),
                                    resource: Some("pods".into()),
                                    subresource: Some("exec".into()),
                                    name: Some(pod.clone()),
                                    ..ResourceAttributes::default()
                                }),
                                ..SubjectAccessReviewSpec::default()
                            },
                            ..SubjectAccessReview::default()
                        },
                    )
                    .await
                    .map_err(|e| kerr("checking the backup grant", &e))?;
                if r.status.is_some_and(|s| s.allowed) {
                    allowed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            if !allowed {
                return Err(format!(
                    "the cluster did not authorize the backup grant for pod {pod}"
                ));
            }
        }
        Ok(token)
    }
    .await;
    match res {
        Ok(token) => Ok((g, token)),
        Err(e) => {
            revoke(client, &g).await;
            Err(e)
        }
    }
}

/// Deletes a grant (revokes its token). Best effort.
pub async fn revoke(client: &kube::Client, g: &Grant) {
    let dp = DeleteParams::background();
    let _ = Api::<RoleBinding>::namespaced(client.clone(), &g.namespace)
        .delete(&g.name, &dp)
        .await;
    let _ = Api::<Role>::namespaced(client.clone(), &g.namespace)
        .delete(&g.name, &dp)
        .await;
    let _ = Api::<ServiceAccount>::namespaced(client.clone(), &g.namespace)
        .delete(&g.name, &dp)
        .await;
}

// ------------------------------------------------------------- the sources

/// The running, ready pod of a database resource (its StatefulSet).
pub async fn database_pod(client: &kube::Client, ns: &str, r: &Resource) -> Result<String, String> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let sel = format!(
        "{},{}={}",
        l::resource_selector(r.id.as_uuid()),
        l::WORKLOAD,
        r.slug
    );
    let pods = api
        .list(&ListParams::default().labels(&sel))
        .await
        .map_err(|e| kerr("listing the database's pods", &e))?;
    pods.items
        .into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .find(|p| {
            p.status.as_ref().is_some_and(|s| {
                s.phase.as_deref() == Some("Running")
                    && s.container_statuses
                        .iter()
                        .flatten()
                        .any(|c| c.name == APP_CONTAINER && c.ready)
            })
        })
        .and_then(|p| p.metadata.name)
        .ok_or_else(|| {
            format!(
                "the database {} has no running, ready pod in the cluster (is it stopped?)",
                r.slug
            )
        })
}

/// The claim of a resource's volume (`k8s::render` naming).
#[must_use]
pub fn claim_of(r: &Resource, volume: &str) -> String {
    if r.kind == "volume" {
        l::shared_claim(&r.slug)
    } else {
        l::private_claim(&r.slug, volume)
    }
}

/// Whether a claim carries `resource`'s ownership label.
#[must_use]
pub fn claim_owned_by(c: &PersistentVolumeClaim, resource: Uuid) -> bool {
    c.metadata
        .labels
        .as_ref()
        .and_then(|m| m.get(l::RESOURCE))
        .is_some_and(|v| *v == resource.to_string())
}

/// Reads `claim` and checks it belongs to `r` (its resource label). Claim
/// names are built from the slug and the mount name, so two resources can
/// name the same claim (`web` + `cache-data`, `web-cache` + `data`);
/// only the label says whose data it holds (final council Sol #3).
pub async fn owned_claim(
    client: &kube::Client,
    ns: &str,
    claim: &str,
    r: &Resource,
) -> Result<PersistentVolumeClaim, String> {
    let api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), ns);
    let c = api
        .get_opt(claim)
        .await
        .map_err(|e| kerr("reading the claim", &e))?
        .ok_or_else(|| {
            format!("the claim {claim} does not exist in the cluster (deploy the resource first)")
        })?;
    if claim_owned_by(&c, r.id.as_uuid()) {
        Ok(c)
    } else {
        Err(format!(
            "the claim {claim} belongs to another resource, not {}; nothing was changed",
            r.slug
        ))
    }
}

/// Pods (not finished) that mount `claim`.
async fn claim_users(client: &kube::Client, ns: &str, claim: &str) -> Result<Vec<Pod>, String> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let pods = api
        .list(&ListParams::default())
        .await
        .map_err(|e| kerr("listing pods", &e))?;
    Ok(pods
        .items
        .into_iter()
        .filter(|p| {
            !matches!(
                p.status.as_ref().and_then(|s| s.phase.as_deref()),
                Some("Succeeded" | "Failed")
            ) && p.spec.as_ref().is_some_and(|s| {
                s.volumes.iter().flatten().any(|v| {
                    v.persistent_volume_claim
                        .as_ref()
                        .is_some_and(|c| c.claim_name == claim)
                })
            })
        })
        .collect())
}

/// The helper pod and the access objects of a run
/// (`kubeify-backup-<id>`).
#[must_use]
pub fn run_name(run: Uuid) -> String {
    helper_name(run)
}

/// The helper pod of a run (`kubeify-backup-<id>`).
#[must_use]
pub fn helper_name(run: Uuid) -> String {
    format!("kubeify-backup-{}", short(run))
}

/// The helper pod spec: busybox mounting `claim` at `/v` (read-only for
/// archives; writable for restores, given `agent.write_hold`), root with
/// only the file capabilities it needs, no token, no network use, deleted
/// after the run (and by its own deadline).
#[must_use]
pub fn helper_pod_spec(
    name: &str,
    ns: &str,
    claim: &str,
    write_hold: Option<Duration>,
    node: Option<String>,
    run: Uuid,
) -> Pod {
    let writable = write_hold.is_some();
    let caps: Vec<String> = if writable {
        // tar -x restores owners, modes and timestamps.
        ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID"]
            .into_iter()
            .map(String::from)
            .collect()
    } else {
        vec!["DAC_OVERRIDE".into()]
    };
    // A restore's write finishes even past the run's timeout (the agent
    // never drops it, the control plane waits for it up to the configured
    // `agent.write_hold`): a writable helper outlives that window too (DS
    // 7–8 N6, N15).
    let lifetime = super::RUN_TIMEOUT + write_hold.unwrap_or_default() + Duration::from_secs(1800);
    let deadline = i64::try_from(lifetime.as_secs()).unwrap_or(16_200);
    let q = |s: &str| Quantity(s.to_owned());
    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(ns.to_owned()),
            labels: Some(BTreeMap::from([
                (l::MANAGED_BY.to_owned(), "kubeify".to_owned()),
                (l::ROLE.to_owned(), ROLE_HELPER.to_owned()),
                (RUN_LABEL.to_owned(), run.to_string()),
            ])),
            annotations: Some(BTreeMap::from([(
                EXPIRES.to_owned(),
                (now_unix() + deadline).to_string(),
            )])),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            containers: vec![Container {
                name: HELPER_CONTAINER.into(),
                image: Some(super::HELPER_IMAGE.into()),
                image_pull_policy: Some("IfNotPresent".into()),
                command: Some(vec!["sleep".into(), deadline.to_string()]),
                volume_mounts: Some(vec![VolumeMount {
                    name: "claim".into(),
                    mount_path: HELPER_MOUNT.into(),
                    read_only: Some(!writable),
                    ..VolumeMount::default()
                }]),
                security_context: Some(SecurityContext {
                    run_as_user: Some(0),
                    run_as_group: Some(0),
                    allow_privilege_escalation: Some(false),
                    capabilities: Some(Capabilities {
                        drop: Some(vec!["ALL".into()]),
                        add: Some(caps),
                    }),
                    ..SecurityContext::default()
                }),
                resources: Some(ResourceRequirements {
                    requests: Some(BTreeMap::from([
                        ("cpu".to_owned(), q("50m")),
                        ("memory".to_owned(), q("32Mi")),
                    ])),
                    limits: Some(BTreeMap::from([
                        ("cpu".to_owned(), q("1")),
                        ("memory".to_owned(), q("256Mi")),
                    ])),
                    ..ResourceRequirements::default()
                }),
                ..Container::default()
            }],
            volumes: Some(vec![Volume {
                name: "claim".into(),
                persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
                    claim_name: claim.to_owned(),
                    read_only: Some(!writable),
                }),
                ..Volume::default()
            }]),
            node_name: node,
            restart_policy: Some("Never".into()),
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            termination_grace_period_seconds: Some(1),
            active_deadline_seconds: Some(deadline),
            ..PodSpec::default()
        }),
        ..Pod::default()
    }
}

/// Waits until `pod` runs (or the named init container does).
async fn wait_running(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    init: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = String::new();
    loop {
        if let Some(p) = api
            .get_opt(pod)
            .await
            .map_err(|e| kerr("reading a pod", &e))?
        {
            let st = p.status.unwrap_or_default();
            if st.phase.as_deref() == Some("Running") {
                return Ok(());
            }
            if let Some(i) = init
                && st
                    .init_container_statuses
                    .iter()
                    .flatten()
                    .any(|c| c.name == i && c.state.as_ref().is_some_and(|s| s.running.is_some()))
            {
                return Ok(());
            }
            if matches!(st.phase.as_deref(), Some("Failed" | "Succeeded")) {
                return Err(format!(
                    "the pod {pod} ended: {}",
                    st.message.unwrap_or_default()
                ));
            }
            last = st
                .container_statuses
                .iter()
                .flatten()
                .chain(st.init_container_statuses.iter().flatten())
                .filter_map(|c| c.state.as_ref()?.waiting.as_ref())
                .map(|w| {
                    format!(
                        "{} {}",
                        w.reason.clone().unwrap_or_default(),
                        w.message.clone().unwrap_or_default()
                    )
                })
                .next()
                .or_else(|| {
                    st.conditions
                        .iter()
                        .flatten()
                        .find(|c| c.status == "False")
                        .and_then(|c| c.message.clone())
                })
                .unwrap_or(last);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("the pod {pod} did not start: {}", last.trim()));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Starts a helper pod mounting `claim` (on the node of a pod that mounts
/// it already, for ReadWriteOnce claims) and waits for it. Writable when
/// `write_hold` is given (see [`helper_pod_spec`]).
pub async fn helper_pod(
    client: &kube::Client,
    ns: &str,
    claim: &str,
    write_hold: Option<Duration>,
    run: Uuid,
) -> Result<String, String> {
    let claims: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), ns);
    if claims
        .get_opt(claim)
        .await
        .map_err(|e| kerr("reading the claim", &e))?
        .is_none()
    {
        return Err(format!(
            "the claim {claim} does not exist in the cluster (deploy the resource first)"
        ));
    }
    let node = claim_users(client, ns, claim)
        .await?
        .into_iter()
        .find_map(|p| p.spec.and_then(|s| s.node_name));
    let name = helper_name(run);
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    // A previous attempt of the same run: wait until it is gone.
    if api
        .get_opt(&name)
        .await
        .map_err(|e| kerr("reading the helper pod", &e))?
        .is_some()
    {
        let _ = api.delete(&name, &DeleteParams::background()).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        while api.get_opt(&name).await.ok().flatten().is_some() {
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "the previous helper pod {name} is still terminating"
                ));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    api.create(
        &PostParams::default(),
        &helper_pod_spec(&name, ns, claim, write_hold, node, run),
    )
    .await
    .map_err(|e| kerr("creating the helper pod", &e))?;
    if let Err(e) = wait_running(client, ns, &name, None, Duration::from_secs(300)).await {
        delete_pod(client, ns, &name).await;
        return Err(e);
    }
    Ok(name)
}

/// Deletes a pod. Best effort.
pub async fn delete_pod(client: &kube::Client, ns: &str, name: &str) {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let _ = api.delete(name, &DeleteParams::background()).await;
}

// -------------------------------------------------- stopping for a restore

/// Workloads scaled to zero for a restore (kind, name, replicas before).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quiesced {
    /// `(StatefulSet|Deployment, name, replicas)`.
    pub scaled: Vec<(String, String, i32)>,
}

fn template_uses(t: Option<&k8s_openapi::api::core::v1::PodTemplateSpec>, claim: &str) -> bool {
    t.and_then(|t| t.spec.as_ref()).is_some_and(|s| {
        s.volumes.iter().flatten().any(|v| {
            v.persistent_volume_claim
                .as_ref()
                .is_some_and(|c| c.claim_name == claim)
        })
    })
}

async fn scale(
    client: &kube::Client,
    ns: &str,
    kind: &str,
    name: &str,
    n: i32,
) -> Result<(), String> {
    let patch = Patch::Merge(json!({"spec": {"replicas": n}}));
    let pp = PatchParams::default();
    let r = if kind == "StatefulSet" {
        Api::<StatefulSet>::namespaced(client.clone(), ns)
            .patch(name, &pp, &patch)
            .await
            .map(|_| ())
    } else {
        Api::<Deployment>::namespaced(client.clone(), ns)
            .patch(name, &pp, &patch)
            .await
            .map(|_| ())
    };
    r.map_err(|e| kerr(&format!("scaling {kind} {name}"), &e))
}

/// The replicas to restore: what runs now, except that a count an earlier
/// attempt recorded wins (that attempt may have scaled the workload to
/// zero already; final council Sol #2). Workloads at zero with no record
/// are left out.
#[must_use]
pub fn merge_plan(
    current: Vec<(String, String, i32)>,
    prior: &[(String, String, i32)],
) -> Vec<(String, String, i32)> {
    current
        .into_iter()
        .filter_map(|(kind, name, n)| {
            let n = prior
                .iter()
                .find(|(k, m, _)| *k == kind && *m == name)
                .map_or(n, |(_, _, p)| *p);
            (n > 0).then_some((kind, name, n))
        })
        .collect()
}

/// The StatefulSets and Deployments mounting `claim` with their replicas
/// (read only; see [`merge_plan`] for `prior`). Recorded before
/// [`quiesce_apply`] changes anything.
pub async fn quiesce_plan(
    client: &kube::Client,
    ns: &str,
    claim: &str,
    prior: &[(String, String, i32)],
) -> Result<Quiesced, String> {
    let sets: Api<StatefulSet> = Api::namespaced(client.clone(), ns);
    let deps: Api<Deployment> = Api::namespaced(client.clone(), ns);
    let mut current = Vec::new();
    for s in sets
        .list(&ListParams::default())
        .await
        .map_err(|e| kerr("listing StatefulSets", &e))?
        .items
    {
        let spec = s.spec.unwrap_or_default();
        if template_uses(Some(&spec.template), claim) {
            current.push((
                "StatefulSet".to_owned(),
                s.metadata.name.unwrap_or_default(),
                spec.replicas.unwrap_or(1),
            ));
        }
    }
    for d in deps
        .list(&ListParams::default())
        .await
        .map_err(|e| kerr("listing Deployments", &e))?
        .items
    {
        let spec = d.spec.unwrap_or_default();
        if template_uses(Some(&spec.template), claim) {
            current.push((
                "Deployment".to_owned(),
                d.metadata.name.unwrap_or_default(),
                spec.replicas.unwrap_or(1),
            ));
        }
    }
    Ok(Quiesced {
        scaled: merge_plan(current, prior),
    })
}

/// Scales the planned workloads to zero and waits until no pod uses
/// `claim`. Idempotent (a re-run scales what is at zero already). On
/// failure they are scaled back. The reconciler leaves resources with a
/// restore in flight alone; [`resume`] scales them back.
pub async fn quiesce_apply(
    client: &kube::Client,
    ns: &str,
    claim: &str,
    q: &Quiesced,
) -> Result<(), String> {
    let res = async {
        for (kind, name, _) in &q.scaled {
            scale(client, ns, kind, name, 0).await?;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        loop {
            let users = claim_users(client, ns, claim).await?;
            if users.is_empty() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "pods still use the claim {claim}: {}",
                    users
                        .iter()
                        .filter_map(|p| p.metadata.name.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    .await;
    if res.is_err() {
        resume(client, ns, q).await;
    }
    res
}

/// Scales back what [`quiesce_apply`] stopped. Best effort (the reconciler
/// re-applies the recorded replicas on its next pass anyway).
pub async fn resume(client: &kube::Client, ns: &str, q: &Quiesced) {
    if let Err(e) = try_resume(client, ns, q).await {
        tracing::warn!(error = %e, "cannot scale back after a restore");
    }
}

/// `q` without the workloads of resources recorded as stopped (their
/// desired state; a stop during a restore scaled them down for good, so a
/// restore does not start them again). A workload whose resource cannot be
/// read stays (the reconciler re-applies the desired replicas).
pub async fn without_stopped(
    pool: &sqlx::PgPool,
    client: &kube::Client,
    ns: &str,
    q: &Quiesced,
) -> Quiesced {
    let mut scaled = Vec::with_capacity(q.scaled.len());
    for (kind, name, n) in &q.scaled {
        let labels = if kind == "StatefulSet" {
            Api::<StatefulSet>::namespaced(client.clone(), ns)
                .get_opt(name)
                .await
                .ok()
                .flatten()
                .and_then(|o| o.metadata.labels)
        } else {
            Api::<Deployment>::namespaced(client.clone(), ns)
                .get_opt(name)
                .await
                .ok()
                .flatten()
                .and_then(|o| o.metadata.labels)
        };
        let resource = labels
            .as_ref()
            .and_then(|m| m.get(l::RESOURCE))
            .and_then(|v| v.parse::<Uuid>().ok());
        if let Some(r) = resource
            && let Ok(Some(w)) =
                kubeify_db::k8s::get(pool, kubeify_core::ResourceId::from_uuid(r)).await
            && w.stopped
        {
            continue;
        }
        scaled.push((kind.clone(), name.clone(), *n));
    }
    Quiesced { scaled }
}

/// [`resume`], with the first failure (every workload is tried).
pub async fn try_resume(client: &kube::Client, ns: &str, q: &Quiesced) -> Result<(), String> {
    let mut first = None;
    for (kind, name, n) in &q.scaled {
        if let Err(e) = scale(client, ns, kind, name, *n).await {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

// ----------------------------------------------------------- restore tests

/// The throwaway namespace of a restore test.
#[must_use]
pub fn scratch_namespace_name(backup: Uuid) -> String {
    format!("kubeify-restoretest-{}", short(backup))
}

/// Pod of a restore test (in its own namespace).
pub const SCRATCH_POD: &str = "restore-test";
/// The seed init container (Redis/Valkey RDB, before the engine starts).
pub const SEED_CONTAINER: &str = "seed";
/// The engine container of a restore test.
pub const SCRATCH_CONTAINER: &str = "engine";
const SEEDED: &str = ".kubeify-seeded";

/// The objects of a restore test: namespace (PSA baseline), a deny-all
/// NetworkPolicy, the generated environment as a Secret and the pod
/// (engine image, data on an emptyDir, no token). Built from the Docker
/// test's target so both modes check the same thing.
#[must_use]
pub fn scratch_objects(
    ns: &str,
    t: &pb::BackupScratchTarget,
    backup: Uuid,
) -> (
    Namespace,
    NetworkPolicy,
    Secret,
    Pod,
    pb::BackupKubeScratchTarget,
) {
    let labels = BTreeMap::from([
        (l::MANAGED_BY.to_owned(), "kubeify".to_owned()),
        (l::ROLE.to_owned(), ROLE_RESTORE_TEST.to_owned()),
        (RUN_LABEL.to_owned(), backup.to_string()),
    ]);
    let mut ns_labels = labels.clone();
    for (k, v) in [
        ("pod-security.kubernetes.io/enforce", "baseline"),
        ("pod-security.kubernetes.io/warn", "restricted"),
    ] {
        ns_labels.insert(k.to_owned(), v.to_owned());
    }
    let meta = |name: &str, labels: &BTreeMap<String, String>| ObjectMeta {
        name: Some(name.to_owned()),
        namespace: Some(ns.to_owned()),
        labels: Some(labels.clone()),
        ..ObjectMeta::default()
    };
    let namespace = Namespace {
        metadata: ObjectMeta {
            name: Some(ns.to_owned()),
            labels: Some(ns_labels),
            annotations: Some(BTreeMap::from([(
                EXPIRES.to_owned(),
                (now_unix() + 2 * 3600).to_string(),
            )])),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    let policy = NetworkPolicy {
        metadata: meta("deny-all", &labels),
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector::default()),
            policy_types: Some(vec!["Ingress".into(), "Egress".into()]),
            ..NetworkPolicySpec::default()
        }),
    };
    let secret = Secret {
        metadata: meta("restore-test-env", &labels),
        string_data: Some(t.env.clone().into_iter().collect()),
        ..Secret::default()
    };
    let data = "data".to_owned();
    let mount = VolumeMount {
        name: data.clone(),
        mount_path: t.data_path.clone(),
        ..VolumeMount::default()
    };
    let seeded = !t.data_file.is_empty();
    let init = seeded.then(|| {
        vec![Container {
            name: SEED_CONTAINER.into(),
            image: Some(super::HELPER_IMAGE.into()),
            image_pull_policy: Some("IfNotPresent".into()),
            command: Some(vec![
                "sh".into(),
                "-c".into(),
                format!("until [ -f \"$1/{SEEDED}\" ]; do sleep 1; done; rm -f \"$1/{SEEDED}\""),
                "sh".into(),
                t.data_path.clone(),
            ]),
            volume_mounts: Some(vec![mount.clone()]),
            ..Container::default()
        }]
    });
    let pod = Pod {
        metadata: meta(SCRATCH_POD, &labels),
        spec: Some(PodSpec {
            init_containers: init,
            containers: vec![Container {
                name: SCRATCH_CONTAINER.into(),
                image: Some(t.image.clone()),
                image_pull_policy: Some("IfNotPresent".into()),
                args: (!t.command.is_empty()).then(|| t.command.clone()),
                env_from: (!t.env.is_empty()).then(|| {
                    vec![EnvFromSource {
                        secret_ref: Some(SecretEnvSource {
                            name: "restore-test-env".into(),
                            optional: Some(false),
                        }),
                        ..EnvFromSource::default()
                    }]
                }),
                volume_mounts: Some(vec![mount]),
                ..Container::default()
            }],
            volumes: Some(vec![Volume {
                name: data,
                empty_dir: Some(EmptyDirVolumeSource::default()),
                ..Volume::default()
            }]),
            restart_policy: Some("Never".into()),
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            termination_grace_period_seconds: Some(1),
            active_deadline_seconds: Some(i64::from(t.timeout_seconds.max(600)) + 600),
            ..PodSpec::default()
        }),
        ..Pod::default()
    };
    let target = pb::BackupKubeScratchTarget {
        cluster: None,
        namespace: ns.to_owned(),
        pod: SCRATCH_POD.into(),
        container: SCRATCH_CONTAINER.into(),
        seed_container: if seeded {
            SEED_CONTAINER.into()
        } else {
            String::new()
        },
        seed: if seeded {
            vec![
                "sh".into(),
                "-c".into(),
                format!("cat > \"$1/$2\" && chmod 0644 \"$1/$2\" && touch \"$1/{SEEDED}\""),
                "sh".into(),
                t.data_path.clone(),
                t.data_file.clone(),
            ]
        } else {
            Vec::new()
        },
        ready: t.ready.clone(),
        restore: t.restore.clone(),
        verify: t.verify.clone(),
        timeout_seconds: t.timeout_seconds,
    };
    (namespace, policy, secret, pod, target)
}

/// Creates a restore test's namespace and pod and waits until it can be
/// seeded (or runs). Returns the agent's target (without the endpoint).
pub async fn start_scratch(
    client: &kube::Client,
    t: &pb::BackupScratchTarget,
    backup: Uuid,
) -> Result<pb::BackupKubeScratchTarget, String> {
    let ns = scratch_namespace_name(backup);
    let (namespace, policy, secret, pod, target) = scratch_objects(&ns, t, backup);
    sweep_restore_tests(client).await;
    let nss: Api<Namespace> = Api::all(client.clone());
    // A previous attempt's namespace goes first.
    if nss
        .get_opt(&ns)
        .await
        .map_err(|e| kerr("reading the restore-test namespace", &e))?
        .is_some()
    {
        let _ = nss.delete(&ns, &DeleteParams::background()).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        while nss.get_opt(&ns).await.ok().flatten().is_some() {
            if tokio::time::Instant::now() >= deadline {
                return Err("the previous restore-test namespace is still terminating".into());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    let pp = PostParams::default();
    nss.create(&pp, &namespace)
        .await
        .map_err(|e| kerr("creating the restore-test namespace", &e))?;
    let res = async {
        Api::<NetworkPolicy>::namespaced(client.clone(), &ns)
            .create(&pp, &policy)
            .await
            .map_err(|e| kerr("creating the restore-test NetworkPolicy", &e))?;
        Api::<Secret>::namespaced(client.clone(), &ns)
            .create(&pp, &secret)
            .await
            .map_err(|e| kerr("creating the restore-test Secret", &e))?;
        create_pod_in_new_namespace(client, &ns, &pod)
            .await
            .map_err(|e| kerr("creating the restore-test pod", &e))?;
        let init = (!target.seed_container.is_empty()).then_some(SEED_CONTAINER);
        wait_running(client, &ns, SCRATCH_POD, init, Duration::from_secs(600)).await
    }
    .await;
    if let Err(e) = res {
        delete_namespace(client, &ns).await;
        return Err(e);
    }
    Ok(target)
}

/// Whether a pod create was refused only because the namespace's `default`
/// ServiceAccount does not exist yet (the controller-manager creates it
/// shortly after the namespace; ServiceAccount admission refuses pods until
/// then).
fn service_account_not_yet_created(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(s) if s.code == 403
        && s.message.contains("error looking up service account")
        && s.message.contains("not found"))
}

/// Creates a pod in a namespace created moments ago, retrying while its
/// `default` ServiceAccount is still being created (up to a minute).
async fn create_pod_in_new_namespace(
    client: &kube::Client,
    ns: &str,
    pod: &Pod,
) -> Result<Pod, kube::Error> {
    let api = Api::<Pod>::namespaced(client.clone(), ns);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        match api.create(&PostParams::default(), pod).await {
            Err(e)
                if service_account_not_yet_created(&e)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            other => return other,
        }
    }
}

/// Deletes restore-test namespaces whose `kubeify.dev/expires-at` passed
/// (the control plane died during the test). Best effort; runs before
/// every restore test on the cluster.
pub async fn sweep_restore_tests(client: &kube::Client) {
    let now = now_unix();
    let sel = format!("{}=kubeify,{}={ROLE_RESTORE_TEST}", l::MANAGED_BY, l::ROLE);
    let nss: Api<Namespace> = Api::all(client.clone());
    let Ok(list) = nss.list(&ListParams::default().labels(&sel)).await else {
        return;
    };
    for n in &list.items {
        let expired = n
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(EXPIRES))
            .and_then(|v| v.parse::<i64>().ok())
            .is_some_and(|t| t < now);
        if expired && let Some(name) = &n.metadata.name {
            tracing::info!(namespace = %name, "removing an expired restore-test namespace");
            let _ = nss.delete(name, &DeleteParams::background()).await;
        }
    }
}

/// Deletes a namespace (restore tests). Best effort.
pub async fn delete_namespace(client: &kube::Client, ns: &str) {
    let _ = Api::<Namespace>::all(client.clone())
        .delete(ns, &DeleteParams::background())
        .await;
}

// -------------------------------------------------------------- snapshots

fn snapshot_resource() -> ApiResource {
    ApiResource {
        group: SNAPSHOT_GROUP.into(),
        version: "v1".into(),
        api_version: format!("{SNAPSHOT_GROUP}/v1"),
        kind: "VolumeSnapshot".into(),
        plural: "volumesnapshots".into(),
    }
}

fn snapshot_class_resource() -> ApiResource {
    ApiResource {
        group: SNAPSHOT_GROUP.into(),
        version: "v1".into(),
        api_version: format!("{SNAPSHOT_GROUP}/v1"),
        kind: "VolumeSnapshotClass".into(),
        plural: "volumesnapshotclasses".into(),
    }
}

/// Picks the VolumeSnapshotClass for a CSI driver: the default class of
/// that driver, else its only/first class.
#[must_use]
pub fn pick_snapshot_class(classes: &[DynamicObject], driver: &str) -> Option<String> {
    let of_driver: Vec<&DynamicObject> = classes
        .iter()
        .filter(|c| c.data.get("driver").and_then(|d| d.as_str()) == Some(driver))
        .collect();
    let default = of_driver.iter().find(|c| {
        c.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("snapshot.storage.kubernetes.io/is-default-class"))
            .is_some_and(|v| v == "true")
    });
    default
        .or_else(|| of_driver.first())
        .and_then(|c| c.metadata.name.clone())
}

/// The snapshot class usable for `claim`, or why there is none.
pub async fn snapshot_class(
    client: &kube::Client,
    ns: &str,
    claim: &str,
) -> Result<String, String> {
    let c = Api::<PersistentVolumeClaim>::namespaced(client.clone(), ns)
        .get_opt(claim)
        .await
        .map_err(|e| kerr("reading the claim", &e))?
        .ok_or_else(|| format!("the claim {claim} does not exist in the cluster"))?;
    let sc_name = c
        .spec
        .and_then(|s| s.storage_class_name)
        .ok_or_else(|| format!("the claim {claim} has no StorageClass"))?;
    let sc = Api::<StorageClass>::all(client.clone())
        .get_opt(&sc_name)
        .await
        .map_err(|e| kerr("reading the StorageClass", &e))?
        .ok_or_else(|| format!("the StorageClass {sc_name} does not exist"))?;
    let classes = Api::<DynamicObject>::all_with(client.clone(), &snapshot_class_resource())
        .list(&ListParams::default())
        .await
        .map_err(|e| match &e {
            kube::Error::Api(a) if a.code == 404 => {
                "the cluster has no CSI snapshot support (the VolumeSnapshot CRDs and controller are not installed); use archives".to_owned()
            }
            _ => kerr("listing VolumeSnapshotClasses", &e),
        })?;
    pick_snapshot_class(&classes.items, &sc.provisioner).ok_or_else(|| {
        format!(
            "no VolumeSnapshotClass for the claim's driver {} (StorageClass {sc_name}); use archives",
            sc.provisioner
        )
    })
}

/// The name of a backup's VolumeSnapshot.
#[must_use]
pub fn snapshot_name(claim: &str, backup: Uuid) -> String {
    let c = if claim.len() > 200 {
        &claim[..200]
    } else {
        claim
    };
    format!("{}-kbk-{}", c.trim_end_matches('-'), short(backup))
}

/// A VolumeSnapshot of `claim`.
#[must_use]
pub fn snapshot_object(
    ns: &str,
    name: &str,
    claim: &str,
    class: &str,
    backup: Uuid,
) -> DynamicObject {
    let mut o = DynamicObject::new(name, &snapshot_resource()).within(ns);
    o.metadata.labels = Some(BTreeMap::from([
        (l::MANAGED_BY.to_owned(), "kubeify".to_owned()),
        (l::ROLE.to_owned(), ROLE_SNAPSHOT.to_owned()),
        (RUN_LABEL.to_owned(), backup.to_string()),
    ]));
    o.data = json!({
        "spec": {
            "volumeSnapshotClassName": class,
            "source": {"persistentVolumeClaimName": claim},
        }
    });
    o
}

/// Creates a VolumeSnapshot and waits until it is ready; returns its
/// restore size (e.g. `1Gi`).
pub async fn take_snapshot(
    client: &kube::Client,
    ns: &str,
    claim: &str,
    class: &str,
    backup: Uuid,
    timeout: Duration,
) -> Result<(String, Option<String>), String> {
    let api = Api::<DynamicObject>::namespaced_with(client.clone(), ns, &snapshot_resource());
    let name = snapshot_name(claim, backup);
    if api
        .get_opt(&name)
        .await
        .map_err(|e| kerr("reading the VolumeSnapshot", &e))?
        .is_none()
    {
        api.create(
            &PostParams::default(),
            &snapshot_object(ns, &name, claim, class, backup),
        )
        .await
        .map_err(|e| kerr("creating the VolumeSnapshot", &e))?;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let s = api
            .get(&name)
            .await
            .map_err(|e| kerr("reading the VolumeSnapshot", &e))?;
        let st = s.data.get("status");
        if let Some(msg) = st
            .and_then(|s| s.get("error"))
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
        {
            return Err(format!("the snapshot failed: {msg}"));
        }
        if st
            .and_then(|s| s.get("readyToUse"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            let size = st
                .and_then(|s| s.get("restoreSize"))
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            return Ok((name, size));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("the snapshot did not become ready in time".into());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// Deletes a VolumeSnapshot (missing = fine).
pub async fn delete_snapshot(client: &kube::Client, ns: &str, name: &str) -> Result<(), String> {
    let api = Api::<DynamicObject>::namespaced_with(client.clone(), ns, &snapshot_resource());
    match api.delete(name, &DeleteParams::background()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 404 => Ok(()),
        Err(e) => Err(kerr("deleting the VolumeSnapshot", &e)),
    }
}

/// A claim like `template` (labels, class, access modes, size at least
/// `min_size`), restored from `snapshot`.
#[must_use]
pub fn claim_from_snapshot(
    name: &str,
    ns: &str,
    template: &PersistentVolumeClaim,
    snapshot: &str,
    min_size: Option<&str>,
) -> PersistentVolumeClaim {
    let mut spec = template.spec.clone().unwrap_or_default();
    spec.volume_name = None;
    spec.data_source_ref = None;
    spec.data_source = Some(TypedLocalObjectReference {
        api_group: Some(SNAPSHOT_GROUP.into()),
        kind: "VolumeSnapshot".into(),
        name: snapshot.to_owned(),
    });
    if let Some(min) = min_size {
        let mut res = spec.resources.clone().unwrap_or_default();
        let mut req = res.requests.clone().unwrap_or_default();
        let current = req.get("storage").map(|q| q.0.clone());
        if current
            .as_deref()
            .is_none_or(|c| bytes_of(c) < bytes_of(min))
        {
            req.insert("storage".into(), Quantity(min.to_owned()));
        }
        res.requests = Some(req);
        spec.resources = Some(res);
    }
    PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(ns.to_owned()),
            labels: template.metadata.labels.clone(),
            ..ObjectMeta::default()
        },
        spec: Some(spec),
        ..PersistentVolumeClaim::default()
    }
}

/// Bytes of a Kubernetes quantity (binary and decimal suffixes; 0 when
/// unreadable).
#[must_use]
pub fn bytes_of(q: &str) -> u128 {
    let q = q.trim();
    let split = q
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(q.len());
    let (num, unit) = q.split_at(split);
    let n: f64 = num.parse().unwrap_or(0.0);
    let mul: f64 = match unit {
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024.0_f64.powi(4),
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        _ => 1.0,
    };
    let v = n * mul;
    if v.is_finite() && v > 0.0 {
        // Sizes fit easily; rounding up keeps "at least" comparisons safe.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let b = v.ceil() as u128;
        b
    } else {
        0
    }
}

/// Deletes `claim` and waits until it is gone (its workloads must be
/// scaled down, [`quiesce_apply`]; the old volume is released by its
/// reclaim policy). A claim already gone is fine. With `uid`, only that
/// claim: one recreated under the name since is refused (final council
/// round 2, Sol #4).
pub async fn delete_claim(
    client: &kube::Client,
    ns: &str,
    claim: &str,
    uid: Option<&str>,
) -> Result<(), String> {
    let api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), ns);
    let mut dp = DeleteParams::foreground();
    if let Some(u) = uid {
        dp = dp.preconditions(kube::api::Preconditions {
            uid: Some(u.to_owned()),
            resource_version: None,
        });
    }
    match api.delete(claim, &dp).await {
        Ok(_) => {}
        Err(kube::Error::Api(e)) if e.code == 404 => return Ok(()),
        Err(kube::Error::Api(e)) if e.code == 409 && uid.is_some() => {
            return Err(format!(
                "the claim {claim} is not the one the restore planned to replace (it was \
                 recreated since); nothing was deleted"
            ));
        }
        Err(e) => return Err(kerr("deleting the claim", &e)),
    }
    wait_claim_gone(&api, claim).await
}

/// `claim` as it is now (`None`: absent; a claim being deleted counts as
/// gone once it is, this waits for it).
pub async fn current_claim(
    client: &kube::Client,
    ns: &str,
    claim: &str,
) -> Result<Option<PersistentVolumeClaim>, String> {
    let api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), ns);
    match api
        .get_opt(claim)
        .await
        .map_err(|e| kerr("reading the claim", &e))?
    {
        Some(c) if c.metadata.deletion_timestamp.is_some() => {
            wait_claim_gone(&api, claim).await?;
            Ok(None)
        }
        c => Ok(c),
    }
}

/// Whether `found` is the replacement claim a restore planned (`wanted`):
/// not the claim it replaced (`original_uid`), the same owner
/// (`kubeify.dev/resource-id`) and the same data source (the snapshot).
/// A claim someone else created under the name in the replacement window
/// is not the restored data (final council round 2, Sol #4).
///
/// # Errors
///
/// Why it is not.
pub fn check_replacement(
    found: &PersistentVolumeClaim,
    wanted: &PersistentVolumeClaim,
    original_uid: Option<&str>,
) -> Result<(), String> {
    let name = found.metadata.name.as_deref().unwrap_or_default();
    if original_uid.is_some() && found.metadata.uid.as_deref() == original_uid {
        return Err(format!("the claim {name} is still the original"));
    }
    let owner = |c: &PersistentVolumeClaim| {
        c.metadata
            .labels
            .as_ref()
            .and_then(|m| m.get(l::RESOURCE))
            .cloned()
    };
    if owner(wanted).is_none() || owner(found) != owner(wanted) {
        return Err(format!(
            "the claim {name} does not carry the target's ownership label"
        ));
    }
    let source = |c: &PersistentVolumeClaim| c.spec.as_ref().and_then(|s| s.data_source.clone());
    if source(found) != source(wanted) {
        return Err(format!(
            "the claim {name} was not created from the restore's snapshot"
        ));
    }
    Ok(())
}

async fn wait_claim_gone(api: &Api<PersistentVolumeClaim>, claim: &str) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    while api.get_opt(claim).await.ok().flatten().is_some() {
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("the claim {claim} was not released in time"));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Ok(())
}

/// Creates a claim (an object recorded before; an existing claim of that
/// name is left as it is: the caller checks what is there,
/// [`check_replacement`]).
pub async fn create_claim(
    client: &kube::Client,
    ns: &str,
    claim: &PersistentVolumeClaim,
) -> Result<(), String> {
    let api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), ns);
    match api.create(&PostParams::default(), claim).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 409 => Ok(()),
        Err(e) => Err(kerr("creating the claim from the snapshot", &e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_replicas_win_over_a_scaled_down_workload() {
        let row = |k: &str, n: &str, r: i32| (k.to_owned(), n.to_owned(), r);
        // A first attempt: what runs now; workloads at zero are left out.
        assert_eq!(
            merge_plan(
                vec![row("StatefulSet", "db", 2), row("Deployment", "idle", 0)],
                &[]
            ),
            vec![row("StatefulSet", "db", 2)]
        );
        // A re-run after the first attempt scaled down: never 0.
        assert_eq!(
            merge_plan(
                vec![row("StatefulSet", "db", 0), row("Deployment", "web", 3)],
                &[row("StatefulSet", "db", 2), row("Deployment", "gone", 1)]
            ),
            vec![row("StatefulSet", "db", 2), row("Deployment", "web", 3)]
        );
    }

    /// Final council round 2 (Sol #4): a claim that took the name in the
    /// replacement window is not the restored data.
    #[test]
    fn replacements_are_checked_against_the_plan() {
        let owner = Uuid::now_v7().to_string();
        let template = PersistentVolumeClaim {
            metadata: ObjectMeta {
                labels: Some(BTreeMap::from([(l::RESOURCE.to_owned(), owner.clone())])),
                ..ObjectMeta::default()
            },
            ..PersistentVolumeClaim::default()
        };
        let wanted = claim_from_snapshot("web-data", "ns", &template, "snap-1", None);
        let mut found = wanted.clone();
        found.metadata.uid = Some("new".into());
        assert_eq!(check_replacement(&found, &wanted, Some("old")), Ok(()));
        // The original (by UID) is not a replacement.
        assert!(check_replacement(&found, &wanted, Some("new")).is_err());
        // Another resource's claim, or an unlabelled one.
        let mut other = found.clone();
        other.metadata.labels = Some(BTreeMap::from([(
            l::RESOURCE.to_owned(),
            Uuid::now_v7().to_string(),
        )]));
        assert!(check_replacement(&other, &wanted, Some("old")).is_err());
        other.metadata.labels = None;
        assert!(check_replacement(&other, &wanted, Some("old")).is_err());
        // Right owner, but empty or from another snapshot.
        let mut empty = found.clone();
        if let Some(sp) = empty.spec.as_mut() {
            sp.data_source = None;
        }
        assert!(check_replacement(&empty, &wanted, Some("old")).is_err());
        let other_snap = claim_from_snapshot("web-data", "ns", &template, "snap-2", None);
        assert!(check_replacement(&other_snap, &wanted, None).is_err());
    }

    #[test]
    fn claims_belong_to_their_labelled_resource() {
        let r = Uuid::now_v7();
        let mut c = PersistentVolumeClaim::default();
        assert!(!claim_owned_by(&c, r), "unlabelled");
        c.metadata.labels = Some(BTreeMap::from([(l::RESOURCE.to_owned(), r.to_string())]));
        assert!(claim_owned_by(&c, r));
        assert!(!claim_owned_by(&c, Uuid::now_v7()), "another resource's");
    }

    #[test]
    fn exec_role_names_its_pods_only() {
        let r = exec_role("g", "ns", &["db-0".into()], ObjectMeta::default());
        let rules = r.rules.unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].resources.as_deref(),
            Some(&["pods/exec".to_owned()][..])
        );
        assert_eq!(
            rules[0].resource_names.as_deref(),
            Some(&["db-0".to_owned()][..])
        );
        assert!(!rules[0].verbs.iter().any(|v| v == "*" || v == "delete"));
    }

    #[test]
    fn helper_is_read_only_for_archives() {
        let p = helper_pod_spec("h", "ns", "c", None, None, Uuid::nil());
        let spec = p.spec.unwrap();
        let c = &spec.containers[0];
        assert_eq!(c.volume_mounts.as_ref().unwrap()[0].read_only, Some(true));
        assert_eq!(
            spec.volumes.unwrap()[0]
                .persistent_volume_claim
                .as_ref()
                .unwrap()
                .read_only,
            Some(true)
        );
        let sc = c.security_context.as_ref().unwrap();
        assert_eq!(sc.allow_privilege_escalation, Some(false));
        assert_eq!(
            sc.capabilities.as_ref().unwrap().add.as_deref(),
            Some(&["DAC_OVERRIDE".to_owned()][..])
        );
        assert_eq!(spec.automount_service_account_token, Some(false));
        // Not selected by the resource's Services.
        assert!(!p.metadata.labels.unwrap().contains_key(l::RESOURCE));
        let hold = Duration::from_secs(9 * 3600);
        let w = helper_pod_spec("h", "ns", "c", Some(hold), Some("n1".into()), Uuid::nil());
        let ws = w.spec.unwrap();
        assert_eq!(ws.node_name.as_deref(), Some("n1"));
        // A restore's helper outlives the configured write hold, not the
        // default one (DS 7–8 N6, N15).
        let read_only = helper_pod_spec("h", "ns", "c", None, None, Uuid::nil())
            .spec
            .unwrap()
            .active_deadline_seconds
            .unwrap();
        let hold = i64::try_from(hold.as_secs()).unwrap();
        assert_eq!(ws.active_deadline_seconds.unwrap() - read_only, hold);
        assert_eq!(
            ws.containers[0].command.as_ref().unwrap()[1],
            ws.active_deadline_seconds.unwrap().to_string()
        );
        assert_eq!(
            ws.containers[0].volume_mounts.as_ref().unwrap()[0].read_only,
            Some(false)
        );
    }

    #[test]
    fn restore_test_objects() {
        let t = super::super::engines::scratch(
            kubeify_core::ops::database::Engine::Redis,
            "redis:img",
            "",
            "n",
            "bb",
            std::collections::HashMap::new(),
        );
        let (ns, np, _secret, pod, target) = scratch_objects("rt", &t, Uuid::nil());
        assert_eq!(
            ns.metadata.labels.unwrap()["pod-security.kubernetes.io/enforce"],
            "baseline"
        );
        assert_eq!(
            np.spec.unwrap().policy_types.unwrap(),
            vec!["Ingress".to_owned(), "Egress".to_owned()]
        );
        let spec = pod.spec.unwrap();
        assert_eq!(spec.init_containers.unwrap()[0].name, SEED_CONTAINER);
        assert_eq!(spec.automount_service_account_token, Some(false));
        assert_eq!(target.seed_container, SEED_CONTAINER);
        assert!(target.seed[2].contains("dump.rdb") || target.seed.contains(&"dump.rdb".into()));
        let pg = super::super::engines::scratch(
            kubeify_core::ops::database::Engine::Postgres,
            "pg:img",
            "shop",
            "n",
            "bb",
            std::collections::HashMap::new(),
        );
        let (_, _, secret, pod, target) = scratch_objects("rt", &pg, Uuid::nil());
        assert!(pod.spec.unwrap().init_containers.is_none());
        assert!(target.seed.is_empty() && !target.restore.is_empty());
        // The generated credentials live in the namespace's Secret only.
        assert!(
            secret
                .string_data
                .unwrap()
                .contains_key("POSTGRES_PASSWORD")
        );
    }

    #[test]
    fn snapshot_classes_and_sizes() {
        let mk = |name: &str, driver: &str, default: bool| {
            let mut o = DynamicObject::new(name, &snapshot_class_resource());
            o.data = json!({"driver": driver, "deletionPolicy": "Delete"});
            if default {
                o.metadata.annotations = Some(BTreeMap::from([(
                    "snapshot.storage.kubernetes.io/is-default-class".to_owned(),
                    "true".to_owned(),
                )]));
            }
            o
        };
        let classes = vec![
            mk("a", "ebs.csi.aws.com", false),
            mk("b", "driver.longhorn.io", false),
            mk("c", "driver.longhorn.io", true),
        ];
        assert_eq!(
            pick_snapshot_class(&classes, "driver.longhorn.io").as_deref(),
            Some("c")
        );
        assert_eq!(
            pick_snapshot_class(&classes, "ebs.csi.aws.com").as_deref(),
            Some("a")
        );
        assert_eq!(pick_snapshot_class(&classes, "rancher.io/local-path"), None);
        assert_eq!(bytes_of("1Gi"), 1 << 30);
        assert_eq!(bytes_of("512Mi"), 512 << 20);
        assert_eq!(bytes_of("2G"), 2_000_000_000);
        assert!(snapshot_name("app-data", Uuid::nil()).starts_with("app-data-kbk-"));
        let tmpl = PersistentVolumeClaim {
            metadata: ObjectMeta {
                labels: Some(BTreeMap::from([("a".to_owned(), "b".to_owned())])),
                ..ObjectMeta::default()
            },
            spec: Some(k8s_openapi::api::core::v1::PersistentVolumeClaimSpec {
                volume_name: Some("pv-1".into()),
                resources: Some(k8s_openapi::api::core::v1::VolumeResourceRequirements {
                    requests: Some(BTreeMap::from([(
                        "storage".to_owned(),
                        Quantity("1Gi".into()),
                    )])),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..PersistentVolumeClaim::default()
        };
        let c = claim_from_snapshot("x", "ns", &tmpl, "snap", Some("2Gi"));
        let s = c.spec.unwrap();
        assert_eq!(s.volume_name, None);
        assert_eq!(s.data_source.unwrap().name, "snap");
        assert_eq!(s.resources.unwrap().requests.unwrap()["storage"].0, "2Gi");
    }
}
