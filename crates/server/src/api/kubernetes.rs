//! Kubernetes-mode resources (Phase 6): status, the generated YAML,
//! override patches, pods, pod logs, events, claim files and cron job
//! history. Terminals use `GET /resources/{id}/terminal` (pods in
//! Kubernetes mode); stored logs, search and the live tail use
//! `/resources/{id}/logs` (the `k8s` leader collects pod logs).

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use kube::api::{Api, DeleteParams, ListParams, LogParams};
use kubeify_core::authz::Permission;
use kubeify_core::error::FieldError;
use kubeify_core::{Error as CoreError, ErrorCode, ResourceId};
use kubeify_db::deploy::Resource;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::resources::load_authorized;
use crate::actor::Caller;
use crate::audit::{AuditEntry, Mutation};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::k8s::labels as l;
use crate::k8s::overrides::{self, OverridePatch};
use crate::k8s::render::Object;
use crate::k8s::status::PodSummary;
use crate::k8s::{EnvironmentTarget, apply, deploy, files, status};
use crate::state::AppState;

fn kube_unavailable(e: &kube::Error) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, format!("Kubernetes API: {e}"))
}

/// The cluster target and a client for a resource (409 in Docker mode).
async fn cluster_of(
    state: &AppState,
    r: &Resource,
) -> Result<(EnvironmentTarget, kube::Client), ApiError> {
    let t = deploy::target(state, r.environment_id).await?.ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "This environment runs in Docker mode. Choose one connected to a Kubernetes cluster.".into(),
        ))
        .with_extension("reason", json!("docker_mode"))
    })?;
    let c = deploy::client(state, t.cluster.cluster_id).await?;
    Ok((t, c))
}

async fn load(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    p: Permission,
) -> Result<Resource, ApiError> {
    load_authorized(state, caller, ResourceId::from_uuid(id), p).await
}

/// How a resource runs in Kubernetes.
#[derive(Debug, Serialize, ToSchema)]
pub struct KubernetesStatus {
    /// `kubernetes` or `docker`.
    pub mode: String,
    /// Cluster (Kubernetes mode).
    pub cluster_id: Option<Uuid>,
    /// Namespace.
    pub namespace: Option<String>,
    /// Rollout strategy of the serving release.
    pub strategy: Option<String>,
    /// Blue-green: the serving color.
    pub active_color: Option<String>,
    /// The serving release (deployment ID).
    pub release_id: Option<Uuid>,
    /// Desired replicas.
    pub replicas: Option<i32>,
    /// Stopped.
    pub stopped: bool,
    /// Drift corrections by the reconciler so far.
    pub drift_corrections: i64,
    /// Last drift correction.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_drift_at: Option<time::OffsetDateTime>,
    /// Last apply.
    #[serde(with = "time::serde::rfc3339::option")]
    pub applied_at: Option<time::OffsetDateTime>,
    /// Last reconcile error.
    pub last_error: Option<String>,
    /// Observed status: `summary` ("Running, 2 of 2 ready"), `level`,
    /// `ready`, `pods`, `restarts`, `node_pressure`, `warnings`.
    #[schema(value_type = Object)]
    pub status: Value,
    /// When it was observed.
    #[serde(with = "time::serde::rfc3339::option")]
    pub status_at: Option<time::OffsetDateTime>,
}

/// Kubernetes status of a resource (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes", tag = "kubernetes", operation_id = "getKubernetesStatus",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Status (mode `docker` when the environment has no cluster).", body = KubernetesStatus),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_status(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<KubernetesStatus>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceRead).await?;
    let target = deploy::target(&state, r.environment_id).await?;
    let w = kubeify_db::k8s::get(&state.pool, r.id).await?;
    Ok(Json(KubernetesStatus {
        mode: if target.is_some() {
            "kubernetes"
        } else {
            "docker"
        }
        .into(),
        cluster_id: target.as_ref().map(|t| t.cluster.cluster_id),
        namespace: target.as_ref().map(|t| t.namespace.clone()),
        strategy: w.as_ref().map(|w| w.strategy.clone()),
        active_color: w.as_ref().and_then(|w| w.active_color.clone()),
        release_id: w.as_ref().and_then(|w| w.release_id).map(|d| d.as_uuid()),
        replicas: w.as_ref().map(|w| w.replicas),
        stopped: w.as_ref().is_some_and(|w| w.stopped),
        drift_corrections: w.as_ref().map_or(0, |w| w.drift_corrections),
        last_drift_at: w.as_ref().and_then(|w| w.last_drift_at),
        applied_at: w.as_ref().and_then(|w| w.applied_at),
        last_error: w.as_ref().and_then(|w| w.last_error.clone()),
        status: w.as_ref().map_or(json!({}), |w| w.status.clone()),
        status_at: w.as_ref().and_then(|w| w.status_at),
    }))
}

/// One generated object.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesManifest)]
pub struct ManifestView {
    /// `environment` (shared by the environment) or `resource`.
    pub scope: String,
    /// Kind.
    pub kind: String,
    /// Name.
    pub name: String,
    /// `Kind/name` (override patch target).
    pub target: String,
    /// The object as YAML (Secret values redacted).
    pub yaml: String,
}

/// The generated objects.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesManifests)]
pub struct Manifests {
    /// Namespace.
    pub namespace: String,
    /// Objects in apply order: environment first, then the resource's.
    pub objects: Vec<ManifestView>,
}

/// What a manifest view hides beyond Secret values: the ConfigMaps that
/// feed container environments (non-secret variable values), unless the
/// caller has `env:read`, as deployment snapshots do.
#[derive(Debug, Default)]
struct Hide {
    env_config_maps: std::collections::BTreeSet<String>,
}

impl Hide {
    /// For a caller on `r`: nothing beyond Secret values with `env:read`,
    /// otherwise the environment ConfigMaps referenced in `sets`.
    fn for_caller(caller: &Caller, r: &Resource, sets: &[&[Object]]) -> Self {
        if caller
            .authorize(Permission::EnvRead, &super::resources::resource_target(r))
            .is_ok()
        {
            return Self::default();
        }
        let mut env_config_maps = std::collections::BTreeSet::new();
        for o in sets.iter().flat_map(|s| s.iter()) {
            env_config_map_refs(&o.body, &mut env_config_maps);
        }
        Self { env_config_maps }
    }

    fn apply(&self, o: &Object) -> Value {
        let mut b = o.redacted();
        if o.kind == crate::k8s::render::Kind::ConfigMap && self.env_config_maps.contains(&o.name) {
            for field in ["data", "binaryData"] {
                if let Some(Value::Object(m)) = b.get_mut(field) {
                    for v in m.values_mut() {
                        *v = json!("<redacted: needs env:read>");
                    }
                }
            }
        }
        b
    }
}

/// Collects the ConfigMaps a pod spec turns into environment variables
/// (`envFrom[].configMapRef`, `env[].valueFrom.configMapKeyRef`).
fn env_config_map_refs(v: &Value, out: &mut std::collections::BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for key in ["configMapRef", "configMapKeyRef"] {
                if let Some(name) = m
                    .get(key)
                    .and_then(|r| r.get("name"))
                    .and_then(Value::as_str)
                {
                    out.insert(name.to_owned());
                }
            }
            for v in m.values() {
                env_config_map_refs(v, out);
            }
        }
        Value::Array(a) => {
            for v in a {
                env_config_map_refs(v, out);
            }
        }
        _ => {}
    }
}

fn views(scope: &str, objs: &[Object], hide: &Hide) -> Vec<ManifestView> {
    objs.iter()
        .map(|o| ManifestView {
            scope: scope.into(),
            kind: o.kind.as_str().into(),
            name: o.name.clone(),
            target: o.key(),
            yaml: serde_yaml_ng::to_string(&hide.apply(o)).unwrap_or_default(),
        })
        .collect()
}

/// The YAML Kubeify generates for the resource's current release (with
/// its override patches applied; Secret values redacted, and the values
/// of the ConfigMaps holding variables too unless the caller has
/// `env:read`). Before the first deploy: what the saved spec would
/// render, without variables (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/manifests", tag = "kubernetes", operation_id = "getKubernetesManifests",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Objects.", body = Manifests),
        (status = 409, description = "Docker mode.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_manifests(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<Manifests>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceRead).await?;
    let t = deploy::target(&state, r.environment_id)
        .await?
        .ok_or_else(|| {
            ApiError::from(CoreError::Conflict(
                "This environment runs in Docker mode. Choose one connected to a Kubernetes cluster.".into(),
            ))
        })?;
    let (_, env, objs) = deploy::current_objects(&state, &r, t.clone(), None).await?;
    let hide = Hide::for_caller(&caller, &r, &[&env, &objs]);
    let mut objects = views("environment", &env, &hide);
    objects.extend(views("resource", &objs, &hide));
    Ok(Json(Manifests {
        namespace: t.namespace,
        objects,
    }))
}

/// Stored override patches.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesOverrides)]
pub struct OverridesView {
    /// Patches.
    pub patches: Vec<OverridePatch>,
    /// Revision (0: none saved).
    pub revision: i64,
    /// Saved at.
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<time::OffsetDateTime>,
}

/// A resource's override patches (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/overrides", tag = "kubernetes", operation_id = "getKubernetesOverrides",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses((status = 200, description = "Patches.", body = OverridesView)),
)]
pub async fn get_overrides(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<OverridesView>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceRead).await?;
    let o = kubeify_db::k8s::overrides(&state.pool, r.id).await?;
    Ok(Json(OverridesView {
        patches: o
            .as_ref()
            .and_then(|o| serde_json::from_value(o.patches.clone()).ok())
            .unwrap_or_default(),
        revision: o.as_ref().map_or(0, |o| o.revision),
        updated_at: o.map(|o| o.updated_at),
    }))
}

/// Override patches to validate or save.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = KubernetesOverridesInput)]
pub struct OverridesInput {
    /// Patches (empty: remove all).
    pub patches: Vec<OverridePatch>,
}

/// What validation found.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesOverridesValidation)]
pub struct OverridesValidation {
    /// The patched objects (only those a patch changed), as YAML.
    pub objects: Vec<ManifestView>,
    /// Whether the cluster accepted them (`dryRun=All`); `false` when the
    /// namespace does not exist yet (validated by Kubeify only).
    pub server_validated: bool,
}

/// Validates patches: shape, rendering, the allow-list of patchable
/// fields (`k8s::overrides`), the runtime policy and the final checks of
/// the rendered set (release images, the resource's own Secrets, Service
/// addresses), then a server-side `dryRun=All` apply.
async fn validate(
    state: &AppState,
    caller: &Caller,
    r: &Resource,
    patches: &[OverridePatch],
) -> Result<OverridesValidation, ApiError> {
    let shape = overrides::check_shape(patches);
    if !shape.is_empty() {
        return Err(CoreError::InvalidInput(shape).into());
    }
    let (t, client) = cluster_of(state, r).await?;
    let (ctx, _, before) = deploy::current_objects(state, r, t.clone(), Some(Vec::new())).await?;
    // Field errors per patch (`patches/<i>/…`): managed fields, labels,
    // service account, runtime policy.
    let expanded = deploy::expand_overrides(patches, &r.slug, &before);
    let after =
        overrides::apply(&before, &expanded, &ctx.policy).map_err(CoreError::InvalidInput)?;
    // The final checks of the patched set (images, Secrets, Services).
    let images = crate::k8s::policy::images_of(&before);
    let image_refs: Vec<&str> = images.iter().map(String::as_str).collect();
    let final_problems = crate::k8s::policy::check_rendered(&after, &image_refs, false);
    if !final_problems.is_empty() {
        return Err(CoreError::InvalidInput(
            final_problems
                .into_iter()
                .map(|m| FieldError {
                    field: "patches".into(),
                    code: "policy_violation".into(),
                    message: m,
                })
                .collect(),
        )
        .into());
    }
    let changed: Vec<Object> = after
        .iter()
        .filter(|o| {
            !before
                .iter()
                .any(|b| b.key() == o.key() && b.body == o.body)
        })
        .cloned()
        .collect();
    let ns: Api<k8s_openapi::api::core::v1::Namespace> = Api::all(client.clone());
    let exists = ns
        .get_opt(&t.namespace)
        .await
        .map_err(|e| kube_unavailable(&e))?
        .is_some();
    if exists && let Err((key, e)) = apply::apply_all(&client, &changed, true).await {
        let msg = match &e {
            kube::Error::Api(s) => s.message.clone(),
            other => other.to_string(),
        };
        return Err(CoreError::InvalidInput(vec![FieldError {
            field: "patches".into(),
            code: "server_rejected".into(),
            message: format!("{key}: {msg}"),
        }])
        .into());
    }
    let hide = Hide::for_caller(caller, r, &[&after]);
    Ok(OverridesValidation {
        objects: views("resource", &changed, &hide),
        server_validated: exists,
    })
}

/// Validates override patches without saving them (`resource:update`).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/kubernetes/overrides/validate", tag = "kubernetes", operation_id = "validateKubernetesOverrides",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = OverridesInput,
    responses(
        (status = 200, description = "Valid: the patched objects.", body = OverridesValidation),
        (status = 422, description = "Invalid (field errors under `patches/<i>`; `field_not_patchable` naming the JSON pointer, `annotation_reserved`, `label_reserved`, `policy_violation`, `server_rejected`, ...).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Docker mode.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn validate_overrides(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<OverridesInput>,
) -> Result<Response, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceUpdate).await?;
    let mut response = Json(validate(&state, &caller, &r, &body.patches).await?).into_response();
    // A dry run: nothing changes, so there is nothing to audit.
    response.extensions_mut().insert(crate::audit::AuditExempt);
    Ok(response)
}

/// Saves override patches after the same validation (`resource:update`).
/// They take effect with the next deploy (each release keeps the patches
/// it was deployed with; approvals and rollbacks cover them). Audited
/// (`resource.kubernetes_overrides`, with the patches).
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/kubernetes/overrides", tag = "kubernetes", operation_id = "setKubernetesOverrides",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = OverridesInput,
    responses(
        (status = 200, description = "Saved.", body = OverridesView),
        (status = 422, description = "Invalid.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Docker mode.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_overrides(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<OverridesInput>,
) -> Result<Json<OverridesView>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceUpdate).await?;
    // A color's or the canary's workload is stored as the main workload:
    // the patch follows every track and survives a change of strategy.
    let patches = deploy::normalize_targets(&body.patches, &r.slug);
    validate(&state, &caller, &r, &patches).await?;
    let before = kubeify_db::k8s::overrides(&state.pool, r.id).await?;
    let value =
        serde_json::to_value(&patches).map_err(|e| ApiError::from(CoreError::internal(e)))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let revision = kubeify_db::k8s::put_overrides(m.conn(), r.id, &value, caller.user_id()).await?;
    m.commit(
        AuditEntry::new("resource.kubernetes_overrides", resource_audit(&r))
            .diff(before.as_ref().map(|b| &b.patches), Some(&value)),
    )
    .await?;
    Ok(Json(OverridesView {
        patches,
        revision,
        updated_at: Some(time::OffsetDateTime::now_utc()),
    }))
}

/// Pods of a resource.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesPodList)]
pub struct PodList {
    /// One line ("Running, 2 of 2 ready").
    pub summary: String,
    /// `ok`, `progress`, `warning`, `error`, `neutral`.
    pub level: String,
    /// Pods (app pods, hook and cron job pods, file browser helpers).
    pub items: Vec<PodSummary>,
}

/// The resource's pods, live from the cluster (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/pods", tag = "kubernetes", operation_id = "listPods",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Pods.", body = PodList),
        (status = 409, description = "Docker mode.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The cluster did not answer.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_pods(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<PodList>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceRead).await?;
    let (t, client) = cluster_of(&state, &r).await?;
    let pods = status::pods(&client, &t.namespace, r.id.as_uuid())
        .await
        .map_err(|e| kube_unavailable(&e))?;
    let mut items: Vec<PodSummary> = pods.iter().map(status::summarize).collect();
    items.sort_by(|a, b| {
        (a.role != "app", &a.workload, &a.name).cmp(&(b.role != "app", &b.workload, &b.name))
    });
    let workload = kubeify_db::k8s::get(&state.pool, r.id).await?;
    let desired = workload
        .as_ref()
        .map(|w| if w.stopped { 0 } else { i64::from(w.replicas) });
    let release = workload.and_then(|w| w.release_id).map(|d| d.to_string());
    let (summary, level) = status::headline(&items, desired, release.as_deref());
    Ok(Json(PodList {
        summary,
        level: level.into(),
        items,
    }))
}

/// A pod action.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = KubernetesPodAction)]
pub struct PodActionInput {
    /// `restart` (delete the pod; its controller starts a fresh one).
    pub action: String,
}

async fn own_pod(
    client: &kube::Client,
    ns: &str,
    r: &Resource,
    pod: &str,
) -> Result<Pod, ApiError> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let p = api.get_opt(pod).await.map_err(|e| kube_unavailable(&e))?;
    p.filter(|p| {
        p.metadata
            .labels
            .as_ref()
            .and_then(|lb| lb.get(l::RESOURCE))
            .is_some_and(|v| *v == r.id.to_string())
    })
    .ok_or_else(|| {
        CoreError::NotFound {
            kind: "pod",
            id: pod.to_owned(),
        }
        .into()
    })
}

/// Restarts one pod (`resource:operate`): it is deleted and its
/// Deployment or StatefulSet replaces it. Audited (`pod.restart`).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/kubernetes/pods/{pod}/actions", tag = "kubernetes", operation_id = "podAction",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("pod" = String, Path, description = "Pod name")),
    request_body = PodActionInput,
    responses(
        (status = 204, description = "Done."),
        (status = 404, description = "No such pod of this resource.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown action.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn pod_action(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((id, pod)): ApiPath<(Uuid, String)>,
    ApiJson(body): ApiJson<PodActionInput>,
) -> Result<StatusCode, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceOperate).await?;
    if body.action != "restart" {
        return Err(ApiError::invalid_field("action", "invalid", "restart"));
    }
    let (t, client) = cluster_of(&state, &r).await?;
    own_pod(&client, &t.namespace, &r, &pod).await?;
    let api: Api<Pod> = Api::namespaced(client.clone(), &t.namespace);
    api.delete(&pod, &DeleteParams::default())
        .await
        .map_err(|e| kube_unavailable(&e))?;
    let m = Mutation::begin(&state.pool, &caller).await?;
    m.commit(
        AuditEntry::new("pod.restart", resource_audit(&r))
            .metadata(json!({"pod": pod, "namespace": t.namespace})),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Pod log query.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PodLogQuery {
    /// Last lines (1–5000, default 200).
    #[serde(default)]
    pub tail: Option<i64>,
    /// The previous (crashed) container's log.
    #[serde(default)]
    pub previous: bool,
}

/// Lines straight from the cluster.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesPodLogs)]
pub struct PodLogs {
    /// Lines (`<RFC 3339> <text>`, secret values replaced by `[redacted]`).
    pub lines: Vec<String>,
}

/// A pod's recent log from the cluster, including a crashed container's
/// previous run (`log:read`). Stored history and search:
/// `/resources/{id}/logs`.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/pods/{pod}/logs", tag = "kubernetes", operation_id = "podLogs",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("pod" = String, Path, description = "Pod name"), PodLogQuery),
    responses(
        (status = 200, description = "Lines.", body = PodLogs),
        (status = 404, description = "No such pod of this resource.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn pod_logs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((id, pod)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<PodLogQuery>,
) -> Result<Json<PodLogs>, ApiError> {
    let r = load(&state, &caller, id, Permission::LogRead).await?;
    let (t, client) = cluster_of(&state, &r).await?;
    let p = own_pod(&client, &t.namespace, &r, &pod).await?;
    let container = p
        .spec
        .as_ref()
        .and_then(|s| s.containers.first())
        .map(|c| c.name.clone())
        .unwrap_or_else(|| "app".into());
    let api: Api<Pod> = Api::namespaced(client.clone(), &t.namespace);
    let text = api
        .logs(
            &pod,
            &LogParams {
                container: Some(container),
                previous: q.previous,
                tail_lines: Some(q.tail.unwrap_or(200).clamp(1, 5000)),
                timestamps: true,
                limit_bytes: Some(4 * 1024 * 1024),
                ..LogParams::default()
            },
        )
        .await
        .map_err(|e| match e {
            kube::Error::Api(s) if s.code == 400 => ApiError::from(CoreError::Conflict(s.message)),
            other => kube_unavailable(&other),
        })?;
    let release = p
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(l::A_RELEASE))
        .and_then(|s| s.parse::<Uuid>().ok());
    let secrets = match release {
        Some(d) => {
            crate::ops::logs::release_secrets(
                &state.pool,
                &state.keyring,
                kubeify_core::DeploymentId::from_uuid(d),
            )
            .await
        }
        None => std::sync::Arc::default(),
    };
    Ok(Json(PodLogs {
        lines: text
            .lines()
            .map(|line| kubeify_core::ops::logs::scrub(line, &secrets).into_owned())
            .collect(),
    }))
}

/// Events.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesEventList)]
pub struct EventList {
    /// Newest first: `type` (`Normal`/`Warning`), `reason`, `message`,
    /// `object`, `count`, `at`.
    #[schema(value_type = Vec<Object>)]
    pub items: Vec<Value>,
}

/// Recent cluster events about the resource's objects (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/events", tag = "kubernetes", operation_id = "listKubernetesEvents",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses((status = 200, description = "Events.", body = EventList)),
)]
pub async fn list_events(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<EventList>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceRead).await?;
    let (t, client) = cluster_of(&state, &r).await?;
    Ok(Json(EventList {
        items: status::events(&client, &t.namespace, r.id.as_uuid(), 100).await,
    }))
}

/// A PersistentVolumeClaim.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesClaim)]
pub struct ClaimView {
    /// Claim name.
    pub name: String,
    /// StorageClass.
    pub storage_class: Option<String>,
    /// Requested size.
    pub size: Option<String>,
    /// `Pending`, `Bound`, `Lost`.
    pub phase: Option<String>,
    /// Access modes.
    pub access_modes: Vec<String>,
}

/// Claims.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesClaimList)]
pub struct ClaimList {
    /// Claims.
    pub items: Vec<ClaimView>,
}

/// The resource's PersistentVolumeClaims (`volume:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/volumes", tag = "kubernetes", operation_id = "listClaims",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses((status = 200, description = "Claims.", body = ClaimList)),
)]
pub async fn list_claims(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<ClaimList>, ApiError> {
    let r = load(&state, &caller, id, Permission::VolumeRead).await?;
    let (t, client) = cluster_of(&state, &r).await?;
    Ok(Json(ClaimList {
        items: claims(&client, &t.namespace, &r).await?,
    }))
}

async fn claims(client: &kube::Client, ns: &str, r: &Resource) -> Result<Vec<ClaimView>, ApiError> {
    let api: Api<PersistentVolumeClaim> = Api::namespaced(client.clone(), ns);
    let mut names: Vec<String> = Vec::new();
    let spec: kubeify_core::deploy::ResourceSpec =
        serde_json::from_value(r.spec.clone()).unwrap_or_default();
    for v in &spec.volumes {
        names.push(if v.shared {
            l::shared_claim(&v.name)
        } else {
            l::private_claim(&r.slug, &v.name)
        });
    }
    if r.kind == "volume" {
        names.push(l::shared_claim(&r.slug));
    }
    let mut out = Vec::new();
    for n in names {
        if let Some(c) = api.get_opt(&n).await.map_err(|e| kube_unavailable(&e))? {
            let spec = c.spec.clone().unwrap_or_default();
            out.push(ClaimView {
                name: n,
                storage_class: spec.storage_class_name.clone(),
                size: spec
                    .resources
                    .as_ref()
                    .and_then(|r| r.requests.as_ref())
                    .and_then(|r| r.get("storage"))
                    .map(|q| q.0.clone()),
                phase: c.status.as_ref().and_then(|s| s.phase.clone()),
                access_modes: spec.access_modes.unwrap_or_default(),
            });
        }
    }
    Ok(out)
}

/// A path inside a claim.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ClaimPathQuery {
    /// Path relative to the claim's root (default: the root).
    #[serde(default)]
    pub path: String,
}

/// A directory listing.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesClaimListing)]
pub struct ClaimListing {
    /// Normalized path.
    pub path: String,
    /// Entries (directories first).
    pub entries: Vec<files::Entry>,
}

async fn claim_helper(
    state: &AppState,
    r: &Resource,
    claim: &str,
) -> Result<(EnvironmentTarget, kube::Client, String), ApiError> {
    let (t, client) = cluster_of(state, r).await?;
    if !claims(&client, &t.namespace, r)
        .await?
        .iter()
        .any(|c| c.name == claim)
    {
        return Err(CoreError::NotFound {
            kind: "volume",
            id: claim.to_owned(),
        }
        .into());
    }
    let labels = l::resource(
        r.org_id.as_uuid(),
        r.project_id.as_uuid(),
        r.environment_id.as_uuid(),
        r.id.as_uuid(),
        &r.slug,
    );
    let pod = files::helper(
        &client,
        &t.namespace,
        r.id.as_uuid(),
        labels,
        &r.slug,
        claim,
    )
    .await
    .map_err(|m| ApiError::new(ErrorCode::Unavailable, m))?;
    Ok((t, client, pod))
}

/// Lists a directory of a claim, read-only (`volume:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/volumes/{claim}/files", tag = "kubernetes", operation_id = "listClaimFiles",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("claim" = String, Path, description = "Claim name"), ClaimPathQuery),
    responses(
        (status = 200, description = "Listing.", body = ClaimListing),
        (status = 404, description = "No such claim of this resource.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid path.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_claim_files(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((id, claim)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<ClaimPathQuery>,
) -> Result<Json<ClaimListing>, ApiError> {
    let r = load(&state, &caller, id, Permission::VolumeRead).await?;
    let path = kubeify_core::ops::files::normalize_path(&q.path)
        .map_err(|m| ApiError::invalid_field("path", "path_invalid", m))?;
    let (t, client, pod) = claim_helper(&state, &r, &claim).await?;
    let entries = files::list(&client, &t.namespace, &pod, &path)
        .await
        .map_err(|m| ApiError::from(CoreError::Conflict(m)))?;
    Ok(Json(ClaimListing { path, entries }))
}

/// Reads a file of a claim (up to 1 MiB; `x-kubeify-truncated: true`
/// when cut) (`volume:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/volumes/{claim}/files/content", tag = "kubernetes", operation_id = "readClaimFile",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("claim" = String, Path, description = "Claim name"), ClaimPathQuery),
    responses(
        (status = 200, description = "Content (application/octet-stream)."),
        (status = 404, description = "No such claim.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn read_claim_file(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((id, claim)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<ClaimPathQuery>,
) -> Result<Response, ApiError> {
    let r = load(&state, &caller, id, Permission::VolumeRead).await?;
    let path = kubeify_core::ops::files::normalize_path(&q.path)
        .map_err(|m| ApiError::invalid_field("path", "path_invalid", m))?;
    let (t, client, pod) = claim_helper(&state, &r, &claim).await?;
    let (data, truncated) = files::read(&client, &t.namespace, &pod, &path)
        .await
        .map_err(|m| ApiError::from(CoreError::Conflict(m)))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (
                header::HeaderName::from_static("x-kubeify-truncated"),
                truncated.to_string(),
            ),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        data,
    )
        .into_response())
}

/// One run of a CronJob.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesCronRun)]
pub struct CronRunView {
    /// Job name.
    pub name: String,
    /// `running`, `succeeded`, `failed`.
    pub state: String,
    /// Started (RFC 3339).
    pub started_at: Option<String>,
    /// Finished (RFC 3339).
    pub finished_at: Option<String>,
    /// Why it failed.
    pub message: Option<String>,
}

/// Runs.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesCronRunList)]
pub struct CronRunList {
    /// Newest first.
    pub items: Vec<CronRunView>,
}

/// History of a cron job in Kubernetes mode: the Jobs its CronJob created
/// (the cluster keeps the last 10 successful and 10 failed)
/// (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/cron-jobs/{cron_job_id}/runs", tag = "kubernetes", operation_id = "listCronJobRunsInCluster",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("cron_job_id" = Uuid, Path, description = "Cron job ID")),
    responses((status = 200, description = "Runs.", body = CronRunList)),
)]
pub async fn cron_runs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((id, cron)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<CronRunList>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceRead).await?;
    let (t, client) = cluster_of(&state, &r).await?;
    let api: Api<Job> = Api::namespaced(client.clone(), &t.namespace);
    let sel = format!("{}={},{}={cron}", l::RESOURCE, r.id, l::CRON);
    let jobs = api
        .list(&ListParams::default().labels(&sel))
        .await
        .map_err(|e| kube_unavailable(&e))?;
    let mut items: Vec<(Option<String>, CronRunView)> = jobs
        .items
        .into_iter()
        .map(|j| {
            let st = j.status.clone().unwrap_or_default();
            let failed = st
                .conditions
                .iter()
                .flatten()
                .find(|c| c.type_ == "Failed" && c.status == "True");
            let state = if failed.is_some() {
                "failed"
            } else if st.succeeded.unwrap_or(0) > 0 {
                "succeeded"
            } else {
                "running"
            };
            let started = st.start_time.as_ref().map(|t| t.0.to_string());
            (
                started.clone(),
                CronRunView {
                    name: j.metadata.name.clone().unwrap_or_default(),
                    state: state.into(),
                    started_at: started,
                    finished_at: st.completion_time.as_ref().map(|t| t.0.to_string()),
                    message: failed.and_then(|c| c.message.clone()),
                },
            )
        })
        .collect();
    items.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(Json(CronRunList {
        items: items.into_iter().map(|(_, v)| v).collect(),
    }))
}

/// A StorageClass of the cluster.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesStorageClass)]
pub struct StorageClassView {
    /// Name.
    pub name: String,
    /// Provisioner.
    pub provisioner: String,
    /// The cluster's default class.
    pub default: bool,
    /// Claims can grow.
    pub allow_expansion: bool,
}

/// StorageClasses.
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = KubernetesStorageClassList)]
pub struct StorageClassList {
    /// Classes.
    pub items: Vec<StorageClassView>,
}

/// StorageClasses of the cluster the resource's environment deploys to
/// (the storage class picker; `resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/kubernetes/storage-classes", tag = "kubernetes", operation_id = "listStorageClasses",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Classes.", body = StorageClassList),
        (status = 409, description = "Docker mode.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn storage_classes(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<StorageClassList>, ApiError> {
    let r = load(&state, &caller, id, Permission::ResourceRead).await?;
    let (_, client) = cluster_of(&state, &r).await?;
    let api: Api<k8s_openapi::api::storage::v1::StorageClass> = Api::all(client);
    let list = api
        .list(&ListParams::default())
        .await
        .map_err(|e| kube_unavailable(&e))?;
    Ok(Json(StorageClassList {
        items: list
            .items
            .into_iter()
            .map(|c| StorageClassView {
                default: c
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get("storageclass.kubernetes.io/is-default-class"))
                    .is_some_and(|v| v == "true"),
                name: c.metadata.name.unwrap_or_default(),
                provisioner: c.provisioner,
                allow_expansion: c.allow_volume_expansion.unwrap_or(false),
            })
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s::render::Kind;

    fn obj(kind: Kind, name: &str, body: Value) -> Object {
        Object {
            kind,
            name: name.into(),
            namespace: Some("ns".into()),
            body,
            sensitive: kind == Kind::Secret,
            legacy_name: None,
        }
    }

    /// Security review (low): without `env:read` the manifest view hides
    /// the values of the ConfigMaps that become environment variables,
    /// like deployment snapshots; file ConfigMaps and Secrets keep their
    /// usual handling.
    #[test]
    fn env_config_maps_are_hidden_without_env_read() {
        let deployment = obj(
            Kind::Deployment,
            "web",
            json!({"spec": {"template": {"spec": {"containers": [{
                "name": "web",
                "envFrom": [{"configMapRef": {"name": "web-env"}},
                            {"secretRef": {"name": "web-secret-env"}}],
                "env": [{"name": "X", "valueFrom": {"configMapKeyRef": {"name": "extra", "key": "x"}}}],
            }]}}}}),
        );
        let env_cm = obj(
            Kind::ConfigMap,
            "web-env",
            json!({"data": {"LOG_LEVEL": "debug", "API_URL": "https://internal"}}),
        );
        let extra = obj(
            Kind::ConfigMap,
            "extra",
            json!({"binaryData": {"x": "AAEC"}}),
        );
        let files = obj(
            Kind::ConfigMap,
            "web-files",
            json!({"data": {"app.conf": "a=1"}}),
        );
        let secret = obj(
            Kind::Secret,
            "web-secret-env",
            json!({"data": {"P": "cGFzcw=="}}),
        );
        let all = vec![deployment, env_cm, extra, files, secret];

        let mut names = std::collections::BTreeSet::new();
        for o in &all {
            env_config_map_refs(&o.body, &mut names);
        }
        assert_eq!(names.into_iter().collect::<Vec<_>>(), ["extra", "web-env"]);
        let hide = Hide {
            env_config_maps: ["extra".to_owned(), "web-env".to_owned()].into(),
        };
        let shown = |h: &Hide, i: usize| serde_yaml_ng::to_string(&h.apply(&all[i])).unwrap();
        let env_yaml = shown(&hide, 1);
        assert!(
            !env_yaml.contains("debug") && !env_yaml.contains("internal"),
            "{env_yaml}"
        );
        assert!(env_yaml.contains("LOG_LEVEL"), "names stay: {env_yaml}");
        assert!(!shown(&hide, 2).contains("AAEC"));
        assert!(shown(&hide, 3).contains("a=1"), "file ConfigMaps are kept");
        assert!(
            !shown(&hide, 4).contains("cGFzcw=="),
            "Secrets stay redacted"
        );
        // With env:read (an empty set) the values are shown.
        assert!(shown(&Hide::default(), 1).contains("debug"));
        assert!(!shown(&Hide::default(), 4).contains("cGFzcw=="));
    }
}
