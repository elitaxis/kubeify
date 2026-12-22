//! Containers: every Kubeify-managed container on a server, and actions on
//! one container of a resource. Volume file browser.

use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use kubeify_core::authz::{self, Permission, authorize_pool_read};
use kubeify_core::deploy::naming;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::ops::files::normalize_path;
use kubeify_core::{Error as CoreError, ErrorCode, ResourceId, ServerId};
use kubeify_db::deploy::{self as ddb, Resource};
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::resources::{load_authorized, resource_target};
use crate::actor::Caller;
use crate::agents::commands::{AgentCommand, CommandOutcome, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, Mutation};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

/// Largest upload through the API.
pub const MAX_UPLOAD: usize = 1024 * 1024;
/// Largest preview (`GET .../content`).
pub const MAX_PREVIEW: u64 = 1024 * 1024;
/// Largest download (`?download=true`).
pub const MAX_DOWNLOAD: u64 = 4 * 1024 * 1024;

fn unavailable(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, msg)
}

async fn run(
    state: &AppState,
    server: ServerId,
    cmd: &AgentCommand,
    timeout: Duration,
    who: &Caller,
) -> Result<CommandOutcome, ApiError> {
    let hub = state.agents.as_ref().ok_or_else(|| {
        unavailable("Server connections are off. Ask a Kubeify admin to turn them on.")
    })?;
    let out = hub
        .run(
            server,
            cmd,
            &DispatchOptions {
                deliver_within: Duration::from_secs(15),
                timeout: Some(timeout),
                idempotency_key: None,
                requested_by: who
                    .user_id()
                    .map_or_else(|| "api".to_owned(), |u| format!("user:{u}")),
            },
        )
        .await
        .map_err(|e| {
            unavailable(format!(
                "The server didn’t respond. Check its connection. Details: {e}"
            ))
        })?;
    Ok(out)
}

fn failed(o: &CommandOutcome) -> ApiError {
    let code = o.error_code.as_deref().unwrap_or("");
    let msg = o.error_message.clone().unwrap_or_else(|| {
        format!(
            "The server finished the command with this result: {}",
            o.state.as_str()
        )
    });
    match code {
        "container_not_found" | "volume_not_found" => ApiError::from(CoreError::NotFound {
            kind: if code.starts_with("volume") {
                "volume"
            } else {
                "container"
            },
            id: msg,
        }),
        "container_not_managed" | "volume_not_managed" => {
            ApiError::new(ErrorCode::PermissionDenied, msg)
        }
        "path_invalid" | "not_a_file" | "file_too_large" => {
            ApiError::invalid_field("path", code, msg)
        }
        "agent_unavailable" | "docker_unavailable" => unavailable(msg),
        _ => ApiError::from(CoreError::Conflict(msg)),
    }
}

/// A container on a server.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServerContainerView {
    /// Name.
    pub name: String,
    /// Short ID.
    pub id: String,
    /// `replica`, `hook`, `job`, `files`, `edge`, `probe`, `build`, ...
    pub role: String,
    /// Resource (when the caller can see it).
    pub resource_id: Option<Uuid>,
    /// Its slug (when visible).
    pub resource_slug: Option<String>,
    /// `running`, `exited`, ...
    pub state: String,
    /// `healthy`, `unhealthy`, `starting`, `none`.
    pub health: String,
    /// Restarts.
    pub restart_count: u32,
    /// CPU (percent of one core × cores).
    pub cpu_percent: f64,
    /// Memory in use.
    pub memory_bytes: u64,
    /// Memory limit.
    pub memory_limit_bytes: u64,
    /// Image.
    pub image: String,
    /// Replica index.
    pub replica: u32,
}

/// Containers of a server.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServerContainers {
    /// Containers (unless the caller manages the server pool: only those
    /// of resources the caller can see; Kubeify's helpers and unlabeled
    /// containers are omitted).
    pub items: Vec<ServerContainerView>,
    /// Sampled at.
    #[serde(with = "time::serde::rfc3339")]
    pub sampled_at: OffsetDateTime,
}

/// Every Kubeify-managed container on a server with state, restarts and
/// CPU/memory, asked from its agent now (pool read: `instance:servers` or
/// org-level `server:read`).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/containers", tag = "operations", operation_id = "listServerContainers",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    responses(
        (status = 200, description = "Containers.", body = ServerContainers),
        (status = 403, description = "No access to the server pool.", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The server's agent is not reachable.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_server_containers(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<ServerContainers>, ApiError> {
    authorize_pool_read(&caller.actor).map_err(|d| ApiError::from(CoreError::from(d)))?;
    let pool_admin = caller
        .authorize_instance(kubeify_core::authz::InstancePermission::Servers)
        .is_ok();
    let server = ServerId::from_uuid(server_id);
    let out = run(
        &state,
        server,
        &AgentCommand::DockerResourceStatus(Box::new(pb::DockerResourceStatus {
            resource_ids: Vec::new(),
            include_usage: true,
            all_roles: true,
        })),
        Duration::from_secs(60),
        &caller,
    )
    .await?;
    let Some(CommandOutput::DockerResourceStatus(report)) = out.output.as_ref() else {
        return Err(failed(&out));
    };
    let mut items = Vec::new();
    let mut seen: std::collections::BTreeMap<String, Option<Resource>> =
        std::collections::BTreeMap::new();
    for c in &report.containers {
        let resource = match c.resource_id.parse::<Uuid>() {
            Ok(id) => {
                if !seen.contains_key(&c.resource_id) {
                    let r = ddb::get_resource(&state.pool, ResourceId::from_uuid(id)).await?;
                    seen.insert(c.resource_id.clone(), r);
                }
                seen.get(&c.resource_id).cloned().flatten()
            }
            Err(_) => None,
        };
        let visible = resource.as_ref().filter(|r| {
            authz::authorize(&caller.actor, Permission::ResourceRead, &resource_target(r)).is_ok()
        });
        // Pool admins see everything (helpers and unlabeled containers
        // too); everyone else only containers of resources they can see.
        if visible.is_none() && !pool_admin {
            continue;
        }
        items.push(ServerContainerView {
            name: c.name.clone(),
            id: c.id.chars().take(12).collect(),
            role: c.role.clone(),
            resource_id: visible.map(|r| r.id.as_uuid()),
            resource_slug: visible.map(|r| r.slug.clone()),
            state: c.state.clone(),
            health: c.health.clone(),
            restart_count: c.restart_count,
            cpu_percent: (c.cpu_percent * 10.0).round() / 10.0,
            memory_bytes: c.memory_bytes,
            memory_limit_bytes: c.memory_limit_bytes,
            image: c.image.clone(),
            replica: c.replica,
        });
    }
    Ok(Json(ServerContainers {
        items,
        sampled_at: OffsetDateTime::now_utc(),
    }))
}

/// An action on one container.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainerActionRequest {
    /// `start`, `stop`, `restart` or `remove`.
    pub action: String,
    /// For `remove`: the container's name, typed to confirm.
    #[serde(default)]
    pub confirm: Option<String>,
}

/// Result of a container action.
#[derive(Debug, Serialize, ToSchema)]
pub struct ContainerActionResult {
    /// Container.
    pub container: String,
    /// What was done.
    pub action: String,
}

/// Starts, stops, restarts or removes one container of a resource
/// (`resource:operate`; audited). Only Kubeify-managed containers of this
/// resource are accepted (the agent checks the labels). Removing needs the
/// container's name in `confirm`; a removed replica is replaced at the
/// next deploy, restart or scale.
///
/// `start` and `restart` run a workload, so they pass the checks a start
/// of the resource makes: the runtime policy (against the current
/// release) and the quotas; on a stopped resource they are refused
/// (`resource_stopped`: use Start on the resource). `stop` and `remove`
/// are raw operations.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/containers/{container}/actions", tag = "operations", operation_id = "containerAction",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("container" = String, Path, description = "Container name")),
    request_body = ContainerActionRequest,
    responses(
        (status = 200, description = "Done.", body = ContainerActionResult),
        (status = 403, description = "Missing resource:operate, not a container of this resource, or refused by a runtime policy or quota (`policy_violation`, `quota_exceeded`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource or container.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Start or restart of a stopped resource's container (`resource_stopped`) or of a resource without a release (`not_deployed`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Unknown action or missing confirmation.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn container_action(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((resource_id, container)): ApiPath<(Uuid, String)>,
    ApiJson(req): ApiJson<ContainerActionRequest>,
) -> Result<Json<ContainerActionResult>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceOperate,
    )
    .await?;
    if !matches!(req.action.as_str(), "start" | "stop" | "restart" | "remove") {
        return Err(ApiError::invalid_field(
            "action",
            "invalid_action",
            "Choose start, stop, restart or remove.",
        ));
    }
    if req.action == "remove" {
        super::common::check_confirm(req.confirm.as_deref().unwrap_or(""), &container)?;
    }
    if matches!(req.action.as_str(), "start" | "restart") {
        guard_container_start(&state, &r).await?;
    }
    let server = r.server_id.ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "Choose a server for this resource first.".into(),
        ))
    })?;
    let grace = serde_json::from_value::<ResourceSpec>(r.spec.clone())
        .map(|s| s.stop_grace_seconds)
        .unwrap_or(10);
    let out = run(
        &state,
        server,
        &AgentCommand::DockerContainerAction(Box::new(pb::DockerContainerAction {
            resource_id: r.id.to_string(),
            container: container.clone(),
            action: req.action.clone(),
            stop_grace_seconds: grace,
            edge: Some(crate::deploy::edge_settings(&state.config.deploy)),
        })),
        Duration::from_secs(u64::from(grace) + 60),
        &caller,
    )
    .await?;
    if out.state != kubeify_db::servers::CommandState::Succeeded {
        return Err(failed(&out));
    }
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new(format!("container.{}", req.action), resource_audit(&r))
                .metadata(json!({"container": container, "server_id": server})),
        )
        .await?;
    crate::deploy::status::refresh(&state, r.id).await;
    Ok(Json(ContainerActionResult {
        container,
        action: req.action,
    }))
}

/// What a start of the resource checks, for starting or restarting one of
/// its containers: not stopped (the desired state wins: use Start on the
/// resource), a current release, its runtime policy, and the quotas (under
/// the project's quota lock, against the current release's replicas).
async fn guard_container_start(state: &AppState, r: &Resource) -> Result<(), ApiError> {
    let conflict = |msg: &str, reason: &str| {
        ApiError::from(CoreError::Conflict(msg.into())).with_extension("reason", json!(reason))
    };
    let release = match r.current_deployment_id {
        Some(id) => ddb::get_deployment(&state.pool, id).await?,
        None => None,
    };
    let Some(release) = release else {
        return Err(conflict(
            "Deploy this resource before starting it.",
            "not_deployed",
        ));
    };
    let spec = crate::deploy::snapshot::spec_of(&release.config)
        .or_else(|_| serde_json::from_value::<ResourceSpec>(r.spec.clone()))
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    crate::deploy::policy::enforce_resource(&state.pool, r, &spec)
        .await
        .map_err(crate::deploy::controls::policy_refusal)?;
    let mut quota_spec = spec;
    quota_spec.replicas = u32::try_from(release.replicas.max(0)).unwrap_or(0);
    // Checked (and the desired state read again) under the resource lock;
    // nothing is written.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let locked = ddb::lock_resource(&mut tx, r.id)
        .await?
        .filter(|x| x.deleted_at.is_none())
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "resource",
                id: r.id.to_string(),
            })
        })?;
    if locked.desired_state == "stopped" {
        return Err(conflict(
            "Select Start on the stopped resource. Starting just one copy would skip safety checks.",
            "resource_stopped",
        ));
    }
    crate::deploy::controls::quota::enforce(&mut tx, &locked, &quota_spec, true).await?;
    tx.rollback().await.map_err(kubeify_db::DbError::from)?;
    Ok(())
}

// ------------------------------------------------------------ volumes

/// A volume of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct VolumeView {
    /// Name to use in the file API (the volume's name in the spec, or the
    /// volume resource's slug).
    pub name: String,
    /// Docker volume.
    pub docker_name: String,
    /// Where it is mounted in the resource's containers (empty for a
    /// `volume` resource).
    pub mount_path: String,
}

/// Volumes of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct VolumeList {
    /// Volumes the file browser can open.
    pub items: Vec<VolumeView>,
    /// The caller may change files (`volume:write`).
    pub writable: bool,
}

fn volumes_of(r: &Resource) -> Vec<VolumeView> {
    if r.kind == "volume" {
        return vec![VolumeView {
            name: r.slug.clone(),
            docker_name: naming::shared_volume(r.id.as_uuid()),
            mount_path: String::new(),
        }];
    }
    serde_json::from_value::<ResourceSpec>(r.spec.clone())
        .map(|s| {
            s.volumes
                .iter()
                .filter(|v| !v.shared)
                .map(|v| VolumeView {
                    name: v.name.clone(),
                    docker_name: naming::private_volume(r.id.as_uuid(), &v.name),
                    mount_path: v.path.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Volumes of a resource the file browser can open (`volume:read`).
/// Volumes shared from a `volume` resource are browsed there.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/volumes", tag = "operations", operation_id = "listVolumes",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Volumes.", body = VolumeList),
        (status = 403, description = "Missing volume:read.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_volumes(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<VolumeList>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::VolumeRead,
    )
    .await?;
    Ok(Json(VolumeList {
        items: volumes_of(&r),
        writable: caller
            .authorize(Permission::VolumeWrite, &resource_target(&r))
            .is_ok(),
    }))
}

/// A path in a volume.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PathQuery {
    /// Path relative to the volume root (`""` or `/` = the root). `..` is
    /// refused.
    #[serde(default)]
    pub path: String,
    /// Content: return as an attachment (up to 4 MiB) instead of a preview
    /// (up to 1 MiB, cut).
    #[serde(default)]
    pub download: bool,
}

/// An entry in a directory.
#[derive(Debug, Serialize, ToSchema)]
pub struct FileEntry {
    /// Name.
    pub name: String,
    /// `file`, `dir`, `symlink`, `other`.
    pub kind: String,
    /// Size in bytes.
    pub size: u64,
    /// Modified.
    #[serde(with = "time::serde::rfc3339::option")]
    pub modified_at: Option<OffsetDateTime>,
    /// Permission bits.
    pub mode: u32,
    /// Symlink target (never followed).
    pub target: String,
}

/// A listing.
#[derive(Debug, Serialize, ToSchema)]
pub struct FileListing {
    /// Normalized path.
    pub path: String,
    /// `dir`, `file`, `symlink`, `other` or `missing`.
    pub kind: String,
    /// Entries (directories; a file lists itself).
    pub entries: Vec<FileEntry>,
    /// More than 1000 entries: the list is cut.
    pub truncated: bool,
}

/// Clears a volume file command's data once it finishes when the request
/// waiting for it is dropped (or gave up) first.
struct ForgetFileCommand {
    state: AppState,
    id: kubeify_core::AgentCommandId,
    armed: bool,
}

impl Drop for ForgetFileCommand {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let state = self.state.clone();
        let id = self.id;
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            if let Some(hub) = state.agents.as_ref() {
                let _ = hub.wait(id, Duration::from_secs(300)).await;
            }
            if let Err(e) = kubeify_db::ops::forget_command_data(&state.pool, id.as_uuid()).await {
                tracing::warn!(error = %e, "cannot clear a file command's data");
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn volume_op(
    state: &AppState,
    caller: &Caller,
    r: &Resource,
    volume: &str,
    op: &str,
    path: &str,
    limit: u64,
    data: Vec<u8>,
) -> Result<pb::VolumeFilesResult, ApiError> {
    let v = volumes_of(r)
        .into_iter()
        .find(|v| v.name == volume)
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "volume",
                id: volume.to_owned(),
            })
        })?;
    let server = r.server_id.ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "Choose a server for this resource first.".into(),
        ))
    })?;
    let hub = state.agents.as_ref().ok_or_else(|| {
        unavailable("Server connections are off. Ask a Kubeify admin to turn them on.")
    })?;
    let timeout = Duration::from_secs(120);
    let opts = DispatchOptions {
        deliver_within: Duration::from_secs(15),
        timeout: Some(timeout),
        idempotency_key: None,
        requested_by: caller
            .user_id()
            .map_or_else(|| "api".to_owned(), |u| format!("user:{u}")),
    };
    let rec = hub
        .dispatch(
            server,
            &AgentCommand::DockerVolumeFiles(Box::new(pb::DockerVolumeFiles {
                volume: v.docker_name,
                resource_id: r.id.to_string(),
                op: op.to_owned(),
                path: path.to_owned(),
                limit,
                data,
                helper_image: state.config.deploy.probe_image.clone(),
                mode: 0,
            })),
            &opts,
        )
        .await
        .map_err(|e| {
            unavailable(format!(
                "The server didn’t respond. Check its connection. Details: {e}"
            ))
        })?;
    // File contents never stay in the command history: cleared below, or
    // by the guard when this request is dropped first (the client went
    // away), or by housekeeping after a crash.
    let mut guard = ForgetFileCommand {
        state: state.clone(),
        id: rec.id,
        armed: true,
    };
    let out = hub
        .wait(
            rec.id,
            timeout + opts.deliver_within + Duration::from_secs(10),
        )
        .await
        .map_err(|e| {
            unavailable(format!(
                "The server didn’t respond. Check its connection. Details: {e}"
            ))
        })?;
    guard.armed = false;
    if let Err(e) = kubeify_db::ops::forget_command_data(&state.pool, out.id.as_uuid()).await {
        tracing::warn!(error = %e, "cannot clear a file command's data");
    }
    match out.output {
        Some(CommandOutput::VolumeFiles(f))
            if out.state == kubeify_db::servers::CommandState::Succeeded =>
        {
            Ok(*f)
        }
        _ => Err(failed(&out)),
    }
}

fn checked_path(p: &str) -> Result<String, ApiError> {
    normalize_path(p).map_err(|m| ApiError::invalid_field("path", "path_invalid", m))
}

fn ts(t: Option<&prost_types::Timestamp>) -> Option<OffsetDateTime> {
    t.and_then(|t| OffsetDateTime::from_unix_timestamp(t.seconds).ok())
}

/// Lists a directory of a volume (`volume:read`). Runs in a short-lived
/// helper container that mounts only this volume, read-only; symlinks are
/// shown, never followed outside it.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/volumes/{volume}/files", tag = "operations", operation_id = "listFiles",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("volume" = String, Path, description = "Volume name"), PathQuery),
    responses(
        (status = 200, description = "Listing.", body = FileListing),
        (status = 403, description = "Missing volume:read.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource or volume.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid path (e.g. `..`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_files(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((resource_id, volume)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> Result<Json<FileListing>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::VolumeRead,
    )
    .await?;
    let path = checked_path(&q.path)?;
    let f = volume_op(&state, &caller, &r, &volume, "list", &path, 0, Vec::new()).await?;
    Ok(Json(FileListing {
        path,
        kind: f.kind,
        truncated: f.truncated,
        entries: f
            .entries
            .into_iter()
            .map(|e| FileEntry {
                modified_at: ts(e.modified_at.as_ref()),
                name: e.name,
                kind: e.kind,
                size: e.size,
                mode: e.mode,
                target: e.target,
            })
            .collect(),
    }))
}

/// Reads a file of a volume (`volume:read`): a preview of up to 1 MiB
/// (`x-kubeify-truncated: true` when cut), or with `download=true` an
/// attachment of up to 4 MiB (larger files: 413).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/volumes/{volume}/files/content", tag = "operations", operation_id = "readFile",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("volume" = String, Path, description = "Volume name"), PathQuery),
    responses(
        (status = 200, description = "File content.", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 404, description = "No such file.", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "Too large to download through the API.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid path or not a regular file.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn read_file(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((resource_id, volume)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> Result<Response, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::VolumeRead,
    )
    .await?;
    let path = checked_path(&q.path)?;
    if path.is_empty() {
        return Err(ApiError::invalid_field(
            "path",
            "not_a_file",
            "Choose a file inside the top folder.",
        ));
    }
    let limit = if q.download {
        MAX_DOWNLOAD
    } else {
        MAX_PREVIEW
    };
    let f = volume_op(
        &state,
        &caller,
        &r,
        &volume,
        "read",
        &path,
        limit,
        Vec::new(),
    )
    .await?;
    if f.kind == "missing" {
        return Err(ApiError::from(CoreError::NotFound {
            kind: "file",
            id: path,
        }));
    }
    if q.download && f.truncated {
        return Err(ApiError::http(
            StatusCode::PAYLOAD_TOO_LARGE,
            Some(format!(
                "{path} contains {} bytes. The download limit is 4 MiB.",
                f.size
            )),
        ));
    }
    let name = path
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .replace(['"', '\\'], "_");
    let mut resp = (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                if q.download {
                    format!("attachment; filename=\"{name}\"")
                } else {
                    "inline".to_owned()
                },
            ),
        ],
        f.data,
    )
        .into_response();
    if let Ok(v) = http::HeaderValue::from_str(&f.truncated.to_string()) {
        resp.headers_mut().insert("x-kubeify-truncated", v);
    }
    if let Ok(v) = http::HeaderValue::from_str(&f.size.to_string()) {
        resp.headers_mut().insert("x-kubeify-file-size", v);
    }
    Ok(resp)
}

/// Result of a file change.
#[derive(Debug, Serialize, ToSchema)]
pub struct FileChange {
    /// Path.
    pub path: String,
    /// Bytes written (writes).
    pub size: u64,
}

async fn audit_file(
    state: &AppState,
    caller: &Caller,
    r: &Resource,
    action: &str,
    volume: &str,
    path: &str,
    extra: serde_json::Value,
) -> Result<(), ApiError> {
    let mut meta = json!({"volume": volume, "path": path});
    if let (Some(m), Some(e)) = (meta.as_object_mut(), extra.as_object()) {
        m.extend(e.clone());
    }
    Mutation::begin(&state.pool, caller)
        .await?
        .commit(AuditEntry::new(format!("volume.{action}"), resource_audit(r)).metadata(meta))
        .await
}

/// Writes (creates or replaces) a file in a volume (`volume:write`;
/// audited with its size and SHA-256). The body is the raw content, at
/// most 1 MiB; missing parent directories are created.
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/volumes/{volume}/files/content", tag = "operations", operation_id = "writeFile",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("volume" = String, Path, description = "Volume name"), PathQuery),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses(
        (status = 200, description = "Written.", body = FileChange),
        (status = 403, description = "Missing volume:write.", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "Larger than 1 MiB.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid path.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn write_file(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((resource_id, volume)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<PathQuery>,
    body: Bytes,
) -> Result<Json<FileChange>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::VolumeWrite,
    )
    .await?;
    let path = checked_path(&q.path)?;
    if path.is_empty() {
        return Err(ApiError::invalid_field(
            "path",
            "path_invalid",
            "Enter a file name.",
        ));
    }
    if body.len() > MAX_UPLOAD {
        return Err(ApiError::http(
            StatusCode::PAYLOAD_TOO_LARGE,
            Some("Upload up to 1 MiB at a time.".into()),
        ));
    }
    let sha = hex::encode(Sha256::digest(&body));
    let f = volume_op(
        &state,
        &caller,
        &r,
        &volume,
        "write",
        &path,
        0,
        body.to_vec(),
    )
    .await?;
    audit_file(
        &state,
        &caller,
        &r,
        "file_write",
        &volume,
        &path,
        json!({"size": f.size, "sha256": sha}),
    )
    .await?;
    Ok(Json(FileChange { path, size: f.size }))
}

/// Deletes a file or directory (recursively) in a volume (`volume:write`;
/// audited). The volume root cannot be deleted.
#[utoipa::path(
    delete, path = "/api/v1/resources/{resource_id}/volumes/{volume}/files", tag = "operations", operation_id = "deleteFile",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("volume" = String, Path, description = "Volume name"), PathQuery),
    responses(
        (status = 200, description = "Deleted.", body = FileChange),
        (status = 403, description = "Missing volume:write.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid path.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_file(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((resource_id, volume)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> Result<Json<FileChange>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::VolumeWrite,
    )
    .await?;
    let path = checked_path(&q.path)?;
    if path.is_empty() {
        return Err(ApiError::invalid_field(
            "path",
            "path_invalid",
            "You can’t delete the top folder of a storage volume.",
        ));
    }
    volume_op(&state, &caller, &r, &volume, "delete", &path, 0, Vec::new()).await?;
    audit_file(
        &state,
        &caller,
        &r,
        "file_delete",
        &volume,
        &path,
        json!({}),
    )
    .await?;
    Ok(Json(FileChange { path, size: 0 }))
}

/// Creates a directory (and its parents) in a volume (`volume:write`;
/// audited).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/volumes/{volume}/directories", tag = "operations", operation_id = "makeDirectory",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), ("volume" = String, Path, description = "Volume name"), PathQuery),
    responses(
        (status = 201, description = "Created.", body = FileChange),
        (status = 403, description = "Missing volume:write.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid path.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn make_directory(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath((resource_id, volume)): ApiPath<(Uuid, String)>,
    ApiQuery(q): ApiQuery<PathQuery>,
) -> Result<(StatusCode, Json<FileChange>), ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::VolumeWrite,
    )
    .await?;
    let path = checked_path(&q.path)?;
    if path.is_empty() {
        return Err(ApiError::invalid_field(
            "path",
            "path_invalid",
            "Enter a folder name.",
        ));
    }
    volume_op(&state, &caller, &r, &volume, "mkdir", &path, 0, Vec::new()).await?;
    audit_file(&state, &caller, &r, "mkdir", &volume, &path, json!({})).await?;
    Ok((StatusCode::CREATED, Json(FileChange { path, size: 0 })))
}
