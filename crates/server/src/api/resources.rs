//! Resources (apps, services, volumes; databases and cron jobs reserved):
//! configuration, placement, host ports, registry credentials, file mounts
//! and live container status. Deploying them lives in `deployments`.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{self, InstancePermission, Permission, Target, authorize_pool_read};
use kubeify_core::deploy::exposure::{ComposeReach, ExposureKind};
use kubeify_core::deploy::spec::{
    MAX_FILE_BYTES, Placement, RESERVED_RESOURCE_SLUGS, ResourceKind, ResourceSpec, Source,
};
use kubeify_core::deploy::{DeploymentState, ports as core_ports};
use kubeify_core::validate::ImageRef;
use kubeify_core::{EnvironmentId, Error as CoreError, ResourceId, ServerId};
use kubeify_db::deploy::{self as db, Resource, StoredFile};
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{
    ConfirmRequest, Fields, check_confirm, check_description, conflict_on_unique, load_environment,
    name_and_slug,
};
use super::image_updates::{ImageUpdatesRequest, configure_image_tag};
use crate::actor::Caller;
use crate::audit::{self, AuditEntry, Mutation};
use crate::deploy::ops::resource_audit;
use crate::deploy::{placement, snapshot};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

fn internal(e: impl std::error::Error + Send + Sync + 'static) -> ApiError {
    CoreError::internal(e).into()
}

/// A resource's authorization target.
#[must_use]
pub fn resource_target(r: &Resource) -> Target {
    Target::Resource {
        org_id: r.org_id,
        project_id: r.project_id,
        environment_id: r.environment_id,
        resource_id: r.id,
    }
}

/// Loads a resource the caller may see (a grant on it or above it).
/// Resources of deleted environments/projects are 404; deleted resources
/// only with `deleted`.
pub async fn load_resource(
    state: &AppState,
    caller: &Caller,
    id: ResourceId,
    deleted: bool,
) -> Result<Resource, ApiError> {
    let r = db::get_resource(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("resource", id))?;
    if !authz::visible(&caller.actor, &resource_target(&r)) {
        return Err(not_found("resource", id));
    }
    if r.deleted_at.is_some() != deleted {
        return Err(not_found("resource", id));
    }
    let env = tenancy::get_environment(&state.pool, r.environment_id).await?;
    let project = tenancy::get_project(&state.pool, r.project_id).await?;
    if env.is_none_or(|e| e.deleted_at.is_some()) || project.is_none_or(|p| p.deleted_at.is_some())
    {
        return Err(not_found("resource", id));
    }
    Ok(r)
}

/// Loads a resource and checks `permission` on it.
pub async fn load_authorized(
    state: &AppState,
    caller: &Caller,
    id: ResourceId,
    permission: Permission,
) -> Result<Resource, ApiError> {
    let r = load_resource(state, caller, id, false).await?;
    caller.authorize(permission, &resource_target(&r))?;
    Ok(r)
}

/// A published port.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PortView {
    /// `tcp` or `udp`.
    pub protocol: String,
    /// Host port on the resource's server.
    pub host_port: i32,
    /// Container port it reaches.
    pub container_port: i32,
}

/// Registry credentials as shown (never the password).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RegistryView {
    /// Registry host.
    pub server: String,
    /// User name.
    pub username: String,
}

/// A file mount.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FileView {
    /// Path in the container.
    pub path: String,
    /// Secret (content masked; reveal with `POST /resources/{id}/files/reveal`).
    pub secret: bool,
    /// Content (non-secret files only).
    pub content: Option<String>,
    /// Size in bytes (secret files: of the ciphertext's plaintext is not
    /// disclosed; `null`).
    pub size: Option<usize>,
}

/// One container of a resource.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ContainerView {
    /// Container name.
    pub name: String,
    /// Short container ID.
    pub id: String,
    /// Release it runs.
    pub deployment_id: String,
    /// Replica index.
    pub replica: u32,
    /// `running`, `exited`, `restarting`, ...
    pub state: String,
    /// `healthy`, `unhealthy`, `starting`, `none`.
    pub health: String,
    /// Restarts since creation.
    pub restart_count: u32,
    /// Start time.
    pub started_at: Option<String>,
    /// CPU usage (percent of one core × cores).
    pub cpu_percent: f64,
    /// Memory in use.
    pub memory_bytes: u64,
    /// Memory limit.
    pub memory_limit_bytes: u64,
    /// Image.
    pub image: String,
    /// Last exit code.
    pub exit_code: i64,
}

/// Reported status of a resource.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ResourceStatusView {
    /// `running`, `degraded`, `failed`, `stopped`.
    pub state: String,
    /// Replicas wanted.
    pub desired: u32,
    /// Replicas running.
    pub running: u32,
    /// Replicas running and not unhealthy. During a rolling update only
    /// the serving release's replicas count (`running` too).
    pub healthy: u32,
    /// Replicas of an older release still running while they drain.
    #[serde(default)]
    pub draining: u32,
    /// Replicas of a newer release still starting (not yet serving).
    #[serde(default)]
    pub starting: u32,
    /// Plain-language summary ("Running, 2 of 2 healthy", "Running, 1 of
    /// 1 healthy, 1 draining").
    pub summary: String,
    /// Containers.
    pub containers: Vec<ContainerView>,
}

/// A resource.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Resource)]
pub struct ResourceView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Environment.
    pub environment_id: Uuid,
    /// Kind.
    pub kind: ResourceKind,
    /// Slug (also its hostname inside the environment).
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Server it runs on (D11: exactly one).
    pub server_id: Option<Uuid>,
    /// Requested placement.
    pub placement: Placement,
    /// Configuration.
    pub spec: ResourceSpec,
    /// Published host ports.
    pub ports: Vec<PortView>,
    /// Who can reach it from outside its environment (decision n56),
    /// resolved from its domains, published ports, `host_network` and, for
    /// a compose stack, its services' `network_mode: host` and published
    /// ports.
    pub exposure: ExposureView,
    /// Private registry credentials (password never returned).
    pub registry: Option<RegistryView>,
    /// File mounts.
    pub files: Vec<FileView>,
    /// `running` or `stopped`.
    pub desired_state: String,
    /// Current release.
    pub current_deployment_id: Option<Uuid>,
    /// The current release (number, commit, when it was deployed) and the
    /// latest deployment of any kind (`null` before the first deploy), so
    /// lists need no extra calls.
    pub release: Option<ReleaseSummaryView>,
    /// Last reported status.
    pub status: Option<ResourceStatusView>,
    /// When the status was reported.
    #[serde(with = "time::serde::rfc3339::option")]
    pub status_at: Option<OffsetDateTime>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// Soft-deleted at.
    #[serde(with = "time::serde::rfc3339::option")]
    pub deleted_at: Option<OffsetDateTime>,
    /// Purged after.
    #[serde(with = "time::serde::rfc3339::option")]
    pub purge_after: Option<OffsetDateTime>,
}

/// Who can reach a resource from outside its environment.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ResourceExposure)]
pub struct ExposureView {
    /// `public-domain` (at `domain`), `tailscale-domain` (at `domain`, only
    /// for the server's tailnet), `public-port` (at the server's
    /// address on `ports`), `public-host-network` (on the host's network:
    /// every port it listens on) or `private` (only the resources of its
    /// environment reach it).
    pub kind: ExposureKind,
    /// The name shown as its address (`public-domain`, `tailscale-domain`;
    /// a public one before a Tailscale-only one): its first
    /// own name, else its generated one, else (when it has only wildcard
    /// names) its first wildcard, as `*.example.com`.
    pub domain: Option<ExposedDomainView>,
    /// Published host ports (`public-port`): the ones allocated on its
    /// server, else the ones it asks for. Empty when a published port's
    /// number is assigned at deploy.
    pub ports: Vec<u16>,
    /// Compose services that make the stack public this way.
    pub services: Vec<String>,
}

/// A resource's public name.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ExposedDomainView {
    /// Domain ID.
    pub id: Uuid,
    /// Host name.
    pub hostname: String,
    /// Path prefix.
    pub path_prefix: String,
    /// `custom`, `generated` or `preview`.
    pub kind: String,
    /// The URL it answers at.
    pub url: String,
    /// Tailscale only, but a server has not confirmed yet that it stopped
    /// answering it on the internet (`access_problem: not_applied` of the
    /// domain, n94).
    pub may_be_public: bool,
}

/// Resolves who can reach `r` (see [`ExposureView`]).
async fn exposure(
    state: &AppState,
    r: &Resource,
    spec: &ResourceSpec,
    allocated: &[u16],
    domains: &[kubeify_db::routing::Domain],
    maybe_public: &HashSet<String>,
) -> Result<ExposureView, ApiError> {
    // The address to show: its own name before a generated one, and a
    // wildcard only when it has nothing else (a wildcard still routes every
    // name under it, so it makes the resource public).
    // What is public is shown before what only the tailnet reaches (n94).
    let has_public = domains.iter().any(|d| !d.tailscale());
    let domains: Vec<_> = domains
        .iter()
        .filter(|d| has_public != d.tailscale())
        .collect();
    let named: Vec<_> = domains
        .iter()
        .filter(|d| !d.hostname.starts_with("*."))
        .collect();
    let domain = named
        .iter()
        .find(|d| d.kind == "custom")
        .or_else(|| named.first())
        .copied()
        .or_else(|| domains.first())
        .map(|d| {
            let v = crate::routing::domains::DomainView::from(*d);
            ExposedDomainView {
                may_be_public: d.tailscale()
                    && std::iter::once(&v.hostname)
                        .chain(&v.www_alias)
                        .any(|n| maybe_public.contains(n)),
                id: v.id,
                hostname: v.hostname,
                path_prefix: v.path_prefix,
                kind: v.kind,
                url: v.url,
            }
        });
    // A compose stack: what its running release's services publish, else
    // (before its first deploy) what its inline file asks for.
    let compose = match &spec.source {
        Some(Source::Compose(c)) => {
            let release = match r.current_deployment_id {
                Some(id) => db::get_deployment(&state.pool, id)
                    .await?
                    .and_then(|d| ComposeReach::from_release_config(&d.config)),
                None => None,
            };
            release.or_else(|| c.inline.as_deref().map(ComposeReach::from_compose_text))
        }
        _ => None,
    };
    let reach = kubeify_core::deploy::exposure::resolve(
        has_public,
        domain.is_some() && !has_public,
        spec,
        allocated,
        compose.as_ref(),
    );
    Ok(ExposureView {
        kind: reach.kind,
        // A published port wins over a Tailscale-only name.
        domain: domain.filter(|_| {
            matches!(
                reach.kind,
                ExposureKind::PublicDomain | ExposureKind::TailscaleDomain
            )
        }),
        ports: reach.ports,
        services: reach.services,
    })
}

/// The current release of a resource.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CurrentReleaseView {
    /// Deployment ID of the release.
    pub deployment_id: Uuid,
    /// Its number (per resource).
    pub number: i32,
    /// Commit (Git sources).
    pub commit: Option<String>,
    /// Image (pinned digest when resolved, else as configured).
    pub image: Option<String>,
    /// When it finished deploying.
    #[serde(with = "time::serde::rfc3339::option")]
    pub deployed_at: Option<OffsetDateTime>,
}

/// The latest deployment of a resource (any trigger).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LatestDeploymentView {
    /// Deployment ID.
    pub deployment_id: Uuid,
    /// Its number.
    pub number: i32,
    /// What started it.
    pub trigger: String,
    /// `queued`, `building`, `pushing`, `deploying`, `succeeded`, `failed`,
    /// `cancelled`.
    pub state: String,
    /// Requested.
    #[serde(with = "time::serde::rfc3339::option")]
    pub created_at: Option<OffsetDateTime>,
    /// Finished.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// Release summary of a resource.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ReleaseSummaryView {
    /// The release serving now (`null`: none succeeded yet).
    pub current: Option<CurrentReleaseView>,
    /// The latest deployment (in progress, failed or the current one).
    pub latest: Option<LatestDeploymentView>,
}

impl From<kubeify_db::activity::ReleaseSummary> for ReleaseSummaryView {
    fn from(s: kubeify_db::activity::ReleaseSummary) -> Self {
        Self {
            current: match (s.current_id, s.current_number) {
                (Some(id), Some(number)) => Some(CurrentReleaseView {
                    deployment_id: id.as_uuid(),
                    number,
                    commit: s.current_commit,
                    image: s.current_image,
                    deployed_at: s.deployed_at,
                }),
                _ => None,
            },
            latest: match (
                s.latest_id,
                s.latest_number,
                s.latest_trigger,
                s.latest_state,
            ) {
                (Some(id), Some(number), Some(trigger), Some(state)) => {
                    Some(LatestDeploymentView {
                        deployment_id: id.as_uuid(),
                        number,
                        trigger,
                        state,
                        created_at: s.latest_created_at,
                        finished_at: s.latest_finished_at,
                    })
                }
                _ => None,
            },
        }
    }
}

/// Audit snapshot (no file contents, no credentials).
#[derive(Debug, Serialize)]
struct AuditView<'a> {
    slug: &'a str,
    name: &'a str,
    description: &'a str,
    server_id: Option<ServerId>,
    placement: &'a serde_json::Value,
    spec: &'a serde_json::Value,
}

fn audit_view(r: &Resource) -> AuditView<'_> {
    AuditView {
        slug: &r.slug,
        name: &r.name,
        description: &r.description,
        server_id: r.server_id,
        placement: &r.placement,
        spec: &r.spec,
    }
}

/// The rows resource views need besides the resource itself, loaded for
/// many resources with one query per table (lists would otherwise run a
/// handful of queries per resource).
#[derive(Default)]
struct Related {
    ports: HashMap<ResourceId, Vec<db::PortAllocation>>,
    files: HashMap<ResourceId, Vec<StoredFile>>,
    domains: HashMap<ResourceId, Vec<kubeify_db::routing::Domain>>,
    releases: HashMap<ResourceId, kubeify_db::activity::ReleaseSummary>,
    /// Tailscale-only names a server may still answer on the internet.
    maybe_public: HashSet<String>,
}

impl Related {
    async fn load(state: &AppState, ids: &[ResourceId]) -> Result<Self, ApiError> {
        let mut out = Self::default();
        if ids.is_empty() {
            return Ok(out);
        }
        for p in db::resource_ports_of(&state.pool, ids).await? {
            out.ports.entry(p.resource_id).or_default().push(p);
        }
        for (id, f) in db::list_files_of(&state.pool, ids).await? {
            out.files.entry(id).or_default().push(f);
        }
        for d in kubeify_db::routing::list_for_resources(&state.pool, ids).await? {
            out.domains.entry(d.resource_id).or_default().push(d);
        }
        let private: Vec<String> = out
            .domains
            .values()
            .flatten()
            .filter(|d| d.tailscale())
            .flat_map(|d| {
                let v = crate::routing::domains::DomainView::from(d);
                std::iter::once(v.hostname).chain(v.www_alias)
            })
            .collect();
        if !private.is_empty() {
            out.maybe_public = kubeify_db::tailscale::maybe_public(&state.pool, &private)
                .await?
                .into_iter()
                .map(|(name, _)| name)
                .collect();
        }
        out.releases = kubeify_db::activity::release_summaries(&state.pool, ids).await?;
        Ok(out)
    }
}

/// Builds the API view of a resource.
pub async fn view(state: &AppState, r: Resource) -> Result<ResourceView, ApiError> {
    let mut related = Related::load(state, &[r.id]).await?;
    view_with(state, r, &mut related).await
}

/// Builds the views of several resources (one query per related table).
pub async fn views(state: &AppState, rs: Vec<Resource>) -> Result<Vec<ResourceView>, ApiError> {
    let ids: Vec<ResourceId> = rs.iter().map(|r| r.id).collect();
    let mut related = Related::load(state, &ids).await?;
    let mut out = Vec::with_capacity(rs.len());
    for r in rs {
        out.push(view_with(state, r, &mut related).await?);
    }
    Ok(out)
}

async fn view_with(
    state: &AppState,
    r: Resource,
    related: &mut Related,
) -> Result<ResourceView, ApiError> {
    let ports: Vec<PortView> = related
        .ports
        .remove(&r.id)
        .unwrap_or_default()
        .into_iter()
        .map(|p| PortView {
            protocol: p.protocol,
            host_port: p.host_port,
            container_port: p.container_port,
        })
        .collect();
    let files = related
        .files
        .remove(&r.id)
        .unwrap_or_default()
        .into_iter()
        .map(|f| FileView {
            content: (!f.secret).then(|| String::from_utf8_lossy(&f.content).into_owned()),
            size: (!f.secret).then_some(f.content.len()),
            path: f.path,
            secret: f.secret,
        })
        .collect();
    let kind = r.kind()?;
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone()).map_err(internal)?;
    let allocated: Vec<u16> = ports
        .iter()
        .filter_map(|p| u16::try_from(p.host_port).ok())
        .collect();
    let domains = related.domains.remove(&r.id).unwrap_or_default();
    let exposure = exposure(
        state,
        &r,
        &spec,
        &allocated,
        &domains,
        &related.maybe_public,
    )
    .await?;
    let release = related.releases.remove(&r.id).map(ReleaseSummaryView::from);
    Ok(ResourceView {
        id: r.id.as_uuid(),
        org_id: r.org_id.as_uuid(),
        project_id: r.project_id.as_uuid(),
        environment_id: r.environment_id.as_uuid(),
        kind,
        slug: r.slug,
        name: r.name,
        description: r.description,
        server_id: r.server_id.map(|s| s.as_uuid()),
        placement: serde_json::from_value(r.placement).unwrap_or_default(),
        spec,
        ports,
        exposure,
        registry: r.registry_username.map(|u| RegistryView {
            server: r.registry_server.unwrap_or_default(),
            username: u,
        }),
        files,
        desired_state: r.desired_state,
        current_deployment_id: r.current_deployment_id.map(|d| d.as_uuid()),
        release,
        status: r.status.and_then(|s| serde_json::from_value(s).ok()),
        status_at: r.status_at,
        created_at: r.created_at,
        updated_at: r.updated_at,
        deleted_at: r.deleted_at,
        purge_after: r.purge_after,
    })
}

/// File content supplied with a create/update.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FileContent {
    /// Path (must be listed in `spec.files`).
    pub path: String,
    /// UTF-8 content (at most 512 KiB).
    pub content: String,
}

/// Credentials for a private registry.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryCredentials {
    /// Registry host (default: the image's registry).
    #[serde(default)]
    pub server: Option<String>,
    /// User name.
    pub username: String,
    /// Password or access token (stored encrypted, never returned).
    pub password: String,
}

/// A list of resources.
#[derive(Debug, Serialize, ToSchema)]
pub struct ResourceList {
    /// Resources visible to the caller.
    pub items: Vec<ResourceView>,
}

/// `?deleted=true` lists soft-deleted resources.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ResourceListQuery {
    /// List soft-deleted resources instead.
    #[serde(default)]
    pub deleted: bool,
}

/// Lists an environment's resources the caller can see (`resource:read`;
/// deleted ones need `resource:delete`).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}/resources", tag = "resources", operation_id = "listResources",
    params(("environment_id" = Uuid, Path, description = "Environment ID"), ResourceListQuery),
    responses(
        (status = 200, description = "Resources.", body = ResourceList),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_resources(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ResourceListQuery>,
) -> Result<Json<ResourceList>, ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    let perm = if q.deleted {
        Permission::ResourceDelete
    } else {
        Permission::ResourceRead
    };
    let visible: Vec<Resource> = db::list_resources(&state.pool, env.id, q.deleted)
        .await?
        .into_iter()
        .filter(|r| authz::authorize(&caller.actor, perm, &resource_target(r)).is_ok())
        .collect();
    let items = views(&state, visible).await?;
    Ok(Json(ResourceList { items }))
}

/// Create a resource.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateResourceRequest {
    /// Display name.
    pub name: String,
    /// Slug (unique in the environment; its hostname for other resources).
    /// Derived from the name when omitted.
    #[serde(default)]
    pub slug: Option<String>,
    /// Kind (`app`, `service`, `volume`; `database` and `cron` arrive later).
    pub kind: ResourceKind,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Placement (default: automatic).
    #[serde(default)]
    pub placement: Placement,
    /// Configuration.
    #[serde(default)]
    pub spec: ResourceSpec,
    /// Optional automatic deploys for an image tag. Requires `resource:update`
    /// and `deploy:create`. Checks start once this tag is deployed.
    #[serde(default)]
    pub image_updates: Option<ImageUpdatesRequest>,
    /// Private registry credentials.
    #[serde(default)]
    pub registry: Option<RegistryCredentials>,
    /// Contents of the files listed in `spec.files`.
    #[serde(default)]
    pub files: Vec<FileContent>,
}

fn check_slug(fields: &mut Fields, slug: Option<&kubeify_core::validate::Slug>) {
    if let Some(s) = slug
        && RESERVED_RESOURCE_SLUGS.contains(&s.as_str())
    {
        fields.push(
            "slug",
            "name_reserved",
            format!("Kubeify reserves “{s}” for variable references. Choose another name."),
        );
    }
}

fn check_placement(fields: &mut Fields, p: &Placement) {
    if let Err(e) = kubeify_core::node::validate_labels(&p.labels) {
        fields.push("placement/labels", "label_invalid", e.to_string());
    }
}

/// Validates file contents against the spec's file list. `required`: every
/// listed non-existing path needs content.
fn check_files(
    fields: &mut Fields,
    spec: &ResourceSpec,
    files: &[FileContent],
    existing: &[StoredFile],
) {
    for (i, f) in files.iter().enumerate() {
        if !spec.files.iter().any(|m| m.path == f.path) {
            fields.push(
                &format!("files/{i}/path"),
                "file_not_in_spec",
                "Add this file to the resource’s file list.",
            );
        }
        if f.content.len() > MAX_FILE_BYTES {
            fields.push(
                &format!("files/{i}/content"),
                "file_too_large",
                "Choose a file no larger than 512 KiB.",
            );
        }
    }
    for (i, m) in spec.files.iter().enumerate() {
        let given = files.iter().any(|f| f.path == m.path);
        let stored = existing.iter().any(|s| s.path == m.path);
        if !given && !stored {
            fields.push(
                &format!("spec/files/{i}/path"),
                "file_content_required",
                "Enter the file contents.",
            );
        }
        // A secret file made non-secret needs new content: re-sealing the
        // stored secret as plaintext would reveal it to anyone with
        // `resource:read` without `env:read_secret` (the variable rule).
        let was_secret = existing.iter().any(|s| s.path == m.path && s.secret);
        if was_secret && !m.secret && !given {
            fields.push(
                &format!("spec/files/{i}/secret"),
                "file_content_required",
                "Enter the file contents again to stop treating this file as secret.",
            );
        }
    }
}

/// Stores file contents (secret ones encrypted) and drops removed paths.
async fn store_files(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    r: &Resource,
    spec: &ResourceSpec,
    files: Vec<FileContent>,
    existing: &[StoredFile],
) -> Result<(), ApiError> {
    let written: Vec<String> = files.iter().map(|f| f.path.clone()).collect();
    for f in files {
        let secret = spec.files.iter().any(|m| m.path == f.path && m.secret);
        let content = if secret {
            state
                .keyring
                .encrypt(
                    &snapshot::file_context(r.org_id, r.id, &f.path),
                    f.content.as_bytes(),
                )
                .await
                .map_err(|e| ApiError::from(CoreError::from(e)))?
        } else {
            f.content.into_bytes()
        };
        db::put_file(
            conn,
            r.id,
            &StoredFile {
                path: f.path,
                secret,
                content,
            },
        )
        .await?;
    }
    // A file made secret without new content is sealed. The reverse needs
    // new content (`check_files`): a stored secret is never unsealed into
    // a readable file here.
    for m in &spec.files {
        if written.contains(&m.path) {
            continue;
        }
        if let Some(old) = existing.iter().find(|s| s.path == m.path)
            && old.secret != m.secret
        {
            if old.secret {
                // Unreachable after `check_files`; refused all the same.
                let mut fields = Fields::default();
                fields.push(
                    "spec/files",
                    "file_content_required",
                    "Enter the file contents again to stop treating this file as secret.",
                );
                fields.finish()?;
            }
            let content = state
                .keyring
                .encrypt(
                    &snapshot::file_context(r.org_id, r.id, &m.path),
                    &old.content,
                )
                .await
                .map_err(|e| ApiError::from(CoreError::from(e)))?;
            db::put_file(
                conn,
                r.id,
                &StoredFile {
                    path: m.path.clone(),
                    secret: true,
                    content,
                },
            )
            .await?;
        }
    }
    let keep: Vec<String> = spec.files.iter().map(|f| f.path.clone()).collect();
    db::retain_files(conn, r.id, &keep).await?;
    Ok(())
}

/// Refuses images in the managed registry that belong to another resource
/// (`registry_repository_not_owned`, 422): the image of an image source
/// and the `image:` of every service of an inline compose file. The deploy
/// job checks the pinned images again (authoritative).
pub(crate) async fn check_registry_images(
    state: &AppState,
    org: kubeify_core::OrgId,
    resource: ResourceId,
    spec: &ResourceSpec,
) -> Result<(), ApiError> {
    if let Some(image) = spec.image() {
        crate::deploy::registry::check_pull_scope(state, org, resource, image, "spec/source/image")
            .await?;
        check_image_host(state, "spec/source/image", image).await?;
    }
    {
        use kubeify_core::deploy::spec::{Repository, Source};
        let url = match &spec.source {
            Some(Source::Git(g)) => Some(("spec/source/url", g.url.as_str())),
            Some(Source::Dockerfile(d)) => match &d.repository {
                Repository::Git { url, .. } => Some(("spec/source/repository/url", url.as_str())),
                Repository::Github(_) => None,
            },
            Some(Source::Compose(c)) => match &c.repository {
                Some(Repository::Git { url, .. }) => {
                    Some(("spec/source/repository/url", url.as_str()))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some((field, url)) = url
            && let Ok(g) = kubeify_core::deploy::build::GitUrl::parse(url)
        {
            crate::deploy::git::check_host_literal(state, field, &g.host, g.port).await?;
        }
    }
    if let Some(kubeify_core::deploy::spec::Source::Compose(c)) = &spec.source
        && let Some(text) = &c.inline
        && let Ok(doc) = kubeify_core::deploy::compose::yaml_to_json(text)
        && let Some(services) = doc["services"].as_object()
    {
        for (name, svc) in services {
            if let Some(image) = svc["image"].as_str() {
                crate::deploy::registry::check_pull_scope(
                    state,
                    org,
                    resource,
                    image,
                    &format!("spec/source/inline/services/{name}/image"),
                )
                .await?;
                check_image_host(
                    state,
                    &format!("spec/source/inline/services/{name}/image"),
                    image,
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// Refuses an image whose registry is an IP literal Kubeify never pulls
/// from (loopback, link-local/metadata, its private networks unless
/// allowlisted: `host_not_allowed`, 422). The managed registry is allowed;
/// unparsable references (compose interpolation) are checked once
/// resolved, when the deploy pins them.
pub(crate) async fn check_image_host(
    state: &AppState,
    field: &str,
    image: &str,
) -> Result<(), CoreError> {
    let Ok(r) = ImageRef::parse(image) else {
        return Ok(());
    };
    let managed = kubeify_db::builds::managed_registry(&state.pool)
        .await?
        .address;
    if managed.as_deref() == Some(r.registry()) {
        return Ok(());
    }
    // Bracket-aware: `[::1]:5000` is the IPv6 loopback on port 5000.
    let (host, port) = kubeify_core::validate::net::split_registry_host(r.registry());
    crate::deploy::git::check_host_literal(state, field, &host, port).await
}

async fn seal_registry(
    state: &AppState,
    r: &Resource,
    spec: &ResourceSpec,
    creds: RegistryCredentials,
    fields: &mut Fields,
) -> Result<Option<(Vec<u8>, String, String)>, ApiError> {
    let server = match creds.server.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => s.to_owned(),
        _ => spec
            .image()
            .and_then(|i| ImageRef::parse(i).ok())
            .map_or_else(|| "docker.io".to_owned(), |i| i.registry().to_owned()),
    };
    if creds.username.trim().is_empty() || creds.username.len() > 256 {
        fields.push("registry/username", "required", "1–256 characters");
    }
    if creds.password.is_empty() || creds.password.len() > 4096 {
        fields.push("registry/password", "required", "1–4096 characters");
    }
    if server.len() > 255 || server.contains('/') || server.chars().any(char::is_whitespace) {
        fields.push(
            "registry/server",
            "registry_invalid",
            "Enter the image registry address and optional port.",
        );
    }
    let auth = snapshot::RegistryAuth {
        server: server.clone(),
        username: creds.username.trim().to_owned(),
        password: creds.password,
    };
    let plain = zeroize::Zeroizing::new(serde_json::to_vec(&auth).map_err(internal)?);
    let ct = state
        .keyring
        .encrypt(&snapshot::registry_context(r.org_id, r.id), &plain)
        .await
        .map_err(|e| ApiError::from(CoreError::from(e)))?;
    Ok(Some((ct, auth.username.clone(), server)))
}

/// Kubernetes environments: slugs that would name another resource's
/// generated objects, and published ports the cluster refuses (reserved,
/// privileged, outside the node port range without a load balancer).
fn check_kubernetes(
    fields: &mut Fields,
    slug: Option<&str>,
    spec: &ResourceSpec,
    t: &crate::k8s::EnvironmentTarget,
) {
    if let Some(why) = slug.and_then(crate::k8s::labels::slug_problem) {
        fields.push("slug", "slug_reserved_suffix", why);
    }
    for e in crate::k8s::edge::spec_problems(spec, t.cluster.load_balancer) {
        fields.push(&e.field, &e.code, e.message);
    }
}

/// Creates a resource (`resource:create` on the environment). Placement
/// is resolved now (automatic: an online server with Docker running and the
/// most free memory); published ports get host ports from the server's
/// range. Nothing runs until it is deployed.
#[utoipa::path(
    post, path = "/api/v1/environments/{environment_id}/resources", tag = "resources", operation_id = "createResource",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = CreateResourceRequest,
    responses(
        (status = 201, description = "Created.", body = ResourceView),
        (status = 403, description = "Missing resource:create (or resource:update and deploy:create when setting image_updates).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken, no server available, a host port conflict, or it would open a Tailscale-only project to the internet (`project_tailscale_only`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateResourceRequest>,
) -> Result<(StatusCode, Json<ResourceView>), ApiError> {
    let env = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(
        Permission::ResourceCreate,
        &super::common::environment_target(&env),
    )?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(&mut fields, &req.name, req.slug.as_deref());
    check_slug(&mut fields, slug.as_ref());
    let description = check_description(&mut fields, "description", &req.description);
    if !req.kind.is_available() {
        fields.push(
            "kind",
            "kind_not_supported",
            format!(
                "This version of Kubeify doesn’t support “{}” resources yet.",
                req.kind.as_str()
            ),
        );
    }
    let spec = req.spec;
    for e in spec.validate(req.kind, "spec") {
        fields.push(&e.field, &e.code, e.message);
    }
    check_placement(&mut fields, &req.placement);
    check_files(&mut fields, &spec, &req.files, &[]);
    if req.kind == ResourceKind::Volume && req.registry.is_some() {
        fields.push(
            "registry",
            "not_allowed",
            "Storage volumes don’t use images.",
        );
    }
    if let Some(t) = crate::k8s::deploy::target(&state, env.id).await? {
        check_kubernetes(&mut fields, slug.as_ref().map(|s| s.as_str()), &spec, &t);
    }
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(internal(std::io::Error::other("validated input missing")));
    };
    let id = ResourceId::generate();
    // GitHub App repositories: repository ID and clone URL from GitHub.
    let mut spec = spec;
    crate::github::source::prepare(&state, env.org_id, &mut spec).await?;
    // Railpack apps listen on $PORT: with no port typed they get the
    // default one (domains need a container port), which each build sets
    // from the builder it resolved to. A client cannot mark ports as
    // Kubeify's.
    spec.settle_ports(None, req.kind);
    check_registry_images(&state, env.org_id, id, &spec).await?;
    let spec_json = serde_json::to_value(&spec).map_err(internal)?;
    let placement_json = serde_json::to_value(&req.placement).map_err(internal)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Nothing opens a Tailscale-only project to the internet (n94).
    crate::tailscale::guard_spec(m.conn(), env.project_id, &spec).await?;
    // Deploy controls: the new resource must fit the quotas (spec §4).
    crate::deploy::controls::quota::enforce_subject(
        m.conn(),
        &crate::deploy::controls::quota::Subject {
            id,
            project_id: env.project_id,
            environment_id: env.id,
            kind: Some(req.kind),
            spec: &spec,
            running: false,
        },
    )
    .await?;
    let k8s = crate::k8s::deploy::target(&state, env.id).await?.is_some();
    let server = if k8s {
        None
    } else {
        Some(placement::pick(m.conn(), env.org_id, &req.placement, &spec).await?)
    };
    let r = db::insert_resource(
        m.conn(),
        &db::NewResource {
            id,
            org_id: env.org_id,
            project_id: env.project_id,
            environment_id: env.id,
            kind: req.kind,
            slug: slug.as_str(),
            name: name.as_str(),
            description: &description,
            server_id: server,
            placement: &placement_json,
            spec: &spec_json,
            created_by: caller.user_id(),
        },
    )
    .await
    .map_err(|e| conflict_on_unique(e, "resource", slug.as_str()))?;
    placement::sync_ports(m.conn(), state.agents.as_ref(), r.id, server, &spec).await?;
    store_files(&state, m.conn(), &r, &spec, req.files, &[]).await?;
    if let Some(creds) = req.registry {
        let mut f = Fields::default();
        let sealed = seal_registry(&state, &r, &spec, creds, &mut f).await?;
        f.finish()?;
        if let Some((ct, user, server)) = sealed {
            db::set_registry_auth(m.conn(), r.id, Some((&ct, &user, &server))).await?;
        }
    }
    let mut entries = vec![
        AuditEntry::new("resource.create", resource_audit(&r))
            .diff::<(), _>(None, Some(&audit_view(&r))),
    ];
    if let Some(updates) = req.image_updates {
        entries.push(configure_image_tag(&mut m, &caller, &r, &spec, updates).await?);
    }
    m.commit_many(entries).await?;
    let r = db::get_resource(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("resource", id))?;
    // A placed app may need a generated domain.
    crate::routing::generated_changed(&state);
    Ok((StatusCode::CREATED, Json(view(&state, r).await?)))
}

/// Fetches a resource (`resource:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}", tag = "resources", operation_id = "getResource",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "The resource.", body = ResourceView),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ResourceView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    Ok(Json(view(&state, r).await?))
}

/// The parts of a one-click database's spec the generic resource edit may
/// change: what the Database settings send (CPU and memory limits, declared
/// storage, Kubernetes scheduling and storage). Everything else — image,
/// command, entrypoint, user, ports and their publication, files, volumes,
/// labels, health check, privileges — is Kubeify's: public access changes
/// only through `PUT /databases/{id}/exposure` (typed slug, audited as
/// `database.expose`), and the runtime-policy exemption of databases
/// relies on their curated image and command.
pub(crate) const DATABASE_EDITABLE_SPEC: &[&str] = &["limits", "storage_mb", "kubernetes"];

/// Refuses changes to a database's spec outside [`DATABASE_EDITABLE_SPEC`]
/// (`spec/<field>`, `database_managed`). Compared after a round trip
/// through [`ResourceSpec`], so defaults and field order do not count.
pub(crate) fn check_database_spec(
    fields: &mut Fields,
    stored: &serde_json::Value,
    new: &ResourceSpec,
) {
    let old = serde_json::from_value::<ResourceSpec>(stored.clone())
        .ok()
        .and_then(|s| serde_json::to_value(s).ok());
    let new = serde_json::to_value(new).ok();
    let (Some(serde_json::Value::Object(old)), Some(serde_json::Value::Object(new))) = (old, new)
    else {
        fields.push(
            "spec",
            "database_managed",
            "Kubeify manages the database settings.",
        );
        return;
    };
    let keys: std::collections::BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for k in keys {
        if DATABASE_EDITABLE_SPEC.contains(&k.as_str()) || old.get(k) == new.get(k) {
            continue;
        }
        let message = if k == "ports" {
            "Kubeify manages database ports. Change public access in the database settings or use PUT /databases/{id}/exposure.".to_owned()
        } else {
            format!(
                "Kubeify manages these database settings. You can only change {}.",
                DATABASE_EDITABLE_SPEC.join(", ")
            )
        };
        fields.push(&format!("spec/{k}"), "database_managed", message);
    }
}

/// Change a resource (omitted fields unchanged; `spec` is replaced as a
/// whole). Changes take effect with the next deploy.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateResourceRequest {
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Slug.
    #[serde(default)]
    pub slug: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Placement (moving to another server requires the resource to be
    /// stopped; volume data is not moved).
    #[serde(default)]
    pub placement: Option<Placement>,
    /// Configuration (replaced as a whole).
    #[serde(default)]
    pub spec: Option<ResourceSpec>,
    /// Optional automatic deploys for an image tag. Requires `resource:update`
    /// and `deploy:create`. Checks start once this tag is deployed.
    #[serde(default)]
    pub image_updates: Option<ImageUpdatesRequest>,
    /// New contents for files listed in the spec.
    #[serde(default)]
    pub files: Vec<FileContent>,
}

/// Updates a resource (`resource:update`).
#[utoipa::path(
    patch, path = "/api/v1/resources/{resource_id}", tag = "resources", operation_id = "updateResource",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = UpdateResourceRequest,
    responses(
        (status = 200, description = "Updated.", body = ResourceView),
        (status = 403, description = "Missing resource:update (or deploy:create when setting image_updates).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken, port conflict, moving a running resource, or it would open a Tailscale-only project to the internet (`project_tailscale_only`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateResourceRequest>,
) -> Result<Json<ResourceView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let kind = r.kind()?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(
        &mut fields,
        req.name.as_deref().unwrap_or(&r.name),
        Some(req.slug.as_deref().unwrap_or(&r.slug)),
    );
    check_slug(&mut fields, slug.as_ref());
    let description = check_description(
        &mut fields,
        "description",
        req.description.as_deref().unwrap_or(&r.description),
    );
    let new_spec = req.spec.is_some();
    let mut spec = match req.spec {
        Some(s) => s,
        None => serde_json::from_value(r.spec.clone()).map_err(internal)?,
    };
    if kind == ResourceKind::Database {
        if new_spec {
            check_database_spec(&mut fields, &r.spec, &spec);
        }
        if !req.files.is_empty() {
            fields.push(
                "files",
                "database_managed",
                "Kubeify manages the database files.",
            );
        }
    }
    for e in spec.validate(kind, "spec") {
        fields.push(&e.field, &e.code, e.message);
    }
    let placement = match req.placement {
        Some(p) => p,
        None => serde_json::from_value(r.placement.clone()).unwrap_or_default(),
    };
    check_placement(&mut fields, &placement);
    let existing = db::list_files(&state.pool, r.id).await?;
    check_files(&mut fields, &spec, &req.files, &existing);
    if let Some(t) = crate::k8s::deploy::target(&state, r.environment_id).await? {
        // The slug rule applies to new slugs (a renamed resource).
        let new_slug = slug
            .as_ref()
            .map(|s| s.as_str())
            .filter(|s| *s != r.slug.as_str());
        check_kubernetes(&mut fields, new_slug, &spec, &t);
    }
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(internal(std::io::Error::other("validated input missing")));
    };
    if new_spec {
        // GitHub App repositories: repository ID and clone URL from GitHub.
        crate::github::source::prepare(&state, r.org_id, &mut spec).await?;
        // The default port: kept while the ports are the stored ones, given
        // to a portless app switched to auto/railpack.
        let previous = serde_json::from_value::<ResourceSpec>(r.spec.clone()).ok();
        spec.settle_ports(previous.as_ref(), kind);
    }
    check_registry_images(&state, r.org_id, r.id, &spec).await?;
    // A first routable port can make it a generated-domain candidate.
    let gained_port = new_spec
        && crate::routing::generated_port(&spec).is_some()
        && serde_json::from_value::<ResourceSpec>(r.spec.clone())
            .ok()
            .and_then(|s| crate::routing::generated_port(&s))
            .is_none();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    crate::tailscale::guard_spec(m.conn(), r.project_id, &spec).await?;
    let locked = db::lock_resource(m.conn(), r.id)
        .await?
        .filter(|x| x.deleted_at.is_none())
        .ok_or_else(|| not_found("resource", r.id))?;
    // Deploy controls: a running resource's new spec must fit the quotas.
    crate::deploy::controls::quota::enforce(
        m.conn(),
        &locked,
        &spec,
        locked.current_deployment_id.is_some() && locked.desired_state == "running",
    )
    .await?;
    let requested_server = placement.server_id.map(ServerId::from_uuid);
    let k8s = crate::k8s::deploy::target(&state, locked.environment_id)
        .await?
        .is_some();
    let server = match (requested_server, locked.server_id) {
        _ if k8s => None,
        (Some(s), Some(cur)) if s == cur => Some(cur),
        (None, Some(cur)) => Some(cur),
        _ => Some(placement::pick(m.conn(), locked.org_id, &placement, &spec).await?),
    };
    if server != locked.server_id
        && locked.current_deployment_id.is_some()
        && locked.desired_state == "running"
    {
        return Err(CoreError::Conflict(
            "Stop the resource before changing servers. Data in storage volumes stays on the old server."
                .into(),
        )
        .into());
    }
    let spec_json = serde_json::to_value(&spec).map_err(internal)?;
    let placement_json = serde_json::to_value(&placement).map_err(internal)?;
    let updated = db::update_resource(
        m.conn(),
        r.id,
        &db::ResourceUpdate {
            slug: slug.as_str(),
            name: name.as_str(),
            description: &description,
            server_id: server,
            placement: &placement_json,
            spec: &spec_json,
        },
    )
    .await
    .map_err(|e| conflict_on_unique(e, "resource", slug.as_str()))?
    .ok_or_else(|| not_found("resource", r.id))?;
    placement::sync_ports(m.conn(), state.agents.as_ref(), r.id, server, &spec).await?;
    let files_changed: Vec<String> = req.files.iter().map(|f| f.path.clone()).collect();
    store_files(&state, m.conn(), &updated, &spec, req.files, &existing).await?;
    if server != locked.server_id {
        crate::deploy::queue_teardown(&state, m.conn(), &locked, false).await?;
    }
    let mut entries = vec![
        AuditEntry::new("resource.update", resource_audit(&updated))
            .diff(Some(&audit_view(&locked)), Some(&audit_view(&updated)))
            .metadata(serde_json::json!({"files_written": files_changed})),
    ];
    if let Some(updates) = req.image_updates {
        entries.push(configure_image_tag(&mut m, &caller, &updated, &spec, updates).await?);
    }
    m.commit_many(entries).await?;
    if server != locked.server_id {
        // Its domains leave the old server's edge and join the new one's
        // (none on Kubernetes) now, not at the routing backstop.
        for s in [locked.server_id, server].into_iter().flatten() {
            crate::routing::kick(&state, s);
        }
    }
    if server != locked.server_id || gained_port {
        crate::routing::generated_changed(&state);
    }
    let fresh = db::get_resource(&state.pool, r.id)
        .await?
        .ok_or_else(|| not_found("resource", r.id))?;
    Ok(Json(view(&state, fresh).await?))
}

/// Soft-deletes a resource (`resource:delete`; type its slug). Its
/// containers are removed from the server; its volumes and host ports are
/// kept until the recovery window ends.
#[utoipa::path(
    delete, path = "/api/v1/resources/{resource_id}", tag = "resources", operation_id = "deleteResource",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = ConfirmRequest,
    responses(
        (status = 200, description = "Deleted (restorable until purge_after).", body = ResourceView),
        (status = 403, description = "Missing resource:delete.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A deployment is in progress.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<Json<ResourceView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceDelete,
    )
    .await?;
    check_confirm(&req.confirm, &r.slug)?;
    if let Some(active) = db::active_deployment(&state.pool, r.id).await? {
        return Err(CoreError::Conflict(format!(
            "Cancel deploy #{} before continuing.",
            active.number
        ))
        .into());
    }
    let days = tenancy::get_instance_settings(&state.pool)
        .await?
        .soft_delete_retention_days;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let deleted = db::soft_delete_resource(m.conn(), r.id, caller.user_id(), days)
        .await?
        .ok_or_else(|| not_found("resource", r.id))?;
    crate::deploy::queue_teardown(&state, m.conn(), &deleted, false).await?;
    m.commit(
        AuditEntry::new("resource.delete", resource_audit(&deleted)).metadata(
            serde_json::json!({"purge_after": deleted.purge_after.map(|t| t.unix_timestamp())}),
        ),
    )
    .await?;
    if let Some(server) = deleted.server_id {
        crate::routing::kick(&state, server);
    }
    Ok(Json(view(&state, deleted).await?))
}

/// Restores a soft-deleted resource (`resource:delete`). It comes back
/// stopped; start or deploy it.
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/restore", tag = "resources", operation_id = "restoreResource",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Restored (stopped).", body = ResourceView),
        (status = 404, description = "No such deleted resource.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Its slug was reused meanwhile, or its server (or its environment's cluster) is now dedicated to another org (`target_dedicated_elsewhere`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn restore_resource(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ResourceView>, ApiError> {
    let r = load_resource(&state, &caller, ResourceId::from_uuid(resource_id), true).await?;
    caller.authorize(Permission::ResourceDelete, &resource_target(&r))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // What was open when it was deleted would be again (n94).
    crate::tailscale::guard_restore(m.conn(), r.project_id, None, Some(r.id)).await?;
    if let Ok(spec) = serde_json::from_value::<ResourceSpec>(r.spec.clone()) {
        crate::deploy::controls::quota::enforce(m.conn(), &r, &spec, false).await?;
    }
    // A restored resource keeps its server: never back onto a host
    // dedicated to another org meanwhile (final council round 2, Sol #1).
    // The server's row lock orders this against a dedication change,
    // which counts restorable resources.
    if let Some(s) = r.server_id {
        kubeify_db::servers::lock_server(m.conn(), s).await?;
    }
    if let Some(msg) = crate::deploy::dedication::foreign_dedication(
        &state.pool,
        r.org_id,
        r.environment_id,
        r.server_id,
    )
    .await?
    {
        return Err(crate::deploy::dedication::dedicated_elsewhere(format!(
            "Kubeify couldn’t restore this resource. Details: {msg}"
        )));
    }
    let restored = db::restore_resource(m.conn(), r.id)
        .await
        .map_err(|e| conflict_on_unique(e, "resource", &r.slug))?
        .ok_or_else(|| not_found("resource", r.id))?;
    m.commit(AuditEntry::new(
        "resource.restore",
        resource_audit(&restored),
    ))
    .await?;
    if let Some(server) = restored.server_id {
        crate::routing::kick(&state, server);
        crate::routing::generated_changed(&state);
    }
    Ok(Json(view(&state, restored).await?))
}

/// Sets private registry credentials (`resource:update`; stored encrypted
/// with the org key, never returned).
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/registry-credentials", tag = "resources", operation_id = "setRegistryCredentials",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = RegistryCredentials,
    responses(
        (status = 200, description = "Stored.", body = ResourceView),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_registry_credentials(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RegistryCredentials>,
) -> Result<Json<ResourceView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone()).map_err(internal)?;
    let mut fields = Fields::default();
    let sealed = seal_registry(&state, &r, &spec, req, &mut fields).await?;
    fields.finish()?;
    let Some((ct, user, server)) = sealed else {
        return Err(internal(std::io::Error::other("no credentials")));
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_registry_auth(m.conn(), r.id, Some((&ct, &user, &server))).await?;
    m.commit(
        AuditEntry::new("resource.registry_credentials.set", resource_audit(&r))
            .metadata(serde_json::json!({"server": server, "username": user})),
    )
    .await?;
    let fresh = db::get_resource(&state.pool, r.id)
        .await?
        .ok_or_else(|| not_found("resource", r.id))?;
    Ok(Json(view(&state, fresh).await?))
}

/// Removes the registry credentials (`resource:update`).
#[utoipa::path(
    delete, path = "/api/v1/resources/{resource_id}/registry-credentials", tag = "resources", operation_id = "deleteRegistryCredentials",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Removed.", body = ResourceView),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_registry_credentials(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ResourceView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_registry_auth(m.conn(), r.id, None).await?;
    m.commit(AuditEntry::new(
        "resource.registry_credentials.delete",
        resource_audit(&r),
    ))
    .await?;
    let fresh = db::get_resource(&state.pool, r.id)
        .await?
        .ok_or_else(|| not_found("resource", r.id))?;
    Ok(Json(view(&state, fresh).await?))
}

/// Which file to reveal.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RevealFileRequest {
    /// Path of a secret file mount.
    pub path: String,
}

/// A revealed file.
#[derive(Debug, Serialize, ToSchema)]
pub struct RevealedFile {
    /// Path.
    pub path: String,
    /// Content.
    pub content: String,
}

/// Reveals a secret file's content (`env:read_secret`; audited).
#[utoipa::path(
    post, path = "/api/v1/resources/{resource_id}/files/reveal", tag = "resources", operation_id = "revealResourceFile",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = RevealFileRequest,
    responses(
        (status = 200, description = "The content.", body = RevealedFile),
        (status = 403, description = "Missing env:read_secret.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such file.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn reveal_file(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RevealFileRequest>,
) -> Result<Json<RevealedFile>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::EnvReadSecret,
    )
    .await?;
    let f = db::list_files(&state.pool, r.id)
        .await?
        .into_iter()
        .find(|f| f.path == req.path)
        .ok_or_else(|| not_found("file", &req.path))?;
    let content = if f.secret {
        let plain = state
            .keyring
            .decrypt(&snapshot::file_context(r.org_id, r.id, &f.path), &f.content)
            .await
            .map_err(|e| ApiError::from(CoreError::from(e)))?;
        audit::record_secret_read(
            &state.pool,
            &caller,
            resource_audit(&r),
            &format!("file:{}", f.path),
        )
        .await?;
        String::from_utf8_lossy(plain.expose()).into_owned()
    } else {
        String::from_utf8_lossy(&f.content).into_owned()
    };
    Ok(Json(RevealedFile {
        path: f.path,
        content,
    }))
}

/// Live container status of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct ContainerList {
    /// Status (refreshed from the server when it is reachable).
    pub status: Option<ResourceStatusView>,
    /// When it was reported.
    #[serde(with = "time::serde::rfc3339::option")]
    pub reported_at: Option<OffsetDateTime>,
}

/// Containers of a resource with state, health, restarts and CPU/memory
/// (`resource:read`; asks the server now, falls back to the last report).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/containers", tag = "resources", operation_id = "listResourceContainers",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Containers.", body = ContainerList),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_containers(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<ContainerList>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    crate::deploy::status::refresh(&state, r.id).await;
    let fresh = db::get_resource(&state.pool, r.id)
        .await?
        .ok_or_else(|| not_found("resource", r.id))?;
    Ok(Json(ContainerList {
        status: fresh.status.and_then(|s| serde_json::from_value(s).ok()),
        reported_at: fresh.status_at,
    }))
}

/// A host port on a server and what owns it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServerPortView {
    /// `tcp` or `udp`.
    pub protocol: String,
    /// Host port.
    pub host_port: i32,
    /// Container port.
    pub container_port: i32,
    /// Owning resource (when the caller can see it).
    pub resource_id: Option<Uuid>,
    /// Its slug (when visible).
    pub resource_slug: Option<String>,
    /// Its environment (when visible).
    pub environment_id: Option<Uuid>,
    /// Whether the owner is deleted (port held until the purge).
    pub owner_deleted: bool,
    /// Since.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Host ports of a server.
#[derive(Debug, Serialize, ToSchema)]
pub struct ServerPorts {
    /// Range for assigned ports (inclusive).
    pub range_start: i32,
    /// Range end.
    pub range_end: i32,
    /// Ports Kubeify never assigns.
    pub reserved: Vec<u16>,
    /// Allocations.
    pub items: Vec<ServerPortView>,
}

/// Every host port Kubeify assigned on a server and what owns it (pool
/// read: `instance:servers` or org-level `server:read`; owners are named
/// only when the caller can see them).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/ports", tag = "servers", operation_id = "listServerPorts",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    responses(
        (status = 200, description = "Allocations.", body = ServerPorts),
        (status = 403, description = "No access to the server pool.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn server_ports(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<ServerPorts>, ApiError> {
    authorize_pool_read(&caller.actor).map_err(crate::actor::refusal)?;
    let id = ServerId::from_uuid(server_id);
    let (start, end) = db::port_range(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("server", id))?;
    let mut owners: BTreeMap<ResourceId, Option<Resource>> = BTreeMap::new();
    let mut items = Vec::new();
    for a in db::server_ports(&state.pool, id).await? {
        if let std::collections::btree_map::Entry::Vacant(e) = owners.entry(a.resource_id) {
            e.insert(db::get_resource(&state.pool, a.resource_id).await?);
        }
        let owner = owners.get(&a.resource_id).cloned().flatten();
        let visible = owner.as_ref().filter(|r| {
            authz::authorize(&caller.actor, Permission::ResourceRead, &resource_target(r)).is_ok()
        });
        items.push(ServerPortView {
            protocol: a.protocol,
            host_port: a.host_port,
            container_port: a.container_port,
            resource_id: visible.map(|r| r.id.as_uuid()),
            resource_slug: visible.map(|r| r.slug.clone()),
            environment_id: visible.map(|r| r.environment_id.as_uuid()),
            owner_deleted: owner.as_ref().is_some_and(|r| r.deleted_at.is_some()),
            created_at: a.created_at,
        });
    }
    Ok(Json(ServerPorts {
        range_start: start,
        range_end: end,
        reserved: core_ports::RESERVED_HOST_PORTS.to_vec(),
        items,
    }))
}

/// A server's host port range.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PortRangeRequest {
    /// First port (≥ 1024).
    pub start: u16,
    /// Last port (inclusive; at most 50 000 ports).
    pub end: u16,
}

/// Sets the range assigned host ports come from (`instance:servers`).
/// Existing allocations outside it are kept.
#[utoipa::path(
    put, path = "/api/v1/servers/{server_id}/port-range", tag = "servers", operation_id = "setServerPortRange",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    request_body = PortRangeRequest,
    responses(
        (status = 200, description = "Updated.", body = ServerPorts),
        (status = 403, description = "Missing instance:servers.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid range.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_port_range(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<PortRangeRequest>,
) -> Result<Json<ServerPorts>, ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    let id = ServerId::from_uuid(server_id);
    let before = db::port_range(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("server", id))?;
    core_ports::check_range(req.start, req.end).map_err(|e| {
        ApiError::invalid_field(
            "start",
            "port_range_invalid",
            format!("Choose up to 50000 ports starting at 1024 or higher. Put the smaller port first. Details: {e}"),
        )
    })?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_port_range(m.conn(), id, i32::from(req.start), i32::from(req.end)).await?;
    m.commit(
        AuditEntry::new(
            "server.port_range",
            crate::audit::AuditTarget::instance("server", Some(id.to_string()), id.to_string()),
        )
        .diff(
            Some(&serde_json::json!({"start": before.0, "end": before.1})),
            Some(&serde_json::json!({"start": req.start, "end": req.end})),
        ),
    )
    .await?;
    server_ports(State(state), caller, ApiPath(server_id)).await
}

/// Whether a deployment state is in flight (for views).
#[must_use]
pub fn in_flight(s: DeploymentState) -> bool {
    !s.is_terminal()
}
