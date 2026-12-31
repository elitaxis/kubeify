//! Projects and environments (soft delete with a recovery window).

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{self, Permission, Target};
use kubeify_core::validate::Slug;
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ProjectId};
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{
    ConfirmRequest, EnvironmentView, Fields, ProjectAttention, ProjectStatusSummary, ProjectView,
    check_confirm, check_description, conflict_on_unique, environment_target, load_environment,
    load_org, load_project, name_and_slug, project_target,
};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

fn missing() -> ApiError {
    CoreError::internal(std::io::Error::other("validated input missing")).into()
}

fn project_audit(p: &ProjectView) -> AuditTarget {
    AuditTarget::org(OrgId::from_uuid(p.org_id), "project", p.id, &p.slug)
        .in_project(ProjectId::from_uuid(p.id))
}

fn environment_audit(e: &EnvironmentView) -> AuditTarget {
    AuditTarget::org(OrgId::from_uuid(e.org_id), "environment", e.id, &e.slug)
        .in_project(ProjectId::from_uuid(e.project_id))
        .in_environment(EnvironmentId::from_uuid(e.id))
}

/// `?deleted=true` lists soft-deleted items (restorable until `purge_after`).
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeletedQuery {
    /// List soft-deleted items instead of live ones.
    #[serde(default)]
    pub deleted: bool,
}

/// A list of projects.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProjectList {
    /// Projects visible to the caller.
    pub items: Vec<ProjectView>,
}

/// Lists the org's projects the caller can see: those they hold
/// `project:read` on, or hold a grant inside (an environment-scoped member
/// sees the project containing their environment). Deleted ones need
/// `project:delete`.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/projects", tag = "projects", operation_id = "listProjects",
    params(("org_id" = Uuid, Path, description = "Org ID"), DeletedQuery),
    responses(
        (status = 200, description = "Projects.", body = ProjectList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_projects(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<DeletedQuery>,
) -> Result<Json<ProjectList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let mut items: Vec<ProjectView> = tenancy::list_projects(&state.pool, org.id, q.deleted)
        .await?
        .into_iter()
        .filter(|p| {
            let target = project_target(p);
            if q.deleted {
                authz::authorize(&caller.actor, Permission::ProjectDelete, &target).is_ok()
            } else {
                authz::visible(&caller.actor, &target)
            }
        })
        .map(Into::into)
        .collect();
    if !q.deleted {
        let mut summaries = project_summaries(
            &caller,
            org.id,
            tenancy::project_resource_states(&state.pool, org.id).await?,
        );
        for p in &mut items {
            p.summary = Some(summaries.remove(&p.id).unwrap_or_default());
        }
    }
    Ok(Json(ProjectList { items }))
}

/// One resource's state in a project summary.
pub(super) fn summary_state(r: &tenancy::ProjectResourceState) -> Option<&'static str> {
    if matches!(r.kind.as_str(), "volume" | "cron") {
        return None;
    }
    if matches!(
        r.latest_state.as_deref(),
        Some("queued" | "building" | "pushing" | "deploying")
    ) {
        return Some("deploying");
    }
    if !r.deployed {
        // Never deployed: the status collector reports "failed" (nothing
        // runs), which is only true when a deploy was tried and failed.
        return Some(if r.latest_state.as_deref() == Some("failed") {
            "failed"
        } else {
            "not_deployed"
        });
    }
    if r.desired_state == "stopped" {
        return Some("stopped");
    }
    // Its server is offline (or its cluster unreachable): the last report
    // is from before, and nothing says it still runs.
    if !r.reachable {
        return Some("unknown");
    }
    Some(match r.status_state.as_deref() {
        Some("running") => "running",
        Some("degraded") => "degraded",
        Some("failed") => "failed",
        Some("stopped") => "stopped",
        _ => "unknown",
    })
}

/// Per project, the summary of the resources `caller` may read (the same
/// check as the resource lists: `resource:read` on each resource).
fn project_summaries(
    caller: &Caller,
    org: OrgId,
    rows: Vec<tenancy::ProjectResourceState>,
) -> std::collections::HashMap<Uuid, ProjectStatusSummary> {
    let rank = |s: &str| match s {
        "failed" => 3,
        "degraded" => 2,
        "deploying" => 1,
        _ => 0,
    };
    let mut out: std::collections::HashMap<Uuid, ProjectStatusSummary> =
        std::collections::HashMap::new();
    for r in rows {
        let target = Target::Resource {
            org_id: org,
            project_id: r.project_id,
            environment_id: r.environment_id,
            resource_id: r.resource_id,
        };
        if authz::authorize(&caller.actor, Permission::ResourceRead, &target).is_err() {
            continue;
        }
        let s = out.entry(r.project_id.as_uuid()).or_default();
        s.resources += 1;
        if let Some(at) = r.deployed_at
            && s.last_deployed_at.is_none_or(|t| at > t)
        {
            s.last_deployed_at = Some(at);
        }
        let Some(state) = summary_state(&r) else {
            continue;
        };
        match state {
            "running" => s.running += 1,
            "degraded" => s.degraded += 1,
            "failed" => s.failed += 1,
            "deploying" => s.deploying += 1,
            "stopped" => s.stopped += 1,
            "not_deployed" => s.not_deployed += 1,
            _ => s.unknown += 1,
        }
        if rank(state) > s.attention.as_ref().map_or(0, |a| rank(&a.state)) {
            s.attention = Some(ProjectAttention {
                state: state.to_owned(),
                resource_id: r.resource_id.as_uuid(),
                resource_name: r.resource_name,
                environment_id: r.environment_id.as_uuid(),
                environment_name: r.environment_name,
            });
        }
    }
    out
}

/// Create a project.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProjectRequest {
    /// Display name.
    pub name: String,
    /// Slug; derived from the name when omitted.
    #[serde(default)]
    pub slug: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Environments to create with the project (slugs). Default:
    /// `["production"]`. Pass `[]` for none.
    #[serde(default)]
    pub environments: Option<Vec<String>>,
}

/// A project and its environments.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProjectDetail {
    /// The project.
    pub project: ProjectView,
    /// Its live environments.
    pub environments: Vec<EnvironmentView>,
}

/// Creates a project (`project:create` on the org).
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/projects", tag = "projects", operation_id = "createProject",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateProjectRequest,
    responses(
        (status = 201, description = "Created.", body = ProjectDetail),
        (status = 403, description = "Missing project:create.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_project(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateProjectRequest>,
) -> Result<(StatusCode, Json<ProjectDetail>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::ProjectCreate, &Target::Org { org_id: org.id })?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(&mut fields, &req.name, req.slug.as_deref());
    let description = check_description(&mut fields, "description", &req.description);
    let env_slugs = req
        .environments
        .unwrap_or_else(|| vec!["production".to_owned()]);
    let mut envs = Vec::new();
    for (i, e) in env_slugs.iter().enumerate() {
        let parsed = fields.check(&format!("environments/{i}"), Slug::parse(e.trim()));
        super::common::check_environment_slug(
            &mut fields,
            &format!("environments/{i}"),
            parsed.as_ref(),
        );
        if let Some(s) = parsed {
            if envs.contains(&s) {
                fields.push(
                    &format!("environments/{i}"),
                    "duplicate",
                    "Remove the duplicate entry.",
                );
            }
            envs.push(s);
        }
    }
    if envs.len() > 20 {
        fields.push("environments", "too_many", "Add up to 20 environments.");
    }
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(missing());
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let project =
        tenancy::create_project(m.conn(), org.id, slug.as_str(), name.as_str(), &description)
            .await
            .map_err(|e| conflict_on_unique(e, "project", slug.as_str()))?;
    let pview = ProjectView::from(project.clone());
    let mut entries = vec![
        AuditEntry::new("project.create", project_audit(&pview)).diff::<(), _>(None, Some(&pview)),
    ];
    let mut environments = Vec::new();
    for s in envs {
        let env = tenancy::create_environment(
            m.conn(),
            org.id,
            project.id,
            s.as_str(),
            s.as_str(),
            false,
        )
        .await
        .map_err(|e| conflict_on_unique(e, "environment", s.as_str()))?;
        let view = EnvironmentView::from(env);
        entries.push(
            AuditEntry::new("environment.create", environment_audit(&view))
                .diff::<(), _>(None, Some(&view)),
        );
        environments.push(view);
    }
    m.commit_many(entries).await?;
    Ok((
        StatusCode::CREATED,
        Json(ProjectDetail {
            project: pview,
            environments,
        }),
    ))
}

/// Fetches a project with its environments (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}", tag = "projects", operation_id = "getProject",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    responses(
        (status = 200, description = "The project.", body = ProjectDetail),
        (status = 404, description = "No such project (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_project(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    let environments = tenancy::list_environments(&state.pool, p.id, false)
        .await?
        .into_iter()
        .filter(|e| {
            authz::authorize(
                &caller.actor,
                Permission::ProjectRead,
                &environment_target(e),
            )
            .is_ok()
        })
        .map(Into::into)
        .collect::<Vec<EnvironmentView>>();
    let mut environments = environments;
    super::common::mark_previews(&state, &mut environments).await?;
    Ok(Json(ProjectDetail {
        project: p.into(),
        environments,
    }))
}

/// Update a project (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProjectRequest {
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Slug.
    #[serde(default)]
    pub slug: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Makes every domain in the project Tailscale only, whatever its own
    /// `access` says, and keeps everything in it from being opened to the
    /// internet another way (decision n94). Needs `domain:manage` too.
    /// Turning it off gives each domain its own `access` back.
    #[serde(default)]
    pub tailscale_only: Option<bool>,
}

/// Updates a project (`project:update`; changing `tailscale_only` also
/// needs `domain:manage`).
#[utoipa::path(
    patch, path = "/api/v1/projects/{project_id}", tag = "projects", operation_id = "updateProject",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    request_body = UpdateProjectRequest,
    responses(
        (status = 200, description = "Updated.", body = ProjectView),
        (status = 403, description = "Missing project:update (or domain:manage for `tailscale_only`).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken; or `tailscale_only` cannot change: `project_has_public_access` (with `blockers`: `resource_id`, `resource_name`, `kind`, `detail`), `project_shared_names` (with `hostnames`) or `tailscale_needs_upgrade`.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_project(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateProjectRequest>,
) -> Result<Json<ProjectView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    caller.authorize(Permission::ProjectUpdate, &project_target(&p))?;
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(
        &mut fields,
        req.name.as_deref().unwrap_or(&p.name),
        Some(req.slug.as_deref().unwrap_or(&p.slug)),
    );
    let description = check_description(
        &mut fields,
        "description",
        req.description.as_deref().unwrap_or(&p.description),
    );
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(missing());
    };
    let before = ProjectView::from(p.clone());
    let switch = req.tailscale_only.filter(|on| *on != p.tailscale_only);
    if let Some(on) = switch {
        caller.authorize(Permission::DomainManage, &project_target(&p))?;
        if on {
            crate::tailscale::check_control_planes(&state).await?;
        }
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if switch == Some(true) {
        crate::tailscale::check_no_replacement(m.conn()).await?;
    }
    if let Some(on) = switch {
        crate::tailscale::switch(m.conn(), p.id, on).await?;
        // Certificates of its names are ordered another way now.
        kubeify_db::certs::notify_changed(m.conn()).await?;
    }
    let updated =
        tenancy::update_project(m.conn(), p.id, slug.as_str(), name.as_str(), &description)
            .await
            .map_err(|e| conflict_on_unique(e, "project", slug.as_str()))?
            .ok_or_else(|| {
                ApiError::from(CoreError::NotFound {
                    kind: "project",
                    id: project_id.to_string(),
                })
            })?;
    let after = ProjectView::from(updated);
    m.commit(
        AuditEntry::new("project.update", project_audit(&after)).diff(Some(&before), Some(&after)),
    )
    .await?;
    if switch.is_some() {
        // Every server: its own routes, what the others forward to it, and
        // the managed DNS records.
        crate::routing::kick_all(&state);
    }
    Ok(Json(after))
}

/// Soft-deletes a project (`project:delete`; type its slug to confirm). It
/// can be restored until `purge_after` (instance setting, default 7 days).
#[utoipa::path(
    delete, path = "/api/v1/projects/{project_id}", tag = "projects", operation_id = "deleteProject",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    request_body = ConfirmRequest,
    responses(
        (status = 200, description = "Deleted (restorable until purge_after).", body = ProjectView),
        (status = 403, description = "Missing project:delete.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_project(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<Json<ProjectView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    caller.authorize(Permission::ProjectDelete, &project_target(&p))?;
    check_confirm(&req.confirm, &p.slug)?;
    let days = tenancy::get_instance_settings(&state.pool)
        .await?
        .soft_delete_retention_days;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let deleted = tenancy::soft_delete_project(m.conn(), p.id, caller.user_id(), days)
        .await?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "project",
                id: project_id.to_string(),
            })
        })?;
    let view = ProjectView::from(deleted);
    m.commit(
        AuditEntry::new("project.delete", project_audit(&view)).metadata(
            serde_json::json!({"purge_after": view.purge_after.map(|t| t.unix_timestamp())}),
        ),
    )
    .await?;
    crate::routing::kick_all(&state);
    Ok(Json(view))
}

/// Restores a soft-deleted project (`project:delete`).
#[utoipa::path(
    post, path = "/api/v1/projects/{project_id}/restore", tag = "projects", operation_id = "restoreProject",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    responses(
        (status = 200, description = "Restored.", body = ProjectView),
        (status = 404, description = "No such deleted project.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Its slug was reused meanwhile.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn restore_project(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
) -> Result<Json<ProjectView>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), true).await?;
    caller.authorize(Permission::ProjectDelete, &project_target(&p))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let restored = tenancy::restore_project(m.conn(), p.id)
        .await
        .map_err(|e| conflict_on_unique(e, "project", &p.slug))?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "project",
                id: project_id.to_string(),
            })
        })?;
    let view = ProjectView::from(restored);
    m.commit(AuditEntry::new("project.restore", project_audit(&view)))
        .await?;
    crate::routing::kick_all(&state);
    Ok(Json(view))
}

// ------------------------------------------------------------ environments

/// A list of environments.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentList {
    /// Environments visible to the caller.
    pub items: Vec<EnvironmentView>,
}

/// Lists a project's environments the caller can see (covered by a
/// `project:read` grant: an environment-scoped member sees only theirs;
/// deleted ones need `environment:delete`).
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/environments", tag = "projects", operation_id = "listEnvironments",
    params(("project_id" = Uuid, Path, description = "Project ID"), DeletedQuery),
    responses(
        (status = 200, description = "Environments.", body = EnvironmentList),
        (status = 404, description = "No such project (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_environments(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<DeletedQuery>,
) -> Result<Json<EnvironmentList>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    let needed = if q.deleted {
        Permission::EnvironmentDelete
    } else {
        Permission::ProjectRead
    };
    let items = tenancy::list_environments(&state.pool, p.id, q.deleted)
        .await?
        .into_iter()
        .filter(|e| authz::authorize(&caller.actor, needed, &environment_target(e)).is_ok())
        .map(Into::into)
        .collect::<Vec<EnvironmentView>>();
    let mut items = items;
    super::common::mark_previews(&state, &mut items).await?;
    Ok(Json(EnvironmentList { items }))
}

/// Create an environment.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateEnvironmentRequest {
    /// Display name.
    pub name: String,
    /// Slug; derived from the name when omitted.
    #[serde(default)]
    pub slug: Option<String>,
    /// Protected (deploys and rollbacks need approval). Requires
    /// `settings:manage`.
    #[serde(default)]
    pub protected: bool,
}

/// Creates an environment (`environment:create` on the project).
#[utoipa::path(
    post, path = "/api/v1/projects/{project_id}/environments", tag = "projects", operation_id = "createEnvironment",
    params(("project_id" = Uuid, Path, description = "Project ID")),
    request_body = CreateEnvironmentRequest,
    responses(
        (status = 201, description = "Created.", body = EnvironmentView),
        (status = 403, description = "Missing permission.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_environment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateEnvironmentRequest>,
) -> Result<(StatusCode, Json<EnvironmentView>), ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    let target = project_target(&p);
    caller.authorize(Permission::EnvironmentCreate, &target)?;
    if req.protected {
        caller.authorize(Permission::SettingsManage, &target)?;
    }
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(&mut fields, &req.name, req.slug.as_deref());
    super::common::check_environment_slug(&mut fields, "slug", slug.as_ref());
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(missing());
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let env = tenancy::create_environment(
        m.conn(),
        p.org_id,
        p.id,
        slug.as_str(),
        name.as_str(),
        req.protected,
    )
    .await
    .map_err(|e| conflict_on_unique(e, "environment", slug.as_str()))?;
    let view = EnvironmentView::from(env);
    m.commit(
        AuditEntry::new("environment.create", environment_audit(&view))
            .diff::<(), _>(None, Some(&view)),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// Fetches an environment (`project:read`).
#[utoipa::path(
    get, path = "/api/v1/environments/{environment_id}", tag = "projects", operation_id = "getEnvironment",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "The environment.", body = EnvironmentView),
        (status = 404, description = "No such environment (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_environment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<EnvironmentView>, ApiError> {
    let mut view: EnvironmentView = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?
    .into();
    super::common::mark_previews(&state, std::slice::from_mut(&mut view)).await?;
    Ok(Json(view))
}

/// Update an environment (omitted fields unchanged).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateEnvironmentRequest {
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Slug.
    #[serde(default)]
    pub slug: Option<String>,
    /// Protected; changing it requires `settings:manage`.
    #[serde(default)]
    pub protected: Option<bool>,
}

/// Updates an environment (`environment:update`; the `protected` flag
/// needs `settings:manage`).
#[utoipa::path(
    patch, path = "/api/v1/environments/{environment_id}", tag = "projects", operation_id = "updateEnvironment",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = UpdateEnvironmentRequest,
    responses(
        (status = 200, description = "Updated.", body = EnvironmentView),
        (status = 403, description = "Missing permission.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Slug taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_environment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<UpdateEnvironmentRequest>,
) -> Result<Json<EnvironmentView>, ApiError> {
    let e = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    let target = environment_target(&e);
    caller.authorize(Permission::EnvironmentUpdate, &target)?;
    let protected = req.protected.unwrap_or(e.protected);
    if protected != e.protected {
        caller.authorize(Permission::SettingsManage, &target)?;
    }
    let mut fields = Fields::default();
    let (name, slug) = name_and_slug(
        &mut fields,
        req.name.as_deref().unwrap_or(&e.name),
        Some(req.slug.as_deref().unwrap_or(&e.slug)),
    );
    // A new slug may not enter the preview namespace (an existing one is
    // kept as it is).
    if slug.as_ref().is_some_and(|s| s.as_str() != e.slug) {
        super::common::check_environment_slug(&mut fields, "slug", slug.as_ref());
    }
    fields.finish()?;
    let (Some(name), Some(slug)) = (name, slug) else {
        return Err(missing());
    };
    let mut before = EnvironmentView::from(e.clone());
    super::common::mark_previews(&state, std::slice::from_mut(&mut before)).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let updated =
        tenancy::update_environment(m.conn(), e.id, slug.as_str(), name.as_str(), protected)
            .await
            .map_err(|err| conflict_on_unique(err, "environment", slug.as_str()))?
            .ok_or_else(|| {
                ApiError::from(CoreError::NotFound {
                    kind: "environment",
                    id: environment_id.to_string(),
                })
            })?;
    let mut after = EnvironmentView::from(updated);
    super::common::mark_previews(&state, std::slice::from_mut(&mut after)).await?;
    m.commit(
        AuditEntry::new("environment.update", environment_audit(&after))
            .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

/// Soft-deletes an environment (`environment:delete`; type its slug).
#[utoipa::path(
    delete, path = "/api/v1/environments/{environment_id}", tag = "projects", operation_id = "deleteEnvironment",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    request_body = ConfirmRequest,
    responses(
        (status = 200, description = "Deleted (restorable until purge_after).", body = EnvironmentView),
        (status = 403, description = "Missing environment:delete.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Confirmation does not match.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_environment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> Result<Json<EnvironmentView>, ApiError> {
    let e = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        false,
    )
    .await?;
    caller.authorize(Permission::EnvironmentDelete, &environment_target(&e))?;
    check_confirm(&req.confirm, &e.slug)?;
    let days = tenancy::get_instance_settings(&state.pool)
        .await?
        .soft_delete_retention_days;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Pull request previews of this environment (as their template) are
    // removed with it (the leader's sweep catches any left over).
    let previews = kubeify_db::github::active_previews_of_template(m.conn(), e.id).await?;
    crate::github::preview::close_previews(
        &state,
        m.conn(),
        &previews,
        "The environment you chose as a template was deleted.",
    )
    .await?;
    let deleted = tenancy::soft_delete_environment(m.conn(), e.id, caller.user_id(), days)
        .await?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "environment",
                id: environment_id.to_string(),
            })
        })?;
    let mut view = EnvironmentView::from(deleted);
    super::common::mark_previews(&state, std::slice::from_mut(&mut view)).await?;
    m.commit(AuditEntry::new(
        "environment.delete",
        environment_audit(&view),
    ))
    .await?;
    crate::routing::kick_all(&state);
    Ok(Json(view))
}

/// Restores a soft-deleted environment (`environment:delete`).
#[utoipa::path(
    post, path = "/api/v1/environments/{environment_id}/restore", tag = "projects", operation_id = "restoreEnvironment",
    params(("environment_id" = Uuid, Path, description = "Environment ID")),
    responses(
        (status = 200, description = "Restored.", body = EnvironmentView),
        (status = 404, description = "No such deleted environment.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Its slug was reused meanwhile, or its cluster is now dedicated to another org (`target_dedicated_elsewhere`).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn restore_environment(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(environment_id): ApiPath<Uuid>,
) -> Result<Json<EnvironmentView>, ApiError> {
    let e = load_environment(
        &state,
        &caller,
        EnvironmentId::from_uuid(environment_id),
        true,
    )
    .await?;
    caller.authorize(Permission::EnvironmentDelete, &environment_target(&e))?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    // Never back onto a cluster dedicated to another org meanwhile (final
    // council round 2, Sol #1).
    if let Some(msg) =
        crate::deploy::dedication::foreign_dedication(&state.pool, e.org_id, e.id, None).await?
    {
        return Err(crate::deploy::dedication::dedicated_elsewhere(format!(
            "Kubeify couldn’t restore this environment. Details: {msg}"
        )));
    }
    // What was open in it would be again (n94).
    crate::tailscale::guard_restore(m.conn(), e.project_id, Some(e.id), None).await?;
    let restored = tenancy::restore_environment(m.conn(), e.id)
        .await
        .map_err(|err| conflict_on_unique(err, "environment", &e.slug))?
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "environment",
                id: environment_id.to_string(),
            })
        })?;
    let mut view = EnvironmentView::from(restored);
    super::common::mark_previews(&state, std::slice::from_mut(&mut view)).await?;
    m.commit(AuditEntry::new(
        "environment.restore",
        environment_audit(&view),
    ))
    .await?;
    crate::routing::kick_all(&state);
    Ok(Json(view))
}
