//! Views, loaders and validation shared by the tenancy API modules.

use kubeify_core::authz::{self, Scope, Target};
use kubeify_core::validate::{DisplayName, Slug};
use kubeify_core::{EnvironmentId, Error as CoreError, FieldError, OrgId, ProjectId};
use kubeify_db::DbError;
use kubeify_db::tenancy::{self, Environment, Org, Project};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::actor::Caller;
use crate::error::ApiError;
use crate::state::AppState;

/// An organization.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Org)]
pub struct OrgView {
    /// ID.
    pub id: Uuid,
    /// URL slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Whether this is the instance's default org: the one sign-in group
    /// → role mappings apply to. The org created at setup starts as the
    /// default; instance admins can move it (`PUT /instance/default-org`).
    pub is_default: bool,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<Org> for OrgView {
    fn from(o: Org) -> Self {
        Self {
            id: o.id.as_uuid(),
            slug: o.slug,
            name: o.name,
            is_default: o.is_default,
            created_at: o.created_at,
            updated_at: o.updated_at,
        }
    }
}

/// A project.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Project)]
pub struct ProjectView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Slug (unique in the org).
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Every domain in it is Tailscale only and nothing in it can be open
    /// to the internet another way (decision n94).
    pub tailscale_only: bool,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// When it was deleted (soft delete), if it was.
    #[serde(with = "time::serde::rfc3339::option")]
    pub deleted_at: Option<OffsetDateTime>,
    /// When a deleted project is permanently removed.
    #[serde(with = "time::serde::rfc3339::option")]
    pub purge_after: Option<OffsetDateTime>,
    /// What its resources are doing (live project lists only; absent
    /// elsewhere).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<ProjectStatusSummary>,
}

/// What a project's resources are doing, across every environment, counting
/// only resources the caller may read (`resource:read`, as the resource
/// lists filter). Each app, service and database counts in exactly one of
/// `running`, `degraded`, `failed`, `deploying`, `stopped`, `not_deployed`
/// and `unknown`; volumes and cron jobs have no running state and count
/// only in `resources`.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct ProjectStatusSummary {
    /// Live resources the caller can read (every kind).
    pub resources: u32,
    /// Running with every replica healthy.
    pub running: u32,
    /// Running with some replicas unhealthy or missing.
    pub degraded: u32,
    /// Wanted running but nothing runs, or the first deploy failed.
    pub failed: u32,
    /// A deployment is queued or in progress.
    pub deploying: u32,
    /// Stopped on purpose.
    pub stopped: u32,
    /// Created, never deployed.
    pub not_deployed: u32,
    /// Deployed, but no status reported yet (or its server is not
    /// reporting).
    pub unknown: u32,
    /// When the most recently deployed current release finished deploying.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_deployed_at: Option<OffsetDateTime>,
    /// The resource that needs attention most: the first `failed`, else
    /// `degraded`, else `deploying` one (by environment age, then name).
    /// `null` when none does.
    pub attention: Option<ProjectAttention>,
}

/// One resource a project summary points at.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProjectAttention {
    /// `failed`, `degraded` or `deploying`.
    pub state: String,
    /// Resource.
    pub resource_id: Uuid,
    /// Its display name.
    pub resource_name: String,
    /// Its environment.
    pub environment_id: Uuid,
    /// The environment's display name.
    pub environment_name: String,
}

impl From<Project> for ProjectView {
    fn from(p: Project) -> Self {
        Self {
            id: p.id.as_uuid(),
            org_id: p.org_id.as_uuid(),
            slug: p.slug,
            name: p.name,
            description: p.description,
            tailscale_only: p.tailscale_only,
            created_at: p.created_at,
            updated_at: p.updated_at,
            deleted_at: p.deleted_at,
            purge_after: p.purge_after,
            summary: None,
        }
    }
}

/// An environment.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Environment)]
pub struct EnvironmentView {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Uuid,
    /// Project.
    pub project_id: Uuid,
    /// Slug (unique in the project).
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Deploys and rollbacks need approval (settings: `GET /environments/{id}/protection`).
    pub protected: bool,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Updated.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// When it was deleted (soft delete), if it was.
    #[serde(with = "time::serde::rfc3339::option")]
    pub deleted_at: Option<OffsetDateTime>,
    /// When a deleted environment is permanently removed.
    #[serde(with = "time::serde::rfc3339::option")]
    pub purge_after: Option<OffsetDateTime>,
    /// A pull request preview Kubeify created (GitHub): an ephemeral copy
    /// of its template environment, removed with the pull request.
    pub preview: bool,
}

impl From<Environment> for EnvironmentView {
    fn from(e: Environment) -> Self {
        Self {
            id: e.id.as_uuid(),
            org_id: e.org_id.as_uuid(),
            project_id: e.project_id.as_uuid(),
            slug: e.slug,
            name: e.name,
            protected: e.protected,
            created_at: e.created_at,
            updated_at: e.updated_at,
            deleted_at: e.deleted_at,
            purge_after: e.purge_after,
            preview: false,
        }
    }
}

/// Sets [`EnvironmentView::preview`] on views of pull request preview
/// environments (from the preview marker, never from the slug).
pub async fn mark_previews(
    state: &AppState,
    views: &mut [EnvironmentView],
) -> Result<(), ApiError> {
    let ids: Vec<Uuid> = views.iter().map(|v| v.id).collect();
    let previews = kubeify_db::github::preview_environments_among(&state.pool, &ids).await?;
    for v in views.iter_mut() {
        v.preview = previews.contains(&v.id);
    }
    Ok(())
}

/// Environment slugs starting with this are reserved for pull request
/// previews (`pr-<number>-...`): a user environment named like one could
/// take a preview's slug.
pub const PREVIEW_SLUG_PREFIX: &str = "pr-";

/// Refuses a user environment slug in the preview namespace.
pub fn check_environment_slug(fields: &mut Fields, field: &str, slug: Option<&Slug>) {
    if slug.is_some_and(|s| s.as_str().starts_with(PREVIEW_SLUG_PREFIX)) {
        fields.push(
            field,
            "name_reserved",
            format!("Kubeify reserves short names beginning with “{PREVIEW_SLUG_PREFIX}” for pull request previews. Choose another short name."),
        );
    }
}

/// Scope level of a role assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeType {
    /// The whole org.
    Org,
    /// One project.
    Project,
    /// One environment.
    Environment,
}

/// Where a role is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct ScopeView {
    /// Level.
    #[serde(rename = "type")]
    pub type_: ScopeType,
    /// Org.
    pub org_id: Uuid,
    /// Project (project and environment scopes).
    pub project_id: Option<Uuid>,
    /// Environment (environment scope).
    pub environment_id: Option<Uuid>,
}

impl From<Scope> for ScopeView {
    fn from(s: Scope) -> Self {
        Self {
            type_: match s {
                Scope::Org { .. } => ScopeType::Org,
                Scope::Project { .. } => ScopeType::Project,
                Scope::Environment { .. } => ScopeType::Environment,
            },
            org_id: s.org_id().as_uuid(),
            project_id: s.project_id().map(|p| p.as_uuid()),
            environment_id: s.environment_id().map(|e| e.as_uuid()),
        }
    }
}

/// Body of destructive requests: the resource's slug, typed by the user
/// (spec §10).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    /// Must equal the slug of the resource being deleted.
    pub confirm: String,
}

/// Checks a typed confirmation.
pub fn check_confirm(confirm: &str, expected: &str) -> Result<(), ApiError> {
    if confirm.trim() == expected {
        Ok(())
    } else {
        Err(ApiError::invalid_field(
            "confirm",
            "confirmation_mismatch",
            format!("Type “{expected}” to confirm."),
        ))
    }
}

/// Accumulates field errors.
#[derive(Debug, Default)]
pub struct Fields(Vec<FieldError>);

impl Fields {
    /// Records a validation result.
    pub fn check<T, E: kubeify_core::error::ValidationFailure>(
        &mut self,
        field: &str,
        r: Result<T, E>,
    ) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                self.0.push(FieldError::new(field, &e));
                None
            }
        }
    }

    /// Records a custom failure.
    pub fn push(&mut self, field: &str, code: &str, message: impl Into<String>) {
        self.0.push(FieldError {
            field: field.to_owned(),
            code: code.to_owned(),
            message: message.into(),
        });
    }

    /// `Err(invalid_input)` if anything failed.
    pub fn finish(self) -> Result<(), ApiError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(CoreError::InvalidInput(self.0).into())
        }
    }
}

/// Validates an optional description (≤ 1000 characters, no control
/// characters other than newlines and tabs).
pub fn check_description(fields: &mut Fields, field: &str, d: &str) -> String {
    let d = d.trim();
    if d.chars().count() > 1000 {
        fields.push(field, "description_too_long", "Use up to 1000 characters.");
    }
    if d.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        fields.push(
            field,
            "description_control_char",
            "Remove control characters.",
        );
    }
    d.to_owned()
}

/// Parses a display name and slug (derived from the name when absent).
pub fn name_and_slug(
    fields: &mut Fields,
    name: &str,
    slug: Option<&str>,
) -> (Option<DisplayName>, Option<Slug>) {
    let name = fields.check("name", DisplayName::parse(name));
    let slug = match slug {
        Some(s) => fields.check("slug", Slug::parse(s.trim())),
        None => match name.as_ref().map(|n| Slug::suggest(n.as_str())) {
            Some(Some(s)) => Some(s),
            Some(None) => {
                fields.push(
                    "slug",
                    "slug_required",
                    "Kubeify couldn’t make a short name from this name. Enter one yourself.",
                );
                None
            }
            None => None,
        },
    };
    (name, slug)
}

/// Maps a unique violation to `already_exists`.
pub fn conflict_on_unique(e: DbError, kind: &'static str, key: &str) -> ApiError {
    if e.unique_violation().is_some() {
        CoreError::AlreadyExists {
            kind,
            key: key.to_owned(),
        }
        .into()
    } else {
        e.into()
    }
}

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

/// Loads an org the caller belongs to (any role at any scope in it, so
/// project-only members see the org they work in), else 404.
pub async fn load_org(state: &AppState, caller: &Caller, id: OrgId) -> Result<Org, ApiError> {
    if !caller.actor.is_member_of(id) {
        return Err(not_found("organization", id));
    }
    tenancy::get_org(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("organization", id))
}

/// A project's authorization target.
#[must_use]
pub fn project_target(p: &Project) -> Target {
    Target::Project {
        org_id: p.org_id,
        project_id: p.id,
    }
}

/// An environment's authorization target.
#[must_use]
pub fn environment_target(e: &Environment) -> Target {
    Target::Environment {
        org_id: e.org_id,
        project_id: e.project_id,
        environment_id: e.id,
    }
}

/// `404` unless the caller may know `target` exists ([`authz::visible`]:
/// a grant on it, above it or inside it). Visibility only; actions are
/// authorized separately.
fn ensure_visible(
    caller: &Caller,
    target: &Target,
    kind: &'static str,
    id: impl ToString,
) -> Result<(), ApiError> {
    if authz::visible(&caller.actor, target) {
        Ok(())
    } else {
        Err(not_found(kind, id))
    }
}

/// Loads a project the caller may see: holds `project:read` on it, or on
/// any environment in it (so an environment-scoped member can navigate to
/// their environment). Soft-deleted projects are only returned when
/// `deleted` (they are otherwise 404). Handlers authorize every action
/// separately.
pub async fn load_project(
    state: &AppState,
    caller: &Caller,
    id: ProjectId,
    deleted: bool,
) -> Result<Project, ApiError> {
    let p = tenancy::get_project(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("project", id))?;
    ensure_visible(caller, &project_target(&p), "project", id)?;
    if p.deleted_at.is_some() != deleted {
        return Err(not_found("project", id));
    }
    Ok(p)
}

/// Loads an environment the caller may see. Environments of soft-deleted
/// projects are 404; soft-deleted environments only when `deleted`.
pub async fn load_environment(
    state: &AppState,
    caller: &Caller,
    id: EnvironmentId,
    deleted: bool,
) -> Result<Environment, ApiError> {
    let e = tenancy::get_environment(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("environment", id))?;
    ensure_visible(caller, &environment_target(&e), "environment", id)?;
    if e.deleted_at.is_some() != deleted {
        return Err(not_found("environment", id));
    }
    let p = tenancy::get_project(&state.pool, e.project_id)
        .await?
        .ok_or_else(|| not_found("environment", id))?;
    if p.deleted_at.is_some() {
        return Err(not_found("environment", id));
    }
    Ok(e)
}

/// Resolves an optional project/environment pair inside `org` into a
/// [`Scope`] (validating ancestry; deleted objects are 404).
pub async fn resolve_scope(
    state: &AppState,
    caller: &Caller,
    org: OrgId,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
) -> Result<Scope, ApiError> {
    match (project_id, environment_id) {
        (None, None) => Ok(Scope::Org { org_id: org }),
        (None, Some(_)) => Err(ApiError::invalid_field(
            "project_id",
            "required",
            "Choose a project when selecting an environment.",
        )),
        (Some(p), env) => {
            let project = load_project(state, caller, ProjectId::from_uuid(p), false).await?;
            if project.org_id != org {
                return Err(not_found("project", p));
            }
            match env {
                None => Ok(Scope::Project {
                    org_id: org,
                    project_id: project.id,
                }),
                Some(e) => {
                    let env =
                        load_environment(state, caller, EnvironmentId::from_uuid(e), false).await?;
                    if env.project_id != project.id {
                        return Err(not_found("environment", e));
                    }
                    Ok(Scope::Environment {
                        org_id: org,
                        project_id: project.id,
                        environment_id: env.id,
                    })
                }
            }
        }
    }
}
