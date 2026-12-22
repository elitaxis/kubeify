//! What the caller may do (so the UI only hides what the API would reject),
//! and the permission catalogue.

use axum::Json;
use axum::extract::State;
use kubeify_core::authz::{
    BuiltinRole, InstancePermission, Permission, ScopeLevel, SecretVisibility, secret_visibility,
};
use kubeify_core::{Error as CoreError, OrgId};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{ScopeView, load_org, resolve_scope};
use crate::actor::Caller;
use crate::error::{ApiError, ApiQuery, Problem};
use crate::state::AppState;

/// Where to evaluate permissions.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PermissionsQuery {
    /// Org (omit for instance permissions only).
    pub org_id: Option<Uuid>,
    /// Project in that org.
    pub project_id: Option<Uuid>,
    /// Environment in that project.
    pub environment_id: Option<Uuid>,
}

/// Whether secret values are shown or masked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretVisibilityDto {
    /// Masked.
    Masked,
    /// May be revealed (each reveal is audited).
    Revealed,
}

/// The caller's effective permissions.
#[derive(Debug, Serialize, ToSchema)]
pub struct MyPermissions {
    /// The caller.
    pub user_id: Uuid,
    /// Whether the caller is an instance admin.
    pub instance_admin: bool,
    /// Effective instance permissions (after API token scopes).
    pub instance_permissions: Vec<String>,
    /// The evaluated scope, if one was given.
    pub scope: Option<ScopeView>,
    /// Effective org permissions at that scope (inherited grants included,
    /// API token scopes applied).
    pub permissions: Vec<String>,
    /// Whether secrets are revealed or masked at that scope.
    pub secrets: Option<SecretVisibilityDto>,
    /// Org permissions the user holds in at least one org, project or
    /// environment (whatever the scope asked for): the most an API token
    /// they create may carry. Through an API token, only those within the
    /// token's scopes.
    pub held_anywhere: Vec<String>,
}

/// The caller's effective permissions, globally and at an optional scope.
#[utoipa::path(
    get, path = "/api/v1/me/permissions", tag = "me", operation_id = "getMyPermissions",
    params(PermissionsQuery),
    responses(
        (status = 200, description = "Effective permissions.", body = MyPermissions),
        (status = 401, description = "Not signed in.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such scope (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn my_permissions(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<PermissionsQuery>,
) -> Result<Json<MyPermissions>, ApiError> {
    let user_id = caller
        .user_id()
        .ok_or(ApiError::from(CoreError::Unauthenticated))?;
    let instance_permissions = caller
        .actor
        .instance_permissions()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    let (scope, permissions, secrets) = match q.org_id {
        None => {
            if q.project_id.is_some() || q.environment_id.is_some() {
                return Err(ApiError::invalid_field(
                    "org_id",
                    "required",
                    "Choose an organization when selecting a project.",
                ));
            }
            (None, Vec::new(), None)
        }
        Some(org) => {
            let org = load_org(&state, &caller, OrgId::from_uuid(org)).await?;
            let scope =
                resolve_scope(&state, &caller, org.id, q.project_id, q.environment_id).await?;
            let target = scope.as_target();
            let vis = match secret_visibility(&caller.actor, &target) {
                SecretVisibility::Masked => SecretVisibilityDto::Masked,
                SecretVisibility::Revealed => SecretVisibilityDto::Revealed,
            };
            (
                Some(scope.into()),
                caller.actor.permissions_at(&target).to_strings(),
                Some(vis),
            )
        }
    };
    // Through an API token: only what the token's scopes allow.
    let held_anywhere = caller.actor.held_anywhere().to_strings();
    Ok(Json(MyPermissions {
        user_id: user_id.as_uuid(),
        instance_admin: caller.actor.is_instance_admin(),
        instance_permissions,
        scope,
        permissions,
        secrets,
        held_anywhere,
    }))
}

/// Scope level.
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeLevelDto {
    /// Org.
    Org,
    /// Project.
    Project,
    /// Environment.
    Environment,
    /// Resource.
    Resource,
}

impl From<ScopeLevel> for ScopeLevelDto {
    fn from(l: ScopeLevel) -> Self {
        match l {
            ScopeLevel::Org => Self::Org,
            ScopeLevel::Project => Self::Project,
            ScopeLevel::Environment => Self::Environment,
            ScopeLevel::Resource => Self::Resource,
        }
    }
}

/// One permission of the catalogue.
#[derive(Debug, Serialize, ToSchema)]
pub struct PermissionInfo {
    /// Permission string.
    pub name: String,
    /// What it allows.
    pub description: String,
    /// The narrowest scope it is checked at (a grant must be at or above it).
    pub level: ScopeLevelDto,
    /// Only the Owner role can hold it.
    pub owner_only: bool,
}

/// One instance permission.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstancePermissionInfo {
    /// Permission string.
    pub name: String,
    /// What it allows.
    pub description: String,
}

/// A built-in role.
#[derive(Debug, Serialize, ToSchema)]
pub struct BuiltinRoleInfo {
    /// Fixed role ID.
    pub id: Uuid,
    /// Key.
    pub key: String,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Permissions.
    pub permissions: Vec<String>,
}

/// The permission catalogue.
#[derive(Debug, Serialize, ToSchema)]
pub struct PermissionCatalog {
    /// Org permissions (for custom roles and API token scopes).
    pub permissions: Vec<PermissionInfo>,
    /// Instance permissions (instance admins).
    pub instance_permissions: Vec<InstancePermissionInfo>,
    /// Built-in roles.
    pub builtin_roles: Vec<BuiltinRoleInfo>,
}

/// The fixed list of permissions and the built-in roles.
#[utoipa::path(
    get, path = "/api/v1/permissions", tag = "me", operation_id = "getPermissionCatalog",
    responses(
        (status = 200, description = "The catalogue.", body = PermissionCatalog),
        (status = 401, description = "Not signed in.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn permission_catalog(_caller: Caller) -> Json<PermissionCatalog> {
    Json(PermissionCatalog {
        permissions: Permission::ALL
            .iter()
            .map(|p| PermissionInfo {
                name: p.as_str().to_owned(),
                description: p.description().to_owned(),
                level: p.level().into(),
                owner_only: p.is_owner_only(),
            })
            .collect(),
        instance_permissions: InstancePermission::ALL
            .iter()
            .map(|p| InstancePermissionInfo {
                name: p.as_str().to_owned(),
                description: p.description().to_owned(),
            })
            .collect(),
        builtin_roles: BuiltinRole::ALL
            .iter()
            .map(|r| BuiltinRoleInfo {
                id: r.id().as_uuid(),
                key: r.key().to_owned(),
                name: r.name().to_owned(),
                description: r.description().to_owned(),
                permissions: r.permissions().to_strings(),
            })
            .collect(),
    })
}
