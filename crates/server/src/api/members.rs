//! Members (role assignments), roles and invites.

use std::collections::HashMap;

use axum::Json;
use axum::extract::State;
use http::StatusCode;
use kubeify_core::authz::{
    self, BuiltinRole, Permission, PermissionSet, RoleRef, Scope, authorize_role_assignment,
    authorize_role_definition, ensure_owner_remains, validate_custom_role,
};
use kubeify_core::validate::{DisplayName, Slug};
use kubeify_core::{Error as CoreError, InviteId, MembershipId, OrgId, RoleId, UserId};
use kubeify_db::tenancy::{self, Invite, Membership, Role, UserStatus};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{
    Fields, ScopeView, check_description, conflict_on_unique, load_org, resolve_scope,
};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::mail::{MailError, Template, parse_email};
use crate::state::AppState;
use crate::tenancy::generate_invite_token;

fn not_found(kind: &'static str, id: impl ToString) -> ApiError {
    CoreError::NotFound {
        kind,
        id: id.to_string(),
    }
    .into()
}

fn role_ref(role: &Role) -> RoleRef {
    match BuiltinRole::from_id(role.id) {
        Some(b) if role.builtin => RoleRef::Builtin { role: b },
        _ => RoleRef::Custom { id: role.id },
    }
}

fn scope_audit(
    org: OrgId,
    scope: &Scope,
    kind: &'static str,
    id: impl ToString,
    label: &str,
) -> AuditTarget {
    let mut t = AuditTarget::org(org, kind, id, label);
    if let Some(p) = scope.project_id() {
        t = t.in_project(p);
    }
    if let Some(e) = scope.environment_id() {
        t = t.in_environment(e);
    }
    t
}

/// Loads a role usable in `org` (built-in, or a custom role of that org).
async fn load_role_for(state: &AppState, org: OrgId, id: RoleId) -> Result<Role, ApiError> {
    match tenancy::get_role(&state.pool, id).await? {
        Some(r) if r.org_id.is_none() || r.org_id == Some(org) => Ok(r),
        _ => Err(ApiError::invalid_field(
            "role_id",
            "unknown_role",
            "Choose a role in this organization.",
        )),
    }
}

// ------------------------------------------------------------------- roles

/// A role.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Role)]
pub struct RoleView {
    /// ID (fixed for built-in roles).
    pub id: Uuid,
    /// Org of a custom role; null for built-in roles.
    pub org_id: Option<Uuid>,
    /// Built-in?
    pub builtin: bool,
    /// Key (`owner`, `admin`, ... or the custom role's slug).
    pub key: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Permission strings.
    pub permissions: Vec<String>,
}

impl From<&Role> for RoleView {
    fn from(r: &Role) -> Self {
        Self {
            id: r.id.as_uuid(),
            org_id: r.org_id.map(|o| o.as_uuid()),
            builtin: r.builtin,
            key: r.key.clone(),
            name: r.name.clone(),
            description: r.description.clone(),
            permissions: r.permissions.to_strings(),
        }
    }
}

/// A list of roles.
#[derive(Debug, Serialize, ToSchema)]
pub struct RoleList {
    /// Built-in roles first, then custom roles.
    pub items: Vec<RoleView>,
}

/// Lists built-in and custom roles of an org (any member).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/roles", tag = "members", operation_id = "listRoles",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Roles.", body = RoleList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_roles(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<RoleList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let roles = tenancy::list_roles(&state.pool, org.id).await?;
    Ok(Json(RoleList {
        items: roles.iter().map(Into::into).collect(),
    }))
}

/// Create or replace a custom role.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleRequest {
    /// Display name.
    pub name: String,
    /// Key (slug); derived from the name when omitted. Built-in keys are
    /// reserved. Fixed once the role exists: on update it may be omitted
    /// or repeated, but not changed (`422 key_immutable`).
    #[serde(default)]
    pub key: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Permission strings (any non-empty subset of the catalogue except the
    /// owner-only ones). You can only grant permissions you hold.
    pub permissions: Vec<String>,
}

/// Validates a role request. `existing_key` is the key of the role being
/// updated: keys are immutable (audit events, exports and API clients
/// refer to roles by key), so it is kept, and a different one is refused.
fn validate_role_request(
    req: &RoleRequest,
    existing_key: Option<&str>,
) -> Result<(DisplayName, Slug, String, PermissionSet), ApiError> {
    let mut fields = Fields::default();
    let name = fields.check("name", DisplayName::parse(&req.name));
    let key = match (existing_key, &req.key) {
        (Some(current), Some(k)) if k.trim() != current => {
            fields.push(
                "key",
                "key_immutable",
                "You can’t change a role’s key after creating it.",
            );
            None
        }
        (Some(current), _) => Slug::parse(current).ok(),
        (None, Some(k)) => fields.check("key", Slug::parse(k.trim())),
        (None, None) => name.as_ref().and_then(|n| Slug::suggest(n.as_str())),
    };
    if existing_key.is_none() && key.is_none() && req.key.is_none() && name.is_some() {
        fields.push(
            "key",
            "key_required",
            "Kubeify couldn’t make a key from this name. Enter one yourself.",
        );
    }
    if existing_key.is_none()
        && let Some(k) = &key
        && BuiltinRole::ALL.iter().any(|b| b.key() == k.as_str())
    {
        fields.push(
            "key",
            "role_key_reserved",
            "Choose a key that a built-in role doesn’t use.",
        );
    }
    let description = check_description(&mut fields, "description", &req.description);
    let mut perms = PermissionSet::EMPTY;
    for (i, p) in req.permissions.iter().enumerate() {
        if let Some(p) = fields.check(&format!("permissions/{i}"), p.parse::<authz::Permission>()) {
            perms = perms.with(p);
        }
    }
    fields.check("permissions", validate_custom_role(perms));
    fields.finish()?;
    match (name, key) {
        (Some(n), Some(k)) => Ok((n, k, description, perms)),
        _ => Err(CoreError::internal(std::io::Error::other("validated input missing")).into()),
    }
}

/// Creates a custom role (`role:manage`; only permissions you hold).
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/roles", tag = "members", operation_id = "createRole",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = RoleRequest,
    responses(
        (status = 201, description = "Created.", body = RoleView),
        (status = 403, description = "Missing role:manage or a granted permission.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Key taken.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_role(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RoleRequest>,
) -> Result<(StatusCode, Json<RoleView>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let (name, key, description, perms) = validate_role_request(&req, None)?;
    authorize_role_definition(&caller.actor, org.id, perms).map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let role = tenancy::create_role(
        m.conn(),
        org.id,
        key.as_str(),
        name.as_str(),
        &description,
        perms,
    )
    .await
    .map_err(|e| conflict_on_unique(e, "role", key.as_str()))?;
    let view = RoleView::from(&role);
    m.commit(
        AuditEntry::new(
            "role.create",
            AuditTarget::org(org.id, "role", role.id, &role.key),
        )
        .diff::<(), _>(None, Some(&view)),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn load_custom_role(
    state: &AppState,
    caller: &Caller,
    id: RoleId,
) -> Result<(Role, OrgId), ApiError> {
    let role = tenancy::get_role(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("role", id))?;
    let Some(org) = role.org_id else {
        return Err(CoreError::Conflict(
            "You can’t edit a built-in role. Create a custom role instead.".to_owned(),
        )
        .into());
    };
    load_org(state, caller, org)
        .await
        .map_err(|_| not_found("role", id))?;
    Ok((role, org))
}

/// Fetches a role (built-in: anyone; custom: members of its org).
#[utoipa::path(
    get, path = "/api/v1/roles/{role_id}", tag = "members", operation_id = "getRole",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    responses(
        (status = 200, description = "The role.", body = RoleView),
        (status = 404, description = "No such role (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_role(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(role_id): ApiPath<Uuid>,
) -> Result<Json<RoleView>, ApiError> {
    let id = RoleId::from_uuid(role_id);
    let role = tenancy::get_role(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("role", id))?;
    if let Some(org) = role.org_id {
        load_org(&state, &caller, org)
            .await
            .map_err(|_| not_found("role", id))?;
    }
    Ok(Json(RoleView::from(&role)))
}

/// Replaces a custom role's name, description and permissions
/// (`role:manage`; only permissions you hold). The change applies to
/// everyone holding the role. The key never changes.
#[utoipa::path(
    put, path = "/api/v1/roles/{role_id}", tag = "members", operation_id = "updateRole",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    request_body = RoleRequest,
    responses(
        (status = 200, description = "Updated.", body = RoleView),
        (status = 403, description = "Missing role:manage or a granted permission.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Built-in role.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input (`key_immutable` when the key differs).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn update_role(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(role_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<RoleRequest>,
) -> Result<Json<RoleView>, ApiError> {
    let (role, org) = load_custom_role(&state, &caller, RoleId::from_uuid(role_id)).await?;
    let (name, key, description, perms) = validate_role_request(&req, Some(&role.key))?;
    // Must hold both what the role grants today and what it will grant.
    authorize_role_definition(&caller.actor, org, perms.union(role.permissions))
        .map_err(CoreError::from)?;
    let before = RoleView::from(&role);
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let updated = tenancy::update_role(
        m.conn(),
        role.id,
        key.as_str(),
        name.as_str(),
        &description,
        perms,
    )
    .await
    .map_err(|e| conflict_on_unique(e, "role", key.as_str()))?
    .ok_or_else(|| not_found("role", role.id))?;
    let after = RoleView::from(&updated);
    m.commit(
        AuditEntry::new(
            "role.update",
            AuditTarget::org(org, "role", role.id, &updated.key),
        )
        .diff(Some(&before), Some(&after)),
    )
    .await?;
    Ok(Json(after))
}

/// Deletes a custom role (`role:manage`). Refused while members or
/// pending invites use it.
#[utoipa::path(
    delete, path = "/api/v1/roles/{role_id}", tag = "members", operation_id = "deleteRole",
    params(("role_id" = Uuid, Path, description = "Role ID")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, description = "Missing role:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Built-in or still in use.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn delete_role(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(role_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let (role, org) = load_custom_role(&state, &caller, RoleId::from_uuid(role_id)).await?;
    authorize_role_definition(&caller.actor, org, role.permissions).map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    let (members, invites) = tenancy::role_usage(&mut *m.conn(), role.id).await?;
    if members > 0 || invites > 0 {
        return Err(CoreError::Conflict(format!(
            "This role is still in use. Assign another role first. Members: {members}. Pending invites: {invites}."
        ))
        .into());
    }
    tenancy::delete_role(&mut *m.conn(), role.id)
        .await
        .map_err(|e| match e.foreign_key_violation() {
            Some(_) => ApiError::from(CoreError::Conflict(
                "Assign another role before deleting this one.".to_owned(),
            )),
            None => e.into(),
        })?;
    let before = RoleView::from(&role);
    m.commit(
        AuditEntry::new(
            "role.delete",
            AuditTarget::org(org, "role", role.id, &role.key),
        )
        .diff::<_, ()>(Some(&before), None),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------- memberships

/// The member's user.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MemberUser {
    /// User ID.
    pub id: Uuid,
    /// Primary email.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// `active` or `disabled`.
    pub status: String,
}

/// A role held by a user at a scope.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Membership)]
pub struct MembershipView {
    /// Membership ID.
    pub id: Uuid,
    /// The user.
    pub user: MemberUser,
    /// Where the role is held.
    pub scope: ScopeView,
    /// Role ID.
    pub role_id: Uuid,
    /// Role key.
    pub role_key: String,
    /// Role name.
    pub role_name: String,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn membership_view(m: &Membership, roles: &HashMap<RoleId, Role>) -> MembershipView {
    let role = roles.get(&m.role_id);
    MembershipView {
        id: m.id.as_uuid(),
        user: MemberUser {
            id: m.user_id.as_uuid(),
            email: m.user_email.clone(),
            display_name: m.user_display_name.clone(),
            status: m.user_status.as_str().to_owned(),
        },
        scope: m.scope.into(),
        role_id: m.role_id.as_uuid(),
        role_key: role.map(|r| r.key.clone()).unwrap_or_default(),
        role_name: role.map(|r| r.name.clone()).unwrap_or_default(),
        created_at: m.created_at,
    }
}

async fn roles_by_id(state: &AppState, org: OrgId) -> Result<HashMap<RoleId, Role>, ApiError> {
    Ok(tenancy::list_roles(&state.pool, org)
        .await?
        .into_iter()
        .map(|r| (r.id, r))
        .collect())
}

/// A list of memberships.
#[derive(Debug, Serialize, ToSchema)]
pub struct MembershipList {
    /// Memberships at scopes where the caller has `member:read`, plus the
    /// caller's own.
    pub items: Vec<MembershipView>,
}

/// Lists role assignments in an org: those at scopes where the caller has
/// `member:read`, and always the caller's own (so they can leave).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/members", tag = "members", operation_id = "listMembers",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    responses(
        (status = 200, description = "Memberships.", body = MembershipList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_members(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
) -> Result<Json<MembershipList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let roles = roles_by_id(&state, org.id).await?;
    let items = tenancy::list_memberships(&state.pool, org.id)
        .await?
        .iter()
        .filter(|m| {
            caller.user_id() == Some(m.user_id)
                || authz::authorize(&caller.actor, Permission::MemberRead, &m.scope.as_target())
                    .is_ok()
        })
        .map(|m| membership_view(m, &roles))
        .collect();
    Ok(Json(MembershipList { items }))
}

/// Invite an existing user to a role (they accept from their account).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddMemberRequest {
    /// The user, by ID...
    #[serde(default)]
    pub user_id: Option<Uuid>,
    /// ...or by primary email.
    #[serde(default)]
    pub email: Option<String>,
    /// Role to grant.
    pub role_id: Uuid,
    /// Project scope (omit for the whole org).
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// Environment scope (requires `project_id`).
    #[serde(default)]
    pub environment_id: Option<Uuid>,
}

/// Invites an existing user to a role at org, project or environment scope
/// (`member:manage` there, holding every permission of the role; Owner
/// also needs `owner:manage`). Nobody is enrolled without consent: this
/// creates a pending invite the person accepts from their account page
/// (listed there; their email must be verified) or with the emailed link.
/// By email, the answer is the same whether or not an account exists.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/members", tag = "members", operation_id = "addMember",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = AddMemberRequest,
    responses(
        (status = 202, description = "Invite sent; the person accepts it from their account.", body = CreatedInvite),
        (status = 403, description = "Not allowed to grant this role here.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such user (by `user_id`).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn add_member(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<AddMemberRequest>,
) -> Result<(StatusCode, Json<CreatedInvite>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let scope = resolve_scope(&state, &caller, org.id, req.project_id, req.environment_id).await?;
    let role = load_role_for(&state, org.id, RoleId::from_uuid(req.role_id)).await?;
    authorize_role_assignment(&caller.actor, &scope, &role_ref(&role), role.permissions)
        .map_err(CoreError::from)?;
    let email = match (req.user_id, req.email.as_deref()) {
        (Some(id), None) => {
            tenancy::get_user(&state.pool, UserId::from_uuid(id))
                .await?
                .filter(|u| u.status == UserStatus::Active)
                .ok_or_else(|| not_found("user", id))?
                .email
        }
        (None, Some(email)) => parse_email(email)
            .map_err(|e| ApiError::invalid_field("email", "invalid_email", e.to_string()))?,
        _ => {
            return Err(ApiError::invalid_field(
                "user_id",
                "one_of_required",
                "Enter either a user ID or an email address.",
            ));
        }
    };
    let created = send_invite(&state, &caller, &org, &scope, &role, &email, 168, true).await?;
    Ok((StatusCode::ACCEPTED, Json(created)))
}

async fn load_membership(
    state: &AppState,
    caller: &Caller,
    id: MembershipId,
) -> Result<Membership, ApiError> {
    let m = tenancy::get_membership(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("membership", id))?;
    if authz::authorize(&caller.actor, Permission::MemberRead, &m.scope.as_target()).is_err()
        && caller.user_id() != Some(m.user_id)
    {
        return Err(not_found("membership", id));
    }
    Ok(m)
}

/// Whether removing/downgrading `m` touches an org-scope Owner grant.
fn is_org_owner(m: &Membership) -> bool {
    matches!(m.scope, Scope::Org { .. }) && m.role_id == BuiltinRole::Owner.id()
}

/// Change a member's role.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeRoleRequest {
    /// The new role.
    pub role_id: Uuid,
}

/// Changes the role of a membership (`member:manage`, holding both the old
/// and new role's permissions; Owner changes need `owner:manage`). An org
/// always keeps at least one owner.
#[utoipa::path(
    patch, path = "/api/v1/memberships/{membership_id}", tag = "members", operation_id = "changeMemberRole",
    params(("membership_id" = Uuid, Path, description = "Membership ID")),
    request_body = ChangeRoleRequest,
    responses(
        (status = 200, description = "Changed.", body = MembershipView),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Would remove the last owner.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn change_member_role(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(membership_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<ChangeRoleRequest>,
) -> Result<Json<MembershipView>, ApiError> {
    let membership =
        load_membership(&state, &caller, MembershipId::from_uuid(membership_id)).await?;
    let org = membership.scope.org_id();
    let roles = roles_by_id(&state, org).await?;
    let old = roles
        .get(&membership.role_id)
        .ok_or_else(|| not_found("role", membership.role_id))?;
    let new = load_role_for(&state, org, RoleId::from_uuid(req.role_id)).await?;
    authorize_role_assignment(
        &caller.actor,
        &membership.scope,
        &role_ref(old),
        old.permissions,
    )
    .map_err(CoreError::from)?;
    authorize_role_assignment(
        &caller.actor,
        &membership.scope,
        &role_ref(&new),
        new.permissions,
    )
    .map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    tenancy::lock_org(m.conn(), org).await?;
    if is_org_owner(&membership) && new.id != BuiltinRole::Owner.id() {
        let remaining =
            tenancy::count_org_owners_except(&mut *m.conn(), org, membership.id).await?;
        ensure_owner_remains(usize::try_from(remaining).unwrap_or(0)).map_err(CoreError::from)?;
    }
    tenancy::update_membership_role(m.conn(), membership.id, new.id).await?;
    // Their pending invites must not outlive their rights.
    let revoked = crate::tenancy::revoke_invites_beyond_rights(
        m.conn(),
        org,
        membership.user_id,
        caller.user_id(),
    )
    .await?;
    let updated = tenancy::get_membership(&mut *m.conn(), membership.id)
        .await?
        .ok_or_else(|| not_found("membership", membership.id))?;
    let view = membership_view(&updated, &roles);
    let mut entries = vec![
        AuditEntry::new(
            "member.role_change",
            scope_audit(
                org,
                &membership.scope,
                "membership",
                membership.id,
                &membership.user_email,
            ),
        )
        .diff(
            Some(&serde_json::json!({"role": old.key})),
            Some(&serde_json::json!({"role": new.key})),
        )
        .metadata(serde_json::json!({"user_id": membership.user_id})),
    ];
    entries.extend(crate::tenancy::revoked_invite_entries(&revoked));
    m.commit_many(entries).await?;
    Ok(Json(view))
}

/// Removes a membership. Members may always remove their own (leave) from a
/// signed-in browser session (not with an API token); otherwise
/// `member:manage` and holding the role's permissions (Owner:
/// `owner:manage`). An org always keeps at least one active owner.
#[utoipa::path(
    delete, path = "/api/v1/memberships/{membership_id}", tag = "members", operation_id = "removeMember",
    params(("membership_id" = Uuid, Path, description = "Membership ID")),
    responses(
        (status = 204, description = "Removed."),
        (status = 403, description = "Not allowed.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Would remove the last owner.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn remove_member(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(membership_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let membership =
        load_membership(&state, &caller, MembershipId::from_uuid(membership_id)).await?;
    let org = membership.scope.org_id();
    let leaving = caller.user_id() == Some(membership.user_id);
    if leaving && caller.actor.token_id().is_some() {
        // Leaving cannot be undone by the user; a leaked token must not be
        // able to do it (same rule as other account changes).
        return Err(crate::auth::with_reason(
            ApiError::new(
                kubeify_core::ErrorCode::PermissionDenied,
                "Sign in through your browser to leave the organization.",
            ),
            "session_required",
        ));
    }
    if !leaving {
        let role = load_role_for(&state, org, membership.role_id).await?;
        authorize_role_assignment(
            &caller.actor,
            &membership.scope,
            &role_ref(&role),
            role.permissions,
        )
        .map_err(CoreError::from)?;
    }
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    tenancy::lock_org(m.conn(), org).await?;
    // Counts the *active* owners that remain: a disabled owner's
    // membership can go while another active owner exists, and the org
    // never ends up with zero active owners.
    if is_org_owner(&membership) {
        let remaining =
            tenancy::count_org_owners_except(&mut *m.conn(), org, membership.id).await?;
        ensure_owner_remains(usize::try_from(remaining).unwrap_or(0)).map_err(CoreError::from)?;
    }
    tenancy::delete_membership(&mut *m.conn(), membership.id).await?;
    // Their pending invites must not outlive their rights.
    let revoked = crate::tenancy::revoke_invites_beyond_rights(
        m.conn(),
        org,
        membership.user_id,
        caller.user_id(),
    )
    .await?;
    let mut entries = vec![
        AuditEntry::new(
            if leaving {
                "member.leave"
            } else {
                "member.remove"
            },
            scope_audit(
                org,
                &membership.scope,
                "membership",
                membership.id,
                &membership.user_email,
            ),
        )
        .metadata(
            serde_json::json!({"user_id": membership.user_id, "role_id": membership.role_id}),
        ),
    ];
    entries.extend(crate::tenancy::revoked_invite_entries(&revoked));
    m.commit_many(entries).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------- invites

/// Invite state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InviteStatus {
    /// Can be accepted.
    Pending,
    /// Accepted.
    Accepted,
    /// Revoked.
    Revoked,
    /// Expired unused.
    Expired,
}

/// An invite (the token is only returned once, at creation).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = Invite)]
pub struct InviteView {
    /// ID.
    pub id: Uuid,
    /// Invited email.
    pub email: String,
    /// Where the role will be granted.
    pub scope: ScopeView,
    /// Role.
    pub role_id: Uuid,
    /// Status.
    pub status: InviteStatus,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Inviter.
    pub created_by: Option<Uuid>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Accepted.
    #[serde(with = "time::serde::rfc3339::option")]
    pub accepted_at: Option<OffsetDateTime>,
}

impl From<&Invite> for InviteView {
    fn from(i: &Invite) -> Self {
        let status = if i.accepted_at.is_some() {
            InviteStatus::Accepted
        } else if i.revoked_at.is_some() {
            InviteStatus::Revoked
        } else if i.expires_at <= OffsetDateTime::now_utc() {
            InviteStatus::Expired
        } else {
            InviteStatus::Pending
        };
        Self {
            id: i.id.as_uuid(),
            email: i.email.clone(),
            scope: i.scope.into(),
            role_id: i.role_id.as_uuid(),
            status,
            expires_at: i.expires_at,
            created_by: i.created_by.map(|u| u.as_uuid()),
            created_at: i.created_at,
            accepted_at: i.accepted_at,
        }
    }
}

/// `?all=true` includes accepted, revoked and expired invites.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct InviteQuery {
    /// Include non-pending invites.
    #[serde(default)]
    pub all: bool,
}

/// A list of invites.
#[derive(Debug, Serialize, ToSchema)]
pub struct InviteList {
    /// Invites at scopes where the caller has `member:read`.
    pub items: Vec<InviteView>,
}

/// Lists an org's invites (at scopes where the caller has `member:read`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/invites", tag = "members", operation_id = "listInvites",
    params(("org_id" = Uuid, Path, description = "Org ID"), InviteQuery),
    responses(
        (status = 200, description = "Invites.", body = InviteList),
        (status = 404, description = "No such org (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_invites(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<InviteQuery>,
) -> Result<Json<InviteList>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let items = tenancy::list_invites(&state.pool, org.id, !q.all)
        .await?
        .iter()
        .filter(|i| {
            authz::authorize(&caller.actor, Permission::MemberRead, &i.scope.as_target()).is_ok()
        })
        .map(Into::into)
        .collect();
    Ok(Json(InviteList { items }))
}

/// Invite someone by email.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateInviteRequest {
    /// Email address to invite.
    pub email: String,
    /// Role to grant on acceptance.
    pub role_id: Uuid,
    /// Project scope (omit for the whole org).
    #[serde(default)]
    pub project_id: Option<Uuid>,
    /// Environment scope (requires `project_id`).
    #[serde(default)]
    pub environment_id: Option<Uuid>,
    /// Validity in hours (1–720, default 168 = 7 days).
    #[serde(default)]
    #[schema(minimum = 1, maximum = 720, default = 168)]
    pub expires_in_hours: Option<u32>,
    /// Email the invite (default true; needs a mail provider and a public
    /// URL: the panel domain or `server.public_base_url`).
    #[serde(default = "default_true")]
    pub send_email: bool,
}

const fn default_true() -> bool {
    true
}

/// A newly created invite. `token` and `accept_url` are shown only once.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedInvite {
    /// The invite.
    pub invite: InviteView,
    /// The single-use token (`kbi_...`). Never shown again.
    pub token: String,
    /// Acceptance link (`{public URL}/invite#token=...`; the panel domain
    /// once one is set, else `server.public_base_url`), when there is one.
    pub accept_url: Option<String>,
    /// Whether an invitation email was queued.
    pub email_queued: bool,
    /// Why no email was queued, if it wasn't.
    pub email_skipped_reason: Option<String>,
}

/// Creates a single-use invite (`member:manage` at the scope, holding every
/// permission of the role; Owner needs `owner:manage`) and emails it.
#[utoipa::path(
    post, path = "/api/v1/orgs/{org_id}/invites", tag = "members", operation_id = "createInvite",
    params(("org_id" = Uuid, Path, description = "Org ID")),
    request_body = CreateInviteRequest,
    responses(
        (status = 201, description = "Created.", body = CreatedInvite),
        (status = 403, description = "Not allowed to grant this role here.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid input.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_invite(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<CreateInviteRequest>,
) -> Result<(StatusCode, Json<CreatedInvite>), ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    let mut fields = Fields::default();
    let email = match parse_email(&req.email) {
        Ok(e) => Some(e),
        Err(e) => {
            fields.push("email", "invalid_email", e.to_string());
            None
        }
    };
    let hours = req.expires_in_hours.unwrap_or(168);
    if !(1..=720).contains(&hours) {
        fields.push(
            "expires_in_hours",
            "out_of_range",
            "Enter a number from 1 to 720.",
        );
    }
    fields.finish()?;
    let Some(email) = email else {
        return Err(CoreError::internal(std::io::Error::other("validated input missing")).into());
    };
    let scope = resolve_scope(&state, &caller, org.id, req.project_id, req.environment_id).await?;
    let role = load_role_for(&state, org.id, RoleId::from_uuid(req.role_id)).await?;
    authorize_role_assignment(&caller.actor, &scope, &role_ref(&role), role.permissions)
        .map_err(CoreError::from)?;
    let created = send_invite(
        &state,
        &caller,
        &org,
        &scope,
        &role,
        &email,
        hours,
        req.send_email,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// Creates an invite (the caller was authorized to grant `role` at
/// `scope`) and emails it when asked and possible.
#[allow(clippy::too_many_arguments)]
async fn send_invite(
    state: &AppState,
    caller: &Caller,
    org: &tenancy::Org,
    scope: &Scope,
    role: &Role,
    email: &str,
    hours: u32,
    send_email: bool,
) -> Result<CreatedInvite, ApiError> {
    let (token, hash) = generate_invite_token()?;
    let expires_at = OffsetDateTime::now_utc() + time::Duration::hours(i64::from(hours));
    let accept_url = state
        .public_base_url()
        .map(|base| format!("{base}/invite#token={}", token.expose()));

    let mut m = Mutation::begin(&state.pool, caller).await?;
    let invite = tenancy::create_invite(
        m.conn(),
        scope,
        role.id,
        email,
        &hash,
        expires_at,
        caller.user_id(),
    )
    .await?;
    let (email_queued, email_skipped_reason) = match (&accept_url, send_email) {
        (_, false) => (false, Some("send_email was false".to_owned())),
        (None, true) => (
            false,
            Some("Kubeify has no public URL yet, so no invite link can be built".to_owned()),
        ),
        (Some(url), true) => {
            let template = Template::Invite {
                inviter: caller.label.clone(),
                org_name: org.name.clone(),
                role_description: describe_role(role, scope),
                accept_url: url.clone(),
                expires_in: human_hours(hours),
            };
            match state.mail.enqueue(m.conn(), email, &template).await {
                Ok(_) => (true, None),
                Err(MailError::NotConfigured) => (false, Some("mail is not configured".to_owned())),
                Err(MailError::Crypto(crate::secrets::CryptoError::NotConfigured)) => (
                    false,
                    Some("secrets encryption is not configured".to_owned()),
                ),
                Err(e) => return Err(CoreError::from(e).into()),
            }
        }
    };
    let view = InviteView::from(&invite);
    m.commit(
        AuditEntry::new(
            "invite.create",
            scope_audit(org.id, scope, "invite", invite.id, email),
        )
        .metadata(serde_json::json!({
            "role_id": role.id,
            "role": role.key,
            "expires_at": expires_at.unix_timestamp(),
            "email_queued": email_queued,
        })),
    )
    .await?;
    Ok(CreatedInvite {
        invite: view,
        token: token.expose().to_owned(),
        accept_url,
        email_queued,
        email_skipped_reason,
    })
}

fn describe_role(role: &Role, scope: &Scope) -> String {
    let at = match scope {
        Scope::Org { .. } => "for the whole organization",
        Scope::Project { .. } => "on one project",
        Scope::Environment { .. } => "on one environment",
    };
    format!("{} {at}", role.name)
}

fn human_hours(h: u32) -> String {
    if h.is_multiple_of(24) {
        let d = h / 24;
        format!("{d} day{}", if d == 1 { "" } else { "s" })
    } else {
        format!("{h} hour{}", if h == 1 { "" } else { "s" })
    }
}

/// Revokes a pending invite: `member:manage` at its scope and holding every
/// permission of the invited role (the same rule as granting or changing
/// that role; Owner invites need `owner:manage`).
#[utoipa::path(
    delete, path = "/api/v1/invites/{invite_id}", tag = "members", operation_id = "revokeInvite",
    params(("invite_id" = Uuid, Path, description = "Invite ID")),
    responses(
        (status = 204, description = "Revoked."),
        (status = 403, description = "Missing member:manage.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such invite.", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "Already accepted or revoked.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn revoke_invite(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(invite_id): ApiPath<Uuid>,
) -> Result<StatusCode, ApiError> {
    let id = InviteId::from_uuid(invite_id);
    let invite = tenancy::get_invite(&state.pool, id)
        .await?
        .ok_or_else(|| not_found("invite", id))?;
    let target = invite.scope.as_target();
    caller.ensure_visible(Permission::MemberRead, &target, "invite", id)?;
    let role = load_role_for(&state, invite.scope.org_id(), invite.role_id).await?;
    authorize_role_assignment(
        &caller.actor,
        &invite.scope,
        &role_ref(&role),
        role.permissions,
    )
    .map_err(CoreError::from)?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    if !tenancy::revoke_invite(m.conn(), id, caller.user_id()).await? {
        return Err(CoreError::Conflict(
            "Someone already accepted or revoked this invite.".to_owned(),
        )
        .into());
    }
    m.commit(AuditEntry::new(
        "invite.revoke",
        scope_audit(
            invite.scope.org_id(),
            &invite.scope,
            "invite",
            id,
            &invite.email,
        ),
    ))
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
