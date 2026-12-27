//! Authorization: permissions, roles, scopes, actors and the central policy
//! function.
//!
//! # Model
//!
//! - **Hierarchy**: `Organization > Project > Environment > Resource`.
//! - **Grants**: a user holds at most one role per scope (org, project or
//!   environment). A grant applies to its scope and everything below it
//!   (downward inheritance). Effective permissions at a target are the union
//!   of every grant whose scope contains the target.
//! - **Roles**: five [`BuiltinRole`]s defined in code, plus per-org custom
//!   roles (any subset of [`Permission::ALL`] except the owner-only ones).
//! - **Instance admins** (D4) hold every [`InstancePermission`]. That level
//!   is separate from org roles: it grants nothing inside an org.
//! - **API tokens** act as their user, further restricted to the token's
//!   scopes (intersection; never more than the user has).
//! - **Deny by default**: no grant, no access.
//!
//! [`authorize`] and [`authorize_instance`] are the only places permissions
//! are decided. Handlers resolve the target (with its ancestry) and call
//! them; the UI only mirrors the result (`GET /api/v1/me/permissions`).

mod permission;
mod role;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use permission::{
    InstancePermission, Permission, PermissionSet, ScopeLevel, UnknownPermission,
};
pub use role::{BuiltinRole, CustomRoleError, validate_custom_role};

use crate::{ApiTokenId, EnvironmentId, OrgId, ProjectId, ResourceId, RoleId, UserId};

/// Where a role is granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Scope {
    /// The whole organization.
    Org {
        /// Org.
        org_id: OrgId,
    },
    /// One project and everything in it.
    Project {
        /// Org of the project.
        org_id: OrgId,
        /// Project.
        project_id: ProjectId,
    },
    /// One environment and everything in it.
    Environment {
        /// Org.
        org_id: OrgId,
        /// Project of the environment.
        project_id: ProjectId,
        /// Environment.
        environment_id: EnvironmentId,
    },
}

impl Scope {
    /// The org this scope belongs to.
    #[must_use]
    pub const fn org_id(&self) -> OrgId {
        match *self {
            Self::Org { org_id }
            | Self::Project { org_id, .. }
            | Self::Environment { org_id, .. } => org_id,
        }
    }

    /// The project, for project and environment scopes.
    #[must_use]
    pub const fn project_id(&self) -> Option<ProjectId> {
        match *self {
            Self::Org { .. } => None,
            Self::Project { project_id, .. } | Self::Environment { project_id, .. } => {
                Some(project_id)
            }
        }
    }

    /// The environment, for environment scopes.
    #[must_use]
    pub const fn environment_id(&self) -> Option<EnvironmentId> {
        match *self {
            Self::Environment { environment_id, .. } => Some(environment_id),
            _ => None,
        }
    }

    /// The level of this scope.
    #[must_use]
    pub const fn level(&self) -> ScopeLevel {
        match self {
            Self::Org { .. } => ScopeLevel::Org,
            Self::Project { .. } => ScopeLevel::Project,
            Self::Environment { .. } => ScopeLevel::Environment,
        }
    }

    /// This scope as an authorization target.
    #[must_use]
    pub const fn as_target(&self) -> Target {
        match *self {
            Self::Org { org_id } => Target::Org { org_id },
            Self::Project { org_id, project_id } => Target::Project { org_id, project_id },
            Self::Environment {
                org_id,
                project_id,
                environment_id,
            } => Target::Environment {
                org_id,
                project_id,
                environment_id,
            },
        }
    }

    /// Whether this scope lies at or below `target` (the target is an
    /// ancestor of, or equal to, this scope): a grant here is "inside" the
    /// target.
    #[must_use]
    pub fn is_within(&self, target: &Target) -> bool {
        if self.org_id() != target.org_id() {
            return false;
        }
        match target {
            Target::Org { .. } => true,
            Target::Project { project_id, .. } => self.project_id() == Some(*project_id),
            Target::Environment { environment_id, .. } => {
                self.environment_id() == Some(*environment_id)
            }
            // Resources have no role scope of their own.
            Target::Resource { .. } => false,
        }
    }

    /// Whether a grant at this scope applies to `target` (the target is this
    /// scope or below it).
    #[must_use]
    pub fn contains(&self, target: &Target) -> bool {
        if self.org_id() != target.org_id() {
            return false;
        }
        match self {
            Self::Org { .. } => true,
            Self::Project { project_id, .. } => target.project_id() == Some(*project_id),
            Self::Environment { environment_id, .. } => {
                target.environment_id() == Some(*environment_id)
            }
        }
    }
}

/// What an action is performed on, with its full ancestry so the policy can
/// apply inherited grants without I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Target {
    /// An organization (also the target for creating projects).
    Org {
        /// Org.
        org_id: OrgId,
    },
    /// A project (also the target for creating environments).
    Project {
        /// Org.
        org_id: OrgId,
        /// Project.
        project_id: ProjectId,
    },
    /// An environment (also the target for creating resources).
    Environment {
        /// Org.
        org_id: OrgId,
        /// Project.
        project_id: ProjectId,
        /// Environment.
        environment_id: EnvironmentId,
    },
    /// A resource (app, database, service, cron, volume).
    Resource {
        /// Org.
        org_id: OrgId,
        /// Project.
        project_id: ProjectId,
        /// Environment.
        environment_id: EnvironmentId,
        /// Resource.
        resource_id: ResourceId,
    },
}

impl Target {
    /// Org of the target.
    #[must_use]
    pub const fn org_id(&self) -> OrgId {
        match *self {
            Self::Org { org_id }
            | Self::Project { org_id, .. }
            | Self::Environment { org_id, .. }
            | Self::Resource { org_id, .. } => org_id,
        }
    }

    /// Project of the target, if below org level.
    #[must_use]
    pub const fn project_id(&self) -> Option<ProjectId> {
        match *self {
            Self::Org { .. } => None,
            Self::Project { project_id, .. }
            | Self::Environment { project_id, .. }
            | Self::Resource { project_id, .. } => Some(project_id),
        }
    }

    /// Environment of the target, if at or below environment level.
    #[must_use]
    pub const fn environment_id(&self) -> Option<EnvironmentId> {
        match *self {
            Self::Org { .. } | Self::Project { .. } => None,
            Self::Environment { environment_id, .. } | Self::Resource { environment_id, .. } => {
                Some(environment_id)
            }
        }
    }

    /// Level of the target.
    #[must_use]
    pub const fn level(&self) -> ScopeLevel {
        match self {
            Self::Org { .. } => ScopeLevel::Org,
            Self::Project { .. } => ScopeLevel::Project,
            Self::Environment { .. } => ScopeLevel::Environment,
            Self::Resource { .. } => ScopeLevel::Resource,
        }
    }

    /// The scope a role would be granted at for this target (resources have
    /// no role scope of their own: their environment's).
    #[must_use]
    pub const fn scope(&self) -> Scope {
        match *self {
            Self::Org { org_id } => Scope::Org { org_id },
            Self::Project { org_id, project_id } => Scope::Project { org_id, project_id },
            Self::Environment {
                org_id,
                project_id,
                environment_id,
            }
            | Self::Resource {
                org_id,
                project_id,
                environment_id,
                ..
            } => Scope::Environment {
                org_id,
                project_id,
                environment_id,
            },
        }
    }
}

/// A role reference inside a [`Grant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoleRef {
    /// A built-in role.
    Builtin {
        /// Which one.
        role: BuiltinRole,
    },
    /// A custom role of the org.
    Custom {
        /// Its ID.
        id: RoleId,
    },
}

impl RoleRef {
    /// The role's database ID.
    #[must_use]
    pub const fn id(&self) -> RoleId {
        match self {
            Self::Builtin { role } => role.id(),
            Self::Custom { id } => *id,
        }
    }

    /// Whether this is the built-in Owner role.
    #[must_use]
    pub fn is_owner(&self) -> bool {
        matches!(
            self,
            Self::Builtin {
                role: BuiltinRole::Owner
            }
        )
    }
}

/// One role held at one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// Where.
    pub scope: Scope,
    /// Which role.
    pub role: RoleRef,
    /// The role's permissions (built-in: from code; custom: stored).
    pub permissions: PermissionSet,
}

impl Grant {
    /// A built-in role grant.
    #[must_use]
    pub fn builtin(scope: Scope, role: BuiltinRole) -> Self {
        Self {
            scope,
            role: RoleRef::Builtin { role },
            permissions: role.permissions(),
        }
    }

    /// A custom role grant.
    #[must_use]
    pub fn custom(scope: Scope, id: RoleId, permissions: PermissionSet) -> Self {
        Self {
            scope,
            role: RoleRef::Custom { id },
            permissions,
        }
    }
}

/// Restrictions carried by an API token: the token can never do more than
/// its user, and only what is listed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenScopes {
    /// Org permissions the token may use.
    pub permissions: PermissionSet,
    /// Instance permissions the token may use (only effective if the user
    /// is an instance admin).
    pub instance: InstanceScopes,
    /// Only this resource (decision n79: an app's own token for its
    /// customer domains): every other target gets no permission at all.
    pub resource: Option<ResourceId>,
}

impl TokenScopes {
    /// Whether the token may act on `target` at all.
    #[must_use]
    pub fn allows(&self, target: &Target) -> bool {
        match (self.resource, target) {
            (None, _) => true,
            (Some(r), Target::Resource { resource_id, .. }) => r == *resource_id,
            (Some(_), _) => false,
        }
    }
}

/// A set of [`InstancePermission`]s (bitset).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InstanceScopes(u32);

impl InstanceScopes {
    /// None.
    pub const NONE: Self = Self(0);

    /// All of them.
    #[must_use]
    pub fn all() -> Self {
        InstancePermission::ALL
            .iter()
            .fold(Self::NONE, |s, p| s.with(*p))
    }

    fn bit(p: InstancePermission) -> u32 {
        1 << (p as u32)
    }

    /// Adds one.
    #[must_use]
    pub fn with(self, p: InstancePermission) -> Self {
        Self(self.0 | Self::bit(p))
    }

    /// Membership.
    #[must_use]
    pub fn contains(self, p: InstancePermission) -> bool {
        self.0 & Self::bit(p) != 0
    }

    /// Iterates.
    pub fn iter(self) -> impl Iterator<Item = InstancePermission> {
        InstancePermission::ALL
            .iter()
            .copied()
            .filter(move |p| self.contains(*p))
    }
}

/// Who is acting, as proven by the authentication layer. This is all the
/// auth layer has to provide (see `docs/architecture.md`, "Actor
/// hand-off"); grants and the instance-admin flag are loaded by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// A signed-in user (session).
    User {
        /// The user.
        user_id: UserId,
    },
    /// An API token acting for its user, restricted to its scopes.
    ApiToken {
        /// The token.
        token_id: ApiTokenId,
        /// The token's user.
        user_id: UserId,
        /// What the token may do.
        scopes: TokenScopes,
    },
}

impl Identity {
    /// The user behind the identity.
    #[must_use]
    pub const fn user_id(&self) -> UserId {
        match *self {
            Self::User { user_id } | Self::ApiToken { user_id, .. } => user_id,
        }
    }
}

/// Who is acting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Principal {
    /// A user, via a session or an API token.
    Identity(Identity),
    /// Kubeify itself (background jobs, retention purges). Never produced
    /// for an HTTP request.
    System,
}

/// A resolved actor: identity plus everything the policy needs (no I/O
/// happens during [`authorize`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    principal: Principal,
    instance_admin: bool,
    grants: Vec<Grant>,
}

impl Actor {
    /// A user or token actor with its grants (all orgs) and instance-admin
    /// flag, as loaded from the database.
    #[must_use]
    pub fn new(identity: Identity, instance_admin: bool, grants: Vec<Grant>) -> Self {
        Self {
            principal: Principal::Identity(identity),
            instance_admin,
            grants,
        }
    }

    /// Kubeify itself. Authorized for everything; use only for internal
    /// work that has no human actor.
    #[must_use]
    pub fn system() -> Self {
        Self {
            principal: Principal::System,
            instance_admin: false,
            grants: Vec::new(),
        }
    }

    /// The principal.
    #[must_use]
    pub const fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The acting user (none for the system actor).
    #[must_use]
    pub fn user_id(&self) -> Option<UserId> {
        match &self.principal {
            Principal::Identity(id) => Some(id.user_id()),
            Principal::System => None,
        }
    }

    /// The API token, if acting through one.
    #[must_use]
    pub fn token_id(&self) -> Option<ApiTokenId> {
        match &self.principal {
            Principal::Identity(Identity::ApiToken { token_id, .. }) => Some(*token_id),
            _ => None,
        }
    }

    /// Whether the user is an instance admin (before token restrictions).
    #[must_use]
    pub const fn is_instance_admin(&self) -> bool {
        self.instance_admin
    }

    /// Every grant of the user.
    #[must_use]
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    /// Grants in one org.
    pub fn grants_in(&self, org_id: OrgId) -> impl Iterator<Item = &Grant> {
        self.grants
            .iter()
            .filter(move |g| g.scope.org_id() == org_id)
    }

    /// Whether the actor has any grant in `org_id` (i.e. may know the org
    /// exists).
    #[must_use]
    pub fn is_member_of(&self, org_id: OrgId) -> bool {
        match &self.principal {
            Principal::System => true,
            // A token limited to one resource (n79) knows that resource
            // only, not its org.
            Principal::Identity(Identity::ApiToken { scopes, .. }) if scopes.resource.is_some() => {
                false
            }
            Principal::Identity(_) => self.grants_in(org_id).next().is_some(),
        }
    }

    /// Effective org permissions at `target`: the union of all grants
    /// containing it, restricted by token scopes.
    #[must_use]
    pub fn permissions_at(&self, target: &Target) -> PermissionSet {
        match &self.principal {
            Principal::System => PermissionSet::all(),
            Principal::Identity(identity) => {
                let held = self
                    .grants
                    .iter()
                    .filter(|g| g.scope.contains(target))
                    .fold(PermissionSet::EMPTY, |s, g| s.union(g.permissions));
                match identity {
                    Identity::User { .. } => held,
                    Identity::ApiToken { scopes, .. } if scopes.allows(target) => {
                        held.intersection(scopes.permissions)
                    }
                    Identity::ApiToken { .. } => PermissionSet::EMPTY,
                }
            }
        }
    }

    /// Org permissions held in at least one grant (any org, any scope),
    /// restricted by token scopes: what the actor could use somewhere.
    #[must_use]
    pub fn held_anywhere(&self) -> PermissionSet {
        match &self.principal {
            Principal::System => PermissionSet::all(),
            Principal::Identity(identity) => {
                let held = self
                    .grants
                    .iter()
                    .fold(PermissionSet::EMPTY, |s, g| s.union(g.permissions));
                match identity {
                    Identity::User { .. } => held,
                    Identity::ApiToken { scopes, .. } => held.intersection(scopes.permissions),
                }
            }
        }
    }

    /// Effective instance permissions.
    #[must_use]
    pub fn instance_permissions(&self) -> InstanceScopes {
        match &self.principal {
            Principal::System => InstanceScopes::all(),
            Principal::Identity(_) if !self.instance_admin => InstanceScopes::NONE,
            Principal::Identity(Identity::User { .. }) => InstanceScopes::all(),
            Principal::Identity(Identity::ApiToken { scopes, .. }) if scopes.resource.is_some() => {
                InstanceScopes::NONE
            }
            Principal::Identity(Identity::ApiToken { scopes, .. }) => scopes.instance,
        }
    }
}

/// Why access was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// No grant containing the target includes the permission.
    NotGranted,
    /// The user has it, but the API token's scopes exclude it.
    TokenScope,
    /// Not an instance admin.
    NotInstanceAdmin,
}

/// A failed authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("You need the “{permission}” permission.")]
pub struct Denied {
    /// The permission that was required (`org:delete`, `instance:mail`).
    pub permission: &'static str,
    /// Why.
    pub reason: DenyReason,
}

impl From<Denied> for crate::Error {
    fn from(d: Denied) -> Self {
        Self::PermissionDenied {
            permission: d.permission.to_owned(),
        }
    }
}

/// **The** policy check for org-level permissions: may `actor` exercise
/// `permission` on `target`? Deny by default.
pub fn authorize(actor: &Actor, permission: Permission, target: &Target) -> Result<(), Denied> {
    if actor.permissions_at(target).contains(permission) {
        return Ok(());
    }
    let reason = match &actor.principal {
        Principal::Identity(Identity::ApiToken { .. })
            if actor
                .grants
                .iter()
                .filter(|g| g.scope.contains(target))
                .any(|g| g.permissions.contains(permission)) =>
        {
            DenyReason::TokenScope
        }
        _ => DenyReason::NotGranted,
    };
    Err(Denied {
        permission: permission.as_str(),
        reason,
    })
}

/// **Visibility, not permission**: may `actor` know that `target` exists
/// and navigate through it? True when a grant that includes
/// `project:read` either applies to the target (inherited from above) or
/// lies inside it (a project or environment grant below the target), so a
/// member granted one environment can see its project and org to reach
/// it. It never allows acting on the target: every action, and reading
/// anything beyond existence and name, still goes through [`authorize`].
/// For API tokens the token's scopes must include `project:read`.
#[must_use]
pub fn visible(actor: &Actor, target: &Target) -> bool {
    match &actor.principal {
        Principal::System => true,
        Principal::Identity(identity) => {
            if let Identity::ApiToken { scopes, .. } = identity {
                // A token limited to one resource sees that resource when
                // it may do something there, and nothing else.
                if scopes.resource.is_some() {
                    return scopes.allows(target) && !actor.permissions_at(target).is_empty();
                }
                if !scopes.permissions.contains(Permission::ProjectRead) {
                    return false;
                }
            }
            actor.grants.iter().any(|g| {
                g.permissions.contains(Permission::ProjectRead)
                    && (g.scope.contains(target) || g.scope.is_within(target))
            })
        }
    }
}

/// The policy check for install-wide permissions (instance admins only).
pub fn authorize_instance(actor: &Actor, permission: InstancePermission) -> Result<(), Denied> {
    if actor.instance_permissions().contains(permission) {
        return Ok(());
    }
    let reason = if actor.instance_admin {
        DenyReason::TokenScope
    } else {
        DenyReason::NotInstanceAdmin
    };
    Err(Denied {
        permission: permission.as_str(),
        reason,
    })
}

/// The policy check for **reading** the server pool (server list, health,
/// facts, metrics): instance admins (`instance:servers`), or anyone holding
/// `server:read` on some organization. Servers are an install-wide pool
/// that every organization deploys to (no per-org server assignment yet),
/// so an org-level `server:read` grant shows the whole pool. Changing the
/// pool (join tokens, labels, removal) needs `instance:servers` through
/// [`authorize_instance`].
pub fn authorize_pool_read(actor: &Actor) -> Result<(), Denied> {
    if actor
        .instance_permissions()
        .contains(InstancePermission::Servers)
    {
        return Ok(());
    }
    let has_org_read = actor.grants.iter().any(|g| {
        let target = Target::Org {
            org_id: g.scope.org_id(),
        };
        g.scope == target.scope()
            && actor
                .permissions_at(&target)
                .contains(Permission::ServerRead)
    });
    if has_org_read {
        return Ok(());
    }
    // What a token with other scopes could do for the same user.
    let (permission, reason) = match &actor.principal {
        Principal::Identity(Identity::ApiToken { scopes, .. }) if scopes.resource.is_none() => {
            let user_may_read = actor.grants.iter().any(|g| {
                matches!(g.scope, Scope::Org { .. })
                    && g.permissions.contains(Permission::ServerRead)
            });
            if user_may_read {
                (Permission::ServerRead.as_str(), DenyReason::TokenScope)
            } else if actor.instance_admin {
                (InstancePermission::Servers.as_str(), DenyReason::TokenScope)
            } else {
                (Permission::ServerRead.as_str(), DenyReason::NotGranted)
            }
        }
        _ => (Permission::ServerRead.as_str(), DenyReason::NotGranted),
    };
    Err(Denied { permission, reason })
}

/// Why a role change was refused by the escalation / ownership rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RoleChangeError {
    /// Missing a required permission.
    #[error(transparent)]
    Denied(#[from] Denied),
    /// The role grants permissions the actor doesn't hold at that scope.
    #[error("You can only grant permissions you have. You’re missing {}.", .0.join(", "))]
    Escalation(Vec<String>),
    /// The change would leave the org without an owner.
    #[error("Keep at least one owner in the organization.")]
    LastOwner,
}

impl From<RoleChangeError> for crate::Error {
    fn from(e: RoleChangeError) -> Self {
        match e {
            RoleChangeError::Denied(d) => d.into(),
            RoleChangeError::Escalation(_) => Self::PermissionDenied {
                permission: Permission::MemberManage.as_str().to_owned(),
            },
            RoleChangeError::LastOwner => Self::Conflict(e.to_string()),
        }
    }
}

/// May `actor` give (or take away) `role` with `role_perms` at `scope`?
///
/// Requires `member:manage` at the scope, every permission of the role at
/// the scope (no privilege escalation), and `owner:manage` when the role is
/// Owner. Used for adding members, changing roles, removing members and
/// creating invites (for changes, call it for both the old and new role).
pub fn authorize_role_assignment(
    actor: &Actor,
    scope: &Scope,
    role: &RoleRef,
    role_perms: PermissionSet,
) -> Result<(), RoleChangeError> {
    let target = scope.as_target();
    authorize(actor, Permission::MemberManage, &target)?;
    if role.is_owner() {
        authorize(actor, Permission::OwnerManage, &target)?;
    }
    let held = actor.permissions_at(&target);
    let missing = role_perms.difference(held);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(RoleChangeError::Escalation(missing.to_strings()))
    }
}

/// May `actor` define a custom role with `perms` in `org_id`? Requires
/// `role:manage` at the org and holding every permission in the role
/// (editing a role changes what everyone holding it can do).
pub fn authorize_role_definition(
    actor: &Actor,
    org_id: OrgId,
    perms: PermissionSet,
) -> Result<(), RoleChangeError> {
    let target = Target::Org { org_id };
    authorize(actor, Permission::RoleManage, &target)?;
    let missing = perms.difference(actor.permissions_at(&target));
    if missing.is_empty() {
        Ok(())
    } else {
        Err(RoleChangeError::Escalation(missing.to_strings()))
    }
}

/// The last-owner rule: an org-scope Owner grant may only be removed or
/// downgraded if another active org-scope owner remains.
/// `remaining_active_owners` counts the active users that still hold Owner
/// at org scope *after* the change (excluding the grant being removed or
/// downgraded).
pub fn ensure_owner_remains(remaining_active_owners: usize) -> Result<(), RoleChangeError> {
    if remaining_active_owners == 0 {
        Err(RoleChangeError::LastOwner)
    } else {
        Ok(())
    }
}

/// Whether secret values are shown to `actor` at `target` or masked
/// (Viewers and anyone else without `env:read_secret`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretVisibility {
    /// Values are masked.
    Masked,
    /// Values may be revealed (and each reveal is audited).
    Revealed,
}

/// The [`SecretVisibility`] of `actor` at `target`.
#[must_use]
pub fn secret_visibility(actor: &Actor, target: &Target) -> SecretVisibility {
    if authorize(actor, Permission::EnvReadSecret, target).is_ok() {
        SecretVisibility::Revealed
    } else {
        SecretVisibility::Masked
    }
}
