//! Who may approve a deployment request (spec §4 "Protected
//! environments"), as pure functions over the approver's [`Actor`].
//!
//! An approver must
//! 1. hold `deploy:approve` at the environment (through any grant whose
//!    scope contains it, restricted by API token scopes), and
//! 2. when the environment names an approver role, hold that role at a
//!    scope containing the environment: a custom role exactly; a built-in
//!    role, or a more privileged built-in role (Owner ⊃ Admin ⊃
//!    Maintainer), and
//! 3. not be the requester (requests made by Kubeify itself, e.g. a GitHub
//!    push, have no requesting user).
//!
//! Each user counts once; the request is approved when the number of
//! distinct approving users reaches the required count. Any eligible
//! approver may reject instead (one rejection ends the request).

use kubeify_core::authz::{self, Actor, BuiltinRole, Permission, RoleRef, Target};
use kubeify_core::{RoleId, UserId};

/// Why a user may not decide on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligible {
    /// The requester (never approves their own deploy).
    SelfApproval,
    /// Not a user (Kubeify itself).
    NotAUser,
    /// No `deploy:approve` at the environment.
    NoPermission,
    /// Lacks the configured approver role.
    RoleRequired,
}

impl Ineligible {
    /// Stable reason code.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::SelfApproval => "self_approval",
            Self::NotAUser => "not_a_user",
            Self::NoPermission => "approval_permission_required",
            Self::RoleRequired => "approver_role_required",
        }
    }
}

/// Rank of a built-in role (lower = more privileged).
fn rank(r: BuiltinRole) -> usize {
    BuiltinRole::ALL
        .iter()
        .position(|x| *x == r)
        .unwrap_or(usize::MAX)
}

/// Whether holding `held` satisfies a requirement for `required`.
#[must_use]
pub fn role_satisfies(held: RoleRef, required: RoleId) -> bool {
    if held.id() == required {
        return true;
    }
    match (held, BuiltinRole::from_id(required)) {
        (RoleRef::Builtin { role }, Some(req)) => rank(role) <= rank(req),
        _ => false,
    }
}

/// Whether `actor` may approve or reject a request for `env` made by
/// `requester`, with `role` the configured approver role.
pub fn eligible(
    actor: &Actor,
    env: &Target,
    role: Option<RoleId>,
    requester: Option<UserId>,
) -> Result<UserId, Ineligible> {
    let user = actor.user_id().ok_or(Ineligible::NotAUser)?;
    if requester == Some(user) {
        return Err(Ineligible::SelfApproval);
    }
    authz::authorize(actor, Permission::DeployApprove, env)
        .map_err(|_| Ineligible::NoPermission)?;
    if let Some(required) = role {
        let holds = actor
            .grants()
            .iter()
            .filter(|g| g.scope.contains(env))
            .any(|g| role_satisfies(g.role, required));
        if !holds {
            return Err(Ineligible::RoleRequired);
        }
    }
    Ok(user)
}

/// Distinct approving users among `decisions` (`(user, decision)`).
#[must_use]
pub fn approvals<'a>(decisions: impl IntoIterator<Item = (UserId, &'a str)>) -> usize {
    let mut users: Vec<UserId> = decisions
        .into_iter()
        .filter(|(_, d)| *d == "approve")
        .map(|(u, _)| u)
        .collect();
    users.sort();
    users.dedup();
    users.len()
}

/// Whether a role can be the approver role of an environment: it must
/// include `deploy:approve` (built-in Owner, Admin, Maintainer, or a
/// custom role of the org that lists it).
#[must_use]
pub fn valid_approver_role(permissions: authz::PermissionSet) -> bool {
    permissions.contains(Permission::DeployApprove)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::authz::{Grant, Identity, PermissionSet, Scope, TokenScopes};
    use kubeify_core::{EnvironmentId, OrgId, ProjectId};

    struct World {
        org: OrgId,
        project: ProjectId,
        env: EnvironmentId,
        other_env: EnvironmentId,
    }

    impl World {
        fn new() -> Self {
            Self {
                org: OrgId::generate(),
                project: ProjectId::generate(),
                env: EnvironmentId::generate(),
                other_env: EnvironmentId::generate(),
            }
        }
        fn target(&self) -> Target {
            Target::Environment {
                org_id: self.org,
                project_id: self.project,
                environment_id: self.env,
            }
        }
        fn org(&self) -> Scope {
            Scope::Org { org_id: self.org }
        }
        fn project(&self) -> Scope {
            Scope::Project {
                org_id: self.org,
                project_id: self.project,
            }
        }
        fn env_scope(&self, e: EnvironmentId) -> Scope {
            Scope::Environment {
                org_id: self.org,
                project_id: self.project,
                environment_id: e,
            }
        }
    }

    fn user(grants: Vec<Grant>) -> (Actor, UserId) {
        let id = UserId::generate();
        (
            Actor::new(Identity::User { user_id: id }, false, grants),
            id,
        )
    }

    #[test]
    fn role_hierarchy() {
        use BuiltinRole::*;
        let b = |r| RoleRef::Builtin { role: r };
        let custom = RoleId::generate();
        let cases = [
            (b(Owner), Maintainer.id(), true),
            (b(Admin), Maintainer.id(), true),
            (b(Maintainer), Maintainer.id(), true),
            (b(Maintainer), Admin.id(), false),
            (b(Deployer), Maintainer.id(), false),
            (b(Owner), custom, false),
            (RoleRef::Custom { id: custom }, custom, true),
            (RoleRef::Custom { id: custom }, Maintainer.id(), false),
            (
                RoleRef::Custom {
                    id: RoleId::generate(),
                },
                custom,
                false,
            ),
        ];
        for (held, req, want) in cases {
            assert_eq!(role_satisfies(held, req), want, "{held:?} for {req}");
        }
    }

    #[test]
    fn eligibility_table() {
        let w = World::new();
        let release = RoleId::generate();
        let release_perms =
            PermissionSet::from_slice(&[Permission::ProjectRead, Permission::DeployApprove]);
        let (maint, maint_id) = user(vec![Grant::builtin(w.project(), BuiltinRole::Maintainer)]);
        let (admin, _) = user(vec![Grant::builtin(w.org(), BuiltinRole::Admin)]);
        let (deployer, _) = user(vec![Grant::builtin(w.org(), BuiltinRole::Deployer)]);
        let (custom, _) = user(vec![Grant::custom(
            w.env_scope(w.env),
            release,
            release_perms,
        )]);
        let (custom_elsewhere, _) = user(vec![
            Grant::custom(w.env_scope(w.other_env), release, release_perms),
            Grant::builtin(w.project(), BuiltinRole::Maintainer),
        ]);
        let (viewer, _) = user(vec![Grant::builtin(w.org(), BuiltinRole::Viewer)]);
        let t = w.target();
        let maint_role = Some(BuiltinRole::Maintainer.id());
        type Case<'a> = (
            &'a Actor,
            Option<RoleId>,
            Option<UserId>,
            Result<(), Ineligible>,
        );
        let cases: Vec<Case<'_>> = vec![
            // Any deploy:approve holder when no role is configured.
            (&maint, None, None, Ok(())),
            (&admin, None, None, Ok(())),
            (&custom, None, None, Ok(())),
            (&deployer, None, None, Err(Ineligible::NoPermission)),
            (&viewer, None, None, Err(Ineligible::NoPermission)),
            // The requester never approves.
            (&maint, None, Some(maint_id), Err(Ineligible::SelfApproval)),
            // Built-in role requirement: that role or above.
            (&maint, maint_role, None, Ok(())),
            (&admin, maint_role, None, Ok(())),
            (&custom, maint_role, None, Err(Ineligible::RoleRequired)),
            (
                &admin,
                Some(BuiltinRole::Owner.id()),
                None,
                Err(Ineligible::RoleRequired),
            ),
            // Custom role requirement: exactly that role, at a scope
            // containing the environment.
            (&custom, Some(release), None, Ok(())),
            (&admin, Some(release), None, Err(Ineligible::RoleRequired)),
            (
                &custom_elsewhere,
                Some(release),
                None,
                Err(Ineligible::RoleRequired),
            ),
        ];
        for (actor, role, requester, want) in cases {
            assert_eq!(
                eligible(actor, &t, role, requester).map(|_| ()),
                want,
                "{actor:?} role={role:?}"
            );
        }
        // Kubeify itself never approves.
        assert_eq!(
            eligible(&Actor::system(), &t, None, None),
            Err(Ineligible::NotAUser)
        );
    }

    #[test]
    fn api_tokens_need_the_scope() {
        let w = World::new();
        let id = UserId::generate();
        let grants = vec![Grant::builtin(w.org(), BuiltinRole::Admin)];
        let token = |perms: PermissionSet| {
            Actor::new(
                Identity::ApiToken {
                    user_id: id,
                    token_id: kubeify_core::ApiTokenId::generate(),
                    scopes: TokenScopes {
                        permissions: perms,
                        ..TokenScopes::default()
                    },
                },
                false,
                grants.clone(),
            )
        };
        let t = w.target();
        assert_eq!(
            eligible(
                &token(PermissionSet::from_slice(&[Permission::ProjectRead])),
                &t,
                None,
                None
            ),
            Err(Ineligible::NoPermission)
        );
        assert_eq!(
            eligible(
                &token(PermissionSet::from_slice(&[Permission::DeployApprove])),
                &t,
                None,
                None
            ),
            Ok(id)
        );
    }

    #[test]
    fn counting_distinct_approvers() {
        let (a, b, c) = (UserId::generate(), UserId::generate(), UserId::generate());
        let cases: Vec<(Vec<(UserId, &str)>, usize)> = vec![
            (vec![], 0),
            (vec![(a, "approve")], 1),
            (vec![(a, "approve"), (a, "approve")], 1),
            (vec![(a, "approve"), (b, "approve")], 2),
            (vec![(a, "approve"), (b, "reject"), (c, "approve")], 2),
        ];
        for (d, want) in cases {
            assert_eq!(approvals(d.iter().copied()), want);
        }
    }

    #[test]
    fn approver_roles_must_carry_the_permission() {
        for r in BuiltinRole::ALL {
            let want = matches!(
                r,
                BuiltinRole::Owner | BuiltinRole::Admin | BuiltinRole::Maintainer
            );
            assert_eq!(valid_approver_role(r.permissions()), want, "{r:?}");
        }
        assert!(!valid_approver_role(PermissionSet::from_slice(&[
            Permission::DeployCreate
        ])));
    }
}
