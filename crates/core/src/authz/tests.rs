//! Table-driven policy tests: every permission × every built-in role ×
//! every scope relationship, plus custom roles, tokens, instance admins,
//! escalation and the last-owner rule.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashSet;

use super::*;
use crate::RoleId;

const ROLES: [BuiltinRole; 5] = [
    BuiltinRole::Owner,
    BuiltinRole::Admin,
    BuiltinRole::Maintainer,
    BuiltinRole::Deployer,
    BuiltinRole::Viewer,
];

/// The expected role matrix, written out independently of the
/// implementation (spec §4). Columns: Owner, Admin, Maintainer, Deployer,
/// Viewer.
const MATRIX: &[(&str, [u8; 5])] = &[
    ("org:read", [1, 1, 1, 1, 1]),
    ("org:manage", [1, 1, 0, 0, 0]),
    ("org:delete", [1, 0, 0, 0, 0]),
    ("owner:manage", [1, 0, 0, 0, 0]),
    ("member:read", [1, 1, 1, 1, 1]),
    ("member:manage", [1, 1, 0, 0, 0]),
    ("role:manage", [1, 1, 0, 0, 0]),
    ("audit:read", [1, 1, 0, 0, 0]),
    ("notification:manage", [1, 1, 0, 0, 0]),
    ("settings:manage", [1, 1, 0, 0, 0]),
    ("provider:manage", [1, 1, 0, 0, 0]),
    ("server:read", [1, 1, 1, 1, 1]),
    ("server:manage", [1, 1, 0, 0, 0]),
    ("host_shell:open", [1, 1, 0, 0, 0]),
    ("project:create", [1, 1, 0, 0, 0]),
    ("project:read", [1, 1, 1, 1, 1]),
    ("project:update", [1, 1, 1, 0, 0]),
    ("project:delete", [1, 1, 0, 0, 0]),
    ("environment:create", [1, 1, 1, 0, 0]),
    ("environment:update", [1, 1, 1, 0, 0]),
    ("environment:delete", [1, 1, 1, 0, 0]),
    ("resource:read", [1, 1, 1, 1, 1]),
    ("resource:create", [1, 1, 1, 0, 0]),
    ("resource:update", [1, 1, 1, 0, 0]),
    ("resource:delete", [1, 1, 1, 0, 0]),
    ("resource:operate", [1, 1, 1, 0, 0]),
    ("env:read", [1, 1, 1, 1, 1]),
    ("env:read_secret", [1, 1, 1, 0, 0]),
    ("env:write", [1, 1, 1, 0, 0]),
    ("deploy:create", [1, 1, 1, 1, 0]),
    ("deploy:approve", [1, 1, 1, 0, 0]),
    ("deploy:rollback", [1, 1, 1, 1, 0]),
    ("deploy:cancel", [1, 1, 1, 1, 0]),
    ("domain:manage", [1, 1, 1, 0, 0]),
    ("custom_hostname:manage", [1, 1, 1, 0, 0]),
    ("log:read", [1, 1, 1, 1, 1]),
    ("terminal:open", [1, 1, 1, 0, 0]),
    ("volume:read", [1, 1, 1, 0, 0]),
    ("volume:write", [1, 1, 0, 0, 0]),
    ("backup:read", [1, 1, 1, 1, 1]),
    ("backup:create", [1, 1, 1, 0, 0]),
    ("backup:restore", [1, 1, 0, 0, 0]),
    ("backup:manage", [1, 1, 0, 0, 0]),
    ("deploy:override_freeze", [1, 1, 0, 0, 0]),
    ("deploy:emergency_rollback", [1, 1, 0, 0, 0]),
];

struct World {
    org: OrgId,
    other_org: OrgId,
    p1: ProjectId,
    p2: ProjectId,
    e1: EnvironmentId,
    e2: EnvironmentId,
    e3: EnvironmentId,
    r1: ResourceId,
    r2: ResourceId,
    r3: ResourceId,
}

impl World {
    fn new() -> Self {
        Self {
            org: OrgId::generate(),
            other_org: OrgId::generate(),
            p1: ProjectId::generate(),
            p2: ProjectId::generate(),
            e1: EnvironmentId::generate(),
            e2: EnvironmentId::generate(),
            e3: EnvironmentId::generate(),
            r1: ResourceId::generate(),
            r2: ResourceId::generate(),
            r3: ResourceId::generate(),
        }
    }

    fn org_scope(&self) -> Scope {
        Scope::Org { org_id: self.org }
    }
    fn p1_scope(&self) -> Scope {
        Scope::Project {
            org_id: self.org,
            project_id: self.p1,
        }
    }
    fn e1_scope(&self) -> Scope {
        Scope::Environment {
            org_id: self.org,
            project_id: self.p1,
            environment_id: self.e1,
        }
    }

    /// Every target in the world, labelled.
    fn targets(&self) -> Vec<(&'static str, Target)> {
        let org_id = self.org;
        vec![
            ("org", Target::Org { org_id }),
            (
                "p1",
                Target::Project {
                    org_id,
                    project_id: self.p1,
                },
            ),
            (
                "p1/e1",
                Target::Environment {
                    org_id,
                    project_id: self.p1,
                    environment_id: self.e1,
                },
            ),
            (
                "p1/e1/r1",
                Target::Resource {
                    org_id,
                    project_id: self.p1,
                    environment_id: self.e1,
                    resource_id: self.r1,
                },
            ),
            (
                "p1/e2",
                Target::Environment {
                    org_id,
                    project_id: self.p1,
                    environment_id: self.e2,
                },
            ),
            (
                "p1/e2/r2",
                Target::Resource {
                    org_id,
                    project_id: self.p1,
                    environment_id: self.e2,
                    resource_id: self.r2,
                },
            ),
            (
                "p2",
                Target::Project {
                    org_id,
                    project_id: self.p2,
                },
            ),
            (
                "p2/e3/r3",
                Target::Resource {
                    org_id,
                    project_id: self.p2,
                    environment_id: self.e3,
                    resource_id: self.r3,
                },
            ),
            (
                "other-org",
                Target::Org {
                    org_id: self.other_org,
                },
            ),
        ]
    }
}

fn user(grants: Vec<Grant>) -> Actor {
    Actor::new(
        Identity::User {
            user_id: UserId::generate(),
        },
        false,
        grants,
    )
}

/// Which targets a grant at each scope must cover.
fn covered(scope_label: &str) -> &'static [&'static str] {
    match scope_label {
        "org" => &[
            "org", "p1", "p1/e1", "p1/e1/r1", "p1/e2", "p1/e2/r2", "p2", "p2/e3/r3",
        ],
        "p1" => &["p1", "p1/e1", "p1/e1/r1", "p1/e2", "p1/e2/r2"],
        "p1/e1" => &["p1/e1", "p1/e1/r1"],
        other => panic!("unknown scope {other}"),
    }
}

#[test]
fn matrix_covers_every_permission_exactly_once() {
    let listed: Vec<&str> = MATRIX.iter().map(|(p, _)| *p).collect();
    let unique: HashSet<&str> = listed.iter().copied().collect();
    assert_eq!(unique.len(), listed.len(), "duplicate rows in MATRIX");
    let all: HashSet<&str> = Permission::ALL.iter().map(|p| p.as_str()).collect();
    assert_eq!(unique, all, "MATRIX must list every permission");
    assert!(Permission::ALL.len() <= 128, "PermissionSet is a u128");
}

#[test]
fn permission_strings_are_stable_and_well_formed() {
    let mut seen = HashSet::new();
    for p in Permission::ALL {
        let s = p.as_str();
        assert!(seen.insert(s), "duplicate {s}");
        let (noun, verb) = s.split_once(':').unwrap();
        assert!(!noun.is_empty() && !verb.is_empty(), "{s}");
        assert!(
            s.chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c == ':'),
            "{s}"
        );
        assert_eq!(s.parse::<Permission>().unwrap(), *p);
        assert_eq!(serde_json::to_string(p).unwrap(), format!("\"{s}\""));
        assert!(!p.description().is_empty());
    }
    assert!("deploy:everything".parse::<Permission>().is_err());
    for p in InstancePermission::ALL {
        assert!(p.as_str().starts_with("instance:"));
        assert_eq!(p.as_str().parse::<InstancePermission>().unwrap(), *p);
        assert_eq!(serde_json::to_string(p).unwrap(), format!("\"{p}\""));
    }
}

#[test]
fn builtin_role_permission_sets_match_the_matrix() {
    for (perm, row) in MATRIX {
        let p: Permission = perm.parse().unwrap();
        for (col, role) in ROLES.iter().enumerate() {
            assert_eq!(
                role.permissions().contains(p),
                row[col] == 1,
                "{role} / {perm}"
            );
        }
    }
    // Spec shape: each role is a superset of the next.
    assert!(
        BuiltinRole::Owner
            .permissions()
            .is_superset(BuiltinRole::Admin.permissions())
    );
    assert!(
        BuiltinRole::Admin
            .permissions()
            .is_superset(BuiltinRole::Maintainer.permissions())
    );
    assert!(
        BuiltinRole::Maintainer
            .permissions()
            .is_superset(BuiltinRole::Deployer.permissions())
    );
    assert!(
        BuiltinRole::Deployer
            .permissions()
            .is_superset(BuiltinRole::Viewer.permissions())
    );
}

/// Every permission × every built-in role × grant scope × target.
#[test]
fn every_permission_every_role_every_scope() {
    let w = World::new();
    let scopes = [
        ("org", w.org_scope()),
        ("p1", w.p1_scope()),
        ("p1/e1", w.e1_scope()),
    ];
    let mut checks = 0;
    for (scope_label, scope) in scopes {
        for (col, role) in ROLES.iter().enumerate() {
            let actor = user(vec![Grant::builtin(scope, *role)]);
            for (perm, row) in MATRIX {
                let p: Permission = perm.parse().unwrap();
                for (target_label, target) in w.targets() {
                    let expected = row[col] == 1 && covered(scope_label).contains(&target_label);
                    let got = authorize(&actor, p, &target);
                    assert_eq!(
                        got.is_ok(),
                        expected,
                        "{role} at {scope_label}, {perm} on {target_label}"
                    );
                    if let Err(d) = got {
                        assert_eq!(d.permission, *perm);
                        assert_eq!(d.reason, DenyReason::NotGranted);
                    }
                    checks += 1;
                }
            }
        }
    }
    assert_eq!(checks, 3 * 5 * MATRIX.len() * 9);
}

#[test]
fn deny_by_default() {
    let w = World::new();
    let nobody = user(vec![]);
    for (_, target) in w.targets() {
        for p in Permission::ALL {
            assert_eq!(
                authorize(&nobody, *p, &target).unwrap_err().reason,
                DenyReason::NotGranted
            );
        }
    }
    for p in InstancePermission::ALL {
        assert_eq!(
            authorize_instance(&nobody, *p).unwrap_err().reason,
            DenyReason::NotInstanceAdmin
        );
    }
    assert!(!nobody.is_member_of(w.org));
    // An owner of one org has nothing in another.
    let owner = user(vec![Grant::builtin(w.org_scope(), BuiltinRole::Owner)]);
    let other = Target::Org {
        org_id: w.other_org,
    };
    for p in Permission::ALL {
        assert!(authorize(&owner, *p, &other).is_err());
    }
    assert!(owner.is_member_of(w.org) && !owner.is_member_of(w.other_org));
}

#[test]
fn grants_are_additive_across_scopes() {
    let w = World::new();
    // Viewer on the org, Maintainer on p1/e1 only.
    let actor = user(vec![
        Grant::builtin(w.org_scope(), BuiltinRole::Viewer),
        Grant::builtin(w.e1_scope(), BuiltinRole::Maintainer),
    ]);
    let targets: std::collections::HashMap<_, _> = w.targets().into_iter().collect();
    assert!(authorize(&actor, Permission::EnvWrite, &targets["p1/e1/r1"]).is_ok());
    assert!(authorize(&actor, Permission::EnvWrite, &targets["p1/e2/r2"]).is_err());
    assert!(authorize(&actor, Permission::ResourceRead, &targets["p2/e3/r3"]).is_ok());
    // A narrower grant never widens upward.
    assert!(authorize(&actor, Permission::EnvironmentCreate, &targets["p1"]).is_err());
}

#[test]
fn custom_roles() {
    let w = World::new();
    let role = RoleId::generate();
    let perms = PermissionSet::from_slice(&[
        Permission::ResourceRead,
        Permission::DeployCreate,
        Permission::TerminalOpen,
    ]);
    assert!(validate_custom_role(perms).is_ok());
    let actor = user(vec![Grant::custom(w.p1_scope(), role, perms)]);
    let targets: std::collections::HashMap<_, _> = w.targets().into_iter().collect();
    for p in Permission::ALL {
        for label in ["p1/e1/r1", "p1/e2/r2"] {
            assert_eq!(
                authorize(&actor, *p, &targets[label]).is_ok(),
                perms.contains(*p),
                "{p} on {label}"
            );
        }
        assert!(authorize(&actor, *p, &targets["p2/e3/r3"]).is_err());
        assert!(authorize(&actor, *p, &targets["org"]).is_err());
    }

    // Any subset is allowed except empty and owner-only permissions.
    assert_eq!(
        validate_custom_role(PermissionSet::EMPTY),
        Err(CustomRoleError::Empty)
    );
    for p in Permission::OWNER_ONLY {
        assert_eq!(
            validate_custom_role(perms.with(*p)),
            Err(CustomRoleError::OwnerOnly(*p))
        );
    }
    let all_but_owner_only = BuiltinRole::Admin.permissions();
    assert!(validate_custom_role(all_but_owner_only).is_ok());
    for p in Permission::ALL {
        if !p.is_owner_only() {
            assert!(validate_custom_role(PermissionSet::from_slice(&[*p])).is_ok());
        }
    }
}

#[test]
fn unknown_stored_permissions_are_ignored() {
    let (set, unknown) = PermissionSet::parse_lenient(&["deploy:create", "future:thing"]);
    assert_eq!(set, PermissionSet::from_slice(&[Permission::DeployCreate]));
    assert_eq!(unknown, vec!["future:thing".to_owned()]);
}

#[test]
fn instance_admin_is_separate_from_org_roles() {
    let w = World::new();
    let admin = Actor::new(
        Identity::User {
            user_id: UserId::generate(),
        },
        true,
        vec![],
    );
    for p in InstancePermission::ALL {
        assert!(authorize_instance(&admin, *p).is_ok());
    }
    // Instance admin alone grants nothing inside an org...
    for (_, target) in w.targets() {
        for p in Permission::ALL {
            assert!(authorize(&admin, *p, &target).is_err());
        }
    }
    // ...and no org role grants instance permissions.
    let owner = user(vec![Grant::builtin(w.org_scope(), BuiltinRole::Owner)]);
    for p in InstancePermission::ALL {
        assert!(authorize_instance(&owner, *p).is_err());
    }
}

#[test]
fn api_tokens_are_limited_to_their_scopes() {
    let w = World::new();
    let user_id = UserId::generate();
    let scopes = TokenScopes {
        permissions: PermissionSet::from_slice(&[Permission::DeployCreate, Permission::OrgDelete]),
        instance: InstanceScopes::NONE.with(InstancePermission::Mail),
        resource: None,
    };
    let token = |instance_admin, role| {
        Actor::new(
            Identity::ApiToken {
                token_id: ApiTokenId::generate(),
                user_id,
                scopes,
            },
            instance_admin,
            vec![Grant::builtin(w.org_scope(), role)],
        )
    };
    let org = Target::Org { org_id: w.org };
    let maintainer_token = token(false, BuiltinRole::Maintainer);
    assert!(authorize(&maintainer_token, Permission::DeployCreate, &org).is_ok());
    // In scope but not held by the user: still denied.
    assert_eq!(
        authorize(&maintainer_token, Permission::OrgDelete, &org)
            .unwrap_err()
            .reason,
        DenyReason::NotGranted
    );
    // Held by the user but outside the token's scopes.
    assert_eq!(
        authorize(&maintainer_token, Permission::EnvWrite, &org)
            .unwrap_err()
            .reason,
        DenyReason::TokenScope
    );
    assert!(maintainer_token.token_id().is_some());
    assert_eq!(maintainer_token.user_id(), Some(user_id));
    // Instance scopes only matter for instance admins.
    assert!(authorize_instance(&maintainer_token, InstancePermission::Mail).is_err());
    let admin_token = token(true, BuiltinRole::Owner);
    assert!(authorize_instance(&admin_token, InstancePermission::Mail).is_ok());
    assert_eq!(
        authorize_instance(&admin_token, InstancePermission::Settings)
            .unwrap_err()
            .reason,
        DenyReason::TokenScope
    );
    // What the actor holds anywhere is limited to the token's scopes too.
    assert_eq!(
        maintainer_token.held_anywhere(),
        PermissionSet::from_slice(&[Permission::DeployCreate])
    );
    let session = user(vec![Grant::builtin(w.org_scope(), BuiltinRole::Maintainer)]);
    assert_eq!(
        session.held_anywhere(),
        BuiltinRole::Maintainer.permissions()
    );
}

#[test]
fn system_actor_is_allowed_everything() {
    let w = World::new();
    let sys = Actor::system();
    for (_, t) in w.targets() {
        for p in Permission::ALL {
            assert!(authorize(&sys, *p, &t).is_ok());
        }
    }
    assert!(sys.user_id().is_none());
}

#[test]
fn role_assignment_needs_member_manage_and_no_escalation() {
    let w = World::new();
    let org = w.org_scope();
    let owner_ref = RoleRef::Builtin {
        role: BuiltinRole::Owner,
    };
    let role_ref = |r: BuiltinRole| RoleRef::Builtin { role: r };

    let owner = user(vec![Grant::builtin(org, BuiltinRole::Owner)]);
    for r in ROLES {
        assert!(authorize_role_assignment(&owner, &org, &role_ref(r), r.permissions()).is_ok());
    }

    let admin = user(vec![Grant::builtin(org, BuiltinRole::Admin)]);
    for r in [
        BuiltinRole::Admin,
        BuiltinRole::Maintainer,
        BuiltinRole::Deployer,
        BuiltinRole::Viewer,
    ] {
        assert!(authorize_role_assignment(&admin, &org, &role_ref(r), r.permissions()).is_ok());
    }
    // Admins can't make owners (owner:manage, and owner-only permissions).
    let err = authorize_role_assignment(&admin, &org, &owner_ref, BuiltinRole::Owner.permissions())
        .unwrap_err();
    assert!(matches!(err, RoleChangeError::Denied(d) if d.permission == "owner:manage"));

    // A project admin can manage that project but not grant org-wide.
    let p_admin = user(vec![Grant::builtin(w.p1_scope(), BuiltinRole::Admin)]);
    assert!(
        authorize_role_assignment(
            &p_admin,
            &w.e1_scope(),
            &role_ref(BuiltinRole::Maintainer),
            BuiltinRole::Maintainer.permissions()
        )
        .is_ok()
    );
    assert!(
        authorize_role_assignment(
            &p_admin,
            &org,
            &role_ref(BuiltinRole::Viewer),
            BuiltinRole::Viewer.permissions()
        )
        .is_err()
    );

    // Custom role with member:manage but without terminal:open can't hand
    // out a role containing terminal:open.
    let custom = RoleId::generate();
    let manager = user(vec![Grant::custom(
        org,
        custom,
        BuiltinRole::Viewer
            .permissions()
            .with(Permission::MemberManage),
    )]);
    let err = authorize_role_assignment(
        &manager,
        &org,
        &role_ref(BuiltinRole::Maintainer),
        BuiltinRole::Maintainer.permissions(),
    )
    .unwrap_err();
    match err {
        RoleChangeError::Escalation(missing) => {
            assert!(missing.contains(&"terminal:open".to_owned()));
        }
        other => panic!("expected escalation, got {other:?}"),
    }
    assert!(
        authorize_role_assignment(
            &manager,
            &org,
            &role_ref(BuiltinRole::Viewer),
            BuiltinRole::Viewer.permissions()
        )
        .is_ok()
    );

    // Maintainers can't manage members at all.
    let maintainer = user(vec![Grant::builtin(org, BuiltinRole::Maintainer)]);
    assert!(
        authorize_role_assignment(
            &maintainer,
            &org,
            &role_ref(BuiltinRole::Viewer),
            BuiltinRole::Viewer.permissions()
        )
        .is_err()
    );
}

#[test]
fn role_definition_rules() {
    let w = World::new();
    let admin = user(vec![Grant::builtin(w.org_scope(), BuiltinRole::Admin)]);
    let perms = PermissionSet::from_slice(&[Permission::DeployCreate, Permission::TerminalOpen]);
    assert!(authorize_role_definition(&admin, w.org, perms).is_ok());
    assert!(authorize_role_definition(&admin, w.other_org, perms).is_err());
    let maintainer = user(vec![Grant::builtin(w.org_scope(), BuiltinRole::Maintainer)]);
    assert!(authorize_role_definition(&maintainer, w.org, perms).is_err());
    // role:manage via a custom role, but not holding what it would grant.
    let limited = user(vec![Grant::custom(
        w.org_scope(),
        RoleId::generate(),
        PermissionSet::from_slice(&[Permission::RoleManage, Permission::DeployCreate]),
    )]);
    assert!(
        authorize_role_definition(
            &limited,
            w.org,
            PermissionSet::from_slice(&[Permission::DeployCreate])
        )
        .is_ok()
    );
    assert!(matches!(
        authorize_role_definition(&limited, w.org, perms),
        Err(RoleChangeError::Escalation(_))
    ));
}

#[test]
fn last_owner_is_protected() {
    // The argument is the number of *active* org-scope owners that remain
    // after the change.
    assert_eq!(ensure_owner_remains(0), Err(RoleChangeError::LastOwner));
    assert!(ensure_owner_remains(1).is_ok());
    assert!(ensure_owner_remains(2).is_ok());
    let e: crate::Error = RoleChangeError::LastOwner.into();
    assert_eq!(e.code(), crate::ErrorCode::Conflict);
}

#[test]
fn viewers_see_secrets_masked() {
    let w = World::new();
    let r1 = w
        .targets()
        .into_iter()
        .find(|(l, _)| *l == "p1/e1/r1")
        .unwrap()
        .1;
    for (role, expected) in [
        (BuiltinRole::Owner, SecretVisibility::Revealed),
        (BuiltinRole::Admin, SecretVisibility::Revealed),
        (BuiltinRole::Maintainer, SecretVisibility::Revealed),
        (BuiltinRole::Deployer, SecretVisibility::Masked),
        (BuiltinRole::Viewer, SecretVisibility::Masked),
    ] {
        let actor = user(vec![Grant::builtin(w.org_scope(), role)]);
        assert_eq!(secret_visibility(&actor, &r1), expected, "{role}");
    }
}

#[test]
fn builtin_role_ids_are_fixed() {
    let ids: HashSet<_> = ROLES.iter().map(|r| r.id()).collect();
    assert_eq!(ids.len(), 5);
    assert_eq!(
        BuiltinRole::Owner.id().to_string(),
        "00000000-0000-7000-8000-000000000001"
    );
    for r in ROLES {
        assert_eq!(BuiltinRole::from_id(r.id()), Some(r));
        assert_eq!(r.key().parse::<BuiltinRole>(), Ok(r));
    }
    assert_eq!(BuiltinRole::from_id(RoleId::generate()), None);
}

#[test]
fn scope_target_roundtrip() {
    let w = World::new();
    for s in [w.org_scope(), w.p1_scope(), w.e1_scope()] {
        assert_eq!(s.as_target().scope(), s);
        assert!(s.contains(&s.as_target()));
    }
}

#[test]
fn visibility_reaches_down_to_grants_but_grants_nothing() {
    let w = World::new();
    let targets: std::collections::HashMap<_, _> = w.targets().into_iter().collect();
    // An environment-scoped Viewer of p1/e1 may see the org, project p1 and
    // e1 (to navigate to it), but not p2, e2 or another org.
    let env_viewer = user(vec![Grant::builtin(w.e1_scope(), BuiltinRole::Viewer)]);
    for (label, want) in [
        ("org", true),
        ("p1", true),
        ("p1/e1", true),
        ("p1/e1/r1", true),
        ("p1/e2", false),
        ("p1/e2/r2", false),
        ("p2", false),
        ("p2/e3/r3", false),
        ("other-org", false),
    ] {
        assert_eq!(visible(&env_viewer, &targets[label]), want, "{label}");
    }
    // Visibility is not a permission: the project itself is not readable.
    assert!(authorize(&env_viewer, Permission::ProjectRead, &targets["p1"]).is_err());
    assert!(authorize(&env_viewer, Permission::ProjectRead, &targets["p1/e1"]).is_ok());
    // A project grant sees the org and its own subtree only.
    let project_viewer = user(vec![Grant::builtin(w.p1_scope(), BuiltinRole::Viewer)]);
    assert!(visible(&project_viewer, &targets["org"]));
    assert!(visible(&project_viewer, &targets["p1/e2"]));
    assert!(!visible(&project_viewer, &targets["p2"]));
    // Nobody without grants sees anything; the system sees everything.
    assert!(!visible(&user(vec![]), &targets["org"]));
    assert!(visible(&Actor::system(), &targets["p2"]));
    // A custom role without project:read gives no visibility.
    let no_read = user(vec![Grant::custom(
        w.e1_scope(),
        RoleId::generate(),
        PermissionSet::from_slice(&[Permission::LogRead]),
    )]);
    assert!(!visible(&no_read, &targets["p1"]));
    // API tokens need project:read in their scopes.
    let token = |perms: &[Permission]| {
        Actor::new(
            Identity::ApiToken {
                token_id: ApiTokenId::generate(),
                user_id: UserId::generate(),
                scopes: TokenScopes {
                    permissions: PermissionSet::from_slice(perms),
                    instance: InstanceScopes::NONE,
                    resource: None,
                },
            },
            false,
            vec![Grant::builtin(w.e1_scope(), BuiltinRole::Viewer)],
        )
    };
    assert!(visible(&token(&[Permission::ProjectRead]), &targets["p1"]));
    assert!(!visible(&token(&[Permission::LogRead]), &targets["p1"]));
}

#[test]
fn server_pool_reads() {
    let w = World::new();
    let user = |admin, grants| {
        Actor::new(
            Identity::User {
                user_id: UserId::generate(),
            },
            admin,
            grants,
        )
    };
    // Instance admins see the pool without any org role.
    assert!(authorize_pool_read(&user(true, vec![])).is_ok());
    // Every built-in org role includes server:read.
    for role in ROLES {
        assert!(
            authorize_pool_read(&user(false, vec![Grant::builtin(w.org_scope(), role)])).is_ok()
        );
    }
    // A project-scoped grant is not an org-level server:read.
    let project_only = user(
        false,
        vec![Grant::builtin(w.p1_scope(), BuiltinRole::Admin)],
    );
    assert_eq!(
        authorize_pool_read(&project_only).unwrap_err().permission,
        "server:read"
    );
    // No grants at all.
    assert!(authorize_pool_read(&user(false, vec![])).is_err());
    // A custom org role without server:read.
    let custom = Grant::custom(
        w.org_scope(),
        RoleId::generate(),
        PermissionSet::from_slice(&[Permission::ProjectRead]),
    );
    assert!(authorize_pool_read(&user(false, vec![custom])).is_err());
    // Tokens: the org grant must survive the token's scopes.
    let token = |permissions| {
        Actor::new(
            Identity::ApiToken {
                token_id: ApiTokenId::generate(),
                user_id: UserId::generate(),
                scopes: TokenScopes {
                    permissions,
                    instance: InstanceScopes::NONE,
                    resource: None,
                },
            },
            false,
            vec![Grant::builtin(w.org_scope(), BuiltinRole::Viewer)],
        )
    };
    assert!(
        authorize_pool_read(&token(PermissionSet::from_slice(&[Permission::ServerRead]))).is_ok()
    );
    assert_eq!(
        authorize_pool_read(&token(PermissionSet::from_slice(&[
            Permission::ProjectRead
        ])))
        .unwrap_err()
        .reason,
        DenyReason::TokenScope
    );
    assert_eq!(
        authorize_pool_read(&project_only).unwrap_err().reason,
        DenyReason::NotGranted
    );
    assert!(authorize_pool_read(&Actor::system()).is_ok());
}

/// A token limited to one resource (decision n79) acts on that resource
/// only, sees nothing else, and never uses instance permissions.
#[test]
fn resource_tokens_act_on_their_resource_only() {
    let w = World::new();
    let scopes = TokenScopes {
        permissions: PermissionSet::from_slice(&[
            Permission::CustomHostnameManage,
            Permission::ProjectRead,
        ]),
        instance: InstanceScopes::NONE.with(InstancePermission::Mail),
        resource: Some(w.r1),
    };
    let token = Actor::new(
        Identity::ApiToken {
            token_id: ApiTokenId::generate(),
            user_id: UserId::generate(),
            scopes,
        },
        true,
        vec![Grant::builtin(w.org_scope(), BuiltinRole::Owner)],
    );
    for (label, target) in w.targets() {
        let on_r1 = label == "p1/e1/r1";
        assert_eq!(
            authorize(&token, Permission::CustomHostnameManage, &target).is_ok(),
            on_r1,
            "{label}"
        );
        assert_eq!(visible(&token, &target), on_r1, "{label}");
        assert!(authorize(&token, Permission::DomainManage, &target).is_err());
    }
    for p in InstancePermission::ALL {
        assert!(authorize_instance(&token, *p).is_err());
    }
    assert!(!token.is_member_of(w.org));
    // Never more than the user holds there.
    let viewer = Actor::new(
        Identity::ApiToken {
            token_id: ApiTokenId::generate(),
            user_id: UserId::generate(),
            scopes,
        },
        false,
        vec![Grant::builtin(w.org_scope(), BuiltinRole::Viewer)],
    );
    let r1 = w
        .targets()
        .into_iter()
        .find(|(l, _)| *l == "p1/e1/r1")
        .unwrap()
        .1;
    assert!(authorize(&viewer, Permission::CustomHostnameManage, &r1).is_err());
}
