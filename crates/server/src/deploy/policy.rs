//! The runtime policy in force for a workload (spec §4 "Runtime
//! policies").
//!
//! [`effective`] is the single place every enforcement point asks (the
//! deploy entry point, the authoritative pre-start check in the deploy
//! job, compose services, cron runs): the org's toggles (the built-in
//! policy when none are stored) with the project's overrides applied
//! ([`resolve`]). [`enforce_resource`] adds the per-kind exemptions of
//! one-click databases (curated images, see `docs/security.md`).

use kubeify_core::deploy::ResourceKind;
use kubeify_core::deploy::policy::{self, RuntimePolicy, Violation};
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ProjectId};
use kubeify_db::deploy::Resource;
use kubeify_db::deploy_controls::{self as dc, OrgRuntimePolicy, ProjectRuntimePolicy};
use kubeify_db::{DbError, PgPool};

/// The org policy as a [`RuntimePolicy`] (the built-in one without a row).
#[must_use]
pub fn org_policy(row: Option<OrgRuntimePolicy>) -> RuntimePolicy {
    row.map_or_else(RuntimePolicy::default, |r| RuntimePolicy {
        block_privileged: r.block_privileged,
        block_host_network: r.block_host_network,
        block_host_path_mounts: r.block_host_path_mounts,
        block_docker_socket_mounts: r.block_docker_socket_mounts,
        block_root_user: r.block_root_user,
        require_pinned_digest: r.require_pinned_digest,
    })
}

/// The org policy with a project's overrides applied (each `None`
/// inherits the org's toggle).
#[must_use]
pub fn resolve(org: RuntimePolicy, project: Option<ProjectRuntimePolicy>) -> RuntimePolicy {
    let Some(p) = project else {
        return org;
    };
    RuntimePolicy {
        block_privileged: p.block_privileged.unwrap_or(org.block_privileged),
        block_host_network: p.block_host_network.unwrap_or(org.block_host_network),
        block_host_path_mounts: p
            .block_host_path_mounts
            .unwrap_or(org.block_host_path_mounts),
        block_docker_socket_mounts: p
            .block_docker_socket_mounts
            .unwrap_or(org.block_docker_socket_mounts),
        block_root_user: p.block_root_user.unwrap_or(org.block_root_user),
        require_pinned_digest: p.require_pinned_digest.unwrap_or(org.require_pinned_digest),
    }
}

/// The rules a project override loosens relative to the org (an override
/// turning a block off that the org turns on). Loosening needs
/// `settings:manage` at the org.
#[must_use]
pub fn loosened(org: RuntimePolicy, project: ProjectRuntimePolicy) -> Vec<&'static str> {
    let mut out = Vec::new();
    let pairs = [
        (
            "block_privileged",
            org.block_privileged,
            project.block_privileged,
        ),
        (
            "block_host_network",
            org.block_host_network,
            project.block_host_network,
        ),
        (
            "block_host_path_mounts",
            org.block_host_path_mounts,
            project.block_host_path_mounts,
        ),
        (
            "block_docker_socket_mounts",
            org.block_docker_socket_mounts,
            project.block_docker_socket_mounts,
        ),
        (
            "block_root_user",
            org.block_root_user,
            project.block_root_user,
        ),
        (
            "require_pinned_digest",
            org.require_pinned_digest,
            project.require_pinned_digest,
        ),
    ];
    for (rule, org_on, over) in pairs {
        if org_on && over == Some(false) {
            out.push(rule);
        }
    }
    out
}

/// Rule names, in the order of [`RuntimePolicy`]'s fields.
pub const RULES: [&str; 6] = [
    "block_privileged",
    "block_host_network",
    "block_host_path_mounts",
    "block_docker_socket_mounts",
    "block_root_user",
    "require_pinned_digest",
];

fn rule_values(
    org: RuntimePolicy,
    p: &mut ProjectRuntimePolicy,
) -> [(&'static str, bool, &mut Option<bool>); 6] {
    [
        (RULES[0], org.block_privileged, &mut p.block_privileged),
        (RULES[1], org.block_host_network, &mut p.block_host_network),
        (
            RULES[2],
            org.block_host_path_mounts,
            &mut p.block_host_path_mounts,
        ),
        (
            RULES[3],
            org.block_docker_socket_mounts,
            &mut p.block_docker_socket_mounts,
        ),
        (RULES[4], org.block_root_user, &mut p.block_root_user),
        (
            RULES[5],
            org.require_pinned_digest,
            &mut p.require_pinned_digest,
        ),
    ]
}

/// The overrides as stored: an override that turns a rule off where the
/// org has it off too says nothing and is dropped (it would otherwise
/// silently loosen the rule when the org turns it on later). Stricter
/// overrides (on) are kept: they never loosen anything.
#[must_use]
pub fn normalize(org: RuntimePolicy, mut p: ProjectRuntimePolicy) -> ProjectRuntimePolicy {
    for (_, org_on, over) in rule_values(org, &mut p) {
        if !org_on && *over == Some(false) {
            *over = None;
        }
    }
    p
}

/// Whether `rule`'s loosening was approved at the org level.
#[must_use]
pub fn approved(approvals: &serde_json::Value, rule: &str) -> bool {
    approvals
        .get(rule)
        .is_some_and(serde_json::Value::is_object)
}

/// The overrides in force: a loosening (off where the org has the rule on)
/// applies only with a recorded org-level approval; otherwise the org's
/// toggle wins (e.g. the org turned the rule on after the override was
/// saved).
#[must_use]
pub fn in_force(
    org: RuntimePolicy,
    mut p: ProjectRuntimePolicy,
    approvals: &serde_json::Value,
) -> ProjectRuntimePolicy {
    for (rule, org_on, over) in rule_values(org, &mut p) {
        if org_on && *over == Some(false) && !approved(approvals, rule) {
            *over = None;
        }
    }
    p
}

/// Loosening overrides that do not apply (no org-level approval).
#[must_use]
pub fn unapproved(
    org: RuntimePolicy,
    p: ProjectRuntimePolicy,
    approvals: &serde_json::Value,
) -> Vec<&'static str> {
    loosened(org, p)
        .into_iter()
        .filter(|r| !approved(approvals, r))
        .collect()
}

/// The effective policy for workloads in an environment (org toggles with
/// the project's overrides in force; environments have no policy of their
/// own).
pub async fn effective(
    pool: &PgPool,
    org: OrgId,
    project: ProjectId,
    _environment: EnvironmentId,
) -> Result<RuntimePolicy, DbError> {
    let o = org_policy(dc::org_runtime_policy(pool, org).await?);
    let Some(p) = dc::project_runtime_policy(pool, project).await? else {
        return Ok(o);
    };
    let approvals = dc::project_loosening_approvals(pool, project).await?;
    Ok(resolve(o, Some(in_force(o, p, &approvals))))
}

/// The policy for a resource kind: one-click databases run curated images
/// whose entrypoints start as root and drop privileges, referenced by tag
/// from Kubeify's catalogue, so `block_root_user` and
/// `require_pinned_digest` do not apply to them (the other rules do).
#[must_use]
pub fn for_kind(mut p: RuntimePolicy, kind: Option<ResourceKind>) -> RuntimePolicy {
    if kind == Some(ResourceKind::Database) {
        p.block_root_user = false;
        p.require_pinned_digest = false;
    }
    p
}

/// Checks `spec` against the environment's policy; the error names the
/// first violated rule (all of them in its message).
pub async fn enforce(
    pool: &PgPool,
    org: OrgId,
    project: ProjectId,
    environment: EnvironmentId,
    spec: &ResourceSpec,
) -> Result<(), CoreError> {
    let p = effective(pool, org, project, environment).await?;
    check(&p, spec)
}

/// [`enforce`] for a resource, with its kind's exemptions.
pub async fn enforce_resource(
    pool: &PgPool,
    resource: &Resource,
    spec: &ResourceSpec,
) -> Result<(), CoreError> {
    let p = effective(
        pool,
        resource.org_id,
        resource.project_id,
        resource.environment_id,
    )
    .await?;
    check(&for_kind(p, resource.kind().ok()), spec)
}

fn check(p: &RuntimePolicy, spec: &ResourceSpec) -> Result<(), CoreError> {
    let violations = policy::check(p, spec);
    match violations.first() {
        None => Ok(()),
        Some(first) => Err(CoreError::PolicyViolation {
            rule: first.rule.clone(),
            message: summarize(&violations),
        }),
    }
}

/// One sentence listing every violation.
#[must_use]
pub fn summarize(v: &[Violation]) -> String {
    v.iter()
        .map(|x| format!("{} ({}: {})", x.message, x.rule, x.field))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_OFF: ProjectRuntimePolicy = ProjectRuntimePolicy {
        block_privileged: Some(false),
        block_host_network: Some(false),
        block_host_path_mounts: Some(false),
        block_docker_socket_mounts: Some(false),
        block_root_user: Some(false),
        require_pinned_digest: Some(false),
    };

    #[test]
    fn org_defaults_to_builtin() {
        assert_eq!(org_policy(None), RuntimePolicy::default());
        let row = OrgRuntimePolicy {
            block_privileged: false,
            block_host_network: true,
            block_host_path_mounts: true,
            block_docker_socket_mounts: true,
            block_root_user: true,
            require_pinned_digest: true,
        };
        let p = org_policy(Some(row));
        assert!(!p.block_privileged && p.block_root_user && p.require_pinned_digest);
    }

    #[test]
    fn project_overrides_resolve_per_rule() {
        let org = RuntimePolicy::default();
        // Table: (override, expected effective value of each rule).
        let cases: [(ProjectRuntimePolicy, RuntimePolicy); 3] = [
            (ProjectRuntimePolicy::default(), org),
            (
                ProjectRuntimePolicy {
                    block_root_user: Some(true),
                    require_pinned_digest: Some(true),
                    ..ProjectRuntimePolicy::default()
                },
                RuntimePolicy {
                    block_root_user: true,
                    require_pinned_digest: true,
                    ..org
                },
            ),
            (
                ALL_OFF,
                RuntimePolicy {
                    block_privileged: false,
                    block_host_network: false,
                    block_host_path_mounts: false,
                    block_docker_socket_mounts: false,
                    block_root_user: false,
                    require_pinned_digest: false,
                },
            ),
        ];
        for (over, want) in cases {
            assert_eq!(resolve(org, Some(over)), want, "{over:?}");
        }
        assert_eq!(resolve(org, None), org);
    }

    #[test]
    fn loosening_is_detected_only_against_org_blocks() {
        let org = RuntimePolicy::default();
        assert_eq!(
            loosened(org, ALL_OFF),
            vec![
                "block_privileged",
                "block_host_network",
                "block_host_path_mounts",
                "block_docker_socket_mounts"
            ]
        );
        // Turning on rules the org leaves off is stricter, never loosening.
        let stricter = ProjectRuntimePolicy {
            block_root_user: Some(true),
            require_pinned_digest: Some(true),
            block_privileged: Some(true),
            ..ProjectRuntimePolicy::default()
        };
        assert!(loosened(org, stricter).is_empty());
        // Explicitly off where the org is off: not loosening either.
        assert!(
            loosened(
                org,
                ProjectRuntimePolicy {
                    block_root_user: Some(false),
                    ..ProjectRuntimePolicy::default()
                }
            )
            .is_empty()
        );
    }

    #[test]
    fn org_tightening_wins_over_unapproved_loosening() {
        let org_off = RuntimePolicy {
            block_root_user: false,
            ..RuntimePolicy::default()
        };
        // Saved while the org had the rule off: says nothing, not stored.
        let saved = normalize(
            org_off,
            ProjectRuntimePolicy {
                block_root_user: Some(false),
                require_pinned_digest: Some(true),
                ..ProjectRuntimePolicy::default()
            },
        );
        assert_eq!(saved.block_root_user, None);
        assert_eq!(saved.require_pinned_digest, Some(true));
        // The org tightens: the org's toggle applies.
        let org_on = RuntimePolicy {
            block_root_user: true,
            ..RuntimePolicy::default()
        };
        let none = serde_json::json!({});
        assert!(resolve(org_on, Some(in_force(org_on, saved, &none))).block_root_user);
        // An old row that still holds the loosening, without an approval:
        // ignored (and reported).
        let legacy = ProjectRuntimePolicy {
            block_root_user: Some(false),
            ..ProjectRuntimePolicy::default()
        };
        assert!(resolve(org_on, Some(in_force(org_on, legacy, &none))).block_root_user);
        assert_eq!(unapproved(org_on, legacy, &none), vec!["block_root_user"]);
        // With a recorded org-level approval it applies.
        let ok = serde_json::json!({"block_root_user": {"by": null, "label": "admin", "at": "x"}});
        assert!(!resolve(org_on, Some(in_force(org_on, legacy, &ok))).block_root_user);
        assert!(unapproved(org_on, legacy, &ok).is_empty());
    }

    #[test]
    fn databases_are_exempt_from_root_and_digest_rules_only() {
        let strict = RuntimePolicy {
            block_root_user: true,
            require_pinned_digest: true,
            ..RuntimePolicy::default()
        };
        let db = for_kind(strict, Some(ResourceKind::Database));
        assert!(!db.block_root_user && !db.require_pinned_digest);
        assert!(db.block_privileged && db.block_host_network);
        assert_eq!(for_kind(strict, Some(ResourceKind::App)), strict);
        assert_eq!(for_kind(strict, None), strict);
    }
}
