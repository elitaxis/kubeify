//! The runtime policy in force for a workload (spec §4 "Runtime
//! policies").
//!
//! [`effective`] is the single place every enforcement point asks (the
//! deploy entry point, the authoritative pre-start check in the deploy
//! job, compose services, cron runs): the org's toggles (the built-in
//! policy when none are stored) with the project's overrides applied
//! ([`resolve`]). [`enforce_resource`] adds the per-kind exemptions of
//! one-click databases (curated images, see `docs/security.md`).
//!
//! **Instance ceiling** ([`HOST_ESCAPE_RULES`]): the rules that guard the
//! host — and so every org whose workloads share it — can be loosened by
//! an org or project only for workloads whose target (the Docker-mode
//! server, or the environment's cluster) an instance admin dedicated to
//! that org. On a shared target they apply whatever the org's policy says,
//! and a deploy that needs them off is refused saying why.

use kubeify_core::deploy::ResourceKind;
use kubeify_core::deploy::policy::{self, RuntimePolicy, Violation};
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ProjectId, ServerId};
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

/// Rules an org may loosen only on targets dedicated to it: privileged
/// containers, the host network, host path mounts and runtime sockets
/// each give root on the host. (Added capabilities are limited to
/// Docker's default set everywhere, and Kubernetes patches cannot add
/// any.)
pub const HOST_ESCAPE_RULES: [&str; 4] = [
    "block_privileged",
    "block_host_network",
    "block_host_path_mounts",
    "block_docker_socket_mounts",
];

/// Forces the host-escape rules on; returns the ones that were off.
#[must_use]
pub fn cap(p: &mut RuntimePolicy) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (rule, on) in [
        (HOST_ESCAPE_RULES[0], &mut p.block_privileged),
        (HOST_ESCAPE_RULES[1], &mut p.block_host_network),
        (HOST_ESCAPE_RULES[2], &mut p.block_host_path_mounts),
        (HOST_ESCAPE_RULES[3], &mut p.block_docker_socket_mounts),
    ] {
        if !*on {
            *on = true;
            out.push(rule);
        }
    }
    out
}

/// The policy in force for a target, and what the instance ceiling took
/// back from the org's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    /// The policy.
    pub policy: RuntimePolicy,
    /// Host-escape rules the org's policy turns off but the shared target
    /// enforces.
    pub capped: Vec<&'static str>,
    /// `"server"` or `"cluster"`: what the target is.
    pub target: &'static str,
}

/// The org's policy with the project's overrides in force, before the
/// instance ceiling.
async fn org_and_project(
    pool: &PgPool,
    org: OrgId,
    project: ProjectId,
) -> Result<RuntimePolicy, DbError> {
    let o = org_policy(dc::org_runtime_policy(pool, org).await?);
    let Some(p) = dc::project_runtime_policy(pool, project).await? else {
        return Ok(o);
    };
    let approvals = dc::project_loosening_approvals(pool, project).await?;
    Ok(resolve(o, Some(in_force(o, p, &approvals))))
}

/// [`effective`] with what the ceiling changed. The target is the
/// environment's cluster when it is bound to one, else `server` (Docker
/// mode; `None`: not placed yet, treated as shared).
pub async fn effective_detail(
    pool: &PgPool,
    org: OrgId,
    project: ProjectId,
    environment: EnvironmentId,
    server: Option<ServerId>,
) -> Result<Effective, DbError> {
    let mut policy = org_and_project(pool, org, project).await?;
    let (dedicated, target, place) =
        match kubeify_db::clusters::environment_cluster(pool, environment).await? {
            Some((cluster, _)) => (
                kubeify_db::clusters::dedicated_org(pool, cluster).await?,
                "cluster",
                Some(Place::Cluster(cluster)),
            ),
            None => match server {
                Some(s) => (
                    kubeify_db::servers::dedicated_org(pool, s).await?,
                    "server",
                    Some(Place::Server(s)),
                ),
                None => (None, "server", None),
            },
        };
    // The org may loosen the host-escape rules here: record it on the
    // target before anything runs (a later change of the dedication needs
    // an acknowledgement, final council Sol #1). The conditional write
    // also re-reads the dedication: one changed meanwhile caps the policy.
    let relaxable = {
        let mut p = policy;
        !cap(&mut p).is_empty()
    };
    // A dedicated target that still holds other orgs' workloads (a
    // recorded `dedication_conflict`) is shared until they are gone: the
    // shared ceiling stays in force (final council round 3, Sol #1).
    let conflicted = match (dedicated == Some(org) && relaxable, place) {
        (true, Some(Place::Server(s))) => {
            kubeify_db::dedication::server_conflicted(pool, s).await?
        }
        (true, Some(Place::Cluster(c))) => {
            kubeify_db::dedication::cluster_conflicted(pool, c).await?
        }
        _ => false,
    };
    let dedicated_here = dedicated == Some(org)
        && !conflicted
        && match (relaxable, place) {
            (false, _) | (true, None) => true,
            (true, Some(p)) => note_host_access(pool, p, org).await?,
        };
    let capped = if dedicated_here {
        Vec::new()
    } else {
        cap(&mut policy)
    };
    Ok(Effective {
        policy,
        capped,
        target,
    })
}

#[derive(Debug, Clone, Copy)]
enum Place {
    Server(ServerId),
    Cluster(kubeify_core::cluster::ClusterId),
}

/// Records that `org` may use host-level access on a target dedicated to
/// it (once; a cheap read first). False when the target is no longer
/// dedicated to `org`.
async fn note_host_access(pool: &PgPool, place: Place, org: OrgId) -> Result<bool, DbError> {
    use kubeify_db::dedication as dd;
    match place {
        Place::Server(s) => {
            if dd::server_host_access(pool, s)
                .await?
                .is_some_and(|h| h.org_id == Some(org))
                && kubeify_db::servers::dedicated_org(pool, s).await? == Some(org)
            {
                return Ok(true);
            }
            dd::note_server_host_access(pool, s, org).await
        }
        Place::Cluster(c) => {
            if dd::cluster_host_access(pool, c)
                .await?
                .is_some_and(|h| h.org_id == Some(org))
                && kubeify_db::clusters::dedicated_org(pool, c).await? == Some(org)
            {
                return Ok(true);
            }
            dd::note_cluster_host_access(pool, c, org).await
        }
    }
}

/// The effective policy for workloads in an environment (org toggles with
/// the project's overrides in force; environments have no policy of their
/// own), under the instance ceiling for the target ([`effective_detail`]).
pub async fn effective(
    pool: &PgPool,
    org: OrgId,
    project: ProjectId,
    environment: EnvironmentId,
    server: Option<ServerId>,
) -> Result<RuntimePolicy, DbError> {
    Ok(effective_detail(pool, org, project, environment, server)
        .await?
        .policy)
}

/// The policy for a resource kind: one-click databases run curated images
/// from Kubeify's catalogue whose entrypoints start as root and drop
/// privileges, so `block_root_user` and `require_pinned_digest` do not
/// apply to them (the other rules do). The exemption holds only while the
/// spec runs a catalogue image ([`curated_database`]): a database whose
/// configuration was changed some other way gets the full policy.
#[must_use]
pub fn for_kind(
    mut p: RuntimePolicy,
    kind: Option<ResourceKind>,
    spec: &ResourceSpec,
) -> RuntimePolicy {
    if kind == Some(ResourceKind::Database) && curated_database(spec) {
        p.block_root_user = false;
        p.require_pinned_digest = false;
    }
    p
}

/// Whether `spec` runs an image of the one-click database catalogue, as
/// the database spec Kubeify generates does (no explicit user, not
/// privileged, no host network or host mounts).
#[must_use]
pub fn curated_database(spec: &ResourceSpec) -> bool {
    spec.image().is_some_and(|i| {
        kubeify_core::ops::database::CATALOGUE
            .iter()
            .any(|v| v.image == i)
    }) && spec.user.is_none()
        && !spec.privileged
        && !spec.host_network
        && spec.host_mounts.is_empty()
}

/// Checks `spec` against the environment's policy for a workload on
/// `server` (Docker mode); the error names the first violated rule (all of
/// them in its message).
pub async fn enforce(
    pool: &PgPool,
    org: OrgId,
    project: ProjectId,
    environment: EnvironmentId,
    server: Option<ServerId>,
    spec: &ResourceSpec,
) -> Result<(), CoreError> {
    let e = effective_detail(pool, org, project, environment, server).await?;
    check(&e, e.policy, spec)
}

/// [`enforce`] for a resource (on its server), with its kind's exemptions.
pub async fn enforce_resource(
    pool: &PgPool,
    resource: &Resource,
    spec: &ResourceSpec,
) -> Result<(), CoreError> {
    let e = effective_detail(
        pool,
        resource.org_id,
        resource.project_id,
        resource.environment_id,
        resource.server_id,
    )
    .await?;
    check(&e, for_kind(e.policy, resource.kind().ok(), spec), spec)
}

fn check(e: &Effective, p: RuntimePolicy, spec: &ResourceSpec) -> Result<(), CoreError> {
    let violations = explain_capped(e, policy::check(&p, spec));
    match violations.first() {
        None => Ok(()),
        Some(first) => Err(CoreError::PolicyViolation {
            rule: first.rule.clone(),
            message: summarize(&violations),
        }),
    }
}

/// Says, for violations of rules the instance ceiling enforced, that the
/// org's policy allows them only on a target dedicated to the org.
#[must_use]
pub fn explain_capped(e: &Effective, mut v: Vec<Violation>) -> Vec<Violation> {
    for x in &mut v {
        if e.capped.iter().any(|r| *r == x.rule) {
            x.message = format!(
                "{}: your org's policy allows it only on a {t} dedicated to the org, and this {t} is shared with other orgs (an instance admin can dedicate it)",
                x.message,
                t = e.target
            );
        }
    }
    v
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
        let v =
            kubeify_core::ops::database::lookup(kubeify_core::ops::database::Engine::Redis, None)
                .unwrap();
        let curated = kubeify_core::ops::database::spec(v, Default::default(), None);
        let db = for_kind(strict, Some(ResourceKind::Database), &curated);
        assert!(!db.block_root_user && !db.require_pinned_digest);
        assert!(db.block_privileged && db.block_host_network);
        assert_eq!(for_kind(strict, Some(ResourceKind::App), &curated), strict);
        assert_eq!(for_kind(strict, None, &curated), strict);
        // A database whose spec no longer runs the curated image (or runs
        // it privileged) gets the full policy.
        let mut other = curated.clone();
        other.source = Some(kubeify_core::deploy::Source::Image {
            image: "mirror.gcr.io/library/alpine:3.22".into(),
        });
        assert_eq!(
            for_kind(strict, Some(ResourceKind::Database), &other),
            strict
        );
        let mut privileged = curated.clone();
        privileged.privileged = true;
        assert_eq!(
            for_kind(strict, Some(ResourceKind::Database), &privileged),
            strict
        );
    }

    /// Sec B #1: on a shared target the host-escape rules apply whatever
    /// the org says; the other rules stay the org's.
    #[test]
    fn ceiling_forces_host_escape_rules() {
        let mut p = resolve(RuntimePolicy::default(), Some(ALL_OFF));
        let capped = cap(&mut p);
        assert_eq!(capped, HOST_ESCAPE_RULES.to_vec());
        assert!(
            p.block_privileged
                && p.block_host_network
                && p.block_host_path_mounts
                && p.block_docker_socket_mounts
        );
        assert!(!p.block_root_user && !p.require_pinned_digest);
        let mut strict = RuntimePolicy::default();
        assert!(cap(&mut strict).is_empty());
        let e = Effective {
            policy: p,
            capped,
            target: "server",
        };
        let spec: ResourceSpec = serde_json::from_value(serde_json::json!({
            "source": {"type": "image", "image": "nginx"}, "privileged": true
        }))
        .unwrap();
        let v = explain_capped(&e, policy::check(&p, &spec));
        assert_eq!(v[0].rule, "block_privileged");
        assert!(
            v[0].message.contains("dedicated to the org"),
            "{}",
            v[0].message
        );
    }
}
