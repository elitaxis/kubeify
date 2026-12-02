//! The runtime policy in force for a workload (spec §4 "Runtime
//! policies").
//!
//! [`effective`] is the single place the deploy pipeline asks; Phase 4
//! replaces its body with the org → project → environment resolution of
//! stored toggles. Callers (the deploy API's early check and the
//! authoritative pre-start check in the deploy job) do not change.

use kubeify_core::deploy::policy::{self, RuntimePolicy, Violation};
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::{EnvironmentId, Error as CoreError, OrgId, ProjectId};
use kubeify_db::{DbError, PgPool};

/// The effective policy for workloads in an environment. Today: the
/// built-in policy (privileged, host network, host paths and runtime
/// sockets blocked).
pub async fn effective(
    _pool: &PgPool,
    _org: OrgId,
    _project: ProjectId,
    _environment: EnvironmentId,
) -> Result<RuntimePolicy, DbError> {
    Ok(RuntimePolicy::default())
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
    let violations = policy::check(&p, spec);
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
