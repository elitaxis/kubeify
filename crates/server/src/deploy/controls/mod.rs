//! Deploy controls (spec §4 "Controlling what gets deployed"), applied by
//! the deploy entry point [`super::ops::start`] for every trigger:
//!
//! - [`freeze`]: freeze windows per environment → `frozen`.
//! - [`sources`]: allowed repositories/branches and images →
//!   `source_not_allowed`.
//! - runtime policies ([`super::policy`]) → `policy_violation` (`rule`).
//! - [`quota`]: project/environment quotas → `quota_exceeded`
//!   (`dimension`).
//! - [`requests`] + [`approvals`]: protected environments; deploys wait as
//!   deployment requests for N approvals.
//!
//! Refusals are problem+json errors with a stable `reason` extension and
//! details naming the window, source, rule or limit (built here).

pub mod approvals;
pub mod freeze;
pub mod quota;
pub mod requests;
pub mod sources;

use kubeify_core::{Error as CoreError, ErrorCode};
use kubeify_db::deploy_controls::FreezeWindow;
use kubeify_db::tenancy::Environment;
use serde_json::json;
use time::OffsetDateTime;

use crate::error::ApiError;
use crate::state::AppState;

fn rfc3339(secs: i64) -> String {
    OffsetDateTime::from_unix_timestamp(secs)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// `412 precondition_failed`, reason `frozen`: the window and when the
/// freeze ends.
#[must_use]
pub fn frozen(env: &Environment, w: &FreezeWindow, until: i64) -> ApiError {
    let ends = rfc3339(until);
    let why = if w.reason.is_empty() {
        String::new()
    } else {
        format!(" ({})", w.reason)
    };
    ApiError::new(
        ErrorCode::PreconditionFailed,
        format!(
            "Deploys to {} are paused by the deploy freeze “{}”{why} until {ends}.",
            env.name, w.name
        ),
    )
    .with_extension("reason", json!("frozen"))
    .with_extension(
        "freeze_window",
        json!({"id": w.id, "name": w.name, "reason": w.reason}),
    )
    .with_extension("frozen_until", json!(ends))
}

/// `403 policy_violation`, reason `source_not_allowed`.
#[must_use]
pub fn source_not_allowed(env: &Environment, n: &sources::NotAllowed) -> ApiError {
    ApiError::new(
        ErrorCode::PolicyViolation,
        format!("{} Check the allowed sources for {}.", n.message, env.name),
    )
    .with_extension("reason", json!("source_not_allowed"))
    .with_extension("source", json!({"kind": n.kind, "value": n.value}))
}

/// A runtime policy error as `403 policy_violation`, reason
/// `policy_violation`, with the violated `rule`.
#[must_use]
pub fn policy_refusal(e: CoreError) -> ApiError {
    match e {
        CoreError::PolicyViolation { rule, message } => {
            ApiError::new(ErrorCode::PolicyViolation, message)
                .with_extension("reason", json!("policy_violation"))
                .with_extension("rule", json!(rule))
        }
        other => other.into(),
    }
}

/// `403 policy_violation`, reason `quota_exceeded`, naming the scope,
/// dimension and limit.
#[must_use]
pub fn quota_exceeded(scope: &str, e: &quota::Exceeded) -> ApiError {
    let what = match e.dimension {
        "resources" => "resources",
        "replicas" => "copies",
        "cpu_millicores" => "CPU (millicores)",
        "memory_mb" => "memory (MiB)",
        _ => "storage (MiB)",
    };
    let detail = if e.missing_limit {
        let field = if e.dimension == "cpu_millicores" {
            "CPU"
        } else {
            "memory"
        };
        format!(
            "The {scope} limit for {what} is {}. Set a {field} limit so Kubeify can count usage.",
            e.limit
        )
    } else {
        format!(
            "The {scope} limit for {what} is {}. This change would use {}. Reduce usage or ask for a higher limit.",
            e.limit, e.used
        )
    };
    ApiError::new(ErrorCode::PolicyViolation, detail)
        .with_extension("reason", json!("quota_exceeded"))
        .with_extension(
            "quota",
            json!({"scope": scope, "dimension": e.dimension, "limit": e.limit,
                   "used": e.used, "missing_limit": e.missing_limit}),
        )
}

/// Leader housekeeping: expires open requests past their lifetime and
/// starts approved requests that were waiting (freeze ended, the active
/// deployment finished).
pub async fn housekeeping(state: &AppState) -> Result<(), kubeify_db::DbError> {
    requests::housekeeping(state).await
}
