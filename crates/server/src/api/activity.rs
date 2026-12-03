//! Project activity feed: deploys (started, succeeded, failed), rollbacks,
//! configuration and variable changes, resources created and deleted,
//! approvals — read from the audit log, but readable with `project:read`
//! (not `audit:read`): request details (IP, user agent) and diffs are left
//! out, metadata is limited to a few non-secret keys, and reads of secrets
//! (`variable.reveal`, `secret.read`) and terminals are not activity.

use axum::Json;
use axum::extract::State;
use kubeify_core::ProjectId;
use kubeify_core::authz::{self, Permission};
use kubeify_db::activity::{self, ActivityRow};
use kubeify_db::tenancy;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::audit::{decode_cursor, encode_cursor};
use super::common::{Fields, environment_target, load_project, project_target};
use crate::actor::Caller;
use crate::error::{ApiError, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

/// Action families (the part before the first dot) that are activity.
/// Phase 4 records deploy requests and approvals under
/// `deployment_request.*` / `deployment_approval.*` / `approval.*`.
pub const FAMILIES: &[&str] = &[
    "deployment",
    "resource",
    "variable",
    "variable_group",
    "database",
    "cron_job",
    "environment",
    "project",
    "deployment_request",
    "deployment_approval",
    "approval",
];

/// Actions of those families that are not activity (reads of secrets).
pub const EXCLUDED: &[&str] = &["variable.reveal"];

/// Metadata keys an activity item keeps (everything else stays in the
/// audit log).
const METADATA_KEYS: &[&str] = &[
    "deployment_id",
    "number",
    "trigger",
    "error_code",
    "kept_previous",
    "replicas",
    "source_deployment_id",
    "name",
    "kind",
    "count",
];

/// Who did it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ActivityActor {
    /// `user`, `api_token` or `system` (Kubeify itself).
    #[serde(rename = "type")]
    pub kind: String,
    /// Email of the user (or `system`).
    pub label: String,
}

/// What it was done to.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ActivityTarget {
    /// `resource`, `environment`, `project`, `variable`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// ID.
    pub id: Option<String>,
    /// Name at the time.
    pub label: String,
}

/// One activity item.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ActivityItem {
    /// ID (the audit event's).
    pub id: Uuid,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    /// Action (`deployment.deploy`, `deployment.succeeded`,
    /// `deployment.failed`, `deployment.rollback`, `resource.create`,
    /// `variable.update`, ...).
    pub action: String,
    /// Who.
    pub actor: ActivityActor,
    /// What.
    pub target: ActivityTarget,
    /// Environment.
    pub environment_id: Option<Uuid>,
    /// A few non-secret details (`number`, `trigger`, `error_code`,
    /// `kept_previous`, ...).
    #[schema(value_type = Object)]
    pub metadata: Value,
}

/// A page of activity, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct ActivityPage {
    /// Items.
    pub items: Vec<ActivityItem>,
    /// Pass as `cursor` for older items; null on the last page.
    pub next_cursor: Option<String>,
}

/// Paging.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ActivityQuery {
    /// Page size (1–100, default 40).
    pub limit: Option<i64>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Only this environment.
    pub environment_id: Option<Uuid>,
}

fn item(r: ActivityRow) -> ActivityItem {
    let mut metadata = Map::new();
    if let Value::Object(m) = r.metadata {
        for (k, v) in m {
            if METADATA_KEYS.contains(&k.as_str()) && !v.is_null() {
                metadata.insert(k, v);
            }
        }
    }
    ActivityItem {
        id: r.id.as_uuid(),
        occurred_at: r.occurred_at,
        action: r.action,
        actor: ActivityActor {
            kind: r.actor_type,
            label: r.actor_label,
        },
        target: ActivityTarget {
            kind: r.target_type,
            id: r.target_id,
            label: r.target_label,
        },
        environment_id: r.environment_id.map(|e| e.as_uuid()),
        metadata: Value::Object(metadata),
    }
}

/// A project's activity (`project:read`; events in environments the
/// caller cannot read are left out).
#[utoipa::path(
    get, path = "/api/v1/projects/{project_id}/activity", tag = "projects", operation_id = "projectActivity",
    params(("project_id" = Uuid, Path, description = "Project ID"), ActivityQuery),
    responses(
        (status = 200, description = "Activity, newest first.", body = ActivityPage),
        (status = 404, description = "No such project (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid paging.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn project_activity(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(project_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ActivityQuery>,
) -> Result<Json<ActivityPage>, ApiError> {
    let p = load_project(&state, &caller, ProjectId::from_uuid(project_id), false).await?;
    let mut fields = Fields::default();
    let limit = q.limit.unwrap_or(40);
    if !(1..=100).contains(&limit) {
        fields.push("limit", "out_of_range", "between 1 and 100");
    }
    let cursor = match q.cursor.as_deref().filter(|c| !c.trim().is_empty()) {
        Some(c) => {
            let parsed = decode_cursor(c);
            if parsed.is_none() {
                fields.push("cursor", "invalid_cursor", "malformed cursor");
            }
            parsed
        }
        None => None,
    };
    fields.finish()?;
    let project_wide =
        authz::authorize(&caller.actor, Permission::ProjectRead, &project_target(&p)).is_ok();
    // Environments (deleted ones too: their history stays) the caller may
    // read.
    let mut readable = Vec::new();
    for deleted in [false, true] {
        for e in tenancy::list_environments(&state.pool, p.id, deleted).await? {
            if authz::authorize(
                &caller.actor,
                Permission::ProjectRead,
                &environment_target(&e),
            )
            .is_ok()
            {
                readable.push(e.id.as_uuid());
            }
        }
    }
    if !project_wide && readable.is_empty() {
        // Visible (a grant on something inside) but nothing readable.
        return Ok(Json(ActivityPage {
            items: Vec::new(),
            next_cursor: None,
        }));
    }
    let allowed = |r: &ActivityRow| match r.environment_id {
        Some(e) => {
            readable.contains(&e.as_uuid()) && q.environment_id.is_none_or(|w| w == e.as_uuid())
        }
        None => project_wide && q.environment_id.is_none(),
    };
    // Filtered rows may leave a page short: read on until it is full (or
    // the history ends), bounded.
    let mut items = Vec::new();
    let mut next = cursor;
    let mut more = false;
    for _ in 0..10 {
        let rows = activity::project_activity(
            &state.pool,
            p.org_id,
            p.id,
            FAMILIES,
            EXCLUDED,
            next,
            limit + 1,
        )
        .await?;
        let fetched = rows.len();
        for r in rows {
            next = Some(kubeify_db::audit::AuditCursor {
                occurred_at: r.occurred_at,
                id: r.id,
            });
            if allowed(&r) {
                if items.len() as i64 == limit {
                    more = true;
                    break;
                }
                items.push(item(r));
            }
        }
        if more || (fetched as i64) <= limit {
            break;
        }
    }
    let next_cursor = more
        .then(|| items.last())
        .flatten()
        .map(|i: &ActivityItem| {
            encode_cursor(kubeify_db::audit::AuditCursor {
                occurred_at: i.occurred_at,
                id: kubeify_core::AuditEventId::from_uuid(i.id),
            })
        });
    Ok(Json(ActivityPage { items, next_cursor }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_keeps_only_listed_keys() {
        let r = ActivityRow {
            id: kubeify_core::AuditEventId::generate(),
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            environment_id: None,
            actor_type: "system".into(),
            actor_label: "system".into(),
            action: "deployment.failed".into(),
            target_type: "resource".into(),
            target_id: Some("r".into()),
            target_label: "web".into(),
            metadata: serde_json::json!({
                "number": 3, "error_code": "unhealthy", "error_message": "token=abc",
                "config_hash": "x", "image": "registry/x", "kept_previous": true,
            }),
        };
        let i = item(r);
        assert_eq!(
            i.metadata,
            serde_json::json!({"number": 3, "error_code": "unhealthy", "kept_previous": true})
        );
        assert!(EXCLUDED.contains(&"variable.reveal"));
        assert!(!FAMILIES.contains(&"secret") && !FAMILIES.contains(&"terminal"));
    }
}
