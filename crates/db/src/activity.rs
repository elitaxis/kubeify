//! Project activity (read from the audit log) and per-resource release
//! summaries for the project overview.

use std::collections::HashMap;

use kubeify_core::{AuditEventId, DeploymentId, EnvironmentId, OrgId, ProjectId, ResourceId};
use sqlx::PgExecutor;
use time::OffsetDateTime;

use crate::DbError;
use crate::audit::AuditCursor;

/// One activity row (an audit event without request details or diffs).
#[derive(Debug, Clone, PartialEq)]
pub struct ActivityRow {
    /// Audit event ID.
    pub id: AuditEventId,
    /// When.
    pub occurred_at: OffsetDateTime,
    /// Environment.
    pub environment_id: Option<EnvironmentId>,
    /// `user`, `api_token`, `system`.
    pub actor_type: String,
    /// Actor label (email; `system`).
    pub actor_label: String,
    /// Action.
    pub action: String,
    /// Target type.
    pub target_type: String,
    /// Target ID.
    pub target_id: Option<String>,
    /// Target label.
    pub target_label: String,
    /// Metadata (already redacted when it was recorded).
    pub metadata: serde_json::Value,
}

/// A project's events whose action family (the part before the first
/// dot) is in `families`, minus the actions in `excluded`; newest first,
/// after `cursor`.
pub async fn project_activity<'e>(
    e: impl PgExecutor<'e>,
    org: OrgId,
    project: ProjectId,
    families: &[&str],
    excluded: &[&str],
    cursor: Option<AuditCursor>,
    limit: i64,
) -> Result<Vec<ActivityRow>, DbError> {
    let families: Vec<String> = families.iter().map(|f| (*f).to_owned()).collect();
    let excluded: Vec<String> = excluded.iter().map(|f| (*f).to_owned()).collect();
    let rows = sqlx::query!(
        r#"SELECT id AS "id: AuditEventId", occurred_at,
                  environment_id AS "environment_id: EnvironmentId", actor_type, actor_label,
                  action, target_type, target_id, target_label, metadata
           FROM audit_log
           WHERE project_id = $2 AND org_id = $1
             AND split_part(action, '.', 1) = ANY($3::text[])
             AND NOT (action = ANY($4::text[]))
             AND ($5::timestamptz IS NULL OR (occurred_at, id) < ($5, $6::uuid))
           ORDER BY occurred_at DESC, id DESC
           LIMIT $7"#,
        org as OrgId,
        project as ProjectId,
        &families,
        &excluded,
        cursor.map(|c| c.occurred_at),
        cursor.map(|c| c.id.as_uuid()),
        limit,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ActivityRow {
            id: r.id,
            occurred_at: r.occurred_at,
            environment_id: r.environment_id,
            actor_type: r.actor_type,
            actor_label: r.actor_label,
            action: r.action,
            target_type: r.target_type,
            target_id: r.target_id,
            target_label: r.target_label,
            metadata: r.metadata,
        })
        .collect())
}

/// A resource's current release and latest deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSummary {
    /// The current release (deployment ID).
    pub current_id: Option<DeploymentId>,
    /// Its number.
    pub current_number: Option<i32>,
    /// Its commit (Git sources).
    pub current_commit: Option<String>,
    /// Its image (pinned digest when resolved, else as configured).
    pub current_image: Option<String>,
    /// When it finished deploying.
    pub deployed_at: Option<OffsetDateTime>,
    /// The latest deployment of any kind.
    pub latest_id: Option<DeploymentId>,
    /// Its number.
    pub latest_number: Option<i32>,
    /// Its trigger.
    pub latest_trigger: Option<String>,
    /// Its state.
    pub latest_state: Option<String>,
    /// When it was requested.
    pub latest_created_at: Option<OffsetDateTime>,
    /// When it finished.
    pub latest_finished_at: Option<OffsetDateTime>,
}

/// Release summaries of `resources` (one query; resources without any
/// deployment are left out).
pub async fn release_summaries<'e>(
    e: impl PgExecutor<'e>,
    resources: &[ResourceId],
) -> Result<HashMap<ResourceId, ReleaseSummary>, DbError> {
    let ids: Vec<uuid::Uuid> = resources.iter().map(|r| r.as_uuid()).collect();
    let rows = sqlx::query!(
        r#"SELECT r.id AS "id!: ResourceId",
                  cur.id AS "current_id?: DeploymentId", cur.number AS "current_number?",
                  cur.commit_sha AS "current_commit?",
                  COALESCE(cur.image_digest, cur.image) AS "current_image?",
                  cur.finished_at AS "deployed_at?",
                  lat.id AS "latest_id?: DeploymentId", lat.number AS "latest_number?",
                  lat.trigger AS "latest_trigger?", lat.state AS "latest_state?",
                  lat.created_at AS "latest_created_at?", lat.finished_at AS "latest_finished_at?"
           FROM resources r
           LEFT JOIN deployments cur ON cur.id = r.current_deployment_id
           LEFT JOIN LATERAL (
               SELECT d.id, d.number, d.trigger, d.state, d.created_at, d.finished_at
               FROM deployments d WHERE d.resource_id = r.id
               ORDER BY d.number DESC LIMIT 1
           ) lat ON TRUE
           WHERE r.id = ANY($1::uuid[])
             AND (cur.id IS NOT NULL OR lat.id IS NOT NULL)"#,
        &ids,
    )
    .fetch_all(e)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.id,
                ReleaseSummary {
                    current_id: r.current_id,
                    current_number: r.current_number,
                    current_commit: r.current_commit,
                    current_image: r.current_image,
                    deployed_at: r.deployed_at,
                    latest_id: r.latest_id,
                    latest_number: r.latest_number,
                    latest_trigger: r.latest_trigger,
                    latest_state: r.latest_state,
                    latest_created_at: r.latest_created_at,
                    latest_finished_at: r.latest_finished_at,
                },
            )
        })
        .collect())
}

/// Where the agent control route is (as `kubeify install` last reported).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRoute {
    /// `public` or `mesh`.
    pub route: String,
    /// When it was reported.
    pub reported_at: OffsetDateTime,
}

/// Records where the installer routed the agent control endpoint
/// (`public` or `mesh`).
pub async fn set_control_route<'e>(e: impl PgExecutor<'e>, route: &str) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE instance_settings SET control_route = $1, control_route_reported_at = now()"#,
        route,
    )
    .execute(e)
    .await?;
    Ok(())
}

/// The last reported control route (`None`: never reported).
pub async fn control_route<'e>(e: impl PgExecutor<'e>) -> Result<Option<ControlRoute>, DbError> {
    let row =
        sqlx::query!(r#"SELECT control_route, control_route_reported_at FROM instance_settings"#)
            .fetch_optional(e)
            .await?;
    Ok(row.and_then(|r| {
        Some(ControlRoute {
            route: r.control_route?,
            reported_at: r.control_route_reported_at?,
        })
    }))
}
