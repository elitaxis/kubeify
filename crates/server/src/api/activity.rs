//! Project activity feed: deploys (started, succeeded, failed), rollbacks
//! and pod restarts (Docker and Kubernetes), approvals and deploy controls,
//! configuration and variable changes, domains, routing and certificates,
//! backups and restores, notification rules and pull request previews —
//! read from the audit log, but readable with `project:read` (not
//! `audit:read`): request details (IP, user agent) and diffs are left out,
//! metadata is limited to a few non-secret keys, and reads of secrets
//! (`variable.reveal`, `secret.read`) and terminals are not activity.

use axum::Json;
use axum::extract::State;
use kubeify_core::authz::{self, Permission};
use kubeify_core::{EnvironmentId, ProjectId, UserId};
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

/// What an activity item is about; the `kind` filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    /// Deploys, redeploys, rollbacks, restarts, scaling, pod restarts.
    Deploys,
    /// Deploy requests and approvals.
    Approvals,
    /// Resources, variables, environments (protection, freezes, previews),
    /// the project, quotas, runtime policy, scheduled jobs, notification
    /// rules.
    Config,
    /// Domains, routing and certificates.
    Domains,
    /// Backups, schedules and restores.
    Backups,
}

impl ActivityKind {
    /// Every kind.
    pub const ALL: [Self; 5] = [
        Self::Deploys,
        Self::Approvals,
        Self::Config,
        Self::Domains,
        Self::Backups,
    ];

    /// The action families (the part before the first dot) of this kind.
    #[must_use]
    pub fn families(self) -> &'static [&'static str] {
        match self {
            Self::Deploys => &["deployment", "pod"],
            // Phase 4 records deploy requests and approvals under
            // `deployment_request.*` / `deployment_approval.*` / `approval.*`.
            Self::Approvals => &["deployment_request", "deployment_approval", "approval"],
            Self::Config => &[
                "resource",
                "variable",
                "variable_group",
                "database",
                "cron_job",
                "cron_run",
                "environment",
                "project",
                "freeze_window",
                "quota",
                "runtime_policy",
                "notification_rules",
                // Pull request previews (`github.preview.secrets_withdrawn`).
                "github",
            ],
            Self::Domains => &["domain", "certificate"],
            // Phase 7: backups (results, missed schedules, restore tests,
            // retention), restores and schedule changes.
            Self::Backups => &["backup", "backup_policy", "restore"],
        }
    }

    /// The kind of an action (`None`: not activity).
    #[must_use]
    pub fn of(action: &str) -> Option<Self> {
        let family = action.split('.').next().unwrap_or_default();
        Self::ALL
            .into_iter()
            .find(|k| k.families().contains(&family))
    }
}

/// Action families (the part before the first dot) that are activity.
pub fn families() -> Vec<&'static str> {
    ActivityKind::ALL
        .into_iter()
        .flat_map(|k| k.families().iter().copied())
        .collect()
}

/// Actions of those families that are not activity (reads of secrets).
pub const EXCLUDED: &[&str] = &["variable.reveal", "secret.read"];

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
    // Backups (Phase 7).
    "backup_id",
    "restore_id",
    "policy_id",
    "missed",
    "reason",
    "mode",
    "stored_size",
    "pruned",
    // Links and context (Phases 5–9).
    "resource_id",
    "hostname",
    "preview",
    "pull_request",
    "freeze_window_id",
    "run_id",
    // A variable's name (never its value): its events target the owner.
    "variable",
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
    /// `variable.update`, `domain.create`, `certificate.issue`,
    /// `backup.succeeded`, ...).
    pub action: String,
    /// What it is about.
    pub kind: ActivityKind,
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

/// Who did it; the `actor` filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActivityActorKind {
    /// People, in the dashboard or CLI session.
    User,
    /// API tokens.
    ApiToken,
    /// Kubeify itself (deploy results, schedules, previews, renewals).
    System,
}

impl ActivityActorKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ApiToken => "api_token",
            Self::System => "system",
        }
    }
}

/// Filters and paging.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ActivityQuery {
    /// Page size (1–100, default 40).
    pub limit: Option<i64>,
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Only this environment (project-wide events are left out).
    pub environment_id: Option<Uuid>,
    /// Only this kind.
    pub kind: Option<ActivityKind>,
    /// Only this kind of actor.
    #[param(inline)]
    pub actor: Option<ActivityActorKind>,
    /// Only what this user did (directly or with one of their API tokens).
    pub actor_id: Option<Uuid>,
}

/// A stable category for a raw failure message (backup and restore events
/// record the agent's or destination's error text, which can name hosts,
/// buckets and paths; the feed shows only this code, the text stays in the
/// audit log and on the backup's page, which need `audit:read` /
/// `backup:read`).
fn error_category(raw: &str) -> &'static str {
    let e = raw.trim().to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| e.contains(n));
    if e == "cancelled" || e.starts_with("cancelled") {
        "cancelled"
    } else if has(&["in time", "timed out", "timeout", "deadline"]) {
        "timeout"
    } else if has(&["interrupted"]) {
        "interrupted"
    } else if has(&["was deleted"]) {
        "resource_deleted"
    } else if has(&["checksum", "tampered", "failed authentication", "decrypt"]) {
        "integrity_failed"
    } else if has(&["endpoint refused", "does not contact"]) {
        "destination_refused"
    } else if has(&[
        "authentication failed",
        "host key",
        "access denied",
        "accessdenied",
        "signaturedoesnotmatch",
        "invalidaccesskeyid",
        "forbidden",
    ]) {
        "destination_auth"
    } else if has(&[
        "unreachable",
        "connection refused",
        "cannot connect",
        "dns error",
        "failed to lookup",
    ]) {
        "destination_unreachable"
    } else if has(&["destination", "upload", "object not found"]) {
        "destination_failed"
    } else if has(&[
        "pg_dump",
        "mysqldump",
        "mongodump",
        "dump",
        "backup source",
        "snapshot",
    ]) {
        "source_failed"
    } else {
        "failed"
    }
}

fn item(r: ActivityRow) -> Option<ActivityItem> {
    let kind = ActivityKind::of(&r.action)?;
    let mut metadata = Map::new();
    if let Value::Object(m) = r.metadata {
        let raw_error = m.get("error").and_then(Value::as_str).map(error_category);
        for (k, v) in m {
            if METADATA_KEYS.contains(&k.as_str()) && !v.is_null() {
                metadata.insert(k, v);
            }
        }
        if let Some(code) = raw_error
            && !metadata.contains_key("error_code")
        {
            metadata.insert("error_code".into(), Value::String(code.into()));
        }
    }
    Some(ActivityItem {
        id: r.id.as_uuid(),
        occurred_at: r.occurred_at,
        action: r.action,
        kind,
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
    })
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
    let filtered_env_unreadable = q.environment_id.is_some_and(|e| !readable.contains(&e));
    if (!project_wide && readable.is_empty()) || filtered_env_unreadable {
        // Visible (a grant on something inside) but nothing readable.
        return Ok(Json(ActivityPage {
            items: Vec::new(),
            next_cursor: None,
        }));
    }
    let families = match q.kind {
        Some(k) => k.families().to_vec(),
        None => families(),
    };
    let filter = activity::ActivityFilter {
        families: &families,
        excluded: EXCLUDED,
        environment: q.environment_id.map(EnvironmentId::from_uuid),
        actor_type: q.actor.map(ActivityActorKind::as_str),
        actor_user: q.actor_id.map(UserId::from_uuid),
    };
    let allowed = |r: &ActivityRow| match r.environment_id {
        Some(e) => readable.contains(&e.as_uuid()),
        None => project_wide,
    };
    // Filtered rows may leave a page short: read on until it is full (or
    // the history ends), bounded.
    let mut items = Vec::new();
    let mut next = cursor;
    let mut more = false;
    for _ in 0..10 {
        let rows =
            activity::project_activity(&state.pool, p.org_id, p.id, &filter, next, limit + 1)
                .await?;
        let fetched = rows.len();
        for r in rows {
            next = Some(kubeify_db::audit::AuditCursor {
                occurred_at: r.occurred_at,
                id: r.id,
            });
            if !allowed(&r) {
                continue;
            }
            if items.len() as i64 == limit {
                more = true;
                break;
            }
            items.extend(item(r));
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
        let i = item(r).unwrap();
        assert_eq!(
            i.metadata,
            serde_json::json!({"number": 3, "error_code": "unhealthy", "kept_previous": true})
        );
        assert_eq!(i.kind, ActivityKind::Deploys);
    }

    fn backup_row(action: &str, metadata: Value) -> ActivityRow {
        ActivityRow {
            id: kubeify_core::AuditEventId::generate(),
            occurred_at: OffsetDateTime::UNIX_EPOCH,
            environment_id: None,
            actor_type: "system".into(),
            actor_label: "system".into(),
            action: action.into(),
            target_type: "resource".into(),
            target_id: Some("r".into()),
            target_label: "db".into(),
            metadata,
        }
    }

    /// Raw backup/restore error text (destination hosts, buckets, paths)
    /// never reaches the feed; a stable code does.
    #[test]
    fn backup_errors_become_codes() {
        let raw =
            "destination 7f3c: unreachable: s3.internal.corp:9000/backups-prod connect failed";
        let i = item(backup_row(
            "backup.failed",
            serde_json::json!({"error": raw, "trigger": "schedule", "backup_id": "b"}),
        ))
        .unwrap();
        assert_eq!(
            i.metadata,
            serde_json::json!({
                "error_code": "destination_unreachable", "trigger": "schedule", "backup_id": "b",
            })
        );
        assert!(!i.metadata.to_string().contains("internal.corp"));
        let i = item(backup_row(
            "restore.failed",
            serde_json::json!({"error": "pg_dump: connection to /var/run/postgresql failed"}),
        ))
        .unwrap();
        assert_eq!(
            i.metadata,
            serde_json::json!({"error_code": "source_failed"})
        );
        // An explicit code wins over the derived one.
        let i = item(backup_row(
            "backup.failed",
            serde_json::json!({"error": "x", "error_code": "timeout"}),
        ))
        .unwrap();
        assert_eq!(i.metadata, serde_json::json!({"error_code": "timeout"}));
        for (raw, code) in [
            ("cancelled", "cancelled"),
            ("the backup did not finish in time", "timeout"),
            ("the backup was interrupted", "interrupted"),
            ("the resource was deleted", "resource_deleted"),
            (
                "destination d: endpoint refused: 169.254.169.254 is cloud metadata",
                "destination_refused",
            ),
            (
                "destination d: authentication failed: AccessDenied",
                "destination_auth",
            ),
            (
                "destination d: host key: mismatch for sftp.example",
                "destination_auth",
            ),
            ("destination d: object not found: a/b", "destination_failed"),
            (
                "pg.kbk: frame 3 failed authentication (tampered or wrong key)",
                "integrity_failed",
            ),
            ("checksum mismatch: plaintext", "integrity_failed"),
            ("unknown backup source mysql", "source_failed"),
            ("something else at /srv/x", "failed"),
        ] {
            assert_eq!(error_category(raw), code, "{raw}");
        }
    }

    #[test]
    fn reads_of_secrets_and_terminals_are_not_activity() {
        let all = families();
        for family in [
            "secret", "terminal", "audit", "auth", "member", "cluster", "server",
        ] {
            assert!(!all.contains(&family), "{family}");
        }
        assert!(EXCLUDED.contains(&"variable.reveal"));
        assert_eq!(
            ActivityKind::of("variable.reveal"),
            Some(ActivityKind::Config)
        );
        assert_eq!(ActivityKind::of("terminal.open"), None);
        assert_eq!(ActivityKind::of("secret.read"), None);
    }

    #[test]
    fn every_family_has_one_kind() {
        let all = families();
        let mut unique = all.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(all.len(), unique.len());
        assert_eq!(
            ActivityKind::of("certificate.issue"),
            Some(ActivityKind::Domains)
        );
        assert_eq!(ActivityKind::of("pod.restart"), Some(ActivityKind::Deploys));
        assert_eq!(
            ActivityKind::of("notification_rules.update"),
            Some(ActivityKind::Config)
        );
        assert_eq!(
            ActivityKind::of("restore.succeeded"),
            Some(ActivityKind::Backups)
        );
    }
}
