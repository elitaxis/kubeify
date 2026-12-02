//! Audit log storage (append-only; see the `audit_log` migration).
//!
//! Writing goes through `kubeify-server`'s audit helpers, which fill in the
//! actor, request metadata and redacted diffs; this module only stores and
//! queries rows. Rows can't be updated or deleted except by
//! [`purge_older_than`] (enforced by a trigger).

use std::net::IpAddr;

use kubeify_core::{ApiTokenId, AuditEventId, EnvironmentId, OrgId, ProjectId, UserId};
use sqlx::PgExecutor;
use time::OffsetDateTime;

use crate::DbError;

/// Kind of actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorType {
    /// A user via a session.
    User,
    /// A user via an API token.
    ApiToken,
    /// Kubeify itself.
    System,
    /// An unauthenticated client (failed sign-ins, setup attempts).
    Anonymous,
}

impl ActorType {
    /// Database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ApiToken => "api_token",
            Self::System => "system",
            Self::Anonymous => "anonymous",
        }
    }

    fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "user" => Ok(Self::User),
            "api_token" => Ok(Self::ApiToken),
            "system" => Ok(Self::System),
            "anonymous" => Ok(Self::Anonymous),
            other => Err(DbError::Decode(format!("unexpected actor type '{other}'"))),
        }
    }
}

/// A row to append.
#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    /// Org (None: instance-level).
    pub org_id: Option<OrgId>,
    /// Project, for filtering.
    pub project_id: Option<ProjectId>,
    /// Environment, for filtering.
    pub environment_id: Option<EnvironmentId>,
    /// Actor kind.
    pub actor_type: ActorType,
    /// Acting user.
    pub actor_user_id: Option<UserId>,
    /// Acting token.
    pub actor_token_id: Option<ApiTokenId>,
    /// Actor label snapshot (email).
    pub actor_label: String,
    /// Client IP.
    pub ip: Option<IpAddr>,
    /// Client user agent (truncated).
    pub user_agent: Option<String>,
    /// Request ID.
    pub request_id: Option<String>,
    /// Action (`project.create`).
    pub action: String,
    /// Target type (`project`).
    pub target_type: String,
    /// Target ID.
    pub target_id: Option<String>,
    /// Target label snapshot (name/slug).
    pub target_label: String,
    /// Redacted before/after diff.
    pub changes: Option<serde_json::Value>,
    /// Extra context (redacted).
    pub metadata: serde_json::Value,
}

/// A stored row.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    /// ID (UUIDv7, time-ordered).
    pub id: AuditEventId,
    /// When.
    pub occurred_at: OffsetDateTime,
    /// Org (None: instance-level).
    pub org_id: Option<OrgId>,
    /// Project.
    pub project_id: Option<ProjectId>,
    /// Environment.
    pub environment_id: Option<EnvironmentId>,
    /// Actor kind.
    pub actor_type: ActorType,
    /// Acting user.
    pub actor_user_id: Option<UserId>,
    /// Acting token.
    pub actor_token_id: Option<ApiTokenId>,
    /// Actor label.
    pub actor_label: String,
    /// Client IP.
    pub ip: Option<String>,
    /// User agent.
    pub user_agent: Option<String>,
    /// Request ID.
    pub request_id: Option<String>,
    /// Action.
    pub action: String,
    /// Target type.
    pub target_type: String,
    /// Target ID.
    pub target_id: Option<String>,
    /// Target label.
    pub target_label: String,
    /// Diff.
    pub changes: Option<serde_json::Value>,
    /// Metadata.
    pub metadata: serde_json::Value,
}

fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Appends an event (inside the caller's transaction, so it commits or
/// rolls back with the change it records).
pub async fn insert<'e>(
    e: impl PgExecutor<'e>,
    ev: &NewAuditEvent,
) -> Result<AuditEventId, DbError> {
    let id = AuditEventId::generate();
    sqlx::query!(
        r#"INSERT INTO audit_log (id, org_id, project_id, environment_id, actor_type, actor_user_id,
                                  actor_token_id, actor_label, ip, user_agent, request_id, action,
                                  target_type, target_id, target_label, changes, metadata)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text::inet, $10, $11, $12, $13, $14, $15,
                   $16, $17)"#,
        id as AuditEventId,
        ev.org_id as Option<OrgId>,
        ev.project_id as Option<ProjectId>,
        ev.environment_id as Option<EnvironmentId>,
        ev.actor_type.as_str(),
        ev.actor_user_id as Option<UserId>,
        ev.actor_token_id as Option<ApiTokenId>,
        clip(&ev.actor_label, 320),
        ev.ip.map(|ip| ip.to_canonical().to_string()),
        ev.user_agent.as_deref().map(|ua| clip(ua, 512)),
        ev.request_id.as_deref().map(|r| clip(r, 128)),
        clip(&ev.action, 100),
        clip(&ev.target_type, 50),
        ev.target_id.as_deref().map(|t| clip(t, 200)),
        clip(&ev.target_label, 200),
        ev.changes.as_ref(),
        &ev.metadata,
    )
    .execute(e)
    .await?;
    Ok(id)
}

/// Which log to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLog {
    /// One org's events.
    Org(OrgId),
    /// Instance-level events (no org).
    Instance,
}

/// Filters for [`list`] (all optional, combined with AND).
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Acting user.
    pub actor_user_id: Option<UserId>,
    /// Exact action.
    pub action: Option<String>,
    /// Action prefix (e.g. `project.`).
    pub action_prefix: Option<String>,
    /// Target type.
    pub target_type: Option<String>,
    /// Target ID.
    pub target_id: Option<String>,
    /// Project.
    pub project_id: Option<ProjectId>,
    /// At or after.
    pub since: Option<OffsetDateTime>,
    /// Before.
    pub until: Option<OffsetDateTime>,
}

/// Keyset cursor: the last row of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCursor {
    /// Its time.
    pub occurred_at: OffsetDateTime,
    /// Its ID.
    pub id: AuditEventId,
}

fn like_prefix(prefix: &str) -> String {
    let mut s = String::with_capacity(prefix.len() + 1);
    for c in prefix.chars() {
        if matches!(c, '%' | '_' | '\\') {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('%');
    s
}

/// Lists events, newest first, after `cursor`.
pub async fn list<'e>(
    e: impl PgExecutor<'e>,
    log: AuditLog,
    filter: &AuditFilter,
    cursor: Option<AuditCursor>,
    limit: i64,
) -> Result<Vec<AuditEvent>, DbError> {
    let org = match log {
        AuditLog::Org(id) => Some(id),
        AuditLog::Instance => None,
    };
    let rows = sqlx::query!(
        r#"SELECT id AS "id: AuditEventId", occurred_at, org_id AS "org_id: OrgId",
                  project_id AS "project_id: ProjectId",
                  environment_id AS "environment_id: EnvironmentId", actor_type,
                  actor_user_id AS "actor_user_id: UserId",
                  actor_token_id AS "actor_token_id: ApiTokenId", actor_label,
                  host(ip) AS ip, user_agent, request_id, action, target_type, target_id,
                  target_label, changes, metadata
           FROM audit_log
           WHERE (($1::uuid IS NULL AND org_id IS NULL) OR org_id = $1)
             AND ($2::uuid IS NULL OR actor_user_id = $2)
             AND ($3::text IS NULL OR action = $3)
             AND ($4::text IS NULL OR action LIKE $4)
             AND ($5::text IS NULL OR target_type = $5)
             AND ($6::text IS NULL OR target_id = $6)
             AND ($7::uuid IS NULL OR project_id = $7)
             AND ($8::timestamptz IS NULL OR occurred_at >= $8)
             AND ($9::timestamptz IS NULL OR occurred_at < $9)
             AND ($10::timestamptz IS NULL OR (occurred_at, id) < ($10, $11::uuid))
           ORDER BY occurred_at DESC, id DESC
           LIMIT $12"#,
        org as Option<OrgId>,
        filter.actor_user_id as Option<UserId>,
        filter.action.as_deref(),
        filter.action_prefix.as_deref().map(like_prefix),
        filter.target_type.as_deref(),
        filter.target_id.as_deref(),
        filter.project_id as Option<ProjectId>,
        filter.since,
        filter.until,
        cursor.map(|c| c.occurred_at),
        cursor.map(|c| c.id.as_uuid()),
        limit,
    )
    .fetch_all(e)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(AuditEvent {
            id: r.id,
            occurred_at: r.occurred_at,
            org_id: r.org_id,
            project_id: r.project_id,
            environment_id: r.environment_id,
            actor_type: ActorType::parse(&r.actor_type)?,
            actor_user_id: r.actor_user_id,
            actor_token_id: r.actor_token_id,
            actor_label: r.actor_label,
            ip: r.ip,
            user_agent: r.user_agent,
            request_id: r.request_id,
            action: r.action,
            target_type: r.target_type,
            target_id: r.target_id,
            target_label: r.target_label,
            changes: r.changes,
            metadata: r.metadata,
        });
    }
    Ok(out)
}

/// Deletes up to `max_rows` events older than `cutoff` through the purge
/// function (the only permitted delete path). Returns how many were
/// deleted.
pub async fn purge_older_than<'e>(
    e: impl PgExecutor<'e>,
    cutoff: OffsetDateTime,
    max_rows: i32,
) -> Result<i64, DbError> {
    let n = sqlx::query_scalar!(
        r#"SELECT kubeify_audit_purge($1, $2) AS "n!""#,
        cutoff,
        max_rows
    )
    .fetch_one(e)
    .await?;
    Ok(n)
}
