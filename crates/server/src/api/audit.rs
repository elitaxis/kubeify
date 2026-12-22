//! Audit log: filtered listing (keyset pagination) and streamed export
//! (NDJSON or CSV).

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use bytes::Bytes;
use http::header;
use kubeify_core::authz::{InstancePermission, Permission, Target};
use kubeify_core::{AuditEventId, OrgId, ProjectId, UserId};
use kubeify_db::PgPool;
use kubeify_db::audit::{self, AuditCursor, AuditEvent, AuditFilter, AuditLog};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::common::{Fields, load_org};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::error::{ApiError, ApiPath, ApiQuery, Problem};
use crate::state::AppState;

const EXPORT_PAGE: i64 = 1000;

/// Audit filters.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    /// Acting user.
    pub actor_id: Option<Uuid>,
    /// Action, exact (`project.delete`) or prefix with a trailing `*`
    /// (`project.*`).
    pub action: Option<String>,
    /// Target type (`project`, `membership`, ...).
    pub target_type: Option<String>,
    /// Target ID.
    pub target_id: Option<String>,
    /// Project.
    pub project_id: Option<Uuid>,
    /// At or after (RFC 3339).
    pub since: Option<String>,
    /// Before (RFC 3339).
    pub until: Option<String>,
    /// Page size (1–200, default 50). Listing only.
    pub limit: Option<i64>,
    /// `next_cursor` of the previous page. Listing only.
    pub cursor: Option<String>,
}

fn parse_time(fields: &mut Fields, name: &str, s: Option<&str>) -> Option<OffsetDateTime> {
    let s = s?;
    match OffsetDateTime::parse(s.trim(), &Rfc3339) {
        Ok(t) => Some(t),
        Err(_) => {
            fields.push(
                name,
                "invalid_timestamp",
                "Enter a date and time with a time zone, such as 2026-01-01T12:00:00Z.",
            );
            None
        }
    }
}

fn bounded(fields: &mut Fields, name: &str, s: Option<&String>, max: usize) -> Option<String> {
    let s = s?.trim();
    if s.is_empty() {
        return None;
    }
    if s.len() > max || s.chars().any(char::is_control) {
        fields.push(name, "invalid", format!("Use up to {max} characters."));
        return None;
    }
    Some(s.to_owned())
}

pub(crate) fn encode_cursor(c: AuditCursor) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(
        "{}:{}",
        c.occurred_at.unix_timestamp_nanos(),
        c.id
    ))
}

pub(crate) fn decode_cursor(s: &str) -> Option<AuditCursor> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim())
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (nanos, id) = text.split_once(':')?;
    Some(AuditCursor {
        occurred_at: OffsetDateTime::from_unix_timestamp_nanos(nanos.parse().ok()?).ok()?,
        id: id.parse::<AuditEventId>().ok()?,
    })
}

struct Parsed {
    filter: AuditFilter,
    limit: i64,
    cursor: Option<AuditCursor>,
}

fn parse(q: &AuditQuery) -> Result<Parsed, ApiError> {
    let mut fields = Fields::default();
    let action = bounded(&mut fields, "action", q.action.as_ref(), 100);
    let (action, action_prefix) = match action {
        Some(a) => match a.strip_suffix('*') {
            Some(prefix) => (None, Some(prefix.to_owned())),
            None => (Some(a), None),
        },
        None => (None, None),
    };
    let filter = AuditFilter {
        actor_user_id: q.actor_id.map(UserId::from_uuid),
        action,
        action_prefix,
        target_type: bounded(&mut fields, "target_type", q.target_type.as_ref(), 50),
        target_id: bounded(&mut fields, "target_id", q.target_id.as_ref(), 200),
        project_id: q.project_id.map(ProjectId::from_uuid),
        since: parse_time(&mut fields, "since", q.since.as_deref()),
        until: parse_time(&mut fields, "until", q.until.as_deref()),
    };
    let limit = q.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        fields.push("limit", "out_of_range", "Enter a number from 1 to 200.");
    }
    let cursor = match q.cursor.as_deref() {
        None | Some("") => None,
        Some(c) => {
            let parsed = decode_cursor(c);
            if parsed.is_none() {
                fields.push(
                    "cursor",
                    "invalid_cursor",
                    "This page link isn’t valid. Reload the list.",
                );
            }
            parsed
        }
    };
    fields.finish()?;
    Ok(Parsed {
        filter,
        limit,
        cursor,
    })
}

/// Who performed an audited action.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditActorView {
    /// `user`, `api_token` or `system`.
    #[serde(rename = "type")]
    pub type_: String,
    /// User.
    pub user_id: Option<Uuid>,
    /// API token.
    pub token_id: Option<Uuid>,
    /// Email at the time (`system` for Kubeify itself).
    pub label: String,
}

/// What an audited action was performed on.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditTargetView {
    /// Type.
    #[serde(rename = "type")]
    pub type_: String,
    /// ID.
    pub id: Option<String>,
    /// Label at the time.
    pub label: String,
}

/// An audit log entry.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = AuditEvent)]
pub struct AuditEventView {
    /// ID.
    pub id: Uuid,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    /// Org (null for instance-level events).
    pub org_id: Option<Uuid>,
    /// Project.
    pub project_id: Option<Uuid>,
    /// Environment.
    pub environment_id: Option<Uuid>,
    /// Actor.
    pub actor: AuditActorView,
    /// Client IP.
    pub ip: Option<String>,
    /// Client user agent.
    pub user_agent: Option<String>,
    /// Request ID.
    pub request_id: Option<String>,
    /// Action (`project.delete`).
    pub action: String,
    /// Target.
    pub target: AuditTargetView,
    /// Changed fields: `{"field": {"before": ..., "after": ...}}`; secrets
    /// redacted.
    #[schema(value_type = Option<Object>)]
    pub changes: Option<serde_json::Value>,
    /// Extra context (secrets redacted).
    #[schema(value_type = Object)]
    pub metadata: serde_json::Value,
}

impl From<AuditEvent> for AuditEventView {
    fn from(e: AuditEvent) -> Self {
        Self {
            id: e.id.as_uuid(),
            occurred_at: e.occurred_at,
            org_id: e.org_id.map(|o| o.as_uuid()),
            project_id: e.project_id.map(|p| p.as_uuid()),
            environment_id: e.environment_id.map(|v| v.as_uuid()),
            actor: AuditActorView {
                type_: e.actor_type.as_str().to_owned(),
                user_id: e.actor_user_id.map(|u| u.as_uuid()),
                token_id: e.actor_token_id.map(|t| t.as_uuid()),
                label: e.actor_label,
            },
            ip: e.ip,
            user_agent: e.user_agent,
            request_id: e.request_id,
            action: e.action,
            target: AuditTargetView {
                type_: e.target_type,
                id: e.target_id,
                label: e.target_label,
            },
            changes: e.changes,
            metadata: e.metadata,
        }
    }
}

/// A page of audit events.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditPage {
    /// Events, newest first.
    pub items: Vec<AuditEventView>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<String>,
}

async fn list_page(pool: &PgPool, log: AuditLog, q: &AuditQuery) -> Result<AuditPage, ApiError> {
    let p = parse(q)?;
    let rows = audit::list(pool, log, &p.filter, p.cursor, p.limit + 1).await?;
    let more = rows.len() > usize::try_from(p.limit).unwrap_or(usize::MAX);
    let mut items: Vec<AuditEvent> = rows;
    items.truncate(usize::try_from(p.limit).unwrap_or(usize::MAX));
    let next_cursor = more.then(|| items.last()).flatten().map(|e| {
        encode_cursor(AuditCursor {
            occurred_at: e.occurred_at,
            id: e.id,
        })
    });
    Ok(AuditPage {
        items: items.into_iter().map(Into::into).collect(),
        next_cursor,
    })
}

/// Lists an org's audit events, newest first (`audit:read`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/audit", tag = "audit", operation_id = "listOrgAudit",
    params(("org_id" = Uuid, Path, description = "Org ID"), AuditQuery),
    responses(
        (status = 200, description = "A page of events.", body = AuditPage),
        (status = 403, description = "Missing audit:read.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid filter.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_org_audit(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<AuditQuery>,
) -> Result<Json<AuditPage>, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::AuditRead, &Target::Org { org_id: org.id })?;
    Ok(Json(
        list_page(&state.pool, AuditLog::Org(org.id), &q).await?,
    ))
}

/// Lists instance-level audit events (`instance:audit`).
#[utoipa::path(
    get, path = "/api/v1/instance/audit", tag = "audit", operation_id = "listInstanceAudit",
    params(AuditQuery),
    responses(
        (status = 200, description = "A page of events.", body = AuditPage),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid filter.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_instance_audit(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<AuditQuery>,
) -> Result<Json<AuditPage>, ApiError> {
    caller.authorize_instance(InstancePermission::Audit)?;
    Ok(Json(list_page(&state.pool, AuditLog::Instance, &q).await?))
}

/// Export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    /// One JSON object per line (`AuditEvent` schema).
    #[default]
    Ndjson,
    /// Comma-separated values with a header row.
    Csv,
}

/// Export parameters (filters as for listing).
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    /// `ndjson` (default) or `csv`.
    pub format: Option<ExportFormat>,
    /// See listing.
    pub actor_id: Option<Uuid>,
    /// See listing.
    pub action: Option<String>,
    /// See listing.
    pub target_type: Option<String>,
    /// See listing.
    pub target_id: Option<String>,
    /// See listing.
    pub project_id: Option<Uuid>,
    /// See listing.
    pub since: Option<String>,
    /// See listing.
    pub until: Option<String>,
}

impl ExportQuery {
    fn as_list(&self) -> AuditQuery {
        AuditQuery {
            actor_id: self.actor_id,
            action: self.action.clone(),
            target_type: self.target_type.clone(),
            target_id: self.target_id.clone(),
            project_id: self.project_id,
            since: self.since.clone(),
            until: self.until.clone(),
            limit: None,
            cursor: None,
        }
    }
}

const CSV_COLUMNS: &[&str] = &[
    "id",
    "occurred_at",
    "org_id",
    "project_id",
    "environment_id",
    "actor_type",
    "actor_user_id",
    "actor_token_id",
    "actor_label",
    "ip",
    "user_agent",
    "request_id",
    "action",
    "target_type",
    "target_id",
    "target_label",
    "changes",
    "metadata",
];

/// One CSV cell (RFC 4180 quoting; cells that a spreadsheet would treat as
/// a formula are prefixed with `'`).
fn csv_cell(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn csv_row(e: &AuditEvent) -> String {
    let opt = |v: Option<String>| v.unwrap_or_default();
    let cells = [
        e.id.to_string(),
        e.occurred_at.format(&Rfc3339).unwrap_or_default(),
        opt(e.org_id.map(|v| v.to_string())),
        opt(e.project_id.map(|v| v.to_string())),
        opt(e.environment_id.map(|v| v.to_string())),
        e.actor_type.as_str().to_owned(),
        opt(e.actor_user_id.map(|v| v.to_string())),
        opt(e.actor_token_id.map(|v| v.to_string())),
        e.actor_label.clone(),
        opt(e.ip.clone()),
        opt(e.user_agent.clone()),
        opt(e.request_id.clone()),
        e.action.clone(),
        e.target_type.clone(),
        opt(e.target_id.clone()),
        e.target_label.clone(),
        e.changes
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default(),
        e.metadata.to_string(),
    ];
    let mut line = cells
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

struct ExportState {
    pool: PgPool,
    log: AuditLog,
    filter: AuditFilter,
    cursor: Option<AuditCursor>,
    format: ExportFormat,
    header_sent: bool,
    done: bool,
}

fn export_stream(st: ExportState) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> {
    use futures::StreamExt as _;
    // `unfold` panics if polled again after it ended; response layers (the
    // compression layer, for one) may do exactly that, so the stream is
    // fused.
    futures::stream::unfold(st, |mut st| async move {
        if st.done {
            return None;
        }
        let mut chunk = String::new();
        if st.format == ExportFormat::Csv && !st.header_sent {
            chunk.push_str(&CSV_COLUMNS.join(","));
            chunk.push_str("\r\n");
            st.header_sent = true;
        }
        match audit::list(&st.pool, st.log, &st.filter, st.cursor, EXPORT_PAGE).await {
            Ok(rows) => {
                if usize::try_from(EXPORT_PAGE).is_ok_and(|n| rows.len() < n) {
                    st.done = true;
                }
                if let Some(last) = rows.last() {
                    st.cursor = Some(AuditCursor {
                        occurred_at: last.occurred_at,
                        id: last.id,
                    });
                }
                for e in rows {
                    match st.format {
                        ExportFormat::Csv => chunk.push_str(&csv_row(&e)),
                        ExportFormat::Ndjson => {
                            let view = AuditEventView::from(e);
                            chunk.push_str(&serde_json::to_string(&view).unwrap_or_default());
                            chunk.push('\n');
                        }
                    }
                }
                Some((Ok(Bytes::from(chunk)), st))
            }
            Err(e) => {
                tracing::error!(error = %e, "audit export failed mid-stream");
                st.done = true;
                Some((
                    Err(std::io::Error::other(
                        "Kubeify couldn’t export the audit log.",
                    )),
                    st,
                ))
            }
        }
    })
    .fuse()
}

async fn export(
    state: &AppState,
    caller: &Caller,
    log: AuditLog,
    q: &ExportQuery,
) -> Result<Response, ApiError> {
    let parsed = parse(&q.as_list())?;
    let format = q.format.unwrap_or_default();
    // Exporting is itself recorded.
    let target = match log {
        AuditLog::Org(org) => AuditTarget::org(org, "audit_log", org, "audit log"),
        AuditLog::Instance => AuditTarget::instance("audit_log", None, "Kubeify audit log"),
    };
    Mutation::begin(&state.pool, caller)
        .await?
        .commit(AuditEntry::new("audit.export", target).metadata(serde_json::json!({
            "format": match format { ExportFormat::Csv => "csv", ExportFormat::Ndjson => "ndjson" },
            "action": q.action,
            "actor_id": q.actor_id,
            "target_type": q.target_type,
            "since": q.since,
            "until": q.until,
        })))
        .await?;
    let (content_type, ext) = match format {
        ExportFormat::Csv => ("text/csv; charset=utf-8", "csv"),
        ExportFormat::Ndjson => ("application/x-ndjson", "ndjson"),
    };
    let stamp = OffsetDateTime::now_utc().unix_timestamp();
    let body = Body::from_stream(export_stream(ExportState {
        pool: state.pool.clone(),
        log,
        filter: parsed.filter,
        cursor: None,
        format,
        header_sent: false,
        done: false,
    }));
    Ok((
        [
            (header::CONTENT_TYPE, content_type.to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"kubeify-audit-{stamp}.{ext}\""),
            ),
        ],
        body,
    )
        .into_response())
}

/// Streams an org's audit events matching the filters, newest first, as
/// NDJSON or CSV (`audit:read`). The export is itself audited.
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/audit/export", tag = "audit", operation_id = "exportOrgAudit",
    params(("org_id" = Uuid, Path, description = "Org ID"), ExportQuery),
    responses(
        (status = 200, description = "The events.", content(
            (String = "application/x-ndjson"),
            (String = "text/csv"),
        )),
        (status = 403, description = "Missing audit:read.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid filter.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn export_org_audit(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<ExportQuery>,
) -> Result<Response, ApiError> {
    let org = load_org(&state, &caller, OrgId::from_uuid(org_id)).await?;
    caller.authorize(Permission::AuditRead, &Target::Org { org_id: org.id })?;
    export(&state, &caller, AuditLog::Org(org.id), &q).await
}

/// Streams instance-level audit events as NDJSON or CSV (`instance:audit`).
#[utoipa::path(
    get, path = "/api/v1/instance/audit/export", tag = "audit", operation_id = "exportInstanceAudit",
    params(ExportQuery),
    responses(
        (status = 200, description = "The events.", content(
            (String = "application/x-ndjson"),
            (String = "text/csv"),
        )),
        (status = 403, description = "Not an instance admin.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid filter.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn export_instance_audit(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<ExportQuery>,
) -> Result<Response, ApiError> {
    caller.authorize_instance(InstancePermission::Audit)?;
    export(&state, &caller, AuditLog::Instance, &q).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cells_are_quoted_and_formula_guarded() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=HYPERLINK(1)"), "'=HYPERLINK(1)");
        assert_eq!(csv_cell("-1+2"), "'-1+2");
        assert_eq!(csv_cell("line\nbreak"), "\"line\nbreak\"");
    }

    #[test]
    fn cursor_roundtrip() {
        let c = AuditCursor {
            occurred_at: OffsetDateTime::now_utc(),
            id: AuditEventId::generate(),
        };
        assert_eq!(decode_cursor(&encode_cursor(c)), Some(c));
        assert_eq!(decode_cursor("garbage"), None);
    }
}
