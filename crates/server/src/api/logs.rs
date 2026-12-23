//! Container logs of a resource: historical search and the live tail
//! (WebSocket), per-resource log limits.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use http::HeaderMap;
use kubeify_core::authz::Permission;
use kubeify_core::ops::logs::{Level, escape_like};
use kubeify_core::{ErrorCode, ResourceId};
use kubeify_db::ops as db;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::broadcast::error::RecvError;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::resources::{load_authorized, resource_target};
use crate::actor::Caller;
use crate::audit::{AuditEntry, Mutation};
use crate::auth::live::{Need, REVOKED_CLOSE_CODE, StreamAuth, recheck_interval};
use crate::deploy::ops::resource_audit as resource_audit_target;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::http::origin;
use crate::state::AppState;

/// Most lines per page.
pub const MAX_LIMIT: i64 = 1000;
/// Most rows a regex search examines per request (then it returns a cursor
/// to continue).
pub const REGEX_SCAN_LIMIT: usize = 50_000;
/// Longest search pattern.
pub const MAX_PATTERN: usize = 256;

/// One stored line (OpenAPI: `ResourceLogLine`).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = ResourceLogLine)]
pub struct LogLineView {
    /// Sequence (live-tail cursor).
    pub seq: i64,
    /// When the container wrote it.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Container.
    pub container: String,
    /// Replica index.
    pub replica: i32,
    /// Release.
    pub deployment_id: Option<Uuid>,
    /// `replica`, `hook` or `job`.
    pub role: String,
    /// `stdout` or `stderr`.
    pub stream: String,
    /// Level heuristic.
    pub level: Level,
    /// The line (secret values replaced by `[redacted]`).
    pub line: String,
}

impl From<db::StoredLogLine> for LogLineView {
    fn from(l: db::StoredLogLine) -> Self {
        Self {
            seq: l.seq,
            at: l.at,
            container: l.container,
            replica: l.replica,
            deployment_id: l.deployment_id,
            role: l.role,
            stream: if l.stream == 2 { "stderr" } else { "stdout" }.to_owned(),
            level: Level::from_i16(l.level),
            line: l.line,
        }
    }
}

/// A page of lines, newest first (OpenAPI: `ResourceLogPage`).
#[derive(Debug, Serialize, ToSchema)]
#[schema(as = ResourceLogPage)]
pub struct LogPage {
    /// Lines, newest first.
    pub items: Vec<LogLineView>,
    /// Pass as `before` for the next (older) page.
    pub next_before: Option<String>,
    /// Rows examined (regex search).
    pub scanned: u64,
    /// A regex search stopped after examining its limit of rows before
    /// filling the page; continue with `next_before`.
    pub scan_limited: bool,
}

/// Log filters.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LogQuery {
    /// Text to find (case-insensitive substring; a regular expression with
    /// `regex=true`, at most 256 characters).
    #[serde(default)]
    pub q: Option<String>,
    /// Treat `q` as a regular expression (RE2-style syntax, linear time; no
    /// look-around or back-references).
    #[serde(default)]
    pub regex: bool,
    /// `stdout` or `stderr`.
    #[serde(default)]
    pub stream: Option<String>,
    /// Replica index.
    #[serde(default)]
    pub replica: Option<i32>,
    /// Container name.
    #[serde(default)]
    pub container: Option<String>,
    /// Minimum level (`debug`, `info`, `warn`, `error`).
    #[serde(default)]
    pub level: Option<Level>,
    /// Release (deployment ID).
    #[serde(default)]
    pub deployment_id: Option<Uuid>,
    /// From (RFC 3339, inclusive).
    #[serde(default)]
    pub since: Option<String>,
    /// Until (RFC 3339, exclusive).
    #[serde(default)]
    pub until: Option<String>,
    /// Cursor from `next_before`.
    #[serde(default)]
    pub before: Option<String>,
    /// Page size (1–1000, default 200).
    #[serde(default)]
    pub limit: Option<i64>,
}

fn time_param(field: &str, v: Option<&str>) -> Result<Option<OffsetDateTime>, ApiError> {
    v.map(|s| {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).map_err(|_| {
            ApiError::invalid_field(
                field,
                "invalid_time",
                "Enter a date and time with a time zone, such as 2026-01-01T12:00:00Z.",
            )
        })
    })
    .transpose()
}

fn cursor(s: &str) -> Option<(OffsetDateTime, i64)> {
    let (ns, seq) = s.split_once(':')?;
    Some((
        OffsetDateTime::from_unix_timestamp_nanos(ns.parse().ok()?).ok()?,
        seq.parse().ok()?,
    ))
}

fn cursor_of(l: &db::StoredLogLine) -> String {
    format!("{}:{}", l.at.unix_timestamp_nanos(), l.seq)
}

/// A compiled filter (shared by search and the live tail).
#[derive(Debug, Clone, Default)]
pub struct Filter {
    db: db::LogFilter,
    regex: Option<regex::Regex>,
    needle: Option<String>,
}

impl Filter {
    /// Validates and compiles query parameters.
    pub fn new(q: &LogQuery) -> Result<Self, ApiError> {
        let mut f = Self::default();
        f.db.since = time_param("since", q.since.as_deref())?;
        f.db.until = time_param("until", q.until.as_deref())?;
        f.db.stream = match q.stream.as_deref() {
            None | Some("") => None,
            Some("stdout") => Some(1),
            Some("stderr") => Some(2),
            Some(_) => {
                return Err(ApiError::invalid_field(
                    "stream",
                    "invalid_stream",
                    "Choose Output or Errors.",
                ));
            }
        };
        f.db.replica = q.replica;
        f.db.container = q.container.clone().filter(|c| !c.is_empty());
        f.db.min_level = q.level.map(Level::as_i16);
        f.db.deployment_id = q.deployment_id;
        if let Some(text) = q.q.as_deref().filter(|t| !t.is_empty()) {
            if text.chars().count() > MAX_PATTERN {
                return Err(ApiError::invalid_field(
                    "q",
                    "pattern_too_long",
                    "Use up to 256 characters.",
                ));
            }
            if q.regex {
                let re = regex::RegexBuilder::new(text)
                    .case_insensitive(true)
                    .size_limit(1 << 20)
                    .dfa_size_limit(1 << 20)
                    .nest_limit(32)
                    .build()
                    .map_err(|e| {
                        ApiError::invalid_field(
                            "q",
                            "regex_invalid",
                            format!("Check the regular expression. Details: {e}"),
                        )
                    })?;
                f.regex = Some(re);
            } else {
                f.db.like = Some(escape_like(text));
                f.needle = Some(text.to_lowercase());
            }
        }
        Ok(f)
    }

    /// Whether a line passes (live tail; the database applies the same
    /// filters for searches).
    #[must_use]
    pub fn matches(&self, l: &db::StoredLogLine) -> bool {
        let f = &self.db;
        f.stream.is_none_or(|s| s == l.stream)
            && f.replica.is_none_or(|r| r == l.replica)
            && f.container.as_ref().is_none_or(|c| c == &l.container)
            && f.min_level.is_none_or(|m| l.level >= m)
            && f.deployment_id.is_none_or(|d| Some(d) == l.deployment_id)
            && self
                .needle
                .as_ref()
                .is_none_or(|n| l.line.to_lowercase().contains(n))
            && self.regex.as_ref().is_none_or(|r| r.is_match(&l.line))
    }
}

/// Searches a resource's stored logs (`log:read`), newest first. Filters
/// combine; `q` is a case-insensitive substring, or with `regex=true` a
/// regular expression evaluated in linear time over at most 50 000 rows
/// per request (continue with `next_before`). Every query runs with a
/// 10 s statement timeout.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/logs", tag = "operations", operation_id = "searchLogs",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), LogQuery),
    responses(
        (status = 200, description = "Lines, newest first.", body = LogPage),
        (status = 403, description = "Missing log:read.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Invalid filter or pattern.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn search_logs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<LogQuery>,
) -> Result<Json<LogPage>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::LogRead,
    )
    .await?;
    let filter = Filter::new(&q)?;
    let limit = q.limit.unwrap_or(200).clamp(1, MAX_LIMIT);
    let mut before = match q.before.as_deref() {
        Some(c) => Some(cursor(c).ok_or_else(|| {
            ApiError::invalid_field("before", "invalid_cursor", "use next_before")
        })?),
        None => None,
    };
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    sqlx::query("SET LOCAL statement_timeout = '10s'")
        .execute(&mut *tx)
        .await
        .map_err(kubeify_db::DbError::from)?;
    let timed_out = |e: kubeify_db::DbError| -> ApiError {
        if e.to_string().contains("statement timeout") {
            ApiError::new(
                ErrorCode::Timeout,
                "The search took too long. Narrow the time range or add filters.",
            )
        } else {
            e.into()
        }
    };
    let rid = r.id.as_uuid();
    let mut page = LogPage {
        items: Vec::new(),
        next_before: None,
        scanned: 0,
        scan_limited: false,
    };
    if filter.regex.is_none() {
        let rows = db::search_logs(&mut tx, rid, &filter.db, before, limit + 1)
            .await
            .map_err(timed_out)?;
        let more = rows.len() > usize::try_from(limit).unwrap_or(usize::MAX);
        let rows: Vec<_> = rows
            .into_iter()
            .take(usize::try_from(limit).unwrap_or(0))
            .collect();
        page.scanned = rows.len() as u64;
        page.next_before = more.then(|| rows.last().map(cursor_of)).flatten();
        page.items = rows.into_iter().map(LogLineView::from).collect();
    } else {
        let mut scanned = 0_usize;
        'scan: loop {
            let rows = db::search_logs(&mut tx, rid, &filter.db, before, 2000)
                .await
                .map_err(timed_out)?;
            let exhausted = rows.len() < 2000;
            for l in rows {
                scanned += 1;
                before = Some((l.at, l.seq));
                if filter.matches(&l) {
                    page.items.push(LogLineView::from(l));
                    if page.items.len() >= usize::try_from(limit).unwrap_or(0) {
                        page.next_before =
                            before.map(|(a, s)| format!("{}:{s}", a.unix_timestamp_nanos()));
                        break 'scan;
                    }
                }
                if scanned >= REGEX_SCAN_LIMIT {
                    page.scan_limited = true;
                    page.next_before =
                        before.map(|(a, s)| format!("{}:{s}", a.unix_timestamp_nanos()));
                    break 'scan;
                }
            }
            if exhausted {
                break;
            }
        }
        page.scanned = scanned as u64;
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(Json(page))
}

/// Messages on the live-tail stream.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LogStreamMessage {
    /// New lines (oldest first). The first message carries the last
    /// `tail` lines.
    Lines {
        /// Lines.
        lines: Vec<LogLineView>,
    },
    /// The server could not keep up; some lines were skipped (search the
    /// history to fill the gap).
    Gap {
        /// Lines skipped.
        skipped: u64,
    },
}

/// Live-tail options (plus the search filters).
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TailQuery {
    /// Lines of history to start with (0–1000, default 100).
    #[serde(default)]
    pub tail: Option<i64>,
}

/// Live logs of a resource over WebSocket (`log:read`; same-origin rules
/// as the other streams). Lines arrive about a second after the container
/// writes them (the agent ships in batches), scrubbed of secret values,
/// filtered like the search. Messages are `LogStreamMessage` JSON text
/// frames.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/logs/live", tag = "operations", operation_id = "liveLogs",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), TailQuery, LogQuery),
    responses(
        (status = 101, description = "Switching to WebSocket; messages are `LogStreamMessage` JSON text frames."),
        (status = 403, description = "Cross-origin handshake or missing log:read.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
#[allow(clippy::too_many_arguments)]
pub async fn live_logs(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiQuery(t): ApiQuery<TailQuery>,
    ApiQuery(q): ApiQuery<LogQuery>,
    headers: HeaderMap,
    crate::auth::session::MaybeSession(session): crate::auth::session::MaybeSession,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers, session.is_some())?;
    let ws = ws.map_err(|r| ApiError::http(r.status(), Some(r.body_text())))?;
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::LogRead,
    )
    .await?;
    let filter = Filter::new(&q)?;
    let tail = t.tail.unwrap_or(100).clamp(0, MAX_LIMIT);
    let auth = StreamAuth::new(
        &caller,
        session.as_ref().map(|s| s.id),
        Need::Permission(Permission::LogRead, resource_target(&r)),
    );
    Ok(ws.on_upgrade(move |socket| live(socket, state, r.id.as_uuid(), filter, tail, auth)))
}

/// Same-origin check for WebSocket handshakes.
pub fn check_origin(state: &AppState, headers: &HeaderMap, browser: bool) -> Result<(), ApiError> {
    let public = state.config.server.public_base_url.as_deref();
    let allowed = if browser {
        origin::allowed_strict(headers, public, state.auth.insecure_cookies)
    } else {
        origin::allowed(headers, public, state.auth.insecure_cookies)
    };
    if allowed {
        Ok(())
    } else {
        Err(ApiError::new(
            ErrorCode::PermissionDenied,
            "Open the connection from the Kubeify dashboard.",
        ))
    }
}

async fn send(socket: &mut WebSocket, msg: &LogStreamMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(t) => socket.send(Message::Text(t.into())).await.is_ok(),
        Err(_) => false,
    }
}

async fn live(
    mut socket: WebSocket,
    state: AppState,
    resource: Uuid,
    filter: Filter,
    tail: i64,
    mut auth: StreamAuth,
) {
    let _open = state.metrics.websocket();
    let mut events = state.ops.log_events.subscribe();
    let Ok(mut last) = db::max_log_seq(&state.pool, resource).await else {
        return;
    };
    if tail > 0 {
        let rows = match state.pool.acquire().await {
            Ok(mut c) => db::search_logs(&mut c, resource, &filter.db, None, tail * 4)
                .await
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let mut lines: Vec<LogLineView> = rows
            .into_iter()
            .filter(|l| filter.matches(l))
            .take(usize::try_from(tail).unwrap_or(0))
            .map(LogLineView::from)
            .collect();
        lines.reverse();
        if !send(&mut socket, &LogStreamMessage::Lines { lines }).await {
            return;
        }
    }
    let mut poll = tokio::time::interval(Duration::from_secs(2));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping = tokio::time::interval(recheck_interval(&state));
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.reset();
    loop {
        let wake = tokio::select! {
            () = state.shutdown.cancelled() => break,
            m = socket.recv() => match m {
                None | Some(Err(_) | Ok(Message::Close(_))) => return,
                Some(Ok(_)) => false,
            },
            ev = events.recv() => match ev {
                Ok(id) => id == resource,
                Err(RecvError::Lagged(_)) => true,
                Err(RecvError::Closed) => break,
            },
            _ = poll.tick() => true,
            _ = ping.tick() => {
                if let Err(why) = auth.recheck(&state).await {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: REVOKED_CLOSE_CODE,
                            reason: why.into(),
                        })))
                        .await;
                    return;
                }
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return;
                }
                false
            }
        };
        if !wake {
            continue;
        }
        let since = OffsetDateTime::now_utc() - time::Duration::days(2);
        loop {
            let Ok(rows) = db::logs_after_seq(&state.pool, resource, last, since, 1000).await
            else {
                break;
            };
            let n = rows.len();
            if let Some(l) = rows.last() {
                last = last.max(l.seq);
            }
            let lines: Vec<LogLineView> = rows
                .into_iter()
                .filter(|l| filter.matches(l))
                .map(LogLineView::from)
                .collect();
            if !lines.is_empty() && !send(&mut socket, &LogStreamMessage::Lines { lines }).await {
                return;
            }
            if n < 1000 {
                break;
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

/// Log limits of a resource.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LogSettings {
    /// Days to keep (1–90; `null`: the instance default; never longer than
    /// the instance retention).
    #[serde(default)]
    pub retention_days: Option<i32>,
    /// Size cap in bytes (1 MiB–1 TiB; `null`: the instance default).
    #[serde(default)]
    pub max_bytes: Option<i64>,
}

/// Log usage and limits of a resource.
#[derive(Debug, Serialize, ToSchema)]
pub struct LogUsage {
    /// The resource's own limits (`null` = instance default).
    pub settings: LogSettings,
    /// Effective retention.
    pub effective_retention_days: i32,
    /// Effective size cap.
    pub effective_max_bytes: i64,
    /// Bytes stored.
    pub bytes: i64,
    /// Lines stored.
    pub lines: i64,
    /// Lines dropped by the agent (rate limits, buffer overflow).
    pub dropped: i64,
}

async fn usage_view(state: &AppState, resource: Uuid) -> Result<LogUsage, ApiError> {
    let s = db::settings(&state.pool).await?;
    let (retention_days, max_bytes) = db::resource_log_limits(&state.pool, resource).await?;
    let usage = db::log_usage(&state.pool, resource).await?;
    Ok(LogUsage {
        effective_retention_days: retention_days
            .unwrap_or(s.log_retention_days)
            .min(s.log_retention_days),
        effective_max_bytes: max_bytes.unwrap_or(s.log_max_bytes_per_resource),
        settings: LogSettings {
            retention_days,
            max_bytes,
        },
        bytes: usage.iter().map(|u| u.1).sum(),
        lines: usage.iter().map(|u| u.2).sum(),
        dropped: usage.iter().map(|u| u.3).sum(),
    })
}

/// Log usage and limits of a resource (`log:read`).
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/log-settings", tag = "operations", operation_id = "getLogSettings",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Usage and limits.", body = LogUsage),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_log_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<LogUsage>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::LogRead,
    )
    .await?;
    Ok(Json(usage_view(&state, r.id.as_uuid()).await?))
}

/// Sets a resource's log limits (`resource:update`).
#[utoipa::path(
    put, path = "/api/v1/resources/{resource_id}/log-settings", tag = "operations", operation_id = "setLogSettings",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    request_body = LogSettings,
    responses(
        (status = 200, description = "Updated.", body = LogUsage),
        (status = 403, description = "Missing resource:update.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Out of range.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_log_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiJson(req): ApiJson<LogSettings>,
) -> Result<Json<LogUsage>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceUpdate,
    )
    .await?;
    if req.retention_days.is_some_and(|d| !(1..=90).contains(&d)) {
        return Err(ApiError::invalid_field(
            "retention_days",
            "out_of_range",
            "Enter a number from 1 to 90.",
        ));
    }
    if req
        .max_bytes
        .is_some_and(|b| !(1_048_576..=1_099_511_627_776).contains(&b))
    {
        return Err(ApiError::invalid_field(
            "max_bytes",
            "out_of_range",
            "Choose a size from 1 MiB to 1 TiB.",
        ));
    }
    let before = db::resource_log_limits(&state.pool, r.id.as_uuid()).await?;
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_resource_log_limits(m.conn(), r.id.as_uuid(), req.retention_days, req.max_bytes)
        .await?;
    m.commit(
        AuditEntry::new("resource.log_settings", resource_audit_target(&r)).diff(
            Some(&serde_json::json!({"retention_days": before.0, "max_bytes": before.1})),
            Some(&serde_json::json!({"retention_days": req.retention_days, "max_bytes": req.max_bytes})),
        ),
    )
    .await?;
    Ok(Json(usage_view(&state, r.id.as_uuid()).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str, stream: i16, level: Level) -> db::StoredLogLine {
        db::StoredLogLine {
            seq: 1,
            at: OffsetDateTime::now_utc(),
            container: "web-1".into(),
            replica: 0,
            deployment_id: None,
            role: "replica".into(),
            stream,
            level: level.as_i16(),
            line: text.into(),
        }
    }

    #[test]
    fn filters_and_regex_safeguards() {
        let q = LogQuery {
            q: Some("timeout".into()),
            stream: Some("stderr".into()),
            ..Default::default()
        };
        let f = Filter::new(&q).unwrap();
        assert!(f.matches(&line("db TIMEOUT after 5s", 2, Level::Error)));
        assert!(!f.matches(&line("db timeout", 1, Level::Error)));
        assert_eq!(f.db.like.as_deref(), Some("timeout"));

        let re = Filter::new(&LogQuery {
            q: Some(r"status=(4|5)\d\d".into()),
            regex: true,
            level: Some(Level::Warn),
            ..Default::default()
        })
        .unwrap();
        assert!(re.matches(&line("GET / status=503", 1, Level::Error)));
        assert!(!re.matches(&line("GET / status=503", 1, Level::Info)));
        assert!(re.db.like.is_none(), "regex runs in Rust, not SQL");

        // Unsupported constructs and oversized patterns are refused.
        for bad in [
            r"(a)\1",
            r"(?=x)",
            "(((((((((((((((((((((((((((((((((a)))))))))))))))))))))))))))))))))",
        ] {
            assert!(
                Filter::new(&LogQuery {
                    q: Some(bad.into()),
                    regex: true,
                    ..Default::default()
                })
                .is_err(),
                "{bad}"
            );
        }
        assert!(
            Filter::new(&LogQuery {
                q: Some("x".repeat(300)),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            Filter::new(&LogQuery {
                q: Some("a{1000}{1000}".into()),
                regex: true,
                ..Default::default()
            })
            .is_err(),
            "compiled size is bounded"
        );
        assert!(
            Filter::new(&LogQuery {
                stream: Some("both".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            Filter::new(&LogQuery {
                since: Some("yesterday".into()),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn cursors_roundtrip() {
        let l = line("x", 1, Level::Info);
        let c = cursor_of(&l);
        let (at, seq) = cursor(&c).unwrap();
        assert_eq!(seq, l.seq);
        assert_eq!(at.unix_timestamp_nanos(), l.at.unix_timestamp_nanos());
        assert!(cursor("nope").is_none());
    }
}
