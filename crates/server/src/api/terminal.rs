//! Terminals: a shell in a container (`terminal:open`) and on a server's
//! host (`host_shell:open` + instance admin, re-authentication, per-instance
//! switch), session history and recordings, operations settings.

use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode, header};
use kubeify_core::authz::{InstancePermission, Permission, Target};
use kubeify_core::{Error as CoreError, ErrorCode, OrgId, ResourceId, ServerId};
use kubeify_db::ops as db;
use kubeify_proto::agent::v1 as pb;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::logs::check_origin;
use super::resources::{load_authorized, resource_target};
use crate::actor::Caller;
use crate::agents::commands::{AgentCommand, CommandOutput, DispatchOptions};
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::auth::live::{Need, StreamAuth};
use crate::auth::login::Reauth;
use crate::auth::session::{MaybeSession, SessionCaller};
use crate::deploy::ops::resource_audit;
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, Problem};
use crate::ops::terminal::{self as term, Bridge, MAX_SESSIONS_PER_USER};
use crate::state::AppState;

/// How long a host-shell ticket is valid.
pub const TICKET_TTL: Duration = Duration::from_secs(60);

/// Terminal size and command.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TerminalQuery {
    /// Container (default: the first running replica).
    #[serde(default)]
    pub container: Option<String>,
    /// Columns (default 80).
    #[serde(default)]
    pub cols: Option<u32>,
    /// Rows (default 24).
    #[serde(default)]
    pub rows: Option<u32>,
    /// Shell to run, an absolute path such as `/bin/bash` (default: bash
    /// when the image has it, else sh).
    #[serde(default)]
    pub shell: Option<String>,
}

fn unavailable(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, msg)
}

async fn limit_sessions(state: &AppState, caller: &Caller) -> Result<(), ApiError> {
    let Some(user) = caller.user_id() else {
        return Ok(());
    };
    if db::open_sessions_of(&state.pool, user.as_uuid()).await? >= MAX_SESSIONS_PER_USER {
        return Err(ApiError::from(CoreError::RateLimited {
            retry_after_secs: Some(30),
        }));
    }
    Ok(())
}

/// The authoritative limit check, in the transaction that inserts the
/// session: concurrent opens of one user are serialized, so they cannot
/// all pass the count.
async fn limit_sessions_locked(
    conn: &mut sqlx::PgConnection,
    caller: &Caller,
) -> Result<(), ApiError> {
    let Some(user) = caller.user_id() else {
        return Ok(());
    };
    db::lock_user_sessions(&mut *conn, user.as_uuid()).await?;
    if db::open_sessions_of(&mut *conn, user.as_uuid()).await? >= MAX_SESSIONS_PER_USER {
        return Err(ApiError::from(CoreError::RateLimited {
            retry_after_secs: Some(30),
        }));
    }
    Ok(())
}

async fn first_running(
    state: &AppState,
    server: ServerId,
    resource: ResourceId,
) -> Result<String, ApiError> {
    let hub = state.agents.as_ref().ok_or_else(|| {
        unavailable("Server connections are off. Ask a Kubeify admin to turn them on.")
    })?;
    let out = hub
        .run(
            server,
            &AgentCommand::DockerResourceStatus(Box::new(pb::DockerResourceStatus {
                resource_ids: vec![resource.to_string()],
                include_usage: false,
                all_roles: false,
            })),
            &DispatchOptions {
                deliver_within: Duration::from_secs(10),
                timeout: Some(Duration::from_secs(20)),
                idempotency_key: None,
                requested_by: "terminal".into(),
            },
        )
        .await
        .map_err(|e| {
            unavailable(format!(
                "The server didn’t respond. Check its connection. Details: {e}"
            ))
        })?;
    match out.output {
        Some(CommandOutput::DockerResourceStatus(r)) => r
            .containers
            .iter()
            .find(|c| c.state == "running")
            .map(|c| c.name.clone())
            .ok_or_else(|| {
                ApiError::from(CoreError::Conflict(
                    "Start a copy before opening a terminal.".into(),
                ))
            }),
        _ => Err(unavailable(out.error_message.unwrap_or_else(|| {
            "The server didn’t respond. Check its connection.".into()
        }))),
    }
}

fn shell_command(shell: Option<&str>) -> Result<Vec<String>, ApiError> {
    match shell {
        None | Some("") => Ok(Vec::new()),
        Some(s)
            if s.starts_with('/')
                && s.len() <= 128
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.')
                }) =>
        {
            Ok(vec![s.to_owned()])
        }
        Some(_) => Err(ApiError::invalid_field(
            "shell",
            "shell_invalid",
            "Enter a full path, such as /bin/bash.",
        )),
    }
}

/// Opens a terminal in a container of a resource over WebSocket
/// (`terminal:open`). Binary frames carry keystrokes (client → server) and
/// terminal output (server → client); text frames carry JSON control
/// messages (`TerminalClientMessage`: `resize`, `input`, `close`) and events
/// (`TerminalServerMessage`: `opened`, `closed`, `error`). Every session is
/// audited (`terminal.open` / `terminal.close` with duration and bytes);
/// it closes after 15 minutes without input or 8 hours in total. At most
/// five sessions per user.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/terminal", tag = "operations", operation_id = "openTerminal",
    params(("resource_id" = Uuid, Path, description = "Resource ID"), TerminalQuery),
    responses(
        (status = 101, description = "Switching to WebSocket (see the operation description for the protocol)."),
        (status = 403, description = "Cross-origin handshake or missing terminal:open.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such resource (or no access).", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "No running container.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many open sessions.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn open_terminal(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<TerminalQuery>,
    headers: HeaderMap,
    MaybeSession(session): MaybeSession,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers, session.is_some())?;
    let ws = ws.map_err(|r| ApiError::http(r.status(), Some(r.body_text())))?;
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::TerminalOpen,
    )
    .await?;
    if r.server_id.is_none()
        && let Some(t) = crate::k8s::deploy::target(&state, r.environment_id).await?
    {
        let command = shell_command(q.shell.as_deref())?;
        limit_sessions(&state, &caller).await?;
        return crate::k8s::terminal::open(
            &state,
            &caller,
            &r,
            t,
            crate::k8s::terminal::Request {
                pod: q.container.filter(|c| !c.is_empty()),
                command,
                cols: q.cols.unwrap_or(80),
                rows: q.rows.unwrap_or(24),
                session: session.as_ref().map(|s| s.id.as_uuid()),
            },
            ws,
        )
        .await;
    }
    let server = r.server_id.ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "Choose a server for this resource first.".into(),
        ))
    })?;
    let command = shell_command(q.shell.as_deref())?;
    limit_sessions(&state, &caller).await?;
    let container = match q.container.filter(|c| !c.is_empty()) {
        Some(c) if c.len() <= 128 => c,
        Some(_) => {
            return Err(ApiError::invalid_field(
                "container",
                "invalid",
                "Enter the Docker container name.",
            ));
        }
        None => first_running(&state, server, r.id).await?,
    };
    let settings = db::settings(&state.pool).await?;
    let id = Uuid::now_v7();
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    limit_sessions_locked(m.conn(), &caller).await?;
    db::insert_terminal_session(
        m.conn(),
        &db::NewTerminalSession {
            id,
            kind: "container",
            org_id: Some(r.org_id.as_uuid()),
            project_id: Some(r.project_id.as_uuid()),
            environment_id: Some(r.environment_id.as_uuid()),
            resource_id: Some(r.id.as_uuid()),
            server_id: server.as_uuid(),
            container: Some(&container),
            command: &command,
            user_id: caller.user_id().map(|u| u.as_uuid()),
            user_label: &caller.label,
            ip: caller.meta.ip,
            user_agent: caller.meta.user_agent.as_deref(),
            state: "open",
            ticket_hash: None,
            ticket_expires_at: None,
            session_id: session.as_ref().map(|s| s.id.as_uuid()),
            recorded: settings.terminal_recording,
        },
    )
    .await?;
    let target = resource_audit(&r);
    m.commit(
        AuditEntry::new("terminal.open", target.clone()).metadata(json!({
            "session_id": id,
            "server_id": server,
            "container": container,
            "command": command,
            "recorded": settings.terminal_recording,
        })),
    )
    .await?;
    let bridge = Bridge {
        state: state.clone(),
        caller: caller.clone(),
        session_id: id,
        server,
        open: pb::OpenChannel {
            kind: pb::open_channel::Kind::Exec.into(),
            container: container.clone(),
            resource_id: r.id.to_string(),
            command,
            cols: q.cols.unwrap_or(80).clamp(20, 1000),
            rows: q.rows.unwrap_or(24).clamp(5, 1000),
            idle_timeout_seconds: 0,
            max_output_rate: 0,
        },
        target,
        record: settings.terminal_recording,
        org: Some(r.org_id),
        title: format!("{} / {container}", r.slug),
        preopened: None,
        auth: StreamAuth::new(
            &caller,
            session.as_ref().map(|s| s.id),
            Need::Permission(Permission::TerminalOpen, resource_target(&r)),
        ),
    };
    Ok(ws.on_upgrade(move |socket| term::run(socket, bridge)))
}

/// Whether the actor may open host shells: an instance admin (server
/// pool) who also holds `host_shell:open` at org scope somewhere.
pub fn authorize_host_shell(caller: &Caller) -> Result<(), ApiError> {
    caller.authorize_instance(InstancePermission::Servers)?;
    if crate::auth::live::host_shell_allowed(&caller.actor) {
        Ok(())
    } else {
        Err(ApiError::from(CoreError::from(
            kubeify_core::authz::Denied {
                permission: Permission::HostShellOpen.as_str(),
                reason: kubeify_core::authz::DenyReason::NotGranted,
            },
        )))
    }
}

/// A single-use ticket for opening a host shell.
#[derive(Debug, Serialize, ToSchema)]
pub struct HostShellTicket {
    /// Pass as `ticket` to the WebSocket within a minute.
    pub ticket: String,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// The terminal session it opens.
    pub session_id: Uuid,
}

fn ticket_hash(t: &str) -> Vec<u8> {
    Sha256::digest(t.as_bytes()).to_vec()
}

/// Issues a host-shell ticket (browser sessions only): requires instance
/// admin with `host_shell:open`, host shells enabled for the instance, and
/// re-authentication (current password, authenticator code or passkey —
/// or a sign-in within the last 10 minutes). The ticket is single-use,
/// valid for one minute, and bound to this browser session.
#[utoipa::path(
    post, path = "/api/v1/servers/{server_id}/host-shell/tickets", tag = "operations", operation_id = "createHostShellTicket",
    params(("server_id" = Uuid, Path, description = "Server ID")),
    request_body = Reauth,
    responses(
        (status = 201, description = "Ticket.", body = HostShellTicket),
        (status = 403, description = "Not allowed, host shells disabled, or re-authentication failed / required (`reason`).", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such server.", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many open sessions.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn create_host_shell_ticket(
    State(state): State<AppState>,
    sc: SessionCaller,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiJson(proof): ApiJson<Reauth>,
) -> Result<(StatusCode, Json<HostShellTicket>), ApiError> {
    let caller = &sc.caller;
    authorize_host_shell(caller)?;
    let id = ServerId::from_uuid(server_id);
    let server = kubeify_db::servers::get_server(&state.pool, id)
        .await?
        .filter(|s| s.removed_at.is_none())
        .ok_or_else(|| {
            ApiError::from(CoreError::NotFound {
                kind: "server",
                id: id.to_string(),
            })
        })?;
    let settings = db::settings(&state.pool).await?;
    if !settings.host_shell_enabled {
        return Err(ApiError::new(
            ErrorCode::PermissionDenied,
            "Server terminals are off. Ask a Kubeify admin to enable them in Kubeify settings.",
        ));
    }
    let user = kubeify_db::tenancy::get_user(&state.pool, sc.session.user_id)
        .await?
        .ok_or_else(|| ApiError::from(CoreError::Unauthenticated))?;
    crate::auth::login::reauthenticate(&state, &user, &sc.session, &proof, &caller.meta).await?;
    limit_sessions(&state, caller).await?;
    let raw = crate::auth::tokens::random::<32>()?;
    let ticket = format!(
        "kbh_{}",
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            raw.as_ref()
        )
    );
    let expires_at = OffsetDateTime::now_utc() + TICKET_TTL;
    let session_id = Uuid::now_v7();
    let mut m = Mutation::begin(&state.pool, caller).await?;
    limit_sessions_locked(m.conn(), caller).await?;
    db::insert_terminal_session(
        m.conn(),
        &db::NewTerminalSession {
            id: session_id,
            kind: "host_shell",
            org_id: None,
            project_id: None,
            environment_id: None,
            resource_id: None,
            server_id: id.as_uuid(),
            container: None,
            command: &[],
            user_id: caller.user_id().map(|u| u.as_uuid()),
            user_label: &caller.label,
            ip: caller.meta.ip,
            user_agent: caller.meta.user_agent.as_deref(),
            state: "pending",
            ticket_hash: Some(&ticket_hash(&ticket)),
            ticket_expires_at: Some(expires_at),
            session_id: Some(sc.session.id.as_uuid()),
            recorded: false,
        },
    )
    .await?;
    m.commit(
        AuditEntry::new(
            "host_shell.ticket",
            AuditTarget::instance("server", Some(id.to_string()), server.name.clone()),
        )
        .metadata(json!({"session_id": session_id})),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(HostShellTicket {
            ticket,
            expires_at,
            session_id,
        }),
    ))
}

/// Host-shell WebSocket parameters.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HostShellQuery {
    /// Ticket from `POST /servers/{id}/host-shell/tickets`.
    pub ticket: String,
    /// Columns (default 80).
    #[serde(default)]
    pub cols: Option<u32>,
    /// Rows (default 24).
    #[serde(default)]
    pub rows: Option<u32>,
}

/// Opens a root login shell on a server's host over WebSocket, with a
/// ticket issued to this browser session (same protocol as the container
/// terminal). Audited like container terminals (instance-level entries).
#[utoipa::path(
    get, path = "/api/v1/servers/{server_id}/host-shell", tag = "operations", operation_id = "openHostShell",
    params(("server_id" = Uuid, Path, description = "Server ID"), HostShellQuery),
    responses(
        (status = 101, description = "Switching to WebSocket (same protocol as the container terminal)."),
        (status = 403, description = "Cross-origin handshake, invalid/expired ticket, or not allowed.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn open_host_shell(
    State(state): State<AppState>,
    sc: SessionCaller,
    ApiPath(server_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<HostShellQuery>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers, true)?;
    let ws = ws.map_err(|r| ApiError::http(r.status(), Some(r.body_text())))?;
    let caller = sc.caller.clone();
    authorize_host_shell(&caller)?;
    let settings = db::settings(&state.pool).await?;
    if !settings.host_shell_enabled {
        return Err(ApiError::new(
            ErrorCode::PermissionDenied,
            "Server terminals are off. Ask a Kubeify admin to enable them in Kubeify settings.",
        ));
    }
    let denied = || {
        ApiError::new(
            ErrorCode::PermissionDenied,
            "This terminal link is invalid, used or expired. Open a new terminal.",
        )
    };
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let s = db::redeem_ticket(
        &mut conn,
        &ticket_hash(&q.ticket),
        settings.terminal_recording,
    )
    .await?
    .ok_or_else(denied)?;
    drop(conn);
    let ok = s.kind == "host_shell"
        && s.server_id == server_id
        && s.user_id == caller.user_id().map(|u| u.as_uuid())
        && s.session_id == Some(sc.session.id.as_uuid());
    if !ok {
        let _ = db::close_terminal_session(
            &state.pool,
            s.id,
            0,
            0,
            None,
            "Another session already used this terminal link. Open a new terminal.",
            None,
        )
        .await;
        return Err(denied());
    }
    let server = ServerId::from_uuid(server_id);
    let name = kubeify_db::servers::get_server(&state.pool, server)
        .await?
        .map(|s| s.name)
        .unwrap_or_default();
    let target = AuditTarget::instance("server", Some(server.to_string()), name.clone());
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(
            AuditEntry::new("terminal.open", target.clone()).metadata(json!({
                "session_id": s.id,
                "server_id": server,
                "kind": "host_shell",
                "recorded": s.recorded,
            })),
        )
        .await?;
    let bridge = Bridge {
        state: state.clone(),
        caller,
        session_id: s.id,
        server,
        open: pb::OpenChannel {
            kind: pb::open_channel::Kind::HostShell.into(),
            cols: q.cols.unwrap_or(80).clamp(20, 1000),
            rows: q.rows.unwrap_or(24).clamp(5, 1000),
            ..Default::default()
        },
        target,
        record: s.recorded,
        org: None,
        title: format!("Server terminal on {name}"),
        preopened: None,
        auth: StreamAuth::new(&sc.caller, Some(sc.session.id), Need::HostShell),
    };
    Ok(ws.on_upgrade(move |socket| term::run(socket, bridge)))
}

/// A terminal session.
#[derive(Debug, Serialize, ToSchema)]
pub struct TerminalSessionView {
    /// ID.
    pub id: Uuid,
    /// `container` or `host_shell`.
    pub kind: String,
    /// Resource (container terminals).
    pub resource_id: Option<Uuid>,
    /// Server.
    pub server_id: Uuid,
    /// Container.
    pub container: Option<String>,
    /// Who.
    pub user_id: Option<Uuid>,
    /// Who (email at the time).
    pub user_label: String,
    /// Client address.
    pub ip: Option<String>,
    /// `open` or `closed`.
    pub state: String,
    /// Opened.
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Closed.
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended_at: Option<OffsetDateTime>,
    /// Duration in seconds (so far, while open).
    pub duration_seconds: i64,
    /// Bytes typed.
    pub bytes_in: i64,
    /// Bytes of output.
    pub bytes_out: i64,
    /// Exit status.
    pub exit_code: Option<i64>,
    /// Why it closed.
    pub close_reason: Option<String>,
    /// A recording is available.
    pub recorded: bool,
}

impl From<db::TerminalSession> for TerminalSessionView {
    fn from(s: db::TerminalSession) -> Self {
        let end = s.ended_at.unwrap_or_else(OffsetDateTime::now_utc);
        Self {
            duration_seconds: s.started_at.map_or(0, |a| (end - a).whole_seconds().max(0)),
            id: s.id,
            kind: s.kind,
            resource_id: s.resource_id,
            server_id: s.server_id,
            container: s.container,
            user_id: s.user_id,
            user_label: s.user_label,
            ip: s.ip,
            state: s.state,
            started_at: s.started_at,
            ended_at: s.ended_at,
            bytes_in: s.bytes_in,
            bytes_out: s.bytes_out,
            exit_code: s.exit_code,
            close_reason: s.close_reason,
            recorded: s.recorded,
        }
    }
}

/// Session list filters.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SessionQuery {
    /// Only sessions in this resource.
    #[serde(default)]
    pub resource_id: Option<Uuid>,
    /// Sessions created before this time (RFC 3339; paging).
    #[serde(default)]
    pub before: Option<String>,
    /// Page size (1–200, default 50).
    #[serde(default)]
    pub limit: Option<i64>,
}

/// Terminal sessions.
#[derive(Debug, Serialize, ToSchema)]
pub struct TerminalSessions {
    /// Newest first.
    pub items: Vec<TerminalSessionView>,
}

fn before_param(q: &SessionQuery) -> Result<Option<OffsetDateTime>, ApiError> {
    q.before
        .as_deref()
        .map(|b| {
            OffsetDateTime::parse(b, &time::format_description::well_known::Rfc3339).map_err(|_| {
                ApiError::invalid_field(
                    "before",
                    "invalid_time",
                    "Enter a date and time with a time zone, such as 2026-01-01T12:00:00Z.",
                )
            })
        })
        .transpose()
}

/// Container terminal sessions of an org (`audit:read`).
#[utoipa::path(
    get, path = "/api/v1/orgs/{org_id}/terminal-sessions", tag = "operations", operation_id = "listTerminalSessions",
    params(("org_id" = Uuid, Path, description = "Org ID"), SessionQuery),
    responses(
        (status = 200, description = "Sessions.", body = TerminalSessions),
        (status = 403, description = "Missing audit:read.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_terminal_sessions(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(org_id): ApiPath<Uuid>,
    ApiQuery(q): ApiQuery<SessionQuery>,
) -> Result<Json<TerminalSessions>, ApiError> {
    let org = OrgId::from_uuid(org_id);
    caller.authorize(Permission::AuditRead, &Target::Org { org_id: org })?;
    let rows = db::list_terminal_sessions(
        &state.pool,
        Some(org_id),
        q.resource_id,
        before_param(&q)?,
        q.limit.unwrap_or(50).clamp(1, 200),
    )
    .await?;
    Ok(Json(TerminalSessions {
        items: rows.into_iter().map(TerminalSessionView::from).collect(),
    }))
}

/// Host-shell sessions (`instance:audit`).
#[utoipa::path(
    get, path = "/api/v1/instance/terminal-sessions", tag = "operations", operation_id = "listHostShellSessions",
    params(SessionQuery),
    responses(
        (status = 200, description = "Sessions.", body = TerminalSessions),
        (status = 403, description = "Missing instance:audit.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn list_host_shell_sessions(
    State(state): State<AppState>,
    caller: Caller,
    ApiQuery(q): ApiQuery<SessionQuery>,
) -> Result<Json<TerminalSessions>, ApiError> {
    caller.authorize_instance(InstancePermission::Audit)?;
    let rows = db::list_terminal_sessions(
        &state.pool,
        None,
        None,
        before_param(&q)?,
        q.limit.unwrap_or(50).clamp(1, 200),
    )
    .await?;
    Ok(Json(TerminalSessions {
        items: rows.into_iter().map(TerminalSessionView::from).collect(),
    }))
}

/// A session's recording as asciicast v2 (`audit:read` in its org;
/// `instance:audit` for host shells). Reading it is audited.
#[utoipa::path(
    get, path = "/api/v1/terminal-sessions/{session_id}/recording", tag = "operations", operation_id = "getTerminalRecording",
    params(("session_id" = Uuid, Path, description = "Session ID")),
    responses(
        (status = 200, description = "asciicast v2 (newline-delimited JSON).", content_type = "application/x-asciicast", body = String),
        (status = 404, description = "No such session, no recording, or no access.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_recording(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(session_id): ApiPath<Uuid>,
) -> Result<Response, ApiError> {
    let missing = || {
        ApiError::from(CoreError::NotFound {
            kind: "recording",
            id: session_id.to_string(),
        })
    };
    let s = db::get_terminal_session(&state.pool, session_id)
        .await?
        .ok_or_else(missing)?;
    let target = match s.org_id {
        Some(o) => {
            let org = OrgId::from_uuid(o);
            caller
                .authorize(Permission::AuditRead, &Target::Org { org_id: org })
                .map_err(|_| missing())?;
            AuditTarget::org(
                org,
                "terminal_session",
                s.id,
                s.container.clone().unwrap_or_default(),
            )
        }
        None => {
            caller
                .authorize_instance(InstancePermission::Audit)
                .map_err(|_| missing())?;
            AuditTarget::instance(
                "terminal_session",
                Some(s.id.to_string()),
                s.server_id.to_string(),
            )
        }
    };
    if !s.recorded {
        return Err(missing());
    }
    Mutation::begin(&state.pool, &caller)
        .await?
        .commit(AuditEntry::new("terminal.recording_read", target))
        .await?;
    let text = term::recording(&state, &s).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-asciicast"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        text,
    )
        .into_response())
}

/// Instance operations settings.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OperationsSettings {
    /// Host shells may be opened (instance admins with `host_shell:open`).
    pub host_shell_enabled: bool,
    /// Record terminal sessions (off by default; encrypted).
    pub terminal_recording: bool,
    /// Days recordings are kept (1–3650).
    pub terminal_recording_retention_days: i32,
    /// Days container logs are kept (1–90).
    pub log_retention_days: i32,
    /// Default size cap of a resource's stored logs in bytes (1 MiB–1 TiB).
    pub log_max_bytes_per_resource: i64,
}

impl From<db::OpsSettings> for OperationsSettings {
    fn from(s: db::OpsSettings) -> Self {
        Self {
            host_shell_enabled: s.host_shell_enabled,
            terminal_recording: s.terminal_recording,
            terminal_recording_retention_days: s.terminal_recording_retention_days,
            log_retention_days: s.log_retention_days,
            log_max_bytes_per_resource: s.log_max_bytes_per_resource,
        }
    }
}

/// Operations settings (instance admins: `instance:settings`).
#[utoipa::path(
    get, path = "/api/v1/instance/operations", tag = "operations", operation_id = "getOperationsSettings",
    responses(
        (status = 200, description = "Settings.", body = OperationsSettings),
        (status = 403, description = "Missing instance:settings.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_operations_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<OperationsSettings>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    Ok(Json(db::settings(&state.pool).await?.into()))
}

/// Changes the operations settings (`instance:settings`; audited).
#[utoipa::path(
    put, path = "/api/v1/instance/operations", tag = "operations", operation_id = "setOperationsSettings",
    request_body = OperationsSettings,
    responses(
        (status = 200, description = "Updated.", body = OperationsSettings),
        (status = 403, description = "Missing instance:settings.", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Out of range.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn set_operations_settings(
    State(state): State<AppState>,
    caller: Caller,
    ApiJson(req): ApiJson<OperationsSettings>,
) -> Result<Json<OperationsSettings>, ApiError> {
    caller.authorize_instance(InstancePermission::Settings)?;
    let mut fields = super::common::Fields::default();
    if !(1..=3650).contains(&req.terminal_recording_retention_days) {
        fields.push(
            "terminal_recording_retention_days",
            "out_of_range",
            "Enter a number from 1 to 3650.",
        );
    }
    if !(1..=90).contains(&req.log_retention_days) {
        fields.push(
            "log_retention_days",
            "out_of_range",
            "Enter a number from 1 to 90.",
        );
    }
    if !(1_048_576..=1_099_511_627_776).contains(&req.log_max_bytes_per_resource) {
        fields.push(
            "log_max_bytes_per_resource",
            "out_of_range",
            "Choose a size from 1 MiB to 1 TiB.",
        );
    }
    fields.finish()?;
    let before: OperationsSettings = db::settings(&state.pool).await?.into();
    let new = db::OpsSettings {
        host_shell_enabled: req.host_shell_enabled,
        terminal_recording: req.terminal_recording,
        terminal_recording_retention_days: req.terminal_recording_retention_days,
        log_retention_days: req.log_retention_days,
        log_max_bytes_per_resource: req.log_max_bytes_per_resource,
    };
    let mut m = Mutation::begin(&state.pool, &caller).await?;
    db::set_settings(m.conn(), &new, caller.user_id().map(|u| u.as_uuid())).await?;
    m.commit(
        AuditEntry::new(
            "instance.operations_settings",
            AuditTarget::instance("instance_settings", None, "operations"),
        )
        .diff(Some(&before), Some(&req)),
    )
    .await?;
    Ok(Json(db::settings(&state.pool).await?.into()))
}
