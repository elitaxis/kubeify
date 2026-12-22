//! Terminal sessions: the WebSocket bridge, limits, auditing and the
//! optional encrypted session recording (asciicast v2).
//!
//! Every session — container exec or host shell — gets a
//! `terminal_sessions` row (who, when, target, client address, bytes in and
//! out, exit status, why it closed) and `terminal.open` / `terminal.close`
//! audit entries. With recording on (instance setting, off by default) the
//! output (and resizes) are stored as asciicast v2 events, encrypted in
//! chunks with the org's data key (container terminals) or the instance key
//! (host shells), kept for the configured retention and readable with
//! `audit:read` (org) / `instance:audit` (host shells).

use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use kubeify_core::{OrgId, ServerId};
use kubeify_db::ops as db;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::channels::{self, Event, Input};
use crate::actor::Caller;
use crate::audit::{AuditEntry, AuditTarget, Mutation};
use crate::auth::live::{REVOKED_CLOSE_CODE, StreamAuth, recheck_interval};
use crate::secrets::SecretContext;
use crate::state::AppState;
use kubeify_proto::agent::v1 as pb;

/// Concurrent sessions per user (open or with an unused ticket).
pub const MAX_SESSIONS_PER_USER: i64 = 5;
/// A session closes after this long without input.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Longest session.
pub const MAX_SESSION: Duration = Duration::from_secs(8 * 3600);
/// Largest recording per session (later output is not recorded).
pub const MAX_RECORDING_BYTES: usize = 50 * 1024 * 1024;
/// Recording chunk size before encryption.
const RECORDING_CHUNK: usize = 64 * 1024;

/// Encryption context of a recording.
#[must_use]
pub fn recording_context(org: Option<OrgId>, session: Uuid) -> SecretContext {
    match org {
        Some(o) => SecretContext::org(o, "terminal.recording").for_object(session),
        None => SecretContext::instance("terminal.recording").for_object(session),
    }
}

/// Control messages from the browser (text frames). Keystrokes go as
/// binary frames. OpenAPI: `TerminalClientMessage`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[schema(as = TerminalClientMessage)]
pub enum ClientMessage {
    /// The terminal was resized.
    Resize {
        /// Columns.
        cols: u32,
        /// Rows.
        rows: u32,
    },
    /// Input as text (alternative to binary frames).
    Input {
        /// UTF-8 text.
        data: String,
    },
    /// End the session.
    Close,
}

/// Events to the browser (text frames). Output goes as binary frames.
/// OpenAPI: `TerminalServerMessage`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[schema(as = TerminalServerMessage)]
pub enum ServerMessage {
    /// The session is open.
    Opened {
        /// Session (audit, recording).
        session_id: Uuid,
        /// Whether it is recorded.
        recorded: bool,
        /// Closes after this many seconds without input.
        idle_timeout_seconds: u64,
        /// Longest session in seconds.
        max_session_seconds: u64,
    },
    /// The process ended.
    Closed {
        /// Exit status (-1 unknown).
        exit_code: i64,
        /// Why.
        reason: String,
    },
    /// Something failed.
    Error {
        /// What.
        message: String,
    },
}

struct Recorder {
    org: Option<OrgId>,
    session: Uuid,
    started: Instant,
    buf: Vec<u8>,
    seq: i32,
    total: usize,
    full: bool,
}

impl Recorder {
    fn new(org: Option<OrgId>, session: Uuid, cols: u32, rows: u32, title: &str) -> Self {
        let header = json!({
            "version": 2,
            "width": cols,
            "height": rows,
            "timestamp": time::OffsetDateTime::now_utc().unix_timestamp(),
            "env": {"TERM": "xterm-256color"},
            "title": title,
        });
        let mut buf = header.to_string().into_bytes();
        buf.push(b'\n');
        Self {
            org,
            session,
            started: Instant::now(),
            total: buf.len(),
            buf,
            seq: 0,
            full: false,
        }
    }

    fn event(&mut self, kind: &str, data: &str) {
        if self.full {
            return;
        }
        let line = json!([self.started.elapsed().as_secs_f64(), kind, data]).to_string();
        self.total += line.len() + 1;
        if self.total > MAX_RECORDING_BYTES {
            self.full = true;
            let note = json!([
                self.started.elapsed().as_secs_f64(),
                "o",
                "\r\n[kubeify: recording limit reached; the rest of the session is not recorded]\r\n"
            ]);
            self.buf.extend_from_slice(note.to_string().as_bytes());
            self.buf.push(b'\n');
            return;
        }
        self.buf.extend_from_slice(line.as_bytes());
        self.buf.push(b'\n');
    }

    async fn flush(&mut self, state: &AppState, force: bool) {
        if self.buf.is_empty() || (!force && self.buf.len() < RECORDING_CHUNK) {
            return;
        }
        let plain = std::mem::take(&mut self.buf);
        match state
            .keyring
            .encrypt(&recording_context(self.org, self.session), &plain)
            .await
        {
            Ok(ct) => {
                if let Err(e) = db::append_recording(&state.pool, self.session, self.seq, &ct).await
                {
                    tracing::warn!(error = %e, "cannot store a terminal recording chunk");
                }
                self.seq += 1;
            }
            Err(e) => tracing::warn!(error = %e, "cannot encrypt a terminal recording chunk"),
        }
    }
}

/// Everything the bridge needs.
#[derive(Debug)]
pub struct Bridge {
    /// Server state.
    pub state: AppState,
    /// The caller (audit on close).
    pub caller: Caller,
    /// Session row ID.
    pub session_id: Uuid,
    /// Server.
    pub server: ServerId,
    /// The channel to open.
    pub open: pb::OpenChannel,
    /// Audit target (resource or server).
    pub target: AuditTarget,
    /// Record the session (encrypted).
    pub record: bool,
    /// Org of the recording key (None: instance key).
    pub org: Option<OrgId>,
    /// Shown in the recording.
    pub title: String,
    /// A channel opened elsewhere (Kubernetes pod exec); `None`: open
    /// `open` on `server` through its agent.
    pub preopened: Option<channels::Channel>,
    /// Re-checked every 30 s: the session closes once the caller's
    /// session or token ends, the user is disabled, or the permission is
    /// removed.
    pub auth: StreamAuth,
}

async fn send_json(socket: &mut WebSocket, msg: &ServerMessage) -> bool {
    match serde_json::to_string(msg) {
        Ok(t) => socket.send(Message::Text(t.into())).await.is_ok(),
        Err(_) => false,
    }
}

/// Runs a terminal session over `socket` until either side ends it.
#[allow(clippy::too_many_lines)]
pub async fn run(mut socket: WebSocket, mut b: Bridge) {
    let _open = b.state.metrics.websocket();
    let state = b.state.clone();
    let Some(hub) = state.agents.clone() else {
        let _ = send_json(
            &mut socket,
            &ServerMessage::Error {
                message: "agents are disabled".into(),
            },
        )
        .await;
        return;
    };
    let mut open = b.open.clone();
    open.idle_timeout_seconds = u32::try_from(IDLE_TIMEOUT.as_secs()).unwrap_or(900);
    let (cols, rows) = (open.cols.max(20), open.rows.max(5));
    let request_id = b.session_id.to_string();
    let mut recorder = b
        .record
        .then(|| Recorder::new(b.org, b.session_id, cols, rows, &b.title));
    let ch = match b.preopened.take() {
        Some(c) => Ok(c),
        None => {
            channels::open(
                &hub,
                &state.ops.relays,
                b.server,
                &request_id,
                open,
                MAX_SESSION,
            )
            .await
        }
    };
    let (mut bytes_in, mut bytes_out) = (0_i64, 0_i64);
    let mut exit_code: Option<i64> = None;
    let mut revoked: Option<&'static str> = None;
    let reason: String = match ch {
        Err(e) => {
            let _ = send_json(&mut socket, &ServerMessage::Error { message: e.clone() }).await;
            format!("failed: {e}")
        }
        Ok(mut ch) => {
            let _ = send_json(
                &mut socket,
                &ServerMessage::Opened {
                    session_id: b.session_id,
                    recorded: recorder.is_some(),
                    idle_timeout_seconds: IDLE_TIMEOUT.as_secs(),
                    max_session_seconds: MAX_SESSION.as_secs(),
                },
            )
            .await;
            let deadline = tokio::time::Instant::now() + MAX_SESSION;
            // Touches the row (stale sessions close after 3 minutes) and re-checks
            // the caller (`server.stream_recheck_interval`, at most 60 s).
            let mut touch = tokio::time::interval(recheck_interval(&state));
            touch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut client_gone = false;
            let mut closing_since: Option<Instant> = None;
            loop {
                if closing_since.is_some_and(|t| t.elapsed() > Duration::from_secs(10)) {
                    break "closed by the client".into();
                }
                tokio::select! {
                    () = state.shutdown.cancelled() => {
                        let _ = ch.input.send(Input { close: true, ..Default::default() }).await;
                        break "The main Kubeify server is shutting down.".into();
                    }
                    () = tokio::time::sleep_until(deadline) => {
                        let _ = ch.input.send(Input { close: true, ..Default::default() }).await;
                        break "maximum session length reached".into();
                    }
                    _ = touch.tick() => {
                        let _ = db::touch_terminal_session(&state.pool, b.session_id, bytes_in, bytes_out).await;
                        if let Some(r) = recorder.as_mut() {
                            r.flush(&state, false).await;
                        }
                        if let Err(why) = b.auth.recheck(&state).await {
                            let _ = ch.input.send(Input { close: true, ..Default::default() }).await;
                            if !client_gone {
                                let _ = send_json(&mut socket, &ServerMessage::Closed { exit_code: -1, reason: why.into() }).await;
                            }
                            revoked = Some(why);
                            break why.into();
                        }
                    }
                    m = socket.recv(), if !client_gone => match m {
                        Some(Ok(Message::Binary(d))) => {
                            bytes_in += i64::try_from(d.len()).unwrap_or(0);
                            let _ = ch.input.send(Input { data: d.to_vec(), ..Default::default() }).await;
                        }
                        Some(Ok(Message::Text(t))) => match serde_json::from_str::<ClientMessage>(&t) {
                            Ok(ClientMessage::Resize { cols, rows }) => {
                                let (cols, rows) = (cols.clamp(1, 1000), rows.clamp(1, 1000));
                                if let Some(r) = recorder.as_mut() {
                                    r.event("r", &format!("{cols}x{rows}"));
                                }
                                let _ = ch.input.send(Input { cols, rows, ..Default::default() }).await;
                            }
                            Ok(ClientMessage::Input { data }) => {
                                bytes_in += i64::try_from(data.len()).unwrap_or(0);
                                let _ = ch.input.send(Input { data: data.into_bytes(), ..Default::default() }).await;
                            }
                            Ok(ClientMessage::Close) => {
                                let _ = ch.input.send(Input { close: true, ..Default::default() }).await;
                                closing_since = Some(Instant::now());
                            }
                            Err(_) => {
                                let _ = send_json(&mut socket, &ServerMessage::Error {
                                    message: "unknown control message".into(),
                                }).await;
                            }
                        },
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                            client_gone = true;
                            let _ = ch.input.send(Input { close: true, ..Default::default() }).await;
                            closing_since = Some(Instant::now());
                        }
                        Some(Ok(_)) => {}
                    },
                    ev = ch.events.recv() => match ev {
                        Some(Event::Output(d)) => {
                            bytes_out += i64::try_from(d.len()).unwrap_or(0);
                            if let Some(r) = recorder.as_mut() {
                                r.event("o", &String::from_utf8_lossy(&d));
                                r.flush(&state, false).await;
                            }
                            if !client_gone && socket.send(Message::Binary(d.into())).await.is_err() {
                                client_gone = true;
                                let _ = ch.input.send(Input { close: true, ..Default::default() }).await;
                                closing_since = Some(Instant::now());
                            }
                        }
                        Some(Event::Closed(code, why)) => {
                            exit_code = Some(code);
                            if !client_gone {
                                let _ = send_json(&mut socket, &ServerMessage::Closed { exit_code: code, reason: why.clone() }).await;
                            }
                            break if client_gone { "closed by the client".into() } else { why };
                        }
                        Some(Event::Failed(why)) => {
                            if !client_gone {
                                let _ = send_json(&mut socket, &ServerMessage::Error { message: why.clone() }).await;
                            }
                            break format!("failed: {why}");
                        }
                        None => break "ended".into(),
                    },
                }
            }
        }
    };
    if let Some(r) = recorder.as_mut() {
        r.flush(&state, true).await;
    }
    let settings = db::settings(&state.pool).await.ok();
    let purge_after = recorder.as_ref().map(|_| {
        time::OffsetDateTime::now_utc()
            + time::Duration::days(i64::from(
                settings
                    .as_ref()
                    .map_or(30, |s| s.terminal_recording_retention_days),
            ))
    });
    let reason: String = reason.chars().take(300).collect();
    let closed = db::close_terminal_session(
        &state.pool,
        b.session_id,
        bytes_in,
        bytes_out,
        exit_code,
        &reason,
        purge_after,
    )
    .await;
    if matches!(closed, Ok(true)) {
        let duration = db::get_terminal_session(&state.pool, b.session_id)
            .await
            .ok()
            .flatten()
            .and_then(|s| s.started_at.zip(s.ended_at))
            .map_or(0, |(a, e)| (e - a).whole_seconds());
        let entry = AuditEntry::new("terminal.close", b.target.clone()).metadata(json!({
            "session_id": b.session_id,
            "server_id": b.server,
            "container": b.open.container,
            "duration_seconds": duration,
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "exit_code": exit_code,
            "reason": reason,
            "recorded": recorder.is_some(),
        }));
        match Mutation::begin(&state.pool, &b.caller).await {
            Ok(m) => {
                if let Err(e) = m.commit(entry).await {
                    tracing::warn!(error = ?e, "cannot audit the end of a terminal session");
                }
            }
            Err(e) => tracing::warn!(error = ?e, "cannot audit the end of a terminal session"),
        }
    }
    let (code, why) = match revoked {
        Some(why) => (REVOKED_CLOSE_CODE, why),
        None => (1000, "terminal closed"),
    };
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: why.into(),
        })))
        .await;
}

/// Decrypts a session's recording into asciicast v2 text.
pub async fn recording(
    state: &AppState,
    s: &db::TerminalSession,
) -> Result<String, kubeify_core::Error> {
    let org = s.org_id.map(OrgId::from_uuid);
    let mut out = String::new();
    for (_, ct) in db::recording_chunks(&state.pool, s.id).await? {
        let plain = state
            .keyring
            .decrypt(&recording_context(org, s.id), &ct)
            .await
            .map_err(kubeify_core::Error::from)?;
        out.push_str(&String::from_utf8_lossy(plain.expose()));
    }
    Ok(out)
}

/// Leader housekeeping: sessions whose holder vanished are closed (and
/// audited), recordings past their retention deleted.
pub async fn maintain(state: &AppState) -> Result<(), kubeify_db::DbError> {
    for s in db::close_stale_terminal_sessions(&state.pool).await? {
        if s.started_at.is_none() {
            continue;
        }
        let target = match s.org_id {
            Some(o) => AuditTarget::org(
                OrgId::from_uuid(o),
                "resource",
                s.resource_id.unwrap_or_default(),
                s.container.clone().unwrap_or_default(),
            ),
            None => AuditTarget::instance(
                "server",
                Some(s.server_id.to_string()),
                s.server_id.to_string(),
            ),
        };
        let mut tx = state.pool.begin().await?;
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new("terminal.close", target).metadata(json!({
                "session_id": s.id, "user": s.user_label, "reason": "lost (no activity report)",
                "bytes_in": s.bytes_in, "bytes_out": s.bytes_out,
            })),
        )
        .await?;
        tx.commit().await?;
    }
    db::purge_recordings(&state.pool).await?;
    db::prune_terminal_sessions(&state.pool, 365).await?;
    Ok(())
}
