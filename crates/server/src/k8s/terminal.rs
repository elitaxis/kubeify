//! Terminals into pods (Kubernetes mode): `pods/exec` with a TTY through
//! the API server, bridged into the same terminal machinery as container
//! terminals (`ops::terminal::run`): the same permission
//! (`terminal:open`), per-user session limit, idle and length limits,
//! `terminal.open` / `terminal.close` audit entries and optional encrypted
//! recording.
//!
//! The session row's `server_id` is the server the resource's current
//! deployment used for builds and image pinning (the column is required);
//! the pod and container are in `container` (`pod/<namespace>/<pod>`).

use axum::extract::ws::WebSocketUpgrade;
use axum::response::Response;
use futures::SinkExt as _;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, AttachParams, TerminalSize};
use kubeify_core::authz::Permission;
use kubeify_core::{Error as CoreError, ErrorCode};
use kubeify_db::deploy::Resource;
use kubeify_db::ops as db;
use kubeify_proto::agent::v1 as pb;
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::access::EnvironmentTarget;
use super::labels as l;
use crate::actor::Caller;
use crate::audit::{AuditEntry, Mutation};
use crate::deploy::ops::resource_audit;
use crate::error::ApiError;
use crate::ops::channels::{Channel, Event, Input};
use crate::ops::terminal::{self as term, Bridge, MAX_SESSIONS_PER_USER};
use crate::state::AppState;

/// What the browser asked for.
#[derive(Debug, Clone)]
pub struct Request {
    /// Pod (default: the first ready app pod).
    pub pod: Option<String>,
    /// Shell (empty: bash when the image has it, else sh).
    pub command: Vec<String>,
    /// Columns.
    pub cols: u32,
    /// Rows.
    pub rows: u32,
    /// The browser session (audit).
    pub session: Option<Uuid>,
}

/// The default shell: bash when present, else sh.
#[must_use]
pub fn default_shell() -> Vec<String> {
    vec![
        "/bin/sh".into(),
        "-c".into(),
        "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi".into(),
    ]
}

/// Picks the pod: the requested one (must belong to the resource) or the
/// first ready app pod.
pub async fn pick_pod(
    client: &kube::Client,
    ns: &str,
    resource: Uuid,
    wanted: Option<&str>,
) -> Result<String, ApiError> {
    let pods = super::status::pods(client, ns, resource)
        .await
        .map_err(|e| ApiError::new(ErrorCode::Unavailable, format!("Kubernetes API: {e}")))?;
    let running = |p: &&Pod| {
        p.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Running")
            && p.metadata.deletion_timestamp.is_none()
    };
    if let Some(w) = wanted {
        return pods
            .iter()
            .find(|p| p.metadata.name.as_deref() == Some(w))
            .and_then(|p| p.metadata.name.clone())
            .ok_or_else(|| {
                ApiError::from(CoreError::NotFound {
                    kind: "pod",
                    id: w.to_owned(),
                })
            });
    }
    pods.iter()
        .filter(running)
        .find(|p| {
            p.metadata
                .labels
                .as_ref()
                .is_none_or(|lb| !lb.contains_key(l::ROLE))
        })
        .and_then(|p| p.metadata.name.clone())
        .ok_or_else(|| {
            ApiError::from(CoreError::Conflict(
                "no running pod to open a terminal in".into(),
            ))
        })
}

/// Opens an exec session in a pod and returns it as a terminal channel.
pub async fn exec_channel(
    client: &kube::Client,
    ns: &str,
    pod: &str,
    command: Vec<String>,
    cols: u16,
    rows: u16,
) -> Result<Channel, String> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let params = AttachParams::interactive_tty().container("app");
    let mut proc = api
        .exec(pod, command, &params)
        .await
        .map_err(|e| format!("cannot open a shell in {pod}: {e}"))?;
    let mut stdin = proc.stdin().ok_or("no stdin")?;
    let mut stdout = proc.stdout().ok_or("no stdout")?;
    let mut size = proc.terminal_size().ok_or("no terminal size channel")?;
    let status = proc.take_status();
    let _ = size
        .send(TerminalSize {
            width: cols,
            height: rows,
        })
        .await;
    let (in_tx, mut in_rx) = mpsc::channel::<Input>(64);
    let (ev_tx, ev_rx) = mpsc::channel::<Event>(64);
    let ev_out = ev_tx.clone();
    tokio::spawn(async move {
        while let Some(i) = in_rx.recv().await {
            if i.close {
                let _ = stdin.shutdown().await;
                break;
            }
            if i.cols > 0 && i.rows > 0 {
                let _ = size
                    .send(TerminalSize {
                        width: u16::try_from(i.cols).unwrap_or(80),
                        height: u16::try_from(i.rows).unwrap_or(24),
                    })
                    .await;
            }
            if !i.data.is_empty() && stdin.write_all(&i.data).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0_u8; 16 * 1024];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ev_out.send(Event::Output(buf[..n].to_vec())).await.is_err() {
                        return;
                    }
                }
            }
        }
        let (code, reason) = match status {
            Some(s) => match s.await {
                Some(st) if st.status.as_deref() == Some("Success") => (0, "exited".to_owned()),
                Some(st) => {
                    let code = st
                        .details
                        .as_ref()
                        .and_then(|d| d.causes.as_ref())
                        .and_then(|c| c.iter().find(|c| c.reason.as_deref() == Some("ExitCode")))
                        .and_then(|c| c.message.as_deref())
                        .and_then(|m| m.parse::<i64>().ok())
                        .unwrap_or(1);
                    (code, st.message.unwrap_or_else(|| "exited".into()))
                }
                None => (0, "ended".to_owned()),
            },
            None => (0, "ended".to_owned()),
        };
        let _ = ev_out.send(Event::Closed(code, reason)).await;
        drop(proc);
    });
    drop(ev_tx);
    Ok(Channel {
        events: ev_rx,
        input: in_tx,
    })
}

/// Opens a terminal into a pod of a Kubernetes-mode resource (called by
/// `GET /resources/{id}/terminal`; `terminal:open` was checked).
pub async fn open(
    state: &AppState,
    caller: &Caller,
    r: &Resource,
    target: EnvironmentTarget,
    req: Request,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    caller.authorize(
        Permission::TerminalOpen,
        &crate::api::resources::resource_target(r),
    )?;
    let client = super::deploy::client(state, target.cluster.cluster_id).await?;
    let pod = pick_pod(
        &client,
        &target.namespace,
        r.id.as_uuid(),
        req.pod.as_deref(),
    )
    .await?;
    let server = match r.current_deployment_id {
        Some(id) => kubeify_db::deploy::get_deployment(&state.pool, id)
            .await?
            .map(|d| d.server_id),
        None => None,
    }
    .ok_or_else(|| {
        ApiError::from(CoreError::Conflict(
            "the resource has no deployment yet".into(),
        ))
    })?;
    let command = if req.command.is_empty() {
        default_shell()
    } else {
        req.command.clone()
    };
    let (cols, rows) = (req.cols.clamp(20, 1000), req.rows.clamp(5, 1000));
    let channel = exec_channel(
        &client,
        &target.namespace,
        &pod,
        command.clone(),
        u16::try_from(cols).unwrap_or(80),
        u16::try_from(rows).unwrap_or(24),
    )
    .await
    .map_err(|m| ApiError::new(ErrorCode::Unavailable, m))?;
    let container = format!("pod/{}/{pod}", target.namespace);
    let settings = db::settings(&state.pool).await?;
    let id = Uuid::now_v7();
    let mut m = Mutation::begin(&state.pool, caller).await?;
    if let Some(user) = caller.user_id() {
        db::lock_user_sessions(m.conn(), user.as_uuid()).await?;
        if db::open_sessions_of(m.conn(), user.as_uuid()).await? >= MAX_SESSIONS_PER_USER {
            return Err(ApiError::from(CoreError::RateLimited {
                retry_after_secs: Some(30),
            }));
        }
    }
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
            command: &req.command,
            user_id: caller.user_id().map(|u| u.as_uuid()),
            user_label: &caller.label,
            ip: caller.meta.ip,
            user_agent: caller.meta.user_agent.as_deref(),
            state: "open",
            ticket_hash: None,
            ticket_expires_at: None,
            session_id: req.session,
            recorded: settings.terminal_recording,
        },
    )
    .await?;
    let target_audit = resource_audit(r);
    m.commit(
        AuditEntry::new("terminal.open", target_audit.clone()).metadata(json!({
            "session_id": id,
            "cluster_id": target.cluster.cluster_id,
            "namespace": target.namespace,
            "pod": pod,
            "command": req.command,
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
            cols,
            rows,
            idle_timeout_seconds: 0,
            max_output_rate: 0,
        },
        target: target_audit,
        record: settings.terminal_recording,
        org: Some(r.org_id),
        title: format!("{} / {pod}", r.slug),
        preopened: Some(channel),
        auth: crate::auth::live::StreamAuth::new(
            caller,
            req.session.map(kubeify_core::SessionId::from_uuid),
            crate::auth::live::Need::Permission(
                Permission::TerminalOpen,
                crate::api::resources::resource_target(r),
            ),
        ),
    };
    Ok(ws.on_upgrade(move |socket| term::run(socket, bridge)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_prefers_bash() {
        let s = default_shell();
        assert_eq!(s[0], "/bin/sh");
        assert!(s[2].contains("exec bash"));
    }
}
