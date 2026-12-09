//! Interactive channels (terminals) between a WebSocket on any
//! control-plane instance and an agent stream held by any instance.
//!
//! Terminal traffic does not go through `agent_commands` rows (output is
//! interactive and never stored, unless session recording is on):
//!
//! - **same instance**: the `OpenChannel` command goes straight onto the
//!   agent's stream; output frames come back on it; input goes out as
//!   `ChannelInput` frames;
//! - **another instance** holds the agent's stream: the request is relayed
//!   over Postgres `NOTIFY kubeify_channels` (open, input, output, close,
//!   each addressed to an instance). Payloads are capped by Postgres at
//!   8000 bytes, so output travels in chunks of at most [`RELAY_CHUNK`]
//!   bytes, and relayed sessions are throttled to [`RELAY_RATE`] bytes/s.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use kubeify_core::{InstanceId, ServerId};
use kubeify_db::PgPool;
use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::agents::AgentHub;
use crate::agents::commands::AgentCommand;
use crate::agents::session::{Frame, SessionHandle};

/// NOTIFY channel of relayed terminals.
pub const CHANNEL: &str = "kubeify_channels";
/// Largest relayed output chunk (raw bytes).
pub const RELAY_CHUNK: usize = 4096;
/// Output rate of relayed sessions (bytes per second).
pub const RELAY_RATE: u32 = 256 * 1024;

/// What the WebSocket side receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Terminal output.
    Output(Vec<u8>),
    /// The channel ended (exit status, reason).
    Closed(i64, String),
    /// It could not be opened / failed.
    Failed(String),
}

/// What the WebSocket side sends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Input {
    /// Bytes for the PTY.
    pub data: Vec<u8>,
    /// Resize (0 = unchanged).
    pub cols: u32,
    /// Resize (0 = unchanged).
    pub rows: u32,
    /// Close the channel.
    pub close: bool,
}

/// An open channel.
#[derive(Debug)]
pub struct Channel {
    /// Output and end.
    pub events: mpsc::Receiver<Event>,
    /// Input.
    pub input: mpsc::Sender<Input>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Relay {
    Open {
        to: String,
        from: String,
        id: String,
        server: String,
        /// Base64 protobuf `Command`.
        cmd: String,
    },
    In {
        to: String,
        id: String,
        #[serde(default)]
        d: String,
        #[serde(default)]
        cols: u32,
        #[serde(default)]
        rows: u32,
        #[serde(default)]
        close: bool,
    },
    Out {
        to: String,
        id: String,
        d: String,
    },
    End {
        to: String,
        id: String,
        code: i64,
        reason: String,
        #[serde(default)]
        failed: bool,
    },
}

/// Relayed channels of this instance: those it holds for another instance
/// (input senders) and those it waits on (event senders).
#[derive(Debug, Default, Clone)]
pub struct Relays {
    held: Arc<Mutex<HashMap<String, mpsc::Sender<Input>>>>,
    waiting: Arc<Mutex<HashMap<String, mpsc::Sender<Event>>>>,
}

/// Shown inline in a relayed terminal whose traffic may have been lost.
pub const MISSED_NOTICE: &[u8] =
    b"\r\n[kubeify: the terminal relay was interrupted; some output or input may be missing]\r\n";

impl Relays {
    /// Tells every relayed terminal this instance shows that traffic may
    /// have been lost (never blocks: a full terminal skips the notice).
    fn notice_missed(&self) {
        let waiting: Vec<mpsc::Sender<Event>> = self
            .waiting
            .lock()
            .map(|w| w.values().cloned().collect())
            .unwrap_or_default();
        for tx in waiting {
            let _ = tx.try_send(Event::Output(MISSED_NOTICE.to_vec()));
        }
    }
}

fn b64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .unwrap_or_default()
}

async fn notify(pool: &PgPool, r: &Relay) {
    match serde_json::to_string(r) {
        Ok(p) => {
            if let Err(e) = kubeify_db::servers::notify(pool, CHANNEL, &p).await {
                tracing::debug!(error = %e, "cannot relay terminal traffic");
            }
        }
        Err(e) => tracing::debug!(error = %e, "cannot encode terminal relay"),
    }
}

/// Runs a channel on a local agent stream until it ends, forwarding
/// output into `events` and `input` to the agent.
async fn run_local(
    handle: SessionHandle,
    request_id: String,
    command: pb::Command,
    events: mpsc::Sender<Event>,
    mut input: mpsc::Receiver<Input>,
) {
    let mut frames = match handle.start(request_id.clone(), command).await {
        Ok(f) => f,
        Err(e) => {
            let _ = events.send(Event::Failed(e.to_string())).await;
            return;
        }
    };
    let mut input_open = true;
    loop {
        tokio::select! {
            f = frames.recv() => match f {
                Some(Frame::Log(chunk)) => {
                    // Notices (output dropped on the way) go inline, on a
                    // line of their own.
                    let data = if chunk.stream == i32::from(pb::log_chunk::Stream::System) {
                        let text = String::from_utf8_lossy(&chunk.data).replace('\n', "\r\n");
                        format!("\r\n{text}").into_bytes()
                    } else {
                        chunk.data
                    };
                    if events.send(Event::Output(data)).await.is_err() {
                        handle.cancel(&request_id, "the client went away").await;
                        handle.detach(&request_id);
                        return;
                    }
                }
                Some(Frame::Progress(_)) => {}
                Some(Frame::Result(r)) => {
                    let ev = match &r.output {
                        Some(pb::command_result::Output::ChannelClosed(c)) => {
                            Event::Closed(c.exit_code, c.reason.clone())
                        }
                        _ if r.error_message.is_empty() => Event::Closed(-1, "ended".into()),
                        _ => Event::Failed(r.error_message.clone()),
                    };
                    let _ = events.send(ev).await;
                    return;
                }
                Some(Frame::Disconnected) | None => {
                    let _ = events.send(Event::Failed("the server's agent disconnected".into())).await;
                    return;
                }
            },
            i = input.recv(), if input_open => match i {
                Some(i) => {
                    let close = i.close;
                    let _ = handle
                        .send_payload(
                            &request_id,
                            Payload::ChannelInput(pb::ChannelInput {
                                data: i.data,
                                cols: i.cols,
                                rows: i.rows,
                                close: i.close,
                            }),
                        )
                        .await;
                    if close {
                        input_open = false;
                    }
                }
                None => {
                    // The WebSocket side ended: close the PTY.
                    let _ = handle
                        .send_payload(
                            &request_id,
                            Payload::ChannelInput(pb::ChannelInput {
                                close: true,
                                ..Default::default()
                            }),
                        )
                        .await;
                    input_open = false;
                    // The agent answers with a result shortly; give up after
                    // a while.
                    let hc = handle.clone();
                    let rid = request_id.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        hc.cancel(&rid, "closed").await;
                    });
                }
            },
        }
    }
}

/// Opens a channel on `server` (any instance holds it). `max_session`
/// bounds the whole session.
pub async fn open(
    hub: &AgentHub,
    relays: &Relays,
    server: ServerId,
    request_id: &str,
    mut open: pb::OpenChannel,
    max_session: Duration,
) -> Result<Channel, String> {
    let (ev_tx, ev_rx) = mpsc::channel::<Event>(256);
    let (in_tx, in_rx) = mpsc::channel::<Input>(256);
    if let Some(handle) = hub.session(server) {
        let cmd = AgentCommand::OpenChannel(Box::new(open)).to_proto(Some(max_session), None);
        tokio::spawn(run_local(handle, request_id.to_owned(), cmd, ev_tx, in_rx));
        return Ok(Channel {
            events: ev_rx,
            input: in_tx,
        });
    }
    let srv = kubeify_db::servers::get_server(hub.pool(), server)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no such server".to_owned())?;
    let Some(holder) = srv.session_instance.filter(|_| srv.removed_at.is_none()) else {
        return Err("the server's agent is not connected".into());
    };
    if open.max_output_rate == 0 || open.max_output_rate > RELAY_RATE {
        open.max_output_rate = RELAY_RATE;
    }
    let cmd = AgentCommand::OpenChannel(Box::new(open)).to_proto(Some(max_session), None);
    let me = hub.instance_id().to_string();
    let to = holder.to_string();
    let ev_watch = ev_tx.clone();
    if let Ok(mut w) = relays.waiting.lock() {
        w.insert(request_id.to_owned(), ev_tx);
    }
    notify(
        hub.pool(),
        &Relay::Open {
            to: to.clone(),
            from: me,
            id: request_id.to_owned(),
            server: server.to_string(),
            cmd: b64(&cmd.encode_to_vec()),
        },
    )
    .await;
    // Input: forwarded to the holder.
    let pool = hub.pool().clone();
    let id = request_id.to_owned();
    let relays2 = relays.clone();
    tokio::spawn(async move {
        let mut input = in_rx;
        loop {
            match input.recv().await {
                Some(i) => {
                    for (n, part) in i
                        .data
                        .chunks(RELAY_CHUNK)
                        .map(Some)
                        .chain(std::iter::once(None).filter(|_| i.data.is_empty()))
                        .enumerate()
                    {
                        let first = n == 0;
                        notify(
                            &pool,
                            &Relay::In {
                                to: to.clone(),
                                id: id.clone(),
                                d: part.map(b64).unwrap_or_default(),
                                cols: if first { i.cols } else { 0 },
                                rows: if first { i.rows } else { 0 },
                                close: i.close,
                            },
                        )
                        .await;
                    }
                    if i.close {
                        break;
                    }
                }
                None => {
                    notify(
                        &pool,
                        &Relay::In {
                            to: to.clone(),
                            id: id.clone(),
                            d: String::new(),
                            cols: 0,
                            rows: 0,
                            close: true,
                        },
                    )
                    .await;
                    break;
                }
            }
        }
        // Stop waiting once the local side stopped reading events (the
        // WebSocket closed), or after the session's maximum length.
        tokio::select! {
            () = ev_watch.closed() => {}
            () = tokio::time::sleep(max_session + Duration::from_secs(30)) => {}
        }
        drop(ev_watch);
        if let Ok(mut w) = relays2.waiting.lock() {
            w.remove(&id);
        }
    });
    Ok(Channel {
        events: ev_rx,
        input: in_tx,
    })
}

/// Listens for relayed traffic addressed to this instance.
pub async fn listen(hub: AgentHub, relays: Relays, stop: CancellationToken) {
    let me = hub.instance_id().to_string();
    let mut backoff = Duration::from_millis(200);
    loop {
        let connect = async {
            let mut l = kubeify_db::pool::listener(hub.pool()).await?;
            l.listen(CHANNEL).await?;
            Ok::<_, sqlx::Error>(l)
        };
        let mut l = tokio::select! {
            () = stop.cancelled() => return,
            r = connect => match r {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "terminal relay listener: connect failed");
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(10));
                    continue;
                }
            },
        };
        backoff = Duration::from_millis(200);
        loop {
            let n = tokio::select! {
                () = stop.cancelled() => return,
                n = l.try_recv() => n,
            };
            let n = match n {
                Ok(Some(n)) => n,
                // The shared connection reconnected or this listener fell
                // behind: relayed traffic may be lost (it is not stored).
                // Say so in every relayed terminal this instance shows.
                Ok(None) => {
                    relays.notice_missed();
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "terminal relay listener failed; reconnecting");
                    break;
                }
            };
            let Ok(msg) = serde_json::from_str::<Relay>(n.payload()) else {
                continue;
            };
            on_relay(&hub, &relays, &me, msg).await;
        }
    }
}

async fn on_relay(hub: &AgentHub, relays: &Relays, me: &str, msg: Relay) {
    match msg {
        Relay::Open {
            to,
            from,
            id,
            server,
            cmd,
        } if to == me => {
            let Ok(server) = server.parse::<ServerId>() else {
                return;
            };
            let pool = hub.pool().clone();
            let Some(handle) = hub.session(server) else {
                notify(
                    &pool,
                    &Relay::End {
                        to: from,
                        id,
                        code: -1,
                        reason: "the server's agent is not connected here".into(),
                        failed: true,
                    },
                )
                .await;
                return;
            };
            let Ok(command) = pb::Command::decode(unb64(&cmd).as_slice()) else {
                return;
            };
            let (ev_tx, mut ev_rx) = mpsc::channel::<Event>(256);
            let (in_tx, in_rx) = mpsc::channel::<Input>(256);
            if let Ok(mut h) = relays.held.lock() {
                h.insert(id.clone(), in_tx);
            }
            tokio::spawn(run_local(handle, id.clone(), command, ev_tx, in_rx));
            let relays = relays.clone();
            tokio::spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    match ev {
                        Event::Output(data) => {
                            for part in data.chunks(RELAY_CHUNK) {
                                notify(
                                    &pool,
                                    &Relay::Out {
                                        to: from.clone(),
                                        id: id.clone(),
                                        d: b64(part),
                                    },
                                )
                                .await;
                            }
                        }
                        Event::Closed(code, reason) => {
                            notify(
                                &pool,
                                &Relay::End {
                                    to: from.clone(),
                                    id: id.clone(),
                                    code,
                                    reason,
                                    failed: false,
                                },
                            )
                            .await;
                            break;
                        }
                        Event::Failed(reason) => {
                            notify(
                                &pool,
                                &Relay::End {
                                    to: from.clone(),
                                    id: id.clone(),
                                    code: -1,
                                    reason,
                                    failed: true,
                                },
                            )
                            .await;
                            break;
                        }
                    }
                }
                if let Ok(mut h) = relays.held.lock() {
                    h.remove(&id);
                }
            });
        }
        Relay::In {
            to,
            id,
            d,
            cols,
            rows,
            close,
        } if to == me => {
            let tx = relays.held.lock().ok().and_then(|h| h.get(&id).cloned());
            if let Some(tx) = tx {
                let _ = tx
                    .send(Input {
                        data: unb64(&d),
                        cols,
                        rows,
                        close,
                    })
                    .await;
            }
        }
        Relay::Out { to, id, d } if to == me => {
            let tx = relays.waiting.lock().ok().and_then(|w| w.get(&id).cloned());
            if let Some(tx) = tx {
                let _ = tx.send(Event::Output(unb64(&d))).await;
            }
        }
        Relay::End {
            to,
            id,
            code,
            reason,
            failed,
        } if to == me => {
            let tx = relays.waiting.lock().ok().and_then(|mut w| w.remove(&id));
            if let Some(tx) = tx {
                let _ = tx
                    .send(if failed {
                        Event::Failed(reason)
                    } else {
                        Event::Closed(code, reason)
                    })
                    .await;
            }
        }
        _ => {}
    }
}

/// The instance holding a server's stream (for diagnostics).
pub async fn holder(pool: &PgPool, server: ServerId) -> Option<InstanceId> {
    kubeify_db::servers::get_server(pool, server)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.session_instance)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_messages_fit_in_a_notify() {
        let m = Relay::Out {
            to: InstanceId::generate().to_string(),
            id: uuid::Uuid::now_v7().to_string(),
            d: b64(&[0xff_u8; RELAY_CHUNK]),
        };
        let s = serde_json::to_string(&m).unwrap();
        assert!(s.len() < 8000, "{}", s.len());
        let back: Relay = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, Relay::Out { .. }));
    }
}
