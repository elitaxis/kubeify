//! Command execution on the agent.
//!
//! Commands run in their own tasks, independent of the control stream: a
//! reconnect does not interrupt them. Their frames (progress, output,
//! result) go through an outbox that holds them while disconnected and
//! sends them, in order, on the next stream. `Hello` lists the request IDs
//! still running so the control plane can re-attach them.
//!
//! Every command honours its timeout (`TIMED_OUT`) and cooperative
//! cancellation (`CANCELLED`). Results of commands with an idempotency key
//! are remembered for an hour: a repeat with the same key gets the
//! remembered result instead of running again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::facts::{self, FactsSource};

/// Longest `Sleep` honoured.
pub const MAX_SLEEP: Duration = Duration::from_secs(600);
/// How long idempotent results are remembered.
pub const REMEMBER_RESULTS: Duration = Duration::from_secs(3600);

type Sink = mpsc::Sender<pb::Envelope>;

struct Running {
    cancel: CancellationToken,
}

#[derive(Default)]
struct State {
    running: HashMap<String, Running>,
    done: HashMap<String, (Instant, pb::CommandResult)>,
}

/// Runs commands and routes their frames to the current stream.
#[derive(Clone)]
pub struct Executor {
    state: Arc<Mutex<State>>,
    outbox: mpsc::UnboundedSender<pb::Envelope>,
    sink: Arc<watch::Sender<Option<Sink>>>,
    facts: FactsSource,
    mesh: Option<Arc<dyn crate::mesh::MeshAgent>>,
    firewall: Option<Arc<crate::firewall::Manager>>,
}

impl std::fmt::Debug for Executor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Executor")
            .field("running", &self.running_count())
            .finish_non_exhaustive()
    }
}

/// A frame for the control plane.
#[must_use]
pub fn envelope(request_id: &str, payload: Payload) -> pb::Envelope {
    let now = time::OffsetDateTime::now_utc();
    pb::Envelope {
        message_id: uuid::Uuid::now_v7().to_string(),
        request_id: request_id.to_owned(),
        sent_at: Some(prost_types::Timestamp {
            seconds: now.unix_timestamp(),
            nanos: i32::try_from(now.nanosecond()).unwrap_or(0),
        }),
        payload: Some(payload),
    }
}

fn result(status: pb::command_result::Status, message: &str, code: &str) -> pb::CommandResult {
    pb::CommandResult {
        status: status.into(),
        error_message: message.to_owned(),
        error_code: code.to_owned(),
        output: None,
    }
}

fn duration(d: Option<&prost_types::Duration>) -> Option<Duration> {
    let d = d?;
    if d.seconds < 0 {
        return Some(Duration::ZERO);
    }
    Some(
        Duration::from_secs(u64::try_from(d.seconds).unwrap_or(0))
            + Duration::from_nanos(u64::try_from(d.nanos.max(0)).unwrap_or(0)),
    )
}

impl Executor {
    /// A new executor (spawns its outbox task).
    #[must_use]
    pub fn new(facts: FactsSource) -> Self {
        let (outbox, rx) = mpsc::unbounded_channel();
        let (sink, sink_rx) = watch::channel(None);
        tokio::spawn(run_outbox(rx, sink_rx));
        Self {
            state: Arc::new(Mutex::new(State::default())),
            outbox,
            sink: Arc::new(sink),
            facts,
            mesh: None,
            firewall: None,
        }
    }

    /// Mesh and firewall for the network commands.
    #[must_use]
    pub fn with_network(
        mut self,
        mesh: Arc<dyn crate::mesh::MeshAgent>,
        firewall: Option<Arc<crate::firewall::Manager>>,
    ) -> Self {
        self.mesh = Some(mesh);
        self.firewall = firewall;
        self
    }

    /// Request IDs currently running.
    #[must_use]
    pub fn in_flight(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.running.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Number of running commands.
    #[must_use]
    pub fn running_count(&self) -> u32 {
        self.state
            .lock()
            .map(|s| u32::try_from(s.running.len()).unwrap_or(u32::MAX))
            .unwrap_or(0)
    }

    /// Routes frames to a new stream (after `Welcome`).
    pub fn attach(&self, sink: Sink) {
        let _ = self.sink.send(Some(sink));
    }

    /// The stream ended: hold frames until the next one.
    pub fn detach(&self) {
        let _ = self.sink.send(None);
    }

    fn emit(&self, env: pb::Envelope) {
        let _ = self.outbox.send(env);
    }

    /// Starts a command (ignored if `request_id` is already running).
    pub fn start(&self, request_id: String, command: pb::Command) {
        let key = command.idempotency_key.clone();
        let cancel = CancellationToken::new();
        {
            let Ok(mut s) = self.state.lock() else {
                return;
            };
            if s.running.contains_key(&request_id) {
                return;
            }
            s.done.retain(|_, (at, _)| at.elapsed() < REMEMBER_RESULTS);
            if !key.is_empty()
                && let Some((_, r)) = s.done.get(&key)
            {
                let r = r.clone();
                drop(s);
                self.emit(envelope(&request_id, Payload::CommandResult(r)));
                return;
            }
            s.running.insert(
                request_id.clone(),
                Running {
                    cancel: cancel.clone(),
                },
            );
        }
        let exec = self.clone();
        tokio::spawn(async move {
            let timeout = duration(command.timeout.as_ref());
            let work = exec.execute(&request_id, command, cancel.clone());
            let r = tokio::select! {
                r = work => r,
                () = cancel.cancelled() => result(pb::command_result::Status::Cancelled, "cancelled", "cancelled"),
                () = async {
                    match timeout {
                        Some(t) => tokio::time::sleep(t).await,
                        None => std::future::pending().await,
                    }
                } => result(pb::command_result::Status::TimedOut, "the command ran past its timeout", "timed_out"),
            };
            if let Ok(mut s) = exec.state.lock() {
                s.running.remove(&request_id);
                if !key.is_empty() {
                    s.done.insert(key, (Instant::now(), r.clone()));
                }
            }
            exec.emit(envelope(&request_id, Payload::CommandResult(r)));
        });
    }

    /// Requests cancellation of one command.
    pub fn cancel(&self, request_id: &str) {
        if let Ok(s) = self.state.lock()
            && let Some(r) = s.running.get(request_id)
        {
            r.cancel.cancel();
        }
    }

    /// Cancels everything (shutdown).
    pub fn cancel_all(&self) {
        if let Ok(s) = self.state.lock() {
            for r in s.running.values() {
                r.cancel.cancel();
            }
        }
    }

    fn progress(&self, request_id: &str, percent: Option<u32>, message: String) {
        self.emit(envelope(
            request_id,
            Payload::Progress(pb::Progress { percent, message }),
        ));
    }

    fn log(&self, request_id: &str, offset: &mut u64, line: String) {
        let data = line.into_bytes();
        let len = u64::try_from(data.len()).unwrap_or(0);
        self.emit(envelope(
            request_id,
            Payload::LogChunk(pb::LogChunk {
                stream: pb::log_chunk::Stream::System.into(),
                data,
                offset: *offset,
            }),
        ));
        *offset += len;
    }

    async fn execute(
        &self,
        request_id: &str,
        command: pb::Command,
        cancel: CancellationToken,
    ) -> pb::CommandResult {
        use pb::command::Kind;
        use pb::command_result::{Output, Status};
        let ok = |output| pb::CommandResult {
            status: Status::Succeeded.into(),
            error_message: String::new(),
            error_code: String::new(),
            output: Some(output),
        };
        match command.kind {
            Some(Kind::Ping(_)) => ok(Output::Pong(pb::Pong {})),
            Some(Kind::GetHostFacts(_)) => {
                ok(Output::HostFacts(facts::host_facts(&self.facts).await))
            }
            Some(Kind::GetMetrics(m)) => {
                let window = duration(m.cpu_sample.as_ref())
                    .unwrap_or(Duration::from_secs(1))
                    .clamp(Duration::from_millis(100), Duration::from_secs(10));
                ok(Output::Metrics(
                    facts::metrics(&self.facts, window, m.include_docker_disk).await,
                ))
            }
            Some(Kind::Sleep(s)) => {
                let total = duration(s.duration.as_ref())
                    .unwrap_or_default()
                    .min(MAX_SLEEP);
                let secs = total.as_secs().max(1);
                let mut offset = 0;
                self.log(request_id, &mut offset, format!("sleeping for {secs} s\n"));
                for i in 1..=secs {
                    tokio::select! {
                        () = cancel.cancelled() => {
                            self.log(request_id, &mut offset, "cancelled\n".into());
                            return result(Status::Cancelled, "cancelled", "cancelled");
                        }
                        () = tokio::time::sleep(total / u32::try_from(secs).unwrap_or(1)) => {}
                    }
                    let percent = u32::try_from(i * 100 / secs).unwrap_or(100);
                    self.progress(request_id, Some(percent), format!("{i} of {secs} s"));
                    self.log(request_id, &mut offset, format!("{i}\n"));
                }
                ok(Output::Slept(pb::Pong {}))
            }
            Some(Kind::ApplyMesh(a)) => {
                let Some(mesh) = &self.mesh else {
                    return result(Status::Failed, "no mesh on this agent", "mesh_unavailable");
                };
                let Some(assignment) = a.assignment else {
                    return result(Status::Failed, "empty mesh assignment", "invalid_command");
                };
                let applied = mesh.apply(&assignment).await;
                let status = mesh.status().await.unwrap_or_default();
                match applied {
                    Ok(()) => ok(Output::MeshStatus(status)),
                    Err(e) => pb::CommandResult {
                        status: Status::Failed.into(),
                        error_message: e.to_string(),
                        error_code: "mesh_apply_failed".to_owned(),
                        output: Some(Output::MeshStatus(status)),
                    },
                }
            }
            Some(Kind::GetMeshStatus(_)) => match &self.mesh {
                Some(m) => ok(Output::MeshStatus(m.status().await.unwrap_or_default())),
                None => ok(Output::MeshStatus(pb::MeshStatus::default())),
            },
            Some(Kind::PrepareMeshKey(_)) => match &self.mesh {
                Some(m) => match m.prepare_key().await {
                    Ok(s) => ok(Output::MeshStatus(s)),
                    Err(e) => result(Status::Failed, &e.to_string(), "mesh_unavailable"),
                },
                None => result(Status::Failed, "no mesh on this agent", "mesh_unavailable"),
            },
            Some(Kind::GetFirewallStatus(_)) => match &self.firewall {
                Some(f) => ok(Output::FirewallStatus(f.status().await)),
                None => ok(Output::FirewallStatus(pb::FirewallStatus::default())),
            },
            None => result(
                Status::Unsupported,
                "this agent does not support the command (update the agent)",
                "unsupported_command",
            ),
        }
    }
}

/// Forwards frames to the current sink in order, holding them while there
/// is none.
async fn run_outbox(
    mut rx: mpsc::UnboundedReceiver<pb::Envelope>,
    mut sink: watch::Receiver<Option<Sink>>,
) {
    while let Some(env) = rx.recv().await {
        loop {
            let current = sink.borrow_and_update().clone();
            if let Some(s) = current
                && s.send(env.clone()).await.is_ok()
            {
                break;
            }
            if sink.changed().await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(kind: pb::command::Kind, timeout: Option<u64>, key: &str) -> pb::Command {
        pb::Command {
            timeout: timeout.map(|s| prost_types::Duration {
                seconds: i64::try_from(s).unwrap(),
                nanos: 0,
            }),
            idempotency_key: key.into(),
            kind: Some(kind),
        }
    }

    async fn next_result(rx: &mut mpsc::Receiver<pb::Envelope>) -> (String, pb::CommandResult) {
        loop {
            let env = rx.recv().await.unwrap();
            if let Some(Payload::CommandResult(r)) = env.payload {
                return (env.request_id, r);
            }
        }
    }

    fn src() -> FactsSource {
        FactsSource {
            docker_socket: "/nonexistent".into(),
            root: "/".into(),
        }
    }

    #[tokio::test]
    async fn ping_unsupported_and_buffering_while_detached() {
        let ex = Executor::new(src());
        ex.start(
            "r1".into(),
            cmd(pb::command::Kind::Ping(pb::Ping {}), None, ""),
        );
        ex.start(
            "r2".into(),
            pb::Command {
                kind: None,
                ..Default::default()
            },
        );
        // Not attached yet: frames are held, then delivered in order.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (tx, mut rx) = mpsc::channel(16);
        ex.attach(tx);
        let (id1, r1) = next_result(&mut rx).await;
        let (id2, r2) = next_result(&mut rx).await;
        let mut got = [(id1, r1.status), (id2, r2.status)];
        got.sort();
        assert_eq!(
            got[0],
            (
                "r1".into(),
                i32::from(pb::command_result::Status::Succeeded)
            )
        );
        assert_eq!(
            got[1],
            (
                "r2".into(),
                i32::from(pb::command_result::Status::Unsupported)
            )
        );
    }

    #[tokio::test]
    async fn cancellation_timeout_and_idempotency() {
        let ex = Executor::new(src());
        let (tx, mut rx) = mpsc::channel(256);
        ex.attach(tx);
        let sleep = |s| {
            pb::command::Kind::Sleep(pb::Sleep {
                duration: Some(prost_types::Duration {
                    seconds: s,
                    nanos: 0,
                }),
            })
        };
        ex.start("long".into(), cmd(sleep(30), None, ""));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(ex.in_flight(), vec!["long".to_owned()]);
        ex.cancel("long");
        let (_, r) = next_result(&mut rx).await;
        assert_eq!(r.status, i32::from(pb::command_result::Status::Cancelled));
        assert!(ex.in_flight().is_empty());

        ex.start("t".into(), cmd(sleep(30), Some(1), ""));
        let (_, r) = next_result(&mut rx).await;
        assert_eq!(r.status, i32::from(pb::command_result::Status::TimedOut));

        ex.start(
            "a".into(),
            cmd(pb::command::Kind::Ping(pb::Ping {}), None, "k1"),
        );
        let (_, first) = next_result(&mut rx).await;
        ex.start(
            "b".into(),
            cmd(pb::command::Kind::Ping(pb::Ping {}), None, "k1"),
        );
        let (id, second) = next_result(&mut rx).await;
        assert_eq!(id, "b");
        assert_eq!(first, second);
    }
}
