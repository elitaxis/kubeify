//! `AgentControl`: the long-lived agent stream and certificate renewal.
//!
//! A session starts with the agent's `Hello`; the control plane records
//! that this instance holds the stream (`servers.session_*`, status
//! `online`), re-attaches commands the agent still runs, answers `Welcome`
//! and delivers pending commands. Heartbeats flow both ways every
//! `agent.heartbeat_interval`; three missed heartbeats end the stream.
//! While connected, a collector samples metrics (and periodically host
//! facts) into Postgres.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::Stream;
use kubeify_core::node::{CONTROL_SERVER_NAME, NodeIdentity};
use kubeify_core::{AgentCommandId, ServerId};
use kubeify_db::DbError;
use kubeify_db::github_runner_jobs as snapshots;
use kubeify_db::servers::{self as db, ServerStatus};
use kubeify_proto::agent::v1 as pb;
use kubeify_proto::agent::v1::envelope::Payload;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;

use super::AgentHub;
use super::commands::{self, AgentCommand, CommandError, NoticeKind};
use super::facts::{self, HostFactsView};
use super::tls::PeerInfo;
use crate::audit::{AuditEntry, AuditTarget};

/// A frame the agent sent about one request.
#[derive(Debug)]
pub enum Frame {
    /// Progress.
    Progress(pb::Progress),
    /// Output.
    Log(pb::LogChunk),
    /// The terminal result.
    Result(Box<pb::CommandResult>),
    /// The stream closed.
    Disconnected,
}

type Outbound = mpsc::Sender<Result<pb::Envelope, Status>>;

/// Output bytes queued for one request before further output frames are
/// dropped (results, progress and disconnects are always delivered). The
/// stream reader never waits on a slow consumer, so one stalled request
/// cannot hold up heartbeats and other commands; stored command output is
/// capped well below this anyway.
pub const MAX_QUEUED_OUTPUT: usize = 8 * 1024 * 1024;

/// The sending side of a request's frames.
#[derive(Debug)]
struct FrameTx {
    tx: mpsc::UnboundedSender<Frame>,
    queued: Arc<AtomicUsize>,
    /// Output dropped since the consumer last kept up: (chunks, bytes).
    dropped: (u64, u64),
}

impl FrameTx {
    /// Queues an output frame (counted against [`MAX_QUEUED_OUTPUT`]).
    fn send_output(&self, chunk: pb::LogChunk) {
        self.queued.fetch_add(chunk.data.len(), Ordering::AcqRel);
        let _ = self.tx.send(Frame::Log(chunk));
    }

    /// Queues the notice about output dropped so far, if any, and resets
    /// the count.
    fn flush_dropped(&mut self, server: ServerId, request_id: &str) {
        let (chunks, bytes) = std::mem::take(&mut self.dropped);
        if bytes == 0 && chunks == 0 {
            return;
        }
        tracing::info!(server = %server, request_id, chunks, bytes,
            "command output is stored again after dropping some");
        self.send_output(dropped_notice(chunks, bytes));
    }
}

/// The output line marking a gap in a request's output (a `System` chunk,
/// like the agent's own notice when its outbox overflows).
#[must_use]
pub fn dropped_notice(chunks: u64, bytes: u64) -> pb::LogChunk {
    pb::LogChunk {
        stream: pb::log_chunk::Stream::System.into(),
        data: format!(
            "[kubeify: The main Kubeify server couldn’t save output fast enough. Chunks lost: {chunks}. Bytes lost: {bytes}.]\n"
        )
        .into_bytes(),
        offset: 0,
    }
}

/// The frames of one request (see [`SessionHandle::start`]).
#[derive(Debug)]
pub struct Frames {
    rx: mpsc::UnboundedReceiver<Frame>,
    queued: Arc<AtomicUsize>,
}

impl Frames {
    fn taken(&self, f: &Frame) {
        if let Frame::Log(c) = f {
            self.queued.fetch_sub(c.data.len(), Ordering::AcqRel);
        }
    }

    /// The next frame (`None`: the request was detached).
    pub async fn recv(&mut self) -> Option<Frame> {
        let f = self.rx.recv().await;
        if let Some(f) = &f {
            self.taken(f);
        }
        f
    }

    /// The next frame if one is queued.
    pub fn try_recv(&mut self) -> Option<Frame> {
        let f = self.rx.try_recv().ok();
        if let Some(f) = &f {
            self.taken(f);
        }
        f
    }
}

/// Handle to one agent stream held by this instance.
#[derive(Debug, Clone)]
pub struct SessionHandle {
    /// Server.
    pub server_id: ServerId,
    /// Stream ID (`servers.session_id`).
    pub session_id: Uuid,
    outbound: Outbound,
    requests: Arc<Mutex<HashMap<String, FrameTx>>>,
    closed: CancellationToken,
    close_status: Arc<Mutex<Option<Status>>>,
    /// Set by the first [`Self::decommission`]: the API handler and this
    /// instance's NOTIFY listener both revoke a removed server, often at
    /// the same moment, and only one of them may record the event.
    decommissioned: Arc<AtomicBool>,
    /// Woken when a finished command may have changed which host ports
    /// are in use: the facts loop re-collects host facts right away.
    facts_stale: Arc<tokio::sync::Notify>,
}

/// An envelope with a fresh message ID and the current time.
#[must_use]
pub fn envelope(request_id: &str, payload: Payload) -> pb::Envelope {
    pb::Envelope {
        message_id: Uuid::now_v7().to_string(),
        request_id: request_id.to_owned(),
        sent_at: Some(commands::proto_time(time::OffsetDateTime::now_utc())),
        payload: Some(payload),
    }
}

impl SessionHandle {
    fn new(server_id: ServerId, outbound: Outbound) -> Self {
        Self {
            server_id,
            session_id: Uuid::now_v7(),
            outbound,
            requests: Arc::new(Mutex::new(HashMap::new())),
            closed: CancellationToken::new(),
            close_status: Arc::new(Mutex::new(None)),
            decommissioned: Arc::new(AtomicBool::new(false)),
            facts_stale: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Asks the facts loop to re-collect host facts soon (coalesced): a
    /// finished command started or stopped something that listens on the
    /// host, so the stored listening ports may be stale.
    pub fn facts_changed(&self) {
        self.facts_stale.notify_one();
    }

    async fn send(&self, env: pb::Envelope) -> Result<(), CommandError> {
        if self.closed.is_cancelled() {
            return Err(CommandError::Disconnected);
        }
        self.outbound
            .send(Ok(env))
            .await
            .map_err(|_| CommandError::Disconnected)
    }

    /// Registers interest in a request's frames.
    pub fn attach(&self, request_id: String) -> Frames {
        let (tx, rx) = mpsc::unbounded_channel();
        let queued = Arc::new(AtomicUsize::new(0));
        if let Ok(mut r) = self.requests.lock() {
            r.insert(
                request_id,
                FrameTx {
                    tx,
                    queued: queued.clone(),
                    dropped: (0, 0),
                },
            );
        }
        Frames { rx, queued }
    }

    /// Stops routing a request's frames.
    pub fn detach(&self, request_id: &str) {
        if let Ok(mut r) = self.requests.lock() {
            r.remove(request_id);
        }
    }

    /// Sends a command and returns its frames.
    pub async fn start(
        &self,
        request_id: String,
        command: pb::Command,
    ) -> Result<Frames, CommandError> {
        let rx = self.attach(request_id.clone());
        if let Err(e) = self
            .send(envelope(&request_id, Payload::Command(command)))
            .await
        {
            self.detach(&request_id);
            return Err(e);
        }
        Ok(rx)
    }

    /// Sends a frame that belongs to no command (log batch acks) or input
    /// for an interactive request (`ChannelInput`, `request_id` set).
    pub async fn send_payload(
        &self,
        request_id: &str,
        payload: Payload,
    ) -> Result<(), CommandError> {
        self.send(envelope(request_id, payload)).await
    }

    /// Asks the agent to cancel a request.
    pub async fn cancel(&self, request_id: &str, reason: &str) {
        let _ = self
            .send(envelope(
                request_id,
                Payload::Cancel(pb::Cancel {
                    reason: reason.to_owned(),
                }),
            ))
            .await;
    }

    /// Runs a command directly on this stream (no database row): for the
    /// collectors and quick probes. Cancels it on the agent on timeout.
    pub async fn request(
        &self,
        command: &AgentCommand,
        timeout: Duration,
    ) -> Result<pb::CommandResult, CommandError> {
        let request_id = Uuid::now_v7().to_string();
        let mut rx = self
            .start(request_id.clone(), command.to_proto(Some(timeout), None))
            .await?;
        // A caller dropped mid-request (its task aborted, a select! arm
        // lost) must not leave the routing entry and its channel behind.
        let mut guard = RequestGuard {
            handle: self,
            request_id: &request_id,
            done: false,
        };
        let deadline = tokio::time::Instant::now() + timeout + Duration::from_secs(2);
        loop {
            let frame = tokio::select! {
                () = tokio::time::sleep_until(deadline) => {
                    guard.done = true;
                    self.cancel(&request_id, "timed out").await;
                    self.detach(&request_id);
                    return Err(CommandError::Protocol("no reply before the timeout".into()));
                }
                f = rx.recv() => f,
            };
            match frame {
                Some(Frame::Result(r)) => {
                    guard.done = true;
                    return Ok(*r);
                }
                Some(Frame::Progress(_) | Frame::Log(_)) => {}
                Some(Frame::Disconnected) | None => {
                    guard.done = true;
                    return Err(CommandError::Disconnected);
                }
            }
        }
    }

    /// Routes a frame to its request. Returns false when no request on this
    /// stream is waiting for it.
    fn route(&self, request_id: &str, frame: Frame) -> bool {
        let terminal = matches!(frame, Frame::Result(_));
        let Ok(mut r) = self.requests.lock() else {
            return false;
        };
        match r.get_mut(request_id) {
            Some(tx) => {
                match frame {
                    Frame::Log(c) => {
                        let len = c.data.len();
                        if tx.queued.load(Ordering::Acquire) + len > MAX_QUEUED_OUTPUT {
                            if tx.dropped == (0, 0) {
                                tracing::warn!(server = %self.server_id, request_id,
                                    "command output arrives faster than it is stored; dropping output");
                            }
                            tx.dropped.0 += 1;
                            tx.dropped.1 += u64::try_from(len).unwrap_or(u64::MAX);
                            return true;
                        }
                        // Output fits again: mark the gap first.
                        tx.flush_dropped(self.server_id, request_id);
                        tx.send_output(c);
                    }
                    frame => {
                        if terminal {
                            tx.flush_dropped(self.server_id, request_id);
                        }
                        let _ = tx.tx.send(frame);
                    }
                }
                if terminal {
                    r.remove(request_id);
                }
                true
            }
            None => {
                tracing::debug!(server = %self.server_id, request_id, "frame for an unknown request");
                false
            }
        }
    }

    fn disconnect_all(&self) {
        if let Ok(mut r) = self.requests.lock() {
            for (_, tx) in r.drain() {
                let _ = tx.tx.send(Frame::Disconnected);
            }
        }
    }

    /// Ends the stream with `UNAVAILABLE` (the agent reconnects).
    pub fn close(&self, reason: &str) {
        self.end(Status::unavailable(reason.to_owned()));
    }

    /// Tells the agent it was removed, then ends the stream with
    /// `PERMISSION_DENIED` (the agent deletes its identity and stops).
    /// Returns whether this ended a live stream: false if it was already
    /// closing or decommissioned (atomically, so concurrent callers never
    /// both get true).
    pub fn decommission(&self, reason: &str) -> bool {
        if self.decommissioned.swap(true, Ordering::AcqRel) {
            return false;
        }
        let live = !self.closed.is_cancelled();
        let env = envelope(
            "",
            Payload::Decommission(pb::Decommission {
                reason: reason.to_owned(),
            }),
        );
        let _ = self.outbound.try_send(Ok(env));
        self.end(Status::permission_denied(reason.to_owned()));
        live
    }

    fn end(&self, status: Status) {
        if let Ok(mut s) = self.close_status.lock()
            && s.is_none()
        {
            *s = Some(status);
        }
        self.closed.cancel();
    }
}

/// Forgets an unfinished [`SessionHandle::request`] whose future was
/// dropped, and asks the agent to cancel it (best effort, without waiting).
struct RequestGuard<'a> {
    handle: &'a SessionHandle,
    request_id: &'a str,
    done: bool,
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        self.handle.detach(self.request_id);
        if !self.handle.closed.is_cancelled() {
            let _ = self.handle.outbound.try_send(Ok(envelope(
                self.request_id,
                Payload::Cancel(pb::Cancel {
                    reason: "abandoned".to_owned(),
                }),
            )));
        }
    }
}

/// The `AgentControl` service.
#[derive(Debug, Clone)]
pub struct ControlService {
    hub: AgentHub,
}

impl ControlService {
    /// Wraps the hub.
    #[must_use]
    pub fn new(hub: AgentHub) -> Self {
        Self { hub }
    }
}

fn peer<T>(req: &Request<T>) -> Result<(PeerInfo, ServerId), Status> {
    let info = req
        .extensions()
        .get::<PeerInfo>()
        .copied()
        .ok_or_else(|| Status::unauthenticated("no verified client certificate"))?;
    let id = info
        .server_id
        .ok_or_else(|| Status::unauthenticated("no verified client certificate"))?;
    Ok((info, id))
}

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "agent control error");
    Status::internal("internal error")
}

// Bound memory independently of the number of connected workers.
static SNAPSHOT_TRANSFERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

// Wait briefly for matrix siblings, leaving time for the transfer within
// the agent's 50-second RPC budget. Only authorized requests may queue.
async fn snapshot_permit() -> Result<tokio::sync::SemaphorePermit<'static>, Status> {
    tokio::time::timeout(Duration::from_secs(15), SNAPSHOT_TRANSFERS.acquire())
        .await
        .map_err(|_| Status::resource_exhausted("cache busy"))?
        .map_err(|_| Status::unavailable("cache offline"))
}

impl ControlService {
    async fn cache_peer<T: Sync>(&self, request: &Request<T>) -> Result<ServerId, Status> {
        let (info, server) = peer(request)?;
        if self.hub.is_revoked(server) {
            return Err(Status::permission_denied("this server was removed"));
        }
        check_cert(&self.hub, &info, server, CertUse::Stream).await?;
        Ok(server)
    }
}

type SessionStream = Pin<Box<dyn Stream<Item = Result<pb::Envelope, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl pb::agent_control_server::AgentControl for ControlService {
    type SessionStream = SessionStream;
    type RestoreRunnerCacheStream =
        Pin<Box<dyn Stream<Item = Result<pb::RunnerCacheChunk, Status>> + Send>>;
    type FetchBuildContextStream = crate::deploy::cli_build::ContextStream;

    async fn restore_runner_cache(
        &self,
        request: Request<pb::RunnerCacheRequest>,
    ) -> Result<Response<Self::RestoreRunnerCacheStream>, Status> {
        let server = self.cache_peer(&request).await?;
        let command = request
            .get_ref()
            .command_id
            .parse::<AgentCommandId>()
            .map_err(|_| Status::invalid_argument("invalid command"))?;
        if !snapshots::snapshot_allowed(self.hub.pool(), server, command)
            .await
            .map_err(internal)?
        {
            return Err(Status::permission_denied("no active cache grant"));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        let permit = snapshot_permit().await?;
        let bytes = snapshots::restore_snapshot(self.hub.pool(), server, command)
            .await
            .map_err(internal)?
            .unwrap_or_default();
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout_at(deadline, async {
                for chunk in bytes.chunks(kubeify_proto::RUNNER_CACHE_CHUNK) {
                    if tx
                        .send(Ok(pb::RunnerCacheChunk {
                            data: chunk.to_vec(),
                            ..Default::default()
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                let _ = tx
                    .send(Ok(pb::RunnerCacheChunk {
                        complete: true,
                        ..Default::default()
                    }))
                    .await;
            })
            .await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn save_runner_cache(
        &self,
        request: Request<Streaming<pb::RunnerCacheChunk>>,
    ) -> Result<Response<pb::RunnerCacheSaved>, Status> {
        let server = self.cache_peer(&request).await?;
        let mut input = request.into_inner();
        let header = tokio::time::timeout(Duration::from_secs(5), input.message())
            .await
            .map_err(|_| Status::deadline_exceeded("cache header timed out"))??
            .ok_or_else(|| Status::invalid_argument("missing header"))?;
        if header.complete || !header.data.is_empty() {
            return Err(Status::invalid_argument("expected command header"));
        }
        let command = header
            .command_id
            .parse::<AgentCommandId>()
            .map_err(|_| Status::invalid_argument("invalid command"))?;
        if !snapshots::snapshot_allowed(self.hub.pool(), server, command)
            .await
            .map_err(internal)?
        {
            return Err(Status::permission_denied("no active cache grant"));
        }
        // The first payload frame must arrive before reserving any bulk
        // memory. Hold the permit through publication, not just receipt.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(44);
        let (_permit, data) = tokio::time::timeout_at(deadline, async {
            let mut permit = None;
            let mut data = Vec::new();
            while let Some(chunk) = input.message().await? {
                if chunk.complete && chunk.data.is_empty() && !data.is_empty() {
                    return Ok((permit, data));
                }
                if chunk.complete
                    || !chunk.command_id.is_empty()
                    || chunk.data.is_empty()
                    || chunk.data.len() > kubeify_proto::RUNNER_CACHE_CHUNK
                    || data.len() + chunk.data.len() > kubeify_proto::RUNNER_CACHE_LIMIT
                {
                    return Err(Status::invalid_argument("invalid cache chunk"));
                }
                if permit.is_none() {
                    permit = Some(snapshot_permit().await?);
                }
                data.extend(chunk.data);
            }
            Err(Status::invalid_argument("incomplete snapshot"))
        })
        .await
        .map_err(|_| Status::deadline_exceeded("cache transfer timed out"))??;
        if !snapshots::save_snapshot(self.hub.pool(), server, command, &data)
            .await
            .map_err(internal)?
        {
            return Err(Status::permission_denied("cache grant withdrawn"));
        }
        Ok(Response::new(pb::RunnerCacheSaved {}))
    }

    async fn fetch_build_context(
        &self,
        request: Request<pb::BuildContextRequest>,
    ) -> Result<Response<Self::FetchBuildContextStream>, Status> {
        let server = self.cache_peer(&request).await?;
        let stream =
            crate::deploy::cli_build::serve(self.hub.pool(), server, request.get_ref()).await?;
        Ok(Response::new(stream))
    }

    async fn session(
        &self,
        request: Request<Streaming<pb::Envelope>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        let (info, server_id) = peer(&request)?;
        if self.hub.is_revoked(server_id) {
            return Err(Status::permission_denied("this server was removed"));
        }
        // Only the server's current certificate opens streams.
        let serial = check_cert(&self.hub, &info, server_id, CertUse::Stream).await?;
        let mut inbound = request.into_inner();
        // The first frame must be Hello.
        let first = tokio::time::timeout(Duration::from_secs(10), inbound.message())
            .await
            .map_err(|_| Status::deadline_exceeded("expected hello"))??;
        let Some(pb::Envelope {
            payload: Some(Payload::Hello(hello)),
            ..
        }) = first
        else {
            return Err(Status::invalid_argument("the first frame must be hello"));
        };
        let (tx, rx) = mpsc::channel(256);
        let handle = SessionHandle::new(server_id, tx);
        let hub = self.hub.clone();
        let opened = open(&hub, &handle, &hello, &serial).await?;
        tracing::info!(
            server = %server_id,
            peer = %info.remote,
            agent_version = %hello.agent.as_ref().map(|a| a.agent_version.as_str()).unwrap_or(""),
            "agent connected"
        );
        // The address the control plane sees the node connect from (PROXY
        // header or TCP peer) is what peers should prefer for its endpoint.
        let observer = hub.clone();
        let ip = info.remote.ip();
        tokio::spawn(async move {
            let r = async {
                let mut tx = observer.pool().begin().await.map_err(DbError::from)?;
                observer
                    .mesh()
                    .observe_address(&mut tx, server_id, ip)
                    .await?;
                tx.commit().await.map_err(DbError::from)?;
                Ok::<(), super::mesh::MeshError>(())
            }
            .await;
            if let Err(e) = r {
                tracing::debug!(server = %server_id, error = %e, "cannot record the agent's address");
            }
        });
        tokio::spawn(run(hub, handle, inbound, opened));
        let closer = rx;
        Ok(Response::new(Box::pin(ReceiverStream::new(closer))))
    }

    async fn renew_certificate(
        &self,
        request: Request<pb::RenewCertificateRequest>,
    ) -> Result<Response<pb::EnrollResponse>, Status> {
        let (info, server_id) = peer(&request)?;
        let hub = &self.hub;
        if hub.is_revoked(server_id) {
            return Err(Status::permission_denied("this server was removed"));
        }
        if let Err(retry) = hub.renew_limiter.check(&server_id) {
            tracing::warn!(server = %server_id, "certificate renewal rate limited");
            return Err(Status::resource_exhausted(format!(
                "too many certificate renewals; retry in {retry} s"
            )));
        }
        let presented = info
            .cert_fingerprint
            .ok_or_else(|| Status::unauthenticated("no verified client certificate"))?;
        let req = request.into_inner();
        let now = time::OffsetDateTime::now_utc();
        let mut tx = hub.pool().begin().await.map_err(internal)?;
        let server = db::lock_server(&mut tx, server_id)
            .await
            .map_err(internal)?
            .filter(|s| s.removed_at.is_none())
            .ok_or_else(|| Status::permission_denied("this server was removed"))?;
        // Only the server's current certificate may renew — or the one the
        // agent last proved it holds while the certificate that replaced it
        // was not acknowledged yet (the agent may have lost the response).
        // A superseded certificate (e.g. a copy taken from the host earlier)
        // cannot mint new ones.
        let presented = db::certificate_by_fingerprint(&mut *tx, server_id, &presented)
            .await
            .map_err(internal)?;
        let state = db::CertState {
            current_serial: server.cert_serial.clone(),
            acked_serial: db::cert_state(&mut *tx, server_id)
                .await
                .map_err(internal)?
                .and_then(|c| c.acked_serial),
            removed: false,
        };
        let presented_serial = presented.as_ref().map(|c| c.serial.as_str());
        if let Err(why) = cert_allowed(presented_serial, &state, CertUse::Renew) {
            drop(tx);
            refuse_renewal(
                hub,
                server_id,
                &server.name,
                &info,
                presented.as_ref(),
                why.message(),
            )
            .await;
            return Err(Status::failed_precondition(why.message()));
        }
        // The last acknowledged certificate renewing again (a lost
        // response): bounded, so a copy of it cannot mint certificates
        // forever.
        if let Some(serial) = presented_serial
            && state.current_serial.as_deref() != Some(serial)
        {
            let (count, first) = db::successors_of(&mut *tx, server_id, serial)
                .await
                .map_err(internal)?;
            if !pending_renewal_allowed(count, first, now) {
                drop(tx);
                let why = CertRefusal::PendingTooLong;
                refuse_renewal(
                    hub,
                    server_id,
                    &server.name,
                    &info,
                    presented.as_ref(),
                    why.message(),
                )
                .await;
                return Err(Status::failed_precondition(why.message()));
            }
        }
        // Presenting the current certificate over TLS proves the agent
        // holds it: from now on the ones before it are refused.
        if let Some(serial) = presented_serial
            && state.current_serial.as_deref() == Some(serial)
        {
            db::ack_certificate(&mut *tx, server_id, serial)
                .await
                .map_err(internal)?;
        }
        let issued = hub
            .ca()
            .issue_node(
                &req.csr_der,
                NodeIdentity::Server(server_id),
                hub.config().node_cert_validity,
                now,
            )
            .map_err(|e| match e {
                crate::ca::CaError::BadCsr(m) => Status::invalid_argument(m),
                other => internal(other),
            })?;
        db::record_certificate(
            &mut tx,
            &db::NewServerCertificate {
                serial: &issued.serial,
                server_id,
                fingerprint_sha256: &issued.fingerprint,
                issuer_id: issued.issuer_id,
                not_before: issued.not_before,
                not_after: issued.not_after,
                reason: "renew",
            },
        )
        .await
        .map_err(internal)?;
        db::insert_event(
            &mut *tx,
            server_id,
            "cert_renewed",
            &format!("certificate renewed until {}", issued.not_after.date()),
            Some(hub.instance_id()),
        )
        .await
        .map_err(internal)?;
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "server.certificate_renew",
                AuditTarget::instance("server", Some(server_id.to_string()), server.name.clone()),
            )
            .metadata(serde_json::json!({
                "serial": issued.serial,
                "previous_serial": presented.as_ref().map(|c| c.serial.clone()),
                "not_after": issued.not_after.unix_timestamp(),
                "peer": info.remote.ip().to_string(),
            })),
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        tracing::info!(server = %server_id, not_after = %issued.not_after, "renewed a node certificate");
        Ok(Response::new(pb::EnrollResponse {
            server_id: server_id.to_string(),
            certificate_chain_der: issued.chain_der,
            ca_bundle_der: hub.ca().trust_bundle(),
            certificate_not_after: Some(commands::proto_time(issued.not_after)),
            control_endpoints: hub.control_endpoints(),
            server_name: server.name,
            mesh: None,
            control_server_name: CONTROL_SERVER_NAME.to_owned(),
            shared: None,
        }))
    }
}

/// What a certificate is presented for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertUse {
    /// Opening a control or relay stream.
    Stream,
    /// `RenewCertificate`.
    Renew,
    /// `Enrollment.LocateControl`.
    Locate,
}

/// Why a certificate was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertRefusal {
    /// Not issued to this server.
    Unknown,
    /// A renewal replaced it and the agent has not confirmed holding the
    /// new certificate yet: it must renew first (lost renewal response).
    RenewalPending,
    /// Replaced by a newer certificate the agent already confirmed: a copy
    /// of an old identity.
    Superseded,
    /// The last acknowledged certificate renewed too often, or for too long,
    /// without the agent ever confirming a successor.
    PendingTooLong,
}

/// Most renewals the last acknowledged certificate may make while none of
/// its successors is acknowledged (a lost response is retried a few times,
/// not forever).
pub(crate) const MAX_PENDING_RENEWALS: i64 = 3;
/// How long after its first unacknowledged successor was issued the last
/// acknowledged certificate may still renew.
pub(crate) const PENDING_RENEWAL_WINDOW: time::Duration = time::Duration::hours(24);

/// Whether the last acknowledged certificate may renew once more, given
/// its unacknowledged successors (`count`, the first issued at `first`).
pub(crate) fn pending_renewal_allowed(
    count: i64,
    first: Option<time::OffsetDateTime>,
    now: time::OffsetDateTime,
) -> bool {
    count < MAX_PENDING_RENEWALS && first.is_none_or(|t| now - t <= PENDING_RENEWAL_WINDOW)
}

impl CertRefusal {
    /// Message for the agent (stable prefixes the agent matches on).
    #[must_use]
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Unknown => "this certificate is not on record for this server",
            Self::RenewalPending => {
                "renewal pending: a renewal replaced this certificate; renew it before opening \
                 streams"
            }
            Self::Superseded => {
                "this certificate was superseded by a newer one and can no longer be used or \
                 renewed"
            }
            Self::PendingTooLong => {
                "this certificate was replaced and its successors were never confirmed; it can no \
                 longer renew (if this server's identity was copied, remove the server and join \
                 it again)"
            }
        }
    }
}

/// Whether a presented certificate (its serial, if issued to the server)
/// may be used for `what`: the current certificate always; the last
/// acknowledged one only to renew (or locate the control plane) while the
/// certificate that replaced it is unacknowledged; anything else never.
pub(crate) fn cert_allowed(
    presented: Option<&str>,
    state: &db::CertState,
    what: CertUse,
) -> Result<(), CertRefusal> {
    let Some(p) = presented else {
        return Err(CertRefusal::Unknown);
    };
    if state.current_serial.as_deref() == Some(p) {
        return Ok(());
    }
    let pending = state.acked_serial.as_deref() == Some(p);
    match (what, pending) {
        (CertUse::Renew | CertUse::Locate, true) => Ok(()),
        (CertUse::Stream, true) => Err(CertRefusal::RenewalPending),
        (_, false) => Err(CertRefusal::Superseded),
    }
}

/// Checks the certificate a stream (control or relay) was opened with;
/// returns its serial. Refusals of superseded certificates are security
/// events (recorded at most every ten minutes per server).
pub(crate) async fn check_cert(
    hub: &AgentHub,
    info: &PeerInfo,
    server: ServerId,
    what: CertUse,
) -> Result<String, Status> {
    let fp = info
        .cert_fingerprint
        .ok_or_else(|| Status::unauthenticated("no verified client certificate"))?;
    let presented = db::certificate_by_fingerprint(hub.pool(), server, &fp)
        .await
        .map_err(internal)?;
    let state = db::cert_state(hub.pool(), server)
        .await
        .map_err(internal)?
        .filter(|s| !s.removed)
        .ok_or_else(|| Status::permission_denied("this server was removed"))?;
    let serial = presented.as_ref().map(|c| c.serial.clone());
    match cert_allowed(serial.as_deref(), &state, what) {
        Ok(()) => Ok(serial.unwrap_or_default()),
        Err(r @ CertRefusal::RenewalPending) => Err(Status::failed_precondition(r.message())),
        Err(r) => {
            superseded_event(hub, server, info, serial.as_deref(), what).await;
            Err(Status::failed_precondition(r.message()))
        }
    }
}

/// Records (rate limited) that a superseded or unknown certificate tried to
/// open a stream.
async fn superseded_event(
    hub: &AgentHub,
    server: ServerId,
    info: &PeerInfo,
    serial: Option<&str>,
    what: CertUse,
) {
    tracing::warn!(server = %server, peer = %info.remote, ?what,
        "refused a superseded node certificate");
    let r = async {
        let recent = db::last_event_at(hub.pool(), server, "cert_superseded")
            .await?
            .is_some_and(|t| t > time::OffsetDateTime::now_utc() - time::Duration::minutes(10));
        if recent {
            return Ok(());
        }
        let name = db::get_server(hub.pool(), server)
            .await?
            .map(|s| s.name)
            .unwrap_or_default();
        let mut tx = hub.pool().begin().await?;
        let used = match what {
            CertUse::Stream => "connect",
            CertUse::Renew => "renew",
            CertUse::Locate => "find the main Kubeify server",
        };
        db::insert_event(
            &mut *tx,
            server,
            "cert_superseded",
            &format!(
                "Kubeify refused an attempt from {} to {used} using an outdated certificate. If someone copied this server’s identity, remove it and join it again.",
                info.remote.ip()
            ),
            Some(hub.instance_id()),
        )
        .await?;
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "server.certificate_superseded",
                AuditTarget::instance("server", Some(server.to_string()), name),
            )
            .metadata(serde_json::json!({
                "presented_serial": serial,
                "use": used,
                "peer": info.remote.ip().to_string(),
            })),
        )
        .await?;
        tx.commit().await?;
        Ok::<(), DbError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot record a refused certificate");
    }
}

/// The agent reports its edge's status on its own: it moved the HTTPS port
/// (the installer's Traefik took or released it), or it (re)connected.
/// Record the front door it reported; when it changed, re-sync the server
/// (its origin plan depends on who holds 443).
async fn on_edge_status(hub: &AgentHub, server: ServerId, s: &pb::EdgeRoutingStatus) {
    let Ok(revision) = i64::try_from(s.applied_revision) else {
        return;
    };
    match kubeify_db::routing::record_edge_report(
        hub.pool(),
        server,
        revision,
        s.front_door,
        &s.warnings,
        &s.published,
    )
    .await
    {
        Ok(Some(true)) => {
            tracing::info!(server = %server, front_door = s.front_door, "the edge's front door changed");
            hub.routing_changed(super::RoutingEvent::Connected(server));
        }
        // The status every (re)connect sends: nothing new.
        Ok(Some(false)) => {}
        Ok(None) => {
            tracing::debug!(server = %server, "ignoring an edge status of an older revision")
        }
        Err(e) => tracing::warn!(server = %server, error = %e, "cannot record the edge status"),
    }
}

/// The agent says what Tailscale can do on its server (decision n94):
/// recorded, and passed on when it changed (managed DNS records name the
/// tailnet addresses). The state is taken as the agent's word: it only
/// explains why a domain cannot be reached and never opens anything.
async fn on_tailscale_status(hub: &AgentHub, server: ServerId, s: &pb::TailscaleStatus) {
    let clip = |t: &str, n: usize| -> String { t.chars().take(n).collect() };
    let state = match s.state.as_str() {
        k @ ("not_installed" | "logged_out" | "too_old" | "conflict" | "ready") => k,
        other => {
            tracing::debug!(server = %server, state = %clip(other, 40), "unknown Tailscale state");
            return;
        }
    };
    let row = kubeify_db::tailscale::ServerTailscale {
        server_id: server,
        state: state.to_owned(),
        version: clip(&s.version, 64),
        // They become DNS records: addresses only, and none that is not a
        // tailnet's.
        addresses: s
            .addresses
            .iter()
            .filter_map(|a| a.parse::<std::net::IpAddr>().ok())
            .filter(|a| tailnet_address(hub, *a))
            .take(8)
            .map(|a| a.to_string())
            .collect(),
        dns_name: clip(&s.dns_name, 253),
        message: clip(&s.message, 1000),
    };
    match kubeify_db::tailscale::put_status(hub.pool(), &row).await {
        Ok(true) => hub.routing_changed(super::RoutingEvent::Tailscale),
        Ok(false) => {}
        Err(e) => tracing::warn!(server = %server, error = %e, "cannot record the Tailscale state"),
    }
}

/// Whether `ip` is an address Tailscale (or a Headscale with
/// `agent.mesh.tailscale_prefixes`) gives its devices.
fn tailnet_address(hub: &AgentHub, ip: std::net::IpAddr) -> bool {
    kubeify_core::routing::model::TAILNET_RANGES
        .iter()
        .filter_map(|r| r.parse::<ipnet::IpNet>().ok())
        .chain(hub.config().mesh.tailscale_prefixes.iter().copied())
        .any(|n| n.contains(&ip))
}

/// Visitors asked the server for names nothing is linked to: the
/// certificates leader checks them and orders certificates for the page
/// they got (decision n92).
async fn on_unlinked_hosts(hub: &AgentHub, server: ServerId, hostnames: &[String]) {
    use crate::certs::{EdgeTarget, unlinked};
    let names = unlinked::reportable(hostnames);
    if names.is_empty() {
        return;
    }
    let r = async {
        let Some(srv) = db::get_server(hub.pool(), server).await? else {
            return Ok(());
        };
        // On a control-plane host HTTPS may end at the installer's Traefik
        // while port 80 is always the edge's.
        let mut targets = vec![EdgeTarget::Edge.as_str().to_owned()];
        if srv.is_control_plane {
            targets.push(EdgeTarget::ControlPlane.as_str().to_owned());
        }
        let mut conn = hub.pool().acquire().await?;
        let linked = kubeify_db::certs::linked_names(&mut *conn, &names).await?;
        let names: Vec<String> = names.into_iter().filter(|n| !linked.contains(n)).collect();
        if kubeify_db::certs::report_unlinked_hosts(
            &mut conn,
            server,
            &targets,
            &names,
            unlinked::LIMITS,
        )
        .await?
        {
            kubeify_db::certs::notify_changed(&mut conn).await?;
        }
        Ok::<(), kubeify_db::DbError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(server = %server, error = %e, "cannot record unlinked host names");
    }
}

/// The agent says it stored the certificate with SHA-256 `fp` (after a
/// renewal on this stream).
async fn on_certificate_ack(hub: &AgentHub, server: ServerId, fp: &[u8]) {
    let r = async {
        let Some(c) = db::certificate_by_fingerprint(hub.pool(), server, fp).await? else {
            tracing::warn!(server = %server, "the agent acknowledged an unknown certificate");
            return Ok(());
        };
        if !db::ack_certificate(hub.pool(), server, &c.serial).await? {
            tracing::warn!(server = %server, serial = %c.serial,
                "the agent acknowledged a certificate that is not current");
            db::insert_event(
                hub.pool(),
                server,
                "cert_superseded",
                "The server confirmed an outdated certificate after another renewal. If someone copied this server’s identity, remove it and join it again.",
                Some(hub.instance_id()),
            )
            .await?;
        }
        Ok::<(), DbError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot record a certificate acknowledgement");
    }
}

/// Records a refused renewal (security event + audit).
async fn refuse_renewal(
    hub: &AgentHub,
    server: ServerId,
    name: &str,
    info: &PeerInfo,
    presented: Option<&db::IssuedCertificate>,
    why: &str,
) {
    tracing::warn!(server = %server, peer = %info.remote, reason = why,
        "refused a certificate renewal with a superseded certificate");
    let r = async {
        let mut tx = hub.pool().begin().await?;
        db::insert_event(
            &mut *tx,
            server,
            "cert_renew_refused",
            &format!(
                "Kubeify refused to renew the certificate for {}. Details: {why}",
                info.remote.ip()
            ),
            Some(hub.instance_id()),
        )
        .await?;
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "server.certificate_renew_denied",
                AuditTarget::instance("server", Some(server.to_string()), name),
            )
            .metadata(serde_json::json!({
                "presented_serial": presented.map(|c| c.serial.clone()),
                "reason": why,
                "peer": info.remote.ip().to_string(),
            })),
        )
        .await?;
        tx.commit().await?;
        Ok::<(), DbError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot record a refused certificate renewal");
    }
}

struct Opened {
    reattached: Vec<db::CommandRecord>,
}

async fn open(
    hub: &AgentHub,
    handle: &SessionHandle,
    hello: &pb::Hello,
    serial: &str,
) -> Result<Opened, Status> {
    let agent = hello.agent.clone().unwrap_or_default();
    let in_flight: Vec<Uuid> = hello
        .in_flight_request_ids
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    let mut tx = hub.pool().begin().await.map_err(internal)?;
    let previous = db::open_session(
        &mut tx,
        &db::SessionOpen {
            server_id: handle.server_id,
            instance: hub.instance_id(),
            session_id: handle.session_id,
            agent_version: &agent.agent_version,
            hostname: &agent.hostname,
            os_id: &agent.os_id,
            os_version: &agent.os_version,
            arch: &agent.arch,
            capabilities: &hello.capabilities,
        },
    )
    .await
    .map_err(internal)?;
    let Some(db::SessionOpened {
        previous,
        previous_capabilities,
    }) = previous
    else {
        // Removed (or unknown) between the handshake and now.
        return Err(Status::permission_denied("this server was removed"));
    };
    // An agent that starts (or stops) announcing the routing capability
    // joins (or leaves) every other server's forwarding and trusted peers
    // (decision n60): all of them re-sync, not only this one.
    let announces = |caps: &[String]| {
        caps.iter()
            .any(|c| c == kubeify_core::routing::model::MESH_INGRESS_CAPABILITY)
    };
    let routing_peers_changed = announces(&previous_capabilities) != announces(&hello.capabilities);
    // Re-check under the server row's lock (renewals take it too): a
    // renewal that committed after the handshake check replaced this
    // certificate, so it opens no stream.
    let state = db::cert_state(&mut *tx, handle.server_id)
        .await
        .map_err(internal)?
        .filter(|s| !s.removed)
        .ok_or_else(|| Status::permission_denied("this server was removed"))?;
    if let Err(why) = cert_allowed(Some(serial), &state, CertUse::Stream) {
        return Err(Status::failed_precondition(why.message()));
    }
    // The stream was opened with the current certificate: the agent holds
    // it, so the certificates before it are refused from now on.
    db::ack_certificate(&mut *tx, handle.server_id, serial)
        .await
        .map_err(internal)?;
    let (reattached, failed) = db::reattach_commands(
        &mut tx,
        handle.server_id,
        hub.instance_id(),
        handle.session_id,
        &in_flight,
    )
    .await
    .map_err(internal)?;
    // What the agent noticed while it could not report it (bounded).
    for w in hello.warnings.iter().take(5) {
        let text: String = w.chars().take(500).collect();
        tracing::warn!(server = %handle.server_id, warning = %text, "agent warning");
        db::insert_event(
            &mut *tx,
            handle.server_id,
            "agent_warning",
            &text,
            Some(hub.instance_id()),
        )
        .await
        .map_err(internal)?;
    }
    if previous != ServerStatus::Online {
        let message = if previous == ServerStatus::Pending {
            "The server connected for the first time."
        } else {
            "The server reconnected."
        };
        db::insert_event(
            &mut *tx,
            handle.server_id,
            "online",
            message,
            Some(hub.instance_id()),
        )
        .await
        .map_err(internal)?;
    }
    tx.commit().await.map_err(internal)?;
    for id in failed {
        hub.announce(id, NoticeKind::Finished).await;
    }
    let assignment = hub.mesh_assignment(handle.server_id).await;
    let control_endpoints = hub.control_endpoints();
    let welcome = envelope(
        "",
        Payload::Welcome(pb::Welcome {
            protocol_version: kubeify_proto::PROTOCOL_VERSION.min(hello.protocol_version.max(1)),
            heartbeat_interval: Some(commands::proto_duration(hub.config().heartbeat_interval)),
            instance_id: hub.instance_id().to_string(),
            control_endpoints: control_endpoints.clone(),
            server_id: handle.server_id.to_string(),
            mesh: assignment.as_ref().map(|a| a.proto.clone()),
        }),
    );
    if handle.outbound.send(Ok(welcome)).await.is_err() {
        // Nothing was registered yet; give the server row back.
        let _ = db::close_session(hub.pool(), handle.server_id, handle.session_id).await;
        return Err(Status::unavailable("stream closed"));
    }
    // Only now may commands be routed to this stream.
    hub.register(handle.clone());
    if routing_peers_changed {
        hub.routing_changed(super::RoutingEvent::Changed);
    }
    if let Some(a) = &assignment {
        hub.mesh_mark_pushed(handle, a.revision, &control_endpoints);
    }
    Ok(Opened { reattached })
}

async fn run(
    hub: AgentHub,
    handle: SessionHandle,
    mut inbound: Streaming<pb::Envelope>,
    opened: Opened,
) {
    for record in opened.reattached {
        let rx = handle.attach(record.id.to_string());
        let (h, hb) = (handle.clone(), hub.clone());
        tokio::spawn(async move { hb.relay(h, record, rx, true).await });
    }
    hub.deliver_pending().await;
    let collector = tokio::spawn(collect(hub.clone(), handle.clone()));
    // Container logs shipped by the agent (stored, scrubbed, acknowledged).
    let logs = crate::ops::logs::IngestWorker::spawn(hub.clone(), handle.clone());

    let interval = hub.config().heartbeat_interval;
    let silence_limit = interval * 3 + Duration::from_secs(2);
    let mut beat = tokio::time::interval(interval);
    beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut seq: u64 = 0;
    let mut last_heard = tokio::time::Instant::now();
    let mut last_touch = tokio::time::Instant::now();
    let reason: String = loop {
        tokio::select! {
            () = handle.closed.cancelled() => break "The main Kubeify server closed the connection.".into(),
            () = hub.stop.cancelled() => {
                handle.close("The main Kubeify server is shutting down.");
                break "shutting down".into();
            }
            _ = beat.tick() => {
                if last_heard.elapsed() > silence_limit {
                    handle.close("The server stopped checking in.");
                    break "The server didn’t check in on time.".into();
                }
                seq += 1;
                let env = envelope("", Payload::Heartbeat(pb::Heartbeat { sequence: seq, running_commands: 0 }));
                if handle.outbound.send(Ok(env)).await.is_err() {
                    break "The connection closed.".into();
                }
            }
            msg = inbound.message() => match msg {
                Ok(Some(env)) => {
                    last_heard = tokio::time::Instant::now();
                    let request_id = env.request_id;
                    match env.payload {
                        Some(Payload::Heartbeat(_)) => {
                            // Persist (and check the stream is still the
                            // server's current one) every few heartbeats.
                            if last_touch.elapsed() >= super::touch_interval(interval) {
                                last_touch = tokio::time::Instant::now();
                                match db::touch_session(hub.pool(), handle.server_id, handle.session_id).await {
                                    Ok(true) => {}
                                    Ok(false) => {
                                        handle.close("A newer connection replaced this one.");
                                        break "superseded".into();
                                    }
                                    Err(e) => tracing::warn!(error = %e, "cannot record heartbeat"),
                                }
                            }
                        }
                        Some(Payload::Progress(p)) => {
                            handle.route(&request_id, Frame::Progress(p));
                        }
                        Some(Payload::LogChunk(c)) => {
                            handle.route(&request_id, Frame::Log(c));
                        }
                        Some(Payload::CommandResult(r)) => {
                            if !handle.route(&request_id, Frame::Result(Box::new(r.clone()))) {
                                hub.finish_orphan(handle.server_id, &request_id, &r).await;
                            }
                        }
                        Some(Payload::LogBatch(b)) => logs.submit(b),
                        Some(Payload::CertificateAck(a)) => {
                            on_certificate_ack(&hub, handle.server_id, &a.fingerprint_sha256).await;
                        }
                        Some(Payload::EdgeStatus(s)) => {
                            on_edge_status(&hub, handle.server_id, &s).await;
                        }
                        Some(Payload::TailscaleStatus(s)) => {
                            on_tailscale_status(&hub, handle.server_id, &s).await;
                        }
                        Some(Payload::UnlinkedHosts(u)) => {
                            on_unlinked_hosts(&hub, handle.server_id, &u.hostnames).await;
                        }
                        Some(Payload::Hello(_)) => tracing::debug!("ignoring a repeated hello"),
                        _ => tracing::debug!("ignoring an unexpected frame from the agent"),
                    }
                }
                Ok(None) => break "The server closed the connection.".into(),
                Err(status) => break format!("The connection failed. Details: {}", status.message()),
            },
        }
    };
    collector.abort();
    drop(logs);
    hub.unregister(&handle);
    handle.disconnect_all();
    // End the response stream with the recorded status.
    let status = handle
        .close_status
        .lock()
        .ok()
        .and_then(|mut s| s.take())
        .unwrap_or_else(|| Status::unavailable("session ended"));
    let _ = handle.outbound.try_send(Err(status));
    match db::close_session(hub.pool(), handle.server_id, handle.session_id).await {
        Ok(true) => {
            let _ = db::insert_event(
                hub.pool(),
                handle.server_id,
                "offline",
                &format!("disconnected: {reason}"),
                Some(hub.instance_id()),
            )
            .await;
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "cannot record the end of an agent session"),
    }
    tracing::info!(server = %handle.server_id, %reason, "agent disconnected");
}

/// Samples metrics every `agent.metrics_interval` and host facts every
/// `agent.facts_interval` (and both right away), and the mesh status every
/// `agent.metrics_interval`, each on its own schedule: the allocator and the
/// control endpoints depend on the mesh status and the host facts, and they
/// must not wait behind metrics, which can take minutes on a slow Docker
/// daemon (`system df`).
async fn collect(hub: AgentHub, handle: SessionHandle) {
    tokio::select! {
        () = collect_samples(&hub, &handle) => {}
        () = collect_mesh(&hub, &handle) => {}
    }
}

/// The mesh (and, every fifth time, firewall) status loop of [`collect`].
async fn collect_mesh(hub: &AgentHub, handle: &SessionHandle) {
    let mut tick = tokio::time::interval(hub.config().metrics_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        hub.mesh_collect(handle, n).await;
        n = n.wrapping_add(1);
    }
}

/// How often a metrics sample includes Docker disk usage (`docker system
/// df` is slow and heavy on the host). The first sample after the agent
/// connects always does.
pub const DOCKER_DISK_INTERVAL: Duration = Duration::from_secs(3600);

/// How long the facts loop waits after [`SessionHandle::facts_changed`]
/// before collecting, so a burst of finished commands costs one collection.
const FACTS_SETTLE: Duration = Duration::from_millis(500);

/// The facts and metrics loops of [`collect`]; ends when the agent is gone.
///
/// They run side by side: a metrics sample that includes Docker disk usage
/// waits on `docker system df` (up to a minute, the first time after the
/// agent connects and then hourly), and the facts collected again after a
/// command that may have changed the host's listening ports must not wait
/// behind it.
async fn collect_samples(hub: &AgentHub, handle: &SessionHandle) {
    let cfg = hub.config();
    let metrics = metrics_loop(cfg.metrics_interval, |include_docker_disk| async move {
        let cmd = AgentCommand::Metrics {
            include_docker_disk,
        };
        match handle.request(&cmd, Duration::from_secs(60)).await {
            Ok(r) => {
                if let Some(pb::command_result::Output::Metrics(m)) = r.output {
                    let sample =
                        facts::sample_from(handle.server_id, &m, time::OffsetDateTime::now_utc());
                    if let Err(e) = db::insert_metrics(hub.pool(), &sample).await {
                        tracing::warn!(error = %e, "cannot store a metrics sample");
                    }
                }
                true
            }
            Err(CommandError::Disconnected) => false,
            Err(e) => {
                tracing::debug!(server = %handle.server_id, error = %e, "metrics unavailable");
                true
            }
        }
    });
    let facts = facts_loop(cfg.facts_interval, &handle.facts_stale, || async move {
        if let Err(e) = refresh_facts(hub, handle).await {
            tracing::debug!(server = %handle.server_id, error = %e, "host facts unavailable");
        }
    });
    tokio::select! {
        () = metrics => {}
        () = facts => {}
    }
}

/// Calls `sample(include_docker_disk)` right away and then every `every`
/// (Docker disk usage the first time and every [`DOCKER_DISK_INTERVAL`]);
/// ends when `sample` returns false (the agent is gone).
async fn metrics_loop<F, Fut>(every: Duration, mut sample: F)
where
    F: FnMut(bool) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let docker_every = (DOCKER_DISK_INTERVAL.as_secs() / every.as_secs().max(1)).max(1);
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        if !sample(n.is_multiple_of(docker_every)).await {
            return;
        }
        n = n.wrapping_add(1);
    }
}

/// Calls `refresh` right away and then every `every`, and also
/// [`FACTS_SETTLE`] after `stale` is notified. Notifications that arrive
/// while a refresh is already pending or running are coalesced into one
/// more refresh, not one each.
async fn facts_loop<F, Fut>(every: Duration, stale: &tokio::sync::Notify, mut refresh: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = stale.notified() => {
                // Commands often finish in bursts (a rollout, then its
                // edge routing): collect once after they settle.
                tokio::time::sleep(FACTS_SETTLE).await;
            }
        }
        refresh().await;
    }
}

/// Asks the agent for host facts (not stored).
pub async fn fetch_facts(handle: &SessionHandle) -> Result<pb::HostFacts, CommandError> {
    let r = handle
        .request(&AgentCommand::HostFacts, Duration::from_secs(60))
        .await?;
    let Some(pb::command_result::Output::HostFacts(f)) = r.output else {
        return Err(CommandError::Protocol(format!(
            "host_facts returned {}",
            r.error_message
        )));
    };
    Ok(f)
}

/// Asks the agent for host facts and stores them.
pub async fn refresh_facts(
    hub: &AgentHub,
    handle: &SessionHandle,
) -> Result<HostFactsView, CommandError> {
    let f = fetch_facts(handle).await?;
    let view = HostFactsView::from(&f);
    let mut json =
        serde_json::to_value(&view).map_err(|e| CommandError::Protocol(e.to_string()))?;
    // Kept with the facts for the SSRF guard (not part of the API view).
    if let Some(obj) = json.as_object_mut() {
        let addrs: Vec<String> = f
            .host_addresses
            .iter()
            .filter_map(|a| a.parse::<std::net::IpAddr>().ok())
            .take(256)
            .map(|a| a.to_string())
            .collect();
        obj.insert("host_addresses".into(), serde_json::json!(addrs));
    }
    db::set_facts(hub.pool(), handle.server_id, &json)
        .await
        .map_err(|e: DbError| CommandError::Db(e))?;
    Ok(view)
}

#[cfg(test)]
mod renewal_tests {
    use super::*;

    fn state(current: &str, acked: Option<&str>) -> db::CertState {
        db::CertState {
            current_serial: Some(current.into()),
            acked_serial: acked.map(Into::into),
            removed: false,
        }
    }

    #[test]
    fn only_the_current_certificate_opens_streams() {
        // Steady state: the current certificate was acknowledged.
        let s = state("02", Some("02"));
        for what in [CertUse::Stream, CertUse::Renew, CertUse::Locate] {
            assert_eq!(cert_allowed(Some("02"), &s, what), Ok(()));
            // A copy of an older identity is refused for everything.
            assert_eq!(
                cert_allowed(Some("01"), &s, what),
                Err(CertRefusal::Superseded)
            );
        }
        assert_eq!(
            cert_allowed(None, &s, CertUse::Stream),
            Err(CertRefusal::Unknown)
        );
    }

    #[test]
    fn a_lost_renewal_response_can_be_retried_until_acknowledged() {
        // 01 renewed into 02, but the agent never confirmed 02.
        let s = state("02", Some("01"));
        assert_eq!(cert_allowed(Some("01"), &s, CertUse::Renew), Ok(()));
        assert_eq!(cert_allowed(Some("01"), &s, CertUse::Locate), Ok(()));
        // ... but it opens no streams: renew first.
        assert_eq!(
            cert_allowed(Some("01"), &s, CertUse::Stream),
            Err(CertRefusal::RenewalPending)
        );
        // Even older certificates never.
        assert_eq!(
            cert_allowed(Some("00"), &s, CertUse::Renew),
            Err(CertRefusal::Superseded)
        );
        // Once 02 is acknowledged, 01 is done.
        let s = state("02", Some("02"));
        assert_eq!(
            cert_allowed(Some("01"), &s, CertUse::Renew),
            Err(CertRefusal::Superseded)
        );
    }

    #[test]
    fn the_pending_renewal_window_is_bounded() {
        let now = time::OffsetDateTime::now_utc();
        assert!(pending_renewal_allowed(0, None, now));
        assert!(pending_renewal_allowed(1, Some(now), now));
        assert!(pending_renewal_allowed(
            MAX_PENDING_RENEWALS - 1,
            Some(now - time::Duration::hours(1)),
            now
        ));
        // Too many unacknowledged successors.
        assert!(!pending_renewal_allowed(
            MAX_PENDING_RENEWALS,
            Some(now),
            now
        ));
        // Too long after the first one.
        assert!(!pending_renewal_allowed(
            1,
            Some(now - PENDING_RENEWAL_WINDOW - time::Duration::seconds(1)),
            now
        ));
    }
}

#[cfg(test)]
mod decommission_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn chunk(len: usize) -> pb::LogChunk {
        pb::LogChunk {
            stream: pb::log_chunk::Stream::Stdout.into(),
            data: vec![b'x'; len],
            offset: 0,
        }
    }

    /// Output beyond [`MAX_QUEUED_OUTPUT`] is dropped, and once output fits
    /// again a notice says how much went missing (each gap counted on its
    /// own); a gap at the end is reported before the result.
    #[test]
    fn dropped_output_is_counted_and_reported_when_output_resumes() {
        let (tx, _rx) = mpsc::channel(4);
        let h = SessionHandle::new(ServerId::from_uuid(Uuid::now_v7()), tx);
        let mut frames = h.attach("r".into());
        let half = MAX_QUEUED_OUTPUT / 2;
        assert!(h.route("r", Frame::Log(chunk(half))));
        assert!(h.route("r", Frame::Log(chunk(half))));
        // Full: two chunks are dropped.
        assert!(h.route("r", Frame::Log(chunk(10))));
        assert!(h.route("r", Frame::Log(chunk(20))));
        let text = |f: Option<Frame>| match f {
            Some(Frame::Log(c)) => (c.stream, String::from_utf8_lossy(&c.data).into_owned()),
            other => panic!("expected output, got {other:?}"),
        };
        assert_eq!(text(frames.try_recv()).1.len(), half);
        // The consumer catches up; the next chunk comes after the notice.
        assert!(h.route("r", Frame::Log(chunk(5))));
        assert_eq!(text(frames.try_recv()).1.len(), half);
        let (stream, notice) = text(frames.try_recv());
        assert_eq!(stream, i32::from(pb::log_chunk::Stream::System));
        assert!(
            notice.contains("Chunks lost: 2. Bytes lost: 30."),
            "{notice}"
        );
        assert_eq!(text(frames.try_recv()).1, "xxxxx");
        assert!(frames.try_recv().is_none());

        // A second gap is counted afresh and reported before the result.
        assert!(h.route("r", Frame::Log(chunk(MAX_QUEUED_OUTPUT))));
        assert!(h.route("r", Frame::Log(chunk(7))));
        assert!(h.route("r", Frame::Result(Box::default())));
        assert_eq!(text(frames.try_recv()).1.len(), MAX_QUEUED_OUTPUT);
        let (_, notice) = text(frames.try_recv());
        assert!(
            notice.contains("Chunks lost: 1. Bytes lost: 7."),
            "{notice}"
        );
        assert!(matches!(frames.try_recv(), Some(Frame::Result(_))));
    }

    /// The API handler and the NOTIFY listener revoke a removed server at
    /// the same time: exactly one of them ends the live stream (and so
    /// records the `decommissioned` event).
    #[test]
    fn concurrent_decommissions_report_one_live_stream() {
        for _ in 0..200 {
            let (tx, _rx) = mpsc::channel(4);
            let h = SessionHandle::new(ServerId::from_uuid(Uuid::now_v7()), tx);
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    let (h, b) = (h.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        b.wait();
                        h.decommission("removed")
                    })
                })
                .collect();
            let live = threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|l| *l)
                .count();
            assert_eq!(live, 1);
            assert!(h.closed.is_cancelled());
        }
        // A stream closed for another reason is not reported live.
        let (tx, _rx) = mpsc::channel(4);
        let h = SessionHandle::new(ServerId::from_uuid(Uuid::now_v7()), tx);
        h.close("superseded");
        assert!(!h.decommission("removed"));
    }
}

#[cfg(test)]
mod collect_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::{Notify, mpsc};
    use tokio::time::Instant;

    /// `docker system df` can take minutes (90 s on a Docker Desktop with
    /// 1118 volumes); a facts refresh asked for meanwhile must not wait.
    #[tokio::test(start_paused = true)]
    async fn a_facts_refresh_does_not_wait_behind_docker_disk_usage() {
        const DISK: Duration = Duration::from_secs(90);
        let stale = Notify::new();
        let (disk_tx, mut disk_rx) = mpsc::unbounded_channel();
        let (facts_tx, mut facts_rx) = mpsc::unbounded_channel();
        let metrics = metrics_loop(Duration::from_secs(60), |include_docker_disk| {
            let tx = disk_tx.clone();
            async move {
                if include_docker_disk {
                    let _ = tx.send(Instant::now());
                    tokio::time::sleep(DISK).await;
                }
                true
            }
        });
        let facts = facts_loop(Duration::from_secs(3600), &stale, || {
            let tx = facts_tx.clone();
            async move {
                let _ = tx.send(Instant::now());
            }
        });
        let test = async {
            // The first sample after connecting includes disk usage.
            let disk_started = disk_rx.recv().await.unwrap();
            facts_rx.recv().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            let asked = Instant::now();
            stale.notify_one();
            let refreshed = facts_rx.recv().await.unwrap();
            assert!(
                refreshed - asked <= FACTS_SETTLE + Duration::from_millis(50),
                "the refresh took {:?}",
                refreshed - asked
            );
            assert!(
                refreshed < disk_started + DISK,
                "it waited for the disk usage"
            );
        };
        tokio::select! {
            () = metrics => panic!("the metrics loop ended"),
            () = facts => panic!("the facts loop ended"),
            () = test => {}
        }
    }

    /// Commands finishing during a refresh cost one more refresh, not one
    /// each, and nothing more until the next interval.
    #[tokio::test(start_paused = true)]
    async fn stale_facts_notifications_are_coalesced() {
        let stale = Notify::new();
        let refreshes = AtomicU32::new(0);
        let facts = facts_loop(Duration::from_secs(3600), &stale, || {
            let n = refreshes.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        });
        let test = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(refreshes.load(Ordering::SeqCst), 1);
            for _ in 0..5 {
                stale.notify_one();
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(refreshes.load(Ordering::SeqCst), 2);
        };
        tokio::select! {
            () = facts => panic!("the facts loop ended"),
            () = test => {}
        }
    }
}
