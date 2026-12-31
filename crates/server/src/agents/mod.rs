//! Agents: enrollment, the mTLS control channel, command routing and
//! server health (spec §1 "Multi-server and high availability", D5, D7).
//!
//! Every control-plane instance runs an [`AgentHub`]:
//!
//! - two gRPC listeners ([`tls`]): **enrollment** (TLS; only
//!   `Enrollment.Enroll`, only join tokens; published by Traefik through
//!   TLS passthrough on SNI `join.kubeify.internal`) and **control** (mTLS
//!   with node certificates; `AgentControl.Session` and
//!   `RenewCertificate`; SNI `control.kubeify.internal`);
//! - the sessions of the agents connected to *this* instance
//!   ([`session`]): heartbeats mark servers online/offline, collectors
//!   sample facts and metrics into Postgres;
//! - command routing ([`commands`]): any instance may dispatch a command;
//!   the instance holding the agent's stream claims and relays it
//!   (`LISTEN/NOTIFY` + the `agent_commands` row);
//! - a heartbeat row in `control_plane_instances`, and — on the instance
//!   that wins the `agents` leader role — sweeps for stale sessions,
//!   expired commands, certificate expiry, intermediate CA renewal and
//!   history retention ([`health`]).
//!
//! Agents may connect to any instance and reconnect to another one at any
//! time (backoff with jitter on the agent side); the database row of the
//! server names the current holder and its stream ID, so a stale stream on
//! another instance notices it was superseded at its next heartbeat.

pub mod commands;
pub mod enroll;
pub mod facts;
pub mod health;
pub mod mesh;
pub mod session;
pub mod tls;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kubeify_core::{AgentCommandId, InstanceId, ServerId};
use kubeify_db::servers::{self as db, CommandRecord, CommandState};
use kubeify_db::{DbError, LeaderConfig, LeaderElection, PgPool};
use kubeify_proto::agent::v1 as pb;
use prost::Message;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use self::commands::{
    AgentCommand, CommandError, CommandNotice, CommandOutcome, DispatchOptions, NoticeKind, Route,
};
use self::mesh::MeshAllocator;
use self::session::{Frame, SessionHandle};
use self::tls::{ReloadableCert, TrustState};
use crate::ca::{self, Authority, CaError};
use crate::config::{AgentConfig, Config};
use crate::http::rate_limit::{KeyedLimiter, RateLimiter};
use crate::metrics::Metrics;
use crate::secrets::Keyring;

/// Leader role of the agents singleton.
pub const ROLE: &str = "agents";
/// How often an instance refreshes its heartbeat row.
pub const INSTANCE_HEARTBEAT: Duration = Duration::from_secs(15);
/// An instance whose heartbeat is older than this is considered gone.
pub const INSTANCE_STALE_AFTER: Duration = Duration::from_secs(60);
/// A stream records the agent's heartbeat (`servers.last_seen_at`, and
/// checks it is still the server's current stream) once every this many
/// heartbeats. A dead stream is noticed by its holder after three missed
/// heartbeats regardless; `last_seen_at` is the backstop for holders that
/// cannot notice ([`stale_after`]).
pub const TOUCH_EVERY_HEARTBEATS: u32 = 6;

/// How often a stream records the agent's heartbeat.
#[must_use]
pub fn touch_interval(heartbeat: Duration) -> Duration {
    heartbeat * TOUCH_EVERY_HEARTBEATS
}

/// A server online by its row whose `last_seen_at` is older than this is
/// marked offline by the agents leader (three missed recordings).
#[must_use]
pub fn stale_after(heartbeat: Duration) -> Duration {
    touch_interval(heartbeat) * 3 + Duration::from_secs(5)
}
const fn nz(n: u32) -> std::num::NonZeroU32 {
    match std::num::NonZeroU32::new(n) {
        Some(v) => v,
        None => std::num::NonZeroU32::MIN,
    }
}

/// Certificate renewals allowed per server and hour (agents renew at half
/// of the certificate's lifetime; the rest is retries).
///
/// The limiter is in memory and **per control-plane instance**: with N
/// instances an agent can renew up to N times as often, and a restart
/// resets it. It only damps load. The hard bound on what a copied or
/// misbehaving identity can mint lives in the database and holds across
/// instances: the last acknowledged certificate may renew at most
/// `MAX_PENDING_RENEWALS` times within `PENDING_RENEWAL_WINDOW` while
/// none of its successors is confirmed (`session::pending_renewal_allowed`).
pub const RENEW_PER_HOUR: std::num::NonZeroU32 = nz(6);
/// Burst of [`RENEW_PER_HOUR`].
pub const RENEW_BURST: std::num::NonZeroU32 = nz(3);
/// Pings per caller and minute (`POST /servers/{id}/ping`).
pub const PING_PER_MINUTE: std::num::NonZeroU32 = nz(30);
/// Burst of [`PING_PER_MINUTE`].
pub const PING_BURST: std::num::NonZeroU32 = nz(10);

/// How long a running command may wait for its agent to re-attach it after
/// the agent's stream ended (the agent reconnects with backoff of up to
/// ~90 s) before the agents leader fails it as `agent_disconnected`.
pub const COMMAND_DETACH_GRACE: Duration = Duration::from_secs(150);

/// Default of `agent.write_hold`: how long past its deadline a command
/// that started a write that must finish is still waited for. It covers
/// the agent's never-interrupt window (120 s cleanup grace + 6 h) with a
/// margin.
pub const WRITE_HOLD: Duration = Duration::from_secs(375 * 60);

/// The agent's never-interrupt window for a write that started: its
/// cleanup grace (120 s) plus 6 h. `agent.write_hold` must cover it.
/// Both count from the command's deadline, however late it was
/// delivered: delivery hands the agent only the time left until the
/// deadline (`Hub::try_deliver`), never a fresh full timeout.
pub const AGENT_WRITE_WINDOW: Duration = Duration::from_secs(120 + 6 * 3600);

/// How much longer the relay waits at a command's deadline for a write
/// report still in flight before it times the command out (DS 7–8 N13).
pub const WRITE_REPORT_GRACE: Duration = Duration::from_secs(10);

/// Start-up failures of the agent subsystem.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HubError {
    /// The CA could not be loaded or created.
    #[error("internal CA: {0}")]
    Ca(#[from] CaError),
    /// TLS configuration failed.
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
    /// Database error.
    #[error(transparent)]
    Db(#[from] DbError),
    /// The mesh provider could not start.
    #[error(transparent)]
    Mesh(#[from] mesh::MeshError),
    /// A listener could not bind.
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        /// Address.
        addr: SocketAddr,
        /// Cause.
        #[source]
        source: std::io::Error,
    },
}

/// The agent subsystem of one control-plane instance. Cheap to clone.
#[derive(Debug, Clone)]
pub struct AgentHub(Arc<Inner>);

/// A change that may alter routing documents (the routing module syncs on
/// it; its leader also re-syncs every server periodically).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingEvent {
    /// A server's agent (re)connected to this instance.
    Connected(ServerId),
    /// The mesh changed (a server's mesh address included), a server's
    /// mesh status changed, an agent started or stopped announcing the
    /// routing capability (it joins or leaves the other servers'
    /// forwarding, decision n60), or another process asked for a re-sync
    /// ([`db::ROUTING_CHANGED`]).
    Changed,
    /// A server's agent reported something new about Tailscale (its tailnet
    /// address, decision n94).
    Tailscale,
}

/// Shared state of the hub.
pub struct Inner {
    pool: PgPool,
    /// Seals command payloads that carry secrets.
    keyring: Keyring,
    instance_id: InstanceId,
    config: AgentConfig,
    public_base_url: Option<String>,
    ca: Authority,
    trust: Arc<TrustState>,
    listener_cert: Arc<ReloadableCert>,
    sessions: Mutex<HashMap<ServerId, SessionHandle>>,
    /// A delivery attempt failed on a database error (the command stays
    /// pending): housekeeping retries pending commands on its next tick
    /// instead of its minute round.
    delivery_retry: std::sync::atomic::AtomicBool,
    notices: broadcast::Sender<CommandNotice>,
    /// Changes that may alter routing documents (see [`RoutingEvent`]).
    routing_events: broadcast::Sender<RoutingEvent>,
    mesh: Arc<dyn MeshAllocator>,
    /// Mesh revision (and control endpoints, hashed) last pushed to each
    /// agent stream held here.
    mesh_pushed: Mutex<HashMap<ServerId, (uuid::Uuid, i64, u64)>>,
    /// Stable content (hash) and time of the mesh and firewall reports this
    /// instance last stored per server ([`mesh::sync`] skips unchanged
    /// ones).
    network_recorded: Mutex<HashMap<(ServerId, bool), (u64, std::time::Instant)>>,
    relay: Arc<mesh::relay::RelayHub>,
    enroll_limiter: RateLimiter,
    /// `RenewCertificate` per server (this instance only; see
    /// [`RENEW_PER_HOUR`]).
    renew_limiter: KeyedLimiter<ServerId>,
    /// `POST /servers/{id}/ping` per caller.
    ping_limiter: KeyedLimiter<String>,
    stop: CancellationToken,
    enroll_addr: SocketAddr,
    control_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentHub")
            .field("instance_id", &self.instance_id)
            .field("enroll_addr", &self.enroll_addr)
            .field("control_addr", &self.control_addr)
            .field("mesh", &self.mesh.provider())
            .finish_non_exhaustive()
    }
}

impl std::ops::Deref for AgentHub {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

/// Spawned tasks of a started hub.
#[derive(Debug)]
pub struct HubTasks {
    /// Background tasks (joined on shutdown).
    pub tasks: Vec<JoinHandle<()>>,
}

impl AgentHub {
    /// Loads (or creates) the CA, binds both listeners and starts the
    /// background tasks. Everything stops when `stop` is cancelled (call
    /// [`Self::shutdown`] first for a clean handover).
    pub async fn start(
        pool: PgPool,
        config: &Config,
        keyring: Keyring,
        instance_id: InstanceId,
        metrics: Arc<Metrics>,
        mesh: Arc<dyn MeshAllocator>,
        stop: CancellationToken,
    ) -> Result<(Self, HubTasks), HubError> {
        let cfg = config.agent.clone();
        let (ca, report) = Authority::load_or_init(pool.clone(), keyring.clone()).await?;
        tracing::info!(
            root = %kubeify_core::join_token::format_fingerprint(&ca.root_fingerprint()),
            trust_domain = %ca.trust_domain(),
            created_root = report.created_root,
            "internal CA ready"
        );
        let trust = Arc::new(TrustState::new(&ca)?);
        trust.set_revoked(db::removed_server_ids(&pool).await?);
        let listener = ca.issue_listener(
            instance_id,
            &cfg.listener_names,
            time::OffsetDateTime::now_utc(),
        )?;
        let listener_cert = Arc::new(ReloadableCert::new(&listener)?);

        let bind = |addr: SocketAddr| async move {
            TcpListener::bind(addr)
                .await
                .map_err(|source| HubError::Bind { addr, source })
        };
        let enroll_listener = bind(cfg.enroll_listen).await?;
        let control_listener = bind(cfg.control_listen).await?;
        // The relay only exists for the built-in WireGuard mesh.
        let relay_listener = if mesh.wireguard().is_some() {
            Some(bind(cfg.relay_listen).await?)
        } else {
            None
        };
        let relay_addr = match &relay_listener {
            Some(l) => Some(l.local_addr().map_err(|source| HubError::Bind {
                addr: cfg.relay_listen,
                source,
            })?),
            None => None,
        };
        let enroll_addr = enroll_listener
            .local_addr()
            .map_err(|source| HubError::Bind {
                addr: cfg.enroll_listen,
                source,
            })?;
        let control_addr = control_listener
            .local_addr()
            .map_err(|source| HubError::Bind {
                addr: cfg.control_listen,
                source,
            })?;

        let per_minute =
            std::num::NonZeroU32::new(cfg.enroll_per_minute).unwrap_or(std::num::NonZeroU32::MIN);
        let burst =
            std::num::NonZeroU32::new(cfg.enroll_burst).unwrap_or(std::num::NonZeroU32::MIN);
        let (notices, _) = broadcast::channel(1024);
        let (routing_events, _) = broadcast::channel(64);
        let hub = Self(Arc::new(Inner {
            pool: pool.clone(),
            keyring,
            instance_id,
            enroll_limiter: RateLimiter::per_minute(per_minute, burst, Vec::new(), metrics),
            renew_limiter: KeyedLimiter::per_hour(RENEW_PER_HOUR, RENEW_BURST),
            ping_limiter: KeyedLimiter::per_minute(PING_PER_MINUTE, PING_BURST),
            config: cfg.clone(),
            public_base_url: config.server.public_base_url.clone(),
            ca,
            trust: trust.clone(),
            listener_cert: listener_cert.clone(),
            sessions: Mutex::new(HashMap::new()),
            delivery_retry: std::sync::atomic::AtomicBool::new(false),
            notices,
            routing_events,
            mesh,
            mesh_pushed: Mutex::new(HashMap::new()),
            network_recorded: Mutex::new(HashMap::new()),
            relay: Arc::new(mesh::relay::RelayHub::default()),
            stop: stop.clone(),
            enroll_addr,
            control_addr,
            relay_addr,
        }));
        db::instance_heartbeat(
            &pool,
            instance_id,
            &crate::server::hostname(),
            crate::build_info::VERSION,
            crate::deploy::cli_build::CONTROL_PLANE_FEATURES,
        )
        .await?;
        db::record_release(
            &pool,
            crate::build_info::VERSION,
            crate::deploy::cli_build::CONTROL_PLANE_FEATURES,
        )
        .await?;

        let mut tasks = Vec::new();
        // Enrollment endpoint: only the Enrollment service (client
        // certificates optional, for `LocateControl`).
        let enroll_tls = Arc::new(tls::enroll_config(listener_cert.clone(), trust.clone())?);
        let incoming = tls::accept_loop(
            enroll_listener,
            tls::ListenerSpec {
                name: "enroll",
                tls: enroll_tls,
                proxy_from: cfg.proxy_protocol_from.clone(),
                max_connections: 64,
                hold_permits: true,
                identify_client: false,
                trust: Some(trust.clone()),
            },
            stop.clone(),
        );
        let svc =
            pb::enrollment_server::EnrollmentServer::new(enroll::EnrollService::new(hub.clone()))
                .max_decoding_message_size(64 * 1024)
                .max_encoding_message_size(256 * 1024);
        let s = stop.clone();
        tasks.push(tokio::spawn(async move {
            let r = tonic::transport::Server::builder()
                .timeout(Duration::from_secs(30))
                .max_connection_age(tls::ENROLL_MAX_CONNECTION_AGE)
                .concurrency_limit_per_connection(4)
                .http2_keepalive_interval(Some(Duration::from_secs(30)))
                .http2_keepalive_timeout(Some(Duration::from_secs(10)))
                .add_service(svc)
                .serve_with_incoming_shutdown(ReceiverStream::new(incoming), s.cancelled_owned())
                .await;
            if let Err(e) = r {
                tracing::error!(error = %e, "enrollment endpoint stopped");
            }
        }));

        // Relay endpoint: MeshRelay over mTLS (public via Traefik by SNI).
        if let Some(listener) = relay_listener {
            let relay_tls = Arc::new(tls::control_config(listener_cert.clone(), trust.clone())?);
            let incoming = tls::accept_loop(
                listener,
                tls::ListenerSpec {
                    name: "relay",
                    tls: relay_tls,
                    proxy_from: cfg.proxy_protocol_from.clone(),
                    max_connections: 256,
                    hold_permits: false,
                    identify_client: true,
                    trust: Some(trust.clone()),
                },
                stop.clone(),
            );
            let svc = pb::mesh_relay_server::MeshRelayServer::new(mesh::relay::RelayService::new(
                hub.clone(),
            ))
            .max_decoding_message_size(128 * 1024)
            .max_encoding_message_size(128 * 1024);
            let s = stop.clone();
            tasks.push(tokio::spawn(async move {
                let r = tonic::transport::Server::builder()
                    .http2_keepalive_interval(Some(Duration::from_secs(20)))
                    .http2_keepalive_timeout(Some(Duration::from_secs(10)))
                    .add_service(svc)
                    .serve_with_incoming_shutdown(
                        ReceiverStream::new(incoming),
                        s.cancelled_owned(),
                    )
                    .await;
                if let Err(e) = r {
                    tracing::error!(error = %e, "mesh relay endpoint stopped");
                }
            }));
        }

        // Control endpoint: AgentControl over mTLS.
        let control_tls = Arc::new(tls::control_config(listener_cert, trust.clone())?);
        let incoming = tls::accept_loop(
            control_listener,
            tls::ListenerSpec {
                name: "control",
                tls: control_tls,
                proxy_from: cfg.proxy_protocol_from.clone(),
                max_connections: 256,
                hold_permits: false,
                identify_client: true,
                trust: Some(trust),
            },
            stop.clone(),
        );
        let svc = pb::agent_control_server::AgentControlServer::new(session::ControlService::new(
            hub.clone(),
        ))
        .max_decoding_message_size(8 * 1024 * 1024)
        .max_encoding_message_size(8 * 1024 * 1024);
        let s = stop.clone();
        tasks.push(tokio::spawn(async move {
            let r = tonic::transport::Server::builder()
                .http2_keepalive_interval(Some(Duration::from_secs(20)))
                .http2_keepalive_timeout(Some(Duration::from_secs(10)))
                .add_service(svc)
                .serve_with_incoming_shutdown(ReceiverStream::new(incoming), s.cancelled_owned())
                .await;
            if let Err(e) = r {
                tracing::error!(error = %e, "agent control endpoint stopped");
            }
        }));

        tasks.push(tokio::spawn(listen_loop(hub.clone())));
        tasks.push(tokio::spawn(housekeeping_loop(hub.clone())));

        let (leader, election) = LeaderElection::new(&pool, ROLE, instance_id.to_string())
            .with_config(LeaderConfig {
                retry_interval: config.leader.retry_interval,
                check_interval: config.leader.check_interval,
                op_timeout: Duration::from_secs(5),
            })
            .spawn(stop.clone());
        tasks.push(election);
        let h = hub.clone();
        tasks.push(tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| health::leader_loop(h.clone(), leadership),
        )));

        tracing::info!(
            enroll = %enroll_addr,
            control = %control_addr,
            relay = ?relay_addr,
            mesh = hub.mesh.provider(),
            "agent endpoints listening"
        );
        Ok((hub, HubTasks { tasks }))
    }

    /// The enrollment endpoint's bound address.
    #[must_use]
    pub fn enroll_addr(&self) -> SocketAddr {
        self.enroll_addr
    }

    /// The control endpoint's bound address.
    #[must_use]
    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    /// The relay endpoint's bound address (WireGuard mesh only).
    #[must_use]
    pub fn relay_addr(&self) -> Option<SocketAddr> {
        self.relay_addr
    }

    /// The relay of this instance.
    #[must_use]
    pub fn mesh_relay(&self) -> &Arc<mesh::relay::RelayHub> {
        &self.relay
    }

    /// Resolves when the hub stops.
    pub async fn stopping(&self) {
        self.stop.cancelled().await;
    }

    /// Agent streams held by this instance.
    #[must_use]
    pub fn local_sessions(&self) -> Vec<SessionHandle> {
        self.sessions
            .lock()
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default()
    }

    /// This instance.
    #[must_use]
    pub fn instance_id(&self) -> InstanceId {
        self.instance_id
    }

    /// The CA.
    #[must_use]
    pub fn ca(&self) -> &Authority {
        &self.ca
    }

    /// Settings.
    #[must_use]
    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    /// The connection pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The keyring (operations: scrubbing secrets from shipped logs).
    #[must_use]
    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }

    /// The mesh allocator.
    #[must_use]
    pub fn mesh(&self) -> &Arc<dyn MeshAllocator> {
        &self.mesh
    }

    /// The join address embedded in new tokens: `agent.join_address`, else
    /// the host of `server.public_base_url` on port 443.
    #[must_use]
    pub fn default_join_address(&self) -> Option<String> {
        join_address_of(&self.config, self.public_base_url.as_deref())
    }

    /// Control endpoints advertised to agents (mesh first, then
    /// configured).
    #[must_use]
    pub fn control_endpoints(&self) -> Vec<String> {
        let mut out = self.mesh.control_endpoints();
        for e in &self.config.control_endpoints {
            if !out.contains(e) {
                out.push(e.clone());
            }
        }
        out
    }

    /// Whether this instance holds the server's stream.
    #[must_use]
    pub fn is_connected_here(&self, server: ServerId) -> bool {
        self.session(server).is_some()
    }

    /// Number of agent streams held by this instance.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }

    pub(crate) fn session(&self, server: ServerId) -> Option<SessionHandle> {
        self.sessions
            .lock()
            .ok()
            .and_then(|s| s.get(&server).cloned())
    }

    pub(crate) fn register(&self, handle: SessionHandle) {
        let server = handle.server_id;
        let old = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut s| s.insert(handle.server_id, handle));
        if let Some(old) = old {
            old.close("superseded by a new stream from the same agent");
        }
        self.routing_changed(RoutingEvent::Connected(server));
    }

    pub(crate) fn unregister(&self, handle: &SessionHandle) {
        if let Ok(mut s) = self.sessions.lock()
            && s.get(&handle.server_id)
                .is_some_and(|h| h.session_id == handle.session_id)
        {
            s.remove(&handle.server_id);
        }
        if let Ok(mut r) = self.network_recorded.lock() {
            r.retain(|(server, _), _| *server != handle.server_id);
        }
    }

    /// Rate limit of `POST /servers/{id}/ping` for `caller`. `Err(seconds)`
    /// = retry after.
    pub fn check_ping(&self, caller: &str) -> Result<(), u64> {
        self.ping_limiter.check(&caller.to_owned())
    }

    /// Whether `server` is removed (rejected).
    #[must_use]
    pub fn is_revoked(&self, server: ServerId) -> bool {
        self.trust.is_revoked(server)
    }

    /// Called after a server was removed (also via NOTIFY on other
    /// instances): reject it from now on and decommission its stream if
    /// this instance holds it.
    pub fn revoke(&self, server: ServerId) {
        self.trust.revoke(server);
        self.relay.disconnect(server);
        if let Some(h) = self.session(server) {
            self.decommission(&h);
        }
    }

    /// Tells a removed server's connected agent to stop (it deletes its
    /// identity) and records a `decommissioned` event once.
    fn decommission(&self, h: &SessionHandle) {
        if !h.decommission("this server was removed from Kubeify") {
            return;
        }
        let (pool, server, instance) = (self.pool.clone(), h.server_id, self.instance_id);
        tokio::spawn(async move {
            let recorded = async {
                let mut conn = pool.acquire().await.map_err(DbError::from)?;
                db::insert_decommissioned_once(
                    &mut conn,
                    server,
                    "the agent was told this server was removed; it deleted its identity and stopped",
                    Some(instance),
                )
                .await
            };
            if let Err(e) = recorded.await {
                tracing::warn!(server = %server, error = %e, "cannot record the decommission");
            }
        });
    }

    async fn refresh_revoked(&self) {
        match db::removed_server_ids(&self.pool).await {
            Ok(ids) => {
                for id in &ids {
                    if let Some(h) = self.session(*id) {
                        self.decommission(&h);
                    }
                }
                self.trust.set_revoked(ids);
            }
            Err(e) => tracing::warn!(error = %e, "cannot refresh removed servers"),
        }
    }

    // ---------------------------------------------------------- commands

    /// Queues a command for a server's agent (delivered by whichever
    /// instance holds its stream). Returns the command row; use
    /// [`Self::wait`] for the outcome.
    pub async fn dispatch(
        &self,
        server: ServerId,
        command: &AgentCommand,
        opts: &DispatchOptions,
    ) -> Result<CommandRecord, CommandError> {
        let mut tx = self.pool.begin().await.map_err(DbError::from)?;
        let (record, created) =
            commands::queue_sealed_in(&mut tx, Some(&self.keyring), server, command, opts).await?;
        tx.commit().await.map_err(DbError::from)?;
        if created {
            self.try_deliver(record.id).await;
        }
        Ok(record)
    }

    /// Dispatches and waits for the outcome.
    pub async fn run(
        &self,
        server: ServerId,
        command: &AgentCommand,
        opts: &DispatchOptions,
    ) -> Result<CommandOutcome, CommandError> {
        let record = self.dispatch(server, command, opts).await?;
        let wait = opts
            .timeout
            .unwrap_or(Duration::from_secs(3600))
            .max(opts.deliver_within)
            + Duration::from_secs(10);
        self.wait(record.id, wait).await
    }

    /// The current state of a command.
    pub async fn get(&self, id: AgentCommandId) -> Result<CommandOutcome, CommandError> {
        db::get_command(&self.pool, id)
            .await?
            .map(|r| CommandOutcome::from_record(&r))
            .ok_or(CommandError::UnknownCommand(id))
    }

    /// Waits until the command finishes (or `timeout`; the command itself
    /// keeps going).
    pub async fn wait(
        &self,
        id: AgentCommandId,
        timeout: Duration,
    ) -> Result<CommandOutcome, CommandError> {
        let mut rx = self.notices.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let r = db::get_command(&self.pool, id)
                .await?
                .ok_or(CommandError::UnknownCommand(id))?;
            if r.state.is_terminal() {
                return Ok(CommandOutcome::from_record(&r));
            }
            // NOTIFY is best-effort: re-read at least every two seconds.
            let poll = tokio::time::sleep(Duration::from_secs(2));
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => return Err(CommandError::WaitTimeout(id)),
                () = poll => {}
                n = rx.recv() => match n {
                    Ok(n) if n.id == id && n.kind == NoticeKind::Finished => {}
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                },
            }
        }
    }

    /// [`Self::wait`] for a command that may report a write that must
    /// finish (restores): when `timeout` passes and the agent reported
    /// such a write, keep waiting for its answer until `agent.write_hold`
    /// past the command's deadline (the agent never drops the write; what
    /// the caller tears down afterwards would be in use, DS 7–8 N6). Before
    /// the write started, `timeout` applies as usual.
    pub async fn wait_write(
        &self,
        id: AgentCommandId,
        timeout: Duration,
    ) -> Result<CommandOutcome, CommandError> {
        match self.wait(id, timeout).await {
            Err(CommandError::WaitTimeout(_)) => {}
            other => return other,
        }
        let Some(w) = db::write_started(&self.pool, id).await? else {
            return Err(CommandError::WaitTimeout(id));
        };
        let now = time::OffsetDateTime::now_utc();
        let hold = time::Duration::try_from(self.config.write_hold).unwrap_or(time::Duration::MAX);
        // A minute past the relay's and the leader's own hold, so their
        // verdict (an answer, or timed out) is what this returns.
        let until = w
            .deadline
            .unwrap_or(w.at)
            .saturating_add(hold)
            .saturating_add(time::Duration::MINUTE);
        let left = Duration::try_from((until - now).max(time::Duration::ZERO)).unwrap_or_default();
        tracing::info!(command = %id, "the command started writing; waiting for its result");
        self.wait(id, left).await
    }

    /// Requests cancellation. Returns the state after the request.
    pub async fn cancel(
        &self,
        id: AgentCommandId,
        reason: &str,
    ) -> Result<CommandState, CommandError> {
        let state = commands::request_cancel(&self.pool, id, reason).await?;
        if state == CommandState::Running {
            self.forward_cancel(id).await;
        }
        Ok(state)
    }

    /// Stored output of a command after `after_seq`.
    pub async fn logs(
        &self,
        id: AgentCommandId,
        after_seq: i32,
    ) -> Result<Vec<db::CommandLog>, CommandError> {
        Ok(db::command_logs(&self.pool, id, after_seq).await?)
    }

    /// Notices about every command (progress, output, completion).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CommandNotice> {
        self.notices.subscribe()
    }

    /// Subscribes to changes that may alter routing documents.
    #[must_use]
    pub fn routing_events(&self) -> broadcast::Receiver<RoutingEvent> {
        self.routing_events.subscribe()
    }

    /// Publishes a change that may alter routing documents (no subscriber
    /// is fine).
    pub fn routing_changed(&self, event: RoutingEvent) {
        let _ = self.routing_events.send(event);
    }

    /// Delivers a pending command if this instance holds its server's
    /// stream.
    pub(crate) async fn try_deliver(&self, id: AgentCommandId) {
        let record = match db::get_command(&self.pool, id).await {
            Ok(Some(r)) if r.state == CommandState::Pending => r,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(command = %id, error = %e, "cannot read agent command");
                self.retry_delivery();
                return;
            }
        };
        let Some(handle) = self.session(record.server_id) else {
            return;
        };
        // Only while this instance holds the server's *current* stream: a
        // stale local stream (the agent moved to another instance and this
        // one has not noticed yet) must not take work it cannot deliver.
        let record =
            match db::claim_command(&self.pool, id, self.instance_id, handle.session_id).await {
                Ok(Some(r)) => r,
                Ok(None) => return,
                Err(e) => {
                    tracing::warn!(command = %id, error = %e, "cannot claim agent command");
                    self.retry_delivery();
                    return;
                }
            };
        let payload = match db::command_sealed(&self.pool, id).await {
            Ok(false) => Ok(zeroize::Zeroizing::new(record.payload.clone())),
            Ok(true) => self
                .keyring
                .decrypt(&commands::sealed_context(id), &record.payload)
                .await
                .map(|b| zeroize::Zeroizing::new(b.expose().to_vec()))
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        let payload = match payload {
            Ok(p) => p,
            Err(e) => {
                self.finish(
                    id,
                    CommandState::Failed,
                    None,
                    Some("invalid_command"),
                    Some(&format!("stored command cannot be opened: {e}")),
                )
                .await;
                return;
            }
        };
        let mut command = match pb::Command::decode(payload.as_slice()) {
            Ok(c) => c,
            Err(e) => {
                self.finish(
                    id,
                    CommandState::Failed,
                    None,
                    Some("invalid_command"),
                    Some(&format!("stored command is unreadable: {e}")),
                )
                .await;
                return;
            }
        };
        // The agent enforces the time that is left.
        if let Some(deadline) = record.deadline {
            let left = (deadline - time::OffsetDateTime::now_utc()).max(time::Duration::ZERO);
            command.timeout = Some(commands::proto_duration(
                Duration::try_from(left).unwrap_or_default(),
            ));
        }
        let hub = self.clone();
        tokio::spawn(async move {
            match handle.start(id.to_string(), command).await {
                Ok(rx) => hub.relay(handle, record, rx, false).await,
                Err(_) => hub.requeue(id, handle.session_id).await,
            }
        });
    }

    /// Hands a command that never reached the agent back to the queue (and
    /// tells the holder of the server's current stream).
    async fn requeue(&self, id: AgentCommandId, session: uuid::Uuid) {
        match db::unclaim_command(&self.pool, id, session).await {
            Ok(true) => {
                tracing::debug!(command = %id, "requeued an unacknowledged agent command");
                if let Err(e) = db::notify(
                    &self.pool,
                    db::CHANNEL_COMMANDS,
                    &commands::route_payload(Route::Queued(id)),
                )
                .await
                {
                    tracing::debug!(error = %e, "cannot publish a requeued command");
                    self.retry_delivery();
                }
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(command = %id, error = %e, "cannot requeue agent command");
                self.retry_delivery();
            }
        }
    }

    /// Pending commands may be left undelivered here: retry on the next
    /// housekeeping tick.
    fn retry_delivery(&self) {
        self.delivery_retry
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// A result the agent delivered for a command this stream does not
    /// relay (it finished while the agent was disconnected and arrived from
    /// its outbox on this stream).
    pub(crate) async fn finish_orphan(
        &self,
        server: ServerId,
        request_id: &str,
        result: &pb::CommandResult,
    ) {
        let Ok(id) = request_id.parse::<AgentCommandId>() else {
            return;
        };
        let state = commands::state_of(result.status);
        let bytes = result.encode_to_vec();
        let code = (!result.error_code.is_empty()).then_some(result.error_code.as_str());
        let message = (!result.error_message.is_empty()).then_some(result.error_message.as_str());
        let done = db::finish_orphan(
            &self.pool,
            server,
            id,
            &db::CommandOutcome {
                state,
                result: Some(&bytes),
                error_code: code,
                error_message: message,
            },
        )
        .await;
        match done {
            Ok(true) => {
                tracing::info!(command = %id, "recorded a result delivered after a reconnect");
                self.announce(id, NoticeKind::Finished).await;
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(command = %id, error = %e, "cannot record a late command result")
            }
        }
    }

    async fn forward_cancel(&self, id: AgentCommandId) {
        let Ok(Some(r)) = db::get_command(&self.pool, id).await else {
            return;
        };
        if r.holder_instance != Some(self.instance_id) || r.state != CommandState::Running {
            return;
        }
        if let Some(h) = self.session(r.server_id) {
            h.cancel(
                &id.to_string(),
                r.cancel_reason.as_deref().unwrap_or("cancelled"),
            )
            .await;
        }
    }

    /// Records a terminal state and announces it.
    pub(crate) async fn finish(
        &self,
        id: AgentCommandId,
        state: CommandState,
        result: Option<&[u8]>,
        code: Option<&str>,
        message: Option<&str>,
    ) {
        let done = db::finish_command(
            &self.pool,
            id,
            &db::CommandOutcome {
                state,
                result,
                error_code: code,
                error_message: message,
            },
        )
        .await;
        match done {
            Ok(true) => self.announce(id, NoticeKind::Finished).await,
            Ok(false) => {}
            Err(e) => tracing::warn!(command = %id, error = %e, "cannot record command outcome"),
        }
    }

    pub(crate) async fn announce(&self, id: AgentCommandId, kind: NoticeKind) {
        if let Err(e) = db::notify(
            &self.pool,
            db::CHANNEL_COMMAND_EVENTS,
            &commands::notice_payload(id, kind),
        )
        .await
        {
            tracing::debug!(error = %e, "cannot publish command event");
        }
    }

    /// Relays an agent's frames for a routed command into its row.
    /// `acked`: the agent already knows the command (re-attached after a
    /// reconnect); otherwise any frame from the agent acknowledges it.
    pub(crate) async fn relay(
        &self,
        handle: SessionHandle,
        record: CommandRecord,
        mut rx: session::Frames,
        mut acked: bool,
    ) {
        let id = record.id;
        let request_id = id.to_string();
        let mut deadline = record.deadline.map(|d| {
            let left = (d - time::OffsetDateTime::now_utc()).max(time::Duration::ZERO);
            tokio::time::Instant::now() + Duration::try_from(left).unwrap_or_default()
        });
        // The agent reported a write that must finish (possibly to an
        // earlier relay of this command, before a reconnect).
        let mut write_started = false;
        // ... and that report is in the database (retried until it is).
        let mut marked = false;
        let mut held = false;
        // One extra short wait at the deadline for a write report still in
        // flight (DS 7–8 N13).
        let mut last_call = false;
        let mut last_progress = tokio::time::Instant::now() - Duration::from_secs(1);
        let mut snapshot_stages = [false; 2];
        // A frame taken from the queue while coalescing output, handled
        // next (`Some(None)`: the queue closed).
        let mut carry: Option<Option<Frame>> = None;
        loop {
            if write_started && !marked {
                match db::mark_write_started(&self.pool, id).await {
                    // `false`: the command is no longer running.
                    Ok(_) => marked = true,
                    Err(e) => tracing::warn!(command = %id, error = %e,
                        "cannot record that the command started writing; will retry"),
                }
            }
            let expired = async {
                match deadline {
                    // Give the agent a moment to report its own timeout.
                    Some(d) => tokio::time::sleep_until(d + Duration::from_secs(5)).await,
                    None => std::future::pending().await,
                }
            };
            // Frames first: a write report already queued must be seen
            // before the deadline decides.
            let frame = if let Some(f) = carry.take() {
                f
            } else {
                tokio::select! {
                    biased;
                    f = rx.recv() => f,
                    () = expired => {
                        // A write that started is never dropped by the agent
                        // (its timeout only cancels what has not started):
                        // keep relaying until it answers, up to the write hold
                        // (DS 7–8 N6).
                        if !held
                            && (write_started
                                || matches!(db::write_started(&self.pool, id).await, Ok(Some(_))))
                        {
                            held = true;
                            deadline = deadline.map(|d| d + self.config.write_hold);
                            tracing::info!(command = %id,
                                "the command is past its deadline but writing; waiting for it");
                            continue;
                        }
                        // A write that started right at the deadline may be
                        // reported a moment later (behind other frames, or to
                        // another instance after a reconnect): look again
                        // shortly before giving up on it (DS 7–8 N13).
                        if !held && !last_call {
                            last_call = true;
                            deadline = deadline.map(|d| d + WRITE_REPORT_GRACE);
                            continue;
                        }
                        handle.cancel(&request_id, "deadline exceeded").await;
                        handle.detach(&request_id);
                        self.finish(id, CommandState::TimedOut, None, Some("timed_out"),
                            Some("the command ran past its deadline")).await;
                        return;
                    }
                }
            };
            if matches!(
                frame,
                Some(Frame::Progress(_) | Frame::Log(_) | Frame::Result(_))
            ) {
                acked = true;
            }
            match frame {
                // A bare write report (the agent repeats it while writing
                // and after a reconnect); recorded at the top of the loop.
                Some(Frame::Progress(p))
                    if p.write_started && p.percent.is_none() && p.message.is_empty() =>
                {
                    write_started = true;
                }
                Some(Frame::Progress(p)) => {
                    write_started |= p.write_started;
                    // Capture one restore and one save even when ordinary
                    // progress frames are coalesced during a fast launch.
                    if record.kind == "github_runner"
                        && p.message.len() <= 500
                        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&p.message)
                        && let Some(outcome) = value["outcome"].as_str()
                        && let Some(index) = match value["stage"].as_str() {
                            Some("snapshot_restore") => Some(0),
                            Some("snapshot_save") => Some(1),
                            _ => None,
                        }
                        && !snapshot_stages[index]
                    {
                        snapshot_stages[index] = true;
                        if let Err(error) = kubeify_db::github_runner_jobs::record_snapshot_outcome(
                            &self.pool, id, outcome,
                        )
                        .await
                        {
                            tracing::warn!(%error,"cannot record runner cache result");
                        }
                    }
                    // At most four progress writes per second.
                    if last_progress.elapsed() >= Duration::from_millis(250) {
                        last_progress = tokio::time::Instant::now();
                        let percent = p.percent.and_then(|v| i16::try_from(v.min(100)).ok());
                        let msg: String = p.message.chars().take(500).collect();
                        if db::set_progress(&self.pool, id, percent, &msg)
                            .await
                            .is_ok()
                        {
                            self.announce(id, NoticeKind::Progress).await;
                        }
                    }
                }
                Some(Frame::Log(chunk)) => {
                    let (stream, data) = coalesce_output(&mut rx, chunk, &mut carry).await;
                    // Stored and announced in one transaction.
                    let stored = async {
                        let mut tx = self.pool.begin().await.map_err(DbError::from)?;
                        let stored =
                            db::append_log(&mut tx, id, stream, &data, commands::LOG_CAP_BYTES)
                                .await?;
                        if stored {
                            db::notify(
                                &mut *tx,
                                db::CHANNEL_COMMAND_EVENTS,
                                &commands::notice_payload(id, NoticeKind::Log),
                            )
                            .await?;
                        }
                        tx.commit().await.map_err(DbError::from)?;
                        Ok::<_, DbError>(())
                    }
                    .await;
                    if let Err(e) = stored {
                        tracing::debug!(command = %id, error = %e, "cannot store command output");
                    }
                }
                Some(Frame::Result(result)) => {
                    let result = *result;
                    let state = commands::state_of(result.status);
                    let bytes = result.encode_to_vec();
                    let code =
                        (!result.error_code.is_empty()).then_some(result.error_code.as_str());
                    let message =
                        (!result.error_message.is_empty()).then_some(result.error_message.as_str());
                    self.finish(id, state, Some(&bytes), code, message).await;
                    // Even a failed one may have stopped or started a
                    // listener before it failed.
                    if commands::changes_host_ports(&record.kind) {
                        handle.facts_changed();
                    }
                    return;
                }
                // The stream closed before the agent acknowledged the
                // command: it may never have arrived, so it goes back to the
                // queue (the agent ignores a request ID it already runs, and
                // a re-attach on its next stream wins over the requeue).
                // A successfully sent runner can be executing before the
                // first progress frame. Requeueing would let revocation or
                // offline cleanup free a live lease. Its next Hello reconciles
                // the command even if the agent never received it.
                Some(Frame::Disconnected) | None if !acked && record.kind != "github_runner" => {
                    self.requeue(id, handle.session_id).await;
                    return;
                }
                // Keep the command running until the next stream reconciles
                // it or its deadline expires. Ordinary acknowledged commands
                // also have a shorter disconnect grace period.
                Some(Frame::Disconnected) | None => {
                    if let Err(e) = db::detach_command(&self.pool, id, handle.session_id).await {
                        tracing::warn!(command = %id, error = %e, "cannot record a detached command");
                    }
                    return;
                }
            }
        }
    }

    /// Delivers every pending command of servers connected here (missed
    /// NOTIFYs, reconnects).
    pub(crate) async fn deliver_pending(&self) {
        let servers: Vec<ServerId> = self
            .sessions
            .lock()
            .map(|s| s.keys().copied().collect())
            .unwrap_or_default();
        for server in servers {
            match db::pending_commands(&self.pool, server).await {
                Ok(ids) => {
                    for id in ids {
                        self.try_deliver(id).await;
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "cannot list pending agent commands");
                    self.retry_delivery();
                }
            }
        }
    }

    /// Clean shutdown: closes this instance's agent streams (agents
    /// reconnect to another instance), marks their servers offline and
    /// removes the instance's heartbeat row.
    pub async fn shutdown(&self) {
        let handles: Vec<SessionHandle> = self
            .sessions
            .lock()
            .map(|s| s.values().cloned().collect())
            .unwrap_or_default();
        for h in &handles {
            h.close("The main Kubeify server is shutting down.");
            if let Ok(true) = db::close_session(&self.pool, h.server_id, h.session_id).await {
                let _ = db::insert_event(
                    &self.pool,
                    h.server_id,
                    "offline",
                    "The main Kubeify server handling this connection stopped.",
                    Some(self.instance_id),
                )
                .await;
            }
        }
        if let Err(e) = db::instance_remove(&self.pool, self.instance_id).await {
            tracing::debug!(error = %e, "cannot remove the instance heartbeat row");
        }
        self.stop.cancel();
    }

    async fn on_route(&self, route: Route) {
        match route {
            Route::Queued(id) => self.try_deliver(id).await,
            Route::Cancel(id) => self.forward_cancel(id).await,
        }
    }

    async fn housekeeping(&self, tick: u64) {
        if let Err(e) = db::instance_heartbeat(
            &self.pool,
            self.instance_id,
            &crate::server::hostname(),
            crate::build_info::VERSION,
            crate::deploy::cli_build::CONTROL_PLANE_FEATURES,
        )
        .await
        {
            tracing::warn!(error = %e, "cannot refresh the instance heartbeat");
        }
        // Pending commands of local sessions (a backstop: commands are
        // delivered on their NOTIFY, on a new stream and after a listener
        // reconnect): every minute, and on the next tick (15 s) after a
        // delivery failed on a database error.
        let retry = self
            .delivery_retry
            .swap(false, std::sync::atomic::Ordering::AcqRel);
        if retry || tick.is_multiple_of(4) {
            self.deliver_pending().await;
        }
        // Every minute: revocations, CA changes, listener certificate.
        if tick.is_multiple_of(4) {
            self.refresh_revoked().await;
            if let Err(e) = self.ca.refresh().await {
                tracing::warn!(error = %e, "cannot refresh the CA");
            } else if let Err(e) = self.trust.reload_roots(&self.ca) {
                tracing::warn!(error = %e, "cannot reload trusted roots");
            }
            self.renew_listener_if_due().await;
            // Mesh: cached control endpoints, and pushes missed NOTIFYs.
            if let Err(e) = self.mesh.refresh(&self.pool).await {
                tracing::warn!(error = %e, "cannot refresh the mesh state");
            }
            let h = self.clone();
            tokio::spawn(async move { h.push_mesh_all().await });
        }
    }

    async fn renew_listener_if_due(&self) {
        let now = time::OffsetDateTime::now_utc();
        let due = self
            .listener_cert
            .not_after()
            .is_none_or(|t| t - now < ca::LISTENER_RENEW_BEFORE);
        if !due {
            return;
        }
        match self
            .ca
            .issue_listener(self.instance_id, &self.config.listener_names, now)
        {
            Ok(c) => match self.listener_cert.replace(&c) {
                Ok(()) => {
                    tracing::info!(not_after = %c.not_after, "renewed the agent endpoint certificate")
                }
                Err(e) => {
                    tracing::warn!(error = %e, "cannot install the renewed endpoint certificate")
                }
            },
            Err(e) => tracing::warn!(error = %e, "cannot renew the agent endpoint certificate"),
        }
    }
}

/// The join address embedded in new tokens (also the relay address):
/// `agent.join_address`, else the host of `server.public_base_url` on
/// port 443.
#[must_use]
pub fn default_join_address(config: &Config) -> Option<String> {
    join_address_of(&config.agent, config.server.public_base_url.as_deref())
}

fn join_address_of(config: &AgentConfig, public_base_url: Option<&str>) -> Option<String> {
    if let Some(a) = &config.join_address {
        return Some(a.clone());
    }
    let url = public_base_url?;
    let uri: http::Uri = url.parse().ok()?;
    let host = uri.host()?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Some(format!(
        "{host}:{}",
        kubeify_core::join_token::DEFAULT_JOIN_PORT
    ))
}

/// Catches up on notifications this instance may have missed: removed
/// servers and every pending command of the streams held here. Runs off the
/// listener task (which must keep draining its subscription, or it falls
/// behind again); requests while one runs coalesce into one more run.
async fn catch_up_loop(hub: AgentHub, wake: Arc<tokio::sync::Notify>) {
    loop {
        tokio::select! {
            () = hub.stop.cancelled() => return,
            () = wake.notified() => {}
        }
        hub.refresh_revoked().await;
        hub.deliver_pending().await;
    }
}

async fn listen_loop(hub: AgentHub) {
    let mut backoff = Duration::from_millis(200);
    let catch_up = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(catch_up_loop(hub.clone(), catch_up.clone()));
    loop {
        let listener = tokio::select! {
            () = hub.stop.cancelled() => return,
            r = connect_listener(&hub.pool) => r,
        };
        let mut listener = match listener {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(error = %e, "agent notification listener: connect failed");
                tokio::select! {
                    () = hub.stop.cancelled() => return,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        backoff = Duration::from_millis(200);
        // Catch up on anything missed while disconnected.
        catch_up.notify_one();
        loop {
            let n = tokio::select! {
                () = hub.stop.cancelled() => return,
                n = listener.try_recv() => n,
            };
            match n {
                // The shared connection reconnected, or this subscriber fell
                // behind: catch up as after connecting, and re-sync routing
                // (a mesh or `routing` notification may be among the lost;
                // the routing module debounces). Lost command events need
                // nothing: waiters re-read the command every 2 s, and output
                // followers poll the stored log.
                Ok(None) => {
                    hub.routing_changed(RoutingEvent::Changed);
                    catch_up.notify_one();
                }
                Ok(Some(n)) => match n.channel() {
                    c if c == db::CHANNEL_COMMANDS => {
                        if let Some(route) = commands::parse_route(n.payload()) {
                            let h = hub.clone();
                            tokio::spawn(async move { h.on_route(route).await });
                        }
                    }
                    c if c == db::CHANNEL_COMMAND_EVENTS => {
                        if let Some(notice) = commands::parse_notice(n.payload()) {
                            let _ = hub.notices.send(notice);
                        }
                    }
                    c if c == kubeify_db::mesh::CHANNEL_MESH => {
                        hub.routing_changed(RoutingEvent::Changed);
                        let h = hub.clone();
                        tokio::spawn(async move { h.push_mesh_all().await });
                    }
                    c if c == db::CHANNEL_SERVERS && n.payload() == db::ROUTING_CHANGED => {
                        hub.routing_changed(RoutingEvent::Changed);
                    }
                    c if c == db::CHANNEL_SERVERS => {
                        if let Ok(id) = n.payload().parse::<ServerId>() {
                            hub.revoke(id);
                        } else {
                            hub.refresh_revoked().await;
                        }
                    }
                    _ => {}
                },
                Err(e) => {
                    tracing::warn!(error = %e, "agent notification listener failed; reconnecting");
                    break;
                }
            }
        }
    }
}

async fn connect_listener(pool: &PgPool) -> Result<kubeify_db::listen::Listener, DbError> {
    let mut l = kubeify_db::pool::listener(pool).await?;
    l.listen_all([
        db::CHANNEL_COMMANDS,
        db::CHANNEL_COMMAND_EVENTS,
        db::CHANNEL_SERVERS,
        kubeify_db::mesh::CHANNEL_MESH,
    ])
    .await?;
    Ok(l)
}

async fn housekeeping_loop(hub: AgentHub) {
    let mut tick = tokio::time::interval(INSTANCE_HEARTBEAT);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    loop {
        tokio::select! {
            () = hub.stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        n = n.wrapping_add(1);
        hub.housekeeping(n).await;
    }
}

/// How long command output is gathered into one write.
const OUTPUT_BATCH_WINDOW: Duration = Duration::from_millis(100);
/// Most output bytes gathered into one write.
const OUTPUT_BATCH_BYTES: usize = 64 * 1024;

fn output_stream(chunk: &pb::LogChunk) -> &'static str {
    match pb::log_chunk::Stream::try_from(chunk.stream) {
        Ok(pb::log_chunk::Stream::Stderr) => "stderr",
        Ok(pb::log_chunk::Stream::Stdout) => "stdout",
        _ => "system",
    }
}

/// Gathers output of the same stream queued or arriving within
/// [`OUTPUT_BATCH_WINDOW`] after `first` (up to [`OUTPUT_BATCH_BYTES`]) into
/// one chunk. Chunks are joined only after a line end, so readers that
/// treat chunk boundaries as line ends see the same lines. Any other frame
/// taken meanwhile is left in `carry`.
async fn coalesce_output(
    rx: &mut session::Frames,
    first: pb::LogChunk,
    carry: &mut Option<Option<Frame>>,
) -> (&'static str, Vec<u8>) {
    let stream = output_stream(&first);
    let mut data = first.data;
    let until = tokio::time::Instant::now() + OUTPUT_BATCH_WINDOW;
    while data.len() < OUTPUT_BATCH_BYTES && data.ends_with(b"\n") {
        let next = match rx.try_recv() {
            Some(f) => Some(f),
            None => tokio::select! {
                () = tokio::time::sleep_until(until) => return (stream, data),
                f = rx.recv() => f,
            },
        };
        match next {
            Some(Frame::Log(c)) if output_stream(&c) == stream => data.extend_from_slice(&c.data),
            other => {
                *carry = Some(other);
                break;
            }
        }
    }
    (stream, data)
}
