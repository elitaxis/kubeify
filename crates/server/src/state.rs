//! Shared application state handed to every handler.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kubeify_core::InstanceId;
use kubeify_db::PgPool;
use kubeify_db::queue::JobQueue;
use tokio_util::sync::CancellationToken;

use crate::agents::AgentHub;
use crate::auth::Auth;
use crate::config::Config;
use crate::events::EventHub;
use crate::mail::MailService;
use crate::metrics::Metrics;
use crate::secrets::Keyring;

/// Cheaply cloneable handle to the server's shared state.
#[derive(Debug, Clone)]
pub struct AppState(Arc<Inner>);

/// The shared state itself.
#[derive(Debug)]
pub struct Inner {
    /// Validated configuration.
    pub config: Arc<Config>,
    /// Connection pool.
    pub pool: PgPool,
    /// Job queue.
    pub queue: JobQueue,
    /// Metrics registry.
    pub metrics: Arc<Metrics>,
    /// Job event fan-out.
    pub events: EventHub,
    /// This instance's ID.
    pub instance_id: InstanceId,
    /// Cancelled when shutdown starts (closes WebSockets, fails readiness).
    pub shutdown: CancellationToken,
    /// Envelope encryption of stored secrets.
    pub keyring: Keyring,
    /// Mail configuration and delivery.
    pub mail: MailService,
    /// Authentication.
    pub auth: Auth,
    /// Agents and the internal CA (None when `agent.enabled` is off or no
    /// master key is configured).
    pub agents: Option<AgentHub>,
    /// Operations (live log tails, relayed terminals).
    pub ops: crate::ops::Ops,
    /// Kubernetes mode (cluster access, reconciler wake-ups).
    pub k8s: crate::k8s::Kube,
    /// Cloudflare's ranges while the instance is behind Cloudflare
    /// (decision n77): the panel reads the visitor from `CF-Connecting-IP`
    /// on connections from them (`crate::routing::origin`).
    pub cloudflare_trust: crate::http::rate_limit::CloudflareTrust,
    /// Cloudflare's address ranges in force (decision n76: the stored,
    /// daily-fetched list, else the built-in one), kept current by
    /// `crate::cloudflare::ranges::listen`.
    pub cloudflare_ranges: crate::cloudflare::ranges::Cache,
    /// The dashboard's effective public URL (follows the panel domain).
    pub public_url: crate::public_url::PublicUrl,
    migrations_ok: AtomicBool,
}

impl AppState {
    /// Bundles the state.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "one plain constructor for the shared state; called once at start-up"
    )]
    pub fn new(
        config: Arc<Config>,
        pool: PgPool,
        metrics: Arc<Metrics>,
        events: EventHub,
        instance_id: InstanceId,
        shutdown: CancellationToken,
        keyring: Keyring,
        mail: MailService,
        agents: Option<AgentHub>,
    ) -> Self {
        let cloudflare_trust = crate::http::rate_limit::CloudflareTrust::default();
        let auth = Auth::new(&config, metrics.clone(), cloudflare_trust.clone());
        let public_url = crate::public_url::PublicUrl::new(&config);
        Self(Arc::new(Inner {
            auth,
            public_url,
            config,
            queue: JobQueue::new(pool.clone()),
            pool,
            metrics,
            events,
            instance_id,
            shutdown,
            keyring,
            mail,
            agents,
            ops: crate::ops::Ops::new(),
            k8s: crate::k8s::Kube::new(),
            cloudflare_trust,
            cloudflare_ranges: crate::cloudflare::ranges::Cache::default(),
            migrations_ok: AtomicBool::new(false),
        }))
    }

    /// Whether shutdown has begun.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.shutdown.is_cancelled()
    }

    /// Whether migrations were already verified as applied (sticky: a
    /// schema only ever gains migrations).
    #[must_use]
    pub fn migrations_verified(&self) -> bool {
        self.migrations_ok.load(Ordering::Relaxed)
    }

    /// The dashboard's effective public URL (no trailing `/`): the active
    /// panel domain's, else `server.public_base_url` (see
    /// [`crate::public_url`]). For absolute links users follow.
    #[must_use]
    pub fn public_base_url(&self) -> Option<String> {
        self.public_url.base()
    }

    /// Records that migrations are applied.
    pub fn set_migrations_verified(&self) {
        self.migrations_ok.store(true, Ordering::Relaxed);
    }
}

impl Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}
