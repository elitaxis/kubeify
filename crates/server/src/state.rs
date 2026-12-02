//! Shared application state handed to every handler.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kubeify_core::InstanceId;
use kubeify_db::PgPool;
use kubeify_db::queue::JobQueue;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::events::EventHub;
use crate::metrics::Metrics;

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
    migrations_ok: AtomicBool,
}

impl AppState {
    /// Bundles the state.
    #[must_use]
    pub fn new(
        config: Arc<Config>,
        pool: PgPool,
        metrics: Arc<Metrics>,
        events: EventHub,
        instance_id: InstanceId,
        shutdown: CancellationToken,
    ) -> Self {
        Self(Arc::new(Inner {
            config,
            queue: JobQueue::new(pool.clone()),
            pool,
            metrics,
            events,
            instance_id,
            shutdown,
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
