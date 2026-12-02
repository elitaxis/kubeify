//! Leader-only periodic maintenance (placeholder singleton for Phase 0).
//!
//! Exactly one instance (the holder of the `maintenance` advisory-lock role)
//! runs it: recover jobs whose worker died (`reap_expired`; workers also do
//! this, so overlap is harmless) and delete finished jobs past retention.
//! Both operations are idempotent, so a brief overlap after a network
//! partition is safe.

use std::sync::Arc;
use std::time::Duration;

use kubeify_db::Leadership;
use kubeify_db::queue::JobQueue;
use tokio::time::MissedTickBehavior;

use crate::metrics::Metrics;

/// Leader election role name.
pub const ROLE: &str = "maintenance";

/// Inputs of the maintenance loop.
#[derive(Debug, Clone)]
pub struct Maintenance {
    /// Job queue.
    pub queue: JobQueue,
    /// Metrics.
    pub metrics: Arc<Metrics>,
    /// Period.
    pub interval: Duration,
    /// Finished-job retention.
    pub retention: Duration,
}

struct LeaderGauge(Arc<Metrics>);

impl Drop for LeaderGauge {
    fn drop(&mut self) {
        self.0.set_leader(ROLE, false);
    }
}

impl Maintenance {
    /// Runs until leadership is lost (the future is also dropped then).
    pub async fn run(self, leadership: Leadership) {
        self.metrics.set_leader(ROLE, true);
        let _gauge = LeaderGauge(self.metrics.clone());
        tracing::info!(term = leadership.term(), "maintenance leader: starting");
        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = leadership.lost() => break,
                _ = tick.tick() => self.run_once().await,
            }
        }
        tracing::info!(term = leadership.term(), "maintenance leader: stopping");
    }

    async fn run_once(&self) {
        match self.queue.reap_expired().await {
            Ok(n) => {
                self.metrics.jobs_reaped(n);
                self.metrics.maintenance_run("reap_expired", true);
                if n > 0 {
                    tracing::info!(count = n, "recovered jobs with expired leases");
                }
            }
            Err(e) => {
                self.metrics.maintenance_run("reap_expired", false);
                tracing::warn!(error = %e, "reaping expired jobs failed");
            }
        }
        match self.queue.prune_finished(self.retention).await {
            Ok(n) => {
                self.metrics.jobs_pruned(n);
                self.metrics.maintenance_run("prune_finished", true);
                if n > 0 {
                    tracing::info!(count = n, "pruned finished jobs");
                }
            }
            Err(e) => {
                self.metrics.maintenance_run("prune_finished", false);
                tracing::warn!(error = %e, "pruning finished jobs failed");
            }
        }
    }
}
