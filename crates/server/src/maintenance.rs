//! Leader-only periodic maintenance.
//!
//! Exactly one instance (the holder of the `maintenance` advisory-lock role)
//! runs it. Every tick (`jobs.maintenance_interval`): recover jobs whose
//! worker died (`reap_expired`; workers also do this, so overlap is
//! harmless) and the time-sensitive deployment housekeeping
//! ([`crate::deploy::housekeeping_fast`]). Every `jobs.prune_interval`
//! (and on the first tick): delete finished jobs past retention, the rest of
//! the deployment housekeeping (purges, registry collection, GitHub
//! retention, deployment history),
//! hard-delete soft-deleted projects/environments past their recovery
//! window, purge expired sessions, sign-in ceremonies, emailed tokens,
//! lockout counters and connected apps' tokens (ending connections an app
//! never completed), and purge audit entries past retention
//! ([`crate::tenancy::purge_expired`]). Every operation is idempotent, so a
//! brief overlap after a network partition is safe.

use std::sync::Arc;
use std::time::Duration;

use kubeify_db::queue::JobQueue;
use kubeify_db::{Leadership, PgPool};
use tokio::time::MissedTickBehavior;

use crate::metrics::Metrics;

/// Leader election role name.
pub const ROLE: &str = "maintenance";

/// Inputs of the maintenance loop.
#[derive(Debug, Clone)]
pub struct Maintenance {
    /// Connection pool.
    pub pool: PgPool,
    /// Job queue.
    pub queue: JobQueue,
    /// Metrics.
    pub metrics: Arc<Metrics>,
    /// Period of the time-sensitive part.
    pub interval: Duration,
    /// Period of the pruning part (never shorter than `interval`).
    pub prune_interval: Duration,
    /// Finished-job retention.
    pub retention: Duration,
    /// Shared state for deployment housekeeping.
    pub state: crate::state::AppState,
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
        let mut last_prune: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                () = leadership.lost() => break,
                _ = tick.tick() => {
                    let prune = last_prune.is_none_or(|t| t.elapsed() >= self.prune_interval);
                    if prune {
                        last_prune = Some(tokio::time::Instant::now());
                    }
                    self.run_once(prune).await;
                }
            }
        }
        tracing::info!(term = leadership.term(), "maintenance leader: stopping");
    }

    async fn run_once(&self, prune: bool) {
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
        if !prune {
            match crate::deploy::housekeeping_fast(&self.state).await {
                Ok(()) => self.metrics.maintenance_run("deploy_housekeeping", true),
                Err(e) => {
                    self.metrics.maintenance_run("deploy_housekeeping", false);
                    tracing::warn!(error = %e, "deployment housekeeping failed");
                }
            }
            return;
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
        match kubeify_db::auth::purge_expired(&self.pool).await {
            Ok(r) => {
                self.metrics.maintenance_run("purge_auth", true);
                if r != kubeify_db::auth::AuthPurge::default() {
                    tracing::info!(
                        sessions = r.sessions,
                        challenges = r.challenges,
                        user_tokens = r.user_tokens,
                        throttle = r.throttle,
                        oauth_grants = r.oauth.grants,
                        oauth_tokens = r.oauth.tokens,
                        "purged expired sessions, sign-in ceremonies, emailed tokens, lockouts and app tokens"
                    );
                }
            }
            Err(e) => {
                self.metrics.maintenance_run("purge_auth", false);
                tracing::warn!(error = %e, "purging expired authentication rows failed");
            }
        }
        // Before projects/environments are purged: their resources' workloads
        // must be torn down while the rows still say where they run.
        match crate::deploy::housekeeping(&self.state).await {
            Ok(()) => self.metrics.maintenance_run("deploy_housekeeping", true),
            Err(e) => {
                self.metrics.maintenance_run("deploy_housekeeping", false);
                tracing::warn!(error = %e, "deployment housekeeping failed");
            }
        }
        match crate::tenancy::purge_expired(&self.pool).await {
            Ok(r) => {
                self.metrics.maintenance_run("purge_expired", true);
                if r != crate::tenancy::PurgeReport::default() {
                    tracing::info!(
                        projects = r.projects,
                        environments = r.environments,
                        audit_entries = r.audit_entries,
                        "purged soft-deleted rows and expired audit entries"
                    );
                }
            }
            Err(e) => {
                self.metrics.maintenance_run("purge_expired", false);
                tracing::warn!(error = %e, "purging expired rows failed");
            }
        }
    }
}
