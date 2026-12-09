//! Operations (Phase 3): container logs, terminals (container exec and host
//! shells), container actions, volume file browser, one-click databases
//! and scheduled jobs (cron). The HTTP side lives in `crate::api::ops`.
//!
//! ```text
//!  logs       agent ships ──▶ ingest (scrub) ──▶ log_lines (by day) ──▶ live tail / search
//!  terminal   WebSocket ──▶ channels (same instance, or NOTIFY relay) ──▶ agent PTY
//!  files      API ──▶ docker_volume_files ──▶ helper container mounting only the volume
//!  databases  resource kind `database` + database_settings + encrypted variables
//!  cron       scheduler leader ──▶ cron.run job ──▶ docker_run_job (app's release)
//! ```
//!
//! Background work: one `LISTEN` per instance for live log tails, one for
//! relayed terminals, and the `scheduler` leader role (cron, log
//! partitions/retention, terminal housekeeping).

pub mod channels;
pub mod cron;
pub mod database_tls;
pub mod databases;
pub mod logs;
pub mod terminal;

use std::sync::Arc;
use std::time::Duration;

use kubeify_db::queue::JobRegistry;
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

/// Leader role of the scheduler singleton.
pub const ROLE: &str = "scheduler";

/// Per-instance operations state (part of [`AppState`]).
#[derive(Debug, Clone)]
pub struct Ops {
    /// Resource IDs with new log lines (live tails).
    pub log_events: broadcast::Sender<Uuid>,
    /// Relayed terminals.
    pub relays: channels::Relays,
}

impl Default for Ops {
    fn default() -> Self {
        Self::new()
    }
}

impl Ops {
    /// Empty state.
    #[must_use]
    pub fn new() -> Self {
        let (log_events, _) = broadcast::channel(4096);
        Self {
            log_events,
            relays: channels::Relays::default(),
        }
    }
}

/// Registers the operations job handlers.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(Instrumented::new(
        cron::CronRunHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Starts the background tasks of this instance.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(logs::listen(
        state.pool.clone(),
        state.ops.log_events.clone(),
        stop.clone(),
    )));
    if let Some(hub) = state.agents.clone() {
        tasks.push(tokio::spawn(channels::listen(
            hub,
            state.ops.relays.clone(),
            stop.clone(),
        )));
    }
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    tasks.push(election);
    let s = state.clone();
    tasks.push(tokio::spawn(kubeify_db::leader::run_singleton(
        leader,
        stop.clone(),
        move |leadership| cron::run_scheduler(s.clone(), leadership),
    )));
    tasks
}
