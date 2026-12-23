//! Workload backups (Phase 7): databases and volumes, to S3-compatible
//! storage, SFTP, local disk or another server over the mesh; schedules,
//! retention, restores and automatic restore tests.
//!
//! ```text
//!  API / scheduler leader ──▶ backups row (queued) + copies (pending) ──▶ backup.run job
//!     backup.run: CEK + wraps (org key, recovery key) ──▶ agent BackupRun (sealed)
//!        agent: dump │ tar ──▶ zstd ──▶ encrypt ──▶ every destination ──▶ manifest
//!     ◀── manifest, per-destination outcome ── record, events, then:
//!        backup.restore_test (optional) ──▶ agent BackupRestore → throwaway container
//!        backup.prune (policy retention, GFS) ──▶ delete from every destination
//!  restore: backup.restore job ──▶ (safety backup) ──▶ agent BackupRestore (verify first)
//! ```
//!
//! The control plane never sees backup data; it holds the wrapped content
//! keys, the destination credentials (encrypted with the org's data key)
//! and the history. Self-backups of Kubeify itself (control-plane
//! database, keys) are the other half of Phase 7 (`crate::selfbackup`) and
//! reuse [`run::run_on_agent`], [`run::prune_on_agent`] and the
//! destinations here.

pub mod destinations;
pub mod engines;
pub mod events;
pub mod kube;
pub mod kube_run;
pub mod restore;
pub mod run;
pub mod schedule;

use std::sync::Arc;
use std::time::Duration;

use kubeify_core::Error as CoreError;
use kubeify_db::queue::JobRegistry;
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::agents::AgentHub;
use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

/// Leader role of the backup scheduler singleton.
pub const ROLE: &str = "backups";
/// Pinned busybox for helper containers (volume archives, file seeding).
pub const HELPER_IMAGE: &str = "mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
/// Longest backup or restore on an agent.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(4 * 3600);

/// The agent hub, or `unavailable`.
pub fn hub(state: &AppState) -> Result<AgentHub, CoreError> {
    state.agents.clone().ok_or_else(|| {
        CoreError::Unavailable(
            "Server connections are turned off. Ask a Kubeify admin to enable them.".into(),
        )
    })
}

/// Registers the backup job handlers.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(Instrumented::new(
        run::BackupHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        restore::RestoreHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        restore::RestoreTestHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    registry.register(Instrumented::new(
        schedule::PruneHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Starts the scheduler (leader-elected).
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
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
        move |leadership| schedule::run_scheduler(s.clone(), leadership),
    )));
    tasks
}
