//! Host maintenance (Phase 8): dependency updates per server, maintenance
//! windows, reboots, Docker prune and disk alerts.
//!
//! ```text
//!  detect   leader, every `detect_interval` (and on demand):
//!           agent HostUpdatesScan → host_update_scans → Updates list
//!           (+ k3s catalogue, pinned edge image, newest Kubeify release)
//!           new updates → `update.available`
//!  run      API: plan (affected workloads, typed confirmation for
//!           workload-affecting items) → host_update_runs (queued |
//!           scheduled for the maintenance window)
//!           leader: window open? group below concurrency? → job
//!           job `host_update.guarded` (older leaders: `host_update.run`):
//!           item by item, checked again before the host first changes,
//!           each verified (agent back,
//!           Docker answers, drained workloads healthy, edge serving);
//!           failure → roll back (packages: previous versions; k3s: the
//!           cluster operation restores the old binary) + `update.failed`
//!  reboot   API with a separate typed confirmation only → drain → reboot →
//!           new boot ID → start (databases first) → verify → uncordon
//!  prune    API: plan (exact list; referenced images and volumes of live
//!           resources never in it) → execute a confirmed subset
//!  disk     leader: latest metrics below the threshold → `disk.low`
//! ```

pub mod auto;
pub mod events;
pub mod items;
pub mod plan;
pub mod prune;
pub mod run;
pub mod scan;
pub mod scheduler;
pub mod window;

use std::sync::Arc;
use std::time::Duration;

use kubeify_core::cluster::ClusterKind;
use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::queue::JobRegistry;
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::agents::AgentHub;
use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

/// Leader role of the host-maintenance scheduler.
pub const ROLE: &str = "host_maintenance";

/// The agent hub, or `unavailable`.
pub fn hub(state: &AppState) -> Result<AgentHub, CoreError> {
    state.agents.clone().ok_or_else(|| {
        CoreError::Unavailable(
            "Server connections are turned off. Ask a Kubeify admin to enable them.".into(),
        )
    })
}

/// Registers the job handler.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    let handler = run::HostUpdateHandler {
        state: state.clone(),
    };
    // Runs queued by an older leader during a rolling upgrade.
    registry.register(Instrumented::new(handler.clone(), metrics.clone()))?;
    registry.register(Instrumented::new(
        run::GuardedHostUpdateHandler(handler),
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
        move |leadership| scheduler::run(s.clone(), leadership),
    )));
    tasks
}

/// Where a server belongs for concurrency and windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    /// `cluster:<id>` or `pool`.
    pub group_key: String,
    /// The cluster.
    pub cluster_id: Option<Uuid>,
    /// Its name.
    pub cluster_name: Option<String>,
    /// Kubeify provisioned it.
    pub provisioned: bool,
    /// The node's name in it.
    pub node_name: Option<String>,
    /// Kubelet version.
    pub kubelet_version: Option<String>,
}

/// The server's cluster membership.
pub async fn membership(state: &AppState, server: ServerId) -> Result<Membership, CoreError> {
    let node = kubeify_db::clusters::node_of_server(&state.pool, server).await?;
    let Some(n) = node else {
        return Ok(Membership {
            group_key: "pool".into(),
            cluster_id: None,
            cluster_name: None,
            provisioned: false,
            node_name: None,
            kubelet_version: None,
        });
    };
    let c = kubeify_db::clusters::get_cluster(&state.pool, n.cluster_id).await?;
    let cluster_uuid = n.cluster_id.as_uuid();
    Ok(Membership {
        group_key: format!("cluster:{cluster_uuid}"),
        cluster_id: Some(cluster_uuid),
        cluster_name: c.as_ref().map(|c| c.name.clone()),
        provisioned: c
            .as_ref()
            .is_some_and(|c| ClusterKind::parse(&c.kind) == Some(ClusterKind::K3s)),
        node_name: Some(n.name.clone()),
        kubelet_version: n.kubelet_version.clone(),
    })
}

/// The windows that apply to a server: its own, else its cluster's.
/// Returns the stored windows and where they come from (`server`,
/// `cluster`, `none`).
pub async fn effective_windows(
    state: &AppState,
    server: Uuid,
    cluster: Option<Uuid>,
) -> Result<(Vec<kubeify_db::hostmaint::Window>, &'static str), CoreError> {
    let own = kubeify_db::hostmaint::windows(&state.pool, Some(server), None).await?;
    if !own.is_empty() {
        return Ok((own, "server"));
    }
    if let Some(c) = cluster {
        let shared = kubeify_db::hostmaint::windows(&state.pool, None, Some(c)).await?;
        if !shared.is_empty() {
            return Ok((shared, "cluster"));
        }
    }
    Ok((Vec::new(), "none"))
}

/// Stored windows → schedule form.
#[must_use]
pub fn weekly(windows: &[kubeify_db::hostmaint::Window]) -> Vec<window::WeeklyWindow> {
    windows
        .iter()
        .filter_map(|w| {
            window::WeeklyWindow::new(&w.weekdays, &w.start_time, w.duration_minutes, &w.timezone)
        })
        .collect()
}

/// The newest Kubeify release on the configured channel (self-update's
/// verified releases), if any.
async fn latest_release(state: &AppState) -> Option<kubeify_db::self_update::Release> {
    let settings = kubeify_db::self_update::settings(&state.pool).await.ok()?;
    let releases = kubeify_db::self_update::releases(&state.pool).await.ok()?;
    releases
        .into_iter()
        .filter(|r| settings.channel == "beta" || r.channel == "stable")
        .max_by(|a, b| kubeify_core::hostmaint::version::compare_release(&a.version, &b.version))
}
