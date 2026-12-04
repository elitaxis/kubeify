//! Kubernetes clusters (Phase 6, clusters half): k3s provisioned on servers
//! of the pool, imported clusters, nodes, upgrades and Kubeify's
//! cluster-level installs.
//!
//! ```text
//!  API (instance:servers) ── cluster_operations row (one active per cluster)
//!    └─ `cluster.operation` job (any instance) ─┬─ provision: first server (cluster-init,
//!                                               │   embedded etcd) → Kubeify's service
//!                                               │   account → other servers → agents
//!                                               │   → installs (Traefik, MetalLB, Longhorn)
//!                                               ├─ add_nodes / remove_node (drain → delete
//!                                               │   node → uninstall k3s on the server)
//!                                               ├─ drain (cordon, Eviction API, PDBs hold)
//!                                               ├─ upgrade (control plane first, one node at
//!                                               │   a time: drain → binary → Ready → uncordon;
//!                                               │   stop and roll the node back on failure)
//!                                               ├─ addons (re-apply Kubeify's installs)
//!                                               ├─ reconfigure (registry credential and
//!                                               │   HTTP-01 relay settings, node by node)
//!                                               └─ uninstall (agents, then servers)
//!  agent commands (sealed): K3sInstall / K3sUninstall / K3sStatus
//!  `clusters` leader (every 30 s): reachability, version, nodes, RBAC
//!    self-check, status and events; node registry credentials (rotation)
//!    and `reconfigure` when what the nodes hold is out of date
//! ```
//!
//! Every other module reaches a cluster through [`crate::kube_access`].

pub mod addons;
pub mod health;
pub mod import;
pub mod nodes;
pub mod provision;
pub mod registry;
pub mod upgrade;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kubeify_core::cluster::{ClusterId, ClusterOperationId, NodeRole};
use kubeify_core::{Error as CoreError, UserId};
use kubeify_db::clusters as db;
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler, JobRegistry};
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

/// Leader role of the cluster health monitor.
pub const ROLE: &str = "clusters";

/// A node to add (provisioning, adding nodes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeSpec {
    /// The Kubeify server (must be online, on the mesh, in no cluster).
    pub server_id: Uuid,
    /// `server` (control plane, embedded etcd) or `agent` (worker).
    pub role: NodeRole,
    /// Runs ServiceLB's pods: answers on 80/443 for the cluster's Traefik
    /// (ServiceLB clusters; never on a control-plane host, whose 443
    /// belongs to the installer's Traefik). Default: true except on
    /// control-plane hosts.
    #[serde(default)]
    pub ingress: Option<bool>,
    /// Extra node labels.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Node taints (`key[=value]:Effect`).
    #[serde(default)]
    pub taints: Vec<String>,
}

/// What an operation was asked to do (stored in `cluster_operations`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpRequest {
    /// Create the cluster on its nodes.
    Provision {
        /// Nodes (servers first; the first server initialises the cluster).
        nodes: Vec<NodeSpec>,
    },
    /// Join more servers.
    AddNodes {
        /// Nodes.
        nodes: Vec<NodeSpec>,
    },
    /// Drain, delete and uninstall one node.
    RemoveNode {
        /// Node name.
        node: String,
        /// Delete pods no controller recreates.
        force: bool,
    },
    /// Drain one node (it stays cordoned).
    Drain {
        /// Node name.
        node: String,
        /// Delete pods no controller recreates.
        force: bool,
        /// Give up after this many seconds.
        timeout_secs: u64,
    },
    /// Upgrade k3s node by node.
    Upgrade {
        /// Target version.
        version: String,
        /// Planned steps.
        steps: Vec<kubeify_core::cluster::plan::UpgradeStep>,
    },
    /// (Re-)apply Kubeify's cluster installs.
    Addons,
    /// Rewrite every node's registry configuration (node credential, CA)
    /// and HTTP-01 relay settings, one node at a time.
    Reconfigure,
    /// Remove k3s from every node and forget the cluster.
    Uninstall,
}

impl OpRequest {
    /// The operation in words (events, step log).
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Provision { .. } => "Provisioning",
            Self::AddNodes { .. } => "Adding nodes",
            Self::RemoveNode { .. } => "Removing a node",
            Self::Drain { .. } => "Draining a node",
            Self::Upgrade { .. } => "Upgrade",
            Self::Addons => "Installing Kubeify's components",
            Self::Reconfigure => "Reconfiguring the nodes",
            Self::Uninstall => "Uninstall",
        }
    }

    /// The `cluster_operations.kind` value.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Provision { .. } => "provision",
            Self::AddNodes { .. } => "add_nodes",
            Self::RemoveNode { .. } => "remove_node",
            Self::Drain { .. } => "drain",
            Self::Upgrade { .. } => "upgrade",
            Self::Addons => "addons",
            Self::Reconfigure => "reconfigure",
            Self::Uninstall => "uninstall",
        }
    }
}

/// Queues an operation inside the caller's transaction (with its job).
/// `409` while another operation of the cluster is queued or running.
///
/// # Errors
///
/// Conflict, database.
pub async fn queue_operation(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    cluster: ClusterId,
    request: &OpRequest,
    requested_by: Option<UserId>,
) -> Result<ClusterOperationId, CoreError> {
    let id = ClusterOperationId::generate();
    let value = serde_json::to_value(request).map_err(CoreError::internal)?;
    if let Some(active) = db::active_operation(&mut *conn, cluster).await? {
        return Err(busy(&active.kind));
    }
    match db::insert_operation(
        &mut *conn,
        id,
        cluster,
        request.kind(),
        &value,
        requested_by,
    )
    .await
    {
        Ok(()) => {}
        Err(e) if e.unique_violation().is_some() => return Err(busy("another")),
        Err(e) => return Err(e.into()),
    }
    let job = state
        .queue
        .enqueue_in(
            &mut *conn,
            &OperationJob {
                operation_id: id.as_uuid(),
            },
            EnqueueOptions::new().idempotency_key(id.to_string()),
        )
        .await?;
    db::set_operation_job(&mut *conn, id, job.id().as_uuid()).await?;
    Ok(id)
}

fn busy(kind: &str) -> CoreError {
    CoreError::Conflict(format!(
        "the cluster is busy ({} operation in progress); wait for it to finish or cancel it",
        kind.replace('_', " ")
    ))
}

/// The job that runs one operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationJob {
    /// `cluster_operations.id`.
    pub operation_id: Uuid,
}

impl Job for OperationJob {
    const KIND: &'static str = "cluster.operation";
    // Not retried blindly: an operation stops where it failed and is
    // resumed by asking again (installs and upgrades skip finished nodes).
    const MAX_ATTEMPTS: u32 = 1;
}

/// Runs [`OperationJob`].
#[derive(Debug, Clone)]
pub struct OperationHandler {
    /// Shared state.
    pub state: AppState,
}

/// Context of a running operation.
pub struct Run {
    /// Shared state.
    pub state: AppState,
    /// The operation.
    pub op: ClusterOperationId,
    /// The cluster.
    pub cluster: ClusterId,
    /// The job (progress, cancellation).
    pub ctx: JobContext,
    /// Who asked.
    pub requested_by: Option<UserId>,
}

impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Run")
            .field("op", &self.op)
            .field("cluster", &self.cluster)
            .finish_non_exhaustive()
    }
}

/// An operation failure: a message for the step log and the event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpError(pub String);

impl<E: std::fmt::Display> From<E> for OpError {
    fn from(e: E) -> Self {
        Self(e.to_string())
    }
}

impl Run {
    /// Records a step (log, job progress, event for node-level steps).
    pub async fn step(&self, percent: Option<u8>, node: Option<&str>, message: &str) {
        let entry = serde_json::json!({
            "at": time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
            "node": node,
            "message": message,
        });
        if let Err(e) = db::append_step(&self.state.pool, self.op, &entry).await {
            tracing::warn!(error = %e, "cannot record a cluster operation step");
        }
        let _ = self.ctx.progress(percent, message).await;
        tracing::info!(cluster = %self.cluster, node, "{message}");
    }

    /// Records an event.
    pub async fn event(&self, node: Option<&str>, level: &str, message: &str) {
        if let Err(e) = db::insert_event(&self.state.pool, self.cluster, node, level, message).await
        {
            tracing::warn!(error = %e, "cannot record a cluster event");
        }
    }

    /// `Err` when the job was cancelled.
    ///
    /// # Errors
    ///
    /// Cancellation.
    pub fn check_cancelled(&self) -> Result<(), OpError> {
        if self.ctx.is_cancelled() {
            Err(OpError("cancelled".into()))
        } else {
            Ok(())
        }
    }

    /// The job's cancellation token.
    #[must_use]
    pub fn cancel_token(&self) -> CancellationToken {
        self.ctx.cancellation_token()
    }
}

impl JobHandler for OperationHandler {
    type Job = OperationJob;

    async fn handle(&self, job: OperationJob, ctx: JobContext) -> Result<(), JobError> {
        let id = ClusterOperationId::from_uuid(job.operation_id);
        let pool = &self.state.pool;
        let Some(op) = db::get_operation(pool, id)
            .await
            .map_err(JobError::retryable)?
        else {
            return Ok(());
        };
        if !matches!(op.state.as_str(), "queued" | "running") {
            return Ok(());
        }
        db::start_operation(pool, id)
            .await
            .map_err(JobError::retryable)?;
        let request: OpRequest = match serde_json::from_value(op.request.clone()) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("unreadable operation: {e}");
                let _ = db::finish_operation(pool, id, "failed", Some(&msg)).await;
                return Err(JobError::permanent(msg));
            }
        };
        let run = Run {
            state: self.state.clone(),
            op: id,
            cluster: op.cluster_id,
            ctx,
            requested_by: op.requested_by,
        };
        let result = match &request {
            OpRequest::Provision { nodes } => provision::provision(&run, nodes).await,
            OpRequest::AddNodes { nodes } => provision::add_nodes(&run, nodes).await,
            OpRequest::RemoveNode { node, force } => {
                provision::remove_node(&run, node, *force).await
            }
            OpRequest::Drain {
                node,
                force,
                timeout_secs,
            } => nodes::drain_op(&run, node, *force, Duration::from_secs(*timeout_secs)).await,
            OpRequest::Upgrade { version, steps } => upgrade::run(&run, version, steps).await,
            OpRequest::Addons => addons::install(&run).await,
            OpRequest::Reconfigure => provision::reconfigure(&run).await,
            OpRequest::Uninstall => provision::uninstall(&run).await,
        };
        let cancelled = run.ctx.is_cancelled();
        match result {
            Ok(()) => {
                run.step(Some(100), None, "Done").await;
                db::finish_operation(pool, id, "succeeded", None)
                    .await
                    .map_err(JobError::retryable)?;
                run.event(None, "info", &format!("{} finished", request.label()))
                    .await;
                Ok(())
            }
            Err(OpError(msg)) => {
                let state = if cancelled { "cancelled" } else { "failed" };
                run.step(None, None, &format!("Stopped: {msg}")).await;
                db::finish_operation(pool, id, state, Some(&msg))
                    .await
                    .map_err(JobError::retryable)?;
                run.event(
                    None,
                    "error",
                    &format!("{} {state}: {msg}", request.label()),
                )
                .await;
                if matches!(request, OpRequest::Provision { .. }) {
                    let _ = db::set_status(pool, run.cluster, "failed", &msg).await;
                }
                if cancelled {
                    Err(JobError::Cancelled)
                } else {
                    Err(JobError::permanent(msg))
                }
            }
        }
    }
}

/// Registers the cluster job handlers.
///
/// # Errors
///
/// Duplicate registration.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(Instrumented::new(
        OperationHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Installs the cluster access implementation for the workloads half and
/// starts the leader-elected health monitor.
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
    state
        .k8s
        .install_access(Arc::new(crate::kube_access::ClusterAccessImpl::new(state)));
    let (leader, election) = LeaderElection::new(&state.pool, ROLE, state.instance_id.to_string())
        .with_config(LeaderConfig {
            retry_interval: state.config.leader.retry_interval,
            check_interval: state.config.leader.check_interval,
            op_timeout: Duration::from_secs(5),
        })
        .spawn(stop.clone());
    let s = state.clone();
    vec![
        election,
        tokio::spawn(kubeify_db::leader::run_singleton(
            leader,
            stop.clone(),
            move |leadership| health::run(s.clone(), leadership),
        )),
    ]
}
