//! Kubernetes mode (Phase 6, workloads half): the renderer, the
//! reconciler with server-side apply, rollout strategies, override
//! patches and Kubernetes-mode operations.
//!
//! ```text
//!  deploy::ops::start (controls, approvals, quotas, policies — unchanged)
//!    └─ deploy.run job ── build/push (Phase 3) ── environment bound to a cluster?
//!         └─ k8s::rollout::run: render (pure) ─ overrides ─ policy check
//!              ─ server-side apply (field manager `kubeify`) ─ strategy
//!              (rolling / blue-green / canary) ─ hooks as Jobs ─ prune
//!  `k8s` leader (every 60 s): re-render every deployed resource from its
//!     current release and re-apply (drift), record pod status and events
//! ```
//!
//! The clusters half provides [`access::ClusterAccess`]; until one is
//! installed every environment runs in Docker mode.

pub mod access;
pub mod apply;
pub mod deploy;
pub mod edge;
pub mod files;
pub mod labels;
pub mod lock;
pub mod logs;
pub mod metrics;
pub mod overrides;
pub mod policy;
pub mod reconcile;
pub mod render;
pub mod status;
pub mod terminal;

pub use access::{AccessSlot, ApiEndpoint, ClusterAccess, ClusterTarget, EnvironmentTarget};

/// Kubernetes-mode state shared by the server.
#[derive(Debug, Default, Clone)]
pub struct Kube {
    access: AccessSlot,
}

impl Kube {
    /// A handle without cluster access (Docker mode everywhere).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs the clusters half's access implementation.
    pub fn install_access(&self, access: std::sync::Arc<dyn ClusterAccess>) {
        self.access.install(access);
    }

    /// The installed access implementation.
    #[must_use]
    pub fn access(&self) -> Option<std::sync::Arc<dyn ClusterAccess>> {
        self.access.get()
    }
}

use std::sync::Arc;

use kubeify_core::ResourceId;
use kubeify_db::DbError;
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler, JobRegistry};

use crate::jobs::Instrumented;
use serde::{Deserialize, Serialize};

use crate::metrics::Metrics;
use crate::state::AppState;

/// Removes a resource's objects from its cluster (claims only with
/// `remove_volumes`). Self-contained: works after the resource row is gone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeardownJob {
    /// Resource.
    pub resource_id: ResourceId,
    /// Cluster.
    pub cluster_id: uuid::Uuid,
    /// Namespace.
    pub namespace: String,
    /// Also delete its PersistentVolumeClaims.
    pub remove_volumes: bool,
}

impl Job for TeardownJob {
    const KIND: &'static str = "k8s.teardown";
    const MAX_ATTEMPTS: u32 = 8;
}

/// Handler of [`TeardownJob`].
#[derive(Debug, Clone)]
pub struct TeardownHandler {
    /// Server state.
    pub state: AppState,
}

impl JobHandler for TeardownHandler {
    type Job = TeardownJob;

    async fn handle(&self, job: TeardownJob, _ctx: JobContext) -> Result<(), JobError> {
        let client = deploy::client(&self.state, job.cluster_id)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        let removed = apply::remove_all(
            &client,
            &job.namespace,
            job.resource_id.as_uuid(),
            job.remove_volumes,
        )
        .await
        .map_err(|e| JobError::retryable(e.to_string()))?;
        tracing::info!(resource = %job.resource_id, removed = removed.len(), "Kubernetes objects removed");
        // The row is gone with the resource; keep it while the resource
        // exists (stopped) so a later deploy knows the cluster.
        if job.remove_volumes {
            kubeify_db::k8s::delete(&self.state.pool, job.resource_id).await?;
        }
        Ok(())
    }
}

/// Registers the Kubernetes job handlers.
pub fn register(
    registry: &mut JobRegistry,
    state: &AppState,
    metrics: &Arc<Metrics>,
) -> Result<(), DbError> {
    registry.register(Instrumented::new(
        TeardownHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Queues the removal of a Kubernetes-mode resource's objects (in
/// `conn`'s transaction): from the cluster it was recorded on, else (no
/// release ever succeeded there, e.g. a failed first deploy) from its
/// environment's cluster. Nothing to do in Docker mode.
pub async fn queue_teardown(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    resource: &kubeify_db::deploy::Resource,
    remove_volumes: bool,
) -> Result<(), DbError> {
    let (cluster_id, namespace) = match kubeify_db::k8s::get(&mut *conn, resource.id).await? {
        Some(w) => (w.cluster_id, w.namespace),
        None => {
            match kubeify_db::clusters::environment_cluster(&mut *conn, resource.environment_id)
                .await?
            {
                Some((c, ns)) => (c.as_uuid(), ns),
                None => return Ok(()),
            }
        }
    };
    let key = if remove_volumes {
        format!("k8s-teardown:{}:volumes", resource.id)
    } else {
        format!(
            "k8s-teardown:{}:{}",
            resource.id,
            resource.updated_at.unix_timestamp_nanos()
        )
    };
    state
        .queue
        .enqueue_in(
            conn,
            &TeardownJob {
                resource_id: resource.id,
                cluster_id,
                namespace,
                remove_volumes,
            },
            EnqueueOptions::new()
                .idempotency_key(key)
                .fairness_key(crate::jobs::org_key(resource.org_id.as_uuid())),
        )
        .await?;
    Ok(())
}
