//! Host-maintenance events, recorded as system audit entries on the server
//! (instance scope) so Phase 9 notifications can subscribe:
//!
//! | action | when |
//! |---|---|
//! | `update.available` | a detection found updates that were not announced yet (metadata: items, security count) |
//! | `update.succeeded` | an update or reboot run finished and verified |
//! | `update.failed` | a run failed (with whether it was rolled back) |
//! | `disk.low` | the root filesystem has less free space than the policy's threshold (at most daily per server) |
//!
//! User actions (`host_update.request`, `host_update.cancel`,
//! `server.reboot.request`, `maintenance_window.*`,
//! `host_maintenance.policy.update`, `docker.prune`) are ordinary audit
//! entries recorded by the API.

use serde_json::Value;

use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// Records a system event about a server.
pub async fn record(
    state: &AppState,
    action: &str,
    server: uuid::Uuid,
    name: &str,
    metadata: Value,
) {
    // The audit entry and its notification (Phase 9) commit together.
    let event = crate::notify::sources::host(action, server, name, &metadata);
    let r = async {
        let mut tx = state.pool.begin().await?;
        record_system(
            &mut tx,
            AuditEntry::new(
                action,
                AuditTarget::instance("server", Some(server.to_string()), name.to_owned()),
            )
            .metadata(metadata),
        )
        .await?;
        if let Some(ev) = event {
            crate::notify::emit(&mut tx, ev).await?;
        }
        tx.commit().await?;
        Ok::<(), kubeify_db::DbError>(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, action, server = %server, "cannot record a host maintenance event");
    }
}
