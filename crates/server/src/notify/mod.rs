//! Notifications (Phase 9, spec §11).
//!
//! - [`event`]: the versioned event model and catalogue (kinds, groups,
//!   severities, who may hear about each).
//! - [`emit`]: the one call every source makes, inside its own transaction
//!   (transactional outbox: the event commits or rolls back with the change
//!   that caused it, so it is neither lost nor invented).
//! - [`dispatch`]: the leader-elected dispatcher that plans deliveries
//!   (routing rules, personal settings, authorization, coalescing) and the
//!   `notify.deliver` job that sends them with retries, rate limits and a
//!   delivery log.
//! - [`resolve`]: subscription resolution and authorization.
//! - [`channels`]: email, Slack, Discord, Telegram and generic webhook
//!   channels (credentials encrypted, write-only).
//! - [`format`]: per-channel message formatting and escaping.
//! - [`sources`]: the events of each source (deploys, approvals, backups,
//!   certificates, servers, host updates, Kubeify releases, security).
//! - [`sign`]: generic webhook signatures (`X-Kubeify-Signature`).
//! - [`net`]: the SSRF-guarded HTTP client and URL checks.

pub mod channels;
pub mod dispatch;
pub mod event;
pub mod format;
pub mod net;
pub mod resolve;
pub mod sign;
pub mod sources;

use std::sync::Arc;
use std::time::Duration;

use kubeify_db::queue::JobRegistry;
use kubeify_db::{DbError, LeaderConfig, LeaderElection};
use sqlx::PgConnection;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub use event::{Event, Severity};

use crate::jobs::Instrumented;
use crate::metrics::Metrics;
use crate::state::AppState;

/// Leader role of the dispatcher.
pub const ROLE: &str = "notifications";

/// Records `event` in the outbox on `conn` (call it inside the source's
/// transaction). The dispatcher picks it up when the transaction commits.
///
/// # Errors
///
/// Database errors (the caller's transaction should fail with them).
pub async fn emit(conn: &mut PgConnection, event: Event) -> Result<Uuid, DbError> {
    let stored = event.to_stored();
    kubeify_db::notify::insert_event(&mut *conn, &stored).await?;
    kubeify_db::notify::announce(&mut *conn, stored.id).await?;
    Ok(stored.id)
}

/// [`emit`] for sources that must not fail because of a notification:
/// logs instead of failing. Still transactional with `conn`.
pub async fn emit_or_log(conn: &mut PgConnection, event: Event) {
    let kind = event.kind;
    if let Err(e) = emit(conn, event).await {
        tracing::warn!(kind, error = %e, "cannot record a notification event");
    }
}

/// Registers the delivery job.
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
        dispatch::DeliverHandler {
            state: state.clone(),
        },
        metrics.clone(),
    ))?;
    Ok(())
}

/// Starts the dispatcher (leader-elected).
#[must_use]
pub fn start(state: &AppState, stop: &CancellationToken) -> Vec<JoinHandle<()>> {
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
            move |leadership| dispatch::run(s.clone(), leadership),
        )),
    ]
}
