//! Fan-out of job events to API subscribers.
//!
//! One `LISTEN` connection per server instance ([`JobEventListener`])
//! feeds a broadcast channel; each WebSocket subscribes and filters by job.
//! Delivery is best-effort (Postgres `NOTIFY` is not durable), so consumers
//! re-read the job row after lag and periodically. That covers events lost
//! upstream too (a reconnect of the shared `LISTEN` connection, or this
//! listener falling behind it): the job and deployment streams re-read
//! every second or few, and the GitHub reporter keeps its periodic pass.

use std::sync::Arc;
use std::time::Duration;

use kubeify_db::PgPool;
use kubeify_db::queue::{JobEvent, JobEventListener};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const CHANNEL_CAPACITY: usize = 1024;
const MAX_BACKOFF: Duration = Duration::from_secs(10);

/// Broadcasts job events received from Postgres.
#[derive(Debug, Clone)]
pub struct EventHub {
    tx: broadcast::Sender<Arc<JobEvent>>,
    connected: watch::Receiver<bool>,
}

impl EventHub {
    /// Starts listening; the task ends when `stop` is cancelled.
    #[must_use]
    pub fn spawn(pool: PgPool, stop: CancellationToken) -> (Self, JoinHandle<()>) {
        let (tx, _) = broadcast::channel(CHANNEL_CAPACITY);
        let (connected_tx, connected) = watch::channel(false);
        let task = tokio::spawn(run(pool, tx.clone(), connected_tx, stop));
        (Self { tx, connected }, task)
    }

    /// Subscribes to every job event from now on.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<JobEvent>> {
        self.tx.subscribe()
    }

    /// Waits until the listener is connected (or `timeout` passes).
    pub async fn wait_connected(&self, timeout: Duration) -> bool {
        let mut rx = self.connected.clone();
        tokio::time::timeout(timeout, rx.wait_for(|c| *c))
            .await
            .is_ok_and(|r| r.is_ok())
    }
}

async fn run(
    pool: PgPool,
    tx: broadcast::Sender<Arc<JobEvent>>,
    connected: watch::Sender<bool>,
    stop: CancellationToken,
) {
    let mut backoff = Duration::from_millis(200);
    loop {
        let listener = tokio::select! {
            () = stop.cancelled() => return,
            r = JobEventListener::connect(&pool) => r,
        };
        let mut listener = match listener {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(error = %e, "job event listener: connect failed; retrying");
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        backoff = Duration::from_millis(200);
        let _ = connected.send(true);
        tracing::debug!("job event listener connected");
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                r = listener.recv() => match r {
                    Ok(event) => {
                        // No subscribers is fine.
                        let _ = tx.send(Arc::new(event));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "job event listener failed; reconnecting");
                        let _ = connected.send(false);
                        break;
                    }
                },
            }
        }
    }
}
