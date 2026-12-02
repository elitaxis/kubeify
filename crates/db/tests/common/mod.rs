//! Shared helpers for kubeify-db integration tests.
#![allow(dead_code, unreachable_pub)]

use std::future::Future;
use std::time::Duration;

use kubeify_core::JobId;
use kubeify_db::queue::{Backoff, JobQueue, JobRecord, JobState, WorkerConfig};
use kubeify_db::testing::TestDatabase;

pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_test_writer()
        .try_init();
}

pub async fn db() -> TestDatabase {
    init_tracing();
    TestDatabase::migrated().await.expect("start test database")
}

/// Aggressive timings so tests run fast.
pub fn fast_config(name: &str) -> WorkerConfig {
    let mut c = WorkerConfig::new(name);
    c.concurrency = 4;
    c.poll_interval = Duration::from_millis(200);
    c.lease_duration = Duration::from_secs(2);
    c.heartbeat_interval = Duration::from_millis(400);
    c.reap_interval = Duration::from_millis(300);
    c.backoff = Backoff {
        base: Duration::from_millis(200),
        max: Duration::from_millis(800),
    };
    c.shutdown_grace = Duration::from_millis(300);
    c.cancel_grace = Duration::from_secs(2);
    c
}

/// Polls `f` until it returns `Some`, or panics after `timeout`.
pub async fn eventually<T, F, Fut>(timeout: Duration, what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until the job reaches `state` and returns its row.
pub async fn wait_for_state(
    queue: &JobQueue,
    id: JobId,
    state: JobState,
    timeout: Duration,
) -> JobRecord {
    eventually(timeout, &format!("job {id} to become {state}"), || async {
        queue.get(id).await.unwrap().filter(|j| j.state == state)
    })
    .await
}
