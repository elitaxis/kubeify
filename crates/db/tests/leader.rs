//! Leader election integration tests against a real Postgres.

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::{db, eventually};
use kubeify_db::leader::{LeaderConfig, LeaderElection, run_singleton};
use tokio_util::sync::CancellationToken;

const T: Duration = Duration::from_secs(20);

fn fast() -> LeaderConfig {
    LeaderConfig {
        retry_interval: Duration::from_millis(100),
        check_interval: Duration::from_millis(200),
        op_timeout: Duration::from_secs(2),
    }
}

async fn term_holder(pool: &sqlx::PgPool, role: &str) -> (i64, String) {
    sqlx::query_as("SELECT term, holder FROM leader_terms WHERE name = $1")
        .bind(role)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_handover_between_instances() {
    let db = db().await;
    let stop_a = CancellationToken::new();
    let stop_b = CancellationToken::new();

    let (mut a, a_task) = LeaderElection::new(&db.pool, "scheduler", "instance-a")
        .with_config(fast())
        .spawn(stop_a.clone());
    let lead_a = tokio::time::timeout(T, a.acquired())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        term_holder(&db.pool, "scheduler").await,
        (lead_a.term(), "instance-a".into())
    );

    let (mut b, b_task) = LeaderElection::new(&db.pool, "scheduler", "instance-b")
        .with_config(fast())
        .spawn(stop_b.clone());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(a.is_leader());
    assert!(!b.is_leader(), "two leaders at once");

    // A different role is independent.
    let (mut other, other_task) = LeaderElection::new(&db.pool, "reconciler", "instance-b")
        .with_config(fast())
        .spawn(stop_b.clone());
    tokio::time::timeout(T, other.acquired())
        .await
        .unwrap()
        .unwrap();

    // A shuts down: it steps down and B takes over with a higher term.
    stop_a.cancel();
    a_task.await.unwrap();
    assert!(lead_a.is_lost());
    assert!(!a.is_leader());
    let lead_b = tokio::time::timeout(T, b.acquired())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lead_b.term(), lead_a.term() + 1);
    assert_eq!(
        term_holder(&db.pool, "scheduler").await,
        (lead_b.term(), "instance-b".into())
    );

    stop_b.cancel();
    b_task.await.unwrap();
    other_task.await.unwrap();
    assert!(lead_b.is_lost());
    assert!(
        b.acquired().await.is_none(),
        "stopped elector reports no leadership"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashed_leader_connection_hands_over_and_old_leader_steps_down() {
    let db = db().await;
    let stop = CancellationToken::new();
    let (mut a, a_task) = LeaderElection::new(&db.pool, "certs", "instance-a")
        .with_config(fast())
        .spawn(stop.clone());
    let lead_a = tokio::time::timeout(T, a.acquired())
        .await
        .unwrap()
        .unwrap();
    let (mut b, b_task) = LeaderElection::new(&db.pool, "certs", "instance-b")
        .with_config(fast())
        .spawn(stop.clone());

    // Kill A's session server-side (as if its host vanished and Postgres
    // reaped the connection).
    let killed: Vec<bool> = sqlx::query_scalar(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE application_name = 'kubeify-leader:certs:instance-a'",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(killed, [true]);

    // B acquires; A notices on its next connection check and steps down.
    let lead_b = tokio::time::timeout(T, b.acquired())
        .await
        .unwrap()
        .unwrap();
    assert!(lead_b.term() > lead_a.term());
    tokio::time::timeout(T, lead_a.lost()).await.unwrap();
    eventually(T, "A to stop being leader", || async {
        (!a.is_leader()).then_some(())
    })
    .await;

    // A reconnects and campaigns but cannot take over while B holds the lock.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!a.is_leader());
    assert!(b.is_leader());

    stop.cancel();
    a_task.await.unwrap();
    b_task.await.unwrap();
}

/// Decrements the "active" counter even when the singleton future is dropped.
struct Active(Arc<AtomicU32>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_singleton_only_runs_on_the_leader() {
    let db = db().await;
    let runs = Arc::new(AtomicU32::new(0));
    let active = Arc::new(AtomicU32::new(0));
    let max_active = Arc::new(AtomicU32::new(0));

    let mut instances = Vec::new();
    for name in ["a", "b", "c"] {
        let stop = CancellationToken::new();
        let (handle, elector) = LeaderElection::new(&db.pool, "pruner", name)
            .with_config(fast())
            .spawn(stop.clone());
        let (runs, active, max_active) = (runs.clone(), active.clone(), max_active.clone());
        let singleton = tokio::spawn(run_singleton(
            handle.clone(),
            stop.clone(),
            move |leadership| {
                let (runs, active, max_active) = (runs.clone(), active.clone(), max_active.clone());
                async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    let _guard = Active(active);
                    max_active.fetch_max(now, Ordering::SeqCst);
                    leadership.lost().await;
                }
            },
        ));
        instances.push((handle, stop, elector, singleton));
    }

    eventually(T, "first singleton run", || async {
        (runs.load(Ordering::SeqCst) == 1).then_some(())
    })
    .await;
    // Stop the current leader twice; leadership (and the singleton) moves each time.
    for expected in [2, 3] {
        let leader = instances
            .iter()
            .position(|(h, ..)| h.is_leader())
            .expect("someone leads");
        let (_, stop, elector, singleton) = instances.remove(leader);
        stop.cancel();
        elector.await.unwrap();
        singleton.await.unwrap();
        eventually(T, "singleton to move", || async {
            (runs.load(Ordering::SeqCst) == expected).then_some(())
        })
        .await;
    }
    for (_, stop, elector, singleton) in instances {
        stop.cancel();
        elector.await.unwrap();
        singleton.await.unwrap();
    }
    assert_eq!(
        max_active.load(Ordering::SeqCst),
        1,
        "singleton ran concurrently"
    );
    assert_eq!(active.load(Ordering::SeqCst), 0);
}
