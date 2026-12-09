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
         WHERE datname = current_database() AND application_name = 'kubeify-leader:instance-a'",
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn election_connection_applies_session_limits() {
    use sqlx::Connection;
    let db = db().await;
    let election = LeaderElection::new(&db.pool, "limits", "instance-a").with_config(fast());
    let mut conn = sqlx::PgConnection::connect_with(&election.connect_options())
        .await
        .unwrap();
    // TCP settings read as 0 on Unix-socket connections.
    let tcp: bool = sqlx::query_scalar("SELECT inet_client_addr() IS NOT NULL")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let mut expected = vec![
        // 3 × max(200 ms, 100 ms) + 2 s.
        ("idle_session_timeout", "2600ms"),
        // ¾ × 2 s.
        ("statement_timeout", "1500ms"),
    ];
    if tcp {
        expected.extend([("tcp_keepalives_count", "3"), ("tcp_user_timeout", "2600")]);
    }
    for (name, want) in expected {
        let got: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SHOW {name}")))
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(got, want, "{name}");
    }
    conn.close().await.unwrap();
}

/// A leader whose host freezes or vanishes (socket open, nothing sent) loses
/// the lock once Postgres' `idle_session_timeout` ends its session, so a
/// follower takes over in seconds; when the old leader resumes, its next
/// ping fails and it steps down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frozen_leader_is_replaced_within_the_idle_session_timeout() {
    let db = db().await;
    let (acquired_tx, acquired_rx) = tokio::sync::oneshot::channel();
    let (resumed_tx, resumed_rx) = tokio::sync::oneshot::channel();
    let pool = db.pool.clone();
    // Leader A runs on its own single-threaded runtime so the whole
    // "process" can be frozen without closing its socket.
    let frozen = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let stop = CancellationToken::new();
            let (mut a, a_task) = LeaderElection::new(&pool, "frozen", "instance-a")
                .with_config(fast())
                .spawn(stop.clone());
            let lead = tokio::time::timeout(T, a.acquired())
                .await
                .unwrap()
                .unwrap();
            acquired_tx.send(lead.term()).unwrap();
            // Freeze: nothing on this runtime runs, the socket stays open.
            std::thread::sleep(Duration::from_secs(8));
            let stepped_down = tokio::time::timeout(Duration::from_secs(5), lead.lost())
                .await
                .is_ok();
            resumed_tx.send(stepped_down).unwrap();
            stop.cancel();
            a_task.await.unwrap();
        });
    });

    let term_a = acquired_rx.await.unwrap();
    let frozen_at = std::time::Instant::now();
    let stop = CancellationToken::new();
    let (mut b, b_task) = LeaderElection::new(&db.pool, "frozen", "instance-b")
        .with_config(fast())
        .spawn(stop.clone());
    let lead_b = tokio::time::timeout(T, b.acquired())
        .await
        .unwrap()
        .unwrap();
    // idle_session_timeout is 2.6 s with `fast()`; well before A thaws.
    assert!(
        frozen_at.elapsed() < Duration::from_secs(7),
        "takeover took {:?}",
        frozen_at.elapsed()
    );
    assert!(lead_b.term() > term_a);

    assert!(resumed_rx.await.unwrap(), "old leader did not step down");
    frozen.join().unwrap();
    assert!(b.is_leader());
    stop.cancel();
    b_task.await.unwrap();
}

/// Leader sessions of `holder` on this test's database.
async fn sessions_of(pool: &sqlx::PgPool, holder: &str) -> Vec<i32> {
    sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND application_name = $1",
    )
    .bind(format!("kubeify-leader:{holder}"))
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn acquired(h: &mut kubeify_db::LeaderHandle) -> kubeify_db::Leadership {
    tokio::time::timeout(T, h.acquired())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_roles_of_an_instance_share_one_session() {
    let db = db().await;
    let stop = CancellationToken::new();
    let mut handles = Vec::new();
    let mut tasks = Vec::new();
    for role in ["one", "two", "three"] {
        let (h, t) = LeaderElection::new(&db.pool, role, "instance-a")
            .with_config(fast())
            .spawn(stop.clone());
        handles.push(h);
        tasks.push(t);
    }
    let mut leads = Vec::new();
    for h in &mut handles {
        leads.push(acquired(h).await);
    }
    assert_eq!(sessions_of(&db.pool, "instance-a").await.len(), 1);
    for (role, l) in ["one", "two", "three"].iter().zip(&leads) {
        assert_eq!(
            term_holder(&db.pool, role).await,
            (l.term(), "instance-a".into())
        );
    }

    // The session dies: every role is lost, then all are won back.
    let pids = sessions_of(&db.pool, "instance-a").await;
    sqlx::query("SELECT pg_terminate_backend($1)")
        .bind(pids[0])
        .execute(&db.pool)
        .await
        .unwrap();
    for l in &leads {
        tokio::time::timeout(T, l.lost()).await.unwrap();
    }
    for (h, old) in handles.iter_mut().zip(&leads) {
        let again = acquired(h).await;
        assert!(again.term() > old.term());
    }
    assert_eq!(sessions_of(&db.pool, "instance-a").await.len(), 1);

    stop.cancel();
    for t in tasks {
        t.await.unwrap();
    }
    // The last role gone, the session closes.
    eventually(T, "the leader session to close", || async {
        sessions_of(&db.pool, "instance-a")
            .await
            .is_empty()
            .then_some(())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_instances_split_the_roles_and_step_down_one_at_a_time() {
    let db = db().await;
    let stop_a_jobs = CancellationToken::new();
    let stop_a = CancellationToken::new();
    let stop_b = CancellationToken::new();
    let (mut a_jobs, a_jobs_task) = LeaderElection::new(&db.pool, "jobs", "instance-a")
        .with_config(fast())
        .spawn(stop_a_jobs.clone());
    let lead_a_jobs = acquired(&mut a_jobs).await;

    // B campaigns for both roles but only wins the free one.
    let (mut b_jobs, b_jobs_task) = LeaderElection::new(&db.pool, "jobs", "instance-b")
        .with_config(fast())
        .spawn(stop_b.clone());
    let (mut b_certs, b_certs_task) = LeaderElection::new(&db.pool, "certs2", "instance-b")
        .with_config(fast())
        .spawn(stop_b.clone());
    let lead_b_certs = acquired(&mut b_certs).await;
    // A joins for certs too, on its existing session, and does not get it.
    let (a_certs, a_certs_task) = LeaderElection::new(&db.pool, "certs2", "instance-a")
        .with_config(fast())
        .spawn(stop_a.clone());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(a_jobs.is_leader() && !b_jobs.is_leader());
    assert!(b_certs.is_leader() && !a_certs.is_leader());
    assert_eq!(sessions_of(&db.pool, "instance-a").await.len(), 1);
    assert_eq!(sessions_of(&db.pool, "instance-b").await.len(), 1);

    // A steps down from `jobs` only; B takes it, A's session stays.
    stop_a_jobs.cancel();
    a_jobs_task.await.unwrap();
    assert!(lead_a_jobs.is_lost());
    let lead_b_jobs = acquired(&mut b_jobs).await;
    assert_eq!(lead_b_jobs.term(), lead_a_jobs.term() + 1);
    assert!(!lead_b_certs.is_lost());
    assert_eq!(sessions_of(&db.pool, "instance-a").await.len(), 1);

    // B stops: A (still campaigning for certs) takes it over.
    stop_b.cancel();
    b_jobs_task.await.unwrap();
    b_certs_task.await.unwrap();
    let mut a_certs = a_certs;
    let lead_a_certs = acquired(&mut a_certs).await;
    assert!(lead_a_certs.term() > lead_b_certs.term());

    stop_a.cancel();
    a_certs_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_aborted_role_task_releases_its_lock() {
    let db = db().await;
    let stop = CancellationToken::new();
    let (mut keep, keep_task) = LeaderElection::new(&db.pool, "keep", "instance-a")
        .with_config(fast())
        .spawn(stop.clone());
    let (mut gone, gone_task) = LeaderElection::new(&db.pool, "gone", "instance-a")
        .with_config(fast())
        .spawn(stop.clone());
    let kept = acquired(&mut keep).await;
    let lead = acquired(&mut gone).await;
    gone_task.abort();
    tokio::time::timeout(T, lead.lost()).await.unwrap();

    let (mut other, other_task) = LeaderElection::new(&db.pool, "gone", "instance-b")
        .with_config(fast())
        .spawn(stop.clone());
    assert!(acquired(&mut other).await.term() > lead.term());
    assert!(!kept.is_lost(), "other roles of the session are unaffected");

    stop.cancel();
    keep_task.await.unwrap();
    other_task.await.unwrap();
}

/// Start time of the instance's leader-session statement that currently
/// waits on a lock, if any.
async fn blocked_campaign(pool: &sqlx::PgPool, holder: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT query_start::text FROM pg_stat_activity
         WHERE datname = current_database() AND application_name = $1
           AND wait_event_type = 'Lock'",
    )
    .bind(format!("kubeify-leader:{holder}"))
    .fetch_optional(pool)
    .await
    .unwrap()
}

/// A campaign Postgres rejects — here stuck behind a row lock on
/// `leader_terms` until the session's `statement_timeout` — costs nothing
/// but the role being campaigned for: roles the instance already holds
/// survive on the same session, and the lock the failed statement took is
/// released (not leaked as an extra re-entrant count).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_campaign_keeps_the_roles_already_held() {
    let db = db().await;
    let stop = CancellationToken::new();
    let (mut one, one_task) = LeaderElection::new(&db.pool, "held-one", "instance-a")
        .with_config(fast())
        .spawn(stop.clone());
    let (mut two, two_task) = LeaderElection::new(&db.pool, "held-two", "instance-a")
        .with_config(fast())
        .spawn(stop.clone());
    let lead_one = acquired(&mut one).await;
    let lead_two = acquired(&mut two).await;
    let pids = sessions_of(&db.pool, "instance-a").await;
    assert_eq!(pids.len(), 1);

    // Any write to the `slow` row blocks while the blocker holds it.
    sqlx::query("INSERT INTO leader_terms (name, term, holder) VALUES ('slow', 7, 'nobody')")
        .execute(&db.pool)
        .await
        .unwrap();
    let mut blocker = db.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM leader_terms WHERE name = 'slow' FOR UPDATE")
        .execute(&mut *blocker)
        .await
        .unwrap();

    let stop_slow = CancellationToken::new();
    let election = LeaderElection::new(&db.pool, "slow", "instance-a").with_config(fast());
    let key = election.lock_key();
    let (mut slow, slow_task) = election.spawn(stop_slow.clone());

    // Two distinct blocked campaigns: the first was rejected (after
    // `statement_timeout`, 1.5 s) and the session campaigned again.
    let first = eventually(T, "a blocked campaign", || {
        blocked_campaign(&db.pool, "instance-a")
    })
    .await;
    eventually(T, "a second blocked campaign", || async {
        blocked_campaign(&db.pool, "instance-a")
            .await
            .filter(|started| *started != first)
    })
    .await;
    assert!(!lead_one.is_lost(), "held role lost on a rejected campaign");
    assert!(!lead_two.is_lost(), "held role lost on a rejected campaign");
    assert!(!slow.is_leader());
    assert_eq!(sessions_of(&db.pool, "instance-a").await, pids);

    // Unblocked, the campaign succeeds with the next term.
    blocker.rollback().await.unwrap();
    let lead_slow = acquired(&mut slow).await;
    assert_eq!(lead_slow.term(), 8);
    assert_eq!(
        term_holder(&db.pool, "slow").await,
        (8, "instance-a".into())
    );
    assert!(!lead_one.is_lost() && !lead_two.is_lost());

    // Stepping down releases the lock completely: no count leaked by the
    // rejected attempts.
    stop_slow.cancel();
    slow_task.await.unwrap();
    let mut probe = db.pool.acquire().await.unwrap();
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .fetch_one(&mut *probe)
        .await
        .unwrap();
    assert!(got, "the rejected campaign leaked its lock");
    sqlx::query("SELECT pg_advisory_unlock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .execute(&mut *probe)
        .await
        .unwrap();

    stop.cancel();
    one_task.await.unwrap();
    two_task.await.unwrap();
}
