//! Job concurrency classes and per-key fairness (Phase 10).

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{db, eventually, fast_config};
use kubeify_db::queue::{
    ClassSpec, EnqueueOptions, GENERAL_CLASS, Job, JobContext, JobQueue, JobRegistry, Worker,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

/// A slow, "long-running" job (think: a deploy to an unreachable server).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Slow {
    n: u32,
    key: Option<String>,
}

impl Job for Slow {
    const KIND: &'static str = "test.slow";
}

/// A short "control" job (think: certificate renewal, mail).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Fast {
    n: u32,
}

impl Job for Fast {
    const KIND: &'static str = "test.fast";
}

const T: Duration = Duration::from_secs(20);

/// Slow jobs block until `release` fires; fast jobs record completion.
fn registry(release: Arc<Notify>, done_fast: Arc<Mutex<Vec<u32>>>) -> JobRegistry {
    let mut registry = JobRegistry::new();
    registry
        .register_fn(move |_job: Slow, ctx: JobContext| {
            let release = release.clone();
            async move {
                tokio::select! {
                    () = release.notified() => Ok(()),
                    () = ctx.cancelled() => Err(kubeify_db::queue::JobError::Cancelled),
                }
            }
        })
        .unwrap();
    registry
        .register_fn(move |job: Fast, _ctx: JobContext| {
            let done = done_fast.clone();
            async move {
                done.lock().unwrap().push(job.n);
                Ok(())
            }
        })
        .unwrap();
    registry
}

async fn running(pool: &sqlx::PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM jobs WHERE state = 'running' AND kind = $1")
        .bind(kind)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Regression test for the starvation seen in e2e runs: every worker slot
/// was taken by slow jobs, so short control jobs (certificate renewals,
/// mail, notifications) waited behind them. With classes, the control job
/// runs at once while the slow class is saturated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_jobs_cannot_starve_another_class() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let release = Arc::new(Notify::new());
    let done_fast: Arc<Mutex<Vec<u32>>> = Arc::default();

    for n in 0..20 {
        queue
            .enqueue(&Slow { n, key: None }, EnqueueOptions::new())
            .await
            .unwrap();
    }

    // Without classes (the old behavior): one shared pool of 2 slots, both
    // taken by slow jobs — the fast job does not run.
    let mut cfg = fast_config("shared");
    cfg.concurrency = 2;
    let w = Worker::new(
        queue.clone(),
        registry(release.clone(), done_fast.clone()),
        cfg,
    )
    .unwrap()
    .spawn();
    eventually(T, "two slow jobs running", || async {
        (running(&db.pool, Slow::KIND).await == 2).then_some(())
    })
    .await;
    queue
        .enqueue(&Fast { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        done_fast.lock().unwrap().is_empty(),
        "control: without classes the fast job should be starved"
    );
    w.shutdown().await;
    sqlx::query("UPDATE jobs SET state = 'queued', run_at = now() WHERE state = 'running'")
        .execute(&db.pool)
        .await
        .unwrap();

    // With classes: slow jobs capped at 2, the fast job has its own slots.
    let mut cfg = fast_config("classed");
    cfg.concurrency = 1;
    cfg.classes = vec![
        ClassSpec::new("long", &[Slow::KIND], 2),
        ClassSpec::new("control", &[Fast::KIND], 2),
    ];
    let w = Worker::new(
        queue.clone(),
        registry(release.clone(), done_fast.clone()),
        cfg,
    )
    .unwrap()
    .spawn();
    let started = Instant::now();
    eventually(T, "the fast job to run beside the slow class", || async {
        (!done_fast.lock().unwrap().is_empty()).then_some(())
    })
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "fast job took {:?}",
        started.elapsed()
    );
    // More fast jobs keep flowing while the slow class stays saturated.
    for n in 2..12 {
        queue
            .enqueue(&Fast { n }, EnqueueOptions::new())
            .await
            .unwrap();
    }
    eventually(T, "every fast job", || async {
        (done_fast.lock().unwrap().len() == 11).then_some(())
    })
    .await;
    assert_eq!(
        running(&db.pool, Slow::KIND).await,
        2,
        "slow class is capped at 2"
    );
    release.notify_waiters();
    w.shutdown().await;
}

/// Per-key caps hold across workers (cluster-wide), and claims go
/// round-robin across keys: one org with many queued deploys cannot keep
/// another org's deploy waiting until all of its own are done. A finished
/// keyed job wakes the workers, so held-back jobs start without waiting for
/// the poll interval.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_key_cap_is_cluster_wide_and_round_robin() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());

    // (key -> currently running), max seen per key, start order.
    #[derive(Default)]
    struct Seen {
        now: HashMap<String, u32>,
        max: HashMap<String, u32>,
        order: Vec<String>,
    }
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let mut registry = JobRegistry::new();
    let s = seen.clone();
    registry
        .register_fn(move |job: Slow, _ctx: JobContext| {
            let s = s.clone();
            async move {
                let key = job.key.clone().unwrap_or_else(|| "-".to_owned());
                {
                    let mut g = s.lock().unwrap();
                    let n = {
                        let e = g.now.entry(key.clone()).or_default();
                        *e += 1;
                        *e
                    };
                    let m = g.max.entry(key.clone()).or_default();
                    *m = (*m).max(n);
                    g.order.push(key.clone());
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
                *s.lock().unwrap().now.get_mut(&key).unwrap() -= 1;
                Ok(())
            }
        })
        .unwrap();

    // Org A floods the queue first; B and C enqueue one job each afterwards.
    for n in 0..12 {
        let key = "org:a".to_owned();
        queue
            .enqueue(
                &Slow {
                    n,
                    key: Some(key.clone()),
                },
                EnqueueOptions::new().fairness_key(key),
            )
            .await
            .unwrap();
    }
    for (n, key) in [(100, "org:b"), (101, "org:c")] {
        queue
            .enqueue(
                &Slow {
                    n,
                    key: Some(key.to_owned()),
                },
                EnqueueOptions::new().fairness_key(key),
            )
            .await
            .unwrap();
    }
    // Unkeyed jobs in a keyed class are not held back by the cap.
    for n in 200..203 {
        queue
            .enqueue(&Slow { n, key: None }, EnqueueOptions::new())
            .await
            .unwrap();
    }

    let workers: Vec<_> = (0..3)
        .map(|i| {
            let mut cfg = fast_config(&format!("w{i}"));
            // A long poll interval: progress must come from notifications.
            cfg.poll_interval = Duration::from_secs(30);
            cfg.classes = vec![ClassSpec::new("deploy", &[Slow::KIND], 4).per_key(2)];
            Worker::new(queue.clone(), registry.clone(), cfg)
                .unwrap()
                .spawn()
        })
        .collect();

    let started = Instant::now();
    eventually(T, "every job to succeed", || async {
        let done: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE state = 'succeeded'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        (done == 17).then_some(())
    })
    .await;
    let elapsed = started.elapsed();
    for w in workers {
        w.shutdown().await;
    }

    let g = seen.lock().unwrap();
    assert_eq!(g.max["org:a"], 2, "org:a ran {} at once", g.max["org:a"]);
    assert!(g.max["org:b"] <= 2 && g.max["org:c"] <= 2);
    assert!(g.max["-"] >= 2, "unkeyed jobs were held back: {:?}", g.max);
    // B and C start within the first round, not after org A's backlog.
    let pos = |k: &str| g.order.iter().position(|x| x == k).unwrap();
    assert!(
        pos("org:b") < 8 && pos("org:c") < 8,
        "org:b/org:c waited behind org:a: {:?}",
        g.order
    );
    // 12 jobs at 2 at a time, 400 ms each: ~2.4 s. Waiting for 30 s polls
    // would take minutes.
    assert!(elapsed < Duration::from_secs(12), "took {elapsed:?}");
}

/// Regression (final council): the fair claim used to cut the first 2,000
/// due jobs before dropping keys at their cap. An org with more than 2,000
/// queued jobs already running its two could then hide another org's
/// eligible job, leaving slots idle. Capped keys are now excluded first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capped_key_backlog_beyond_the_window_does_not_block_another_key() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let release = Arc::new(Notify::new());
    let done_fast: Arc<Mutex<Vec<u32>>> = Arc::default();

    // Org A: 2,100 due jobs (more than the claim window), queued first.
    let template = Slow {
        n: 0,
        key: Some("org:a".to_owned()),
    };
    queue
        .enqueue(&template, EnqueueOptions::new().fairness_key("org:a"))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO jobs (id, kind, payload, fairness_key, priority, max_attempts, run_at)
         SELECT gen_random_uuid(), kind, payload, fairness_key, priority, max_attempts, run_at
         FROM jobs, generate_series(1, 2099)
         WHERE kind = $1",
    )
    .bind(Slow::KIND)
    .execute(&db.pool)
    .await
    .unwrap();
    let mut cfg = fast_config("window");
    // Before the fix org B never started, however often the worker
    // polled: every claim saw only org A's (capped) jobs.
    cfg.poll_interval = Duration::from_secs(2);
    cfg.classes = vec![ClassSpec::new("deploy", &[Slow::KIND], 4).per_key(2)];
    let w = Worker::new(
        queue.clone(),
        registry(release.clone(), done_fast.clone()),
        cfg,
    )
    .unwrap()
    .spawn();
    eventually(T, "org:a at its cap", || async {
        (running(&db.pool, Slow::KIND).await == 2).then_some(())
    })
    .await;

    // Org B's job is due after all of A's.
    tokio::time::sleep(Duration::from_millis(50)).await;
    queue
        .enqueue(
            &Slow {
                n: 1,
                key: Some("org:b".to_owned()),
            },
            EnqueueOptions::new().fairness_key("org:b"),
        )
        .await
        .unwrap();
    eventually(T, "org:b's job to start beside org:a's backlog", || async {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE state = 'running' AND fairness_key = 'org:b'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        (n == 1).then_some(())
    })
    .await;
    let a: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE state = 'running' AND fairness_key = 'org:a'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(a, 2, "org:a stays at its cap");
    release.notify_waiters();
    w.shutdown().await;
}

#[tokio::test]
async fn class_config_validation() {
    let mut registry = JobRegistry::new();
    registry.register_fn(|_: Fast, _| async { Ok(()) }).unwrap();
    let pool = kubeify_db::pool::connect_lazy(&kubeify_db::DbConfig::new("postgres://localhost/x"))
        .unwrap();
    let queue = JobQueue::new(pool);
    let bad = |classes: Vec<ClassSpec>| {
        let mut cfg = fast_config("w");
        cfg.classes = classes;
        Worker::new(queue.clone(), registry.clone(), cfg).is_err()
    };
    assert!(bad(vec![
        ClassSpec::new("a", &["test.fast"], 1),
        ClassSpec::new("b", &["test.fast"], 1),
    ]));
    assert!(bad(vec![
        ClassSpec::new("a", &[], 1),
        ClassSpec::new("a", &[], 1)
    ]));
    assert!(bad(vec![ClassSpec::new(GENERAL_CLASS, &[], 1)]));
    assert!(bad(vec![ClassSpec::new("", &[], 1)]));
    assert!(bad(vec![ClassSpec::new("a", &["test.fast"], 0)]));
    assert!(bad(vec![ClassSpec::new("a", &["test.fast"], 1).per_key(0)]));
    // Kinds without a handler are ignored, not an error.
    assert!(!bad(vec![ClassSpec::new(
        "a",
        &["test.fast", "not.registered"],
        1
    )]));
}
