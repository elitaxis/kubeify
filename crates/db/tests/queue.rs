//! Job queue integration tests against a real Postgres.

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{db, eventually, fast_config, wait_for_state};
use kubeify_core::JobId;
use kubeify_db::queue::{
    CancelOutcome, CancelReason, EnqueueOptions, Enqueued, Job, JobContext, JobError, JobEvent,
    JobEventListener, JobQueue, JobRegistry, JobState, QueueConfig, Worker,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Work {
    n: u32,
}

impl Job for Work {
    const KIND: &'static str = "test.work";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Other {
    n: u32,
}

impl Job for Other {
    const KIND: &'static str = "test.other";
}

const T: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_workers_never_double_process() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    const JOBS: u32 = 200;

    let seen: Arc<Mutex<HashMap<u32, u32>>> = Arc::default();
    let mut registry = JobRegistry::new();
    let s = seen.clone();
    registry
        .register_fn(move |job: Work, _ctx: JobContext| {
            let s = s.clone();
            async move {
                *s.lock().unwrap().entry(job.n).or_default() += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
                Ok(())
            }
        })
        .unwrap();

    for n in 0..JOBS {
        queue
            .enqueue(&Work { n }, EnqueueOptions::new())
            .await
            .unwrap();
    }

    let workers: Vec<_> = (0..4)
        .map(|i| {
            let mut cfg = fast_config(&format!("w{i}"));
            cfg.concurrency = 8;
            Worker::new(queue.clone(), registry.clone(), cfg)
                .unwrap()
                .spawn()
        })
        .collect();

    eventually(T, "all jobs to succeed", || async {
        let done: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE state = 'succeeded'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        (done == i64::from(JOBS)).then_some(())
    })
    .await;
    for w in workers {
        w.shutdown().await;
    }

    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), JOBS as usize);
        assert!(
            seen.values().all(|&c| c == 1),
            "some job ran more than once: {seen:?}"
        );
    }
    let max_attempts: i32 = sqlx::query_scalar("SELECT max(attempts) FROM jobs")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(max_attempts, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashed_worker_job_is_recovered_after_lease_expiry() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel();

    let mut registry = JobRegistry::new();
    registry
        .register_fn(move |_job: Work, ctx: JobContext| {
            let started_tx = started_tx.clone();
            async move {
                let _ = started_tx.send(ctx.attempt());
                if ctx.attempt() == 1 {
                    // Hang "forever": the worker will be killed mid-job.
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
                Ok(())
            }
        })
        .unwrap();

    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let crashed = Worker::new(queue.clone(), registry.clone(), fast_config("doomed"))
        .unwrap()
        .spawn();
    assert_eq!(started_rx.recv().await, Some(1));
    let before = queue.get(id).await.unwrap().unwrap();
    assert_eq!(before.state, JobState::Running);
    assert_eq!(before.locked_by.as_deref(), Some("doomed"));

    // Simulate a crash: no graceful release, no more heartbeats.
    crashed.abort();
    let crash_at = Instant::now();

    let rescuer = Worker::new(queue.clone(), registry, fast_config("rescuer"))
        .unwrap()
        .spawn();
    assert_eq!(started_rx.recv().await, Some(2));
    assert!(
        crash_at.elapsed() >= Duration::from_millis(1000),
        "job was reclaimed before the lease could have expired"
    );
    let done = wait_for_state(&queue, id, JobState::Succeeded, T).await;
    assert_eq!(done.attempts, 2);
    assert!(
        done.last_error
            .unwrap()
            .contains("lease expired: worker doomed")
    );
    rescuer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_lease_on_last_attempt_dead_letters() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new().max_attempts(1))
        .await
        .unwrap()
        .id();
    // Pretend a worker claimed it and died long ago.
    sqlx::query(
        "UPDATE jobs SET state = 'running', attempts = 1, lease_id = gen_random_uuid(),
                locked_by = 'ghost', lease_expires_at = now() - interval '1 minute' WHERE id = $1",
    )
    .bind(id.as_uuid())
    .execute(&db.pool)
    .await
    .unwrap();
    assert_eq!(queue.reap_expired().await.unwrap(), 1);
    let job = queue.get(id).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Failed);
    assert!(job.finished_at.is_some());
    assert_eq!(queue.reap_expired().await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idempotency_keys_dedupe_while_active_and_recent() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());

    let first = queue
        .enqueue(
            &Work { n: 1 },
            EnqueueOptions::new().idempotency_key("deploy-42"),
        )
        .await
        .unwrap();
    assert!(matches!(first, Enqueued::Created(_)));
    let dup = queue
        .enqueue(
            &Work { n: 2 },
            EnqueueOptions::new().idempotency_key("deploy-42"),
        )
        .await
        .unwrap();
    assert_eq!(dup, Enqueued::Duplicate(first.id()));
    // Keys are scoped per kind.
    let other = queue
        .enqueue(
            &Other { n: 1 },
            EnqueueOptions::new().idempotency_key("deploy-42"),
        )
        .await
        .unwrap();
    assert!(matches!(other, Enqueued::Created(_)));

    // Concurrent enqueues with one key create exactly one job.
    let mut tasks = Vec::new();
    for n in 0..20 {
        let q = queue.clone();
        tasks.push(tokio::spawn(async move {
            q.enqueue(&Work { n }, EnqueueOptions::new().idempotency_key("race"))
                .await
                .unwrap()
        }));
    }
    let mut created = 0;
    let mut ids = std::collections::HashSet::new();
    for t in tasks {
        let r = t.await.unwrap();
        ids.insert(r.id());
        created += usize::from(matches!(r, Enqueued::Created(_)));
    }
    assert_eq!(created, 1);
    assert_eq!(ids.len(), 1);

    // Finished jobs keep deduping within the retention window...
    assert_eq!(
        queue.cancel(first.id(), None).await.unwrap(),
        CancelOutcome::Cancelled
    );
    let again = queue
        .enqueue(
            &Work { n: 3 },
            EnqueueOptions::new().idempotency_key("deploy-42"),
        )
        .await
        .unwrap();
    assert_eq!(again, Enqueued::Duplicate(first.id()));

    // ...and stop once it has passed.
    let short = JobQueue::with_config(
        db.pool.clone(),
        QueueConfig {
            idempotency_retention: Duration::from_millis(1),
        },
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    let fresh = short
        .enqueue(
            &Work { n: 4 },
            EnqueueOptions::new().idempotency_key("deploy-42"),
        )
        .await
        .unwrap();
    assert!(matches!(fresh, Enqueued::Created(id) if id != first.id()));
    let old = queue.get(first.id()).await.unwrap().unwrap();
    assert_eq!(
        old.idempotency_key, None,
        "retired key is released from the old job"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transactional_enqueue_rolls_back_with_caller() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let mut tx = db.pool.begin().await.unwrap();
    let id = queue
        .enqueue_in(&mut tx, &Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    tx.rollback().await.unwrap();
    assert!(queue.get(id).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retries_with_backoff_then_succeeds_or_dead_letters() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let attempts: Arc<Mutex<HashMap<u32, Vec<Instant>>>> = Arc::default();

    let mut registry = JobRegistry::new();
    let a = attempts.clone();
    registry
        .register_fn(move |job: Work, ctx: JobContext| {
            let a = a.clone();
            async move {
                a.lock()
                    .unwrap()
                    .entry(job.n)
                    .or_default()
                    .push(Instant::now());
                match job.n {
                    // Succeeds on the third attempt.
                    1 if ctx.attempt() < 3 => {
                        Err(JobError::retryable(format!("flaky #{}", ctx.attempt())))
                    }
                    1 => Ok(()),
                    // Always fails transiently.
                    2 => Err(JobError::retryable("registry unavailable")),
                    // Fails permanently.
                    3 => Err(JobError::permanent("invalid manifest")),
                    // Explicit retry delay.
                    4 if ctx.attempt() == 1 => Err(JobError::retry_after(
                        "rate limited",
                        Duration::from_millis(1500),
                    )),
                    _ => Ok(()),
                }
            }
        })
        .unwrap();

    let flaky = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let doomed = queue
        .enqueue(&Work { n: 2 }, EnqueueOptions::new().max_attempts(3))
        .await
        .unwrap()
        .id();
    let invalid = queue
        .enqueue(&Work { n: 3 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let limited = queue
        .enqueue(&Work { n: 4 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let worker = Worker::new(queue.clone(), registry, fast_config("w"))
        .unwrap()
        .spawn();

    let ok = wait_for_state(&queue, flaky, JobState::Succeeded, T).await;
    assert_eq!(ok.attempts, 3);
    assert_eq!(ok.last_error.as_deref(), Some("flaky #2"));
    assert_eq!(ok.progress_percent, Some(100));

    let dead = wait_for_state(&queue, doomed, JobState::Failed, T).await;
    assert_eq!(dead.attempts, 3);
    assert!(
        dead.last_error
            .unwrap()
            .contains("gave up after 3 attempts")
    );
    assert!(dead.finished_at.is_some());

    let perm = wait_for_state(&queue, invalid, JobState::Failed, T).await;
    assert_eq!(perm.attempts, 1);
    assert_eq!(perm.last_error.as_deref(), Some("invalid manifest"));

    wait_for_state(&queue, limited, JobState::Succeeded, T).await;
    worker.shutdown().await;

    let attempts = attempts.lock().unwrap().clone();
    // Backoff: base 200ms with equal jitter => gap after attempt n is within
    // [100ms * 2^(n-1), ...]. Allow scheduling slack on the upper side only.
    let t = &attempts[&1];
    assert_eq!(t.len(), 3);
    assert!(
        t[1] - t[0] >= Duration::from_millis(100),
        "gap1 {:?}",
        t[1] - t[0]
    );
    assert!(
        t[2] - t[1] >= Duration::from_millis(200),
        "gap2 {:?}",
        t[2] - t[1]
    );
    let t = &attempts[&4];
    assert!(
        t[1] - t[0] >= Duration::from_millis(1500),
        "retry_after gap {:?}",
        t[1] - t[0]
    );

    // Dead-lettered jobs can be requeued manually with a fresh budget.
    assert!(queue.requeue(doomed).await.unwrap());
    let re = queue.get(doomed).await.unwrap().unwrap();
    assert_eq!(
        (re.state, re.attempts, re.finished_at),
        (JobState::Queued, 0, None)
    );
    assert!(
        !queue.requeue(flaky).await.unwrap(),
        "succeeded jobs are not requeued"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_queued_and_running() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());

    // Queued (delayed) job: cancelled immediately.
    let delayed = queue
        .enqueue(
            &Work { n: 0 },
            EnqueueOptions::new().delay(Duration::from_secs(3600)),
        )
        .await
        .unwrap()
        .id();
    assert_eq!(
        queue.cancel(delayed, Some("not needed")).await.unwrap(),
        CancelOutcome::Cancelled
    );
    let j = queue.get(delayed).await.unwrap().unwrap();
    assert_eq!(j.state, JobState::Cancelled);
    assert_eq!(j.cancel_reason.as_deref(), Some("not needed"));
    assert_eq!(
        queue.cancel(delayed, None).await.unwrap(),
        CancelOutcome::AlreadyFinished(JobState::Cancelled)
    );
    assert_eq!(
        queue.cancel(JobId::generate(), None).await.unwrap(),
        CancelOutcome::NotFound
    );

    // Running job: the handler's token fires and it stops cooperatively.
    let (started_tx, mut started_rx) = mpsc::unbounded_channel();
    let (reason_tx, mut reason_rx) = mpsc::unbounded_channel();
    let mut registry = JobRegistry::new();
    registry
        .register_fn(move |_job: Work, ctx: JobContext| {
            let started_tx = started_tx.clone();
            let reason_tx = reason_tx.clone();
            async move {
                let _ = started_tx.send(ctx.id());
                tokio::select! {
                    () = ctx.cancelled() => {
                        let _ = reason_tx.send(ctx.cancel_reason());
                        Err(JobError::Cancelled)
                    }
                    () = tokio::time::sleep(Duration::from_secs(60)) => Ok(()),
                }
            }
        })
        .unwrap();
    let mut cfg = fast_config("w");
    // Long heartbeat interval proves cancellation arrives via NOTIFY (the
    // worker only claims once its LISTEN connection is up, so the
    // notification cannot be sent before anyone listens).
    cfg.lease_duration = Duration::from_secs(30);
    cfg.heartbeat_interval = Duration::from_secs(10);
    let worker = Worker::new(queue.clone(), registry, cfg).unwrap().spawn();

    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    assert_eq!(started_rx.recv().await, Some(id));
    let requested_at = Instant::now();
    assert_eq!(
        queue.cancel(id, Some("user clicked cancel")).await.unwrap(),
        CancelOutcome::Requested
    );
    assert_eq!(reason_rx.recv().await, Some(Some(CancelReason::Requested)));
    assert!(
        requested_at.elapsed() < Duration::from_secs(5),
        "cancellation was not prompt"
    );
    let done = wait_for_state(&queue, id, JobState::Cancelled, T).await;
    assert_eq!(done.cancel_reason.as_deref(), Some("user clicked cancel"));
    assert!(done.finished_at.is_some());
    worker.shutdown().await;
}

/// A handler that reports its start and the reason it was cancelled.
fn cancellable_registry() -> (
    JobRegistry,
    mpsc::UnboundedReceiver<JobId>,
    mpsc::UnboundedReceiver<Option<CancelReason>>,
) {
    let (started_tx, started_rx) = mpsc::unbounded_channel();
    let (reason_tx, reason_rx) = mpsc::unbounded_channel();
    let mut registry = JobRegistry::new();
    registry
        .register_fn(move |_job: Work, ctx: JobContext| {
            let started_tx = started_tx.clone();
            let reason_tx = reason_tx.clone();
            async move {
                let _ = started_tx.send(ctx.id());
                tokio::select! {
                    () = ctx.cancelled() => {
                        let _ = reason_tx.send(ctx.cancel_reason());
                        Err(JobError::Cancelled)
                    }
                    () = tokio::time::sleep(Duration::from_secs(60)) => Ok(()),
                }
            }
        })
        .unwrap();
    (registry, started_rx, reason_rx)
}

/// Requests cancellation the way `JobQueue::cancel` does, but without the
/// NOTIFY — i.e. as if the notification had been lost.
async fn request_cancel_silently(pool: &sqlx::PgPool, id: JobId) {
    let n = sqlx::query(
        "UPDATE jobs SET cancel_requested_at = now(), cancel_reason = 'missed notify', \
         updated_at = now() WHERE id = $1 AND state = 'running'",
    )
    .bind(id.as_uuid())
    .execute(pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(n, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missed_cancel_notification_is_observed_by_heartbeat() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let (registry, mut started_rx, mut reason_rx) = cancellable_registry();
    // fast_config heartbeats every 400ms.
    let worker = Worker::new(queue.clone(), registry, fast_config("w"))
        .unwrap()
        .spawn();
    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    assert_eq!(started_rx.recv().await, Some(id));

    request_cancel_silently(&db.pool, id).await;
    let reason = tokio::time::timeout(T, reason_rx.recv()).await.unwrap();
    assert_eq!(reason, Some(Some(CancelReason::Requested)));
    let done = wait_for_state(&queue, id, JobState::Cancelled, T).await;
    assert_eq!(done.cancel_reason.as_deref(), Some("missed notify"));
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_missed_while_listener_was_down_is_observed_on_reconnect() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let (registry, mut started_rx, mut reason_rx) = cancellable_registry();
    let mut cfg = fast_config("w");
    // Heartbeats far too slow to explain a prompt cancellation.
    cfg.lease_duration = Duration::from_secs(60);
    cfg.heartbeat_interval = Duration::from_secs(30);
    let worker = Worker::new(queue.clone(), registry, cfg).unwrap().spawn();
    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    assert_eq!(started_rx.recv().await, Some(id));

    // The notification is lost (never sent), then the LISTEN connection
    // drops (as with "connection reset by peer").
    request_cancel_silently(&db.pool, id).await;
    let killed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND pid <> pg_backend_pid() \
         AND query LIKE 'LISTEN %') t",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(killed, 1, "expected exactly one worker LISTEN connection");

    // Well below the 30s heartbeat: only the reconnect resync can explain it.
    let reason = tokio::time::timeout(Duration::from_secs(10), reason_rx.recv())
        .await
        .expect("cancellation was not observed after the listener reconnected");
    assert_eq!(reason, Some(Some(CancelReason::Requested)));
    let done = wait_for_state(&queue, id, JobState::Cancelled, T).await;
    assert_eq!(done.cancel_reason.as_deref(), Some("missed notify"));
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_timestamps_serialize_as_rfc3339() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let job = queue.get(id).await.unwrap().unwrap();
    let v = serde_json::to_value(&job).unwrap();
    let created = v["created_at"].as_str().expect("string timestamp");
    assert!(created.ends_with('Z'), "{created}");
    let parsed =
        time::OffsetDateTime::parse(created, &time::format_description::well_known::Rfc3339)
            .unwrap();
    assert_eq!(parsed, job.created_at);
    assert!(v["finished_at"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progress_is_persisted_and_published() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let mut listener = JobEventListener::connect(&db.pool).await.unwrap();

    let mut registry = JobRegistry::new();
    registry
        .register_fn(|_job: Work, ctx: JobContext| async move {
            assert!(ctx.progress(Some(25), "pulling image").await?);
            assert!(ctx.progress(Some(250), "starting containers").await?);
            Ok(())
        })
        .unwrap();
    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let worker = Worker::new(queue.clone(), registry, fast_config("w"))
        .unwrap()
        .spawn();

    let mut events = Vec::new();
    let collect = async {
        loop {
            let e = listener.recv().await.unwrap();
            if e.job_id() != id {
                continue;
            }
            let done = matches!(
                e,
                JobEvent::State {
                    state: JobState::Succeeded,
                    ..
                }
            );
            events.push(e);
            if done {
                break;
            }
        }
    };
    tokio::time::timeout(T, collect).await.expect("events");
    worker.shutdown().await;

    let summary: Vec<String> = events
        .iter()
        .map(|e| match e {
            JobEvent::State { state, .. } => format!("state:{state}"),
            JobEvent::Progress {
                percent, message, ..
            } => format!("progress:{percent:?}:{message}"),
        })
        .collect();
    assert_eq!(
        summary,
        [
            "state:running",
            "progress:Some(25):pulling image",
            "progress:Some(100):starting containers",
            "state:succeeded",
        ]
    );
    let job = queue.get(id).await.unwrap().unwrap();
    assert_eq!(job.progress_message.as_deref(), Some("starting containers"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_finishes_quick_jobs_and_releases_slow_ones() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let (started_tx, mut started_rx) = mpsc::unbounded_channel();

    let mut registry = JobRegistry::new();
    registry
        .register_fn(move |job: Work, ctx: JobContext| {
            let started_tx = started_tx.clone();
            async move {
                let _ = started_tx.send(job.n);
                let work = if job.n == 0 {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(60)
                };
                tokio::select! {
                    () = ctx.cancelled() => Err(JobError::Cancelled),
                    () = tokio::time::sleep(work) => Ok(()),
                }
            }
        })
        .unwrap();
    let quick = queue
        .enqueue(&Work { n: 0 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let slow = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let worker = Worker::new(queue.clone(), registry, fast_config("w"))
        .unwrap()
        .spawn();
    let mut started = vec![
        started_rx.recv().await.unwrap(),
        started_rx.recv().await.unwrap(),
    ];
    started.sort_unstable();
    assert_eq!(started, [0, 1]);

    worker.shutdown().await;
    let q = queue.get(quick).await.unwrap().unwrap();
    assert_eq!(q.state, JobState::Succeeded);
    let s = queue.get(slow).await.unwrap().unwrap();
    assert_eq!(
        s.state,
        JobState::Queued,
        "slow job is released, not failed"
    );
    assert_eq!(s.attempts, 0, "a shutdown does not consume an attempt");
    assert!(s.locked_by.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn panicking_handler_fails_only_that_attempt() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let mut registry = JobRegistry::new();
    registry
        .register_fn(|_job: Work, ctx: JobContext| async move {
            if ctx.attempt() == 1 {
                panic!("boom");
            }
            Ok(())
        })
        .unwrap();
    let id = queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();
    let worker = Worker::new(queue.clone(), registry, fast_config("w"))
        .unwrap()
        .spawn();
    let j = wait_for_state(&queue, id, JobState::Succeeded, T).await;
    assert_eq!(j.attempts, 2);
    assert_eq!(j.last_error.as_deref(), Some("job handler panicked"));
    worker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn priority_and_run_at_order_claims_and_kinds_are_isolated() {
    let db = db().await;
    let queue = JobQueue::new(db.pool.clone());
    let order: Arc<Mutex<Vec<u32>>> = Arc::default();
    let mut registry = JobRegistry::new();
    let o = order.clone();
    registry
        .register_fn(move |job: Work, _ctx: JobContext| {
            let o = o.clone();
            async move {
                o.lock().unwrap().push(job.n);
                Ok(())
            }
        })
        .unwrap();
    queue
        .enqueue(&Work { n: 1 }, EnqueueOptions::new().priority(0))
        .await
        .unwrap();
    queue
        .enqueue(&Work { n: 2 }, EnqueueOptions::new().priority(10))
        .await
        .unwrap();
    queue
        .enqueue(&Work { n: 3 }, EnqueueOptions::new().priority(5))
        .await
        .unwrap();
    let delayed = queue
        .enqueue(
            &Work { n: 4 },
            EnqueueOptions::new()
                .priority(100)
                .delay(Duration::from_millis(800)),
        )
        .await
        .unwrap()
        .id();
    // No handler for this kind on this worker: it must stay queued.
    let foreign = queue
        .enqueue(&Other { n: 1 }, EnqueueOptions::new())
        .await
        .unwrap()
        .id();

    let mut cfg = fast_config("w");
    cfg.concurrency = 1;
    let worker = Worker::new(queue.clone(), registry, cfg).unwrap().spawn();
    wait_for_state(&queue, delayed, JobState::Succeeded, T).await;
    worker.shutdown().await;
    assert_eq!(*order.lock().unwrap(), [2, 3, 1, 4]);
    assert_eq!(
        queue.get(foreign).await.unwrap().unwrap().state,
        JobState::Queued
    );
    assert_eq!(queue.prune_finished(Duration::ZERO).await.unwrap(), 4);
}

#[tokio::test]
async fn registry_and_config_validation() {
    let mut registry = JobRegistry::new();
    registry.register_fn(|_: Work, _| async { Ok(()) }).unwrap();
    assert!(registry.register_fn(|_: Work, _| async { Ok(()) }).is_err());
    assert_eq!(registry.kinds(), ["test.work"]);

    let pool = kubeify_db::pool::connect_lazy(&kubeify_db::DbConfig::new("postgres://localhost/x"))
        .unwrap();
    let queue = JobQueue::new(pool);
    assert!(Worker::new(queue.clone(), JobRegistry::new(), fast_config("w")).is_err());
    let mut bad = fast_config("w");
    bad.heartbeat_interval = bad.lease_duration;
    assert!(Worker::new(queue.clone(), registry.clone(), bad).is_err());
    let mut bad = fast_config("");
    bad.concurrency = 1;
    assert!(Worker::new(queue, registry, bad).is_err());
}
