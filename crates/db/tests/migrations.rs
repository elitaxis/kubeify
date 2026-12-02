//! Migration runner integration tests.

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::init_tracing;
use kubeify_db::migrate::migrator;
use kubeify_db::testing::TestDatabase;
use kubeify_db::{DbError, LockKey, run_migrations};
use sqlx::{Connection, PgConnection};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_instances_apply_each_migration_once() {
    init_tracing();
    let db = TestDatabase::start().await.unwrap();
    let all: Vec<i64> = migrator().iter().map(|m| m.version).collect();
    assert!(!all.is_empty());

    let mut tasks = Vec::new();
    for _ in 0..6 {
        let pool = db.pool.clone();
        tasks.push(tokio::spawn(async move {
            run_migrations(&pool, Duration::from_secs(30)).await
        }));
    }
    let mut applied = Vec::new();
    for t in tasks {
        applied.extend(t.await.unwrap().unwrap().applied);
    }
    applied.sort_unstable();
    assert_eq!(
        applied, all,
        "each migration applied exactly once across instances"
    );

    // Re-running is a no-op.
    let again = run_migrations(&db.pool, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(again.applied.is_empty());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(n, i64::try_from(all.len()).unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waits_for_and_times_out_on_migration_lock() {
    init_tracing();
    let db = TestDatabase::start().await.unwrap();
    let key = LockKey::MIGRATIONS;
    let mut holder = PgConnection::connect(&db.url).await.unwrap();
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .fetch_one(&mut holder)
        .await
        .unwrap();
    assert!(locked);

    let err = run_migrations(&db.pool, Duration::from_millis(600))
        .await
        .unwrap_err();
    assert!(matches!(err, DbError::MigrationLockTimeout(_)), "{err}");

    // A waiting instance proceeds as soon as the holder releases the lock.
    let pool = db.pool.clone();
    let waiter = tokio::spawn(async move { run_migrations(&pool, Duration::from_secs(30)).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!waiter.is_finished());
    holder.close().await.unwrap();
    let report = tokio::time::timeout(Duration::from_secs(10), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!report.applied.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tolerates_migrations_from_a_newer_release() {
    init_tracing();
    let db = TestDatabase::migrated().await.unwrap();
    // A newer binary applied a migration this one doesn't know about.
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (99991231000000, 'from the future', true, '\\x00', 1)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let report = run_migrations(&db.pool, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(report.applied.is_empty());
}
