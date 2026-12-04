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

/// The mesh store's port moved from 8447 (the managed registry's port too)
/// to 8449 without a data migration (decision n41): a fresh or upgraded
/// database still holding the old default reads 8449 while the registry is
/// on 8447, a store port an operator kept next to a moved registry stays,
/// and changing the registry's port pins the value first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_store_port_legacy_default_never_collides() {
    use kubeify_db::backups::{self, LEGACY_MESH_STORE_PORT, MESH_STORE_PORT};
    use kubeify_db::builds;

    init_tracing();
    let db = TestDatabase::migrated().await.unwrap();
    let raw = || async {
        sqlx::query_scalar::<_, i32>("SELECT mesh_store_port FROM backup_settings")
            .fetch_one(&db.pool)
            .await
            .unwrap()
    };
    // Fresh (and upgraded) database: the stored legacy default is kept.
    assert_eq!(raw().await, LEGACY_MESH_STORE_PORT);
    let registry = builds::managed_registry(&db.pool).await.unwrap();
    assert_eq!(registry.port, LEGACY_MESH_STORE_PORT);
    let s = backups::get_settings(&db.pool).await.unwrap();
    assert_eq!(s.mesh_store_port, MESH_STORE_PORT);
    assert_ne!(s.mesh_store_port, registry.port);

    // Moving the registry pins the store's port: no flip back to 8447.
    let mut conn = db.pool.acquire().await.unwrap();
    builds::set_managed_registry(&mut conn, true, None, 9447, None)
        .await
        .unwrap();
    assert_eq!(raw().await, MESH_STORE_PORT);
    assert_eq!(
        backups::get_settings(&db.pool)
            .await
            .unwrap()
            .mesh_store_port,
        MESH_STORE_PORT
    );

    // An install whose registry was already elsewhere keeps 8447 (no
    // collision, and its mesh stores already listen there); moving the
    // registry does not change it.
    backups::update_settings(&db.pool, false, LEGACY_MESH_STORE_PORT, None)
        .await
        .unwrap();
    assert_eq!(
        backups::get_settings(&db.pool)
            .await
            .unwrap()
            .mesh_store_port,
        LEGACY_MESH_STORE_PORT
    );
    builds::set_managed_registry(&mut conn, true, None, 9448, None)
        .await
        .unwrap();
    assert_eq!(raw().await, LEGACY_MESH_STORE_PORT);
}
