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

/// `TestDatabase::migrated` copies a migrated template on a shared server:
/// the copies are what running the migrations gives, and independent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrated_test_databases_match_a_real_migration_and_are_independent() {
    async fn schema(db: &TestDatabase) -> (Vec<(i64, Vec<u8>)>, Vec<(String, String)>) {
        let applied =
            sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        let columns = sqlx::query_as(
            "SELECT c.relname::text,
                    string_agg(a.attname || ' ' || format_type(a.atttypid, a.atttypmod), ','
                               ORDER BY a.attnum)
               FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
              WHERE c.relnamespace = 'public'::regnamespace AND a.attnum > 0
              GROUP BY c.oid, c.relname ORDER BY c.relname",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        (applied, columns)
    }

    init_tracing();
    let fresh = TestDatabase::start().await.unwrap();
    run_migrations(&fresh.pool, Duration::from_secs(60))
        .await
        .unwrap();
    // At once, as parallel tests ask for them.
    let (a, b) = tokio::join!(TestDatabase::migrated(), TestDatabase::migrated());
    let (a, b) = (a.unwrap(), b.unwrap());
    let want = schema(&fresh).await;
    assert_eq!(want.0.len(), migrator().iter().count());
    assert_eq!(schema(&a).await, want);
    assert_eq!(schema(&b).await, want);

    sqlx::query("CREATE TABLE only_in_a (id INT)")
        .execute(&a.pool)
        .await
        .unwrap();
    assert_eq!(schema(&b).await, want);
    let later = TestDatabase::migrated().await.unwrap();
    assert_eq!(
        schema(&later).await,
        want,
        "a test never changes the template"
    );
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

/// Sol R5: the migrations that swap a state constraint on a table written
/// by ordinary traffic (`deployment_requests`: approvals; `host_update_runs`:
/// the host maintenance leader) wait at most their `lock_timeout` behind an
/// open transaction, so the reads and writes queued behind their ACCESS
/// EXCLUSIVE request go on; the runner tries again and applies them (the
/// constraint then validated) once the transaction ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn constraint_swaps_never_stall_traffic_behind_an_open_transaction() {
    use std::borrow::Cow;
    use std::time::Instant;

    init_tracing();
    for (version, table, constraint) in [
        (
            20_280_125_120_000_i64,
            "host_update_runs",
            "host_update_runs_state_check",
        ),
        (
            20_280_128_120_000,
            "deployment_requests",
            "deployment_requests_state_check",
        ),
    ] {
        let db = TestDatabase::start().await.unwrap();
        let mut before = migrator();
        let older: Vec<_> = before
            .iter()
            .filter(|m| m.version < version)
            .cloned()
            .collect();
        before.migrations = Cow::Owned(older);
        kubeify_db::migrate::run_with(&db.pool, Duration::from_secs(60), before)
            .await
            .unwrap();

        // A transaction that read the table and stays open.
        let mut holder = PgConnection::connect(&db.url).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "BEGIN; SELECT count(*) FROM {table}"
        )))
        .execute(&mut holder)
        .await
        .unwrap();

        let pool = db.pool.clone();
        let upgrade = tokio::spawn(async move {
            kubeify_db::migrate::run_with(&pool, Duration::from_secs(60), migrator()).await
        });
        // The migration queues for its lock behind the open transaction.
        let mut probe = PgConnection::connect(&db.url).await.unwrap();
        let waiting = Instant::now();
        loop {
            let queued: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks
                                 WHERE relation = $1::regclass AND NOT granted)",
            )
            .bind(table)
            .fetch_one(&mut probe)
            .await
            .unwrap();
            if queued {
                break;
            }
            assert!(
                waiting.elapsed() < Duration::from_secs(30),
                "{table}: the migration never waited for its lock"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Ordinary traffic still gets through while the transaction stays
        // open: it waits at most the migration's lock_timeout (5 s), never
        // until the transaction ends.
        let mut traffic = PgConnection::connect(&db.url).await.unwrap();
        let read = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(20),
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .execute(&mut traffic),
        )
        .await
        .unwrap_or_else(|_| panic!("{table}: a read stalled behind the migration"))
        .unwrap();
        assert!(read.elapsed() < Duration::from_secs(20));
        assert!(
            !upgrade.is_finished(),
            "{table}: the migration waits for the transaction"
        );

        // The transaction ends: the runner tries again and applies it.
        sqlx::raw_sql("COMMIT").execute(&mut holder).await.unwrap();
        let report = tokio::time::timeout(Duration::from_secs(120), upgrade)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(report.applied.contains(&version), "{table}: {report:?}");
        let valid: bool = sqlx::query_scalar(
            "SELECT convalidated FROM pg_constraint
              WHERE conname = $1 AND conrelid = $2::regclass",
        )
        .bind(constraint)
        .bind(table)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert!(valid, "{constraint} validated by the later migration");
    }
}

/// Sol R3 F4 / R4 L4: an index an interrupted `CREATE INDEX CONCURRENTLY`
/// left invalid (which `IF NOT EXISTS` skips, also after sqlx recorded the
/// migration as applied), or one that is missing, is built again by the
/// background repair after startup, not under the migration lock; only one
/// instance repairs at a time (the others skip, never wait).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_or_missing_concurrent_indexes_are_built_again() {
    use kubeify_db::LockKey;
    use kubeify_db::migrate::repair_concurrent_indexes;

    init_tracing();
    let db = TestDatabase::migrated().await.unwrap();
    let valid = |name: &'static str| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
                 WHERE c.relname = $1",
            )
            .bind(name)
            .fetch_optional(&pool)
            .await
            .unwrap()
        }
    };
    // What an interrupted build leaves: the index, marked invalid (the
    // test database's user is a superuser).
    for name in [
        "resources_org_live_idx",
        "deployment_requests_org_pending_idx",
    ] {
        sqlx::query(
            "UPDATE pg_index SET indisvalid = false
             WHERE indexrelid = (SELECT oid FROM pg_class WHERE relname = $1)",
        )
        .bind(name)
        .execute(&db.pool)
        .await
        .unwrap();
        assert_eq!(valid(name).await, Some(false));
    }
    // And one dropped (by hand, or a rebuild that failed after the drop).
    sqlx::query("DROP INDEX deployment_requests_open_all_idx")
        .execute(&db.pool)
        .await
        .unwrap();
    // Migrations no longer repair (no wait under the migration lock).
    let report = run_migrations(&db.pool, Duration::from_secs(30))
        .await
        .unwrap();
    assert!(report.applied.is_empty());
    assert_eq!(valid("resources_org_live_idx").await, Some(false));
    // Another instance repairing: this one skips at once.
    let key = LockKey::INDEX_REPAIR;
    let mut holder = db.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .execute(&mut *holder)
        .await
        .unwrap();
    let r = repair_concurrent_indexes(&db.pool, Duration::from_secs(5), Duration::from_secs(60))
        .await
        .unwrap();
    assert!(r.skipped && r.rebuilt.is_empty(), "{r:?}");
    assert_eq!(valid("resources_org_live_idx").await, Some(false));
    sqlx::query("SELECT pg_advisory_unlock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    // A transaction writing the table that started before the rebuild and
    // stays open: the concurrent drop and build wait for it, at most
    // `lock_timeout`, then fail (logged; the next start tries again)
    // instead of hanging.
    let mut old = db.pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE resources IN ROW EXCLUSIVE MODE")
        .execute(&mut *old)
        .await
        .unwrap();
    let r = repair_concurrent_indexes(
        &db.pool,
        Duration::from_millis(500),
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    assert!(!r.skipped);
    assert_eq!(r.failed, ["resources_org_live_idx"], "{r:?}");
    old.rollback().await.unwrap();
    // Nothing in the way: every one is built again.
    let r = repair_concurrent_indexes(&db.pool, Duration::from_secs(30), Duration::from_secs(600))
        .await
        .unwrap();
    assert!(r.failed.is_empty(), "{r:?}");
    for name in [
        "resources_org_live_idx",
        "deployment_requests_org_pending_idx",
        "deployment_requests_open_all_idx",
    ] {
        assert_eq!(valid(name).await, Some(true), "{name}");
    }
    // A second run finds nothing to do.
    let r = repair_concurrent_indexes(&db.pool, Duration::from_secs(30), Duration::from_secs(600))
        .await
        .unwrap();
    assert!(r.rebuilt.is_empty() && r.failed.is_empty(), "{r:?}");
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

/// Applies every embedded migration before `version`, runs `seed`, then
/// applies the rest: a database upgraded from the release before
/// `version`, with data that release could have written.
async fn upgraded_from_before(version: i64, seed: &str) -> TestDatabase {
    use std::borrow::Cow;

    init_tracing();
    let db = TestDatabase::start().await.unwrap();
    let t = Duration::from_secs(60);
    let mut before = migrator();
    let older: Vec<_> = before
        .iter()
        .filter(|m| m.version < version)
        .cloned()
        .collect();
    before.migrations = Cow::Owned(older);
    kubeify_db::migrate::run_with(&db.pool, t, before)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(seed.to_owned()))
        .execute(&db.pool)
        .await
        .unwrap();
    kubeify_db::migrate::run_with(&db.pool, t, migrator())
        .await
        .unwrap();
    db
}

/// Tenancy rows shared by the build placement seeds: orgs `a` and `b`,
/// one project and one environment each, both with
/// `builds_on_app_servers = FALSE` (the previous default).
const BUILD_PLACEMENT_TENANCY: &str = "
INSERT INTO orgs (id, slug, name) VALUES
  ('00000000-0000-0000-0000-00000000000a', 'a', 'A'),
  ('00000000-0000-0000-0000-00000000000b', 'b', 'B');
INSERT INTO projects (id, org_id, slug, name) VALUES
  ('00000000-0000-0000-0001-00000000000a', '00000000-0000-0000-0000-00000000000a', 'p', 'P'),
  ('00000000-0000-0000-0001-00000000000b', '00000000-0000-0000-0000-00000000000b', 'p', 'P');
INSERT INTO environments (id, org_id, project_id, slug, name, builds_on_app_servers) VALUES
  ('00000000-0000-0000-0002-00000000000a', '00000000-0000-0000-0000-00000000000a',
   '00000000-0000-0000-0001-00000000000a', 'production', 'production', FALSE),
  ('00000000-0000-0000-0002-00000000000b', '00000000-0000-0000-0000-00000000000b',
   '00000000-0000-0000-0001-00000000000b', 'production', 'production', FALSE);
";

async fn purpose_and_role(db: &TestDatabase, name: &str) -> (String, Option<String>) {
    sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT purpose, labels ->> 'role' FROM servers WHERE name = $1",
    )
    .bind(name)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn builds_on_app_servers(db: &TestDatabase, org_slug: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT e.builds_on_app_servers FROM environments e JOIN orgs o ON o.id = e.org_id
          WHERE o.slug = $1",
    )
    .bind(org_slug)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

/// Decision n54's migration: `role=builder` servers that host nothing
/// become dedicated build servers, except the control plane, servers with
/// resources, and when no other server would be left to run apps; orgs
/// that end up with a build server keep requiring one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_placement_converts_only_idle_builders() {
    const VERSION: i64 = 20_280_101_120_000;
    let seed = format!(
        "{BUILD_PLACEMENT_TENANCY}
INSERT INTO servers (id, name, status, is_control_plane, labels, dedicated_org_id) VALUES
  ('00000000-0000-0000-0003-000000000001', 'cp', 'online', TRUE, '{{\"role\": \"builder\"}}', NULL),
  ('00000000-0000-0000-0003-000000000002', 'idle-builder', 'online', FALSE,
   '{{\"role\": \"builder\", \"zone\": \"ams\"}}', '00000000-0000-0000-0000-00000000000a'),
  ('00000000-0000-0000-0003-000000000003', 'busy-builder', 'online', FALSE, '{{\"role\": \"builder\"}}', NULL),
  ('00000000-0000-0000-0003-000000000004', 'web', 'online', FALSE, '{{}}', NULL);
INSERT INTO resources (id, org_id, project_id, environment_id, kind, slug, name, server_id, spec) VALUES
  ('00000000-0000-0000-0004-000000000001', '00000000-0000-0000-0000-00000000000b',
   '00000000-0000-0000-0001-00000000000b', '00000000-0000-0000-0002-00000000000b',
   'app', 'site', 'site', '00000000-0000-0000-0003-000000000003', '{{}}');
"
    );
    let db = upgraded_from_before(VERSION, &seed).await;

    // An empty labelled server becomes a build server and loses the label
    // (other labels stay).
    assert_eq!(
        purpose_and_role(&db, "idle-builder").await,
        ("builds".to_owned(), None)
    );
    let zone: Option<String> =
        sqlx::query_scalar("SELECT labels ->> 'zone' FROM servers WHERE name = 'idle-builder'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(zone.as_deref(), Some("ams"));
    // A labelled server with a live resource, and the labelled control
    // plane, stay app servers with the label.
    assert_eq!(
        purpose_and_role(&db, "busy-builder").await,
        ("apps".to_owned(), Some("builder".to_owned()))
    );
    assert_eq!(
        purpose_and_role(&db, "cp").await,
        ("apps".to_owned(), Some("builder".to_owned()))
    );
    assert_eq!(
        purpose_and_role(&db, "web").await,
        ("apps".to_owned(), None)
    );
    // Org a has a build server (dedicated to it): its environment keeps
    // requiring one. Org b's only builder stayed an app server: requiring a
    // build server would fail every build, so it is flipped.
    assert!(!builds_on_app_servers(&db, "a").await);
    assert!(builds_on_app_servers(&db, "b").await);
}

/// The only server of an install stays an app server even when it is an
/// idle `role=builder` server, and its environments stop requiring a
/// build server they cannot have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_placement_keeps_the_only_server_for_apps() {
    const VERSION: i64 = 20_280_101_120_000;
    let seed = format!(
        "{BUILD_PLACEMENT_TENANCY}
INSERT INTO servers (id, name, status, labels, removed_at) VALUES
  ('00000000-0000-0000-0003-000000000001', 'solo', 'online', '{{\"role\": \"builder\"}}', NULL),
  ('00000000-0000-0000-0003-000000000002', 'gone', 'removed', '{{}}', now());
"
    );
    let db = upgraded_from_before(VERSION, &seed).await;
    assert_eq!(
        purpose_and_role(&db, "solo").await,
        ("apps".to_owned(), Some("builder".to_owned()))
    );
    assert!(builds_on_app_servers(&db, "a").await);
    assert!(builds_on_app_servers(&db, "b").await);
}

/// A server dedicated to one org runs apps only for that org: a shared
/// idle builder whose only other server is dedicated to org `a` stays an
/// app server (org `b` would have none), while a builder dedicated to `a`
/// beside another server dedicated to `a` becomes a build server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_placement_counts_dedicated_servers_only_for_their_org() {
    const VERSION: i64 = 20_280_101_120_000;
    let seed = format!(
        "{BUILD_PLACEMENT_TENANCY}
INSERT INTO servers (id, name, status, is_control_plane, labels, dedicated_org_id) VALUES
  ('00000000-0000-0000-0003-000000000001', 'cp', 'online', TRUE, '{{}}',
   '00000000-0000-0000-0000-00000000000a'),
  ('00000000-0000-0000-0003-000000000002', 'shared-builder', 'online', FALSE,
   '{{\"role\": \"builder\"}}', NULL);
"
    );
    let db = upgraded_from_before(VERSION, &seed).await;
    assert_eq!(
        purpose_and_role(&db, "shared-builder").await,
        ("apps".to_owned(), Some("builder".to_owned()))
    );
    assert!(builds_on_app_servers(&db, "a").await);
    assert!(builds_on_app_servers(&db, "b").await);

    let seed = format!(
        "{BUILD_PLACEMENT_TENANCY}
INSERT INTO servers (id, name, status, is_control_plane, labels, dedicated_org_id) VALUES
  ('00000000-0000-0000-0003-000000000001', 'cp', 'online', TRUE, '{{}}',
   '00000000-0000-0000-0000-00000000000a'),
  ('00000000-0000-0000-0003-000000000002', 'a-builder', 'online', FALSE,
   '{{\"role\": \"builder\"}}', '00000000-0000-0000-0000-00000000000a');
"
    );
    let db = upgraded_from_before(VERSION, &seed).await;
    assert_eq!(
        purpose_and_role(&db, "a-builder").await,
        ("builds".to_owned(), None)
    );
    // Org a now has a build server and keeps requiring one; b does not.
    assert!(!builds_on_app_servers(&db, "a").await);
    assert!(builds_on_app_servers(&db, "b").await);
}
