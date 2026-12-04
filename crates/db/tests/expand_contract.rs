//! Expand/contract migrations against real Postgres (Phase 8): a newer
//! release's expand migrations run while code of the older release keeps
//! working (and an old instance restarting during the update starts fine);
//! contract migrations run last and are the point of no return.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::time::Duration;

use kubeify_db::migrate::{self, MigrationScope};
use kubeify_db::testing::TestDatabase;
use sqlx::migrate::Migrator;

const V1: &str = "CREATE TABLE p8_items (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL);";
// Release N+1, expand: the old column becomes optional, a new one appears.
const V2: &str = "ALTER TABLE p8_items ALTER COLUMN name DROP NOT NULL;
                  ALTER TABLE p8_items ADD COLUMN title TEXT;";
// Release N+1, contract: the old column goes.
const V3: &str = "-- kubeify:phase=contract\nALTER TABLE p8_items DROP COLUMN name;";

async fn migrator(dir: &Path, files: &[(&str, &str)]) -> Migrator {
    std::fs::create_dir_all(dir).unwrap();
    for (name, sql) in files {
        std::fs::write(dir.join(name), sql).unwrap();
    }
    let mut m = Migrator::new(dir).await.unwrap();
    m.set_locking(false);
    m.set_ignore_missing(true);
    m
}

async fn old_code_works(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO p8_items (name) VALUES ('old')")
        .execute(pool)
        .await?;
    let _: Vec<String> = sqlx::query_scalar("SELECT name FROM p8_items WHERE name IS NOT NULL")
        .fetch_all(pool)
        .await?;
    Ok(())
}

#[tokio::test]
async fn expand_runs_beside_the_old_release_and_contract_comes_last() {
    let db = TestDatabase::migrated().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let t = Duration::from_secs(30);
    // Synthetic versions far after the real ones.
    let old = [("30000101000001_items.sql", V1)];
    let new = [
        ("30000101000001_items.sql", V1),
        ("30000101000002_title.sql", V2),
        ("30000101000003_drop_name.sql", V3),
    ];

    // Release N.
    let m_old = migrator(&dir.path().join("old"), &old).await;
    migrate::run_with(&db.pool, t, m_old).await.unwrap();
    old_code_works(&db.pool).await.unwrap();

    // Release N+1, expand phase only: the old release keeps working.
    let m_new = migrator(&dir.path().join("new"), &new).await;
    let report = migrate::run_with(
        &db.pool,
        t,
        migrate::restrict(m_new, MigrationScope::Expand),
    )
    .await
    .unwrap();
    assert_eq!(report.applied, [30_000_101_000_002]);
    old_code_works(&db.pool).await.unwrap();
    // An old instance (re)starting during the update migrates nothing and
    // does not refuse the newer schema.
    let m_old = migrator(&dir.path().join("old"), &old).await;
    let again = migrate::run_with(&db.pool, t, m_old).await.unwrap();
    assert!(again.applied.is_empty());
    // The new release's code works too.
    sqlx::query("INSERT INTO p8_items (title) VALUES ('new')")
        .execute(&db.pool)
        .await
        .unwrap();

    // Two instances of the new release migrating at once: one applies.
    let a = {
        let pool = db.pool.clone();
        let p = dir.path().join("new");
        tokio::spawn(async move {
            let m = migrator(&p, &[]).await;
            migrate::run_with(&pool, t, migrate::restrict(m, MigrationScope::Expand)).await
        })
    };
    let b = {
        let m = migrator(&dir.path().join("new"), &[]).await;
        migrate::run_with(&db.pool, t, migrate::restrict(m, MigrationScope::Expand)).await
    };
    assert!(a.await.unwrap().unwrap().applied.is_empty());
    assert!(b.unwrap().applied.is_empty());

    // Every instance runs N+1: contract. Afterwards the old code breaks —
    // which is why the self-updater refuses a rollback from here on.
    let m_new = migrator(&dir.path().join("new"), &[]).await;
    let report = migrate::run_with(&db.pool, t, migrate::restrict(m_new, MigrationScope::All))
        .await
        .unwrap();
    assert_eq!(report.applied, [30_000_101_000_003]);
    assert!(old_code_works(&db.pool).await.is_err());
    sqlx::query("INSERT INTO p8_items (title) VALUES ('still fine')")
        .execute(&db.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_embedded_schema_has_nothing_pending_after_a_full_run() {
    let db = TestDatabase::migrated().await.unwrap();
    assert!(migrate::pending(&db.pool).await.unwrap().is_empty());
    // A fresh database gets everything at start-up; an existing one only
    // expand migrations.
    assert_eq!(
        migrate::startup_scope(&db.pool).await.unwrap(),
        MigrationScope::Expand
    );
    let fresh = TestDatabase::start().await.unwrap();
    assert_eq!(
        migrate::startup_scope(&fresh.pool).await.unwrap(),
        MigrationScope::All
    );
}
