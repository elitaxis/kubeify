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

/// Cloudflare connections (n76) during an update (Sol #7, Opus L6): while
/// the previous release still runs, a Cloudflare DNS provider it creates,
/// rotates or deletes is mirrored into the connection with the same ID
/// (never managing DNS); the contract migrations keep the connections and
/// drop the mirror.
#[tokio::test]
async fn previous_release_cloudflare_providers_are_mirrored_until_contract() {
    let db = TestDatabase::start().await.unwrap();
    let t = Duration::from_secs(60);
    migrate::run_with(
        &db.pool,
        t,
        migrate::restrict(migrate::migrator(), MigrationScope::Expand),
    )
    .await
    .unwrap();
    let conn = |id: uuid::Uuid| {
        let pool = db.pool.clone();
        async move {
            sqlx::query_as::<_, (Vec<u8>, String, bool, String)>(
                "SELECT token, token_format, manage_dns, status FROM cloudflare_connections WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&pool)
            .await
            .unwrap()
        }
    };
    // Created by the previous release: copied, DNS management off.
    let id = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO dns_providers (id, name, kind, zones, credentials)
         VALUES ($1, 'cf', 'cloudflare', '{example.com}', '\\x01')",
    )
    .bind(id)
    .execute(&db.pool)
    .await
    .unwrap();
    let (token, format, manage, status) = conn(id).await.expect("mirrored");
    assert_eq!(token, [1]);
    assert_eq!(format, "dns_provider");
    assert!(!manage, "a migrated provider never starts managing DNS");
    assert_eq!(status, "unchecked");
    // A connection checked since keeps its state until the token changes.
    sqlx::query(
        "UPDATE cloudflare_connections SET status = 'ok', token_format = 'token' WHERE id = $1",
    )
    .bind(id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE dns_providers SET last_test_ok = TRUE WHERE id = $1")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert_eq!(conn(id).await.unwrap().3, "ok");
    // Rotated by the previous release: the connection takes the new token.
    sqlx::query("UPDATE dns_providers SET credentials = '\\x02' WHERE id = $1")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    let (token, format, _, status) = conn(id).await.unwrap();
    assert_eq!(token, [2]);
    assert_eq!(format, "dns_provider");
    assert_eq!(status, "unchecked");
    // Other kinds are not mirrored.
    let r53 = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO dns_providers (id, name, kind, credentials) VALUES ($1, 'r53', 'route53', '\\x03')",
    )
    .bind(r53)
    .execute(&db.pool)
    .await
    .unwrap();
    assert!(conn(r53).await.is_none());
    // Deleted by the previous release: gone, unless it manages DNS.
    sqlx::query("DELETE FROM dns_providers WHERE id = $1")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(conn(id).await.is_none());
    let kept = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO dns_providers (id, name, kind, credentials) VALUES ($1, 'cf2', 'cloudflare', '\\x04')",
    )
    .bind(kept)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE cloudflare_connections SET manage_dns = TRUE WHERE id = $1")
        .bind(kept)
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM dns_providers WHERE id = $1")
        .bind(kept)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(conn(kept).await.is_some(), "a managing connection stays");
    // Sol R2-12: a connection rotated and deleted through this release's
    // API takes the previous release's provider row along, so the
    // contract copy never brings it back (or a stale token).
    let gone = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO dns_providers (id, name, kind, credentials) VALUES ($1, 'cf-gone', 'cloudflare', '\\x06')",
    )
    .bind(gone)
    .execute(&db.pool)
    .await
    .unwrap();
    {
        let mut c = db.pool.acquire().await.unwrap();
        kubeify_db::cloudflare::set_legacy_provider_credentials(&mut c, gone, &[7])
            .await
            .unwrap();
        let creds: Vec<u8> =
            sqlx::query_scalar("SELECT credentials FROM dns_providers WHERE id = $1")
                .bind(gone)
                .fetch_one(&mut *c)
                .await
                .unwrap();
        assert_eq!(creds, [7], "the rotated token reaches the old row");
        kubeify_db::cloudflare::delete_connection(&mut c, gone)
            .await
            .unwrap();
        kubeify_db::cloudflare::delete_legacy_provider(&mut c, gone)
            .await
            .unwrap();
    }
    // Opus L-f: a provider the mirror never saw (copied by the contract
    // itself) never manages DNS either.
    sqlx::query("ALTER TABLE dns_providers DISABLE TRIGGER kubeify_cloudflare_provider_mirror")
        .execute(&db.pool)
        .await
        .unwrap();
    let unseen = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO dns_providers (id, name, kind, credentials) VALUES ($1, 'cf-unseen', 'cloudflare', '\\x08')",
    )
    .bind(unseen)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE dns_providers ENABLE TRIGGER kubeify_cloudflare_provider_mirror")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(conn(unseen).await.is_none());
    // One more provider left for the contract.
    let last = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO dns_providers (id, name, kind, credentials) VALUES ($1, 'cf3', 'cloudflare', '\\x05')",
    )
    .bind(last)
    .execute(&db.pool)
    .await
    .unwrap();
    // Contract: providers go, connections stay, the mirror goes.
    migrate::run_with(
        &db.pool,
        t,
        migrate::restrict(migrate::migrator(), MigrationScope::All),
    )
    .await
    .unwrap();
    let (_, _, manage, _) = conn(last).await.expect("kept by the contract");
    assert!(!manage);
    assert!(
        conn(gone).await.is_none(),
        "a deleted connection stays deleted"
    );
    let (token, _, manage, _) = conn(unseen).await.expect("copied by the contract");
    assert_eq!(token, [8]);
    assert!(!manage, "a copied provider never manages DNS");
    let mirror: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger WHERE tgname = 'kubeify_cloudflare_provider_mirror'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(mirror, 0);
    assert!(migrate::pending(&db.pool).await.unwrap().is_empty());
}
