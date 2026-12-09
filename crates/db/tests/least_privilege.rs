//! The control plane runs as a non-superuser database owner
//! (`kubeify_core::dbrole`): every migration must work without superuser
//! rights, and an install whose objects a superuser created (every bundled
//! install before the role existed) must be handed over completely.

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::str::FromStr;
use std::time::Duration;

use common::init_tracing;
use kubeify_core::dbrole::take_ownership_sql;
use kubeify_db::run_migrations;
use kubeify_db::testing::TestDatabase;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection, Executor, PgConnection, PgPool};

const PASSWORD: &str = "least-privilege-test";

fn db_name(url: &str) -> String {
    let path = url.split('?').next().unwrap();
    path.rsplit_once('/').unwrap().1.to_owned()
}

fn role_name() -> String {
    format!(
        "kubeify_lp_{}",
        &uuid::Uuid::now_v7().simple().to_string()[20..]
    )
}

/// Creates the role and hands it the database, as the installer does.
async fn hand_over(db: &TestDatabase, role: &str) {
    let mut conn = PgConnection::connect(&db.url).await.unwrap();
    conn.execute(AssertSqlSafe(take_ownership_sql(role, &db_name(&db.url))))
        .await
        .unwrap();
    conn.execute(AssertSqlSafe(format!(
        "ALTER ROLE {role} PASSWORD '{PASSWORD}'"
    )))
    .await
    .unwrap();
    let _ = conn.close().await;
}

async fn pool_as(db: &TestDatabase, role: &str) -> PgPool {
    let opts = PgConnectOptions::from_str(&db.url)
        .unwrap()
        .username(role)
        .password(PASSWORD);
    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .unwrap()
}

/// Objects in user schemas not owned by `role`.
async fn foreign_objects(pool: &PgPool, role: &str) -> Vec<String> {
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT kind || ' ' || name FROM (
             SELECT 'relation' AS kind, c.oid::regclass::text AS name, c.relowner AS owner
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'
             UNION ALL
             SELECT 'routine', p.oid::regprocedure::text, p.proowner
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'
             UNION ALL
             SELECT 'type', t.oid::regtype::text, t.typowner
             FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
             WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'
             UNION ALL
             SELECT 'schema', n.nspname::text, n.nspowner
             FROM pg_namespace n
             WHERE n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema'
         ) o WHERE owner <> '{role}'::regrole ORDER BY 1"
    )))
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Best-effort: give everything back to the admin and drop the role.
async fn drop_role(db: &TestDatabase, role: &str) {
    let mut conn = PgConnection::connect(&db.url).await.unwrap();
    let _ = conn
        .execute(AssertSqlSafe(format!(
            "REASSIGN OWNED BY {role} TO CURRENT_USER; DROP OWNED BY {role}; DROP ROLE {role}"
        )))
        .await;
    let _ = conn.close().await;
}

async fn assert_unprivileged_owner(pool: &PgPool, role: &str) {
    let (superuser, createrole, createdb): (bool, bool, bool) = sqlx::query_as(
        "SELECT rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(!superuser && !createrole && !createdb);
    let owner: String = sqlx::query_scalar(
        "SELECT pg_get_userbyid(datdba)::text FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(owner, role);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_migration_runs_without_superuser() {
    init_tracing();
    let db = TestDatabase::start().await.unwrap();
    let role = role_name();
    hand_over(&db, &role).await;
    let pool = pool_as(&db, &role).await;
    assert_unprivileged_owner(&pool, &role).await;

    let report = run_migrations(&pool, Duration::from_secs(60))
        .await
        .unwrap();
    assert!(!report.applied.is_empty());
    assert!(foreign_objects(&pool, &role).await.is_empty());
    // A second run is a no-op.
    let again = run_migrations(&pool, Duration::from_secs(60))
        .await
        .unwrap();
    assert!(again.applied.is_empty());
    pool.close().await;
    drop_role(&db, &role).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superuser_created_schema_is_handed_over() {
    init_tracing();
    // An existing bundled install: the superuser ran every migration.
    let db = TestDatabase::migrated().await.unwrap();
    sqlx::raw_sql(
        "CREATE TYPE lp_mood AS ENUM ('ok'); CREATE DOMAIN lp_pos AS int CHECK (VALUE > 0);
         CREATE SEQUENCE lp_free_seq; CREATE VIEW lp_view AS SELECT 1 AS one;
         CREATE FUNCTION lp_fn() RETURNS int LANGUAGE sql AS 'SELECT 1';
         CREATE TABLE lp_ident (id bigint GENERATED ALWAYS AS IDENTITY, s serial, m lp_mood);",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let role = role_name();
    hand_over(&db, &role).await;
    // Idempotent: a later install runs it again.
    hand_over(&db, &role).await;

    let pool = pool_as(&db, &role).await;
    assert_unprivileged_owner(&pool, &role).await;
    assert_eq!(foreign_objects(&pool, &role).await, Vec::<String>::new());
    // The server can migrate (no-op), write, and change its schema.
    let report = run_migrations(&pool, Duration::from_secs(60))
        .await
        .unwrap();
    assert!(report.applied.is_empty());
    sqlx::raw_sql(
        "ALTER TABLE lp_ident ADD COLUMN note text; INSERT INTO lp_ident (m) VALUES ('ok');
         CREATE TABLE lp_new (id int); DROP TABLE lp_new; SELECT nextval('lp_free_seq');",
    )
    .execute(&pool)
    .await
    .unwrap();
    // ...but has no superuser powers.
    let err = sqlx::raw_sql("CREATE ROLE lp_should_fail")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("permission denied"), "{err}");
    pool.close().await;
    drop_role(&db, &role).await;
}
