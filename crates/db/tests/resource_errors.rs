//! Postgres "insufficient resources" errors (SQLSTATE class 53) become a
//! clear `503 unavailable`, not a bare internal error (Phase 10 chaos test:
//! a full Postgres volume made every write a 500).

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::db;
use kubeify_core::ErrorCode;
use sqlx::{AssertSqlSafe, Connection, PgConnection};

#[tokio::test]
async fn too_many_connections_is_unavailable_with_a_reason() {
    let db = db().await;
    // A role that may never connect: Postgres answers 53300.
    let role = format!(
        "kload_nolimit_{}",
        &uuid::Uuid::now_v7().simple().to_string()[20..]
    );
    sqlx::query(AssertSqlSafe(format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'x' CONNECTION LIMIT 0"
    )))
    .execute(&db.pool)
    .await
    .unwrap();
    // postgres://<user>:<password>@<host>/<db> with the new role's login.
    let (scheme, rest) = db.url.split_once("://").unwrap();
    let (_, host) = rest.split_once('@').unwrap();
    let url = format!("{scheme}://{role}:x@{host}");
    let err = PgConnection::connect(&url).await.unwrap_err();
    sqlx::query(AssertSqlSafe(format!("DROP ROLE {role}")))
        .execute(&db.pool)
        .await
        .unwrap();
    let core = kubeify_core::Error::from(kubeify_db::DbError::from(err));
    assert_eq!(core.code(), ErrorCode::Unavailable, "{core:?}");
    assert!(
        core.public_message().contains("no free connections"),
        "{}",
        core.public_message()
    );
}
