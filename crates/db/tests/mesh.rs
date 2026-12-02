//! Mesh address bookkeeping.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use kubeify_core::ServerId;
use kubeify_db::DbError;
use kubeify_db::mesh::{addresses, assign_address, release_address};
use kubeify_db::testing::TestDatabase;

async fn server(db: &TestDatabase, name: &str) -> ServerId {
    let id = ServerId::generate();
    sqlx::query("INSERT INTO servers (id, name) VALUES ($1, $2)")
        .bind(id.as_uuid())
        .bind(name)
        .execute(&db.pool)
        .await
        .unwrap();
    id
}

/// An address another server still holds is refused (not silently kept
/// by its holder while the caller believes it got it); re-assigning a
/// server its own address and taking over a retired one work.
#[tokio::test]
async fn assigning_a_held_address_is_a_conflict() {
    common::init_tracing();
    let db = TestDatabase::migrated().await.unwrap();
    let (a, b) = (server(&db, "a").await, server(&db, "b").await);
    let mut conn = db.pool.acquire().await.unwrap();
    assign_address(&mut conn, "10.210.0.2", a).await.unwrap();
    assign_address(&mut conn, "10.210.0.2", a)
        .await
        .expect("idempotent for its holder");
    let err = assign_address(&mut conn, "10.210.0.2", b)
        .await
        .unwrap_err();
    assert!(matches!(err, DbError::Conflict(_)), "{err:?}");
    assert!(matches!(
        kubeify_core::Error::from(err),
        kubeify_core::Error::Conflict(_)
    ));
    let held: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT server_id FROM mesh_addresses WHERE address = '10.210.0.2'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(held, Some(a.as_uuid()), "still a's");

    // Retired: b may take it over.
    assert_eq!(
        release_address(&mut conn, a).await.unwrap().as_deref(),
        Some("10.210.0.2")
    );
    assign_address(&mut conn, "10.210.0.2", b).await.unwrap();
    assert_eq!(
        addresses(&db.pool).await.unwrap(),
        vec![("10.210.0.2".to_owned(), true)]
    );
}
