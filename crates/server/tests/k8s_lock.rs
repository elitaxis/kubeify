//! The per-resource lock between Kubernetes deploy runs and the drift
//! reconciler (Phase 6 review): a held lock makes the reconciler skip the
//! resource, a deploy waits for a reconciler pass to finish, and a lost
//! holder (dropped without releasing) never leaves the resource locked.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use kubeify_db::testing::TestDatabase;
use kubeify_server::k8s::lock::ResourceLock;
use uuid::Uuid;

#[tokio::test]
async fn deploy_runs_and_the_reconciler_exclude_each_other() {
    let db = TestDatabase::migrated().await.unwrap();
    let resource = Uuid::now_v7();

    // A deploy run holds the lock: the reconciler's try fails.
    let held = ResourceLock::acquire(&db.pool, resource).await.unwrap();
    assert!(
        ResourceLock::try_acquire(&db.pool, resource)
            .await
            .unwrap()
            .is_none(),
        "the reconciler skips a resource whose deploy run holds the lock"
    );
    // Other resources are not affected.
    let other = ResourceLock::try_acquire(&db.pool, Uuid::now_v7())
        .await
        .unwrap()
        .expect("another resource is free");
    other.release().await;

    // A deploy waits for the holder (e.g. a reconciler pass) to finish.
    let pool = db.pool.clone();
    let waiter = tokio::spawn(async move { ResourceLock::acquire(&pool, resource).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "waits while the lock is held");
    held.release().await;
    let second = tokio::time::timeout(Duration::from_secs(10), waiter)
        .await
        .expect("acquired after the release")
        .unwrap()
        .unwrap();

    // A holder that is dropped (a panicking or cancelled task) closes its
    // connection, which releases the lock.
    drop(second);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(l) = ResourceLock::try_acquire(&db.pool, resource).await.unwrap() {
            l.release().await;
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a dropped holder left the lock taken"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
