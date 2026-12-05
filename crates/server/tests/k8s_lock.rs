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

/// Final council round 4 (Sol): volume claim locks between a CSI restore
/// recording its plan and the applies that render the claim. A held claim
/// makes the other side wait (and give up after its wait), other claims
/// and environments are free, a multi-claim request takes all or none,
/// and a dropped holder releases.
#[tokio::test]
async fn claim_locks_serialize_restore_plans_and_applies() {
    let db = TestDatabase::migrated().await.unwrap();
    let env = Uuid::now_v7();
    let short = Duration::from_millis(500);

    // An apply holds `web-data` (from its restore check through its apply).
    let apply = ResourceLock::claims(&db.pool, env, &["web-data", "web-cache"], short)
        .await
        .unwrap()
        .expect("free claims");
    // A restore of `web-data` gives up after its wait...
    assert!(
        ResourceLock::claims(&db.pool, env, &["web-data"], short)
            .await
            .unwrap()
            .is_none(),
        "held by the apply"
    );
    // ... other claims and environments are not affected.
    ResourceLock::claims(&db.pool, env, &["vol-assets"], short)
        .await
        .unwrap()
        .expect("another claim")
        .release()
        .await;
    ResourceLock::claims(&db.pool, Uuid::now_v7(), &["web-data"], short)
        .await
        .unwrap()
        .expect("another environment")
        .release()
        .await;
    // No claims: nothing to lock (no connection taken).
    ResourceLock::claims(&db.pool, env, &[], short)
        .await
        .unwrap()
        .expect("empty")
        .release()
        .await;

    // A restore waits for the apply and takes the claim once it is done.
    let pool = db.pool.clone();
    let restore = tokio::spawn(async move {
        ResourceLock::claims(&pool, env, &["web-data"], Duration::from_secs(30)).await
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!restore.is_finished(), "waits while the apply holds it");
    apply.release().await;
    let restore = tokio::time::timeout(Duration::from_secs(10), restore)
        .await
        .expect("taken after the release")
        .unwrap()
        .unwrap()
        .expect("taken");

    // All or none: an apply rendering `web-cache` and `web-data` waits for
    // the restore without holding `web-cache` meanwhile.
    assert!(
        ResourceLock::claims(&db.pool, env, &["web-cache", "web-data"], short)
            .await
            .unwrap()
            .is_none()
    );
    ResourceLock::claims(&db.pool, env, &["web-cache"], short)
        .await
        .unwrap()
        .expect("not left held by the failed request")
        .release()
        .await;

    // A dropped holder (a cancelled restore) closes its connection.
    drop(restore);
    ResourceLock::claims(&db.pool, env, &["web-data"], Duration::from_secs(10))
        .await
        .unwrap()
        .expect("released by the drop")
        .release()
        .await;
}
