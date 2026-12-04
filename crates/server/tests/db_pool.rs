//! Final council round 2: the instance's `LISTEN` connections (jobs,
//! agents, logs, channels, certificates, notifications, data keys) do not
//! take capacity from the main pool. Built on it, they kept 8 of a test
//! server's 10 connections for good, and requests and jobs timed out
//! waiting for one ("pool timed out while waiting for an open connection").

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use kubeify_db::testing::TestDatabase;

/// `LISTEN` sessions of this test's database.
async fn listening(db: &TestDatabase) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN%'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listeners_leave_the_pool_to_requests_and_jobs() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = common::start(&db, &[("KUBEIFY_DATABASE_MAX_CONNECTIONS", "3")]).await;
    // Every listener of the instance is up (more than the pool holds).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while listening(&db).await < 6 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the listeners did not connect: {}",
            listening(&db).await
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // All of the pool is still there for requests and jobs.
    let pool = &s.state().pool;
    let mut held = Vec::new();
    for i in 0..3 {
        let c = tokio::time::timeout(Duration::from_secs(5), pool.acquire())
            .await
            .unwrap_or_else(|_| panic!("connection {i} of 3: the pool is held by listeners"))
            .unwrap();
        held.push(c);
    }
    drop(held);
    // And the server answers.
    let r = reqwest::get(format!("http://{}/api/v1/health", s.local_addr()))
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
}
