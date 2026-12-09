//! Final council round 2: the instance's `LISTEN` subscribers (jobs,
//! agents, logs, channels, certificates, notifications, data keys) do not
//! take capacity from the main pool. Built on it, they kept 8 of a test
//! server's 10 connections for good, and requests and jobs timed out
//! waiting for one ("pool timed out while waiting for an open connection").
//! They now share one `LISTEN` connection outside the pool
//! (`kubeify_db::listen`), and the leader roles one session.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use kubeify_db::testing::TestDatabase;

/// Backends of this test's database with `application_name`.
async fn backends(db: &TestDatabase, application_name: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity
         WHERE datname = current_database() AND application_name LIKE $1",
    )
    .bind(application_name)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listeners_leave_the_pool_to_requests_and_jobs() {
    let db = TestDatabase::migrated().await.unwrap();
    let s = common::start(&db, &[("KUBEIFY_DATABASE_MAX_CONNECTIONS", "3")]).await;
    // The listeners and leader roles are up: one shared connection each.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while backends(&db, kubeify_db::listen::APPLICATION_NAME).await < 1
        || backends(&db, "kubeify-leader:%").await < 1
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the listeners or leader roles did not connect"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Give every listener and role time to subscribe or campaign.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        backends(&db, kubeify_db::listen::APPLICATION_NAME).await,
        1,
        "one LISTEN connection per instance"
    );
    assert_eq!(
        backends(&db, "kubeify-leader:%").await,
        1,
        "one leader session per instance"
    );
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
