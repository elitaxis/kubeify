//! Idle database load: a real server with the production intervals (only
//! ports, key and database set) and one connected in-process agent, left
//! alone; reports committed transactions per second on its database
//! (`pg_stat_database.xact_commit`). Ignored by default (it takes minutes):
//!
//! ```text
//! KUBEIFY_TEST_DATABASE_URL=postgres://... IDLE_SECS=120 \
//!   cargo test -p kubeify-server --test idle_load -- --ignored --nocapture
//! ```
//!
//! `SETTLE_SECS` (default 60) is how long it waits before measuring. Each
//! pooled connection prepares a statement the first time it runs it, and
//! Postgres commits a transaction per prepare, so the first minutes also
//! count statement-cache warm-up; a longer settle (e.g. 600) measures the
//! steady state.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use kubeify_agent::config::Paths;
use kubeify_agent::control::{self, Timing};
use kubeify_agent::mesh::NoMesh;
use kubeify_db::testing::TestDatabase;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use common::ports::free_port;
use common::{Api, expect};

async fn xact_commit(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measures idle load for minutes"]
async fn idle_transaction_rate() {
    let secs: u64 = std::env::var("IDLE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    let db = TestDatabase::migrated().await.unwrap();
    let (owner, _) = common::first_owner(&db).await;
    let (enroll, control_port) = (free_port(), free_port());
    let enroll = format!("127.0.0.1:{enroll}");
    let control_ep = format!("127.0.0.1:{control_port}");
    let s = Box::pin(common::start_with_key(
        &db,
        &common::master_key(),
        &[
            ("KUBEIFY_AGENT_ENROLL_LISTEN", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_LISTEN", control_ep.as_str()),
            ("KUBEIFY_AGENT_JOIN_ADDRESS", enroll.as_str()),
            ("KUBEIFY_AGENT_CONTROL_ENDPOINTS", control_ep.as_str()),
            // Production defaults instead of the test harness's fast ones.
            ("KUBEIFY_LEADER_RETRY_INTERVAL", "5s"),
            ("KUBEIFY_LEADER_CHECK_INTERVAL", "5s"),
            ("KUBEIFY_JOBS_MAINTENANCE_INTERVAL", "60s"),
        ],
    ))
    .await;
    let api = Api::new(&s, Some(&owner));
    let created = expect(
        &api.post("/api/v1/join-tokens", json!({"server_name": "idle-1"}))
            .await,
        201,
    );
    let token = created["secret"].as_str().unwrap().to_owned();
    let dir = tempfile::tempdir().unwrap();
    let p = Paths {
        config_dir: dir.path().join("etc"),
        state_dir: dir.path().join("var"),
    };
    let enrolled = kubeify_agent::enroll::enroll(&p, &token, None, &NoMesh, false)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    let agent = tokio::spawn(control::run(
        p.clone(),
        Arc::new(NoMesh),
        None,
        Timing {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(500),
            connect_timeout: Duration::from_secs(5),
            renew_check: Duration::from_secs(3600),
            suspended_backoff: Duration::from_millis(200),
        },
        stop.clone(),
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let v: Value = expect(
            &api.get(&format!("/api/v1/servers/{}", enrolled.server_id))
                .await,
            200,
        );
        if v["status"] == "online" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "agent never came online"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // Start-up work (first passes of every loop) settles.
    let settle: u64 = std::env::var("SETTLE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    tokio::time::sleep(Duration::from_secs(settle)).await;
    let before = xact_commit(&db.pool).await;
    tokio::time::sleep(Duration::from_secs(secs)).await;
    let after = xact_commit(&db.pool).await;
    // Both reads are transactions too.
    let n = after - before - 1;
    #[allow(clippy::cast_precision_loss)]
    let rate = n as f64 / secs as f64;
    println!("IDLE: {n} committed transactions in {secs} s = {rate:.2} tx/s (1 server + 1 agent)");
    let v: Value = expect(
        &api.get(&format!("/api/v1/servers/{}", enrolled.server_id))
            .await,
        200,
    );
    assert_eq!(v["status"], "online", "the agent stayed online");
    stop.cancel();
    let _ = agent.await;
    s.shutdown().await;
}
