//! The shared `LISTEN` connection (`kubeify_db::listen`) against a real
//! Postgres: fan-out, reconnect and lag signals, channel reference counts.

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{db, eventually};
use kubeify_db::listen::{APPLICATION_NAME, Listener, SUBSCRIBER_BUFFER};
use kubeify_db::pool::listener;
use sqlx::PgPool;

const T: Duration = Duration::from_secs(20);

/// This database's shared `LISTEN` backends.
async fn hub_backends(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity
         WHERE datname = current_database() AND application_name = $1",
    )
    .bind(APPLICATION_NAME)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn kill_hub(pool: &PgPool) {
    let killed: Vec<bool> = sqlx::query_scalar(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = current_database() AND application_name = $1",
    )
    .bind(APPLICATION_NAME)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(killed, [true], "expected exactly one hub connection");
}

async fn notify(pool: &PgPool, channel: &str, payload: &str) {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(channel)
        .bind(payload)
        .execute(pool)
        .await
        .unwrap();
}

/// The next notification as `(channel, payload)`; `None` for a resync.
async fn next(l: &mut Listener) -> Option<(String, String)> {
    tokio::time::timeout(T, l.try_recv())
        .await
        .expect("nothing received")
        .unwrap()
        .map(|n| (n.channel().to_owned(), n.payload().to_owned()))
}

fn note(c: &str, p: &str) -> Option<(String, String)> {
    Some((c.to_owned(), p.to_owned()))
}

/// Nothing arrives within a short while.
async fn quiet(l: &mut Listener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(300), l.try_recv())
            .await
            .is_err(),
        "unexpected delivery"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_connection_fans_out_to_every_subscriber() {
    let db = db().await;
    let mut a = listener(&db.pool).await.unwrap();
    let mut b = listener(&db.pool).await.unwrap();
    let mut c = listener(&db.pool).await.unwrap();
    a.listen_all(["fan_jobs", "fan_agents"]).await.unwrap();
    b.listen("fan_jobs").await.unwrap();
    c.listen("fan_logs").await.unwrap();
    assert_eq!(hub_backends(&db.pool).await, 1, "one LISTEN connection");

    notify(&db.pool, "fan_jobs", "1").await;
    notify(&db.pool, "fan_agents", "2").await;
    notify(&db.pool, "fan_logs", "3").await;
    assert_eq!(next(&mut a).await, note("fan_jobs", "1"));
    assert_eq!(next(&mut a).await, note("fan_agents", "2"));
    assert_eq!(next(&mut b).await, note("fan_jobs", "1"));
    assert_eq!(next(&mut c).await, note("fan_logs", "3"));
    quiet(&mut b).await;
    quiet(&mut c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnect_tells_every_subscriber_to_catch_up() {
    let db = db().await;
    let mut a = listener(&db.pool).await.unwrap();
    let mut b = listener(&db.pool).await.unwrap();
    a.listen("re_a").await.unwrap();
    b.listen("re_b").await.unwrap();

    kill_hub(&db.pool).await;
    // Both learn that notifications may have been missed, once the
    // connection listens again.
    assert_eq!(next(&mut a).await, None);
    assert_eq!(next(&mut b).await, None);
    notify(&db.pool, "re_a", "after").await;
    notify(&db.pool, "re_b", "after").await;
    assert_eq!(next(&mut a).await, note("re_a", "after"));
    assert_eq!(next(&mut b).await, note("re_b", "after"));
    assert_eq!(hub_backends(&db.pool).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lagging_subscriber_gets_a_resync_and_does_not_block_others() {
    let db = db().await;
    let mut slow = listener(&db.pool).await.unwrap();
    let mut fast = listener(&db.pool).await.unwrap();
    slow.listen("lag").await.unwrap();
    fast.listen("lag").await.unwrap();

    // `slow` never reads; `fast` keeps up batch by batch.
    let total = SUBSCRIBER_BUFFER * 2;
    let batch = 200;
    let mut sent = 0;
    while sent < total {
        let n = batch.min(total - sent);
        sqlx::query("SELECT pg_notify('lag', g::text) FROM generate_series($1::int, $2::int) g")
            .bind(i32::try_from(sent).unwrap())
            .bind(i32::try_from(sent + n - 1).unwrap())
            .execute(&db.pool)
            .await
            .unwrap();
        for i in sent..sent + n {
            assert_eq!(next(&mut fast).await, note("lag", &i.to_string()));
        }
        sent += n;
    }

    // `slow` learns first that it missed some, then gets what its buffer
    // held.
    assert_eq!(next(&mut slow).await, None, "lag is reported");
    for i in 0..SUBSCRIBER_BUFFER {
        assert_eq!(next(&mut slow).await, note("lag", &i.to_string()));
    }
    quiet(&mut slow).await;
    // And it keeps receiving afterwards.
    notify(&db.pool, "lag", "later").await;
    assert_eq!(next(&mut slow).await, note("lag", "later"));
    assert_eq!(next(&mut fast).await, note("lag", "later"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channels_are_reference_counted() {
    let db = db().await;
    let mut a = listener(&db.pool).await.unwrap();
    let mut b = listener(&db.pool).await.unwrap();
    a.listen("cmd_123").await.unwrap();
    b.listen("cmd_123").await.unwrap();

    // One subscriber leaving keeps the channel for the other.
    a.unlisten("cmd_123").await.unwrap();
    notify(&db.pool, "cmd_123", "x").await;
    assert_eq!(next(&mut b).await, note("cmd_123", "x"));
    quiet(&mut a).await;

    // Another channel joins and leaves while b stays.
    a.listen("cmd_456").await.unwrap();
    notify(&db.pool, "cmd_456", "y").await;
    assert_eq!(next(&mut a).await, note("cmd_456", "y"));
    drop(a);
    notify(&db.pool, "cmd_123", "z").await;
    assert_eq!(next(&mut b).await, note("cmd_123", "z"));

    // The last subscriber gone, the connection closes ...
    drop(b);
    eventually(T, "the idle LISTEN connection to close", || async {
        (hub_backends(&db.pool).await == 0).then_some(())
    })
    .await;
    // ... and the next one opens it again.
    let mut c = listener(&db.pool).await.unwrap();
    c.listen("cmd_123").await.unwrap();
    assert_eq!(hub_backends(&db.pool).await, 1);
    notify(&db.pool, "cmd_123", "again").await;
    assert_eq!(next(&mut c).await, note("cmd_123", "again"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_reconnect_ends_the_subscription_until_it_listens_again() {
    let db = db().await;
    let role = format!("listen_{}", uuid::Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {role} LOGIN PASSWORD 'pw'"
    )))
    .execute(&db.pool)
    .await
    .unwrap();
    let opts = (*db.pool.connect_options())
        .clone()
        .username(&role)
        .password("pw");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(1))
        .connect_lazy_with(opts);
    let mut l = listener(&pool).await.unwrap();
    l.listen("outage").await.unwrap();

    // Outage: no new connections, the existing one killed.
    sqlx::query(sqlx::AssertSqlSafe(format!("ALTER ROLE {role} NOLOGIN")))
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1")
        .bind(&role)
        .execute(&db.pool)
        .await
        .unwrap();
    let r = tokio::time::timeout(T, l.try_recv()).await.unwrap();
    assert!(r.is_err(), "{r:?}");
    // Still down: trying again fails too.
    assert!(
        tokio::time::timeout(T, l.try_recv())
            .await
            .unwrap()
            .is_err()
    );

    sqlx::query(sqlx::AssertSqlSafe(format!("ALTER ROLE {role} LOGIN")))
        .execute(&db.pool)
        .await
        .unwrap();
    // Back: the listener re-subscribes and reports a resync.
    assert_eq!(next(&mut l).await, None);
    notify(&db.pool, "outage", "back").await;
    assert_eq!(next(&mut l).await, note("outage", "back"));
    drop(l);
    pool.close().await;
}
