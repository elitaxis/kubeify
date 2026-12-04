//! `servers::latest_metrics` (Phase 10: index lookups instead of a sort of a
//! day of samples).

// Integration tests are test code: panicking on failure is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::db;
use kubeify_db::servers::latest_metrics;
use uuid::Uuid;

#[tokio::test]
async fn latest_metrics_returns_each_servers_newest_recent_sample() {
    let db = db().await;
    let (a, b, stale, none) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    for (id, name) in [(a, "a"), (b, "b"), (stale, "stale"), (none, "none")] {
        sqlx::query("INSERT INTO servers (id, name, status) VALUES ($1, $2, 'online')")
            .bind(id)
            .bind(name)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    // (server, minutes ago, cpu)
    for (id, ago, cpu) in [
        (a, 1, 11.0_f32),
        (a, 5, 12.0),
        (a, 60, 13.0),
        (b, 30, 21.0),
        (b, 2, 22.0),
        (stale, 60 * 25, 31.0),
    ] {
        sqlx::query(
            "INSERT INTO server_metrics (server_id, at, cpu_percent, load_1, memory_total_bytes,
                 memory_available_bytes, disk_total_bytes, disk_available_bytes)
             VALUES ($1, now() - make_interval(mins => $2), $3, 0, 1, 1, 1, 1)",
        )
        .bind(id)
        .bind(ago)
        .bind(cpu)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let got = latest_metrics(&db.pool).await.unwrap();
    let by: std::collections::HashMap<Uuid, f32> = got
        .iter()
        .map(|m| (m.server_id.as_uuid(), m.cpu_percent))
        .collect();
    assert_eq!(by.len(), 2, "{by:?}");
    assert_eq!(by[&a], 11.0);
    assert_eq!(by[&b], 22.0);
    assert!(!by.contains_key(&stale) && !by.contains_key(&none));
}
