//! Evidence of names Kubeify does not manage (`cloudflare_name_evidence`):
//! every stored row must read back. A row that cannot be decoded fails
//! every read, and with it routing sync, certificate reconcile and the
//! evidence refresh (production, 1.4.0: a name whose first lookup failed).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use kubeify_db::cloudflare_dns::{evidence_failed, list_evidence, put_evidence};
use kubeify_db::migrate::{self, MigrationScope};
use kubeify_db::testing::TestDatabase;
use time::OffsetDateTime;

/// The migration that repairs rows stored with an infinite timestamp.
const REPAIR: i64 = 20_280_412_120_000;

#[tokio::test]
async fn a_name_whose_first_lookup_failed_reads_back_as_stale() {
    let db = TestDatabase::migrated().await.unwrap();
    let before = OffsetDateTime::now_utc() - time::Duration::seconds(5);

    put_evidence(
        &db.pool,
        "seen.example.com",
        true,
        &["104.16.0.1".to_owned()],
    )
    .await
    .unwrap();
    evidence_failed(&db.pool, "seen.example.com").await.unwrap();
    // Never observed: the first lookup fails.
    evidence_failed(&db.pool, "apex.example.com").await.unwrap();

    let all = list_evidence(&db.pool).await.unwrap();
    assert_eq!(all.len(), 2, "{all:?}");
    let apex = &all[0];
    assert_eq!(apex.hostname, "apex.example.com");
    assert!(!apex.proxied);
    assert!(apex.resolved.is_empty());
    assert_eq!(
        apex.checked_at,
        OffsetDateTime::UNIX_EPOCH,
        "never observed"
    );
    assert!(apex.failed_at.is_some_and(|f| f >= before));

    // A name observed before keeps its observation; only the failure is new.
    let seen = &all[1];
    assert_eq!(seen.hostname, "seen.example.com");
    assert!(seen.proxied);
    assert!(seen.checked_at >= before);
    assert!(seen.failed_at.is_some_and(|f| f >= seen.checked_at));
}

#[tokio::test]
async fn the_migration_repairs_infinite_timestamps_stored_by_the_previous_release() {
    let db = TestDatabase::start().await.unwrap();
    let t = Duration::from_secs(60);
    let mut before = migrate::migrator();
    before.migrations = before
        .migrations
        .iter()
        .filter(|m| m.version < REPAIR)
        .cloned()
        .collect::<Vec<_>>()
        .into();
    migrate::run_with(&db.pool, t, before).await.unwrap();

    // What 1.4.0 stored for a name whose first lookup failed.
    sqlx::query(
        "INSERT INTO cloudflare_name_evidence (hostname, proxied, checked_at, failed_at)
         VALUES ('apex.example.com', FALSE, '-infinity', now()),
                ('later.example.com', FALSE, 'infinity', '-infinity')",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    assert!(list_evidence(&db.pool).await.is_err(), "unreadable before");

    let report = migrate::run_with(
        &db.pool,
        t,
        migrate::restrict(migrate::migrator(), MigrationScope::Expand),
    )
    .await
    .unwrap();
    assert!(report.applied.contains(&REPAIR), "{:?}", report.applied);

    let all = list_evidence(&db.pool).await.unwrap();
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(
        all.iter()
            .all(|e| e.checked_at == OffsetDateTime::UNIX_EPOCH)
    );
    assert!(
        all[0]
            .failed_at
            .is_some_and(|f| f > OffsetDateTime::UNIX_EPOCH)
    );
    assert_eq!(all[1].failed_at, Some(OffsetDateTime::UNIX_EPOCH));

    // The previous release keeps running until the cutover and still
    // writes '-infinity' for a name it has not seen (its exact query).
    let since = OffsetDateTime::now_utc() - time::Duration::seconds(5);
    for host in ["new.example.com", "apex.example.com"] {
        sqlx::query(
            r"INSERT INTO cloudflare_name_evidence (hostname, proxied, checked_at, failed_at)
           VALUES ($1, FALSE, '-infinity', now())
           ON CONFLICT (hostname) DO UPDATE SET failed_at = now()",
        )
        .bind(host)
        .execute(&db.pool)
        .await
        .unwrap();
    }
    let all = list_evidence(&db.pool).await.unwrap();
    assert_eq!(all.len(), 3, "{all:?}");
    for host in ["new.example.com", "apex.example.com"] {
        let e = all.iter().find(|e| e.hostname == host).unwrap();
        assert_eq!(e.checked_at, OffsetDateTime::UNIX_EPOCH, "{e:?}");
        assert!(e.failed_at.is_some_and(|f| f >= since), "{e:?}");
    }
}
