//! Embedded schema migrations.
//!
//! Migrations live in `crates/db/migrations/` and are compiled into the
//! binary. [`run_migrations`] serializes concurrent callers (several
//! `kubeify-server` instances starting at once) with a Postgres advisory lock
//! held on a dedicated connection, so exactly one instance applies pending
//! migrations and the others wait, then find nothing to do.
//!
//! Applied migrations that this binary does not know (because a *newer*
//! version already migrated the database during a rolling update) are
//! tolerated: under the expand/contract rules in `docs/migrations.md`, old
//! binaries keep working against the expanded schema.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use sqlx::migrate::Migrator;
use sqlx::{Connection, PgConnection, PgPool};

use crate::{DbError, LockKey};

/// How often a waiting instance re-checks the migration lock.
const LOCK_POLL: Duration = Duration::from_millis(200);

/// The embedded migrator, configured for Kubeify: our own lock (so it can
/// time out) and tolerance for migrations newer than this binary.
#[must_use]
pub fn migrator() -> Migrator {
    let mut m = sqlx::migrate!("./migrations");
    m.set_locking(false);
    m.set_ignore_missing(true);
    m
}

/// Result of a migration run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Versions applied by this call (empty if the schema was up to date).
    pub applied: Vec<i64>,
}

/// Applies all pending migrations, waiting up to `lock_timeout` for other
/// instances that are migrating concurrently.
pub async fn run_migrations(
    pool: &PgPool,
    lock_timeout: Duration,
) -> Result<MigrationReport, DbError> {
    // A dedicated connection: the session-level lock dies with it, so it can
    // never leak back into the pool.
    let mut conn = PgConnection::connect_with(&pool.connect_options()).await?;
    let result = migrate_locked(&mut conn, lock_timeout).await;
    // Closing releases the advisory lock even if unlocking failed.
    if let Err(e) = conn.close().await {
        tracing::debug!(error = %e, "closing migration connection failed");
    }
    result
}

async fn migrate_locked(
    conn: &mut PgConnection,
    lock_timeout: Duration,
) -> Result<MigrationReport, DbError> {
    let key = LockKey::MIGRATIONS;
    let deadline = Instant::now() + lock_timeout;
    let mut logged = false;
    loop {
        let got: bool = sqlx::query_scalar!(
            r#"SELECT pg_try_advisory_lock($1, $2) AS "locked!""#,
            key.namespace,
            key.id
        )
        .fetch_one(&mut *conn)
        .await?;
        if got {
            break;
        }
        if Instant::now() >= deadline {
            return Err(DbError::MigrationLockTimeout(lock_timeout));
        }
        if !logged {
            tracing::info!("another instance is migrating the database; waiting");
            logged = true;
        }
        tokio::time::sleep(LOCK_POLL).await;
    }

    let migrator = migrator();
    let before = applied_versions(conn).await?;
    // `run_direct` instead of `run`: `run(&mut PgConnection)` hits a
    // higher-ranked `Acquire` lifetime bug that makes the future unusable in
    // `tokio::spawn` (sqlx documents `run_direct` as the workaround).
    let outcome = migrator.run_direct(None, conn, false).await;
    let after = applied_versions(conn).await;
    let _unlocked = sqlx::query_scalar!(
        r#"SELECT pg_advisory_unlock($1, $2) AS "unlocked!""#,
        key.namespace,
        key.id
    )
    .fetch_one(&mut *conn)
    .await;
    outcome?;

    let mut applied: Vec<i64> = after?.difference(&before).copied().collect();
    applied.sort_unstable();
    if applied.is_empty() {
        tracing::debug!("database schema is up to date");
    } else {
        tracing::info!(?applied, "applied database migrations");
    }
    Ok(MigrationReport { applied })
}

async fn applied_versions(conn: &mut PgConnection) -> Result<HashSet<i64>, DbError> {
    // The bookkeeping table does not exist before the first run, so this
    // can't be a compile-time checked query.
    let exists: Option<String> = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations')::text")
        .fetch_one(&mut *conn)
        .await?;
    if exists.is_none() {
        return Ok(HashSet::new());
    }
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(&mut *conn)
            .await?;
    Ok(versions.into_iter().collect())
}
