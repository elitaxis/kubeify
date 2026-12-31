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
//!
//! **Phases** (Phase 8): a migration whose leading comment block has
//! `-- kubeify:phase=contract` is a *contract* migration; everything else
//! is *expand*. [`MigrationScope::Expand`] applies only expand migrations —
//! what a starting instance and the self-updater's "expand" step run while
//! instances of the previous release keep serving. Contract migrations run
//! only with [`MigrationScope::All`]: from the self-updater once every
//! control-plane instance runs the new release, `kubeify-server migrate
//! --phase contract`, or on a fresh database (nothing to stay compatible
//! with). See [`startup_scope`].

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};

use kubeify_release::manifest::{MigrationPhase, migration_phase};
use sqlx::migrate::{Migration, Migrator};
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

/// Which migrations a run applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationScope {
    /// Only expand migrations (backward compatible with the previous
    /// release).
    Expand,
    /// Everything pending, contract migrations included, in version order.
    All,
}

/// The phase of an embedded migration. A marker that does not parse counts
/// as contract, so it never runs while old instances serve (the test in
/// this module rejects such files anyway).
#[must_use]
pub fn phase_of(m: &Migration) -> MigrationPhase {
    migration_phase(m.sql.as_str()).unwrap_or(MigrationPhase::Contract)
}

/// The embedded migrator restricted to `scope`.
#[must_use]
pub fn migrator_for(scope: MigrationScope) -> Migrator {
    restrict(migrator(), scope)
}

/// `m` restricted to `scope` (contract migrations dropped for
/// [`MigrationScope::Expand`]).
#[must_use]
pub fn restrict(mut m: Migrator, scope: MigrationScope) -> Migrator {
    if scope == MigrationScope::Expand {
        let expand: Vec<Migration> = m
            .iter()
            .filter(|x| phase_of(x) == MigrationPhase::Expand)
            .cloned()
            .collect();
        m.migrations = Cow::Owned(expand);
    }
    m
}

/// An embedded migration that is not applied yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMigration {
    /// Version.
    pub version: i64,
    /// Description.
    pub description: String,
    /// Phase.
    pub phase: MigrationPhase,
}

/// Versions recorded as successfully applied (empty before the first run).
pub async fn applied(pool: &PgPool) -> Result<BTreeSet<i64>, DbError> {
    let mut conn = pool.acquire().await?;
    Ok(applied_versions(&mut conn).await?.into_iter().collect())
}

/// Embedded migrations not applied yet, in version order.
pub async fn pending(pool: &PgPool) -> Result<Vec<PendingMigration>, DbError> {
    let done = applied(pool).await?;
    Ok(migrator()
        .iter()
        .filter(|m| !done.contains(&m.version))
        .map(|m| PendingMigration {
            version: m.version,
            description: m.description.to_string(),
            phase: phase_of(m),
        })
        .collect())
}

/// What a starting instance applies: expand migrations only, unless the
/// database has never been migrated (a fresh install has no previous
/// release to stay compatible with, so it gets the complete schema).
pub async fn startup_scope(pool: &PgPool) -> Result<MigrationScope, DbError> {
    Ok(if applied(pool).await?.is_empty() {
        MigrationScope::All
    } else {
        MigrationScope::Expand
    })
}

/// Result of a migration run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Versions applied by this call (empty if the schema was up to date).
    pub applied: Vec<i64>,
}

/// Applies all pending migrations (both phases), waiting up to
/// `lock_timeout` for other instances that are migrating concurrently.
pub async fn run_migrations(
    pool: &PgPool,
    lock_timeout: Duration,
) -> Result<MigrationReport, DbError> {
    run_migrations_scoped(pool, lock_timeout, MigrationScope::All).await
}

/// Applies the pending migrations of `scope` under the migration lock.
pub async fn run_migrations_scoped(
    pool: &PgPool,
    lock_timeout: Duration,
    scope: MigrationScope,
) -> Result<MigrationReport, DbError> {
    // A dedicated connection: the session-level lock dies with it, so it can
    // never leak back into the pool.
    run_with(pool, lock_timeout, migrator_for(scope)).await
}

/// Applies `migrator`'s pending migrations under the migration lock (the
/// embedded set normally; tests use synthetic ones).
pub async fn run_with(
    pool: &PgPool,
    lock_timeout: Duration,
    migrator: Migrator,
) -> Result<MigrationReport, DbError> {
    let mut conn = PgConnection::connect_with(&pool.connect_options()).await?;
    let result = migrate_locked(&mut conn, lock_timeout, migrator).await;
    // Closing releases the advisory lock even if unlocking failed.
    if let Err(e) = conn.close().await {
        tracing::debug!(error = %e, "closing migration connection failed");
    }
    result
}

async fn migrate_locked(
    conn: &mut PgConnection,
    lock_timeout: Duration,
    migrator: Migrator,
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

    let before = applied_versions(conn).await?;
    // `run_direct` instead of `run`: `run(&mut PgConnection)` hits a
    // higher-ranked `Acquire` lifetime bug that makes the future unusable in
    // `tokio::spawn` (sqlx documents `run_direct` as the workaround).
    let retry_until = Instant::now() + LOCK_CONFLICT_RETRY;
    let mut pause = Duration::from_secs(1);
    let outcome = loop {
        let outcome = migrator.run_direct(None, conn, false).await;
        match &outcome {
            Err(e) if Instant::now() < retry_until && gave_up_on_a_lock(e, &migrator) => {
                tracing::warn!(
                    error = %e,
                    "a migration gave up waiting for a table lock (an open transaction holds \
                     it); trying again"
                );
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(10));
            }
            _ => break outcome,
        }
    };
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

/// How long [`run_with`] keeps trying a migration again that gave up on a
/// table lock (Sol R5): a migration that takes a strong lock on a hot table
/// sets a short `lock_timeout` (docs/migrations.md, "Locks during an
/// upgrade"), so it never queues ordinary traffic behind an open
/// transaction for long. Its transaction rolled back (nothing recorded),
/// so running it again is safe.
pub const LOCK_CONFLICT_RETRY: Duration = Duration::from_secs(120);

/// Whether `e` is a transactional migration that hit its `lock_timeout`
/// (`lock_not_available`).
fn gave_up_on_a_lock(e: &sqlx::migrate::MigrateError, migrator: &Migrator) -> bool {
    let sqlx::migrate::MigrateError::ExecuteMigration(sqlx::Error::Database(db), version) = e
    else {
        return false;
    };
    db.code().as_deref() == Some("55P03")
        && migrator.iter().any(|m| m.version == *version && !m.no_tx)
}

/// The index a `-- no-transaction` migration builds with `CREATE [UNIQUE]
/// INDEX CONCURRENTLY IF NOT EXISTS <name>`, if that is what it does.
#[must_use]
pub fn concurrent_index(sql: &str) -> Option<String> {
    let code = sql
        .lines()
        .map(|l| l.split("--").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let rest = [
        "create index concurrently if not exists ",
        "create unique index concurrently if not exists ",
    ]
    .iter()
    .find_map(|p| code.find(p).map(|i| &code[i + p.len()..]))?;
    let name = rest.split_whitespace().next()?.trim_matches('"');
    (!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .then(|| name.to_owned())
}

/// How long [`repair_concurrent_indexes`] waits for a lock (a `DROP INDEX
/// CONCURRENTLY` or `CREATE INDEX CONCURRENTLY` waiting for transactions
/// that started before it) before it gives up until the next start.
pub const INDEX_REPAIR_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one rebuild may run.
pub const INDEX_REPAIR_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// What [`repair_concurrent_indexes`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexRepair {
    /// Another instance holds the repair lock: nothing checked.
    pub skipped: bool,
    /// Indexes built again.
    pub rebuilt: Vec<String>,
    /// Indexes that could not be built (logged with the reason).
    pub failed: Vec<String>,
}

/// Builds again the indexes of applied concurrent-index migrations that
/// are invalid or missing (Sol R3 F4, R4 L4): an interrupted `CREATE INDEX
/// CONCURRENTLY` leaves an invalid index behind that `IF NOT EXISTS` then
/// skips, also when sqlx already recorded the migration as applied; an
/// index dropped by hand, or whose rebuild failed after the drop, is
/// missing. An index a later migration drops on purpose is left alone.
///
/// Runs after startup, outside the migration lock, on its own connection
/// (so it never holds up another instance's migrations): at most one
/// instance at a time (a non-blocking advisory lock; the others skip), each
/// statement bounded by `lock_timeout` / `statement_timeout`. A failure is
/// logged with the manual recovery (`docs/migrations.md`) and returned;
/// queries work without the index, only slower, and the next start tries
/// again.
///
/// # Errors
///
/// Connecting or taking the lock failed.
pub async fn repair_concurrent_indexes(
    pool: &PgPool,
    lock_timeout: Duration,
    statement_timeout: Duration,
) -> Result<IndexRepair, DbError> {
    let mut conn = PgConnection::connect_with(&pool.connect_options()).await?;
    let result = repair_on(&mut conn, lock_timeout, statement_timeout).await;
    // Closing releases the advisory lock.
    if let Err(e) = conn.close().await {
        tracing::debug!(error = %e, "closing index repair connection failed");
    }
    result
}

async fn repair_on(
    conn: &mut PgConnection,
    lock_timeout: Duration,
    statement_timeout: Duration,
) -> Result<IndexRepair, DbError> {
    let key = LockKey::INDEX_REPAIR;
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .fetch_one(&mut *conn)
        .await?;
    if !got {
        tracing::debug!("another instance is checking the concurrent indexes");
        return Ok(IndexRepair {
            skipped: true,
            ..IndexRepair::default()
        });
    }
    // Plain integers (milliseconds): no injection.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET lock_timeout = {}; SET statement_timeout = {}",
        lock_timeout.as_millis().max(1),
        statement_timeout.as_millis().max(1)
    )))
    .execute(&mut *conn)
    .await?;
    let applied = applied_versions(conn).await?;
    let migrator = migrator();
    // A newer release migrated the database: one of its migrations may drop
    // an index on purpose that this binary does not know about, so only
    // invalid indexes are rebuilt then, not missing ones.
    let known: HashSet<i64> = migrator.iter().map(|m| m.version).collect();
    let newer = applied.iter().any(|v| !known.contains(v));
    let mut out = IndexRepair::default();
    for m in migrator
        .iter()
        .filter(|m| m.no_tx && applied.contains(&m.version))
    {
        let Some(index) = concurrent_index(m.sql.as_str()) else {
            continue;
        };
        if dropped_later(&migrator, m.version, &index) {
            continue;
        }
        let valid: Result<Option<bool>, _> = sqlx::query_scalar(
            "SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
             WHERE c.relname = $1 AND c.relnamespace = current_schema()::regnamespace",
        )
        .bind(&index)
        .fetch_optional(&mut *conn)
        .await;
        let what = match valid {
            Ok(Some(true)) => continue,
            Ok(Some(false)) => {
                "an interrupted concurrent build left this index invalid; building it again"
            }
            Ok(None) if newer => continue,
            Ok(None) => "this index is missing; building it again",
            Err(e) => {
                tracing::warn!(index, error = %e, "cannot check whether an index is valid");
                continue;
            }
        };
        tracing::warn!(index, migration = m.version, "{what}");
        let rebuilt = async {
            // `index` is letters, digits and underscores only.
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "DROP INDEX CONCURRENTLY IF EXISTS \"{index}\""
            )))
            .execute(&mut *conn)
            .await?;
            sqlx::raw_sql(m.sql.clone()).execute(&mut *conn).await
        }
        .await;
        match rebuilt {
            Ok(_) => {
                tracing::info!(index, "index built again");
                out.rebuilt.push(index);
            }
            Err(e) => {
                tracing::error!(
                    index,
                    migration = m.version,
                    error = %e,
                    "cannot build the index again; queries that need it are slow until it is (the next start tries again; see docs/migrations.md, \"Interrupted concurrent index builds\")"
                );
                out.failed.push(index);
            }
        }
    }
    let _unlocked: Result<bool, _> = sqlx::query_scalar("SELECT pg_advisory_unlock($1, $2)")
        .bind(key.namespace)
        .bind(key.id)
        .fetch_one(&mut *conn)
        .await;
    Ok(out)
}

/// Whether a migration after `version` drops `index` (then its absence is
/// intended).
fn dropped_later(migrator: &Migrator, version: i64, index: &str) -> bool {
    migrator.iter().filter(|m| m.version > version).any(|m| {
        let code = m
            .sql
            .as_str()
            .lines()
            .map(|l| l.split("--").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
            .replace('"', "");
        code.split(';').any(|stmt| {
            let words: Vec<&str> = stmt.split_whitespace().collect();
            words.starts_with(&["drop", "index"]) && words.contains(&index)
        })
    })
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use kubeify_release::manifest::{MigrationPhase, migration_phase};

    /// Unmarked (expand) migrations after this one must stay compatible
    /// with the previous release (`docs/migrations.md`, "Forbidden in a
    /// single release"): everything destructive needs the contract marker.
    const PHASE_RULE_SINCE: &str = "20270120120000";

    /// One SQL statement: its code (comments removed, string and
    /// dollar-quoted bodies blanked, whitespace collapsed, lower case) and
    /// the reason of a `-- kubeify:expand-safe: <reason>` comment in it.
    #[derive(Debug, Clone, Default)]
    struct Stmt {
        code: String,
        allow: Option<String>,
    }

    const ALLOW: &str = "kubeify:expand-safe:";

    /// Splits `sql` into statements, respecting quotes, dollar quoting,
    /// line and block comments.
    fn statements(sql: &str) -> Vec<Stmt> {
        let c: Vec<char> = sql.chars().collect();
        let mut out = Vec::new();
        let mut cur = Stmt::default();
        let mut i = 0;
        let flush = |cur: &mut Stmt, out: &mut Vec<Stmt>| {
            let code = cur
                .code
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            if !code.is_empty() {
                out.push(Stmt {
                    code,
                    allow: cur.allow.take(),
                });
            }
            *cur = Stmt::default();
        };
        while i < c.len() {
            let ch = c[i];
            let next = c.get(i + 1).copied();
            if ch == '-' && next == Some('-') {
                let end = c[i..]
                    .iter()
                    .position(|x| *x == '\n')
                    .map_or(c.len(), |p| i + p);
                let comment: String = c[i + 2..end].iter().collect();
                if let Some(r) = comment.trim().strip_prefix(ALLOW) {
                    cur.allow = Some(r.trim().to_owned());
                }
                cur.code.push(' ');
                i = end;
            } else if ch == '/' && next == Some('*') {
                let rest: String = c[i + 2..].iter().collect();
                let len = rest.find("*/").map_or(c.len() - i, |p| p + 4);
                cur.code.push(' ');
                i += len;
            } else if ch == '\'' {
                // '...' with '' escapes.
                let mut j = i + 1;
                while j < c.len() {
                    if c[j] == '\'' {
                        if c.get(j + 1) == Some(&'\'') {
                            j += 2;
                            continue;
                        }
                        break;
                    }
                    j += 1;
                }
                cur.code.push_str("''");
                i = j + 1;
            } else if ch == '$' {
                // $tag$ ... $tag$
                let tag_end = c[i + 1..]
                    .iter()
                    .position(|x| !(x.is_alphanumeric() || *x == '_'))
                    .map(|p| i + 1 + p);
                match tag_end {
                    Some(t) if c[t] == '$' => {
                        let tag: String = c[i..=t].iter().collect();
                        let rest: String = c[t + 1..].iter().collect();
                        let len = rest.find(&tag).map_or(rest.len(), |p| p + tag.len());
                        cur.code.push_str(" $$ ");
                        i = t + 1 + rest[..len].chars().count();
                    }
                    _ => {
                        cur.code.push(ch);
                        i += 1;
                    }
                }
            } else if ch == ';' {
                flush(&mut cur, &mut out);
                i += 1;
            } else {
                cur.code.push(ch);
                i += 1;
            }
        }
        flush(&mut cur, &mut out);
        out
    }

    /// Splits an `ALTER TABLE` action list at top-level commas.
    fn actions(list: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut depth = 0_i32;
        let mut cur = String::new();
        for ch in list.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(cur.trim().to_owned());
                    cur.clear();
                    continue;
                }
                _ => {}
            }
            cur.push(ch);
        }
        if !cur.trim().is_empty() {
            out.push(cur.trim().to_owned());
        }
        out
    }

    fn strip_name(s: &str) -> String {
        s.trim_matches('"')
            .rsplit('.')
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .to_owned()
    }

    /// The table an `ALTER TABLE [IF EXISTS] [ONLY] t ...` statement names
    /// and its action list.
    fn alter_table(code: &str) -> Option<(String, String)> {
        let rest = code.strip_prefix("alter table ")?;
        let rest = rest.strip_prefix("if exists ").unwrap_or(rest);
        let rest = rest.strip_prefix("only ").unwrap_or(rest);
        let (name, actions) = rest.split_once(' ')?;
        Some((strip_name(name), actions.to_owned()))
    }

    /// Why an expand migration statement is not safe for the previous
    /// release still running against the database (empty: it is), each
    /// with the offending part: the statement itself, or one action of an
    /// `ALTER TABLE` (a reviewed exception covers exactly that part).
    /// `created`: tables this migration creates (anything on them is new).
    fn unsafe_reasons(code: &str, created: &BTreeSet<String>) -> Vec<(&'static str, String)> {
        let whole = |why: &'static str| vec![(why, code.to_owned())];
        let starts = |p: &str| code.starts_with(p);
        if starts("drop table")
            || starts("drop type")
            || starts("drop view")
            || starts("drop materialized view")
            || starts("drop schema")
            || starts("drop sequence")
            || starts("truncate")
        {
            return whole("drops or empties an object the previous release uses");
        }
        if starts("drop index") {
            return whole(
                "drops an index the previous release may rely on (a unique index behind its \
                 ON CONFLICT)",
            );
        }
        if starts("drop policy") || starts("alter policy") {
            return whole("changes row security the previous release relies on");
        }
        if starts("drop function") || starts("drop procedure") || starts("drop trigger") {
            return whole("drops a function or trigger the previous release relies on");
        }
        if starts("create or replace function")
            || starts("create or replace procedure")
            || starts("create or replace view")
            || starts("create or replace trigger")
        {
            return whole(
                "replaces a function, view or trigger the previous release may use (create a \
                 new one under a new name instead)",
            );
        }
        if starts("do ") || code == "do" {
            return whole("a DO block can change anything; review it and mark it");
        }
        if starts("update ") || starts("delete ") {
            return whole("rewrites data the previous release reads");
        }
        unsafe_alter(code, created)
    }

    fn unsafe_alter(code: &str, created: &BTreeSet<String>) -> Vec<(&'static str, String)> {
        if code.starts_with("create unique index") {
            let table = code
                .split_once(" on ")
                .map(|(_, r)| r.strip_prefix("only ").unwrap_or(r))
                .and_then(|r| r.split([' ', '(']).next())
                .map(strip_name)
                .unwrap_or_default();
            if !created.contains(&table) {
                return vec![(
                    "a unique index on an existing table can reject the previous release's writes",
                    code.to_owned(),
                )];
            }
            return Vec::new();
        }
        let Some((table, list)) = alter_table(code) else {
            return Vec::new();
        };
        if created.contains(&table) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for action in actions(&list) {
            let a = format!(" {action} ");
            let t = a.trim_start();
            let why = if a.contains(" drop column ")
                || a.contains(" rename ")
                || a.contains(" set not null")
                || a.contains(" type ")
                || a.contains(" drop constraint ")
            {
                Some("drops, renames or retypes something the previous release uses")
            } else if a.contains(" drop default") {
                Some("drops a default the previous release's inserts rely on")
            } else if t.starts_with("alter column ") && a.contains(" set default ") {
                Some("changes a default the previous release's inserts rely on")
            } else if t.starts_with("add constraint")
                || t.starts_with("add check")
                || t.starts_with("add unique")
                || t.starts_with("add primary key")
                || t.starts_with("add foreign key")
                || t.starts_with("add exclude")
            {
                Some(
                    "a new constraint on an existing table can reject the previous release's writes",
                )
            } else if t.starts_with("add ")
                && a.contains(" not null")
                && !a.contains(" is not null")
                && !a.contains(" default ")
                && !a.contains(" generated ")
            {
                Some("a NOT NULL column without a default breaks the previous release's inserts")
            } else if t.starts_with("enable row level security")
                || t.starts_with("force row level security")
            {
                Some("row security can hide rows from the previous release")
            } else {
                None
            };
            if let Some(why) = why {
                out.push((why, action.trim().to_owned()));
            }
        }
        out
    }

    /// Statements an expand migration must not contain without the contract
    /// marker or a `-- kubeify:expand-safe: <reason>` comment (reason
    /// required).
    fn destructive_statements(sql: &str) -> Vec<String> {
        destructive_parts(sql)
            .into_iter()
            .map(|(_, msg)| msg)
            .collect()
    }

    /// [`destructive_statements`] with the offending part of each (what a
    /// [`REVIEWED`] entry must match exactly at its start).
    fn destructive_parts(sql: &str) -> Vec<(String, String)> {
        let stmts = statements(sql);
        let created: BTreeSet<String> = stmts
            .iter()
            .filter_map(|s| {
                let r = s.code.strip_prefix("create table ")?;
                let r = r.strip_prefix("if not exists ").unwrap_or(r);
                r.split([' ', '(']).next().map(strip_name)
            })
            .collect();
        let mut out = Vec::new();
        for s in &stmts {
            for (why, part) in unsafe_reasons(&s.code, &created) {
                match &s.allow {
                    Some(r) if r.len() >= 10 => {}
                    Some(_) => out.push((
                        part,
                        format!("{} ({why}; the expand-safe comment needs a reason)", s.code),
                    )),
                    None => out.push((part, format!("{} ({why})", s.code))),
                }
            }
        }
        out
    }

    /// Statements of migrations written before the stricter rules that
    /// were reviewed as safe for the previous release: `(file, start of
    /// the offending part, why)`. The entry covers only an offending part
    /// (one statement, or one `ALTER TABLE` action) that *starts* with it —
    /// another destructive action in the same statement or file is still
    /// reported. Listed here instead of an expand-safe comment in the file
    /// so applied migrations keep their checksums; new migrations use the
    /// comment.
    const REVIEWED: &[(&str, &str, &str)] = &[
        (
            "20270130090000_kubernetes_backups.sql",
            "add constraint backup_policies_snapshot_volume_check",
            "checks the `method` column added in the same statement with default 'archive', \
             which every row of the previous release satisfies",
        ),
        (
            "20270130090000_kubernetes_backups.sql",
            "add constraint backups_snapshot_volume_check",
            "same: `method` is new with default 'archive', so the previous release's inserts \
             always pass",
        ),
        (
            "20280503120000_tailscale_domains.sql",
            "update resources r set torn_down_at = now()",
            "writes only `torn_down_at`, added in the same migration: the previous release \
             does not read it",
        ),
    ];

    /// Whether `part` of `file` is a reviewed exception.
    fn reviewed(file: &str, part: &str) -> bool {
        REVIEWED
            .iter()
            .any(|(f, start, _)| *f == file && part.starts_with(start))
    }

    #[test]
    fn every_migration_has_a_valid_phase_and_expand_ones_are_backward_compatible() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut contract = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let sql = std::fs::read_to_string(&path).unwrap();
            let phase = migration_phase(&sql)
                .unwrap_or_else(|e| panic!("{name}: invalid phase marker: {e}"));
            if phase == MigrationPhase::Contract {
                contract += 1;
                continue;
            }
            let version = name.split('_').next().unwrap_or_default();
            if version < PHASE_RULE_SINCE {
                continue;
            }
            let bad: Vec<String> = destructive_parts(&sql)
                .into_iter()
                .filter(|(part, _)| !reviewed(&name, part))
                .map(|(_, msg)| msg)
                .collect();
            assert!(
                bad.is_empty(),
                "{name}: an expand migration must stay usable by the previous release; move \
                 these into a later migration marked `-- kubeify:phase=contract` \
                 (docs/migrations.md): {bad:?}"
            );
        }
        // The embedded migrator agrees with the files.
        let all = super::migrator();
        let expand = super::migrator_for(super::MigrationScope::Expand);
        assert_eq!(all.iter().count() - expand.iter().count(), contract);
        assert!(
            expand
                .iter()
                .all(|m| super::phase_of(m) == MigrationPhase::Expand)
        );
        // The rule itself.
        assert_eq!(
            destructive_statements("ALTER TABLE a DROP COLUMN b;").len(),
            1
        );
        assert_eq!(
            destructive_statements("ALTER TABLE a ALTER COLUMN b SET NOT NULL;").len(),
            1
        );
        assert_eq!(
            destructive_statements("ALTER TABLE a RENAME COLUMN b TO c;").len(),
            1
        );
        assert_eq!(
            destructive_statements("ALTER TABLE a ALTER COLUMN b TYPE text;").len(),
            1
        );
        assert_eq!(destructive_statements("DROP TABLE a;").len(), 1);
        assert!(
            destructive_statements("ALTER TABLE a ADD COLUMN b text; -- DROP TABLE a").is_empty()
        );
        // Council R1 (DS F15): the added statement families.
        for bad in [
            "CREATE TABLE a (b int); DROP INDEX IF EXISTS x;",
            "DROP SCHEMA s CASCADE;",
            "DROP POLICY p ON a;",
            "CREATE OR REPLACE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql;",
            "ALTER TABLE a ALTER COLUMN c SET DEFAULT 5;",
        ] {
            assert_eq!(destructive_statements(bad).len(), 1, "{bad}");
        }
        // A reviewed part covers exactly that action, not another one in
        // the same statement that happens to contain its text.
        let sql = "ALTER TABLE backups ADD CONSTRAINT backups_snapshot_volume_check CHECK (x), \
                   DROP COLUMN backups_snapshot_volume_check_old;";
        let parts = destructive_parts(sql);
        assert_eq!(parts.len(), 2, "{parts:?}");
        let left: Vec<_> = parts
            .iter()
            .filter(|(p, _)| !reviewed("20270130090000_kubernetes_backups.sql", p))
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].0.starts_with("drop column"), "{left:?}");
        // M7: the newer rules.
        for bad in [
            "ALTER TABLE a ADD COLUMN c int NOT NULL;",
            "ALTER TABLE a ADD CONSTRAINT a_c CHECK (c > 0);",
            "ALTER TABLE a ADD CHECK (c > 0);",
            "ALTER TABLE a ADD UNIQUE (c);",
            "ALTER TABLE a ADD COLUMN x int, ADD CONSTRAINT y FOREIGN KEY (x) REFERENCES b (id);",
            "CREATE UNIQUE INDEX a_c ON a (c);",
            "CREATE UNIQUE INDEX CONCURRENTLY a_c ON ONLY a (c);",
            "ALTER TABLE a ALTER COLUMN c DROP DEFAULT;",
            "DROP FUNCTION f();",
            "DROP TRIGGER t ON a;",
            "DO $$ BEGIN UPDATE a SET c = 1; END $$;",
            "DO $body$ BEGIN PERFORM 1; END $body$;",
            "UPDATE a SET c = 1;",
            "DELETE FROM a WHERE c = 1;",
            "-- kubeify:expand-safe: x\nUPDATE a SET c = 1;",
        ] {
            assert_eq!(destructive_statements(bad).len(), 1, "{bad}");
        }
        for ok in [
            "ALTER TABLE a ADD COLUMN c int NOT NULL DEFAULT 0;",
            "ALTER TABLE a ADD COLUMN c int CHECK (c IS NOT NULL OR true);",
            "ALTER TABLE a ADD COLUMN c int;",
            "CREATE TABLE a (b int); ALTER TABLE a ADD CONSTRAINT x UNIQUE (b); \
             CREATE UNIQUE INDEX y ON a (b);",
            "CREATE TABLE IF NOT EXISTS public.a (b int); CREATE UNIQUE INDEX y ON public.a (b);",
            "COMMENT ON TABLE a IS 'we drop column b later; update a set';",
            "INSERT INTO a (b) VALUES (1);",
            "-- kubeify:expand-safe: backfills a new column the old release ignores\n\
             UPDATE a SET c = 1 WHERE c IS NULL;",
            "CREATE FUNCTION f() RETURNS trigger AS $$ BEGIN DELETE FROM x; RETURN NULL; END $$ \
             LANGUAGE plpgsql;",
        ] {
            assert!(
                destructive_statements(ok).is_empty(),
                "{ok}: {:?}",
                destructive_statements(ok)
            );
        }
    }

    /// Migrations after this one must build indexes on large, hot tables
    /// without blocking writes (`docs/migrations.md`).
    const RULE_SINCE: &str = "20261219153000";
    /// Tables that grow large or take writes all the time.
    const HOT: &[&str] = &[
        "audit_log",
        "jobs",
        "sessions",
        "server_events",
        "server_metrics",
        "deployment_logs",
        "deployments",
    ];

    /// Index statements on a hot table in `sql` (comments removed,
    /// whitespace collapsed, lower case).
    fn hot_index_statements(sql: &str) -> Vec<String> {
        let code: String = sql
            .lines()
            .map(|l| l.split("--").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        code.split(';')
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|s| s.starts_with("create index") || s.starts_with("create unique index"))
            .filter(|s| {
                HOT.iter().any(|t| {
                    s.contains(&format!(" on {t} "))
                        || s.contains(&format!(" on {t}("))
                        || s.contains(&format!(" on only {t} "))
                })
            })
            .collect()
    }

    #[test]
    fn concurrent_index_migrations_name_their_index() {
        use super::concurrent_index;
        assert_eq!(
            concurrent_index(
                "-- no-transaction\n-- CREATE INDEX CONCURRENTLY IF NOT EXISTS commented ON x (a);\nCREATE INDEX CONCURRENTLY IF NOT EXISTS resources_org_live_idx ON resources (org_id)\n    WHERE deleted_at IS NULL;"
            )
            .as_deref(),
            Some("resources_org_live_idx")
        );
        assert_eq!(
            concurrent_index(
                "CREATE UNIQUE INDEX\n  CONCURRENTLY IF NOT EXISTS \"u_idx\" ON t (a);"
            )
            .as_deref(),
            Some("u_idx")
        );
        assert_eq!(concurrent_index("CREATE INDEX x ON t (a);"), None);
        assert_eq!(
            concurrent_index("CREATE INDEX CONCURRENTLY x ON t (a);"),
            None
        );
        // Every concurrent-index migration names one.
        let found: Vec<String> = super::migrator()
            .iter()
            .filter(|m| m.no_tx)
            .filter_map(|m| concurrent_index(m.sql.as_str()))
            .collect();
        for want in [
            "jobs_running_fairness_idx",
            "resources_org_live_idx",
            "deployment_requests_org_pending_idx",
            "deployment_requests_open_all_idx",
            "deployment_requests_org_undecided_idx",
        ] {
            assert!(found.iter().any(|f| f == want), "{want}: {found:?}");
        }
    }

    #[test]
    fn new_indexes_on_hot_tables_are_built_concurrently() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let version = name.split('_').next().unwrap_or_default();
            if version <= RULE_SINCE {
                continue;
            }
            let sql = std::fs::read_to_string(&path).unwrap();
            for stmt in hot_index_statements(&sql) {
                assert!(
                    stmt.contains(" concurrently ") && sql.starts_with("-- no-transaction"),
                    "{name}: build indexes on hot tables with CREATE INDEX CONCURRENTLY in a \
                     `-- no-transaction` migration (docs/migrations.md): {stmt}"
                );
            }
        }
        // The rule itself.
        let old = "-- x\nCREATE INDEX audit_log_project_time_idx ON audit_log (project_id);";
        assert_eq!(hot_index_statements(old).len(), 1);
        assert!(hot_index_statements("CREATE INDEX x ON audit_logs_archive (a);").is_empty());
        assert!(hot_index_statements("CREATE INDEX x ON certificates (org_id);").is_empty());
        let good = "-- no-transaction\nCREATE INDEX CONCURRENTLY IF NOT EXISTS x ON jobs (a);";
        assert!(hot_index_statements(good)[0].contains(" concurrently "));
    }
}
