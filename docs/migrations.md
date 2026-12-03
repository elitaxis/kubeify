# Database migrations

Kubeify's schema lives in `crates/db/migrations/` as plain, forward-only SQL
files applied by [sqlx](https://github.com/launchbadge/sqlx). They are
embedded into `kubeify-server` at compile time and applied on start-up by
`kubeify_db::run_migrations`, which holds a Postgres advisory lock
(`LockKey::MIGRATIONS`) so that concurrently starting instances never race:
one applies, the others wait and then find nothing to do.

## The rule: expand / contract

During a rolling update, old and new `kubeify-server` binaries run **at the
same time against the same database**. The new binary migrates first; the old
ones keep serving traffic until they are replaced. Therefore:

> Every migration must leave the schema usable by the **previous release**.

The runner is configured to ignore applied migrations it doesn't know
(`ignore_missing`), so an old binary starting during an update does not
refuse to boot because a newer one already migrated.

Breaking changes are split across releases:

1. **Expand** (release N): add the new structure alongside the old one.
   New code writes both and reads the new one with fallback to the old.
2. **Migrate** (release N, or a background job): backfill data.
3. **Contract** (release N+1 or later, once no release older than N can be
   running): remove the old structure.

### Recipes

**Add a column**
- Nullable, or `NOT NULL DEFAULT <constant>` (constant defaults are
  metadata-only in Postgres 11+, no table rewrite).
- Old binaries must not break when they `INSERT` without it, so a `NOT NULL`
  column needs a default.

**Rename a column** (`a` → `b`)
1. N: add `b`; code writes `a` and `b`, reads `b` falling back to `a`;
   backfill `b` from `a`.
2. N+1: code uses only `b`.
3. N+2: drop `a`.

**Drop a column**
1. N: stop reading and writing it in code. If it is `NOT NULL` without a
   default, the same release's migration makes it nullable (or adds a
   default), so the new binary's inserts, which omit it, succeed.
2. N+1: `ALTER TABLE ... DROP COLUMN` (no running release uses it anymore).

**Change a column type**: treat it as add-new + backfill + rename (above).

**Add a table / index**: always safe. Create indexes on large tables with
`CREATE INDEX CONCURRENTLY` in a migration file that runs outside a
transaction (first line `-- no-transaction`, one statement per file;
sqlx then runs it without a transaction, still under the migration lock).
Use `IF NOT EXISTS`, and drop a leftover invalid index from an
interrupted build first (`DROP INDEX CONCURRENTLY IF EXISTS`), so a retry
succeeds. A test (`kubeify_db::migrate::tests`) enforces this for the hot
tables (`audit_log`, `jobs`, `sessions`, `server_events`, `server_metrics`,
`deployments`, `deployment_logs`) in migrations
after `20261219153000`.

`20261219153000_activity_and_control_route.sql` predates that test and
builds `audit_log_project_time_idx` without `CONCURRENTLY`. That holds a
`SHARE` lock on `audit_log` (reads continue; audited writes wait) for the
length of the build. No release ships with a large audit log in front of
this migration (it came before the first public release), so it runs on
small tables and is left as is; committed migrations are never edited.
An install that does carry a large audit log into it should upgrade
during a quiet period: the lock lasts only as long as the build.
(Creating the index by hand beforehand does not help: the file has no
`IF NOT EXISTS`, so the migration would then fail.)

**Add a CHECK / FOREIGN KEY / NOT NULL constraint** to existing data: add it
`NOT VALID` first, then `VALIDATE CONSTRAINT` in a later migration, so the
long scan doesn't hold an exclusive lock.

**Add a state/enum value**: states are `TEXT` + `CHECK`, not Postgres enums.
Widen the `CHECK` in release N; start *writing* the new value only in N+1, so
release N-1 never reads a value it doesn't understand.

**New job kinds**: a job kind is part of the schema contract. Old workers
ignore kinds they have no handler for (they only claim registered kinds), so
enqueue a new kind only once every running release can handle it, or accept
that it waits until they are replaced.

### Forbidden in a single release

- Dropping or renaming a column, table, or index that the previous release
  uses.
- Changing a column's type, or making a nullable column `NOT NULL`, in place.
- Adding a `NOT NULL` column without a default.
- Removing a value from a `CHECK` list that the previous release may write.
- Renaming a job kind or changing a job payload incompatibly (add optional
  `#[serde(default)]` fields instead).
- Editing a migration that has been released. Applied migrations are
  checksummed; a changed file makes start-up fail with `VersionMismatch`.
- Long exclusive locks on hot tables (`jobs`, sessions, audit log): no table
  rewrites, no non-concurrent index builds on large tables.

## Adding a migration

Migrations are named `<UTC timestamp>_<description>.sql`.

```sh
# Once: install the CLI into ~/.cargo/bin
cargo install sqlx-cli --no-default-features --features postgres,rustls

# Start a scratch Postgres (any 16+ server works)
docker run -d --name kubeify-sqlx-pg -e POSTGRES_PASSWORD=postgres \
  -p 127.0.0.1:54329:5432 postgres:16-alpine
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:54329/kubeify
sqlx database create

# Create, edit, and apply
sqlx migrate add --source crates/db/migrations -t <description>
$EDITOR crates/db/migrations/<new file>.sql
sqlx migrate run --source crates/db/migrations
```

## Refreshing `.sqlx` (offline query data)

`sqlx::query!` macros are checked against a live database when
`DATABASE_URL` is set, and against the committed `.sqlx/` directory
otherwise (force with `SQLX_OFFLINE=true`). After adding or changing a query
or migration, with the scratch database migrated as above:

```sh
cargo sqlx prepare --workspace -- --all-targets --all-features
git add .sqlx
```

CI should run `cargo sqlx prepare --workspace --check -- --all-targets --all-features`
against a migrated database to catch stale offline data.

Clean up afterwards with `docker rm -f kubeify-sqlx-pg`.

## Testing

`kubeify_db::testing::TestDatabase` (feature `testing`) gives each test a
fresh database: by default a throwaway Postgres container (Docker required;
image tag `16-alpine`, override with `KUBEIFY_TEST_PG_TAG`), or a new
database on an existing server when `KUBEIFY_TEST_DATABASE_URL` is set.
Other crates enable it with:

```toml
[dev-dependencies]
kubeify-db = { workspace = true, features = ["testing"] }
```
