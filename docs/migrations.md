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

### Marking a migration: `-- kubeify:phase=contract`

Since Phase 8 the self-updater runs the two halves at different times, so
every migration says which half it belongs to:

- **expand** (the default, no marker): backward compatible with the
  previous release. Applied by a starting instance, by `kubeify-server
  migrate` (the default `--phase startup`) and by the self-updater's
  "expand" step, which runs the *new* release's migrations in a one-off
  container **while the old release keeps serving**.
- **contract**: removes or tightens what the previous release still uses.
  Put this line in the leading comment block of the file (after
  `-- no-transaction` when the file has one):

  ```sql
  -- kubeify:phase=contract
  ALTER TABLE things DROP COLUMN legacy_name;
  ```

  Contract migrations run only once **every** control-plane instance runs
  the new release: the self-update run's "Contract migrations" step (in the
  new binary, after the health checks), `kubeify update` on a single host
  (after its checks; not with `--no-contract`), a plain `kubeify install`
  upgrade on a single control-plane host (at the end), or `kubeify-server
  migrate --phase contract` by hand. All of them use one gate (the
  control plane's `contract_blockers`, also reported by `kubeify-server
  update status`): a control-plane host's agent or an instance row on
  another release blocks; instance rows whose heartbeat is older than
  10 minutes no longer count (a stopped instance whose row nobody purged). They are the **point of no return**: the previous release can no
  longer run against the database, so `kubeify rollback` and the
  dashboard's rollback are refused afterwards.

Starting instances apply expand migrations only; a **fresh** database (no
migration applied yet) gets everything, since there is no previous release
to stay compatible with. Readiness (`/api/v1/ready`) requires every expand
migration of the binary, not the contract ones (they may legitimately be
pending during an update). The release manifest lists every migration with
its phase (`cargo xtask release-manifest` reads the markers), so the update
plan shows what will run before anything starts.

Enforced by `kubeify_db::migrate::tests` (and `cargo xtask
release-manifest`):

- every marker parses (`expand` or `contract`; a typo or a marker after the
  first statement is an error, so a contract migration can never silently
  run as expand);
- migrations after `20270120120000` **without** the contract marker contain
  nothing the previous release can trip over (the check is conservative):
  - `DROP TABLE/TYPE/VIEW/MATERIALIZED VIEW`, `TRUNCATE`, `DROP
    FUNCTION/PROCEDURE/TRIGGER`;
  - `ALTER TABLE … DROP COLUMN / RENAME / SET NOT NULL / TYPE / DROP
    CONSTRAINT / ALTER COLUMN … DROP DEFAULT`;
  - on a table that already exists: `ADD CONSTRAINT` (and `ADD CHECK /
    UNIQUE / PRIMARY KEY / FOREIGN KEY / EXCLUDE`), `ADD COLUMN … NOT NULL`
    without a `DEFAULT`, `CREATE UNIQUE INDEX`;
  - data changes (`UPDATE`, `DELETE`) and `DO` blocks.

  Statements on tables the same migration creates are not checked. When a
  flagged statement is genuinely safe for the previous release (a backfill
  of a column it ignores, a constraint only a new column with a default can
  violate), put `-- kubeify:expand-safe: <why, at least 10 characters>`
  right before it (or inside it); the reason is part of the review. The
  statement splitter understands quotes, `$tag$` bodies and comments.
  Older files are grandfathered; committed migrations are never edited
  (two statements written before these rules are listed with their reasons
  in the test instead, so applied migrations keep their checksums).

`crates/db/tests/expand_contract.rs` and `crates/server/tests/self_update.rs`
exercise it end to end: an expand migration applied while code of the
previous release keeps reading and writing, an old instance restarting on
the expanded schema, two instances migrating at once, then the contract
migration breaking the old code — which is exactly why it comes last.

### What the expand rule flags

The test in `kubeify_db::migrate` refuses, in an expand migration and on a
table the migration did not create: `DROP TABLE/TYPE/VIEW/SCHEMA/SEQUENCE/
INDEX/POLICY/FUNCTION/PROCEDURE/TRIGGER`, `TRUNCATE`, `UPDATE`, `DELETE`,
`DO` blocks, `CREATE OR REPLACE FUNCTION/PROCEDURE/VIEW/TRIGGER` (create a
new one under a new name instead), unique indexes, and the `ALTER TABLE`
actions that drop, rename or retype, `SET NOT NULL`, drop or change a
default (`ALTER COLUMN … SET DEFAULT`), add a constraint, add a `NOT NULL`
column without a default, or enable row level security. A
`-- kubeify:expand-safe: <reason>` comment above a statement accepts it;
the reviewed exceptions for already-applied files (`REVIEWED` in the test)
cover only the one offending action whose text they start with.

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
2. N+1: `ALTER TABLE ... DROP COLUMN` in a migration marked
   `-- kubeify:phase=contract` (no running release uses it anymore).

Every "remove the old structure" step of the recipes below is a contract
migration.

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

**Interrupted concurrent index builds.** A `CREATE INDEX CONCURRENTLY`
that is interrupted (the server stopped, the connection dropped, a
deadlock or a unique violation) leaves the index behind marked invalid
(`pg_index.indisvalid = false`): Postgres keeps updating it but never uses
it, and `IF NOT EXISTS` skips it on a retry. If sqlx recorded the
migration as failed, the next start runs it again; if it recorded success
(the build broke after the statement returned, or the index was marked
invalid later), it never would. An index can also be missing entirely
(dropped by hand, or a rebuild that failed after its drop). So a few
seconds after each start, a background task checks the index of each
applied `-- no-transaction` migration that builds one with `CREATE
[UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS <name>` (unless a later
migration drops it on purpose; while a newer release's migrations are
applied, missing ones are left alone, as one of those may drop it): an
invalid one is dropped (`DROP INDEX
CONCURRENTLY`) and built again from its migration, a missing one is built,
each with a warning in the log.

The check runs outside the migration lock, on its own connection, so it
never holds up a starting instance or another instance's migrations
(Sol R4 L4). It is a schema change, so only an instance that runs
migrations (`database.run_migrations`, the default) checks; with
migrations turned off nothing is built (Sol R5). Only one instance runs
it at a time: it takes a non-blocking advisory lock (`kubeify.index_repair`), and an instance that
does not get it skips the check. Each statement runs with `lock_timeout =
30s` (a concurrent build waits for transactions that started before it;
one that stays open past that makes the build fail rather than wait) and
`statement_timeout = 30min`. A failure never stops the server (queries
work without the index, only slower): it is logged as an error naming the
index, and the next start tries again. Recover by hand during a quiet
period:

```sql
SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE NOT i.indisvalid;                         -- which indexes are invalid
DROP INDEX CONCURRENTLY IF EXISTS <name>;       -- outside a transaction
-- then run the CREATE INDEX CONCURRENTLY statement of its migration file
-- (crates/db/migrations/), or just restart Kubeify, which does the same
```

Do not delete the migration's row from `_sqlx_migrations` to force a
re-run: the check above covers it, and a re-run of anything else in the
file would not be idempotent.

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

**Locks during an upgrade.** An `ALTER TABLE` that takes an ACCESS
EXCLUSIVE lock (swapping a `CHECK`, adding a constraint, even `NOT
VALID`) waits for every open transaction on the table, and while it
waits every later read and write of the table queues behind it. On a
table ordinary traffic writes (deployment requests: approvals; host
update runs: the host-maintenance leader), keep each such step in its
own short migration that starts with `SET LOCAL lock_timeout = '5s';`
and does nothing slow: it then gives up after 5 s instead of stalling
traffic, its transaction rolls back (nothing recorded), and the runner
(`kubeify_db::migrate`) runs it again after a pause, for up to 2 minutes
(`LOCK_CONFLICT_RETRY`), still under the migration lock; after that the
start (or update step) fails and the next one tries again. Validation
(`VALIDATE CONSTRAINT`, SHARE UPDATE EXCLUSIVE: reads and writes go on)
and backfills (row locks; give them the same `lock_timeout`) go in later
migrations, each its own transaction. To widen a state `CHECK` in place:
`DROP CONSTRAINT` and `ADD CONSTRAINT … NOT VALID` under the same name in
one migration (the table is never unconstrained, and the new values are
writable before any backfill uses them), then `VALIDATE CONSTRAINT`, then
the backfill (`20280128120000`–`…120002`; `crates/db/tests/migrations.rs`
checks that a read gets through while such a migration waits). Only
transactional migrations are retried; a `-- no-transaction` file never
sets a `lock_timeout` (an interrupted concurrent build leaves an invalid
index, see above).

**Add a state/enum value**: states are `TEXT` + `CHECK`, not Postgres enums.
Widen the `CHECK` in release N; start *writing* the new value only in N+1, so
release N-1 never reads a value it doesn't understand. The exception is a
state written at once **so that** release N-1 does not match it: automatic
host update runs wait as `queued_guarded` (n70) and image updates'
deployment requests as `pending_guarded` / `approved_guarded` (n68), so an
older instance's scheduler, approval endpoint or dispatcher never starts
them through a path without their safeguards. Such a migration says what
the previous release still does with the rows (lists them, at most) and a
test runs the previous release's statements against one.

**New job kinds**: a job kind is part of the schema contract. Old workers
ignore kinds they have no handler for (they only claim registered kinds), so
enqueue a new kind only once every running release can handle it, or accept
that it waits until they are replaced. Conversely, a new kind keeps work away from
older workers that would do it wrongly: guarded host updates
(`host_update.guarded`) and image update deployments (`deploy.image_update`,
whose pinned digests a `deploy.run` worker of the previous release ignores)
wait for a worker of the release that queued them.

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
