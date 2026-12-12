# CI

[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs on every
push to `main`, on every pull request, weekly, and on demand. Runners are
GitHub's standard hosted ones, so jobs run in parallel and wall-clock time
is the cost that matters. The design is recorded in
[decision n52](../decisions.md#n52).

## Which jobs run

The `changes` job decides which areas a pull request touches
([`deploy/ci/changed-areas.py`](../../deploy/ci/changed-areas.py), which
diffs the PR's merge commit against its first parent). Each job runs only
when an area it exercises changed:

| Job | Runs when |
|---|---|
| Rust lint, tests, SQLx, cargo deny | `rust` |
| OpenAPI drift and server binary (`openapi`) | `rust` or `web` (also feeds the Playwright shards) |
| Web checks (`web-check`), Playwright shards (`web-e2e`), core flows (`web-core-flows`) | `web` or `rust` (both Playwright suites run a real `kubeify-server`) |
| Images and installer end-to-end | `rust`, `web` or `deploy` |
| Installer on fresh distros | `rust` or `deploy` |
| shellcheck, actionlint, doc links | always |
| Reproducible release builds | weekly and on demand only |

Pushes to `main`, the weekly run and manual runs run every job. So does a
pull request that changes `.github/`, `rust-toolchain.toml`, `.cargo/`,
`Cargo.toml`, `Cargo.lock`, `deploy/ci/changed-areas.py`, or a path the
script does not know. A docs-only change runs only the cheap checks. The
release workflow only counts CI runs that are not pull requests, so a
release always waits for a full run ([release.md](../release.md)).

Test the rules locally:

```sh
git diff --name-only main... | deploy/ci/changed-areas.py
```

## Rust test shards

`cargo test --workspace` runs as parallel jobs, split by test binary (and
for heavy multi-test targets like `k8s_workloads`, by test slice) via
[`deploy/ci/test-shards.py`](../../deploy/ci/test-shards.py). Shards are
sized so each job (about 30 s of setup, 2–3 minutes of compile with
`line-tables-only` debuginfo and the `mold` linker, 4.5–5.5 minutes of
tests) ends in about 8.5 minutes; `rest` compiles the most and tests the
least. There are 11 shards because, with the other jobs, the workflow
already reaches GitHub's 20-job public-repo limit: a twelfth shard would
wait for a free slot and push the Playwright shards back.

Each k3s test starts a cluster of its own (about 75 s) and runs a few
minutes, so a long one sets the floor of the whole workflow. Keep them
around 2–4 minutes: split a test whose sections do not depend on each
other into tests with their own cluster (`k8s_workloads` shares a `World`
setup helper), run independent waits concurrently, and look for fixed
intervals before anything else. The `k8s` leader's reconcile pass, for
example, runs every `clusters.reconcile_interval` (60 s by default; the
certificate test in `k8s_edge` sets 10 s, since each of its steps waits
for a pass).

The `rest` shard runs every test binary not listed in the script, the lib
and bin unit tests and the doctests. Split targets always keep one
catch-all `--skip` sub-shard so newly added tests inside a split file run
automatically, while named `--exact` sub-shards verify via `--list` that
their test still exists. A short `--exact` slice can also run whole test
binaries after it (`SPLIT_EXTRAS`, in a second `cargo test` command), so
its runner isn't idle while `rest` runs long. The script fails if a listed
target no longer exists or is listed twice.

Each shard still runs `cargo test --workspace --locked` (with `--test`
filters), so features and dependencies are the same as one unsharded run.
During compilation (`--no-run`), each shard starts a shared
PostgreSQL container (`KUBEIFY_TEST_DATABASE_URL`, where each test still
gets its own `CREATE DATABASE`; `fsync=off`, data on the runner disk because
the undropped test databases outgrow a tmpfs) and pre-pulls the pinned Docker images
referenced by that shard's test files. Each shard keeps
`KUBEIFY_REQUIRE_DOCKER=1` and the `deploy/test/docker-leaks.sh` check. To
run a shard locally:

```sh
deploy/ci/test-shards.py plan                 # which shard runs what
deploy/ci/test-shards.py run k8s-workloads    # one shard's cargo test commands
```

## Playwright shards

Static checks and the Next.js build (`KUBEIFY_GALLERY=1`) run once in
`web-check`, while `openapi` builds `kubeify-server` once and checks
`openapi/openapi.json` drift. Both upload their outputs as short-lived
artifacts reused by four parallel `web-e2e` jobs
([`web/scripts/e2e-shards.mjs`](../../web/scripts/e2e-shards.mjs)):
`core-1` and `core-2` split the `chromium` project 50/50 via Playwright's
`--shard`, while `phases-1` and `phases-2` split the `phase-*` projects.
`changes` runs `e2e-shards.mjs check` so adding a project to
`web/playwright.config.ts` without assigning it to a shard fails fast.

## Build profiles

Dev and test jobs in CI set `CARGO_PROFILE_DEV_DEBUG=line-tables-only` and
`CARGO_PROFILE_TEST_DEBUG=line-tables-only` (matching `[profile.ci]` in
`Cargo.toml`) to shrink object files, link times and cache size while
keeping `file:line` in panic backtraces.

The binaries for the image smoke test and the installer tests use the
`ci-release` profile (`Cargo.toml`). It is release without optimization
(`opt-level = 0`, 256 codegen units), fat LTO and single codegen unit, and keeps
`panic = "unwind"`, stripping and disabled debug assertions:
`cargo xtask dist --dev --profile ci-release`. The `containers` job pins
`SOURCE_DATE_EPOCH=0` for this dev build so cached C dependencies (`ring`,
`aws-lc-sys`, `zstd-sys`) are not invalidated by every commit timestamp.
Published binaries and the reproducible-build job always use `release`,
and `xtask dist` refuses any other profile without `--dev`.

## Caches

GitHub keeps 10 GB of caches per repository. To stay well under that:

- Rust caches (`Swatinem/rust-cache`) are saved only from `main`, and pull
  requests restore them. The test shards share one cache, saved by `rest`,
  which builds a superset of the others' dependencies. `openapi` saves the
  `server-bin` cache and uploads the compiled `kubeify-server` binary so
  Playwright shards do not need Rust or `rust-cache` at all.
- `setup-zig` does not cache Zig's global cache (`use-cache: false`),
  which would add a new entry on every run. `rust-cache` already keeps the
  C objects it builds.
- The web image's buildx cache (`type=gha`) is written only from `main`.
