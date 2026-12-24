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
| Rust lint and cargo deny, tests, SQLx | `rust` |
| OpenAPI drift and server binary (`openapi`) | `rust` or `web` (also feeds the Playwright shards) |
| Web build (`web-build`) and checks (`web-check`), Playwright shards (`web-e2e`), core flows (`web-core-flows`) | `web` or `rust` (both Playwright suites run a real `kubeify-server`) |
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

## What is not compiled again

A dashboard-only pull request still needs a `kubeify-server`, the core
flows' runtime harness and the static binaries for the images. Those jobs
(`openapi`, `web-core-flows`, `containers`) first compute a fingerprint of
everything the binaries are built from
([`deploy/ci/fingerprint.py`](../../deploy/ci/fingerprint.py)) and reuse
the binaries `main` built from exactly the same inputs. No binary can go
stale this way:

- The fingerprint is a SHA-256 over the names, modes and contents of
  *every* tracked file, except those listed as unable to reach a Rust
  binary (`web/`, `docs/`, container files, ...). A new directory counts
  until someone excludes it. It covers what cargo does not track itself:
  `.sqlx/`, the toolchain file and `ci.yml`, which sets the flags and the
  build environment.
- The cache key is matched exactly, never by prefix.
- After every real build, `fingerprint.py verify` reads the list of files
  the compiler and the build scripts opened (cargo's dep-info) and fails
  the job if one of them is not covered.
- The commit and build date built into the binaries are fixed in CI
  (`KUBEIFY_GIT_COMMIT`, `KUBEIFY_BUILD_DATE`), so a commit alone changes
  nothing.
- Only runs on `main` save binaries, and the weekly run compiles everything
  regardless.

The tests themselves always run.

## Rust test shards

`cargo test --workspace` runs as parallel jobs, split by test binary (and
for heavy multi-test targets like `k8s_workloads`, by test) via
[`deploy/ci/test-shards.py`](../../deploy/ci/test-shards.py). Each shard
compiles only its own test binaries. Compiling all of them in one job and
handing them out was measured and is slower: 8.5 minutes of compiling and
4.4 GB of binaries to move before the first test starts, against about 4
minutes in a shard of its own (runs 51640312749 and 51541277694).

The script compiles a shard with one cargo command and then starts the test
binaries itself, because cargo runs one after another:

- Tests that mostly wait (for containers, or the leader's one-minute ticks)
  share the runner. `WEIGHTS` in the script says how much of it each needs.
- Tests that keep the CPUs busy or start a k3s cluster have the runner to
  themselves, next to at most one waiting test. Two of them at once make
  timing-sensitive tests fail.
- Tests that deploy through an agent on the runner's own Docker Engine share
  the fixed container names `kubeify-edge` and `kubeify-probe`, so only one
  of them runs at a time. The script reads that from the test's source.
- Every binary runs even if one fails, and each one's output is printed in
  one group. A "shard summary" at the end gives the times to balance the
  shards by.

Tests in one binary share a process, and with it the server's process-wide
wake-up signals: a change in one test can run another test's leader loops.
A test that plants rows such a loop would change holds the loop's role
(`common::hold_role`).

The `unit` shard runs the lib and bin unit tests and the doctests, and
`rest` runs every test binary not listed in the script, so new tests run
without anyone adding them. Split targets keep one catch-all part with
`--skip`, and named parts check via `--list` that their test still exists.
The script fails if a listed target no longer exists or is listed twice, if
cargo did not produce exactly the binaries a shard should run, or if one of
them did not run.

GitHub's Free plan runs 20 jobs at a time for the whole organization.
Jobs over that wait for a free slot, so more shards only help while the
critical path does not queue.

Each k3s test starts a cluster of its own (about 75 s) and runs a few
minutes, so a long one sets the floor of the whole workflow. Keep them
around 2–4 minutes: split a test whose sections do not depend on each
other into tests with their own cluster (`k8s_workloads` shares a `World`
setup helper), run independent waits concurrently, and look for fixed
intervals before anything else. The `k8s` leader's reconcile pass, for
example, runs every `clusters.reconcile_interval` (60 s by default; the
certificate test in `k8s_edge` sets 10 s, since each of its steps waits
for a pass).

Each shard runs `cargo test --workspace --locked` (with target filters),
so features and dependencies are the same as one unsharded run. While
cargo compiles, each shard starts a shared PostgreSQL container
(`KUBEIFY_TEST_DATABASE_URL`; `fsync=off`, data on the runner disk because
the undropped test databases outgrow a tmpfs) and pre-pulls the pinned
Docker images referenced by its test files. Each test still gets its own
database: the first test applies all migrations to a template database
named after their checksums, and the others copy it
([`crates/db/src/testing.rs`](../../crates/db/src/testing.rs)). Each shard
keeps `KUBEIFY_REQUIRE_DOCKER=1` and the `deploy/test/docker-leaks.sh`
check. To run a shard locally:

```sh
deploy/ci/test-shards.py plan              # which shard runs what
deploy/ci/test-shards.py run k3s-rollouts  # compile and run one shard
python3 deploy/ci/test_ci_scripts.py       # the scripts' own tests
```

## Playwright shards

`web-build` builds the static export once (`KUBEIFY_GALLERY=1`) and
`openapi` builds `kubeify-server` once and checks `openapi/openapi.json`
drift. Both upload their outputs as short-lived artifacts reused by seven
parallel `web-e2e` jobs
([`web/scripts/e2e-shards.mjs`](../../web/scripts/e2e-shards.mjs)):
`core-1` to `core-4` split the `chromium` project via Playwright's
`--shard`, and `phases-1` to `phases-3` are consecutive pieces of the
`phase-*` chain. The core flows use the same web build. Lint, type checks
and unit tests run next to it in `web-check`, so the shards do not wait for
them. `changes` runs `e2e-shards.mjs check` so adding a project to
`web/playwright.config.ts` without assigning it to a shard fails fast.

The image has its own web build (in the Dockerfile, without the gallery),
which starts while the binaries compile.

## Build profiles

Dev and test jobs in CI set `CARGO_PROFILE_DEV_DEBUG=line-tables-only` and
`CARGO_PROFILE_TEST_DEBUG=line-tables-only` (matching `[profile.ci]` in
`Cargo.toml`) to shrink object files, link times and cache size while
keeping `file:line` in panic backtraces. Proc macros and build scripts are
compiled with optimization in the `dev` and `ci-release` profiles
(`CARGO_PROFILE_*_BUILD_OVERRIDE_OPT_LEVEL`): expanding the `sqlx`, `serde`
and `utoipa` macros was a third of compiling `kubeify-server`. The
`release` profile is unchanged. Set profile options for CI as environment
variables in `ci.yml`: `rust-cache` puts `CARGO_*` variables in its key,
but ignores profiles in `Cargo.toml`, so after a change there it keeps
restoring dependencies cargo has to rebuild.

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

- Rust caches (`Swatinem/rust-cache`) hold compiled dependencies. They are
  saved only from `main`, and pull requests restore them. The test shards
  and the core flows share one cache, saved by the `unit` shard, which
  builds every crate's dev-dependencies.
- Reused binaries (see above) are saved from `main` only, one set per
  version of their inputs. Superseded sets age out: GitHub evicts the least
  recently used entries first.
- `setup-zig` does not cache Zig's global cache (`use-cache: false`),
  which would add a new entry on every run. `rust-cache` already keeps the
  C objects it builds.
- The image build keeps no layer cache. It cost about 500 MB per version
  and saved only pulling the base images, since any change in `web/`
  rebuilds the slow layer.
