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
| Rust lint, tests, SQLx, OpenAPI drift, cargo deny | `rust` |
| Web (lint, typecheck, build, Playwright), core flows | `web` or `rust` (both suites run a real `kubeify-server`) |
| Images and installer end-to-end | `rust`, `web` or `deploy` |
| Installer on fresh distros | `rust` or `deploy` |
| shellcheck, actionlint, doc links | always |
| Reproducible release builds | weekly and on demand only |

Pushes to `main`, the weekly run and manual runs run every job. So does a
pull request that changes `.github/`, `rust-toolchain.toml`, `.cargo/`,
`Cargo.toml` or `Cargo.lock`, or a path the script does not know. A
docs-only change runs only the cheap checks. The release workflow only
counts CI runs that are not pull requests, so a release always waits for a
full run ([release.md](../release.md)).

Test the rules locally:

```sh
git diff --name-only main... | deploy/ci/changed-areas.py
```

## Rust test shards

`cargo test --workspace` runs as parallel jobs, split by test binary
([`deploy/ci/test-shards.py`](../../deploy/ci/test-shards.py)). Shards are
sized for about 6–7 minutes of tests each, plus the compile. The `rest`
shard runs every test binary not listed in the script, the lib and bin unit
tests and the doctests. So a new test file runs in CI without any change to
the script. Move it into a shard of its own if it is slow. The script fails
if a listed test no longer exists or is listed twice.

Each shard still runs `cargo test --workspace --locked` (with `--test`
filters), so features and dependencies are the same as one unsharded run.
Each shard keeps `KUBEIFY_REQUIRE_DOCKER=1` and the
`deploy/test/docker-leaks.sh` check. To run a shard locally:

```sh
deploy/ci/test-shards.py plan           # which shard runs what
deploy/ci/test-shards.py run k8s-edge   # one shard's cargo test commands
```

## Build profiles

The binaries for the image smoke test and the installer tests use the
`ci-release` profile (`Cargo.toml`). It is release without fat LTO and
with 16 codegen units instead of one, and keeps `panic = "unwind"` and
stripping:
`cargo xtask dist --dev --profile ci-release`. Published binaries and the
reproducible-build job always use `release`, and `xtask dist` refuses any
other profile without `--dev`.

## Caches

GitHub keeps 10 GB of caches per repository. To stay well under that:

- Rust caches (`Swatinem/rust-cache`) are saved only from `main`, and pull
  requests restore them. The test shards share one cache, saved by `rest`,
  which builds a superset of the others' dependencies. The web job's server
  build restores the OpenAPI job's cache (`server-bin`): both build
  `-p kubeify-server` in the dev profile with the same features.
- `setup-zig` does not cache Zig's global cache, which would add a new
  entry on every run. rust-cache already keeps the C objects it builds.
- The web image's buildx cache (`type=gha`) is written only from `main`.
