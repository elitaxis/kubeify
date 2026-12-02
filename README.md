# Kubeify

Kubeify is a self-hosted platform for deploying and operating applications on
your own servers, in two runtime modes: **Docker** (one or more Docker hosts)
and **Docker + Kubernetes** (k3s provisioned by Kubeify, or an imported
cluster).

> Status: early development (Phase 0, foundations). Not usable yet.

## Repository layout

| Path            | What                                                            |
|-----------------|-----------------------------------------------------------------|
| `crates/core`   | Shared domain types, error taxonomy, input validators (no I/O)  |
| `crates/db`     | Postgres pool, migrations, durable job queue, leader election   |
| `crates/proto`  | gRPC definitions for control plane <-> agent                    |
| `crates/server` | `kubeify-server`, the control plane                             |
| `crates/agent`  | `kubeify-agent`, runs on every managed server                   |
| `crates/cli`    | `kubeify` CLI (install, preflight, admin, scripting)            |
| `web/`          | Next.js dashboard                                               |
| `docs/`         | Spec, decisions, and developer docs                             |

## Building and testing

Requires Rust (the pinned toolchain in `rust-toolchain.toml` is installed
automatically by `rustup`) and, for integration tests, Docker.

```sh
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace          # starts throwaway Postgres containers
```

SQL queries are checked at compile time against the offline data committed in
`.sqlx/`, so no database is needed to build. See
[`docs/migrations.md`](docs/migrations.md) for adding migrations.

Further reading: [architecture](docs/architecture.md),
[install guide](docs/install.md), [security model](docs/security.md),
[API conventions](docs/api.md), [releases](docs/release.md).

## License

[MIT](LICENSE)
