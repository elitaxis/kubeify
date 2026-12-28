# Kubeify

Kubeify is a self-hosted platform for deploying and operating applications on
your own servers. You can also [run GitHub Actions jobs](docs/install.md#self-hosted-github-actions-runners)
in disposable containers on servers you select, with
[cross-server package caching](docs/install.md#cross-server-package-caching),
[Docker layer caching](docs/install.md#docker-builds-and-layer-caching),
[service containers](docs/install.md#docker-service-containers) and
[CI analytics](docs/install.md#ci-analytics).
Kubeify runs in two modes:

- **Docker**: one or more servers running Docker Engine.
- **Docker + Kubernetes**: Docker for builds, Kubernetes for workloads (k3s
  provisioned by Kubeify, or an existing cluster you import).

What you get: deploys from GitHub (with pull request previews), Dockerfiles,
Compose files, images or any Git URL; zero-downtime rollouts and one-click
rollback; domains with automatic Let's Encrypt certificates; one-click
databases; encrypted variables and secrets; backups to S3, SFTP, local disk
or another server, including Kubeify itself; host updates with drain and
rollback; signed self-updates; notifications to email, Slack, Discord,
Telegram and webhooks. Servers talk over a private WireGuard (or Tailscale)
mesh with mTLS; access is governed by organizations, projects, environments
and roles, with approvals, freeze windows and runtime policies for what gets
deployed.

## Quick start

On a fresh Linux server (x86_64 or aarch64; Ubuntu, Debian, Rocky or Alma),
as root:

```sh
curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/install.sh | sh
```

The installer checks the host first and asks before installing anything
(`--dry-run` only prints the plan, `--yes` answers for you). It prints the
dashboard URL, the bootstrap certificate's fingerprint and a one-time setup
token: open the URL, compare the fingerprint, and create the owner account.

Add more servers from **Servers → Add server**, which gives you a one-line
`join` command with a single-use token. Full guide: [install](docs/install.md).

## AI chat

Open **AI chat → Model settings** to choose OpenRouter or an OpenAI-compatible
base URL, enter your model ID and save your API key. Settings belong to your
account. The provider receives the conversation and the results of any tools
the model calls. Keep secrets out of messages.

With a model that supports tool calling, ask which resources are unhealthy
or which servers have pending security updates. The assistant can propose a
deploy, start, stop or restart. Review the target and confirm in the dashboard
to run it with your current permissions.

**Other chats** lets organization members who can view members and read all
resources and server data used in a conversation see its history. Only the
author can reply or act on a proposal.

## Connect an AI assistant (MCP)

Kubeify is an MCP server: an assistant such as Claude Code can look after
your apps with the permissions you give it. Its URL is
`https://<your dashboard>/api/mcp`.

```sh
claude mcp add --transport http kubeify https://<your dashboard>/api/mcp
```

Then sign in: run `/mcp` in Claude Code and choose **kubeify** →
**Authenticate**. Your browser opens, and you choose what the assistant may
do and for how long. For clients that cannot open a browser, create an API token
under **Account** and send it as a Bearer header:

```sh
claude mcp add --transport http kubeify https://<your dashboard>/api/mcp \
  --header "Authorization: Bearer kbt_..."
```

Everything it changes is in the audit log. Disconnect it by revoking its
token in your account. Details: [API reference](docs/api.md#mcp-endpoint).

## Documentation

| Document | What it covers |
|---|---|
| [Install and operate](docs/install.md) | Install, flags, mesh and firewall, domains and certificates, GitHub, Kubernetes, backups and disaster recovery, updates, multi-host, shared servers, air-gapped installs |
| [Architecture](docs/architecture.md) | Components, crates, data flow, jobs, how each subsystem works |
| [Security model](docs/security.md) | Threat model, trust boundaries, every control, known residual risks |
| [API reference](docs/api.md) | Conventions, authentication, errors, every endpoint (the OpenAPI document is [`openapi/openapi.json`](openapi/openapi.json)) |
| [Releases](docs/release.md) | Release pipeline, signing, verifying a download |
| [Migrations](docs/migrations.md) | Database migrations and the expand/contract rules |
| [Design](docs/design.md) | Dashboard design system |
| [Load](docs/testing/load.md) and [chaos](docs/testing/chaos.md) tests | How the system was stress-tested and the results |
| [Core flows in a browser](docs/testing/core-flows.md) | The Playwright run of setup, GitHub, deploy, rollback and backup/restore against a real agent |
| [Spec](docs/spec.md), [decisions](docs/decisions.md), [spec coverage](docs/spec-coverage.md) | The product spec, the agreed deviations, and how the build covers the spec |
| [Owner checklist](docs/owner-checklist.md) | What still needs real hardware, accounts or a release |

## Repository layout

| Path | What |
|---|---|
| `crates/core` | Shared domain types, validation, authorization policy (no I/O) |
| `crates/db` | Postgres pool, migrations, durable job queue, leader election, queries |
| `crates/proto` | gRPC definitions between the control plane and agents |
| `crates/server` | `kubeify-server`, the control plane (REST/WebSocket API, jobs, reconcilers) |
| `crates/agent` | `kubeify-agent`, runs on every managed server |
| `crates/cli` | `kubeify` CLI: install, preflight, join, update, restore, admin |
| `crates/backup` | Backup destinations and the encrypted artifact format |
| `crates/release` | Release manifests and signature verification |
| `web/` | TanStack Start dashboard |
| `deploy/` | Install script, Dockerfiles, CI and test scripts |
| `docs/` | Documentation |

## Building and testing

Requires Rust (the toolchain pinned in `rust-toolchain.toml` installs
itself through `rustup`), Docker for the integration tests, and Node.js
with pnpm for the dashboard.

```sh
cargo fmt --all --check
SQLX_OFFLINE=true cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace          # starts throwaway Postgres, k3s, MinIO, ... containers
cd web && pnpm install && pnpm lint && pnpm typecheck && pnpm test:e2e
```

SQL queries are checked at compile time against the offline data in
`.sqlx/`, so building needs no database; see
[migrations](docs/migrations.md) for adding one. `deploy/dev/` runs the
stack locally with Docker Compose ([`deploy/dev/README.md`](deploy/dev/README.md)).

## License

[MIT](LICENSE)
