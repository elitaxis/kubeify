# Architecture

Kubeify is a control plane (`kubeify-server`) backed by Postgres, a
dashboard (`kubeify-web`), an agent on every managed server
(`kubeify-agent`) and a CLI (`kubeify`). This page describes how they fit
together. `docs/spec.md` is the product spec and `docs/decisions.md` (which
wins where the two differ) records the agreed decisions, referenced here as
D1–D14. Items are marked **Phase 0** (built) or **later** (planned).

## Components

```text
                    internet
                       │ 443 (panel domain, D8)   8443 bootstrap port (D8)
                       │ 443 join endpoint (D7)   51820/udp WireGuard (D7)
┌──────────────────────┼─────────── control-plane host (Docker, D9) ─────────┐
│                  ┌───┴────┐                                                │
│                  │Traefik │  /api/* ──────────┐      everything else        │
│                  └───┬────┘                   ▼          ▼                  │
│                      │             ┌────────────────┐  ┌────────────┐       │
│                      │             │ kubeify-server │  │kubeify-web │       │
│                      │             │ (1..n replicas)│  │ (Next.js)  │       │
│                      │             └───────┬────────┘  └────────────┘       │
│                      │                     │ SQL, LISTEN/NOTIFY, adv. locks │
│                      │             ┌───────┴────────┐                       │
│                      │             │   PostgreSQL   │ bundled (D10) or      │
│                      │             └────────────────┘ external HA           │
└──────────────────────┼───────────────────────────────────────────────────────┘
                       │ mesh (WireGuard / Tailscale), mTLS gRPC, agent dials out
               ┌───────┴────────┐
               │ kubeify-agent  │ static binary under systemd, as root (D5)
               │ Docker / k3s   │ on every managed server            (later)
               └────────────────┘
```

| Component | Runs as | Role |
|---|---|---|
| `kubeify-server` | container (D5, D9) | REST + WebSocket API, job queue workers, leader-elected singletons; later auth/RBAC, scheduler, reconcilers, agent gRPC |
| `kubeify-web` | container (D13) | Next.js dashboard; pure frontend, calls `/api/v1` on the same origin, no business logic |
| PostgreSQL 16+ | container (D10) or external | all persistent state, job queue, leader locks, event notifications |
| Traefik | container | public entry: dashboard/API routing, bootstrap port, join endpoint, app ingress (later) |
| `kubeify-agent` | systemd, host (D5) | **later**: executes host/Docker/k3s work for the control plane |
| `kubeify` CLI | host binary | install, preflight, admin recovery, scripting against the public API |

## Workspace crates

| Crate | Contents | I/O? |
|---|---|---|
| `crates/core` | typed UUIDv7 IDs, `ErrorCode` taxonomy (stable codes, HTTP status, titles), `Validator` and field validators | none |
| `crates/db` | pool from explicit config, embedded migrations (advisory-locked, expand/contract, see `docs/migrations.md`), durable job queue, `LISTEN/NOTIFY` job events, advisory-lock leader election, test databases | Postgres |
| `crates/proto` | gRPC definitions for enrollment and the agent control stream | none |
| `crates/server` | the `kubeify-server` binary and library (below) | everything |
| `crates/agent` | `kubeify-agent` | host |
| `crates/cli` | `kubeify` | host, API |
| `xtask` | release and dev automation | — |

Dependency direction: `server → db → core`, `server/agent → proto`;
`core` never depends on anything with I/O.

### Inside `kubeify-server`

| Module | Responsibility |
|---|---|
| `config` | defaults → `/etc/kubeify/server.toml` (or `--config`/`KUBEIFY_CONFIG`) → `KUBEIFY_*` env; validates everything at once; secrets via `*_file`, redacted in `Debug`. `kubeify-server config-reference` lists every key. |
| `telemetry` | JSON logs (prod) or pretty (dev, on a TTY); optional OTLP/HTTP trace export |
| `http` | axum router and the tower stack: request ID → tracing/metrics → compression → problem+json safety net → panic catcher → security headers → timeout → per-client rate limit (all `/api` traffic except health/ready, including 404s) → body limit |
| `error` | `ApiError`: every `kubeify_core::Error` → RFC 9457 `application/problem+json` (`type`, `title`, `status`, `detail`, `instance`, `code`, `errors`, `request_id`); 5xx causes are logged, never returned |
| `api` | `/api/v1` handlers, registered via `utoipa-axum` so routes and the OpenAPI document come from one declaration |
| `jobs` | job handlers (Phase 0: `dev.demo`), wrapped for spans and metrics |
| `events` | one `LISTEN` connection per instance fanned out to WebSocket subscribers |
| `maintenance` | leader-only periodic task (reap expired leases, prune finished jobs) |
| `metrics` | per-instance Prometheus registry, served at `/metrics` |
| `server` | start-up and graceful shutdown |

## Processes and lifecycle

`kubeify-server serve`:

1. Load and validate config (exit code 2 with every problem listed if invalid).
2. Resolve the instance ID (`server.instance_id`, else
   `<data_dir>/instance-id`, generated on first start).
3. Connect to Postgres, retrying for `database.connect_timeout`.
4. Apply migrations under the `kubeify.migrations` advisory lock (unless
   `database.run_migrations=false`; then run `kubeify-server migrate`
   separately). Concurrent instances wait; old binaries tolerate newer
   migrations (expand/contract).
5. Start the HTTP server, the job worker, the job event listener and the
   leader election for the `maintenance` role.

On SIGTERM/SIGINT (a second signal exits immediately): readiness fails and
WebSockets close with 1001 → HTTP stops accepting and drains
(`server.shutdown_timeout`) → the worker stops claiming, lets running jobs
finish for `jobs.shutdown_grace`, then cancels them and releases them back to
the queue → leadership is released, the listener stops, the pool closes.

## Data flow

```text
client ──HTTP──► kubeify-server ──SQL──► Postgres ◄──claim (SKIP LOCKED)── worker (any instance)
   ▲                  │  enqueue in the same tx as domain writes             │ progress / state
   │                  │                                                      ▼
   └──WebSocket◄── event hub ◄──────── LISTEN kubeify_jobs_events ◄──── pg_notify
```

- **Requests**: everything under `/api/v1`, JSON in/out, problem+json errors.
  Liveness `GET /api/v1/health` (also `/healthz`), readiness
  `GET /api/v1/ready` (`/readyz`: DB reachable and fully migrated, not
  draining), `GET /api/v1/version`, `GET /api/v1/openapi.json`.
- **Long operations** are durable jobs (`kubeify_db::queue`): idempotency
  keys, leases with heartbeats, retries with backoff, dead-lettering,
  cooperative cancellation. Any instance may enqueue; any instance's worker
  may run a job.
- **Progress** is persisted on the job row and published with `pg_notify`.
  Each server instance holds one `LISTEN` connection and fans events out to
  WebSocket clients (`GET /api/v1/jobs/{id}/events`). NOTIFY is
  best-effort, so streams start with a snapshot and re-read the row after lag
  and every few seconds.
- **Phase 0 job routes** (`GET /jobs/{id}`, `POST /jobs/{id}/cancel`, the
  event stream, `POST /dev/jobs/demo`) are unauthenticated and therefore only
  mounted with `server.dev_endpoints=true`. Phase 1 adds authentication and
  mounts the first three permanently.
- **Agents (later, Phase 2)**: agents dial out over the mesh to the server's
  gRPC endpoint with mTLS identities from the internal CA; jobs that need a
  host are dispatched over that stream, and results/progress flow back into
  the same job rows and events.

## High availability and leader election

- Any number of `kubeify-server` instances can run against one Postgres;
  all serve API traffic and run job workers (`FOR UPDATE SKIP LOCKED` keeps
  them from double-processing).
- Singleton work (Phase 0: maintenance; later schedulers, reconcilers,
  certificate renewal) runs under a named leader role: a session-level
  advisory lock on a dedicated connection, so a crashed leader loses the role
  as soon as Postgres drops its session. That connection sets
  `idle_session_timeout` (and TCP keepalives / `tcp_user_timeout`), so even
  a vanished host's session ends within `3 × check_interval + op_timeout`
  (20 s by default) and a follower takes over at its next retry. Each acquisition bumps a fencing
  term in `leader_terms`. Singleton tasks must be idempotent because a
  partitioned leader notices loss only at its next connection check.
- Multi-instance HA requires an external HA Postgres (D10); the bundled
  Postgres is single-node and protected by self-backups.
- Rolling updates rely on expand/contract migrations so old and new binaries
  share the schema (`docs/migrations.md`).

## Networking boundaries

Per D7–D9 and spec §1:

- The control plane (server, web, Postgres, Traefik) runs in Docker on the
  control-plane host(s), outside any Kubernetes cluster, in both modes (D9).
- `kubeify-server` binds only to localhost or the mesh. Config validation
  **refuses** public or unspecified (`0.0.0.0`/`::`) listen addresses unless
  `server.allow_public_bind=true`, and then logs a security warning. The
  intended use of the override is a container whose network namespace is
  isolated (port not published, or published only to `127.0.0.1`/the mesh).
- Public ports are only Traefik's (443, the bootstrap port 8443 for the
  dashboard with an internal-CA certificate, D8), the narrow join endpoint
  on 443 that accepts only join tokens (D7), and the WireGuard UDP port
  (51820 by default, nftables-restricted to known peers, D7).
- Traefik serves `/api` and the web app on the same origin, so session
  cookies can be `Secure` and no CORS is needed. WebSocket handshakes (not
  covered by CORS) must carry a same-origin `Origin` (`docs/api.md`). `/metrics`, `/healthz` and
  `/readyz` live outside `/api` and are not routed publicly; scrape them over
  the mesh.
- Postgres, the Docker socket and the Kubernetes API are never exposed
  outside the mesh/localhost.
- Rate limiting identifies clients by TCP peer, or by `X-Forwarded-For` when
  the peer is a trusted proxy (`server.rate_limit.trusted_proxies`; the
  installer sets it to the internal network's subnet, so only Traefik
  qualifies). IPv6 clients are limited per /64.

## Observability

- Logs: one JSON object per line on stdout in production; request spans
  carry method, matched route, path (no query string), status, latency and
  request ID. Request bodies, headers and secrets are never logged.
- Request IDs: a well-formed incoming `x-request-id` is kept, otherwise a
  UUIDv7 is generated; it is echoed in the response header and in every
  problem body.
- Traces: OTLP/HTTP export when `telemetry.otlp_endpoint` is set.
- Metrics (`/metrics`, Prometheus text): `kubeify_http_requests_total` and
  `kubeify_http_request_duration_seconds` by method (standard methods, else
  `other`)/matched route (else `unmatched`)/status,
  in-flight requests, rate-limited requests, open WebSockets,
  `kubeify_jobs{state}` (cluster-wide, sampled at scrape),
  `kubeify_job_executions_total`/`kubeify_job_execution_duration_seconds` by
  kind/outcome (this instance), `kubeify_leader{role}`, maintenance runs,
  pruned/reaped jobs, `kubeify_build_info`.

## API contract

- `openapi/openapi.json` is generated from the server code
  (`kubeify-server openapi`) and committed; a test fails when it is stale.
  `pnpm -C web gen:api` turns it into `web/src/lib/api/schema.ts`.
- Error codes are part of the contract: never renamed or reused
  (`crates/core/src/error.rs`).

## Phase 0 vs later

| Area | Phase 0 | Later |
|---|---|---|
| Server | config, logging, tracing, metrics, problem+json, health/ready/version, OpenAPI, job queue end to end, leader-elected maintenance, graceful shutdown | auth, RBAC, audit (1); agents, CA, mesh (2); deployments (3+) |
| Auth | none: job routes are dev-only | sessions, passkeys, TOTP, OIDC, API tokens, auth rate limits (1) |
| Agents | gRPC definitions only | enrollment, mTLS stream, job dispatch (2) |
| HA | multiple instances, advisory-lock leaders | rolling self-update with rollback (8) |
