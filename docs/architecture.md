# Architecture

Kubeify is a control plane (`kubeify-server`) backed by Postgres, a
dashboard (the `web/` app, a static build the server serves), an agent on every managed server
(`kubeify-agent`) and a CLI (`kubeify`). This page describes how they fit
together. `docs/spec.md` is the product spec and `docs/decisions.md` (which
wins where the two differ) records the agreed decisions, referenced here as
D1–D14 (and its dated notes as `n1`–`n49`). Everything described here is
built; section titles name the phase that built each part, and "Phase N
adds …" sentences record how a part grew. What is deliberately not built
or left open is in [`security.md` § Known residual risks](security.md#known-residual-risks)
and [`spec-coverage.md`](spec-coverage.md).

## Components

```text
                    internet
                       │ 443 (panel domain, D8)   8443 bootstrap port (D8)
                       │ 443 join endpoint (D7)   51820/udp WireGuard (D7)
┌──────────────────────┼─────────── control-plane host (Docker, D9) ─────────┐
│                  ┌───┴────┐                                                │
│                  │Traefik │  /api/* and everything else (dashboard)     │
│                  └───┬────┘                   ▼                             │
│                      │             ┌────────────────┐                       │
│                      │             │ kubeify-server │ API + the dashboard's │
│                      │             │ (1..n replicas)│ static files          │
│                      │             └───────┬────────┘                       │
│                      │                     │ SQL, LISTEN/NOTIFY, adv. locks │
│                      │             ┌───────┴────────┐                       │
│                      │             │   PostgreSQL   │ bundled (D10) or      │
│                      │             └────────────────┘ external HA           │
└──────────────────────┼───────────────────────────────────────────────────────┘
                       │ mesh (WireGuard / Tailscale), mTLS gRPC, agent dials out
               ┌───────┴────────┐
               │ kubeify-agent  │ static binary under systemd, as root (D5)
               │ Docker / k3s   │ on every managed server: deploys, builds,
               └────────────────┘ edge, mesh, firewall, backups, updates
```

| Component | Runs as | Role |
|---|---|---|
| `kubeify-server` | container (D5, D9) | REST + WebSocket API, authentication and RBAC, job queue workers, leader-elected schedulers and reconcilers, agent gRPC (enrollment, control, relay), ACME, the internal CA |
| dashboard (`web/`) | static files in the server image | TanStack Start app prerendered to static files; pure frontend, calls `/api/v1` on the same origin, no business logic. `kubeify-server` serves it (below, "Dashboard"); releases up to 1.1 ran it as a separate Node.js container, `kubeify-web` |
| PostgreSQL 16+ | container (D10) or external | all persistent state, job queue, leader locks, event notifications |
| Traefik | container | public entry on the control-plane host: dashboard/API routing, bootstrap port, join endpoint, panel domain; every server also runs its own `kubeify-edge` Traefik for app domains and published ports |
| `kubeify-agent` | systemd, host (D5) | enrolls with a join token, keeps one outbound mTLS gRPC stream, reports host facts and metrics, and executes typed commands: Docker rollouts and builds, the edge router, mesh and host firewall, k3s, backups, host maintenance, its own updates |
| `kubeify` CLI | host binary | install, preflight, admin recovery, scripting against the public API |

## Dashboard

The web app (`web/`, TanStack Start) is prerendered: one HTML page per
route plus content-hashed assets (`web/out`), baked into the server
image at `/usr/share/kubeify/web` (`server.web_root`). `kubeify-server`
serves it for every path outside `/api` (`crates/server/src/http/ui.rs`), so
no Node.js process runs in production:

- **Routes with ids** (`/resources/<id>/logs`) are built once for the
  placeholder id `_`. A path segment with no file or directory of its own
  name falls back to the placeholder's (`/resources/_/logs.html`), static
  names first, the way the app's router matches. The router reads the real
  ids from the address. Pages behind sign-in are prerendered as their
  loading placeholder, since only the browser knows the session.
- `/` redirects to `/overview` ([n66](decisions.md#n66)); unknown paths get the build's `404.html`
  with status 404 (HTML, not problem+json); `/api/*` never falls back.
- **Content-Security-Policy**: every page response gets a fresh nonce, added
  to each `<script>` and script preload as the page is served;
  `script-src 'self' 'nonce-…' 'strict-dynamic'`, no inline script without
  it and no `eval`, plus the rest of the policy (same-origin WebSockets,
  `frame-ancestors 'none'`, …) that the Node.js server used to set.
- **Caching**: `/assets/` is `immutable` for a year, everything else
  `no-cache`; a missing file there, or under `/_next/` (where builds up to
  1.6 kept theirs, and where the installer's upgrade check asks), is a
  plain-text 404; text assets ship precompressed (`.br`/`.gz`), pages are
  compressed on the way out.
- **Upgrades from 1.1** (`kubeify install`/`update`, which run the new
  release's installer): Traefik keeps sending the dashboard to the old
  `kubeify-web` container until the new server is ready, then the bootstrap
  routes move it to the server and, once Traefik answers from there, the
  old container is removed (its image stays, like every earlier release's,
  so `kubeify rollback` can recreate it). Traefik's service keeps the name
  `kubeify-web` (now pointing at the server): the control plane's panel
  domain routes refer to it. Release manifests still list a `web` image
  (the server image again) because 1.1 refuses a manifest without one.

## Workspace crates

| Crate | Contents | I/O? |
|---|---|---|
| `crates/core` | typed UUIDv7 IDs, `ErrorCode` taxonomy (stable codes, HTTP status, titles), `Validator` and field validators, **`authz`** (permission catalogue, built-in/custom roles, scopes, `Actor`, the central `authorize` policy, `authorize_pool_read`), `secret` (non-printing secret types), `registration` (sign-up policy), `join_token` (the `kbj1_` format shared by server, CLI and agent), `node` (node identity URIs, TLS server names, server labels), **`deploy`** (Phase 3: resource spec and validation, variable references and resolution, `.env`, deployment state machine, runtime policies, port allocation, placement, Docker object naming) | none |
| `crates/db` | pool from explicit config, embedded migrations (advisory-locked, expand/contract, see `docs/migrations.md`), durable job queue, `LISTEN/NOTIFY` job events, advisory-lock leader election, test databases; typed queries for `tenancy` (users, orgs, projects, environments, roles, memberships, invites, instance settings), `auth` (sessions, passwords, second factors, providers, identities, API tokens, throttling), `audit`, `keys` (wrapped data keys), `mail`, and **`servers`** (CA certificates, servers, join tokens, control-plane instances, agent commands, health samples, server events) | Postgres |
| `crates/proto` | gRPC definitions for enrollment and the agent control stream (wire-stable, additive changes only) | none |
| `crates/server` | the `kubeify-server` binary and library (below) | everything |
| `crates/agent` | `kubeify-agent` (library + binary): enrollment, identity storage, control loop, command executor, facts, mesh, host firewall, `docker` (rollouts, builds, edge router, probes, files), k3s, backups, host maintenance, self-update | host |
| `crates/cli` | `kubeify` | host, API |
| `crates/release` | release manifests, minisign verification and the trust rules for development keys; used by the server, the agent, the CLI and `xtask` | release sources |
| `crates/backup` | **Phase 7**: backup destinations (S3-compatible SigV4, SFTP with pinned host keys, local disk, the mesh store), the encrypted artifact format (zstd, XChaCha20-Poly1305 frames, MAC'd manifests, checksums), the offline recovery key; used by the agent, the server and the CLI | destinations |
| `xtask` | release and dev automation | — |

Dependency direction: `server → db → core`, `server/agent → proto`,
`agent/cli → core`;
`core` never depends on anything with I/O.

### Inside `kubeify-server`

| Module | Responsibility |
|---|---|
| `config` | defaults → `/etc/kubeify/server.toml` (or `--config`/`KUBEIFY_CONFIG`) → `KUBEIFY_*` env; validates everything at once; secrets via `*_file`, redacted in `Debug`. `kubeify-server config-reference` lists every key. |
| `telemetry` | JSON logs (prod) or pretty (dev, on a TTY); optional OTLP/HTTP trace export |
| `http` | axum router and the tower stack: request ID → tracing/metrics → compression → problem+json safety net → panic catcher → security headers → timeout → per-client rate limit (all `/api` traffic except health/ready, including 404s) → body limit |
| `error` | `ApiError`: every `kubeify_core::Error` → RFC 9457 `application/problem+json` (`type`, `title`, `status`, `detail`, `instance`, `code`, `errors`, `request_id`); 5xx causes are logged, never returned |
| `api` | `/api/v1` handlers, registered via `utoipa-axum` so routes and the OpenAPI document come from one declaration |
| `mcp` | the MCP endpoint (`POST /api/mcp`): JSON-RPC in both protocol eras (`protocol`), the operations read from the OpenAPI document and what is left out (`catalog`), the tools (`tools`), and running a call against the REST routes in-process. See [MCP endpoint](#mcp-endpoint) |
| `auth` | authentication: the session/API-token middleware (`auth::session::layer`, the producer of `Identity`), first-admin setup, argon2id passwords, TOTP and recovery codes, passkeys (`webauthn-rs`), OAuth/OIDC providers and linking, lockout and brute-force alerts, `admin reset` (see `docs/security.md`) |
| `actor` | the `Caller` extractor: turns the authenticated `Identity` into an `Actor` with its grants (the authentication hand-off point, below) plus request metadata for auditing |
| `audit` | `Mutation` (a transaction that can only commit together with an audit entry), redacted diffs, secret-read and system audit helpers, and the `enforce` middleware that flags unaudited mutations |
| `secrets` | envelope encryption: master key provider → per-owner data keys → XChaCha20-Poly1305 ciphertexts bound to owner/purpose (see `docs/security.md`) |
| `kms` | the master key wrapped by HashiCorp Vault / OpenBao Transit (`secrets.master_key_provider = vault_transit`): a minimal Transit client (token/AppRole, retries), start-up unwrap or first-start generation, and the `admin master-key` operations (migrate, rewrap, forget-kms, status) |
| `mail` | `MailProvider` (SMTP via `lettre`, Resend via `reqwest`), templates, the `mail.send` job |
| `tenancy` | first-owner bootstrap and invite acceptance (called by authentication), invite tokens, purges |
| `jobs` | job handler registry (every kind, wrapped for spans and metrics) and the concurrency classes |
| `events` | one `LISTEN` connection per instance fanned out to WebSocket subscribers |
| `maintenance` | leader-only periodic task: every `jobs.maintenance_interval` (60 s) reap expired leases and the time-sensitive deployment housekeeping (deleted scopes, deployment requests, interrupted deployments); every `jobs.prune_interval` (15 min) prune finished jobs, hard-delete soft-deleted projects/environments past their recovery window, purge expired sessions/ceremonies/emailed tokens/lockout counters, purge audit entries past retention, GitHub retention and deployment history (newest 20 per resource plus everything current, in flight or still a rollback target; logs of older kept ones after 90 days) |
| `metrics` | per-instance Prometheus registry, served at `/metrics` |
| `ca` | **Phase 2**: the internal CA: root and intermediate (keys encrypted by the keyring, in Postgres), node certificates from CSRs, per-instance listener certificates |
| `deploy` | **Phase 3**: deployment snapshots, the `deploy.run` / `resource.teardown` jobs, placement and host ports, runtime policy entry point, container status loop, housekeeping; **Phase 4**: `ops::start` (the deploy entry point of every trigger) and `controls` (freeze windows, allowed sources, quotas, deployment requests and approvals) |
| `clusters`, `kube_access` | **Phase 6**: Kubernetes clusters (provisioned k3s, imports, nodes, upgrades, Kubeify's cluster installs, the `clusters` health leader) and the one way to a `kube::Client` (see [Kubernetes clusters](#kubernetes-clusters-phase-6-clusters-half)) |
| `certs` | **Phase 5**: public TLS certificates (D12): ACME client and orders (HTTP-01 responder, DNS-01 providers Route 53/RFC 2136 and Cloudflare connections, with propagation checks), uploads and PEM validation, the `certs` leader (automatic orders, renewals, expiry alerts, desired sets per Traefik) and the `cert.issue` / `cert.distribute` jobs, status per host name; the routing contract (`set_routed_hosts`) |
| `ops` | **Phase 3 operations**: container log ingest/scrubbing/store/retention and live-tail fan-out, terminal channels (local or relayed across instances) and sessions/recordings, one-click database helpers, the cron scheduler and `cron.run` job (`scheduler` leader role) |
| `cloudflare` | **n76**: Cloudflare connections (one API token per org or instance): the API client (`client`: token verification, accounts, zones, DNS records, Origin CA, rulesets, zone settings, custom hostnames, `/ips`), the per-zone capability check (`check`), sealing, daily re-checks and alerts (`connections`, `cloudflare` leader), DNS-01 through a connection (`dns01`), Cloudflare's address ranges (`ranges`), the "create token" links (`setup`); **n78**: managed DNS records, per-host SSL rules and Authenticated Origin Pulls (`plan` pure, `dns` leader `cloudflare_dns`), the proxied-names view routing and certificates read (`proxied`), Origin CA certificates (`origin_ca`). See [Cloudflare connections](#cloudflare-connections-n76) and [Managed DNS records](#managed-dns-records-n78) |
| `routing` | **Phase 5**: domains, redirects, middlewares, generated and preview names, the per-server routing documents for each edge |
| `github` | **Phase 4**: GitHub Apps (manifest flow), installations, webhooks, auto-deploys, pull request previews, commit statuses |
| `k8s` | **Phase 6**: the Kubernetes renderer, server-side apply, override patches, the reconciler |
| `backup`, `selfbackup` | **Phase 7**: workload backups (schedules, runs, retention, restores, restore tests) and Kubeify's own backups and recovery key |
| `hostmaint`, `selfupdate` | **Phase 8**: host updates (detection, runs, windows, prune) and Kubeify's rolling self-update |
| `notify` | **Phase 9**: notification events, rules, channels and delivery |
| `agents` | **Phase 2**: the `AgentHub`: enrollment, control and relay gRPC listeners (TLS/mTLS, PROXY v2), agent sessions, command routing across instances, the `agents` leader (stale sessions, command expiry, certificate expiry events, intermediate renewal, retention, mesh key rotation), the mesh (`agents::mesh`: WireGuard/Tailscale allocators, pushes, relay) |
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
5. Load and verify the keyring: with `vault_transit`, unwrap the stored
   master key with one Transit `decrypt` (or, on an empty database,
   generate and wrap it); Vault unreachable or denying fails start-up.
   Then every stored data key must unwrap with the master key (or a listed
   previous one, in which case it is re-wrapped with the current key). A
   wrong or missing key fails start-up instead of failing on first use.
6. Start the HTTP server, the job worker, the job event listener and the
   leader election for the `maintenance` role.
7. With a master key and `agent.enabled`: load or create the
   internal CA, bind the enrollment and control listeners, register the
   instance in `control_plane_instances`, start the agent notification
   listener and the election for the `agents` role.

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
  may run a job. Each worker pass starts with one read of the queue's
  outlook (which kinds have claimable jobs, when the next queued job is
  due, when the earliest lease expires, whether a queued job carries a
  cancellation request) and runs the reaper and a class's claim only when
  that read says they can do something. An idle worker sleeps until the
  next due job or lease expiry, at most `reap_interval` (15 s: a job
  claimed elsewhere after the read and then stranded by a crash is reaped
  as promptly as while jobs run); an enqueue wakes it through
  `NOTIFY kubeify_jobs_available`. While jobs
  flow (the previous pass claimed some) passes skip that read, claim in
  every class with free slots and reap every `reap_interval`.
- **Progress** is persisted on the job row and published with `pg_notify`.
  Each server instance holds one `LISTEN` connection and fans events out to
  WebSocket clients (`GET /api/v1/jobs/{id}/events`). NOTIFY is
  best-effort, so streams start with a snapshot and re-read the row after lag
  and every few seconds.
- **Job routes**: `GET /jobs/{id}` is authenticated and authorized through
  the object that recorded the job's ID (`kubeify_db::job_owner`: a
  deployment, backup, restore, cron run, self-backup, update run, cluster
  operation); cancel, the event stream and `POST /dev/jobs/demo` are
  mounted only with `server.dev_endpoints=true`, for instance admins.
- **Mail** is queued in the caller's transaction (`mail.send`, retried with
  backoff, 8 attempts); the payload is encrypted with the instance data
  key so single-use links never sit in `jobs` in plaintext. Password reset
  and verification mails that anonymous clients request go through
  `auth.account_mail` first (payload: the address and the client's
  address and user agent, no token): the request does the same work for
  every address and the job looks the account up, issues the token and
  queues `mail.send`.
- **Agents**: see [Servers and agents](#servers-and-agents-phase-2).

### Job concurrency classes (Phase 10)

Every instance's worker splits job kinds into **concurrency classes**, each
with its own slots (Tokio semaphore) and its own claim query. A class can
never use another class's slots, so slow work cannot starve short work —
before Phase 10 all kinds shared 4 slots, and a handful of deploys to an
unreachable server (≈2 min each) or certificate distributions blocked
certificate renewals, mail and notifications behind them.

| Class | Kinds | Slots per instance | Per-key cap (cluster-wide) |
|---|---|---|---|
| `control` | `mail.send`, `auth.account_mail`, `notify.deliver`, `github.webhook`, `github.deploy_later`, `dev.demo` | 4 | — |
| `retention` | `backup.prune` (waits on an agent for each copy it deletes, so never in `control`) | 2 | — |
| `acme` | `cert.issue`, `cert.issue_page` | 3 | 1 per key: `acme:<owner>` (new orders, forced renewals), `acme-renew:<owner>` (scheduled renewals, priority 10), `acme:unlinked` (the page of unknown names, priority -10) |
| `workload` | `deploy.run` (builds run inside it), `deploy.image_update`, `deploy.upload`, `resource.teardown`, `k8s.teardown`, `cron.run` | 4 | 2 per organization |
| `backup` | `backup.run`, `backup.restore`, `backup.restore_test`, `self_backup.run` | 2 | 2 per organization |
| `delivery` | `cert.distribute` | 2 | 1 per server |
| `maintenance` | `host_update.guarded`, `host_update.run`, `self_update.run`, `cluster.operation`, `registry.gc` | 2 | — (their schedulers limit them) |
| `general` | any kind no class lists (none today; a unit test keeps the table complete) | `jobs.concurrency` (4) | — |

- **Fairness keys.** Enqueuers of tenant work set `jobs.fairness_key`
  (`org:<uuid>` for deploys, teardowns, cron runs, backups, restores and
  restore tests, manual and automatic;
  `server:<uuid>` for certificate delivery). A class with a per-key cap
  claims with `claim_fair`: it counts the class's running jobs per key
  (index `jobs_running_fairness_idx`), skips due jobs whose key is at the
  cap, and orders the rest by priority, then by *running + rank within the
  key*, then due time — so with equal priority the key with the fewest
  running jobs goes first (round robin). One organization with 100 queued
  deploys holds at most 2 workload slots; another organization's deploy
  starts with the next free slot instead of after the backlog. Jobs without
  a key are never held back.
- **Cluster-wide cap.** `claim_fair` takes a transaction advisory lock per
  class (`LockKey::named("kubeify.jobs.claim.<class>")`) around its single
  claim statement, so two instances never both see "1 running" and both
  start a second job of the same key. The lock is held for one statement;
  unkeyed classes keep the plain `FOR UPDATE SKIP LOCKED` claim with no
  lock. Rows are still claimed with `SKIP LOCKED`, leases and heartbeats are
  unchanged, and recovery after a crash is the same reaper path.
- **Wake-ups.** A finishing job with a fairness key notifies
  `kubeify_jobs_available`, so a job held back by the cap is claimed by any
  instance right away instead of at the next 5 s poll.
- **Configuration** (`server.toml` / env, validated at start):
  `jobs.classes = ["workload=8/3", "control=6"]` sets
  `<class>=<slots>[/<per-key>]` (`/0` removes the cap; a new name defines a
  class), `jobs.class_kinds = ["cron.run=maintenance"]` moves kinds between
  classes, `jobs.concurrency` sizes the general class. Worst-case
  concurrency per instance is the sum of the slots (23 by default); keep
  `database.max_connections` comfortably above it (handlers hold a pool
  connection only per query, and heartbeats use their own one-connection
  pool).
- **Connections outside the pool.** Every `LISTEN` consumer (jobs,
  job events, agents, logs, channels, certificates, notifications, data
  keys) subscribes to the process's **one shared `LISTEN` connection**
  (`kubeify_db::listen`, via `kubeify_db::pool::listener`; clippy forbids
  `PgListener::connect_with` elsewhere; `application_name`
  `kubeify-listen`): a listener built on the main pool keeps one of its
  connections for good, and 8 of them left a 10-connection pool starving
  (n49). The hub `LISTEN`s on the union of its subscribers' channels
  (reference-counted, `UNLISTEN`ed when the last subscriber leaves) and
  fans notifications out through a bounded queue per subscriber
  (`SUBSCRIBER_BUFFER`, 1024): a slow subscriber never blocks the others;
  it is told it lagged instead, exactly like after a reconnect
  (`try_recv` → `Ok(None)`), and catches up the way it does after
  connecting (re-sweep). All leader roles of an instance share **one
  leader session** (`kubeify-leader:<instance>`, see "High availability
  and leader election"). The job worker's heartbeats keep their own
  one-connection pool (a lease must be renewable while handlers hold the
  whole main pool). Postgres therefore needs `max_connections` of at least
  `database.max_connections` + 1 (`LISTEN`) + 1 (leader) + 1 per job
  worker, about 23 per instance with the defaults (before 2026-12: 41, one
  connection per listener and per role).

## Tenancy and authorization (Phase 1)

```text
instance ── instance admins (D4): sign-in providers, mail, registration, self-update, server pool
   └─ org ── memberships: user × scope → role (one role per user per scope)
        └─ project ─ environment ─ resource (app, database, service, cron, volume)
```

- **Data model** (`crates/db/migrations/20261202120000_tenancy.sql`):
  `instance_settings` (one row: registration mode and domains, soft-delete
  recovery window, audit retention), `users` (identity-independent fields;
  primary email unique case-insensitively), `orgs` (a fresh install has
  exactly one, `is_default`), `projects` and `environments` (soft delete:
  `deleted_at` + `purge_after`; `environments.protected` switches deploy
  approvals on, see "Deploy controls (Phase 4)"), `roles` (5 built-in rows with fixed IDs whose permissions
  live in code, plus per-org custom roles), `memberships` (org/project/
  environment scope enforced by composite foreign keys), `invites` (SHA-256
  of a single-use token). `audit_log`, `data_keys` and `mail_settings` are
  in the two following migrations.
- **Policy**: `kubeify_core::authz::authorize(actor, permission, target)`
  is the only place org permissions are decided; `authorize_instance` for
  instance permissions; `authorize_role_assignment` /
  `authorize_role_definition` add the no-escalation and owner rules on top.
  Targets carry their ancestry (org → project → environment → resource) so
  grants inherit downward without I/O. See `docs/security.md` for the
  permission list and role matrix.
- **Visibility**: callers with no role anywhere in an org get `404` for it
  and everything in it; members lacking a permission get `403` naming it.
- **Audited mutations**: handlers write through `audit::Mutation`, whose
  only commit path appends the audit entry in the same transaction.
  `audit::enforce` (on all authenticated routes) turns a successful
  `POST/PUT/PATCH/DELETE` that recorded nothing into a `500` in debug
  builds (an error log in release).
- **Soft delete**: projects and environments are restorable until
  `purge_after` (instance setting, default 7 days); the maintenance leader
  hard-deletes them afterwards and records a `system` audit entry.

### Actor hand-off: how authentication plugs in

Authentication and authorization meet at one contract:

1. `kubeify_server::auth::session::layer`, layered on every `/api` route
   in `crate::http::router`, verifies the credential (session cookie +
   CSRF token for writes, or `Authorization: Bearer kbt_...`) and, on
   success, inserts exactly one `kubeify_core::authz::Identity` into the
   request extensions:
   `Identity::User { user_id }` for a session, or
   `Identity::ApiToken { token_id, user_id, scopes }` for a token
   (`scopes: TokenScopes` restricts the token to a subset of org and
   instance permissions; it can never exceed its user). On failure it
   inserts nothing (and may reject outright, e.g. for a revoked session).
2. Handlers take `actor::Caller`. Its extractor answers `401
   unauthenticated` when no `Identity` is present, or when the user is
   unknown, soft-deleted or `disabled`; otherwise it loads the
   instance-admin flag and all role grants and builds the `Actor`. The auth
   layer never loads grants or decides permissions.
3. First-admin setup calls `kubeify_server::tenancy::bootstrap_first_owner`
   in the same transaction that creates the first user (creates the default
   org, makes the user Owner and instance admin, audits it; refuses if any
   org exists). Invite acceptance calls `tenancy::accept_invite` (pending,
   unexpired, addressed to the user's email; creates the membership and
   audits it). Sign-up checks `kubeify_core::registration::RegistrationPolicy`
   built from `instance_settings`.
4. Flows without a `Caller` (setup, sign-in, sign-up) audit with
   `audit::record(conn, principal, label, meta, entry)`; a mutating route
   that deliberately records nothing returns the `audit::AuditExempt`
   response extension.
5. Before disabling or deleting a user, check
   `kubeify_db::tenancy::orgs_where_sole_owner` (an org must keep an owner).

Account-security routes additionally take `auth::session::SessionCaller`
(a `Caller` that came through a browser session, not an API token).
Integration tests can also enable the cargo feature `test-auth` (only
through `kubeify-server`'s own dev-dependency), which accepts an
`x-kubeify-test-user: <user id>` header; `src/lib.rs` refuses to compile
that feature into an optimized build. `tests/auth.rs` exercises the real
credentials end to end.

### MCP endpoint

`POST /api/mcp` (`kubeify_server::mcp`) offers the authenticated REST API as
MCP tools. It has no business logic, permission check or list of endpoints
of its own:

- **Catalogue.** `api::authenticated_openapi` and
  `api::authenticated_router` come from the same `OpenApiRouter`, so an
  operation is offered exactly when its route is served. A new endpoint
  shows up by itself; one that cannot work over MCP (stream, file, browser
  session) goes into `catalog::EXCLUDED` with a reason, and unit tests fail
  until it does. Tools for common work are rows in `tools::COMMON`.
- **Authentication** is `auth::oauth_server::authenticate_mcp`, before the
  body is read. The route is outside `auth::session::layer`, which never
  accepts OAuth access tokens.
- **A tool call is one in-process request** to the REST router with its
  audit check (`audit::enforce`). It is built from the catalogue's method
  and path; each path value is encoded as one segment, so it cannot name
  another route. It carries the `Identity`, the peer address, the request
  ID and the headers client addresses and audit entries are read from,
  never `Authorization`, `Cookie` or an extension of the outer request.
  Without a `SessionContext`, session-only endpoints refuse.
- **Time.** The call gets its route's own timeout
  (`http::request_limit`); the outer request gets the longest of those plus
  a margin. A client that disconnects cancels the call, as with REST.
- **Logs.** One line per call: tool, operation ID, status, duration; never
  arguments. HTTP metrics count the outer request.

### Authentication data (`20261202130000_authentication.sql`)

```text
users ─┬─ user_passwords      argon2id PHC string
       ├─ sessions            SHA-256 of the cookie token, idle + absolute expiry, methods, IP, UA
       ├─ totp_credentials    encrypted secret, last accepted step (replay protection)
       ├─ recovery_codes      SHA-256, single use
       ├─ passkeys            WebAuthn credential (public key, counter), name, last use
       ├─ user_identities ── auth_providers (kind, slug, client ID, encrypted secret, settings)
       ├─ api_tokens          SHA-256, prefix, scopes, expiry, last use
       └─ user_tokens         SHA-256 of emailed single-use tokens (verify, reset)
auth_challenges   pending ceremonies by token hash: mfa, passkey_login/register, oauth (PKCE, nonce, binding)
auth_throttle     failure counters / locks per account hash and client network
auth_settings     password / passkeys enabled, mandatory 2FA (one row)
memberships.managed_by_provider   org memberships maintained by an OIDC group mapping
```

Ceremony state lives in Postgres, not in process memory, so any instance
can finish a flow another one started.

## Servers and agents (Phase 2)

```text
 new server                         control-plane host(s)
 ──────────                         ──────────────────────────────────────────────
 kubeify join ─▶ kubeify-agent enroll
   key + CSR generated locally ──TLS, SNI join.kubeify.internal──▶ Traefik :443/:8443
   root pinned by token fp          (TCP passthrough + PROXY v2) ─▶ server :8444 Enrollment
                                     token consumed, server row, node cert (14 d)
 systemd: kubeify-agent run
   mTLS, SNI control.kubeify.internal ─▶ Traefik ─▶ server :8445 AgentControl.Session
   Hello(in-flight) ─▶ Welcome          heartbeats, commands, progress/logs/results
   RenewCertificate at half-life        collectors: host facts (1 h), metrics (60 s)
```

**Enrollment.** An instance admin creates a join token (`POST
/join-tokens`): 32 random bytes (only a domain-separated SHA-256 is
stored), the SHA-256 of the CA root and the join address, encoded as
`kbj1_…`. The API returns the one-line command. On the new server the CLI
installs the verified agent binary, then `kubeify-agent enroll` generates
an ECDSA P-256 key, connects with TLS that only succeeds if the presented
chain contains a root with the pinned fingerprint, and sends token + CSR +
host facts. The server consumes the token atomically (single use, expiry,
revocation), creates the `servers` row, signs a node certificate (URI SAN
`kubeify://<trust-domain>/server/<id>`, client auth, 14 days), records it,
audits `server.enroll` and returns chain, CA bundle and control endpoints.
The control-plane host's own agent is enrolled the same way by `kubeify
install` (a token issued with `kubeify-server agent issue-join-token
--control-plane` inside the server container).

**Control channel.** The agent dials out (never listens), presents its
certificate (mTLS, TLS 1.3, ALPN h2) and opens `AgentControl.Session`. The
control listener verifies the chain and the trust domain during the
handshake; a removed server's RPCs are answered `PERMISSION_DENIED` after
it. `Hello` lists commands still
running from a previous stream; `Welcome` carries the heartbeat interval,
the instance ID and current control endpoints. Heartbeats flow both ways;
three missed ones end the stream. The agent reconnects with exponential
backoff (1 s → 60 s) and ±50 % jitter, trying announced endpoints first and
its join address last; when a whole round fails it asks the public join
endpoint where control is now (`Enrollment.LocateControl`, node
certificate). Control endpoints reach the agent with `Welcome`, every
`ApplyMesh` push and renewals, and are persisted each time. It renews its
certificate (new key) once half of its lifetime has passed; only the
current certificate opens control and relay streams, and the previous one
may renew only until the agent acknowledges the new one (reconnecting with
it, or a `CertificateAck` frame). A removed
server's agent gets `Decommission` or `PERMISSION_DENIED` — both over the
server-authenticated channel — deletes its identity and exits with status
78, which systemd does not restart. A `certificate_revoked` alert during
the handshake is unauthenticated: the agent only enters `suspended`
(identity kept, long backoff) and reports it on its next connection.

**Commands** (`agents::commands`): typed (`ping`, `host_facts`,
`metrics_snapshot`, and a diagnostic `sleep`), with request IDs,
idempotency keys, delivery deadline, overall timeout, cooperative
cancellation, progress and streamed output (capped at 1 MiB per command).
The async API other modules use:

```rust
let rec = hub.dispatch(server_id, &AgentCommand::HostFacts, &opts).await?; // any instance
let out = hub.wait(rec.id, timeout).await?;      // or hub.run(...) for both
hub.cancel(rec.id, "reason").await?;
commands::queue_in(&mut tx, server_id, &cmd, &opts).await?; // inside a job's transaction
```

**Routing across instances (HA).** `agent_commands` is the routing record.
`dispatch` inserts a `pending` row and `NOTIFY kubeify_agent_commands`.
Every instance `LISTEN`s; the one holding the agent's stream (its session
registry, mirrored in `servers.session_instance`/`session_id`) claims the
row (`pending → running`, `holder_instance`, `holder_session`) — the claim
only succeeds while that stream is the server's *current* one, so an
instance still holding a stale stream cannot take work it cannot deliver —
sends the command, writes progress/output/result into the row and
`NOTIFY`s `kubeify_agent_command_events`; waiters on any instance wake up
(and poll every 2 s, since NOTIFY is best-effort). Cancellation flags the
row and notifies the holder. Holders also rescan pending commands of their
streams every minute, and on their next 15 s tick after a delivery failed
on a database error. If the stream ends before the agent acknowledged a command (any
frame for it), the command goes back to `pending`; an acknowledged one is
marked detached. When an agent reconnects (to any instance), that instance
re-attaches the in-flight commands the agent reports (also requeued ones)
and fails `running` ones the agent no longer has (`agent_lost_command`);
results the agent finished while disconnected arrive from its outbox and
are still recorded. Each instance heartbeats its `control_plane_instances`
row every 15 s (an instance counts as gone after 60 s, i.e. four missed
heartbeats; its row is deleted after 120 s, checked every minute); the `agents` leader (every 30 s) marks servers offline whose holder
stopped heartbeating or that went silent (a stream records the agent's heartbeat in
`servers.last_seen_at` every sixth heartbeat), fails commands nobody can
deliver (`agent_unavailable`), whose holder died, or whose stream ended
and that the agent did not re-attach within 150 s (`agent_disconnected`),
and times out commands past their deadline. A command whose agent reported
a write that must finish (`Progress.write_started`, a restore writing its
target or a host package update changing the host; `write_started_at`)
is exempt from all three until `agent.write_hold` past its deadline: the
agent never drops such a write, so the relay, the sweep and
`hub.wait_write` wait for its answer (decision n45). The agent repeats the
report every minute, with every progress report and on every new stream;
the relay reads queued frames before its deadline timer, looks once more
10 s later before it times a command out, and retries recording the
report until it is stored (n46). `agent.write_hold` must cover the
agent's window (120 s + 6 h); only tests may set less
(`agent.write_hold_unchecked`). Every command except
explicitly long-running kinds needs a timeout (at most one hour). Removal is broadcast with
`NOTIFY kubeify_servers` so every instance revokes immediately (and
re-reads the removed set every minute).

**Health.** While connected, the holding instance samples metrics every
`agent.metrics_interval` (Docker disk usage on connect and hourly: `docker system df` is heavy) into
`server_metrics` and refreshes host facts every `agent.facts_interval` into
`servers.facts`. `server_events` records `enrolled`, `online`, `offline`,
`cert_renewed`, `cert_expiring`, `removed`; Phase 9 turns them into
notifications. Samples, events and finished commands are pruned after
`agent.metrics_retention` (7 days).

**Private mesh (Phase 2b).** `MeshAllocator` (server, `agents::mesh`) and
`MeshAgent` (agent, `kubeify_agent::mesh`) per provider, selected per
install (`agent.mesh.provider`, recorded in `mesh_settings`; a different
provider later is refused):

```text
 enroll ──▶ advertisement: WG public key, candidate endpoints     (key generated on the node)
         ◀── assignment: overlay /32 from mesh_addresses (in the enrollment tx), full peer list
 any change (join, removal, endpoints, rotation stage, settings)
   └─ mesh_settings.revision++ ; NOTIFY kubeify_mesh
        └─ every instance: ApplyMesh to the agents it holds (Welcome also carries the assignment)
 agent: kubeify0 via `ip`/`wg` (WgBackend trait), peers converged, firewall follows peer set
 control plane on the mesh: Traefik `mesh` entrypoint on <cp-overlay-ip>:8445 → server :8445
 NAT'd peers: local UDP proxy ⇄ MeshRelay.Tunnel (gRPC/mTLS, SNI relay.kubeify.internal :443) ⇄ server :8446
```

- **WireGuard** (`agents::mesh::wireguard`, `kubeify_core::mesh`):
  deterministic allocation (lowest never-used address of the overlay CIDR,
  default `10.213.128.0/17`), peer lists from `servers.mesh`
  (`WgNode`: address, key, endpoints, observed public IPs, rotation stage),
  keepalive 25 s on every peer, staged key rotation by the `agents` leader
  (`agents::mesh::rotation`), relay fallback (`agents::mesh::relay`, agent
  `mesh::relay`).
- **Tailscale/Headscale** (`agents::mesh::tailscale`): encrypted auth key,
  nodes report tailnet addresses, which become mesh addresses and control
  endpoints.
- **Status**: agents answer `GetMeshStatus` / `GetFirewallStatus` (collected
  every metrics interval / five intervals) into `server_network_status`.
- **Host firewall** (`kubeify_agent::firewall`): policy → nftables table
  `inet kubeify` / ufw / firewalld, Docker-published ports governed by a
  `forward` chain, revert timer, drift; applied by the agent after the
  installer/join asked. `kubeify-network.service` restores mesh and
  firewall at boot before Docker. On a k3s node it also keeps pods and
  Kubeify's Docker workloads apart (`Policy::cluster_guard`: new
  connections between the pod interfaces and the workload, stack and
  build bridges are dropped both ways, except DNATed public ports, and
  those bridges never reach the cluster's Service network); the
  namespaces' egress policies leave LAN and VPC ranges, Docker's pools
  included, reachable.

See `docs/security.md` (mesh trust model, relay, firewall) and
`docs/install.md` (flags, prompts).

## Docker deployments (Phase 3)

```text
 API: deploy / redeploy / rollback / restart / stop / start / scale
   └─ deploy::ops::start (one audited transaction)
        snapshot: spec + variables resolved (secrets sealed) + files + ports + volumes
        policy check (early) ─ deployment row `queued` ─ job `deploy.run` (idempotency key)
 job `deploy.run` (any instance; durable, retried, cancellable)
   ├─ docker_pull_image   tag → digest, pinned into the snapshot        (deploy only)
   ├─ runtime policy      authoritative pre-start check (deploy::policy::effective)
   ├─ docker_rollout      sealed agent command, idempotency key deploy:<id>:rollout
   │    agent progress/log ─▶ deployment stages + logs ─▶ job progress (job events WS)
   └─ outcome             succeeded → current release (+ image retention)
                          failed / cancelled → previous release keeps serving
 status loop (each instance, agents it holds, deploy.status_interval)
   └─ docker_resource_status → resources.status ("Running, 2 of 2 healthy")
 maintenance leader: teardown of deleted resources (job `resource.teardown`),
                     deployments whose job ended without finishing them → failed
```

**Resource model** (`kubeify_core::deploy::spec`, migration
`20261210120000_resources_and_deployments.sql`). A resource (`app`,
`service`, `volume`, and `database` created through the databases API —
see [Operations](#operations-phase-3); `cron` stays a reserved kind, scheduled
jobs belong to apps) belongs to an
environment and is placed on **exactly one server** (D11): chosen, or picked
automatically among online servers with Docker running and matching labels,
by most free memory after the memory limits already placed there
(`kubeify_core::deploy::placement`). Its `ResourceSpec` (JSON, validated
field by field) holds the source (`image`, `dockerfile`, `git`,
`compose`; see [Builds](#builds-phase-3)),
command/entrypoint, ports, replicas, CPU/memory limits, restart policy,
health check (HTTP/TCP/command with interval, timeout, retries, start
period), volumes (private per resource, or a `volume` resource mounted with
`shared: true`), file mounts, labels, pre/post-deploy hooks, drain and stop
grace, the rollback window (`keep_images`) and the policy-gated fields
(`privileged`, `host_network`, `host_mounts`). Secrets never live in the
spec: registry credentials, secret file contents and secret variable values
are stored encrypted beside it.

**Host ports.** Published ports get a host port from the server's range
(`servers.port_range_start/end`, default 20000–29999, `PUT
/servers/{id}/port-range`) or an explicit one; `port_allocations` (primary
key server/protocol/port) records the owner of every port and makes
conflicts impossible; reserved ports (22, 53, 80, 443, 5432, 6443,
8443–8446, 10250, 51820, …) are never assigned, and neither are the ports
the server's agent reports as listening on the host (host facts
`listening_ports`), the configured WireGuard port, or the managed
registry's port on the server that runs it. The edge router test-binds
ports that are new to it before recreating; a failed recreate restores the
last working route set, so one bad port fails only its own deploy.

**Variables** (`kubeify_core::deploy::vars`): environment variables, shared
groups (org- or project-level, attached to resources in order) and resource
variables layer into each resource's effective set; `${{ NAME }}`,
`${{ environment.NAME }}`, `${{ shared.GROUP.NAME }}` and
`${{ RESOURCE.NAME }}` reference other variables, resolved at deploy time in
the deploying resource's context, with cycle detection naming the chain,
secret taint, and size/depth limits. `shared.GROUP` resolves only through a
group attached to that resource, and references to groups the author
cannot read are refused when written. See `docs/api.md` for the syntax
table.

**Deployments.** A deployment is an immutable snapshot (non-secret
`config` + `config_hash`; the resolved runtime environment and file
contents sealed with the org key, bound to the resource so redeploys and
rollbacks reuse it) plus the pinned image digest, a state machine
(`kubeify_core::deploy::state`: `queued → building → pushing → deploying →
succeeded`, or `failed`/`cancelled`; image sources go straight from
`queued` to `deploying`) and per-stage timing (`queued`, `build`, `push`,
`roll_out`, `healthy`; build and push are `skipped` for images). One
deployment per resource is in flight (partial unique index). Triggers:
`deploy` (current config, tag re-resolved), `redeploy` (current release's
snapshot, fresh containers), `rollback` (any previous successful release),
`restart` (rolling), `stop`, `start`, `scale`. Logs are stored per
deployment (10 000 lines); config diffs compare snapshots
(`deploy::snapshot::diff`, secret values never shown).

**Agent commands** (`proto: Docker*`, `agents::commands::AgentCommand`):
`DockerPullImage`, `DockerRollout`, `DockerStopResource`,
`DockerRemoveResource`, `DockerResourceStatus`, `DockerRemoveImages`.
Commands that carry secrets are **sealed**: their payload is stored
encrypted with the instance data key (`agent_commands.payload_sealed`) and
decrypted by the holding instance right before it goes onto the agent's
mTLS stream. Only `pending` and `running` rows keep a payload: a trigger
(`agent_commands_drop_finished_payload`) empties it as a row reaches any
terminal state, since only delivery reads it (retries queue a new
command). Sealed commands record their org (`agent_commands.org_id`, from
the workload, build, resource or backup they name); deleting the org
cancels its pending commands and empties its running ones
(`servers::purge_org_commands`). The agent finds everything by label (`kubeify.managed`,
`kubeify.resource`, …; `kubeify_core::deploy::naming`) and never touches
other Docker objects.

### Rollout and traffic switching

The agent converges a resource to N healthy replicas of a release
(`kubeify_agent::docker::rollout`):

1. ensure the environment network and volumes; pull (pinned digest);
2. pre-deploy hook as a one-off container (new releases only; failure
   aborts, nothing changed);
3. start the new replicas under **unique container names only** (they are
   on the environment network but do not answer to the service name yet);
4. **health gate**: HTTP/TCP probes run from `kubeify-probe` (a busybox
   helper on the environment network; HTTP is one fixed `GET … HTTP/1.0`
   through `nc`, reading only the status line: 2xx/3xx are healthy and
   redirects are never followed), command probes inside the replica;
   failures count once per interval after the start period; a replica that
   exits or restarts fails at once. Without a health check a replica must
   run for two seconds and, when it declares a TCP port, accept connections
   on it (at most 60 s; past that the switch happens with a warning in the
   log). Failure → the new replicas are removed and the old ones never
   stopped serving (`kept_previous`);
5. **switch**: new replicas are reconnected with the service alias (the
   resource slug) and, for published ports, the edge router's backend set
   is replaced and the change confirmed through its API;
6. post-deploy hook; failure switches traffic back and removes the new
   replicas;
7. **drain**: old replicas leave the edge first, keep running for
   `drain_seconds`, then stop gracefully (`stop_grace_seconds`, the image's
   stop signal).

Cancellation is honoured until the switch; afterwards the rollout
completes. Scale and start keep healthy replicas of the same release and
config hash and only add or drain the difference.

Every replacement in Docker mode takes this path — deploy, build, compose
service, redeploy, rollback, restart, variable changes (they ship with a
deploy), scale, image updates and system redeploys (database TLS
renewals); [n67](decisions.md#n67) lists each one. Two kinds of workload
are **stop-first** instead (the old replicas stop after the pull, before
the new ones start): one-click databases (one server per data volume) and
host-network apps (their replicas hold the host's ports). Each phase is
reported as structured progress (`{"stage", "detail", "rollout": {strategy,
reason, old/new replica counts}}`), which the control plane keeps on the
deployment's `roll_out` stage (`StageView.rollout`) and the dashboard shows
live.

**Image updates** ([n68](decisions.md#n68)) are opt-in per resource: the
maintenance leader queues an `image_update.check` job for each watch that
is due (interval ± 10 %); the check sends a `HEAD` manifest request for the
tag the current release was deployed from (through the SSRF guard, with
the resource's registry credentials) and starts a normal `Deploy` with an
`image_update` origin when the digest changed. Its deployment (the running
release re-pinned to the checked digests) runs as a `deploy.image_update`
job: the same handler as `deploy.run`, under a kind control planes before
image updates do not claim. In a protected environment its deployment
request waits as `pending_guarded` / `approved_guarded` (shown as pending /
approved), states an older instance's approval endpoint and dispatcher
never match; a dispatch re-checks the release, the watched tags and the
running replica count under the resource lock, and a skip releases the
digest set in the transaction that ends the request or deployment.

```mermaid
sequenceDiagram
    participant J as Deploy job (server)
    participant A as Agent
    participant N as New replicas
    participant E as kubeify-edge
    participant O as Old replicas
    J->>A: DockerRollout (pinned digest, edge settings)
    A->>A: prepare networks, refresh host firewall (fails closed)
    A->>N: pre-deploy hook, start under unique names
    loop health gate (probe helper / command probes)
        A->>N: probe
    end
    alt unhealthy, exited or cancelled before the switch
        A->>N: remove
        A-->>J: failed, kept_previous (old replicas never stopped serving)
    else healthy
        A->>N: connect with the service alias
        A->>E: backends := new replicas (staged, renamed in)
        A->>E: confirm through the API
        A->>N: post-deploy hook
        alt post-deploy hook fails
            A->>E: backends := old replicas
            A->>N: remove
            A-->>J: failed, kept_previous
        else
            A->>E: drain: old replicas leave the backends
            A->>O: wait drain_seconds, stop gracefully, remove
            A-->>J: succeeded (current release)
        end
    end
    Note over E: stop/remove resource or removing a replica:<br/>backends shrink first (empty → routers removed)
```

Edge state per resource (`<state>/edge/routes/<resource>.json`):
`absent` → (rollout with published ports) `serving{backends}` → (rollout,
scale, drain) `serving{backends'}` → (stop, last replica removed)
`empty` (routers removed, ports still held) → (remove resource, ports
unpublished) `absent`. A new or removed host port recreates
`kubeify-edge` (see Limits).

**Choice: alias swap for internal traffic + a per-server edge router for
published ports.** Internal service discovery uses Docker's embedded DNS on
a per-environment bridge network (`kubeify-env-<environment id>`): a
resource is reachable as `<slug>` by the other resources of its
environment, and environments (and so projects) are isolated from each
other by Docker's inter-network isolation. Published ports are owned by
`kubeify-edge`, a Kubeify-managed Traefik per server (file provider,
dynamic configuration uploaded into the container through Docker's archive
API into a staging directory and then renamed into the watched one, so
Traefik never reads a half-written file — an earlier in-place write
briefly dropped the TCP routers on a real host and the entrypoint answered
404; API bound to the container's loopback): replicas never bind host
ports, so any number of replicas, and old and new generations during a
rollout, serve one published port; switching is an atomic dynamic
configuration change, confirmed before old replicas are drained. Measured:
zero failed requests across scale, rolling update, failed rollout and
rollback (integration test `tests/deploy.rs`, and on a real host).

Limits:

- **Internal traffic** switches by DNS: a client that resolved an old
  replica's address before it stopped may see a refused connection during
  that replica's shutdown (clients that re-resolve per connection — most
  HTTP clients — are unaffected; long-lived connections are closed by the
  old replica's graceful shutdown). Kubernetes mode (Phase 6) uses Services.
- The edge router's **entrypoints are static**: publishing a *new* host
  port (or removing the last one) replaces `kubeify-edge` (prepared first,
  then swapped: about a second without listeners on that server). Rollouts,
  scaling, stop/start and every routing change (Phase 5) never do.
- Published ports are raw TCP/UDP. Phase 5 added the `web`/`websecure`
  entrypoints, HTTP routers for domains, middlewares and certificates to the
  same container — see [Routing](#routing-phase-5).
- A host-network workload (policy-gated) is replaced stop-then-start.

### Status and housekeeping

Each instance asks the agents it holds for container status (state,
health, restarts, CPU/memory) every `deploy.status_interval` and stores a
summary per resource (`running`, `degraded`, `failed`, `stopped`).
`GET /resources/{id}/containers` refreshes only that resource first (the
agent inspects and samples its containers alone). Agents read `docker stats`
once per container (`one-shot`) and compute CPU use since that container's
previous reading, which they keep in memory: the periodic report leaves one
at most `deploy.status_interval` old, so a page's CPU figure is an average
since then. Without a usable reading (a container seen for the first time,
restarted, or last read over 90 s ago) the agent takes a second one after
250 ms. Letting Docker take both readings costs one to two seconds per call.
The maintenance leader queues `resource.teardown` for resources of deleted
projects/environments (stop; remove volumes once the scope is purged) and
for resources past their recovery window (containers, volumes by label,
network when unused), and closes deployments whose job ended without
finishing them. After a successful release, images of releases outside the
resource's rollback window (`keep_images`, default 5) are removed if no
container uses them, and those releases are recorded as retired
(`deployments.images_retired_at`, also set by the registry collector).
Deployments report `rollback_available`: not retired and within the window,
or every image still kept or pullable again by digest (only the managed
registry's images are collected); raising `keep_images` never brings a
retired release back. A rollback to a release whose images were retired
is refused (409) — deploy that version again.

### Builds (Phase 3)

```text
 deploy (source dockerfile/git/compose)       build server (agent)
 ─────────────────────────────────────        ──────────────────────────────────────────
 queued ─▶ build: choose the build server     kubeify-buildkitd-<org>  one BuildKit daemon per org
   compose from a repo: git_resolve ─────────▶                    (privileged, pinned image, unix
     (commit + compose file, host keys TOFU)                      socket on the org's volume — never
   build_image (sealed) ─────────────────────▶ kubeify-build-<id> TCP), cache GC'd to builder_cache_gb
     deploy key / HTTPS token, BuildKit         git fetch at the pinned commit (deploy key in a
     secrets, push token                        tmpfs, strict known_hosts) ─▶ buildctl build
   ◀─ progress build → push, scrubbed logs      --secret, build args, target, platforms,
 push ◀─ digests, commit, host keys             per resource/branch local cache (LRU, capped)
 pin: commit + digests into the snapshot        ─▶ push to the registry
 roll_out (unchanged; compose: per service)   kubeify-registry (managed, on the mesh address)
```

**Sources** (`kubeify_core::deploy::spec`): `dockerfile` (a `repository`
— `git` URL + ref; `github` reserved for Phase 4 — plus Dockerfile path,
context, build args, target stage), `git` (shorthand: a Git URL built
with its Dockerfile), `compose` (a compose file from a repository —
`path`, default the first of `compose.yaml`, `compose.yml`,
`docker-compose.yaml`, `docker-compose.yml` — or `inline`, plus per-service
settings such as domains, stored for Phase 5). Git URLs are `ssh://`,
`user@host:path` or `https://` (`kubeify_core::deploy::build::GitUrl`:
no credentials in URLs, no `http://`/`git://`/`file://`, nothing starting
with `-`). Refs are branches, tags or full commit SHAs; a deploy pins the
commit the ref points to when the build fetches it (`deployments.commit_sha`,
`config.commit`), and the deploy preview resolves it on a build server to
show `commit` old → new.

**Build placement** (`kubeify_core::deploy::build::pick_builder`,
[n54](decisions.md#n54)): the resource's `build.server_id`, else the least
busy online dedicated build server (`servers.purpose = 'builds'`) other than
the app's own server, else the app's own server (Kubernetes mode, which has
none: the least busy ready server). Like every builder, it is shared or
dedicated to the resource's org. In Kubernetes mode an image source is
only pinned to a digest, on a server that is online with Docker running and
shared or dedicated to the org (dedicated build servers first;
`k8s::deploy::pick_pull_server`): it receives the org's registry
credentials. Nothing usable refuses the deploy (`409`), and the worker
checks the queued server's dedication again (`target_dedicated_elsewhere`). An environment that requires a build
server (`builds_on_app_servers = false`) stops at the build servers, and a
chosen server must be one (`build_server_required`); nothing usable fails
the deploy with `no_build_server`. Source detection follows the same rule.
A dedicated build server runs builds only: placement refuses it
(`server_builds_only`, also for cluster nodes), deploys of a resource that
ended up there are refused, and a server becomes one only while no live
resource is placed there and it is not a cluster node.

**Native multi-arch builds and build capacity** (`deploy::multiarch`,
`kubeify_core::deploy::multiarch`, [n86](decisions.md#n86)):

```text
 target platforms  build.platforms, else the platform of the servers the resource deploys to
                   (Docker: its server's arch; Kubernetes: the schedulable nodes' kubernetes.io/arch)
 native groups     a platform joins the first server platform that runs it natively and that the
                   chosen server, or a ready server of the pool, has (amd64 also runs 386; arm64
                   runs arm/v7, arm/v6); none → its own emulated group (QEMU in binfmt_misc, from
                   the host facts' build_emulation), none of those → no_builder_for_platform
 per group         a slot on a server of the group (build_slots under an advisory lock): the chosen
                   server, else the least busy build server, else the app's own server; all full →
                   wait ("waiting for a build server (N ahead)", first come, first served per group),
                   longer than deploy.build_queue_timeout → build_queue_timeout
 build             one BuildImage per group, in parallel, logs prefixed [linux/amd64]; a failure or
                   a cancellation cancels the other groups
 index             several groups: each pushes <tag>-<platform> (pinned by digest), then
                   PushImageIndex (sealed, on the first group's server) puts one OCI image index
                   under <tag>; its digest is pinned and deployed
```

The pool is the n54 one per platform: dedicated build servers and the
resource's own server (any ready server in Kubernetes mode); other app
servers never build. A native group never falls back to emulation because
its servers are busy: it waits. A chosen build server builds every platform
it runs natively; the other platforms are placed automatically. Each server
runs at most its build concurrency (`server_build_settings.concurrency`, else
half its CPU cores, 1 to 8; source detections count too); its BuildKit
daemons get the server's CPU and memory limits (`BuildImage.
builder_cpu_millis` / `builder_memory_bytes`, applied when the daemon is
recreated once idle). Slots of deployments that are no longer queued or
building never count; a resumed job finds its slots and re-attaches to its
commands (idempotency keys `deploy:<id>:build[:<group>]`). A build that fans
out pins its commit first (`git_resolve` on the first group's server), so
every group builds the same one. Fan-out, the index and daemon limits need
the agent capability `multiarch_builds` (`agent_outdated` otherwise).
`GET /resources/{id}/build-plan` shows the platforms and where each group
would build now.

**Builder choice: an agent-managed `buildkitd` container**, not `docker
buildx`. The agent only speaks the Docker Engine API (no Docker CLI or
buildx plugin is assumed on hosts), so it runs the pinned BuildKit image
twice: once **per org** as `kubeify-buildkitd-<org>` (the daemon, with
the org's own state volume — layer cache and `RUN --mount=type=cache`
mounts never cross orgs; its unix socket is shared with that org's build
containers through the org's own volume — never a TCP port, because RUN
steps share the daemon's network), plus a second daemon per org for
untrusted builds (pull requests from forks and fork preview
environments), `kubeify-buildkitd-<org>-untrusted`, with its own state,
socket volume and `kubeify-build-<org>-untrusted` network (labelled
`kubeify.build-trust=untrusted`; the server sets `BuildImage.untrusted`,
and places such builds only on agents announcing the `untrusted_builds`
capability — an older agent ignores the flag, so the build fails there
with `agent_outdated`),
and once per build as
`kubeify-build-<deployment>` (git, ssh and `buildctl`), with a scratch
workspace volume and a tmpfs for credentials. A daemon starts on its org's
first build and stops after 15 minutes idle (the agent's builder sweeper
also drops the least recently used orgs' daemons and state beyond 8 per
server, and the single shared daemon of earlier releases). The build
context and Dockerfile are resolved with `realpath` in the build container
and must stay inside the checkout (`build_context_outside`). Cancellation
or a timeout removes the build container, which ends BuildKit's session
and the build.

**Cache.** Two layers: each org daemon's own content store
(garbage-collected to `deploy.builder_cache_gb`) and per resource and
branch exports (`--export-cache type=local,mode=max` into `/cache/<branch
hash>/<service>` on the resource's own `kubeify-build-cache-<resource>`
volume — the only cache a build container mounts —, imported on the next
build). After each build the agent evicts the least recently used branch
caches of the resource beyond `build.cache_mb` (0 disables the cache).
`POST /resources/{id}/build-cache/clear` removes them.

**Shared cache** (`deploy::build_cache`, [n87](decisions.md#n87)). The
second layer can live in the registry instead, shared by every build
server: `build.cache_backend` (`auto` = registry on the managed registry,
local on an external one; `local`; `registry`). The control plane plans
each build's cache — backend (untrusted builds and agents without
`build_cache_registry` fall back to local), the key
(`kubeify_core::deploy::build_cache`: resource, component, branch key,
arch from the platforms or the server's `uname -m`), the refs to import
(this branch's and the default branch's, when recorded live) and to export
(`<image repo>/cache:<branch>-<arch>`, `mode=max`, `image-manifest=true`,
`ignore-error=true`), and the push token's extra scope (pull/push on the
cache repository). After the build it records `build_cache_entries` from
the agent's `BuildImageResult.cache`, evicts the least recently used
entries over `cache_mb` (registry ones are marked evicted; the registry
collector deletes their tags) and, for the local backend, the build-server
choice prefers the server with the warmest cache (`prefer_affinity`).

```text
 build server A ──export──▶ registry <org>/<res>/cache:<main>-amd64 ◀──import── build server B
                                       <org>/<res>/cache:<dev>-amd64  (new branch: imports main's too)
```

**Build insights.** The agent parses BuildKit's plain progress
(`#5 [2/4] RUN …`, `#5 DONE 1.2s`, `#5 CACHED`) into steps (bounded,
scrubbed; `docker/build_insights.rs`) and returns them; the control plane
stores a `build_runs` row per build (started with the build, closed by
the deployment's end), the last uncached duration per step
(`build_step_durations`) for "time saved", and serves a deployment's
insights, the org's history and analytics (Builds page).

**Build inputs.** Non-secret build variables become build arguments
(explicit `build_args` win); secret build variables become BuildKit
secrets (`RUN --mount=type=secret,id=NAME`), written to the build
container's tmpfs and never passed as arguments, environment or layers.
`build.platforms` (e.g. `linux/amd64`, `linux/arm64`) builds a
multi-platform image, each platform natively where a server of it exists
(see above); emulation is optional and installed by the admin (an emulated
group whose server cannot build it after all fails with
`platform_unsupported`, naming what the server can build).

**Registry** (`deploy::registry`). The managed registry (`kubeify-registry`,
CNCF distribution v3, pinned) runs on the control-plane host or a chosen
server, published **only on that server's mesh address** (port 8447,
reserved) with a TLS certificate from the internal CA (90 days, renewed 30
days ahead) and token authentication: the control plane signs ES256 JWTs
with a dedicated key whose self-signed certificate is the registry's only
token root; tokens are minted per push (the build's repositories, the build
timeout + 30 min) and per pull (the image's repository, one hour), and the
CA bundle travels with them so the Engine trusts the registry
(`/etc/docker/certs.d/<address>/ca.crt`, written by the agent). Clients
without a token of their own — k3s nodes (Phase 6) — follow the registry's
realm to the token endpoint `/registry/token` on the first control-plane
host's mesh entrypoint (`http://<mesh address>:8445`, routed there only)
and exchange their cluster's node credential for a pull token (see
"Kubernetes clusters"). Images are
pushed to `<registry>/<org>/<resource>[-<service>]:<deployment>` and
deployed by digest. An org can use an external registry instead
(`PUT /orgs/{id}/registry`: `host[:port][/namespace]` + credentials,
encrypted). Rollbacks and redeploys reuse the stored digest — no rebuild.

**Garbage collection** (job `registry.gc`, scheduled by the maintenance
leader every `deploy.registry_gc_interval`, or `POST
/instance/registry/gc`): `kubeify_core::deploy::build::gc_select` keeps
every digest run by the current release, a deployment in flight or one of
the last `keep_images` releases of the resource (rollbacks reference by
digest), deletes the other built tags — plus the build cache tags no build
uses any more (evicted, cleared, or of deleted resources; live cache tags
are never selected) — and runs the registry's garbage
collector (`--delete-untagged`). The per-platform images of an index are
recorded in `built_images` with `child_of` (the index digest) and tagged
`<tag>-<platform>`: they are kept and deleted with their index, so the
collector never sees them untagged while the index lives. It never starts while a build is in flight
and builds wait for it before pushing.

**Compose** (`kubeify_core::deploy::compose`). The file is parsed with a
strict allowlist (unsupported keys are errors, not ignored), `${VAR}`
interpolation from the resource's variables (secret values only into
`environment`, which then becomes secret), and every service is checked
with the same validation and runtime policy as any resource; keys that
weaken isolation regardless of policy (`pid`/`ipc`/`userns_mode`,
`devices`, `security_opt`, `sysctls`, `cap_add` beyond Docker's default
set, …) are refused. Each service becomes a sub-workload of the resource
(`kubeify.component` label, containers `<slug>-<service>-…`, edge routes
`<resource>_<service>`): services reach each other by service name on the
stack's private network (`kubeify-stack-<resource>`) and are reachable from
the environment as `<slug>-<service>`. Services roll out one at a time in
dependency order, each health-gated; services removed from the file are
scaled to zero. Published service ports are allocated at deploy time
(`port_allocations.component`). Named volumes are private volumes of the
resource shared by its services. A failure part-way leaves the services
already updated running (reported in the error); roll back to restore the
previous release.

**Agent commands** (`proto: GitResolve`, `BuildImage`, `BuildCacheClear`,
`RegistryEnsure`, `RegistryGc`, `PushImageIndex`): `BuildImage`,
`RegistryEnsure`, `PushImageIndex` and `GitResolve` with credentials are
sealed like rollouts; `BuildImage` is the
only long-running kind (timeout up to five hours).

**Builds from the CLI (`kubeify build`, [n88](decisions.md#n88)).** A
local directory instead of a Git checkout, through the same job and agent
command:

```text
 kubeify build [PATH] -r <resource> [--deploy]       (crates/cli: remote::, commands::build)
  ├─ pack       PATH minus .dockerignore → tar.gz (temp file, SHA-256); links leading
  │             outside refused here already
  ├─ upload     POST /resources/{id}/build-contexts   (Bearer kbt_…, deploy:create)
  │             server: streams the body into build_context_chunks (1 MiB bytea rows) while
  │             kubeify_core::deploy::context::walk checks it on a blocking thread;
  │             size cap deploy.build_context_max_mb, 413/422/400; audited
  ├─ build      POST /resources/{id}/builds → ops::start(trigger build | deploy,
  │             upload: CliBuild): snapshot.upload (overrides, secret ids), secrets into
  │             the sealed bundle, the context claimed by the deployment (one build each)
  ├─ follow     GET /deployments/{id}/logs?after=…, GET /deployments/{id} (1 s polls);
  │             Ctrl-C → POST /deployments/{id}/cancel
  └─ result     stdout: the pinned image (--json: an object); exit 0/1/2/3/4/5/130

 deploy.upload → build::run            (deploy::cli_build helpers, delimited in run();
                                        a job kind older control planes do not claim)
  ├─ the upload's platforms replace the resource's before multiarch::plan (n86);
  │  build_context_upload joins the required capabilities (else agent_outdated)
  ├─ BuildImage.context set (deployment_id = the grant), source unset; each platform
  │  group's server is appended to build_contexts.server_ids as its build dispatches
  ├─ a BuildKit daemon of that build alone (on the org's firewalled untrusted
  │  bridge), removed when it ends, orphans swept by the agent (capability
  │  build_context_ephemeral_builder), the build's SSRF guard in
  │  BuildImage.internal_networks/allowed_hosts; the resource's secret build
  │  variables only for callers with env:read_secret; --deploy of a resource with
  │  runtime secrets needs env:read_secret; refused while an older control plane
  │  (no build_only_marker in its heartbeat) is live
  ├─ cache (n87): branch `kubeify build (<uploader>)`, importing the resource's branch
  │  then the default branch read only (no poisoning of Git builds or other users)
  ├─ agent: AgentControl.FetchBuildContext (mTLS; a granted server, that deployment,
  │  while it is queued or building, capacity waits included) → size + SHA-256 check
  │  → walk again → normalized tar → `tar -x` in the build container's /workspace →
  │  the usual buildctl path
  ├─ trigger build (stored `restart` + config.build_only): ends succeeded after the
  │  push (no roll-out, no port change, never current)
  └─ trigger deploy: pinned, rolled out, a release like any other; the build's
     secrets are removed from the sealed bundle before it is saved
 housekeeping   deletes contexts whose deployment ended, and unclaimed ones after
                deploy.build_context_ttl (pushed out by every stored piece)
 limits         per org: build_context_max_uploads in progress, build_context_org_max_mb
                stored; per upload: idle and overall timeouts
```

Several control-plane instances work unchanged: the bytes are in
Postgres, so the instance that received the upload, the one running the
job and the one holding the build server's control stream can all differ.

## Operations (Phase 3)

```text
 logs       agent: docker logs --follow (replicas, hooks, job runs) ─▶ LogBatch frames
            ─▶ holding instance: placement check, scrub secrets, level ─▶ log_lines (by day)
            ─▶ NOTIFY kubeify_logs ─▶ every instance ─▶ live-tail WebSockets / search API
 terminal   WebSocket ─▶ channels::open ─▶ same instance: OpenChannel on the agent stream
                                         ─▶ other instance: NOTIFY kubeify_channels relay
            agent: docker exec -t (container) or setsid --ctty bash -l (host) in a PTY
 files      API ─▶ docker_volume_files ─▶ helper container mounting only that volume
 databases  POST /environments/{id}/databases ─▶ resource kind database + database_settings
            + encrypted variables ─▶ normal deploy (stop-then-start)
 cron       scheduler leader (5 s) ─▶ cron_runs + job cron.run ─▶ docker_run_job (app's release)
```

### Logs

**Choice: Postgres, range-partitioned by day** (`log_lines`, partitions
`log_lines_pYYYYMMDD`), not compressed chunks: searches with filters,
cursors and a live tail are plain indexed queries, retention is `DROP
TABLE` of whole days, and there is no second storage system to back up or
secure. Compression is left to Postgres (TOAST for long lines).

- **Shipping** (`kubeify_agent::docker::logs`): the agent follows the
  Docker logs (`--timestamps`) of every managed container with role
  `replica`, `hook` or `job` (found on Docker container events, with a
  full re-list every 60 s as a backstop), buffers at most 8 MiB of lines
  while the control plane is unreachable (oldest dropped), limits each container to
  1000 lines/s (burst 5000), cuts lines at 16 KiB and sends batches (≤
  1000 lines / 1 MiB, every 0.5 s) as `LogBatch` frames on its control
  stream. Per-container cursors advance only when the control plane acks a
  batch (`LogBatchAck`) and are persisted (`log-cursors.json`), so a
  restarted agent resumes without gaps; delivery is at least once (a lost
  ack re-sends one batch). Dropped lines are counted per resource.
- **Ingest** (`ops::logs::IngestWorker`, per agent stream, in order):
  lines of resources not placed on that server are dropped (an agent can
  never write another server's logs); secret values of the line's release
  and of the resource's current release (secret variables and secret file
  contents, from the encrypted deployment snapshot) are replaced by
  `[redacted]` before anything is stored or streamed; a level is guessed
  (JSON/logfmt `level`, leading `ERROR`/`WARN`/...); timestamps in the
  future are clamped, older than the retention dropped. The batch, the
  daily usage (`log_usage`) and a `NOTIFY kubeify_logs` commit together.
- **Live tail**: every instance `LISTEN`s once and wakes the WebSockets of
  the resource, which read `seq > last` (plus a 2 s poll); lines appear
  about a second after the container wrote them.
- **Search**: filters in SQL; substring with `ILIKE` (escaped); regular
  expressions are evaluated in Rust (`regex`, linear time, size limits)
  over at most 50 000 rows per request; 10 s statement timeout.
- **Retention** (scheduler leader, every 5 minutes): partitions for today and
  the next two days exist; partitions older than the instance retention
  (default 7 days, max 90) are dropped; a resource's own shorter
  retention and its size cap (default 256 MiB) delete its oldest days
  first; logs of deleted resources go.
- Build and deploy logs stay with their deployment (`deployment_logs`).

### Terminals

- **Path**: browser ─WebSocket─▶ any instance ─▶ the agent's stream. When
  the instance holds the stream, the `OpenChannel` command and
  `ChannelInput` frames go straight onto it; otherwise they are relayed over
  `NOTIFY kubeify_channels` to the holding instance (JSON, base64, 4 KiB
  output chunks, throttled to 256 KiB/s). Terminals never use
  `agent_commands` rows: nothing about them is stored except the session
  row and, if enabled, the encrypted recording. Channels end when the
  agent's stream ends (they are not re-attached).
- **Agent**: container terminals are `docker exec` with a TTY into a
  running container the agent verifies is managed and belongs to the
  resource; host shells are a PTY (`openpt`) running `setsid --ctty
  bash -l` as the agent's user (root). Resize, binary-safe I/O, 15 min idle
  timeout, output throttling (1 MiB/s).
- **Limits and audit**: 5 open sessions per user, 8 hours per session;
  `terminal_sessions` rows (who, when, target, client address, bytes,
  exit status, reason) and `terminal.open` / `terminal.close` audit
  entries. Host shells need a single-use 60 s ticket issued to a browser
  session after re-authentication, and an instance switch
  (`/instance/operations`). Optional recording (asciicast v2) in 64 KiB
  chunks, encrypted with the org data key (container) or instance key
  (host shell), kept for the configured days.
- **Re-checks**: the bridge's periodic tick (`server.stream_recheck_interval`,
  30 s by default, at most 60 s) touches the session row and re-checks the
  caller (`auth::live::StreamAuth`, one query,
  `tenancy::live_principal`): session or token still live, user active,
  permission still held with the current grants. A failed check closes
  the channel and the socket (`1008`, reason recorded on the row and in
  `terminal.close`). Live log tails and deployment event streams use the
  same check on their own tick. The check reads Postgres, so it works the
  same on every control-plane instance.

### Containers and files

- `docker_resource_status` with `all_roles` lists every managed container
  (role, resource, usage); `docker_container_action` starts/stops/
  restarts/removes one container after checking its labels. Removing a
  replica takes it out of the resource's edge backends first, so removing
  the last serving replica leaves no route to a container that is gone.
  The server-wide list shows Kubeify's helpers and unlabeled containers
  only to server-pool admins; org members see replicas of resources they
  can read.
- **File browser: a short-lived helper container** per operation
  (`kubeify-files-*`, the pinned busybox probe image, no network,
  read-only root, capabilities dropped except file access, no new
  privileges) mounting only the requested volume at `/v`, read-only unless
  the operation writes. Paths are normalized in the API and the agent
  (`..` refused); symlinks resolve inside the helper's own filesystem, so
  an escaping link reaches nothing of the host. Listing uses `find
  -print0` plus Docker's archive stat; reads/writes use Docker's archive API
  (tar). Contents are wiped from the `agent_commands` row afterwards.
  Chosen over host-side `openat2` traversal because it needs no access to
  Docker's data directory (works with any storage driver, rootless or
  remote engines) and cannot follow links on the host by construction.

### One-click databases

- Resource kind `database` plus `database_settings` (engine, version,
  public). The curated catalogue (`kubeify_core::ops::database`) pins
  Postgres 17/16/15, MySQL 8.4, MariaDB 11.8/11.4, MongoDB 8.0/7.0, Redis
  8/7.4 and Valkey 8 by digest through `mirror.gcr.io`.
- Generated credentials (32 random characters) are secret variables of the
  resource (encrypted with the org key): the engine's own variables
  (`POSTGRES_PASSWORD`, ...) reach the container; `DATABASE_URL`,
  `DATABASE_HOST/PORT/USER/NAME/PASSWORD` are not injected into it
  (`runtime: false`) and exist for references: another resource sets
  `DATABASE_URL=${{ db.DATABASE_URL }}` and reaches the server by its
  slug on the environment network.
- The container spec is generated: data volume, health check
  (`pg_isready` / TCP — the official images only listen on TCP once
  initialized), Redis/Valkey password from a config file (never on the
  command line), `stop_first` rollouts (the old server stops before the
  new one starts: two servers never share a data directory).
- Public exposure (off by default) publishes the port through the edge
  router with a host port from the allocator; the host firewall follows
  the edge routes (the agent refreshes it after every rollout); turning it
  off releases the port and closes the firewall again.
- A public database serves TLS (`ops::database::set_public`): the control
  plane issues a server certificate from the internal CA (SANs: the
  server's public address and the slug) and stores chain, sealed key and
  CA certificate as the resource's files under `/etc/kubeify-tls`
  (`ops::database_tls::ensure`, run by deploys and by the `database.tls`
  job the certificates leader queues hourly per public database: renewing
  30 days ahead, on new names and after an intermediate rotation); the
  container copies the key to a private directory owned by the server's
  user and starts the engine with TLS. A renewal reaches the running
  container by the sealed agent command `DockerReloadFiles` (files
  rewritten in place in the host files already bind-mounted, then
  `catalogue::tls_reload_command` run as root in the container) or, for
  MySQL, Kubernetes mode and failed reloads, a system `Redeploy` of the
  running release through `deploy::ops::start` (rebased on the stored TLS
  files, so staged changes are not shipped). What runs is tracked in `database_tls` (migration
  `20280108120000_database_tls.sql`) against the current deployment's
  snapshot fingerprints. A database published before TLS is switched by
  its next deploy: `ops::databases::prepare_deploy` returns the switched
  spec and an `Exposure { tls_upgrade }` that `deploy::ops::start` (or
  the request dispatch) applies with the deployment, after checking again
  under the resource row lock (`ops::databases::recheck_tls_upgrade`) that
  the database is still public without TLS on that host port: already
  switched skips it, made private or moved refuses the deploy
  (`exposure_changed`). Deployments that reuse a stored release
  (redeploy, rollback, restart, start, stop, scale; approved rollbacks at
  dispatch) go through `ops::databases::rebase_release`, which swaps in
  the current spec's command, ports and TLS mounts, the current port
  allocations and the stored TLS material (bundle resealed), so the
  exposure a database runs with is always the one it shows. In Kubernetes
  mode that holds for redeploys and rollbacks (they create a release);
  restart, start, stop and scale act on the release the cluster recorded,
  so their deployment rows carry a rebased config the cluster did not run. A public database may have one domain
  ([n58](decisions.md#n58); enforced with the resource row locked in the
  domain's write transaction, `routing::domains::lock_database_domain`):
  routing lists it as a TLS name only (no
  HTTP route), the certificates leader issues its Let's Encrypt
  certificate, and `ensure` installs it (the org's own certificates
  only) in place of the internal one. Redis/Valkey publish a
  TLS-only listener (container port 6380) and keep 6379 plain and
  unpublished; Postgres, MySQL, MariaDB and MongoDB publish their one port
  with TLS offered but not required (the edge forwards public clients over
  the environment network, so the engine cannot tell them apart from
  internal ones). The resource edit cannot change a database's managed
  spec (`api::resources::check_database_spec`).
- Backups: `backup_hook(engine)` (pg_dump, mysqldump, mariadb-dump,
  mongodump, RDB) is the Phase 7 interface; nothing runs yet.

### Scheduled jobs

- **Model: per-app entries** (`cron_jobs`, children of an app or service
  resource), not a `cron` resource kind: a job has no image, deploy or
  placement of its own — it runs a command in a one-off container from the
  app's **current release** (pinned image, resolved environment, secret
  files, volumes, environment network) on the app's server, so deploying
  the app updates what its jobs run.
- **Scheduling**: the `scheduler` leader sleeps until the earliest
  `next_run_at` (at most 60 s; a cron job change on any instance wakes it); a
  wake-up without a due slot reads only that slot, otherwise it locks due jobs
  (`FOR UPDATE SKIP LOCKED`), applies the missed-run policy (after downtime
  only the latest missed slot runs, and only if at most
  `starting_deadline_seconds` late; the rest is recorded as one `skipped`
  run with the count), records the run and enqueues `cron.run` with a
  per-run idempotency key (`cron_runs` also has a unique key per scheduled
  slot, so a slot runs at most once across leader changes). Schedules use
  the job's IANA time zone (bundled database); a DST gap runs at the first
  instant after it, a repeated hour runs once.
- **Run**: concurrency policy at start (`forbid` → `skipped`, `allow`,
  `replace` → cancel the running ones), `docker_run_job` (sealed: carries
  the environment) with the job's timeout (≤ 1 h), output masked by the
  agent and kept with the command (≤ 1 MiB), exit code and duration in
  `cron_runs`; the newest 100 runs per job are kept.

### Uninstall purge

`kubeify uninstall --purge` lists every object labelled
`kubeify.managed=true` on the host that also carries what Kubeify puts on
its own objects — a resource or environment ID, or a Kubeify system role
(app/database/job containers, edge, probe and file helpers, build and
registry containers, environment and build networks, volumes), asks before removing containers and networks,
and deletes volumes only after a separate confirmation that `--yes` never
gives (or `--delete-workload-volumes`). Without `--purge` they are listed
and kept. Objects without the label are never touched. Decommissioning a
server (removal in the API) stops its agent but leaves its workloads
running; `kubeify uninstall --purge` on that host removes them.

### Extension points

- **GitHub App sources**: `Repository::Github` in `dockerfile`/`compose`
  sources is resolved by the GitHub integration into the same
  `GitSourceSpec` (URL + credentials) the build service consumes.
- **Backups**: `kubeify_core::ops::database::backup_hook` names the logical
  dump/restore command per engine (run inside the database container,
  output streamed); the backup subsystem (Phase 7) wraps destinations,
  schedules and restores around it.
- **Runtime policies**: `deploy::policy::effective` resolves the org's
  stored toggles with the project's overrides (Phase 4, see "Deploy
  controls").
- **UI**: see "Resource screens" in `docs/api.md`.

## Deploy controls (Phase 4)

Spec §4 "Controlling what gets deployed". All controls are applied at **one
entry point**, `deploy::ops::start`, which every trigger uses: the deploy,
redeploy, rollback, restart, start, stop and scale endpoints, one-click
databases (create, exposure changes), GitHub pushes and pull-request
previews (`github/trigger.rs`). Code: `deploy/controls/` (pure evaluation
plus enforcement), `deploy/policy.rs`, `api/deploy_controls.rs`; data:
`crates/db/src/deploy_controls.rs`, migration
`20261218120000_deploy_controls.sql`.

```text
 ops::start(Request { trigger, origin, reason, override_freeze, emergency, .. })
   ├─ idempotency replay        → earlier deployment or deployment request
   ├─ freeze windows            → 412 frozen          (deploy, redeploy, rollback; not with override/emergency)
   ├─ snapshot                  (variables resolved, secrets sealed; GitHub: config.origin + config.commit)
   ├─ allowed sources           → 403 source_not_allowed (deploy, rollback)
   ├─ runtime policy            → 403 policy_violation{rule} (every trigger but stop)
   ├─ protected environment?    → deployment request (snapshot fixed, diff, commit pinned) → Outcome::AwaitingApproval
   └─ quotas (in the tx, lock)  → 403 quota_exceeded{dimension}; deployment + deploy.run job → Outcome::Queued
```

**Contract** (`deploy::ops`): `Request::new(trigger)` plus struct update
syntax; `origin: Option<DeployOrigin>` (GitHub push/PR metadata: kind,
repository, branch, base branch, commit, PR number, actor, fork; `None` =
manual); `start(..) -> Result<Outcome, ApiError>` with
`Outcome::Queued { deployment, created }` or
`Outcome::AwaitingApproval { request, created }`. Refusals are `ApiError`s
whose `reason()` is `frozen`, `source_not_allowed`, `policy_violation` or
`quota_exceeded` (problem+json extensions name the window, source, rule or
limit).

**Which triggers each control applies to.** Freeze windows: new releases
(deploy, redeploy, rollback). Approvals: deploy and rollback (redeploy
re-runs the already approved release; restart/stop/start/scale operate it).
Allowed sources: deploy and rollback (the rollback target's image).
Runtime policy: everything but stop (and again in the job, authoritative).
Quotas: deploy, redeploy, rollback, start, scale, and resource
create/update/restore.

**Data.** `environment_controls` (one optional row per environment:
required approvals, approver role, request lifetime, supersede flag,
repository rules, fork pull requests, image patterns; defaults without a
row); `freeze_windows` (JSON schedule: one-off or recurring);
`org_runtime_policies` / `project_runtime_policies` (project columns are
nullable overrides); `resource_quotas` (project row with
`environment_id IS NULL`, or an environment row); `deployment_requests`
(state machine below; stores the snapshot: config, sealed secrets, image,
release, replicas, and the diff against the release serving at request
time) and `deployment_approvals` (one decision per user);
`deployments.request_id` links a deployment to the request that started it.

**Deployment requests.**

```text
 pending ──N distinct approvals──▶ approved ──dispatch──▶ dispatched (deployment_id)
    ├─ reject (any eligible approver, reason) ─▶ rejected
    ├─ cancel (requester or deploy:cancel)    ─▶ cancelled
    ├─ newer request (supersede_pending)      ─▶ superseded (superseded_by)
    └─ expires_at passed (pending or approved, not started) ─▶ expired
 approved but blocked: active freeze or another deployment in flight → waits
   (error_code frozen / deployment_in_progress), housekeeping retries;
   policy or quota no longer satisfied, resource deleted → failed
```

Dispatch (`controls::requests::dispatch`) runs at the final approval and
from leader housekeeping (`deploy::housekeeping`, every maintenance tick):
it locks the resource and the request, re-checks freeze (unless the request
was made with a freeze override), the active-deployment index, runtime
policy and quotas, and inserts the deployment through the same
`ops::insert_and_enqueue` the direct path uses, with the requester as
`requested_by` and `request:<id>` as the deployment's idempotency key.
Expiry is applied by the same housekeeping (system actor).

**Approver eligibility** (`controls::approvals`, pure): `deploy:approve`
at the environment (API-token scopes respected), the configured approver
role at a scope containing the environment (custom role: exactly; built-in:
that role or a more privileged built-in), never the requester. Counting is
by distinct user.

**Freeze evaluation** (`controls::freeze`, pure, `jiff` time zones):
recurring windows start on listed weekdays at a local time and last a
real-time duration (≤ 7 days); overlapping windows chain to the final end.

**Runtime policy resolution** (`deploy::policy`): org row (built-in
defaults without one) → project overrides (`None` inherits) → per-kind
exemptions (databases: no `block_root_user`, no `require_pinned_digest`).
Enforcement points: deploy entry, deploy job (pre-start), compose services
(parse and roll-out), cron runs (`ops/cron.rs`), and hooks (they run in the
checked workload).

**Quota accounting** (`controls::quota`): sums live resources of the
project (all environments) and of the environment; replicas, CPU and memory
count for deployed, running workloads only; storage counts declared
`spec.storage_mb` or 1 GiB per owned volume. Checks run inside the
mutating transaction under a per-project advisory lock.

**Events.** Every transition is an audit event (`deployment_request.create /
approve / approved / reject / cancel / supersede / expire / wait / fail`,
`environment.protection.update`, `environment.allowed_sources.update`,
`freeze_window.*`, `runtime_policy.update`, `quota.update`) with the
project and environment set, so the project Activity feed shows them and
Phase 9 notifications can subscribe to `deployment_request.create`
("approval requested").

## GitHub App integration (Phase 4)

Code: `crates/server/src/github/` (`app`, `client`, `events`, `webhook`,
`source`, `trigger`, `preview`, `report`), `crates/server/src/api/github.rs`,
`crates/db/src/github.rs`, migration `20261218130000_github.sql`.

**Ownership (D4).** A GitHub App registration belongs to an **org**, not to
the instance: org owners and admins (`provider:manage`) register it, and its
credentials are encrypted with that org's data key. An org may register
several apps (e.g. github.com and a GitHub Enterprise Server), and each app
may be installed on several GitHub accounts; every installation and every
repository it reaches belongs to the registering org. Apps are created
private (`public: false`), so only the owning GitHub account can install
them.

```text
 manifest flow   POST /orgs/{org}/github/apps/manifest ─▶ pending row (state hashed, 1 h)
                 browser POSTs `manifest` to GitHub ─▶ GitHub redirects to
                 <public>/settings/integrations/github/callback?code&state
                 POST /github/apps/manifest/complete ─▶ app-manifests/{code}/conversions
                 ─▶ app ID, slug, PEM key, webhook secret, client secret (encrypted)
 webhooks        POST /api/v1/github/webhooks/{app}   public; per-app rate limit; HMAC-SHA256;
                 recorded once per X-GitHub-Delivery; job `github.webhook` queued (same tx)
 job             installation*  ─▶ github_installations, github_repositories (listing via token)
                 push           ─▶ resources with source.repository {type: github, ref == branch,
                                   auto_deploy} ─▶ deploy::ops::start(origin = push, commit)
                 pull_request   ─▶ previews (below)
                 workflow_job   ─▶ repository runner demand and slot reservations
 builds          git::secrets() ─▶ installation token scoped to the repository (contents: read)
                 ─▶ the existing sealed HTTPS credential helper on the build server
 reporter loop   every 15 s per instance and soon after any job event, at most every 2 s;
                 idle while no GitHub App is installed (rows claimed FOR UPDATE SKIP LOCKED):
                 commit statuses, PR comments; every minute: preview TTL, retention
```

**Runner scheduling.** Each control plane checks for demand every three
seconds. A short advisory lock serializes placement across instances.
The scheduler prioritizes organizations and repositories with fewer
active leases and favors healthy servers with the lowest share of slots
in use. It commits a reservation before calling GitHub. It rechecks the job and server grants,
then queues an encrypted `GithubRunner` command and links it to the
reservation in one transaction. Failed registrations back off. A
reservation without a command expires after two minutes. Commands own
their slots until terminal, independently of webhook delivery order.
A disconnected runner keeps its slot through reconciliation or its hard
deadline. After 30 minutes without pickup, the lease stops counting toward
queued demand. Another worker can start only if GitHub still reports the
job as queued. Unclaimed commands are checked against current grants at delivery.
Registration IDs are stored separately from secrets. When an unused
registration loses its lease, cleanup retries with backoff for up to a day.
Webhook processing discards unrelated job labels after signature verification
and retains only the job and repository fields needed for scheduling.

GitHub can hand any compatible job to a registered runner. The scheduler
counts unclaimed workers against total queued demand for the same
installation, repository and label. `kubeify`, `kubeify-docker` and
`kubeify-services` share server capacity. The two Docker pools require
private visibility, independent opt-ins and successful rootless BuildKit
or Docker Engine checks for the current agent session. These checks run
alongside ordinary jobs. At equal load, initial attempts
favor a free slot with a recent matching cache. Retries rotate through
free slots. The dispatch transaction allocates a random volume ID for each
cache kind, repository grant and slot. Disabling that cache, revoking its
grant or removing the slot retires the ID immediately, even on offline hosts.
Clearing caches drains the server and pauses assignments until the agent
confirms deletion. Automatic collection skips individual busy volumes.

For shared dependency caches the dispatch transaction binds the lease
to one repository snapshot per architecture. Agents use independent mTLS
streams to transfer compressed bytes in 256 KiB chunks. The control plane
checks the node identity and live grant again at publication. A clear
detaches outstanding leases. Only networkless job helpers handle tar
files. A 1 GiB payload budget and seven-day expiry bound snapshot storage.

Signed workflow events update scheduler demand and 30-day analytics
together. Analytics use the actual runner assignment when identifiable.
The scheduler uses the runner name from job events to
track actual pickup. Repeated deliveries cannot reopen a finished job.
Demand expires after 24 hours. The agent gives each slot an exclusive
container name to prevent overlap across disconnects. See [runner
setup](install.md#self-hosted-github-actions-runners) for cache scope,
host requirements and limits.

**Sources.** `spec.source.repository = {"type": "github", "installation_id",
"repository": "owner/name", "ref", "auto_deploy"}` on `dockerfile` and
`compose` sources. When the resource is saved, Kubeify checks that the
installation belongs to the resource's org and reaches the repository
(refreshing the repository list from GitHub when needed), and fills
`repository_id` and the HTTPS `url` from GitHub's data (values sent by the
caller are replaced; the clone URL must be on the app's GitHub host). From
then on a GitHub source is an HTTPS Git source whose credentials are minted
per fetch.

**The shared deploy entry point.** Pushes and previews call
`deploy::ops::start` — the function the API's deploy button uses — with a
system caller labelled `github:<login>` and a `DeployOrigin` (`kind`
push/pull_request, repository and ID, branch, base branch, commit, PR
number, actor, fork). Freeze windows, allowed sources, runtime policies,
quotas and approvals therefore apply unchanged; `start` pins
`config.commit` to the origin's commit and the build stage fetches exactly
that commit (`deploy/build.rs`, `Prepared.commit`). Idempotency keys are
`github:<kind>:<pr>:<sha>`, so a redelivered event never deploys a commit
twice. A deploy waiting for approval reports `pending` ("Awaiting approval");
a refused one reports `error` with the reason.

**Previews.** An environment opts in (`github_preview_settings`). On
`opened`/`reopened`/`synchronize` of a pull request against a repository
one of its resources builds from, Kubeify creates (or reuses)
`pr-<n>-<template>` in the same project: a copy of the template's apps,
services and volumes (spec, files, variables, pull and clone credentials,
fresh host ports), its deploy controls row and its `protected` flag;
resources building from the pull request's repository switch to
`refs/pull/<n>/head` (works for forks) with auto deploy off. Every
container resource deploys on creation; on new commits only the pull
request's resources redeploy. `closed` (merged or not) and the TTL delete
the environment at once (teardown jobs remove containers and volumes,
ports are released, housekeeping purges the rows). Limits: `max_previews`
active previews per template, `ttl_hours` without new commits. One
comment per pull request and template is created and then edited in place
(status per resource and `http://<server address>:<host port>` URLs;
`github_previews.url` is reserved for Phase 5 preview domains). Not
copied: one-click databases, cron jobs, freeze windows and environment
quotas (project quotas still apply).

**Commit statuses.** Context `kubeify/<project>/<environment>/<resource>`,
target URL `<public_base_url>/resources/<id>/deployments/<id>`; `pending`
(queued, building, pushing, deploying, awaiting approval), `success`,
`failure` (deploy failed), `error` (cancelled or refused). Manual deploys of
GitHub-sourced resources are picked up too (once the build knows the
commit). Reports retry with exponential backoff (10 attempts).

**Retention.** Deliveries: 14 days and at most 2000 per app (payloads are
kept for local redelivery); statuses: 30 days; abandoned manifest flows: a
day after expiry.

## Routing (Phase 5)

```text
 API: domains (per resource / compose service), instance settings (panel domain,
      bootstrap port, generated names), org base, environment auto-domains
   └─ validated, conflict-checked under a per-name advisory lock, audited ─▶ kick(server)
 API: a resource moved to another server (or to Kubernetes) ─▶ kick(old), kick(new);
      resource / environment / project deleted or restored ─▶ kick(server) / every server
 deployment succeeded ─▶ sync its server (a fresh push when a route waited for its network)
 `routing` leader (resource created, moved, restored, given a first port or deployed,
                  environment restored, preview activated — on any instance via
                  NOTIFY kubeify_wake, one per 250 ms burst; at least every 60 s):
                  generated + preview domains,
                  preview URLs (kick the servers they touch);
                  (every 3 min, a backstop): sync_server(every server that routes)
 every instance: an agent (re)connecting ─▶ kick(server); mesh change,
                 `admin open-bootstrap`, `kubeify restore` adopting a host, or
                 notifications possibly missed ─▶ sync every server
 sync_server: lock server_routing row ─ build ServerRouting (kubeify_core::routing)
              ─ revision += 1 when its hash changed ─ certs::hosts::set_routed_hosts
              ─ commit ─ EdgeApplyRouting (sealed agent command, tag 70) ─ record result
 agent: routing.json ─ render routers/middlewares (kubeify-routing.yml) + per-key
        services (<key>.yml, current replicas) ─ staged + renamed into kubeify-edge
        ─ confirmed through Traefik's API; on a control-plane host also the
        installer Traefik's dynamic/kubeify-routing.yml
```

**Model** (`20261221120000_routing.sql`, `kubeify_core::routing::model`). A
domain routes `hostname` (exact, or `*.base` for every subdomain) under a
path prefix to one container port of a resource or of one compose service.
Several per resource. Options: strip the prefix, HTTP→HTTPS (default on),
www↔apex (`www_to_apex` on the apex, `apex_to_www` on the www name: the other
name gets a permanent redirect), request/response headers (an empty value
removes one), basic auth (user names in clear, `user:bcrypt` lines sealed
with the org key, never returned), IP allowlist (CIDRs), rate limit
(average/burst per client). `kind` is `custom`, `generated` (environment
auto-domains) or `preview` (pull request previews). `(hostname,
path_prefix)` is unique across the instance and a host name belongs to one
org; www aliases and the panel domain are checked too. Reserved names
(`*.kubeify.internal`, `localhost`, `local`, `internal`, `test`, `example`,
`invalid`, `arpa`, `onion`) are refused. Everything that ends up in a
Traefik rule is restricted to a safe character set (LDH host names, `[A-Za-z0-9._~-]`
path segments), so no input can break out of a rule.

**Generation** (`kubeify_core::routing::traefik`, pure and snapshot-tested).
Syncs of one server are serialized per instance (API kicks and the leader
loop); the document is built before the server's routing row is locked, so
no transaction waits on the connection pool. The control plane builds one
document per server (`ServerRouting`: the
routes of every live resource placed there, the HTTP-01 target, and on
control-plane servers the panel section) and pushes it whole, with a
revision that only grows; the agent ignores older revisions. The agent owns
what only it knows — the replicas currently serving each route key — so it
renders the services itself from the Phase 3 route state: a deploy never
needs a routing push and a domain change never needs a deploy. Rollouts now
record backends for every workload (not only those with published ports),
so domains added later find the replicas; for resources deployed before the
upgrade the agent finds them by label once.

Per domain `d`: routers `d-<id>-tls` (`websecure`, `tls: {}`) and
`d-<id>-web` (`web`: the shared `kubeify-https-redirect`, or the same chain
as HTTPS when the redirect is off), alias routers for the www name, and the
middleware chain **IP allowlist → rate limit → basic auth → named
middlewares (n61) → strip prefix → headers** (denied clients spend no rate
budget and cannot guess passwords).
A domain with an IP allowlist gets its routers' rule extended with
`&& !ClientIP(<local ranges>)` and a twin router `d-<id>-tls-local` (and
`-web-local` without the redirect) with `&& ClientIP(<local ranges>)`, the
same priority, the `kubeify-deny-all` middleware (403) and
`noop@internal`: the agent lists the subnets of every Docker bridge network
on the server (plus loopback) when it renders the routing file, keeps them
in `<state>/edge/internal.json`, and re-renders the routing file at a
rollout when they changed (a new environment network).
Services `h-<key>-<port>` list the current replicas; without replicas the
list is empty and Traefik answers 503. A compose service's key
(`<resource>_<service>`) also carries a short hash of the full key
(`h-<compact key>-<hash>-<port>`), since service names may differ only in
`-`, `_` or `.`, which the compact form drops.

**A route never blocks the document.** The edge joins every route's
environment network. A resource placed on a server but never deployed has
no network yet: the agent skips it (checked before connecting, since Docker
accepts connecting a created container to a missing network and fails at
start), the route answers 503 until the environment deploys, and the
status carries a warning per such route; every other route (other
tenants' included) applies. The installer Traefik's routing file is part
of the revision: when it cannot be written (or a stale one removed), or a
control-plane section arrives where no installer Traefik is found, the
agent fails the command after the edge converged, the server records the
error (`in_sync` false) and the leader pushes again. An agent that ignores
an older revision reports its current front-door state, and the server
does not record such answers (the newer push records its own).

**Router priorities** (explicit on every router):

| Router | Priority |
|---|---|
| `kubeify-acme-http01` (`/.well-known/acme-challenge/`, `web`) | 1 000 000 |
| panel domain on `web` (redirect to HTTPS) | 900 000 |
| exact host + path prefix length | 200 000 + len |
| wildcard host `*.base` + path prefix length | 100 000 + len |

So the challenge path always wins (no redirect, auth or allowlist in front
of it), an exact name beats a wildcard, and the longest prefix of a host
wins. On the installer's Traefik (443): the agents' TCP routers
(`HostSNI(join|control|relay.kubeify.internal)`, TLS passthrough) and the
HTTPS routers with a host (panel domain) come first — Traefik checks
non-catch-all TCP routes, then HTTPS routes by SNI, then catch-alls — and
the passthrough to the edge is a TCP router of priority 1 with the rule
`HostSNIRegexp(^.+$) && !HostSNIRegexp(^.+\.kubeify\.internal$) &&
!HostSNI(<panel>) && !HostSNI(<public base URL host>)`. Connections without
SNI (an IP address: the GitHub webhook route, the bootstrap-time public
URL) never match it and stay with the installer's HTTP routers.

**One edge per server, no restarts for routing.** `kubeify-edge` serves
`web` (80) and `websecure` (443) next to the raw published ports. Every
routing change — domains, redirects, middlewares, certificates, backends —
is a dynamic configuration file staged and renamed into the watched
directory and confirmed through Traefik's API; Traefik is never restarted
for it (measured: adding domains under a probe loop, zero failed requests,
same container; `tests/routing.rs` and on a real host). Only the static
layout (the set of raw published ports, or `web`/`websecure` appearing the
first time) needs a new container: the replacement is created, loaded
(routes, certificates via `tls_store::install_into_container`) and attached
to its networks under `kubeify-edge-next` first (certificate installation
is best effort there: without it Traefik serves its default certificate and
the certificate side re-delivers), then the old one stops
(finishing in-flight requests, at most 3 s) and the new one starts and is
renamed — about a second without listeners on that server. Raw port
changes are batched per push (the edge recreates once for any number of
port changes in one rollout). Traefik cannot add entrypoints at runtime and
two containers cannot bind one host port, so this interruption stays for
raw-port changes (documented in `docs/decisions.md`). A label in the old
Phase 3 format keeps an upgraded agent from recreating an existing edge.

**Control-plane hosts** (D8, D9). The installer's Traefik keeps 443
(join/relay/control SNI, the webhook route, the panel domain) and the
bootstrap port; `kubeify-edge` takes 80 and its `websecure` is not
published: the installer's Traefik passes every other SNI through to
`kubeify-edge:443` on the stack's `<prefix>-edge` network with PROXY v2,
which the edge trusts from that network's subnet only (so IP allowlists and
rate limits see the real client). The agent finds the installer's Traefik
by its labels and writes `dynamic/kubeify-routing.yml` itself: the panel
routers, the bootstrap gate, the HTTP-01 route on the `mesh` entrypoint and
the passthrough. When the installer's Traefik does not publish 443
(`--join-port 0`, or another join port such as 8443), the edge publishes
443 itself and passes the control plane's TLS names (panel domain, pending
panel domain, public base URL host) through to the installer Traefik's
`websecure` entrypoint (`<cpt>:8440`, read from its `traefik.yml`) with a
TCP router `kubeify-control-plane-tls`; with PROXY v2 when that entrypoint
trusts it (installs from this release: `proxyProtocol.trustedIPs` = the
edge network's container addresses, gateway excluded). The panel check
tests `https://<panel>` on `deploy.edge_websecure_port` (443). Which of
the two owns 443 can change between routing revisions (re-running
`kubeify install --join-port …`): the agent's front-door watch
(`edge::watch_front_door`, every 10 s, only while the installer's Traefik
runs, a change seen twice) recreates the edge with the edge settings of
the last routing command (`edge-settings.pb`) and reports the new status
unsolicited (`edge_status`, envelope tag 43); the server records
`front_door`/`published` for the applied revision and re-syncs the
server. The agent also keeps the last status its edge reached
(`edge-status.pb`, written by routing commands and front-door moves) and
sends it after every `Welcome`, so a status lost with a stream or an
agent restart (the installer restarts both) is sent again; the server
re-syncs only when it changes what was recorded.

**Panel domain** (D8). An instance setting; when set, every control-plane
host routes it on 443 (`/api` → `kubeify-server`, the rest → the dashboard, which the server serves too,
the bootstrap certificate until the certificate side delivers one) and
redirects it from 80. Disabling the bootstrap port needs the typed panel
domain and a passing check (DNS hint, a valid certificate delivered to every
control-plane Traefik, and `GET https://<panel>/api/v1/ready?probe=<nonce>`
from the control plane with normal certificate verification, answered with
the probe's answer only this installation stores in `panel_probes` — the
name reaches *this* instance, not just some server with a valid
certificate; DNS itself may go through a CDN or load balancer); it adds a router that
answers 403 for everything on the bootstrap entrypoint except
`/api/v1/ready` (the installer's health check). The port itself stays open
for the agents' join endpoint. Recovery: `kubeify-server admin
open-bootstrap` inside the server container.

**Instance names.** One check (`routing::domains::check_ownership`, under
the per-name locks) covers domain writes and an org's wildcard base (apex
and wildcard): not the panel domain (or pending one), the public base URL's
host, a wildcard base itself (the instance's or another org's), a name one
label under the instance's or another org's base or under another org's
wildcard, and no wildcard covering any of those or another org's names. The
instance's own writes check the other way (`check_instance_name`,
`check_instance_base`): a new panel domain must not be routed, covered by a
wildcard, or sit at or under an org's base; a new instance base must not be
an org's domain, wildcard (`*.base`) or base; org names already one label
under it come back as `warnings`. Generated names skip the instance's
names, and generated/preview domains keep their host name.

**Generated and preview names** (`kubeify_core::routing::names`). Under the
org's or instance's wildcard base (`<resource>-<environment>-<project>.<base>`,
cut to 63 characters with a hash), or, when an instance admin enables it,
sslip.io-style names of the server's public address
(`<label>.<ip-dashed>.sslip.io`, served over plain HTTP too). The leader
creates them for apps and services with a TCP port in environments with
auto-domains and in active pull request previews, and fills
`github_previews.url`; preview comments list domains before raw ports.

**TCP/UDP passthrough** is the Phase 3 published-port mechanism unchanged:
a raw port is a Traefik TCP/UDP entrypoint of the same `kubeify-edge`, with
the allocator and the host firewall as before. Existing published ports keep
working through the upgrade.

**HTTP-01.** `kubeify-acme-http01` on every edge: on a control-plane host to
`http://<prefix>-server:8080` over the stack network; elsewhere to every
control-plane host's `http://<overlay>:8445` (the installer Traefik's `mesh`
entrypoint, plain HTTP router to `kubeify-server`). A control-plane host
whose mesh status shows no working address right now keeps its last one
that worked (`acme_mesh_last_good`). With none ever, the `cert.issue` job
does not contact the CA for names routed only on such servers: the order
waits 10 minutes with the reason "no HTTP-01 challenge path from server
<name>" (shown on the name's status), without counting a failure. A name
added to a server's routing is ordered only once that server's agent
confirmed the revision that routes it (`server_routing.applied_revision`;
the agent confirms only after Traefik's API shows the routers loaded, and
on a control-plane host after the installer Traefik's file is written), so
the CA's request never meets a `kubeify-edge` that does not exist yet or
has not loaded its routers (`certs::issue::route_pending`; routing NOTIFYs
the certificates leader on every confirmation). The wait is bounded: a name
routed more than 5 minutes ago (`ROUTE_SETTLE`) is ordered regardless. The edge's default
network is Docker's `bridge`, not a workload network, so the host firewall's
workload→mesh drop does not apply to it.

**Unknown host names** (n65, `kubeify_agent::not_found`). Every edge
serving `web`/`websecure` has `kubeify-not-found.yml`: a priority-1 router
per entrypoint group (`PathPrefix(/)` minus IP-literal hosts) to
`http://127.0.0.1:9181`, a socket the agent binds inside the edge's own
network namespace, which answers 404 with a small "This site doesn't
exist" page. On a control-plane host the installer Traefik's `websecure`
gets the same router (its own namespace). The agent re-binds after a
container restart (5 s check, immediate after it recreated the edge) and
writes the file only once a bind succeeded on the host; the file needs no
static change, so upgrading the agent installs it without recreating the
edge. Its HTTPS certificate (n92, `certs::unlinked`): the agent reports the
names it served the page for (`UnlinkedHosts`), the certificates leader checks
their DNS (`tls_unlinked_hosts`) and adds the instance wildcard or a
certificate of the name's own (`certificates.unlinked`) to that server's set;
a name a server stops routing keeps its automatic certificate there. Once the
edge holds one from a public CA, the page redirects plain HTTP to HTTPS.

**Route from any server** (n60, `kubeify_core::routing::forward`). With
the instance setting on (default) and a mesh, every app server's edge
(build servers and Kubernetes nodes excluded) gets two more entrypoints,
published on its mesh address only: `meshweb` (8450, trusts
`X-Forwarded-*`) and `meshsecure` (8451, trusts PROXY v2), each only from
the forwarding servers' exact mesh addresses (`MeshIngress.trusted`, also
the allowlists' and rate limits' `excludedIPs` there). A trust list that
changes (a server joins or leaves) recreates the edges once, so an agent
that starts or stops announcing the capability re-syncs every server.
When the mesh address is missing or another program holds 8450/8451, the
agent leaves the mesh entrypoints and forwarding out and reports a warning
instead of failing the edge. Its local routers listen there too (`d-<id>-tls`
on `websecure` + `meshsecure`, `d-<id>-mesh` on `meshweb` with the
`X-Forwarded-For`-reading variants of allowlists and rate limits, never a
redirect). The document's `forwarding` section lists, per other server
(`peers`: key and mesh address), the TLS names to pass through
(`x-<hash>` TCP routers on `websecure`, `HostSNI`/`HostSNIRegexp`,
priorities 300 panel > 200 exact > 100 wildcard, wildcards excluding names
this edge terminates, `!ClientIP(<own containers>)` for allowlisted
names), the port 80 routes (`f-<hash>-web`: the HTTPS redirect answered
locally, else HTTP to the owner's `meshweb`), relays (a host split across
servers by path: the primary terminates and sends the other owners' paths
to their `meshweb`) and, off control-plane hosts, the panel names (to the
control-plane hosts' `meshsecure`, where `kubeify-control-plane-tls`
passes them to the installer's Traefik). Peer transports dial for 3 s
(`kubeify-mesh-tcp` with PROXY v2, `kubeify-mesh-http`). Forwarding routers
never listen on the mesh entrypoints, so nothing loops. The control plane
computes the plan when it builds each document (`routing::forwarding`:
`db::routed_everywhere`, eligible servers with the agent capability
`routing_mesh_ingress` and a mesh address from `servers.mesh`). Forwarding
lists exactly the routes their owners serve: both go through
`routing::served_routes`, which leaves out a row that fails validation, a
route whose middleware is broken and one an old agent cannot serve, so one
bad row never invalidates another server's document. A domain
written, removed or moved re-syncs every server once per burst
(`routing::peers_changed`), and a server whose document hash did not change
gets no push.

**Tailscale-only domains** (n94, `kubeify_server::tailscale`,
`kubeify_agent::mesh::serve`).

```text
 device ─(tailnet)─▶ 100.x.y.z:443 ─ tailscaled ─(PROXY v2, still TLS)─▶ 127.0.0.1:8453 ─▶ edge `tailsecure`
                     100.x.y.z:80  ─ tailscaled ─(PROXY v2)────────────▶ 127.0.0.1:8452 ─▶ edge `tailweb`
```

A domain is private when its own `domains.access` or its project's
`projects.tailscale_only` says so (`db::routing::Domain::tailscale`; every
reader of domains asks it). `routing::document` puts private routes into
`ServerRouting.tailscale {routes, clients}`, only for agents that announce
`routing_tailscale_ingress`, and `routing::forwarding` leaves them out. The
renderer gives them routers `t-<id>-tls` and `t-<id>-web` on `tailsecure` and
`tailweb` only, with `ClientIP(<clients>) && !ClientIP(<own containers>)`.
Everything else that answers on the public entrypoints gets the two
entrypoints as well, because `tailscaled` takes the tailnet address's 80 and
443 before Docker does; on a host whose installer Traefik owns 443,
`tailsecure` also passes `*.kubeify.internal` through to it.

The two ports are published on `127.0.0.1`. Connections made on the host reach
the container from the gateway of the Docker network that carries the
published ports, so the entrypoints trust the PROXY protocol from the
gateways of the edge's networks (`Layout.tail.trusted`, in the container's
label). `edge::settle_tail` keeps the running edge's list while the current
source (its default route) is in it and no address in it can belong to a
container, so a new environment network does not recreate the edge.
`edge::tail_check` repairs it when Docker moved the ports. When another
program holds 8452 or 8453, the private routes are left out and the server
reports why; `tail_check` puts them back once the ports are free.

When the edge cannot apply a document, `edge::apply_routing` returns to the
one before it, without what is private in the new one
(`ServerRouting::withdraw_private`) and with the edge settings that worked;
if even that fails, `serve_stored` gives the running edge the stored routes.
On the control plane, `server_routing.public_names` holds every public name
of the current document and of the ones before it that the server has not
confirmed replaced. A private name listed there has the `access_problem`
`not_applied`.

`mesh::serve::watch` (every 15 s while there are private domains, else every
5 minutes, and right after a routing change) reads `tailscale status` (the
running daemon's version counts) and `tailscale serve status`, adds or
corrects the two handlers and reads them back, removes them
when the last private domain is gone, and leaves everything else alone. It
sends `TailscaleStatus` (envelope tag 45: `not_installed`, `logged_out`,
`too_old`, `conflict`, `ready`, with version, tailnet addresses and MagicDNS
name) when it changes and on every new stream. The server stores it in
`server_tailscale`; managed DNS records follow the addresses. Decommissioning
and `kubeify-agent network down` remove the handlers first, for good: `Serve`
does both under one lock (`tailscale-serve.lock` in the state directory, for
the other process too), and a marker next to it stops later passes (the status
is `conflict` then) until `network up` or the agent's next start.

The project switch and every write that could open something meet on the
project's row (`tailscale::switch` locks it, `guard`, `guard_spec`,
`guard_config` and `guard_restore` share it). The deploy job checks the
resolved configuration once more before anything starts. `db::openings`
counts a release as running until a later stop succeeded or its containers
were removed (`resources.torn_down_at`), deleted resources included.
`deploy::requeue_teardowns` (housekeeping) queues a deleted resource's
teardown again when none was recorded and its server is online.

No release that does not know the feature may meet a private name:
`tailscale::check_control_planes` refuses to make one while a main server or
recent instance is on another release, `check_no_replacement` while one is
being replaced (so an automatic rollback never finds any), and
`refuses_rollback` stops a rollback to a release that never announced the
feature here (`control_plane_releases`). A main server declared gone
(`servers.gone`, a generated column: `declared_gone_at` is later than
`last_seen_at`) counts nowhere. Behind all of these, the trigger
`server_routing_unaware` refuses a new routing revision without
`names_revision` while anything is Tailscale only.

**Named middlewares and backends** (n61, n62). An org's
`routing_middlewares` (typed `MiddlewareConfig`; basic auth sealed under
`routing.middleware.basic_auth`) are attached in order through
`domain_middlewares`. The document carries the configurations a server's
routes use (`middlewares`, basic auth decrypted to `user:hash` lines) and
each route lists their keys; the edge renders them once as `m-<id>` (and
`m-<id>-mesh` for address-based ones). Chain: allowlist → rate limit →
basic auth → named middlewares → strip prefix → headers. A route's
`upstream` (`http`/`https`, skip-verify) selects its service (`h-`, `hs-`,
`hk-` + the shared `kubeify-upstream-insecure` transport). Agents without
`routing_mesh_ingress` never get routes that use either (left out, logged).

**Firewall.** The agent adds the edge's published host ports (raw ports and
`web`/`websecure` once routed) to the public TCP/UDP set, like Phase 3
published ports; installs already list 80/443.

**Behind Cloudflare** (n77, `kubeify_core::routing::origin`,
`routing::origin`, `api::origin`).

```text
 routing_settings.behind_cloudflare ─┐   routing::origin::cloudflare_ranges (state.cloudflare_ranges:
   or a managed record proxied (n78) │       the n76 list; NOTIFY kubeify_cloudflare_ips → ranges_changed → kick_all)
 servers.cloudflare_only ────────────┤
 the document's names (own, forwarded,│
   panel), proxied? (name_proxied:   │
   managed record's state, n78)    ──┴─▶ origin::plan ─▶ ServerRouting.cloudflare
                                                         { ranges, firewall_only,
                                                           client_auth, origin_pull_ca (n78) }
 agent: edge static args  --entrypoints.{web,websecure,meshsecure}.forwardedheaders.trustedips
        edge routers      d-<id>-tls / -web (… && !ClientIP(cf), strip CF-Connecting-IP …)
                          d-<id>-tls-cf / -web-cf (… && ClientIP(cf), sanitize X-Forwarded-*,
                          allowlists/rate limits: ipStrategy.excludedIPs = cf)
                          f-…-web(-cf), f-…-relay(-cf) the same before the mesh hop
        firewall plan     reads edge/routing.json + edge/web-ports.json on every refresh
                          (each EdgeApplyRouting refreshes it): OriginOnly{tcp, v4, v6}
 server: CloudflareTrust (every instance, 30 s + on save) ─▶ client_ip_behind:
         CF-Connecting-IP when the trusted proxies' address is Cloudflare's
```

`document()` builds the section last, from the finished document
(`origin::served_names`), so a name forwarded from another server counts for
`auto`; `GET /servers/{id}/origin` and `GET /instance/origin` rebuild the
documents to report blockers and exposures. The section is omitted when
unset (`skip_serializing_if`), so documents of instances not behind
Cloudflare keep their hashes; agents announce `routing_cloudflare_origin`.

**Extension points.** `kubeify_core::routing::traefik` for new middlewares
(one function, snapshot tests), `ServerRouting` for new per-server sections,
`routing::sync_server` for new triggers. Kubernetes mode (Phase 6) renders
IngressRoutes from the same model.

## TLS certificates (Phase 5)

Per D12 the **control plane** runs ACME (HTTP-01, DNS-01), stores
certificates encrypted in Postgres and distributes them to every Traefik
that routes their names. Traefik's own ACME (`certResolver`) is never used.
Module: `crates/server/src/certs` (server), `crates/agent/src/tls_store.rs`
(agent). The full description of issuance, renewal and storage is below
the contract.

### Contract with routing (Phase 5, shared)

Routing (domains, Traefik dynamic configuration per server, panel domain,
preview domains) and certificates are built side by side. This is the
interface between them; both sides implement exactly this.

1. **Routers reference TLS by name only.** Every HTTPS router has
   `tls: {}` (optionally `tls: {options: ...}`), never a `certResolver`.
   Traefik picks the certificate by SNI from the `tls.certificates` list the
   certificate side writes (wildcards match as usual). Routing never writes
   `tls.certificates` itself; it may write `tls.options` and, on the
   control-plane Traefik, keeps `tls.stores.default.defaultCertificate`
   (the bootstrap certificate) as today.
2. **Routing tells certificates which names each Traefik serves over
   TLS** — one call, in the same transaction that changes routing:

   ```rust
   // crates/server/src/certs/hosts.rs
   pub enum EdgeTarget { Edge, ControlPlane }
   pub struct RoutedHost {
       pub hostname: String,      // lowercase, ASCII (IDNA), may be "*.base"
       pub org_id: Option<OrgId>, // None: instance-owned (the panel domain)
       pub domain_id: Option<Uuid>, // routing's row, for status lookups
   }
   /// Replaces the full set of TLS names `target` on `server_id` routes.
   pub async fn set_routed_hosts(conn: &mut PgConnection, server_id: ServerId,
       target: EdgeTarget, hosts: &[RoutedHost]) -> Result<(), DbError>;
   ```

   `EdgeTarget::Edge` is the per-server `kubeify-edge`;
   `EdgeTarget::ControlPlane` is the installer's Traefik on a control-plane
   host (panel domain, and app domains if routing serves them there).
   Kubernetes clusters (Phase 6) have their own entry point,
   `set_cluster_routed_hosts(conn, cluster_id, hosts)`
   (`tls_cluster_routed_hosts`), called by the Kubernetes reconciler every
   pass for provisioned clusters; those names are issued and renewed like
   the others but delivered by the renderer as TLS Secrets, not by
   `ApplyCertificates`. The call NOTIFYs `kubeify_certs`; the `certs` leader then issues what is
   missing (HTTP-01 for exact names, DNS-01 for `*.` names) and
   redistributes. Names not routed anywhere any more lose their
   distribution (files removed from that Traefik); their certificates are
   kept until they expire or are deleted.
3. **Delivery to Traefik** is an agent command,
   `ApplyCertificates { target, revision, certificates[] }` (proto tags
   **80–89** in `Command` and `CommandResult` are reserved for
   certificates; routing uses 70–79). The payload is sealed (keys inside),
   carries the **full** desired set for that target and a revision that
   only grows; the agent ignores older revisions, writes every file, removes
   files no longer listed, then swaps the TLS dynamic file atomically.
   - `Edge` target — host state `/var/lib/kubeify-agent/edge/certs/`
     (0700 root; `<name>.crt`, `<name>.key` 0400), installed into the edge
     container at **`/etc/kubeify-edge/certs/`** (files 0400) plus
     **`/etc/kubeify-edge/dynamic/kubeify-tls.yml`** (staged and renamed,
     like route files). Routing's side: whenever it (re)creates
     `kubeify-edge`, call
     `kubeify_agent::tls_store::install_into_edge(&docker, edge_dir)` after
     creating the container and before (or right after) starting it; never
     write or delete `kubeify-tls.yml` or `/etc/kubeify-edge/certs`. If
     routing moves the edge to a host bind mount instead, mount
     `<edge_dir>/certs` read-only at `/etc/kubeify-edge/certs` and keep
     calling `install_into_edge` (it then only writes the dynamic file).
   - `ControlPlane` target — `<cpt>/certs/managed/` (0700, files 0400,
     owned by uid 65532 like the rest of the Traefik config;
     `/etc/traefik/certs/managed/` in the container) and
     `<cpt>/dynamic/kubeify-certs.yml`, where `<cpt>` is the host directory
     mounted at `/etc/traefik` in the installer's Traefik (found by its
     labels, `tls_store::control_plane_config_dir`; default
     `/etc/kubeify/traefik`). The installer's repair must leave both alone.
4. **HTTP-01 responder: the control plane, reached through each Traefik.**
   `kubeify-server` answers `GET /.well-known/acme-challenge/{token}` (plain
   text key authorization, 404 for unknown tokens; unauthenticated, outside
   `/api`, rate limited). Tokens live in Postgres, so **any** control-plane
   instance answers (multi-instance safe) and no agent listens on a port.
   Routing adds, on every Traefik that serves port 80, a router
   `kubeify-acme-http01`: `PathPrefix(`/.well-known/acme-challenge/`)` on
   the `web` entrypoint, highest priority, **no** HTTP→HTTPS redirect or
   other middlewares except a rate limit, to
   - the control-plane Traefik: the `kubeify-server` service (internal
     network);
   - `kubeify-edge` on other servers: the control plane **over the mesh**
     — a plain-HTTP router for the same path on the control-plane Traefik's
     `mesh` entrypoint (to `kubeify-server`), and an edge service whose
     servers are every control-plane host's `http://<overlay address>:8445`
     (routing keeps that list current and lets the edge reach it through
     the host firewall). Let's Encrypt follows the 80→mesh hop
     transparently; the responder itself does not care which path the
     request took.
5. **Status for the Domains tab**: `GET
   /api/v1/orgs/{org}/certificates/status?hostnames=a,b` (comma-separated,
   at most 100; `/api/v1/instance/certificates/status` for instance-owned
   names such as the panel domain) returns,
   per name, `state` (`valid`, `expiring`, `issuing`, `failed`, `pending`,
   `none`), the covering certificate (id, issuer, `not_after`, source
   `acme`/`custom`), the failure reason, and per server whether the current
   revision is applied. Rust: `certs::status::for_hostnames(&PgPool,
   Option<OrgId>, &[String]) -> Vec<HostCertStatus>`. The dashboard
   component `web/src/components/certs/cert-status.tsx`
   (`<CertStatus hostname=… orgId=… />`, `orgId` omitted for instance
   names) renders one name; the Domains tab uses it.
6. **Panel domain**: routing stores the panel domain (instance setting) and
   calls `set_routed_hosts(cp_server, ControlPlane, [{hostname, org_id:
   None}])` for every control-plane host. Certificates issue it via HTTP-01
   through the control-plane Traefik and deliver it to every control-plane
   host; the panel is "ready for 443" once `for_hostnames(None, panel)`
   reports `valid` (or `expiring`) and every `control_plane` delivery is
   `applied`.

### Contract with certificates: routing side (Phase 5, shared)

What routing implements against the contract above, and where it differs
from what the certificate side assumed:

- **Port ownership.** On every server `kubeify-edge` owns host port **80**
  (`web`). It owns **443** (`websecure`) too, except on a control-plane
  host whose installer Traefik ("CPT") already publishes 443 (join, relay,
  control SNI passthrough, the GitHub webhook, the panel domain). There the
  edge's `websecure` is not published. Instead the CPT forwards every other
  SNI to it with a lowest-priority TCP router (TLS passthrough + PROXY v2 to
  `kubeify-edge:443` over the stack's `<prefix>-edge` Docker network, which
  the edge joins). App domains therefore terminate TLS in `kubeify-edge` on
  every server (`EdgeTarget::Edge`); only the panel domain is
  `EdgeTarget::ControlPlane`. The CPT gets no `web` entrypoint: the panel
  domain's port-80 routers (ACME + redirect) live in the control-plane
  host's edge.
- **Agent ⇄ CPT.** The agent on a control-plane host writes the CPT's
  routing file itself (`<cpt>/dynamic/kubeify-routing.yml`, staged and
  renamed, owned by uid 65532). It finds the CPT with
  `kubeify_agent::docker::edge::control_plane_traefik()`, which looks up the
  container labelled `dev.kubeify.managed=true`,
  `dev.kubeify.component=traefik` and reads the host directory mounted at
  `/etc/traefik`, its non-internal network and whether it publishes 443. The
  server needs no bind mount. `kubeify-certs.yml` (certificates) and
  `kubeify-routing.yml` (routing) sit side by side.
- **HTTP-01 router** `kubeify-acme-http01`, written by routing on every
  edge that serves port 80: `PathPrefix(`/.well-known/acme-challenge/`)`, `web`
  entrypoint, priority `100000`, only a rate-limit middleware, no redirect.
  Its service:
  - on a control-plane host: `http://<prefix>-server:8080` over the
    `<prefix>-edge` network (no mesh hop);
  - on other servers: `http://<overlay>:8445` of every control-plane host.
    That port is the CPT's `mesh` entrypoint; routing adds a plain-HTTP
    router for the same path there (in `kubeify-routing.yml`) to
    `kubeify-server`. The edge reaches the mesh through its default network
    (Docker's `bridge`, not a workload bridge), so the host firewall's
    workload→mesh drop does not apply to it.
- **Agent command** `EdgeApplyRouting` (Command tag 70, result
  `edge_routing` tag 70): the full routing of one server (sealed: carries
  basic-auth hashes) plus a growing revision. The agent ignores older
  revisions. Whenever it recreates `kubeify-edge`, it calls
  `tls_store::install_into_edge` after creating the container and before
  starting it.
- **`set_routed_hosts`** is called by `routing::sync_server` in the same
  transaction that bumps a server's routing revision, with every TLS name
  routed there (custom, generated and preview domains; wildcard bases as
  `*.base`), and, on control-plane servers, `ControlPlane` with the panel
  domain.
- **Status**: the Domains tab renders `<CertStatus hostname orgId />` per
  domain. Disabling the bootstrap port requires
  `certs::status::for_hostnames(panel)` to report `valid` plus a live HTTPS
  request to `https://<panel>/api/v1/ready` from the control plane.

### How certificates are issued, stored and delivered

**Data** (`20261220093100_certificates.sql`): `acme_settings` (one row:
directory, contact, EAB, key type, renew-before days, automatic issuance),
`acme_accounts` (one per directory URL; account key and URL encrypted with
the instance data key), `dns_providers` (org or instance; credentials
encrypted with the owner's data key), `certificates` (org or instance;
current chain, encrypted PKCS#8 key, SANs, issuer, serial, fingerprint,
validity, issuance state, failures and next attempt, renewal due),
`acme_http_challenges` (token → key authorization, 1 h),
`tls_routed_hosts` (routing's view, above), `cert_distributions` (per
server and Traefik: desired set digest and certificate IDs, desired and
applied revision, last error) and `cert_expiry_alerts`.

**Ownership.** Org certificates and DNS providers belong to one org and
serve only its names; instance-owned ones (panel domain, instance-wide
preview wildcards) serve every org. **One ACME account per instance and
directory URL**: rate limits and terms are per account, an instance admin
chooses the CA (Let's Encrypt production by default, staging, ZeroSSL with
external account binding, or any RFC 8555 directory, e.g. a private
step-ca with `certs.acme_ca_file`); orgs that need another CA upload their
certificates. The account is created on first use under an advisory lock,
so two instances never register two.

**Which certificate serves a name** (`certs::select`): usable material
(not expired), same org or instance-owned, and covering the name — ACME
certificates by their SANs, uploaded ones by the names they are assigned
to. Uploaded wins, then a certificate naming the host exactly over a
wildcard, then the longest validity.

**Issuance** (`cert.issue` job, any instance). The `certs` leader creates
an automatic ACME certificate for every routed name that has neither a
usable certificate nor an order (exact names → HTTP-01, `*.` names →
DNS-01) and queues the job; users order certificates (any names, HTTP-01 or
DNS-01, optional DNS provider, key type) through the API. The job claims
the row (`issuing`; a claim older than 30 minutes is taken over) and reads
it again: an order whose certificate got new material since it was queued
(its fingerprint in the job differs) is dropped — "Renew now" makes the
certificate due and queues a forced order while the leader may queue a
scheduled one, and the second would otherwise order a duplicate. Then
checks that may defer the order without contacting the CA (the row goes
back with the reason in `last_error` and a next attempt, no failure
counted): names routed only on servers without an HTTP-01 path (above),
HTTP-01 names whose routing is not confirmed yet (above; due again at once,
the leader queues the order when routing confirms and shows the reason
meanwhile, `note_waiting`), and, for a first issuance or a forced order of an org's certificate, a
token from the org's budget (`acme_order_budget`, a token bucket of
`certs.org_orders_burst` refilled at `certs.org_orders_per_hour`, taken
under an advisory lock; scheduled renewals of issued certificates never
take one). Then:
new order → per pending authorization: HTTP-01 stores the token in
Postgres and marks the challenge ready; DNS-01 picks the DNS provider or
Cloudflare connection (the certificate's, else the owner's — then the
instance's — provider or connection whose zones hold
`_acme-challenge.<name>`, longest match; a connection's zones are the
zones its token sees), adds the TXT record
(remembered in `acme_dns_records` until it is removed, so a record a
crashed process left behind is removed by the leader after 30 minutes),
waits until every authoritative name server of the zone answers it
(`certs.propagation_timeout`, default 3 min; name servers found through
`certs.dns_resolvers` or `/etc/resolv.conf`), then marks it ready → polls
until ready → **fresh key** (ECDSA P-256 by default; P-384, RSA
2048/3072/4096) and CSR → finalize → chain. Tokens and TXT records are
removed whatever happened. The chain is parsed (leaf first), checked
against the key, the key encrypted, and the row updated in place (stable
ID). Failures are recorded on the row with the CA's message and a next
attempt: 10 min, doubling to a day; at least an hour after `rateLimited`.
A first issuance failing for the third time raises one
`certificate.issue_failed` notification (`issue_failure_alerted_at`).
"Renew now" / "Retry now" bypass the backoff: at most once a minute and
three times a day per certificate (`certificate_forced_renewals`), failed
first orders included. Jobs run in the `acme` class (3 slots, one job per
fairness key: `acme:<owner>` for new and forced orders, `acme-renew:<owner>`
at priority 10 for scheduled renewals). Instance admins can forget the ACME
account (`POST /instance/acme/account/forget`, under the registration
lock); the next order registers a new one.

**Renewal.** `renew_after` = `renew_before_days` (default 30) before
expiry, but never before half the lifetime (short-lived certificates),
minus a per-certificate jitter of up to 12 hours. The leader queues due
renewals; an automatic certificate no longer needed by any routed name is
not renewed and is deleted once it is past its renewal time (or never got
material). OCSP stapling is Traefik's.

**Distribution and convergence.** Each pass computes, per (server,
Traefik), the set of best certificates for the names it routes. Its digest
(certificate IDs and fingerprints) changes on issuance, renewal, upload,
deletion and routing changes, and a change bumps `desired_revision`. While
`applied_revision` lags and the server is online, a `cert.distribute` job
sends the **whole set** (`ApplyCertificates`, sealed) and records the
confirmed revision; offline servers catch up on the pass after they
reconnect, failed deliveries retry after 30 s, and confirmed sets are
re-sent every 12 hours (restores files an agent lost). File names carry the
fingerprint, so a renewal writes new files, swaps the dynamic file Traefik
watches, then removes the old ones.

**Alerts.** `certificate.expiring` audit events at 21, 7, 3 and 1 days
before expiry (once each per certificate and expiry): always for uploaded
certificates, for ACME certificates in use only once their renewal is
overdue by an hour, plus once when a renewal fails within 21 days of expiry.
Issuance writes `certificate.issue`, `certificate.renew` and
`certificate.issue_failed` (with the error and next attempt). The Activity
feed and Phase 9 notifications read them.

**Status per name** (`certs::status`): `valid`, `expiring` (uploaded:
under 14 days; ACME: renewal overdue or under 3 days), `issuing`, `failed`
(with the CA's reason and next attempt), `pending`, `none`, plus delivery
per server.

**Panel domain (D8).** Routing reports the panel domain as an
instance-owned `ControlPlane` name on every control-plane host; it gets an
automatic HTTP-01 certificate (the CA reaches the responder through the
control-plane host's `kubeify-edge` on port 80), delivered into the
installer's Traefik next to the bootstrap certificate, which stays the
default certificate for the bootstrap port.

**Configuration**: `certs.acme_directory_url` (until an admin saves the
ACME settings), `certs.acme_ca_file`, `certs.dns_resolvers`,
`certs.propagation_timeout`, `certs.reconcile_interval`,
`certs.org_orders_per_hour` and `certs.org_orders_burst` (the per-org order
budget), `certs.route53_endpoint` (tests and other partitions); the
Cloudflare API URL is `cloudflare.api_url` (n76; `certs.cloudflare_api_url`
is read as an alias).

**Tests.** Unit: CSR and key generation, PEM validation (mismatched key,
expired, not yet valid, uncovered names, broken and reordered chains,
SEC1/PKCS#1 keys), selection, renewal schedule, backoff, alerts,
Route 53 SigV4 (AWS test-suite vectors), Cloudflare request building,
RFC 2136 messages (wire round trip, TSIG verified with the key and refused
with another), the agent's file store. Integration (`tests/certs.rs`, real
Postgres): uploads, write-only secrets, permissions, ACME settings, routed
names → orders → failure reasons → backoff, desired sets, the responder.
End to end (`tests/certs_e2e.rs`): Pebble and `pebble-challtestsrv`, a real
Traefik, the in-process agent: HTTP-01 through Traefik to the responder,
DNS-01 wildcard through a Cloudflare connection (created through the DNS
provider API) pointed at a mock API that writes into challtestsrv, distribution, TLS handshakes verified against
Pebble's root, renewal with redistribution, removal on unroute; and RFC
2136 against a real BIND (TSIG-signed add and remove of one value among
several, the propagation check, a wrong key refused, the provider's Test
action).

## Cloudflare connections (n76)

```text
 Settings → Cloudflare                       Cloudflare API v4
   paste token ──▶ verify (user, else account token) ──▶ /user/tokens/verify,
                   accounts, zones                        /accounts/{id}/tokens/verify,
                   probe capabilities per zone            /accounts, /zones, probes
                        │
                        ▼
   cloudflare_connections (token sealed, accounts, zones with
   capability results, status, last check, alerts sent)
        │                    │                         │
        ▼                    ▼                         ▼
   DNS-01 (certs::acme   leader `cloudflare`:       managed DNS records, Origin
   Dns01Source)          daily re-check, alerts,    CA, per-host SSL rules, AOP
                         /ips → cloudflare_ip_ranges (n78, below); custom hostnames
```

**Data** (`20280201120000_cloudflare_connections.sql`):
`cloudflare_connections` (org or instance, name unique per owner; `token`
sealed with the owner's data key and `token_format` — `token`, or
`dns_provider` for a token migrated as the provider's credentials JSON;
what the last check found: token ID, kind, status, expiry, `accounts`,
`zones` with a capability verdict per zone; `status` `unchecked` / `ok` /
`limited` / `failed` / `error`; `alerted`: notifications sent for the
current state) and `cloudflare_ip_ranges` (one row: the last good `/ips`
list, its etag, when it was fetched and changed, the last attempt's error).

**Migration.** The expand migration copies every Cloudflare DNS provider
into a connection with the same ID, owner, name, sealed credentials and
zones, and drops the foreign keys from `certificates.dns_provider_id` and
`acme_dns_records.provider_id` to `dns_providers` (they now name either; a
delete clears certificates' references in the same transaction, the sweep
forgets records whose provider is gone, and a dangling reference falls back
to the choice by zone). This release ignores Cloudflare rows left in
`dns_providers`, so a previous release still running during an update keeps
using them. The contract migration (`…120001`) copies any provider a
previous release created meanwhile (renaming on a clash), deletes the
Cloudflare provider rows and narrows the kinds to Route 53 and RFC 2136.
The first successful check of a migrated connection reseals its token in
the connection's own format.

**Client** (`cloudflare::client`). One `reqwest` client without redirects
(30 s timeout); every answer is read with `outbound::read_capped` (8 MiB);
page-numbered lists stop at `total_pages` and refuse more than 20 000
items; `429` (always) and `5xx`/network errors (GET, PUT, DELETE) are
retried `cloudflare.max_retries` times with exponential backoff and jitter,
honouring `Retry-After` up to 60 s; errors map to `Auth` (401 or a token
code), `Forbidden`, `NotFound`, `Conflict`, `Invalid`, `RateLimited`,
`Server`, `Network`, `TooLarge`, `Decode`, carrying Cloudflare's codes and
messages, never the token. Kubeify-owned objects are marked per
installation (`cloudflare_instance.marker`, 10 characters): DNS records by
the comment `Managed by Kubeify <marker> (…)` (`client::owned_comment`,
`DnsRecord::owner`: ours, another installation's, legacy, none; tags need a
paid plan; comments fit 100 characters on Free), SSL rules by the `ref`
`kubeify_ssl_<marker>_<connection>_<n>`.

**Capability check** (`cloudflare::check`). Per zone (first 50, four zones
at a time) one deliberately invalid edit request per capability — DNS
records, Origin CA certificates, configuration rules, zone settings,
custom hostnames (plus a read for custom hostnames, to tell "Cloudflare for
SaaS off" apart) — classified `granted` (validation error), `denied` (403,
or Origin CA's zone-access error 1010), `unavailable`, `unknown`. The
connection is `ok` when every capability but custom hostnames is granted on
every zone, else `limited`. A check from the dashboard stops probing after
15 s and lets a background check finish.

**Leader `cloudflare`** (every 5 min): refreshes the ranges when
`cloudflare.ips_refresh_interval` passed (an hour after a failure), and
re-checks up to 10 connections not checked within
`cloudflare.check_interval`. Notifications (once per state, cleared when it
passes): `cloudflare.connection_failing` (token refused, disabled or
expired) and `cloudflare.token_expiring` (within 14 days), with a system
audit entry each.

**Ranges** (`cloudflare::ranges`). `current(pool)` returns the stored list
or the built-in one (`kubeify_core::routing::cloudflare_ips`); routing's
DNS hint classifies proxied names with it. Every instance keeps it in
memory (`state.cloudflare_ranges`, a `ranges::Cache`): loaded before the
background tasks start and by `ranges::listen` on each
`NOTIFY kubeify_cloudflare_ips` (and after a lost listener connection, when
one may have been missed). When the addresses changed, the listener calls
`routing::origin::ranges_changed`: every server's document is re-synced (the
`cloudflare` section's ranges change its hash, so edges and Cloudflare-only
firewalls are re-planned) and the panel's `CloudflareTrust` is refreshed.
Origin protection (n77) reads only this copy (`origin::cloudflare_ranges`).
Fetched lists and documents pass one check,
`cloudflare_ips::range_problem` (no range wider than /8 or /16, none in
private or special-use space).

**Tests.** Unit: error mapping, comments and rules, probe verdicts,
capability summaries and status, alerts, token-template URLs, range
validation, config alias. Integration (`tests/cloudflare.rs`, with the
stateful mock in `tests/common/cloudflare.rs`, real Postgres): every
client call later phases use (pagination over 121 zones, 429 retries and
give-up, size cap, error variants), connecting user and account tokens,
refused and duplicate tokens, per-zone capabilities (and that probes
change nothing), write-only and sealed tokens, permissions, audit, failing
and expiring alerts (once each), the DNS provider API bridge, DNS-01
through a connection, both migration halves and resealing, the ranges
refresh.

## Managed DNS records (n78)

```text
 domains (+ www aliases, public databases), panel domain, ingress host name,
 generated names' wildcard ─▶ cloudflare::dns::wanted ─▶ plan::pick_zone (owner's connections,
   │                                                     manage_dns on, longest zone)
   │ routing::kick / kick_all ─▶ wake (CloudflareDns)    plan::proxied (auto: Universal SSL covers it,
   │                                                       or an adopted proxied record)
   ▼                                                     plan::records (CNAME to a proxied ingress name, or A/AAAA)
 leader `cloudflare_dns` pass (cloudflare.dns_interval, on wake), then evidence::refresh
   upsert cloudflare_dns_names (wanted: proxied, records, cert_mode)
   names gone ─▶ delete Kubeify's records (zone still listed) / forget (handed off)
                 / keep (connection failing: unknown, retried)
   names still routed but not writable ─▶ released (observed: records or lookup;
                 failed observation = unknown, kept) / untouched (connection failing)
   pass holds db::WriterFence (shared advisory lock; a cancelled acquisition closes
   its connection instead of pooling it; the ownership reset takes it exclusively)
   from before it reads the marker until it ends (so do the API's customer-domain
   writers, saas::fenced)
   per (zone, connection): zone status + paused (re-read every 5 min while names are
             or should be proxied; zone_active = fresh active & unpaused) ─▶ explicit
             wildcards' overlap (name.endswith, by remote ownership per connection:
             its stored IDs / marker not held by another connection)
             ─▶ settings (tls_client_auth on only while a live proxied name relies on
             the shared CA: Proxied::zones_relying_on_shared; recorded in
             cloudflare_zone_settings_set before the write, audited; refreshed_at)
             ─▶ policy hosts: kept while live (plan::keeps_policy), added only with a
             fresh listing (fresh_authority; plan::has_policy; wildcards on a fresh
             approved scan) ─▶ SSL rules (own refs, kept last; rules_verified_at,
             ssl_overrides + overrides_checked_at, read_overrides with Read access)
             ─▶ aop::sync (read before write, per host; foreign → no client auth +
             trust conflict, approved take-over; refused / unverified retried only on
             fresh authority; without Edit read-only: unreadable → unverified, no
             client auth; certs dropped only after delete)
             ─▶ strict_blocked / zone_not_active (paused) (notify once)
             ─▶ per name, through its connection: GET dns_records?name.exact
                ─▶ plan::classify (ours / adopted / approved take-over IDs / conflicts)
                ─▶ conflict on a covered live name: policy kept, policy_conflict notified
                ─▶ paused zone: blocked (records untouched, proxied_live false)
                ─▶ ordering gates (fresh active zone; fresh verified Full (strict) and
                   certificate delivered: else blocked / waiting, not published,
                   and records already there stay exactly as they are — a server's
                   address is never written DNS only for a name meant to be proxied;
                   leaving: trusted certificate delivered, client_auth dropped;
                   one orange record = proxied, never turned grey otherwise)
                ─▶ plan::changes (in place, never without a record; an orange record
                   is the survivor of a type change; a proxied create/update waits
                   without a fresh active zone; a fallback record with may_create off
                   is never created)
                ─▶ record_sync (records, proxied_live, authority, adopted_grey,
                   proxied_off_at) ─▶ audit
   zones whose tls_client_auth Kubeify turned on and no live name needs any more
             ─▶ set back to the value before (audited; forgotten when someone
             else changed it) (restore_zone_settings)
   proxied_live or AOP changed ─▶ routing::kick_all (origin plan, client_auth) + certs NOTIFY
 certs leader: Proxied::origin_target ─▶ origin_ca certificate rows ─▶ cert.issue
   (cloudflare::origin_ca::issue: local key, CSR → POST /certificates) ─▶ selection
   (select::Proxy: Origin CA only for proxied names) ─▶ cert.distribute
```

**Data** (`20280210120000_cloudflare_managed_dns.sql`): `domains.cloudflare_proxied`
(NULL auto), `cloudflare_connections.manage_dns` (off for migrated ones),
`cloudflare_name_prefs` (panel, ingress, base), `cloudflare_dns_names` (one
row per managed name: kind, owner, domain, connection, zone, wanted proxy
and records, state and detail, Kubeify's records with their IDs,
`proxied_live`, conflicts, `take_over_ids`, `keep_proxied`, `cert_mode`;
state `released` for names Kubeify only observes), `cloudflare_zone_state`
(per zone and connection: AOP, the zone's SSL mode, Kubeify's rules and the
names they cover, `refreshed_at`, its own origin-pull CA, client
certificates and per-host associations), `cloudflare_instance` (the
installation's marker), `cloudflare_name_evidence` (lookups of names
Kubeify does not manage), `certificates.cloudflare_cert_id` and the source
`origin_ca` (widened `NOT VALID`, validated by `…120001`). Review fixes:
`20280220120000` (with the previous release's provider mirror trigger,
dropped by the contract `…120001`); round 2 `20280228120000`
(`cloudflare_dns_names.authority`, `adopted_grey`, `proxied_off_at`,
`wildcard_overlap`, `wildcard_approved`, state `blocked`;
`cloudflare_zone_state.rules_verified_at`, `ssl_overrides`,
`zone_status`, `zone_status_at`, `strict_blocked`;
`cloudflare_name_evidence.failed_at`; `manage_dns` default off); round 3
`20280305120000` (`cloudflare_zone_state.overrides_checked_at`,
`cloudflare_dns_names.aop_take_over`, `custom_hostnames.conflict_candidate`,
`cloudflare_saas_zones.fallback_created_at` / `fallback_updated_at`; the
zones cache's `paused` lives in the connection's `zones` JSON, left out
when not read yet, which then counts as no observation); round 4
`20280308120000` (`cloudflare_saas_zones.fallback_attempt` /
`fallback_attempt_at`: a fallback origin `PUT` under way or whose answer
was lost, kept apart from `fallback_set`).

**Origin CA retirement.** Migration `20280315120000` adds
`cloudflare_origin_deliveries` and `cloudflare_origin_revocations`.
A renewal keeps the local UUID. The desired-set write records each
Cloudflare serial with the last revision that could deliver it, per
server and Traefik target. Before sending a queued revision, the worker
checks that the material it loaded still matches that revision's digest.
A serial can be retired when each such target has confirmed a higher
revision or its server was removed. This works when an
agent skips revisions or is offline across several renewals. Renewal and
explicit deletion queue the previous serial transactionally. The
certificate leader retries revocation until Cloudflare confirms it.
A reset clears both tables and waits for revocations in progress.

**Readers.** `cloudflare::proxied::Proxied` (names, zones' AOP and the
evidence) answers "managed?", "proxied now?" (`counts_proxied`: live in a
zone read as active and unpaused within 30 minutes, or
meant to be and seen unpublished with authority, or fresh evidence),
"which client-certificate CAs?"
(`client_auth_cas`) and "which Origin CA certificate?" for
`routing::origin` (n77's hooks `behind_cloudflare`, `name_proxied`,
`client_auth_names`), `certs::reconcile` and `certs::status`.
`kubeify_core::routing::traefik::client_auth_options` turns the section's
`client_auth` and `client_auth_groups` into Traefik TLS options by router
rule host names.

**Connections and owners.** `plan::pick_zone` chooses among connections
that manage DNS (`ZoneView.manage_dns`): an org's names by its own, the
instance's by the instance's, and an org's names by the instance's too
under the instance's wildcard base or while the instance has a single org
(`dns::single_org`, `Want.instance_ok`). A want may name its connection
(`Want.connection`: a fallback origin, through the connection customer
domains use, managing DNS or not). Names no longer wanted lose their
records only when their connection still manages DNS and lists the zone.
Names still routed whose connection may no longer write them (stopped
managing, disconnected, a second org) are released while Cloudflare
proxies them, forgotten otherwise; a connection that fails its check or
does not list the zone right now leaves its rows untouched (unknown). Each name is synced with the client of its own
connection; zone state, rules and origin-pull certificates are per
connection.
`dns::org_names_notices` lists the org names in that position for the
connection lists (`org_names_unmanaged`).

**Cloudflare for SaaS (n79).** `wanted` adds `NameKind::Fallback`
(`kubeify-saas-fallback-<marker>.<zone>`, `saas::fallback_name` with the
installation marker `cloudflare_dns::instance_marker` that every object
Kubeify creates at Cloudflare carries; always proxied: a CNAME to the ingress host name only while that one is proxied, else proxied A/AAAA records of the forwarding servers' addresses; without route from any server, a CNAME to the origin domain; no SSL rule, no
certificate, no ordering) for each `cloudflare_saas_zones` row that has no
fallback origin of someone else's (`custom_hostnames::fallback_zones`),
and forces `auto` to proxied for domains that are customer domains'
origins. A sync that changes a name in such a zone makes the zone's setups
due (`custom_hostnames::setups_due_in_zone`) and wakes the `cloudflare_saas`
job.

**Tests.** Unit: zone choice by owner, Universal SSL coverage and the
proxy default, records (CNAME vs addresses), classification of foreign
records, in-place changes and delete-before-create, SSL rule chunks, the
proxied view, certificate selection with Origin CA, client-auth rendering
and validation, the bundled CA's fingerprint. Integration
(`tests/cloudflare_dns.rs`, mock Cloudflare with a signing Origin CA, real
Postgres and leader loops): record, SSL rule (another rule kept), AOP,
Origin CA certificate, ordering of the proxy, `client_auth` in the
document, behind-Cloudflare and the DNS hint, conflict and take-over,
a DNS-only token, leaving the proxy (Let's Encrypt ordered, waits),
removal and revocation, `manage_dns`, deep names, instance names through
the instance connection only, a zone listing that comes back empty, an
org's names through the instance connection while it is the only org and
forgotten (records kept, notice listed) once a second org exists.
Against the pinned edge Traefik (`tests/cloudflare_aop.rs`, Docker): a
proxied name answers only with a client certificate from the origin-pull CA
(inline in the TLS options), a grey name and unknown names on the same edge
answer everyone, and through a second edge passing the name through over
the mesh (n60) the owner checks the certificate end to end; a customer
domain riding on the proxied name's router (SNI the origin, `Host` the
customer's) needs the certificate the same way, directly and passed
through.

## Customer domains: Cloudflare for SaaS (n79)

```text
 customer DNS: store.alice.test CNAME shop.example.com (proxied, SaaS zone)
        │
 Cloudflare edge: custom hostname store.alice.test
        │  custom_origin_server = shop.example.com  →  SNI shop.example.com
        │                                              Host store.alice.test
        ▼
 any edge :443 ── TCP HostSNI(shop.example.com) passthrough (n60) ──▶ owner meshsecure
                                                                       └─ HTTPS router
                                                (Host(shop) || Host(store.alice.test)),
                                                 the app's certificate, its middlewares
```

- **Data.** `customer_domain_settings` (one per resource: connection,
  zone, origin domain, setup status and problems), `custom_hostnames`
  (one per customer domain: Cloudflare ID, Kubeify state `pending` /
  `active` / `failed` / `deleting` / `conflict`, Cloudflare's statuses,
  ownership and certificate records, polling backoff, alert keys, the
  lease, the create window, the conflict, the cleanup state, the
  end-to-end check and the `ssl: full` exception; `resource_id` set to
  NULL when the resource is purged, so removal at Cloudflare still
  happens), `cloudflare_saas_zones` (the zone's fallback origin and whether
  Kubeify set it), `custom_hostname_full_rules` (per zone and connection:
  what Kubeify's `ssl: full` rules cover), `custom_hostname_probe_key`. `api_tokens.resource_id` limits a
  token to one resource (`TokenScopes::resource`).
- **Routing.** `routing::document` loads the routed customer domains once
  (`custom_hostnames::routed`: accepted by Cloudflare, not being removed,
  settings present) and `served_routes` puts them on every route of their
  resource whose host name is the origin (`HttpRoute.customer_hosts`);
  `forward::plan` copies them onto the route's port 80 forwards and relays
  (`HttpForward.customer_hosts`), never onto TLS forwards (the SNI is the
  origin's). `traefik::route_rule` ORs them into the route's `Host` matcher
  for every router of the route (local, `-cf`, `meshweb`, forwards,
  relays). Both fields are skipped in JSON when empty. Changes kick the
  resource's server and `peers_changed` (every server's forwarding may
  carry them). The origin protection planner (n77) counts customer names
  as proxied, and `routing::origin::client_auth_names` lists them with an
  origin that requires Cloudflare's client certificate (n78), so the
  router keeps its TLS options.
- **Lifecycle** (`cloudflare::saas`). Every operation on a customer
  domain runs under the row's lease (`custom_hostnames::claim`, `op_token`
  / `op_until`, 3 min; `OP_BUDGET` 150 s): the API's create holds it from
  the insert, the job (`with_lease`) and "Check now" skip a held row.
  Create (`create_step`): look the name up (`named`); something there →
  `Step::Conflict` (`existing` on a first attempt: the API removes its row
  and answers `409`; `unproven` after an earlier attempt unless
  `created_by_kubeify` proves it); nothing there and the last attempt's
  `Window` settled (or none) → `record_create_attempt` (pre-check moment,
  latest answer = now + budget), `POST custom_hostnames` (60 s),
  `record_create_answer`; a duplicate answer looks again with this
  attempt's window. `Window::holds`: Cloudflare's `created_at` within
  [pre-check − 5 s, answer + 60 s]; `created_by_kubeify` also needs the
  custom origin, no custom SNI, the validation method, `dv` and
  `min_tls_version` 1.2, every field present. Cloudflare's definitive
  refusal removes the row only under the request's lease without an ID
  (`delete_refused`); an unclear outcome keeps it (`202`) for the job.
  Conflicts (`record_conflict` with `conflict_reason` / `conflict_cf_id`)
  wait for the owner (`adopt_conflict` re-reads the shown ID at
  Cloudflare; `forget_conflict`) or for "Check now" to find the name free
  (`clear_conflict`). New attempts and policy need `eligible` (the org's
  own connection, a delegated or single-org instance connection);
  adoption, polling and removal do not. The answer's records and statuses
  are stored (`observe`, which records `cf_id` even on a row being removed
  so its removal finds it). Removal of a row without `cf_id` but with an
  attempt looks the name up by proof first; another of the name means
  Kubeify's create cannot have succeeded; nothing yet waits for the
  window. Failed removals record `cleanup_failing_since` and, from the
  refusal plus a read of the zone, `cleanup_blocked` (`auth`, `zone_gone`):
  the API's `leftovers_of_connection` / `leftovers_of_org` call a row
  `stuck` then (or after 24 h), the only case `leave_at_cloudflare` forgets
  rows (`forget_rows`). Connection and org deletion build one
  `api::cloudflare::Leftovers` (n78's `ConnectionObjects` with Cloudflare
  IDs, these rows, zones' setup, `ssl: full` rule records): one `409`
  listing all of it (`left_at_cloudflare` in the problem), one
  confirmation, one audit entry. `reset_ownership` (cloned database)
  takes the writers' fence exclusively (`lock_timeout` 20 s; the DNS and
  SaaS passes hold it shared), locks every row, refuses while a lease is
  live, and turns rows with a
  Cloudflare ID or a create attempt into conflicts (the old ID as
  `conflict_cf_id`), drops `deleting` rows, clears fallback ownership and
  `custom_hostname_full_rules`. The `cloudflare_saas`
  leader polls due rows (`next_delay`: pending `poll_interval·2^n` ≤ 30
  min, active 12 h, failed 6 h, final never), alerts once per failed
  state, removes `deleting` rows at Cloudflare (retry with backoff),
  disables settings of deleted resources, re-checks setups (10 min while
  action is needed, daily when ready), runs the end-to-end checks, syncs
  the `ssl: full` rules and cleans up zones nothing uses
  (`delete_fallback_origin` only when `fallback_identity` is `Same`: the
  origin and creation time Cloudflare returned to Kubeify's `PUT`, read
  again; an unknown identity naming Kubeify's record is kept for review,
  re-read hourly; then the zone row; the managed DNS reconciler removes
  the record). Ownership of custom hostnames: only `Step::Created` from
  Kubeify's own create answer; a name found after an unclear create or a
  duplicate is `Step::Conflict("unproven")` with `candidate_of(h)`
  stored in `conflict_candidate`; a removal without an ID that finds one
  records `cleanup_blocked = unproven` (`record_unproven_removal`), answered
  through the conflict endpoint (`confirm_unproven_removal` /
  `forget_unproven_removal`).
- **End-to-end check** (`saas::probe_pass`, up to 10 due customer
  domains per pass, `probe_next_at`): `probe` makes a nonce, resolves the
  name (`routing::dns::resolve`) and connects only when
  `through_cloudflare` (every address in `cloudflare_ranges`) to that
  address (`reqwest` `resolve`, no proxy, no redirects, 15 s) for
  `https://<host>/.well-known/kubeify-origin-check/<nonce>` with `Accept:
  application/json`; a non-default `cloudflare.custom_hostnames_probe_url`
  (tests) goes through `notify::net::guarded_request` instead.
  `Probe::classify`: no `cf-ray` → `not_through`; `200` with
  `origin_check_answer(key, host, nonce)` → `reached`; Cloudflare's
  structured error (`cloudflare_error`, `error_code`) `526` →
  `cloudflare_526`, other codes and anything else → `edge_error`. The edge
  side: `traefik::edge_routing` adds `d-<id>-origin-check` (and
  `f-<tag>-origin-check` on relays) for routes with customer domains —
  their names, `PathPrefix(ORIGIN_CHECK_PREFIX)`, `PRIORITY_ACME`, the
  challenge route's upstreams (`kubeify-acme`, rate limited), and the
  control-plane Traefik's `kubeify-origin-check-mesh`; the server answers
  at `/.well-known/kubeify-origin-check/{nonce}`
  (`respond_origin_check`, key in `custom_hostname_probe_key`). A
  `cloudflare_526` starts a run (`strict_526_at`); one at least 10 minutes
  later turns `ssl_exception` on (`turn_exception_on`: audit, notification)
  unless `declined`; with the exception on it marks the rules stale. The
  setup's `verify_tls` only summarizes (`probe_summary`).
- **`ssl: full` rules** (`saas::sync_full_rules`, every pass): customer
  domains with `ssl_exception = on` (`exceptions`) grouped by zone and the
  connection of their settings; hosts of a no longer `eligible`
  connection are kept only where already covered. `write_full_rules`
  writes `kubeify_saas_full_<marker>_<last 8 hex of the connection>_<n>`
  (`full_rules`, chunked like n78's), deletes its extra ones and moves
  them after others' SSL-setting rules (`to_move_last`, ignoring every
  Kubeify rule: `any_kubeify_rule`); `custom_hostname_full_rules` records
  hosts and state; rewritten on change, every 30 minutes, at once when
  stale, failures after 10 minutes; a group left empty is removed, then
  its record.
- **Fallback origin** (`saas::ensure_fallback`). Written only through the
  connection holding the zone's setup (`cloudflare_saas_zones.connection_id`,
  kept while it works; others only `read_fallback`). `check_setup` asks
  `eligible` first and passes `may_write`: an ineligible connection
  creates no zone row, takes over no holder and sets nothing (reads
  only); `dns::wanted` adds a new fallback record only while
  `saas::may_provision`. One of someone else's is used and never touched:
  `fallback_set` is true only after Cloudflare answered Kubeify's `PUT`
  (preceded by a fresh `GET /zones/{id}`: active and not paused), with
  the returned timestamps (`fallback_identity`); the attempt is stored
  first (`fallback_attempt`, cleared by the next read, never turned into
  ownership — a same-label setting may be an operator's; while
  unresolved, `cleanup_zones` reads before it drops anything and
  `dns::wanted` keeps the record); one naming this installation's record
  without that is `fallback_unconfirmed`, and once unused it is listed by
  `saas::fallback_reviews` for the owner's choice
  (`api::cloudflare_dns::resolve_fallback_review`: `ours` →
  `saas::remove_reviewed_fallback`, fenced; `not_ours` → `release_name` +
  zone row deleted under `db::fence_exclusive`). `dns::wanted` keeps an
  existing fallback record whatever the eligibility but marks it
  `may_create` only while `saas::may_provision` (`sync_name` drops every
  planned create otherwise, also of a partly missing set: `blocked` with
  `dns::NOT_CREATED_AGAIN`, setup problem `fallback_record_missing`).
  Without one, the zone row says so; n78's
  reconciler then keeps the proxied record `kubeify-saas-fallback-<marker>.<zone>`
  (a CNAME to the ingress host name only while that one is proxied, else proxied A/AAAA records of the forwarding servers' addresses; without route from any server, a CNAME to the origin domain) through the
  settings' connection, and the next setup check (made due by the
  reconciler) sets it once the record is proxied.
- **Origin domain.** When Kubeify manages its record (state ok, waiting,
  pending), the setup check reads that state (`origin_pending` while the
  proxy is being turned on); otherwise Cloudflare's records.

## Kubernetes access contract (Phase 6, shared)

Two halves build Phase 6: **clusters** (k3s provisioning, import, nodes,
upgrades, cluster installs such as Traefik, MetalLB/ServiceLB and
Longhorn, and the environment ↔ cluster binding) and **workloads** (the
renderer, the reconciler, rollout strategies, overrides and Kubernetes-mode
operations, `crates/server/src/k8s/`). They meet at one trait, defined by
the workloads half in `crates/server/src/k8s/access.rs`:

```rust
#[async_trait]
pub trait ClusterAccess: Send + Sync + std::fmt::Debug + 'static {
    /// Where an environment deploys to; `None` = Docker mode.
    async fn environment_target(&self, env: EnvironmentId)
        -> Result<Option<EnvironmentTarget>, CoreError>;
    /// A client for a cluster (admin credentials Kubeify holds for it).
    async fn client(&self, cluster: Uuid) -> Result<kube::Client, CoreError>;
    /// Every cluster that may run workloads (the reconciler visits them).
    async fn clusters(&self) -> Result<Vec<ClusterTarget>, CoreError>;
    /// Where an agent reaches the API server (URL, CA, TLS name; never
    /// credentials) — Kubernetes-mode backups (Phase 7). Default: refused.
    async fn api_endpoint(&self, cluster: Uuid) -> Result<ApiEndpoint, CoreError>;
}

pub struct ClusterTarget {
    pub cluster_id: Uuid,
    /// Namespace of the cluster's Traefik (NetworkPolicies admit it).
    pub ingress_namespace: String,          // k3s default: "kube-system"
    /// Traefik entry points for HTTP and HTTPS routes.
    pub web_entrypoint: String,             // "web"
    pub websecure_entrypoint: String,       // "websecure"
    /// StorageClass used when a resource names none (None = cluster default).
    pub default_storage_class: Option<String>,
    /// Whether `LoadBalancer` Services get an address (MetalLB/ServiceLB).
    pub load_balancer: bool,
}

pub struct EnvironmentTarget {
    pub cluster: ClusterTarget,
    /// `environments.cluster_namespace` (fixed when the environment was
    /// bound; `kubeify_core::cluster::environment_namespace`).
    pub namespace: String,
}
```

The clusters half implements it (on top of its `kube_access::client`) and
installs it at start-up with `state.k8s.install_access(Arc::new(..))`;
until one is installed every environment is in Docker mode. Tests install
their own implementation pointing at a throwaway k3s container.

## Kubernetes workloads (Phase 6)

```text
 deploy::ops::start ── controls, approvals, quotas, runtime policy (unchanged) ── snapshot
   │                   (+ config.kubernetes.overrides: the resource's override patches)
   ▼
 deploy.run job ── build/push (Phase 3) ── digest pinned on a server with Docker
   │               (the resource has no server; `deployments.server_id` = that server)
   ▼  environment bound to a cluster (ClusterAccess::environment_target)?
 k8s::deploy::run (holds the resource's advisory lock, k8s::lock)
   ├─ environment objects: Namespace (PSA labels), NetworkPolicies, ResourceQuota,
   │  `kubeify-priority` quota, LimitRange, ServiceAccount ── server-side apply, prune
   ├─ published ports: reserved/node-port range/one resource per port and cluster
   ├─ render (k8s::render, pure) → override patches (k8s::overrides, allow-list)
   │  → policy check → check_rendered (release images, own Secrets, Service addresses)
   │  → allowed sources of the pulled images
   ├─ strategy: rolling │ blue-green │ canary, hooks as Jobs, automatic rollback
   └─ record k8s_workloads (release, color, replicas, applied hash), observe status
 `k8s` leader: every clusters.reconcile_interval (60 s) re-render + re-apply every deployed
               resource (drift), prune, observe pods/events; every 5 s collect pod logs into the log store
```

**Renderer** (`crates/server/src/k8s/render.rs`, pure, snapshot-tested in
`render_tests.rs` + `testdata/app.yaml`). Input: the resource's spec, its
release's decrypted bundle (environment, files), domains (`HttpRoute`s),
certificates, mounted volume resources, pull credentials, cron jobs, the
runtime policy and the cluster's installs (`ClusterTarget`). A *track* is
one release running as one workload; a layout has one track normally, two
during blue-green and canary rollouts. Output: typed `k8s-openapi` objects
(Traefik CRDs as JSON) carrying `app.kubernetes.io/managed-by=kubeify`,
`kubeify.dev/{org,project,environment,resource}-id` and `kubeify.dev/scope`.

| Spec | Kubernetes |
|---|---|
| app / service | Deployment `<slug>` (blue-green: `<slug>-blue`/`-green`; canary: `+ <slug>-canary`), RollingUpdate with `max_surge_percent`/`max_unavailable_percent` |
| database | StatefulSet `<slug>` (one replica) |
| variables | plain → ConfigMap `<workload>-env`, secret → Secret `<workload>-secret-env` (`envFrom`; `secret_env: file` mounts them at `/run/secrets` plus `<NAME>_FILE`) |
| file mounts | ConfigMap / Secret `<workload>-files` / `-secret-files`, one key per file, `subPath` mounts with the file's mode |
| restarts on change | `kubeify.dev/config-hash` (SHA-256 of release, environment and files) on the pod template; "restart" sets `kubeify.dev/restarted-at` |
| health check | readiness + liveness (`retries` failures), startup probe when `start_period_seconds` > 0; none → `minReadySeconds: 2`; a rollout is done when no pod of the previous version is left (terminating ones aside) and it is ready on two looks 2 s apart with no container restart in between |
| limits | requests = limits (`cpu` m, `memory` Mi) |
| volumes | PVC `<slug>-<volume>` (size: `storage_mb` split over the private volumes, default 1 GiB), `vol-<slug>` for volume resources (labelled as theirs); StorageClass from `kubernetes.storage_class` or the cluster default; created once, never patched or pruned |
| ports | Service `<slug>` (ClusterIP, `sessionAffinity: ClientIP` with `session_affinity`); published ports → Service `<slug>-public` (LoadBalancer when the cluster has MetalLB/ServiceLB, else NodePort; in the node port range 30000–32767 the `nodePort` is the published number, so it answers on every node — required without a load balancer) + a NetworkPolicy admitting them; the nodes' firewalls open them (`K3sInstall.public_ports`) and a port is published by one resource per cluster |
| domains | IngressRoute `<slug>-d-<id>` (websecure, TLS Secret `<slug>-tls-<cert>` from the cert module), `-web` (HTTP: redirect or route), `-alias`/`-alias-web` (www↔apex); Middlewares in the Phase 5 order: allowlist → rate limit → basic auth (Secret) → strip prefix → headers |
| replicas ≥ 2 | PodDisruptionBudget `maxUnavailable: 1` selecting the serving workload's pods only (not hook or cron job pods, not a standby color; default on, `disruption_budget`) |
| `kubernetes.autoscaling` | HorizontalPodAutoscaler v2 (CPU/memory utilization, `Pods` custom metrics); `replicas` is then left out so the HPA owns it |
| scheduling | `nodeSelector`, preferred node affinity, tolerations, pod anti-affinity on `kubernetes.io/hostname` (preferred by default, required, or off), zone topology spread |
| cron jobs | CronJob `<slug>-c-<id>` (time zone, concurrency, `startingDeadlineSeconds`, suspend when disabled; the scheduler leader skips these jobs) |
| pre/post deploy | Job `<slug>-<pre|post>-<deployment>` (`backoffLimit: 0`, `activeDeadlineSeconds`, TTL 1 h) |

**Apply and prune** (`k8s/apply.rs`). Server-side apply with field manager
`kubeify` and `force: true`: forcing takes over only the fields Kubeify
sends (rendered and patched); fields it leaves out — the HPA's replica count,
other controllers' annotations — stay with their managers. After a
successful rollout, objects of the resource of the pruned kinds selected by
`managed-by=kubeify,kubeify.dev/resource-id=<id>` that were not rendered
are deleted, in the reverse of the apply order (routes before the
Middlewares and Secrets they use). Claims, hook Jobs and namespaces are
never pruned.

**Object IDs in names.** `<id>`, `<cert>` and `<deployment>` above are 8 hex
digits of a SHA-256 of the whole UUID (`k8s::labels::short_id`). Until 1.4.5
they were the UUID's first 8 hex digits, which for a UUIDv7 is the top of its
millisecond timestamp, so two domains made within ~65 s shared a name. After
an upgrade the first pass applies the new names (TLS Secrets before the
routes that use them), then prunes the old ones by label; override patches
saved against an old name (`Object::legacy_name`) still find their object.
A CronJob's run history starts over once, with the new CronJob. An old-named
CronJob with a run in progress is suspended, not deleted (that would delete
its running Job), and a `Forbid` cron's new CronJob is applied suspended
until that run is over (`apply::hold_renamed_cron_jobs`); the first pass
after it resumes the new one and deletes the old one. A hook Job started
under its old name before the upgrade (the deployment job runs again after
the restart) is waited for instead of being started a second time.

**Reconciler** (`k8s/reconcile.rs`, leader role `k8s`). Every
`clusters.reconcile_interval` (60 s), for each cluster and each resource
with a `k8s_workloads` row and no deployment in flight: re-render the
recorded layout (serving release, color, replicas, restart nonce, the
release's override patches), apply, prune, observe.
A Postgres advisory lock per resource (`k8s/lock.rs`) serializes the pass
with deploy runs: a run holds it from before it reads the recorded state
until it recorded the outcome, and the reconciler only tries it (a held
lock skips the resource) and re-checks for an active deployment under it,
so a pass can never apply an older release over a rollout. When
the desired set's hash equals the last applied one but objects changed, it
counts as drift (`drift_corrections`, audit `resource.kubernetes_drift`).
A periodic full apply instead of watches repairs deleted objects too.

**Rollout strategies** (`k8s/deploy.rs`).

- *Rolling*: pre-deploy hook → apply → wait (`updated = available = ready =
  desired`, no crash loop or image pull error, no `ProgressDeadlineExceeded`,
  `deploy.rollout_timeout`) → post-deploy hook → prune. Pull errors that
  usually pass (registry 429/5xx, timeouts) do not fail the rollout: the
  kubelet retries with backoff until the deadline (`apply::transient_pull_error`).
- *Blue-green*: the new release starts on the idle color at full size next to
  the serving workload; once ready the Service selector (and so every
  IngressRoute, which targets the Service) switches. The old color keeps
  its pods until the post-deploy hook passed, so a failing hook switches
  back at once (the rollback first makes sure the old color's pods are
  ready and only then moves the Service); then the old color scales to zero
  and is kept as standby (`k8s_workloads.standby_release_id`). Leaving blue-green for rolling or canary is
  the same switch onto `<slug>` (no steps on that deploy).
- *Canary*: `<slug>-canary` with its own Service; IngressRoutes list both
  Services with Traefik weights (`100−w`/`w`); per step the canary gets
  `ceil(replicas × w / 100)` (≥ 1) pods, must become ready, then holds for
  the pause while its pods stay ready without restarts; with
  `max_error_rate_percent` the 5xx share of the canary's Traefik service
  over the step must stay below it (`k8s/metrics.rs`: Traefik's Prometheus
  counters through the API server pod proxy, port 9100; unreadable → pods
  only, logged). Promotion: the stable workload takes the new release while
  the canary keeps its share, then the canary is pruned. Rollbacks of
  canary resources roll.
- *Automatic rollback*: any failure (hook, readiness, crash loop, deadline,
  error rate, cancellation) re-applies the previous release's render and the
  deployment fails with `kept_previous`. A rollback to an older release
  re-applies its snapshot (spec, bundle, overrides) through the strategy.

**Override patches** (`k8s/overrides.rs`): see `docs/security.md`. Saved
patches enter the next deploy's snapshot; the YAML view and the reconciler
use the serving release's patches. `deploy::release_patches` applies each
release's patches to the tracks that run it: a patch on `Deployment/<slug>`
follows every track of that release (blue, green, canary; color- and
canary-targeted patches are stored as `Deployment/<slug>`), other patches
come from the primary track's release. A blue-green switch waits for the
new workload once more after it becomes the primary track.

**Names, leftovers, purges.** Every apply first checks that no rendered
object already belongs to another resource of the namespace
(`apply::foreign`, one metadata list per rendered kind). A first release
that fails removes what it applied. Hard deletes of resources and
environments write `k8s_purges` rows (database triggers); each reconciler
pass works them off per cluster (`reconcile::purge_pass`: the resource's
objects and claims, or the environment's namespace when it is labelled as
that environment's). Environment objects (namespace, policies, quotas) are
re-applied once per environment and pass.

**Operations in Kubernetes mode.** Pods (`/resources/{id}/kubernetes/pods`,
restart = delete the pod), events and node pressure; pod logs from the
cluster (including the previous container) and in the log store (the `k8s`
leader polls each pod every 5 s from its newest stored line, scrubs the
release's secrets and notifies live tails; `log_lines.server_id` holds the
cluster ID); terminals into pods (`pods/exec` with a TTY bridged into
`ops::terminal::run`: same limits, audit and recording; the session's
`server_id` is the deployment's build server); a read-only claim browser (a
helper pod, `k8s/files.rs`); CronJob history from the cluster's Jobs.

**Data** (`20261226120000_k8s_workloads.sql`): `k8s_workloads` (cluster,
namespace, serving release, deployment, strategy, color, standby release,
replicas, stopped, restart nonce, applied hash, drift count, last error,
observed status) and `k8s_overrides` (patches, revision).

**Not in Kubernetes mode** (refused with a plain reason): compose stacks
(deploy each service as a resource), Docker restart policies (Deployments
always restart; cron and hook pods never), per-file owners of file mounts.

## Kubernetes clusters (Phase 6, clusters half)

Clusters belong to the server pool (like servers): reads need
`instance:servers` or an org-level `server:read`, changes need
`instance:servers`. Any org's environment may be bound to a shared
cluster; a cluster (like a server) may be **dedicated** to one org
(`dedicated_org_id`), which then alone binds environments there and alone
may loosen host-escape rules there (`deploy::policy::effective_detail`
caps them on shared targets; `docs/security.md`).

**Dedication on the hosts (n48).** A cluster's node servers carry its
dedication in their own `servers.dedicated_org_id`, so Docker placement,
build placement and the policy ceiling — which read the server's column —
follow it without knowing about clusters. `deploy::dedication` keeps the
two in step: dedicating a cluster sets its nodes (refused while a node is
dedicated to another org or runs another org's resources or builds), a
node's own dedication changes only with its cluster's, joining a node
(`plan_nodes` → `node_dedication`, under the servers' row locks) needs a
compatible server, and a new cluster takes its servers' one dedication.
Changing or removing a dedication is refused while workloads of the
dedicated org that use host-level access run or are being deployed there
(current releases, saved specs and in-flight deployments, compose services
included) or its builds run there. The first deploy checked against a
dedication that lets the org loosen a host-escape rule records it on the
target (`host_access_org_id`, `host_access_at`; a cluster's record goes to
its nodes, and a node leaving the cluster inherits it) with a conditional
update that also re-reads the dedication; changing that target then needs
`acknowledge_host_access` (audited), which clears the record.
The inventories (`servers::orgs_on_server`, `clusters::orgs_on_cluster`)
include deleted resources and environments until they are purged (a
restore keeps the server or cluster). `deploy::dedication::admit` /
`foreign_dedication` refuse work of an org on a target dedicated to
another (`target_dedicated_elsewhere`): resource and environment restore,
`ops::start_fresh` for every trigger but stop, the deploy worker before it
dispatches, the cron runner. `audit_conflicts` (agents leader, hourly and
on taking the role) records a `dedication_conflict` server event or a
cluster warning for placements that contradict a dedication (n49). Org
deletion is refused while the org owns live dedicated targets, and the
`orgs_keep_dedications` trigger refuses it on any other path.

```text
 API ──▶ clusters / cluster_nodes / cluster_operations (one queued or running per cluster)
          └─ `cluster.operation` job (any instance, not retried: re-run resumes)
               provision · add_nodes · remove_node · drain · upgrade · addons · reconfigure · uninstall
                 └─ sealed agent commands K3sInstall / K3sUninstall / K3sStatus (tags 90-99)
 `clusters` leader, every clusters.health_interval (30 s; 60 s while no cluster exists):
     API version, nodes (conditions, versions, taints) → cluster_nodes,
     RBAC self-check (every 10th round), Traefik's address, Longhorn ready,
     status ready / degraded / unreachable + events on change;
     node registry credentials (rotation) → `reconfigure` when nodes are stale
 any module ──▶ kube_access::client(&state, cluster) ──▶ kube::Client
```

**Model** (`20261223090000_clusters.sql`). `clusters`: `kind` `k3s`
(provisioned, full node lifecycle) or `imported` (nodes read-only),
`status` (`provisioning`, `ready`, `degraded`, `unreachable`, `upgrading`,
`failed`, `deleting`), the k3s target version and the observed API
version, the API URL (a mesh address for k3s), the load balancer choice,
Longhorn, the default StorageClass, pod/service networks, registry
mirrors, and three ciphertexts under the instance data key: the kubeconfig
(`cluster.kubeconfig`), the k3s server token (`cluster.server_token`) and
agent token (`cluster.agent_token`), each bound to the cluster ID;
`credentials_revision` grows with every credential change (client cache
key); `ca_hash` is the k3s server CA's SHA-256 (pinned by join tokens);
`capabilities` records the RBAC self-check and Traefik's address.
`cluster_nodes`: the Kubernetes node name, role (`server`/`agent`), the
Kubeify server (provisioned nodes; a server is in at most one cluster),
Kubeify's lifecycle state and the last observation (conditions, kubelet
version, internal IP, labels, taints, capacity). `cluster_operations`: the
request (and an upgrade's planned steps) and an ordered step log;
`cluster_events`: plain-language events (30 days). `environments` gains
`cluster_id` + `cluster_namespace` (both or neither).

**Access** (`crate::kube_access`). `client(&state, cluster)` decrypts the
kubeconfig, validates it again (`kubeify_core::cluster::kubeconfig`),
resolves the API host and refuses loopback, link-local/metadata addresses
and the control plane's internal Docker network unless allowlisted
(`deploy.allowed_internal_hosts`; the mesh is allowed), connects to the
checked address while TLS still verifies the original name
(`tls_server_name`, so DNS cannot be rebound in between), and caches the
client per credentials revision. Clients never retry on their own: kube's
default policy retries 429/503/504 up to 15 times with up to 1000 s
between attempts, and a PodDisruptionBudget's refusal *is* a 429 a drain
must see; callers retry at their level. `ensure_crypto_provider` installs
`ring` as rustls' process default once (both `ring` and `aws-lc-rs` are in
the graph). `ClusterAccessImpl` implements the workloads half's
`ClusterAccess` and is installed by `clusters::start`:

| Contract item | What the workloads half can rely on |
|---|---|
| `environment_target(env)` | `Some({cluster, namespace})` when bound; the namespace is fixed at bind time (`<project>-<env>-<6 hex of the env ID>`, a DNS label) and survives slug renames |
| `client(cluster)` | admin credentials (k3s: Kubeify's own service account `kubeify-system/kubeify-control-plane`, cluster-admin; imports: the uploaded kubeconfig); no automatic retries |
| `clusters()` | live clusters with credentials in `ready`, `degraded`, `unreachable` or `upgrading` |
| `ClusterTarget.ingress_namespace` | `kubeify-system` (Kubeify's Traefik; Pod Security `restricted`) |
| Ingress | Kubeify's Traefik serves only `traefik.io` objects of its ingress class (`kubernetes.io/ingress.class: kubeify`; references stay within a namespace), so another Traefik in an imported cluster never serves Kubeify's routes and vice versa; entry points `web` (80) and `websecure` (443, TLS); Prometheus metrics on :9100 of pods labelled `app.kubernetes.io/name=traefik` (the canary gate reads them through the API server's pod proxy); no ACME in Traefik (D12: TLS Secrets) |
| `ClusterTarget.ingress_class` | `Some("kubeify")` when Kubeify's Traefik serves the cluster (k3s; imports with Kubeify's Traefik installed): the renderer annotates every IngressRoute with it; `None` for an import that kept its own controller |
| `ClusterTarget.provisioned` | `true` for k3s clusters Kubeify provisioned: nodes pull managed-registry images with the cluster's node credential, and the reconciler keeps the HTTP-01 route and registers the cluster's TLS names; imported clusters cannot pull from the managed registry (refused with a plain reason: use the org's external registry) |
| `load_balancer` | `true` for ServiceLB/MetalLB clusters, and for imported clusters once Traefik's Service got an address |
| Test helper | `kube_access::testing::TestCluster` (feature `test-cluster`): one privileged k3s container (`mirror.gcr.io/rancher/k3s:v1.36.6-k3s1`, pinned), API on a random loopback port, `.policy()` allowlists it, `.client()`, `.kubectl(..)`, removed on drop |

**Provisioning** (`clusters::provision`). The first server-role node
initialises the cluster (`cluster-init`: embedded etcd always, so the
control plane can grow to three; one or three-plus control-plane nodes,
two are refused — no quorum). Per node the control plane asks the agent
for its mesh interface and address, renders a `NodeConfig` (node IP,
advertise/bind address and kubelet `address` = the mesh address,
`flannel-iface` = the mesh interface, VXLAN, kube-proxy health/metrics on
loopback, `secrets-encryption`, `egress-selector-mode: disabled` because
the kubelet is mesh-only, Kubeify's Traefik instead of k3s's, ServiceLB
unless MetalLB, labels `kubeify.dev/server-id` and an explicit
`svccontroller.k3s.cattle.io/enablelb=true|false`) and sends a **sealed**
`K3sInstall`: version and the catalogue's SHA-256 for the node's
architecture, the download URL (`clusters.k3s_download_url`), registry
mirrors and the managed registry's CA, and the tokens. The agent checks the
version and checksum against its **own** compiled-in catalogue, downloads
next to `/usr/local/bin/k3s`, verifies, renames, writes `config.yaml`,
`registries.yaml`, the token files (0600; `token-file`, never argv) and a
`k3s`/`k3s-agent` unit, tells the firewall about the pod interfaces
(`<state>/k3s.json`), starts the unit and waits for `/readyz` (servers) or
the kubelet's health check (agents). The first server returns k3s's admin
kubeconfig sealed to a one-time X25519 key of the job (ephemeral key ‖
XChaCha20 nonce ‖ ciphertext; the command result row never holds it in
plaintext); the job uses it once to create Kubeify's service account,
waits for its token, stores a kubeconfig for that token and drops the
admin one. Joining nodes get the secure token forms
(`K10<CA hash>::server:<secret>` / `::node:<secret>`), agents only the agent
token. Then Kubeify's installs (`clusters::addons`): Traefik (embedded,
pinned CRDs v3.5.6, the edge image, non-root, read-only root, no
dashboard), MetalLB 0.16.2 (k3s Helm controller, `IPAddressPool` +
`L2Advertisement`) or ServiceLB, optional Longhorn 1.12.2 (Helm
controller; nodes need open-iscsi).

**Node operations** (`clusters::nodes`): cordon/uncordon patch
`spec.unschedulable`; drains cordon, plan (DaemonSet, static and finished
pods are skipped; bare pods block unless forced; emptyDir is a warning),
evict through the Eviction API (429 = a PodDisruptionBudget: retried
every 5 s until the timeout) and wait until the pods left. Removal: drain
→ delete the Node (k3s drops its etcd member) → `K3sUninstall` (unit off,
k3s's shims killed by path, mounts, CNI links, `KUBE-`/`CNI-`/`FLANNEL`
iptables lines, files) → the agent reports nothing is left.

**Upgrades** (`clusters::upgrade`, Phase 8's primitive: `plan()` for the
preview, `start()` to queue). `kubeify_core::cluster::plan::upgrade`:
every node Ready (unless forced), target in the catalogue, at most one
minor ahead of the oldest node, nodes already on the target skipped
(resumable), control plane first then workers, by name. Per node: drain
(Eviction API; when no other Ready, schedulable node can take a pod — a
single-node cluster — a PodDisruptionBudget refusal deletes the pod with a
warning instead of stalling the upgrade) →
`K3sInstall{upgrade}` (the agent keeps the replaced binary as
`k3s.kubeify-previous`) → Ready **on the target version** → uncordon. On a
failure: reinstall the previous version (the kept binary, no download),
wait Ready on it, uncordon, stop; the cluster turns `degraded` with an
error event (Phase 9 notifies on it).

**Environment binding** (`PUT /environments/{id}/runtime`): Docker mode
(`null`) or a cluster that can run workloads. Changing it is refused while
the environment has live resources (`environment_has_resources`): there
is no in-place migration; resources are recreated in another environment.
A cluster with bound environments cannot be deleted (`cluster_in_use`).
The namespace (`<project>-<environment>-<6 hex of the environment ID>`) is
unique per cluster (`environments_cluster_namespace_key`, soft-deleted
environments included); when the short form is taken the binding uses 12,
then all 32 hex digits.

**Built images on nodes** (`clusters::registry`). Each provisioned
cluster has a node credential for the managed registry
(`cluster_registry_credentials`: user `kc-<cluster>-<8 hex>`, a random
256-bit password stored as SHA-256 and as a ciphertext under the instance
data key bound to the cluster). `K3sInstall` writes it into
`registries.yaml` (0600) next to the registry's CA, so containerd answers
the registry's `401 Bearer realm=…/registry/token` with it: the endpoint
(`GET` with basic credentials, or the OAuth 2 password grant containerd
tries first) checks it, rate limits per client address and per credential
(120/min), audits the issuance (`registry.token.issue` with granted and
refused scopes; `registry.token.denied`) and returns an ES256 token
(`sub` = `cluster:<id>`, five minutes) whose access is the requested
scopes intersected with **pull** on repositories `<org>/<resource>[-<svc>]`
of live resources in environments bound to that cluster. Kubernetes pods
then need no pull Secret for built images. The clusters leader rotates the
credential every `clusters.registry_credential_rotation` (30 days) and,
whenever what the nodes should hold changes (rotation, the registry moved,
its CA, the HTTP-01 upstreams — a digest in `clusters.node_config_hash`),
queues a `reconfigure` operation: `K3sInstall{reconfigure}` node by node,
workers first (only `registries.yaml`, the CA file and the relay state are
rewritten; k3s restarts on a node whose files changed and the operation
waits for it to be Ready), then the previous credential expires within 10
minutes (at the latest 7 days after the rotation). A failed run is retried
after 10 minutes; deleting the cluster revokes every credential.

**Kubeify's own credential** (`clusters::provision`). Provisioning
creates the service account and its RBAC (`install_identity`) and stores
a kubeconfig for a TokenRequest token (`mint_token`, 90 days asked;
`clusters.credential_expires_at`). Each clusters-leader round renews it
with itself when less than 30 days are left (`rotate_credential`, a
self-only Role); a cluster without an expiry (the legacy Secret token)
gets a `reconfigure` whose first server runs `K3sInstall{reconfigure,
want_kubeconfig}`: its admin kubeconfig comes back sealed as at install,
Kubeify mints a token with it and deletes the Secret
(`migrate_credentials`).

**Certificates for names routed in a cluster** (`k8s::edge`). For
provisioned clusters the reconciler keeps, in the ingress namespace, an
IngressRoute `kubeify-acme-http01` (`PathPrefix(/.well-known/acme-challenge/)`
on `web`, priority 1 000 000 — above every route the renderer produces;
override patches cannot raise a route to it), a rate limit and a Service
without selector whose EndpointSlices list every Ready node's mesh address
on port 8448: the agent's HTTP-01 relay (`kubeify_agent::acme_relay`),
which forwards only challenge `GET`s to the control plane's mesh
entrypoints (`K3sInstall.acme_upstreams`, every control-plane host's
`<mesh>:8445`) and returns only key authorizations. Every pass it also
registers the names its resources route (`set_cluster_routed_hosts`) —
only once the HTTP-01 IngressRoute existed before that pass, so Traefik
has loaded it before any order; the
certificates leader orders them (HTTP-01 through that route) and renews
them, and the renderer delivers the org's own certificates as TLS Secrets
in each resource's namespace — re-rendered every pass, so a renewal is
re-delivered within one pass (a minute by default) and a name that is no
longer routed loses its Secret (pruned). Instance-owned certificates
covering routed names (where
no certificate of the name's org does) go into the ingress namespace
instead, as `kubeify-instance-tls-<id>` Secrets listed by Traefik's
`default` TLSStore (`edge::apply_instance_tls`); routes on those names
carry `tls: {}` and Traefik selects by SNI. Imported clusters get neither:
their names use certificates Kubeify holds (uploads, DNS-01 wildcards).

**Ingress class**: Kubeify's Traefik runs with
`--providers.kubernetescrd.ingressClass=kubeify` and the renderer
annotates every IngressRoute (and the HTTP-01 route) with
`kubernetes.io/ingress.class: kubeify`; a Traefik without that class
(an imported cluster's own) skips them, and Kubeify's skips that
controller's routes. Override patches cannot change the annotation.

**Imported clusters**: the kubeconfig is validated, the address checked,
the API reached (version) and permissions self-checked before anything is
stored (`nodes:list` is required). Kubeify installs only its Traefik
(optional, needs CRD and ClusterRoleBinding rights); nodes are observed,
never changed; deleting forgets the credentials and leaves the cluster
alone.

## Backup destination and artifact contract (Phase 7, shared)

Two halves build Phase 7: **workload backups** (databases, volumes/PVCs,
schedules, retention, restore, restore tests) and **Kubeify self-backup**
(control-plane Postgres, keyring material, config, CA) with `kubeify
restore --from <destination>`. Both write through one layer, the crate
`crates/backup` (`kubeify-backup`), owned by the workload half. It depends
on `kubeify-core` only (no sqlx, no server), so the CLI can restore on a
fresh machine with nothing but a destination and the recovery key.

```text
 source bytes ─▶ zstd ─▶ XChaCha20-Poly1305 frames (per-artifact key from the CEK)
                                     │ tee (bounded), one upload task per destination
                     ┌───────────────┼────────────────┬─────────────────┐
                     ▼               ▼                ▼                 ▼
               S3 (multipart)   SFTP (pinned key)  local dir (0700/0600)  mesh (other agent)
 after every artifact: manifest.json (written last = commit marker), MAC'd with the CEK
```

### `kubeify_backup::destination`

```rust
pub type ObjectReader = Pin<Box<dyn AsyncRead + Send>>;

#[async_trait]
pub trait Destination: Send + Sync + std::fmt::Debug {
    /// Human description without secrets ("s3 https://… bucket/prefix").
    fn describe(&self) -> String;
    /// Streams `body` to `key` (overwrites). Returns the bytes written.
    async fn put(&self, key: &str, body: ObjectReader) -> Result<u64, DestinationError>;
    /// Reads `key` (`DestinationError::NotFound` when missing).
    async fn get(&self, key: &str) -> Result<ObjectReader, DestinationError>;
    /// Objects whose key starts with `prefix` (recursive, any order).
    async fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>, DestinationError>;
    /// Removes `key` (missing = Ok).
    async fn delete(&self, key: &str) -> Result<(), DestinationError>;
}

#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DestinationConfig { S3(S3Config), Sftp(SftpConfig), Local(LocalConfig), Mesh(MeshConfig) }
pub async fn open(cfg: &DestinationConfig, ctx: &OpenContext) -> Result<Box<dyn Destination>, DestinationError>;
pub async fn test_connection(cfg: &DestinationConfig, ctx: &OpenContext) -> Result<TestReport, DestinationError>;
```

- Keys are relative, `/`-separated, `[A-Za-z0-9._-]` segments, no `..`
  (`destination::valid_key`); every backend maps them under its own
  configured prefix/path.
- `S3Config { endpoint, region, bucket, prefix, path_style, access_key_id,
  secret_access_key }`: SigV4, path- or virtual-host style, custom
  endpoints (R2, B2, MinIO); objects over 16 MiB use multipart uploads.
- `SftpConfig { host, port, username, password | private_key, path,
  host_key }`: `host_key` is the pinned OpenSSH public key line. `None`
  refuses every operation except `test_connection`, whose `TestReport`
  returns `observed_host_key` for the caller to pin (trust on first use is
  an explicit API step, never implicit).
- `LocalConfig { path }`: a directory on the machine running the pipeline
  (the agent of the chosen server; the CLI's own disk for DR). Directories
  0700, files 0600, written to a temporary name and renamed.
- `MeshConfig { endpoint, server_uri, token }`: another server's agent
  stores the objects under `/var/lib/kubeify-agent/backups/<destination>`;
  the client connects over the mesh with mTLS (node certificates from the
  Kubeify CA, the store's certificate must carry `server_uri`) and a
  per-destination token. Only agents can be mesh clients; the CLI cannot
  use mesh destinations for disaster recovery.
- `OpenContext { allow_private_endpoints, mesh_tls }`: the SSRF guard. S3
  endpoints and SFTP hosts are resolved and refused when an address is
  loopback, link-local, metadata or (unless `allow_private_endpoints`,
  instance setting `backup.allow_private_endpoints`) private/ULA.

### `kubeify_backup::artifact`

One backup = a directory of objects: `<scope path>/<backup id>/manifest.json`
plus one object per artifact, `<artifact name>.kbk`. Scope paths:
`self/` (Kubeify self-backups; what `kubeify restore --from` lists) and
`workloads/<resource id>/` (workload backups).

```rust
pub struct Cek(/* 32 random bytes, zeroized */);   // per backup run
pub struct KeyWrap { pub kind: String, pub key_id: String, pub wrapped: String /* base64 */ }
pub struct ManifestMeta {
    pub format: u32,                     // 1
    pub backup_id: Uuid,
    pub scope: String,                   // "workload" | "self"
    pub created_at: OffsetDateTime,
    pub labels: BTreeMap<String, String>,// readable without a key (self: kubeify_version,
                                         // schema_version, instance_id; workload: org, resource,
                                         // engine, source kind)
}
pub struct Manifest {
    pub meta: ManifestMeta,
    pub key_wraps: Vec<KeyWrap>,
    pub artifacts: Vec<ArtifactEntry>,
    pub recovery_sealed: BTreeMap<String, String>, // name → base64, sealed to the recovery key only
    pub mac: String,                     // HMAC-SHA256, key HKDF(CEK, "kubeify/backup/v1/manifest")
}
pub struct ArtifactEntry {
    pub name: String, pub object: String, pub content_type: String,
    pub compression: String,   // "zstd"
    pub cipher: String,        // "xchacha20poly1305-stream-v1"
    pub plaintext_size: u64, pub plaintext_sha256: String,
    pub stored_size: u64, pub stored_sha256: String,
}

impl BackupWriter {
    pub fn new(dir: String, meta: ManifestMeta, cek: Cek, key_wraps: Vec<KeyWrap>,
               destinations: Vec<NamedDestination>) -> Self;
    pub async fn write_artifact(&mut self, name: &str, content_type: &str,
                                source: impl AsyncRead + Send + Unpin) -> Result<ArtifactEntry, ArtifactError>;
    pub fn seal_for_recovery(&mut self, name: &str, data: &[u8], key: &RecoveryPublicKey) -> Result<(), ArtifactError>;
    pub async fn finish(self) -> Result<WriteReport, ArtifactError>; // per-destination outcome
}
pub async fn read_manifest(dest: &dyn Destination, dir: &str) -> Result<Manifest, ArtifactError>; // unverified
pub fn verify_manifest(m: &Manifest, cek: &Cek) -> Result<(), ArtifactError>;
pub async fn verify_stored(dest: &dyn Destination, dir: &str, a: &ArtifactEntry) -> Result<(), ArtifactError>; // no key
pub async fn open_artifact(dest: &dyn Destination, dir: &str, a: &ArtifactEntry, backup_id: Uuid,
                           cek: &Cek) -> Result<ObjectReader, ArtifactError>; // errors on tamper/truncation, at EOF on SHA mismatch
pub async fn list_backups(dest: &dyn Destination, scope_path: &str) -> Result<Vec<(String, Manifest)>, ArtifactError>;
pub async fn delete_backup(dest: &dyn Destination, dir: &str) -> Result<(), ArtifactError>;
```

- **Object format** (`.kbk`): `KBK1` ‖ 16-byte random nonce prefix ‖
  frames `u32 BE length ‖ ciphertext`. Plaintext = the zstd stream, cut
  into 1 MiB frames. Frame key = HKDF-SHA256(CEK, salt = backup id,
  info = `kubeify/backup/v1/artifact/<name>`); nonce = prefix ‖ u64 BE
  frame index; AAD = backup id ‖ name ‖ frame index ‖ final flag. The last
  frame carries the final flag, so truncation, reordering, splicing from
  another artifact or backup, and trailing data all fail.
- **Checksums**: `stored_sha256` (the object as stored: verifiable without
  any key, used by retention checks and before restores) and
  `plaintext_sha256` (the original stream, checked after decryption).
- **Key wraps** (all of the CEK): `org` (workload backups: the org data
  key, `SecretContext::org(org, "backup.cek").for_object(backup_id)`,
  `key_id` = DEK id), `instance` (self-backups: the instance data key,
  same purpose), `recovery` (X25519, below). The keyring wraps live in the
  server; the crate treats `wrapped` as opaque.
- **Recovery key** (`kubeify_backup::recovery`, owned here):
  `RecoveryPrivateKey`/`RecoveryPublicKey` (X25519), text forms
  `KUBEIFY-RECOVERY-1-<base64url>` / `kubeify-rk1-<base64url>`, `key_id`
  `rk-` + 16 hex of SHA-256(public). `seal(pub, label, data)`: ephemeral
  X25519 → HKDF-SHA256(salt = eph_pub ‖ recipient_pub, info =
  `kubeify/backup-recovery/v1/<label>`) → XChaCha20-Poly1305;
  `wrap_cek`/`unwrap_cek` are `seal`/`open` of the CEK with label
  `cek/<backup id>`. The instance setting `backup.recovery_public_key`
  (self-backup half) adds a `recovery` wrap to **every** backup when set;
  self-backups refuse to run without it.

## Workload backups (Phase 7)

Backups of one-click databases and volumes, the destinations they go to,
schedules with retention, restores and restore tests. Code:
`crates/backup` (destinations, artifact format, recovery key — the shared
contract above), `crates/agent/src/backup/` (pipelines next to the data;
`kube_io.rs` for Kubernetes mode), `crates/server/src/backup/` (jobs,
scheduler, destinations; `kube.rs` and `kube_run.rs` for Kubernetes mode)
and `crates/server/src/api/backups.rs`; tables in
`20261230090000_backups.sql` and `20270130090000_kubernetes_backups.sql`
(`method`, `kubernetes`).

```text
 API (manual) ─┐                           ┌─ backup.restore_test ─▶ agent: throwaway container, verify
 scheduler ────┼─▶ backups (queued) ─▶ backup.run ─▶ agent BackupRun ─▶ destinations
  (leader)     │    + copies (pending)       │        dump │ tar → zstd → encrypt → fan-out
               │                             └─ backup.prune (policy retention, GFS)
 API restore ──┴─▶ backup_restores ─▶ backup.restore ─▶ (safety backup) ─▶ agent BackupRestore
                                                         spool ciphertext → verify all → restore
```

### Where things run

| Step | Where | Why |
|---|---|---|
| dump / archive, compress, encrypt, upload | the resource's server (agent `BackupRun`) | data never leaves the server in clear; no bulk data over the control channel |
| connection tests, retention of S3/SFTP copies | control plane (in process) | no agent round trip; same SSRF guard |
| local-disk copies (test, prune, read) | the destination's server | the directory is on that disk |
| mesh copies | agents (mTLS client certificates) | the store is reached over the mesh only |
| restore | the target's server (agent `BackupRestore`) | the restore tool runs in the target container |
| restore test | the server the backup ran on | its engine image is already there |
| Kubernetes mode: everything above | the cluster's **runner** agent, with `pods/exec` and a per-run token (below) | same pipeline, same guarantees; the cluster gets no Kubeify secret |
| Kubernetes mode: helper pods, scaling, restore-test namespaces, CSI snapshots | control plane (cluster admin client) | object management only, no data |

The control plane holds the history, the destination credentials (org
key) and the wrapped content keys; it never sees backup data. A
`BackupRun`/`BackupRestore` command carries the content key and the
destination credentials, so it is stored **sealed** in `agent_commands`
(instance data key) like every secret-carrying command.

### Sources and consistency

| Source | Command (in the database container, credentials from its own environment) | Consistency |
|---|---|---|
| PostgreSQL | `pg_dump -Fc` | one snapshot (repeatable read) |
| MySQL / MariaDB | `mysqldump`/`mariadb-dump --single-transaction --no-tablespaces` | one InnoDB snapshot (MyISAM tables are not) |
| MongoDB | `mongodump --archive --gzip --db <database>` | per collection (standalone: no `--oplog`) |
| Redis / Valkey | `redis-cli --rdb -` (replication snapshot; the 40-byte end mark redis-cli cannot truncate off a pipe is dropped) | fork snapshot |
| volume (apps, services, `volume` resources, a database's `data`) | `tar` in a busybox helper that mounts the volume **read-only**, no network, file capabilities only | **crash-consistent**: the workload keeps running; files written during the archive may be torn. Databases should use dumps; stop the app (or use an app-level dump) for strict consistency |

### Kubernetes mode

Resources in an environment bound to a cluster (StatefulSet databases,
PersistentVolumeClaims) use the same pipeline, run by an agent, the
**runner** (`backup::kube::runner`: a Kubeify server that is a node of the
cluster, k3s servers first; else the server that pinned the resource's
release; else any other server, the org's own dedicated ones first — it
must reach the API server at the address Kubeify uses,
`ClusterAccess::api_endpoint`). Only an online server that is shared or
dedicated to the resource's org and is not a dedicated build server runs
it (`backup::kube::may_run`: it receives the content key, destination
credentials and a `pods/exec` token); with none the run fails.

```text
 control plane (cluster admin)                      runner agent
 ─ ServiceAccount kubeify-backup-<run>, Role         ─ kube client: API URL + CA +
   (pods/exec create/get on the named pods only),       the per-run token only
   RoleBinding; TokenRequest token (≤ 5 h)            ─ BackupRun: exec dump │ tar → zstd →
   — authorized (SubjectAccessReview) before use        encrypt → destinations → manifest
 ─ database: its StatefulSet pod (container app)     ─ BackupRestore: spool + verify, then
   claim: helper pod kubeify-backup-<run> (busybox,     exec restore tool │ tar -x (stdin
   claim at /v, read-only, node of the claim's pod)     closed with the v5 exec protocol)
 ─ after the run: delete the ServiceAccount (token revoked; Role and
   binding are owned by it), the helper; leftovers of dead runs are swept by
   kubeify.dev/expires-at on the next run in the namespace
```

- **Sources**: databases dump in their pod with the Docker-mode commands
  (`engines::dump`); claims (`<slug>-<volume>`, `vol-<slug>` for volume
  resources) are archived with `tar` from the read-only helper
  (**crash-consistent**, like Docker volumes). The backup records
  `kubernetes: {cluster_id, namespace, claim, claim_size, grant, helper}`.
- **Restores**: SQL engines and MongoDB through their tool in the target's
  running pod (`env KUBEIFY_SOURCE_DB=…` for MongoDB, exec has no
  environment). Redis/Valkey and volumes: every StatefulSet/Deployment of
  the namespace mounting the claim is scaled to zero
  (`backup::kube::quiesce`), a read-write helper (CHOWN, DAC_OVERRIDE,
  FOWNER, FSETID only) rewrites the claim, the workloads are scaled back;
  the reconciler skips an environment while a restore into it is queued
  or running. The workloads stop before the agent downloads and verifies
  (it cannot scale them); nothing is written before verification passed.
  `same`/`other`/`new` as in Docker mode, across modes and clusters
  (identical dump formats); `new` for **volume** backups creates a
  `volume` resource and its claim (cluster default class, at least the
  source's size) in a Kubernetes environment.
- **Restore tests**: namespace `kubeify-restoretest-<backup>` (PSA
  baseline, deny-all NetworkPolicy), the engine pod built from the same
  `engines::scratch` target (generated credentials in a Secret, data on an
  emptyDir, no token); Redis RDBs are written by the agent into an init
  container (`seed`) that waits for them, so the server starts on the
  data. The agent waits for `ready`, restores, verifies; the namespace is
  deleted afterwards.
- **CSI snapshots** (`method: snapshot`, volumes only): a VolumeSnapshot
  (`snapshot.storage.k8s.io/v1`) of the claim with the
  VolumeSnapshotClass of its CSI driver (the default one first); refused
  with the reason when the CRDs or a class are missing. No agent, no
  destinations, no Kubeify encryption, no restore tests: snapshots stay in
  the cluster (often on the same storage system) and are **not off-site
  backups**. Restores stay in the namespace: over a claim (safety
  snapshot, scale down, replace the claim by one with the snapshot as data
  source, scale back) or into a new volume resource's claim. Retention and
  deletion delete the VolumeSnapshot.

### Destinations

`s3`, `sftp` and `local`/`mesh` as in the contract above. Per org,
`provider:manage` (instance scope for self-backups: instance admins).

- **Local** destinations name a server; a pipeline can use them only for
  resources on that server (a backup of a resource elsewhere records that
  copy as failed with the reason). Directories 0700, files 0600, owned by
  root; system directories (`/etc`, `/usr`, `/var/lib/docker`, the agent's
  state, ...) are refused as roots.
- **Mesh** destinations name the storing server. Creating one generates
  a namespace (the destination ID) and a random token; the control plane
  sends the storing agent `BackupStoreConfigure` with every namespace's
  token **hash** (`/var/lib/kubeify-agent/backup-store.json`, 0600), and
  the agent serves `/var/lib/kubeify-agent/backups/<namespace>/` on its
  mesh address, port `backup_settings.mesh_store_port` (8449; a stored
  8447 from before decision n41 reads as 8449 while the registry is on
  8447; never the managed registry's port, which shares the mesh
  address), TLS 1.3 with
  both sides' node certificates; the client pins the store's identity URI.
  The store is re-configured on destination changes and resumes from its
  file after an agent restart. `BackupStoreConfigure` also carries, per
  namespace, the identity URIs it is served to (the storing server and
  every server the control plane handed the token, recorded in
  `backup_destination_holders` when a backup run, restore or prune is
  dispatched) and the URIs of removed servers; the store refuses any other
  peer whatever token it brings. Removing a server rotates the token of
  every mesh destination it held and re-syncs every store. The store
  re-reads the node identity (certificate and CA bundle) at most every
  minute, so renewals need no restart, and serves at most 64 connections
  (8 per address) with a 30 s request-line and 120 s idle timeout.
- **Local** roots are opened again on every operation by walking from `/`
  with `openat(O_NOFOLLOW)`, refusing a directory on the way that is a
  link, not root's, world-writable or writable by a group other than
  root's; keys below the root are walked the same way (links refused).

### Backups, copies and status

One `backups` row per run (`trigger`: `schedule`, `manual`,
`pre_restore`), one `backup_copies` row per destination. The agent writes
every artifact to all destinations at once (bounded channels; a
destination that fails is dropped and the others continue) and the
manifest last. Status: `succeeded` (every destination), `partial` (some),
`failed` (none, or the source failed: then nothing is committed and the
objects written so far are removed). The manifest (artifacts with both
checksums, the wrapped keys, the MAC) is recorded with the row, so
restores can insist on exactly that manifest. One backup per resource at a
time (a second is refused, a due slot is reported missed).

### Schedules and retention

`backup_policies`: source (`database` or a `volume`), cron expression in
an IANA time zone (or none: on demand), destinations, retention, restore
test flag and `missed_after_seconds`. The `backups` leader
(`crate::backup::schedule`) wakes at the earliest due slot (at least every 30 s,
and when a policy changes); each wake-up reads the earliest slot and
whether any backup, restore, restore test or prune is in flight in one
statement, runs the policy pass only when a slot is due (or after a
change) and the crash-recovery sweeps only while something is in flight
(archives left without copies are pruned every 10 min). It locks due policies and
applies the cron missed-run policy with `missed_after_seconds` as the
deadline: the latest slot runs if it is late by at most that much; every
other slot is reported as `backup.missed` (with the count and reason),
also when the previous backup of the resource is still running.
Rows whose job died without finishing them are failed by the same pass.

Retention runs after every successful backup of a policy (`backup.prune`):
`kubeify_core::ops::backup::select` keeps the union of the newest
`keep_last`, the newest per day for `keep_daily` days, per ISO week for
`keep_weekly`, per month for `keep_monthly` (days, weeks and months in the
policy's time zone; only successful backups count); everything else is
deleted from every destination that holds it (manifest first) and marked
`pruned_at`. Manual backups without a policy are never pruned
automatically.

### Restores

`POST /backups/{id}/restore` with `mode`:

- `same`: over the backed-up resource; `other`: into another existing
  resource (another server or environment, same org, same engine). Both
  require typing the target's slug and `backup:restore` on the target, and
  take a **safety backup** of the target first (to the destination being
  read from) unless `safety_backup: false`; a failed safety backup stops
  the restore.
- `new`: creates a one-click database with the same engine and version in
  the chosen environment (through the normal create-and-deploy path, so
  its permissions, quotas and audit apply), waits for its first release and
  restores into it.

The job picks a stored copy the target's server can read (local disk on
that server, then the mesh, then S3/SFTP) unless one is chosen, unwraps
the content key with the org key and sends `BackupRestore`. The agent
spools the **ciphertext** (0600, under its state directory), checks the
manifest MAC and that it is the recorded manifest, the stored SHA-256,
every frame's tag and the plaintext SHA-256, and only then restores:
SQL engines and MongoDB through their restore tool inside the running
target (`pg_restore --clean --if-exists --no-owner --no-acl`, `mysql`,
`mongorestore --drop` with the dumped database mapped onto the target's);
Redis/Valkey and volumes by stopping the target's containers, rewriting
the volume in a helper (Redis: the RDB becomes the base of a fresh
append-only file and `dump.rdb`, because `--appendonly yes` ignores a
plain RDB) and starting them again.

**One target volume (n48).** A volume restore resolves its target
volume when it is requested — the given mount name, else the backed-up
volume's; a `volume` resource's own; otherwise one of the target's own
(not shared) volumes — and stores it on the restore row
(`backup_restores.target_volume`). The typed confirmation names it, and
the safety backup and the write both use that one value. In Kubernetes
mode the claim (`<slug>-<volume>` can name another resource's claim) must
carry the target's `kubeify.dev/resource-id` label: checked before the
safety backup, again before the claim's workloads are scaled down, and by
archive backups; in Docker mode the agent checks the volume's labels before
it reads or writes.

**Kubernetes restore steps (n48).** Every change to the cluster is
preceded by a record of how to undo or finish it (`run_state.kubernetes`,
written through `kube_run::Journal`): an archive restore records the
workloads mounting the claim with their **original replica counts**, the
helper pod and grant names, then scales down (`scaled`), creates the
helper (`helper`) and the grant (`grant`), each step recorded when done.
A CSI snapshot restore records the counts and the **replacement claim**
(spec, labels, the snapshot as its source) before it scales down, then
`scaled`, `claim_deleted`, `claim_created`. A re-run of the job resumes a
CSI restore from its steps (it never reads the original claim, which the
first attempt may have deleted) and re-prepares an archive restore with the
recorded counts winning over what runs now (`kube::merge_plan`: never 0
because the first attempt scaled down). The recorded cleanup — sweep,
cancel, a failed attempt — creates the recorded claim when the original is
gone, then scales back to the recorded counts; the restore then counts as
succeeded (the target holds the restored data).

**CSI claim identity and convergence (n49).** The plan records the
original claim's UID; the deletion carries it as a precondition, and a
claim with that UID is still the original. A claim found under the name
afterwards counts as the replacement only if `kube::check_replacement`
accepts it (the target's `kubeify.dev/resource-id`, the snapshot as
`dataSource`, not the original UID) — also after a create that answered
`409`. A snapshot backup checks the claim's owner label when it runs and,
once the snapshot is ready, that the claim still has the UID it had
(else the snapshot is deleted and the backup fails). Once a plan has a
step, `Cleanup::run` reports `Settled { restored, pending }`: pending while
the cluster is unreachable, the replacement is missing or not the planned
one, or the scale-back failed (the workloads are not scaled back while the
claim is missing). A pending restore is not finalized: it stays `running`
with `run_state.recovery` (reason, original error, attempts, `next_at`;
`set_restore_run_state` keeps it), which keeps
`restore_active_in_environment` true (reconciler) and the target lock;
`ops::start_fresh` refuses deploys in the environment meanwhile
(`restore_recovering`, they would render an empty claim; only a recovery
object counts, never `null`). Where workloads are applied,
`k8s::deploy::Run::apply` reads `restore_planned_claims` (the claim plans
of active restores in the environment, recorded before the original is
touched): a rollout rendering one fails before applying, a stop applies
everything but that claim (n50). A plan without `original_uid` never
deletes a claim; with `scaled` and no `claim_deleted`, a claim under the
name keeps it pending.
`stuck_restores` → `finish_stuck` retries it after the backoff (15 s
doubling to 10 min). Cancel answers `409 restore_recovering`;
`?abandon_recovery=true` finishes it as failed (audited).

**Restarts and crashes (n46).** Before it dispatches, the job records on
the restore row what another instance needs (`run_state`: the server and,
in Kubernetes mode, the cluster, namespace, helper pod, exec grant and the
workloads it scaled to zero; see the steps above). A job released at a control-plane restart
leaves the agent command running (a shutdown never cancels it) and runs
again: when the row has a command — recorded, or found by the command's
idempotency key `backup-restore:<restore>` — it never prepares again (no
second safety backup, no new helper pod or grant), waits for that command,
then runs the recorded cleanup and records the answer. A job that died
with its instance is failed by the lease reaper; the scheduler's sweep
then leaves the row `running` while its command is pending or running —
so the target stays locked for backups, other restores and the Kubernetes
reconciler — and, once the command answered, runs the recorded cleanup and
finishes the row from the answer. Without a command nothing was written:
the row fails. Cancelling such a restore asks the agent (which stops only
before it writes) and the sweep records the outcome; a command that
already answered is recorded at once (after the recorded cleanup), not
overwritten with "cancelled". Restore tests take an earlier attempt's live
command over the same way (their namespace is deterministic) and are not
failed as interrupted while it runs; once their job died and the command
answered, the sweep removes the scratch namespace and records the
command's result (failed as interrupted only without a command). Each test
is its own run: queuing one records its job on the backup
(`restore_test_run`) and its command is keyed
`backup-restore-test:<backup>:<run>`, so testing a backup again on the same
server dispatches a new command instead of returning the last test's
finished one; a re-run of the job shares the key, the sweep looks only at
the current run's job and command, and a job superseded by a newer test of
its backup does nothing. Tests queued by an older release (no run) keep the
key `backup-restore-test:<backup>`.

### Restore tests

Per policy (`restore_test`) after every successful backup, or on demand
(`POST /backups/{id}/restore-test`): the same verification, then a
throwaway container of the database's pinned image (generated
credentials, `network_mode: none`, its own volume, labels
`kubeify.role=restore-test`, `kubeify.backup=<id>`) waits until PID 1 is
the engine and it answers, restores, runs an engine-specific check
(`select_1=1` and a table/collection count, `ping=PONG` and `keys=N`, or
for volumes the entry count) and is removed with its volume whatever
happens. The outcome and output are recorded on the backup.

### Events

System audit entries on the resource, shown in the project's Activity
feed and the input of Phase 9 notifications: `backup.succeeded`,
`backup.partial`, `backup.failed`, `backup.missed`, `backup.pruned`,
`backup.restore_test_passed`, `backup.restore_test_failed`,
`restore.succeeded`, `restore.failed`, `restore.cancelled`; user actions
`backup.create`, `backup.delete`, `backup.restore_test`, `restore.create`,
`backup_policy.*`, `backup_destination.*` (`create`, `update`, `delete`,
`test`), `backup_settings.update`.

## Kubeify self-backups and disaster recovery (Phase 7, control-plane half)

```text
 scheduler leader "self-backup" (60 s tick) ── due slot ──▶ self_backups row + job self_backup.run
 API POST /instance/self-backups, kubeify backup create ──────────────────────┘
                                                                              │ (any instance's worker)
 server: preflight (recovery key, destinations, local master key, online CP agent)
         CEK ← random; wraps: instance DEK + recovery key (X25519)
         recovery_sealed: master key, install settings (sealed in-process)
         labels: version, schema, installation ID, mk-/rk- IDs, Postgres major
         └── run_on_agent(BackupRun{source: control_plane_database}) ─▶ CP host agent
                 pg_dump -Fc in <prefix>-postgres (or throwaway pg container, external DB)
                 └─▶ artifact layer: zstd → encrypt → every destination; manifest last
         record outcome (succeeded/partial/failed), audit, retention (prune via agent)
```

- **Modules**: `kubeify_core::selfbackup` (names, labels, `InstallSettings`
  — shared by server and CLI), `kubeify_db::self_backup` (settings,
  destinations, runs, host takeover), `kubeify_server::selfbackup`
  (scheduler, job, retention, the `Pipeline` seam with `AgentPipeline`,
  `restore::{restore_fixup, adopt_host}`, `admin` for `kubeify-server
  backup …`), `api::self_backup`, `kubeify_agent::backup::source_cp` (the
  dump), `kubeify_cli::dr` (restore logic behind the `Host`/`DumpSink`
  traits), `commands::{backup, restore}`.
- **Tables** (`20261231120000_self_backups.sql`): `self_backup_settings`
  (singleton: installation ID, schedule, retention, recovery public key,
  next slot, the installer's recorded host settings),
  `self_backup_destinations` (→ `backup_destinations` with `org_id IS
  NULL`), `self_backups` (one row per run or missed slot; unique per
  scheduled slot).
- **Scheduling**: leader role `self-backup`; a slot runs at most once
  (`self_backups.scheduled_for` unique + job idempotency key); slots found
  more than an hour late are recorded once as `missed` (with the count) and
  audited; one backup runs at a time.
- **Installer ↔ server**: `kubeify install` records its settings at the end
  of every run (`kubeify-server backup record-install`), so each backup
  knows how the host was installed.
- **Restore** (`kubeify restore`, `docs/install.md`): the CLI writes the
  master key and an install state rebuilt from the backup, then runs the
  installer with a `BeforeStart` hook — after the images are pulled the
  bundled Postgres starts alone, the dump is loaded into an emptied schema,
  then step 8 starts the server on it (migrating when the release is newer).
  After the new host's agent enrolled, `kubeify-server backup
  restore-fixup` marks the backup restored, recomputes the next slot and
  runs the **host takeover**: placements of the lost control-plane host
  move to the new one, the old record is removed (certificate revoked, mesh
  address released) and its name passes to the new host. Progress lives in
  `/etc/kubeify/restore.json`; re-running resumes; `kubeify install`
  refuses while it is unfinished.
- **Agents after a restore**: same CA, same server records → they
  reconnect through the addresses they know (`LocateControl` on the join
  address). A moved control plane: `kubeify-agent repoint --server
  host[:port]` rewrites the join address and forgets the old endpoints.

## Host maintenance (Phase 8)

Per-server dependency updates, maintenance windows, reboots and the Docker
prune. Kubeify's own releases (control plane and agent binaries) are the
self-update half of Phase 8; the Updates list only *shows* the agent item
(newest verified release on the configured channel) and leaves its
mechanics to that process.

```text
 agent (root, D5)                         control plane
 ───────────────                          ─────────────
 HostUpdatesScan  ◀── leader: every detect_interval, or POST …/detect
   apt-get -s --with-new-pkgs upgrade / dnf check-update + updateinfo --security
   installed tracked packages, kernels, reboot state, k3s, edge image
                  ──▶ host_update_scans → Updates list (+ k3s catalogue,
                      pinned edge image, newest Kubeify release)
                      changed → update.available
 HostUpdateApply  ◀── job host_update.guarded (one item at a time)
   resolve the transaction (apt-get -s / dnf --assumeno; refuse a runtime
   change or a removal for automatic runs)
   snapshot installed packages (name + arch), save the versions it
   replaces or removes (apt-get download / dnf download)
   package manager's lock → cancelled? deadline? → write_started
   drain: stop replicas, apps first, databases last
   install exactly the resolved transaction (pinned, --force-confold)
   nothing else changed? Docker answers? → start, databases first → healthy?
   failure → every changed package back (version / reinstall / remove),
   verified against the snapshot → Docker → start again
 HostHealthCheck  ◀── verification against the run's baseline
 HostWorkloads / HostReboot ◀── reboot runs (explicit confirmation only)
 DockerInventory / DockerPruneExecute ◀── prune plan / execution
```

### Detection

The agent drives the host's package manager through a `Host` trait
(`crates/agent/src/hostmaint/host.rs`; tests use a simulated apt/dnf).
Parsers and version ordering are pure code in
`kubeify_core::hostmaint`:

- **apt**: `apt-get -s --with-new-pkgs upgrade` previews the upgrades
  apt would apply while respecting holds and phased rollouts. Only installed
  packages appear as targets. A warning identifies packages that apt
  kept back, listing security fixes first when available. The agent resolves new dependencies when
  applying the selected versions. If simulation fails, detection falls
  back to `apt list --upgradable` with a warning. A candidate from any
  `-security` suite or Debian's legacy `/updates` suite counts as a
  **security update**. The dashboard lists these first and lets an operator
  select just the security fixes in OS packages. After installation, the
  agent checks each requested version against the configured packages in
  `dpkg-query`.
- **dnf**: `dnf check-update` (exit 100 = updates) and `dnf updateinfo
  list --security` (dnf4 and dnf5 layouts); a package named by a security
  advisory is flagged and carries the advisory IDs (linked to the
  distribution's errata pages). Installed versions from `rpm -q`.
- **Reboot required**: `/run/reboot-required(.pkgs)` (Debian/Ubuntu) or
  `dnf needs-restarting -r`, plus the newest kernel in `/boot` compared to
  the running one (dpkg/rpm version order).
- **Items**: packages are classified into OS packages, Kernel
  (`linux-image-*`, `kernel*`), Docker Engine (`docker-ce*`, plugins),
  containerd (`containerd.io`), WireGuard tools, Tailscale. Docker and
  containerd "latest" is the candidate from the pinned Docker repository the
  installer configured. k3s: the node's version against the pinned
  catalogue (`kubeify_core::cluster::k3s`; the next target is at most one
  minor version up). Traefik: the edge container's image digest against
  the pinned `deploy.edge_image`, which defaults to the release's Traefik
  tag and digest. The installer's control-plane Traefik appears separately
  and updates with a newer verified Kubeify release. Agent: the server's agent version against
  the newest verified release (`self_update_releases`).
- Changelog links: Docker release notes per major, containerd/k3s/Traefik
  GitHub releases, the distribution's security tracker or advisory page.
- `update.available` is recorded when the fingerprint of what is available
  changes (`host_update_scans.announced`), not on every detection.

### Runs

`host_update_runs` holds one update or reboot of one server: the items with
the exact versions confirmed, the drain plan that was shown, per-step state
and a capped log. At most one unfinished run per server (unique index).

- **Scheduling** (leader role `host_maintenance`, every 60 s and when a run is
  requested or ends): automatic runs wait as `queued_guarded`, which the
  previous release's leader does not start (shown as `queued`; n70);
  `scheduled`
  runs (timing `window`) become `queued` while one of the server's windows
  is open (its own windows, else its cluster's) and go back to `scheduled`
  for the next occurrence when it closes before they start; `queued` runs
  start when their **group** (`cluster:<id>`, or `pool` for Docker-mode
  servers) has fewer running runs than the policy's `concurrency` (default
  1: one server at a time). A started run is never interrupted when its
  window closes.
- **Windows**: weekly (ISO weekdays, local `HH:MM`, length, IANA zone),
  computed with `jiff`: a start in a skipped DST hour moves to the next
  valid instant, a start in a repeated hour uses the first one, lengths are
  elapsed time (`crates/server/src/hostmaint/window.rs`).
- **Execution** (job `host_update.guarded`, retried up to 8 times; older
  leaders queue `host_update.run`, which runs the same way; n70): steps are
  persisted and agent commands carry idempotency keys derived from the run
  and step, so a job interrupted by a control-plane restart — a Docker
  update or reboot of the control-plane host restarts Kubeify itself —
  re-attaches to the command it had started and skips finished steps. A
  command that had not started writing is stopped and, after the run is
  checked again, sent anew; until the host first changes, each item is
  checked again and its apply carries the decision (runtime refusal, the
  window's end as write deadline).
  A **baseline** (Docker answers, edge serves, which workloads are healthy)
  is recorded first; verification after each item compares against it, so
  problems that existed before do not fail an update.
- **Per item**:
  - *Package items* (OS packages, kernel, Docker, containerd, WireGuard,
    Tailscale): `HostUpdateApply` with the exact versions. The agent
    snapshots the installed packages (the set of versions per name and
    architecture: install-only kernels have several; a dpkg package that
    is not fully installed carries its state), resolves the transaction,
    saves the versions it replaces or removes as package files, downloads
    the packages into the package manager's cache, takes the package
    manager's lock, and under it checks that dpkg was not interrupted and
    that the installed packages are still the snapshot it resolved against
    (otherwise it releases the lock and resolves again, at most three
    times, then `state_changed` with nothing changed). It reports
    `write_started` right before its first change (drain, packages) —
    from then on neither cancellation, the write deadline nor the 2 h
    timeout stops it, and the run waits for its answer within
    `agent.write_hold` (n46) — installs exactly the resolved transaction
    from the cache, checks that nothing else changed, checks the Engine
    (Docker/containerd) and restarts drained workloads; on failure it puts
    every changed version back itself in one transaction (the control
    plane may be down while Docker restarts) and verifies the result
    against the snapshot taken under the lock (`rolled_back`, or
    `rollback_incomplete` with the packages that are not back). The
    control plane then verifies (agent reconnected within 10 minutes,
    Docker, workloads, edge) and on a regression sends the rollback
    (`allow_downgrade` with the earlier and the updated version per
    package and architecture; saved files when present, else the exact
    repository version; missing packages reinstalled, new versions
    removed; verified the same way). The kernel item only stages the
    package; `reboot_required` is reported. Package-manager processes run
    in their own process group; a timeout kills the whole group.
  - *Docker / containerd in Docker mode*: drained (below).
  - *k3s*: the cluster's node-by-node upgrade (`clusters::upgrade::start`:
    control plane first, drain, new binary, Ready, uncordon; a failing node
    gets its previous binary back). The run waits for the cluster
    operation.
  - *Traefik*: the server's routing is pushed again (`routing::repush`), so
    the edge converges to the pinned image. A fresh agent report verifies the
    image after the health check. A changed configuration requires a new plan.
    Nothing to roll back to (the image is pinned by the release).
  - *Agent*: not run here (self-update).
- **Failure**: the run ends `rolled_back` (previous versions restored and
  verified) or `failed` (`rollback_incomplete` names what is not back);
  later items are skipped; `update.failed` is recorded.

### Docker mode: drain means a planned outage

D11 puts each app on exactly one server, so in Docker mode there is no
other server to migrate a workload to. "Drain" for Docker/containerd updates
and reboots is an ordered, verified outage: the server's running resources
stop apps first and databases last (`kubeify_core::hostmaint::plan`), the
change is applied, and they start again databases first, each waiting until
its replicas run (and are healthy when they have a health check). The plan
lists every affected resource and the server's name must be typed. Only
Kubeify replica containers are stopped; the edge, the control plane's own
containers and other containers come back through their restart policies.
In a k3s cluster, nodes drain through the Eviction API instead — pods move
to other nodes and PodDisruptionBudgets hold — which is the "migrate" of
spec §9.

### Reboots

Nothing on the agent reboots except `HostReboot`, which the control plane
sends only for a reboot run created with the server's name typed
(`POST /servers/{id}/reboot`). Steps: baseline, cordon/drain the cluster
node (if any), stop workloads in order, reboot (10 s delay so the answer
reaches the control plane), wait up to 25 minutes for the agent to answer
with a **new boot ID**, start workloads (databases first), uncordon, verify.
A failure before the reboot brings everything back and stops; nothing rolls
back after it (an alert, `update.failed`).

### Docker prune

`POST …/docker/prune/plan` asks the agent for its inventory (images,
containers with their image and mounts, volumes with sizes, build cache)
and plans with `kubeify_core::hostmaint::prune`:

- **never**: anything in use (any container, running or stopped, uses the
  image; a container mounts the volume); images of retained releases and
  rollback targets (every deployment on the server whose images were not
  retired, by digest, tag or ID; in-flight deployments included);
  Kubeify's pinned system images; volumes of live resources; the managed
  registry's volumes; stopped replicas of resources.
- **pre-selected**: Kubeify's leftovers (unused images of earlier Kubeify
  releases on this server — matched by deployment history, `kubeify.*`
  labels or the managed registry —, finished helper containers) and build
  cache entries the Engine reports as unused.
- **listed, never pre-selected**: images and stopped containers Kubeify
  did not create, and unused volumes (each must be named and confirmed
  with its own phrase).

The plan is stored (30 minutes, executed once); the execution must be a
subset of it and sends the protected references again. The agent re-reads
its inventory and skips anything that became used or matches a protected
reference, removes images tag by tag (never forced) and containers without
their anonymous volumes.

Both requests wait for their agent command synchronously. The inventory
(`system df`, container sizes) can take tens of seconds on a daemon with
many volumes or images, so these two routes are not cut at
`server.request_timeout`; they answer within 220 s (the plan's command
is bounded at 180 s plus 30 s for delivery). An execution that runs
longer keeps going on the agent: its command and records (the plan's
result, the `docker.prune.result` or `docker.prune.failed` audit entry)
run in their own task, so they are recorded even when the request is cut
(504) or the client goes away; the plan shows the result afterwards.

### Disk

`GET /servers/{id}/disk` reads the root filesystem and Docker's usage
by kind from the agent. The leader raises `disk.low` (at most daily per
server) when the latest metrics sample has less than `disk_low_percent`
free.

## Kubeify self-update (Phase 8)

Shared pieces live in `crates/release` (`kubeify-release`): the signed
manifest (moved from the CLI; the CLI re-exports it), the trust rules
(the minisign key embedded at build time by its `build.rs`; development
builds trust only a configured development key and never the official
location), the release source (GitHub layout, `https`/`http`/`file`,
channel pointers, SHA-256-checked binaries) and the pure update rules
(offers per channel, upgrade refusals, agent batches, health verdicts,
steps). The CLI, `kubeify-server` and `kubeify-agent` all link it, so they
verify releases the same way.

```text
 leader (self-update role)            durable job self_update.run (any instance, resumable)
 ─────────────────────────            ──────────────────────────────────────────────────────
 every updates.check_interval:        preflight ─ signature again, compatibility, self-backup
   channel pointer(s) ──▶ manifest       │        age (or an audited reason / a backup first),
   + .minisig ──▶ verify ──▶ store       │        control-plane agents online
   ──▶ audit self_update.available       ▼
 auto window open + offered + never   control_plane:<host>  (one host at a time)
   tried ──▶ start a run                 │  agent: verify manifest ─▶ systemd-run kubeify update
                                         │    kubeify update (release A's CLI on the host):
 API: plan · start · cancel ·           │      download kubeify-X (SHA-256) ─▶ X: pull + expand
   rollback · upload · agents            │      migrations (one-off container, A serves) ─▶
                                         │      X: install (readiness-gated swap) ─▶ verify
                                         │      ─ failure ─▶ A: install (rollback) ─▶ status file
                                         │  job: poll status · instances on X · host agent on X
                                         │       ─ timeout/failure ─▶ kubeify rollback on hosts
                                         ▼
                                      contract ─ only in an instance of X, every live instance
                                         │       on X: run_migrations(All)  (point of no return)
                                         ▼
                                      agents ─ canary, then batches: SelfUpdateAgent ─▶ agent
                                                verifies, downloads, swaps, restarts; job waits
                                                for agent_version = X; stop past the threshold
```

- **Data** (`20270120120000_self_update.sql`): `self_update_settings`
  (channel, auto-update window, self-backup policy, agent batch policy,
  last check), `self_update_releases` (verified manifests and signatures,
  discovered or uploaded; verified again before every use),
  `self_update_runs` + `self_update_steps` (state, plan, per-step detail and
  log, point of no return, contract time; one active run at a time by a
  partial unique index), `agent_updates` (the last agent update per server).
- **Where things run.** The server container has no Docker socket and no
  host access, so the host side is the CLI of the release being installed,
  started by the control-plane host's agent as a transient systemd unit
  (it survives the agent and the server being replaced underneath it) and
  reporting through a status file the agent reads. The job itself is
  interrupted when its own instance is replaced; the worker releases it and
  the next instance (normally the new release) resumes from the steps
  table. Release files on a `file://` mirror are read through the same
  agent (`ReleaseFetch`, limited to pointers, manifests and signatures).
- **Migrations**: startup applies expand migrations only (all on a fresh
  database); readiness needs the expand set; contract migrations run in
  the contract step (see `docs/migrations.md`).
- **Instances**: `control_plane_instances` (heartbeat with version) is what
  the health check and the contract gate look at; with several hosts a
  host is replaced only while another instance is live ("never zero
  healthy instances"); a single host's swap is the installer's
  readiness-gated recreate with its automatic rollback.
- **Agents**: `SelfUpdateAgent` (verify with the agent's own key, download
  `kubeify-agent-<target>` from the release source, SHA-256, keep the
  running binary in `/var/lib/kubeify-agent/self-update/`, rename over
  `/usr/local/bin/kubeify-agent`, `systemctl --no-block restart`). A
  `pending.json` marker arms a watchdog in the new binary: no `Welcome`
  within five minutes → restore the previous binary and exit; the restarted
  old agent reports the rollback in its next `Hello`. Control-plane hosts'
  agents are updated by their host's `kubeify install` with the stack.
- **API**: `/api/v1/instance/updates…` and
  `/api/v1/servers/{id}/agent-update` (`docs/api.md`); `kubeify-server
  update status|agents` and `migrate --phase` for the CLI.

## Notifications (Phase 9)

Spec §11: email, Slack, Discord, Telegram and generic signed webhooks;
deploy started/succeeded/failed, approval requested, backup results,
certificate expiring, server offline, disk low, updates available and
security events; per-project and per-user subscriptions. Code:
`crates/server/src/notify/`, storage `crates/db/src/notify.rs`, API
`crates/server/src/api/notifications.rs`.

```text
 source transaction (deploy, backup, cert alert, auth, …)
   ├─ its own rows + audit entry
   └─ notify::emit(tx, Event) ─▶ notification_events (outbox) + pg_notify
                                   │ commits or rolls back with the change
 dispatcher (leader "notifications")
   LISTEN kubeify_notify_events, sweep every notifications.dispatch_interval
   per event, one transaction: rules + personal settings + authorization
     → notification_deliveries (unique per event and target)
     → job notify.deliver per pending delivery; event marked dispatched
 workers: notify.deliver
   rate limit per channel → format per channel → send (SSRF-guarded)
   → delivery log (sent / retry with backoff / failed) → channel counters
```

### Event model

`notify::event::Event` (schema version 1): `kind` from the catalogue
(`CATALOGUE`, served at `GET /notifications/catalog`), `severity`
(info < warning < error < critical), scope (`org_id`, `project_id`,
`environment_id`, `resource_id`, `server_id`, or `subject_user_id` for
security events), `actor`, a one-line `title`, `detail`, a dashboard
`link` (a path; channels turn it into the public URL + path: the panel
domain once one is set, else `server.public_base_url`),
`metadata` (passed through the audit redaction, so secret-looking keys
never leave) and an optional `coalesce_key`. Sources build events with
the typed constructors in `notify::sources` and call `notify::emit` inside
the transaction that records the change and its audit entry:

| Kind | Source |
|---|---|
| `deploy.started` | `deploy::ops::insert_and_enqueue` (deploy, redeploy, rollback) |
| `deploy.succeeded`, `deploy.failed` | `deploy::job::finish` (failures of any operation) |
| `approval.requested` | `deploy::controls::requests::create` |
| `backup.succeeded`, `.partial`, `.failed`, `.missed`, `.restore_test_failed`; `restore.succeeded`, `.failed` | `backup::events::record`, `backup::restore` |
| `certificate.expiring` | `certs::alerts` (each threshold once) |
| `server.offline` | agents leader sweep: a server offline for longer than the heartbeat grace, once per outage (`host_alerts` row `server.offline`, cleared when it is back) |
| `disk.low`, `update.available`, `update.succeeded`, `update.failed` | `hostmaint::events::record` |
| `kubeify.update_available` | `selfupdate::discovery::announce` |
| `security.new_sign_in`, `.factor_added`, `.two_factor_disabled`, `.token_created`, `.brute_force` | the sign-in and account flows, next to their direct security mail |
| `notification.channel_disabled` | the delivery job, when it turns a channel off |

Because the outbox row commits with the change, an event is never lost
(a crash before commit loses the change too) and never invented (a
rollback removes it). The dispatcher locks the event row, plans and
marks it in one transaction, and deliveries are unique per (event,
target), so a crash mid-dispatch can't duplicate a message; a send that
succeeded just before a crash can repeat (at-least-once), which is why
webhooks carry a stable `X-Kubeify-Delivery`.

### Routing and authorization

- **Org channels** are routed by rules: one per channel at the org level
  (the default, also used for events outside projects) and optionally one
  per channel and project, which **replaces** the default for that
  project's events (`events: []` mutes). A rule selects kinds, groups
  (`deploy.*`) or `*` and a minimum severity; disabled channels get
  nothing. Instance-wide events (servers, host updates, Kubeify releases,
  instance certificates) use every org's defaults; security events the
  defaults of the orgs the account belongs to.
- **Personal email** goes to people who chose the kind (default:
  `approval.requested` and `notification.channel_disabled`), did not mute
  the project, and are **allowed to read** the event's scope, decided with
  the same `authorize` the API uses: `resource:read` on the resource
  (`project:read` without one), approvers by `approvals::eligible` (not
  the requester), `org:read` for certificates, pool readers for servers,
  `instance:update` for Kubeify releases, `notification:manage` for
  channels turned off. Security alerts about one's own account are mailed
  by the sign-in flows themselves (always on), never as personal
  deliveries. Candidates are narrowed in SQL before the per-person check:
  an org event loads that org's members; an instance-wide one only
  instance admins (`org:read` on instance certificates, `instance:update`)
  or instance admins plus members with an org-level grant (server pool
  events), so it never loads every account's grants.

### Delivery

- `notify.deliver` (10 attempts): transient failures (network, timeouts,
  408/429/5xx) retry after `notifications.retry_base × 2^(attempt−1)`
  (capped at an hour) or the receiver's `Retry-After`; anything else fails
  at once. With the default 15 s base the retries span about **two
  hours** (15 s, 30 s, … 32 min, 1 h); a receiver that stays down longer
  gets the delivery marked `failed`. Each attempt is recorded on the
  delivery (status, attempts, last error — never credentials).
- **Rate limit**: a channel sends at most `rate_limit_per_minute`
  messages per minute. Before sending, a delivery reserves a slot
  (`reserved_at`) under a per-channel transaction lock that counts the
  slots reserved in the last minute, so concurrent workers and instances
  never exceed the limit together; the rest wait 20 s and try again
  (a delivery on its last attempt is sent anyway rather than lost, and
  still counts). A delivery whose job died on an unexpected error is
  marked failed after a day, so the log never shows "sending" forever.
- **Personal email limits**: one person gets at most
  `notifications.email_per_minute` (6) notification emails a minute;
  over it, emails are held back (`suppressed`, listed in their own
  delivery log) and the next email they get says how many were. The
  whole instance sends at most `notifications.email_global_per_minute`
  (120) a minute (protecting the mail provider's limits); over it,
  emails wait and retry, and are held back the same way on their last
  attempt. Both are counted under one lock like the channel limit.
- **Coalescing**: events with a `coalesce_key` (`server.offline:<id>`,
  `disk.low:<id>`, `certificate.expiring:<id>`) that reach a target again
  within `notifications.coalesce_window` (15 min) are recorded as
  `suppressed`; the next message to that target says how many similar
  ones were not delivered since its last message (held back, or failed:
  a failed message does not reset the count).
- **Failing channels**: 5 failed deliveries in a row turn the channel off
  (`disabled_reason`), audited as `notification_channel.disabled`, and
  emit `notification.channel_disabled` (other channels, and the org's
  notification managers by email). Each failed delivery has used up its
  retries first, so a receiver down for more than about two hours while
  events keep coming is turned off. While a channel is off, rules send
  it nothing (deliveries already queued are recorded as `skipped`).
  Turning it back on resets the
  failure count; failed and skipped deliveries are **not** sent again
  (the delivery log lists them; re-sending is not built).
- Retention: events and their deliveries are pruned after
  `notifications.retention` (30 days).

### Channels

| Kind | Sends | Credentials (encrypted, write-only) | Shown |
|---|---|---|---|
| `email` | through the instance mail provider | — | address |
| `slack` | incoming webhook, `mrkdwn` text (`&<>` escaped, link `<url\|Open in Kubeify>`) | webhook URL | host |
| `discord` | webhook, Markdown escaped, `allowed_mentions: {parse: []}` | webhook URL | host |
| `telegram` | Bot API `sendMessage`, MarkdownV2 escaped | bot token | chat ID |
| `webhook` | JSON payload signed with HMAC-SHA256 (`docs/api.md`) | URL, signing secret | host |

Credentials are one JSON blob encrypted with the org's data key and
bound to the channel ID (`notify.channel`). Formatting is in
`notify::format`; the HTTP client, URL checks and SSRF guard in
`notify::net` (`docs/security.md`).

## High availability and leader election

- Any number of `kubeify-server` instances can run against one Postgres;
  all serve API traffic and run job workers (`FOR UPDATE SKIP LOCKED` keeps
  them from double-processing).
- Singleton work (`maintenance`; `agents` — stale sessions, command
  expiry, certificate expiry events, intermediate CA renewal, health
  retention; and the schedulers, reconcilers and dispatchers of later
  phases: `scheduler`, `routing`, `certs`, `clusters`, `backups`,
  `self-backup`, `host_maintenance`, `self-update`, `notifications`) runs
  under a named leader role: a session-level
  advisory lock on a dedicated connection, so a crashed leader loses the role
  as soon as Postgres drops its session. All roles of one instance share
  that connection (the *leader session*, `kubeify_db::leader`): each role
  is still its own lock, so instances may split the roles between them, and
  one role steps down (`pg_advisory_unlock`) without the others. A tick
  is one statement: while a role is unheld, one campaign for all unheld
  roles (`pg_try_advisory_lock` per role plus the term bump of each role
  won) that doubles as the liveness check, otherwise a ping. A campaign
  Postgres rejects (its `statement_timeout`, ¾ of `op_timeout`, or any
  other server error) costs only the roles campaigned for: the locks it
  took are released (their term bumps rolled back) and held roles stay.
  If the session itself fails (ping, I/O error, client-side timeout), every
  role it held is lost at once (each `Leadership` token cancelled) and
  re-campaigned on a new session. The session sets `idle_session_timeout`
  (and TCP keepalives / `tcp_user_timeout`), so even a vanished host's
  session ends within `3 × max(check_interval, retry_interval) +
  op_timeout` (20 s by default) and a follower takes over at its next
  retry. Each acquisition bumps a fencing
  term in `leader_terms`. Singleton tasks must be idempotent because a
  partitioned leader notices loss only at its next connection check.
- Multi-instance HA requires an external HA Postgres (D10); the bundled
  Postgres is single-node and protected by self-backups.
- Agents may be connected to any instance; commands are routed to the
  holder (above). All instances share the CA (it lives in Postgres,
  encrypted with the shared master key), so a second instance needs the
  same `secrets.master_key_file`, or the same Vault Transit settings (the
  wrapped key is in the database). Adding an instance is described in
  `docs/install.md` ("A second control-plane instance").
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
- Public ports are only Traefik's: 443 and the bootstrap port (8443 by
  default; the dashboard with the installer's **self-signed** certificate,
  see the D8 notes) carrying, by SNI passthrough, the narrow join endpoint
  (join tokens; enrolled agents may also look up the control endpoints
  there with their node certificate, D7), the mTLS relay (WireGuard mesh)
  and — only until the control-plane host's mesh is up — the mTLS control
  endpoint (a documented bootstrap fallback, D7 note); plus the WireGuard
  UDP port (51820 by default, `--mesh-port`; firewall-restricted to known
  peers, D7). Since Phase 5 every server's `kubeify-edge` also serves 80 and
  443 for routed domains (on a control-plane host 80 only: 443 stays with the
  installer's Traefik, which passes app names through), and the raw ports
  users publish.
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

## What is not built

Deliberate limits and open items are tracked in one place each:
[`security.md` § Known residual risks](security.md#known-residual-risks)
(security-relevant limits), [`decisions.md` § Current deviations](decisions.md#current-deviations)
(where the build differs from the spec) and
[`spec-coverage.md`](spec-coverage.md) (every spec item's status; its
[resolved gaps](spec-coverage.md#resolved-gaps-for-the-record) record the
three that were closed or decided late).
