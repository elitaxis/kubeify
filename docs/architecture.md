# Architecture

Kubeify is a control plane (`kubeify-server`) backed by Postgres, a
dashboard (`kubeify-web`), an agent on every managed server
(`kubeify-agent`) and a CLI (`kubeify`). This page describes how they fit
together. `docs/spec.md` is the product spec and `docs/decisions.md` (which
wins where the two differ) records the agreed decisions, referenced here as
D1–D14. Items are marked **Phase 0** (built) or **later** (planned);
Phase 1 and Phase 2 parts are called out where they appear.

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
               │ Docker / k3s   │ on every managed server (Phase 2: facts,
               └────────────────┘ metrics, command framework)
```

| Component | Runs as | Role |
|---|---|---|
| `kubeify-server` | container (D5, D9) | REST + WebSocket API, job queue workers, leader-elected singletons; later auth/RBAC, scheduler, reconcilers, agent gRPC |
| `kubeify-web` | container (D13) | Next.js dashboard; pure frontend, calls `/api/v1` on the same origin, no business logic |
| PostgreSQL 16+ | container (D10) or external | all persistent state, job queue, leader locks, event notifications |
| Traefik | container | public entry: dashboard/API routing, bootstrap port, join endpoint, app ingress (later) |
| `kubeify-agent` | systemd, host (D5) | **Phase 2**: enrolls with a join token, keeps one outbound mTLS gRPC stream, reports host facts and metrics, executes typed commands; later host/Docker/k3s work |
| `kubeify` CLI | host binary | install, preflight, admin recovery, scripting against the public API |

## Workspace crates

| Crate | Contents | I/O? |
|---|---|---|
| `crates/core` | typed UUIDv7 IDs, `ErrorCode` taxonomy (stable codes, HTTP status, titles), `Validator` and field validators, **`authz`** (permission catalogue, built-in/custom roles, scopes, `Actor`, the central `authorize` policy, `authorize_pool_read`), `secret` (non-printing secret types), `registration` (sign-up policy), `join_token` (the `kbj1_` format shared by server, CLI and agent), `node` (node identity URIs, TLS server names, server labels), **`deploy`** (Phase 3: resource spec and validation, variable references and resolution, `.env`, deployment state machine, runtime policies, port allocation, placement, Docker object naming) | none |
| `crates/db` | pool from explicit config, embedded migrations (advisory-locked, expand/contract, see `docs/migrations.md`), durable job queue, `LISTEN/NOTIFY` job events, advisory-lock leader election, test databases; typed queries for `tenancy` (users, orgs, projects, environments, roles, memberships, invites, instance settings), `auth` (sessions, passwords, second factors, providers, identities, API tokens, throttling), `audit`, `keys` (wrapped data keys), `mail`, and **`servers`** (CA certificates, servers, join tokens, control-plane instances, agent commands, health samples, server events) | Postgres |
| `crates/proto` | gRPC definitions for enrollment and the agent control stream (wire-stable, additive changes only) | none |
| `crates/server` | the `kubeify-server` binary and library (below) | everything |
| `crates/agent` | `kubeify-agent` (library + binary): enrollment, identity storage, control loop, command executor, facts, mesh slot; **Phase 3** `docker` (rollouts, edge router, probes, status/stop/remove) | host |
| `crates/cli` | `kubeify` | host, API |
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
| `auth` | authentication: the session/API-token middleware (`auth::session::layer`, the producer of `Identity`), first-admin setup, argon2id passwords, TOTP and recovery codes, passkeys (`webauthn-rs`), OAuth/OIDC providers and linking, lockout and brute-force alerts, `admin reset` (see `docs/security.md`) |
| `actor` | the `Caller` extractor: turns the authenticated `Identity` into an `Actor` with its grants (the authentication hand-off point, below) plus request metadata for auditing |
| `audit` | `Mutation` (a transaction that can only commit together with an audit entry), redacted diffs, secret-read and system audit helpers, and the `enforce` middleware that flags unaudited mutations |
| `secrets` | envelope encryption: master key provider → per-owner data keys → XChaCha20-Poly1305 ciphertexts bound to owner/purpose (see `docs/security.md`) |
| `mail` | `MailProvider` (SMTP via `lettre`, Resend via `reqwest`), templates, the `mail.send` job |
| `tenancy` | first-owner bootstrap and invite acceptance (called by authentication), invite tokens, purges |
| `jobs` | job handlers (`dev.demo`, `mail.send`), wrapped for spans and metrics |
| `events` | one `LISTEN` connection per instance fanned out to WebSocket subscribers |
| `maintenance` | leader-only periodic task (reap expired leases, prune finished jobs, hard-delete soft-deleted projects/environments past their recovery window, purge expired sessions/ceremonies/emailed tokens/lockout counters, purge audit entries past retention) |
| `metrics` | per-instance Prometheus registry, served at `/metrics` |
| `ca` | **Phase 2**: the internal CA: root and intermediate (keys encrypted by the keyring, in Postgres), node certificates from CSRs, per-instance listener certificates |
| `deploy` | **Phase 3**: deployment snapshots, the `deploy.run` / `resource.teardown` jobs, placement and host ports, runtime policy entry point, container status loop, housekeeping |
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
5. Verify the keyring: every stored data key must unwrap with the
   configured master key (or a listed previous one, in which case it is
   re-wrapped with the current key). A wrong or missing key fails start-up
   instead of failing on first use.
6. Start the HTTP server, the job worker, the job event listener and the
   leader election for the `maintenance` role.
7. **Phase 2** (with a master key and `agent.enabled`): load or create the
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
  may run a job.
- **Progress** is persisted on the job row and published with `pg_notify`.
  Each server instance holds one `LISTEN` connection and fans events out to
  WebSocket clients (`GET /api/v1/jobs/{id}/events`). NOTIFY is
  best-effort, so streams start with a snapshot and re-read the row after lag
  and every few seconds.
- **Phase 0 job routes** (`GET /jobs/{id}`, `POST /jobs/{id}/cancel`, the
  event stream, `POST /dev/jobs/demo`) are unauthenticated and therefore only
  mounted with `server.dev_endpoints=true`. Jobs carry no owner yet, so
  they stay dev-only until job rows are scoped to an org/resource.
- **Mail** is queued in the caller's transaction (`mail.send`, retried with
  backoff, 8 attempts); the payload is encrypted with the instance data
  key so single-use links never sit in `jobs` in plaintext.
- **Agents (Phase 2)**: see [Servers and agents](#servers-and-agents-phase-2).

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
  `deleted_at` + `purge_after`; `environments.protected` is the Phase 4
  approval flag), `roles` (5 built-in rows with fixed IDs whose permissions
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
row and notifies the holder. Holders also rescan pending commands every
15 s. If the stream ends before the agent acknowledged a command (any
frame for it), the command goes back to `pending`; an acknowledged one is
marked detached. When an agent reconnects (to any instance), that instance
re-attaches the in-flight commands the agent reports (also requeued ones)
and fails `running` ones the agent no longer has (`agent_lost_command`);
results the agent finished while disconnected arrive from its outbox and
are still recorded. Each instance heartbeats its `control_plane_instances`
row every 5 s; the `agents` leader marks servers offline whose holder
stopped heartbeating or that went silent, fails commands nobody can
deliver (`agent_unavailable`), whose holder died, or whose stream ended
and that the agent did not re-attach within 150 s (`agent_disconnected`),
and times out commands past their deadline. Every command except
explicitly long-running kinds needs a timeout (at most one hour). Removal is broadcast with
`NOTIFY kubeify_servers` so every instance revokes immediately (and
re-reads the removed set every minute).

**Health.** While connected, the holding instance samples metrics every
`agent.metrics_interval` (Docker disk usage every 15 minutes) into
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
  firewall at boot before Docker.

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
`service`, `volume`; `database` and `cron` are reserved kinds) belongs to an
environment and is placed on **exactly one server** (D11): chosen, or picked
automatically among online servers with Docker running and matching labels,
by most free memory after the memory limits already placed there
(`kubeify_core::deploy::placement`). Its `ResourceSpec` (JSON, validated
field by field) holds the source (`image` now; `dockerfile`, `compose`,
`git` are reserved variants rejected with `source_not_supported`),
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
8443–8446, 10250, 51820, …) are never assigned.

**Variables** (`kubeify_core::deploy::vars`): environment variables, shared
groups (org- or project-level, attached to resources in order) and resource
variables layer into each resource's effective set; `${{ NAME }}`,
`${{ environment.NAME }}`, `${{ shared.GROUP.NAME }}` and
`${{ RESOURCE.NAME }}` reference other variables, resolved at deploy time in
the deploying resource's context, with cycle detection naming the chain,
secret taint, and size/depth limits. See `docs/api.md` for the syntax table.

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
mTLS stream. The agent finds everything by label (`kubeify.managed`,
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
   helper on the environment network), command probes inside the replica;
   failures count once per interval after the start period; a replica that
   exits or restarts fails at once. Failure → the new replicas are removed
   and the old ones never stopped serving (`kept_previous`);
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

Limits (documented, for later phases to lift):

- **Internal traffic** switches by DNS: a client that resolved an old
  replica's address before it stopped may see a refused connection during
  that replica's shutdown (clients that re-resolve per connection — most
  HTTP clients — are unaffected; long-lived connections are closed by the
  old replica's graceful shutdown). Kubernetes mode (Phase 6) uses Services.
- The edge router's **entrypoints are static**: publishing a *new* host
  port (or removing the last one) recreates `kubeify-edge`, interrupting the
  server's other published ports for about a second. Rollouts, scaling and
  stop/start never recreate it.
- Published ports are raw TCP/UDP. **Phase 5** adds `web`/`websecure`
  entrypoints (80/443), HTTP routers for domains, middlewares and the
  certificates the control plane issues (D12) to the same container and
  configuration directory; on the control-plane host it must coordinate
  with the installer's Traefik, which already owns 443/8443.
- A host-network workload (policy-gated) is replaced stop-then-start.

### Status and housekeeping

Each instance asks the agents it holds for container status (state,
health, restarts, CPU/memory) every `deploy.status_interval` and stores a
summary per resource (`running`, `degraded`, `failed`, `stopped`). The
maintenance leader queues `resource.teardown` for resources of deleted
projects/environments (stop; remove volumes once the scope is purged) and
for resources past their recovery window (containers, volumes by label,
network when unused), and closes deployments whose job ended without
finishing them. After a successful release, images of releases outside the
resource's rollback window (`keep_images`, default 5) are removed if no
container uses them.

### Extension points

- **Builds** (Dockerfile/Compose/Git): a `Source` variant passes
  validation, the build service fills the `build`/`push` stages
  (`queued → building → pushing → deploying`) and sets `image_digest` on the
  deployment before the job's roll-out step, which then runs unchanged.
- **Operations** (logs, terminal, databases, cron): reuse the `Docker*`
  agent commands, the labels, the environment network and the probe/edge
  helpers; one-off containers follow the hook pattern.
- **Phase 4 runtime policies**: replace `deploy::policy::effective` with the
  org → project → environment resolution of stored toggles.
- **UI**: see "Resource screens" in `docs/api.md`.

## High availability and leader election

- Any number of `kubeify-server` instances can run against one Postgres;
  all serve API traffic and run job workers (`FOR UPDATE SKIP LOCKED` keeps
  them from double-processing).
- Singleton work (Phase 0: maintenance; Phase 2: `agents` — stale
  sessions, command expiry, certificate expiry events, intermediate CA
  renewal, health retention; later schedulers, reconcilers) runs under a
  named leader role: a session-level
  advisory lock on a dedicated connection, so a crashed leader loses the role
  as soon as Postgres drops its session. That connection sets
  `idle_session_timeout` (and TCP keepalives / `tcp_user_timeout`), so even
  a vanished host's session ends within `3 × check_interval + op_timeout`
  (20 s by default) and a follower takes over at its next retry. Each acquisition bumps a fencing
  term in `leader_terms`. Singleton tasks must be idempotent because a
  partitioned leader notices loss only at its next connection check.
- Multi-instance HA requires an external HA Postgres (D10); the bundled
  Postgres is single-node and protected by self-backups.
- Agents may be connected to any instance; commands are routed to the
  holder (above). All instances share the CA (it lives in Postgres,
  encrypted with the shared master key), so a second instance needs the
  same `secrets.master_key_file`. Adding an instance is described in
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
  peers, D7).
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
| Server | config, logging, tracing, metrics, problem+json, health/ready/version, OpenAPI, job queue end to end, leader-elected maintenance, graceful shutdown; **Phase 1:** tenancy, RBAC, audit log, secrets encryption, mail | agents, CA, mesh (2); deployments (3+) |
| Auth | **Phase 1:** setup, sessions + CSRF, passwords, TOTP, passkeys, OAuth/OIDC, API tokens, lockout, admin reset; authorization | full security review (10) |
| Agents | gRPC definitions only | **Phase 2:** internal CA, join tokens, enrollment, mTLS stream, command routing across instances, facts/metrics/health, removal and revocation, WireGuard/Tailscale mesh with relay and key rotation, host firewall (2b); deploy commands (3) |
| HA | multiple instances, advisory-lock leaders | rolling self-update with rollback (8) |
