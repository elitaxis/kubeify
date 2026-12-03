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
| `deploy` | **Phase 3**: deployment snapshots, the `deploy.run` / `resource.teardown` jobs, placement and host ports, runtime policy entry point, container status loop, housekeeping; **Phase 4**: `ops::start` (the deploy entry point of every trigger) and `controls` (freeze windows, allowed sources, quotas, deployment requests and approvals) |
| `certs` | **Phase 5**: public TLS certificates (D12): ACME client and orders (HTTP-01 responder, DNS-01 providers Cloudflare/Route 53/RFC 2136 with propagation checks), uploads and PEM validation, the `certs` leader (automatic orders, renewals, expiry alerts, desired sets per Traefik) and the `cert.issue` / `cert.distribute` jobs, status per host name; the routing contract (`set_routed_hosts`) |
| `ops` | **Phase 3 operations**: container log ingest/scrubbing/store/retention and live-tail fan-out, terminal channels (local or relayed across instances) and sessions/recordings, one-click database helpers, the cron scheduler and `cron.run` job (`scheduler` leader role) |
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

Limits (documented, for later phases to lift):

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
summary per resource (`running`, `degraded`, `failed`, `stopped`). The
maintenance leader queues `resource.teardown` for resources of deleted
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

**Build placement** (`kubeify_core::deploy::build::pick_builder`): the
resource's `build.server_id`, else the least busy online server with Docker
labelled `role=builder` other than the app's own server, else — only when
`build.allow_app_server` or the environment's `builds_on_app_servers` is
set — the app's server. Otherwise the deploy fails with `no_build_server`.

**Builder choice: an agent-managed `buildkitd` container**, not `docker
buildx`. The agent only speaks the Docker Engine API (no Docker CLI or
buildx plugin is assumed on hosts), so it runs the pinned BuildKit image
twice: once **per org** as `kubeify-buildkitd-<org>` (the daemon, with
the org's own state volume — layer cache and `RUN --mount=type=cache`
mounts never cross orgs; its unix socket is shared with that org's build
containers through the org's own volume — never a TCP port, because RUN
steps share the daemon's network) and once per build as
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

**Build inputs.** Non-secret build variables become build arguments
(explicit `build_args` win); secret build variables become BuildKit
secrets (`RUN --mount=type=secret,id=NAME`), written to the build
container's tmpfs and never passed as arguments, environment or layers.
`build.platforms` (e.g. `linux/amd64`, `linux/arm64`) builds a
multi-platform image when the build server supports them (QEMU emulation is
optional and installed by the admin: the build fails with
`platform_unsupported` naming what the server can build).

**Registry** (`deploy::registry`). The managed registry (`kubeify-registry`,
CNCF distribution v3, pinned) runs on the control-plane host or a chosen
server, published **only on that server's mesh address** (port 8447,
reserved) with a TLS certificate from the internal CA (90 days, renewed 30
days ahead) and token authentication: the control plane signs ES256 JWTs
with a dedicated key whose self-signed certificate is the registry's only
token root; tokens are minted per push (the build's repositories, the build
timeout + 30 min) and per pull (the image's repository, one hour), and the
CA bundle travels with them so the Engine trusts the registry
(`/etc/docker/certs.d/<address>/ca.crt`, written by the agent). Images are
pushed to `<registry>/<org>/<resource>[-<service>]:<deployment>` and
deployed by digest. An org can use an external registry instead
(`PUT /orgs/{id}/registry`: `host[:port][/namespace]` + credentials,
encrypted). Rollbacks and redeploys reuse the stored digest — no rebuild.

**Garbage collection** (job `registry.gc`, scheduled by the maintenance
leader every `deploy.registry_gc_interval`, or `POST
/instance/registry/gc`): `kubeify_core::deploy::build::gc_select` keeps
every digest run by the current release, a deployment in flight or one of
the last `keep_images` releases of the resource (rollbacks reference by
digest), deletes the other built tags and runs the registry's garbage
collector (`--delete-untagged`). It never starts while a build is in flight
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
`RegistryEnsure`, `RegistryGc`): `BuildImage`, `RegistryEnsure` and
`GitResolve` with credentials are sealed like rollouts; `BuildImage` is the
only long-running kind (timeout up to five hours).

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
  `replica`, `hook` or `job`, buffers at most 50 000 lines while the
  control plane is unreachable (oldest dropped), limits each container to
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
- **Retention** (scheduler leader, every minute): partitions for today and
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
- Backups: `backup_hook(engine)` (pg_dump, mysqldump, mariadb-dump,
  mongodump, RDB) is the Phase 7 interface; nothing runs yet.

### Scheduled jobs

- **Model: per-app entries** (`cron_jobs`, children of an app or service
  resource), not a `cron` resource kind: a job has no image, deploy or
  placement of its own — it runs a command in a one-off container from the
  app's **current release** (pinned image, resolved environment, secret
  files, volumes, environment network) on the app's server, so deploying
  the app updates what its jobs run.
- **Scheduling**: the `scheduler` leader ticks every 5 s, locks due jobs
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

- **GitHub App sources (Phase 4)**: `Repository::Github` is the reserved
  slot in `dockerfile`/`compose` sources (rejected with
  `source_not_supported` today); a Phase 4 resolver produces the same
  `GitSourceSpec` (URL + credentials) the build service already consumes.
- **Backups (Phase 7)**: `kubeify_core::ops::database::backup_hook` names
  the logical dump/restore command per engine (run inside the database
  container, output streamed); Phase 7 adds destinations, schedules and the
  restore flow around it.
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
 builds          git::secrets() ─▶ installation token scoped to the repository (contents: read)
                 ─▶ the existing sealed HTTPS credential helper on the build server
 reporter loop   every 2 s per instance (rows claimed FOR UPDATE SKIP LOCKED):
                 commit statuses, PR comments; every minute: preview TTL, retention
```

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
 `routing` leader (every 15 s): generated + preview domains, preview URLs,
                                sync_server(every server that routes)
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
middleware chain **IP allowlist → rate limit → basic auth → strip prefix →
headers** (denied clients spend no rate budget and cannot guess passwords).
Services `h-<key>-<port>` list the current replicas; without replicas the
list is empty and Traefik answers 503.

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
(`--join-port`), the edge publishes 443 itself.

**Panel domain** (D8). An instance setting; when set, every control-plane
host routes it on 443 (`/api` → `kubeify-server`, the rest → `kubeify-web`,
the bootstrap certificate until the certificate side delivers one) and
redirects it from 80. Disabling the bootstrap port needs the typed panel
domain and a passing check (DNS hint, a valid certificate delivered to every
control-plane Traefik, and `GET https://<panel>/api/v1/ready` from the
control plane with normal certificate verification); it adds a router that
answers 403 for everything on the bootstrap entrypoint except
`/api/v1/ready` (the installer's health check). The port itself stays open
for the agents' join endpoint. Recovery: `kubeify-server admin
open-bootstrap` inside the server container.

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
entrypoint, plain HTTP router to `kubeify-server`). The edge's default
network is Docker's `bridge`, not a workload network, so the host firewall's
workload→mesh drop does not apply to it.

**Firewall.** The agent adds the edge's published host ports (raw ports and
`web`/`websecure` once routed) to the public TCP/UDP set, like Phase 3
published ports; installs already list 80/443.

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
   host (panel domain, and app domains if routing serves them there). The
   call NOTIFYs `kubeify_certs`; the `certs` leader then issues what is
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
the row (`issuing`; a claim older than 30 minutes is taken over), then:
new order → per pending authorization: HTTP-01 stores the token in
Postgres and marks the challenge ready; DNS-01 picks the DNS provider (the
certificate's, else the owner's — then the instance's — provider whose
zones hold `_acme-challenge.<name>`, longest match), adds the TXT record,
waits until every authoritative name server of the zone answers it
(`certs.propagation_timeout`, default 3 min; name servers found through
`certs.dns_resolvers` or `/etc/resolv.conf`), then marks it ready → polls
until ready → **fresh key** (ECDSA P-256 by default; P-384, RSA
2048/3072/4096) and CSR → finalize → chain. Tokens and TXT records are
removed whatever happened. The chain is parsed (leaf first), checked
against the key, the key encrypted, and the row updated in place (stable
ID). Failures are recorded on the row with the CA's message and a next
attempt: 10 min, doubling to a day; at least an hour after `rateLimited`.
"Renew now" / "Retry now" bypass the backoff (at most once a minute).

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
`certs.cloudflare_api_url` and `certs.route53_endpoint` (tests and other
partitions).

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
DNS-01 wildcard through a Cloudflare provider pointed at a mock API that
writes into challtestsrv, distribution, TLS handshakes verified against
Pebble's root, renewal with redistribution, removal on unroute; and RFC
2136 against a real BIND (TSIG-signed add and remove of one value among
several, the propagation check, a wrong key refused, the provider's Test
action).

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

## Phase 0 vs later

| Area | Phase 0 | Later |
|---|---|---|
| Server | config, logging, tracing, metrics, problem+json, health/ready/version, OpenAPI, job queue end to end, leader-elected maintenance, graceful shutdown; **Phase 1:** tenancy, RBAC, audit log, secrets encryption, mail | agents, CA, mesh (2); deployments (3+) |
| Auth | **Phase 1:** setup, sessions + CSRF, passwords, TOTP, passkeys, OAuth/OIDC, API tokens, lockout, admin reset; authorization | full security review (10) |
| Agents | gRPC definitions only | **Phase 2:** internal CA, join tokens, enrollment, mTLS stream, command routing across instances, facts/metrics/health, removal and revocation, WireGuard/Tailscale mesh with relay and key rotation, host firewall (2b); deploy commands (3) |
| HA | multiple instances, advisory-lock leaders | rolling self-update with rollback (8) |
