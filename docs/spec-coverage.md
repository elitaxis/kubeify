# Spec coverage

How the build covers [`spec.md`](spec.md), requirement by requirement.
Status was checked against the code and the tests, not only against the
other docs. Where Kubeify deliberately differs from the spec, the
**Decision** column links the agreed decision in
[`decisions.md`](decisions.md) (`D1`–`D14` are the table rows, `n1`–`n49`
the dated notes); [`decisions.md` § Current deviations](decisions.md#current-deviations)
lists all of them in one table.

- **Done**: built as specified, with tests or a recorded run.
- **Deviation**: built, but differently from the spec's wording, on
  purpose (a decision says how and why).
- **Not done**: not built.

Test locations: Rust integration tests are in `crates/*/tests/` (real
Postgres, Docker, MinIO, SFTP, Pebble and k3s containers through
testcontainers), Playwright suites in `web/tests/e2e/` (every screen,
agentless backend) and `web/tests/core-flows/` (the core flows against a
real runtime, [`testing/core-flows.md`](testing/core-flows.md)), and the runs on a
real disposable server in `deploy/test/remote-*.sh` (results in the
phase checkpoints and in [`testing/load.md`](testing/load.md) /
[`testing/chaos.md`](testing/chaos.md)).

## Summary

Requirement rows in sections "Clean-room rule" to "13. Quality bar":

| | Count |
|---|---|
| Done | 129 |
| Deviation | 42 |
| Not done | 0 |

### Resolved gaps (for the record)

Three requirements were still open when this document was first written;
all three have since been built or decided, so nothing here waits for the
owner. The real-host checks that remain are on the
[owner checklist](owner-checklist.md).

| # | Gap | Size | Where it stands |
|---|---|---|---|
| G1 | **External KMS for the master key** (§5 Configuration, "master key from a file, env var, or external KMS") | Large | **Done** (2026-12-04). HashiCorp Vault / OpenBao Transit wraps the master key (`secrets.master_key_provider = vault_transit`, `crates/server/src/kms/`; `kubeify install --master-key-provider vault-transit`): every instance unwraps it at start-up and fails closed; `kubeify-server admin master-key migrate --to kms\|file`, `rewrap`, `forget-kms`, audited. Tested against a real OpenBao dev server (`crates/server/tests/master_key_kms.rs`). Decision [n44](decisions.md#n44): Transit first, AWS/GCP KMS later; disaster recovery still uses the recovery key, not Vault. |
| G2 | **Playwright for the core flows against a real runtime** (§13: setup, connect GitHub, deploy, rollback, backup/restore) | Medium | **Done** (2026-12-04). The `core-flows` Playwright project drives setup, a server joining with the UI's join command, the GitHub manifest flow + installation + a push from the GitHub mock that deploys, an image deploy reached through the edge, a rollback and a Postgres backup to MinIO restored from the UI, against kubeify-server with a real agent on the local Docker Engine (CI job `web-core-flows`; [testing/core-flows.md](testing/core-flows.md)). Boundaries in [n43](decisions.md#n43): building from Git stays in `github_e2e.rs`. |
| G3 | **Installer tested on fresh VMs, both architectures, Ubuntu/Debian/Rocky/Alma** (§14 Phase 1) | Medium | Deviation, decided ([n42](decisions.md#n42)). CI runs the preflight, dry run and Docker install in systemd containers of Ubuntu 22.04/24.04, Debian 12/13, Rocky 9/10 and Alma 9/10 on x86_64 and aarch64 runners (`installer-distros` job, `deploy/test/distros.sh`); full installs ran on one real Debian 13 x86_64 server. Real Rocky/Alma and aarch64 hosts are on the [owner checklist](owner-checklist.md). |

Also never exercised here, by rule rather than by gap: publishing a
release (tags, ghcr.io, GitHub Releases), a real GitHub App, real Let's
Encrypt production certificates, multi-host k3s and HA Postgres failover.
They are on the [owner checklist](owner-checklist.md).

## Clean-room rule

| Requirement | Status | Where | Decision |
|---|---|---|---|
| No Coolify code, schemas, layouts, naming or UI; never open its repository | Done | process rule for every phase | D14 |

## 1. Architecture

### Components

| Requirement | Status | Where | Decision |
|---|---|---|---|
| `kubeify-server` (Rust): REST + WebSocket API, auth, RBAC, scheduler, job runner, reconciler | Done | `crates/server` | — |
| `kubeify-agent` (Rust) on every managed server, talks to Docker, the host and k3s, runs jobs from the control plane | Deviation | `crates/agent`; a static binary under systemd as root, not a container | D5 |
| `kubeify-web` (Next.js App Router + UI SDK), no business logic, no DB access | Deviation: TanStack Start instead of Next.js | `web/`; calls `/api/v1` with the session cookie only | D13, [n93](decisions.md#n93) |
| `kubeify` CLI: install, preflight, admin recovery, scripting | Done | `crates/cli` | — |
| PostgreSQL 16+ for all state | Done | `crates/db`, bundled `postgres:16` or external | D10 |

### Rust stack

| Requirement | Status | Where | Decision |
|---|---|---|---|
| axum, tokio, tower (rate limiting, timeouts, tracing layers) | Done | `crates/server/src/http` | — |
| sqlx with compile-time checked queries and versioned migrations | Done | `crates/db`, `.sqlx/`, `crates/db/migrations`; CI `sqlx` job checks `.sqlx/` | — |
| bollard for Docker | Done | `crates/agent/src/docker`, `crates/cli/src/docker.rs` | — |
| kube-rs + k8s-openapi, server-side apply, controller/reconciler | Done | `crates/server/src/k8s`, `crates/server/src/clusters` | — |
| tonic gRPC over mTLS with rustls | Done | `crates/proto`, `crates/server/src/agents`, `crates/agent/src/control.rs` | — |
| openidconnect, oauth2, argon2, webauthn-rs | Done | `crates/server/src/auth` | — |
| lettre (SMTP), thin HTTP client for Resend | Done | `crates/server/src/mail` | — |
| tracing, tracing-opentelemetry, Prometheus endpoint | Done | `crates/server/src/telemetry.rs`, `metrics.rs` (`/metrics`) | — |
| Postgres job queue: `SKIP LOCKED`, retries, backoff, idempotency keys, cancellation | Done | `crates/db/src/queue.rs`; `crates/db/tests/queue.rs`, `queue_fairness.rs` | — |
| Workspace `server`, `agent`, `cli`, `core`, `proto`, `db` | Done | plus `crates/backup` and `crates/release` (shared by agent, server and CLI) | — |

### Multi-server and high availability

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Several `kubeify-server` instances on one Postgres; advisory-lock leader election for singletons; any instance serves the API | Deviation | `crates/db/src/leader.rs`, `crates/db/tests/leader.rs`, chaos test "kill a control-plane instance"; HA needs an external HA Postgres, the bundled one is single-node; a second instance is added by hand | D10, [n32](decisions.md#n32) |
| Agents connect outbound over the private network; the control plane never dials into a server | Deviation | `crates/agent/src/control.rs`; until the control-plane host's mesh is up the control endpoint is also on the public join port | D7, [n4](decisions.md#n4) |
| Internal CA, node identities, mTLS between control plane and agents and between agents, automatic rotation | Done | `crates/server/src/ca.rs`, `agents/`; `crates/server/tests/agents.rs`, `mesh.rs`; `remote-mesh.sh` | — |
| Single-use, short-lived join token; one command enrolls (CSR, certificate, mesh peering) | Done | `crates/core/src/join_token.rs`, `crates/cli/src/commands/join.rs`; `agents.rs`, `remote.sh` | D7 |

### Private networking

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Pluggable `MeshProvider` | Done | `crates/server/src/agents/mesh`, `crates/agent/src/mesh` | — |
| Built-in WireGuard: keys, overlay IPs from a configurable CIDR, peer configs, relay fallback for NAT, key rotation | Deviation | relay pairs must share a control-plane instance; `mesh.rs` tests, `remote-mesh.sh` | [n3](decisions.md#n3) |
| Tailscale / Headscale with an auth key or Headscale URL | Done | `crates/agent/src/mesh/tailscale.rs`; unit tests; the whole `tailscale0` is trusted by the host firewall (`docs/security.md`, residual risks) | — |
| API, gRPC, Postgres, Docker socket and kube API only on the mesh or localhost | Deviation | config refuses public binds (`server.allow_public_bind`); WireGuard UDP and the join endpoint are public, the control endpoint too until the mesh is up | D7, [n4](decisions.md#n4) |
| Only Traefik's 80/443 and user-published ports are public | Deviation | plus the bootstrap port (8443) and WireGuard UDP | D7, D8 |
| Installer configures the host firewall (nftables/ufw) and shows the rule set | Done | `crates/agent/src/firewall` (nftables, ufw, firewalld); `kubeify install` prints the rules and asks; nftables tested on Debian 13, ufw/firewalld unit-tested only (owner checklist) | [n21](decisions.md#n21) |

### Updates for Kubeify itself

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Signed release manifests; agents and servers verify before applying | Deviation | minisign manifests verified by server, agent and CLI (`crates/release`); images are bound by digest in the signed manifest, cosign is not checked by the updater | D6, [n32](decisions.md#n32) |
| Rolling self-update: control-plane instances one at a time, expand/contract migrations, then agents in batches | Deviation | `crates/server/src/selfupdate`; `self_update.rs`, `crates/db/tests/expand_contract.rs`, `remote-selfupdate.sh`; a single host has a short API gap during the swap; `kubeify update` uses a lease row | [n32](decisions.md#n32), [n39](decisions.md#n39) |
| Automatic rollback when health checks fail | Done | control plane and agent watchdogs; `remote-selfupdate.sh` release C | [n32](decisions.md#n32) |
| Channel stable / beta; optional auto-update window | Done | Settings → Updates; `web/tests/e2e/phase-8-selfupdate` | [n32](decisions.md#n32) |

## 2. Installation and first run

### Install

| Requirement | Status | Where | Decision |
|---|---|---|---|
| One command on a fresh server (`curl … \| sh`), placeholder domain, also served from GitHub Releases | Done | `deploy/install/install.sh`; `get.kubeify.dev` is a placeholder | D1 |
| POSIX `sh`, under ~200 lines, logic in the Rust CLI | Done | CI `shellcheck -s sh` and line-count check | — |
| Detects OS/arch, downloads the CLI, verifies SHA-256 and cosign, installs to `/usr/local/bin`, runs `kubeify install` | Deviation | SHA-256 always; cosign only when `cosign` is installed; the CLI then verifies the minisign manifest | D6 |
| Interactive preflight; passes flags (`--yes --mode --mesh --domain`) | Done | `crates/cli/src/preflight`; `cli.rs` tests `spec_flags_pass_through` | — |
| Idempotent: re-run offers repair/upgrade, never wipes | Done | `crates/cli/src/commands/install.rs` (`is_up_to_date`, repair, upgrade); `deploy/ci/install-e2e.sh` | — |
| Fails loudly with the failed step; full log at `/var/log/kubeify/install.log` | Done | `crates/cli/src/logging.rs`, step names in `install.rs` | — |
| `--uninstall` removes Kubeify, asks before workloads, volumes, Docker | Done | `install.sh --uninstall` → `kubeify uninstall [--purge]`; `crates/cli/tests/workload_purge.rs` | [n8](decisions.md#n8) |
| One-line join with the token filled in, copied from the dashboard | Done | Servers → Add server; `kubeify join` | — |

### Distribution via ghcr.io

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Images `kubeify-server`, `kubeify-agent`, `kubeify-web`, multi-arch | Deviation | one server image (API and dashboard) for amd64/arm64; no agent or web image | D5, [n57](decisions.md#n57) |
| Minimal images, non-root, cosign keyless, SBOM and provenance | Done | `deploy/docker/*.Dockerfile` (distroless, nonroot); `release.yml` `publish-images` | D6 |
| Immutable semver tags plus moving `stable`/`beta`; always deploy by digest | Done | `release.yml` (channel tags move only for the channel head); installer and updater pull by digest | — |
| CLI binary on GitHub Releases with checksums and signatures | Done | `release.yml` `release` job | D6 |
| CI builds, tests, signs and publishes on every tagged release; updater reads the manifest | Done | `.github/workflows/release.yml`: its `ci-passed` job needs a successful `ci.yml` run of the tagged commit (push, dispatch or schedule; waited for while running) before anything is built, signed or published (added 2026-12-04, [n47](decisions.md#n47)); neither workflow has run against the real repository yet (owner checklist) | [n47](decisions.md#n47) |
| `--registry` / mirror option | Done | `kubeify install --registry`, `KUBEIFY_DOWNLOAD_URL`, `docs/install.md` "Mirrors and air-gapped installs" | — |

### Preflight

| Requirement | Status | Where | Decision |
|---|---|---|---|
| OS, arch, kernel, cgroups v2, RAM/disk, time sync | Done | `crates/cli/src/preflight/facts.rs` | — |
| Docker Engine and containerd | Done | same | — |
| WireGuard module or Tailscale | Done | same | — |
| Ports 80/443 free, firewall tool | Done | same | — |
| k3s present or a reachable kubeconfig | Deviation | `--kubeconfig` is checked by the preflight; the import itself happens after setup | [n24](decisions.md#n24) |
| Bundled or external Postgres | Done | `--database-url[-file]` | D10 |
| Explain, ask before installing, print manual steps, `--yes`, `--dry-run` | Done | `crates/cli/src/prereq.rs`; CI `installer-distros` (dry run and Docker install) | — |

### First admin

| Requirement | Status | Where | Decision |
|---|---|---|---|
| CLI prints the dashboard URL and a one-time setup token | Deviation | dashboard on the bootstrap port with a self-signed certificate; the CLI prints its fingerprint | D8, [n2](decisions.md#n2) |
| Setup screen needs the token, creates the owner, prompts for passkey or TOTP | Done | `crates/server/src/auth/setup.rs`; `web/tests/e2e/first-run.setup.ts` | — |
| Setup route permanently disabled once an owner exists | Done | `auth.rs` tests | — |
| Registration off by default; admins enable it, restrict to domains, or invite-only | Deviation | open sign-up also requires a mail provider (verification) | [n37](decisions.md#n37) |
| `kubeify admin reset` | Done | `crates/cli/src/commands/admin.rs`; `docs/security.md` "Account recovery" | — |

## 3. Identity, auth, and mail

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Email + password (argon2id), optional mandatory 2FA | Done | `auth/password.rs`, instance setting `require_2fa`; `auth.rs` | — |
| Passkeys and TOTP | Done | `auth/passkey.rs`, `auth/totp.rs`; first-run e2e | — |
| GitHub, Google, GitLab, Microsoft, Discord (client ID/secret in the UI) | Done | `auth/oauth.rs`; Settings → Sign-in providers | — |
| Generic OIDC: discovery, scopes, claim mapping, group-to-role mapping | Done | `auth/oauth.rs` (`GroupRoleMapping`) | — |
| Account linking; no takeover (verified email or an existing session) | Done | `auth/oauth.rs`; `auth.rs` tests | — |
| Server-side sessions, HttpOnly/Secure/SameSite, CSRF, session list with remote revoke | Done | `auth/session.rs`, `auth/cookies.rs`; Account → Security | — |
| API tokens: scoped, expiring, hashed, shown once | Done | `auth/tokens.rs` | — |
| `MailProvider` with SMTP and Resend, test send | Done | `crates/server/src/mail`, `POST /instance/mail/test`; `mail_and_secrets.rs` | — |
| Mail for invites, verification, reset, deploy/backup notifications, security alerts | Deviation | the account's own security mail is sent directly; deploy/backup mail goes through notification channels and personal email settings | [n33](decisions.md#n33) |

## 4. Permissions

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Organization > Project > Environment > Resource | Deviation | plus an install-wide instance admin level (providers, mail, registration, updates, server pool) | D4 |
| Owner, Admin, Maintainer, Deployer, Viewer at org/project/environment scope, inheriting | Done | `crates/core/src/authz/role.rs` | D4 |
| Custom roles from fixed permission strings | Done | `crates/core/src/authz/permission.rs` | — |
| One central server-side policy function; the UI only hides what the API rejects | Done | `kubeify_core::authz::authorize`; `crates/core/src/authz/tests.rs` (every permission), `isolation.rs`, `hardening.rs` | — |
| Protected environments: N approvals of a role, not by the requester | Deviation | rules for which triggers need approval, approver roles, expiry | [n10](decisions.md#n10), [n20](decisions.md#n20) |
| Freeze windows per environment | Done | `deploy/controls`; `deploy_controls.rs`, phase-4 e2e | [n10](decisions.md#n10) |
| Allowed sources (repos/branches, registries) | Done | same | [n10](decisions.md#n10), [n21](decisions.md#n21) |
| Runtime policies (privileged, host network, host paths, Docker socket, root, unpinned digest), violated rule in the error | Deviation | `block_root_user` needs an explicit non-root `user`; host-escape rules can be relaxed only on targets dedicated to the org | [n10](decisions.md#n10), [n38](decisions.md#n38) |
| Resource quotas (CPU, memory, storage, app count) | Done | `deploy/controls`; `deploy_guards.rs` | [n10](decisions.md#n10) |
| Terminal access is its own permission, every session audited, optional full recording | Done | `terminal:open`, `ops/channels.rs`, operations setting `terminal_recording` | — |
| Audit log: append-only, mutations and secret reads, actor/IP/target/diff (redacted), filter, export, retention | Done | `crates/server/src/audit.rs`, `api/audit.rs` (NDJSON/CSV export), `audit_retention_days` | — |

## 5. Applications and deployments

### Sources

| Requirement | Status | Where | Decision |
|---|---|---|---|
| GitHub App via the manifest flow, credentials encrypted, several installations/orgs | Deviation | apps belong to an org | [n9](decisions.md#n9) |
| Push webhooks auto-deploy per branch | Done | `crates/server/src/github`; `github.rs`, `github_e2e.rs` | [n20](decisions.md#n20) |
| PR preview deployments with a URL comment, torn down on close/merge | Done | `github/preview.rs`; `github_e2e.rs` | [n9](decisions.md#n9), [n22](decisions.md#n22) |
| Commit status checks | Done | `github` | [n21](decisions.md#n21) |
| Dockerfile (path, build args, target) | Done | `crates/core/src/deploy/spec.rs`; `builds.rs` | — |
| Docker Compose with per-service domains and env | Deviation | domains are set in the Domains model per service; compose is not supported in Kubernetes mode | [n17](decisions.md#n17), [n23](decisions.md#n23) |
| Prebuilt image from any registry, credentials encrypted | Done | `deploy.rs` | [n8](decisions.md#n8) |
| Generic Git URL with deploy key | Done | `builds.rs`, phase-3 e2e | — |

### Builds

| Requirement | Status | Where | Decision |
|---|---|---|---|
| BuildKit with layer caching, build secrets, multi-arch | Deviation | one BuildKit daemon per org per build server | [n5](decisions.md#n5) |
| Build server or `builder` label, never a production node unless allowed | Deviation | builds run on a dedicated build server (`servers.purpose`) when one is online, else on the app's own server; an environment can require a build server; `build.server_id` | [n54](decisions.md#n54) |
| Managed private registry on the mesh, or an external one | Deviation | managed registry token realm is plain HTTP on the (encrypted) mesh; imported clusters need an external registry | [n29](decisions.md#n29), [n34](decisions.md#n34) |
| Live build logs over WebSocket | Done | build output is part of the deployment's log: live at `GET /deployments/{id}/events` (WebSocket, `api/deployments.rs`), stored at `GET /deployments/{id}/logs` | — |

### Deploys

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Zero-downtime rolling deploys gated by HTTP/TCP/command health checks | Deviation | Docker mode keeps each app on one server; raw published-port changes still restart the edge for about a second; databases and host-network apps are stop-first; every other replacement (deploy, redeploy, rollback, restart, scale, compose services, image updates) is health-gated, `rolling.rs` | D11, [n14](decisions.md#n14), [n67](decisions.md#n67) |
| Automatic image updates (opt-in): new digests of a watched tag roll out through the deploy pipeline | Done | `deploy/image_updates.rs`, `api/image_updates.rs`; `rolling.rs`, phase-3 e2e | [n68](decisions.md#n68) |
| One-click rollback, last N images kept | Done | `api/deployments.rs`; `deploy.rs`, phase-3 e2e | — |
| History with commit, author, duration, config diff | Done | Deployments tab | — |
| Manual deploy, redeploy, restart, stop, scale | Done | `deploy/ops` | — |
| Pre/post-deploy commands, failure aborts the rollout | Done | `spec.rs` hooks; `deploy.rs` | — |

### Configuration

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Variables per environment, shared groups, references, build/runtime flags, masking, `.env` import/export, history | Deviation | groups resolve only when attached; cross-resource references need access | [n7](decisions.md#n7), [n12](decisions.md#n12) |
| Envelope encryption, per-org data keys under a master key | Done | `crates/server/src/secrets.rs`; `mail_and_secrets.rs` | [n25](decisions.md#n25) |
| Master key from file, env var, **or external KMS** | Done | `secrets.rs`, `kms/` (Vault/OpenBao Transit); `master_key_kms.rs` | [n44](decisions.md#n44) |
| Secrets never in logs or responses without `env:read_secret` | Deviation | secrets under 4 bytes are not masked in logs (warned at write) | [n11](decisions.md#n11) |
| Volumes, file mounts, limits, restart policy, replicas, health checks, labels | Done | `spec.rs` | — |

### Operations

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Web terminal into containers/pods (xterm.js, WebSocket, PTY); host shell gated by its own permission | Done | `api/terminal.rs`, `ops/channels.rs`; agent switch `allow_host_shell` | [n37](decisions.md#n37) |
| Live and historical logs with search and filters | Done | `ops/logs`, Logs tab | — |
| Container/pod list with status, restarts, CPU/memory, start/stop/restart/remove | Done | `api/containers.rs`; `crates/agent/tests/container_usage.rs` | [n21](decisions.md#n21) |
| Volume file browser, read-only unless permitted | Done | `volume:read` / `volume:write`, `crates/agent/src/docker/files.rs` | — |
| One-click Postgres, MySQL/MariaDB, MongoDB, Redis/Valkey, connection strings, public exposure off by default, backups | Done | `ops/databases.rs`; `operations.rs`, phase-3 e2e | [n21](decisions.md#n21) |
| Scheduled jobs per app | Done | `ops/cron`; phase-3 e2e | — |

## 6. Networking, Traefik, TLS, ports

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Traefik owned by Kubeify on each server / as cluster ingress | Deviation | per-server `kubeify-edge`; on control-plane hosts 443 stays with the installer's Traefik | [n13](decisions.md#n13), [n24](decisions.md#n24) |
| Multiple domains, www/HTTPS redirects, path routing, headers, basic auth, IP allowlists, rate limits | Done | `crates/core/src/routing`; `routing.rs`, `routing_review.rs`, `traefik_templates.rs`, phase-5 e2e | [n22](decisions.md#n22) |
| Reusable middlewares on domains (forward auth, basic auth, allowlists, headers, rate limits, redirects), HTTPS backends (beyond the spec) | Done (typed only; forward-auth endpoints are public `https://` URLs; skip-verify is Docker-mode only) | `routing::middleware`, `api/middlewares.rs`, k8s `render.rs`; `routing_middlewares.rs`, `route_from_any_server.rs`, `render_tests.rs` | [n61](decisions.md#n61), [n62](decisions.md#n62) |
| A domain works whichever server DNS points at (beyond the spec) | Done (needs the mesh and agents of this release; Docker mode only) | `routing::forward`, `routing::forwarding`, edge mesh entrypoints; `route_from_any_server.rs` (two real edges), `routing_middlewares.rs` | [n60](decisions.md#n60) |
| Hide the servers behind Cloudflare: visitor addresses through Cloudflare, Cloudflare-only firewall on 80/443, origin exposure report (beyond the spec) | Done for Docker mode (Cloudflare's ranges from the daily `/ips` fetch, n76, else the built-in list; "behind Cloudflare" follows the managed records, n78, with the instance setting as an override; Kubernetes ingress does not trust Cloudflare yet) | `routing::origin` (core and server), `routing::traefik` (`-cf` routers), edge static args, `firewall::plan` (`OriginOnly`), `api/origin.rs`, `http::rate_limit::client_ip_behind`; `cloudflare_origin.rs` (two real edges), `cloudflare_origin_api.rs`, firewall/edge/render unit tests | [n77](decisions.md#n77) |
| Cloudflare DNS records, origin certificates, per-host SSL Full (strict), Authenticated Origin Pulls (beyond the spec) | Done for Docker mode (records Kubeify did not create are conflicts until taken over; Kubernetes environments' names and sslip.io names are not managed; AOP not checked for wildcard routes and the panel domain) | `cloudflare::{plan,dns,proxied,origin_ca}`, `certs::{select,reconcile,issue}`, `routing::traefik::client_auth_options`, `api/cloudflare_dns.rs`, web Domains tab and Settings → Cloudflare; `cloudflare_dns.rs` (mock Cloudflare), unit tests | [n78](decisions.md#n78) |
| Customer domains: an app's customers bring their own domains through Cloudflare for SaaS, managed by the app with a token limited to it (beyond the spec) | Done for Docker mode (custom origin = the app's own domain; fallback origin record and the origin's proxy kept by n78's managed records, client certificate required with the origin's; enabling Cloudflare for SaaS stays a dashboard step, reported with a link; Full (strict) behaviour unconfirmed without a real zone, so customer names follow the zone's SSL mode) | `cloudflare::saas`, `cloudflare::dns::wanted` (`NameKind::Fallback`), `api/custom_hostnames.rs`, `routing::traefik::route_rule`, `routing::origin::client_auth_names`, `forward::plan`, `TokenScopes::resource`, `web/src/features/resources/customer-domains.tsx`; `cloudflare_saas.rs` (mock Cloudflare), `cloudflare_aop.rs` (customer name through the origin's SNI), traefik/forward/authz/origin unit tests | [n79](decisions.md#n79) |
| A host name nothing is linked to shows a "This site doesn't exist" page (beyond the spec) | Done (Docker mode: every edge and the installer's Traefik; Kubernetes keeps Traefik's 404) | `kubeify_agent::not_found` (responder in the Traefik container's network namespace), `routing::traefik::not_found_routing`; `unknown_host_page.rs` (real edge), `not_found` unit tests (the namespace bind against a real container with `KUBEIFY_TEST_NETNS=1`) | [n65](decisions.md#n65) |
| That page has a trusted HTTPS certificate (beyond the spec) | Done (Docker mode, for names whose DNS points at Kubeify, within limits) | `certs::unlinked`, `kubeify_agent::not_found` (reports, redirect to HTTPS); `certs.rs`, `unknown_host_page.rs` | [n92](decisions.md#n92) |
| Domains and projects only a tailnet reaches (beyond the spec) | Done (Docker mode only) | `kubeify_server::tailscale`, `ServerRouting.tailscale`, `kubeify_agent::mesh::serve`; `tailscale_domains.rs`, `tailscale_ingress.rs` | [n94](decisions.md#n94) |
| Let's Encrypt HTTP-01, DNS-01 for wildcards (Cloudflare, Route 53, others), renewal, expiry alerts, uploads | Deviation | the control plane does ACME (not Traefik); DNS-01 through a Cloudflare connection (one checked token per org or instance, n76), Route 53 or RFC 2136; tested against Pebble | D12, [n18](decisions.md#n18), [n40](decisions.md#n40), [n76](decisions.md#n76) |
| Preview domains from a wildcard or an sslip.io-style fallback | Deviation | sslip.io names off by default | [n15](decisions.md#n15) |
| Port allocation per server, configurable range, conflicts, owners | Done | `crates/core/src/deploy` port allocation, server Workloads view | — |
| TCP/UDP passthrough via entrypoints | Deviation | changing the set of raw ports restarts the edge (~1 s) | [n14](decisions.md#n14) |
| Service discovery by name, isolated between projects/environments | Done | per-environment networks; `isolation.rs` | — |

## 7. Kubernetes

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Generated manifests, server-side apply, YAML view, validated override patch | Deviation | overrides are JSON Patch / Merge Patch on an allow-list | [n23](decisions.md#n23), [n34](decisions.md#n34) |
| Provision k3s (roles, HA embedded etcd for 3+), join/drain/cordon/remove, node-by-node upgrades, or import | Deviation | imported clusters are read-only for node lifecycle; Kubeify installs its own Traefik; two-server control planes refused | [n24](decisions.md#n24), [n38](decisions.md#n38) |
| Namespace per project/environment, default-deny NetworkPolicies, ResourceQuotas, LimitRanges, PSA | Deviation | PSA enforces `baseline`, warns `restricted`; namespace quota at twice the Kubeify quota | [n23](decisions.md#n23), [n38](decisions.md#n38) |
| Services + IngressRoutes, session affinity, MetalLB or ServiceLB | Done | `crates/server/src/k8s/render.rs`; `k8s_workloads.rs`, `k8s_edge.rs` | [n24](decisions.md#n24) |
| HPA (CPU/memory, custom metrics), manual replicas, PDB for 2+ replicas | Done | `crates/core/src/deploy/kubernetes.rs` | [n34](decisions.md#n34) |
| Rolling, blue-green, canary with Traefik weights and automatic rollback (health, error rate) | Deviation | error rate from Traefik's Prometheus counters, pod health when unreadable | [n23](decisions.md#n23), [n34](decisions.md#n34) |
| Deployments, StatefulSets, CronJobs, Jobs for hooks | Done | `k8s/render.rs` | — |
| Node labels, affinity, anti-affinity by default, taints/tolerations, topology spread | Done | same | — |
| StorageClass, PVCs, optional Longhorn | Done | same; `clusters.rs` | — |
| Variables as Secrets/ConfigMaps, restart on change | Done | same | — |
| Liveness/readiness/startup probes | Done | same | — |
| Events, pod status, restarts, node pressure, usage in plain language | Done | `api/kubernetes.rs`, phase-6 e2e | — |
| Tests on a kind/k3d cluster | Done | k3s in Docker (what k3d runs) through testcontainers: `k8s_*.rs`, `clusters.rs`; `remote-clusters.sh` | — |

## 8. Backups and restore

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Databases (pg_dump, mysqldump, mongodump, Redis RDB), volumes/PVCs, Kubeify itself | Deviation | volume archives are crash-consistent; CSI snapshots are restore points, not off-site backups | [n28](decisions.md#n28), [n30](decisions.md#n30) |
| Destinations: S3-compatible, local disk or another server over the mesh, SFTP; several per backup | Deviation | local disk serves resources on that server; mesh store on port 8449 | [n28](decisions.md#n28), [n35](decisions.md#n35) |
| Cron schedules, retention (last N, daily/weekly/monthly), client-side encryption, compression, checksums, automatic restore tests | Done | `crates/backup`, `crates/server/src/backup`; `backups.rs`, `backup_review.rs`, `k8s_backups.rs` | [n28](decisions.md#n28) |
| Restore to the same resource, a new one, or another server/environment; pick a backup; typed name over live data; audited | Deviation | point in time = a backup from the list (no WAL/binlog replay) | [n28](decisions.md#n28), [n39](decisions.md#n39) |
| `kubeify restore --from <destination>` rebuilds a control plane | Deviation | needs the offline recovery key; the new host takes over the old one | [n25](decisions.md#n25), [n26](decisions.md#n26), [n27](decisions.md#n27); `remote-dr.sh` |
| Notifications for success, failure, missed schedules | Done | `backup.*` events; `notifications.rs` | [n28](decisions.md#n28) |

## 9. Host maintenance and dependency updates

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Updates section: OS packages (security flagged), Docker, containerd, k3s, Traefik, WireGuard/Tailscale, agent; current vs latest, changelog link | Deviation | the agent is updated by self-update, not host maintenance | [n31](decisions.md#n31) |
| Update one or all, now or in a maintenance window | Done | `crates/server/src/hostmaint`; `hostmaint.rs`, phase-8 e2e | [n31](decisions.md#n31) |
| Drain/migrate, update, verify, uncordon, roll back or alert; never reboot without confirmation | Deviation | Docker mode: an ordered, verified planned outage; kernel updates only stage the package | [n31](decisions.md#n31), [n39](decisions.md#n39); `remote-hostmaint.sh` (apt) |
| One server at a time across a cluster | Done | per-group concurrency | [n31](decisions.md#n31) |
| Server health: CPU, memory, disk, Docker disk, prune with a preview | Done | server Overview; prune plan | [n31](decisions.md#n31) |
| Security updates of host packages installed automatically (opt-in, instance → cluster → server) | Done | `crates/server/src/hostmaint/auto.rs`; Settings → Security updates, server Updates tab; `hostmaint_auto.rs`, phase-8 `security.spec.ts` | [n70](decisions.md#n70) |
| Deployed images scanned for known vulnerabilities (OS packages and language dependencies), with rebuild/redeploy to pick up fixes | Deviation | Docker mode only; `crates/agent/src/docker/vulnscan.rs` (`crates/agent/tests/vulnscan.rs`, real Trivy), `crates/server/src/vulnscan.rs`; resource Security tab, canvas badge | [n71](decisions.md#n71), [n72](decisions.md#n72), [n75](decisions.md#n75) |

## 10. Guardrails

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Destructive actions show what is affected and need the name typed | Done | dialogs across the dashboard; API `confirm` fields | — |
| Soft delete, 7-day recovery (configurable) for projects, apps, databases | Done | `soft_delete_retention_days`, `maintenance.rs` | — |
| Dry run / diff before config changes that redeploy | Done | deploy dry run; phase-3 e2e | — |
| Validation at the API boundary for every field | Done | `crates/core` validators | — |
| Rate limiting and lockout on auth, brute-force alerts | Done | `auth/throttle.rs`; `auth.rs` | — |
| No plaintext secrets, no secrets in logs, no Docker socket / kube API outside the mesh | Deviation | short secrets are not masked | [n11](decisions.md#n11) |
| Disk-space and certificate-expiry alerts | Done | `disk.low`, `certificate.*` events | — |
| Long operations are idempotent jobs, retryable, cancellable, with progress | Deviation | durable, idempotent, retried jobs with progress (`crates/db/src/queue`); progress is read through `GET /jobs/{id}`, authorized by the object the job belongs to (deployments, backups, restores and restore tests, retention runs, cron runs, certificate orders, self-backups, update runs, cluster operations, registry GC; other kinds are internal); cancellation is per operation (deployments and their requests, backups, restores, cron runs, cluster operations, server and Kubeify update runs), and the generic `POST /jobs/{id}/cancel` and job event stream are development-only | [n47](decisions.md#n47) |

## 11. Notifications and integrations

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Email, Slack, Discord, Telegram, signed webhooks | Done | `crates/server/src/notify`; `notifications.rs`, phase-9 e2e | [n33](decisions.md#n33) |
| All listed events | Done | event catalogue in `docs/api.md` | [n33](decisions.md#n33) |
| Per-user and per-project subscriptions | Done | org/project rules, personal email settings | [n33](decisions.md#n33) |
| OpenAPI generated from Rust, used by dashboard and CLI; API parity | Done | `utoipa-axum`, `openapi/openapi.json` (drift test + CI), `web/src/lib/api/schema.ts`; some settings are API-only | [n31](decisions.md#n31) |

## 12. UI and design

| Requirement | Status | Where | Decision |
|---|---|---|---|
| Next.js App Router, TypeScript strict, UI SDK for interactive components | Deviation: TanStack Start instead of Next.js | `web/`, `@ui-sdk/react` | [n93](decisions.md#n93) |
| impeccable skill and Vercel Web Interface Guidelines | Deviation | audited in Phase 9 (`docs/audit/phase-9-ui-audit.md`); sentence case kept over Title Case | [n36](decisions.md#n36) |
| Frontend only, session cookie, no server actions with business data | Done | `crates/server/src/http/ui.rs` sets the pages' headers | D13 |
| Standalone build in a container reachable only through Traefik | Deviation | a static build served by `kubeify-server` behind Traefik (no Node.js container): `crates/server/src/http/ui.rs`, `deploy/docker/server.Dockerfile` | D13, [n57](decisions.md#n57) |
| Calm look, one accent, one type scale, borders, reduced motion | Done | `docs/design.md` (01 Swiss monochrome) | — |
| Light, dark, system themes without flash; AA in both | Done | theme boot script; CI `pnpm check:contrast`; axe in both themes in e2e | — |
| Every action in one place, no duplicates | Done | Phase 9 audit removed duplicates | [n36](decisions.md#n36) |
| Command palette (Cmd/Ctrl+K), shortcuts shown in tooltips | Done | `web/src/components/command`, `components/ui/tooltip.tsx` | — |
| Quiet status dots with plain-language labels | Done | `docs/design.md` | — |
| Empty states with one primary action | Done | `EmptyState` | — |
| Responsive to tablet; phones: monitoring, logs, approvals, redeploy/rollback | Done | `web/tests/e2e/phase-9-mobile` | [n36](decisions.md#n36) |
| Fully accessible | Done | axe in every e2e screen review | — |
| Sidebar: Projects, Servers, Backups, Settings | Deviation: Overview added above them; collapsible; attention dots on sections, sub-navigation and tabs (security findings included) | `components/shell/sidebar-nav.tsx`, `features/overview/`, `api/attention.rs`; `attention.rs`, `shell-overview.spec.ts`, phase-8 `security.spec.ts` | [n66](decisions.md#n66), [n73](decisions.md#n73) |
| Resource tabs Overview, Deployments, Logs, Terminal, Environment, Domains, Settings | Logs and Terminal share Troubleshoot. Variables lives under Settings. Security shows image scans. Storage has only Overview and Settings. | `web/src/app/(app)/resources/[resourceId]/` | [n71](decisions.md#n71), [n72](decisions.md#n72) |
| Server tabs Overview, Workloads, Updates, Terminal, Settings | Done | `web/src/routes/_app/servers/$serverId/` | — |
| One Activity feed per project | Done | `api/activity.rs`; `activity.rs`, phase-9 e2e | [n36](decisions.md#n36) |

## 13. Quality bar

| Requirement | Status | Where | Decision |
|---|---|---|---|
| `clippy -D warnings`, `rustfmt`, no `unwrap()` outside tests, `thiserror` mapped to consistent API errors | Done | workspace lints `unwrap_used`/`expect_used = deny`; `ApiError` → problem+json | — |
| Table-driven policy tests for every permission | Done | `crates/core/src/authz/tests.rs` | — |
| Integration tests against real Postgres and Docker (testcontainers) | Done | `crates/*/tests` | — |
| kind/k3d cluster for reconciler tests | Done | see §7 | — |
| Playwright for setup, connect GitHub, deploy, rollback, backup/restore | Done | `web/tests/core-flows/` against a real runtime with an agent ([testing/core-flows.md](testing/core-flows.md)); every screen also in `web/tests/e2e/` | [n43](decisions.md#n43) |
| CI pipeline config | Done | `.github/workflows/ci.yml` ([testing/ci.md](testing/ci.md): pull requests run the jobs their changes affect; Rust tests sharded by binary) (fmt, clippy, tests, SQLx check, OpenAPI drift, cargo deny, web lint/typecheck/contrast/build, Playwright, Playwright core flows with an agent, Docker leak checks, shellcheck/actionlint, images + installer e2e, installer on distros) | — |
| Reproducible release builds for x86_64 and aarch64 Linux | Done | `cargo xtask dist` settings (`docs/release.md`); CI `reproducible` job builds twice and compares (weekly and on demand) | — |
| `docs/` with architecture, install, security, API reference | Done | this directory ([README](../README.md#documentation)) | — |

## 14. Build phases

| Phase | Status | Notes |
|---|---|---|
| 0 Foundations | Deviation | everything built; the publish pipeline has never run against the real repository (owner checklist) |
| 1 Install, setup, auth, RBAC | Deviation | distro testing in containers plus one real Debian host (G3) |
| 2 Servers, agents, mesh | Deviation | D7, [n3](decisions.md#n3), [n4](decisions.md#n4) |
| 3 Docker deployments | Done | — |
| 4 GitHub App and deploy controls | Done | decisions [n9](decisions.md#n9), [n10](decisions.md#n10), [n20](decisions.md#n20), [n21](decisions.md#n21) fill gaps the spec left open |
| 5 Traefik and TLS | Done | Let's Encrypt production never contacted (owner checklist) |
| 6 Kubernetes | Deviation | no multi-node run (owner checklist), [n29](decisions.md#n29), [n38](decisions.md#n38) |
| 7 Backups and restore | Done | — |
| 8 Host maintenance and self-update | Done | dnf only simulated (owner checklist) |
| 9 Notifications and polish | Done | — |
| 10 Hardening | Deviation | security reviews A and B with fixes ([n37](decisions.md#n37), [n38](decisions.md#n38)), [load](testing/load.md) and [chaos](testing/chaos.md) tests, these docs, and the final council's fixes ([n47](decisions.md#n47)). Not exercised: silent host loss (packets dropped without a reset) and an HA Postgres failover (owner checklist); generic job cancellation stays development-only (§10 above); the shared-server residuals in [`security.md` § Known residual risks](security.md#known-residual-risks) |
