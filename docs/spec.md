# Build Kubeify: a self-hosted deployment platform for Docker and Kubernetes

> Original product specification, verbatim. Decisions that refine or override parts of it are recorded in `docs/decisions.md` — that file wins where they differ.

You are building **Kubeify**, a self-hosted platform for deploying and operating applications on your own servers. It targets exactly two runtime modes:

1. **Docker mode**: one or more servers running Docker Engine.
2. **Docker + Kubernetes mode**: servers running Docker for builds and Kubernetes for workloads (k3s provisioned by Kubeify, or an existing cluster imported via kubeconfig).

Nothing else (no Swarm, no Nomad, no bare processes). Work through the phases at the end of this document in order. Stop at every checkpoint, summarize what was built, list anything that deviated from this spec, and wait for approval before continuing.

## Clean-room rule

Do not copy, port, translate, or reference any code, schemas, file layouts, naming, or UI from Coolify. Do not open its repository. Kubeify is an original design. Where this document mentions "what Coolify does," treat it only as a feature checklist, never as an implementation guide.

---

## 1. Architecture

### Components

| Component | Tech | Role |
|---|---|---|
| `kubeify-server` | Rust | Control plane: REST + WebSocket API, auth, RBAC, scheduler, job runner, reconciler |
| `kubeify-agent` | Rust | Runs on every managed server. Talks to Docker, the host OS, and the local kubelet/k3s. Executes jobs from the control plane |
| `kubeify-web` | Next.js (App Router) + UI SDK | Dashboard. Pure frontend: no business logic, no direct DB access. Rust is the single source of truth |
| `kubeify` CLI | Rust | Install, preflight, admin recovery, and scripting against the public API |
| PostgreSQL | 16+ | All persistent state |

### Rust stack

- HTTP/API: `axum`, `tokio`, `tower` (rate limiting, timeouts, tracing layers)
- DB: `sqlx` with compile-time checked queries and versioned migrations
- Docker: `bollard`
- Kubernetes: `kube-rs` + `k8s-openapi`, using server-side apply and a controller/reconciler pattern
- Agent RPC: `tonic` (gRPC) over mTLS with `rustls`
- Auth: `openidconnect`, `oauth2`, `argon2` for passwords, `webauthn-rs` for passkeys
- Mail: `lettre` for SMTP, a thin HTTP client for Resend
- Observability: `tracing`, `tracing-opentelemetry`, Prometheus metrics endpoint
- Jobs: Postgres-backed durable queue (`SELECT ... FOR UPDATE SKIP LOCKED`), with retries, backoff, idempotency keys, and cancellation

Use a Cargo workspace: `crates/server`, `crates/agent`, `crates/cli`, `crates/core` (domain types, shared), `crates/proto` (gRPC definitions), `crates/db`.

### Multi-server and high availability

- Multiple `kubeify-server` instances can run against the same Postgres. Use Postgres advisory locks for leader election on singleton work (schedulers, cert renewals, reconcilers). Any instance can serve API traffic.
- Agents connect **outbound** to the control plane over the private network. The control plane never needs to reach into a server through a public port.
- Every node gets an identity issued by an internal Kubeify CA. All control-plane to agent and agent to agent traffic is mTLS. Certificates rotate automatically.
- Joining a server: the admin generates a single-use, short-lived join token in the UI, runs one command on the new server, and the agent enrolls itself (CSR, cert issuance, mesh peering).

### Private networking (user's choice)

Ship a pluggable `MeshProvider` trait with two implementations:

1. **Built-in WireGuard mesh (default)**: Kubeify generates keys, assigns overlay IPs from a configurable CIDR, distributes peer configs, handles NAT with a relay fallback, and rotates keys.
2. **Tailscale / Headscale**: user supplies an auth key or Headscale URL. Kubeify uses the tailnet addresses instead.

Rules regardless of provider:
- The Kubeify API, agent gRPC, Postgres, Docker socket, and Kubernetes API are bound only to the mesh interface or localhost. Never to a public interface.
- Only Traefik's 80/443 (and any ports the user explicitly publishes) are public.
- The installer configures the host firewall (nftables/ufw) to enforce this and shows the final rule set.

### Updates for Kubeify itself

- Signed release manifests (minisign or cosign). Agents and servers verify signatures before applying.
- Rolling self-update: update control-plane instances one at a time, run DB migrations with expand/contract so old and new versions can coexist, then update agents in batches.
- Automatic rollback if health checks fail after an update.
- Update channel setting: stable / beta. Optional auto-update window.

---

## 2. Installation and first run

### Install

Installing Kubeify must take one command on a fresh server:

```sh
curl -fsSL https://get.kubeify.dev | sh
```

(Use a placeholder domain until I confirm the real one. The script must also be served from the GitHub repo's releases so it works without a custom domain.)

The install script:
- Is POSIX `sh`, short, and readable (under ~200 lines). All real logic lives in the Rust CLI, not in shell.
- Detects OS and arch (`x86_64`, `aarch64`), downloads the matching `kubeify` CLI binary from GitHub Releases, verifies its SHA-256 checksum against `SHA256SUMS` (itself minisign-signed with the release key) and, when cosign is installed, its cosign signature, installs it to `/usr/local/bin`, then runs `kubeify install`.
- Runs the interactive preflight below. Passes through flags: `curl -fsSL ... | sh -s -- --yes --mode=k8s --mesh=wireguard --domain=example.com`.
- Is idempotent: re-running it on an installed server offers to repair or upgrade, never reinstalls blindly or wipes data.
- Fails loudly with a plain-language message and the exact failed step, never half-installs silently. Writes a full log to `/var/log/kubeify/install.log`.
- Supports `--uninstall` that removes Kubeify cleanly and asks before touching workloads, volumes, or Docker itself.

Adding more servers is also one line, copied from the dashboard with the join token already filled in:

```sh
curl -fsSL https://get.kubeify.dev | sh -s -- join --token <single-use-token> --server <mesh-or-public-address>
```

### Distribution via ghcr.io

- All runtime components ship as container images on GitHub Container Registry: `ghcr.io/<org>/kubeify-server`, `ghcr.io/<org>/kubeify-agent`, `ghcr.io/<org>/kubeify-web`. Multi-arch manifests (`linux/amd64`, `linux/arm64`).
- Images are minimal (distroless or `scratch` with static Rust binaries where possible), run as non-root, and are signed with cosign (keyless via GitHub OIDC) with SBOM and provenance attestations attached.
- Tags: immutable semver (`1.4.2`), plus moving `stable` and `beta` channel tags. Kubeify always deploys by **digest**, never by a moving tag.
- The CLI binary is published to GitHub Releases alongside checksums and signatures.
- CI (GitHub Actions) builds, tests, signs, and publishes images and binaries on every tagged release. The self-updater reads the release manifest, verifies signatures, then pulls the new digests from ghcr.io.
- Support an `--registry` / mirror option for air-gapped or rate-limited environments.

### Preflight

Before changing anything, run a preflight and show a clear table:

- OS and version, CPU arch, kernel, cgroups v2, available RAM/disk, time sync
- Docker Engine (present? version? running?), containerd
- WireGuard kernel module or Tailscale (based on chosen mesh)
- Ports 80/443 free, firewall tool present
- For Kubernetes mode: k3s present? Or a reachable kubeconfig?
- PostgreSQL: use bundled (Kubeify-managed container) or external connection string

For each missing or outdated item: explain what it is, why it's needed, what will be installed, and **ask before installing**. If automatic install isn't possible on that distro, print exact manual steps. Support a `--yes` flag for unattended installs and `--dry-run` to print the plan only.

### First admin

- After install, the CLI prints the dashboard URL (reachable on the mesh or via an SSH tunnel by default) and a one-time setup token.
- The first visit shows a setup screen that requires the token, then creates the owner account (email + password, then prompt to add a passkey or TOTP).
- The setup route is permanently disabled once an owner exists.
- **Public registration is disabled by default.** Admins can enable it, restrict it to email domains, or use invite-only links.
- `kubeify admin reset` on the host recovers access if the owner is locked out.

---

## 3. Identity, auth, and mail

### Sign-in providers

Admins can enable any number of providers at once:
- Email + password (argon2id), with optional mandatory 2FA
- Passkeys (WebAuthn) and TOTP
- Social: GitHub, Google, GitLab, Microsoft, Discord (each configured with client ID/secret in the UI)
- Generic **OpenID Connect** (any issuer: Okta, Authentik, Keycloak, Zitadel, Entra ID), with discovery URL, scopes, claim mapping, and optional group-to-role mapping
- Account linking: one user, many identities. Prevent takeover by requiring verified email or an existing session to link.

Sessions: server-side, HttpOnly + Secure + SameSite cookies, CSRF protection, session list with remote revoke. API tokens: scoped, expiring, hashed at rest, shown once.

### Mail

Pluggable `MailProvider` with **SMTP** and **Resend**. Test-send button in settings. Used for invites, verification, password reset, deploy/backup notifications, and security alerts (new sign-in, 2FA disabled, token created).

---

## 4. Permissions (stricter model)

### Hierarchy

`Organization > Project > Environment > Resource (app, database, service, cron, volume)`

### Roles

Built-in roles, assignable at org, project, or environment scope, inheriting downward:
- **Owner**: everything, including billing-free org settings, deleting the org, and managing owners
- **Admin**: manage members, servers, providers, settings
- **Maintainer**: create/edit resources, manage env vars and domains
- **Deployer**: trigger deploys and rollbacks only
- **Viewer**: read-only, secrets masked

Plus **custom roles** built from a fixed list of permission strings (e.g. `deploy:create`, `env:read_secret`, `terminal:open`, `server:manage`, `backup:restore`). Enforce every check server-side in one central policy function. The UI only hides what the API would reject anyway.

### Controlling what gets deployed

- **Protected environments** (e.g. production): deploys require approval from N users with a given role. The requester can't approve their own deploy.
- **Deploy freeze windows** per environment.
- **Allowed sources**: restrict which GitHub repos/branches and which image registries can deploy into an environment.
- **Runtime policies** per org/project, enforced before any workload starts: block privileged containers, host networking, host path mounts, Docker socket mounts, running as root, and images without a pinned digest (each toggleable). Show the violated rule in the error.
- **Resource quotas** per project/environment (CPU, memory, storage, number of apps).
- Terminal access is its own permission and every terminal session is recorded in the audit log (who, when, which container, duration; optional full session recording).

### Audit log

Append-only, every mutating action and every secret read, with actor, IP, target, before/after diff (secrets redacted). Filterable, exportable, retention configurable.

---

## 5. Applications and deployments

### Sources

1. **GitHub App** (primary): Kubeify walks the admin through creating a GitHub App via the manifest flow (one click, credentials stored encrypted). Supports multiple installations/orgs. Push webhooks trigger auto-deploys per branch. **Preview deployments** per pull request, with a unique URL posted back as a PR comment and torn down on close/merge. Commit status checks reflect deploy state.
2. **Dockerfile** (any path in the repo, build args, target stage)
3. **Docker Compose** (full multi-service stacks, with per-service domains and env)
4. **Prebuilt image** from any registry (credentials stored encrypted)
5. Generic Git URL with deploy key (for non-GitHub hosts)

### Builds

- BuildKit with layer caching, build secrets, and multi-arch support.
- Zero-config builds with **Railpack** (pinned, MIT; its frontend's own `alpine:latest` helper is the one image Kubeify cannot pin): Git sources choose `builder` `auto` (the Dockerfile when present, else Railpack), `dockerfile` or `railpack`, with optional build/start commands; a detection endpoint shows what a repository would build with before it is created.
- Builds run on a chosen build server (or any server with a `builder` label), never on a production node unless allowed.
- Built images push to a registry: a Kubeify-managed private registry on the mesh by default, or an external one.
- Live build logs streamed over WebSocket.

### Deploys

- Zero-downtime rolling deploys with health checks (HTTP/TCP/command) gating traffic switch.
- One-click **rollback** to any previous successful deployment (keeps the last N images).
- Deploy history with commit, author, duration, diff of config changes.
- Manual deploy, redeploy, restart, stop, and scale.
- Pre-deploy and post-deploy commands (e.g. migrations), with failure aborting the rollout.

### Configuration

- **Environment variables**: per environment, with shared variable groups at project/org level, references between variables, build-time vs runtime flags, secret masking, bulk `.env` import/export, and change history.
- **Secrets encryption**: envelope encryption (per-org data keys encrypted by a master key; master key from a file, env var, or external KMS). Secrets never appear in logs or API responses unless the caller has `env:read_secret`.
- Persistent volumes, file mounts, resource limits, restart policy, replicas, health checks, labels.

### Operations

- **Web terminal** into any container or pod (xterm.js on the frontend, WebSocket to the agent, PTY exec). Also a host shell for admins, gated by its own permission.
- Live and historical **logs** with search and filters.
- Container/pod list with status, restarts, CPU/memory, start/stop/restart/remove.
- File browser for volumes (read-only unless permitted).
- **One-click databases**: Postgres, MySQL/MariaDB, MongoDB, Redis/Valkey, with connection strings, optional public exposure (off by default), and backups wired in.
- **Scheduled jobs** (cron) per app.

---

## 6. Networking, Traefik, TLS, ports

- Traefik is installed and owned by Kubeify on each server (Docker mode) or as the cluster ingress controller (Kubernetes mode).
- Domains per app/service, multiple domains, redirects (www to apex, HTTP to HTTPS), path routing, custom headers, basic auth, IP allowlists, rate limiting middleware.
- Let's Encrypt via HTTP-01 by default, DNS-01 for wildcards (Cloudflare, Route53, and others via a provider list), with automatic renewal and expiry alerts. Option to upload custom certificates.
- Auto-generated preview domains via a wildcard (e.g. `*.apps.example.com`) or sslip.io-style fallback.
- **Port allocation**: Kubeify tracks every host port in use per server, auto-assigns from a configurable range, prevents conflicts across apps, and shows what owns each port. TCP/UDP passthrough via Traefik entrypoints when users need raw ports.
- Internal service discovery: apps in the same project/environment reach each other by name on a private network, isolated from other projects by default.

---

## 7. Kubernetes features (managed by Kubeify)

Kubeify generates and server-side applies all manifests. Users never have to write YAML, but can view the generated YAML and add a validated override patch per resource (advanced mode).

- **Cluster lifecycle**: provision k3s across servers (control-plane and worker roles, HA control plane with embedded etcd for 3+ nodes), join/drain/cordon/remove nodes, upgrade k3s versions with node-by-node drain. Or import any existing cluster.
- **Isolation**: one namespace per project/environment, NetworkPolicies default-deny between namespaces, ResourceQuotas and LimitRanges from Kubeify quotas, Pod Security Admission levels mapped from runtime policies.
- **Load balancing**: Services + Traefik IngressRoutes, session affinity option, MetalLB (or the k3s ServiceLB) for bare-metal LoadBalancer IPs.
- **Scaling**: HorizontalPodAutoscaler (CPU/memory, custom metrics where available), manual replica control, PodDisruptionBudgets on by default for apps with 2+ replicas.
- **Rollout strategies**: rolling (default), blue-green, and canary with traffic weights through Traefik, with automatic rollback on failed health checks or error-rate thresholds.
- **Workload types**: Deployments for apps, StatefulSets for databases, CronJobs, Jobs for pre/post deploy hooks.
- **Scheduling**: node labels, affinity/anti-affinity (spread replicas across nodes by default), taints/tolerations, topology spread.
- **Storage**: StorageClass selection, PVC management, Longhorn as an optional replicated storage install.
- **Config**: env vars become Secrets/ConfigMaps managed by Kubeify, with automatic pod restarts on change.
- **Health**: liveness, readiness, and startup probes from app health check settings.
- **Visibility**: events, pod status, restarts, node pressure, and resource usage surfaced in the UI in plain language.

---

## 8. Backups and restore

- **What**: managed databases (logical dumps: `pg_dump`, `mysqldump`, `mongodump`, Redis RDB), Docker volumes and Kubernetes PVCs (snapshot or archive), and **Kubeify itself** (its Postgres, encrypted secrets, config, CA material).
- **Where** (multiple destinations per backup allowed): S3-compatible (AWS, R2, B2, MinIO), local disk or another Kubeify server over the mesh, and SFTP.
- **How**: cron schedules, retention policies (keep last N, daily/weekly/monthly), client-side encryption before upload, compression, checksums, and an automatic restore test option that restores into a throwaway container and verifies it.
- **Restore**: to the same resource, a new resource, or another server/environment. Point-in-time selection from the backup list. Restoring over a live resource requires typing its name to confirm and is audit-logged.
- **Disaster recovery**: `kubeify restore --from <destination>` rebuilds a fresh control plane from a Kubeify backup on a new machine.
- Notifications on backup success/failure and on missed schedules.

---

## 9. Host maintenance and dependency updates

- Each server page shows an **Updates** section: OS packages with security updates flagged, Docker Engine, containerd, k3s, Traefik, WireGuard/Tailscale, and the Kubeify agent, each with current vs latest version and a changelog link.
- Users can update individual items or all at once, now or in a maintenance window.
- Updates that affect workloads (Docker, k3s, kernel) automatically: drain or migrate workloads where possible, apply the update, verify health, uncordon, and roll back or alert on failure. A reboot is never performed without explicit confirmation.
- Updates run one server at a time across a cluster by default.
- Server health: CPU, memory, disk, Docker disk usage with one-click prune (showing exactly what will be removed first).

---

## 10. Guardrails (apply everywhere)

- Every destructive action (delete app/server/database, restore over data, prune, drop volume) shows exactly what will be affected and requires typing the resource name.
- Soft delete with a 7-day recovery window for projects, apps, and databases (configurable).
- Dry-run/diff view before applying config changes that trigger a redeploy.
- Input validation at the API boundary for every field (domains, ports, cron, env var names, image refs).
- Rate limiting and lockout on auth endpoints, brute-force alerts.
- Kubeify never stores plaintext secrets, never logs secrets, never exposes the Docker socket or kube API outside the mesh.
- Disk-space and certificate-expiry alerts before they become outages.
- All long operations are idempotent jobs that can be retried or cancelled safely and show their progress.

---

## 11. Notifications and integrations

- Channels: email, Slack, Discord, Telegram, generic webhook (signed payloads).
- Events: deploy started/succeeded/failed, approval requested, backup result, cert expiring, server offline, disk low, update available, security events.
- Per-user and per-project subscription settings.
- Public REST API (OpenAPI spec generated from the Rust code) used by both the dashboard and the CLI. Nothing the UI does should be impossible through the API.

---

## 12. UI and design

### Tooling

- Next.js App Router, TypeScript strict, with **UI SDK** (https://ui-sdk.dev, `@ui-sdk/react`) for all interactive behavior and components (Command, Tabs, Tree, Switch, Segmented Control, Number Input, Token Input, Resizable, Toolbar, Calendar, popups, listboxes, virtualizers). Install the UI SDK agent skill before writing UI code and follow it.
- Follow the **impeccable** skill and the **Vercel Web Interface Guidelines**: https://raw.githubusercontent.com/vercel-labs/agent-skills/refs/heads/main/skills/web-design-guidelines/SKILL.md. Fetch and read both before starting Phase 1 UI work, and review every screen against them before each checkpoint.
- Next.js is a frontend only. It calls the Rust API with the user's session cookie. No server actions that touch business data, no separate auth layer.
- Ship it as a standalone Next.js build in a container managed by the installer, reachable only through Traefik.

### Look and feel

- Clean, modern, calm. Generous whitespace, a restrained neutral palette with one accent, a single type scale, subtle borders instead of heavy shadows, smooth but short transitions (respect `prefers-reduced-motion`).
- **Light, dark, and system** themes using CSS variables, no flash of the wrong theme on load, both themes designed deliberately (not an inverted afterthought), WCAG AA contrast in both.
- Streamlined: every action lives in exactly one obvious place. No duplicate buttons, no repeated information across panels, no settings scattered across pages. If two screens show the same data, merge them.
- Global **command palette** (Cmd/Ctrl+K) to jump to any project, app, server, or action. Keyboard shortcuts for common actions, shown in tooltips.
- Status is always visible but quiet: small colored dots and plain-language labels ("Running, 3 of 3 healthy"), not walls of badges.
- Empty states that explain the next step with a single primary action.
- Responsive down to tablet; mobile supports monitoring, logs, approvals, and redeploy/rollback.
- Fully accessible: keyboard navigable, visible focus, proper labels, screen-reader friendly (UI SDK behaviors handle most of this, don't fight them).

### Information architecture

- Sidebar: Projects, Servers, Backups, Settings. Nothing else at the top level.
- Project > Environment > Resource. Resource pages use tabs: Overview, Deployments, Logs, Terminal, Environment, Domains, Settings.
- Server pages: Overview, Workloads, Updates, Terminal, Settings.
- A single Activity feed per project (deploys, approvals, config changes) instead of separate history pages.

---

## 13. Quality bar

- Rust: `clippy -D warnings`, `rustfmt`, no `unwrap()` in non-test code, typed errors (`thiserror`) mapped to consistent API error responses.
- Tests: unit tests for policy/RBAC logic (table-driven, every permission), integration tests against real Postgres and Docker (testcontainers), and a kind/k3d cluster for Kubernetes reconciler tests. Playwright end-to-end tests for the core flows (setup, connect GitHub, deploy, rollback, backup/restore).
- CI pipeline config included. Reproducible release builds for `x86_64` and `aarch64` Linux.
- `docs/` with architecture overview, install guide, security model, and API reference.

---

## 14. Build phases

Complete each phase fully, with tests, before moving on. At each **Checkpoint**, stop and report: what was built, how to run it, test results, screenshots of new UI in both themes, and any spec deviations.

**Phase 0: Foundations**
Cargo workspace, Postgres + migrations, job queue, config, structured logging, OpenAPI generation, Next.js app shell with UI SDK, theme system, design tokens, command palette skeleton. GitHub Actions pipeline that builds multi-arch images, signs them, and publishes to ghcr.io and GitHub Releases, so every later phase is installable with the curl command.
*Checkpoint 0.*

**Phase 1: Install, setup, auth, RBAC**
`curl | sh` install script and CLI installer with preflight and ask-before-install (tested on fresh Ubuntu, Debian, and Rocky/Alma VMs, both architectures), first-admin setup flow, registration off by default, password + passkey + TOTP, OAuth/OIDC providers, SMTP/Resend, sessions, API tokens, org/project/environment model, roles + custom roles, central policy check, audit log.
*Checkpoint 1.*

**Phase 2: Servers, agents, private mesh**
Agent enrollment with join tokens, internal CA + mTLS, `MeshProvider` with WireGuard and Tailscale/Headscale, firewall configuration, server health, control-plane HA with advisory-lock leader election.
*Checkpoint 2.*

**Phase 3: Docker deployments**
Image, Dockerfile, and Compose sources; BuildKit builds; private registry; deploy/rollback/restart/scale; health checks; env vars with encryption; logs; web terminal; port allocation; one-click databases.
*Checkpoint 3.*

**Phase 4: GitHub App and deploy controls**
GitHub App manifest flow, webhooks, auto-deploy per branch, PR preview deployments, commit statuses; protected environments, approvals, freeze windows, allowed sources, runtime policies, quotas.
*Checkpoint 4.*

**Phase 5: Traefik and TLS**
Traefik management, domains, redirects, middlewares, HTTP-01 and DNS-01 Let's Encrypt, custom certs, wildcard preview domains, TCP/UDP passthrough.
*Checkpoint 5.*

**Phase 6: Kubernetes**
k3s provisioning and cluster import, reconciler with server-side apply, namespaces/NetworkPolicies/quotas/PSA, Services + IngressRoutes, MetalLB, HPA, PDB, rolling/blue-green/canary, StatefulSets, CronJobs, PVCs/Longhorn, pod terminal and logs, YAML view + override patches, node management.
*Checkpoint 6.*

**Phase 7: Backups and restore**
All three backup scopes, all three destination types, schedules, retention, encryption, restore flows, automatic restore tests, `kubeify restore` disaster recovery.
*Checkpoint 7.*

**Phase 8: Host maintenance and self-update**
Dependency detection and updates per server with drain/verify/rollback, maintenance windows, Docker prune, signed Kubeify releases, rolling self-update with expand/contract migrations.
*Checkpoint 8.*

**Phase 9: Notifications and polish**
All notification channels and events, Activity feed, mobile layouts, accessibility and design audit against impeccable + Vercel guidelines, remove any redundant UI found during the audit.
*Checkpoint 9.*

**Phase 10: Hardening**
Security review of the whole system (auth flows, RBAC bypass attempts, secret leakage in logs, mesh exposure, SSRF in webhook/URL inputs, container escape vectors from user config), load test with 50+ apps across 5+ servers, chaos test (kill a control-plane instance, kill an agent, fill a disk), finalize docs.
*Final checkpoint.*
