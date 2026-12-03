# Agreed decisions (override `docs/spec.md` where they differ)

Approved by the project owner on 2026-12-01, before Phase 0.

| # | Topic | Decision |
|---|---|---|
| D1 | Distribution | GitHub repo `elitaxis/kubeify` (public). Images: `ghcr.io/elitaxis/kubeify-server`, `ghcr.io/elitaxis/kubeify-web`. CLI and agent binaries on GitHub Releases. Placeholder install domain `get.kubeify.dev`; always also served at `https://github.com/elitaxis/kubeify/releases/latest/download/install.sh`. |
| D2 | License | MIT. |
| D3 | Install testing | Never run the installer or any host-modifying step on the developer workstation. Real install tests run on the dummy server `vps3.spwnd.dev` (only with the owner's go-ahead at a checkpoint) and in CI containers. |
| D4 | Tenancy | Multiple orgs supported in the data model; a fresh install creates exactly one default org and the UI stays single-org until a second org is created. There is an install-wide **instance admin** level (first owner gets it) governing sign-in providers, mail, registration, self-update and the server pool; org roles (Owner/Admin/Maintainer/Deployer/Viewer/custom) govern everything inside an org. "Billing-free org settings" means "all org settings; there is no billing." |
| D5 | Agent packaging | `kubeify-agent` is a static (musl) binary installed on the host and run by systemd, as root — **not** a container (it manages firewall, WireGuard, packages, Docker/k3s upgrades and reboots). No `kubeify-agent` image. `kubeify-server` and `kubeify-web` are containers. |
| D6 | Signing | `install.sh` verifies SHA-256 against `SHA256SUMS`, and additionally verifies the cosign signature when `cosign` is present. After that, the CLI, agent and self-updater verify a **minisign** (ed25519) signed release manifest with a public key embedded at build time (works offline/air-gapped). Images, SBOMs and provenance are signed with cosign keyless (GitHub OIDC). Minisign private key lives in a GitHub Actions secret. |
| D7 | Mesh exposure & enrollment | WireGuard UDP port (default 51820, configurable) is public, restricted by nftables to known peer IPs where possible, with a relay over 443 for NAT'd nodes. Enrollment happens on a single narrow join endpoint on 443 via Traefik that only accepts join tokens; the token embeds the CA fingerprint so the agent pins it. Everything else (API, gRPC, Postgres, Docker socket, kube API) stays mesh/localhost-only. |
| D8 | Dashboard bootstrap access | After install the dashboard is reachable on a dedicated **bootstrap port** on the server's address: Traefik entrypoint, HTTPS (default port 8443, configurable via `--port`) with a cert issued by the internal Kubeify CA; the CLI prints the URL and the cert SHA-256 fingerprint (HTTPS is required because session cookies are `Secure`). The kubeify-server process itself still binds only to mesh/localhost; Traefik proxies `/api` and the web app on the same origin. When an admin sets a panel domain in Settings, Traefik routes that domain on 443 with Let's Encrypt; the admin can then disable the bootstrap port. |
| D9 | Control plane placement | The control plane (server, web, bundled Postgres, Traefik) always runs in Docker on the control-plane host(s), outside any Kubernetes cluster, in both modes. |
| D10 | Postgres | Bundled Postgres is a single-node Kubeify-managed container protected by Kubeify self-backups (most efficient and reliable default). Multi-instance HA of the control plane requires an external HA Postgres (connection string); documented, not built. |
| D11 | Docker-mode placement | In Docker mode each app is placed on exactly one server (chosen, or auto-picked by capacity); replicas run on that server. Cross-server spread, failover and load balancing are Kubernetes-mode features. |
| D12 | TLS ownership | The control plane performs ACME (HTTP-01/DNS-01), stores certs encrypted, and distributes them to each Traefik (file provider in Docker mode, Secrets in Kubernetes). Traefik's built-in ACME is not used. |
| D13 | Web runtime | As spec: standalone Next.js build in a container behind Traefik. No auth or business logic in Next.js middleware/server actions. |
| D14 | Clean room | Never open, copy or reference Coolify code, schemas, layouts, naming or UI. |

## Notes

- **2026-12-02, D8**: until Phase 2 ships the internal Kubeify CA, the
  bootstrap port is served with a **self-signed** certificate generated
  by the installer; the CLI still prints its SHA-256 fingerprint to verify
  on first visit. The decision itself is unchanged: the bootstrap
  certificate moves to the internal CA in Phase 2.
- **2026-12-02, D8 (after the Phase 2 review)**: the bootstrap port keeps
  the installer's **self-signed** certificate for now; the CLI prints its
  SHA-256 fingerprint (`kubeify install`, `kubeify status`) to compare with
  the browser's warning on first visit. Why: Traefik must serve the
  bootstrap port before `kubeify-server` (which creates and holds the
  internal CA, encrypted in Postgres under the master key) is up, so an
  internal-CA certificate would need the CA to exist before the control
  plane runs; and browsers do not trust the internal CA either, so the
  first-visit check (compare a fingerprint) is the same. Agent traffic
  already uses the internal CA end to end. The decision is unchanged:
  moving the bootstrap certificate to the internal CA stays open.
- **2026-12-02, D10 / spec §1 HA (after the Phase 2 review)**: the mesh
  relay forwards packets between nodes connected to the **same**
  control-plane instance only. Two NAT'd nodes that cannot reach each other
  directly and whose relay streams land on different instances get no
  relayed path until they share an instance (agents reconnect with
  jitter). Accepted trade-off while multi-instance control planes need an
  external HA Postgres (D10) and are not the default; cross-instance
  forwarding is listed under "Not yet built" in `docs/security.md`.
- **2026-12-02, D7 (after the Phase 2 review): public control endpoint
  before the mesh is up.** D7 says the control channel is mesh-only. Until
  the control-plane host's own agent has a mesh address, the installer
  keeps a TLS-passthrough route for SNI `control.kubeify.internal` on the
  public join port (443) and the bootstrap port, so the first agents can
  connect at all. *Risk*: the control listener is reachable from the
  internet; it still requires a valid, current node certificate (mTLS,
  checked before any RPC), Traefik caps it at 20 concurrent connections
  per client address (like the join route), and a superseded or revoked
  certificate opens nothing. *When it exists*: from the first install
  until step "Private mesh and host firewall" sees this host's mesh
  address — normally seconds; longer only if the mesh cannot come up
  (missing WireGuard module, blocked UDP). *How it closes*: the installer
  then publishes the `mesh` entrypoint on the overlay address only and
  removes the public route; agents learn the mesh endpoint (`Welcome`,
  `ApplyMesh`) and reconnect. Until then the installer prints a warning,
  `kubeify status` reports "control endpoint public (mesh not up)" and the
  API's mesh/firewall views report `control_endpoint_public`. Re-runs
  (Phase 2 council round 3) do not trust a remembered mesh address: the
  public route stays until the live check passes again, so a mesh that
  went down between runs costs a public control route (same mitigations)
  rather than unreachable agents. After the
  switch, an agent that lost its way uses the stable public join endpoint
  only to *look up* the control endpoints (`LocateControl`, node
  certificate required), never to carry the control stream.
- **2026-12-02, D11 / spec §5 (after the Phase 3 backend review): build
  isolation is per org on a shared build server.** Each org builds on its
  own BuildKit daemon (`kubeify-buildkitd-<org>`) with its own state
  volume, so the layer cache and `RUN --mount=type=cache` mounts never
  cross orgs; daemons start on demand, stop after 15 minutes idle and the
  least recently used orgs' state is dropped beyond 8 per server. Build
  caches are one volume per resource, and the build context and Dockerfile
  must resolve (`realpath`, symlinks followed) inside the checkout. What
  orgs still share on one build server: kernel, CPU/memory/disk and
  privileged daemons (BuildKit needs privileges) — untrusted tenants get
  their own build servers (`build.server_id`, labels); rootless and
  network-less builds stay later work. RUN steps share the daemon's
  network (the labelled `kubeify-build` system network): they reach the
  internet, and the private mesh only on the managed registry's port,
  which BuildKit pushes to. Workload networks never reach the mesh (host
  firewall, `docs/security.md`).
- **2026-12-02, spec §6 (Phase 5 pending): published-port changes still
  blip the server's other raw ports.** The edge router holds every
  published host port in one Traefik container, and Docker cannot add a
  port binding to a running container, so adding or removing a published
  port recreates it: the server's other published ports are interrupted
  for the restart (about a second). Since this review the change can no
  longer take the edge *down*: new ports are test-bound first (a port
  another program holds fails only that deploy, `host_port_in_use`), the
  allocator skips ports the agent reports as listening plus the WireGuard
  and registry ports, and a recreate that still fails restores the last
  working route set and edge. Phase 5 moves raw ports to long-lived
  entrypoints and removes the blip. Deploys that only change backends
  never recreate the edge.
- **2026-12-02, spec §5 variables (after the Phase 3 backend review):
  `shared.GROUP.NAME` resolves only through attachment.** A reference
  reaches a group only when the group is attached to the resource being
  resolved (attaching requires `env:read` on the group); otherwise it is
  `reference_group_not_attached` (a warning when written, a refused
  deploy). Writing a reference to a group the author cannot read is
  refused (`reference_group_forbidden`). Groups attach to resources only —
  there is no environment-level attachment, so environment variables that
  reference a group resolve for the resources that attach it. Accepted
  consequence: whoever controls a resource can read the groups attached to
  it (through its own variables or the running container).
- **2026-12-02 (after the Phase 3 backend review): deviations kept.**
  (1) Git and registry host checks resolve names on the build server right
  before use; git and BuildKit resolve again themselves, so DNS rebinding
  between the two lookups is not prevented (the check narrows probing; it
  does not pin addresses). Image pulls by the Engine are not resolved by
  the agent — only never-allowed IP literals (loopback, link-local,
  metadata) are refused when an image reference is saved — because local
  registries such as `localhost:5000` are a legitimate pattern for pulls.
  (2) The certificate-renewal rate limiter stays in memory per
  control-plane instance; the database bound on renewals of an unconfirmed
  chain (3 within 24 h) is what holds across instances (documented in
  `docs/security.md`). (3) The host firewall's mesh guard covers Kubeify's
  labelled workload networks; `docker0`, the control-plane stack's network
  and other software's bridges are left as they were. (4) `kubeify
  uninstall --purge` recognises Kubeify's objects by `kubeify.managed=true`
  plus a resource/environment UUID or a Kubeify system role — a label
  check, not a cryptographic one.
- **2026-12-03, D4 / spec §5 Sources 1 (Phase 4): GitHub Apps belong to
  an org.** An org's owners and admins (`provider:manage`) register GitHub
  Apps (manifest flow, or import of an existing app for GitHub Enterprise
  Server); credentials are encrypted with the org's data key, and the
  app's installations and repositories belong to that org. Instance admins
  have no separate GitHub App. Several apps per org and several
  installations per app are supported. Webhooks need
  `server.public_base_url` and a TLS certificate GitHub trusts on 443; until
  Phase 5 brings panel domains with Let's Encrypt, the installer routes only
  the webhook path on 443 with the bootstrap certificate (see
  `docs/install.md`, "Connecting GitHub"). Preview URLs are
  `http://<server address>:<published port>` until Phase 5 preview domains;
  `github_previews.url` is the reserved slot.
- **2026-12-04, spec §4 "Controlling what gets deployed" (Phase 4): deploy
  controls, where the spec is open.**
  (1) *Which triggers need approval*: deploy and rollback into a protected
  environment (they change what runs). Redeploy re-runs the approved
  release; restart, stop, start and scale operate it — no approval.
  (2) *Approver role*: a custom role matches exactly; a built-in role is
  satisfied by itself or a more privileged built-in (Owner ⊃ Admin ⊃
  Maintainer). The role must include `deploy:approve`; a deleted custom
  approver role fails closed (nobody eligible). Requests made by Kubeify
  itself (GitHub) have no requesting user, so any eligible user approves.
  (3) *Snapshot*: fixed at request time, including the Git commit (pinned
  then for Git builds; `409 commit_unresolved` when the build server cannot
  resolve it). An image *tag* is resolved to a digest when the deployment
  starts, not at request time — enable `require_pinned_digest` to approve
  exact images.
  (4) *Expiry and supersede*: default 24 h (5 min–30 days) and on; a
  superseded or expired request never starts.
  (5) *Rollbacks*: need approval like deploys, unless the caller holds the
  new `deploy:emergency_rollback` permission and sends `emergency: true`
  with a reason — that skips approval and freeze windows (not allowed
  sources, policy or quotas) and is audited.
  (6) *Freeze windows*: one-off ranges, or recurring weekday + local start
  time + real-time duration (≤ 7 days) in an IANA time zone (DST: a
  nonexistent start moves past the gap, an ambiguous one takes the earlier
  instant). They block new releases (deploy, redeploy, rollback) but not
  restart/stop/start/scale. Override: the new `deploy:override_freeze`
  permission with a reason, audited. An approved request whose start falls
  into a freeze **waits** and starts when the freeze ends (leader
  housekeeping), unless it expires first; the same applies while another
  deployment of the resource is in flight.
  (7) *Allowed sources*: repository rules for builds and GitHub deploys
  (patterns without a host mean `github.com`; manual Git builds match their
  configured ref); fork pull requests are refused unless allowed per
  environment; image patterns apply to pulled images only (including
  compose services' pulled images), `managed` names the managed registry.
  (8) *Runtime policies*: org toggles plus per-project overrides that may
  be stricter (project `settings:manage`) or looser (needs
  `settings:manage` at the org); environments have no policy of their own.
  `block_root_user` requires an explicit non-root `user` (the image's
  `USER` is not inspected — no agent change in this phase). One-click
  databases are exempt from `block_root_user` and `require_pinned_digest`
  (curated images that drop privileges; catalogue tags).
  (9) *Quotas*: per project and per environment on resources, replicas,
  CPU and memory (limits × replicas of deployed, running workloads) and
  storage; storage counts a new optional `spec.storage_mb` or 1 GiB per
  owned volume (Docker volumes have no size); with a CPU/memory quota,
  workloads must set the matching limit. Compose stacks count per service
  from their current release.
  (10) *Events*: approval lifecycle events are audit entries
  (`deployment_request.*`) with project and environment set; the Activity
  feed reads them and Phase 9 notifications will subscribe to
  `deployment_request.create` ("approval requested").
- **2026-12-03, short secrets (Phase 3 council review)**: secret values
  shorter than 4 bytes (`MIN_SCRUB_LEN`) are still accepted, but they are
  **not masked in logs**: masking every 1–3 byte string would redact
  ordinary output. The API answers such a write (create, update, import)
  with a warning (`too short to be masked in logs`) that the dashboard
  shows; use longer secrets where log exposure matters.
- **2026-12-03, `${{ RESOURCE.NAME }}` access (Phase 3 council review)**:
  a reference to another resource's variable needs `env:read` on that
  resource, and `env:read_secret` when the referenced value is secret.
  Checked when the variable is written (`reference_resource_forbidden`,
  422) and again at deploy time: a definition resolves with its author's
  (last writer's) current access or the deploy initiator's; GitHub-triggered
  deploys have no human initiator and use the author's alone. Built-ins
  (`${{ api.KUBEIFY_HOSTNAME }}`) need no access.
