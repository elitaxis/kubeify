# Agreed decisions (override `docs/spec.md` where they differ)

This file has three parts: a summary of where the build **currently**
differs from [`spec.md`](spec.md) (below), the decisions approved before
Phase 0 (D1–D14), and the dated notes recorded during the phases (`n1`–`n85`,
kept as history; a later note says when it supersedes an earlier one).
[`spec-coverage.md`](spec-coverage.md) walks the spec requirement by
requirement (done or a recorded deviation; no open gaps remain, the ones
closed since are kept there for the record).

## Current deviations

Where the running system differs from the spec's wording today. Decisions
that only fill in something the spec leaves open (approval rules, retention
semantics, event names) are not repeated here; they are in the notes.

| Area (spec) | Current deviation | Decision |
|---|---|---|
| Components (§1, §2) | The agent is a static binary under systemd, as root; there is no `kubeify-agent` image. | D5 |
| Signing (§1, §2) | `install.sh` checks the release key's minisign signature on `SHA256SUMS` (with `minisign` or OpenSSL 3), then SHA-256, and cosign only when `cosign` is installed; releases are trusted through a minisign manifest with an embedded key; the updater binds images by digest and does not check cosign (needs online Sigstore). | D6, [n32](#n32) |
| Exposure (§1) | Public: WireGuard UDP, the join endpoint on 443, the bootstrap port (8443), and the agent control endpoint until the control-plane host's mesh is up. | D7, [n4](#n4) |
| Dashboard access (§2) | Bootstrap port with the installer's **self-signed** certificate (fingerprint printed), not an internal-CA one; "disable the bootstrap port" closes the dashboard, not the socket. | D8, [n2](#n2), [n16](#n16) |
| Tenancy (§4) | An install-wide instance admin level above orgs (providers, mail, registration, updates, server pool). | D4 |
| HA (§1) | The bundled Postgres is single-node; several control-plane instances need an external HA Postgres, and a second instance is added by hand. | D10, [n32](#n32) |
| Mesh relay (§1) | Relayed pairs must share a control-plane instance. | [n3](#n3) |
| Docker-mode placement (§5) | Each app runs on exactly one server; spread and failover are Kubernetes-mode features. | D11 |
| Builds (§5) | One BuildKit daemon per org per build server; orgs still share the build server's kernel and privileged daemons (untrusted tenants get their own build servers). Builds run on a dedicated build server (a server purpose, builds only) when one is online, else on the app's own server; an environment can require a build server instead (the spec's "never on a production node unless allowed" is that opt-in). | [n5](#n5), [n54](#n54) |
| Railpack (§5) | An omitted `builder` means `dockerfile` (the create flow sends `auto`); language toolchains mise installs during a Railpack build, images a provider names itself and the `alpine:latest` Railpack's frontend uses for steps with some of the secrets are not pinned by Kubeify; agents must announce `railpack`; specs using it need every control-plane instance on this release. | [n53](#n53) |
| Registry (§5) | The managed registry's token realm is plain HTTP on the WireGuard mesh; imported clusters cannot pull from it. | [n29](#n29), [n34](#n34) |
| Secrets (§5, §10) | Secret values under 4 bytes are accepted with a warning but not masked in logs. Shared variable groups resolve only when attached to the resource. | [n11](#n11), [n7](#n7) |
| Compose (§5) | Compose domains live in the Domains model; compose stacks are refused in Kubernetes mode; `container_name` is a host name on the stack's network, not the containers' name. | [n17](#n17), [n23](#n23), [n67](#n67) |
| Rolling deploys (§5) | One-click databases and host-network apps are replaced stop-first (a short interruption); every other replacement is health-gated. | [n67](#n67) |
| Runtime policies (§4) | `block_root_user` needs an explicit non-root `user` (the image's `USER` is not inspected); host-escape rules can be relaxed only on servers/clusters dedicated to the org. | [n10](#n10), [n38](#n38) |
| Routing (§6) | Control-plane hosts keep 443 for the installer's Traefik (app names pass through to the edge); changing the set of raw published ports restarts the edge (~1 s); sslip.io names are off by default. Every app is private by default: only resources in its environment reach it until someone generates a name (one click) or adds a domain; an environment's switch that names every app is an explicit opt-in, off for every environment. A public database may have one domain naming its public port, with a Let's Encrypt certificate installed in the database. Every app server's edge (and the control plane's) forwards every routed domain to the server running it over the mesh (TLS passed through, no certificates copied), so DNS may point at any server or one ingress name; this needs the mesh and agents of this release. Named middlewares are typed (no raw Traefik options); forward-auth endpoints must be public `https://` URLs. Skipping an HTTPS backend's certificate check is Docker-mode only. Host names nothing is linked to get a small "This site doesn't exist" page (404) from every edge and the installer's Traefik (Docker mode; Kubernetes keeps Traefik's 404), with a trusted certificate where one can be had. | [n13](#n13), [n14](#n14), [n15](#n15), [n55](#n55), [n56](#n56), [n58](#n58), [n60](#n60), [n61](#n61), [n62](#n62), [n63](#n63), [n65](#n65), [n92](#n92) |
| Certificates (§6) | ACME is done by the control plane, one account per instance; DNS-01 goes through a Cloudflare connection, Route 53 or RFC 2136. Names Cloudflare proxies through a managed record get a Cloudflare Origin CA certificate (trusted by Cloudflare only) instead of Let's Encrypt. | D12, [n18](#n18), [n40](#n40), [n76](#n76), [n78](#n78) |
| Kubernetes (§7) | PSA enforces `baseline` at most; overrides are JSON Patch/Merge Patch on an allow-list; imported clusters are read-only for node lifecycle and get no instance certificates; clusters provisioned before the scoped role keep `cluster-admin`; Traefik reads Secrets cluster-wide; egress isolation still allows the internet and LAN addresses; two concurrent deploys can race for one published port (the collision is named afterwards, not prevented). | [n23](#n23), [n24](#n24), [n34](#n34), [n38](#n38), [n47](#n47) |
| Backups (§8) | Volume archives are crash-consistent; point in time = choosing a backup (no WAL/binlog replay); "local disk" serves resources on that server; CSI snapshots stay in the cluster. | [n28](#n28), [n30](#n30) |
| Disaster recovery (§8) | Restores need the offline recovery key (the master key is never exported); the new host takes over the lost one. | [n25](#n25), [n26](#n26), [n27](#n27) |
| Host maintenance (§9) | Docker-mode "drain" is a verified planned outage; kernel updates only stage the package; the agent item is updated by self-update; only instance admins run host maintenance; some policy settings are API-only; automatic security updates run only inside maintenance windows and never reboot. | [n31](#n31), [n39](#n39), [n70](#n70) |
| Image scanning (§9) | Deployed images are scanned with a pinned Trivy on their server (Docker mode only; the control plane's own images are not scanned); results are kept per image digest while a release runs it, 30 days after. | [n71](#n71), [n72](#n72) |
| Self-update (§1) | A single control-plane host has a short API gap during the swap (rolled back automatically if unhealthy); `kubeify update` uses a lease row; no signed key-transition record for rotating the minisign key. | [n32](#n32), [n35](#n35), [n39](#n39) |
| Sign-up (§2, §3) | Open registration also needs a mail provider (addresses are verified); adding an existing user to an org sends an invite. | [n37](#n37) |
| Shared servers (§4) | `agent.toml` switches `allow_host_shell` / `allow_privileged_workloads` are `false` on servers joined as shared (asked at join, default yes once the instance has a second org) and `true` otherwise; turning them off is the hardening for servers shared between orgs. A dedicated host returns to the pool only without host-access workloads and, once host access was possible, with an acknowledgement (reprovisioning is the operator's); an org that owns dedicated hosts cannot be deleted until they are released. Deleted resources keep a server from being dedicated until they are purged. | [n37](#n37), [n38](#n38), [n48](#n48), [n49](#n49), [n50](#n50) |
| Notifications (§3, §11) | Delivery is at-least-once; the account's own security mail stays direct mail; no digests or quiet hours. | [n33](#n33) |
| UI (§12) | Sentence case instead of the Vercel guideline's Title Case. | [n36](#n36) |
| Information architecture (§12) | The sidebar has a fifth top-level item, **Overview** (the landing page: the org at a glance and what needs attention), above Projects, Servers, Backups and Settings; the sidebar is labeled by default and collapses to an icon rail. | [n66](#n66) |
| Installer testing (§14 Phase 1) | Verified in CI in systemd containers of every supported distro on x86_64 and aarch64 runners plus full installs on one real Debian 13 x86_64 server, not on fresh VMs of every distro and architecture. | [n42](#n42) |
| Secrets (§5) | The external KMS for the master key is Vault/OpenBao Transit only, and it wraps the master key, which each instance holds unwrapped in memory. | [n44](#n44) |
| Long operations (§10) | Each operation has its own cancel (deployments, backups, restores, cron runs, cluster operations, update runs); the generic job cancel and job event stream are development-only. `GET /jobs/{id}` serves only jobs that belong to an object the caller may read. | [n47](#n47) |

## Decisions before Phase 0

Approved by the project owner on 2026-12-01, before Phase 0.

| # | Topic | Decision |
|---|---|---|
| D1 | Distribution | GitHub repo `elitaxis/kubeify` (public). Images: `ghcr.io/elitaxis/kubeify-server`, `ghcr.io/elitaxis/kubeify-web`. CLI and agent binaries on GitHub Releases. Placeholder install domain `get.kubeify.dev`; always also served at `https://github.com/elitaxis/kubeify/releases/latest/download/install.sh`. |
| D2 | License | MIT. |
| D3 | Install testing | Never run the installer or any host-modifying step on the developer workstation. Real install tests run on the dummy server `vps3.spwnd.dev` (only with the owner's go-ahead at a checkpoint) and in CI containers. |
| D4 | Tenancy | Multiple orgs supported in the data model; a fresh install creates exactly one default org and the UI stays single-org until a second org is created. There is an install-wide **instance admin** level (first owner gets it) governing sign-in providers, mail, registration, self-update and the server pool; org roles (Owner/Admin/Maintainer/Deployer/Viewer/custom) govern everything inside an org. "Billing-free org settings" means "all org settings; there is no billing." |
| D5 | Agent packaging | `kubeify-agent` is a static (musl) binary installed on the host and run by systemd, as root — **not** a container (it manages firewall, WireGuard, packages, Docker/k3s upgrades and reboots). No `kubeify-agent` image. `kubeify-server` and `kubeify-web` are containers. |
| D6 | Signing | `install.sh` verifies the minisign signature of `SHA256SUMS` with the release key written into the script (with `minisign`, or OpenSSL 3 alone; the signed version must match `--version`), then SHA-256 against `SHA256SUMS`, and additionally the cosign signature when `cosign` is present. After that, the CLI, agent and self-updater verify a **minisign** (ed25519) signed release manifest with a public key embedded at build time (works offline/air-gapped). Images, SBOMs and provenance are signed with cosign keyless (GitHub OIDC). Minisign private key lives in a GitHub Actions secret. |
| D7 | Mesh exposure & enrollment | WireGuard UDP port (default 51820, configurable) is public, restricted by nftables to known peer IPs where possible, with a relay over 443 for NAT'd nodes. Enrollment happens on a single narrow join endpoint on 443 via Traefik that only accepts join tokens; the token embeds the CA fingerprint so the agent pins it. Everything else (API, gRPC, Postgres, Docker socket, kube API) stays mesh/localhost-only. |
| D8 | Dashboard bootstrap access | After install the dashboard is reachable on a dedicated **bootstrap port** on the server's address: Traefik entrypoint, HTTPS (default port 8443, configurable via `--port`) with a cert issued by the internal Kubeify CA; the CLI prints the URL and the cert SHA-256 fingerprint (HTTPS is required because session cookies are `Secure`). The kubeify-server process itself still binds only to mesh/localhost; Traefik proxies `/api` and the web app on the same origin. When an admin sets a panel domain in Settings, Traefik routes that domain on 443 with Let's Encrypt; the admin can then disable the bootstrap port. |
| D9 | Control plane placement | The control plane (server, web, bundled Postgres, Traefik) always runs in Docker on the control-plane host(s), outside any Kubernetes cluster, in both modes. |
| D10 | Postgres | Bundled Postgres is a single-node Kubeify-managed container protected by Kubeify self-backups (most efficient and reliable default). Multi-instance HA of the control plane requires an external HA Postgres (connection string); documented, not built. |
| D11 | Docker-mode placement | In Docker mode each app is placed on exactly one server (chosen, or auto-picked by capacity); replicas run on that server. Cross-server spread, failover and load balancing are Kubernetes-mode features. |
| D12 | TLS ownership | The control plane performs ACME (HTTP-01/DNS-01), stores certs encrypted, and distributes them to each Traefik (file provider in Docker mode, Secrets in Kubernetes). Traefik's built-in ACME is not used. |
| D13 | Web runtime | As spec: standalone Next.js build in a container behind Traefik. No auth or business logic in Next.js middleware/server actions. |
| D14 | Clean room | Never open, copy or reference Coolify code, schemas, layouts, naming or UI. |

## Notes

- <a id="n1"></a>**2026-12-02, D8**: until Phase 2 ships the internal Kubeify CA, the
  bootstrap port is served with a **self-signed** certificate generated
  by the installer; the CLI still prints its SHA-256 fingerprint to verify
  on first visit. The decision itself is unchanged: the bootstrap
  certificate moves to the internal CA in Phase 2.
- <a id="n2"></a>**2026-12-02, D8 (after the Phase 2 review)**: the bootstrap port keeps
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
- <a id="n3"></a>**2026-12-02, D10 / spec §1 HA (after the Phase 2 review)**: the mesh
  relay forwards packets between nodes connected to the **same**
  control-plane instance only. Two NAT'd nodes that cannot reach each other
  directly and whose relay streams land on different instances get no
  relayed path until they share an instance (agents reconnect with
  jitter). Accepted trade-off while multi-instance control planes need an
  external HA Postgres (D10) and are not the default; cross-instance
  forwarding is listed under "Not yet built" in `docs/security.md`.
- <a id="n4"></a>**2026-12-02, D7 (after the Phase 2 review): public control endpoint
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
- <a id="n5"></a>**2026-12-02, D11 / spec §5 (after the Phase 3 backend review): build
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
- <a id="n6"></a>**2026-12-02, spec §6 (Phase 5 pending): published-port changes still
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
- <a id="n7"></a>**2026-12-02, spec §5 variables (after the Phase 3 backend review):
  `shared.GROUP.NAME` resolves only through attachment.** A reference
  reaches a group only when the group is attached to the resource being
  resolved (attaching requires `env:read` on the group); otherwise it is
  `reference_group_not_attached` (a warning when written, a refused
  deploy). Writing a reference to a group the author cannot read is
  refused (`reference_group_forbidden`). Groups attach to resources only —
  there is no environment-level attachment, so environment variables that
  reference a group resolve for the resources that attach it. Accepted
  consequence: whoever controls a resource can read the groups attached to
  it (through its own variables or the running container). *Amended
  2026-12-08 (security review):* attaching a group that holds any secret
  variable also needs `env:read_secret` on the group, and a reference to
  a secret variable of a group needs it too (`group_forbidden` /
  `reference_group_forbidden`) — an org Viewer who maintains one project
  could otherwise attach an org group of secrets to their app and read it
  from the container. Attachments are checked when made, not again: a
  secret written later into an already-attached group reaches those
  resources (the write's response warns how many), and groups already
  attached stay when the list is edited. Re-checking at deploy time would
  need the attacher's identity on every attachment and would break
  deploys silently when a secret is added; the group's writers already
  decide what the group holds.
- <a id="n8"></a>**2026-12-02 (after the Phase 3 backend review): deviations kept.**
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
- <a id="n9"></a>**2026-12-03, D4 / spec §5 Sources 1 (Phase 4): GitHub Apps belong to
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
- <a id="n10"></a>**2026-12-04, spec §4 "Controlling what gets deployed" (Phase 4): deploy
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
- <a id="n11"></a>**2026-12-03, short secrets (Phase 3 council review)**: secret values
  shorter than 4 bytes (`MIN_SCRUB_LEN`) are still accepted, but they are
  **not masked in logs**: masking every 1–3 byte string would redact
  ordinary output. The API answers such a write (create, update, import)
  with a warning (`too short to be masked in logs`) that the dashboard
  shows; use longer secrets where log exposure matters.
- <a id="n12"></a>**2026-12-03, `${{ RESOURCE.NAME }}` access (Phase 3 council review)**:
  a reference to another resource's variable needs `env:read` on that
  resource, and `env:read_secret` when the referenced value is secret.
  Checked when the variable is written (`reference_resource_forbidden`,
  422) and again at deploy time: a definition resolves with its author's
  (last writer's) current access or the deploy initiator's; GitHub-triggered
  deploys have no human initiator and use the author's alone. Built-ins
  (`${{ api.KUBEIFY_HOSTNAME }}`) need no access.
- <a id="n13"></a>**2026-12-03, spec §6 / D8 / D9 (Phase 5 routing): who owns 80 and 443.**
  Every server's `kubeify-edge` serves domains on 80 and 443. On a
  control-plane host the installer's Traefik already owns 443 (join, relay,
  bootstrap-time control, the GitHub webhook route) and must keep it, so
  there the edge takes 80 only and the installer's Traefik passes every
  other SNI name through to the edge (lowest-priority TCP router, PROXY v2 so
  allowlists and rate limits see real clients); the agent writes that
  router, the panel domain's routers and the bootstrap gate into the
  installer's dynamic directory. App domains therefore terminate TLS in the
  edge everywhere; only the panel domain terminates in the installer's
  Traefik. Requests without SNI (IP addresses) stay with the installer's
  routers.
- <a id="n14"></a>**2026-12-03, spec §6 (Phase 5): the edge-recreate blip.** Resolves the
  2026-12-02 note for everything but raw ports: domains, redirects,
  middlewares, certificates and backends are dynamic configuration (staged,
  renamed, confirmed) and never restart Traefik — measured: adding domains
  and rolling deploys through a domain under probe loops, zero failed
  requests, same container. Changing the *set of raw published ports* (or
  `web`/`websecure` appearing the first time) still needs a new container:
  Traefik has no runtime entrypoints and Docker cannot bind one host port
  to two containers. The replacement is now prepared first (configuration,
  certificates, networks) and swapped in, so the interruption is the old
  container's stop plus the new one's start — about a second on that
  server, for HTTP domains too (measured 0.7–1 s). Port changes of one
  rollout are applied in one replacement. Accepted; a host-network edge
  with `SO_REUSEPORT` handover could remove it but would address replicas
  by IP (which changes on restart) — not worth it now.
- <a id="n15"></a>**2026-12-03, spec §6 (Phase 5): sslip.io-style fallback off by
  default.** Generated names use the org's or instance's wildcard base. An
  instance admin may enable `<label>.<ip-dashed>.sslip.io` names when there
  is no base: they need no DNS setup, but a third-party DNS service sees
  every lookup and the names are guessable from the IP, and certificates for
  them often fail (shared rate limits), so they are also served over plain
  HTTP (no HTTPS redirect).
- <a id="n16"></a>**2026-12-03, D8 (Phase 5): "disable the bootstrap port" closes it for
  the dashboard, not the socket.** The bootstrap entrypoint also carries the
  agents' join endpoint (installs with `--join-port 0`) and the installer's
  health check, and only the installer may change Traefik's static
  configuration or published ports. Disabling adds a router answering 403
  for everything but `/api/v1/ready`; it requires a passing panel-domain
  check (valid certificate delivered to every control-plane Traefik, HTTPS
  answering with normal verification). Recovery: `kubeify-server admin
  open-bootstrap` inside the server container.
- <a id="n17"></a>**2026-12-03, spec §5 compose (Phase 5): compose `services.<name>.domains`
  is not routed.** That Phase 3 field stays accepted (so stored specs keep
  validating), but routing reads the Domains model only: a compose domain
  names its service and container port there (compose files are not parsed
  for ports). Generated domains skip compose stacks.
- <a id="n18"></a>**2026-12-03, D12 (Phase 5 certificates): how the control plane does
  ACME.** (1) *Account scope*: one ACME account per instance and directory
  URL, chosen by instance admins (Let's Encrypt by default; staging, ZeroSSL
  with external account binding, or any RFC 8555 directory). Rate limits
  and terms are per account and the CA is an infrastructure choice; orgs
  that need another CA upload their certificates. (2) *HTTP-01 responder*:
  the control plane, not the agents. Tokens live in Postgres and any
  `kubeify-server` instance answers `/.well-known/acme-challenge/{token}`
  (multi-instance safe, no agent listens on a port); each Traefik routes the
  path there — over the stack network on control-plane hosts, over the mesh
  from other servers. (3) *Delivery*: per server and Traefik the full set
  as one sealed agent command with a growing revision (convergence: lagging
  online servers get the set, confirmed sets are re-sent every 12 h).
  (4) *Which certificate serves a name*: uploaded first, then exact name
  over wildcard, then longest validity; org certificates never serve
  another org, instance-owned ones serve all. (5) *Expiry alerts*: at 21/7/3/1
  days for uploaded certificates; for ACME certificates only once renewal is
  overdue (a 90-day certificate renewing 30 days ahead never alerts; a
  short-lived one renewed at half its lifetime does not alert on issue).
  (6) *Deleting* a certificate does not revoke it at the CA (the key never
  left Kubeify); unused automatic certificates are not renewed and are
  removed. (7) *DNS-01 providers*: Cloudflare, Route 53 and RFC 2136 (TSIG)
  built in, per org or instance; an org's RFC 2136 server may not point at
  the host, link-local/metadata addresses, the mesh or the internal network.
- <a id="n19"></a>**2026-12-03, D8 (Phase 5 certificates): the panel domain's
  certificate.** Issued like any routed name (instance-owned, HTTP-01; the
  CA reaches the responder through the control-plane host's `kubeify-edge`
  on port 80) and delivered into the installer's Traefik
  (`<config>/certs/managed/`, `dynamic/kubeify-certs.yml`) on every
  control-plane host. It replaces the self-signed certificate **for the
  panel host name only**; the bootstrap port keeps the installer's
  self-signed certificate (it is reached by IP, which public CAs do not
  issue for). The panel switches to 443 / the bootstrap port can be closed
  once the certificate is valid and delivered (see the routing note above).
- <a id="n20"></a>**2026-12-05, Phase 4 review (deploy controls, GitHub): where the review
  left a choice.**
  (1) *Approved requests and the running release*: a request is approved
  against the release that ran when it was made. If another release runs
  at dispatch (a different configuration or image; a redeploy of the same
  snapshot is no change), the request becomes `stale` and has to be
  requested again; an emergency rollback supersedes the resource's
  pending and approved requests.
  (2) *Project policy overrides*: an override that turns a rule off where
  the org has it off too is not stored (it said nothing and would silently
  loosen the rule once the org turns it on). Stricter overrides are kept.
  A loosening applies only with a recorded org-level approval (who saved
  it with `settings:manage` at the org, and when); without one the org's
  toggle wins and the project view lists it as `unapproved`.
  (3) *References in previews*: inside a pull request preview environment
  `${{ RESOURCE.NAME }}` references between its own resources resolve —
  their values were copied under the preview's secret policy, so a fork's
  preview resolves them to empty secrets; the copies keep no author (an
  author's access would let a fork preview resolve the template's
  secrets). Outside the environment nothing is reachable.
  (4) *GitHub deploy ordering*: deploys are idempotent per delivery and
  resource (a later push of an earlier commit deploys again); while a
  deployment runs, one waiting event per resource and branch (or pull
  request) is kept — the latest by receipt — and a waiting deploy that
  gives up after 40 minutes reports `error` on its commit.
  (5) *Webhook replays*: the signature does not cover the delivery ID, so
  signed bodies are deduplicated for 90 days and `push`/`pull_request`
  events GitHub dates older than that are refused.
  (6) *Preview settings* need `settings:manage` (they run pull request
  code with copies of the environment), like the other deploy controls.
  (7) *Registry hosts*: `fd00::/8` other than the AWS metadata prefix is a
  private (ULA) range like `10.0.0.0/8` — allowed unless it is one of
  Kubeify's own networks; Google Cloud's `fd20:ce::/48` metadata range is
  always refused.
- <a id="n21"></a>**2026-12-03, spec §4 / §10 / §12 (Phase 4 council R1, Phase 2 council
  R5): where the council left a choice.**
  (1) *Database create with a deploy*: `deploy` (default true) needs
  `deploy:create` as well as `resource:create`, checked before anything is
  created. When a deploy control refuses that deploy (freeze, sources,
  policy, quota) the database is **still created**: `201` with the
  database and `deploy_refused {code, message}` — not created-and-deployed
  atomically, because the deploy controls run in the shared deploy entry
  point after the resource exists, and a refused deploy (a freeze, an
  approval rule) is often temporary.
  (2) *`pr-` environment slugs are reserved* for pull request previews:
  user environments (create, project create, rename) cannot take them;
  existing ones keep their slug. Environment views carry `preview`
  (from the `github_preview_environments` marker), so the dashboard stops
  guessing from the slug.
  (3) *Ports name GitHub Enterprise Servers*: allowed-source matching uses
  `host:port` for `http(s)` URLs with a non-default port (two servers on
  `ghe:8443` and `ghe:9443` differ); default ports and SSH ports are
  dropped. A rule for such a server must name its port
  (`ghe.example.com:8443/acme/*`).
  (4) *Commit status contexts* are at most 100 characters: longer ones are
  cut and get `~` and a 10-hex hash of the full context (unique, stable).
  (5) *Container start/restart* (one container) run the runtime policy
  against the current release, the quotas, and the desired state (a
  stopped resource is refused: `resource_stopped`); stop/remove stay raw.
  (6) *Quotas count deployments in flight* with their own snapshot's
  replicas and limits; while a rollout runs a resource counts the larger
  of its current release and the deployment in flight. Approved requests
  waiting to dispatch do not count (dispatch re-checks under the lock).
  (7) *Revocation*: a preview-settings change closes the live previews the
  new settings no longer allow, in the same transaction (housekeeping
  catches a racing event); a suspended installation closes its previews,
  drops its waiting deploys and forgets cached app credentials; a
  `pull_request closed` event is processed while suspended (teardown
  only). Finished deployment requests keep their metadata, not their
  sealed secret bundle.
  (8) *Host firewall answers*: accepted but reverted before it was
  confirmed is **unsettled** (`firewall: null`, `firewall_pending: true`
  in `install.json`; the next run asks again), never "declined";
  "confirmed" is printed only when `kubeify-agent firewall confirm` says
  so. A firewall with a failed apply or no backend is not healthy.
  `--firewall=skip` clears the recorded state (keeping a Kubeify firewall
  that is still in force, reported as such) and the firewall never makes a
  skip re-run repair anything; nothing is applied or reverted. Revert
  timers are per apply (`kubeify-firewall-revert-<token>`), so an older
  timer never passes for a newer pending apply's.
- <a id="n22"></a>**2026-12-03, spec §6 / D8 / D12 (Phase 5 review): where the review left
  a choice.**
  (1) *Traefik's file provider renders Go templates*: every dynamic file is
  evaluated as a template before it is parsed, so no user-supplied string
  that reaches a Traefik file may contain `{`, `}` or a backtick (header
  values were the only field that allowed them; hostnames, paths,
  basic-auth users, compose service names and generated names never did).
  On top of validation every file Kubeify writes escapes `{{` (rendered
  literally by the template engine), the agent refuses a routing document
  containing `{{` or any field outside its character set, and it confirms
  a routing change only when Traefik's file provider holds exactly the
  expected routers (rule and service), services and middlewares — nothing
  missing, nothing extra. The Kubernetes path (IngressRoute/Middleware
  CRDs) is not templated, but uses the same validators.
  (2) *Changing the panel domain while the bootstrap port is closed*: the
  new name replaces the current one only once it passes the panel check
  (DNS, a valid certificate on every control-plane Traefik, HTTPS
  answering). Until then it is kept as the *pending* panel domain — routed
  and certified next to the current one — and the change answers `412`;
  saving it again switches. Removing the panel domain reopens the
  bootstrap port as before.
  (3) *Name ownership across organizations*: an org's wildcard
  (`*.base`, or its wildcard base for generated names) may not cover a name
  another org uses, the panel domain, or the instance's wildcard base; an
  org's name may not sit under another org's wildcard or base, or directly
  under the instance's base (generated names live there). Ownership of a
  name is **not** verified: proving control of a domain with a TXT token
  before it can be routed is a later option. Instance DNS providers
  validate org certificates only for names under the instance's wildcard
  base; any other org name uses the org's own providers (or HTTP-01).
  (4) *Preview names and Let's Encrypt limits*: when the instance has a
  wildcard base and an instance DNS provider holding its zone, one
  instance-owned `*.base` certificate (DNS-01) serves every generated and
  preview name under it instead of one HTTP-01 certificate per name.
  (5) *A server removed and joined again*: its new registration starts the
  routing and certificate revisions over, so the agent forgets the
  revisions it applied for the earlier registration when it enrolls (the
  files stay until the new ones arrive).
- <a id="n23"></a>**2026-12-03, spec §7 (Phase 6 workloads): where the spec leaves a
  choice.**
  (1) *Canary error rate*: the share of 5xx answers of the canary's Traefik
  service between the start and end of each step, read from the cluster
  Traefik's Prometheus counters (`traefik_service_requests_total`, port
  9100 through the API server's pod proxy — k3s' bundled Traefik serves
  them). Fewer than `min_requests` (default 20) requests: the step passes on
  pod health. Unreadable metrics (disabled, another port, no proxy
  permission): steps are judged on pod health only and the deployment log
  says so. Pod health = every canary pod ready and no restarts during the
  hold.
  (2) *Blue-green mechanism*: two Deployments (`<slug>-blue`/`-green`) and
  one Service whose selector switches; IngressRoutes target the Service, so
  the switch is one update. The previous color stays at zero replicas as
  standby (an instant switch back on a failing post-deploy hook; a rollback
  to it starts it again). Canary uses Traefik weighted services instead
  (two Services).
  (3) *Pod Security levels*: the namespace *enforces* `baseline` at most
  (`privileged` when a host-escape rule is off) and only *warns/audits*
  `restricted` under `block_root_user`, because one-click databases share
  the namespace and are exempt from that rule. Kubeify's own check enforces
  non-root per workload (`runAsNonRoot`, capabilities dropped).
  (4) *Override patches*: JSON Patch and JSON Merge Patch, not strategic
  merge (it needs the API server's schema; JSON Patch edits lists
  precisely). They are copied into each deployment's snapshot: saving takes
  effect with the next deploy, approvals cover them, rollbacks re-apply the
  release's own patches.
  (5) *Namespace ResourceQuota at twice the Kubeify quota*: rolling surges
  and blue-green run old and new pods together; Kubeify enforces the exact
  quota before each deploy.
  (6) *Kubernetes-mode resources have no server*; their deployments record
  the server that pinned (and built) the image. Pod terminal sessions record
  that server too (the column is required). Pod log lines record the
  cluster ID as `server_id`.
  (7) *Not translated in Kubernetes mode*: compose stacks (refused,
  `compose_not_supported`: deploy each service as a resource), Docker
  restart policies (Deployments always restart pods; hooks and cron pods
  never), per-file owners of file mounts (Kubernetes sets the mode only).
  (8) *Managed registry pulls*: its pull tokens are short-lived bearer
  tokens, which kubelet image pull Secrets cannot carry; external registry
  and per-resource credentials become `dockerconfigjson` Secrets. Pulling
  built images from the managed registry in a cluster needs node-level
  registry configuration (mirror, CA, credentials) from the clusters half.
  (9) *Certificates for names routed only in a cluster*: IngressRoutes use
  the certificates Kubeify holds (uploaded, or issued for names it routes
  on a server, wildcards); automatic ACME issuance for names routed only in
  a cluster needs the routed-hosts registry and HTTP-01 path to cover
  clusters (follow-up with the clusters half). Without a certificate the
  route uses Traefik's default certificate.
- <a id="n24"></a>**2026-12-03, spec §7 cluster lifecycle (Phase 6, clusters half): how
  Kubeify runs k3s.**
  (1) *Ingress*: Kubeify installs and owns Traefik in every cluster
  (namespace `kubeify-system`, pinned CRDs and image, entry points
  `web`/`websecure`, metrics on :9100, no ACME — D12; it serves every
  `traefik.io` object in the cluster, so on an imported cluster that already
  runs a Traefik both controllers see Kubeify's routes) and disables
  k3s's packaged Traefik, so provisioned and imported clusters run the same
  controller and the workloads half emits one kind of route.
  (2) *Load balancers*: ServiceLB (default) or MetalLB in L2 mode with an
  address pool, both for provisioned clusters; MetalLB and the optional
  Longhorn come from their upstream charts through k3s's Helm controller.
  Imported clusters keep their own load balancer; Kubeify installs only
  Traefik there and never MetalLB or Longhorn. Every provisioned node is
  labelled `svccontroller.k3s.cattle.io/enablelb=true|false` explicitly;
  control-plane hosts are never ingress nodes (their 443 belongs to the
  installer's Traefik).
  (3) *etcd*: the first server always runs `cluster-init` (embedded etcd)
  so a one-node control plane can grow to three; control planes of 1 or 3+
  servers, two are refused (no quorum when one fails). Adding one server to
  a single-server cluster is refused; add two at once.
  (4) *Placement on the mesh (D7)*: API server, kubelet, etcd and flannel
  (VXLAN over the mesh interface) bind to the node's mesh address; the API
  server reaches kubelets directly (`egress-selector-mode: disabled`). The
  host firewall lets pod interfaces reach only the API server and kubelet
  ports on the mesh.
  (5) *Credentials*: Kubeify's own service account (cluster-admin, long-lived
  token) instead of k3s's admin client certificate (which k3s rotates on the
  node); the admin kubeconfig crosses the wire once, sealed to a one-time
  key. Separate server and agent join tokens.
  (6) *Imported clusters are read-only* for node lifecycle (no cordon,
  drain, removal or upgrade); Kubeify reads their nodes and deploys into
  them.
  (7) *Environment targets*: an environment is in Docker mode or bound to
  one cluster; the target changes only while the environment is empty (no
  in-place migration of resources between runtimes). The namespace is fixed
  when bound. Clusters belong to the pool: any org may bind an environment
  to any cluster, as with servers.
  (8) *Upgrades*: control plane first, one node at a time, one minor
  version at a time, within the pinned catalogue; a failing node gets its
  previous binary back (kept on the node, no download) and the upgrade
  stops with the cluster `degraded`. A rollback across a minor version is
  best-effort (Kubernetes supports no downgrades); it only happens for a
  node that never became Ready on the new version.
  (9) *`--kubeconfig` at install time* is checked by the preflight only;
  the import itself is done from the dashboard or `POST /clusters/import`
  after setup (the installer has no admin session, and a host-local
  kubeconfig usually names `127.0.0.1`, which the control-plane container
  cannot use).
- <a id="n25"></a>**2026-12-03, spec §8 / D10 (Phase 7, Kubeify self-backups): offline
  recovery key, not an exported master key.** Self-backups (and, when set,
  workload backups) carry their content key wrapped twice: for the instance
  data key and for an X25519 **recovery key** whose private half Kubeify
  never stores (`kubeify backup recovery-key export` shows it once). The
  master key travels inside the self-backup sealed to the recovery key
  only. *Why*: a restore on a fresh machine has no database and no keyring;
  exporting the master key itself would put the root of every stored
  secret into routine circulation, while a separate offline key can be
  rotated without re-encrypting anything and opens nothing but backups.
  Self-backups refuse to run without a recovery key.
- <a id="n26"></a>**2026-12-03, spec §8 (Phase 7): a restore re-runs the installer.** `kubeify
  restore` rebuilds the install state from settings the installer records
  in the database, then runs the regular installer with a hook that loads
  the dump before the server first starts. The installer's version rules
  (no downgrade, upgrade path, same Postgres major) apply unchanged, and a
  restore into a newer release migrates the database on start.
- <a id="n27"></a>**2026-12-03, spec §8 (Phase 7): the new control-plane host takes over the
  lost one.** After a disaster recovery the new host's agent enrolls as a
  new server; the old record is removed (certificate revoked, mesh address
  released), its placements move to the new host and the new host takes
  its name. Resources that ran on the lost host need a redeploy (their
  containers and images were on it); the restore says how many. Other
  servers keep their identity and reconnect on their own, or after
  `kubeify-agent repoint` when the control plane's address changed.

- <a id="n28"></a>**2026-12-03, spec §8 (Phase 7, workload backups): where the spec is
  open.**
  (1) *Pipeline placement*: backups and restores run on the agent of the
  server holding the data (dump → zstd → client-side encryption →
  destinations); the control plane never sees backup data and holds only
  wrapped keys, encrypted destination credentials and history. Shared
  with self-backups through `crates/backup` (`docs/architecture.md`).
  (2) *Consistency*: databases use logical dumps (one snapshot each for
  PostgreSQL, InnoDB, the Redis fork; MongoDB per collection without an
  oplog on a standalone server); volume archives are **crash-consistent**
  (no pause or fsfreeze: the workload keeps running).
  (3) *Destinations*: "local disk" is a directory on a chosen server and
  serves only resources on that server; "another Kubeify server over the
  mesh" is a store served by that server's agent on its mesh address
  (port 8447, mTLS with node certificates plus a per-destination token).
  Endpoints are SSRF-checked; loopback/private endpoints need the instance
  setting `backup.allow_private_endpoints` (metadata addresses never).
  SFTP host keys are pinned explicitly after a connection test (trust on
  first use as a user decision).
  (4) *Restore modes*: `same` and `other` (another existing resource on
  any server or environment of the org, same engine) require typing the
  target's slug and take a safety backup first by default; `new` creates
  a database of the same engine and version (databases only; volumes
  restore into an existing resource). Point-in-time = choosing a backup
  from the list (no WAL/binlog replay).
  (5) *Retention*: union of keep-last-N and newest-per-day/ISO
  week/month (in the policy's time zone), applied per policy after each
  successful backup, across all destinations; manual backups outside a
  policy are kept until deleted.
  (6) *Missed schedules*: a slot more than `missed_after_seconds` late
  (default 1 h), or one whose previous backup is still running, is
  recorded as `backup.missed`; after downtime only the latest slot runs.
  (7) *Kubernetes mode*: superseded by the note "Phase 7, Kubernetes-mode
  backups" below (these backups are no longer refused).
  (8) *Redis/Valkey restores* rewrite the stopped database's data volume:
  the RDB becomes the base of a fresh append-only file (the one-click
  engine runs with `--appendonly yes`, which ignores a plain `dump.rdb`
  when no AOF exists) and `dump.rdb`.
  (9) *Test images*: `mirror.gcr.io` does not carry `minio/minio`; the
  integration tests use a pinned community MinIO server build
  (`sourcemation/minio@sha256:5380…`) and `mirror.gcr.io/atmoz/sftp`.
- <a id="n29"></a>**2026-12-03, D7 / D12 / spec §7 (Phase 6 finish): built images on
  nodes, certificates for cluster-only names, ingress class.** Resolves
  (8) and (9) of the Phase 6 workloads note.
  (1) *Node pulls from the managed registry*: one node credential per
  provisioned cluster (basic auth in each node's `registries.yaml`, 0600),
  exchanged at `/registry/token` — the registry's realm, served by
  `kubeify-server` and routed only by the control-plane Traefik's `mesh`
  entrypoint — for five-minute **pull** tokens limited to the repositories
  of resources in environments bound to that cluster. Rotated every 30
  days by a `reconfigure` cluster operation (node by node; k3s restarts on
  each, pods keep running); the previous credential stays valid until
  every node has the new one (at most 7 days); cluster deletion revokes
  it. Chosen over per-namespace pull Secrets because kubelet Secrets
  cannot carry the registry's short-lived bearer tokens, and over a
  kubelet credential-provider plugin because k3s already renders
  `registries.yaml` into containerd's configuration.
  (2) *Imported clusters*: no managed-registry pulls. Their nodes are not
  on the mesh and do not trust the internal CA, and D7 keeps the registry
  mesh-only, so a robot credential would not help; deploying a
  managed-registry image there is refused with a plain reason and orgs
  use an external registry (`PUT /orgs/{id}/registry`), whose credentials
  become per-resource pull Secrets.
  (3) *Token endpoint over plain HTTP on the mesh*: like the HTTP-01 mesh
  route (Phase 5). The mesh is encrypted and peer-authenticated, pods and
  workload containers never reach that port, and the credential is
  scoped, short-lived in effect and rotated; a TLS listener of its own
  (another internal-CA certificate, another passthrough route) would add
  moving parts without protecting anything the mesh does not already.
  (4) *HTTP-01 for names routed only in a cluster*: the narrowest way for
  the cluster's Traefik pods to reach the responder is the node, not the
  pods: the agent on every k3s node runs a relay on `<mesh address>:8448`
  that forwards only challenge `GET`s (base64url tokens, rebuilt
  requests) to the control-plane hosts' mesh entrypoints and returns only
  key authorizations. The host firewall lets pods reach the mesh on 6443,
  10250 and now 8448; everything else on the mesh stays dropped. The
  reconciler keeps a constant `kubeify-acme-http01` IngressRoute (priority
  1 000 000, above every rendered route; patches cannot raise a route to
  it) to a selector-less Service whose EndpointSlices list the Ready
  nodes, and registers the cluster's TLS names
  (`set_cluster_routed_hosts`); certificates are delivered as TLS Secrets
  by the renderer (renewals within a pass, removal prunes the Secret).
  The agent therefore listens on one port on k3s nodes (it listened on
  none before). Imported clusters keep using uploads or DNS-01.
  (5) *Ingress class*: Kubeify's Traefik serves only routes annotated
  `kubernetes.io/ingress.class: kubeify` and the renderer annotates every
  IngressRoute (imports that keep their own controller get no
  annotation), so two Traefiks in one cluster never serve the same route.
  Revises the clusters half's note (1) ("serves every `traefik.io`
  object").
  (6) *No two-node test on vps3 yet*: a second node must be a Kubeify
  server (the agent under systemd, its own WireGuard interface, its own
  `inet kubeify` nftables table, k3s's iptables chains and CNI links). A
  privileged container on vps3 shares the host kernel's network state, so
  its "node" would rewrite the first node's firewall table and k3s rules
  rather than be a second host — not a faithful test, and a risk to the
  test server. Worker join and node-by-node upgrades stay covered by the
  single-host run (`remote-clusters.sh`, upgrade of the one node) and unit
  tests of the plan; a real two-host run needs a second disposable server.

- <a id="n30"></a>**2026-12-03, spec §8 (Phase 7, Kubernetes-mode backups): where the
  pipeline runs, what the cluster sees, snapshots.** Supersedes (7) of the
  workload-backups note above, which refused these backups.
  (1) *Pipeline placement*: unchanged from Docker mode: dump/archive →
  zstd → client-side encryption → every destination runs on a Kubeify
  **agent** (the "runner": a server that is a node of the cluster, k3s
  servers first; else the server that pinned the resource's release; else
  any online server). It reads the data with `pods/exec` against the
  cluster's API server. Chosen over a Job running a Kubeify helper image
  (would need an image every cluster can pull and the content key and
  destination credentials inside the cluster, even if only in a
  short-lived Secret) and over streaming through the control plane (it
  would see backup data; local-disk and mesh destinations would not work).
  (2) *What the cluster holds*: no secret of Kubeify's. Per run, the
  control plane (cluster admin) creates a ServiceAccount, a Role allowing
  only `pods/exec` (`create`, `get`) on the named pods, and a RoleBinding,
  and mints a TokenRequest token (≤ 5 h, never stored in a Secret) that
  goes to the runner in the sealed command; it deletes the ServiceAccount
  (revoking the token) when the run ends, and sweeps leftovers of dead
  runs by their `kubeify.dev/expires-at` annotation. Dump credentials stay
  in the database pod's environment, as in Docker mode. The runner must
  reach the API server at the address Kubeify uses.
  (3) *Consistency and restores*: databases dump in their StatefulSet pod
  (same commands and consistency as Docker mode); claims are archived
  with `tar` from a read-only busybox helper pod on the claim's node
  (**crash-consistent**). Restores over data (Redis/Valkey, volumes) scale
  every StatefulSet/Deployment mounting the claim to zero, rewrite it from
  a read-write helper pod and scale back; the reconciler leaves the
  environment alone while a restore is queued or running. Unlike Docker
  mode the workload is stopped **before** the agent downloads and
  verifies the backup (the agent cannot scale workloads); nothing is
  written until verification passed, and a failed verification scales
  back. `new` restores of volume backups create a `volume` resource and
  its claim (Kubernetes environments only). Restores across modes work
  (dump formats are identical).
  (4) *Restore tests*: a throwaway namespace (PSA baseline, deny-all
  NetworkPolicy, generated credentials in a Secret, no token) with the
  engine's pod; Redis RDBs are seeded through an init container before the
  server starts. The namespace is deleted afterwards.
  (5) *CSI snapshots* (`method: snapshot`, volumes only, opt-in): a
  VolumeSnapshot with the class of the claim's CSI driver (refused with
  the reason when the cluster has none). Snapshots stay in the cluster —
  usually on the same storage system — so they are restore points, not
  off-site backups: no destinations, no Kubeify encryption, no restore
  tests; they restore only within their namespace (the claim is replaced
  by one restored from the snapshot, after a safety snapshot).
  (6) *Transient image-pull errors* (found while fixing
  `kubernetes_workloads_end_to_end`): rollouts no longer fail on the
  first `ErrImagePull`/`ImagePullBackOff` when the registry rate-limited
  or briefly failed (HTTP 429/5xx, timeouts): the kubelet retries with
  backoff and the rollout waits until its deadline. Missing images, bad
  names and refused credentials still fail at once. The test's flakes
  were `mirror.gcr.io` 429s ("Quota exceeded … per minute") on the Redis
  image, not memory limits (the exit 137 in its log is the deliberately
  crashing canary).
- <a id="n31"></a>**2026-12-03, spec §9 / D11 (Phase 8, host maintenance): where the spec
  leaves room.**
  (1) *"Drain or migrate" in Docker mode* is an ordered, verified planned
  outage: D11 puts every app on exactly one server, so there is nowhere to
  migrate it. Docker/containerd updates and reboots stop the server's
  running resources apps first and databases last, apply the change, start
  them databases first and wait until each is healthy; the plan lists every
  affected resource and needs the server's name typed. "Migrate" exists in
  Kubernetes mode only: nodes drain through the Eviction API (pods move;
  PodDisruptionBudgets hold), and k3s itself is upgraded with the Phase 6
  node-by-node primitive (one minor version at a time).
  (2) *Kernel updates only stage the package*; a reboot is its own run,
  created only with the server's name typed (`POST /servers/{id}/reboot`).
  Nothing reboots automatically, also not inside a maintenance window.
  (3) *Who*: every change needs `instance:servers`. The org permission
  `server:manage` is not used for host maintenance: servers are an
  install-wide pool (D4) and one server runs every org's workloads, so an
  org admin cannot schedule outages for other orgs. Reads follow the pool
  (`server:read` on any org).
  (4) *Rollback*: packages roll back to the versions installed before the
  run, from package files the agent saved before the change (`apt-get
  download` / `dnf download`), falling back to the repository. The agent
  rolls back by itself when the change or its local check fails (the
  control plane may be down while Docker restarts on its host); the control
  plane rolls back again when its own verification (agent back, Docker,
  workloads that were healthy, edge) regresses against the baseline it
  took before the run. Problems that existed before a run never fail it.
  Traefik has nothing to roll back to (the image is pinned by the release)
  and k3s rolls back inside its cluster operation.
  (5) *The Kubeify agent item* is shown in the Updates list (installed vs
  the newest verified release on the instance's channel) but updated by
  Kubeify's own release process (self-update: signed manifests, batches),
  not by host-maintenance runs.
  (6) *Concurrency*: "one server at a time across a cluster" applies per
  group — each cluster, and the Docker-mode pool as one group — with an
  instance-wide `concurrency` (default 1). Window runs start inside an open
  window when their group has a slot and are never interrupted when the
  window closes; a window closed before they started moves them to the
  next one. A server without own windows uses its cluster's.
  (7) *Prune selection*: Kubeify's leftovers (unused images of earlier
  releases on the server, finished helper containers) and the Engine's
  unused build cache are pre-selected; images and containers Kubeify did
  not create are listed but only removed when the admin checks them; volumes
  are never pre-selected and each needs its name listed plus a typed
  phrase. Images of retained releases and rollback targets, pinned system
  images and volumes of live resources are never offered.
  (8) *Events* (`update.available`, `update.succeeded`, `update.failed`,
  `disk.low`) are system audit entries on the server, like Phase 7's backup
  events, so Phase 9's notifications subscribe to one stream; the server
  event list (`server_events`) is unchanged.
  (9) *Not in the dashboard yet*: the instance policy (concurrency,
  detection interval, disk threshold) and scheduling a reboot for the
  window are API-only (`PUT /host-maintenance/policy`,
  `POST /servers/{id}/reboot {when: window}`); cluster windows are API-only
  too (the server page shows them as "From its cluster").
- <a id="n32"></a>**2026-12-03, spec §1 "Updates for Kubeify itself" / D6 / D9 / D10
  (Phase 8, self-update): where the spec is open, and the deviations.**
  (1) *Discovery*: releases are found through an unsigned channel pointer
  (`<base>/download/channel/<stable|beta>.json`, published by the release
  workflow on a fixed `channel` pre-release), then the versioned manifest
  and its minisign signature are fetched and verified with the embedded key.
  The pointer is not trusted: updates only move forward and only to signed
  releases (a lying source can hide a release, not substitute one). Beta
  follows the newer of the stable and beta pointers. Air-gapped installs
  upload the manifest (verified the same way).
  (2) *cosign*: the updater does not verify cosign signatures of images —
  keyless verification needs Sigstore/Rekor online, which air-gapped
  installs lack. Images are bound to the release by their digests in the
  minisign-signed manifest and always pulled by digest; cosign stays the
  manual verification path (`docs/release.md`).
  (3) *Expand/contract*: a migration is contract only with the marker
  `-- kubeify:phase=contract` (default expand; a test refuses unmarked
  destructive statements in new migrations). Starting instances apply
  expand migrations only (a fresh database gets everything); contract
  migrations run after every control-plane instance runs the new release,
  and are the point of no return for rollbacks.
  (4) *Single host vs several*: the host side is the new release's own CLI
  (`kubeify update` → `update-stage expand` → `install`), started by the
  host's agent as a transient systemd unit, because the server container has
  no Docker socket (D7) and only the new release knows its stack. On a
  single host the swap is the installer's readiness-gated container
  recreate: the API is unavailable for that swap (seconds to a minute) and
  "never zero healthy instances" is met by the automatic rollback to the
  previous containers; with several control-plane hosts (D10: external
  Postgres) one host is replaced at a time and only while another instance
  is live.
  (5) *Health and rollback*: after a host reports success the control plane
  waits (`updates.health_timeout`, 10 min) for a live instance on the new
  release and the host's agent reconnected on it; otherwise it runs
  `kubeify rollback` on that host and every host updated before it. The run
  ends `rolled_back`. Agents are not rolled back with the control plane
  (a newer agent works with the older control plane: the protocol is
  additive).
  (6) *Agents*: each agent downloads its binary from the release source
  (so remote agents of an air-gapped install need an `http(s)` mirror; a
  `file://` mirror works for the control-plane host only). A canary of one,
  then batches; the rollout stops past the failure threshold, and failed
  agents restore their previous binary by themselves (watchdog, 5 min).
  "Update this agent" runs in the background of the instance that received
  it (not a durable job); the agent's own watchdog covers an interruption.
  (7) *Self-backup pre-flight*: required by default (24 h); an
  administrator may start anyway with a reason (audited); automatic updates
  take a self-backup first; `kubeify update` has `--skip-backup-check`.
  (8) *Window*: weekly ISO weekdays (none = every day), a local start time
  and a length in an IANA zone (DST: jiff's compatible rule); a release
  whose update failed or rolled back is never retried automatically.
  (9) *Not built*: a signed key-transition record for minisign key
  rotation (older installs reinstall with `install.sh` after a rotation);
  the second control-plane instance is still added by hand
  (`docs/install.md`).
- <a id="n33"></a>**2026-12-03, spec §11 / §3 / §4 (Phase 9, notifications): where the
  spec leaves room.**
  (1) *Outbox, not a bus*: every source calls `notify::emit` inside the
  transaction that records the change (and its audit entry); a
  leader-elected dispatcher (`LISTEN` + a sweep) plans deliveries in one
  transaction per event and queues `notify.deliver` jobs. Delivery is
  at-least-once (a send right before a crash can repeat); webhooks carry a
  stable `X-Kubeify-Delivery` for receivers to dedupe.
  (2) *Security alerts stay mailed directly*: the account's own security
  mail (new sign-in, factor added, two-factor off, token created, repeated
  failed sign-ins) keeps going out from the sign-in flows, always on, as
  before; the same changes now also emit `security.*` events that org
  rules may route to channels (orgs the account belongs to). They are
  never personal deliveries, so nobody gets them twice. Network-wide
  brute-force alerts (no account) stay admin mail only.
  (3) *Rules*: one rule per channel at the org level (also covering events
  outside projects) and optionally per channel and project, replacing the
  default for that project (`events: []` mutes). Project rules need
  `notification:manage` or `project:update` (they can only route the
  project's own events to channels an admin created); org rules and
  channels need `notification:manage`.
  (4) *Personal email* is opt-in per kind (default: `approval.requested`
  for people who may approve, `notification.channel_disabled` for
  notification managers) and always filtered by the central policy; there
  is no personal Slack/Telegram (channels are org objects). One address
  per email channel (team lists cover several people).
  (5) *Which "update available"*: both host updates (`update.available`,
  Phase 8 detection) and Kubeify releases (`kubeify.update_available`,
  instance admins). *"Server offline"* is announced once a server has
  stayed offline for the heartbeat grace (`3 × heartbeat + 5 s`), once
  per outage; flapping within 15 minutes is coalesced per target.
  (6) *Official hosts*: Slack and Discord URLs must be on their official
  hosts over HTTPS (`notifications.official_hosts_only`, on by default);
  generic webhooks may use `http` for LAN receivers but never loopback,
  link-local/metadata or Kubeify's private networks.
  (7) *Not built*: digests, quiet hours, per-user chat channels, PagerDuty
  and similar integrations (a generic webhook covers them).

- <a id="n34"></a>**2026-12-03, spec §4 / §7 (Phase 6 independent review fixes): override
  allow-list, cluster isolation, declared deviations.** Supersedes (2) and
  (4) of the Phase 6 workloads note where they differ, (5) of the clusters
  half's note for new clusters, and corrects (5) of the Phase 6 finish note.
  (1) *Override patches are an allow-list*, not a deny-list: only
  annotations and labels (no Kubeify, Kubernetes, Traefik, k3s or MetalLB
  keys), container `resources` and probe timing, termination grace,
  `affinity` (no `node-role` keys or `matchFields`), topology spread,
  `tolerations` (none of every taint or of control-plane, critical-addon,
  unschedulable or Kubeify taints), rollout and history settings, HPA
  `metrics` (no `External`) and `behavior`, and claim storage increases
  (the table in `security.md`). Everything else — images, commands,
  environment, volumes, security contexts, service accounts, priority,
  node pinning, Service/IngressRoute/Middleware/NetworkPolicy/PDB specs —
  is refused naming the JSON pointer; Secrets, ConfigMaps, the namespace,
  its ServiceAccount, quotas and Jobs cannot be targeted. Final checks of
  every rendered set (release images only, pinned under
  `require_pinned_digest`; only the resource's own Secrets; no Service
  `externalIPs`/`externalName`/load balancer fields) and the allowed
  sources run on every deploy. Stored patches that cannot be read fail the
  release instead of being dropped.
  (2) *CVE-2020-8554*: provisioned servers enable `DenyServiceExternalIPs`
  (with k3s's `NodeRestriction`, which a configured value would replace);
  earlier servers get it on their next reconfigure or upgrade. Published
  ports below 1024 or in the reserved set are refused, so no LoadBalancer
  address captures the mesh entrypoint either. **Deviation kept**: the
  registry token realm stays plain HTTP on the mesh (finish note (3)):
  with Service addresses closed, the only remaining path is the
  WireGuard-encrypted mesh itself; containerd would verify a TLS realm
  with the registry's CA, but serving it needs a TLS router and an
  internal-CA certificate on the installer's Traefik — revisit with that.
  (3) *Instance-owned certificates stay in the ingress namespace*
  (`kubeify-system`) behind Traefik's `default` TLSStore, selected by SNI;
  tenant namespaces only ever receive their org's certificates.
  **Deviation**: imported clusters get no instance certificates (their
  ingress namespace is not Kubeify's); names covered only by one use the
  cluster's default certificate there.
  (4) *Preemption*: a `kubeify-priority` quota of zero pods per
  namespace, scoped to the PriorityClasses above the cluster's default
  (the system ones always).
  (5) *Deploy runs and the reconciler* share a per-resource Postgres
  advisory lock (session lock on a detached connection; a lost holder's
  connection closes and releases it); the reconciler only tries it.
  (6) *Blue-green*: the previous color keeps its pods until the
  post-deploy hook passed (instant switch back; a rollback switches the
  Service only to a ready color), then goes to zero. Quota headroom (twice
  the Kubeify quota) covers the overlap.
  (7) *Disruption budgets* select only the serving workload's pods (no
  hook, cron or standby pods) and are not patchable. A drain on a node
  whose pods cannot move anywhere (single-node clusters, every other node
  cordoned or not Ready) deletes PDB-protected pods with a warning rather
  than stalling an upgrade until its timeout.
  (8) *Published ports on provisioned clusters*: the control plane keeps a
  per-cluster registry (resources with a workload on the cluster, saved
  specs) sent to every node with `reconfigure` (`K3sInstall.public_ports`);
  the nodes' firewalls open them like Docker-published ports, so a port
  opens within a clusters-leader round of the deploy. A port is published
  by one resource per cluster (`port_conflict`). A published port in the
  node port range (30000–32767) is also the Service's node port, so it
  answers on every node even where ServiceLB does not serve (control-plane
  hosts); without a load balancer only that range is accepted. Two deploys racing for the same port are not serialized
  (the second one's LoadBalancer stays pending; noted, not fixed).
  (9) *Namespaces* are unique per cluster (index on `(cluster_id,
  cluster_namespace)`, soft-deleted environments included; a contract
  migration, since only the bind API's own choice can clash); a taken short
  name falls back to a 12- then 32-hex suffix.
  (10) *HTTP-01 relay*: 8 connections per source address, 2 s for the
  request head.
  (11) *Kubeify's service account* in new provisioned clusters is bound to
  the scoped `kubeify-control-plane` ClusterRole (no `*`, no `escalate`,
  `bind` or `impersonate`). **Deviation**: clusters provisioned earlier
  keep `cluster-admin` until provisioned again (Kubeify does not downgrade
  its own access in place), and the role stays broad where Kubeify needs
  it (Secrets, pods/exec, CRDs, ClusterRoles, k3s HelmCharts — whose
  controller is cluster-admin itself).
  (12) *Traefik's class filter* covers IngressRoutes only: Middlewares,
  TLSOptions, TLSStores, TraefikServices and ServersTransports are read
  from every namespace whatever their annotation. Tenants cannot create
  those kinds, Middleware specs are not patchable, references cannot cross
  namespaces, and the `default` TLSStore is Kubeify's.
  (13) *Deferred*: egress isolation between namespaces (pods may still
  open outbound connections anywhere the cluster network allows; Kubeify's
  NetworkPolicies restrict ingress only).
- <a id="n35"></a>**2026-12-03, spec §8 / §1 "Updates for Kubeify itself" / §9 (Phases 7–8
  independent review fixes): where the fixes chose or deviate.**
  (1) *Self-backup authenticity*: manifests are signed with an Ed25519 key
  generated with each recovery key; the control plane keeps it encrypted
  (instance data key, bound to the recovery key ID) and passes it to the
  control-plane host's agent inside the sealed backup command, which signs
  the manifest it writes (that agent already receives the CEK and dumps the
  database, so it gains no new capability). The verify key travels in the
  exported key text (`KUBEIFY-RECOVERY-2-…`); for keys set through the API
  it is shown once more in the dashboard and goes into the key file as a
  second line. Pre-release format bump: v1 key texts and unsigned
  backups are refused with an explanation (no migration path).
  (2) *Contract migrations* wait for every control-plane host's agent
  version and every instance row (stale ones too, until purged). The
  server-side step waits up to 30 minutes, then is **skipped** (the run
  succeeds, the migrations run with the next update) instead of failing the
  run; the audited override applies only to offline control-plane hosts.
  `kubeify update` on a host never runs them while another host lags (it
  says so and leaves them to the control plane).
  (3) *Rollback on the host*: the agent records a dashboard-run contract
  through `kubeify update-stage contract-applied` (best effort, logged on
  the run); `kubeify rollback` also asks the control plane and fails closed
  without `--force`.
  (4) *Agent update guard*: a transient `systemd-run --on-active` timer
  armed by the old binary before the swap runs the kept previous binary as
  `kubeify-agent update-guard`; if the timer cannot be armed the update is
  refused. Hosts without systemd keep only the in-process watchdog (they
  cannot be updated from the control plane anyway).
  (5) *Retention per destination copy* applies to workload backups and to
  Kubeify self-backups (a self-backup's copies removed by retention are
  marked in its per-destination outcome). CSI snapshots form one group.
  (6) *Prune vs restore*: a `pruning_at` marker set under the backup row's
  lock; a restore test that is merely `pending` also holds the backup.
  (7) *Migration rules*: two constraints of
  `20270130090000_kubernetes_backups.sql` (on a column added in the same
  statement with a default) are allow-listed in the test with their
  reasons instead of an `expand-safe` comment, so the already-applied file
  keeps its checksum.
  (8) *Local/mesh destinations*: servers are a shared pool with no owner
  org, so the "unless the server is dedicated to that org" case does not
  exist yet; org-scope local/mesh destinations always need
  `instance:servers`. Disaster recovery reads a copy from any non-system
  path (the stricter roots apply to destinations Kubeify writes to).
  (9) *Proxy variables*: fixed for the S3 client (the only reqwest client
  behind the backup SSRF guard). The notifications client
  (`crates/server/src/notify/net.rs`, Phase 9) also resolves through a
  guarded resolver but honours proxy variables; left to that phase's owner.
- <a id="n36"></a>**2026-12-03, Activity feed and phone layouts (Phase 9)**: (1) *One
  feed*: `/projects/{id}/activity` is the project's only history page; the
  overview shows its latest eight items and links to it. Per-resource lists
  that are needed to act stay (Deployments as rollback targets, backup
  points as restore sources, the approvals inbox as a work queue, the
  server update history); the org/instance audit log stays for
  `audit:read` (request details, diffs, export). (2) *Kinds*: deploys,
  approvals, config, domains, backups, mapped from action families in
  `ActivityKind` (`crates/server/src/api/activity.rs`), filtered in SQL
  along with environment and actor so pages stay full. (3) *Certificates*
  are org objects; their events join a project's feed only when every name
  the certificate covers is one of that project's domains, and count as
  project-wide (no environment). A certificate shared across projects shows
  in none of them. (4) *Variable events* expose the variable's name
  (`metadata.variable`), never its value. (5) *Touch targets*: on phones
  and coarse pointers every control is 44px through `--control-height`;
  desktop density is unchanged. Inline links inside sentences are exempt
  (WCAG 2.5.8), standalone links grow their hit area without moving.
  (6) *Dialogs* are full-screen sheets below 768px. (7) *Sentence case*
  stays over the Vercel guideline's Title Case (owner's direction, 01-mono).
- <a id="n37"></a>**2026-12-03, spec §2 / §10 / D4 / D5 (Phase 10 security review fixes,
  auth and mesh)**: (1) *Joining an org needs consent.* Adding an existing
  user (`POST /orgs/{org}/members`) creates an invite instead of a
  membership; the person accepts under Account → Invitations (verified
  email required) or with the emailed link, or declines. The same answer
  is given whether or not an account exists. (2) *Self sign-up always
  verifies the address*: `open` registration without a mail provider is
  refused (`412 mail_not_configured`) like `email_domain`; an
  instance-admin approval queue was considered and rejected as more moving
  parts for the same guarantee. Accounts created by earlier releases
  without verification keep working but cannot accept invites from the
  account page until they verify. (3) *Invites follow their inviter's
  rights*: acceptance re-runs the role-assignment check for the inviter,
  and removing or downgrading a member revokes the pending invites they
  could no longer grant. (4) *Subject security events* reach only orgs
  where the person holds `member:manage` or `audit:read` (plus their own
  email). (5) *`GET /jobs/{id}`* is always served, authorized through the
  object that owns the job; the other job routes stay development-only
  and need an instance admin. (6) *Build networks per org*
  (`kubeify-build-<org>`, `kubeify-build-system` for org-less helpers);
  the shared `kubeify-build` network goes once idle daemons move. (7) *The
  stack's edge network has a fixed subnet* (`10.213.38.0/24` by default,
  the existing one is kept on upgrade) and both stack subnets go into
  `agent.mesh.avoid_cidrs`; the SSRF guard also refuses the control-plane
  host's own addresses (reported by its agent with the host facts) and
  NAT64 forms, honours the port of `host:port` allowlist entries and fails
  closed. (8) *Agent switches* `allow_host_shell` and
  `allow_privileged_workloads` in `agent.toml` default to `true` (the
  installer does not know which servers will be shared; single-tenant
  installs keep working unchanged) and are the documented hardening for
  servers shared between orgs. (9) *Panel CSP* is set per request by the
  web app's proxy (nonce; the pages render per request), HSTS only on the
  panel domain (Traefik), never on the bootstrap port.
- <a id="n38"></a>**2026-12-04, spec §4 / §7 / D11 (Phase 6 council round 1 fixes, with
  Phase 10 security review B #1, #2, #5): dedication, isolation, Kubeify's
  cluster credential.** Supersedes (7) "clusters belong to the pool" of the
  clusters half's note where it differs, (8), (10), (11) and (13) of the
  Phase 6 independent review fixes note.
  (1) *Dedication, an instance ceiling for host-escape rules*: servers and
  clusters get an optional `dedicated_org_id` (set with `instance:servers`).
  Privileged, host network, host paths and runtime sockets may be turned
  off by an org or project policy only for workloads on a target
  dedicated to that org; on shared targets they always apply and the
  deploy is refused saying so. A dedicated server takes only its org's
  resources and builds, a dedicated cluster only its org's environments;
  dedicating is refused while another org uses it. *Why explicit even for
  single-org installs*: "one org ⇒ dedicated" would widen silently when a
  second org is created; the instance admin dedicates in one step instead.
  Dedicating the control-plane host is allowed with a warning (its org's
  admins could take over the instance). Paths under `/proc`, `/sys`,
  `/dev` are refused everywhere; the agent re-checks host mounts after
  resolving links.
  (2) *Egress* (no longer deferred): each namespace gets `kubeify-egress`
  — own namespace, cluster DNS, and anywhere except the pod and Service
  networks, Kubeify's mesh and cloud metadata. Still reachable: the
  internet, the nodes' public and LAN addresses and other LAN machines;
  a new pod's first seconds (kube-router programs it asynchronously).
  Longhorn runs with its chart's NetworkPolicies. The host firewall drops
  forwarded traffic from every container and pod bridge to metadata
  addresses (Docker and k3s alike; Azure's `168.63.129.16` except DNS).
  (3) *Published ports* come from each resource's deployed release (saved
  specs never reach the nodes; ports the checks refuse are left out) and a
  stopped resource keeps its ports (its `-public` Service keeps the node
  port). Saves in Kubernetes environments refuse reserved, privileged and
  (without a load balancer) out-of-range ports, and slugs ending in a
  generated suffix (`-public`, `-blue`, `-green`, `-canary`, `-pull`,
  `-env`, …); every apply refuses objects another resource of the
  namespace owns. The publish race of two concurrent deploys stays
  (noted, not fixed).
  (4) *Override patches per release*: each track runs its own release's
  main-workload patches (canary, stable, each color); other patches come
  from the primary track's release; color- and canary-targeted patches
  are stored as the main workload's. A switch waits for the new workload
  again before it counts; a blue-green roll-back whose two-color layout
  cannot be applied falls back to restoring the previous release alone.
  Affinity patches may not require node-identity keys or name other
  namespaces.
  (5) *Kubeify's credential in provisioned clusters*: TokenRequest tokens
  (90 days asked, renewed by the clusters leader 30 days before expiry with
  a self-only Role), no `service-account-token` Secret. Legacy clusters
  move over on their next reconfigure (queued automatically) with the
  first server's admin kubeconfig, sealed as at install; their
  `cluster-admin` binding stays (deviation kept), clusters on the scoped
  role get its current rules then. The scoped role now includes
  `serviceaccounts/token` (`create`): the Phase 7 per-run backup grant
  needs it and failed without it (found by the new k3s test).
  **Deviation**: Traefik keeps cluster-wide Secret read (it serves TLS and
  basic-auth Secrets of every namespace).
  (6) *Imported clusters keeping their own Traefik*: allowed only with its
  namespace and ingress class and when the `traefik.io/v1alpha1`
  IngressRoute/Middleware CRDs and a Traefik pod are there; otherwise the
  import is refused (`ingress_not_compatible`). Reinstalling Kubeify's
  components switches such a cluster to Kubeify's Traefik.
  (7) *Leftovers*: a failed first release removes its objects (claims
  stay); teardowns without a recorded release use the environment's
  cluster; hard deletes write `k8s_purges` rows (triggers) that the k8s
  leader works off (a resource's objects and claims; a purged
  environment's namespace, only when labelled as that environment's).
  (8) *HTTP-01 relay*: 6 connections per source, 24 per source network,
  16 slots kept for sources holding fewer than two. (9) *Smaller fixes*:
  admission plugins merge into existing `kube-apiserver-arg` lists; canary
  error rates sum every routed port; drains re-check where pods can go on
  every retry; events match by owner, not slug prefix; the YAML view and
  validation use the cluster's high PriorityClasses; environment objects
  are re-applied once per environment and reconciler pass; prefix-less
  annotation and label keys naming a reserved owner are refused; the
  claim browser is a documented root exception (`DAC_OVERRIDE` only).
  (10) *Not done*: a two-node vps3 run (unchanged, finish note (6)).
- <a id="n39"></a>**2026-12-04, spec §8 / §1 "Updates for Kubeify itself" / §9 (Phases 7–8
  council round 1 fixes): where the fixes chose or deviate.**
  (1) *Mesh store root*: the mesh backup store opens its namespaces under
  the agent's state directory with the program-chosen-root constructor;
  the user-input root rules (which refuse `/var/lib/kubeify-agent`) apply
  to destinations an operator names, not to this directory.
  (2) *Host maintenance without a baseline*: a run whose agent does not
  answer the baseline health check fails before any change
  (`baseline_unavailable`, "cannot verify; nothing was changed") instead
  of verifying against an empty baseline. A resumed package step keeps the
  original versions: the agent never overwrites a saved original of the
  same run, reports changes against it, and the control plane keeps the
  first changes it saw in the step's data.
  (3) *Stale prune markers*: a prune refreshes `pruning_at` after every
  copy; a marker older than one hour belongs to a prune that died. The
  scheduler clears it (the backup is usable again, retention retries), and
  a new prune of that backup takes it over. A fresh marker answers "in
  progress" (`DELETE` → 409), never "already pruned". Archives left
  without any stored copy (their destinations were deleted) are marked
  pruned by retention. Restore tests and self-backups whose job died are
  failed by the same sweeps.
  (4) *One update per agent*: the agent takes an exclusive `flock` on its
  self-update directory for a swap or rollback and refuses a swap while a
  `pending` marker exists; the control plane claims a server's agent with
  a conditional transition (`updating` rows are not taken over unless they
  belong to the same run or are older than an hour) and refuses "Update
  this agent" while an update run is active.
  (5) *Agent outage tolerance*: when no control endpoint accepts a TCP
  connection, a new agent past its confirmation deadline keeps running for
  up to 30 more minutes (control-plane outage, not the binary's fault); it
  records that in its marker, and the external systemd guard leaves a
  binary alone whose watchdog wrote the marker within the last minute.
  Agents without systemd need an external supervisor that restarts the
  process (the watchdog exits for a rollback; nothing restarts it
  otherwise).
  (6) *Signed self-backups only*: the control plane checks the returned
  manifest's signature against the current verify key; an unsigned or
  wrongly signed backup (an agent built before signing) fails, its copies
  are removed, and it never counts for the update preflight. The
  control-plane agent must run at least `MIN_SIGNING_AGENT` (0.1.0; an
  unknown version passes and the signature check decides).
  (7) *Unmanaged upgrades* (`install.sh` / `kubeify install` with a newer
  release) run contract migrations only on a single control-plane host
  whose gate (the control plane's own `contract_blockers`, reported by
  `update status`) is clear within two minutes; otherwise they stay
  pending for the control plane or the next `kubeify update`.
  (8) *Host replacement lease* (**deviation** from "a shared advisory
  lock"): `kubeify update` holds no database connection across its stages,
  so it takes a lease row (3 h, given back at the end) checked under a
  transaction-level advisory lock; dashboard runs that replace
  control-plane hosts (`update`, `rollback`) take the same lock and refuse
  while the lease is held, and the lease is refused while such a run is
  active or when replacing this host would leave a multi-host control
  plane without another healthy instance. `--force --reason` skips the
  guards (audited `self_update.cli_forced`). Without the lease command, an
  older control plane that still answers lets only a single host with no
  update run go ahead; one that cannot be asked at all (server down: host
  count and run state unknown) needs `--force --reason` too, also on one
  host (amended by [n41](#n41) (3)). A manual `kubeify rollback` takes the
  lease the same way ([n45](#n45) (3)). The `--run-id` host half of a
  dashboard run takes no lease.
  (9) *Contract gate rows*: instance rows count while their heartbeat is
  within 10 minutes (a stale but recent row still blocks); the host gate
  and `update status` use the same rows. `healthy_elsewhere` subtracts the
  target host's instance only while that host's agent is online
  (instances do not record their host).
  (10) *Backups next to restores*: starting a backup or a restore of a
  resource checks for an active backup and restore under one advisory lock
  per resource; a scheduled slot during a restore is recorded as missed.
  (11) *Cancelling*: `POST /backups/{id}/cancel` and
  `POST /backup-restores/{id}/cancel`. A restore stops only before it
  writes to the target; once a write started it finishes (its result says
  so) — the agent no longer drops a volume restore half-way. Restoring a
  volume or Redis/Valkey backup over live data without a safety backup
  needs the typed phrase `no safety backup`.
  (12) *Smaller fixes*: restores need the recorded manifest MAC; DR
  verifies the dump end to end before `--force`; DR marks the backup it
  reads (`restoring`, best effort) and retention keeps a backup marked
  within 6 h; manifest labels are shown escaped; plain `http://` S3
  endpoints only to private addresses with private endpoints allowed; the
  API replaces a recovery key only with `rotate: true`; `recovery-key
  export` writes the private key before registering its public half; the
  expand rule also flags `DROP INDEX`/`SCHEMA`/`SEQUENCE`/`POLICY`,
  `CREATE OR REPLACE` functions/views/triggers, `ALTER COLUMN … SET
  DEFAULT` and row security, and reviewed exceptions match the offending
  action's start; prune execution records its result; the reboot plan is
  a pool read like the run views; OS items carry no summary as `to`;
  updates are announced again after a failed or rolled-back run; the
  update plan names the canary batch.
  (13) *Not done*: Kubernetes workloads scaled down by a restore whose
  control plane died come back through the reconciler once the
  stuck-restore sweep ends the restore (no recorded replica list);
  expired restore-test namespaces are swept before the next restore test
  on that cluster, not on a timer.
- <a id="n40"></a>**2026-12-04, spec §6 / §10 / D8 / D12 (Phase 5 council round 1 fixes).**
  (1) *One route never blocks a server's routing*: a route whose
  environment network does not exist (placed, never deployed) is left
  unattached and answers 503 with a per-route warning; the rest of the
  document applies (before: the whole document failed and was rolled back,
  for every tenant on the server). (2) *The installer Traefik's file is
  part of the revision*: a write or stale-file removal that fails, or a
  control-plane section with no installer Traefik found, fails the command
  after the edge converged; the server records the error and retries
  (before: recorded as applied and in sync). An agent ignoring an older
  revision reports its real front-door state and the server does not
  record such answers. (3) *ACME budget on the shared account*: every new
  order (first issuance, automatic or manual, and forced orders) takes a
  token from a per-org bucket (30 at once, 20/h; `certs.org_orders_*`)
  under an advisory lock before the CA is contacted; scheduled renewals of
  issued certificates never wait for it. "Renew now" is limited to once a
  minute and three times a day per certificate in every state. Orders
  defer (reason shown, no failure counted) instead of failing. `cert.issue`
  moved to its own `acme` job class (3 slots, one per key; renewals have
  their own key and priority). (4) *Panel on 443 when the edge owns 443*:
  with `--join-port 0` or another join port the edge passes the control
  plane's TLS names through to the installer Traefik (TCP, still
  encrypted), with PROXY v2 where the installer trusts it (new installs and
  repairs: the edge network's container addresses, never its gateway, from
  which Docker's userland proxy forwards). Chosen over refusing a panel
  domain in that setup: it keeps one panel URL on 443 everywhere. (5)
  *Panel readiness proves identity, not DNS*: the check sends a one-time
  probe only this installation's database can answer through
  `/api/v1/ready`; DNS stays a hint (a CDN or load balancer in front is
  legitimate). (6) *One instance-name check both ways*: org names exclude
  the panel domain (and pending), the public base URL's host and every
  wildcard base apex; the instance's panel domain and wildcard base refuse
  names an org routes, covers or holds as a base; generated names skip the
  instance's names; GLM F6's "org names already under a new base" are
  returned as warnings, not refused (exact names win, generated names
  avoid them). (7) *HTTP-01 path*: last-known-good control-plane mesh
  addresses; with none ever, orders wait with "no HTTP-01 challenge path
  from server …" instead of failing at the CA. (8) Generated and preview
  domains keep their host name. (9) Compose service names in Traefik carry
  a hash of the full route key. (10) DNS-01 records are persisted while
  they exist and swept after a crash (30 min; given up after 7 days).
  (11) `certificate.issue_failed` notification after three failed first
  orders (once until issued); instance admins can forget the ACME account
  (typed directory host, audited; the old account stays at the CA). (12)
  DNS-01 propagation checks query name servers a zone owner chooses
  (bounded, blind) — documented, not filtered. Only name server addresses
  of a family this host can route to are waited on (a UDP `connect` route
  lookup; live test 2026-12-12: hosts and the `kubeify-edge` network
  without an IPv6 route could never reach the AAAA addresses, so DNS-01
  always failed); every reachable one must still answer, and with none
  reachable the resolvers are asked.
- <a id="n41"></a>**2026-12-04, spec §1 / §4 / §6 / §8 / §9 / D8 / D11 (council round 2
  follow-ups for Phases 4–9).** (1) *Self-backups count only when
  verified*: `self_backups.verified` is set when the control plane checked
  the written manifest's signature (and by `kubeify restore` for the
  backup it restored); rows recorded before (possibly unsigned) stay
  unverified, so `last_success_at` and the update preflight ignore them.
  The restore fix-up promotes only a row that was in flight in the dump;
  an ended row keeps its status (only `restored_at`). (2) *A restore that
  started writing is never dropped*: the agent's command wrapper keeps a
  restore that latched "write started" past the 120 s cleanup grace, like
  a package operation; cancelling before the write still ends it. (3)
  *`kubeify update` without an answering control plane* needs `--force
  --reason` (host count and run state unknown), also on one host; a known
  active run refuses. (4) *Plain upgrades* (`install.sh`/`kubeify install`
  with another release) take the replacement lease from the running
  release and change nothing when it is refused; when the running control
  plane cannot be asked they go ahead with a warning (the install is the
  repair tool and has no `--force`). "Update this agent" waits while the
  lease is held (checked under the same lock). (5) *Backup prunes* refresh
  their marker before and after each copy; backups outside every policy
  whose copies are all gone are marked pruned. (6) *Imported clusters
  record their pod and Service networks* (nodes' `podCIDR`s, `ServiceCIDR`
  objects, the k3s defaults for a detected k3s, else required fields)
  for the egress policy; clusters imported earlier keep the weaker policy
  (documented). A kept Traefik configured by flags must serve the given
  class and have `web`/`websecure` entry points. A recorded release wakes
  the node-registry refresh in the same process (other instances' leaders:
  next round). Kubeify's role keeps `serviceaccounts/token` cluster-wide
  (RBAC cannot grant it per namespace without Kubeify holding it) —
  documented with Traefik's all-Secrets read. An environment's runtime does
  not change while deleted resources can still be restored. A hand-edited
  `kube-apiserver-arg` Kubeify cannot extend fails the reconfigure. (7)
  *`deploy.edge_websecure_port` other than 443* is refused while
  `agent.join_address` is on 443 (the installer's Traefik is the front
  door then), rather than deciding the front door from any TLS port. The
  installer Traefik trusts PROXY on `websecure` only when it publishes
  neither its join nor its dashboard port on 443 (new installs and
  repairs). (8) *Certificates for others' names*: an org's ACME
  certificate may not name what another org routes or the instance's
  names (checked at create and at every order of non-automatic org
  certificates); unrouted names stay allowed. Binding HTTP-01 tokens to
  the routed owner was not added (the name check closes the path). (9)
  *Notifications*: a channel's last success is manager-only like the rest
  of its health; rate-limit holds are not counted as coalesced repeats;
  sends reuse the SSRF guard for 10 s and keep pooled clients for
  allowlisted hosts (also GitHub); the per-channel limit's final-attempt
  exception is documented. (10) *Preview secrets* are withdrawn in the
  settings change's transaction. The one-time sweep for previews withdrawn
  by the previous build (DS P4 N1) is not added: no release shipped that
  build. (11) The DNS-01 leftover sweep has a 60 s budget per pass and
  skips a provider after its first failure in that pass. (12) *The mesh
  backup store moves to port 8449* (it shared 8447 with the managed
  registry, and the registry host — by default the control-plane host — is
  often a mesh destination): 8449 is reserved for workloads, settings that
  would make the two ports equal are refused on both sides, and the agent
  is never asked to listen on a colliding port. Installs that kept the old
  default move without a data migration: rewriting the row in an expand
  migration would change what the previous release reads during an update,
  and a contract migration would leave upgraded installs colliding (builds
  and mesh destinations refused) until it runs and make the update
  irreversible for a cosmetic change. Instead the settings read a stored
  8447 as 8449 while the registry is on 8447 too (fresh and upgraded
  databases alike); changing the registry's port pins 8449 first, so the
  mapping never flips back, and a store port an operator kept next to a
  moved registry stays as it is. The agents get a mesh destination's
  endpoint with the store's current port (the one recorded at creation may
  be 8447 or an earlier setting), and the store is re-synced before each
  use.
- <a id="n42"></a>**2026-12-04, spec §14 Phase 1 "installer tested on fresh VMs,
  both architectures, Ubuntu/Debian/Rocky/Alma" (gap G3).** The installer
  is verified in CI in systemd containers of Ubuntu 22.04/24.04, Debian
  12/13, Rocky 9/10 and Alma 9/10 on x86_64 and aarch64 runners (preflight,
  dry run, Docker install; `installer-distros`, `deploy/test/distros.sh`),
  plus full installs on a real Debian 13 x86_64 server. Containers share the runner's kernel and do not boot the
  distribution's own kernel and firewall stack, so real VMs of every
  distribution and both architectures stay on the
  [owner checklist](owner-checklist.md) before a release. Why: fresh VMs
  for eight distributions on two architectures are not available to CI
  here; the container matrix covers package managers, prerequisites and
  the systemd units, the real host covers the rest.
- <a id="n43"></a>**2026-12-04, spec §13 "Playwright end-to-end tests for the core
  flows (setup, connect GitHub, deploy, rollback, backup/restore)" (gap
  G2).** A separate Playwright project, `core-flows`
  (`web/playwright.core-flows.config.ts`, [testing/core-flows.md](testing/core-flows.md)),
  drives the flows through the dashboard against a real runtime: the
  server, a real agent on the local Docker Engine enrolled with the join
  command from the UI, the GitHub mock as a GitHub Enterprise Server over
  HTTPS, and MinIO. Its boundaries: (1) the runtime is a test harness
  (`crates/server/examples/e2e_runtime.rs`) that runs the server and the
  agent library in one process, built with the test dependencies like the
  Rust end-to-end tests, not an installed stack — the agent has no mesh or
  firewall manager, so the host is never changed; (2) the push from the
  mock starts a deploy of the pushed commit, which ends saying no build
  server is available: building from Git needs a build server, the managed
  registry and a BuildKit that trusts the mock's CA, which
  `crates/server/tests/github_e2e.rs` sets up in Docker-in-Docker (push →
  scoped-token clone → build → rollout → commit status), so the browser run
  stops at the deploy; (3) the database row is written and read with
  `docker exec … psql` from the test, not the browser terminal. Installed
  stacks with real hosts stay covered by `deploy/test/remote-*.sh`. Why: a
  browser run that needs no disposable server fits CI on every pull
  request; the parts it leaves out each have their own end-to-end test.
- <a id="n44"></a>**2026-12-04, spec §5 Configuration "master key from a file,
  env var, or external KMS" (gap G1).** The external KMS is **HashiCorp
  Vault / OpenBao Transit** (`secrets.master_key_provider = vault_transit`,
  `crates/server/src/kms/`; installer `--master-key-provider vault-transit`
  with token or AppRole credentials). Transit **wraps the master key**,
  not each data key: the wrapping (`vault:vN:…`) is stored in the database
  (`master_key_wraps`, so every control-plane instance finds it), each
  instance unwraps it once at start-up and fails closed when it cannot.
  Moving between a key file and Vault (`kubeify-server admin master-key
  migrate --to kms|file`, `forget-kms`; Transit key versions with
  `rewrap`) never re-encrypts a secret, and each step is atomic with its
  audit entry. Self-backups keep sealing the master key to the offline
  recovery key, so disaster recovery needs the recovery key, not Vault,
  and restores with a key file. Why Transit first: Kubeify is self-hosted,
  and Vault/OpenBao is the KMS self-hosted operators run (OpenBao is open
  source and testable here in Docker, which the tests do against a real
  dev server); cloud KMSs fit installs inside one cloud. AWS KMS and GCP
  KMS are future providers behind the same code path (a `kms` client with
  encrypt/decrypt of a 32-byte key, or a `MasterKeyProvider` that wraps
  each data key when the key must never be in memory). Holding the
  unwrapped master key in memory is accepted: it is what a key file gives
  too, and it keeps Vault off the request path.
- <a id="n45"></a>**2026-12-04, spec §6 / §8 / §9 / D8 / D11 (council round 3
  follow-ups for Phases 5 and 7–8).** (1) *A restore that started writing
  is waited for end to end*: the agent tells the control plane once when
  a restore latched "write started" (`Progress.write_started`, recorded as
  `agent_commands.write_started_at`). From then on the relay, the agents
  leader's expiry sweep and the restore's own wait (`wait_write`) keep
  waiting past the command's deadline for the agent's answer, up to
  `agent.write_hold` (default 6 h 15 min: the agent's 120 s cleanup grace
  plus its 6 h never-interrupt window, with a margin); only then does the
  restore run its cleanup (Kubernetes helper pod, exec grant, scaled-down
  workloads), record its result and release the target. Before the write
  starts nothing changes (the 4 h 10 min wait, cancellation). A writable
  restore helper pod lives that much longer too. An agent that disconnects
  mid-write keeps its command for the same bound. The exec grant's token
  lifetime is unchanged (5 h): an exec stream that is already open is not
  cut when it expires. (2) *A self-backup counts as the pre-update point
  only while it is restorable*: succeeded, verified, not pruned, and
  written completely to at least one destination that still exists
  (decided in the query, not by marking rows when a destination is
  deleted, so no write path can forget it). The backup a `kubeify restore`
  came from has no recorded outcome (its run was in flight in its own
  dump): it counts while a self-backup destination is configured, the
  destinations that run wrote to. `last_success_at` (preflight, plan,
  `update status`, settings view and CLI) and the history (`verified`,
  `stored_copies`, `counts_for_update`, shown as "unverified" / "no copy
  left") follow the same rule. (3) *Manual `kubeify rollback` takes the
  replacement lease* like `kubeify update` (refused during a run or while
  another host holds it; without an answering control plane only a known
  single host goes ahead) and gains `--reason`: `--force --reason`
  overrides, `--force` alone still only skips the contract-migration
  question. A live `kubeify restore --force` (over a running installation)
  refuses while that control plane runs an update or the lease is held,
  unless `--reason` is given too; a control plane that cannot be asked
  does not block it (that is when restores are needed). (4) Retention
  prunes configure a mesh destination's store before deleting, like a
  backup run. (5) *Certificates for an org's own generated names*: the
  rule against names one label under the instance's wildcard base does
  not apply to a name the org routes itself (its generated names live
  there), so ordering and renewing them work again; names there that the
  org does not route stay refused. A failed manual ACME certificate no
  longer keeps the reconciler from ordering an automatic one for a routed
  name (a failed automatic one is retried, never duplicated). The
  certificate name check reads the routing settings after taking the
  hostname locks, and the 409 is documented. (6) From the vps3 KMS
  rehearsal: `kubeify install --version X` names a release like
  `install.sh` and `kubeify update` do (clap's own version flag is off on
  `install`); a binary installs only its own release, so another `X` is
  refused with where to get it. One-shot `kubeify-server` commands
  (`admin`, `update`, `backup`, …) no longer print the public-bind
  `SECURITY:` warnings; `serve` and `check-config` still do.
- <a id="n46"></a>**2026-12-04, spec §6 / §8 / D11 (council round 4
  follow-ups for Phases 7–8).** Extends [n45](#n45) (1) — "once a
  restore's write started it finishes; cleanup, result and target release
  only after the agent answers" — to control-plane restarts and crashes:
  (1) a restore records what any instance needs to finish it
  (`backup_restores.run_state`: the command's server and the Kubernetes
  objects to remove and workloads to scale back) before it dispatches; a
  job stopped by a shutdown leaves its command running; a re-run that finds
  the command (on the row or by its idempotency key) waits for it instead
  of preparing again, and the scheduler's sweep keeps a row whose job died
  `running` (target locked) while its command is live, then cleans up and
  records the command's answer. Cancelling such a restore asks the agent.
  (2) The agent repeats `write_started` (every minute, with progress, on a
  new stream); the relay looks again 10 s past the deadline and retries
  storing it. (3) Host package updates use the same mechanism: the agent
  reports the write before its first change (cancellation before that
  still ends it, with the 120 s grace instead of 6 h), and the run waits
  within `agent.write_hold` instead of 2 h + 1 min. (4) The writable
  restore helper pod lives for the configured `agent.write_hold`, which
  must be at least the agent's window (362 min) unless
  `agent.write_hold_unchecked` (tests). Not done: recording a live
  `kubeify restore --force --reason` in the audit log — the log lives in
  the database the restore replaces (`restore-fixup` records only
  `self_backup.restored` afterwards, not the override or its reason); the
  override is printed and in the CLI log. (5) The Docker prune plan and
  execution requests answer within 220 s instead of being cut at
  `server.request_timeout` (30 s): the agent's daemon inventory (`system
  df`, container sizes) takes tens of seconds on a busy daemon. The API
  stays synchronous (no proxy in front of the API imposes a shorter
  response timeout); an execution still running at 220 s keeps going and
  records its result and audit entry when the agent answers.
  Round 5 follow-ups: a restore test whose job died is finished from its
  command (its real result, after removing the scratch namespace) like a
  restore; cancelling a restore whose job is gone and whose command
  already answered records that answer (after the recorded cleanup)
  instead of "cancelled"; a restore test's command is keyed by its run
  (the job queued for it, `backups.restore_test_run`) instead of the
  backup alone, so testing the same backup again on the same server runs
  a new test rather than returning the last one's finished command (the
  agent-command key is unique per server). Known residuals, accepted: cleanup is recorded
  only after `prepare_restore`, so a hard abort inside it leaves the
  workloads to the reconciler and the helper to its deadline; no test has
  a second instance adopt a live Kubernetes restore; the relay's 10 s
  second look cannot rescue a report lost entirely at the deadline, and a
  steady frame stream postpones the deadline (the agent's own timeout
  still ends it); two sweeps during a leadership overlap may both run a
  restore's cleanup; an older control plane shows the agent's bare
  repeated write reports as empty progress during a rolling upgrade.
- <a id="n47"></a>**2026-12-04, spec §5 / §7 / §10 / §11 / §13 / D6 (final
  council follow-ups, part B).** (1) *Vault Transit needs TLS*:
  `secrets.vault_transit.address` must be `https://` (the Vault token and
  the unwrapped master key cross that connection). A plain `http://`
  address is refused unless `secrets.vault_transit.allow_insecure_http =
  true` (installer: `--vault-allow-insecure-http`, remembered while the
  address stays http), a development-only opt-in for a local OpenBao dev
  server that logs a warning at every start; it is not refused in release
  builds, so a test server can still be reached from them. (2) *Expired or
  rejected cluster tokens recover*: a provisioned cluster whose Kubeify
  token expired (the control plane was down past its expiry, so the leader
  could not renew it with itself) or is answered `401` by the API server
  gets a `reconfigure` queued by the clusters leader even while the
  cluster reports unreachable; that reconfigure asks the first server for
  its admin kubeconfig (sealed, as for legacy Secret tokens), mints a new
  token and records why. The server node goes first, and a reconfigure that
  could not reissue the token fails, so the leader retries (every 10
  minutes after a failure). Imported clusters still replace their
  kubeconfig through the API. (3) *Job classes*: the fair claim leaves out
  keys already at their cap before it cuts its 2,000-job window, so one
  org's backlog cannot hide another org's eligible job; `backup.prune` moved
  from `control` to a new `retention` class (2 slots), since a prune waits
  on agents serially. (4) *Notifications are authorized at delivery*: each
  attempt (retries too) checks again that a personal recipient may still
  read the event and that a user's own security event still goes to an
  org that user administers; otherwise the delivery is `skipped` with the
  reason. (5) *The agent's Git/registry host guard fails closed*: a name
  it cannot resolve (DNS error, timeout, no address) stops the build or
  check with the retryable `git_unreachable` / `registry_unreachable`
  instead of letting the tool resolve it unchecked (the DNS-rebinding
  residual of [n37](#n37) after a successful check remains). (6) *Release
  gate*: `release.yml` builds, signs and publishes nothing until its
  `ci-passed` job finds a successful `ci.yml` run of the tagged commit
  (push, dispatch or schedule; pull request runs test a merge commit and do
  not count); a run in progress is waited for. (7) *Job reads*: `GET
  /jobs/{id}` also serves certificate orders (`cert.issue`, to whoever may
  read the certificate) and retention runs (`backup.prune`, backup read on
  the resource); mail, notification deliveries, webhooks and certificate
  delivery stay internal (`404`); teardown jobs became readable with (10). Cancellation stays per
  operation; the generic job cancel and event stream stay
  development-only, recorded as a deviation. (8) *Published-port race* (GLM
  F3, [n38](#n38) (3)): after a Kubernetes release is recorded, a published
  port another resource of the cluster also publishes is named in the
  deployment log and as a cluster event; the race itself is not prevented.
  DeepSeek's final review: (9) *Cross-instance data-key eviction*: org
  deletion and data-key rotation send `NOTIFY kubeify_keys` in their
  transaction; every instance's keyring listens and drops that owner's
  unwrapped keys, and clears its whole cache when its listener connection
  drops or reconnects (a missed eviction only costs a reload). (10)
  *Teardown jobs* (`resource.teardown`, `k8s.teardown`) are readable at
  `GET /jobs/{id}` with `resource:read` on the deleted resource. (11) The
  docs: residual risks of restores and updates ([n45](#n45),
  [n46](#n46)) and of imported clusters without recorded networks are
  listed in `security.md`; the spec-coverage gaps are kept as resolved
  gaps for the record.
- <a id="n48"></a>**2026-12-04, spec §4 / §7 / §8 / D11 (final council
  follow-ups, part A).** (1) *Dedication holds on the physical hosts*
  (Sol #1; extends [n38](#n38) (1)): the servers of a k3s cluster carry
  the cluster's dedication in their own `dedicated_org_id` (Docker
  placement, builds and the policy ceiling follow it); a node's dedication
  changes only with its cluster's (`409 server_in_cluster`); dedicating a
  cluster is refused while a node is dedicated to another org or runs
  another org's resources or builds; a server joins a cluster only with a
  compatible dedication (dedicated to another org, or dedicated while the
  cluster is shared, or running other orgs' work while the cluster is
  dedicated: refused per node); a new cluster whose servers are all
  dedicated to one org is dedicated to it; a server that leaves a cluster
  keeps its dedication. Changing or removing a dedication is refused while
  the dedicated org runs or deploys workloads that use host-level access
  there (current releases, saved specs, in-flight deployments, compose
  services) or builds there (`relaxed_workloads_present`,
  `builds_running`): stop or move them first; an empty target changes
  freely. The first deploy checked against a dedication that lets the org
  loosen a host-escape rule records host access on the target
  (`host_access_org_id`, `host_access_at`; a cluster's on its nodes too,
  and a leaving node keeps it); after that a change needs
  `acknowledge_host_access: true` (audited as `acknowledged_host_access`,
  clears the record), and the docs tell the operator to reprovision the
  host before sharing it. Targets dedicated before this release count as
  having granted host access. *Why not reprovision automatically*: Kubeify
  cannot reinstall a host's OS; it can only refuse and say so. Per-org
  BuildKit state of an org that built on a host is not tracked by the
  control plane (it leaves by LRU eviction); listed as a residual.
  (2) *Kubernetes restores record before they change* (Sol #2; extends
  [n46](#n46)): the plan — original replica counts, helper and grant
  names, for CSI snapshot restores the replacement claim (spec, labels,
  snapshot source) — is recorded on the restore row before the first
  change, and each step when done (`scaled`, `helper`, `grant`,
  `claim_deleted`, `claim_created`). A re-run resumes a CSI restore from
  its steps without reading the original claim, and re-prepares an
  archive restore with the recorded counts winning over what runs now. The
  recorded cleanup completes a claim replacement whose original is gone
  (then the restore counts as succeeded) and scales back to the recorded
  counts. This closes [n46](#n46)'s residual "cleanup is recorded only
  after `prepare_restore`". (3) *One target volume per restore* (Sol #3):
  resolved when the restore is requested — the given mount name, else the
  backed-up volume's; a `volume` resource's own; else one of the target's
  own volumes (`422 target_volume volume_unknown`; database dumps take
  none, `not_a_volume_backup`) — stored on the row
  (`backup_restores.target_volume`), named by the typed confirmation's
  error and used by both the safety backup and the write. In Kubernetes
  mode the claim must carry the target's `kubeify.dev/resource-id` label
  (checked before the safety backup, before scaling down, and by archive
  backups); claim names (`<slug>-<volume>`) can collide, labels cannot.
  (4) *Join question for shared servers* (GLM final F1, supersedes the
  default in [n37](#n37) (8) for joined servers): Add server asks whether
  other orgs' work may run on the server (default yes once the instance
  has more than one org, otherwise no, so single-org installs keep
  today's behaviour); the join command carries `--shared` or
  `--shared=false`; `kubeify join` without it asks on the terminal (no
  terminal or `--yes`: not shared); `kubeify-agent enroll --shared` writes
  both `agent.toml` switches `false` (a re-join without it keeps the
  host's switches). The control-plane host's agent keeps the defaults.
  (5) *Restore tests are tenant work* (DeepSeek final F1): manual and
  automatic restore tests are queued with their org's fairness key, so
  they count against the `backup` class's 2-per-org cap like backups and
  restores.
- <a id="n49"></a>**2026-12-04, spec §4 / §8 / D11 (final council round 2,
  Sol).** (1) *Dedication across the lifecycle* (Sol R2 #1; extends
  [n48](#n48) (1)): deleted resources (and environments bound to a
  cluster) count as present on their server (cluster) until they are
  purged, so dedicating a target is refused while another org has
  restorable work there (wait for the purge, or restore and move it);
  restoring a resource whose server — or an environment whose cluster —
  is now dedicated to another org is refused (`409
  target_dedicated_elsewhere`); every deploy, redeploy, rollback, start,
  restart, scale and cron run checks the target's dedication against the
  resource's org at the API and again where the work runs (the deploy
  worker, the cron runner) and is refused with that reason: move the
  resource (change its placement) or bind the environment elsewhere, then
  deploy again. Stopping is always allowed. Placements from before the
  dedication held on the hosts (an upgrade stamping a cluster's org on
  its nodes with other orgs' Docker resources there) are not moved: the
  agents leader reports them every hour and when it takes the role (a
  `dedication_conflict` server event, a cluster warning event, at most
  once a day per message), and their deploys are refused as above.
  *Why not stop them automatically*: Kubeify does not stop another org's
  running workload without its owner; the operator decides (move, delete,
  or release the dedication). (2) *Org deletion keeps dedications* (Sol R2
  #2): an org that owns live dedicated servers or clusters is not deleted
  (`409 dedicated_targets_remain`); an instance admin releases them first,
  which runs the release checks and the host-access acknowledgement. A
  `BEFORE DELETE` trigger on `orgs` refuses the delete on any other path
  (manual SQL, an older release during a rolling upgrade), so the `ON
  DELETE SET NULL` foreign keys can no longer return a dedicated host to
  the pool; that is why no quarantine state was added (removed servers
  and deleted clusters do not count and may still lose their
  dedication). (3) *CSI restores converge* (Sol R2 #3; extends n48 (2)): a
  CSI snapshot restore that started changing the target (a recorded step)
  is finished only once its plan is applied — the replacement claim
  created and checked, the workloads scaled back — or when the original
  claim turns out to be intact. Until then it stays `running`
  (`run_state.recovery`: reason, attempts, next attempt; shown as the
  restore's `recovery`), so the target stays locked and the reconciler
  leaves its workloads alone; the workloads are not scaled back while the
  claim is missing, and deploys in its environment are refused (`409
  restore_recovering`: a deploy would render an empty claim under the
  name). The scheduler's sweep retries it (15 s, doubling, at most 10
  minutes). Cancelling it is refused (`409 restore_recovering`)
  unless `abandon_recovery=true` (audited `restore.recovery_abandoned`;
  the restore fails and the target is unlocked without the restored
  claim; the snapshot still holds the data). (4) *CSI claim identity*
  (Sol R2 #4): a snapshot backup checks the claim's
  `kubeify.dev/resource-id` label when it runs (and that the claim is
  still the same one, by UID, once the snapshot is ready, else the
  snapshot is discarded); a restore records the original claim's UID and
  deletes only that claim (a UID precondition); the replacement counts as
  created only when it carries the target's label and the snapshot as its
  data source and is not the original — a claim someone else created under
  the name keeps the restore pending until it is removed. (5) The n47 (7)
  list of internal jobs no longer names teardown jobs (superseded by n47
  (10)). DeepSeek and GLM final round 2 notes: (6) *A node's dedication
  in the dashboard*: a server that is a cluster node shows its
  dedication as set on the cluster (with a link) instead of a control
  that the API refuses (`409 server_in_cluster`, kept); the server view
  names the cluster (`cluster`). (7) *`kubeify join --yes` follows the
  join token* (supersedes the `--yes` default of [n48](#n48) (4)): the
  token records the dashboard's shared answer (`join_tokens.shared`) and
  enrollment returns it; an agent enrolled without `--shared[=x]`
  (`kubeify join --yes`, no terminal, or `kubeify-agent enroll` without
  the flag) takes it, and only a token without one (older releases, the
  control-plane host) means not shared. The CLI and the agent print the
  decision and where it came from. (8) Docs: SSRF names the fail-closed
  resolution, and `security.md` lists the rolling-upgrade residual of CSI
  restores. (9) *Listeners leave the pool alone*: each `LISTEN`
  connection has a one-connection pool of its own instead of keeping one
  of the main pool's for good. Eight listeners (the data-key eviction
  listener of [n47](#n47) (9) was the eighth) left a 10-connection pool two
  connections, and requests and jobs timed out waiting ("pool timed out").
  The job classes were not the cause: a job holds a pool connection only
  per query.
- <a id="n50"></a>**2026-12-04, spec §4 / §8 / D11 (final council round 3,
  Sol).** (1) *Only a recorded recovery holds deploys* (Sol R3 note;
  fixes [n49](#n49) (3)): archive restores wrote `"recovery": null` into
  their run state, and the `restore_recovering` deploy guard tested only
  for the key, so any archive restore refused every deploy of its
  environment. The guard (and the run-state write that keeps a pending
  recovery) now require a recovery object, and `null` is no longer
  written. (2) *A conflicting dedication is shared* (Sol R3 #1; extends
  n49 (1)): while a dedicated server holds other orgs' resources (deleted
  ones included), or a dedicated cluster has other orgs' environments
  bound to it or other orgs' resources on one of its nodes — what the
  `dedication_conflict` audit reports — the dedicated org's workloads
  there get the shared host-escape ceiling, and no host access is
  recorded, until the conflict is resolved. (3) *No empty claim during a
  CSI restore* (Sol R3 #2): the guard sits where Kubernetes workloads are
  applied, not only at the API. While a queued or running restore has a
  claim plan recorded (`run_state.kubernetes.claim`, written before the
  original claim is touched), a rollout of any resource of the
  environment that renders that claim fails before it applies anything
  (deploys already queued included), and a stop applies everything except
  that claim (it scales down; claims are never pruned). (4) *No
  name-only delete* (Sol R3 #3; extends n49 (4)): a restore plan without
  the original claim's UID (only plans written before n49) never deletes a
  claim. Once it recorded `scaled` without `claim_deleted`, a claim
  holding the name cannot be identified (the original, the replacement or
  another one), so the restore stays pending with that reason until an
  admin removes the claim (the restore then recreates it from the
  snapshot) or abandons the recovery; without `scaled`, it fails with
  nothing changed. *Why not identify it by creation time*: Kubeify has no
  installs with such plans; the fail-safe needs no new state.
- <a id="n51"></a>**2026-12-04, spec §8 / D11 (final council round 4,
  Sol).** (1) *Claim locks close the restore race* (Sol R4 High; completes
  [n50](#n50) (3)): an apply that had already read the restore plans
  could still create an empty claim after a CSI restore deleted the
  original. Every volume claim now has a lock (a Postgres advisory lock
  keyed by environment and claim name, `k8s::lock`). A CSI restore holds it
  while it reads the claim and records its plan. Every apply of rendered
  objects (rollout steps, stops, the drift reconciler) holds the locks of
  the claims it renders from its restore check until the apply returns.
  So an apply either finished before the plan was recorded, and the
  restore reads what it left, or it sees the plan. A rollout then fails,
  a stop leaves the claim out, and the reconciler skips the resource.
  Rollouts and restores wait up to 5 minutes and the reconciler up to 10
  seconds; a restore that times out fails without changing anything.
  *Why not the resource lock* (the deploy/reconciler lock of [n34](#n34) (5)): a
  volume resource's claim is also rendered by every resource that mounts
  it, and those take their own resource locks. A deploy also holds its
  resource lock for its whole rollout, so a restore would wait out
  rollouts. The claim lock is held only for one apply, or while a plan
  is recorded. Holding it until the replacement exists is not needed:
  once the plan is recorded, every later apply sees it. (2) *Pre-deploy
  hooks* (Sol R4 note): a rollout with a pre-deploy hook checks for
  planned claims before the hook runs (the apply checks again under the
  locks). (3) *Stopped stays stopped* (Sol R4 note): when a restore scales
  workloads back, it skips those of resources recorded as stopped (a stop
  during the restore). Starting the resource brings them back.
- <a id="n52"></a>**2026-12-07, spec §13 "CI pipeline config" (CI wall-clock
  time).** CI runs on standard GitHub-hosted runners, where minutes are
  free and the 10 GB cache limit is shared. The last full run took 45
  minutes, almost all of it `cargo test` running one test binary after
  another. (1) *Shards*: the Rust tests run as parallel jobs split by test
  binary (`deploy/ci/test-shards.py`). Unlisted binaries, unit tests and
  doctests run in a catch-all shard, so new tests are never skipped. Each
  shard still runs `cargo test --workspace`, so features and test semantics
  are unchanged. *Why not nextest*: it runs every test in its own process,
  which changes what tests within one binary share. (2) *Change
  detection*: pull requests run only the jobs their changed paths can
  affect (`deploy/ci/changed-areas.py`). Unknown paths, workflow,
  toolchain and Cargo manifest changes, and every non-PR run still run
  everything. The release workflow only counts non-PR runs. (3) *ci-release
  profile*: the binaries CI builds only to smoke-test (images, installer)
  use release settings without fat LTO and one codegen unit. Published
  binaries and the reproducible-build check stay on `release`. (4)
  *Caches*: saved from `main` only. Builds that are exactly alike share one
  cache, and Zig's per-run cache is off. (5) *2026-12-24, compile less*:
  binaries whose inputs did not change are reused under an exact content
  fingerprint, checked against the compiler's dep-info; the shards run
  waiting tests side by side.
  *Why not compile all tests once*: measured slower than compiling per
  shard, because 4.4 GB of test binaries have to be moved. *Why not one
  release job per binary*: `kubeify-server` alone takes as long as all
  three, 18 of 22 minutes in its own single-threaded code generation and
  LTO. Details:
  [testing/ci.md](testing/ci.md).
- <a id="n53"></a>**2026-12-06, spec §5 (Railpack zero-config builds).**
  Git sources (`git`, `dockerfile` with a `git` or `github` repository)
  take `builder` `auto`/`dockerfile`/`railpack` and Railpack-only
  `build_command`/`start_command`. (1) *An omitted builder means
  `dockerfile`*, not `auto`: stored specs stay byte-identical (no data
  migration, no config-hash drift, a previous release still parses them
  during a rolling update) and API clients that omit it keep failing on a
  missing Dockerfile instead of silently switching builders. The create
  flow sends `auto`. (2) *Railpack v0.43.1* (MIT,
  github.com/railwayapp/railpack) runs on the builder agent:
  `railpack prepare` in the build container (CLI and mise downloaded by
  the agent, checked against pinned SHA-256s, cached), plan base images
  rewritten to ghcr digests, then BuildKit with the frontend
  `ghcr.io/railwayapp/railpack-frontend@sha256:…` and every build variable
  as a BuildKit secret (`secrets-hash`, per-resource `cache-key`). Not
  pinned by Kubeify: language toolchains mise installs during the build,
  and the few images a provider names itself (e.g. PHP's `composer`; the
  build log lists them). (3) *Port*: Railpack apps listen on `$PORT`. A
  new resource that may build with Railpack and declares no port gets
  container port 8080 (unpublished), so domains have a target; a Railpack
  build adds `PORT=<first TCP container port>` to the release environment
  unless the user set `PORT`. Dockerfile builds are unchanged. (4)
  *Detection* (`POST /environments/{id}/source/detect`) runs on a builder
  server over a new `SourceDetect` agent command (the control plane never
  fetches user repositories): shallow fetch, `deploy.git_timeout` + 3
  minutes, outputs capped at 512 KiB, credentials scrubbed, nothing kept.
  Credentials: a GitHub installation token, or with `resource_id` a
  resource's stored deploy key/token when its URL matches; an SSH
  repository therefore needs the resource (and its deploy key) first.
  *Why not detect on the control plane*: it has no Git tooling, and
  fetching there would expose it to user-chosen hosts.
  (5) *Hardening (council rounds)*: the planner runs as
  `/usr/local/bin/railpack` under `env -i` with a fixed environment;
  only `RAILPACK_*` build variables reach it with their value (an
  allowlist: verified on v0.43.1 that placeholders for every other name
  leave the plan and resolved versions byte-identical); the others are
  declared with a placeholder (real value as the BuildKit secret), so no
  build variable (`PATH`, `NODE_OPTIONS`, ...) can make it run a checkout
  binary next to the Git credentials and the BuildKit socket. Secrets are scrubbed from logs and
  reported output, never from the plan BuildKit builds. A config file
  leading out of the checkout is refused. Detection: scratch container
  limited (1 GiB, 2 CPUs, 512 processes) with a 512 MiB tmpfs workspace
  (a larger checkout is "too large to check"), labelled and swept on
  agent start and periodically, at most 2 per server (counted with
  builds for least-busy choice), an explicit server must qualify like an
  automatic one, its own 360 s request timeout (agent time capped at
  320 s), identical requests share one run per instance (the key covers
  the credentials' values; across instances a duplicate is wasted work
  bounded by the agent cap), build variables not applied (a warning
  says so, shared groups included), credential reuse and first-use host
  keys audited (in the transaction that trusts the key; every fetch path
  audits first-use keys, builds and previews as Kubeify itself). Railpack's
  plan and info are written into the tmpfs workspace (a tmpfs `/tmp`
  would need Docker's `exec` tmpfs option, API 1.46, beyond the
  supported Docker 24); containers of earlier agents are swept by name. *Mixed
  versions*: agents announce the `railpack` capability (stored per
  server); `auto`/`railpack` builds and detection need it ("update the
  agent" otherwise), and a result that ignored the requested builder is
  rejected. Kubeify has no mechanism for spec compatibility across
  control-plane releases: a release before this one cannot parse a spec
  with `builder` or `ports[].defaulted` (`deny_unknown_fields`), so during
  a rolling control-plane update such resources should not be created or
  edited until every instance runs this release (upgrade notes in
  `docs/install.md`). *Port*: the default port is marked `defaulted` and
  set from the resolved builder (Dockerfile: first `EXPOSE`d TCP port;
  Railpack: 8080) only until a release with it has gone live: one
  compare-and-set on the stored spec (a port the user sets wins; never
  while the live release serves on the old port, e.g. a port the user
  set and then cleared) moves it and the domains on it, and the release
  uses the result. Afterwards the
  port is fixed; a build listening elsewhere only warns in the build log,
  and rollbacks never change ports. *Why not move live ports*: a round
  that switched them when a release went live kept racing (Kubernetes
  rollbacks, a crash between success and the switch, the edge dropping
  old replicas while routing still targeted the old port). `auto` that finds the Dockerfile with
  Railpack commands set warns (build log, detection `warnings`);
  `railpack` with several platforms is refused. *Not pinned*: Railpack
  v0.43.1's frontend hashes the secrets of a step listing only some of
  them in `alpine:latest` (`build_graph.go`); no plan names it, so it
  cannot be pinned without vendoring the frontend (not done); the build
  log notes when a plan takes that path.
- <a id="n54"></a>**2026-12-07, spec §5 "Builds" (build placement; owner's
  rule: "A server can build on it without being a build server. A server
  can also be a dedicated build server").** Before this, a Git build ran
  only on a server labelled `role=builder` unless the resource set
  `build.allow_app_server` or the environment `builds_on_app_servers` (no
  UI, default off), so a one-server install that connected GitHub failed
  its first deploy with `no_build_server`. (1) *The rule*
  (`pick_builder`): `build.server_id`, else the least busy ready dedicated
  build server other than the app's server, else the app's own server
  (Kubernetes mode, which has no app server: the least busy ready server).
  Source detection (`pick_detect_server`) follows it: build servers first,
  else any ready server. (2) *Opting out*: an environment can **require a
  build server** (Settings → Builds). Stored as the existing
  `environments.builds_on_app_servers` (the API keeps the field; `false`
  means "require"), its default flipped to `TRUE` and every existing row
  set `TRUE` by migration: before, a `FALSE` row could only fail a build
  when no builder was free (with one free, builders came first and still
  do), so flipping turns those failures into builds and changes nothing
  else. When required, automatic choice stops at build servers
  (`no_build_server`) and a chosen server must be one
  (`build_server_required`, replacing `build_on_app_server_not_allowed`).
  `build.allow_app_server` is still accepted and stored (specs are
  `deny_unknown_fields`, older clients send it) but no longer read: the
  default already allows it, and an exception the UI cannot show would
  undermine the environment's requirement. (3) *Dedicated build server*: a
  server property, `servers.purpose` `apps`/`builds` (also on join tokens,
  so Add server sets it), not the `role=builder` label. *Why a column*: a
  dedicated build server now refuses workloads, and that refusal needs one
  checked, audited transition (refused while resources run there); a free
  text label is replaced wholesale by `PATCH labels` and by any typo, and
  would make "builds only" depend on label hygiene. Labels stay for
  placement (`zone=ams`). (4) *Builds only*: explicit placement on a build
  server is `422 placement/server_id server_builds_only`; automatic
  placement skips build servers (and says so when only build servers are
  online); a build server cannot be a cluster node (`server_builds_only`
  per node; making a node one is `409 server_in_cluster`); deploys, starts
  and scales of a resource that ended up on one (restored, or placed by a
  control plane of the previous release during a rolling update) are
  refused with `409 server_builds_only`. Kubeify's own containers
  (edge, registry, BuildKit, detection) still run there. (5) *Becoming one*:
  `PATCH /servers/{id} {purpose: builds}` is refused (`409 reason:
  workloads_present`, naming them) while a live resource of any org is
  placed there (stopped ones count: starting them would run apps there) or
  a deployment is in flight there; deleted resources do not count (a
  restore onto it cannot deploy, see (4)). Back to `apps` is always
  allowed. (6) *Migration*: servers labelled `role=builder` with no live
  resource and no cluster membership become `builds` and lose the label;
  labelled servers that host workloads stay `apps` with the label (now
  meaningless): their apps' builds move to the apps' own servers until an
  admin moves the workloads and changes the purpose. Unused join tokens
  with `role=builder` enroll build servers. *Rolling update*: a previous
  release ignores `purpose` and could place an app on a build server;
  instances of this release refuse its deploys there, as in (4).
  *Amended 2026-12-08 (council R1):* the conversion also skips the
  control-plane host and converts only when another server is left to run
  apps; the `builds_on_app_servers` flip skips orgs that still have a
  dedicated build server after the conversion (shared or dedicated to
  them), whose owners chose isolation; `PATCH {purpose: builds}` is also
  refused with `409 last_app_server` when no other non-removed server runs
  apps and the install has no cluster; and placement share-locks the
  chosen server row so it cannot race a purpose change (upgrade notes in
  `docs/install.md`). *Amended 2026-12-08 (council R2):* a server or
  cluster dedicated to an org counts only for that org, in both the
  migration's "another server is left" check and `last_app_server`: a
  shared server needs a shared replacement or one dedicated to every org,
  a dedicated one a replacement shared or dedicated to its org; the
  refusal names the orgs that would be left without one. Clusters count
  unless deleted or being deleted (unreachable ones too, like offline
  servers).
- <a id="n55"></a>**2026-12-08, spec §6 "Domains" (an app gets an address by
  default; UI audit F07).** Before, generated names were an environment
  switch (`environment_routing.auto_domains`), off by default, for every
  app *and service* with a TCP port; the Domains tab's "Generate a domain"
  flipped that switch for the whole environment and polled, and a
  non-admin could not tell whether a base existed. (1) *Model*: the
  environment setting stays, and a resource can get its name on request:
  `POST /resources/{id}/domains/generate` (`domain:manage` on the
  resource) inserts the same `<resource>-<environment>-<project>` name
  synchronously and returns it (`200` with the existing one; `409` with a
  `reason` when it cannot: `no_generated_base`, `no_port`, `not_placed`,
  `compose`, `kind_not_routed`, `name_taken`). The button no longer
  changes anything but the resource it is on. `GET /resources/{id}/domains`
  says whether that would work (`generated_available`) and whether the
  environment is automatic; `GET /environments/{id}/routing` adds
  read-only `base_available` for anyone who can read the environment (a
  yes/no, not the base). (2) *Default*: an environment created through
  the API (project create, `POST /projects/{id}/environments`) starts with
  automatic names on when its org has a base at that moment (its own or
  the instance's wildcard base, or sslip.io-style names turned on,
  n15). Without a base it stays off, and configuring a base later turns
  nothing on. Pull request previews are unchanged (they always got
  names). (3) *Existing environments keep their setting*: their apps were
  deployed when only names someone added were public, and some of them
  listen on HTTP for other resources only (admin panels, internal APIs);
  flipping them would publish those at guessable names without anyone
  asking. They get the one-click button instead. (4) *What is named
  automatically*: apps (kind `app`) placed on a server with a TCP port,
  routed to the first one. Services, whose kind says "not expected to
  receive public traffic", get a name only on request — also in
  environments that had the switch on (their existing names stay;
  narrowing exposure needs no migration). Databases (their own public
  switch), volumes, cron jobs and compose stacks (a domain names a
  service) never. A port is the only "is this HTTP" signal Kubeify has; an
  app with a Railpack-defaulted port that serves nothing gets a name that
  answers 502, which exposes nothing. (5) *Removing sticks*: deleting a
  `generated` or `preview` name sets `resources.generated_domain_declined`
  and automatic generation skips the resource; generating one on request
  clears it (before, a removed name came back within seconds, so an app
  could not be made private again while the switch was on). Expand
  migration `20280103120000`; during a rolling update the previous
  release's routing leader ignores the column and may recreate a removed
  name once, and still names services of automatic environments.
  (6) *Security*: a generated name turns a container port that was
  reachable only inside the environment into one reachable from the
  internet, at a name derived from public-ish slugs (and, for sslip.io
  names, from the server's IP, served over plain HTTP too). What limits
  that: only environments created after a base exists (the people
  creating them see the setting in Environment → Settings → Domains), only
  apps, never databases or services by default, never resources whose
  name was removed, every name audited (`domain.generate`: by the system
  for automatic ones, by the caller on request), shown on the Domains tab
  and in the panel header, and removable in one action. What it does not
  limit: an internal app in a new environment is public until someone
  removes the name or makes it a service; teams that want nothing public
  by default turn the environment switch off (or leave the base unset).
  Routing options of generated names (basic auth, IP allow-list) work as
  for custom names.

- <a id="n56"></a>**2026-12-08, spec §6 "Domains" (private by default;
  supersedes part (2) of [n55](#n55)).** Decided by the owner: every app
  is private by default. Only the other resources of its environment
  reach it, at its private address (`<slug>:<port>`: the slug is its alias
  on the environment's Docker network and its Kubernetes Service name in
  the environment's namespace, the same address the Overview already
  showed), until someone links a custom domain or generates one. Nothing
  gets a public address because time passed or a setting was on by
  default; Railway works the same way (a private address, and "Generate
  domain" one click away). (1) *Default*: environments created through
  the API (project create, `POST /projects/{id}/environments`) start with
  `auto_domains` off whatever base the org has (its own, the instance's,
  or sslip.io-style names). n55's default (on when a base existed) never
  shipped in a release, so no install has environments it turned on and
  nothing is migrated; settings people chose stay as they are. (2) *Kept
  from n55*: the one-click `POST /resources/{id}/domains/generate`,
  `generated_available`, `resources.generated_domain_declined` (a removed
  name stays removed), and the environment switch as an explicit opt-in
  that names every app with a TCP port (services only on request).
  `GET /resources/{id}/domains` adds `generated_unavailable`, the reason
  generate would give when it cannot (`no_generated_base`,
  `no_public_address` when sslip.io-style names are on but the server has
  no usable public IP, `no_port`, `not_placed`, `compose`,
  `kind_not_routed`), so the Domains tab can say in one line why and where
  to fix it. (3) *Other exposure paths checked*:
  compose short ports (`"80"`, `expose`) stay internal and only a host
  side (`"8080:80"`, `published`) publishes; image and Git creates never
  set `publish`; one-click databases are created with `public` off;
  Kubernetes renders ClusterIP Services, with a NodePort/LoadBalancer
  Service only for explicitly published ports and IngressRoutes only for
  domains; there are no server-side templates. An app with a published
  host port or `host_network` is reachable at the server's address without
  a domain, so the UI labels it "Public on port N" or "Public (host
  network)", never "Private". Pull request previews keep
  their generated names (posting a URL on the pull request is what they
  are for). (4) *UI*: no domain reads as a calm "Private" state, not an
  error: the Domains tab names who can reach the app and its private
  address, with "Generate domain" as the primary action when a name can
  be generated and "Add custom domain" beside it; the resource header,
  the Overview and the canvas tile show the public host name or
  "Private". UI audit F07 ("generated domain on first deploy by default")
  is superseded. *Amended 2026-12-08 (council R2):* the server resolves
  the exposure (`Resource.exposure`: `public-domain` with the name,
  `public-port` with the ports, `public-host-network`, `private`; plus the
  compose services responsible) from the domains, allocated and requested
  published ports, `host_network`, and a compose stack's services
  (`network_mode: host`, a host side to a port; from the running release,
  else the inline file), so a stack whose service shares the host's
  network no longer reads "Private". The UI reads that field everywhere
  and falls back to its own reading only for a control plane that does
  not send it. *Also amended (council R2):* turning on sslip.io-style
  names or saving a wildcard base (the instance's or an org's) names,
  within seconds, every app already waiting for one: apps of environments
  whose "publish every app" switch is on (it can be on with no base) and
  pull request previews, in any org for the instance settings. The copy
  said "publishes nothing"; now `GET /instance/routing` (`would_publish`:
  `sslip`, `base`, across orgs, for instance admins) and
  `GET /orgs/{id}/routing` (`would_publish`, that org; example names only
  of resources the caller may read) count them, the actions say "publishes
  nothing now" or ask "This publishes N apps in M environments now: …"
  first.

- <a id="n57"></a>**2026-12-08, D13 "Web runtime" (supersedes the container
  part of D13; performance pass).** The dashboard no longer runs as a
  Node.js container. On an idle host `kubeify-web` was the heaviest Kubeify
  process (~156 MB RSS for a frontend with no server-side work: every route
  was dynamic only to stamp a CSP nonce). The web app is now a static export
  (`output: "export"`) baked into the server image and served by
  `kubeify-server` for every path outside `/api` (routes with ids from a
  placeholder page, `/` → `/projects`, the export's 404 page), with the same
  Content-Security-Policy: a fresh nonce per page response, put on each
  script as the server sends the page. Still no auth or business logic in
  the frontend. Upgrades from 1.1 keep the dashboard on the old container
  until the new server is ready, then remove the container (its image stays
  for `kubeify rollback`); manifests keep a `web` image entry (the server
  image) because 1.1 requires one. See
  [architecture.md § Dashboard](architecture.md#dashboard).

- <a id="n58"></a>**2026-12-09, spec §6 "Domains" and §3 one-click
  databases (a public database may have a domain with a Let's Encrypt
  certificate).** A public database (exposure on) in a Docker environment
  may have one custom domain. The domain names the database's public
  port (TCP through the edge, the same host port), never an HTTP route;
  only the host name is configurable. While the database is public the
  name is a TLS name of the server's routing, so the certificates leader
  orders and renews its certificate like any routed name (HTTP-01 when
  the name resolves to the server, DNS-01 with the org's DNS provider),
  and the database installs it as its server certificate once usable,
  only if the certificate belongs to the database's own org. Kubeify's
  internal certificate (naming the domain too) serves while issuance is
  pending or failing and is the fallback when the public certificate
  stops being usable. The public connection string then uses the domain,
  verified against the system's roots. *Unexposing keeps the domain* (the
  user's configuration, like a stopped app's domains) but takes it out of
  the routing and drops the TLS material, so a private database neither
  advertises the name nor keeps renewing its certificate; publishing
  again restores both. Generated names (and sslip.io-style names) are not
  given to databases (`kind_not_routed`), and Kubernetes environments
  refuse database domains for now (`database_domain_unsupported`).
  Renewal of database certificates no longer waits for a deploy: a live
  reload where the engine supports it, else a system redeploy through the
  deploy controls (see security.md, "Databases").

- <a id="n60"></a>**2026-12-10, spec §6 (routing): route from any server.**
  Every server's edge answers every routed domain, so DNS may point at any
  Kubeify server or at one *ingress host name* every app domain CNAMEs to
  (a Coolify migration put `*.example.com` and every app behind
  `prod.example.com`, often Cloudflare-proxied). Supersedes the
  per-server-only part of n13; n13's port ownership on control-plane hosts
  stays.
  - **TLS: SNI passthrough, not terminate-and-re-encrypt.** A name owned by
    another server is a TCP router (`HostSNI`, `tls.passthrough`) on the
    receiving edge's `websecure`, to the owner's new `meshsecure`
    entrypoint (8451, published on the owner's mesh address only). The owner
    terminates TLS with the certificate it already has, so certificates are
    never copied to other edges and the certificate side is unchanged
    (`set_routed_hosts` still lists a name on its owner only).
    Terminating at the receiving edge would have meant distributing every
    org's keys to every server and, for an org-dedicated server, other
    orgs' keys to it. Port 80 is an HTTP router per forwarded route on
    `web`: the HTTPS redirect is answered by the receiving edge itself,
    plain HTTP goes to the owner's `meshweb` (8450). A host name split
    across servers by path is terminated by its *primary* (the owner of its
    shortest prefix, ties by server ID), which relays the other owners'
    paths as HTTP to their `meshweb` (`kubeify_core::routing::forward`).
  - **No loops.** Forwarding routers exist only on `web`/`websecure`; the
    mesh entrypoints carry the server's own routers only (and, on a
    control-plane host, the panel passthrough to the installer's Traefik),
    and `meshweb` never redirects or forwards. A request crosses the mesh at
    most twice (receiving edge → primary → path owner).
  - **ACME.** Unchanged and already server-independent: every edge's
    `kubeify-acme-http01` router matches the challenge path for any host and
    sends it to the control plane, which holds the tokens in Postgres. A
    challenge for a name owned by server A that lands on server B (or on a
    Cloudflare-proxied name reaching any edge on port 80) is answered.
  - **Client address.** `meshsecure` trusts PROXY protocol v2 and
    `meshweb` trusts `X-Forwarded-*` only from the forwarding servers'
    exact mesh addresses (`/32`, `/128`, from the peer list), not the
    mesh's whole range: with Tailscale that range is every device of the
    tailnet, any of which could otherwise claim an allowlisted client
    address or dodge a rate limit. The public entrypoints trust neither (a
    client's own `X-Forwarded-For` is dropped). On `meshweb` the
    address-based middlewares (allowlists, rate limits) read the client
    from `X-Forwarded-For` (`ipStrategy.excludedIPs` = the same addresses).
    The list is part of the edge's static configuration, so a server
    joining or leaving the forwarding servers (its agent starts or stops
    announcing the capability, its mesh address changes) re-syncs every
    server and recreates each edge once (≈1 s, n14). An allowlisted name
    is not forwarded for the receiving server's own containers (as on its
    owner).
  - **Panel domain.** Edges that are not on a control-plane host pass the
    panel domain (and the pending one, and the public base URL's host)
    through to the control-plane hosts' `meshsecure`, where a TCP router
    passes it on to the installer's Traefik (PROXY v2 when it trusts it),
    and redirect it on port 80 themselves.
  - **Owner unreachable.** Peer transports dial for 3 s: plain HTTP answers
    502 (refused) or 504 (no answer); a passed-through TLS connection is
    closed (a Cloudflare-proxied name shows Cloudflare's 52x page). The
    receiving edge cannot answer HTTPS with an error page without the
    certificate, which is the price of passthrough.
  - **Scope and cost.** On by default (`route_from_any_server`, an instance
    setting) when the instance has a mesh; every app server forwards
    (build servers and Kubernetes nodes never do; a server dedicated to an
    org forwards only that org's names and the panel). A server joins only
    when its agent announces `routing_mesh_ingress`; agents of earlier
    releases keep per-server routing. Each document carries the other
    servers' names and paths (no middlewares, headers or secrets of other
    servers), so changing a domain's options only re-pushes its owner; a
    name added, removed or moved re-syncs every server (one debounced pass
    per burst, pushes only where a document's hash changed). Forwarding
    carries exactly the routes their owners serve (the same filter: a row
    failing validation, a broken middleware, a route an old agent cannot
    serve), so a bad row on one server never makes another server's
    document invalid. Turning the
    feature on, or a server's mesh address changing, recreates each edge
    once (≈1 s, n14). `kubeify-edge` binds the mesh ports on the mesh
    address (the interface exists before Docker starts,
    `kubeify-network.service`); when the agent (re)creates the edge while
    the address is missing, or another program already holds 8450/8451
    there (a workload that published them before they were reserved), it
    leaves the mesh entrypoints and forwarding out rather than fail the
    whole edge: the server serves its own domains and reports a warning
    naming the port and its holder. The host firewall already accepts the
    mesh interface and never lists 8450/8451 as public.
  - **Kubernetes mode.** Docker edges do not forward to clusters and
    cluster ingresses do not forward to Docker servers: a Kubernetes
    environment's domains point at the cluster as before (and get the
    per-target DNS check).
  - **Known behaviour: a path route under another server's wildcard.** A
    name is passed through by SNI to one primary, chosen among the routes
    of that exact name. With `*.example.com/` on server A and
    `a.example.com/api` on server X, every edge passes `a.example.com` to X
    (an exact name wins over the wildcard), and X has no route for
    `a.example.com/`: HTTPS requests for it answer 404, whichever server
    received them. Routing the rest of the name to the wildcard's owner
    would need X to relay paths it does not own to A; not done. Give the
    name an explicit `/` route (on A, or on X) instead.
  - **DNS hints.** With the feature on, a name is `ok` when it resolves to
    any forwarding server's public address or to what the ingress host
    name resolves to (an unproxied CNAME resolves the same); Cloudflare's
    ranges stay `proxied`, naming the ingress host name as the target.

- <a id="n61"></a>**2026-12-10, spec §6 (routing): named middlewares.** An org
  defines reusable middlewares and attaches an ordered list of them to any
  domain (app or compose service). Typed only: forward auth (address,
  response and request header lists), basic auth (bcrypt hashes sealed
  with the org key, never returned), IP allowlist,
  custom headers, rate limit and regex redirect; every field is validated
  in the API and again when the agent checks the document, and Traefik's
  options are built from those fields alone (no raw configuration).
  Org-level rather than project-level: the motivating case is one TinyAuth
  used by apps of several projects, and certificates and DNS providers are
  org-level too. Permissions as for domains: members read them,
  `domain:manage` at the org writes them, `domain:manage` on the resource
  attaches them; every write is audited. They run after the domain's own
  allowlist, rate limit and basic auth (refused clients spend nothing) and
  before strip-prefix and headers (a forward-auth sees the original path),
  always on the owning edge, so they apply whichever edge received the
  request (n60). **Forward-auth addresses must be `https://` URLs with a
  public host name or address**: the edge sits on every environment
  network on its server and next to the control plane, so an internal name
  or private address would let one org's middleware query another org's
  containers (and copy their response headers); with HTTPS and certificate
  verification, a public name pointed at an internal address fails the
  handshake. A TinyAuth therefore goes through its public name. **A
  forward-auth always receives the `X-Forwarded-*` headers the edge set**
  (`trustForwardHeader`): the public entrypoints drop a client's own and
  `meshweb` accepts them from peer servers only, so a path relayed over
  the mesh as HTTP still reaches the service as `https` from the client's
  address (with the switch off it saw `http` and the peer edge). The API's
  `trust_forward_header` is accepted for compatibility and ignored. A
  middleware still attached to a domain outside the trash cannot be
  deleted; domains in the trash (which cannot be edited there) lose it,
  so a restored one comes back without it (the deletion's audit entry
  names them). Agents of earlier releases
  ignore unknown document fields, so a route with named middlewares is
  never sent to them (it is left out, not served without its
  forward-auth). Kubernetes mode renders them as Traefik `Middleware`
  objects (basic auth via a Secret).

- <a id="n62"></a>**2026-12-10, spec §6 (routing): HTTPS backends.** A
  domain's backend protocol is `http` (default) or `https`, optionally
  without verifying the backend's certificate (self-signed; Warpgate's web
  UI only serves TLS). HTTPS backends get their own edge service
  (`hs-`/`hk-` names next to `h-`) and skip-verify one shared
  `serversTransport` (`kubeify-upstream-insecure`); a route only ever
  names it through its service. Kubernetes mode sets `scheme: https` on the
  IngressRoute service; skip-verify would need a `ServersTransport` object
  (a new kind for the renderer, the prune list and the cluster role), so it
  is refused there with `unsupported_in_kubernetes` and the renderer leaves
  such a route out.

- <a id="n63"></a>**2026-12-10, spec §6 (routing): a single org's base may
  be the panel's apex.** An org's wildcard base may cover the instance's
  own names (panel domain, public base URL host) and the panel domain may
  sit one label under an org's base, **only while the instance has one
  organization**: generated names skip the instance's names, and the rule
  protected other organizations, of which there are none. This lets a
  single-org install use `example.com` as the base with the panel at
  `cloud.example.com` and custom names like `app.example.com`. With several
  organizations the earlier rules stay.

- <a id="n64"></a>**2026-12-10, spec §12 (dashboard): sign-in layout, recovery
  codes acknowledgement, sub-second durations.** The signed-out pages use
  the app's own canvas/panel layout instead of a centered column: the dotted
  canvas names the instance (its address in large mono type, the version
  under a hairline) and the form sits in a docked panel on the right, so
  someone running several instances sees which one they are signing in to.
  Turning on an authenticator app shows the recovery codes in the same step
  (the confirm call already returns them; nothing changed server-side) and
  the step closes only after "I've saved these codes somewhere safe" is
  checked; regenerated codes use the same acknowledgement. Deploy durations
  under one second read "<1s" instead of "0s".

- <a id="n65"></a>**2026-12-10, spec §6 (routing): a page for host names
  nothing is linked to.** A name whose DNS points at a Kubeify server but
  that no domain, forward or panel route claims used to get Traefik's plain
  `404 page not found`. It now gets a small page: `404`, "This site doesn't
  exist" and "No site is set up at `<host>`." (the `Host` header, printed
  only when it is a plain host name, HTML-escaped). Self-contained HTML
  (inline CSS, Swiss monochrome, light and dark via
  `prefers-color-scheme`, system fonts after Geist), no links, no redirect
  (since [n92](#n92), one to HTTPS),
  `Cache-Control: no-store`, a CSP allowing nothing but the inline style,
  `X-Robots-Tag: noindex`, and nothing about Kubeify (no version, instance,
  panel name or `Server` header), so it does not tell a visitor which panel
  this is.
  - **Where.** Every edge serving `web`/`websecure` (on those and, with
    the mesh entrypoints, on `meshweb`/`meshsecure`, where a peer may still
    forward a name this server just stopped serving), and on a
    control-plane host the installer Traefik's `websecure` too (it keeps
    every SNI name while the edge does not take 443's app traffic, e.g. no
    domain on that host yet; with the edge as front door, unknown names
    are passed through to the edge as before).
  - **Never in the way.** One router per entrypoint group with priority 1
    (the lowest explicit priority; Traefik reads 0 as "the rule's
    length"), rule `PathPrefix(/) && !HostRegexp(^[0-9.]+$|:)`. Every
    other router Kubeify writes has 100 000 or more (installer: 100–200),
    and TCP routers (TLS passthrough of other servers' names and the
    panel, the agents' SNI routes) are matched before any HTTP router, so
    routes, wildcards, path routes, the ACME challenge route, redirects,
    forwards (n60) and the panel all win. Requests by address (an IP
    literal as host, or no SNI on the installer's 443) keep Traefik's own
    404, so the bootstrap port, join and webhook routes and visits by IP
    answer exactly as before. n60's known case (a path route under
    another server's wildcard) still answers 404, now with the page.
  - **Who answers: the agent, inside the Traefik container's own network
    namespace.** Traefik v3.5 cannot answer with a body by itself (no
    static-response middleware; `errors` needs a backend), a local plugin
    would change every edge's static configuration (an edge recreate on
    every server, n14) and run interpreted Go, and a container per server
    is the weight we wanted to avoid. A responder in the agent listening on
    a host address would need a firewall rule (ufw's default deny drops
    container→host traffic; single-server installs have no mesh address)
    and would be reachable by every container on the host. Instead the
    agent opens the listening socket in the Traefik container's network
    namespace (`setns(2)` from a short-lived thread, `127.0.0.1:9181`,
    `kubeify_agent::not_found`): only that container can connect, nothing
    is published, no firewall or network changes, no new container. The
    process Docker reports must carry the container's ID in its cgroup
    (the agent shares Docker's PID namespace), otherwise nothing is bound.
    The cgroup check and the namespace go through one handle on the process
    (a pidfd on Linux 5.8+, plus its `/proc/<pid>` directory, files opened
    relative to it), and the bind thread joins that namespace file, so a
    PID reused in between cannot put the socket elsewhere; the container
    (ID, PID, namespace) is confirmed again before the route is installed
    (Sol R1 #10).
    Bounded: 64 connections at once, 8 KiB heads within 5 s, one request
    per connection; Traefik rate-limits the catch-all per client (50/s,
    burst 100).
  - **Lifecycle.** A container restart gets a new namespace: the agent
    checks every 5 s (at once after it recreated the edge itself) and binds
    again; until then, and while the agent restarts (self-update), unknown
    names answer 502 for a few seconds. The catch-all file
    (`kubeify-not-found.yml`) is written only after a socket was bound on
    the host, so an agent that cannot join namespaces (not root, Docker in
    a VM) leaves Traefik's 404 rather than producing 502s.
  - **Upgrade.** No static configuration changes: an existing edge is not
    recreated. After the agent's self-update it binds the socket and
    uploads the file into the running edge (and writes the installer
    Traefik's file, which watches its directory); no routing re-push is
    needed. Full routing applies include the file from then on (it is
    confirmed like every other object and not pruned).
  - **Not covered.** A server whose edge serves no domain and forwards
    nothing (route from any server off, or no mesh) does not listen on
    80/443 at all and keeps refusing connections: publishing 80/443 there
    for the page would recreate edges and could collide with a workload
    publishing those ports. **Kubernetes mode** keeps the cluster Traefik's
    404: the responder would have to be reachable from the cluster's
    Traefik pods, and the one agent port pods reach (the HTTP-01 relay on
    `:8448`) has per-source connection limits that scanner traffic to
    unknown names would use up, starving certificate challenges. A
    separate relay port (a firewall exception for pods) plus a catch-all
    IngressRoute would do it; not now.
  - **Linked but not serving** (unchanged): a domain whose resource is
    stopped or has no replicas keeps its router with an empty backend
    list, so it answers Traefik's `503 Service Unavailable`; one whose
    environment network is missing also 503; a forward to an unreachable
    server answers 502/504 (n60). Those names exist, so they do not get
    "This site doesn't exist".

- <a id="n66"></a>**2026-12-10, spec §12 (information architecture):
  Overview, a collapsible sidebar and attention dots.** Asked for by the
  owner. (1) *Overview* is a fifth top-level section, above the spec's
  four, and the landing page: `/` redirects there, as do sign-in (the
  default return target), the mark, the org crumb, deleting an org and the
  not-found page; its chord is `G` then `O`. It summarizes on purpose (the
  spec's "no repeated information" is about panels that compete, not a
  home page): counts with health, what needs attention, projects worst
  first, recent deploys (from the projects' own activity feeds, there is no
  org-wide one), backups, servers with usage (only with pool read), and
  updates and certificates; every row links to the page that owns it.
  (2) *The sidebar* is labeled by default (the 01-mono layout: icon and
  name in rows, the org's name, the account's name and address) and
  collapses to the 56px icon rail of variation A, with tooltips naming each
  item and its chord. The choice is per browser (`data-sidebar` on
  `<html>`, set by the boot script before first paint, like the theme),
  toggled by a button at its foot, `[` (a single-key shortcut, so it
  follows the switch for those) and the palette. Phones keep the tab bar
  (now five tabs). The API status in the sidebar says nothing while the
  API answers and "API unreachable" (the dot alone on the rail) when it
  stops. (3) *Attention*: `GET /orgs/{id}/attention` lists what needs a
  look — failed/degraded resources and failed latest deploys, deployment
  requests the caller can decide, offline servers, unhealthy clusters,
  security updates, pending reboots and failed host update runs, failed or
  partial latest backups, Kubeify's own backup failing, no mail provider,
  expired/failed/expiring/not-renewing certificates and a newer Kubeify
  release — each filtered by the permission of the page that shows it
  (resource:read / backup:read per resource, the approval rules, pool read,
  `org:read`, `instance:mail`, `instance:settings`, `instance:update`).
  Database reads only (no agent round trips), polled every minute by the
  dashboard. Not included, because the data doesn't exist or isn't cheap:
  missed backup slots (only audit events; the Backups page shows them),
  ordinary package updates (always present on a Debian host; the server's
  Updates tab lists them), destinations failing their connection test,
  notification channel failures. The sidebar section, the sub-navigation
  item (Settings' list and its overview rows, where the Instance row adds
  up the instance's pages) and the tab (Backups, a server, a resource)
  that lead to an item carry a dot: red for a problem, amber for a
  warning; the link's name adds "— N items need attention". The dot that
  used to mark Projects while approvals waited is one of these items now.

- <a id="n67"></a>**2026-12-10, spec §5 "Zero-downtime rolling deploys" (every
  replacement is health-gated; audit of the paths).** Every path that
  replaces or restarts running containers, as of this note:

  | Path | Docker mode | Kubernetes mode |
  |---|---|---|
  | Image deploy; Dockerfile, Railpack and Git builds | `DockerRollout` with `recreate`: all new replicas start next to the old ones, pass the health gate, take the traffic (aliases, edge backends), then the old ones drain | Deployment `RollingUpdate` |
  | Compose stacks | the same rollout per service, in dependency order; services publishing ports switch through the edge like apps | refused (n23) |
  | Redeploy, rollback | rollout with `recreate` | rollout of the release's objects |
  | Restart | rollout with `recreate`: a surge of all replicas, never stop-all (checked: the old replicas stop only after every new one is healthy) | restart annotation, Deployment `RollingUpdate` |
  | Variable, file and setting changes | saved only; they ship with the next deploy (a rollout). A database's renewed TLS certificate is written into the running container (`DockerReloadFiles`, no restart) | same |
  | Scale | healthy replicas of the release are kept; the difference starts behind the health gate or drains | replica count |
  | Start / stop | nothing runs to protect / stops everything (intended) | same |
  | Image updates (n68) | a normal deploy | same |
  | System redeploys | database TLS delivery is a `Redeploy` (stop-first, a database); certificates of app domains are dynamic edge configuration (n14), nothing restarts; re-sealing secrets changes nothing that runs | — |
  | Host maintenance (Docker/kernel updates, reboots) | a planned outage of that server's workloads (n31; D11 keeps an app on one server); a failed package update puts every changed package back, verified, before the workloads start again (n70) | node drain respects disruption budgets |
  | Agent self-update | containers keep running (the agent is a host binary) | — |
  | Raw published-port set changes | the edge is recreated, about a second (n14) | LoadBalancer Service |

  Changes made: (1) a replica **without a health check** must also accept
  connections on its port (the first published TCP port, else the first
  declared one) before the switch, at most 60 s; past that the rollout
  switches anyway and says so in the log (the app may listen elsewhere;
  failing those deploys would break apps that worked). Before, two seconds
  of running counted as healthy. That wait runs from the probe helper;
  when the helper cannot start (its image cannot be pulled on a fresh
  server, say) the rollout gates on the container running instead and the
  deploy log says so (Sol review R2 #7); an explicit HTTP or TCP health
  check still fails the rollout without it. (2) **Stop-first** stays for one-click
  databases (two servers must never share a data volume) and host-network
  apps (their replicas hold the host's ports, so a second copy cannot
  start); it now has its own `stop_old` phase, and the dashboard says why
  and that a short interruption is expected. Every old replica must be
  confirmed stopped (Docker reports it gone, or its inspect says
  `Running: false` and neither restarting nor paused; an inspect without
  `State` or `Running` counts as unknown, Sol R2) before a new one starts: when a stop fails and the old process lives on, or Docker
  cannot tell, the rollout fails with `stop_old_failed`, starts nothing
  and keeps the previous release, saying it is (or may be) still serving
  (Sol R1 #4). (3) Compose `container_name`
  is accepted: it becomes another host name of the service on the stack's
  network (checked against the service names and other `container_name`s),
  and Kubeify keeps naming the containers, because old and new replicas of
  a service run side by side during a rollout. (4) Kubernetes Deployments
  were already `RollingUpdate` with `maxSurge` 25 % (rounded up: at least
  one extra pod) and `maxUnavailable` 0 %, plus `minReadySeconds: 2`
  without a readiness probe; a resource that sets `max_unavailable_percent`
  explicitly keeps its choice. Surge rather than one-at-a-time in Docker
  mode: the guarantee is the same (never fewer healthy replicas than
  before), one switch instead of N, at the cost of briefly running twice
  the replicas (quotas count the desired replicas). Tested by
  `crates/server/tests/rolling.rs`: a one-replica app under a 20 ms probe
  loop through its published port for redeploy, restart, a variable
  change, scaling up and down, an image update and a rollback, and a
  compose service with a published port and `container_name`; zero failed
  requests on each.

- <a id="n68"></a>**2026-12-10, spec §5 (automatic image updates, opt-in per
  resource).** A resource that runs a pulled image by tag (an image
  source, or compose services pulling images) can watch that tag and roll
  out a new digest. (1) *Scope*: the tag the **current release** was
  deployed from (an image changed in the settings but not deployed is not
  watched: an update never ships an undeployed image); never images pinned
  by digest, built images (they change with their source), one-click
  databases (versions change through their settings) or a stopped
  resource. Compose releases record each service's tag as written
  (`requested_image`) from this release on; older stack releases need one
  deploy first. (2) *Checks*: per resource, off by default, every 60
  minutes by default (5 minutes to 7 days), each next check jittered by
  ±10 %. The maintenance leader claims due watches (`FOR UPDATE SKIP
  LOCKED`, the next check moved at once) and queues an
  `image_update.check` job each, at most 25 per tick. A check is one `HEAD
  /v2/<repo>/manifests/<tag>` (Docker Hub does not count `HEAD` requests
  against its pull limit) asking for an index first (the digest `docker
  pull` records), with the registry credentials a deploy would use; Docker
  token authentication (`WWW-Authenticate: Bearer`) and Basic are
  followed; the credentials go only to the registry's exact origin
  (scheme, host and port) and, across origins, only to the known token
  service of that registry (`TOKEN_SERVICES`: `auth.docker.io` for
  `registry-1.docker.io`/`index.docker.io`, `gitlab.com` for
  `registry.gitlab.com`; GHCR, Quay, GCR/Artifact Registry, ACR and public
  ECR serve their token endpoint on the registry host); any other realm is
  asked for an anonymous token, and a refusal says why (Sol review R1 #6,
  2026-12-10: the earlier "same registrable domain" rule grouped hosts
  under public suffixes like `co.uk` and other ports of the registry host).
  A 429 defers the next check by its `Retry-After` (1 h without
  one), a 5xx by 10 minutes. Requests go through the notification SSRF
  guard (no loopback, link-local, metadata or Kubeify's own networks unless
  allowed; no redirects); registries on `localhost` are spoken to over
  plain HTTP, as the Docker Engine does. (3) *Rolling it out*: a new digest
  starts a normal `Deploy` through `ops::start` as `system:image-updates`
  with an `image_update` origin (repository, tag, digest), so freeze
  windows (the check records "waiting" and tries again at the next
  interval), allowed sources, runtime policies, quotas, approvals (a
  deployment request), the health gate and keeping the previous release on
  failure all apply. It ships **only the watched image change** (Sol
  review R2 #4, 2026-12-10): its deployment is the **current release's
  snapshot** (compose file, built images, environment, secrets and
  settings as deployed; a new release with `source_deployment_id` = that
  release) with only the watched services re-pinned; nothing is built
  (`build:` services keep the release's images) and settings saved since
  but not deployed (another service's pinned image, variables, a staged
  tag) are not picked up: they ship with the next deploy. The checked
  digests are pinned (Sol review R1 #3): the snapshot keeps
  `image_update.{base,pins}` (also through a deployment request's
  approval), and the deployment pulls `repo:tag@sha256:<checked>`, never
  what the tag points at by then; the audited `to` digest is the deployed
  digest. Its job is `deploy.image_update` (Sol review R3 B1), a kind
  control planes before image updates do not claim: their `deploy.run`
  worker knows nothing of the pins and would pull the tag (or rebuild a
  stack) during a rolling upgrade; deployments started when a request is
  approved use it too. Its deployment request waits as `pending_guarded`,
  then `approved_guarded` (Sol review R4 K1; migration
  `20280128120000`, which swaps the state `CHECK` for a `NOT VALID` widened
  one under `lock_timeout = 5s` so approvals never queue behind it for
  long; `…120001` validates it and `…120002` moves older open requests,
  each in its own transaction, Sol R5), states the previous release's
  approval endpoint (which decides `pending` requests only) and housekeeping dispatcher
  (which starts `approved` ones only, through `deploy.run`) never match;
  the API, the UI and notifications show them as `pending` / `approved`,
  and only upgraded instances approve, start, expire or cancel one. Like
  `queued_guarded` host runs (n70), this release writes the states at
  once. During a rolling upgrade the previous release still lists such a
  request under its stored state and its housekeeping, seeing a finished
  request, drops its sealed secrets (the request then fails at dispatch,
  `invalid_snapshot`, and is asked for again by the next check) and may
  free its idempotency key: neither starts anything. A test runs the
  previous release's approval and dispatch statements (213fe913) against
  a guarded request. It runs the **replicas running now** (Sol review R3
  B3): those of the resource's latest successful deployment that ran
  containers (the release, or a completed scale, restart or start of it),
  never a count saved but not deployed; a request also checks this when
  it is dispatched, under the resource lock (Sol review R4 L1): a scale
  completed while it waited for approval makes it `stale`
  (`replicas_changed`, "skipped" on the watch, the digest set released),
  never a deploy that puts the old count back, and the next check asks
  again with the count running then. At start, when an approved request
  is dispatched and again when the deploy job runs, one check applies (Sol
  review R3 F1): the release it was made from must still be **the**
  current release (a redeploy of the same snapshot is another release) and
  still run the checked tags (a single image's settings still name that
  tag). Otherwise the deployment ends `cancelled` with
  `configuration_changed` (a request goes `stale` with that code), the
  release keeps running, the watch shows **skipped**, and the digest set
  is released: the watch forgets it was started and the skipped request's
  or deployment's idempotency key is freed, so the next check starts it
  again against the release running then. The release, the watch's
  "skipped" and the key happen in the transaction that ends the deployment
  or request, and only when that transaction ended it (Sol review R4 L2):
  a crash in between cannot leave the digest set marked as rolled out; a
  retried deploy job that finds its deployment already skipped and still
  holding its key frees it. An
  image update's deployment request keeps `only_if_running`: dispatched
  after approval onto a resource stopped meanwhile, it is not started; the
  request goes `stale` (`resource_stopped`, audited
  `deployment_request.stale`; the digest set is released too). A digest
  set is started once: when its deploy fails, the next new digest starts
  another (no retry loop against a broken image); one that never ran
  (skipped) can start again.
  The deployments list shows it as "Image update"; `resource.image_update`
  (images, old and new digests, the deployment) and `resource.image_updates`
  (settings) are audited, and the deploy notifications name it "image
  update". (4) *Access*: reading needs `resource:read`; turning it on or
  changing the interval needs `resource:update` and `deploy:create` (an
  enabled watch deploys on its own); "Check now" needs `deploy:create` and,
  with the watch off, only reports whether a new digest exists. Settings
  show the watched images with their running and latest digests and the
  last check.

- <a id="n69"></a>**2026-12-10, spec §12 (dashboard): live rollout progress.**
  The agent reports every rollout phase as structured progress (strategy
  and reason, old replicas and how many still serve, new replicas and how
  many passed the health gate, the compose service); the control plane
  keeps the latest report on the deployment's `roll_out` stage
  (`StageView.rollout`, pushed over the deployment's event stream like any
  stage change; agents of earlier releases report phases without counts).
  The deployment view and the resource panel's deploy summary show the
  phases as a ruled row (Pull → Start new → Health gate → Switch traffic →
  Drain old; stop-first: Pull → Stop old → Start new → Health gate →
  Switch traffic) with the old/new counts beside status dots; the strategy
  is one sentence (rolling, or stop-first with its reason and "expect a
  short interruption"; Kubernetes names blue-green and canary). Settings
  gain an Updates row: the strategy sentence and, for pulled images, image
  updates (n68).

- <a id="n70"></a>**2026-12-10, spec §9 (host maintenance): automatic security
  updates.** An opt-in policy installs *security* updates of host packages
  by itself, with the same run machinery as a person's update (baseline,
  per-item verification, rollback, `update.succeeded` / `update.failed`).
  - **Policy and inheritance.** Instance-wide (`PUT /host-maintenance/policy`
    `auto_security_updates`, `auto_security_include_docker`; off by
    default), overridden per cluster and then per server
    (`PUT /clusters|servers/{id}/maintenance-policy`, `null` inherits),
    field by field, the same server → cluster fallback as maintenance
    windows. The dashboard has the instance policy (Settings → Security
    updates) and the server's own choice (its Updates tab); the cluster
    override is API-only, like cluster windows (n31 (9)). Changing any of
    them needs `instance:servers` (n31 (3)).
  - **When.** Only inside an open maintenance window: the host-maintenance
    leader looks every minute for servers whose policy is on, whose window
    is open, that have no active run and whose last detection lists
    security updates. It detects again (fresh package lists) and queues a
    window run for exactly the security packages, which starts as soon as
    the group's concurrency allows. A server without a window (its own or
    its cluster's) is never updated automatically; its Updates tab says so.
  - **What.** Packages the distribution marks as security updates (apt:
    from a `-security` suite; dnf: named by a security advisory) of the OS,
    kernel, WireGuard tools and Tailscale items. The kernel is only staged:
    n31 (2) stands, nothing reboots automatically, and the pending reboot
    is shown on the server. Docker and containerd are left out unless the
    policy also sets `auto_security_include_docker`: their update is the
    planned outage of n31 (1), and this opt-in replaces the typed server
    name a person gives. Because Docker's own repository does not mark
    security releases, an included Docker/containerd item is updated in
    full. k3s, Traefik and the agent are never part of it.
  - **Checked again before it runs** (Sol R1 #1, R2 #2). A queued
    automatic run is checked when the leader dispatches it and again by the
    worker right before each item while the host is still unchanged: the
    agent must run guarded updates (below), the policy that applies now
    must still be on, still include Docker for a Docker/containerd item,
    every other package must still be listed as a security update by the
    latest detection, and the window it was planned for must still be open
    (a person's window run: some window open). Otherwise it is cancelled
    with the reason (`agent_outdated` / `policy_changed` / `window_closed`,
    shown on the server's Updates tab, audited `host_update.invalidated`)
    and its package set may be tried again in a later window. What that
    last check decided goes into the agent command, never an earlier
    capture: refuse a runtime change (automatic without Docker) and a
    **write deadline**, the open window's end (none for a person's run
    started outside a window). The deadline bounds the **start of the
    actual change** (Sol R3 P1): the agent resolves the transaction, saves
    rollback packages, **downloads the transaction's packages into the
    package manager's cache** (apt `--download-only`, dnf `install
    --downloadonly`; Sol R4 P1), then takes the package manager's lock
    (apt: it holds dpkg's `lock-frontend` itself, and its apt commands run
    with apt's own locking off, so apt never waits for a lock after the
    check; dnf: rpm's lock cannot be held across dnf, so the agent waits
    until it is free), checks dpkg's state and that the installed packages
    did not change (below), checks that the drain can run and nothing was
    cancelled, checks the deadline, and only then reports `write_started`
    and begins (drain, packages). The install reads the cache only (apt
    `--no-download`, dnf `-C`), so no download happens after the deadline
    check. *Residual*: dnf only saw rpm's lock free and cannot hold it, so
    another rpm client can still start between the check and dnf's own
    lock (dnf then waits for it); a package the repository changed between
    the download and the install is not in the cache, so the install fails
    before changing anything rather than fetching it; dnf 4 may still read
    a local (`file://`) repository under `-C`, which is not a download. A lock still held by another program at the deadline, a
    deadline passed while waiting, or a cancellation before that point
    answers `window_closed` / `cancelled` with the host untouched and
    `write_started` never recorded; the run is cancelled the same way.
    Without a deadline the lock is waited for up to 5 minutes
    (`package_manager_busy`). The run log names both. A step marked running is not a change that began: each
    package step records whether its command started writing (`wrote`,
    from the command's `write_started_at`); a step resumed after an
    interruption re-attaches to a command that wrote, and stops one still
    pending or running without a write (cancel, wait for its answer) so it
    is checked again and sent as a new command. A run that started
    changing the host is never interrupted (n31 (6)); later items carry no
    deadline. **Clock sync is required**: the deadline is a wall-clock
    time (Unix seconds) set by the control plane and compared with the
    agent's clock, so both must run NTP (systemd-timesyncd, chrony); an
    agent clock that is behind by *n* minutes can begin a write up to *n*
    minutes after the window closed, one ahead refuses early. The agent's
    documentation lists it with the host prerequisites.
  - **The Engine in any packaging** (Sol R1 #2, R2 #3). Docker's own
    packages, the distributions' (`docker.io`, `docker-cli`,
    `docker-buildx`, `moby-*`) and the runtime under them (`containerd`,
    `containerd.io`, `runc`) are the Docker/containerd items, never OS
    packages. Because a quiet update can still pull one of them in as a
    dependency, the agent resolves every forward update first (`apt-get
    -s`, `dnf --assumeno`, under `LC_ALL=C`): an automatic run without the
    Docker opt-in refuses it before any change (`runtime_change_refused`);
    with the opt-in, and for a person's run, the server's workloads drain
    around it like a Docker item and the runtime packages are saved and
    restored with the rest on failure. Reading the transaction fails
    closed: apt's rows must add up to its summary line, dnf sections and
    rows must be ones Kubeify knows (dnf 4's `replacing NAME.ARCH` rows
    lose the architecture suffix; fixtures of apt, dnf 4 and dnf 5 are
    tested), anything else is `transaction_unresolved` with nothing
    changed. The install then commits exactly that transaction: every
    package pinned (apt `NAME=VERSION`, dnf `NAME-EVR.ARCH`), recommends
    and weak dependencies off, apt with `--no-remove` unless the resolution
    removed something and never `--allow-change-held-packages`; new
    dependencies are marked automatic again. Because the repository can
    still change between resolving and installing, the agent compares the
    runtime packages' installed versions before and after: one that
    changed without being allowed (any, for a refused run) fails the update
    (`runtime_changed`) and is restored with the rest.
  - **Removals and exact rollbacks** (Sol R3 B2, P2). The resolved
    transaction can remove packages (an obsoleting or conflicting
    package). An **automatic run refuses any removal** before any change
    (except an older kernel pruned past `installonly_limit`, below;
    `removal_refused`; a `replacing` row of a package the transaction
    also installs is its old version, not a removal). A person's run lists
    the removals in its log and goes ahead only when the agent saved a
    package file of every removed package's installed version
    (`removal_unrestorable` otherwise: nothing changed, the admin updates by
    hand if the removal is intended; there is no "accept the risk" switch
    in the dashboard). Before the first write the agent snapshots every
    installed package **by name and architecture** (`dpkg-query`, `rpm
    -qa`; `libssl3t64` amd64 and i386 are two packages) and afterwards
    compares: what changed is the update's real transaction (also reported
    as changes: a new package has no "from", a removed one no "to"), and
    anything outside the resolved transaction fails it
    (`runtime_changed`, `removal_unexpected`, `transaction_changed`). A
    rollback — the agent's own after a failure, or the control plane's
    after its verification failed — restores **each changed package
    explicitly**: an upgraded one to its exact earlier version
    (`--allow-downgrades` / `dnf downgrade`, never `--only-upgrade`, which
    skips missing packages and exits 0), a removed one reinstalled from its
    saved file or the exact repository version, a newly installed one
    removed; each restore transaction is simulated first and not run when
    it would change any other package. Then the agent **verifies** the
    package set against the snapshot and reports `rolled_back` only when
    every package matches; otherwise `rollback_incomplete` lists each one
    (`name:arch expected …, found …`) and the run fails with that code.
    The control plane's rollback carries the earlier state per package and
    architecture (`restore`), and is attempted even when a package is
    missing now (it is not rejected as "not installed"). A resumed apply
    reports and restores against its first attempt's snapshot (kept with
    the run's saved packages for 7 days).
  - **The baseline is taken under the lock** (Sol R4 K2). The agent
    snapshots the installed packages, resolves its transaction, saves and
    downloads, then takes the package manager's lock and snapshots again:
    when anything changed in between (`unattended-upgrades`, a person's
    `apt upgrade`), it releases the lock and resolves again, at most three
    times in all, then fails `state_changed` with the host untouched. The
    snapshot taken under the lock by the attempt that writes is the
    rollback baseline (saved with the run only once it reports
    `write_started`), so a rollback never attributes another program's
    update to this run and never undoes it.
  - **Installed state is a set of versions** (Sol R4 K3). Per name and
    architecture the snapshot holds every installed version: install-only
    RPMs (kernels, `installonly_limit`) have several. A transaction's
    `Removing` rows — including a kernel dnf prunes past the limit — are
    removals; a `replacing` row is the old version of a package the
    transaction installs (an upgrade) unless nothing installs that package
    (obsoleted: a removal). Changes are reported per version for such a
    package (`from` only: removed; `to` only: added), the control plane's
    `restore` carries both the earlier and the updated version, and the
    rollback puts a pruned kernel back beside the others and removes the
    new one; verification compares the sets. Only the versions a
    transaction replaces or removes are saved (not every installed
    kernel). An automatic run may remove exactly one kind of package: an
    older kernel pruned past `installonly_limit` (otherwise every kernel
    security update on an RHEL-family host at its default limit would be
    refused); like any removal it needs that kernel's package file saved
    first (`removal_unrestorable` otherwise; repositories that dropped the
    old kernel make the update a person's job).
  - **dpkg states** (Sol R4 K4). Only a fully installed package (`ii`, or
    held `hi`, without the reinstall-required flag) counts as installed at
    its version; half-installed, unpacked, half-configured or
    triggers-pending packages are listed with their state, so a restore
    that unpacked the old version but failed to configure it is
    `rollback_incomplete`, never `rolled_back`. The other way round (Sol
    R5): a version the rollback must take away counts as present in any
    state (`1.0-1 [unpacked]` is still `1.0-1`, compared by the version
    itself), so a partly installed new package is removed, never taken as
    already gone. Held packages stay in the
    snapshot. Because apt runs with its own locking off under the agent's
    lock, which also skips apt's "dpkg was interrupted" check, the agent
    checks under the lock itself: a journal in `/var/lib/dpkg/updates/` or
    anything `dpkg --audit` lists refuses the update (`dpkg_interrupted`,
    host untouched; run `dpkg --configure -a`), and a restore is not
    attempted while the journal is pending. apt's `Conf` rows are read
    with the rest of the simulation: one for a package the transaction
    does not install (left unpacked earlier) refuses it
    (`transaction_unexpected`), and in a restore it is an extra change.
  - **One restore transaction** (Sol R4 L5). Install (an exact version: a
    saved file or the repository's), downgrade and removal are resolved
    together: apt in one `apt-get install` (`NAME=VER` / files, `NAME-`);
    dnf 4 through a `dnf shell` script (`install …`, `remove …`, `run`),
    dnf 5 through `dnf do --action=install … --action=remove …`, both with
    `installonly_limit=0` so nothing is pruned (checked in AlmaLinux 9
    and Fedora 42 containers with a package at its install-only limit).
    The simulated transaction must do exactly the plan — each install at
    its version and architecture, each removal, a `replacing` row only for
    the old version of a package put back, `Conf` only for a package put
    back — or nothing runs.
  - **Process groups.** Package-manager processes run in their own
    process group; a command that exceeds its own timeout (45 minutes for
    a package operation) is killed with the whole group, so no maintainer
    script keeps running on its own.
  - **Agents and rolling upgrades** (Sol R2 #1). The safeguards above need
    agent support, advertised as the capability `host_update_guarded`; an
    older agent ignores the new command fields. Automatic runs start only
    on servers whose agent has it (the Updates tab says "update the agent
    to enable automatic security updates"; a queued run for an agent that
    lost it is cancelled `agent_outdated`); a person's plan on such a
    server says what the older agent does not do. Runs are queued as
    `host_update.guarded` jobs, a kind older control planes do not claim
    (workers claim only kinds they have handlers for), so during a rolling
    upgrade an older worker never sends a guarded run's apply without the
    refusal and deadline; `host_update.run` jobs an older leader queued are
    still run by the new worker. **Automatic runs wait as
    `queued_guarded`** (Sol R3 B4), a run state the previous release's
    leader never reads: it lists and starts only `scheduled` / `queued`
    runs (`state IN ('scheduled', 'queued')`, checked against its query at
    213fe913), so after a failover to an older leader an automatic run just
    waits until an upgraded instance leads again (and is cancelled
    `window_closed` if its window ends first). The migration widens the
    state `CHECK` and adds a unique index covering the new state, so an
    older instance still cannot queue a second run on that server (its
    `ON CONFLICT DO NOTHING` insert is its "a run is active" answer). This
    deliberately writes the new value in the release that adds it
    (docs/migrations.md asks for N+1): the point is that the previous
    release does not match it; it shows such a run with its raw state and
    cannot cancel it (an upgraded instance can). The API shows it as
    `queued`. A person's runs still wait as `scheduled` / `queued`: an
    older leader may start one as a `host_update.run` job, which an older
    worker runs with the older release's safeguards — the ones that
    release offered when the person confirmed the plan.
    **Downgrading the control plane** (Sol R4 L3): a `queued_guarded` row
    is invisible to the previous release's scheduler and cancel path, but
    its entry in the unique index still keeps that release from queueing
    any run on the server. Before rolling back to a release without it,
    turn automatic security updates off and cancel the waiting automatic
    runs; when the older release already runs, cancel them in SQL (`UPDATE
    host_update_runs SET state = 'cancelled', cancel_requested_at =
    coalesce(cancel_requested_at, now()), finished_at = now(), error_code
    = 'downgraded' WHERE state = 'queued_guarded'`; such a run never
    changed the host). Both are in `docs/install.md` (Rollback). The
    migration builds its two partial indexes in its transaction, not
    `CONCURRENTLY`: `host_update_runs` holds one row per update or reboot
    run (hundreds, not millions), so the build holds the table's lock for
    milliseconds, and only host-maintenance writers wait. Its locks are
    bounded (Sol R5): it runs with `lock_timeout = 5s`, so behind an open
    transaction it gives up after 5 s instead of queueing the leader's
    writes, and the migration runner tries it again (for up to 2 minutes);
    the widened `CHECK` is added `NOT VALID` and validated by the next
    migration (`20280125120001`, SHARE UPDATE EXCLUSIVE, writes go on).
  - **Once per set.** The run's package set (names and target versions) is
    recorded per server; a set that was tried (failed, rolled back,
    cancelled) is not tried again automatically, so a broken update does
    not loop window after window. The Updates tab names the failed run; a
    person updates by hand, and a new candidate version makes a new set.
  - **Record.** The run carries `plan.automatic = true`, a system audit
    entry `host_update.auto_request` (packages, affected resources) and the
    notification `update.automatic` (group `update`, server pool readers).
  - **Prominence.** The server's Updates tab leads with "N security updates
    pending" and what happens to them (installed in the next window, or
    waiting for a person). The attention list ([n73](#n73)) reads
    `hostmaint::auto::pending_security_updates` (servers with pending
    security updates or a pending reboot; callers check pool read access).

- <a id="n71"></a>**2026-12-10, spec §9 / §10 (dependency updates): image
  vulnerability scanner.** Deployed images are scanned with **Trivy**,
  pinned by digest (`kubeify_core::vulnscan::TRIVY_IMAGE`, `ghcr.io`, no
  Docker Hub rate limit), run by the agent on the server that has the image
  (`ImageScan`, capability `image_scan`). Trivy over Grype: one tool covers
  OS packages and language dependencies (Python, Node, Go binaries, Java
  archives, …) from an OCI-distributed database, works fully offline once
  the database is local, and its JSON report is stable (schema 2).
  - **Isolation.** The agent saves the image from the local Engine by ID
    into its root-only state directory and runs the scanner with no
    network, no capabilities, `no-new-privileges`, a read-only root and the
    database read-only; the Docker socket is never mounted. Only the
    database refresh (`kubeify-vulndb` volume) has network, and it parses
    no image. The report (tens of MB for large images) is reduced to a
    summary on the server; only the summary is sent.
  - **Database.** Refreshed when older than a day, before a scan. About
    2 GB per server; Trivy's separate Java database (about 1.5 GB) is
    downloaded only the first time an image has Java archives. A download
    needs 4 GB free on Docker's data root and a scan the image's size plus
    1 GB free in the agent's state directory.
  - **Offline / air-gapped.** A server that cannot pull the scanner or
    download the database scans with the database it already has; without
    one the scan is `unavailable` (with the reason), never an error and
    never a deploy failure. Offline servers and full disks are
    `unavailable` too. Scans run only on agents announcing
    `image_scan_platform` (reports that name the platform image scanned);
    an agent with only `image_scan` (an earlier one) is never asked and its
    images show `unavailable` with reason `agent_outdated` ("Scanner needs
    a newer agent"), not `failed` (Sol review R2 #1). The last good results
    stay visible.
  - **Platform.** Results are keyed by the **platform image a server
    runs**, not the reference's digest (Sol review R1 #9, R2 #6,
    2026-12-10): a multi-platform index digest is a different image on
    amd64 and arm64 servers, and on two servers of one architecture
    (arm/v6 and arm/v7, amd64 v2/v3). The agent inspects the image with
    the Engine API's `manifests=1`: on the **containerd image store** it
    picks the platform manifest whose containers run on the server (else
    the only one present of the server's platform; several candidates and
    none in use: `failed`, not guessed), exports exactly that platform
    (`GET /images/{id}/get?platform=…`, Engine API 1.48+; the archive must
    hold one image) and keys the results by that **platform manifest
    digest**; on the **classic store** the local image is one platform, is
    exported by ID and keyed by its **image ID** (config digest). Which
    store and API the Engine has is **read, not inferred** from fields an
    inspection lacks (Sol review R3 F5: below API 1.48 both `Descriptor`
    and `Manifests` are missing, also on the containerd store): before the
    first image the agent reads `/version` (`ApiVersion`) and `/info`
    (`DriverStatus` driver type `io.containerd.snapshotter.*` = containerd
    store). The containerd store below API 1.48 is `unavailable` ("update
    Docker"); with 1.48+ an image listing no available platform image is
    `failed`. The command names the server's platform
    (`linux/arm64`); an image of another platform is `failed`. Requests
    are per image digest and server (`image_scan_targets`, which point at
    the results, `image_vuln_scans` by `scan_key`); a resource shows what
    its server's latest scan of each image found.
  - **Engine reads are bounded** (Sol review R3 F3, R4 F3): every Engine
    answer a scan reads (the image inspections, `/version`, `/info`) comes
    through one client: JSON answers at most 8 MiB, error messages cut at
    64 KiB, the answer's headers within 60 s and every later part within
    60 s, all of it stopped on cancellation. An image export writes at
    most twice the image's size plus 1 GiB (or the command's
    `export_max_bytes`) and stops when Docker sends nothing for 60 s; the
    partial archive is removed. Docker not answering (or not in time),
    also for the first inspection of an image, is `unavailable`
    (`docker_unavailable`), not a failed image; an image the Engine does
    not have (404) is `failed`.
  - **Limits.** One scan at a time per server (the agent's lock and the
    control plane's per-server queue), at most four images per command,
    1 CPU, 2 GiB memory and a quarter of the default CPU weight, so
    workloads win under load. A claimed batch is stored with its members
    as claimed (`image_scan_batches`: digest, reference, request
    generation) until its outcomes are stored: its ID is the agent
    command's idempotency key, so a new leader resumes the same command
    with the same members, and a different batch never reuses another's
    result (Sol review R1 #8). Every new request, or one under another
    repository name for the same digest, is a new generation: a batch's
    outcome clears only the generation it claimed, so the newer request
    scans again (Sol review R2 #5).
  - **Docker mode only** (**deviation**): images of Kubernetes deployments
    are not in a Docker Engine the agent can save from (they live in the
    cluster's container runtime); their Security tab says so. The control
    plane's own images are not scanned yet (left for later: they are
    pinned by the release and updated with Kubeify itself).

- <a id="n72"></a>**2026-12-10, spec §9 / §11 (dependency updates): scan
  results, retention and actions.**
  - **When.** After every successful deploy, redeploy or rollback (in the
    background: the deploy is never delayed or failed by it; an image
    scanned within the last hour is not scanned again), every running image
    again after the policy's interval (default 24 hours, 6–720; new CVEs
    are published against unchanged images), and on request (Security tab,
    `POST /resources/{id}/vulnerabilities/scan`, `resource:operate`).
    Scanning is on by default and can be turned off for the instance
    (`PUT /vulnerability-scanning/policy`, `instance:servers`).
  - **What is kept.** Per image digest and server, the latest scan's
    outcome (`image_scan_targets`: state, reason, error, requests); per
    platform image (`image_vuln_scans`, see [n71](#n71)): its platform and
    local image ID, the last scan's time, scanner version and database
    date, counts
    by severity (all and fixable) and the 50 most severe findings (package,
    installed, fixed version, ID, title, advisory link), most severe first
    and fixable first within a severity. A vulnerability counts once per
    image even when several packages carry it; it is fixable when any of
    them has a fixed version. A rescan replaces the row, **unless its
    vulnerability database is older** than the stored results' (Sol review
    R4 L6): servers refresh their databases independently, and a lagging
    one could otherwise bring back fixed findings, hide new ones and reset
    what resources were told. The agent reports the database's build time
    (`trivy version --format json`, `VulnerabilityDB.UpdatedAt`) with every
    batch; a result is stored when its database is as new or newer
    (results of an unknown database age never replace dated ones), and an
    ignored one changes nothing but its server's target state (logged).
    Announcements (below) follow only a stored result; an ignored scan
    still links its image to the stored results, so a resource on that
    server that was not told of the stored findings is told of them then
    (Sol R5: otherwise a server that ran the image later, with a lagging
    database, never announced it to its resources). Images no current
    release runs are deleted 30 days after their last scan (a rollback
    target scanned again on deploy), and results nothing points at with
    them, so the tables follow what runs, not history.
  - **Events.** `vulnerability.found` (group `vulnerability`, resource
    readers; error severity when a critical one is fixable) on each
    resource whose current release runs that platform image (its server's
    latest scan of the image found it), naming the image as that resource
    references it (the same digest can
    be pulled through another org's private repository name; Sol review R1
    #5), when a scan finds
    fixable critical or high vulnerabilities that were not announced **to
    that resource** for that platform image (a fingerprint of the fixable
    critical/high IDs per resource and platform image,
    `image_vuln_announcements`, claimed in the transaction that records and
    notifies; Sol review R3 F2: a fingerprint shared by every server kept
    the resources of a server that ran the image later from ever hearing of
    it; a scan without such findings resets them), with a
    system audit entry. Medium and lower are shown, not announced.
  - **Indicators.** The canvas tile (and the phone list) shows "N fixable
    vulnerabilities" with the worst severity when the release's images have
    fixable critical or high ones; `vulnscan::fixable_critical_high` lists
    them per resource of one org for the caller (`resource:read`), from one
    org-scoped query that sums the distinct images of each release (a
    compose release's images are its services'); the attention list
    ([n73](#n73)) and the resource's Security tab dot read it.
  - **Fixing.** The Security tab's action is a normal rolling deploy of the
    current configuration: **Rebuild with updated base** for built images
    (git, Dockerfile, Railpack, compose services with `build`) sends
    `refresh_base`: every `FROM` is resolved from its registry again and no
    layer cache is used (the build cache is refreshed, not imported);
    **Redeploy latest image** for image sources is a plain deploy, which
    resolves the tag to a digest again. Deploy controls (approvals, freeze
    windows, policies) apply as to any deploy; the new release is scanned
    when it is up.

- <a id="n73"></a>**2026-12-10, spec §12 (dashboard): security findings in
  "needs attention".** The attention list ([n66](#n66)) now also carries
  the batch's security signals, under the same per-page permission filter:
  - `image_vulnerabilities` (Projects; `resource:read`): a resource whose
    current release's images have fixable critical or high
    vulnerabilities ([n71](#n71), [n72](#n72)). A problem (red) when a
    fixable critical one is among them, otherwise a warning (amber);
    `count` is fixable critical + high, `detail` the worst. It links to,
    and dots, the resource's Security tab (also in the canvas panel).
    Images not scanned yet, unscannable or Kubernetes-mode count as
    nothing.
  - `image_update_failed` (Projects; `resource:read`, a warning): an
    enabled image update watch whose last check ended in `error`
    ([n68](#n68)); links to the resource's Settings, where the watch and
    its message are. A deploy the watch started that fails is already
    `deploy_failed` / `resource_failed`, so it is not listed twice.
  - `auto_security_update_failed` (Servers; pool read, a problem): the
    server's newest finished run failed or was rolled back and the
    automatic security updates policy started it (`plan.automatic`,
    [n70](#n70)); listed instead of `host_update_failed`, saying the same
    packages are not tried again automatically. Links to the server's
    Updates tab.
  - `security_updates` / `reboot_required` count through
    `hostmaint::auto::pending_security_updates`, the packages automatic
    updates act on (`security` set in the last detection), so the
    dashboard and the policy never disagree on what is pending.
  Not listed: images that were scanned and have only medium or lower
  findings, failed scans (the Security tab says why), and per-org
  vulnerability totals (the Overview lists per resource).
  *Cost* (Sol review R1 #11, 2026-12-10): the dashboard polls this list, so
  each signal stays one small query: vulnerabilities are summed in SQL for
  the requested org only (counts and IDs, no snapshots; indexes
  `resources_org_live_idx`, `deployment_requests_org_pending_idx`);
  `approvals_waiting` is one query of the org's pending requests the
  caller neither made nor decided, checked in memory, and skipped without
  a query for callers holding no `deploy:approve` grant in the org.

- <a id="n74"></a>**2026-12-10, spec §12 (dashboard): ruled controls and the
  sign-in canvas, second pass on [n64](#n64).** The owner found the sign-in
  controls generic and the canvas side too empty. (1) *Ruled controls*, on
  the signed-out pages only for now (`data-controls="ruled"` on the auth
  frame; the rules live in the kit's own stylesheets under that scope):
  a field is one squared cell holding its label (12px, secondary), value,
  hint and error; stacked fields share their rules, so a form reads as one
  ruled block; the field being typed in gets a 2px ink frame, an invalid
  one a red edge. A one-time code is six columns split by hairlines inside
  its cell. Buttons are squared; a full-width button is a 48px bar with the
  label on the left edge and a trailing hint: the Enter key on a form's
  submit (an arrow on touch screens) and an arrow on anything that moves
  on. Passkeys and providers are ruled rows under "or" instead of a second
  stack of boxed buttons. Password fields say "Caps Lock is on" at their
  end. Labels stay sans and sentence case (mono remains for values). (2)
  *The canvas side* sets the instance's address as display type fitted to
  the canvas width (Geist Mono's 0.6em advance, 1.75–6rem) with Version,
  Connection (HTTPS, or HTTP flagged as not encrypted, read from the
  browser's own URL) and Hosting ("Self-hosted") under a hairline; nothing
  else about the instance is shown, and on phones it folds into a footer
  line. The address is the one thing the canvas is there to say. A second
  treatment, four decorative resource tiles in the canvas's own style, was
  tried side by side and rejected by the owner: made-up tiles on a sign-in
  page look like someone else's project.

- <a id="n75"></a>**2026-12-10, spec §9 (dependency updates): automatic image
  scans can be turned off in the configuration, and test harnesses do.**
  `deploy.auto_image_scans` (default `true`, so installations behave as
  before) decides whether the server requests scans on its own, after each
  successful deploy and on the scanning policy's schedule ([n72](#n72)).
  Off, only scans asked for from the dashboard or the API (`Scan again`)
  run; retention of old results is unchanged. The Rust test harness, the
  web e2e backend and the core-flows runtime set it to `false`: every test
  that deployed through a real agent otherwise started a Trivy pull and a
  ~2 GB database download into the `kubeify-vulndb` volume, which CI's
  leftover check (rightly) reported. It is a configuration key, not a
  second policy switch in the dashboard: the policy stays the one place an
  admin turns scanning on and off. The agent's scanner test removes a
  database volume it created unless `KUBEIFY_TEST_KEEP_VULNDB=1`.
- <a id="n76"></a>**2026-12-11, spec §6 (certificates, routing) / D12: Cloudflare
  connections replace the Cloudflare DNS provider.** First phase (A) of the
  Cloudflare integration the owner asked for (proxied origins, origin
  certificates, Cloudflare for SaaS; later notes n77–n79). (1) *One object*:
  a **Cloudflare connection** holds one API token, owned by an org
  (`provider:manage`) or the instance (instance admins), like DNS providers.
  The token is verified before it is stored (Cloudflare refusing it is a
  `422`; Cloudflare unreachable stores it with status `error`), sealed with
  the owner's data key, write-only, and the same token cannot be connected
  twice for one owner (Cloudflare's token ID). User-owned and account-owned
  tokens both work: `/user/tokens/verify` first, then
  `/accounts/{id}/tokens/verify` for the accounts the token lists (or an
  account ID given with it). (2) *What a token may do* is checked per zone
  without changing anything, because Cloudflare does not tell a token its
  permissions without "API Tokens Read" (which Kubeify does not want): one
  deliberately invalid edit per capability (DNS records, Origin CA, config
  rules, zone settings, custom hostnames, plus a read for custom hostnames
  to see Cloudflare for SaaS is off), relying on Cloudflare checking the
  token's permission before the body (`403`, Origin CA's `1010` for a zone
  it cannot access) — a validation error means permitted. `ok` = every
  capability but custom hostnames on every zone. Re-checked daily (leader
  `cloudflare`, `cloudflare.check_interval`) and on demand; a dashboard
  check stops probing after 15 s (requests answer within 30 s) and a
  background check finishes; at most 6 calls per zone for the first 50
  zones, against Cloudflare's 1200 calls per 5 minutes. Notifications once
  per state: `cloudflare.connection_failing`, `cloudflare.token_expiring`
  (14 days). (3) *Migration*: Cloudflare DNS providers become connections
  with the same ID (expand: copied, the foreign keys of
  `certificates.dns_provider_id` / `acme_dns_records.provider_id` to
  `dns_providers` dropped so either object can be named, old rows ignored
  by this release and still used by a previous one during an update;
  contract: late copies, rows deleted, kinds narrowed). While both
  releases run (review fix, Sol #7 / Opus L6), a trigger on
  `dns_providers` (`20280220120000`, dropped by its contract migration and
  before the provider rows are deleted) mirrors the previous release's
  Cloudflare provider changes into the connection with the same ID: a new
  one is copied with `manage_dns` off, a rotated token replaces the
  connection's (checked again), a deleted one deletes the connection unless
  it manages DNS or something uses it. The other direction too (review
  round 2, Sol R2-12): a connection deleted through this release's API
  deletes the provider row with its ID, and a token rotated through it
  reaches that row (sealed in the provider's format), so neither a
  previous release still running nor the contract migration's late copy
  brings a deleted connection back or keeps a stale token; and the column
  default of `manage_dns` is off from `20280228120000` on, so whatever the
  contract migration copies is DNS-01 only (Opus L-f; this release's API
  names the column when it creates a connection). The migrated token stays sealed in
  the provider's format until its first good check reseals it. DNS-01 picks a provider or connection by zone (a
  connection's zones are those its token sees); a dangling reference falls
  back to that choice. The DNS provider API keeps working: Cloudflare
  entries are listed as connections (`cloudflare_connection_id`), adding a
  `cloudflare` provider creates a connection (its `zones` used only while
  Cloudflare lists none), and get/patch/delete/test act on the connection.
  `cloudflare.api_url` replaces `certs.cloudflare_api_url` (still read,
  with a warning). (4) *Seamless linking*: the "create token" link uses
  Cloudflare's documented template URL parameters (`permissionGroupKeys`
  with short keys `zone` read, `dns`, `ssl_and_certificates`,
  `zone_settings` edit; `accountId=*`, `zoneId=all`, `name`; and the
  account-token form `?to=/:account/api-tokens`). Config Rules has no
  documented short key and unknown keys are dropped silently, so the page
  listed it to add by hand; tokens made that way often missed it. Since
  1.4.4 the links also fill in `config_settings` edit (Config Rules → Edit),
  an undocumented key that both forms were checked to apply on
  2026-12-13 (the account form also accepted the group ID
  `06f0526e6e464647bd61b63c54935235` and named three wrong guesses as
  unknown). (5) *Client* for later phases: token
  verification, accounts, zones, DNS records (Kubeify's marker is the
  comment `Managed by Kubeify <installation marker> (…)`: tags need a paid
  plan and comments are limited to 100 characters on Free; the marker is a
  random 10-character ID per installation, `cloudflare_instance`, so two
  installations sharing a zone never take each other's records for their
  own — review fix, Opus H1. A database restored into the same
  installation keeps it; a database *cloned* to start another
  installation (staging from production) must not: `POST
  /instance/cloudflare/reset-ownership` (typed confirmation) or
  `kubeify-server admin reset-cloudflare-ownership --yes` gives it a new
  marker and forgets every stored Cloudflare ID — managed names, zones'
  rules and origin-pull certificates, Origin CA IDs (never revoked from
  there), custom hostnames, the fallback origins it set and its `ssl:
  full` rule records — so it treats what it finds as someone else's;
  audited, review round 2, Opus L-e. Customer domains stay in states
  n79's state machine handles: one with a Cloudflare ID (or whose create
  may have reached Cloudflare) becomes a `conflict` (`existing` with the
  forgotten ID as the one found, or `unproven`), looked at again at once,
  for its owner to answer "This is ours" / "Not ours"; its create window,
  end-to-end check and `ssl: full` exception are forgotten and its lease
  cleared; one being removed is dropped (removing it would delete the
  original's). The reset is fenced against every Cloudflare writer
  (review round 3, Sol H10): the managed DNS reconciler's and the customer
  domains job's passes each hold a shared advisory lock
  (`kubeify.cloudflare_writers`) from before they read the marker until
  they end, and the reset takes it exclusively in its transaction — it
  waits up to 20 s for running passes, and no pass starts before it
  committed, so no writer ever works under the old marker or with
  forgotten IDs after it (the CLI uses the same fence, so it is safe with
  the servers running too). The API requests that write to Cloudflare for
  customer domains take the same shared lock for their Cloudflare work
  (review round 4, Sol H10): the setup check of the settings `PUT` and of
  "Check now", a create, a customer domain's "Check now" and adopting a
  conflict. Taking the shared lock is cancellation-safe (review round 5,
  Sol): a request whose time budget runs out while a reset holds the lock
  exclusively closes the waiting connection instead of returning it to
  the pool, so it leaves no lock behind (returned, it would have been
  drained with the lock request still pending and got the lock, with
  nobody left to release it, once the reset ended). The reset waits (`409 operation_running`) while
  a pass or an Origin CA revocation is still running after 20 s or a customer
  domain operation holds its lease, since it may be talking to Cloudflare
  and record the forgotten ID again), Origin CA (`POST /certificates` with
  an API token holding SSL and Certificates Edit; validity 7…5475 days),
  rulesets (`http_config_settings` entry point, single-rule add/update/
  delete, a position-only `PATCH` to move one last; Kubeify rules carry a
  `ref` starting `kubeify_`; `set_config` with `ssl: "strict"`), zone
  settings (`tls_client_auth`), per-hostname origin-pull client
  certificates (n78), custom hostnames and the fallback origin, `/ips`;
  paginated, size-capped,
  retrying `429` with `Retry-After`. (6) *Address ranges*: fetched from
  `/ips` daily, accepted only when every entry parses, both families are
  present and every range passes the same check as a routing document's
  (`cloudflare_ips::range_problem`: nothing wider than /8 (v4) or /16
  (v6), nothing in private or special-use space), kept on failure; the
  built-in fallback moved to `kubeify_core::routing::cloudflare_ips`
  (shared with Phase C, origin protection, [n77](#n77)). Every instance
  keeps the list in force in memory, loaded at start and again on each
  `NOTIFY kubeify_cloudflare_ips` (and after a lost listener connection);
  when it changed, routing documents (edge trust, Cloudflare-only
  firewalls) and the panel's `CF-Connecting-IP` trust follow at once. *Verified against Cloudflare's
  public docs*: token template URLs and short keys; account token verify
  path and response; `/ips` shape; Origin CA create (token auth, request
  types, validity values); config rules phase and the `ssl` setting values;
  fallback origin and custom hostname shapes; DNS record fields, list
  filters (`comment.startswith`, `name.exact`), comment limits and tag
  availability per plan; the global rate limit and `Retry-After`. *Not
  verifiable without an account* (the mock follows the documented
  behaviour): that `/user/tokens/verify` refuses account tokens, that an
  account token can list its account, and that permissions are checked
  before request bodies (if Cloudflare validated a body first, a missing
  permission would show as granted and the feature using it would fail
  later with Cloudflare's own error; 5xx and other unexpected answers are
  `unknown`). The owner may want to run the connect flow once against a
  real account before Phase B relies on it.
- <a id="n77"></a>**2026-12-11, spec §6 (routing) / §1 (firewall): origin
  protection behind Cloudflare** (Cloudflare integration, phase C). The
  owner's choice: Cloudflare's proxy (orange cloud) plus a host firewall
  that lets only Cloudflare reach 80/443 hide a server's address; Cloudflare
  Tunnel is a later follow-up.
  - **The visitor's address.** An instance setting, *behind Cloudflare*
    (`routing_settings.behind_cloudflare`, `PUT /instance/routing`), puts a
    `cloudflare` section with Cloudflare's ranges into every server's
    routing document. The edge's `web`, `websecure` and `meshsecure`
    entrypoints then trust `X-Forwarded-*` from those ranges only (static
    configuration: the edge is recreated once, ≈1 s, when the setting or
    the ranges change; `meshsecure` because PROXY protocol gives it the
    original connection's address). Traefik's `ipStrategy` reads
    `X-Forwarded-For` only, and a direct client's is empty (the entrypoint
    drops it and does not add the connection's address, verified in
    Traefik v3.5's `forwardedheaders` and `ip/strategy.go`), so one
    middleware chain cannot serve both kinds of client: an allowlist would
    refuse every direct client and a rate limit would put them all in one
    bucket. Every local route therefore has a router pair per entrypoint,
    same priority, disjoint rules: `… && !ClientIP(<Cloudflare>)` (the
    connection's address, as before) and `… && ClientIP(<Cloudflare>)`
    (`-cf`), whose allowlists and rate limits (the domain's own and n61's
    named ones) skip Cloudflare's ranges in `X-Forwarded-For`: the visitor
    is the right-most entry that is not Cloudflare's, so entries a visitor
    sends itself (Cloudflare appends to them) cannot choose it. On
    `meshweb` the skipped sources are the peers and Cloudflare. Port 80
    forwards and HTTPS relays (n60) are split the same way on the receiving
    edge, before the request crosses the mesh; TLS passthrough stays TCP
    (the owner sees Cloudflare through PROXY v2 and splits there).
  - **Headers.** Requests from Cloudflare first lose the forwarded headers
    a visitor could pass through Cloudflare (`X-Forwarded-Host`, `-Port`,
    `-Server`, `-Uri`, `-Method`, `-Prefix`, `-Tls-Client-Cert`,
    `-Tls-Client-Cert-Info`): trusting the entrypoint keeps them, and a
    forward-auth (n61, `trustForwardHeader`) would decide on a forged
    `X-Forwarded-Host`. They are absent on that path (apps fall back to
    `Host`, which the edge passes unchanged) and set again by the owner
    after a mesh hop. `X-Forwarded-For` and `X-Forwarded-Proto` (which
    Cloudflare overwrites) stay. Every other request loses
    `CF-Connecting-IP`, `CF-Connecting-IPv6`, `CF-Pseudo-IPv4` and
    `True-Client-IP`, so an app behind Kubeify may trust
    `CF-Connecting-IP`. `X-Real-Ip` names the address that connected (a
    Cloudflare edge): Traefik cannot derive it from `X-Forwarded-For`, and
    Cloudflare strips a visitor's own `x-real-ip` (Cloudflare's "HTTP
    request headers" reference, read 2026-12-11), so it is never
    visitor-chosen; apps read the visitor from `CF-Connecting-IP` or
    `X-Forwarded-For`. *Limit:* anyone can send requests from Cloudflare's
    network (Workers) with headers of their choice; Cloudflare recommends
    authenticating the Cloudflare-to-origin connection (Authenticated
    Origin Pulls, planned for phase B, n78) before using visitor addresses
    for access decisions.
  - **The panel.** The installer's Traefik keeps trusting nobody's
    `X-Forwarded-For` (changing its static configuration would restart the
    join endpoint). The server instead reads the visitor from
    `CF-Connecting-IP` when the address its trusted proxies name is one of
    Cloudflare's (`client_ip_behind`), for rate limits, sessions, audit and
    webhooks; a direct sender's header is ignored. Every instance refreshes
    that trust every 30 s, the one saving the setting at once.
  - **Cloudflare-only firewall.** Per server `cloudflare_only` = `auto`
    (default) / `on` / `off` (`servers.cloudflare_only`,
    `PUT /servers/{id}/origin`, audited `server.origin.update`). The
    document's section says `firewall_only`; the agent's firewall plan
    (nftables, ufw, firewalld) then accepts the edge's own web host ports
    only from Cloudflare's IPv4 and IPv6 ranges, in `input` and, for the
    Docker-published (DNATed) connections that actually carry the edge's
    traffic, in the shared `forward` chain (interval sets `cloudflare4` /
    `cloudflare6`; ufw gets one `allow proto tcp from <range>` rule per
    range and port, firewalld rich rules). The mesh interface and Docker's
    bridges are accepted before, so peers' edges and local containers are
    unaffected. Never restricted: SSH ports, ports that are not public,
    anything when the ranges lack either family or include special-use
    space (also refused by the document's validation: a private range would
    let containers or mesh devices claim any visitor address), and the
    installer Traefik's ports. `auto` is on when the instance is behind
    Cloudflare and every HTTP(S) name the server's edge answers is proxied
    — its domains and www aliases, the names it forwards (n60), the panel's
    — and the agent announces `routing_cloudflare_origin`; any other name
    keeps it off and the report names it. *Proxied* needs per-name evidence
    (review fix, Sol #13): a record Kubeify manages that Cloudflare proxies
    in an active zone (one proxied record proxies the name), or one meant
    to be proxied that Kubeify *saw* unpublished at Cloudflare (`waiting`
    or `blocked` after a sync that found nothing it does not own; a name
    not looked at yet is unknown and does not count — review round 2, Sol
    S13), or, for a name Kubeify does not manage, a lookup resolving only
    to Cloudflare's addresses (`cloudflare_name_evidence`, refreshed every
    10 minutes by the `cloudflare_dns` leader while the instance is behind
    Cloudflare; a change re-plans every server). A failed lookup is
    unknown, not "not proxied": the last observation stays with its time
    (`failed_at` notes the failure), and an observation older than 30
    minutes counts for nothing. The *behind Cloudflare* setting decides
    header trust only. `on` forces it (direct visitors
    of names Cloudflare does not proxy are refused, listed as such).
  - **Control-plane hosts.** The join endpoint and the WireGuard relay
    can never go through Cloudflare. Where the installer's Traefik owns
    443 (the default `--join-port 443`, reported by the agent as the edge's
    "front door"), 443 is never restricted (the agent only restricts its
    edge's own ports) and `on` is refused with `409`
    (`reason: join_endpoint`, also `edge_unknown` before the first report)
    explaining to re-run `kubeify install --join-port 0` (servers then join
    through the dashboard port) or another join port. Then the edge owns
    443 and the restriction applies. The agent follows such a re-run on
    its own (live test 2026-12-12: nothing served 443 until the next
    routing revision): every 10 s it compares the edge's `websecure`
    placement with the installer Traefik's published ports (only while
    that Traefik runs; a change must be seen twice), recreates the edge and
    sends the new status unsolicited (`edge_status` frame); the server
    records it for the applied revision (`front_door`, `published`) and
    re-syncs the server, so the origin plan sees who owns 443. Such a
    status can be lost (live test 2026-12-12, second run: the installer
    restarts the control plane, the watch queues the status, then the
    installer restarts the agent and the queue goes with it; the new agent
    saw nothing to change and the server kept `front_door: true`): the
    agent keeps the last status its edge reached (`edge-status.pb` in the
    edge directory, written by every routing command and every front-door
    move) and sends it again after every `Welcome`; the server re-syncs
    only when it changes what it recorded. The join and bootstrap ports
    stay public and are listed as revealing the host. Kubernetes nodes are never
    restricted (their cluster's ingress owns 80/443), and Kubernetes
    environments' ingress does not trust Cloudflare's headers yet:
    allowlists there see Cloudflare's addresses (documented limit).
  - **The installer's `--host`** (the public base URL's host, e.g.
    `vps3.spwnd.dev`; live test 2026-12-12, second run: `auto` never turned
    on for a control plane). The edges keep its SNI for the installer's
    Traefik (`keep_sni`, passed through like the panel domain), but it
    counts as a served name only when visitors reach it on 80/443: when the
    public base URL itself is on 443 (or 80). By default it is
    `https://host:8443`, the bootstrap dashboard, and the join endpoint
    uses it; on 443 the installer's Traefik answers it with nothing but
    GitHub webhook deliveries, which go to the public base URL with its
    port. So it does not keep `auto` off (on any server: other servers'
    edges pass it through too), and the exposure report lists it
    (`installer_host`) while it is not proxied: its DNS shows the
    control plane's address; set a panel domain in a zone a connection
    holds (Kubeify creates it proxied) and close the bootstrap port.
    Served on 443 it counts like any name, and the report says to proxy it
    or use a panel domain.
  - **Exposure report.** `GET /servers/{id}/origin` and
    `GET /instance/origin` list what reveals an address: names Cloudflare
    does not proxy, sslip.io-style names, ports published straight through
    the edge, public databases' domains, the join endpoint, the installer's
    `--host` (above), 80/443 still open to everyone (and why), an unmanaged
    host firewall; for the
    instance: panel domain or ingress host name not proxied, sslip.io-style
    names on.
  - **Cloudflare's ranges** are the control plane's daily `/ips` fetch
    ([n76](#n76); no token needed), else the built-in list
    (`kubeify_core::routing::cloudflare_ips`, same as
    `GET /client/v4/ips` on 2026-12-11), read through one function,
    `routing::origin::cloudflare_ranges` (this instance's in-memory copy).
    A changed stored list reaches every control-plane instance through
    `NOTIFY kubeify_cloudflare_ips`, which calls
    `routing::origin::ranges_changed` (every document's hash changes:
    edges and firewalls are re-planned; the panel's trust follows at once).
  - **Interim state, for phase B** (replaced by [n78](#n78) and the
    evidence rule above). "Behind Cloudflare" was the setting, and a name
    was proxied when the instance was behind Cloudflare and it was not an
    sslip.io-style name. The planner takes a per-name `proxied` input, so
    only `routing::origin::{behind_cloudflare, name_proxied}` changed.
  - **Compatibility.** The section is left out of documents when unset, so
    no existing document's hash changes on upgrade. Agents of earlier
    releases ignore it: their edges keep seeing Cloudflare's addresses as
    clients and their firewalls stay open (the report says "agent too
    old").
- <a id="n78"></a>**2026-12-11, spec §6 (routing, certificates): managed DNS
  records, Cloudflare Origin CA certificates, per-host SSL and
  Authenticated Origin Pulls** (Cloudflare integration, phase B; builds on
  [n76](#n76) and [n77](#n77)). The owner's default for a name in a
  connected zone: a **proxied record**, an **Origin CA certificate** and
  **SSL Full (strict) for that host name only**; a per-domain switch turns
  it off (DNS only, Let's Encrypt).
  - **Which names, which connection.** Leader `cloudflare_dns` (woken by
    every routing kick, `cloudflare.dns_interval` 60 s at the latest)
    wants a record for: app and compose domains and their www aliases,
    public databases' domains, the panel domain (and a pending one), the
    ingress host name and, when every server forwards (n60), the
    generated names' wildcard `*.<instance base>` (generated names directly
    under it then get no record of their own). sslip.io-style names and
    Kubernetes environments' names are never managed. The connection is
    picked like DNS-01's ([n76](#n76)): an org's names by the org's
    connections (longest zone), the instance's names by instance
    connections, and an org's name under the instance's wildcard base by
    the org's, else the instance's. A connection manages DNS when
    `manage_dns` is on: new connections yes; connections migrated from a
    Cloudflare DNS provider (and ones created through the DNS provider API)
    no, so an upgrade never creates records nobody asked for. Settings →
    Cloudflare shows such a connection a prompt, *Let Kubeify manage DNS
    records for these zones*, whose one click is the audited `PATCH
    /cloudflare-connections/{id} {manage_dns: true}` ("Not now" hides it in
    that browser).
  - **A single org uses the instance's connection** (owner's call while
    merging n79, like n63's single-org relaxation): while the instance has
    one org, an org's names may also go through instance connections (its
    own connections first): DNS records, Origin CA certificates, SSL rules
    (they follow the managed row's connection), and DNS-01 for its
    certificates (`certs::acme::provider_row_for`: instance *Cloudflare
    connections* only, not instance DNS providers, and only when the org's
    own sources hold no zone for the name). When a second org appears,
    Kubeify stops: the reconciler *forgets* those rows (records stay at
    Cloudflare as they are; never deleted for this reason), a certificate
    that named the instance connection picks its DNS-01 source by zone
    again, and both connection lists (`org_names_unmanaged`, instance: every
    org; an org: its own) and the Settings → Cloudflare pages say which
    org's names need the org's own token. Once the org connects one, its
    rows come back under its connection and Kubeify's records are adopted
    by their stored IDs or comment (no duplicates). Names under the
    instance's wildcard base keep the instance connection either way. The
    same rule decides Origin CA issuance through an instance connection
    (review fix, Sol #8): the name's managed row names that connection and
    the instance still has one org (or the name is under its base).
  - **One connection per operation** (review fix, Sol #1). Each name is
    read and written only through the connection picked for it. Zone-wide
    state is kept per zone *and connection* (`cloudflare_zone_state`):
    each connection writes its own SSL rules for its own names
    (`kubeify_ssl_<marker>_<connection>_<n>`) and its own origin-pull
    certificates, so a zone two orgs' tokens hold never gets one org's names
    written with the other's token.
  - **Targets.** The ingress host name: A/AAAA of the forwarding servers'
    public addresses (online ones; all known ones when none is online;
    with no address known the current records stay: the last record is
    never removed). Proxied names: a CNAME to the ingress host name only
    while Cloudflare proxies it (and Kubeify means it to stay so) — a
    proxied name never leads to a DNS-only record listing the servers
    (review fix, Opus M2) —, otherwise their own proxied A/AAAA of the
    ingress servers; everything else, and any name with other record types
    (a CNAME cannot sit next to them): A/AAAA of the ingress servers, or of
    the app's server without route from any server. A DNS-only ingress
    name stays in the exposure report with *Proxy it* (its
    `cloudflare_proxy` on), which explains that names outside the account
    CNAMEing to it then break (Cloudflare's 1014). Database domains: their server, always DNS only. Panel domain:
    the control-plane hosts.
  - **Proxied or not.** Per domain `cloudflare_proxy` = `auto` (default) /
    `on` / `off` (`domains.cloudflare_proxied`, NULL = auto); for the
    instance's names `PUT /instance/cloudflare/dns` (`panel`, `ingress`,
    `base`). `auto` proxies a name Cloudflare's free Universal SSL
    certificate covers — the zone apex or one label under it — and leaves
    deeper names DNS only (they need Advanced Certificate Manager,
    otherwise visitors get a certificate error; `on` proxies them anyway).
    The ingress host name is DNS only under `auto`: names outside the zone
    or account point at it, and a proxied CNAME target in another account
    is refused by Cloudflare (1014).
  - **Ownership** (per installation; review fixes Opus H1/M3/L1, Sol #2).
    Kubeify's records carry the comment `Managed by Kubeify <marker> (…)`
    (this installation's marker, n76) and their IDs are stored. A record
    with another installation's marker is never Kubeify's. Records nobody
    marked (or marked before markers existed) that already point where
    Kubeify would point the name — same type and content, any proxy state,
    or a CNAME to the ingress host name — are **adopted** without asking,
    all of them or none, keeping their proxy (`keep_proxied`: an adopted
    or taken-over orange record makes `auto` mean proxied; only an explicit
    Off turns it grey). Any other A/AAAA/CNAME record at the name is a
    **conflict**: nothing at the name changes, the domain shows the records
    (with Cloudflare's IDs), and the row's `proxied_live` is what Cloudflare
    does with the name anyway (origin protection sees reality). *Take
    over* (domain:manage for an org's name, instance settings for the
    instance's; audited `domain.cloudflare.take_over` /
    `instance.cloudflare_dns.take_over`) approves exactly the record IDs
    shown, once (`take_over_ids`, consumed by the next successful sync): a
    record added at the name later is a conflict again. *Take over all in a
    zone* (the connection's managers, `POST
    /cloudflare-connections/{id}/take-over {zone, names: [{hostname,
    record_ids}]}`, audited `cloudflare.dns.take_over_zone` with every
    record) does the same for the listed conflicts. Both take the record
    IDs that were shown (required): the statement that approves them checks
    they are still exactly the name's conflict, and any mismatch is `409
    records_changed` with nothing approved — a record replaced while the
    dialog was open is never taken over (review round 2, Sol R2-9).
    Changes are made record by record so the name always keeps a record
    (Opus L-g): rewritten in place where the type stays; leftovers deleted;
    then one record of another type is rewritten in place into the wanted
    type (CNAME ↔ A/AAAA, `PUT` may change the type); the rest created.
    The record rewritten in place is a proxied one whenever the name has
    one (review round 3, Sol H1): the DNS-only ones go first, so a mixed
    set converted to a CNAME stays proxied after every call and after a
    failed rewrite.
    *Adopted DNS-only records* stay DNS only under `auto`
    (`adopted_grey`; review round 2, Opus L-a): adopting never changes how
    a name behaves. The connection's page lists them ("DNS only –
    adopted") with *Switch to proxied* (`POST
    /cloudflare-connections/{id}/proxy-adopted {hostnames}`, audited
    `cloudflare.dns.proxy_adopted`), after which `auto` applies. Each
    sync that changed, adopted or took over something is audited
    (`cloudflare.dns.sync`, `cloudflare.dns.remove`, system). A name no
    longer wanted (domain removed, setting changed) loses Kubeify's records
    — only while its zone is still listed by its connection. Healthy names
    are compared with Cloudflare every 30 minutes (drift), conflicts and
    missing permissions every 10.
  - **Write authority vs. what Cloudflare does** (review fix, Sol #4). A
    name still routed that Kubeify may no longer write (its connection
    stopped managing DNS or was disconnected; a second org appeared while
    an instance connection held an org's name) is **released** when
    Cloudflare proxies it. A connection that fails its check or does not
    list the zone right now is *unknown*, not a loss of authority (review
    round 2, Sol R2-11): its rows stay exactly as they are until it works
    again; a domain removed meanwhile keeps its row (`error`, "cannot
    remove its records now") and its records are removed once the
    connection works. A released name: nothing changes at
    Cloudflare, the row keeps its records and its observed proxy state
    (read through the connection while it works, else by a lookup
    resolving only to Cloudflare, every 10 minutes), its Origin CA
    certificate stays selected and is never revoked while the name is
    proxied, and its SSL rule stays. A released name Cloudflare no longer
    proxies, or that is not routed any more, is forgotten; a DNS-only one
    is forgotten at once. An observation that fails (the connection's read
    and the lookup both fail, or time out) is unknown: the row stays as it
    was and is looked at again (Sol R2-11). An Origin CA certificate whose
    revocation fails keeps its row and is tried again on the next pass;
    only Cloudflare's confirmation (or "already gone"), or a connection
    disconnected leaving its objects at Cloudflare, ends it. Picked again, a released row is `pending` and its
    records are recognised by their IDs. A connection holding Kubeify's
    objects (records, rules, origin-pull certificates, Origin CA
    certificates, a zone's customer domains setup no other connection
    takes over) is deleted only with `leave_at_cloudflare` (the audit
    entry lists them; released rows outlive it, the foreign key is gone);
    an org only once its objects are removed, since its tokens go with it
    (Opus L2). **One flow for both** (review round 2, Opus M-c; merged
    with n79's stuck customer domains): one `409` lists everything Kubeify
    still keeps at Cloudflare through the connection / for the org — DNS
    records, rules, client and Origin CA certificates, zones' customer
    domains setup and `ssl: full` rules, custom hostnames with whether
    their removal is stuck and why — in the detail and as the problem's
    `left_at_cloudflare`; one typed confirmation (`leave_at_cloudflare`)
    leaves all of it as it is; one audit entry (`cloudflare_connection.delete`
    / `org.delete`, `left_at_cloudflare`) names every object with its
    Cloudflare ID (record IDs, rule IDs, client certificate IDs, Origin CA
    IDs, custom hostname IDs, the `ssl: full` rules' ref prefix). Reasons:
    `customer_domains_remain` while a custom hostname is still being
    removed normally (never left then: Cloudflare bills it, n79);
    `customer_domains_stuck` (connection) / `cloudflare_cleanup_stuck`
    (org) when stuck custom hostnames are among what would be left;
    `cloudflare_objects` / `cloudflare_cleanup` otherwise.
  - **Ordering** (no name is ever served without a valid certificate, and
    the address of a name meant to be proxied is never published; review
    fixes Sol #5/#9/#11, Opus M1; round 2, Sol R2-1/R2-2/R2-8, Opus M-b):
    a record is proxied only in a zone read within the last 5 minutes as
    **active and not paused** (review round 3, Sol H2: the zone's `paused`
    flag is kept in the connection's zone cache and read with the status;
    a pending or paused zone serves its records DNS only: the name is
    `blocked` — "the zone is not active yet" / "zone paused" — nothing is
    published, and the owner gets `cloudflare.zone_not_active` once; the
    status is read again every 5 minutes while Kubeify proxies or means to
    proxy names in the zone, and a name waits while it cannot be read). A
    zone that becomes paused turns its proxied names `blocked: zone
    paused` (their records stay as they are; `proxied_live` false, so the
    firewall's `auto` stops counting them) and notifies; for origin
    protection a proxied record counts only while its zone was read as
    active and not paused within 30 minutes. Every protected write needs
    that observation, on a name already orange too (review round 4, Sol
    H2): creating a proxied record, rewriting one's content or adding an
    address to the name; with an expired observation and a failed read the
    name is `waiting` ("checking that the zone … is active … before
    changing this name's proxied records") and its records stay as they
    are. An entry of the connection's zone cache without the `paused` flag
    (stored before Kubeify read it) is no observation, and neither is a
    Cloudflare answer that omits that optional field (review round 5, Sol
    H2: unknown, never "not paused"; one saying the zone is not active
    still counts as such). Kubeify checks the time before each record
    change, including successive changes to one name. If the five minutes
    run out, it records and audits completed changes and waits for fresh
    evidence before continuing. A record is proxied once
    Cloudflare validates the origin with a
    **current, verified Full (strict)** for it — Kubeify's rule read back
    within the last 15 minutes, in place and after every other rule that
    sets the SSL mode (`rules_verified_at`; a failed rule write clears it),
    or the zone's own mode `strict` read within 15 minutes **and** a read of
    the zone's configuration rules within 15 minutes that found no other
    rule setting the mode (review round 3, Sol H8: `ssl_overrides` `none`
    with `overrides_checked_at`; Config Rules *Read* is enough for that
    read, Edit includes it; `unreadable` when the token cannot read them,
    `some` when another rule sets the mode; an unread or stale `none` is
    not verified) — `full` does not check the certificate — and a certificate for it (a
    wildcard: for every routed name it covers; an explicit wildcard route:
    the route itself) reached every edge routing it (`cert_distributions`
    confirmed). Without the Config Rules permission and a zone not in Full
    (strict) such a name is **blocked**, never published DNS only instead:
    the name says so with both fixes, the connection's page shows the zone,
    and the owner gets `cloudflare.ssl_strict_blocked` once (audited
    `cloudflare.dns.ssl_strict_blocked`). The same holds for a zone in Full
    (strict) whose rules the token cannot read (`unreadable`), or where
    another rule sets the mode and Kubeify cannot write its own after it.
    The fixes: add "Zone → Config Rules → Edit" to the token, or the
    one-click, confirmed (typed zone name) and audited `POST
    /cloudflare-connections/{id}/zones/{zone_id}/ssl-strict` (needs Zone
    Settings Edit; it changes the mode of every site in the zone, which
    the dialog says) — which alone unblocks nothing while the rules cannot
    be read (it then needs at least "Zone → Config Rules → Read"; the
    token template already asks for Edit, which includes Read). Cloudflare's own view of a name decides "proxied":
    one proxied A/AAAA/CNAME record proxies the whole name (Cloudflare's
    documented semantics for a mixed set), so no orange record ever turns
    grey by taking over or adopting a set; only an explicit Off, once ready
    (below), turns a name DNS only. Until then a name with no record is **not published at
    all** (`waiting`, "not published yet"; its Let's Encrypt fallback uses
    DNS-01 through the connection, HTTP-01 cannot reach it) and is created
    already proxied; one already DNS only stays so. It turns DNS only only
    once a publicly trusted certificate reached every edge and every
    server's current document no longer requires Cloudflare's client
    certificate for it (rebuilt, stored, confirmed by the agent). Until
    then the name says `waiting` and why. For origin protection a managed
    name not published yet counts as proxied (no record reveals an
    address) once Kubeify saw it unpublished at Cloudflare.
  - **Authority before policy; policy stays on live names** (review
    round 2, Sol R2-3, Opus L-b; round 3, Opus N-1, Sol H3). *Adding* a
    host to Kubeify's SSL rule or origin-pull association needs a listing
    of the name's records taken in the same pass, right before the write,
    that finds only Kubeify's (owned, adopted or taken over; for the
    generated names' wildcard also each routed name under it, whose exact
    record would be another site); a failed listing adds nothing, and the
    stored `authority` of an earlier look is never enough on its own. A
    host *already covered* keeps its policy while Cloudflare proxies it and
    for the 10 minutes after it goes grey, even when a conflict or a
    foreign record appears there: the name shows the conflict, the owner
    gets `cloudflare.policy_conflict` (audited
    `cloudflare.dns.policy_conflict`), and Full (strict) is never silently
    dropped from a live name. Each origin-pull association is read
    before Kubeify writes or removes it: one with a certificate that is not
    Kubeify's is `foreign` and never touched (review round 3, Sol H4:
    Cloudflare presents that certificate for the name — per-hostname
    associations take precedence — so the edges require **no** client
    certificate for it, preserving the owner's working setup; the name
    shows a trust conflict with the other certificate's ID and how to
    resolve it: remove that association in Cloudflare, or let Kubeify take
    it over — `POST /domains/{id}/cloudflare/origin-pull-take-over
    {hostname, certificate_id}`, explicit and audited
    `domain.cloudflare.origin_pull_take_over`, one-shot: only the
    association with that certificate is replaced, one that changed since
    is left and needs approval again); cleanup removes an association
    only while it is still on Kubeify's certificate, and a client
    certificate leaves Kubeify's list only once Cloudflare confirmed
    deleting it (Sol H9: a failed delete keeps its ID for the next try and
    every other certificate's CA stays trusted). Names are associated
    one at a time, so a name Cloudflare refuses (`refused`, tried again on
    drift) never moves the rest of the zone to the shared certificate. A
    `refused` association is not coverage (review round 4, Sol H3): it is
    tried again only after the same fresh listing as a first write, so a
    name that became a live conflict meanwhile never gets one. Without SSL
    and Certificates Edit Kubeify still reads the wanted names'
    associations (Read suffices; review round 4, Sol H4): someone else's
    found that way is `foreign` as above; one it cannot read at all is
    `unverified` — unknown, so the edges require no client certificate for
    the name (a live site is never broken on missing information) and the
    name warns "Origin pull unverified" naming the permission. An
    `unverified` association is written later only on fresh authority,
    like a `refused` one. Those reads rotate (review round 5, Sol H4): at
    most 50 per pass, least recently read first; a name found without any
    association keeps its read time (`none`), so names past the first 50
    are read within a few passes. A wanted name not read yet, or whose
    last such read is more than an hour old, is `unread` — unknown like
    `unverified`: the edges require no client certificate for it, and it
    warns "Origin pull not verified yet". Like `unverified`, a `none` or
    `unread` name gets an association only on fresh authority. Losing Config Rules Edit (or a failed rules
    write or read) keeps Kubeify's rules as Cloudflare last answered
    (review round 4, Opus N-1): a name covered then keeps its rule while
    live when the permission returns, whatever appeared there meanwhile;
    Kubeify never removes a Full (strict) rule from a name Cloudflare still
    proxies.
    Association states are read again least recently read first (at most
    50 a pass; Sol S10), and one of Kubeify's found disabled is enabled
    again. Rule writes that failed are retried on every pass, not only on
    the next zone-settings read.
  - **Transitions keep Full (strict) until the proxy is gone** (review
    round 2, Sol R2-6). The rule and the association stay while a name is
    meant to be proxied, while Cloudflare still proxies it, and for 10
    minutes after its records turned DNS only (`proxied_off_at`: resolvers
    still hold Cloudflare's addresses for the records' TTL); a name meant
    to be proxied gets them before its record turns proxied.
  - **SSL Full (strict) per host.** Never the zone-wide mode. Kubeify keeps
    its own rules in the zone's `http_config_settings` entry point:
    `ref` `kubeify_ssl_<marker>_<connection's last 8 hex>_<n>` (the last
    digits: a UUIDv7 starts with its time, review round 2; rules of
    other installations and connections are never touched), `set_config`
    `{"ssl": "strict"}`, `(http.host in {"a" "b" …})`, chunked to at most
    3800 characters (Cloudflare's Free plan allows 10 configuration rules
    per zone, so one rule per name would run out). Cloudflare's `wildcard`
    operator matches deeper labels too (`*.apps.example.com` matches
    `api.team.apps.example.com`), so (review round 2, Sol R2-7): the
    generated names' wildcard always lists the routed names it covers,
    exactly; an explicit wildcard route (a domain `*.x`) gets
    `(http.host wildcard "*.x")` only once Kubeify listed the zone's
    A/AAAA/CNAME records under `x` (any depth, `name.endswith`) **in the
    same pass** and found none that is not Kubeify's — by current remote
    ownership in this zone and **connection** (a record ID it stored
    through this connection, or its marker on a record no other
    connection holds; a name of this installation held through another
    connection — another owner's — counts like any other, review round 4,
    Sol H7), never by its own rows: a name Kubeify tracks as a `conflict`
    has someone else's records and counts (review round 3, Sol H7) — or an
    admin accepted exactly the ones found (*Apply anyway*, `POST
    /domains/{id}/cloudflare/wildcard-rule {hostname, names}`, audited
    `domain.cloudflare.wildcard_rule`); a failed listing adds nothing. Until
    then the route is `blocked` and lists them (`wildcard_overlap`); its
    record is published only after the rule, like any proxied name, and
    its own certificate distribution gates it. Approval applies only
    before the rule is first applied (Opus N-1): names found later under a
    live wildcard are listed on the name, the owner gets
    `cloudflare.policy_conflict` with an approval request, and the rule
    stays. A name proxied
    now joins a rule only once a certificate for it is in place. It
    creates the entry point only when the zone has none (`POST
    /zones/{id}/rulesets`, phase `http_config_settings`) and otherwise
    changes **one rule at a time** (`POST …/rulesets/{id}/rules`,
    `PATCH`/`DELETE …/rules/{rule}`), never a whole-ruleset `PUT`, so rules
    others made stay as they are; rules are removed when their names go.
    Configuration Rules apply in order and a later rule's setting wins: when
    another enabled rule that sets `ssl` comes after Kubeify's, Kubeify
    moves its own rules last (`PATCH {position: {after: ""}}`, only their
    position changes; review fix, Sol #11). Rules any Kubeify installation
    wrote (`kubeify_ssl_*`, `kubeify_saas_full_*`, whatever the marker)
    name other hosts — one owner per name — and do not count, so two
    connections' or two installations' rules in one zone never keep moving
    behind each other (review round 2, Opus L-d).
  - **Origin CA certificates** (certificate `source = 'origin_ca'`,
    `cloudflare_cert_id`, the connection in `dns_provider_id`): the key is
    generated locally and sealed like every certificate key; Cloudflare
    gets the CSR (`origin-ecc` / `origin-rsa` after the instance key type,
    `cloudflare.origin_ca_validity_days`, default 5475 = 15 years) for the
    managed name (the wildcard row's name for generated names). The
    `certs` leader orders one for every routed name whose managed record
    is meant to be proxied (state ok, waiting or pending) when the token
    may use SSL and Certificates; it renews 30 days before expiry (same
    `cert.issue` job, no challenge, no org order budget). Each target
    records the last revision that could serve each Cloudflare serial.
    The leader waits for every relevant agent to confirm a later revision
    before revoking the serial, including on removal. Renewal and explicit
    deletion save the old serial for retry in the same transaction.
    Disconnect and org deletion count pending revocations among the
    objects left at Cloudflare. Ownership reset clears them under the
    writers' lock. Selection: custom first; an Origin CA
    certificate first for a name proxied now and meant to stay so, last
    for a name about to be proxied or leaving the proxy, never for a DNS
    only name. Let's Encrypt is ordered when no usable certificate serves
    the name as it will be served (leaving the proxy; Origin CA failing
    twice). The first Origin CA request alone does not trigger an ACME
    order. If routing started an automatic HTTP-01 order before Kubeify
    discovered an unpublished name or a pending takeover, the certificate
    leader switches the unissued order to DNS-01 once any running
    attempt ends, and back to
    HTTP-01 once every name is published DNS only (live test 2026-12-12);
    both switches clear the old challenge's error. Explicit orders keep
    their chosen challenge. While a takeover waits for a certificate,
    the previous record can still point to another server. Kubeify uses
    DNS-01 even though the record exists.
  - **Authenticated Origin Pulls** (`cloudflare.authenticated_origin_pulls`,
    default on). *Kubeify's own certificate* (review fix, Opus M5): per
    zone and connection Kubeify generates a CA and a client certificate it
    signs (`cloudflare::aop`, ECDSA P-256, 10 years; private keys never
    stored — a lost certificate is replaced by a new pair; at most 100
    names per certificate), uploads it for **per-hostname** AOP (`POST
    /zones/{id}/origin_tls_client_auth/hostnames/certificates`) and
    associates each of its proxied names (`PUT …/hostnames`, `enabled:
    null` removes one). Per-hostname, not zone-level: a zone-level
    certificate would replace the shared one for every origin of the zone,
    including sites Kubeify does not run; per-hostname settings apply to the
    named host only. The edges require, by SNI, a client certificate from
    Kubeify's CA once a name's association is `active`; Kubeify's and
    Cloudflare's shared CA while it deploys, or for an origin carrying
    customer domains (which certificate a custom hostname's request
    presents is undocumented). *Global* AOP stays as the fallback: the zone
    setting `tls_client_auth` is turned on only while a live proxied name
    relies on Cloudflare's shared certificate (its own association not
    active yet or unusable, or it carries customer domains) and the token
    may edit zone settings — audited, and recorded with the value before
    (`cloudflare_zone_settings_set`, which outlives the zone's state row);
    once no name needs it Kubeify sets it back (audited), and only when
    Kubeify turned it on (an owner's `on` is never changed; one someone
    turned off meanwhile is forgotten). The record is listed among what a
    connection or an organization leaves at Cloudflare (`zone_settings`
    in `left_at_cloudflare`) (live test 2026-12-12); where the upload
    is not possible (no SSL and Certificates Edit, Cloudflare refuses it:
    zone `origin_pull_certificate: shared`) the edges accept Cloudflare's
    shared certificate (the bundled `origin-pull.cloudflare.net` CA, valid
    until 2029-11-01, or `cloudflare.origin_pull_ca_file`) and the name
    carries a warning: anyone with a Cloudflare account can reach the
    origin through Cloudflare, so IP allowlists and per-visitor rate
    limits are only as strong as that. The routing document's `cloudflare`
    section lists `client_auth` (shared CA) with `origin_pull_ca`, and
    `client_auth_groups` (`[{ca, hosts}]`, a name in one list at most):
    exact names proxied now and meant to stay so that this edge terminates
    (its routes, their www aliases, names it relays; conflicts and
    released names never). Traefik renders TLS options
    `kubeify-cloudflare-aop` and `kubeify-cloudflare-aop-<tag of the CA>`
    (`RequireAndVerifyClientCert`, TLS 1.2+) for every TLS-terminating
    router whose host names are all in one list; Traefik selects options by
    SNI, so grey-cloud names, the catch-all and the panel on the same edge
    keep the default options and direct visitors are unaffected. Zone
    settings, rules and associations are read again every 30 minutes while
    Kubeify proxies names in the zone (6 hours otherwise; `refreshed_at`
    moves only on an actual read), and a change of what the edges must
    check re-plans every server (review fix, Sol #10 / Opus L4). Passthrough (n60) is untouched: the owner's
    edge asks for the certificate end to end, through the forwarding
    edge (`tests/cloudflare_aop.rs` checks both paths, and grey and
    unknown names, against the pinned Traefik). Wildcard routes
    (`HostRegexp`) cannot carry per-host options
    and are not checked, and the panel domain is not checked either
    (known limitation, review round 2, Opus L-h: the panel is served by
    the installer's Traefik, whose static configuration has no per-host
    TLS options from the routing document; and a wildcard row's names are
    not known one by one to associate them at Cloudflare). Allowlists and
    rate limits on those names are only as strong as Cloudflare's shared
    certificate, which the docs say next to the allowlist warning. The
    trust label of a name is computed from what its edges accept: an
    origin carrying customer domains (n79) also accepts the shared
    certificate, so its domain view says `shared` with a warning naming
    customer domains (review round 2, Sol R2-13, Opus L-c). Agents of earlier releases ignore the new
    fields; both are left out when empty (unchanged hashes).
  - **Behind Cloudflare, real state** (replaces n77's interim): a managed
    name is proxied when its record is proxied at Cloudflare now
    (`proxied_live`; for origin protection only while its zone was read
    as active and not paused within 30 minutes, review round 3 — this
    fails open for availability: a zone whose status cannot be read for
    30 minutes stops limiting its names to Cloudflare under the firewall's
    `auto`, documented with how to see it in `security.md`, review
    round 4); the instance is behind Cloudflare once any managed
    record is (the setting stays as an explicit override for DNS kept at
    Cloudflare by hand; names Kubeify does not manage count as proxied only
    on evidence, n77). `routing::origin::behind_cloudflare`
    and `name_proxied` take the managed state
    (`cloudflare::proxied::Proxied`); the firewall's `auto`, the exposure
    report and the panel's `CF-Connecting-IP` trust follow it, and a
    change of a record's proxy state re-plans every server.
  - **Missing permissions** are per zone and shown on the name: no DNS
    Edit → `missing_permission` (nothing is created); no SSL and
    Certificates Edit → Let's Encrypt and the shared origin-pull
    certificate; no Config Rules Edit → a name meant to be proxied is not
    published unless the zone's own mode is Full (strict); no Zone Settings
    Edit → no global AOP fallback (zone `denied`).
  - **DNS hint.** A managed name in state `ok` answers `GET
    /domains/{id}/dns` (and the panel check's DNS part) from the managed
    record (`ok`, or `proxied` when Cloudflare proxies it) instead of a
    lookup.
  - **For Cloudflare for SaaS (n79).** `NameKind::Fallback` is a zone's
    fallback origin record (always proxied, no SSL rule, no certificate,
    no ordering: requests never carry its name); `wanted` adds it for zones
    customer domains use (see n79), through the connection they use
    (`Want.connection`), even when that connection does not manage DNS
    otherwise. The origin domain of customer domains resolves `auto` to
    proxied. (The interim `ensure_record` / `remove_record` helpers went
    when n79 was wired to the reconciler.)
  - *Verified against Cloudflare's public docs* (2026-12-11): the
    `http_config_settings` phase and `set_config` `ssl` values (`off`,
    `flexible`, `full`, `strict`, `origin_pull`); single-rule add
    (`POST …/rules`, appended by default, answers the whole ruleset);
    global AOP is the zone setting `tls_client_auth` (`on`/`off`), applies
    to every proxied host name of the zone and is independent from
    zone-level and per-hostname AOP; per-hostname AOP (certificate upload
    with `certificate` + `private_key`, leaf certificates only;
    associations `config: [{hostname, cert_id, enabled}]`, `null` removes
    one, 100 names per certificate; takes precedence for its host name;
    SSL and Certificates Write); a rule's position (`PATCH` with only
    `position: {after: ""}` makes it last); the origin-pull CA's download
    URL; Origin CA request types and validities ([n76](#n76)). The [hostname certificate API](https://developers.cloudflare.com/api/resources/origin_tls_client_auth/subresources/hostname_certificates/)
    confirms both list and delete paths. *Not verifiable
    without an account* at the time: that Cloudflare sends SNI matching
    the proxied name to the origin (documented for Full (strict); confirmed
    live, below), and the 81053 answer to a CNAME next to other records
    (the mock follows the documented behaviour).
  - *Live test fixes (2026-12-12, vps3 against a real zone).* A name meant
    to be proxied that must wait (`waiting`/`blocked`) never gets a
    server's address written into a DNS-only record: records already there
    — Kubeify's own grey ones, or ones just taken over or adopted — stay
    exactly as they are (taken-over ones become Kubeify's, audited) until
    the name can go proxied; before, a taken-over foreign `A 192.0.2.10`
    was rewritten to the origin's address, grey, while the name stayed
    blocked. A fallback origin record kept for the owner's review (no app
    uses customer domains in the zone any more) is `ok` with a note, not
    "no public address of a server is known". The exposure report no
    longer says a name's DNS "shows this server's address" when Kubeify
    knows it points elsewhere (records it did not create, or what an
    unmanaged name resolves to): it lists what the DNS shows. Deleting an
    organization lists its released names (DNS management off: their
    records stay as the owner's) in `left_at_cloudflare.released_names`,
    like a connection's deletion; they are never a reason to refuse. The
    SSL and Certificates capability is probed with a zone-level read
    (`GET /zones/{id}/origin_tls_client_auth/hostnames/certificates`,
    SSL and Certificates Read or Write per Cloudflare's docs; refused with
    10000 on the real zone without the permission) before the invalid
    Origin CA request: Cloudflare checks a CSR before the permission
    (`1007 CSR parsed as empty` without it) and answers the Origin CA list
    (`GET /certificates?zone_id=…`) with an empty list, so neither tells;
    an inconclusive read is `unknown`. Read is not Edit: a zone-level write
    (an upload to `…/origin_tls_client_auth/hostnames/certificates` that is
    not a certificate, never accepted) confirms Edit — refused by the
    gateway for the token's permissions (10000/9109) it denies the
    capability; refused because the zone has no per-hostname origin pulls,
    or for its content, it says nothing and the invalid Origin CA request
    decides as before. *Not verifiable read-only*: that Cloudflare's
    gateway refuses that write for a Read-only token before reading its
    body (it does so for every zone-level SSL read without the
    permission).
  - *Second live test (2026-12-12, vps3, a real Free zone, a token with
    every permission).* **Confirmed live:** with Full (strict) Cloudflare
    connects with SNI equal to the proxied name, so the edge's per-host
    certificate and TLS options apply; Kubeify's own per-hostname
    origin-pull certificate (its own CA, a leaf it signs) is accepted and
    is the only CA needed (zone `tls_client_auth` was never turned on for
    a published name); a rule moved last (`PATCH {position: {after:
    ""}}`) stays last and decides the mode; a configuration rule affects
    only the host names in its expression (other sites of the zone kept
    their mode, including another rule's `ssl: full`); Let's Encrypt
    HTTP-01 works through Cloudflare's proxy for a name whose proxy is
    being turned off; Cloudflare appends the visitor to `X-Forwarded-For`
    and sets `CF-Connecting-IP` as documented, and the edge reads the
    visitor from them; from creating a domain to `200` through Cloudflare
    took about 67 s on the happy path (Origin CA issued and delivered,
    rule written and read back, association active, record created
    proxied). **Removing an association** (`enabled: null`) does not
    delete the host name's entry at Cloudflare: it stays, `enabled: null`,
    `cert_status: deleted`, and there is no delete call for it; such
    entries are inert (no certificate is presented for the name) and are
    left behind as harmless residue by name removal, disconnect and
    uninstall. When reusing the name, Kubeify ignores the old certificate
    ID only when the association explicitly reports both `enabled: null`
    and `cert_status: deleted`. The hostname can still say `active`.
    **Fixed:** (1) *Taking over proxied records* skipped the
    ordering: a foreign proxied `A 192.0.2.10` was repointed at the server
    in the take-over pass, before the name's Origin CA certificate existed
    and before Kubeify's strict rule covered it (`200` over plain HTTP
    under the zone's Flexible mode; `526` under strict), and the zone's
    `tls_client_auth` went on meanwhile. Repointing records that are
    proxied but do not point at Kubeify's servers yet (just taken over or
    adopted, or kept while waiting) is now the cutover, with the same
    readiness as publishing a new name; until then they stay exactly as
    they are (orange, pointing elsewhere: nothing of Kubeify's exposed;
    `proxied_live` stays false, so nothing relies on the shared
    certificate). During an orange takeover an ACME certificate can
    finish while the name is in conflict. Kubeify prefers and waits for
    delivery of Origin CA before repointing, preserving the usual custom
    certificate priority and ACME fallback after repeated issuance failures.
    (2) That readiness now includes *the name's own
    origin-pull association decided*: active, or not coming (someone
    else's, refused, unreadable, AOP off, no SSL and Certificates Edit, or
    the zone's certificate cannot be written), or written more than 10
    minutes ago (`aop::DEPLOY_WAIT`; then the shared certificate is the
    fallback, as before). Before, a name could be published while its
    association was still deploying, which turned `tls_client_auth` on for
    a moment. Wildcards are not waited for (their names are not associated
    one by one). (3) *Every Cloudflare write is audited* (system):
    `cloudflare.origin_ca.issue` / `.revoke` (with the reason;
    revocation is irreversible), `cloudflare.ssl_rules.sync` (each rule
    created, changed, moved or deleted, with ruleset and rule IDs; strict
    rules and customer domains' `ssl: full` rules),
    `cloudflare.origin_pull.sync` (client certificates uploaded and
    deleted, associations made, re-enabled and removed),
    `cloudflare.fallback_origin.set` / `.delete`,
    `cloudflare.custom_hostname.create` / `.delete` (with Cloudflare's
    ID), next to the existing `cloudflare.dns.*` and
    `cloudflare.zone_setting.update`. DNS-01 TXT creation and removal
    use `cloudflare.dns.challenge` with the record ID and no challenge
    value. Rejected permission probes make no change and have no entry.
- <a id="n79"></a>**2026-12-11, spec §6 (routing, certificates): customer
  domains through Cloudflare for SaaS** (Cloudflare integration, phase D;
  builds on [n76](#n76), [n77](#n77) and [n60](#n60); built in parallel
  with phase B, [n78](#n78), and wired to it when merged — see "Wiring to
  n78" below). The owner's scenario: an app on Kubeify (`shop`, at
  `shop.example.com`) lets *its customers* bring their domains — Alice adds
  `store.alice.com CNAME shop.example.com`, Cloudflare issues the
  customer-facing certificate, and requests reach the app with
  `Host: store.alice.com`; the app adds and removes its customers' domains
  itself through Kubeify's API with a narrowly scoped token.
  - **Verified in Cloudflare's public docs (2026-12-11).** *Plans*
    (Cloudflare for SaaS plans page): available on Free, Pro, Business
    (Enterprise via the account team), 100 custom hostnames included, then
    $0.10 each up to 50,000; **custom origin server on every plan**; **SNI
    rewrite for custom origin: Enterprise only** (an entitlement); custom
    metadata, wildcard custom hostnames, custom certificates: Enterprise.
    *Enabling* is a dashboard step (SSL/TLS → Custom Hostnames → Enable;
    non-Enterprise accounts must add a payment method) — no API, so
    Kubeify only detects it (a read of `/zones/{id}/custom_hostnames`
    refused as not entitled) and links the page. *How Cloudflare refuses
    it* (second live test, 2026-12-12, a Free zone without SaaS): not a
    plan or entitlement error and not a permission error, but `403` code
    `1404` "No quota has been allocated for this zone or for this account…"
    (with a sales link) for custom hostnames, and `401` code `1456`
    "Access to configure this resource has not been granted for this zone.
    This feature is available with SSL for SaaS." for the fallback origin.
    Cloudflare's custom hostname status codes also list `1413` (no custom
    metadata access) and `1414` (no custom origin server access) as `403`
    entitlements; `1405` is "quota exceeded" (a limit). Kubeify classifies
    those codes (`1404`/`1413`/`1414` with `403`, `1456` with any status) as
    *not available on this zone* — never as a missing permission or a
    refused token (before, the 401 would have read as a refused token and
    the 403 as "the API token lacks the permission", and the capability was
    only `unavailable` because "plan" appears in the sales URL) — and the
    connection's custom hostnames capability says "Cloudflare for SaaS
    isn't enabled on this zone" with the getting-started link. *Fallback origin*: a
    proxied A/AAAA/CNAME record in the zone, set with `PUT
    /zones/{id}/custom_hostnames/fallback_origin` `{origin}`; status goes
    to `active` once deployed (changing it is non-disruptive). *Create*:
    `POST /zones/{id}/custom_hostnames` `{hostname, ssl: {method: http |
    txt | email, type: dv, settings: {min_tls_version}}, custom_origin_server,
    custom_origin_sni}`; the custom origin must be a name with a proxied
    A/AAAA/CNAME record in the zone (no IPs, no wildcard record); the zone
    apex must not be a custom hostname; the create answer may lack the
    validation records (a later GET has them). *Hostname validation*:
    pre-validation by TXT (`ownership_verification` `{type: txt, name:
    _cf-custom-hostname.<host>, value}`) or HTTP
    (`ownership_verification_http` `{http_url, http_body}`), or real-time
    validation once the customer's CNAME points at the zone. Statuses:
    `pending`, `active`, `active_redeploying`, `moved` (out of active for
    the whole backoff, or no longer pointing at the zone), `deleted` (after
    7 days `moved`), `blocked`, plus `pending_deletion`, `pending_blocked`,
    `pending_migration`, `test_*`, `provisioned`. Cloudflare's own schedule:
    75 checks over 7 days (10 in the first 20 minutes, then up to every 4
    hours). *Certificate (DCV)*: `http` (automatic once the hostname points
    at the zone; Cloudflare serves the token), `txt` (records in
    `ssl.validation_records[].txt_name/txt_value`, so the certificate can
    exist before the switch) or delegated DCV; `ssl.status` from
    `initializing`, `pending_validation`, `pending_issuance`,
    `pending_deployment`, `active` to `*_timed_out`, `expired`,
    `deleted`, `inactive`. Ready for traffic = `status: active`,
    `ssl.status: active` and the CNAME in place. *What the origin sees*
    ("Connection request details" and "Custom origin server"): Cloudflare
    forwards `Host` exactly as the visitor sent it (the customer's name);
    the SNI is the customer's name with the fallback origin and **the
    custom origin's name with a custom origin** (default; a rewrite needs
    the Enterprise entitlement). *Full (strict)*: the origin certificate
    must be valid, from a public CA or Cloudflare's Origin CA, and its
    CN/SAN must match "the requested or target hostname"; the custom-origin
    page adds that, because SNI and `Host` differ, "you will not be able to
    use the Full (strict) on your origins".
  - **Routing: custom origin = the app's own domain.** Kubeify creates every
    customer domain with `custom_origin_server` = one of the app's own
    domains in the zone (chosen when switching customer domains on; an
    exact name routed at `/`), never a `custom_origin_sni`. So Cloudflare
    connects with SNI `shop.example.com` and `Host: store.alice.com`:
    route from any server (n60) passes the TLS connection by SNI to the
    app's server unchanged, the app's existing certificate (Let's Encrypt,
    or n78's Origin CA) is the one presented, and no certificate is ever
    needed for a customer's name. The app's HTTP routers match the customer
    names besides their own (`(Host(shop) || Host(store.alice.com))`, every
    path of the origin domain, every entrypoint incl. `meshweb`, the
    `-cf` split of n77), and port 80 forwards and HTTPS relays of n60
    carry them (`HttpRoute.customer_hosts`, `HttpForward.customer_hosts`,
    left out of the JSON when empty so no document's hash changes on
    upgrade). They are never TLS names (no certificate orders, no
    passthrough routers of their own). *Traefik v3.5's domain-fronting
    check* (`pkg/middlewares/snicheck`, read 2026-12-11) answers `421`
    only when SNI and `Host` differ **and** their TLS options differ
    (options per host name from the HTTPS routers' `Host` rules, else
    the default); customer names sit in the same router as the origin
    name, so they always share its TLS options (also when n78 gives proxied
    names their own options for authenticated origin pulls). Plans below
    Enterprise need nothing more: the fallback for "no SNI rewrite" *is*
    the default custom-origin behaviour. *Not chosen*: routing by the
    fallback origin (SNI = customer name) would need a certificate per
    customer name at the origin or Cloudflare's Full (not strict) mode.
  - **Full (strict) for customer domains — checked end to end (review
    rounds 1 and 2).** Whether Cloudflare validates the origin certificate
    of a custom-origin request against the custom origin (the SNI: passes
    with the app's certificate) or the `Host` (fails, `526`) is stated both
    ways in Cloudflare's docs ("requested or target hostname" vs. "you will
    not be able to use the Full (strict)"); only a real zone can tell, so
    each customer domain tells for itself. *The check* (`saas::probe_pass`,
    in the sync job): every active customer domain on its own schedule —
    at once when it turns active, every 10 minutes until it reached the
    app, daily after — gets `GET https://<customer host>/.well-known/kubeify-origin-check/<nonce>`
    from the control plane. Kubeify resolves the name itself and connects
    only when **every** address is in Cloudflare's ranges (to one of them,
    SNI and `Host` the customer's name); otherwise the result is
    `not_through` ("the customer's CNAME is not in place, or another proxy
    is in front"). The edges route that path of a customer domain's HTTPS
    routers (the route's names, so its TLS options, priority above the
    app's) to the control plane like the HTTP-01 challenges
    (`ORIGIN_CHECK_PREFIX`; the control plane's Traefik routes it from the
    mesh, and a relaying edge answers it too), which answers
    HMAC-SHA256(installation key, host + nonce) for a customer domain it
    has (`custom_hostname_probe_key`, `Cache-Control: no-store`, `404` for
    any other name). **Only that answer verifies a customer domain**
    (`reached`): a fresh nonce cannot come from a cache, and any other
    answer through Cloudflare — a WAF `403`, a routing `421`, another
    origin, the app's own error, an edge whose agent predates the route —
    is `edge_error` ("Cloudflare answered N without Kubeify's check
    answer"). *Cloudflare's 526* is recognised by Cloudflare's structured
    error (the request sends `Accept: application/json`; Cloudflare's
    "Error responses" page, read 2026-12-11: generated 5xx errors carry
    `cloudflare_error: true` and `error_code`, origin 5xx pass through
    unchanged), never by the status alone; an application's own `526` is
    `edge_error`. A Cloudflare `526` on two checks at least 10 minutes
    apart (`strict_526_at`; a success ends the run) turns on that customer
    domain's **SSL Full exception** (`custom_hostnames.ssl_exception =
    on`): Kubeify's configuration rule `ssl: full` for exactly the
    customer domains whose exception is on, per zone and per connection
    serving them (ref `kubeify_saas_full_<marker>_<last 8 hex digits of the
    connection>_<n>`, `http.host in {…}`, chunked like n78's rules;
    `custom_hostname_full_rules` records what each covers), never the
    zone's mode, other names or the other customer domains; audited
    (`custom_hostname.ssl_exception`), notified once per customer domain
    (`cloudflare.custom_hostnames_ssl_full`, warning), shown on the
    customer domain ("SSL Full for this name only") and in the setup
    (`ssl_full_rule`, non-blocking). The owner can remove it per customer
    domain (`DELETE /custom-hostnames/{id}/ssl-exception`,
    `custom_hostname:manage`; `declined`: not added again by itself, a
    later `526` is reported) or allow it again (`POST …/ssl-exception`,
    `domain:manage`, it relaxes how Cloudflare checks the origin). Like
    n78's strict rules the `ssl: full` rules are kept after every other
    rule of someone else's that sets the SSL mode (`plan::to_move_last`),
    ignoring every Kubeify installation's rules (`kubeify_ssl_*`,
    `kubeify_saas_full_*`: one connection and one kind of rule per name,
    so two installations or connections sharing a zone never move rules
    back and forth); they are read and written again every 30 minutes, at
    once when a customer domain with the exception still gets Cloudflare's
    `526` (a later rule may decide for it), failed writes every 10
    minutes. Without *Config Rules → Edit* the exception is a blocking
    `ssl_full_rule` problem naming the permission (nothing written); still
    Cloudflare's `526` with the rule in place: `tls_failed` on that
    customer domain. Others' failures are `tls_unverified`, listed per
    customer domain. The setup is `ready` once a customer domain reached
    the app; the check also reports `Off` (no HTTPS) and `Flexible` (a
    redirect loop with Kubeify's HTTPS redirect) as before. *Why two
    checks, per name, removable* (review round 2, Opus M-a, Sol R2-10):
    round 1's check counted any `cf-ray` answer outside `52x` as success,
    went wherever the customer's name resolved, and one `526` — an
    attacker's own server or zone, a forwarded app error, a certificate
    being replaced — relaxed every customer domain of the zone for good.
    A customer who controls their name's DNS can still make Cloudflare
    answer `526` for it (their own Cloudflare zone in front), but then
    only their own name is relaxed, which they control anyway.
  - **Switching on (as automatic as the API allows).** `PUT
    /resources/{id}/custom-hostnames/settings {connection_id,
    origin_hostname}` (`domain:manage`; apps and services in Docker mode;
    org connections, instance connections for instance admins). The check
    (`cloudflare::saas::check_setup`, also on demand and every 10 minutes
    while something is missing, daily when ready) reports, each with
    `blocking` and Cloudflare's dashboard link where useful:
    `saas_not_enabled`, `token_permission` (SSL and Certificates → Edit),
    `origin_record_missing` / `origin_not_proxied` / `origin_pending` (the
    custom origin must be proxied; see "Wiring to n78"),
    `fallback_origin`, `fallback_pending`, `ssl_mode`,
    `behind_cloudflare_off` (non-blocking: visitors' addresses, n77),
    `tls_unverified` / `ssl_full_rule` / `tls_failed` (above),
    `connection_not_eligible` (blocking: new customer domains are refused
    through the connection, below), `origin_ip_restrictions`
    (non-blocking: the origin domain has an IP allowlist or a rate limit;
    with customer domains on its edges also accept Cloudflare's shared
    origin-pull certificate, so those are only as strong as Cloudflare's
    shared trust — the switch-on dialog warns before, from the
    candidate's `ip_restricted`). Statuses:
    `ready`, `unverified`, `action_required`, `error`. A zone without a
    fallback origin gets one: Kubeify creates the proxied record
    `kubeify-saas-fallback-<installation marker>.<zone>` (the marker: n76's
    random 10-character installation marker in `cloudflare_instance`, the
    one every Cloudflare object Kubeify creates carries — record comments,
    rule refs, this name —, which a self-backup restore keeps since it is
    part of the dump; a CNAME to the ingress host name only while that one is proxied, else proxied A/AAAA records of the forwarding servers' addresses; without route from any server, a CNAME to the origin domain; kept by n78's reconciler,
    never overwriting a record it does not own), then sets it once the
    record is proxied and a fresh read shows the zone active and not
    paused (review round 3, Sol H2). **A fallback origin is Kubeify's only
    after Cloudflare answered Kubeify's own `PUT`** (review round 3, Sol
    H5): `fallback_set` and the identity Cloudflare returned
    (`fallback_created_at` / `fallback_updated_at`) are recorded after the
    answer, never before the call and never inferred from the name or the
    records there. One that names Kubeify's record without that answer (a
    lost answer) is kept with its record and shown for review
    (`fallback_unconfirmed`, non-blocking); Kubeify never removes it by
    itself. The attempt itself is stored before the `PUT`, apart from
    ownership (review round 4: `fallback_attempt` = the record name,
    `fallback_attempt_at`), and cleared once its outcome is known: an
    answer (Kubeify's), a refusal (nothing set), or a later read of the
    setting. Without an answer nothing proves which write made a setting
    naming the attempted record — a Cloudflare operator may have set the
    same one since, even after the attempt began (review round 5, Sol) —
    so it is never Kubeify's: kept with its record for review as above;
    none, or another origin, was not Kubeify's. While an attempt is
    unresolved the zone row and the fallback record stay, and cleanup
    reads Cloudflare's setting before anything goes (naming the record:
    kept for review; someone else's: kept; unreadable: the row stays and
    it is tried again). A zone no resource uses any more whose setting is
    kept for review is listed (`fallback_reviews` of the managed DNS
    views) with the owner's explicit, audited choice (`POST
    /cloudflare-connections/{id}/zones/{zone_id}/fallback-origin`): "This
    is ours — remove it" (removed at Cloudflare while it still names the
    record shown, then the record; `cloudflare.fallback_origin.remove`) or
    "Not ours — forget it" (the setting and the record stay at
    Cloudflare, Kubeify forgets both, with DNS passes fenced out meanwhile;
    `cloudflare.fallback_origin.forget`). Anything else is used and never changed or removed. When no
    resource and no customer domain uses the zone any more, Kubeify
    removes the fallback origin only while it still has that identity
    (same origin and the same creation time, read again first; an
    unknown time on either side is ambiguous: kept, with its record and
    the zone row, listed when the connection or organization is deleted,
    read again hourly), then the reconciler its record; the `ssl: full` rules follow their customer
    domains. The zone's setup stays with the connection that made it
    while that connection works (resources of several orgs may share a
    zone; the setup's objects are the instance's, not a token's), and is
    written **only through that connection** (review round 2, decision
    N): another connection's setup check only reads the fallback origin
    ("set up through the Cloudflare connection X"). A failing or deleted
    holder hands the setup on (to the checking connection, or on
    deletion to another connection the zone's customer domains use).
    *Eligibility at the write boundary* (review round 3, Sol H6): the
    setup check decides `eligible` first; a connection no longer eligible
    creates no zone setup row, takes over no holder, sets no fallback
    origin, and the reconciler publishes the fallback record for a zone
    without one only while some resource using the zone through its
    holder connection is eligible; reads and cleanup of what exists keep
    working. The same holds for a fallback record that is gone (review
    round 4, Sol H6): kept while it exists and the setting names it (never
    removed because of eligibility), but never created again through a
    connection no longer eligible — its name is `blocked` and the setup
    shows `fallback_record_missing` (blocking) with the fixes. That holds
    for every planned create (review round 5, Sol H6): when only some of
    the record set is gone (an address per forwarding server), the
    missing ones are not created again either, while the existing ones
    are still updated or removed as usual.
  - **Customer domains.** `POST /resources/{id}/custom-hostnames
    {hostname, certificate_validation: http | txt}` (`custom_hostname:manage`):
    exact names only (wildcards need Enterprise), not in the app's own zone
    ("add it as a domain"), not sslip.io-style; refused (`409`) when the
    name is another customer domain, routed as a domain or www redirect by
    anyone, the panel's or the public base URL's, an instance or org
    wildcard base, under another org's wildcard or base (the same
    `check_ownership` and hostname locks as domains); and the reverse: a
    domain cannot take a customer domain's name. Caps:
    `cloudflare.custom_hostnames_per_resource` (100, Cloudflare's included
    count) and `cloudflare.custom_hostnames_per_org` (1000). The row is
    committed holding its **lease** (`op_token`/`op_until`, 3 minutes;
    an operation never runs longer than 150 s), then it is created at
    Cloudflare in the request. *One operation per customer domain at a
    time* (review round 2, Sol S6): create, poll, "Check now" and removal
    — in the API or the sync job — each take the row's lease first
    (`custom_hostnames::claim`) and skip a row another operation holds; a
    crash lets the lease expire. **Ownership only by Cloudflare's answer
    (review round 2, decision M, Sol R2-4; round 3, Sol H5):** before a
    create Kubeify looks the name up at Cloudflare; one there already is
    someone else's (`409` in the request, the row removed, nothing sent;
    Kubeify never asked). The attempt records the pre-check's moment and,
    before the request, the latest moment it can answer (the lease's end),
    then the real answer's moment (`create_requested_at`,
    `create_answer_at`). Kubeify owns a custom hostname **only by the ID
    Cloudflare returned to its own create**: matching by creation time
    and settings is no proof (another operator or installation can create
    the same name with the same settings in that window). After an
    unclear outcome (unreachable, a server error, a timeout, a database
    failure after the answer: `202`, `pending`, `last_error`, not routed)
    or a duplicate answer, a custom hostname of the name found later is a
    **conflict** (state `conflict`, `conflict.reason` `existing` or
    `unproven`, `conflict.cloudflare_id` the one found, `conflict.candidate`
    its custom origin, SNI, validation method, minimum TLS version,
    creation time and status to compare; never adopted, changed or
    removed; not routed): the owner chooses `POST
    /custom-hostnames/{id}/conflict {decision: "ours", cloudflare_id}`
    (`domain:manage`; adopts exactly the one shown, `409` when it changed;
    audited `custom_hostname.adopt`) or `{decision: "not_ours"}`
    (`custom_hostname:manage`; forgets the row, Cloudflare untouched;
    audited `custom_hostname.forget`); "Check now" makes a conflict whose
    custom hostname is gone pending again. Nothing found and the attempt's
    window over: a new attempt. Cloudflare's refusal of the request
    removes the row only while the request still holds the lease and no
    ID is known. The answer lists the exact records:
    `CNAME <host> → <origin>` (required), the ownership TXT (optional,
    validates before the switch), certificate TXT records (required with
    `txt`). It routes once Cloudflare accepted it (Cloudflare only sends
    traffic for active ones, so there is no gap waiting for a poll).
    `DELETE /custom-hostnames/{id}` stops routing at once and the sync job
    removes it at Cloudflare (`cf_id` is recorded even on a row being
    removed meanwhile; a row without one whose create may still be in
    flight waits until its window is over; a custom hostname of the name
    found then is never removed: the row shows it for review —
    `cleanup.blocked` `unproven`, `conflict` with `removal: true` and the
    candidate — and the same `POST …/conflict` answers it: `ours` removes
    exactly the one shown, `not_ours` forgets the row; until then it is
    listed as stuck when the connection or organization is deleted; a
    token that cannot be opened is recorded as `auth`, Opus R3 note);
    `POST /custom-hostnames/{id}/check` polls now.
  - **Sync job** (leader `cloudflare_saas`, every 10 s or on a local wake):
    polls due customer domains — pending ones after
    `cloudflare.custom_hostnames_poll_interval` (60 s) doubling per
    unchanged answer up to 30 minutes, active ones twice a day (certificate
    problems), failed ones every 6 hours, final ones (`blocked`, `deleted`)
    no more unless asked —; summarizes Cloudflare's statuses as `pending`
    / `active` / `failed`; raises `cloudflare.custom_hostname_failed`
    (validation) or `cloudflare.custom_hostname_certificate` once per
    failed state (audited `custom_hostname.failed`); removes `deleting`
    ones at Cloudflare (retrying with backoff); switches customer domains
    off for deleted resources (also soft-deleted ones: a restored app comes
    back without them) and removes them at Cloudflare; rows outlive a
    purged resource (`resource_id` set to NULL) until removed there.
    Deleting a connection that customer domains use, or the origin domain
    (or renaming it, or moving it off `/`), is refused with `409`. The rows
    are the only record of what to remove at Cloudflare: a connection with
    customer domains still being removed through it cannot be deleted
    (`409 reason: customer_domains_remain`: Cloudflare bills custom
    hostnames and keeps sending their visitors, and the rows are the only
    record; a failing token is fixed by updating it). **A removal that
    cannot succeed** (review round 2, decision P, Opus M-c) — Cloudflare
    refuses the token (`cleanup_blocked = auth`), the zone is no longer in
    the account (a refused or not-found removal, then the zone itself
    refused or not found: `zone_gone`), or failing for more than a day
    (`cleanup_failing_since`) — keeps its row (never dropped on its own,
    shown on the customer domain), and then, when every remaining one is
    stuck, the answer is `409 reason: customer_domains_stuck` (connection)
    / `cloudflare_cleanup_stuck` (org) and `leave_at_cloudflare` (the name
    typed) leaves them at Cloudflare, listed with their Cloudflare IDs in
    the audit entry (`left_at_cloudflare.custom_hostnames`); the UI's
    "Disconnect anyway" / "Delete anyway" says Cloudflare keeps billing
    them. While any is still being removed normally, `409 reason:
    customer_domains_remain` for both, and `leave_at_cloudflare` does not
    help. A zone setup moves to another connection the zone's customer
    domains use (with its fallback record's row); one no other connection
    takes over is one of the connection's objects. The refusal and the
    confirmation are one for n78's and n79's objects together (n78,
    "Removal"): one list (which customer domains are stuck and why), one
    confirmation, one audit entry with every object's Cloudflare ID. The
    foreign keys are `RESTRICT` as a backstop (review round 1, merged with
    n78's cleanup).
  - **The app's own token.** API tokens may be limited to one resource
    (`api_tokens.resource_id`, `POST /me/tokens {…, resource_id}`): such a
    token grants nothing on any other target (`TokenScopes::resource`;
    `Actor::permissions_at` is empty elsewhere, `visible` is false
    elsewhere, `is_member_of` false for every org), takes only resource-level permissions the caller holds on
    that resource and no instance permissions. With the new
    `custom_hostname:manage` (Owner, Admin, Maintainer, like
    `domain:manage`) it can list, add, check and remove that app's customer
    domains and nothing else — not the switch, the app's domains or any
    other resource. The Domains tab mints one ("Create a token for the
    app").
  - **Limits.** Docker mode only (Kubernetes environments are refused: the
    cluster ingress has no customer-host routing yet). One origin per
    resource (a compose stack's customer domains reach the service of the
    chosen domain). Agents of earlier releases ignore `customer_hosts`
    (their edges answer customer names with the 404 page until updated).
    Customers at a zone apex need a DNS provider with CNAME flattening or
    ALIAS (apex proxying is Enterprise). An org's wildcard domain that
    would cover another org's customer domain is refused (an exact
    customer name would outrank it silently).
  - **Wiring to n78** (when the phases were merged).
    - *Fallback origin record*: no helper of its own any more. A
      `cloudflare_saas_zones` row with no fallback origin (or with the one
      Kubeify set, until it is removed at Cloudflare) makes n78's
      reconciler want `kubeify-saas-fallback-<marker>.<zone>` (`NameKind::Fallback`; a CNAME to the ingress host name only while that one is proxied, else proxied A/AAAA records of the forwarding servers' addresses; without route from any server, a CNAME to the origin domain)
      through the settings' connection — also when that connection does not
      manage DNS otherwise: switching customer domains on asks for exactly
      that record. The setup check reports `fallback_pending` until the
      record is proxied, then sets it; the reconciler makes the zone's
      setups due whenever one of its names changes. A fallback origin of
      someone else's is never touched (only one Kubeify recorded setting
      while none was set counts as Kubeify's, above); unused zones lose Kubeify's fallback
      origin, then the record (the reconciler removes rows no longer
      wanted). `cloudflare_saas_zones.fallback_record_id` is no longer
      written (the managed row holds the record IDs).
    - *Origin domain proxied*: when a connection manages the origin
      domain's record, `auto` means proxied for it (Cloudflare only sends
      custom hostnames to a proxied origin, even below one label where
      `auto` otherwise stays DNS only), `PUT /domains/{id}` refuses
      `cloudflare_proxy: off` on it with `409` while customer domains use
      it, and switching customer domains on refuses an origin whose proxy
      is switched off (`409`). The setup check reads the managed state
      (`origin_pending`, non-blocking, while n78's ordering turns the proxy
      on; `origin_not_proxied` when it is switched off). Unmanaged zones —
      and managed names in `conflict`, `missing_permission` or `error` —
      keep the direct look at Cloudflare's records.
    - *Authenticated Origin Pulls*: `routing::origin::client_auth_names`
      lists a route's customer names with its origin when the origin
      requires Cloudflare's client certificate (also for relays), so the
      router keeps the TLS options (Traefik attaches them only when every
      `Host` of the router is listed). Cloudflare presents the same
      certificate for them: global AOP covers every proxied host name of
      the zone, custom hostnames of a SaaS zone included (Cloudflare's
      "Global authenticated origin pulls" page, read 2026-12-11). Traefik
      picks options by SNI, so a direct connection with a customer name as
      SNI needs the certificate too. `tests/cloudflare_aop.rs` checks a
      customer name through the origin's SNI with and without the
      certificate, directly and passed through (n60).
    - *Behind Cloudflare*: customer names count as proxied in the
      origin-protection plan (they only arrive through Cloudflare), and the
      setup's `behind_cloudflare_off` reads n78's real state
      (`behind_cloudflare(settings, Proxied)`: some managed record proxied
      now — Kubeify's fallback record counts — or the instance setting), not
      n77's interim setting alone.
    - *Per-host SSL Full (strict) — not for customer names.* n78's rules
      (`http.host in {…}`) cover the app's own names only; customer
      requests carry `Host` = the customer's name, so they follow the
      zone's SSL mode — until the end-to-end check sees Cloudflare's own
      `526` twice for one of them: then (and only then, and visibly:
      notification, audit, the customer domain and the setup) Kubeify's
      own `ssl: full` rule covers exactly that customer name (above). Adding them to the strict rule would make Kubeify the cause
      of a `526`; lowering them without evidence would silently weaken a
      zone the owner set to Full (strict). The origin domain's own requests
      keep Kubeify's strict rule, so n78's ordering (proxy on only once
      Cloudflare validates strictly) is unchanged.
  - *Only a real account can confirm*: that a zone without Cloudflare for
    SaaS answers the custom-hostname read with an entitlement error (the
    mock follows n76's probe), the exact create answer for `http`
    validation (which records appear when), the status and code of a
    duplicate create (`409`, or `1406` on another status: both handled),
    that `created_at` is always in the answer (without it nothing is
    adopted), the Full (strict) behaviour above (the check handles either
    answer), how quickly a fallback origin turns `active`, and that the SNI
    for a custom origin is exactly its name (so n60 passthrough matches);
    review round 2 adds: that Cloudflare's own `526` for a custom hostname
    carries its structured error when asked for JSON (documented for every
    generated 5xx; without it the check reports `edge_error` and never
    relaxes anything), that an `ssl` configuration rule naming a custom
    hostname applies to it, and that `ssl.settings.min_tls_version` is in
    Cloudflare's custom hostname answer (without it nothing is adopted
    after an unclear create; the owner then chooses).
    Agents of earlier releases do not route the end-to-end check's path:
    their edges answer it as the app would, so a customer domain served
    only by such an edge stays `edge_error` (not verified, nothing relaxed)
    until the agent is updated.
  - **Single-org rule (review round 1) and authority (review round 2,
    decision N, Sol R2-5).** On an instance with one organization, its
    members with `domain:manage` may use the instance's connections for
    customer domains in zones the org's own connections lack (the rule n78
    applies to DNS names and certificates); with a second org they are an
    instance admin's again. The rule is checked again for **every new
    customer domain** and every new `ssl: full` exception
    (`saas::eligible`): the organization's own connection; an instance
    connection an instance admin chose (`customer_domain_settings.delegated`,
    an explicit delegation); or an instance connection under the
    single-organization rule while the organization's own connections do
    not hold the zone. Otherwise new customer domains are refused (`409
    reason: connection_not_eligible`) and the setup shows the blocking
    `connection_not_eligible`; existing customer domains keep working, the
    rules keep covering the names they already cover, and removal keeps
    its authority. Policy is written only through the connection serving
    each customer domain's organization (the `ssl: full` rules per
    connection) or the zone's setup holder (the fallback origin), never
    through another organization's token for its names.
  - **Merged with n78's review round 2.** *Authority before policy and
    pending zones* (n78 decisions A, B) hold here too: the fallback origin
    is set only over Kubeify's own record with authority, proxied in an
    active zone (`authority && proxied_live`, not in conflict); a record
    that is `blocked` (zone not active, strict SSL not possible) shows as
    the setup's blocking `fallback_origin` / `origin_blocked` problem with
    the reason; an `ssl: full` rule is written only for customer domains
    Kubeify holds (Cloudflare's ID, not a conflict or being removed) and
    never added in a zone the connection sees as not active (what is
    written stays). n78's reconciler only reads customer domain rows (the
    lease and `saas::eligible` stay the only ways to change them).
    *Rule order*: both kinds of rules ignore every Kubeify installation's
    rules when deciding what to move last (`plan::to_move_last`), so the
    end state is others' rules, then Kubeify's; strict rules name app
    names in the zone, `ssl: full` rules customer domains, which are never
    in the zone (`own_zone`) nor a domain (exact names are exclusive), so
    no host is in both. Both name a connection by the same tag
    (`plan::connection_tag`, the last 8 hex digits of its ID).
- <a id="n80"></a>**2026-12-14, AI chat (no spec section; spec §12 dashboard):
  read-only tools, reasoning effort, tool traces and Markdown replies.**
  The chat ([security](security.md#ai-chat)) grows from two listing tools
  to the dashboard's read surface, and keeps a record of how each answer
  was found.
  - **Tools reuse the API handlers.** Every tool (projects, resources,
    resource detail, deployments, deployment and container logs, domains
    with certificate state and DNS, backups, needs attention, servers and
    server detail) calls the existing handler with the caller's live grants
    (or the same `resources::load_authorized` check), then keeps an
    allow-list of fields. Why: one authorization path, so the assistant can
    never see more than the dashboard would show the same person, and a
    new field in a view never leaks by default. Values that are never
    projected: variable values, file contents, commands, labels, request
    headers, credentials, keys, tokens. `propose_action` stays the only
    path to a change, confirmed in the dashboard through the normal API.
  - **The read scope records each requirement.** Besides `resource:read`
    targets and server pool read, a thread records (target, permission)
    pairs (`log:read`, `backup:read`, `org:read`, `project:read` on
    environments; a resource target also needs visibility, as on the
    dashboard) and the projects it had to see. Older scopes still parse.
  - **Mixed versions fail closed.** During a rolling update or after a
    rollback, a 1.4.4 server reads scopes knowing only `resources` and
    `servers`, and its pool check passes for `server:read` in *any* org, so
    `servers` cannot stand in for a log or backup requirement. Whenever a
    scope needs more than resources and the pool, a reserved target is
    added to `resources`: a resource in no organization (nil org, project
    and environment, all-ones resource ID), which 1.4.4 can never
    authorize. It refuses the thread to everyone, owner included, and so
    never writes it back; this release removes the target before
    checking. The real pool requirement is in `pool`. A scope with the
    reserved target but no `pool` (only possible if an older binary wrote
    one back anyway) is readable by nobody. A scope with neither is from
    before this release and keeps its `servers` value, so a chat that only
    read resources is not locked.
  - **Limits degrade instead of failing.** 8 model calls per reply, 8 tool
    calls per model call (extras answered as skipped), 16 KiB per tool
    result and 96 KiB per reply to the model; the last call offers tools
    with `tool_choice: "none"`, and a model that still asks for tools gets
    a short "tool limit" reply instead of an error. At most 16 call
    envelopes per answer are accepted (the rest are dropped from the
    assistant message sent back); the trace budget is shared by arguments
    and results. The session's roles are reloaded before every tool call
    and before tool results go back to the provider. 170 s per reply
    (route timeout 180 s), one reply in progress per user, 30 sends in a
    burst then 10 a minute per instance (in memory: several control-plane
    instances each allow that much).
  - **Thinking level** is a personal setting (`off`, `low`, `medium`,
    `high`, `max`), also changed from the composer. It is sent as
    `reasoning.effort` to OpenRouter (`max` as `xhigh`) and
    `reasoning_effort` to compatible endpoints; on the first request of a
    reply only, a 400 or 422 drops it for the rest of that reply before
    tools are dropped (later errors are reported). The composer saves it
    through `PUT /account/ai/thinking`, which changes nothing else, one
    save at a time, and Send waits for it. Reasoning text the
    provider returns is stored on the reply (16 KiB) and the assistant
    message is sent back with its reasoning fields on tool continuations,
    which some providers require.
  - **Traces are part of the transcript.** Each reply stores its tool calls
    (name, arguments, ok/refused/error, result, duration; 32 calls, 2 KiB
    arguments, 16 KiB result, 64 KiB per reply), covered by the same read
    scope. A thread stops at 100 messages or about 1.5 MB.
  - **Rendering.** Replies are GitHub-flavored Markdown without raw HTML,
    with a small highlight.js language set loaded on demand; links only
    `http`, `https` and `mailto`; images shown as links (a reply must not
    make the browser fetch a URL that could carry data out). HTML and SVG
    blocks get a Code/Preview switch: an `<iframe sandbox="">` from
    `srcdoc` with a `default-src 'none'` policy, which also inherits the
    dashboard's policy, so scripts never run there (the preview says so).
    Syntax colors are tone and weight, not hue (ink is the only accent).
- <a id="n81"></a>**2026-12-16, D8 / spec §2 (installer): `kubeify install
  --public-url` sets `server.public_base_url`, remembered.**
  The installer wrote the bootstrap URL `https://<host>:<port>` into the
  server's `KUBEIFY_SERVER_PUBLIC_BASE_URL` on every run, and the
  environment beats `/etc/kubeify/server.toml`, so an installation whose
  dashboard moved to a panel domain on 443 had no supported way to drop the
  port (new GitHub Apps' webhook and callback URLs, the dashboard origin
  for CSRF, passkey origins and the links used without a panel domain all
  kept `:8443`).
  - **The flag.** `--public-url https://<host>[:<port>]` sets it; it is
    recorded in `install.json` (`public_url`, absent = the dashboard URL)
    and in the self-backup install record, so repairs, `kubeify update` /
    `rollback` (they run `kubeify install --yes` without it) and
    `kubeify restore` keep it. `--public-url ""` returns to the dashboard
    URL. Like `--domain`, it changes no routing: the URL must already reach
    this dashboard (a panel domain, or a proxy in front of it).
  - **Validation.** `https://` only, a host (DNS name, IPv4 or bracketed
    IPv6) and an optional port; a trailing `/` is allowed, credentials,
    path, query and fragment are refused. Normalized to lower case without
    the trailing `/` and without `:443`. The server accepts a superset
    (`http://`, paths) for hand-written configurations; Kubeify serves the
    dashboard over HTTPS only, so the installer does not.
  - **Passkeys.** The relying party ID is the host of
    `server.public_base_url` (unless `auth.webauthn_rp_id` pins it) and
    passkeys are bound to it, while origins accept any port. So dropping or
    changing the port is free, but a run that would move the public URL to
    another host name (`--public-url`, `--host` without a remembered
    public URL, or `--public-url ""` back to a dashboard URL on another
    host) is refused unless `--allow-passkey-domain-change` is given, also
    with `--yes`: a silent change would lock users out of their passkeys.
    Moving away from an IP address is not checked (WebAuthn needs a domain
    name, so there were no passkeys). An explicit flag rather than a
    prompt: `--yes` runs (and `kubeify update`) must never change it.
  - **Restore** keeps the backup's public URL even onto a new host address
    (it names the dashboard, not the lost machine); point its DNS at the
    new machine, or change it afterwards with `kubeify install
    --public-url`.
  - **Rollback to an older release** (before this note) runs that
    release's installer, which does not know the field: the server goes
    back to the dashboard URL and the next `install.json` drops it. Set it
    again after moving forward.
- <a id="n82"></a>**2026-12-16, D7 / spec §2 (installer): a re-run keeps a
  mesh route that is verified live.**
  Since Phase 2 council round 3 (see n4) every `kubeify install` re-run
  (repair, upgrade, and the swap of `kubeify update`) started from the
  public control route without the mesh entrypoint and switched back in
  step 10. On a control-plane host whose agent is on the mesh that
  recreated `kubeify-traefik` twice per run (about 12 s without the panel,
  and without the apps on that host, whose traffic enters through it) and
  flipped the control route to public and back.
  - **Rule.** Before the plan, the installer asks this host's agent: when
    the mesh is up on exactly the recorded address and the agent is
    connected through the mesh endpoint on it, and the address can be bound
    on this host (the agent's checks miss a removed address: an established
    connection outlives it and `mesh status` reports the assignment), the
    rollout keeps the mesh entrypoint and the mesh-only control route, so
    Traefik is kept when nothing else about it changed. A verified route
    whose address is gone makes the run a repair (not up to date). The address is checked again after the
    confirmation prompt (nothing is changed if it is gone) and right before
    Traefik is (re)started in step 8 (WireGuard may drop it while images
    pull); when it is gone then, or Traefik does not start with the mesh
    entrypoint, the run writes the public control route back, stops
    claiming the address, rebuilds the stack without the entrypoint and
    applies it once more, ending where the fallback path below does. Step
    10 only confirms that the agent still connects through the mesh
    endpoint.
  - **Fallbacks (unchanged safety).** A mesh that is down, cannot be
    asked, or is up on another address, or an agent connected some other
    way, keeps the old path: public route first, mesh entrypoint published
    only after step 10 verified it. Docker cannot publish a port on an
    address the host no longer has, so a stale address would keep Traefik
    from starting. If the kept route fails in step 10 the full switch runs
    (public route back first); if the mesh is gone by then, the public
    route comes back and the entrypoint is withdrawn. `kubeify restore`
    always takes the old path.
  - **Static configuration.** `traefik.yml` is read only at start, so a
    run whose static configuration differs from the file on the host
    recreates Traefik even when its container spec is unchanged (the
    dynamic directory, the bootstrap routes and certificate included, is
    reloaded without a restart).
- <a id="n83"></a>**2026-12-16, D7 / spec §1 (installer): `--firewall=skip` is
  remembered.**
  Until 1.4.5, `kubeify install --firewall=skip` acted only on the run
  that had the flag. Every later run without it — a repair, `kubeify
  install` used as an upgrade, and the `install --yes` that `kubeify
  update` and the panel's self-update run — offered Kubeify's firewall,
  and `--yes` applied it (an `inet kubeify` nftables table next to the
  admin's own ufw/nftables rules).
  - **Rule.** `install.json` records the choice (`firewall_skip`), and
    every run without `--firewall` follows it; only the flag changes it.
    `--firewall=skip` records skip; `--firewall=ask` records "Kubeify may
    manage it" and offers the firewall again (`--yes` applies it). A
    declined or failed offer is not a skip: the next run asks again, as
    before.
  - **Explicit skip removes Kubeify's firewall.** `--firewall=skip` on a
    host where Kubeify's firewall is applied (or the agent cannot tell)
    runs `kubeify-agent firewall revert` (the table, the ufw/firewalld
    rules it added, the ufw default it set) and records skip; the run is a
    repair, not "up to date". 1.4.5 and earlier left such a firewall in
    place. The revert now writes `managed = false` to `agent.toml` before
    removing anything, so the running agent's refresh and drift watcher
    (which re-applies a missing table while the firewall is managed) do
    not put it back, also after a restart. A remembered skip (no flag)
    never removes anything: a Kubeify firewall applied by hand
    (`kubeify-agent firewall apply`) is reported, not undone.
    A removal that fails stays pending (`firewall_remove_pending` in
    `install.json`): the run fails and says to re-run `kubeify install
    --firewall=skip`, and until a removal succeeds every run without
    `--firewall` (also `kubeify update`'s) tries it again instead of only
    leaving the firewall alone; `--firewall=ask` cancels it. A revert that
    fails sets `managed` back to what it was, so meanwhile the agent keeps
    the firewall whole (it re-applies a half-removed table) rather than
    leaving part of it behind.
  - **Older states.** Without the field, `firewall: false` counts as skip
    (it was a skip or a declined offer; either way no Kubeify firewall is
    in force, so none is applied without `--firewall=ask`), and the next
    run writes the field. `firewall: true` counts as managed: a deliberate
    opt-in cannot be told from a run that forgot the skip, so hosts
    already in that state (like a host installed with `--firewall=skip`
    and re-run without it) are not migrated; the admin runs `kubeify
    install --firewall=skip` once (`docs/install.md`).
  - **Not changed.** `kubeify join` keeps its per-run `--firewall`
    (updates never re-run it); `kubeify restore` keeps its own `--firewall`
    (default `ask`), and a backup does not carry the choice.
  - **A declined offer is remembered too (follow-up).** The rule above
    first kept a declined offer open, so the `install --yes` of `kubeify
    update` offered the firewall again and applied it after the admin had
    said no. Now an interactive "no" to "Apply this firewall now?" (or to
    setting ufw's default to deny) is recorded like `--firewall=skip`
    (`firewall: false`, `firewall_skip: true`): later runs without
    `--firewall` neither offer nor apply it, and `--firewall=ask` offers
    it again. Nothing is removed, since nothing was applied; declining a
    re-offer while an earlier Kubeify firewall is still in force (drift, a
    failed apply) keeps it managed and offered. Not applying it for other
    reasons stays open as before: no `nft`, a failed plan, an accepted
    change that was reverted (also the "can you still log in?" no), and an
    unconfirmed `--yes` apply. A host that declined on 1.4.5 already
    counts as skip (older states, above). `kubeify join` is unchanged.
- <a id="n84"></a>**2026-12-16, n81 follow-up: GitHub Apps' webhook URLs
  follow `server.public_base_url`.**
  The manifest flow registers `<public_base_url>/api/v1/github/webhooks/<app>`
  at GitHub, and since n81 the public URL can change, after which GitHub
  kept delivering to the old one.
  - **At start-up** every server instance reads each active app's webhook
    configuration (`GET /app/hook/config`, app JWT). When GitHub's URL is
    the one Kubeify itself last gave GitHub or found there as its own
    (`own_url` of the stored check: the URL the manifest registered, one
    Kubeify changed GitHub's to, or the expected URL a check found), it is
    changed to the current one (`PATCH /app/hook/config`, URL only; the
    secret, content type and TLS check stay). Instances starting together
    may send the same change twice, which is harmless.
  - **Conservative default:** any other URL is not changed automatically,
    only reported (`foreign`): a relay or proxy of the owner's, also one
    that keeps Kubeify's webhook path under another host (production once
    ran such an nginx relay), or an imported app's own receiver. A failed
    or foreign check keeps the recorded own URL. Apps from before 1.4.6
    have none until a check finds GitHub on Kubeify's URL, so a URL left
    on an older public URL is reported once and replaced by the admin. An
    owner or admin (`provider:manage`) can replace any URL with Kubeify's
    from the app's page (`POST /github/apps/{id}/webhook/sync`).
  - **Visible outcome.** Each check is stored per app
    (`github_app_webhook_sync`: ok, updated, foreign, failed) and returned
    as `webhook_sync` on the app; the dashboard marks the app "Check webhook
    URL" and explains on its page when the last check failed or the URL
    points elsewhere. Changes are audited (`github_app.webhook_url_update`,
    actor `system` at start-up). No public URL: nothing is checked.
  - Not done: a periodic re-check (the URL only changes with a restart), and
    following the panel domain (webhooks stay on the configured URL, as in
    `public_url`).
- <a id="n85"></a>**2026-12-16, spec §1 (servers, join) / n77: the default join
  address avoids a name Cloudflare proxies.**
  Agents speak mTLS to the join endpoint, which Cloudflare's proxy cannot
  pass, yet a new join command defaulted to the panel's domain on 443 (the
  host of `server.public_base_url`) even when Cloudflare proxied it (found
  on production: the owner had to pass the host's address by hand).
  - **Order.** A `join_address` given with the request, else
    `agent.join_address`, else the panel's domain on the join port, unless
    that domain counts as proxied: its record is one Kubeify's Cloudflare
    connection manages as proxied (live or meant to be, n78), the evidence
    lookup found only Cloudflare's addresses (n77), or a lookup now does
    (a failed lookup is not evidence). Then the default is a control-plane
    host's public address (its routing override, else the observed one;
    public addresses only, IPv4 first) on the join port.
  - **Without a known public address** the domain stays (the conservative
    choice: nothing guessed), and the reason says that servers cannot join
    through Cloudflare and how to fix it.
  - **Shown.** `POST /join-tokens` returns `join_address_source`
    (`requested`, `configured`, `panel_domain`, `public_address`) and
    `join_address_reason`; the Add server dialog shows the address and the
    reason under the command. `agent.join_address`, when set, always wins
    (an operator's explicit choice), and `kubeify-server issue-join-token`
    keeps using it or the domain.
- <a id="n86"></a>**2026-12-19, spec §5 (builds) / n54: native multi-arch
  builds and build server capacity.**
  Builds ignored architectures: an amd64 build server silently built an
  amd64 image for an app on an arm64 server (empty `build.platforms` meant
  the build server's own), and several platforms ran in one BuildKit under
  QEMU. Nothing limited how many builds a server ran, and build daemons had
  no CPU or memory limit. Depot (a hosted builder) is the reference for the
  behaviour; Kubeify implements it in its own build system, with no Depot
  integration.
  - **Target platforms.** `build.platforms`, else the platform of the
    servers the resource deploys to (Docker: the deployment's server;
    Kubernetes: the schedulable nodes, `kubernetes.io/arch` else their
    server's arch; `x86_64` → `linux/amd64`, `aarch64` → `linux/arm64`, …).
    An unknown architecture keeps the old meaning (the build server's own).
  - **Native groups** (`kubeify_core::deploy::multiarch::plan_groups`): each
    platform joins the first server platform that runs it natively
    (itself; amd64 also runs `386`; arm64 runs `arm/v7`, `arm/v6`) that the
    chosen build server or a ready server of the pool has. The pool is n54's
    per platform: dedicated build servers and the resource's own server
    (any server in Kubernetes mode); other app servers never build. A chosen
    build server builds the platforms it runs natively; the others are
    placed automatically. A platform without a native server builds by
    emulation (its own group) on a pool server whose kernel emulates it
    (`facts.build_emulation`, read from binfmt_misc; Kubeify never installs
    QEMU), else the deploy fails early with `no_builder_for_platform`.
  - **Fan-out.** One `BuildImage` per group, in parallel, each on its own
    server, pushing `<tag>-<platform>`; the commit is pinned first so every
    group builds the same one. Then `PushImageIndex` (new agent command,
    sealed, run by the first group's agent) reads the per-platform
    manifests by digest and puts one OCI image index (a Docker manifest list
    when every entry is Docker v2) under `<tag>`; its digest is pinned and
    deployed, so rollbacks, redeploys and pulls work unchanged. The agent
    does it, not the control plane, because the agent reaches both the
    managed registry (mesh only) and external ones, with the credentials
    the build already had. Logs carry `[platform]` prefixes; a failure,
    timeout or cancellation of one group cancels the others. A single group
    (the common case) builds exactly as before: same push tag, build ID and
    idempotency key, so a job resumed across the upgrade re-attaches.
  - **Per-platform images are tagged, not untagged.** Depot and `buildx
    --push-by-digest` push the children untagged; here each is tagged
    `<tag>-<platform>` and recorded in `built_images` with `child_of` (the
    index digest). GC counts a child as its index's digest, so it is kept
    and deleted with the index, and `--delete-untagged` never meets an
    untagged child of a live index (a long-standing distribution pitfall).
    The snapshot (`config.build.images`) lists only the index; the groups'
    servers are in `config.build.servers`.
  - **Railpack** may build `linux/amd64` + `linux/arm64` together when each
    platform builds natively on a server of exactly that platform (its tools
    and plan are per host); otherwise `railpack_single_platform` as before.
  - **Capacity.** Each server runs at most its build concurrency
    (`server_build_settings`, else automatic: half its CPU cores, 1–8; 1
    when unknown), counting held slots and source detections. Placement
    claims a `build_slots` row per group inside one transaction holding an
    advisory lock (race-free across instances). When every eligible server
    is full the group waits — never falling back to emulation — first come,
    first served per group key (it claims only when more slots are free than
    older builds wait), shown as `waiting for a build server (N ahead)` in
    the build stage; after `deploy.build_queue_timeout` (30 min) it fails
    with `build_queue_timeout`. Cancel works while waiting. Slots of
    deployments that are no longer in flight never count; deployments of an
    older control plane (no slot rows) count on their build server as
    before. Each server's CPU and memory limits apply to its BuildKit
    daemons (`NanoCpus`/`Memory`, recreated once idle; unset limits leave
    the daemon hash, so the upgrade recreates nothing).
  - **Compatibility.** New agent capability `multiarch_builds` (fan-out,
    index, daemon limits); a build that fans out onto an agent without it
    fails with `agent_outdated`. Single-group builds work with older agents
    (they ignore the limits). No spec field was added; Railpack's platform
    check was relaxed. New tables only (expand).
  - **Depot does differently:** hosted, per-project builders with 16 CPUs /
    32 GB each and a persistent NVMe cache per architecture, no queue of
    the user's (their fleet scales), a `depot` CLI and GitHub OIDC trust,
    and per-build pricing. Kubeify builds on the user's own servers, so
    capacity is the user's servers and a queue is the honest answer.
  - **Out of scope:** autoscaling build servers, per-org quotas or
    priorities in the queue, a switch to forbid emulation, splitting a group
    across several servers of one architecture, and SBOM/provenance
    attestations.
  - **Council review (2026-12-20).** (1) The queue is first come, first
    served *per server*, not per group key across the install: a waiting
    slot records the servers that may take it (`build_slots.eligible`:
    ready, in its pool, of its org; `multiarch::eligible_servers`), and
    only older waiters sharing one of them are ahead. Before, an org whose
    dedicated build server was full held up another org's idle one until
    `build_queue_timeout`. (2) The plan is fixed when first made
    (`build_slots.group_index`, `native`, one row per group before any
    placement): a job resumed on another instance runs those groups under
    the same command names, never a regrouping from the servers of the
    moment that could pair a stale two-platform result with a new one.
    (3) Each group's per-platform tags go into `built_images` as soon as
    it pushed, so registry GC collects them after a later failure,
    cancellation or index error. (4) *Inferred* platforms (no
    `build.platforms`) keep only those some server may build (natively for
    Railpack), with a log warning; with none, the build server's own as
    before n86 — a mixed cluster with only amd64 builders and no QEMU
    keeps deploying instead of failing with `no_builder_for_platform`.
    Explicit platforms still fail clearly. (5) The plan preview applies
    the fan-out's `multiarch_builds` capability as dispatch does.
    (6) `PushImageIndex` takes the SSRF guard from the build, not its Git
    source (uploads have none, n88).
  - **Council review, round 2 (2026-12-20).** (1) The plan's rows and the
    capacity queue are apart: a group joins the queue only when it first
    asks for capacity (`build_slots.waiting_since` and `eligible`, set
    together); rows of a build still being planned (Git lookups, registry
    preparation) never compete, and Git time no longer counts as queue
    time. (2) Fairness is decided per server being claimed: each server's
    free slots are held for the older waiters that may use *that* server
    (`ahead_per_server`, `multiarch::reserve_for_waiters`), so a build
    pinned to a full server never holds up a free one it cannot use.
    (3) A fan-out's resolved commit is recorded (`deployments.commit_sha`)
    before any group dispatches and reused by every attempt; once pinned,
    no lookup (and so no resolver server) is involved any more. (4) Every
    (repository, tag) a build may push is recorded in `built_images`
    before dispatch (pending, no digest) and replaced as groups report, so
    GC also removes what a group pushed before failing on its next
    component.
  - **With n87 and n88** (merged 2026-12-20): each group gets its own cache
    plan once its server is placed (n87's keys carry the architecture, so
    groups never share a directory or tag), placement prefers the server
    holding the group's architecture's local cache when it has a free slot
    (`multiarch::prefer_cached`), all groups' steps go into the
    deployment's one `build_runs` row, and clearing the cache reaches every
    server any group built on (`build_slots`). A `kubeify build` upload
    (n88) fans out like a Git build: every group's server is granted the
    context, and the context capability joins the placement's required
    capabilities.
- <a id="n87"></a>**2026-12-19, spec §5 (builds) / n5, n53, n54: a shared
  persistent build cache and build insights, natively (Depot-like, no
  Depot service).** Builds kept a per-org BuildKit store and a per
  resource/branch `type=local` cache on whichever server built last, so a
  build on another build server, or the first build of a new branch,
  started cold, and nobody could see which steps ran or what the cache
  saved.
  - **Backends.** `build.cache_backend` (omitted = `auto`, so stored specs
    stay byte-identical): `auto` shares the cache in the registry when the
    org pushes to the managed registry and keeps it local on an external
    one (no surprise tags on Docker Hub); `registry` opts an external
    registry in; `local` keeps it on the build server. `cache_mb` caps
    either; 0 still turns the cache off.
  - **Registry cache.** BuildKit's `type=registry` cache (`mode=max`,
    `image-manifest=true`, OCI media types) per resource, component, branch
    and architecture: `<image repository>/cache:<branch key>-<arch>` on the
    managed registry (a repository of its own: the push token gains
    pull/push on exactly that repository, and no resource can pull it as
    an image, `owns_registry_repository`), `<image repository>:buildcache-…`
    on an external one (most allow no nested paths). Every build server
    reads it, so a second build on another server is warm. The export
    carries `ignore-error=true`: a registry that refuses or loses the cache
    never fails a build, the agent logs `[cache] warning…` and the entry is
    not recorded as written; a missing tag is the same import warning.
  - **Default-branch fallback.** A branch without a cache also imports
    the default branch's (GitHub's `default_branch` when known, else `main`
    then `master`): registry refs Kubeify recorded, or the local directory
    when it exists on that server (`BuildImage.cache_fallback_key`).
  - **Per architecture.** The key's arch part comes from the target
    platforms (else the build server's `uname -m`); the native arch keeps
    the local directory layout of earlier releases, so existing local
    caches stay warm. A build split by architecture caches each part
    separately, and steps carry their `platform`.
  - **Cache affinity (local).** With the local backend the build-server
    choice prefers the server holding the resource's most recently used
    cache, when it is ready, in the tier `pick_builder` would choose from
    (n54: build servers first) and at most one build busier than the least
    busy one; a chosen build server always wins. With n86's placement this
    applies per platform group: only servers that build the group, have a
    free slot (capacity first) and hold that architecture's cache.
  - **Per platform group (n86).** A build split by architecture plans each
    group's cache on its own build server (backend, imports, export,
    local directory and fallback); an outdated agent downgrades only its
    own group to the local cache, and the build's `cache_backend` is then
    `local`. Every group's cache use is recorded against its own server;
    the steps of all groups (each with its `platform`) and their counts
    are summed into one `build_runs` row.
  - **Uploads (n88).** A `kubeify build` context is local, unreviewed
    code, so it never writes a cache that Git builds or other users read:
    its cache branch is `kubeify build (<uploader>)`, one per uploader, and
    it imports (read only) the resource's own branch's cache, then the
    default branch's. `--no-cache` imports nothing.
  - **Cap and collection.** Entries are recorded per build
    (`build_cache_entries`: size, builds, hit steps). Over `cache_mb` the
    least recently used are evicted (never the one just used): local
    directories by the agent as before, registry entries marked evicted and
    never imported again; the registry collector deletes evicted, cleared
    and deleted resources' cache tags and keeps every live one (cache
    manifests are tagged, so `--delete-untagged` leaves them). Rows of
    purged resources are pruned. On an external registry Kubeify neither
    measures (size 0) nor deletes cache tags; use its own retention.
  - **Trust (n5).** Untrusted builds (a fork's pull request) never touch
    the registry cache: they use the local backend under a key of their own
    (`branch_key(ref, untrusted)`) on the org's untrusted daemon and import
    no default-branch cache, so a fork can neither poison what trusted
    builds read nor read what they wrote.
  - **Insights.** The agent parses BuildKit's plain progress into steps
    (name, duration, cached, state, platform; at most 1000 per build, names
    scrubbed and capped at 256 characters, control characters dropped,
    hostile vertex numbers ignored) and reports them with what each image
    did with its cache (`BuildImageResult.steps`, `.cache`). The control
    plane stores one `build_runs` row per build (closed as failed or
    cancelled with its deployment) and the last uncached duration of each
    step (`build_step_durations`, keyed without BuildKit's `[n/m]`
    counter); a cached step's "time saved" is that duration. APIs: a
    deployment's build insights, a resource's cache (list, clear a branch
    or all), the org's build history and 7/30-day analytics (count,
    success rate, p50/p95 duration, cache hit rate, time saved), filtered
    to resources the caller may read.
  - **Compatibility.** New proto fields use numbers 40+; agents announce
    `build_cache_registry`. An agent without it gets the local cache (the
    control plane logs why), reports no steps, and the insights show none.
  - **What Depot does differently.** Depot runs its own builder fleet with
    a persistent NVMe cache per project, attached to one native builder per
    architecture, and shares it between users and CI without a registry
    round trip; Kubeify keeps builds on the user's servers and shares
    through the registry (import/export costs a little time per build), plus
    the build server's own BuildKit store when affinity lands it there.
  - Not done: insights for failed builds (a failed `BuildImage` returns no
    output, so their rows carry no steps), cross-resource fallback (a
    preview environment's resources start from their own cache), size and
    deletion on external registries, a CLI.
  - **Council review (2026-12-20).** The agent measures a cache only on
    the managed registry, through the guarded registry client of image
    indexes (no automatic redirects); external registries are never asked.
    The collector skips cache tags of resources with a build in flight (it
    may export the same tag again before recording it). Clearing a cache
    updates its entries in the audited transaction and asks the agents
    only once that committed. Step durations are read only for the steps
    a build ran, at most 2000 are kept per resource (the most recently
    updated: step names with a timestamp cannot grow the table), and
    housekeeping prunes the stale ones in batches until none is left.
  - **Known limit (CI, 2026-12-20).** A build served wholly from an
    imported registry cache on an empty BuildKit store re-exports the cache
    from what BuildKit resolved, which may lack the records of later steps;
    the next build importing that tag then runs those steps again (seen:
    a new branch got `RUN sleep 3` from the default branch's cache while a
    later `RUN echo two` ran). The promise is the import and a warm start,
    not that every step hits.
- <a id="n88"></a>**2026-12-19, spec §5 (builds) / n53, n54: `kubeify build`, a
  native counterpart to `depot build .` (no Depot service).**
  The owner asked for building a local directory, from a laptop or CI, on
  Kubeify's own build servers. It is an addition to the Depot-like builds
  effort (n86 multi-arch and capacity, n87 shared cache and insights), and
  it reuses that pipeline rather than adding a second one.
  - **One pipeline.** A CLI build is a deployment of the resource whose
    snapshot carries `upload` (the context ID, Dockerfile path, target,
    build arguments, platforms, `no_cache`, secret *names*, the uploader).
    The same build job (`deploy::build::run`) picks the build server,
    mints the registry token, and sends the same `BuildImage`, with
    `context` (`BuildContextRef`) instead of a Git `source`. Placement,
    caches, insights, platforms and capacity therefore apply as for a Git
    build, and the image lands in the resource's repository like any build.
    The upload's `--platform` replaces the resource's before n86 plans the
    groups, so an upload can fan out across native build servers. Cache
    (n87): an upload writes only its uploader's own cache branch
    (`kubeify build (<uploader>)`) and imports the resource's branch, then
    the default branch, read only, so local code never poisons what Git
    builds or other users import.
  - **Build only, or deploy.** Without `--deploy` the deployment has the
    trigger `build` (stored as `restart` + `config.build_only`, see the
    council review below): it ends after the push (stages `roll_out` and
    `healthy` skipped, `result.build_only`), is never current, is not a
    release (not a rollback target, not counted by retention) and changes
    no desired state or quota; its image stays in the registry until the
    next registry garbage collection. With `--deploy` it is a normal
    `deploy`: freeze windows, policies, quotas and allowed sources apply,
    and the release is rolled back (by digest, no rebuild) like any other.
    The CLI waits for the outcome either way and prints the pinned image
    (digest) on stdout (`--json`: an object).
  - **Where the bytes live: Postgres, not streamed to the agent.** The
    upload is stored in `build_context_chunks` (1 MiB `bytea` rows) under a
    `build_contexts` row. Streaming the request straight to the build agent
    would need the instance receiving the upload to also hold that agent's
    control stream (with several control-plane instances it usually does
    not), the build server to be chosen and free before the upload ends,
    and a retry of the build attempt would need the upload again. Postgres
    is already the only shared state between instances (the runner
    snapshots do the same, capped at 64 MiB); the cost is write amplification
    for large contexts, bounded by `deploy.build_context_max_mb` (default
    512) and short lives: a context is deleted when its build ends, or
    after `deploy.build_context_ttl` (1 h) when no build used it
    (housekeeping). An object store would avoid the database load but is
    not something every install has.
  - **Moving it to the build server.** `AgentControl.FetchBuildContext`
    on the agent's mTLS channel (the runner snapshot pattern): only the
    servers the build was dispatched to (`build_contexts.server_ids`, one
    added per platform group as its build is dispatched, n86), only for
    that deployment (`BuildContextRef.deployment_id`: a group's `BuildImage`
    has its own `build_id`), only while it is queued or building — which
    includes waiting for build capacity, so a queued build never loses its
    context to the TTL (a claimed context is only deleted once its
    deployment ended). The agent checks the size and the SHA-256 recorded
    at upload. Gated on the capability `build_context_upload`, which joins
    the placement's required capabilities (capable servers are preferred);
    when no capable server can take a group the build fails with
    `agent_outdated` naming the server to update.
  - **Extraction policy, checked twice.** `kubeify_core::deploy::context`
    is one policy the control plane applies while the upload streams (so
    a hostile or broken archive is refused with `422` and never stored)
    and the agent applies again on the way into the workspace (the agent
    trusts nobody's bytes, including the control plane's database):
    tar, tar.gz or tar.zst (detected); regular files, directories,
    symlinks and hard links only; no absolute paths, `..`, control
    characters, over-long or too deep paths, duplicate paths or entries
    beneath a symlink of the archive; symlink targets "some `..`, then
    names" staying inside the root from the link's own directory (with the
    previous two rules no chain of links can escape, see the module's
    docs); hard links only to an earlier regular file; caps of 200 000
    entries and 4 GiB unpacked, and a decompressed-stream cap against
    bombs. The agent re-writes what it accepted as a normalized tar (owner
    0:0, modes 0644/0755/0777) and only that reaches `tar -x` in the build
    container, inside the build workspace volume; BuildKit's existing
    `realpath` checks of the Dockerfile and context still run.
  - **Authentication and authorization.** API tokens (`kbt_`, n79 scopes):
    both routes need `deploy:create` on the resource, so a token scoped
    to one resource builds only that resource. `kubeify login` checks the
    token (`GET /me`) and stores URL and token in
    `~/.config/kubeify/config.json` (0600 in a 0700 directory; a file
    others can read is refused); `KUBEIFY_URL` / `KUBEIFY_TOKEN` override
    it so CI needs no file. The token is never a flag (shell history),
    never printed (`Debug`/`Display` redact it, error texts are scrubbed),
    and only sent over HTTPS (plain HTTP to loopback only), with redirects
    off. TLS is verified against the public roots, or only against
    `--ca-file` / `KUBEIFY_CA_FILE` for a private CA.
  - **Refusals.** Image sources (`409 source_not_buildable`: nothing to
    build, and a Dockerfile in the upload would silently replace what the
    resource says it runs); compose stacks (same code: their file and every
    built service come from the repository; follow-up below);
    environments restricted to allowed repositories (`403
    source_not_allowed`: a local directory is no repository or branch);
    protected environments with `--deploy` (`409 approval_required`: an
    approval can take longer than an upload is kept, and approvers would
    approve code they cannot see; build-only is allowed). Secrets
    (`--secret id=…,src=…|env=…`) travel in the request body over TLS,
    go into the deployment's sealed bundle as secret build variables
    (masked in logs, sent in the sealed `BuildImage`), and are removed
    from the release once it is built.
  - **Records.** `build_context.upload` and `deployment.build` /
    `deployment.deploy` audit events (with the context ID, SHA-256 and
    size), and the build log's first lines name the uploader, size,
    entry count and hash.
  - **What Depot does differently.** Depot hosts BuildKit and the CLI
    talks BuildKit's own session protocol to a remote builder (the buildx
    driver): the context is synced incrementally, `--load`/`--push` stream
    results, builds are per project with OIDC trust for CI. Kubeify keeps
    BuildKit private on the build servers (n54), so the CLI sends one
    archive per build (no incremental sync: `.dockerignore` matters) and
    the result is an image in the resource's registry.
  - **Council review (2026-12-20).**
    - *Rolling updates and rollbacks of the control plane.* A CLI build
      (build only or `--deploy`) runs under a new job kind, `deploy.upload`
      (the `deploy.image_update` pattern, n68): a `deploy.run` worker of an
      older release would ignore `config.upload` and build and deploy the
      repository's head. A build-only deployment is **stored as the trigger
      `restart` with `config.build_only: true`**; the trigger `CHECK` is
      not widened. Chosen over the alternatives because every release
      already decodes `restart` and none treats it as a release: an older
      control plane (mid-upgrade, or after `kubeify rollback`) lists the
      row (no 500 decoding an unknown trigger), never offers it as a
      rollback target, never counts it for retention, collects its image
      at registry GC and posts no GitHub status for it. Storing it as
      `deploy` plus a flag would make older releases offer an image built
      from unreviewed local code as a rollback target and keep it as a
      release; a new trigger behind a guarded state (n68/n70) would still
      500 on the deployments list of an older release, which cannot be
      migrated away while it runs. This release reads the marker
      (`Trigger::of_row`) and shows `build`; its replica and quota reads
      skip build-only rows.
    - *Isolation* (superseded by round 2 below: a daemon per upload). An
      upload builds on the org's untrusted BuildKit daemon
      (`BuildImage.untrusted`, capability `untrusted_builds`), never the
      daemon whose layers and `RUN --mount=type=cache` mounts trusted Git
      builds reuse; its registry cache stays as above (read-only imports
      of the resource's caches, its own per-uploader export). It may share
      the untrusted daemon with fork pull requests: neither is read by a
      trusted build.
    - *Secrets.* The resource's secret build variables are passed to an
      uploaded Dockerfile only when the caller holds `env:read_secret`
      (it could print them); otherwise they are left out of that build
      and the log names them (`upload.withheld_secrets`). `--secret`
      values always apply and get a random revision ID per upload
      (`upload.secret_revisions`) for Railpack's cache fingerprint;
      uploaded build arguments count by value there. The CLI leaves the
      `--secret` files out of the packed context (by inode).
    - *Network.* `BuildImage.internal_networks` / `allowed_hosts` (fields
      42, 43) carry the SSRF guard apart from the Git source, set on every
      build; agents with `build_context_upload` (new in this release, so
      every one of them reads the fields) use them for an upload.
    - *Archives.* Metadata entries (GNU long names/links, PAX headers) are
      read by the policy in raw mode, each capped at 64 KiB from its
      header before it is read and one of a kind pending (tar 0.4 would
      buffer them whole); the format is detected from up to 262 bytes
      gathered across reads; after the archive's end the input is read to
      its end (padding, compression trailers). The agent hashes and counts
      every byte even when the policy stopped reading, and always checks
      size and SHA-256 before the context counts as complete.
    - *Uploads.* `deploy.build_context_idle_timeout` (60 s) and
      `deploy.build_context_upload_timeout` (30 min); per org at most
      `deploy.build_context_max_uploads` (4) in progress and
      `deploy.build_context_org_max_mb` (2048) stored; each stored piece
      pushes the expiry out by the TTL; a cancelled request deletes what it
      stored.
    - *Build only* changes nothing of the resource: no port or domain
      reconciliation; a retry after the image was pinned finishes
      idempotently. `--platform` follows `build.platforms`' rules.
  - **Council review, round 2 (2026-12-20).**
    - *Deploying uploads with secrets.* `--deploy` runs the caller's code
      with the release's runtime secrets, so when the snapshot carries a
      secret runtime variable or secret file it needs `env:read_secret`
      (`403 upload_deploy_needs_secret_read`, checked before anything is
      queued). Build only is unchanged.
    - *One daemon per upload, removed after.* The council asked for a
      persistent untrusted daemon per (org, uploader) with an idle reaper
      and a per-server cap. Chosen instead, as materially simpler with
      stronger isolation: an **ephemeral daemon per upload build**
      (`kubeify-buildkitd-<org>-u<build>`, its own state and socket;
      round 3: on the org's untrusted build network), removed with its
      state when the build ends; the agent's sweeper removes leftovers
      whose build is gone. No upload shares
      cache mounts with any other build — fork pull requests keep their
      own daemon, other uploaders theirs, and even the same uploader's
      next build starts clean (an authorized secret written to a cache
      mount never reaches a later build). Nothing persists, so no reaper,
      cap or eviction is needed: the daemons alive at once are bounded by
      the server's build concurrency. The cost is speed — a cold layer
      store and empty cache mounts per upload, plus a daemon start of a
      few seconds — offset by the read-only cache imports (the registry
      cache, or the resource's local cache directories). Agents announce
      it as `build_context_ephemeral_builder`; uploads need it (the
      untrusted daemon is no longer used for them).
    - *Older control planes.* Instances announce what they understand in
      their heartbeat (`control_plane_instances.features`, new nullable
      column; this release: `build_only_marker`). While a live instance
      lacks it (mid-upgrade, or after a rollback with a newer instance
      still up), uploads are refused (`409 upload_needs_upgrade`). An
      older release still misreads build-only rows (replicas, quota) and
      leaves queued `deploy.upload` jobs alone, holding the resource's
      slot: install.md's rollback section says to cancel uploads first.
    - *Archive memory.* Each path is remembered once with its kind
      (duplicates, links, hard-link targets), within a 64 MiB budget
      (`DEFAULT_MAX_PATH_BYTES`, path bytes plus 64 per entry;
      `context_paths_too_large`), on both sides.
    - *Upload leases.* An upload's row is leased for its whole deadline
      (upload timeout plus the idle timeout); the TTL only starts once it
      is complete. `last_activity_at` follows the bytes as they arrive (at
      most every 10 s, not per stored chunk), an expired row is never
      revived, and an upload silent past the idle timeout plus 30 s (a
      restarted control plane) stops counting for its org's admission and
      quota and is deleted by housekeeping. Every stored piece takes the
      org's lock, as admission does, so concurrent uploads cannot both
      take the org's last bytes.
    - *CLI.* Each `--secret` is parsed once; a repeated key (`src` and
      `source` included) is refused, so the file read is always the file
      left out of the context. An empty `platforms` list is `too_few`.
    - *Migrations.* This PR's own migrations were edited in place during
      review (never released). A database that ran an intermediate
      revision of this branch must be recreated.
  - **Council review, round 3 (2026-12-20).**
    - *Network.* An upload's daemon and workspace run on the org's
      untrusted build bridge — the one `prepare_networks` creates and the
      host firewall classifies before the command runs (mesh, metadata and
      registry rules as for fork builds) — not a bridge of their own, which
      was created later without a firewall refresh and drew on Docker's
      small address pool. Concurrent upload builds of one org (and its
      fork builds) therefore share that firewalled bridge, never BuildKit
      state. Preparing the network now fails the build closed (no build on
      an unclassified bridge). The sweeper removes per-upload networks of
      earlier revisions by label and logs what it cannot remove.
    - *Ownership.* Whether an upload build is live is decided by the
      agent's own record of the build commands it runs now (taken before
      anything of the build is created), never by containers existing: a
      stopped workspace proves nothing. At agent start and every sweep
      (5 minutes) the upload workspaces, their volumes, daemons and the
      daemons' volumes no running command owns are removed; failures are
      logged and retried. A retried command takes the record before it
      reuses anything, so the sweep never races it.
    - *Compose.* A repository-backed compose build reads the commit an
      earlier attempt pinned before resolving its file, and pins the commit
      it read before building or dispatching anything.
    - *Index tags.* A fan-out also records each component's index tag
      (`<tag>`) as pending before dispatch.
    - *Features.* `control_plane_instances.features_at` is written with
      `features` in the heartbeat's upsert; features count only while it
      equals `heartbeat_at`, so an older release heartbeating under the
      same instance ID (a downgrade on the same data directory) no longer
      inherits them. Liveness uses the instances' own cutoff (60 s).
    - *Stale uploads.* Activity updates, stored pieces and completion all
      refuse an upload silent past the stale cutoff, as admission ignores
      it: its allowance may already be someone else's.
  - **Council review, round 4 (2026-12-20).**
    - *Positive firewall confirmation.* A refresh reports success with
      the last applied policy when Docker cannot be enumerated, so it may
      predate a new bridge. On a host whose firewall Kubeify manages, an
      untrusted build (a fork's pull request, an uploaded context) runs
      only once the applied policy lists its exact bridge as a build
      bridge, the table is up, nothing is pending, the last apply did not
      fail and the live rules are those applied (as GitHub runners'
      bridges); otherwise it fails closed (`firewall_refresh_failed`). A
      build whose network cannot be prepared (Docker unreachable) fails
      too. Hosts where Kubeify does not manage the firewall are unchanged.
    - *Claims and the sweep.* One state per upload build is shared by a
      command's admission and the sweep: the sweep reserves a build before
      removing anything of it and holds it through every removal; a
      command finding it reserved waits, then recreates what it needs; a
      claimed build is never reserved.
    - *Scope.* The sweep can be limited to one org (the agent's own pass
      covers all); its test sweeps only its own random org. Former
      per-upload networks are removed only when labelled as Kubeify's
      build networks of an upload and named `kubeify-build-<org>-u<key>`.
  - **Round 5 (2026-12-20).** A build bridge is confirmed only when the
    applied policy lists it both as a build bridge and among the Docker
    bridges whose metadata rules apply. The Docker socket setting is read
    in one place (`docker_endpoint`: a path, `unix://<path>` or
    `tcp://<addr>`) for every connection and existence check, so a
    `unix://` setting no longer makes firewall discovery fail (which the
    confirmation would turn into refused builds). A single build logs
    `building on server <name>` before its registry is prepared again, as
    before n86.
  - **Out of scope (follow-ups):** exposing BuildKit as a buildx driver or
    endpoint; `--load` (the managed registry is mesh-only; it needs a
    control-plane export endpoint) and `--push` elsewhere; incremental
    context sync; compose resources (`--component`); a Dockerfile outside
    the context; GitHub OIDC trust and org tokens instead of personal
    tokens; approval for CLI deploys; build-only runs in parallel with a
    resource's deploys (a CLI build occupies the resource's deployment
    slot like any deploy).

- <a id="n89"></a>**2026-12-22, spec §12 (dashboard): one control language for the
  whole product, square corners, a pending bar, a save row that appears when
  needed, and plain-language copy; carries on [n74](#n74).** The owner found
  buttons and inputs in the app looked like library defaults next to the
  sign-in pages' ruled controls. (1) *Ruled controls everywhere*: the
  `data-controls="ruled"` scope is deleted and the n74 cell is the only field
  style, from the kit's tokens and stylesheets (no per-screen patches). A
  field in a form is one 1px cell with its label inside at the top and its
  value under it; the whole cell is the click target; hint and error sit under
  the cell, so cells side by side keep equal heights. Select, combobox,
  number, labels, reference, one-time code and a new `CodeEditor` share the
  same cell and the same states (hover, a 2px ink focus drawn inside the cell,
  filled, invalid, disabled, read-only); a control with no label (a filter) is
  the same frame on one line. `FieldGroup` joins cells (sign-in, host and port),
  `FieldRow` lines an action up with the cells' bottom edge. (2) *Square
  corners*: `--radius-xs/sm/md/lg` are 0; only dots, avatars and meters stay
  round. (3) *Buttons*: square, 32px, ink hover for secondary, no translate when
  pressed, disabled by its own colors instead of opacity. A new `pending` prop
  keeps the button's colors, width and focus, blocks presses and submits, and
  draws a 2px bar along the bottom edge (the deploy stage bar's motif; static
  with reduced motion); "Saving…" label swaps are gone. (4) *Save row*: a
  settings form's Save appears with a ghost Discard only once something in the
  section changed (`SaveBar`), instead of a disabled Save in every section; a
  settings row is 24px above and below with a rule between, whatever wraps it.
  (5) *Plain-language copy*: every string answers "would someone who has never
  written code understand what this does?"; the rules and the glossary (copy,
  not replica; update, not rollout; the main Kubeify server, not the control
  plane; Variables, not Environment; Apps, not Workloads; deploy stages Waiting,
  Build, Upload, Start, Healthy) are in docs/design.md under Words. The kit and
  lib strings are done; each screen's wording follows with its own phase.
  Rejected: keeping the boxed library controls inside the app and the ruled ones
  only on sign-in (two languages in one product), and a Save that stays disabled
  (it said nothing about whether anything changed).

- <a id="n90"></a>**2026-12-22, spec §12 (dashboard): labels above plain fields, one
  small corner scale, choices raised out of a trough, and toasts that only say
  what the page doesn't; supersedes [n74](#n74) and [n89](#n89) on controls.**
  The ruled cells worked for two fields on a sign-in page and failed in bulk: a
  settings page was a wall of equally loud outlined boxes, the label inside a
  cell was as quiet as its hint, empty optional fields looked like empty tables,
  every number carried − and +, and fields, buttons and segmented controls had
  the same frame. (1) *Fields*: label above in full ink, a 32px box with a 1px
  3:1 edge, the message and the hint under it, a 2px ring over the edge on focus.
  Width follows content on one grid (576, half, 160, 112); numbers size
  themselves and lose their steppers except for counts people step through;
  "Optional" beside the label; a field that means nothing yet isn't drawn.
  (2) *Corners*: 3, 4, 6, 8, 10 by role instead of 0. (3) *Kinds look different*:
  a secondary button has its own ground and a hairline shadow, a segmented
  control is a sunken trough with the choice raised (its edge at 3:1), a switch
  is a pill. (4) *Feedback is instant*: colors don't fade; only opacity and
  transforms move, 100–200ms. Pending is a spinner in the label's place at the
  same width; the 2px bar read as a drawing error on a rounded button.
  (5) *Layout*: a settings row is one column, title then fields, instead of a
  title column with the form far to its right; a group with one section has one
  title; a create form's action stays in view. Rules, tables and notices span
  the page's one column (832 on settings pages) and only fields stop at 576, so a
  page has one rule length. (6) *Toasts*: status mark, title, one detail, one
  action, Dismiss in its own reserved place; time by type and length; repeats
  collapse; they move above any bar marked `data-toast-clear`. They are only for
  what happened elsewhere, later or out of sight: a saved form says so on its
  save row (each save on its own, and in a toast with its name once the row is
  gone), what the page already shows is only announced to screen readers, a
  slow action's toast turns into its result, and a restorable delete offers Undo.
  (7) *Said once*: a problem isn't repeated in the header, a notice and a
  section; the Overview draws Needs attention only when there is something and
  lost its updates and certificates section, which repeated it. Kept: ink as the only accent, color
  as status, Geist, the sidebar and canvas, the save row, and every word of the
  plain-language copy except where a layout made it redundant ("Leave empty for
  no limit" is now the placeholder "No limit"). Rejected: a filled gray field (no
  3:1 edge without adding one back), softer field edges (they fail 3:1), and a
  floating save bar (it would cover the fields it saves on phones).

- <a id="n91"></a>**2026-12-22, spec §12 (dashboard): back to the square ruled
  controls and the two-column settings rows of [n89](#n89); supersedes
  [n90](#n90) on looks and layout, keeps its feedback rules.** Shown both, the
  owner preferred n89's look. Back: the cell with its label inside, square
  corners, hairline segmented controls, steppers on numbers, the pending bar, a
  settings row's title beside its fields, the sign-in pages' ruled style, and
  the Overview and project settings in their earlier order. Kept from n90,
  because they are behavior and not looks: a save's result on its own row
  (`startSave`), toasts only for what happened elsewhere, later or out of sight
  (now square like the rest), toasts that move above bars marked
  `data-toast-clear`, Undo after a restorable delete, `disabledReason`, and
  Enter in the type-the-name confirm. Gone with n90: `SettingsColumn`,
  `FormField`'s `optional` and `width`, `NumberField`'s `stepper`, `arrowStep`
  and `placeholder`, `Section`'s `hideTitle` and `Disclosure`'s `ruled`.

- <a id="n92"></a>**2026-12-26, spec §6 (routing): the page for unknown names
  over HTTPS.** The page of [n65](#n65) answered on 443 with Traefik's own
  self-signed certificate unless the server happened to hold one covering the
  name, so browsers showed a warning instead of the page. Now it gets a trusted
  certificate wherever the name lands.
  - **A name that was linked.** The server that stops routing it keeps the
    automatic certificate it had for it until its renewal would be due (or
    nobody asked for the name in 30 days, or the server is dedicated to another
    organization). Nothing is ordered for it and no key moves: once the
    certificate is renewed for another server or name, the new key does not go
    there. Uploaded and
    Cloudflare Origin CA certificates still leave at once.
  - **Any other name.** The agent reports the names visitors ask the page for
    (`UnlinkedHosts`; each once an hour, 200 an hour at most, none while
    disconnected). The certificates leader checks that the name's DNS points at
    the reporting server, then uses the instance's `*.base` wildcard when it
    covers the name, else orders one over HTTP-01 (`certs::unlinked`). The
    check is repeated daily and right before every order and renewal, with one
    lookup for every server that would get the key; without an answer from DNS
    nothing is ordered. Checks of one name wait for each other.
  - **Keys.** A report is only a claim: anyone can send a `Host` header, and an
    organization's administrators may control a server dedicated to it. So the
    DNS must point at that very server (or, for servers of the shared pool, at
    the ingress host name), not at any Kubeify server. Its address is the one
    instance administrators set or the control plane saw it connect from, never
    one it reports; names linked anywhere
    are refused, wildcards included; a dedicated server never gets the
    instance's wildcard this way; uploaded and other organizations'
    certificates are never used.
  - **Limits.** 20 first orders a day for the instance and 5 per domain (last
    two labels) in 7 days, retries included and counted apart from the
    certificates (`tls_unlinked_orders`); 200 such certificates on the instance;
    given up after 5 failures (renewals 15); queued after every other order; no
    orders or renewals with automatic certificates off. Let's Encrypt allows a
    domain 50 a week, which real sites need. 1000 names are remembered per
    server, 20 per domain. A failed order is only logged.
  - **Routed names come first.** An agent refuses a set above 2000 certificates
    as a whole, so the page adds at most 100 per Traefik and nothing to a set of
    1000 certificates or 4 MiB. When a name with a page certificate is linked,
    that certificate serves until the name's own exists.
  - **HTTP moves to HTTPS** (`302`, not cached; the page of n65 never did) only
    once a certificate from a public CA (not a staging or private directory) is
    installed in the edge for the name. Before that the page stays on HTTP:
    redirecting into a warning would be worse. Never for requests that came
    through Cloudflare or say they came through a proxy (`Via`, `CDN-Loop`),
    which may itself use HTTP here and would loop. A proxy that ends HTTPS,
    uses port 80 here and says nothing still loops, as with the HTTPS redirect
    of a linked domain.
  - **Upgrade.** Orders are a job kind of their own (`cert.issue_page`), which
    servers of the previous release never run. Their leader does see the
    certificates as ordinary automatic ones: while it leads during an update, or
    after a rollback, it takes them out of the sets, may delete those not issued
    yet (the limits count orders apart, so nothing is ordered beyond them), and
    may use one for a name that gets linked, which works.
  - **Not covered.** The first visit: a certificate takes some seconds, and a
    browser that stops at the warning sends no request, so a name only ever
    opened as `https://` is noticed once someone visits it over HTTP or
    continues past the warning. A server whose last domain went and that no
    longer listens on 80/443. Addresses instead of names, names whose DNS
    goes to a load balancer Kubeify does not know, names over the limits, and
    Kubernetes mode, where the cluster's Traefik answers with its own 404
    ([n65](#n65)): these keep the self-signed certificate.
  - Rejected: a certificate during the handshake (Traefik cannot ask for one),
    and copying every wildcard to every server (more hosts holding the key).
  - Council review (2026-12-27, Opus 5.6 and Astra 6.3): before it, a name
    pointing at any Kubeify server was accepted from every server, which let a
    dedicated server's administrators obtain keys for names served elsewhere.

- <a id="n93"></a>**2026-12-28, D13 "Web runtime" and spec §12 (Next.js):
  the dashboard is a TanStack Start app.** Next.js (App Router) gave way to
  TanStack Start with Router, Query, Form, Table and Virtual. What it is did
  not change ([n57](#n57)): static files in the server image, served by
  `kubeify-server` with a CSP nonce per page, no Node.js in production, no
  auth or business logic in the frontend, the same addresses. So server
  functions, server routes and middleware, which need a running server, are
  not used.
  - Routes are prerendered, ids for the placeholder `_`. Pages behind
    sign-in are prerendered as the loading placeholder; the session check
    moved from effects to the route (`beforeLoad`).
  - Query strings stay plain text. The router's default JSON format would
    have changed links people share.
  - Assets moved from `/_next/static/` to `/assets/`. `/_next/…` still
    answers the plain-text 404 released installers look for during an
    upgrade, so `kubeify install`'s probe stays where it is.
  - The pages hold no render time (`web/scripts/finish-build.mjs`), so
    images stay reproducible without a build ID; `KUBEIFY_BUILD_ID` is gone.
  - Council review (2026-12-28, Opus 5.6 and Astra 6.3): before it, an answer
    that began before a change could stay as the current one, a read that
    failed while its page was closed was never tried again, a session that
    ended during a page's first requests went unnoticed, and a server error at
    a field went away when the field lost focus. The refresh rules are now in
    `web/src/lib/query-rules.ts`, with unit tests. What was read is dropped
    when a session ends. When another person takes over a tab, the page
    reloads and the tab's drafts are deleted, so no drafts or loaded data of
    the last one reach the next (before, they stayed). An invite or a page to
    return to is kept, and so is what the browser remembers for everyone who
    uses it (organization, recent commands, panel sizes). The same person
    signing in again keeps the page.

- <a id="n94"></a>**2026-12-30, spec §6 (routing), beyond the spec: domains
  and projects behind Tailscale.** A domain is *Public* or *Tailscale only*:
  only devices on the tailnet of the server that runs the app reach it. A
  project has the same switch: every domain in it (existing, new, generated,
  preview) is Tailscale only, and nothing in it can be opened to the internet
  another way while it is on. It works with every mesh (WireGuard, Tailscale,
  none). The administrator installs Tailscale and runs `tailscale up`;
  Kubeify detects it and never asks for credentials.
  - **How traffic gets in.** `tailscale serve` on the server passes the
    tailnet address's ports 80 and 443 on as raw TCP, with a PROXY protocol
    header naming the device (Tailscale 1.92 or newer), to two entrypoints
    of the edge, `tailweb` (8452) and `tailsecure` (8453), published on
    `127.0.0.1` only. A private route's routers exist on those two and
    nowhere else, and also require a tailnet address (`100.64.0.0/10`,
    `fd7a:115c:a1e0::/48`, `agent.mesh.tailscale_prefixes`) that is not one
    of the server's own containers. No other server's edge forwards the name
    ([n60](#n60)). TLS ends at the edge as for every domain.
  - **Whom the edge believes.** The PROXY header counts only from the
    gateways of the edge's Docker networks, where connections made on the
    host itself come from. That list is static configuration, so a running
    edge keeps its own while it still fits: it is recreated only when Docker
    moves the published ports to a network that is not in it, or when an
    address in it could now belong to a container.
  - **What moves with the ports.** `tailscaled` answers the tailnet
    address's 80 and 443 before Docker sees them, so everything that
    answered there also listens on the new entrypoints: public domains,
    other servers' names, the page of unknown names, the panel, and on a host
    whose installer Traefik owns 443 the agents' names
    (`*.kubeify.internal`).
  - **Fails closed.** Private routes travel in a section of their own
    (`ServerRouting.tailscale`), only to agents that announce
    `routing_tailscale_ingress`. An older agent would ignore the section, not
    serve its routes publicly. Documents without one are unchanged, hash
    included. Without a working Tailscale the domain is unreachable, with the
    reason (`access_problem`); it never falls back to public. Nothing can be
    made Tailscale only while a main server or a recent control-plane
    instance runs another release, offline ones included, nor while the
    control plane is being replaced (`tailscale_needs_upgrade`); and it
    cannot be rolled back to a release that does not know the feature while
    anything is Tailscale only. Such a release would publish it.
  - **`tailscale serve` is shared.** Kubeify adds and removes only handlers
    that lead to its two entrypoints. Another handler on 80 or 443, or Funnel
    on them, is left alone and reported as `conflict`; a port that is free is
    still used. With Funnel on, a visitor from the internet has a public
    address and gets the page of unknown names.
  - **One access per host name.** Every path of a name has the same access;
    changing it on one changes the others the caller may manage, else it is
    refused. All paths of a private name live on one server, because nothing
    forwards it.
  - **Not possible:** Kubernetes environments, Cloudflare's proxy, the origin
    of customer domains ([n79](#n79)), a public database's domain,
    sslip.io-style names (they lead to the public address).
  - **The project switch** is refused while something in the project publishes
    a host port, uses the host network, is a public database, has customer
    domains or has domains on Kubernetes; the answer lists them. The running
    release counts too, not only the settings. While it is on, every write
    and every deploy that would open something is refused, with the compose
    file as the build read it, and older releases that still published a port.
    These writes hold the project's row (`FOR SHARE`), the switch locks it
    (`FOR UPDATE`), so neither misses the other.
  - **Certificates.** HTTP-01 cannot work. A name uses DNS-01 (its own or a
    wildcard's) or an uploaded certificate; without either no order is
    placed and the status says what is missing. Renewals of a certificate
    issued while the name was public move to DNS-01, and back when it is
    public again.
  - **DNS.** Managed Cloudflare records name the server's tailnet addresses,
    DNS only, and a private name under a wildcard base gets a record of its
    own. They do not count as revealing the server ([n77](#n77)).
  - Rejected: **an IP allowlist on 80/443.** `tailscaled` masquerades what
    Docker then forwards, so the edge sees the bridge's gateway instead of
    the device, and `100.64.0.0/10` is also ordinary carrier-grade NAT space
    on public interfaces. **Publishing the edge on the tailnet address:** the
    same masquerading, and Docker fails to start the edge while Tailscale is
    down. **`tailscale serve` in HTTPS mode:** it serves the machine's
    `*.ts.net` name only. **Tailscale inside the edge container:** another
    device per server, with a key Kubeify would have to hold. **Joining the
    tailnet for the user:** Kubeify would need their credentials.
  - **Limits.** The first private domain on a server and removing the last
    one recreate its edge once (about a second, as in [n60](#n60)). The edge
    still opens 80 and 443 publicly on a server that has private domains only;
    they answer the page of unknown names. A public certificate's name is
    published in Certificate Transparency logs, and the edge shows a private
    name's certificate to anyone who asks for the name on the public port. A
    public wildcard domain that covers a private name answers for it on the
    public ports, with the wildcard's own app. Who is on the tailnet, and
    which device may open port 443 of the server, is Tailscale's access
    control, not Kubeify's.
  - Council review (2026-12-30, two reviewers): before it, a main server that
    was off during the update, or a rollback, could bring an old release back
    that published private names. A change the edge could not apply put the
    name back on the public ports with the document it returned to, and
    nothing said so: private names are now taken out of that document, and
    `access_problem` is `not_applied` until every server that answered the
    name confirmed one without it (`server_routing.public_names`). An app
    being stopped or deleted, and a database being closed, stopped counting
    for the project switch before the server had done it. Removing a server
    could race the reconciler, which then put its `tailscale serve` handlers
    back. Certificates moved to DNS-01 stayed there when their name was
    public again and could not renew without a DNS provider. A busy 8453 kept
    private names down after it was free, and a daemon older than its
    package, or one that dropped the PROXY setting, counted as ready.
  - Council review, round 2 (2026-12-30): a main server that burned down kept
    the feature refused for ever, since it can neither update nor be removed.
    An admin can declare it gone, during an update or at any time
    (`servers.gone`, until it reports in again). Should it come back on an
    old release all the same, or a rollback be forced, a trigger on
    `server_routing` refuses its documents while anything is Tailscale only:
    a released version cannot be changed, but everything it pushes is stored
    first. The price: it changes no domain at all then. A teardown that never
    finished blocked the project switch; housekeeping now queues it again
    when the server is back. An update without a lease (`--force`) is covered
    by one the new release takes before it starts. After `network down` a
    server no longer counts as ready.
