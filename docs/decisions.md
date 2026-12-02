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
  API's mesh/firewall views report `control_endpoint_public`. After the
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
