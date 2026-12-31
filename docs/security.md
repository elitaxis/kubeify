# Security model

What Kubeify protects, from whom, how, and what risk is left. This
describes the system as built through Phase 10 (the security review of the
whole system included). Section titles name the phase that built each
part. Everything Kubeify knowingly does not prevent is collected in
[Known residual risks](#known-residual-risks) at the end. Decisions
D1–D14 and the notes `n1`–`n49` refer to [`decisions.md`](decisions.md).
Report vulnerabilities privately to the maintainers, not in public issues.

## Threat model

**Assets.** The secrets Kubeify holds (variables, registry and Git
credentials, provider secrets, certificates' keys, the internal CA, backup
keys), the workloads and data on managed servers, the servers themselves
(the agent runs as root), and the integrity of what gets deployed and
updated (images, releases, routing).

**Who Kubeify defends against.**

- **The internet**: anyone reaching the public ports (the panel and
  bootstrap port, the join endpoint, WireGuard UDP, routed app domains).
- **Members of an org** acting beyond their role, and **one org against
  another** on a shared installation: RBAC is enforced server-side in one
  policy function; orgs are isolated in data, networks, builds and
  namespaces.
- **Tenant workloads and builds**: code users deploy is untrusted toward the
  host, the mesh, the control plane and other tenants (runtime policies,
  network isolation, the host firewall, the SSRF guard for user-supplied
  URLs).
- **A compromised or copied server**: node certificates are per server,
  revocable, and renewals are bounded; a server cannot act for another.
- **The network and release sources**: mTLS everywhere inside, signed
  release manifests (minisign) verified offline, images pulled by digest.

**Trusted.** Root on the control-plane host, its Docker daemon, the
Postgres superuser and whoever holds the master key or the recovery key
fully control Kubeify. Instance admins are trusted with the server pool,
host maintenance, sign-in providers and the URLs they configure. Root on a
managed server controls that server's workloads. On servers and clusters
**dedicated** to one org, that org's admins are trusted with host-level
access to them ([Deployments](#deployments-phase-3-secrets-workloads-runtime-policies),
"Instance ceiling").

## Trust boundaries

| Boundary | Trusted side | Untrusted side | Controls |
|---|---|---|---|
| Internet → control-plane host | the host and its Docker daemon | anyone reaching the published port | only Traefik publishes a port (TLS); everything else is on Docker networks |
| Traefik → `kubeify-server` | Traefik | the HTTP request contents | input validation, body/time limits, rate limits, problem+json without internals |
| Browser → API | the dashboard origin | other web origins | same-origin deployment (no CORS); `__Host-` `HttpOnly` `SameSite=Lax` session cookie; CSRF token on every write; `Origin` check on writes and WebSocket handshakes |
| Release source → host | the minisign release key embedded in the CLI | GitHub, mirrors, the network | signature + SHA-256 verification chain (below) |
| CI → releases | the tagged commit and pinned toolchains/actions | caches and artifacts from other workflows | no caches in release jobs, actions pinned by SHA |
| New server → control plane (enrollment) | the CA root pinned by the join token | the network between them, the join endpoint's other clients | TLS passthrough to the server, root fingerprint pinning, single-use hashed tokens, CSR (key never leaves the host), rate limits, audit |
| Agent ↔ control plane | node certificates from the internal CA | the network, other agents | mTLS (TLS 1.3) both ways, identity from the URI SAN, revocation at the handshake, outbound-only agents |
| Org ↔ org | the policy function and per-org keys | other orgs' members, workloads and builds | org-scoped queries and data keys, per-environment Docker networks and per-org build daemons/networks, one namespace per environment with default-deny NetworkPolicies, dedication for host-escape rules |
| Workload → host, mesh, control plane | the host firewall and the agent | containers and pods users deploy | runtime policies, host firewall (mesh, metadata and stack networks dropped), `agent.toml` switches, PSA, egress NetworkPolicies |
| User-supplied URLs → internal networks | the SSRF guard | webhook, Git, registry (including image update checks and their token realms), backup and notification URLs | resolve-and-check against loopback, link-local/metadata, the mesh, the stack networks and the control-plane host's own addresses, no redirects, size limits |

Root on the control-plane host, the Docker daemon and the Postgres superuser
are fully trusted: anyone with them controls Kubeify.

## Network exposure (D7, D8, D9)

What the installer creates:

```text
host :8443 (--port, --bind) ──▶ traefik ── kubeify-edge (bridge, egress) ── server (outbound only)
host :443 (--join-port)  ──▶      │
                                   └── kubeify-internal (internal: no egress, 10.213.37.0/24)
                                          ├── server :8080 (API)   :8444 (enroll)   :8445 (agent control)
                                          ├── web    :3000
                                          └── postgres :5432
```

- **Published ports**: Traefik's bootstrap entrypoint (default 8443/tcp,
  HTTPS only, TLS 1.2+; `/api` goes to the server, everything else to the
  dashboard, on one origin) and, from Phase 2, the `websecure` entrypoint
  on host port 443 (`--join-port`, 0 to not publish it). Traefik's own
  API/dashboard is disabled.
- **The join endpoint (D7)**: on both entrypoints exactly two TLS server
  names are routed by TCP **passthrough** — `join.kubeify.internal` to the
  server's enrollment listener (only `Enrollment.Enroll`, only join
  tokens, rate limited, at most 20 concurrent connections per client
  address in Traefik) and, until the mesh is up, `control.kubeify.internal`
  to the agent control listener (mTLS: a client without a valid node
  certificate cannot complete the TLS handshake; the same 20-connection
  per-address cap). The join listener also accepts an *optional* node
  certificate for `Enrollment.LocateControl` (below). Traefik never terminates this TLS,
  so the agent verifies the internal CA end to end and Traefik sees no
  tokens, CSRs or commands. A PROXY protocol v2 header (accepted only from
  the internal network, `agent.proxy_protocol_from`) carries the client
  address for rate limiting and audit. Any other SNI on 443 matches no
  router.
- **The control endpoint moves to the mesh (Phase 2b)**: while the
  control-plane host's own agent is still joining the mesh, agents reach
  the control listener through the passthrough above (mTLS, revocation at
  the handshake). As soon as that agent has a mesh address, the installer
  publishes Traefik's `mesh` entrypoint **only on that address**
  (`<overlay-ip>:8445`), routes `control.kubeify.internal` only there and
  removes the public control route; the server announces the mesh endpoint
  (`MeshAllocator::control_endpoints`, in `Welcome`, with every `ApplyMesh`
  push and in renewals; agents persist them each time). A client sending
  SNI `control.kubeify.internal` to 443 or the bootstrap port then
  matches no TCP route: Traefik terminates TLS itself with the bootstrap
  (self-signed) certificate and serves only its HTTP routes (the dashboard
  on the bootstrap port, nothing on 443); it never reaches the control
  listener (verified on a real host). Until the mesh is up the public route is a
  documented **bootstrap fallback** (`decisions.md`, D7 note of
  2026-12-02): the installer warns, `kubeify status` prints "control
  endpoint public (mesh not up)" and `GET /mesh`, `/servers/{id}/mesh` and
  `/servers/{id}/firewall` report `control_endpoint_public: true`. A
  control-plane host's mesh address is advertised (and the flag cleared)
  only once its agent reports the mesh working on that address, and the
  installer removes the public route only after this host's agent is
  connected through the mesh endpoint. Re-runs never route by a
  remembered mesh address alone: they keep the mesh route only while it is
  verified live before the rollout (mesh up on that address, this host's
  agent connected through it) and confirmed after it; otherwise they start
  from the public route and switch only after the same live check, and
  restore the public route (withdrawing the mesh entrypoint) on any
  failure. The flag reports the
  route the installer last put in place and recorded (`control_route`),
  falling back to the mesh reports only when none was recorded. It does
  not lie about a mesh-only route that went dark: `control_route_healthy`
  is `false` (with `control_route_problem`) when no control-plane host's
  latest mesh report shows the mesh working or that report is older than
  five metrics intervals (at least 5 minutes). `control_route` is one
  value per instance (the control plane's database), set by `kubeify
  install` on the control-plane host; with several control-plane
  instances it is the route of the host that ran the installer last.
- **Unconfirmed firewall changes are never made permanent behind their
  revert timer**: while an apply with `--confirm-within` is pending, the
  agent's periodic refresh and mesh updates apply nothing (they only
  record the newest mesh inputs); the revert restores the previous policy
  *and* the firewall settings from before the apply (unmanaged again if it
  was not managed), so nothing re-applies the rolled-back change. The
  revert timer itself is transient (a systemd timer is gone after a
  reboot; the detached process can die), so the agent records the pending
  apply's deadline and checks it at start-up, in `kubeify-agent network
  up` (boot) and before every refresh: past the deadline (plus 30 s for
  the timer to fire) the apply is reverted; before it, a missing timer is
  re-armed for the time left (never longer than the original window).
  Each apply has its own timer unit (`kubeify-firewall-revert-<token>`),
  so a leftover timer of an earlier apply never counts as the pending
  one's. The pending state and its deadline are reported to the control
  plane (`GET /servers/{id}/firewall` → `pending`, `pending_deadline`;
  the server page shows it).
  Container starts that need new networks classified fail closed while an
  apply is pending. `kubeify-agent firewall status --json` reports
  `pending` / `pending_deadline`, and `kubeify status` warns about it.
- **The way back to the control plane**: the join endpoint is public and
  stable, so an agent whose stored control endpoints all fail (e.g. the
  control-plane host's mesh address changed while the agent was offline)
  asks it where control is: `Enrollment.LocateControl`, authenticated with
  its node certificate (current, or the last one it confirmed while a
  renewal is pending; at most every 2 minutes per agent, 60 per hour per
  server). It returns only the control endpoints. A control-plane host
  cannot be removed from the pool (`409`, `reason: control_plane_server`),
  so agents are never left without one.
- **`kubeify-internal`** is a Docker `internal` network: no route to or from
  the outside, no published ports. The web app and Postgres are only
  attached to it. Its subnet is fixed (`--internal-subnet`) and is the only
  range the server trusts for `X-Forwarded-For`, so clients cannot spoof
  their address to the rate limiter.
- **Server egress**: the server is additionally attached to `kubeify-edge`
  (a normal bridge network) so it can reach sign-in providers, Resend/SMTP,
  an external database, GitHub, ACME directories and notification
  receivers. It has no alias
  and no published port there; Traefik routes to it only through
  `kubeify-internal` (`server` alias). A connection arriving over the edge
  network comes from an untrusted address, so it cannot spoof
  `X-Forwarded-For`. User-supplied URLs go through the SSRF guard (stack
  networks, the mesh and the host's own addresses are refused);
  admin-supplied provider URLs are checked as described below.
- **`kubeify-server` refuses to bind** a public or unspecified address unless
  `server.allow_public_bind=true` (used by the installer *inside* the isolated
  container network) and then logs a security warning.
- `/metrics`, `/healthz` and `/readyz` are outside `/api` and not routed by
  Traefik.
- The host firewall is managed by the agent after the admin agrees
  ([Host firewall](#host-firewall-phase-2b)).

Exposure before and after the mesh (control-plane host, defaults):

| | Before (Phase 2a / mesh not up yet) | After (Phase 2b, mesh up) |
|---|---|---|
| 443/tcp | Traefik: `join.` + `control.` passthrough (20 connections per address each) | Traefik: `join.` + `relay.` passthrough (mTLS for relay; 20 connections per address each) |
| 8443/tcp | dashboard/API + the same passthrough | dashboard/API + `join.`/`relay.` |
| 8445/tcp | — | Traefik `mesh` entrypoint, bound to the overlay address only |
| 51820/udp | — | WireGuard (kernel), firewall: known peer addresses only |
| API :8080, gRPC :8444/:8445/:8446, Postgres | container network only | unchanged (never published) |
| Docker socket, kube API | local only | unchanged |
| inbound default | whatever the host had | dropped by `inet kubeify` (SSH, public ports, mesh allowed) |

The agent listens on no public TCP port. On its **mesh address only** it
serves the ACME HTTP-01 relay for k3s nodes (`:8448`, answering only the
challenge path for tokens the control plane listed) and, when the server
holds other servers' backups, the backup store (mTLS with node
certificates plus per-namespace tokens); the store refuses to bind every
address (`0.0.0.0`/`::`), like the managed registry. WireGuard's UDP
socket belongs to the kernel.

One more socket is not on the host at all: the "no site here" page (n65)
listens on `127.0.0.1:9181` *inside the network namespaces* of the edge
and of the installer's Traefik (the agent binds it there with `setns(2)`
from a short-lived thread), so only those Traefik processes can connect.
It answers every request with the same static `404` page (the requested
host HTML-escaped, `Cache-Control: no-store`, a CSP allowing only the
inline style, no version or instance details), reads at most 8 KiB of
request head within 5 s, serves 64 connections at once, and Traefik
rate-limits the route per client. The agent binds only into a process
whose cgroup names the container's ID.

The host names it was asked for go to the control plane, which may order
certificates for them (n92). They are untrusted, also because a dedicated
server's administrators can forge the report: a server gets a certificate it
did not have only when the name's DNS points at that server (at an address
instance administrators set or the control plane saw) and nothing is
linked to the name anywhere (wildcards included), a dedicated server never
gets the instance's wildcard this way, and orders are limited (20 a day, 5 per
domain in 7 days, retries included).

## Private mesh (Phase 2b, D7)

Spec §1: a pluggable `MeshProvider`, chosen at install (`--mesh`) and
recorded in `mesh_settings` (changing it later is refused by the CLI, the
server and the API).

**Built-in WireGuard (default).**

- *Keys*: X25519 key pairs are generated **on the node**
  (`/etc/kubeify-agent/identity/mesh-keys.json`, 0600). Only public keys
  travel (enrollment advertisement, `MeshStatus`). The control plane never
  holds a WireGuard private key.
- *Keys are unique*: WireGuard keeps one peer per public key, so a node
  advertising another node's key could take over its overlay route. An
  advertised (enrollment) or prepared (rotation) key equal to any other
  node's current or prepared key is refused under the `mesh_settings` lock
  (enrollment: `ALREADY_EXISTS`, audited `server.enroll_denied`; rotation:
  `mesh_key_rejected` event, the node's next attempt postponed by a full
  interval). The `mesh_keys` table (filled by a trigger on `servers.mesh`)
  makes duplicates impossible in the database, and peer lists leave out
  (and flag) any nodes sharing a key — on the control plane and again on
  each agent.
- *Endpoints*: peers dial a node at the address the control plane saw it
  connect from (control stream, relay, enrollment; PROXY header or TCP
  peer) when that address is public, else at an advertised endpoint.
  Advertised endpoints are kept only if they are public unicast, equal an
  address the node was seen connecting from, or lie in
  `agent.mesh.endpoint_networks` (set it for a private network where
  servers reach each other directly, e.g. a VPC). Others are dropped and
  recorded (`mesh_endpoint_rejected`), so a node cannot make its peers
  send WireGuard traffic to arbitrary internal addresses.
- *Addresses*: allocated inside the enrollment transaction from the overlay
  CIDR (default `10.213.128.0/17`, validated against the internal Docker
  network and Docker's default pools; read-only once a node has an address);
  the lowest never-used address first, retired addresses only reused when
  the range is exhausted.
- *Trust model*: WireGuard authenticates peers by key; the peer list each
  node applies comes only from the control plane over the mTLS agent
  channel (`Welcome.mesh`, `ApplyMesh`), so a node can only peer with
  enrolled, non-removed servers. Removing a server retires its address,
  pushes peer lists without it to every node (its tunnels stop at once) and
  revokes its certificate (no relay, no control channel). A compromised
  node can reach other nodes' overlay addresses — the mesh is the
  cluster-internal trust zone; services on it still authenticate (mTLS for
  the agent channel).
- *Key rotation*: scheduled by the `agents` leader (`rotation_interval_secs`,
  default 30 days; or `POST /servers/{id}/mesh/rotate`), one node at a time,
  in three pushed stages: the node generates a new key and peers accept it
  for handshakes (no allowed IPs) → the node switches, peers route its
  address to the new key → the old key is dropped everywhere and deleted.
  Tunnels re-handshake within one round trip; nothing is torn down.
- *Firewall*: the WireGuard UDP port is open only to peers' known public
  addresses (their endpoints and the addresses the control plane saw them
  connect from). If some peer has no known address (behind NAT, never
  observed), the port is open to all with a rate limit
  (200 packets/s, burst 400) — WireGuard ignores unauthenticated packets
  cheaply (cookie mechanism under load).

**Relay (NAT'd nodes, D7 "relay over 443").** Nodes that cannot exchange
UDP directly fall back to `MeshRelay.Tunnel`: a gRPC stream over TLS 1.3
with the node certificate (mTLS), reached through Traefik's passthrough on
SNI `relay.kubeify.internal` (443 / the bootstrap port). The agent points
WireGuard's endpoint for that peer at a local UDP proxy
(`127.0.0.1:<port>`, accepting datagrams only from WireGuard's own port);
the control plane forwards opaque WireGuard packets between the two
servers named by the certificates. The relay cannot decrypt or forge
traffic (WireGuard's end-to-end encryption), drops when a queue is full,
and refuses removed servers. Trade-offs: every packet crosses the
control-plane host twice over TCP (latency, bandwidth bound by that host,
TCP-over-TCP stalls under loss); relay pairs must be connected to the same
control-plane instance. Agents detect a broken direct path (no handshake
within 35 s of configuring a peer, or none for 160 s) and switch, and retry
the direct path every 15 minutes.

**Tailscale / Headscale.** The auth key (and optional Headscale URL, tags
default `tag:kubeify`) is stored encrypted by the keyring
(`mesh.tailscale_auth_key`), write-only in the API, and sent to a node
inside its assignment **once per key window**: the window opens when the
node enrolls (or an administrator re-keys it with
`POST /servers/{id}/mesh/rotate`), lasts an hour, and closes after the
first delivery; every delivery is audited (`server.mesh_auth_key_send`)
and recorded (`mesh_auth_key_sent`). The agent passes it to `tailscale up
--auth-key=file:...` through a 0600 file that is deleted right after; it
is never persisted in the agent's assignment copy, logs or command lines.
Reported tailnet addresses must lie in `agent.mesh.tailscale_prefixes`
(100.64.0.0/10 by default) and be unique among servers (also a unique
index); once a node reported an address, a different one is refused
(`mesh_address_rejected`) until an administrator re-keys it — so a node
cannot claim another node's or the control plane's tailnet address.
Tailscale handles NAT traversal and relaying (DERP); control-plane nodes'
tailnet addresses become the control endpoints.

*What a compromised node can do with the auth key*: whatever the key
allows on your tailnet — join more machines with the key's tags (as long
as the key is reusable and unexpired), and reach whatever your tailnet ACLs
let those tags reach. Use a **tagged, pre-approved** key limited to
`tag:kubeify`, with ACLs that let `tag:kubeify` reach only
`tag:kubeify`; prefer **ephemeral** keys (nodes vanish when they go
offline) and, where you join servers one at a time, **single-use** keys
replaced via `PATCH /api/v1/mesh` before each join; revoke the key in the
Tailscale/Headscale admin when a server is compromised.

## Host firewall (Phase 2b)

The agent (root, D5) manages it after the admin agreed in `kubeify
install` / `kubeify join` (`--yes` agrees, `--firewall=skip` skips). Policy:

- inbound **drop** by default, except: loopback, established/related,
  ICMP/ICMPv6, DHCP replies, **SSH** (every port from `sshd -T`,
  `sshd_config`, listening `sshd` sockets, socket-activated sshd
  (`ssh.socket`/`sshd.socket`: systemd's listeners and the units'
  `ListenStream=`) and the installer's own `SSH_CONNECTION` — never
  empty; once confirmed, these ports are stored in `agent.toml`
  (`firewall.confirmed_ssh_ports`) and no later re-apply — peer changes,
  the boot-time re-apply — drops one), the public TCP ports (Traefik
  80/443, the bootstrap and join ports), everything on the mesh interface,
  traffic from **Docker's own bridges** to the host (the bridge interfaces
  of Docker's bridge networks, enumerated through the Docker API and
  matched by exact name — not any `br-*` interface, which could be a host
  bridge carrying outside traffic; re-checked every 30 s), WireGuard from
  known peers (above);
- **Docker coexistence**: Docker-published ports are DNATed before
  `input` and normally bypass host rules. A `forward` chain at priority
  `filter - 5` (before Docker's chains; a drop in any base chain is final)
  drops DNATed connections from outside whose original destination port is
  not public. Docker's own tables are never modified.
- **Workloads never reach the mesh**: Kubeify's workload networks
  (environment and compose-stack networks — labelled
  `kubeify.managed=true` with an environment or resource ID) are told apart
  from its system networks by their labels. From their bridges, traffic to
  the mesh overlay (the WireGuard overlay CIDR, or Tailscale's
  `100.64.0.0/10` and `fd7a:115c:a1e0::/48`) is dropped in `input` (so the
  host's own mesh address and the services bound to it — the managed
  registry, the control endpoint — are out of reach) and in `forward` (with
  anything leaving through the mesh interface), before Docker's bridges
  are trusted. The rules match the connection's *original* destination
  (conntrack): services Docker publishes on the mesh address are DNATed to
  a container before `forward` sees them (found on a real host). Kubeify's labelled build networks (one per org,
  `kubeify-build-<org>`, plus `kubeify-build-system` for Git lookups; role
  `buildkit`) may reach the overlay only on the managed registry's TCP
  port (BuildKit pushes there). New workload and build networks are created
  and classified before a rollout, job, build or Git lookup starts a
  container on them. With ufw or firewalld the same drops live in an accept-by-default
  `input` chain of the `inet kubeify` table. Other bridges (`docker0`, the
  control-plane stack's network, other software's) are left as they were.
- **Backends**: nftables — one table `inet kubeify`, replaced atomically
  (`nft -f`), other tables untouched; ufw when active — `ufw allow ...
  comment 'kubeify: ...'`, only rules Kubeify added are recorded and
  removed later (pre-existing identical rules are left alone); firewalld
  when running — ports, rich rules for WireGuard peers and the mesh
  interface in the `trusted` zone via `firewall-cmd --permanent`. ufw and
  firewalld only *add allow rules*, so the policy holds only if they
  deny by default: ufw's default incoming policy must be `deny`/`reject`
  (if it is `allow`, the installer asks to set it — `firewall apply
  --ufw-default-deny`, restored on revert — and otherwise refuses), and
  firewalld's default zone must not be `trusted` or have target `ACCEPT`
  (refused). Docker-published ports bypass ufw and firewalld entirely, so
  both need `nft` for the `forward` table: without it the apply is refused
  (install nftables) instead of leaving those ports silently open. (ufw and
  firewalld are unit-tested; real-host tests are still pending.)
- **A failed apply is not "applied"**: the agent records the policy only
  after every rule went in; otherwise it keeps the previous policy as the
  reference, stores the error (`GET /servers/{id}/firewall` →
  `last_error`) and retries every 30 s.
- **Never locking the admin out**: interactive applies arm a revert timer
  first (`systemd-run` transient timer, or a detached process) that
  restores the previous state after 180 s unless confirmed — the policy
  applied before (with every SSH port of both), or the host's own rules if
  Kubeify managed none. `kubeify
  install` / `join` confirm only after the agent reconnected through the
  new rules and — interactively — the admin confirmed a *new* SSH session
  works. With `--yes` nobody answers that, so they confirm only with proof
  that the admin's SSH port stays allowed: the port of the current SSH
  session (`SSH_CONNECTION`), or — without one — `sshd -T` and sshd's
  listening sockets agreeing. Otherwise the change stays armed to revert
  and the command prints how to confirm (`kubeify-agent firewall
  confirm`). If the installer's SSH session dies, the timer reverts.
  `--firewall=skip` leaves the firewall entirely to the operator (remembered
  for later runs and updates; it removes a firewall Kubeify applied, n83).
  Declining the offer interactively is remembered the same way.
- **Persistence and drift**: `kubeify-network.service` re-applies the
  mesh and firewall at boot before Docker; the agent re-applies when the
  peer set changes, re-creates its `inet kubeify` table within 30 s when
  something outside Kubeify removed it (`nft flush ruleset`, a firewall
  service restart), and reports other drift (live rules differ from what
  it applied) in `GET /servers/{id}/firewall`.
- **Revert**: `kubeify uninstall` (and `kubeify-agent network down`)
  removes the mesh interface, leaves the tailnet if Kubeify joined it
  (`tailscale logout`; a tailnet the admin joined outside Kubeify is left
  alone) and restores the firewall exactly (nftables: delete `inet
  kubeify`; ufw/firewalld: delete the recorded rules, restore ufw's
  default incoming policy if Kubeify changed it). Decommissioning (server removed) tears down the mesh but keeps
  the firewall, so a removed host does not suddenly open up.

**Cloudflare only (n77).** When a server's `cloudflare_only` is in force
(its routing document says `firewall_only`), the edge's own web host ports
(80/443 as the running edge publishes them, `edge/web-ports.json`) accept
new connections only from Cloudflare's IPv4 and IPv6 ranges: in `input` and
for Docker-published (DNATed) connections in `forward`, with nftables
interval sets, one ufw `allow proto tcp from <range>` rule per range and
port, or firewalld rich rules. SSH, the mesh interface, Docker's bridges
and every other public port (bootstrap, join, raw ports) are untouched and
accepted first. The agent never restricts a port the installer's Traefik
publishes (on a control-plane host with the default `--join-port 443` that
is 443, which carries the join endpoint and the mesh relay: the API refuses
`on` there), an SSH port, a port that is not public, or anything when the
ranges lack either address family or contain special-use space. The ranges
come from the control plane with the document, so a new list re-plans every
firewall. Behind ufw or firewalld, a pre-existing admin rule opening 80/443
(not Kubeify's to remove) keeps the host-local path open; Docker-published
traffic is still filtered by Kubeify's `forward` chain.

## TLS

- Phase 0: the bootstrap port uses a **self-signed certificate** generated by
  the installer (ECDSA, 365 days, renewed by `kubeify install` within 30 days
  of expiry or when names change). The CLI prints its SHA-256 fingerprint;
  users compare it with the browser's warning once. HTTPS is mandatory
  because session cookies will be `Secure` (D8).
- Agent traffic (Phase 2) uses the internal Kubeify CA (below). The
  bootstrap port still uses the installer's self-signed certificate:
  moving it to the internal CA (D8) needs the CA before Traefik starts and
  is left for a later step. For the panel domain: Let's Encrypt via the
  control plane's own ACME client (D12, Phase 5); the bootstrap port can
  then be disabled.
- Public certificates for app domains and the panel domain (Phase 5):
  see [TLS certificates](#tls-certificates-phase-5).

## Node identity and the internal CA (Phase 2)

### Hierarchy

```text
Kubeify root CA          ECDSA P-256, 10 years, pathlen 1    SHA-256 pinned by every join token
└─ intermediate CA       ECDSA P-256, 1 year, pathlen 0      renewed by the agents leader 90 days ahead
   ├─ node certificates  client auth, 14 days (agent.node_cert_validity, 1 h–90 d)
   │                     URI SAN kubeify://<trust-domain>/server/<server-id>
   └─ listener certs     server auth, 30 days, one per control-plane instance (renewed 10 days ahead)
                         DNS SANs join.kubeify.internal, control.kubeify.internal (+ agent.listener_names)
                         URI SAN kubeify://<trust-domain>/control-plane/<instance-id>
```

- The CA is created on first start (under an advisory lock, so concurrent
  instances agree on one). The trust domain (`kubeify-<16 hex>`) is
  random per installation; identities from another installation never
  match.
- **Keys at rest**: root and intermediate private keys live in
  `ca_certificates`, encrypted with XChaCha20-Poly1305 under the instance
  data key (wrapped by the master key), bound to the purpose
  `ca.private_key` and the certificate ID. Listener keys exist only in
  memory. Node keys are generated on the node and never leave it
  (`/etc/kubeify-agent/identity/node.key`, 0600 in a 0700 directory).
- **Root usage**: only to sign intermediates. Day-to-day signing uses the
  intermediate, so the root key can later be exported and removed from the
  database without affecting operations.
- **Backups**: the CA (certificates and encrypted keys) is in Postgres and
  decrypts only with the master key. A Kubeify self-backup carries both:
  the database dump, and the master key sealed to the offline recovery key
  ("Kubeify self-backups and the recovery key" below). A restore brings the
  same CA back, so enrolled servers keep working.

### Trust chain

- **Enrollment**: the agent has no CA yet. The join token carries the SHA-256
  of the root; the agent accepts the TLS handshake only if the presented
  chain (leaf, intermediate, root) contains a root with exactly that
  fingerprint and verifies to it for `join.kubeify.internal`, and it checks
  that the returned CA bundle contains the pinned root before storing it.
- **Control**: the agent verifies the control endpoint against its CA bundle
  (`control.kubeify.internal`); the control plane verifies the agent's chain
  to a trusted root, client-auth EKU, the trust domain and the server ID in
  the URI SAN. Removed servers complete the handshake but every RPC
  (session, renewal, relay) answers `PERMISSION_DENIED` — over the channel
  whose server certificate the agent verified, so the agent can trust it.
- The control plane authorizes agent requests by the server ID from the
  verified certificate only (`PeerInfo`); nothing in a request can claim
  another server.

### Join tokens

- `kbj1_` + base64url(root SHA-256 ‖ 32 random bytes ‖ join address).
  Only `SHA-256("kubeify/join-token/v1\0" ‖ secret)` is stored.
- Created by instance admins (`instance:servers`), audited
  (`server.join_token_create`), shown once, single use (consumed atomically
  in the enrollment transaction), short-lived (default 15 minutes,
  1 minute–24 hours), revocable (`server.join_token_revoke`). Invalid,
  expired, revoked, replayed and unknown tokens get the same answer;
  failures are audited (`server.enroll_denied`: the first denial of an
  address in a 10-minute window, then one summary row with the count of
  the repeats, so probing cannot grow the audit log by a row per attempt)
  and rate limited (10/min per client address, burst 5;
  `agent.enroll_rate_limit.*`). These limits — like the renewal and ping
  limits below — are kept **per control-plane instance** (in memory): with
  N instances behind a load balancer a client gets up to N times the
  budget. The Traefik connection caps are per Traefik. The token is
  checked before the CSR is signed (in the same transaction), so
  unauthenticated callers cannot make the CA do work; the enrollment
  listener holds at most 64 connections at a time (handshaking or
  established) and closes each after 60 s.
- The one-line join command passes the token in the environment
  (`curl … | KUBEIFY_JOIN_TOKEN='kbj1_…' sh -s -- join --server …`), so
  it is never an argument of any process (`ps` shows no token); `kubeify
  join` hands it to the agent the same way. It still lands in the shell
  history of whoever pastes it (prefix the line with a space where
  `HISTCONTROL=ignorespace`); it is single use and expires within
  minutes. Servers that enrolled but never connected are removed after
  `agent.pending_expiry` (24 h; address released, certificate revoked,
  `pending_expired` event).

### Rotation and revocation

- Agents renew their certificate over the existing mTLS channel
  (`RenewCertificate`, audited `server.certificate_renew`) once half of its
  lifetime has passed, generating a new key each time. A renewal writes the
  new key and certificate next to the old ones and renames them into place,
  so an interrupted renewal never leaves a mismatched pair.
- **Only the current certificate opens streams.** At every control
  stream (`Session`) and relay stream (`MeshRelay.Tunnel`) the control
  plane compares the presented certificate (by fingerprint) with the
  server's current one (`servers.cert_serial`); anything else is refused
  (`FAILED_PRECONDITION`, never `PERMISSION_DENIED`, so it cannot
  decommission the real agent), recorded as a `cert_superseded` server
  event (at most every 10 minutes per server) and audited
  (`server.certificate_superseded`).
- **Possession is acknowledged, not timed.** The control plane remembers
  the newest certificate the agent proved it holds
  (`servers.cert_acked_serial`): opening a stream with it, renewing with
  it, or — after a renewal on an open stream — an explicit
  `CertificateAck` frame naming the new certificate. A renewal is allowed
  with the current certificate, or with that acknowledged one while the
  certificate that replaced it is not acknowledged yet (the agent may have
  lost the response: its next stream is answered "renewal pending", it
  renews with what it has and reconnects) — at most three times and within
  24 hours of the first unacknowledged successor; after that the renewal is
  refused, recorded as `cert_renew_refused` and audited
  (`server.certificate_renew_denied`), so a copy of the acknowledged
  certificate cannot keep minting new ones. The certificate is re-checked
  under the server's row lock when a control stream opens (and again once a
  relay stream is registered), so a renewal racing the handshake cannot let
  the replaced certificate in. Once the new certificate is
  acknowledged, the previous one is refused for everything — a copy of the
  identity taken before a renewal is dead as soon as the real agent
  reconnects or acknowledges. Refused renewals are `cert_renew_refused`
  events, audited `server.certificate_renew_denied`. Renewals are rate
  limited per server (6 per hour, burst 3; per instance).
- The agents leader records `cert_expiring` events for certificates that
  expire within `agent.cert_expiry_warning` (3 days) — renewal should have
  happened at half-life, so this means the agent is down or cut off.
- **Revocation is by server**: removing a server (`DELETE /servers/{id}`,
  type its name) marks it `removed`, marks its certificates revoked,
  `NOTIFY`s every instance (and each re-reads the set every minute) and
  sends the connected agent `Decommission`. From then on every RPC with any
  of its certificates fails with `PERMISSION_DENIED`; the agent deletes its
  identity, tears down its mesh and stops (exit 78). A superseded
  certificate opens no new stream and cannot renew; a stream it opened
  before it was superseded lives until it ends (every stream is re-checked
  when it is re-opened), and each server has at most one relay stream (a
  new one closes the previous one).
- **The agent only acts on authenticated signals.** A `certificate_revoked`
  TLS alert during the handshake is unauthenticated (anyone on the path can
  send one before the handshake completes), so the agent never deletes its
  identity on it: it enters `suspended` (shown by `kubeify-agent status`
  and `self-check`), retries every ~15 minutes with jitter, and reports the
  alert as an `agent_warning` server event once it reaches the control
  plane again.

### The agent on the host (D5)

- Runs as root under systemd (`deploy/agent/kubeify-agent.service`) with
  the hardening that its duties allow (`NoNewPrivileges`, `PrivateTmp`,
  `ProtectHome=read-only`, `ProtectClock`, `ProtectKernelModules`,
  `ProtectKernelLogs`, `ProtectHostname`, `RestrictSUIDSGID`,
  `RestrictRealtime`, `LockPersonality`, `RestrictAddressFamilies`,
  `UMask=0077`); the unit file documents what is left out and why.
- Talks to Docker only through the local socket. Listens only on its mesh
  address (ACME relay, backup store; see "Host firewall").
- **Defence in depth (`agent.toml`)**: `allow_host_shell = false` refuses
  host shells and `allow_privileged_workloads = false` refuses privileged
  containers, host path mounts and host networking, whatever the control
  plane sends (`refused_by_agent`). Both default to `true` (single-tenant
  installs keep today's behaviour; org policy still blocks these by
  default). **Set both to `false` on servers shared by orgs that must not
  get root on the host**, then restart the agent; a re-join keeps them.
  Kubernetes workloads are admitted by the cluster (Pod Security), not by
  the agent.
- Commands are a closed, typed set; unknown kinds are answered
  `UNSUPPORTED`. Every command has a deadline (at most an hour) unless its
  kind is explicitly long-running, and it is only claimed by the
  control-plane instance holding the agent's current stream, so no command
  can stay `running` forever on a dead stream.

## Release signing and verification (D6)

```text
install.sh ──minisign (key inline in the script)──▶ SHA256SUMS ──SHA-256──▶ kubeify CLI binary
                                                    (+ cosign keyless, if cosign installed)
kubeify CLI ──minisign (embedded public key)──▶ manifest.json ──SHA-256──▶ binaries
                                                           └──digest──▶ images (pulled by digest only)
```

1. `install.sh` downloads the CLI with curl over **HTTPS only** (redirects
   included, `--proto-redir`; there is no wget fallback, so no redirect
   handling of its own to get wrong; `KUBEIFY_ALLOW_INSECURE_HTTP=1` opts
   into plain HTTP for a trusted
   mirror) and checks it against `SHA256SUMS`. `SHA256SUMS` carries a
   minisign signature by the release key (`SHA256SUMS.minisig`, trusted
   comment `kubeify-release-sums version=<v>`), checked against the public
   key written into the script — with `minisign` when installed, otherwise
   with OpenSSL 3 alone (Ed25519 over the BLAKE2b-512 hash, minisign's
   default "ED" form; the global signature over the trusted comment too;
   the legacy unhashed form is refused). A mirror (`KUBEIFY_DOWNLOAD_URL`)
   therefore cannot change what is installed. For an explicit
   `--version`, the signed version must match. When neither tool is there
   (or the release predates 1.2 and has no signature), the default GitHub
   source falls back to HTTPS + `SHA256SUMS` with a warning, and a mirror
   is refused unless cosign is installed. With `cosign` installed the
   binary's keyless signature is also verified against the release
   workflow identity.
2. The CLI verifies `manifest.json` with **minisign** against the public key
   embedded at build time (`deploy/release/minisign.pub`), including the
   signed trusted comment (version and channel). This works offline and does
   not trust the transport or mirror.
3. The manifest pins binaries by SHA-256 and container images **by digest**.
   Kubeify never runs an image by tag; a registry mirror (`--registry`)
   cannot substitute content.
4. Images, SBOMs and provenance are signed with cosign keyless (GitHub OIDC)
   and carry SLSA provenance; see [`release.md`](release.md) for verifying.
5. Development builds embed no key: they require `--dev-trust-key` and refuse
   the official release location (normalized URL comparison), so a dev binary
   can never "verify" a real release with someone else's key.
6. Installs never downgrade: after a failed upgrade the newest version ever
   started is the floor (its migrations may have run).

The minisign secret key is held only as a GitHub Actions secret, used in
release jobs that restore no caches. Release jobs never move the "latest"
release or channel image tags backwards (backports).

## Authorization (Phase 1)

One policy function, `kubeify_core::authz::authorize(actor, permission,
target)`, decides every org-level check; `authorize_instance` decides
instance-level ones. Both are pure (no I/O), deny by default, and are
covered by table-driven tests over every permission × built-in role ×
scope relationship (`crates/core/src/authz/tests.rs`).

- **Hierarchy and inheritance**: `Organization > Project > Environment >
  Resource`. A role is granted at org, project or environment scope and
  applies there and below; grants never widen upward or sideways. A user
  holds at most one role per scope; effective permissions are the union of
  all grants containing the target.
- **Instance admins** (D4) hold every `instance:*` permission. That level is
  separate from org roles: being an instance admin grants nothing inside an
  org, and no org role grants instance permissions. The first owner gets
  both. Accordingly `GET /orgs` lists only the orgs the caller is a member
  of, instance admin or not; the instance directory is
  `GET /instance/orgs` (`instance:orgs`: names, slugs, the default flag,
  nothing inside the orgs).
- **API tokens** act as their user restricted to the token's scopes
  (intersection) and never more than the user holds. Creating one is also
  refused (`422 permission_not_held`) for org permissions the user holds in
  no grant at all (the same no-escalation rule as role assignment).
- **Owner-only**: `org:delete` and `owner:manage` (granting, changing or
  revoking Owner). Custom roles cannot contain them. An org always keeps at
  least one active org-scope owner (checked under a row lock on the org,
  counting the *active* owners that remain after the change, so a disabled
  owner's grant can be removed while another active owner exists).
- **No escalation**: granting a role (adding a member, changing a role,
  inviting) needs `member:manage` at the scope **and** every permission of
  the role at that scope; changing or removing someone's role also needs
  every permission of their current role. Defining or editing a custom role
  needs `role:manage` and every permission it grants (old and new).
- **Hiding**: callers with no role in an org get `404` for the org and
  everything in it; members without a permission get `403` naming it.
- **Visibility is not permission**: `authz::visible(actor, target)` says
  whether a caller may know an object exists and navigate through it — a
  grant including `project:read` applies to it *or lies inside it*. An
  environment-scoped member therefore sees the org, the project containing
  their environment (listed and openable, showing only their environments)
  and their environment, and nothing else (`404`). Visibility never
  authorizes an action or reveals more than existence and name; every
  action still goes through `authorize`.
- **Invites and leaving**: revoking an invite needs the same rights as
  granting its role (`member:manage` plus every permission of the role;
  Owner invites need `owner:manage`). Leaving an org needs a browser
  session (not an API token).
- **Secrets masking**: without `env:read_secret` (Viewer, Deployer) secret
  values are masked; every reveal is audited (`audit::record_secret_read`).
- **Destructive actions** (delete org/project/environment) require typing
  the slug (`{"confirm": "<slug>"}`); projects and environments are soft
  deleted and restorable for the recovery window (default 7 days).

### Permissions

| Permission | Owner | Admin | Maintainer | Deployer | Viewer |
|---|:-:|:-:|:-:|:-:|:-:|
| `org:read`, `member:read`, `server:read`, `project:read`, `resource:read`, `env:read`, `log:read`, `backup:read` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `deploy:create`, `deploy:rollback`, `deploy:cancel` | ✓ | ✓ | ✓ | ✓ | |
| `project:update`, `environment:create/update/delete`, `resource:create/update/delete/operate`, `env:read_secret`, `env:write`, `deploy:approve`, `domain:manage`, `terminal:open`, `volume:read`, `backup:create` | ✓ | ✓ | ✓ | | |
| `org:manage`, `member:manage`, `role:manage`, `audit:read`, `notification:manage`, `settings:manage`, `provider:manage`, `server:manage`, `host_shell:open`, `project:create`, `project:delete`, `volume:write`, `backup:restore`, `backup:manage` | ✓ | ✓ | | | |
| `deploy:override_freeze`, `deploy:emergency_rollback` (Phase 4) | ✓ | ✓ | | | |
| `org:delete`, `owner:manage` | ✓ | | | | |

`GET /api/v1/permissions` returns the catalogue with a description and
scope level for each permission. Instance permissions: `instance:settings`,
`instance:auth_providers`, `instance:mail`, `instance:update`,
`instance:servers`, `instance:orgs`, `instance:users`, `instance:audit`,
`instance:keys`. Setting an environment's `protected` flag needs
`settings:manage` (so a Maintainer cannot unprotect production).

## AI chat

Chat is opt-in through personal model settings. Each provider key is
encrypted with the instance data key and bound to the account, provider
and base URL. The API returns only whether a key exists. The control
plane forwards no browser cookies or Kubeify tokens to the provider.
It pins connections to checked addresses, disables proxies and redirects,
caps the response size and replaces the key with `[redacted]` (and drops
NUL characters) in replies, reasoning text and stored tool calls. An operator can approve
[one private base URL](install.md#choosing-an-ai-provider). Every chat
route needs a signed-in browser session: API tokens are refused
(`session_required`) and writes need the CSRF header, like every other
session write.

Messages, validated action proposals, the model's reasoning text (when the
provider returns it, at most 16 KiB) and a trace of each reply's tool calls
are stored in Postgres as shared organization records. Keep secrets out of
messages. When you send a message, the provider you currently selected gets
that text and up to six prior turns (text only, not traces or reasoning),
including when you change providers. A model requesting live data gets
read-only projections ([n80](decisions.md#n80)): projects and environments
(without resource counts); resources (source image or repository without
credentials, builder, placement, replicas and each container's state,
health, restarts, CPU and memory, ports, health check, current release);
recent deployments with their failure reasons; the last 200 lines (14 KiB,
newest kept) of a resource's container logs or a deployment's log; domains
with their certificate state and, for one resource, where DNS points;
backup schedules and runs; the "needs attention" items; and, with server
pool access, servers with metrics, pending updates and the resources placed
on them.

Log lines are masked as on the Logs page. Every secret of the release
(runtime and build variables, secret files and Compose services' variables)
of 4 bytes or more is `[redacted]` when a line is written, and so is each
line of 4 bytes or more of a multi-line secret such as a secret file, since
output is stored a line at a time. Overlapping secrets are masked as one
span. The secrets come from the release's current sealed snapshot, so a
snapshot that a Compose build seals again with interpolated service secrets
is never masked with the earlier set. The chat masks the lines again with
the same set before they go out, and leaves out lines it cannot mask: lines
without a release (none of Kubeify's containers lack one), lines of a
release whose snapshot cannot be read, and lines of more releases than one
call loads. A text search the model asks for runs on the masked lines, over
at most 5,000 recent lines, never on the stored text, so it cannot probe
for a secret's contents.

Each tool calls the dashboard's own API handler
with the caller's live grants, so it sees exactly what the person could
open in the dashboard, and keeps an allow-list of fields: never variable
values, file contents, commands, labels (resource, placement and server),
probe query strings, request headers, registry user names or passwords,
keys or tokens. Tool arguments are untrusted: unknown fields, bad IDs and
objects in other orgs are refused, and a trace stores a tool's name only
when it is a known tool (`unknown_tool` otherwise).

One reply makes at most 8 model calls (the last may not call tools) and runs
at most 8 tool calls per model call (up to 8 more are answered as skipped,
and further calls are dropped from the assistant message sent back).
The model gets at most 16 KiB per tool result and 96 KiB per reply. The
stored trace keeps at most 32 calls, 2 KiB of arguments and 16 KiB of result
each, 64 KiB per reply. A reply has 170 s in total (the route's timeout is
180 s). A thread takes 100 messages and stops accepting new ones at about
1.5 MB. Each user has one reply in progress at a time and at most 30 sends
in a burst, then 10 a minute (per control-plane instance). The audit log
records settings changes and message sends without transcripts or keys.

The server reloads the session and roles after each provider call, before
each tool call and before tool results go back to the provider. Only the
author can continue a thread. Other readers need `member:read` at org
scope. Access to thread titles and messages, including their stored tool
calls, also depends on current access to everything the tools read for the
thread: `resource:read` on each resource, `log:read` for logs (and the
resource's visibility),
`backup:read` for backups, `org:read` for certificates and backups, project
and environment visibility, and server pool read. This applies to the
author too. A scope that needs more than resources and the pool is
sealed for 1.4.4 servers (during a rolling update or after a rollback):
they refuse the thread to everyone rather than show what they cannot
check ([n80](decisions.md#n80)). Models cannot execute changes. The dashboard asks the author to
review a proposal and uses the normal resource endpoint with its permission
checks, audit and deploy controls.

Assistant replies are rendered as Markdown without raw HTML: HTML in a
reply shows as text, links are limited to `http`, `https` and `mailto` and
open with `rel="noopener noreferrer nofollow"`, and images are shown as
links, never loaded, so a reply cannot fetch a URL that carries data out.
An HTML or SVG block's Preview renders in an `<iframe sandbox>` without any
allowance (no scripts, same origin, forms, popups or top navigation) from
`srcdoc` with a `default-src 'none'` policy first, and the iframe inherits
the dashboard's own policy as well. A sandboxed frame may still navigate
itself, so before the preview is built its markup is parsed in an inert
document and loses link, form and ping targets (links lose even
`#fragments`, which in `srcdoc` resolve against the dashboard's address;
SVG `xlink:href` included), refreshes, `<base>`, nested frames, SVG
animation elements (which could set a link) and templates (declarative
shadow roots), so no link in it leads to another page. Markup that cannot
be cleaned up, or whose cleaned form changes when it is parsed again, is
shown as code instead.

## Audit log (Phase 1)

- **What**: every successful mutation through the API, every secret
  reveal, exports of the log itself, first-owner setup, invite acceptance,
  and system actions (purges). Each entry records the actor (user, API
  token or system, plus an email snapshot), client IP (through trusted
  proxies only), user agent, request ID, action, target (type, ID, label,
  org/project/environment), a field-level before/after diff and metadata.
- **Redaction**: diffs and metadata are redacted before storage: any key
  naming a secret (`password`, `token`, `secret`, `api_key`,
  `private_key`, `credential`, ...; IDs such as `token_id` excepted) and
  every `SecretString` become `"[redacted]"`. Changing a secret shows up
  as metadata (`"rekeyed": true`), never as a value.
- **Hard to forget**: handlers write through `audit::Mutation`, which can
  only commit together with an audit entry, in the same transaction; a
  middleware flags any successful mutation that recorded nothing.
- **Append-only**: a trigger rejects `UPDATE`, `DELETE` and `TRUNCATE` on
  `audit_log`; the only delete path is `kubeify_audit_purge(cutoff, n)`
  (retention), which sets a transaction-local flag the trigger checks. This
  protects against bugs and accidental writes by the application; the
  database owner role can still bypass it, as with any in-database control.
- **Retention**: `instance_settings.audit_retention_days` (default 365,
  `0` = forever), enforced by the maintenance leader.
- **Access**: `audit:read` (org log), `instance:audit` (instance log).
  Listing is filterable (actor, action or `prefix.*`, target, project, time
  range) with keyset pagination; export streams NDJSON or CSV (CSV cells
  that a spreadsheet would evaluate as formulas are prefixed with `'`).

## Secrets encryption (Phase 1)

```text
master key (file, env, or Vault/OpenBao Transit-wrapped)  ──wraps──▶  data keys (data_keys table)
                                                   ├─ instance key: mail provider secret, OAuth client secrets, TOTP secrets, queued mail
                                                   └─ one per org:  (Phase 3+) env vars, registry credentials, ...
data key ──XChaCha20-Poly1305──▶ ciphertext = 0x01 ‖ data-key id ‖ 24-byte nonce ‖ ciphertext+tag
```

- **Cipher**: XChaCha20-Poly1305 (RustCrypto), 256-bit keys, random
  192-bit nonces.
- **Binding**: associated data = ciphertext header + owner (instance or org
  ID) + purpose (e.g. `mail.provider_secret`) + optional object ID. Moving
  a ciphertext to another org, field or row, or flipping any bit, makes
  decryption fail. Data keys are wrapped under associated data naming the
  key ID and owner.
- **Master key**: 32 random bytes, base64, from `secrets.master_key_file`
  (preferred) or `secrets.master_key`, or wrapped by an external KMS
  (below); never stored in the database in plaintext. Its ID (`mk-` + 16
  hex of a domain-separated SHA-256) is stored with each wrapped data key.
- **External KMS** (`secrets.master_key_provider = vault_transit`,
  `crates/server/src/kms/`, decision [n44](decisions.md#n44)): the master
  key is wrapped by a HashiCorp Vault / OpenBao **Transit** key instead of
  living in a file. Key hierarchy:

  ```text
  Transit key in Vault/OpenBao (never leaves Vault; versions rotate there)
    └─wraps─▶ master key        master_key_wraps row: vault:vN:… + master key ID,
                │                unwrapped in memory by each instance at start-up
                └─wraps─▶ data keys (data_keys table, unchanged)
                            └─encrypt─▶ secrets
  self-backup: master key sealed to the offline recovery key (unchanged)
  ```

  - **Start-up**: every control-plane instance reads the wrapping from the
    database, calls `transit/decrypt/<key>` once and keeps the 32-byte key
    in memory (`SecretBytes`, zeroed on drop). It checks that the result
    has the recorded master key ID and that every data key unwraps with it.
    **Fails closed**: Vault unreachable (after the configured retries),
    `401`/`403`, a sealed Vault, another Transit key name, a different key
    returned, or a database that holds data keys but no wrapping (not
    migrated) all stop the server with an error naming the cause. There is
    no fallback to a file, an environment variable or a new key.
  - **First start** on an empty database: the first instance (under an
    advisory lock) generates the key from the OS CSPRNG, wraps it, checks
    that Vault decrypts it back, and stores the wrapping with an audit
    entry (`instance.master_key_create`); concurrent instances wait and
    unwrap the same key.
  - **Why wrap the master key, not each data key**: Vault is contacted once
    per start instead of per data key; data keys, ciphertexts, master key
    IDs and self-backups stay exactly as with a file key, so moving between
    `file` and `vault_transit` never re-encrypts a secret; and a Vault
    outage does not affect running instances. The cost: the master key is
    in each instance's memory (as with a file key). A provider that must
    keep every unwrap inside the KMS would implement `MasterKeyProvider`
    directly.
  - **Credentials**: a token (inline, or a file re-read on every use) or
    AppRole (role ID + secret-ID file, logged in for every operation). The
    installer stores them in `/etc/kubeify/secrets/server/vault-*` (0400,
    the server's uid). Tokens travel in a sensitive header and never appear
    in errors, logs, `check-config` output or audit metadata; errors carry
    the operation, the HTTP status and Vault's own error strings. The
    address must be `https://`: the token and the unwrapped master key
    cross that connection. A plain `http://` address is refused unless
    `secrets.vault_transit.allow_insecure_http = true` (installer:
    `--vault-allow-insecure-http`), a development-only opt-in for a local
    OpenBao dev server that logs a warning at every start. TLS uses
    the system roots plus an optional CA bundle (`ca_file`); redirects are
    not followed. Optional `X-Vault-Namespace`.
  - **Least privilege**: the policy needs only `update` on
    `<mount>/encrypt/<key>`, `<mount>/decrypt/<key>` and
    `<mount>/rewrap/<key>`. The Transit key need not (and should not) be
    exportable.
  - **Operations** (`kubeify-server admin master-key …`, each in one
    transaction with its audit entry, actor `system`): `migrate --to kms`
    (`instance.master_key_migrate`: checks every data key, wraps, checks
    the round trip, stores), `migrate --to file` (returns the key for a
    key file; the wrapping stays until `forget-kms`,
    `instance.master_key_forget_kms`, which refuses while the provider is
    `vault_transit` or when the configured key is a different one),
    `rewrap` (`instance.master_key_rewrap`: Transit `rewrap` to the key's
    latest version, checked, compare-and-swap on the stored ciphertext),
    `status`.
  - **Disaster recovery** is unchanged: self-backups seal the master key to
    the offline recovery key, so a restore needs the recovery key, not
    Vault, and comes back with a key file (switch to Vault again after
    the restore). Vault access alone does not decrypt a self-backup; the
    recovery key alone does, as before.
- **Start-up check**: every data key must unwrap with the current or a
  listed previous master key, otherwise the server refuses to start (a
  wrong key never silently creates new keys).
- **Rotation**: `POST /api/v1/instance/keys/rotate` (`instance:keys`) adds a
  new data-key version for the instance and every org; new data uses it,
  old versions keep decrypting. Master-key rotation: set the new key as
  `secrets.master_key_file` and the old one in
  `secrets.previous_master_key_files`, restart (all data keys are
  re-wrapped), then remove the old key.
- **Crypto-shredding**: deleting an org deletes its data keys and evicts
  them from every instance's in-memory cache. Agent commands carry an
  org's resolved secrets sealed with the *instance* key, which an org's
  deletion does not shred, so they are handled separately: a command
  keeps its payload only while it is `pending` or `running` (a trigger
  empties it as the row reaches any terminal state; results and logs are
  kept for `agent.metrics_retention`, without the payload), and deleting
  an org cancels its pending commands and empties its running ones
  (`org_id` recorded per secret-carrying command). Nothing re-sends a
  finished command: retries queue a new one. The deleting transaction
  sends `NOTIFY kubeify_keys, '<org id>'`; every control-plane instance
  `LISTEN`s and drops that org's unwrapped keys when it commits. Data-key
  rotation does the same for each rotated owner. An instance whose
  listener connection drops clears its whole cache and clears it again
  when it reconnects (notifications sent meanwhile are lost), so a missed
  eviction costs only a reload from the database. Key rotation creates the
  new versions and its audit entry in one transaction.
- Decrypted values are `SecretString`/`SecretBytes`: zeroed on drop,
  `Debug` and `Serialize` print `[redacted]`.
- **Without a master key** the server runs, but storing secrets (mail
  provider, sign-in providers, TOTP enrollment) answers `503` explaining
  the missing setting.
- **Installer** (`kubeify install`, `crates/cli/src/commands/install.rs`;
  with `--master-key-provider vault-transit` there is no key file, see
  External KMS above): generate the key once with 32
  bytes from the OS CSPRNG, write it base64-encoded to
  `/etc/kubeify/secrets/master-key` (mode `0400`, owned by the server
  container's user 65532), mount it read-only and set
  `KUBEIFY_SECRETS_MASTER_KEY_FILE`; never regenerate it on repair or
  upgrade. Kubeify self-backups carry it sealed to the offline recovery
  key only, never next to the database dump in a form the backup's other
  keys open (below). `kubeify_server::secrets::generate_master_key()`
  produces the file body.

## Kubeify self-backups and the recovery key (Phase 7)

A self-backup is what rebuilds this control plane on a new machine
(`kubeify restore`, `docs/install.md`). It is written through the shared
backup artifact layer (`docs/architecture.md`, "Backup destination and
artifact contract").

**What is in it**

| Part | How it is stored |
|---|---|
| `pg_dump -Fc` of the control-plane database: users, orgs, roles, projects, resources, deployments, audit log, the internal CA (keys encrypted under the instance data key), certificates (keys encrypted), every encrypted secret (variables, registry/Git credentials, OAuth secrets, mail secrets, DNS provider credentials, kubeconfigs), and the keyring's **wrapped** data keys | artifact `postgres`: zstd, then XChaCha20-Poly1305 frames under the backup's content key (CEK); SHA-256 of the stored object and of the plaintext in the manifest |
| The secrets **master key** (32 bytes) | `recovery_sealed["master-key"]`: sealed to the **recovery key only** (X25519 + HKDF-SHA256 + XChaCha20-Poly1305, label `self-backup/master-key/<backup id>`). The CEK does **not** open it |
| The host's install settings (prefix, ports, mode, mesh CIDR/port, panel domain, mirror, database kind, the control-plane host's server ID) | `recovery_sealed["install-settings"]`, same as above. No secrets |
| Kubeify version, schema version (newest migration), installation ID, master key ID (`mk-…`), recovery key ID (`rk-…`), database kind, Postgres major, source host name | manifest labels: **plaintext** (so `kubeify restore --list` can show and check them without the key), covered by the manifest MAC |

Not in it: `/etc/kubeify` files (the bootstrap certificate, Traefik files,
the database password and the setup-token hash are recreated by the
installer), the agent identities (they live on each node), workload data
(databases and volumes have their own backups), images in the managed
registry, container logs older than the dump.

**Keys**

- Every backup gets a fresh random **CEK**. Its MAC key and per-artifact
  keys are derived from it (HKDF-SHA256). The manifest lists the CEK
  wrapped twice:
  - `instance`: under the instance data key of the keyring (purpose
    `backup.cek`, bound to the backup ID). A running Kubeify opens its own
    backups with it (restore tests, listing contents).
  - `recovery`: sealed to the **recovery public key**. Disaster recovery
    opens the backup with the recovery private key alone — no database, no
    keyring, no master key needed.
- **Recovery key**: an X25519 key pair. `kubeify backup recovery-key
  export` generates it on the control-plane host, registers the public
  half (`kubeify-rk1-…`, stored in `self_backup_settings`; the control
  plane generates the manifest signing key with it) and shows or writes
  the private half with the manifest verify key (`KUBEIFY-RECOVERY-2-…`)
  **once**; the prompt of `kubeify restore` does not echo it. Kubeify never
  stores the private key (not in the database, not in a file it keeps, not
  in logs: it is printed with the "secret" output channel that bypasses the
  log). Self-backups refuse to run without a recovery key. Workload backups
  also get a `recovery` wrap when one is set.
- **Why not the master key itself**: exporting the master key would make
  the long-lived root of every secret leave the machine routinely; the
  recovery key is a separate, offline credential, can be rotated without
  re-encrypting anything Kubeify stores, and the master key travels inside
  the backup only sealed to it.
- **Rotation**: `--rotate` registers a new recovery key; earlier backups
  stay sealed to the old one (`recovery_key_id` per backup) — keep the old
  key until those backups have expired. A changed master key (master-key
  rotation) is captured by the next backup.
- **Storage advice**: keep the recovery key offline and separate from the
  backups (password manager, printed copy in a safe; two places). Anyone
  with the key and a backup can decrypt every secret in it; losing the key
  makes the backups unrestorable.

**Authenticity**: the MAC alone proves nothing about who wrote a
self-backup — ECIES has no sender authentication and the MAC is keyed by
the CEK, so anyone who knows the recovery *public* key (it is shown to
instance admins) and can write to a destination could build one that opens
and verifies. Self-backup manifests are therefore **signed** (Ed25519, over
the MAC'd manifest) with a manifest signing key generated whenever a
recovery key is set: the control plane keeps it encrypted with the instance
data key (purpose `self_backup.manifest_signing_key`, bound to the recovery
key ID) and hands it to the control-plane agent only inside the sealed
backup command. Its verify half (`kubeify-sv1-…`) is part of the exported
recovery key text (`KUBEIFY-RECOVERY-2-…` = X25519 private key ‖ verify
key) — or, for a key set from the dashboard, a second line of the key file
— so `kubeify restore` checks the signature with a key that came from the
operator, never from the destination, before it uses anything in the
backup. Unsigned (older pre-release) backups and v1 key texts are refused
with an explanation.

**Integrity**: the manifest's MAC (HMAC-SHA256 under a key derived from
the CEK) covers the labels, artifact list, checksums, key wraps and sealed
payloads; `kubeify restore` checks the signature, then the MAC after
unwrapping the CEK, then every stored object's SHA-256, before anything on
the machine changes (`--force` removes an existing installation only after
all of that, the plan confirmation and the typed host name); the
decrypting reader fails on any tampered, truncated, reordered or spliced
frame and on a plaintext checksum mismatch. A backup from a newer Kubeify or
schema than the restoring binary is refused.

**On the way**: the database dump is taken by the control-plane host's
agent (`pg_dump` inside the stack's Postgres container — only a container
labelled as Kubeify's own Postgres is accepted — or, for an external
database, in a throwaway container with the password in the exec
environment, never in an argument: the userinfo password and a
`?password=` query parameter become `PGPASSWORD`, a `?sslpassword=` (client
key passphrase, which libpq reads from no environment variable) goes into
a private service file the helper's shell writes from its environment and
deletes afterwards; `kubeify restore` into an external database does the
same). The agent command is sealed (it carries
the CEK). The master key never reaches the agent: the server seals it to
the recovery key in-process and hands the agent only the sealed bytes. On
restore the decrypted dump streams from the destination into `pg_restore`'s
stdin; no plaintext copy is written to disk.

**Access**: settings, run, list and delete need `instance:settings`;
setting the recovery key needs `instance:keys`; the host commands need
root. Every change and every outcome is audited (`self_backup.*`,
`server.replace` for the host takeover after a restore).

## Mail (Phase 1)

- Providers: SMTP (`lettre`; implicit TLS or mandatory STARTTLS with
  certificate verification; plaintext only to localhost/private addresses)
  and Resend (HTTPS, no redirects). Configured by instance admins; the SMTP
  password / Resend API key is encrypted with the instance data key and
  never returned by the API.
- Messages are queued in the caller's transaction (`mail.send` job) with
  the rendered message encrypted in the job payload; retried with backoff.
- Templates escape every interpolated value; subjects cannot carry line
  breaks (no header injection).

## Authentication (Phase 1)

Authentication ends in one hand-off (`docs/architecture.md`): the
middleware `kubeify_server::auth::session::layer` inserts exactly one
`Identity` into the request; `actor::Caller` loads grants and the policy
decides. Everything below produces that identity.

### First-admin setup

- The installer generates a 256-bit setup token (`kubeify_setup_` + 52
  base32 characters), prints it once and writes only `hex(SHA-256(token))`
  (64 characters, no newline) to `/etc/kubeify/secrets/server/setup-token-hash`
  (root-owned directory, file `0400` owned by uid 65532), mounted read-only
  at `/run/secrets/kubeify/setup-token-hash`
  (`KUBEIFY_SETUP_TOKEN_HASH_FILE` / `setup.token_hash_file`). The server
  re-reads the file on each setup request, so issuing a new token
  (`kubeify install --new-setup-token`) needs no restart.
- `GET /api/v1/setup` says whether setup is `available`, `completed` or
  `no_token`. `POST /api/v1/setup` compares the token in constant time,
  then, in one transaction under an advisory lock, creates the user
  (argon2id password), makes them instance admin and Owner of the new
  default org, audits it and signs them in.
- **Permanently disabled once it completed**: setup records
  `instance_settings.setup_completed_at` in the same transaction, and the
  check (under the lock) also refuses while any org or Owner membership
  exists, so neither the token file nor deleting orgs can re-open setup.
  Org deletions are serialized by an instance-wide advisory lock, so the
  last org can never be deleted. The **default org** (where group mappings
  apply) is never deleted on its own: `409 default_org` unless the same
  request names its successor (`new_default_org_id`, needs
  `instance:orgs`); instance admins can also switch it with
  `PUT /instance/default-org`. Wrong tokens count towards the network
  lockout and are audited (`auth.sign_in_failed`, method `setup_token`).

### Passwords

- **argon2id** v1.3, 19 MiB / 2 passes / 1 lane by default
  (`auth.argon2_*`), 128-bit random salt, PHC string in `user_passwords`.
  Optional instance-wide **pepper** (`auth.password_pepper_file`, base64 of
  32 bytes) is argon2's secret input: a database dump alone cannot be
  attacked offline. Losing or changing the pepper invalidates every
  password (recover with `admin reset`). Hashing runs on the blocking pool
  behind a semaphore (4 at a time); hashes with weaker parameters are
  upgraded on the next sign-in.
- **Policy** (NIST SP 800-63B style): 12–256 characters; not on an
  embedded list of common passwords; not a common word only padded with
  digits/symbols or repeated (`password!!2024`, `adminadmin`); not one
  repeated character; must not contain the email address or its local
  part. No composition rules. Codes: `password_too_short`,
  `password_too_long`, `password_too_common`, `password_contains_email`.
- Changing the password needs the current one (or a TOTP code / a sign-in
  within 10 minutes when no password is set), signs out every other
  session and rotates the current one. It leaves API tokens alone (the
  user proved they know the password); "sign out everywhere" can revoke
  them too.
- **Reset**: `POST /auth/password/forgot` always answers `202`; when the
  account exists a single-use link (`/reset-password#token=kbr_...`, 1 hour,
  SHA-256 at rest, earlier links invalidated) is mailed. The request only
  checks the send limits and queues an `auth.account_mail` job — the same
  work for every address — and the job looks the account up, issues the
  token and queues the mail (so the response time does not tell whether
  the account exists); resend-verification works the same way. Using it sets the
  password, signs out everywhere, **revokes every live API token** (whoever
  had the account before recovery may have minted them; audited as
  `tokens_revoked`) and clears the account lockout (not the second-factor
  counter); it does not sign in (the second factor still applies).
- **Email verification**: single-use `kbv_` links (24 hours). Accounts
  created by self sign-up (no invite) cannot sign in until verified when
  mail is configured; `email_domain` registration requires mail.
- **Registration policy**: the mode (`disabled`, the default, shown as
  "Invite only"; `email_domain`; `open`; the older `invite_only` still reads
  as `disabled`) governs sign-up *without* an invite. A valid,
  pending invite always allows creating an account for the invited
  address, in every mode (spec §2 treats public registration and invite
  links separately); the invite is bound to that email and single use.
  Sign-up without an invite **always** proves the address first, so it
  needs mail in every mode, `open` included (`412 mail_not_configured`):
  an unverified account could squat someone's address and be handed that
  person's roles later (Phase 10 review; refusing was chosen over an
  instance-admin approval queue as the simpler reliable option).
- **Joining an org needs consent**: adding an *existing* user
  (`POST /orgs/{org}/members`) creates an invite, never a membership. The
  person accepts it under Account → Invitations (`POST
  /me/invites/{id}/accept`, a browser session, and only with a **verified**
  email) or with the emailed link; they may decline. The answer is the
  same whether or not an account exists for the address. Acceptance
  re-checks that the inviter may still grant the role at that scope
  (`412 inviter_lacks_rights`), and removing or downgrading a member
  revokes their pending invites they could no longer grant
  (`invite.revoke`, `reason: inviter_rights_changed`).

### Sessions, cookies and CSRF

- Server-side `sessions` rows; the browser holds an opaque 256-bit token
  (`kbs_...`), stored as SHA-256. Idle expiry `auth.session_idle_timeout`
  (3 days, sliding, written at most once a minute) and absolute expiry
  `auth.session_lifetime` (30 days). A new session on every sign-in.
- Cookies: `__Host-kubeify_session` (`HttpOnly; Secure; SameSite=Lax;
  Path=/`) and `__Host-kubeify_csrf` (same, but readable by JavaScript).
  The `__Host-` prefix forbids `Domain` and requires `Secure` and `Path=/`,
  so sibling subdomains cannot set or overwrite them. Cookies are per host,
  not per port: the bootstrap URL (`https://<ip>:8443`) and the panel
  domain hold separate sessions. `auth.insecure_cookies=true` (plain-HTTP
  development only) drops `Secure` and the prefix.
- **CSRF**: every unsafe request (`POST/PUT/PATCH/DELETE`) authenticated by
  the cookie must send `X-CSRF-Token` equal to the CSRF cookie
  (`base64url(SHA-256("kubeify/csrf/v1\0" ‖ session token))`, compared in
  constant time); otherwise `403` with `reason: csrf`. The token is bound
  to the session and changes when it rotates. In addition, any unsafe
  request whose `Origin` is present and not the dashboard's is refused
  (`reason: cross_origin`), which also covers unauthenticated endpoints
  (login CSRF). The dashboard's origin is `server.public_base_url`'s
  (scheme, host and port), or the request's own `Host` for an `https`
  origin (the bootstrap address); the `Host` header has no scheme, so an
  `http` origin passes that fallback only with `auth.insecure_cookies`
  (plain-HTTP development); `SameSite=Lax` keeps the cookie off cross-site
  subrequests. Bearer-token requests need no CSRF token (not ambient).
- **Rotation**: the session token is replaced (new cookies in the
  response) after a password change, TOTP enable/disable, passkey
  add/remove and linking a sign-in provider; other sessions are revoked on
  password change and reset.
  Role and instance-admin changes need no rotation: grants are loaded on
  every request (and re-read by open streams, below).
- **Session management**: `GET /me/sessions` (device, IP, sign-in methods,
  last seen), `DELETE /me/sessions/{id}` (remote revoke),
  `POST /me/sessions/revoke-all` (sign out everywhere, optionally keeping
  the current one, and with `revoke_tokens: true` also revoking every live
  API token; the dashboard offers that checked; the count is returned and
  audited as `tokens_revoked`), `POST /auth/logout`. Disabled users' sessions and
  tokens stop working immediately.
- **Open streams re-check their caller.** A WebSocket is authorized at
  its handshake; terminals, host shells, live log tails and deployment
  event streams then re-check the caller every
  `server.stream_recheck_interval` (30 s by default, at most 60 s) with one
  query: the browser session or API token the handshake used must still be
  live (not revoked, not expired, not idle-expired), the user active and
  not deleted, and the stream's permission (`terminal:open`, host-shell
  access, `log:read`, `resource:read`) must still hold on its target with
  the user's current grants. Otherwise the stream closes with WebSocket
  code 1008 and the reason (`signed out: …` or `access revoked: …`;
  terminals also send a `closed` message and record it as the session's
  close reason and in `terminal.close`). A deployment event stream that
  loses only `log:read` stays open without log lines. The check reads the
  database, so a revocation on any control-plane instance reaches streams
  held by every other one within an interval. Three failed checks in a row
  (database errors) also close the stream.
- **Return paths after sign-in** (`return_to`) are same-origin paths only:
  the server refuses anything else; the dashboard refuses values with a
  control character or a backslash (browsers drop tab and newline from
  URLs, so `/%09/evil.example` would become `//evil.example`), resolves the
  rest against its own origin, keeps it only when the origin is unchanged
  and the path does not start with `//`, and navigates to the normalised
  path.
- **Mandatory 2FA** (`require_two_factor`, instance setting): a session of
  a user without TOTP or a passkey may only reach sign-in, session and
  enrollment routes (`403`, `reason: two_factor_setup_required`); that
  user's API tokens are refused outright with the same reason until they
  enroll; and the last factor cannot be removed.

### Second factors

- **TOTP** (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step): 160-bit secret,
  envelope-encrypted (purpose `auth.totp_secret`, bound to the user ID).
  The accepted time step is stored and only later steps are accepted, so a
  code cannot be replayed (not even within its window). Enrollment is
  confirmed with a code. **Starting enrollment needs re-authentication**
  (current password, or a sign-in within the last 10 minutes), so a stolen
  session cannot add a factor of its own; enabling mails a "new sign-in
  method added" notice. Disabling needs re-authentication and mails a
  notice.
- **Recovery codes**: 10 single-use codes of 80 bits
  (`xxxx-xxxx-xxxx-xxxx`), shown once, stored as domain-separated SHA-256;
  regenerating replaces them.
- **Second-factor step**: after a first factor the user gets an
  `mfa_token` (10 minutes, single use, 5 wrong codes end it). Wrong codes
  count towards the account lockout **and** a per-user second-factor
  counter; neither is reset by a correct password (only an issued session
  clears them), so alternating "correct password, wrong code" locks the
  account and raises the brute-force alert instead of allowing unlimited
  guesses. Provider (OAuth/OIDC) sign-ins of users with 2FA go through the
  same step.
- **Passkeys** (`webauthn-rs`): RP ID = `auth.webauthn_rp_id` or the host of
  `server.public_base_url` (D8); origins = that URL plus
  `auth.webauthn_origins`, any port, plus the active panel domain's origin
  when its host is the RP ID or below it (followed at run time). The RP ID
  never follows the panel domain (registered passkeys are bound to it).
  The installer sets `server.public_base_url` (`--public-url`, default the
  bootstrap URL, remembered across upgrades and restores) and refuses a
  run that would move it to another host name, which would change the RP
  ID, unless `--allow-passkey-domain-change` is given
  ([n81](decisions.md#n81)); a port change keeps passkeys.
  WebAuthn needs a domain: on a bare-IP bootstrap URL passkeys report
  `passkeys_unavailable` until `auth.webauthn_rp_id` (or a domain-name
  `server.public_base_url`) is configured. User verification is required, so a passkey is
  multi-factor: passkey-only sign-in with discoverable credentials needs no
  further step. Registering a passkey needs re-authentication (as for
  TOTP) and mails a "new sign-in method added" notice. Multiple passkeys
  per user with names and last-use times;
  sign counters are updated; ceremony state never leaves the server. The
  last sign-in method of an account cannot be removed.

### Sign-in providers (OAuth 2.0 / OIDC)

- Kinds: `github` (and GitHub Enterprise via `base_url`), `discord`
  (OAuth 2.0 + REST), `google`, `gitlab` (incl. self-managed),
  `microsoft` (one Entra tenant), `oidc` (any issuer by discovery). Instance
  admins configure them (`instance:auth_providers`); the client secret is
  envelope-encrypted (purpose `auth.provider_client_secret`, bound to the
  provider ID), write-only, and its changes are audited as `rekeyed`.
- Every flow: authorization code + **PKCE S256**, random `state` (stored
  hashed, single use, 10 minutes), OIDC **nonce**, and a browser-binding
  cookie (`__Host-kubeify_oauth`, 10 minutes) checked on the callback, so a
  callback URL replayed in another browser fails. The redirect URI (on
  the panel domain once one is set) is stored with the flow, so the token
  exchange repeats the one the authorization request sent even if the
  panel domain changed in between. A provider `error` /
  `error_description` (once the flow state checks out) is logged at
  `warn` with the provider slug (control and bidi characters removed,
  length capped) and never reflected into the page: the dashboard only
  says the provider refused or cancelled the sign-in. ID tokens are
  verified by `openidconnect` (JWKS signature, issuer, audience, expiry, nonce;
  RS/PS/ES/EdDSA algorithms). Provider URLs must be `https` (`http` only to
  loopback); the provider HTTP client follows no redirects and reads at
  most 1 MiB. Discovery is done by hand so that the endpoints a discovery
  document names (authorization, token, userinfo, JWKS) are checked with
  the same rules **and** must use the issuer's scheme before any of them
  is contacted.
- **Claim mapping** (OIDC): `email`, `email_verified`, `name`, `groups`
  claim names are configurable; claims come from the verified ID token,
  completed (never overridden) by the userinfo endpoint when its `sub`
  matches. `assume_email_verified` is for identity providers you control:
  such a provider may create **new** accounts, but never links to an
  existing account automatically (linking then needs that account's own
  session, `mode: link`).
- **Group → role mapping** (OIDC): on every provider sign-in the most
  privileged matching built-in role is applied as an org-scope membership
  in the default org, marked as provider-managed. **Admin is the most a
  mapping can grant**: `owner` is refused in the provider settings (and
  ignored if stored by an older release); ownership is only granted by an
  owner inside Kubeify. A membership assigned by
  hand is never touched (a manual role change takes a managed membership
  over); a managed one follows the groups and is removed when none match;
  the last owner is never removed. The groups of each sign-in are stored
  on the identity, and managed memberships are **reconciled at once**,
  in the same transaction and audited (`member.sync_remove` /
  `member.sync_role_change` with a `reason`), when the provider is
  disabled or deleted (all removed), when its group rules change (removed,
  or downgraded to what the stored groups still justify; never upgraded:
  that waits for the next sign-in; clearing every rule turns the mapping
  off and removes them all), when another org becomes the default (those
  in the old default org are removed), and when the user unlinks their
  identity at that provider (that user's are removed, reason
  `identity_unlinked`). Other provider changes (name, client, issuer)
  reconcile nothing. Groups recorded before they were tracked are
  **unknown** (`groups_synced_at` is null): a change to a rule set that
  stays non-empty never removes or downgrades such a membership (the next
  sign-in re-evaluates it), while clearing every rule, disabling or
  deleting the provider, or unlinking still removes it; the database also
  cascades a provider's deletion to its managed memberships. In every
  case the last owner of an org is kept. Sign-in re-reads the provider
  under a share lock in the transaction that issues the session: a
  provider disabled or deleted while the user is at it issues no session
  or link (`provider_unavailable`), a rule removed meanwhile is never
  applied, and a concurrent change waits for it and reconciles its result
  (lock order: provider, identity, orgs by ID, memberships). Default-org
  changes (`PUT /instance/default-org`, deleting the default org with a
  successor) are serialized by a transaction-scoped advisory lock taken
  after the providers and before any org row. There is no
  periodic sync: a user removed from a group at the identity provider
  keeps the role until their next sign-in or one of these changes.
- **Linking** (one user, many identities; one identity per provider per
  user): a known identity signs in its user; `mode: link` from a signed-in
  session links to that user. Starting a link adds a sign-in method, so it
  needs re-authentication like TOTP and passkeys (current password or
  code, or a sign-in within 10 minutes); the flow is bound to that session
  and only it can complete it, which rotates the session token, audits
  `auth.identity_link` and mails a "new sign-in method" notice (also sent
  when a verified email links an identity automatically); otherwise the provider must say the email is
  verified, and it links to an existing account only if that account's own
  email is verified too and the provider does not merely assume verified
  emails (else `account_exists`). Unverified emails never link and never
  create accounts. New accounts follow the registration policy (an invite
  passed to the flow counts). Unlinking the last way to sign in is
  refused. A provider sign-in clears the lockout of the account that
  actually signed in (after any second factor), never of the address the
  provider claims.
- **Remaining trust boundary**: instance admins configure providers, so an
  instance admin (or whoever controls a configured identity provider) can
  still create accounts and, through group mappings, grant up to Admin in
  the default org to identities it vouches for. It cannot take over
  existing accounts or grant Owner. Treat `instance:auth_providers` as
  highly privileged and only configure identity providers you trust as
  much as an org Admin.

### API tokens

- `kbt_` + 256 random bits, stored as SHA-256 with a non-secret display
  prefix (`kbt_` + 8 characters); shown once. Required expiry (1–365 days),
  last use time and IP recorded, revocable. `Authorization: Bearer` →
  `Identity::ApiToken` with the token's org permissions and (instance
  admins only) instance permissions; effective rights are the intersection
  with the user's. Invalid, expired or revoked → `401`
  (`reason: invalid_token`).
- Tokens cannot manage credentials, sessions or tokens (all account routes
  except `GET /me` need a browser session: `reason: session_required`).
  Creating one needs re-authentication (current password or TOTP code, or
  a sign-in within the last 10 minutes; a token outlives the session), may
  only carry org permissions the user holds somewhere
  (`GET /me/permissions` reports them as `held_anywhere`) and mails the
  user.
- Account recovery revokes them: a password reset and `admin reset` revoke
  every live token of the user; "sign out everywhere" can.
- **Limited to one resource** (n79, `resource_id`): the token grants
  nothing on any other target — `permissions_at` is empty and the target
  invisible (`404`) everywhere else, no instance permissions at all — and
  may only carry resource-level permissions the user holds on that
  resource (checked at creation and, as for every token, intersected with
  the user's grants at each request). It is what an app embeds to manage
  its customers' domains (`custom_hostname:manage`): leaked, it can add or
  remove that app's customer domains (within the caps) and nothing else.

### Connected apps: OAuth for the MCP endpoint

Kubeify is the OAuth 2.1 authorization server of its own MCP endpoint
(`POST /api/mcp`), so an MCP client gets access through a consent page
instead of a copied API token. Code: `auth::oauth_server`.

- **A grant is an API token.** Approving creates an `api_tokens` row with
  the permissions the user chose (1–365 days) whose secret nobody receives;
  everything above applies to it: the same re-authentication, no
  permission the user does not hold, the same mail, notification and audit
  event, intersection with the user's grants at each request, listed and
  revoked under `/me/tokens` (as `connected_app`), ended by a password
  reset, `admin reset` and "sign out everywhere" with tokens. What the app
  asks for (`scope`) only preselects permissions on the page, and never
  those that show secrets or cover the whole instance: anyone can write a
  link that asks for them. Permissions inside projects bring
  `project:read` (and `resource:read`) with them, ticked and named as
  added, because projects do not exist for a token without it.
- **The MCP endpoint takes bearer tokens only**: an API token (`kbt_...`)
  or an OAuth access token (`kba_...`), never the session cookie (it has
  no CSRF protection). Access tokens work nowhere else: the REST API
  answers them with `401` (`reason: invalid_token`), and each carries the
  MCP URL it was issued for, which must still be one of this instance's
  (`server.public_base_url` or the panel domain). Mandatory 2FA applies as
  for API tokens (`403`). Endpoints that need a browser session stay out
  of reach.
- **Codes and tokens** are 256 random bits, stored as SHA-256. The
  authorization code (`kbo_...`) lives 2 minutes and works once; an access
  token 1 hour; the refresh token (`kbf_...`) until the grant ends, and is
  replaced at every use. **Reuse ends the grant**: a code redeemed a second
  time, or a refresh token used again more than 30 seconds after its first
  use (parallel refreshes of one app are fine), means there is a copy.
  Redemption, rotation and revocation lock the grant first, so concurrent
  requests cannot both succeed, and the revocation is committed although
  the request fails (`api_token.revoke` by `system`, with the reason).
  A code presented without the right PKCE verifier changes nothing, so
  somebody who only saw a code cannot disconnect the app.
- **Clients are public**: there are no client secrets. A code is bound to
  the client ID, the exact redirect URI and a PKCE challenge (S256 only,
  mandatory; compared in constant time). Every authorization response
  carries `iss` (RFC 9207).
- **Redirect URIs** are `https`, `http` to `localhost`, `127.0.0.1` or
  `[::1]` (any port, RFC 8252), or an app's own scheme (`cursor`,
  `vscode`, `vscode-insiders`, `windsurf`, or a reverse-domain name), with
  no fragment or sign-in details, and must match a registered one exactly.
  An invalid request is answered with an error and **never a redirect**, so
  the consent page is no open redirector. Approving and denying validate
  the whole request again and trust nothing from the check.
- **Who the app is** is its own claim. A client ID is either the `https`
  URL of a metadata document (the page shows its host), or comes from open
  registration (`POST /api/oauth/register`), which stores nothing: the ID
  *is* the registered name and redirect URIs (`kbd_` + base64url, at most
  2 KiB), checked again at every use. It is not signed, because registration
  is open and grants nothing: a hand-made ID is worth the same. Names lose
  control, invisible and text-direction characters. What a user should
  look at is where the authorization goes, which the page shows.
- **Metadata documents** are fetched only for a signed-in user's request,
  over `https` on port 443, through the SSRF guard of the other
  user-supplied addresses (no private, metadata or own address, connection
  to the checked addresses only, no proxy, no redirects, 5 seconds,
  64 KiB); the reason of a failure is logged, not shown.
- The token, revocation and registration endpoints read parameters from the
  body only, refuse repeated ones, and have the sign-in routes' rate limit.
  Revoking either token (RFC 7009) disconnects the app.
- Housekeeping deletes expired access tokens and the tokens of ended
  grants, and ends grants whose code was never redeemed. Used refresh
  tokens stay (hashed) until the grant ends, to notice reuse.

Residual: any app on the user's computer can claim a `localhost` redirect
or register an app scheme, and a name proves nothing; the consent page
warns about both, and the grant can do no more than was ticked. The page
also names the site a remote app sends the access to, since a link to it can
come from anyone.

### Abuse protection

- **Rate limits**: sign-in, sign-up, setup, recovery and OAuth routes
  (sign-in providers' and connected apps') have
  an extra per-client limit (`auth.rate_limit.per_minute` 20, burst 10) on
  top of the general one.
- **Lockout with backoff** (counters in Postgres, shared by all
  instances): per account (keyed by a hash of the attempted email, so
  unknown accounts lock identically) after `auth.lockout_threshold` (5)
  failures, and per client network (IPv6 /64) after
  `auth.lockout_ip_threshold` (50); and per user for second factors (same
  threshold as accounts: TOTP, recovery code, passkey step,
  re-authentication by code). Locks start at 1 minute and double up to
  `auth.lockout_max` (1 hour); counters reset after `auth.lockout_window`
  (1 hour) without failures. Only an **issued session** clears the account
  and second-factor counters (a correct password alone does not); the
  network counter is never cleared by a success. Password, TOTP,
  recovery-code, passkey, re-authentication and setup-token failures all
  count.
- **Attempts are reserved before verification**: each attempt is counted
  as a failure up front, under a row lock on every counter it touches, and
  given back only if it succeeds; a locked counter answers `429` (`reason:
  locked`, `Retry-After`) before any password or code is checked.
  Concurrent requests therefore cannot all pass the check before the first
  failure is recorded: at most the threshold is verified per lock period.
- **Brute-force alerts**: reaching a threshold records
  `auth.brute_force_detected` and mails the account owner and the instance
  admins (admins only for existing accounts and network-wide attacks).
- **No enumeration**: sign-in failures are one generic `401`
  (`invalid_credentials`) whether the account exists, the password is wrong
  or the account is disabled; unknown accounts still cost one argon2
  verification. Forgot-password and resend-verification always answer
  `202`, and mail at most 5 times per address (per kind) and 30 times per
  client network per hour (counters in `auth_throttle`, keyed like the
  lockout, updated in the request's transaction: every request counts for
  the network, unknown addresses included, and only a mail actually
  queued counts for the address); beyond that they still answer
  `202` and send nothing, so throttling reveals nothing either. The
  per-address limit is a deliberate trade-off: anyone can use up an
  address's hourly quota (sending it at most 5 mails), delaying that
  person's own reset or verification mail by up to an hour, in exchange
  for capping mail bombing of any one inbox. Sign-up never signs in and answers the same status and body for
  new and existing addresses in every registration mode (`202`,
  `verification_required` or `sign_in`, decided only by the instance's
  settings and the invite), and takes as long: the password is hashed
  first either way, and for an existing address the writes of a new
  account (user, password hash, audit record, verification token and mail)
  are made for a throwaway address inside a savepoint that is rolled back
  (accepting an invite is not rehearsed; an invite names its address
  already). Token comparisons
  (setup, CSRF, TOTP, binding cookie) are constant time.

### Security notifications

Mailed (when a mail provider is configured): new sign-in from a device/IP
not seen in 90 days (`auth.notify_new_sign_in`), a new sign-in method
added (authenticator app, passkey or linked provider), two-factor disabled (last factor
removed), API token created, repeated failed sign-ins (password or second
factor). Messages are
queued in the same transaction as the change. Since Phase 9 the same
changes also emit `security.*` notification events, which org rules can
route to channels (the account's own email stays as above, always on).
Such events about a person reach only orgs where that person holds
`member:manage` or `audit:read`, never every org they belong to (Phase 10,
[n37](decisions.md#n37)).

### Account recovery: `kubeify admin reset`

Run on the host as root:

```sh
sudo kubeify admin list-admins [--json]
sudo kubeify admin reset --email owner@example.com \
    [--disable-2fa] [--remove-passkeys] [--keep-sessions] [--json]
```

The CLI runs `kubeify-server admin reset ... --json` (or `list-admins
--json`) inside the running `kubeify-server` container through the Docker
API (an exec as the container's user, with its environment and secrets)
and prints the reset link and its expiry to the terminal only (never to
the install log). It refuses to run without root.

It needs no credential beyond root on the host (which already controls
Kubeify) and, in one transaction audited as `system`
(`auth.admin_reset`): issues a single-use password reset link (1 hour,
printed as `{public_base_url}/reset-password#token=kbr_...` and as the bare
token), signs the user out everywhere (unless `--keep-sessions`), revokes
every live API token of the user, clears the
account lockout, re-enables a disabled account, re-enables password
sign-in if it was turned off, and optionally removes TOTP + recovery codes
and passkeys; it also clears the second-factor lockout. `--json` prints `{user_id, email, reset_url, reset_token,
expires_at, sessions_revoked, tokens_revoked, two_factor_disabled, passkeys_removed,
account_enabled, password_sign_in_enabled}`. Exit code 0 on success, 1 on
failure (unknown email, database unreachable).

### Audit events

`auth.setup_complete`, `auth.sign_in` (methods, new device),
`auth.sign_in_failed` and `auth.brute_force_detected` (actor type
`anonymous`), `auth.sign_out`, `auth.sign_up`, `auth.email_verified`,
`auth.password_change`/`password_set`, `auth.password_reset_requested`,
`auth.password_reset`, `auth.totp_enroll_start`/`totp_enable`/
`totp_disable`, `auth.recovery_codes_regenerate`,
`auth.recovery_code_used`, `auth.passkey_add`/`passkey_rename`/
`passkey_remove`, `auth.identity_link`/`identity_unlink`,
`auth.session_revoke`, `auth.sessions_revoke_all`, `api_token.create`/
`revoke`, `member.sync_add`/`sync_role_change`/`sync_remove` (group
mapping), `instance.auth_settings_update`,
`instance.auth_provider_create`/`update`/`delete`, `auth.admin_reset`
(actor `system`).

## Secrets

- Generated secrets (the database password) live in `/etc/kubeify/secrets`
  (directories root-owned, files mode `0400` owned by the consuming
  container's user) and are mounted read-only into containers. Containers get
  them **by file** (`*_FILE` / `*_file` settings), never in environment
  variables or command lines. `install.json` and the release copy are `0600`.
- The server never logs secrets: configuration `Debug` output redacts
  database URLs/passwords and credentials in URLs (`kubeify-server
  check-config` is safe to share); error responses and logs carry the request
  path without the query string; request headers and bodies are not logged.
- 5xx responses never include internal error details.
- Stored secrets are envelope-encrypted (above): variables, secret files,
  registry and Git credentials, provider and mail secrets, certificate
  keys, terminal recordings and backup keys use the same keyring; nothing
  is stored in plaintext (spec §10).

## Container hardening

Server, web and Traefik containers run with:

- user 65532 (non-root), `no-new-privileges`, **all capabilities dropped**;
- a **read-only root filesystem** with small tmpfs mounts for scratch space;
- images on distroless bases (`static` for the server, `nodejs` for the web
  app) with application files owned by root, so the runtime user cannot
  modify the code it runs.

The bundled Postgres container uses the official image's defaults (its
entrypoint starts as root to prepare the data directory, then runs as
`postgres`), with `no-new-privileges`, on the internal network only.
It is not tightened further (capabilities, read-only root).

**Database roles of the control plane.** The bundled Postgres's bootstrap
account (`POSTGRES_USER=kubeify`) is a superuser; only the installer uses
it (setting up roles, `kubeify restore`). `kubeify-server` logs in as
`kubeify_server`, a role without `SUPERUSER`, `CREATEDB`, `CREATEROLE`,
`REPLICATION` or `BYPASSRLS` that owns the `kubeify` database, its schemas
and every table, sequence, view, routine and type in it — all its
migrations need (none creates extensions, roles or uses `ALTER SYSTEM`; a
test runs every migration as such a role). Every `kubeify install`
(first install, upgrade, repair, restore) re-runs the setup inside the
Postgres container before the server starts, idempotently: create the role
if missing, re-assert its attributes, give it the database, and move any
object someone else created (an older release's migrations, a restore)
over. Its password (24 random bytes, hex) is in
`/etc/kubeify/secrets/postgres/server-role-password` (uid 70, 0400; read by
psql itself from the setup script, never an argument) and
`/etc/kubeify/secrets/server/server-role-password` (uid 65532, 0400). The
server's old copy of the superuser password
(`secrets/server/database-password`) is deleted once the upgraded server
answers. Self-backups of the bundled database keep running `pg_dump`
inside the Postgres container as the bootstrap superuser over its local
socket (no password involved); `kubeify restore` loads as the superuser and
the install that follows hands every restored object to `kubeify_server`.

**User workloads (Docker mode).** Every container Kubeify runs for a
resource — replicas, hooks, jobs — gets `no-new-privileges` (setuid and
file capabilities cannot raise privileges; entrypoints that *drop*
privileges with `gosu`/`su-exec`, like the database images', still work)
and a PID limit: `limits.pids` from the spec, else 4096 (enough for any
ordinary server, low enough to stop a fork bomb from exhausting the
host's PIDs). Only a `privileged` container (instance admins allow those
per org) is left without `no-new-privileges`: it is root on the host
anyway, and tools inside it (sudo) rely on setuid. Kubernetes mode sets
`allowPrivilegeEscalation: false` instead; pod PID limits are a node
setting there, so `limits.pids` is ignored. One-click databases get a
memory limit unless created with one (`limits.memory_mb`: 1024 MiB for
PostgreSQL, MySQL, MariaDB and MongoDB, 512 MiB for Redis/Valkey);
databases created before keep theirs (none) until their limits are
changed. Restore-test containers (a throwaway database, or the helper
that extracts a tenant's volume archive) run without network, with
`no-new-privileges`, all capabilities dropped except what the entrypoint
needs (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, and `SETUID`,
`SETGID`, `KILL` for engines that drop to their own user; no `MKNOD`,
`NET_RAW`, `SETFCAP`, `SYS_CHROOT`), and, for the volume-archive helper,
a read-only root filesystem.

No container mounts the Docker socket; all restart `unless-stopped` with
bounded JSON logs.

`kubeify-agent` is deliberately **not** a container (D5): it runs as root
under systemd because it manages firewall, WireGuard, packages and reboots.

## Robustness

- Requests: body limit, per-request timeout, per-client rate limit on all
  `/api` traffic, bounded metric label sets (method and matched route only),
  panics isolated per request (`500`) — release builds use
  `panic = "unwind"` and the server refuses to compile otherwise.
- Jobs: a panicking handler fails only its attempt; a worker that cannot
  renew its lease stops the handler before another worker may reclaim the
  job; cancellation is never undone by a retry.
- Leadership: Postgres ends a vanished leader's session within
  `3 × max(check_interval, retry_interval) + op_timeout` (default 20 s),
  releasing its locks
  (one session holds all of an instance's roles).

## Deployments (Phase 3): secrets, workloads, runtime policies

**Secrets at rest.** Secret variable values, secret file-mount contents
and registry credentials are encrypted with the org's data key
(XChaCha20-Poly1305, bound to purpose and object: `variable.value` +
variable ID, `resource.file` + resource and path, `resource.registry_auth`
+ resource). A deployment's resolved runtime environment and file contents
are sealed as one bundle (`deployment.secrets`, bound to the resource) so
redeploys and rollbacks reuse exactly what ran; the plaintext `config`
snapshot and `config_hash` never contain secret values (secret variables
are fingerprinted by the revision IDs of the definitions they resolve
from, secret files by a hash of their ciphertext). Agent commands that
carry secrets (`DockerRollout`, `DockerPullImage` with credentials) are
stored **sealed** in `agent_commands` (instance data key) and decrypted
only by the instance that sends them over the agent's mTLS stream.

**Secrets in the API.** Lists, exports and resolved views always mask
secret values (and values derived from secrets through references).
Reveals (`POST /variables/{id}/reveal`, `POST
/resources/{id}/files/reveal`, `GET …/variables/export?reveal=true`) need
`env:read_secret` and record a `secret.read` audit event before returning
anything. Variable history and audit entries never contain secret values;
when a variable becomes secret its earlier history values are scrubbed, and
so are the values stored in deployment snapshots (`GET
/deployments/{id}`, deploy requests and their diffs, which show non-secret
values to `env:read`): in every resource of every environment where the
variable resolves (an environment's, a resource's, or — for a shared group
— each environment of a resource it is attached to), the entry of that
name, and any entry whose value contains the old value (a variable that
embedded it through `${{ … }}`; matched when the old value has at least 4
characters), lose their value. Rollbacks are unaffected: they use the
encrypted runtime environment, not these display copies. (Audit entries
written while it was not secret keep the value: the audit log is
append-only.) Registry passwords are write-only. A secret
variable or secret file becomes non-secret only with a new value or new
content (`required` / `file_content_required`, 422): the stored secret is
never unsealed into a value that `env:read` or `resource:read` shows. A
plain variable or file made secret is sealed in place.

**Secrets on the server.** Environment variables are visible to whoever
can run `docker inspect` (root). For values that must not be, set
`secret_env: file`: secret variables are then delivered as
`/run/secrets/<NAME>` (mode 0400) plus `<NAME>_FILE`, and are absent from
the container's environment and `docker inspect`. In Docker mode the files
belong to the container's `user` when it is numeric (`1000` → uid 1000,
gid 0; `1000:1000`); with a user **name** (`node`, `app:app`) the agent
cannot resolve it outside the image, so the files stay `root`-owned and
only a container running as root can read them: use a numeric `user`. Secret file mounts are
always files: written under the agent's state directory
(`/var/lib/kubeify-agent/files/<container>/`, directory 0700, files with
the configured mode and owner, default 0400) and bind-mounted read-only;
`docker inspect` shows only the source path. They survive reboots (the
containers' restart policy needs them); they are removed with the
container. The agent masks secret values (environment, secret files —
whole and line by line, so a key file a hook prints is masked too —
registry password and pull token) in the hook output and the log tails of
failed replicas it reports; the control plane masks the deployment's
secret values again before it stores deployment log lines, the stored
agent command output and the failure message. Volume file contents read or
written through the API are cleared from `agent_commands` as soon as the
command ends — by the request, by a guard when the request is dropped
first, or by housekeeping after a crash.

**Shared variable groups.** `${{ shared.GROUP.NAME }}` resolves only
through a group attached to the resource being resolved; otherwise it is
`reference_group_not_attached` (a warning when written, a refused
deploy). Attaching hands the resource every variable of the group, so it
needs `env:read` on the group and, when the group holds any secret
variable, `env:read_secret` on it too (`group_forbidden`, 422); groups
already attached stay when someone edits the list. Writing a reference to
a group the author cannot read, or to a **secret** variable of a group
where the author lacks `env:read_secret`, is refused outright
(`reference_group_forbidden`, on create, update and `.env` import), so a
later attachment by someone else does not hand the author secrets they
were never allowed to see. An attached group is visible to whoever
controls the resource it is attached to (they can reference it from the
resource's own variables and read the running container's environment):
attach a group only where its readers should be. Attachments are checked
when made: a secret added to (or a variable made secret in) a group that
is already attached reaches those resources' controllers like the rest of
the group; the write's response warns how many resources the group is
attached to, so the group's writers decide what goes where it is
attached.

**Workload isolation.** Each environment gets its own Docker bridge
network; Docker isolates bridge networks from each other, so projects and
environments cannot reach each other's containers. The per-server helpers
`kubeify-edge` (Traefik; no capabilities, `no-new-privileges`, its API
bound to its own loopback) and `kubeify-probe` (busybox, read-only root
filesystem, no capabilities, nobody user, 32 MiB) are attached to every
environment network that needs them; they do not forward between networks.
The probe's HTTP check sends one fixed request (`GET <path> HTTP/1.0`,
`Host: <replica>[:<port>]`, `Connection: close`) through `nc` and reads
only the status line: it **never follows a redirect** (busybox `wget`
did, so a tenant's app could send it with a `302` to another org's
container on another network, a cross-org `GET` whose result came back in
the deployment failure), counts 2xx and 3xx as healthy, and reports only
the path, port and status code. The path is refused with spaces or control
characters (CR/LF would inject request lines) and the host must be a
plain container name, at save time and again in the agent.
Replicas never publish host ports; only the edge does, and only ports a
user explicitly published. The allocator never hands out a port the
server's agent reports as listening (another program, the bootstrap port,
the registry, the mesh), the WireGuard port, or the registry's port; a
port taken after it was allocated fails only the deploy that needs it
(`host_port_in_use`, test-bound before the edge changes) and the edge
keeps serving every other port (a failed edge recreate goes back to the
last working set). Where Kubeify manages the host firewall, those
ports are added to the policy (the `forward` chain otherwise drops
Docker-published ports).

**Runtime policies.** Every workload passes one pre-start check
(`kubeify_core::deploy::policy::check`) — early at the deploy API (`403
policy_violation`, naming the rule) and authoritatively in the deploy job
right before the agent starts anything (the deployment fails with
`policy_violation:<rule>`). The built-in policy blocks `block_privileged`,
`block_host_network`, `block_host_path_mounts` and
`block_docker_socket_mounts` (any mount of a runtime socket or a directory
containing one, after path normalization, even when host paths are
allowed); `block_root_user` and `require_pinned_digest` exist but are off.
Since Phase 4 each rule is a per-org toggle with project overrides (see
"Deploy controls (Phase 4)").

**Instance ceiling: shared and dedicated targets** (Phase 10 security
review B #1, Phase 6 council DS F9). Servers and clusters are a pool every
org deploys to. A privileged container, the host network, a host path or a
runtime socket gives root on the machine — on the control-plane host that
means the master key, every org's secrets and the mesh; on a k3s node the
cluster's admin credentials and every namespace. So the four host-escape
rules (`block_privileged`, `block_host_network`, `block_host_path_mounts`,
`block_docker_socket_mounts`; added capabilities are limited to Docker's
default set everywhere) are an **instance-level ceiling**: an org or
project policy may turn them off only for workloads whose target — the
Docker-mode server, or the environment's cluster — an instance admin
**dedicated** to that org (`PUT /servers/{id}/dedication`, `PUT
/clusters/{id}/dedication`, `instance:servers`). On a shared target they
apply whatever the org's policy says, and the deploy is refused naming the
rule and saying the target is shared (`deploy::policy::effective`; Pod
Security levels in Kubernetes mode follow the same capped policy). A
dedicated server takes only its org's resources and builds (in
Kubernetes mode also the image pinning, which receives the org's registry
credentials, and the backup runner, which receives the content key,
destination credentials and a `pods/exec` token: both pick only servers
shared or dedicated to the org, never one dedicated to another org, and the worker
checks the pinning server's dedication again before it pulls; the backup
runner is never a dedicated build server); a dedicated cluster binds only
its org's environments; dedicating is refused while
another org uses the target. Single-org installs dedicate explicitly too
(one click on the server or cluster page): automatic dedication would
silently widen when a second org appears. Dedicating the control-plane
host gives that org's admins the instance; the UI warns.

**Dedication is enforced on the physical hosts** (final council Sol #1,
n48). The servers of a k3s cluster carry the cluster's dedication, so a
cluster dedicated to an org also keeps every other org's Docker resources
and builds off its nodes; a node's dedication changes only with its
cluster's, a server dedicated to another org (or a shared one still running
another org's work) cannot join a dedicated cluster, and a dedicated
server cannot join a shared cluster. Changing or removing a dedication is
refused while the dedicated org runs or deploys workloads that use
host-level access there, or builds there. Once host-level access was
possible there (the first deploy checked against the dedication with a
host-escape rule turned off records it; a cluster's record reaches its
nodes and stays with a node that leaves), the change also needs
`acknowledge_host_access` (audited): that org may have changed the host
itself (a cron job, a modified binary, data in host paths), which
Kubeify cannot inspect. **Reprovision such a host before sharing it with
other orgs.** Every placement counts and every start is checked
([n49](decisions.md#n49)): deleted resources and environments count as
present until they are purged, restoring one onto a server or cluster
dedicated to another org is refused, and so is every deploy, start,
restart, scale and cron run there (`target_dedicated_elsewhere`, checked
at the API and again by the worker). Placements from before the
dedication held on the hosts are reported hourly by the agents leader (a
`dedication_conflict` server event, a cluster warning), and while they
remain the target counts as shared for the host-escape ceiling: its
dedicated org cannot loosen those rules there ([n50](decisions.md#n50)).
An org that owns dedicated servers or clusters is not deleted (`dedicated_targets_remain`;
a database trigger refuses it on any other path), so a host never returns
to the pool without the release checks and acknowledgement. **Paths under
`/proc`, `/sys` and `/dev` are never mounted** (`host_path_forbidden`),
whatever the policy or dedication: `/proc/1/root` is the host's whole
filesystem. The agent re-checks every host mount itself before creating
a container, after resolving symbolic links on the host
(`check_host_mounts`), and refuses those paths and links that lead to a
runtime socket.

**Images.** Deploys always run an image pinned by digest (the tag is
resolved when the deployment starts and recorded in its snapshot);
rollbacks reuse the digest. Old images are removed only outside the
rollback window and only if unused. A release is recorded as retired only
from the outcome: when the agent reports that every image only it used is
no longer on the server (removed, or already gone — images still in use
are kept and keep their release available), or when the managed
registry's garbage collection reports its tags deleted. Retired releases
stay out of the rollback window even if `keep_images` is raised later, so
Kubeify never offers a rollback whose image is gone. A cleanup whose answer
never arrives (the control plane restarted meanwhile) records nothing: the
release stays offered and a rollback to it pulls the image again (or fails
at the pull if it is gone everywhere).

## Builds (Phase 3): Git credentials, host keys, build secrets, registry

**Deploy keys.** `POST /resources/{id}/git/deploy-key` generates an
ed25519 key pair in the control plane (seed from the OS RNG, OpenSSH
format). The private key is encrypted with the org key
(`resource.git_credentials`) and never returned; only its public key and
fingerprint are, to add to the Git host (read access is enough). Rotating
replaces it (the old public key must be removed from the host; the API
says so). HTTPS tokens are stored the same way. Both reach the build server
only inside sealed agent commands and are written there into a RAM-backed
tmpfs (mode 0700) of the build container through `docker exec` stdin —
never in a command line, environment variable or image layer. git uses
them through `GIT_SSH_COMMAND -i <file>` / a credential helper that reads
the token file.

**Git URLs** are validated before use: `ssh://`, `user@host:path` or
`https://` only; no credentials in the URL; no `http://`, `git://`,
`file://` or local paths; hosts, users and paths starting with `-` are
refused (they would become `ssh` options).

**SSH host keys: trust on first use, changes refused.** The first build or
`POST /resources/{id}/git/check` for a `host:port` scans the host's keys
(`ssh-keyscan` on the build server), uses exactly those for the fetch
(`StrictHostKeyChecking=yes`) and records them per org
(`git_host_keys`). Afterwards fetches use only the recorded keys; a host
presenting a different key for a recorded type (or none of the recorded
types) fails with `git_host_key_changed`, naming both fingerprints. Two
first uses racing record the first and refuse a different second. An admin
with `provider:manage` can forget a host's keys (`POST
/orgs/{id}/git-host-keys/forget`, type the host; audited) when a key change
is expected. *Risk*: the first connection is trusted as presented; compare
the recorded fingerprints (`GET /resources/{id}/git`) with the host's
published ones.

**Build secrets.** Secret build variables are delivered as BuildKit
secrets only (`RUN --mount=type=secret,id=NAME`): they are not build
arguments, never stored in image layers or history, and every line of
build output is scrubbed of every secret value (and the deploy key, token
and registry credentials) on the agent before it leaves the build server
(`kubeify_core::deploy::build::Scrubber`; values under four characters are
not masked). Non-secret build variables become build arguments, which are
visible in the image's history by design. The integration test checks the
secret is neither in the logs nor in `docker history`/`inspect`. Railpack
builds mount every build variable as a BuildKit secret and pass Railpack's
`secrets-hash` build argument (it invalidates cached layers when a variable
changes) on the `buildctl` command line, where it also lands in the build
metadata: it is a SHA-256 over each variable's *revision fingerprint*
(random, new on every write) and literal spec build arguments, never over
a value, so it cannot be brute-forced back into a low-entropy secret.
Agents given none by an older control plane use a random one (no cache for
the layers that read variables, nothing derived from a value).

**BuildKit: one daemon per org.** Each org builds on its own daemon,
`kubeify-buildkitd-<org>`, with its own state volume: the layer cache and
`RUN --mount=type=cache` mounts never cross orgs (the integration test
writes a cache mount in one org and reads it back as empty in another;
inside one org, resources share them, as with any BuildKit). **Untrusted
builds** — pull requests from forks (the deployment's origin says so) and
anything deployed in a fork's preview environment — run on the org's
second daemon, `kubeify-buildkitd-<org>-untrusted`, with its own state
volume, socket volume and bridge (`kubeify-build-<org>-untrusted`, a build
network for the firewall), labelled `kubeify.build-trust=untrusted`: a
fork's Dockerfile cannot write a cache mount or layer that a trusted
build of the org later reuses, nor reach the trusted builds' network. The
untrusted daemon follows the same idle-stop, eviction and GC rules
(counted as its own entry). Agents of earlier releases ignore the flag and
would build untrusted code on the org's daemon, so the control plane never
sends them one: agents that isolate untrusted builds announce the
`untrusted_builds` capability, the build-server choice prefers them, and an
untrusted build placed on a server whose agent lacks it fails with
`agent_outdated` ("update that agent, or choose another build server")
before anything is sent. The daemon is
started on the org's first build, stopped after 15 minutes without one
(its state is kept), and beyond 8 orgs per build server the least recently
used org's daemon and state are removed; each daemon garbage-collects its
cache to `deploy.builder_cache_gb`. Daemons run privileged (BuildKit needs
it to create build containers); they are Kubeify's own pinned image, never
a user workload, and each is reachable only through a unix socket on the
org's own volume, mounted into that org's build containers — not a TCP
port, because RUN steps share the daemon's network namespace (the org's
own `kubeify-build-<org>` bridge) and must not be able to drive it. Each
org builds on its own bridge, so a RUN step (which has `CAP_NET_RAW`)
cannot reach or ARP-spoof another org's builds; daemons of earlier
releases move to their org's network once idle, and the shared
`kubeify-build` network is removed when nothing uses it. RUN steps can
reach the internet and the build server's public addresses like any
container, and the private mesh only on the managed registry's port (see
"Host firewall"). What orgs still share on a build server: its kernel, CPU,
memory and disk, and the privileged daemons' host access — give untrusted
tenants their own build servers (`build.server_id`, labels). Builds never
run on the app's (production) server unless the resource or the
environment allows it. A server's build settings ([n86](decisions.md#n86))
cap how many builds it runs at once and give each of its BuildKit daemons a
CPU and memory limit (Docker `NanoCpus`/`Memory`, no extra swap): they
bound how much one org's builds take from the others and from the apps of an
app server, they are not an isolation boundary (the daemons stay
privileged).

**Multi-arch index push** (n86). A build for several native groups pushes
each group's image (`<tag>-<platform>`) and then sends `PushImageIndex`,
sealed like `BuildImage` (it carries the same registry credentials: the
managed registry's push token, scoped to the build's repositories, or the
org's external username/password) and recorded for the org's purge. The
agent reads each per-platform manifest by digest (refusing a body whose
SHA-256 does not match), takes the platform from it or its config blob, and
puts one index under the tag; sources must be pinned by digest in the same
repository as the index (nothing is copied between repositories). Toward
external registries it applies the builds' SSRF guard to the registry, to
the token realm a `WWW-Authenticate: Bearer` challenge names (HTTPS only)
and to a blob redirect (followed by hand, without credentials); requests
never follow redirects on their own. Credentials go only to the registry
(Basic after a `Basic` challenge) or the guarded realm. Emulation
(`facts.build_emulation`, read from `/proc/sys/fs/binfmt_misc`) is only a
placement hint: Kubeify never installs QEMU.

**Build context.** The build context and the Dockerfile are resolved inside
the build container (`realpath`, following every symbolic link the
repository commits) and must stay under the checkout (`/workspace`); only
the resolved paths reach BuildKit. A repository that commits
`ctx -> /cache` or `ctx -> /run/kubeify` (or a Dockerfile linked there) is
refused with `build_context_outside`. Build caches are one volume per
resource (`kubeify-build-cache-<resource>`, a directory per branch inside),
and a build container mounts only its own resource's; the deploy key,
token, registry credentials and BuildKit secrets live in a tmpfs
(`/run/kubeify`) that no context path can reach.

**Git servers and registries on internal addresses.** Git hosts and the
registries builds push to are resolved on the build server right before
use; loopback, link-local (cloud metadata, `169.254.0.0/16`,
`fe80::/10`, AWS `fd00:ec2::/32`, Google Cloud `fd20:ce::/48`; IPv4-mapped
`::ffff:a.b.c.d`, IPv4-compatible `::a.b.c.d` and NAT64 `64:ff9b::a.b.c.d`
forms are checked as the IPv4 address they carry), fixed cloud platform
addresses outside those ranges (Azure's WireServer `168.63.129.16`,
Alibaba Cloud's metadata `100.100.100.200`) and non-unicast addresses
are always refused, and so are the private mesh (overlay, tailnet
ranges), the control plane's Docker networks (internal and edge,
`agent.mesh.avoid_cidrs`), the control-plane host's own addresses (as
its agent reports them: public, LAN and every Docker bridge gateway) and
the build server's own addresses, unless an instance admin lists the host
in `deploy.allowed_internal_hosts` (`host_not_allowed`; a `host:port`
entry allows that port only). Ordinary LAN and private Git servers outside those
networks keep working. IP literals are refused when the resource or org
registry is saved. Git errors shown to users are one short line, never the
remote's own output (`remote: ...`), and scrubbed. Git never follows HTTP
redirects (`http.followRedirects=false`): an allowed host cannot send the
fetch to an address that was never checked. A name the agent cannot
resolve (DNS error, timeout, no address) is refused, not handed to the
tool unchecked: the build or check stops with the retryable
`git_unreachable` / `registry_unreachable` ([n47](decisions.md#n47)), so a
split-horizon name only the Docker daemon can resolve fails too.
*Residual*: a name can
resolve differently between the check and git's own lookup (DNS
rebinding); the agent's check narrows probing, it does not pin addresses.
Image pulls (`docker pull` by the Engine) are not resolved by the agent;
registry IP literals in the never-allowed ranges are refused when saved —
the image of an image source and every service image of an inline compose
file — and, for a compose file read from a repository, when the deploy
pins its images, before any pull (the managed registry is allowed); IPv6
literals in brackets (`[::1]:5000/x`) are split bracket-aware and checked
like any other. A resource's registry credentials are sent only to the
registry they name — for a compose stack's pulls and rollouts, for a
single image too (an image moved to another registry pulls anonymously),
and for scheduled (cron) runs, which get their pull credentials the same
way as a deploy (managed-registry token for the resource's own
repositories, the org's external registry, or the resource's own
credentials for their registry only).

**Registry.** The managed registry is published only on its server's mesh
address (D7; never on a public address — `ss -lntp` on the host shows the
overlay IP, and the firewall's mesh rules cover it). TLS uses a
certificate from the internal CA. Authentication is by short-lived ES256
JWTs signed with a dedicated key (encrypted with the instance key) whose
self-signed certificate is the registry's only token trust root — node
certificates and the internal CA cannot mint tokens. Push tokens cover only
the repositories of one build (valid for the build timeout + 30 min); pull
tokens cover one repository for an hour, and only one of the resource's
own repositories (`<org>/<resource>[-<service>]`): an image reference
pointing at another resource's repository — another org's, or another
project's in the same org — is refused when the resource is saved, when a
deploy is requested and when the deploy job asks for pull credentials
(`registry_repository_not_owned`, 422). Tokens travel only in sealed
commands and are scrubbed from output. External registry passwords are
encrypted with the org key. Images are deployed by digest; garbage
collection deletes only images no current, in-flight or kept release runs.

**Shared build cache** ([n87](decisions.md#n87)). On the managed registry
a resource's BuildKit cache lives in repositories of its own,
`<org>/<resource>[-<service>]/cache`: a build's push token gains pull and
push on exactly those (same lifetime as the build's token), and no
resource can pull them as images (`owns_registry_repository` accepts only
`<org>/<resource>[-<service>]`), so another resource, project or org can
neither read nor write them. The agent refuses cache refs on any registry
other than the one the build pushes to, so credentials go nowhere else.
**Poisoning across trust levels:** a cache is keyed by branch, and a
cached layer is reused by any build whose steps match — so untrusted code
must never write a cache that trusted builds read (n5). Untrusted builds (a
fork's pull request, or anything in a fork's preview environment) never
use the registry cache: no cache scope is minted for them, they build on
the org's untrusted daemon with a local cache under a key of their own
(`branch_key(ref, untrusted)`), and they import no default-branch cache, so
they read no trusted build's intermediate layers either. Trusted branches
of one resource do share: a branch imports the default branch's cache
(that is the point), and anyone who can push a branch can already deploy
it. Step names in build insights come from the scrubbed build output and
are scrubbed again and capped; cache warnings are scrubbed too. On an
external registry (opt-in, `cache_backend: registry`) cache tags sit next
to the images with the org's own credentials; Kubeify does not delete them.

### Build contexts uploaded from the CLI ([n88](decisions.md#n88))

`kubeify build` adds a trust boundary: archives from users' laptops and CI
runners reach the control plane, Postgres and a build server.

- **Who.** Both routes need `deploy:create` on the resource (resource-scoped
  tokens included: a token scoped to one resource can neither upload for
  nor build another). A context belongs to the resource it was uploaded
  for and builds once; the build log and the audit log
  (`build_context.upload`, `deployment.build`/`deployment.deploy` with the
  SHA-256) name who uploaded what. Environments restricted to allowed
  repositories refuse uploads (a local directory is no allowed
  repository), and protected environments refuse `--deploy` (no approval
  of unseen code); build-only runs push only to the resource's own
  repository and never run anything.
- **Archive policy, twice.** The control plane checks every entry while the
  upload streams and stores nothing it refuses; the agent checks again,
  independently, before anything reaches the build workspace
  (`kubeify_core::deploy::context`): only files, directories and links;
  no absolute paths, `..`, control characters, duplicate paths, entries
  beneath a link of the archive, devices or FIFOs; links only to targets
  inside the context from their own directory ("some `..`, then names"),
  hard links only to earlier files; caps on entries (200 000), unpacked
  bytes (4 GiB), the paths remembered while checking (each once, with its
  kind; 64 MiB, `context_paths_too_large`) and the decompressed stream
  (bombs). Metadata entries (GNU
  long names and links, PAX headers) are read by the policy itself, each
  capped at 64 KiB from its raw header before any of it is read and at
  most one of a kind pending, so a small, highly compressed upload cannot
  make either side buffer gigabytes of "names". The format is detected
  however the upload is split, and the input is read to its end after the
  archive's (padding, the gzip/zstd trailer). The agent unpacks a
  normalized re-write (owner 0:0, no set-id bits), never the upload, with
  `tar` inside the build container and its workspace volume, not on the
  host. The size and SHA-256 recorded at upload are checked against every
  byte the agent receives, also when the policy stopped reading early.
- **Size and lifetime.** `deploy.build_context_max_mb` (default 512 MiB,
  compressed) is enforced from `Content-Length` and while streaming (the
  route is exempt from `server.body_limit` and the request timeout for
  that reason, and has its own: `deploy.build_context_idle_timeout`, 60 s
  without data, and `deploy.build_context_upload_timeout`, 30 min in all);
  an interrupted or cancelled upload leaves nothing, and one whose control
  plane went away (silent past the idle timeout) stops counting at once
  and is deleted by housekeeping. Per organization at
  most `deploy.build_context_max_uploads` (4) uploads run at once (`429
  context_uploads_busy`) and at most `deploy.build_context_org_max_mb`
  (2 GiB) of contexts are stored (`413 context_quota_exceeded`). Contexts
  are deleted when their build ends, and unused ones after
  `deploy.build_context_ttl` (counted again from every piece that arrives,
  so a slow upload is never deleted mid-stream).
- **Transport to the build server.** Only over the agent's mTLS control
  channel, only to the build servers the build was dispatched to (one per
  platform group when it is split by architecture, n86), only while that
  deployment is queued or building (`FetchBuildContext`).
- **Builder and cache.** An upload is local code nobody reviewed. Each
  upload builds on a BuildKit daemon of its own (state volume, layer
  store, `RUN --mount=type=cache` mounts and socket), created for that
  build and removed with its state when it ends. It runs on the org's
  untrusted build bridge, created and classified by the host firewall
  before the command runs (a build fails closed otherwise): concurrent
  upload builds of one org and its fork builds share that firewalled
  bridge, never BuildKit state. Where Kubeify manages the firewall, an
  upload (or a fork's) build starts only once the applied rules
  positively list its exact bridge as a build bridge (not a policy kept
  from before the bridge existed); otherwise it fails closed. What an
  agent that stopped mid-build left
  (workspace, its secret tmpfs and volume, daemon and volumes) is removed
  at the agent's next start or sweep: only the build commands the agent
  runs own them, not containers that happen to exist. No
  other build — Git, a fork's pull request, another user's upload or the
  same user's next one — ever reads what it wrote, and it reads nothing
  they wrote except the read-only cache imports; agents without
  `build_context_ephemeral_builder` are refused (`agent_outdated`). It never writes a build cache that
  others read (n87): its cache branch is its uploader's own (`kubeify
  build (<uploader>)`); it may import the resource's branch and default
  branch caches (read only). Its registry access keeps the build's SSRF
  guard (internal networks, allowed hosts), carried in the command
  although there is no Git source.
- **The resource's secrets.** The resource's secret build variables reach
  an uploaded Dockerfile (code the caller wrote, which could print them)
  only when the caller may read secrets (`env:read_secret`); otherwise
  they are left out of that build and the build log names them, never
  their values. Secrets the caller passes with `--secret` always apply.
  `--deploy` runs the caller's code with the resource's runtime secrets
  (secret variables and secret files of the release snapshot), so it is
  refused without `env:read_secret` (`403 upload_deploy_needs_secret_read`,
  checked on the snapshot before anything is queued); building only is
  not.
- **Older control planes.** While a control-plane instance of a release
  before `kubeify build` is live (its heartbeat announces no
  `build_only_marker`), uploads are refused (`409 upload_needs_upgrade`):
  it would never run their jobs.
- **Build secrets** (`--secret`) are sent in the request body over TLS,
  kept only in the deployment's sealed bundle (org key), sent in the
  sealed `BuildImage`, masked in build output by the agent's scrubber, and
  removed from the release when it is saved after the build. The snapshot
  records their ids only (and a random revision ID per upload for
  Railpack's cache fingerprint, never derived from the value). The CLI
  leaves the `--secret` files out of the context it packs (by inode, so a
  hard link of one too) and says so.
- **The CLI's token.** Stored with `kubeify login` in
  `~/.config/kubeify/config.json`, created 0600 in a 0700 directory; a
  file others can read is refused. `KUBEIFY_TOKEN` (CI secrets) overrides
  it. There is no token flag (shell history, `ps`); the token is read
  without echo or from stdin. It is redacted in `Debug`/`Display` and
  scrubbed from error messages, never sent to another URL than the one it
  was stored for, never over plain HTTP except to loopback, and redirects
  are not followed. TLS is verified (public roots, or only the CA given
  with `--ca-file` / `KUBEIFY_CA_FILE`).

## Operations (Phase 3): terminals, logs, files, databases, jobs

**Terminals.**
- Container terminals need `terminal:open` on the resource; the agent
  refuses any container that is not labelled `kubeify.managed=true` *and*
  `kubeify.resource=<that resource>`, so a caller can never exec into
  another resource's (or a non-Kubeify) container by naming it.
- Host shells are root shells on the server (the agent runs as root, D5).
  They need all of: instance admin (`instance:servers`) **and**
  `host_shell:open` held at org scope; a browser session (API tokens
  cannot); re-authentication (password, authenticator code or passkey, or
  a sign-in within the last 10 minutes) to obtain a single-use ticket valid
  for 60 seconds and bound to that browser session and user; the instance
  switch `host_shell_enabled` (`PUT /instance/operations`; disable it to
  turn host shells off for the whole instance). The WebSocket handshake
  must come from the dashboard's own origin.
- Every session — both kinds — has a `terminal_sessions` row (user, client
  address, user agent, target server/container, start/end, bytes in/out,
  exit status, close reason) and `terminal.open` / `terminal.close` audit
  entries (host-shell tickets: `host_shell.ticket`). Sessions close after
  15 minutes without input and after 8 hours; at most 5 per user (the
  count and the new session's insert run under a per-user lock, so
  concurrent opens cannot exceed it). An open session closes within
  `server.stream_recheck_interval` (30 s) once its browser session or API
  token ends, its user is disabled, or `terminal:open` (host shells: the
  host-shell access above) is removed — see "Open streams re-check their
  caller".
- **Recording** is off by default (`terminal_recording`). When on, it
  covers **both kinds, host shells included** — the most privileged
  sessions; an instance admin turns it on knowingly. Output
  and resizes are stored as asciicast v2 in chunks encrypted with
  XChaCha20-Poly1305 under the org's data key (container terminals) or the
  instance key (host shells), bound to the session ID; they are deleted
  after `terminal_recording_retention_days` (default 30). Reading one needs
  `audit:read` in the org (`instance:audit` for host shells) and is
  audited (`terminal.recording_read`). Keystrokes are not recorded
  separately (what the terminal echoes is part of the output — a password
  typed at an echoing prompt is not, one typed into `cat` is).
- Terminal traffic is never written to `agent_commands`. Between
  control-plane instances it is relayed through Postgres `NOTIFY` (inside
  the trusted control-plane network, like all other routing).

**Logs.** Secret values of the release that produced a line (and of the
resource's current release) — secret variables and secret file contents,
decrypted from the deployment's sealed snapshot in memory — are replaced
by `[redacted]` before a line is stored or streamed; values shorter than 4
bytes are not masked (too noisy), multi-line secrets are also masked line
by line. Scrubbing is exact matching: a secret the app prints transformed
(base64, URL-encoded, split) is not caught — don't log secrets. Each
release's secrets are prepared once per sealed snapshot (an automaton
built off the request threads, in time and memory linear in the values,
and cached for 5 minutes, at most 8 MiB of values in all: past that the
oldest sets are dropped and prepared again when next needed, so masking
never depends on the cache); scanning a line is linear in its length. The
values are zeroized when a prepared set is dropped; the automaton's
transition table holds a copy of their bytes and is freed without being
wiped. A release whose secrets come to more than 4 MiB (each line of a
multi-line secret counted too) is not prepared: every line it would mask
is stored as `[redacted]` whole, and its deployment log starts with one
line saying so (it names no value). An agent
can only add lines for resources placed on its own server (checked per
line). Logs are `log:read`; retention and size caps bound what is kept.
Job output is masked by the agent the same way before it leaves the host
(the same linear automaton; past 4 MiB of values every line is masked
whole).

**Volume files.** `volume:read` lists and reads, `volume:write` writes,
creates directories and deletes (audited with path, size and SHA-256 of
written content). Operations run in a throwaway helper container that
mounts only the requested volume (read-only unless writing), has no
network, a read-only root filesystem, all capabilities dropped except file
ownership/permission overrides, `no-new-privileges`, 64 MiB / 64 PIDs.
Paths are normalized (no `..`, no control characters) in the API and
again in the agent; symlinks inside the volume are listed with their
target but never followed by reads, and anything that resolves through a
link stays inside the helper's own filesystem — never the host. The agent
refuses volumes not labelled for the resource. File contents are cleared
from the command record after each operation.

**Databases.** Credentials are generated (32 random characters from the
OS RNG) and stored only as encrypted variables; API views mask them
(`****`) and reveal needs `env:read_secret` (audited as `secret.read`).
Clients never get the engine's administrator: PostgreSQL and MongoDB
databases have two accounts — the administrator (`postgres` superuser /
`admin` with `root`, random password in `POSTGRES_PASSWORD` /
`MONGO_INITDB_ROOT_PASSWORD`), used only inside the container by
Kubeify (initialization, backups, restores), and the app user (`app`,
`KUBEIFY_APP_USER` / `KUBEIFY_APP_PASSWORD`), which the container's first
start creates as a role without superuser rights that owns the app
database and its `public` schema (PostgreSQL), or with `dbOwner` on the
app database only (MongoDB, `authSource=<database>`). `DATABASE_URL`,
`DATABASE_USER`/`DATABASE_PASSWORD` and the public URL name the app user.
The init script reads the password from the environment (psql's
backquoted `printf`, mongosh's `process.env`), never from an argument.
MySQL and MariaDB already worked this way (`MYSQL_USER` next to a random
root password). A restore into PostgreSQL runs as the superuser and then
hands every object to the app user. **Databases created before** keep
their single account (the administrator doubles as the client user;
nothing about them changes on upgrade or redeploy — migrating the live
credentials of a running app's database is left to its owner): to move
one over, create a new database and restore a backup into it.
Databases are **not published** by default: only resources of the same
environment reach them, by name, on the environment network. Publishing
requires `resource:update` + `deploy:create` and typing the slug; the
answer carries a warning; the published port is the one requested (1024
or above, not reserved, not taken on the server) or, when none is given,
one from the server's allocated range (`ports.range`); either way the host
firewall opens it (and closes it again when unpublished). Restricting
explicit ports to the range would break existing publications, so the
range governs only automatic allocation. Redis/Valkey passwords are passed through a config file, not
the command line (visible in the host's process list). Database rollouts
stop the old server before starting the new one (no two servers on one
data directory).

*Managed configuration.* A database's image, command, entrypoint, user,
ports and their publication, files, volumes, labels, health check and
privileges are Kubeify's: the generic resource edit
(`PATCH /resources/{id}`) refuses changes to them (`422`,
`database_managed` per `spec/<field>`) and accepts only `limits`,
`storage_mb` and `kubernetes` (what the Database settings send) plus
name, slug, description and placement; it takes no `files` for a
database. Publishing is therefore possible only through
`PUT /databases/{id}/exposure` (typed slug, `database.expose`), and a
database's stored replicas stay at one even while it is stopped.

*TLS of public databases.* Publishing a database also turns on TLS: the
server presents a certificate issued by Kubeify's internal CA
(intermediate-signed, 397 days at most and never beyond the
intermediate) for the server's public address and the database's slug.
Its key is generated by the control plane, stored sealed like a secret
file (`/etc/kubeify-tls/server.key`), reaches the host only in the
deployment's sealed snapshot, and is copied at start into a private
directory owned by the server's user; the certificate chain and the CA
certificate are plain files next to it. The certificate is renewed
without a deploy (`ops::database_tls`, a `database.tls` job queued by the
certificates leader every hour per public database): when less than 30
days remain, when the names change (server address, linked domain), when
it was issued by an intermediate that has since been rotated, and on
request (`POST /databases/{id}/tls/renew`, `resource:operate`). Deploys
apply the same rules. The renewed material reaches the running container
by a *live reload* where the engine supports one, in Docker mode: the
sealed `DockerReloadFiles` command carries chain, key and CA file, the
agent writes them in place into the host files already bind-mounted at
those paths (only paths that are file mounts of that container from its
own files directory, found by the path manifest the agent writes next to
them; nothing else on the host; read-only modes are restored) and runs the engine's
reload as root in the container with its own environment (credentials
never on a command line): PostgreSQL `pg_reload_conf()`, MariaDB `FLUSH
SSL` (`root@localhost` over the socket), MongoDB `rotateCertificates`,
Redis/Valkey `CONFIG SET tls-*-file` to fresh copies. MySQL (its
`ALTER INSTANCE RELOAD TLS` needs an administrative account; the root
password is random and unknown to Kubeify), Kubernetes mode (file mounts
are `subPath` mounts of Secrets, which do not change in a running pod), a
failed reload and agents without the command get a **redeploy** through
the deploy entry point as the system (`system:database-tls`): a
`redeploy` of the running release with only the TLS files (and the
exposure, see below) taken from what is stored now, so variables,
limits or a version saved but not deployed are never shipped under the
system's name; freeze windows refuse it (retried with backoff), and like
any redeploy it needs no approval (it deploys nothing new); a database
redeploy restarts it (stop, then start). It never starts a stopped
database: a stop that lands after the renewal job read the database is
seen with its row locked and the redeploy is dropped (the next start
carries the stored certificate). What the container serves is tracked from the current
deployment's snapshot (file fingerprints) or the last live reload, so a
rollback to an older release is caught up again. Renewals are audited
(`database.tls_renew`, `database.tls_deliver`, `database.tls_renew_failed`
by the system), failures back off (10 minutes doubling to a day) and,
after three in a row or within 21/7/3/1 days of expiry, notify through
`certificate.expiring`. The API shows `connection.tls.expires_at`,
`renewed_at`, `last_delivery` and `last_error`.
Turning public access off removes the files and the TLS state.
Every deployment that reuses a stored release of a database (redeploy,
rollback, restart, start, stop, scale, and an approved rollback when it is
dispatched) runs with the database's **current** exposure
(`ops::databases::rebase_release`, under the resource row lock): the
release's command, ports and TLS file mounts are replaced by those of the
current spec, its host ports by the allocations now, its TLS files (and
the sealed bundle) by the material stored now. A rollback to a release
from when the database was public therefore publishes nothing once it is
private (before, it published the old, freed host port again, without
TLS or with a certificate no longer renewed, while the database read
private), and a rollback to a private release of a public database
publishes its current port with its current certificate. Exposure
changes only through `PUT /databases/{id}/exposure` (typed slug,
audited).

*Public certificates for a database's domain.* A public database in a
Docker environment may have one custom domain (`POST
/resources/{id}/domains`, `domain:manage`, the same ownership, cross-org
conflict and audit checks as an app's domain; "public" and "one" are
checked again in the write transaction with the database's resource row
locked, the lock exposure changes take too, so concurrent writes cannot
store a second domain or one for a database just made private; only the host name:
paths, headers, redirects, basic auth, rate limits, allow-lists and
wildcards are refused, `database_domain`). The domain names the public
port; it is never an HTTP route (before this, a custom domain on a
database became an HTTP route to the engine's port; databases are now
excluded from HTTP routing in Docker and Kubernetes). The routing
document lists it as a TLS name only while the database is public, so
the certificates leader orders and renews a Let's Encrypt certificate for
it as for any routed name (HTTP-01 through the edge's challenge route on
port 80, which serves every name, or DNS-01 with the org's DNS
provider). Once usable, the database installs **only a certificate owned
by its own org** (never the instance's or another org's, e.g. an
instance wildcard, whose key the org's members could read from the
container) as its server certificate, re-sealing the key with the
database's file context; it is delivered and renewed as above
(installed again whenever its fingerprint changes). Kubeify's
certificate (which then also names the domain) serves while issuance is
pending or failing (`connection.tls.public_pending` says why) and again
when the public certificate stops being usable (domain removed,
expired). With the public certificate, `DATABASE_PUBLIC_URL` uses the
domain and verifies against the system's roots
(`sslmode=verify-full&sslrootcert=system` for libpq); clients need no CA
download. Turning public access off keeps the domain row but takes it
out of the routing (its automatic certificate is no longer wanted and is
cleaned up like any unused one), and removes the installed material;
publishing again brings both back ([n58](decisions.md#n58)). Clients verify against the
CA certificate the API returns with the connection
(`connection.tls.ca_certificate`, also a download on the Database page);
`DATABASE_PUBLIC_URL` requires verified TLS (`sslmode=verify-full`,
`ssl-mode=VERIFY_IDENTITY`, `tls=true`, `rediss://`). What the server
enforces differs by engine, because public connections reach a database
through the edge router over the environment network, from the same
network as the environment's own resources:

- **Redis, Valkey: TLS required.** The published port is a separate
  TLS-only listener (`tls-port 6380`); the plain port (6379) stays
  unpublished for the environment. Plain connections to the public port
  get no answer.
- **PostgreSQL, MySQL, MariaDB, MongoDB: TLS offered, not required.** They
  listen on one port that the environment's resources share (and whose
  internal connection strings must keep working without TLS), so the
  server cannot tell a public client from an internal one and accepts
  unencrypted connections on the public port too (`ssl=on`;
  `--ssl-cert`/`--ssl-key`; `--tlsMode preferTLS`). A client that does not
  require TLS sends the password and data unencrypted: use the public
  connection string. The publish warning, the API (`connection.tls.required
  = false`) and the Database page say so. Why this stays so is under
  [Known residual risks](#tenancy-and-workloads).

A database published by an earlier release (no TLS) is switched to TLS on
the same host port by its next deploy (audited as `database.tls_enable`):
the switch is an exposure change applied in the deployment's transaction
(or with its deployment request, when that is dispatched), so a deploy
refused by a freeze window, quota, policy or approval leaves the database
as it was. The switch is decided when the deploy is made but applied under
the resource row lock, where it is checked again: a database made private
(or published on another port) since is never published again, the deploy
is refused (`409`, or the waiting request fails with `exposure_changed`);
one switched meanwhile by another deploy is deployed without switching
again. Redis/Valkey become TLS-only on that port; the other engines
start offering TLS (see the upgrade notes in [install.md](install.md#updating-kubeify)).
Public access needs the agent listeners (the CA); with them disabled, a
publish is refused.

**Scheduled jobs.** Jobs run with the app's environment (sealed agent
command), as the app's image user, on the app's network — the same
privileges as the app itself; creating them needs `resource:update`,
running them `resource:operate`.

**Uninstall purge.** Only objects labelled `kubeify.managed=true` that
also carry a resource or environment ID (UUID) or a Kubeify system role are
listed and removed — a foreign container that copies the managed label is
left alone; data volumes need a separate confirmation (`--yes` never gives
it). MongoDB backup/restore hooks hand the password over in a private
temporary config file (`--config`), never as `-p` on a command line (like
`MYSQL_PWD` / `REDISCLI_AUTH` for the other engines).

## Deploy controls (Phase 4)

Spec §4 "Controlling what gets deployed". Enforced server-side at the one
deploy entry point (`deploy::ops::start`) that every trigger uses — the
API, the CLI, one-click databases, GitHub pushes and previews — so a
control cannot be bypassed by choosing another trigger. Refusals are
problem+json with a stable `reason` (`frozen`, `source_not_allowed`,
`policy_violation` + `rule`, `quota_exceeded` + `quota`).

**Who changes what.** Every control change needs `settings:manage` at the
object's scope (environment, project, org) — Owners and Admins by default;
Maintainers cannot unprotect production, lift a freeze or loosen a policy.
Loosening a runtime rule that the org turns on, through a project override,
needs `settings:manage` **at the org** (decision 2026-12-04), and the
approval is recorded with the override (who, when). An override that
turns a rule off where the org has it off too is not stored, and a
loosening without a recorded org-level approval does not apply — so an org
that turns a rule on later is never silently undercut by an older project
override (the project view lists such overrides as `unapproved`). Every
change is audited with a before/after diff.

**Protected environments.** Deploys and rollbacks into a protected
environment become *deployment requests*. The snapshot (configuration,
sealed secrets, image, release, and the Git commit, pinned at request time
for Git builds and taken from the event for GitHub deploys) is fixed when
the request is made; approval starts exactly that snapshot, never a newer
configuration. A request needs N approvals from **distinct** users who
hold `deploy:approve` at the environment and, when configured, the
approver role (custom role exactly; built-in role or a more privileged
built-in). The requester never approves their own request — also not
through another of their API tokens (counted per user); Kubeify itself
(GitHub-triggered requests) has no approving identity. Any eligible
approver can reject (reason required). Requests expire (default 24 h,
5 min–30 days) and a newer request supersedes older open ones (default
on). The dispatch of an approved request re-reads it under its row lock
(a cancel, rejection, supersede or expiry that won the race leaves nothing
to start, and only an `approved` request becomes `dispatched`), and checks
again that the running release is the one the approvers saw: if another
deploy or an emergency rollback changed it, the request becomes `stale`
(request again) instead of deploying a diff nobody approved. An approved
rollback whose target image was removed meanwhile (outside the rollback
window) becomes `stale` too (`image_retired`). Allowed sources, runtime
policy and quotas are checked again at dispatch; nothing deploys into a
deleted environment. A finished request (rejected, expired, superseded,
cancelled, failed, stale or dispatched) keeps its metadata for the audit
trail; housekeeping drops its sealed secret bundle (a dispatched
request's deployment holds its own copy). A one-click database's exposure change
made in a protected environment waits with the request and is applied (and
audited as `database.expose`) only when it is dispatched.
Deleting a custom role that is an environment's approver role leaves
nobody eligible (fails closed) until the setting changes; the settings view
flags `approver_role_missing`.

**Emergency rollback.** A rollback with `emergency: true` and a reason,
by a holder of `deploy:emergency_rollback`, skips approval and freeze
windows (not allowed sources, runtime policy or quotas) and is audited with
the reason. It supersedes the resource's pending and approved requests
(they were made against the release being rolled back). Owners and Admins
hold it by default.

**Freeze windows.** While a window is active, new releases (deploy,
redeploy, rollback) are refused with the window's name and when the freeze
ends. Operations on the running release (restart, stop, start, scale) stay
possible for incident response. `deploy:override_freeze` with a reason
deploys anyway (audited; a request made this way keeps the override when
approved). An approved request whose start falls into a freeze **waits**
and starts when the freeze ends, unless it expires first.

**Allowed sources.** Per environment: repository rules (host/owner/name
globs with branch globs) for builds and GitHub deploys, an opt-in for pull
requests from forks (refused by default — they are untrusted code), and
image patterns (registry/repository globs, `managed` for the managed
registry) for pulled images, including compose services' pulled images
(checked during the roll-out). Images Kubeify builds are governed by the
repository rules.

**Runtime policies.** Org toggles (the built-in policy until changed) with
per-project overrides; checked at the deploy entry point, authoritatively
in the deploy job right before the agent starts anything, for every compose
service, and before every cron run (pre/post-deploy hooks run inside the
checked workload). `block_root_user` requires an explicit non-root `user`
(the image's default user is not inspected, so an unset user counts as
root). `require_pinned_digest` requires `image@sha256:…` in the
configuration for image sources (builds always produce digests).
**Exception:** one-click databases run Kubeify's curated images, whose
entrypoints start as root to prepare the data directory and then drop
privileges, pinned by digest in the catalogue — `block_root_user` and
`require_pinned_digest` do not apply to them; the other four rules do.
The exemption is the same at the deploy entry point, in the deploy job and
for Kubernetes, and holds only while the database's spec runs a catalogue
image without an explicit user, privileges, host network or host mounts
(which the resource edit cannot change, see "Databases").

**Quotas.** Per project and per environment: resources, replicas, CPU,
memory, storage. With a CPU or memory quota, workloads must declare the
matching limit (unlimited usage cannot be counted). Checked in the
mutating transaction under a per-project advisory lock, and a deployment
counts from the moment it is queued (with its own snapshot's replicas and
limits, before it lands), so concurrent requests — several first deploys
at once included — cannot together take more than the last slot.
Lowering a quota below current usage keeps what runs and refuses growth.
Restart counts too, and is refused on a stopped resource
(`resource_stopped`: use start), so a restart cannot run a workload the
quota no longer has room for; starting or restarting **one container**
runs the same checks (runtime policy against the current release, quotas,
desired state). Pull request preview copies count like any resource: a
preview that does not fit is skipped, and the pull request comment says
why.

## GitHub App integration (Phase 4)

- **App credentials.** The private key, webhook secret and OAuth client
  secret GitHub returns from the manifest conversion (or an admin pastes on
  import) are stored as one envelope-encrypted blob under the registering
  org's data key, bound to the app row (`github.app_credentials`). The API
  never returns them; rotation (`PUT /github/apps/{id}/credentials`) and
  removal are `provider:manage` and audited. Decrypted values live only in
  memory (`Zeroizing`), for signing a JWT, verifying a webhook or minting a
  token.
- **Manifest flow.** The one-time `state` is random (192 bits), stored as a
  SHA-256 hash, valid one hour and single-use; completing it needs
  `provider:manage` on the org that started it. The manifest asks for the
  least privilege that works: `contents: read`, `metadata: read`,
  `pull_requests: write` (comments), `statuses: write`; events `push` and
  `pull_request`. Only the optional runner manifest adds `administration:
  write`, `actions: read` and `workflow_job`. Administration is a broad
  permission. Restrict the GitHub App installation to trusted repositories.
- **Image vulnerability remediation.** The [optional GitHub publisher](install.md#automatic-pull-requests-for-image-vulnerabilities)
  starts disabled. Organization members with `provider:manage` can enable
  it for an installation's current and future repositories or choose an
  allowlist. A repository exclusion overrides the default. The saved policy
  replaces the installation's initial server configuration. Changes are
  audited. The default manifest stays unchanged. Granting the app
  `contents: write` allows branch creation, and `issues: write` allows
  fallback reports. Limit the installation to trusted repositories.
  Remediation uses repository-scoped tokens on the control plane. Publishing
  to a public repository discloses findings publicly. Opt-in follows the
  repository ID across visibility changes. Exclude a repository before
  making it public and review any findings already published there.
  Review push and pull request workflows before opting in.
- **Self-hosted runners.** Each server must opt in to a list of repositories.
  Kubeify verifies signed events, checks the current job with GitHub and
  uses a repository-ID-scoped installation token to request a single-use
  runner configuration. Only that configuration goes to the agent, through
  an encrypted command. The container receives it over stdin. The runner
  has a dedicated Docker bridge, no host mounts, no host Docker socket, no
  Linux capabilities and no privilege escalation. Container isolation still
  shares the host kernel. On managed hosts a runner-specific firewall
  policy denies access to the host, private networks, metadata and DNAT
  destinations. It permits configured upstream DNS and public egress.
  Unmanaged hosts retain the administrator's network policy. Use dedicated
  CI hosts and require review for untrusted code.
  Public repositories require an extra opt-in and never mount a local
  cache. The optional local dependency and tool cache persists across
  branches in one private repository slot. Any job there can read or
  poison the cache. See [runner setup and cache removal](install.md#self-hosted-github-actions-runners).
- **Docker build runners.** Only opted-in servers and private repositories
  can use `kubeify-docker`. A separate [rootless BuildKit](https://github.com/moby/buildkit/blob/master/docs/rootless.md)
  container owns the layer store. The worker sees its Unix socket through
  a read-only volume mount and can control this job's builder. The
  deployment builder and Docker Engine are inaccessible through that
  socket. The builder runs as UID 1000 with SETUID and SETGID for user
  namespace mapping. Its seccomp and AppArmor profiles are unconfined and
  its system paths are unmasked to support sandboxed Dockerfile steps.
  Any workflow step can control this builder. Use dedicated CI hosts and
  trusted steps and Dockerfiles. Treat layers and cache mounts as shared across
  branches. See [Docker builds and layer caching](install.md#docker-builds-and-layer-caching).
- **Shared snapshots.** Every trusted server and branch in a participating
  private repository can supply executable tools to later jobs. Agents
  transfer compressed archives over mTLS. The authenticated server and
  running command determine the repository. Kubeify stores the payload in
  PostgreSQL, so its contents can also enter database backups. Keep secrets
  out of caches. Only non-root, networkless helpers unpack snapshots.
- **Service workers.** The rootless Docker sidecar uses the same user
  namespace settings as the BuildKit sidecar, plus read and write access to
  `/dev/net/tun` for nested networking. Its daemon socket belongs to the
  job. Any step can control it. Services share the job’s network boundary
  and the daemon’s CPU and memory budget. Use trusted workflows on
  dedicated hosts. See [service limits](install.md#docker-service-containers).
- **Webhook verification.** `POST /api/v1/github/webhooks/{app}` is public
  and unauthenticated by design. Before anything else it applies a per
  client address limit (600/min, burst 300; IPv6 by /64, `X-Forwarded-For`
  only from `server.rate_limit.trusted_proxies`), then streams the body —
  at most GitHub's 25 MB, eight deliveries read at a time and at most two
  of them from one client address (further deliveries from that address
  wait their turn, since GitHub sends bursts from a few addresses and does
  not retry a refused delivery; `429` when no slot of the address frees
  within 10 seconds, `503` when no shared one does), each body within 15
  seconds of its read starting (`408` after that, so slow uploads cannot
  hold the read slots); the router-wide `server.body_limit` does not apply
  to this route — through HMAC-SHA256
  with the app's webhook secret (decrypted at most once a minute and again
  whenever the app changes) and compares `X-Hub-Signature-256` in constant
  time (`Mac::verify_slice`). Unsigned or mis-signed deliveries get `401`
  and nothing is stored. Only signed deliveries count against the per-app
  limit (600/min, burst 300), so unsigned traffic cannot use up GitHub's
  budget. Processing is asynchronous.
- **Replays.** The signature covers the body only, not the
  `X-GitHub-Delivery` header, so a captured delivery could be sent again
  under a new delivery ID. Deliveries are recorded once per delivery ID
  **and** once per SHA-256 of the signed body (kept 90 days), and `push` /
  `pull_request` payloads whose GitHub-set event time
  (`repository.pushed_at`, `pull_request.updated_at`) is older than 90
  days are refused (`422 delivery_stale`). A replay can therefore only
  repeat what its original delivery asked for, and only after 90 days for
  events without such a time (installation events, which are idempotent).
  Deploys are idempotent per delivery and resource; per resource and
  branch (or pull request) only the latest event waits while a deployment
  runs, so an older event that arrives late never deploys over a newer
  one.
- **Tokens.** App JWTs (RS256, 9-minute lifetime) and installation tokens
  (1 hour) are minted on demand and cached in memory only until five
  minutes before expiry; they are never stored or logged. Clone tokens are
  scoped to the single repository with `contents: read`; they reach the
  build server sealed and are used through the existing tmpfs credential
  helper (never argv or URLs) and scrubbed from build logs. Commit statuses
  and pull request comments use tokens scoped to the one repository with
  only `statuses: write` or `pull_requests: write`; only the repository
  listing uses an installation-wide token.
- **Outbound requests (SSRF).** The GitHub API URL is admin-supplied (GitHub
  Enterprise Server). Every request resolves the host through a resolver
  that drops loopback, link-local/metadata and Kubeify's private networks
  (mesh overlay, the control plane's internal and edge networks, the
  control-plane host's own addresses) unless the host and port are in
  `deploy.allowed_internal_hosts`; when those networks cannot be loaded the
  last loaded list is used, and with none nothing is sent (fails closed);
  a client that cannot be built is an error, never an unguarded fallback; IP-literal hosts are checked the same
  way; redirects are never followed; proxy variables from the environment
  are ignored (a proxy would resolve the host again, past the resolver);
  answers are read in chunks and refused
  past 8 MiB (never buffered beyond that). `https://`
  is required (plain HTTP to loopback exists only in `test-auth` test
  builds). Clone URLs must be `https://` on the app's own GitHub host, so an
  installation token is never sent elsewhere.
- **Fork safety.** Pull requests from forks run untrusted code. They are not
  previewed unless the template enables `fork_previews` **and** the
  template's deploy controls allow fork pull requests
  (`allow_fork_pull_requests`, `settings:manage`); their previews **never**
  receive secret values — secret variables and secret files are copied
  empty and variable groups are not attached — regardless of
  `include_secrets`. Same-repository pull requests get secret values only
  with `include_secrets` (turning it on needs `env:read_secret`). Previews
  inherit the template's protection and deploy controls. A deleted fork
  counts as a fork. A fork's builds run on the org's separate untrusted
  BuildKit daemon (own layer cache and cache mounts, see "BuildKit: one
  daemon per org"), so they cannot plant content that a trusted build —
  one that receives secrets — reuses. Inside a preview environment, `${{ RESOURCE.NAME }}`
  references between its own (copied) resources resolve although the copies
  have no author and the event no person: their values were copied under
  the preview's secret policy, so a fork's preview resolves them to empty
  secrets. References never reach outside the environment. Build error
  text in pull request comments is escaped (no Markdown, HTML, links or
  `@mentions` from build output). When the template stops allowing
  secrets (`include_secrets` or previews turned off), the maintenance
  leader blanks the secret values already copied into live previews —
  secret variables and secret files (the file stays, empty) — and
  detaches their variable groups (audited as
  `github.preview.secrets_withdrawn` with the `variables` and `files`
  counts); running containers keep their environment and files until
  the preview's next deploy, and earlier deployment snapshots keep their
  sealed copies until the preview is torn down. Turning `include_secrets`
  back on does not refill live previews: only previews created (or
  recreated after their pull request is reopened) afterwards get
  secrets.
  Previews are torn down when their pull
  request closes (straight from the preview rows, whatever the settings
  say now — also while the installation is suspended), when they idle
  past their TTL (maintenance leader, rows locked), with their app or
  installation, when the installation is **suspended**, with their
  template environment, and by a leader sweep for preview environments
  nothing tracks any more. A preview-settings change revokes at once:
  turning previews off closes every live preview of the template, turning
  fork previews off closes the forks' previews (same transaction; the
  leader's sweep catches an event that raced it). A suspended installation
  also drops its waiting deploys (and a waiting deploy re-checks its
  installation before it starts); its cached app tokens are forgotten.
  Environment slugs starting with `pr-` are reserved for previews.
- **Allowed sources on GitHub Enterprise Server** match `host:port` when
  the server's URL has a non-default port (`ghe.example.com:8443/acme/*`),
  so two servers on one host are never confused.
- **Who can do what.** Registering, rotating, removing apps, syncing
  installations and reading deliveries: `provider:manage`. Listing apps,
  installations and repositories: org members. Preview settings:
  `settings:manage` (+ `env:read_secret` for secrets): previews run pull
  request code with copies of the environment. Deploys triggered
  by GitHub are audited as `deployment.deploy` with actor label
  `github:<login>` and the origin in the metadata.
- **Known limits.** The webhook route on 443 uses the bootstrap
  certificate until a panel domain with a trusted certificate exists
  (Phase 5); GitHub verifies TLS, so before that either put a trusted
  proxy in front or (not recommended) disable SSL verification in the
  app's webhook settings. Webhook payloads are kept 14 days for local
  redelivery (they contain commit messages and author names/emails);
  once processed, a payload over 1 MB is replaced by its size and SHA-256
  (bodies up to 25 MB are still read and verified in full).

## Routing and domains (Phase 5)

What changes in exposure:

- **80 and 443 on every server.** `kubeify-edge` (Traefik, file provider,
  no Docker socket, `cap_drop: ALL`, `no-new-privileges`, its API on the
  container's loopback only) publishes `web` (80) and `websecure` (443) once
  a domain (or the panel domain) is routed to that server, next to the raw
  ports users publish. The host firewall opens exactly the host ports the
  edge publishes (`edge/published.json`); installs already list 80/443.
  On a control-plane host the edge publishes 80 only: 443 stays with the
  installer's Traefik, which passes app SNI names through to the edge over
  the stack's edge network with a PROXY v2 header. The edge trusts PROXY
  headers on `websecure` from that network's subnet only, never from the
  internet, so a client cannot fake its address.
  Where the installer's Traefik does not publish 443 (`--join-port 0`, or
  another join port) the edge publishes 443 itself and passes the control
  plane's own TLS names (the panel domain, a pending one, the public base
  URL's host) through, still encrypted, to the installer Traefik's
  `websecure` entrypoint on the stack's edge network. Installs from this
  release on trust PROXY v2 there only from the edge network's container
  addresses (never its gateway, which is where Docker's userland proxy
  connections come from), so the panel still sees real client addresses for
  sign-in rate limits; on an older install the edge sends no PROXY header
  (panel clients then share the edge's address until `kubeify repair`).
- **Route from any server (n60).** Every app server's edge also listens on
  `meshweb` (8450) and `meshsecure` (8451), published on its mesh address
  only (the host firewall never lists them as public). `meshsecure` trusts
  PROXY v2 and `meshweb` trusts `X-Forwarded-*` (and the allowlists' and
  rate limits' `ipStrategy.excludedIPs` skip) only the other forwarding
  servers' exact mesh addresses (`/32`, `/128`), never the mesh's whole
  range: on Tailscale that is every device of the tailnet, which could
  otherwise claim any client address past allowlists and rate limits. The
  public entrypoints trust neither, so a client's own `X-Forwarded-For` is
  dropped and an allowlist on the owning edge sees the real client either
  way (`route_from_any_server.rs` checks both paths and the spoof against
  real Traefik). Other servers' TLS is passed through, never terminated:
  no certificate or key leaves the server that owns the name, and a
  forwarding edge sees only SNI and encrypted bytes. Plain HTTP that a
  domain serves without the HTTPS redirect does cross the receiving server
  (inside the mesh tunnel between the two). Each document lists the other
  servers' host names and paths only (no middlewares, headers or secrets);
  a server dedicated to an org forwards only that org's names. The mesh
  entrypoints carry only the server's own routes, so a forwarding loop
  cannot form. Another tailnet device can still connect to the mesh
  entrypoints (keep Kubeify's tailnet ACLs tight), but only as itself: its
  address is the client address. Agents that do not announce the
  capability get none of it.
- **Tailscale-only domains and projects (n94).** What is protected: a
  private name's app answers only connections that came in through
  `tailscale serve` on the server, from a device with a tailnet address (two
  exceptions on the server itself are below). Its routers are on
  no public or mesh entrypoint, no other server forwards the name, an agent
  that does not know the feature never gets the route, and without a working
  Tailscale nobody reaches it. The entrypoints (8452, 8453) are published on
  the host's `127.0.0.1`, are never in the firewall's list of public ports,
  and believe a PROXY protocol header only from the gateways of the edge's
  Docker networks. A container on one of those networks reaches them with its
  own address, whatever header it sends, and gets the page of unknown names;
  so does a visitor through Tailscale Funnel. While a project is Tailscale
  only, no write and no deploy in it can publish a port, use the host
  network, make a database public or add customer domains (all checked under
  the project's row lock). What the server has not carried out yet counts as
  open: an app being stopped or deleted, a database being closed.
  A name that was public stays marked `not_applied` ("may still be open to
  the internet") until every server that answered it confirmed a routing
  document without it. An edge that cannot apply the change returns to its
  earlier document without the name. A server that is offline goes on
  answering the name publicly, if its edge still runs, until it is back in
  touch: stop it, or close 80 and 443 in front of it, when that matters.
  Releases before this feature would publish private names, so it cannot be
  used while a main server might run one, and the control plane cannot be
  rolled back to one while anything is private. A main server an admin
  declared gone for good does not count until it reports in again. Should an
  older release run all the same (such a server started again, a forced
  rollback), the database refuses its routing documents while anything is
  Tailscale only (`server_routing_unaware` trigger): it publishes no private
  name, and changes no other domain either. It does not know the project
  switch, so its API lets people publish ports and databases of a
  Tailscale-only project.
  What is **not** protected:
  - *The name.* A certificate from a public CA is listed in Certificate
    Transparency logs. The edge also presents a private name's certificate to
    anyone who asks for that name (SNI) on the server's public port 443,
    before answering the page of unknown names, and plain HTTP there may
    redirect to HTTPS because a certificate exists. Use a wildcard
    certificate or a private CA's for names that must stay secret. DNS
    records with tailnet addresses are public as well.
  - *Other apps of the server.* A public wildcard domain covering the name
    answers it on the public ports with its own app.
  - *Who is on the tailnet.* Every device your Tailscale access rules let
    reach the server's ports 80 and 443 is let in, shared and tagged devices
    included. Use basic auth or a forward-auth on top where that is too many.
  - *Containers on the server.* An app that joins the tailnet itself, or a
    container with the right to forge its bridge gateway's address on its own
    network, is not kept out by this.
  - *Containers on the tailnet's other servers.* A container's connection to
    a tailnet address leaves through its server's own Tailscale, so it
    arrives with that server's tailnet address and is let in like the server.
    This holds for every app on every server of the same tailnet, other
    organizations' included. Your Tailscale access rules decide it: do not let
    servers reach each other's ports 80 and 443 where that is too much.
    Kubeify does not block apps from using `tailscale0`.
  - *Processes on the host, and containers on the host's network.* Anyone who
    can open connections on the server itself, without any privilege, can
    connect to `127.0.0.1:8452` or `127.0.0.1:8453` and send a PROXY header
    with any tailnet address: the edge cannot tell it from `tailscaled`. That
    includes every container with `host_network` (also through compose),
    whichever project or organization it belongs to. Only the project's own
    are refused by its switch. Keep host networking blocked (deploy policy
    `block_host_network`) on servers with private names whose apps you do not
    all trust.
- **Behind Cloudflare (n77).** With the instance marked as behind
  Cloudflare, `web`, `websecure` and `meshsecure` trust `X-Forwarded-*`
  from Cloudflare's ranges only (the document's validation refuses any
  range wider than `/8` / `/16` or touching private, loopback, link-local,
  CGNAT/Tailscale, documentation or multicast space, so containers and
  mesh devices can never be "Cloudflare"). Requests from those ranges are
  served by separate routers (same priority, `ClientIP` rules disjoint
  from everyone else's) whose allowlists and rate limits take the
  right-most `X-Forwarded-For` entry that is not Cloudflare's (a visitor's
  own entries sit to its left) and which first remove `X-Forwarded-Host`,
  `-Port`, `-Server`, `-Uri`, `-Method`, `-Prefix` and the TLS client
  certificate headers a visitor could pass through Cloudflare (a
  forward-auth trusts them). Everyone else's requests lose
  `CF-Connecting-IP`, `CF-Connecting-IPv6`, `CF-Pseudo-IPv4` and
  `True-Client-IP`, so apps may trust `CF-Connecting-IP`. Port 80 forwards
  and relays are cleaned on the receiving edge before the mesh hop, and
  `meshweb` skips peers and Cloudflare. The panel believes
  `CF-Connecting-IP` only when the address its trusted proxies saw is
  Cloudflare's. `cloudflare_origin.rs` checks the direct, forwarded and
  passed-through paths, the forged headers and per-visitor rate limits
  against real Traefik. Residual risk: anyone can reach the origin from
  Cloudflare's network (Workers) with headers of their choice; an
  allowlist behind Cloudflare is only as strong as Cloudflare's own
  `X-Forwarded-For` (Authenticated Origin Pulls with Kubeify's own
  certificate, below, prove the connection comes from this installation's
  zones; with Cloudflare's shared certificate only that it comes from
  Cloudflare, and the name says so). The *Behind Cloudflare* setting only
  decides this header trust: the Cloudflare-only firewall's `auto` needs
  each served name to be proxied through a record Kubeify manages (in a
  zone read within 30 minutes as active and not paused — a paused zone
  serves its records DNS only; or meant to be and seen unpublished at
  Cloudflare), or to
  resolve only to Cloudflare's addresses (looked up every 10 minutes; a
  failed lookup is unknown, and an observation older than 30 minutes
  counts for nothing), so a DNS-only site never loses its direct visitors
  because of the setting. This fails open for availability: when the
  zone's status cannot be read for 30 minutes (Cloudflare unreachable, the
  token rejected), `auto` stops limiting that zone's names to Cloudflare,
  so 80/443 accept direct connections again until a read succeeds. The
  server's *Origin exposure* report then lists those names as not
  proxied, the connection's page shows each zone's status as last read,
  and a refused token notifies the connection's owner
  (`cloudflare.connection_failing`); set the server's
  Cloudflare-only firewall to `on` to keep 80/443 closed to everyone else
  regardless.
- **Managed Cloudflare records, origin certificates and origin pulls
  (n78).** Kubeify changes only Cloudflare objects this installation
  created: DNS records (stored IDs, or its comment `Managed by Kubeify
  <installation marker>`, A/AAAA/CNAME only), configuration rules (`ref
  kubeify_ssl_<marker>_<connection>_…`), per-hostname origin-pull
  certificates (stored IDs). Objects of another Kubeify installation are
  someone else's; a database cloned to start another installation resets
  its ownership first (new marker, every stored ID forgotten; audited;
  fenced against Kubeify's own Cloudflare passes, and the API requests
  that write to Cloudflare for customer domains, by an advisory lock, so
  no writer works under the old marker or IDs after it, review rounds 3
  and 4). A record nobody marked is adopted only when it already
  points where Kubeify would point the name (same type and content; its
  proxy is kept), otherwise it blocks the name (`conflict`) until someone
  with `domain:manage` (an org's name), instance settings (the instance's)
  or the connection's managers (bulk, per zone) take over exactly the
  records shown, once (audited; the request carries the record IDs shown
  and the database checks them against the current conflict in the same
  statement, so a record swapped in while the dialog was open is never
  taken over; a record added later is a conflict again). Adopting never
  changes behaviour: an orange set stays proxied (one proxied record
  proxies the name), a DNS-only one stays DNS only until the owner
  switches it.
  Every record change, adoption and take-over is audited
  (`cloudflare.dns.sync`, `.remove`, `.take_over_zone`), and so is every
  other write Kubeify makes at Cloudflare on its own (system actor, with
  the connection, zone, Cloudflare's IDs and the reason; second live test
  2026-12-12): Origin CA issuance and revocation (irreversible)
  (`cloudflare.origin_ca.issue` / `.revoke`), SSL rule creation, changes,
  moves and deletion (`cloudflare.ssl_rules.sync`), origin-pull client
  certificates and associations (`cloudflare.origin_pull.sync`), the
  fallback origin (`cloudflare.fallback_origin.set` / `.delete`), customer
  domains at Cloudflare (`cloudflare.custom_hostname.create` / `.delete`)
  and zone settings (`cloudflare.zone_setting.update`). DNS-01 TXT creation
  and removal use `cloudflare.dns.challenge` and omit the challenge value.
  Permission probes rejected by Cloudflare make no change. An org's names are
  managed only with that org's connections (the instance's only under the
  instance's wildcard base, or while the instance has a single org — then
  the instance and that org are the same team, as in n63), and each name
  is written with the connection chosen for it; zone-wide objects (SSL
  rules, origin-pull certificates) are kept per connection for its own
  names, so one org's token never writes another's names. A host is added
  to Kubeify's SSL rule or origin-pull association only right after a
  listing of its records in the same pass found nothing there Kubeify does
  not own (review round 3, Sol H3), so a live site someone else runs at a
  name never inherits Kubeify's strict mode; one already covered keeps
  them while Cloudflare proxies it, even when a conflict appears (shown and
  notified; dropping Full (strict) from a live site could break it, Opus
  N-1), and across a lost Config Rules permission (the rules are kept as
  Cloudflare last answered; Kubeify never removes Full (strict) from a
  name Cloudflare still proxies, review round 4). A `refused` association
  is written later only after the same fresh listing (review round 4, Sol
  H3). An association with someone else's certificate is never
  overwritten or removed (each is read first) unless an admin approves
  replacing exactly that one (audited); meanwhile the edges require no
  client certificate for that name, because Cloudflare presents the other
  certificate there (Sol H4) — the name shows it as a trust conflict.
  Associations are read with SSL and Certificates Read as well (review
  round 4, Sol H4); one Kubeify cannot read at all is unknown: no client
  certificate is required for that name either, and it warns "Origin pull
  unverified" with the missing permission. Such reads rotate over every
  name (50 per pass, least recently read first); one not read within the
  last hour is unknown the same way ("Origin pull not verified yet";
  review round 5, Sol H4). When Kubeify loses write
  authority over a name (a second org appears, the connection stops
  managing DNS or is disconnected) it releases it: nothing is changed or
  deleted at Cloudflare, it only watches whether Cloudflare still proxies
  the name so its Origin CA certificate keeps serving it. A connection
  that fails its check is unknown, not gone: what Kubeify owns stays
  recorded until it works again. Records are deleted only for names that
  are gone while their zone is still listed by their connection: a token
  that stops working or a zone listing that comes back empty never
  removes records, and never forgets them either; an Origin CA
  certificate whose revocation fails stays recorded and is tried again.
  Renewal and deletion retain the old serial until all relevant servers
  acknowledge a later revision or are removed. This can delay revocation
  while a server is offline. A connection that still holds such
  objects is deleted, and an org once they are gone, only with
  `leave_at_cloudflare` and the typed name, after one refusal listing all
  of them (DNS side and customer domains, stuck ones with why), with one
  audit entry naming every object left and its Cloudflare ID; never while
  custom hostnames are still being removed normally (Cloudflare bills
  them; their rows are the only record). Rules are
  changed one at a time through the rule endpoints and kept after any
  other rule that sets the SSL mode (rules of any Kubeify installation,
  which name other hosts, excepted);
  other rules and the zone's own SSL mode are never touched — except by
  the explicit, typed and audited *Set zone SSL to Full (strict)*. A name
  meant to be proxied is never published DNS only: its record is created
  proxied (and an orange name's records are rewritten or added to only,
  review round 4) in a zone freshly read as active and not paused, once a
  recently verified Full (strict), its certificate and its own
  origin-pull association (active, or decided not to come) are in place —
  the same for proxied records taken over or adopted that do not point at
  Kubeify's servers yet: they stay exactly as they are until then (second
  live test 2026-12-12: such a record was repointed before the rule and
  certificate existed, and was served over plain HTTP under the zone's
  Flexible mode) (the
  zone's own mode counts only with a fresh read of the rules that could
  override it; Config Rules Read suffices for that, Sol H8); without a
  way to Full (strict) it stays unpublished (`blocked`, the owner is
  notified). A mixed orange/grey set rewritten into one record keeps an
  orange record until the last call (Sol H1). An explicit wildcard
  route's rule (Cloudflare's wildcard operator matches every depth) waits
  while names with records that are not Kubeify's (by the records at
  Cloudflare, per connection: another owner's name of this installation
  counts, review round 4) live under its base, until an admin accepts exactly those;
  once live, names found later are reported, not a reason to drop it. Full (strict) stays until Cloudflare stopped proxying a name,
  plus 10 minutes. Origin CA
  private keys are generated on the control plane and sealed with the
  owner's data key like every certificate key; Cloudflare only receives the
  CSR; an instance connection issues for an org's name only under the same
  rule as DNS; certificates no proxied name needs are revoked, never while
  a proxied record (also a released one) still uses them. An Origin CA
  certificate is only trusted by Cloudflare, so it never serves a name that
  is not proxied (a DNS only name, or one leaving the proxy, gets Let's
  Encrypt first). Authenticated Origin Pulls: per zone and connection
  Kubeify generates a CA and a client certificate (private keys never
  stored), uploads the certificate for per-hostname AOP and associates its
  proxied names; each edge then requires, by SNI, a client certificate from
  that CA for those names (also Cloudflare's shared `origin-pull.cloudflare.net`
  one while an association deploys, or for an origin with customer
  domains). A direct connection to such a name, or one through another
  Cloudflare account's zone, fails the TLS handshake; grey-cloud names on
  the same edge, passthrough to their owner (which checks end to end) and
  the panel are unaffected. Where the upload is not possible (or while it
  deploys) Kubeify falls back to global AOP (`tls_client_auth`, turned on
  only while a live proxied name relies on it, audited, and set back once
  none does — never one the owner turned on) with the shared certificate, which
  every Cloudflare customer's zone presents, and the name warns that IP
  allowlists and rate limits are only as strong as that (also for a name
  that Cloudflare refused, and for an origin carrying customer domains:
  its domain view says so; a name with someone else's association
  requires no client certificate at all until it is resolved). A client
  certificate is forgotten only once Cloudflare confirmed deleting it, so
  a failed delete never drops another certificate's CA from the edges
  (Sol H9). Not
  covered (known limitation): wildcard routes (`HostRegexp` carries no
  per-host TLS options) and the panel domain (installer's Traefik);
  allowlists and rate limits there are only as strong as the shared
  certificate. Customer domains (n79) on a proxied
  origin need the same certificate (they are listed with their origin; a
  router is protected only when all its names are).
- **Named middlewares (n61) and HTTPS backends (n62).** Typed fields only,
  validated in the API and again by the agent; no raw Traefik options and no
  template characters reach a file. A forward-auth address must be an
  `https://` URL with a public host name or public IP address: the edge is
  attached to every environment network and to the control plane's
  network, so an internal name or a private, loopback, link-local or CGNAT
  address would let one org's middleware query (and copy response headers
  from) another org's containers; with certificate verification a public
  name that resolves to an internal address fails the TLS handshake.
  Basic-auth middlewares are hashed and sealed like domain basic auth
  (`routing.middleware.basic_auth`, bound to the middleware ID). Routes
  using middlewares are never sent to agents of earlier releases (which
  would ignore them). Skipping an HTTPS backend's certificate check is a
  per-domain choice that only affects the hop from the edge to that
  container.
- **The agents' endpoints keep precedence on 443.** The passthrough to the
  edge is the lowest-priority TCP router and explicitly excludes
  `*.kubeify.internal`, the panel domain and the public base URL's host;
  requests without SNI (IP addresses: the GitHub webhook route, the
  bootstrap-time URL) never reach it. Unknown names on the edge get
  Traefik's 404.
- **Panel domain.** Routes the dashboard and `/api` on 443 under the
  instance's own name (certificates from the control plane, D12). The
  bootstrap port can then be closed **for the dashboard**: a router answers
  403 for everything but `/api/v1/ready`; the port stays open for the join
  endpoint. Closing it requires an instance admin, the typed panel domain,
  and a live check from the control plane (a valid certificate delivered to
  every control-plane Traefik, `https://<panel>/api/v1/ready` answering
  with normal certificate verification **and** returning the answer to a
  one-time probe only this installation's database holds — a valid
  certificate and a 200 from some other server the name or a stale DNS
  record points to do not pass); otherwise `412`. `/api/v1/ready?probe=`
  is unauthenticated: it accepts only 16–64 hex characters, answers only
  probes stored in the last two minutes (deleted after each check) and
  reveals nothing else. While it is
  closed, a new panel domain passes the same check before it replaces the
  current one (until then it is served as a *pending* name next to it), so
  a change cannot lock administrators out.
  Recovery from the host: `docker exec <prefix>-server /usr/local/bin/kubeify-server admin
  open-bootstrap` (audited as `instance.routing.open_bootstrap`).
- **Basic auth.** Passwords are hashed with bcrypt (cost 10) when saved;
  the `user:hash` lines are sealed with the org's data key
  (`routing.basic_auth`, bound to the domain ID) and never returned by the
  API (views list user names only). They reach the agent inside the sealed
  `EdgeApplyRouting` command and the edge's routing state file (0600, root).
  Traefik removes the `Authorization` header before the request reaches the
  app. Basic auth over plain HTTP is possible only when the domain's HTTPS
  redirect is turned off; the dashboard says so.
- **IP allowlists and rate limits** use the TCP peer (the real client on
  80 and, through PROXY v2, on 443 of a control-plane host). They are
  checked before basic auth. A CDN or load balancer in front makes its
  addresses the clients: allow those ranges, or leave the allowlist empty.
  The edge sits on every environment network of its server, so another
  tenant's container there reaches it with a private address that an
  allowlist (`10.0.0.0/8`, `172.16.0.0/12`, ...) may cover: a route with an
  allowlist never serves this server's own containers. The agent renders
  it as an exclusive pair of routers with the same rule and priority —
  `… && !ClientIP(<local ranges>)` with the allowlist, and
  `… && ClientIP(<local ranges>)` answering `403` — where the local ranges
  are the subnets of every Docker bridge network on the server and
  loopback (any co-located container connects from one of them, directly
  or through a bridge gateway). A network created later (another tenant's
  first deploy) re-renders the routing at that rollout. Residual: a
  container started on a brand-new network between its creation and that
  rollout's edge update (seconds); Kubernetes ingress allowlists are not
  covered (pods reach the cluster's Traefik from the pod network).
- **Input that reaches Traefik rules** is validated at the API: host names
  (LDH, lowercase, punycode), path prefixes (`[A-Za-z0-9._~-]` segments),
  header names and printable header values (no CR/LF, no `{`, `}` or
  backtick; hop-by-hop and `Host` refused), CIDRs parsed, rate limits
  bounded. Reserved and internal names (`*.kubeify.internal`, `localhost`,
  `local`, `internal`, `test`, …) are refused, as is a name another org
  uses, a wildcard covering one (or the panel domain, the public base URL's
  host, or the instance's wildcard base), a name under another org's
  wildcard or base, a name directly under the instance's wildcard base, the
  instance's or another org's base itself, and the panel domain or public
  base URL's host. One instance-name check (under the same per-name locks)
  serves domain writes, an org's wildcard base (its apex and wildcard) and,
  the other way round, the instance's own writes: a panel domain (or
  pending one) an org already routes, covers with a wildcard or holds under
  its base, and an instance wildcard base an org owns or covers with
  `*.base`, are refused (`409`), so a name the instance takes is never
  served by an org. Generated names skip the instance's names. Generated
  and preview domains keep their host name (only their options change).
  Ownership of a domain is not verified (a TXT-token check is a later
  option).
- **Traefik renders dynamic files as Go templates** before parsing them,
  so a `{{ … }}` in any string would run template actions in the proxy (read
  its environment, add routers for other tenants' names, or break the file
  provider for every tenant on the server). Defense in depth: (1) no user
  string that reaches a Traefik file can contain `{`, `}` or a backtick;
  (2) every file Kubeify writes (edge routing, per-resource services,
  the control-plane routing file) escapes `{{` so the template engine prints
  it; (3) the agent refuses a routing document containing `{{` or any field
  outside its character set before writing anything, and the control plane
  leaves out stored domains that fail the same check (one bad row never
  blocks a server's other domains); (4) a routing change is confirmed only
  when Traefik's file provider holds exactly the expected routers (rule and
  service), services and middlewares, and dynamic files Kubeify did not
  write are removed. The installer's own Traefik files are constants. The
  Kubernetes path (CRDs) is not templated.
- **One tenant cannot stall the server's routing.** A route whose
  environment network does not exist yet (placed, never deployed) is left
  unattached (it answers 503) and reported as a warning; everything else in
  the document still applies. When the installer Traefik's routing file
  (panel domain, the app passthrough on a front door) cannot be written or
  a stale one removed, the revision is *not* recorded as applied: the
  server shows the error and retries.
- **sslip.io-style names** (off by default; instance admins turn them on)
  put the server's public IP into a host name served by a third-party DNS
  service: it learns every lookup, and anyone can guess the names. They are
  served over plain HTTP too. For anything public use a wildcard base.
- **HTTP-01 challenges** are answered by the control plane (certificate
  side); the edge's challenge route carries no middleware and has the
  highest priority. Edges on other servers reach the control plane over the
  mesh (`<overlay>:8445`, a plain-HTTP router for that path only): the edge
  container, unlike workloads, is not on a workload network by default, so
  the workload→mesh firewall drop does not apply to it. A compromised edge
  could therefore reach mesh services that accept plain connections from
  the overlay; the control endpoint still requires mTLS. A control-plane
  host whose mesh status shows no working address keeps its last address
  that worked; with none ever, orders for names routed only on such servers
  wait with "no HTTP-01 challenge path" instead of failing at the CA.
- **Audit.** `domain.create|update|delete|generate`,
  `instance.routing.update`, `org.routing.update`,
  `environment.routing.update`, `server.routing.update`,
  `instance.routing.open_bootstrap`; basic-auth changes are flagged without
  their values.

## TLS certificates (Phase 5)

Per D12 the control plane runs ACME and holds every public certificate;
Traefik's ACME is never used, so no Traefik holds an ACME account key or
DNS credentials.

- **Private keys.** A fresh key per issuance (ECDSA P-256 by default).
  Keys (issued and uploaded) are stored as PKCS#8, encrypted with the
  owner's data key (org, or instance for instance-owned certificates),
  bound to the certificate's ID; no endpoint returns them, they are not
  in audit entries or logs (only fingerprints, SANs, issuer, expiry). They
  leave the control plane only inside a **sealed** `ApplyCertificates`
  command (encrypted at rest in `agent_commands` with the instance data key,
  carried over the agent's mTLS stream) to the servers whose Traefik routes
  the names, and only the certificates for those names. The exception is the
  page of names nothing is linked to (n92): a server keeps the automatic
  certificate of a name it stopped routing (not its renewals), and may get one for a name whose
  DNS points at it.
- **On servers.** Host state `/var/lib/kubeify-agent/edge/certs/` (0700,
  key files 0400, root) and in the edge container
  `/etc/kubeify-edge/certs/` (0400); on control-plane hosts
  `<traefik config>/certs/managed/` (0700, 0400, owned by the Traefik user
  65532). Nothing is world-readable. Files of certificates no longer in a
  server's set are deleted; deleting a certificate removes it from every
  server on the next pass.
- **ACME account key**: one per instance and directory, encrypted with the
  instance data key. The EAB HMAC key (ZeroSSL and similar) is encrypted
  and write-only. Certificates are **not revoked** at the CA when deleted
  (the key never left Kubeify's control); revocation can be done at the CA
  with the account if a key is suspected compromised. Instance admins can
  **forget** the account (Settings → Certificates, typed confirmation: the
  directory's host; audited `acme_account.forget`): the next order
  registers a new account with a new key; the old one stays registered at
  the CA, unused.
- **DNS provider credentials** (AWS keys, TSIG secret; Cloudflare tokens
  are Cloudflare connections since n76, below, with the same rules):
  encrypted with the owner's data key, write-only (the API returns only
  which fields are set), never logged; errors are reported without URLs.
  Managing an org's providers needs `provider:manage`; instance providers
  need instance admin. Instance providers validate instance certificates,
  and org certificates only for names under the instance's wildcard base
  (generated and preview names); every other org name uses the org's own
  providers or HTTP-01, so an org cannot make the instance's DNS
  credentials prove names it picks. Use least privilege: an IAM policy limited to
  `route53:ChangeResourceRecordSets`/`ListResourceRecordSets`/`GetChange` on
  the hosted zone (plus `ListHostedZonesByName` without a configured zone
  ID), a TSIG key allowed to update only `_acme-challenge` names. Route 53
  can assume a role (STS, 15-minute credentials) instead of using the keys
  directly. Records are removed after every validation, successful or not.
- **SSRF.** Cloudflare and Route 53 endpoints are fixed by configuration
  (`cloudflare.api_url`, `certs.route53_endpoint`; answers read up to
  8 MiB for Cloudflare, 4 MiB for Route 53). An org's RFC 2136 server may not be a
  loopback, link-local or metadata address (NAT64 forms included), the
  mesh, the control plane's Docker networks or the control-plane host's
  own addresses; if those networks cannot be loaded the provider is
  refused (`503`, fails closed). Instance admins may point an instance
  provider anywhere, e.g. a local BIND. The DNS-provider HTTP client and
  the sign-in (OIDC/OAuth) client are not behind the SSRF guard and
  honour proxy settings: their URLs are set by instance admins only. The ACME directory is set
  by instance admins only (https). Propagation checks only send DNS queries
  to the configured resolvers and the zone's name servers.
- **DNS-01 propagation checks query name servers the zone's owner
  chooses.** The NS records of a name an org adds decide which addresses
  the control plane sends DNS queries to (UDP/TCP 53, then a TXT lookup of
  `_acme-challenge.<name>`). Those queries are bounded (a few per check,
  `certs.propagation_timeout`, short per-query timeouts, small answers) and
  blind: the answer only decides "the TXT value is there or not", nothing
  is returned to the org. Name server addresses are not filtered (a zone
  may legitimately be served from a private resolver), so an org can make
  the control plane send DNS queries to an address of its choice on port
  53; put the control plane's egress behind a firewall if that matters.
- **DNS-01 records** are remembered in the database while they exist; a
  record an order left behind (the process died mid-order) is removed by
  the certificate reconciler after 30 minutes (retried for up to 7 days).
- **HTTP-01 responder** (`/.well-known/acme-challenge/{token}` on
  `kubeify-server`, reached through Traefik on port 80): unauthenticated by
  design; returns only the key authorization of a live token (public per
  RFC 8555, nothing secret), validates the token's characters, and sits
  behind the router-wide rate limit and Traefik's rate limit on the route.
  Tokens expire after an hour and are deleted after each order.
- **Rate limits (CA).** Every organization shares the instance's ACME
  account, so one tenant must not exhaust its CA limits. Failed orders back
  off from 10 minutes to a day (at least an hour after `rateLimited`);
  automatic orders are created once per routed name. Every new order (first
  issuance, automatic or manual, and every "renew now"/"retry now") takes a
  token from the organization's budget (`certs.org_orders_burst`, 30, refilled
  at `certs.org_orders_per_hour`, 20) under an advisory lock before the CA
  is contacted; without one the order waits (shown as its reason, not a
  failure). Scheduled renewals of issued certificates never wait for the
  budget and run ahead of new orders (their own job fairness key).
  "Renew now"/"retry now" is limited to once a minute and three times a day
  per certificate, whatever its state (failed first orders included).
  ACME orders run in their own job class, one per organization at once, so
  a slow DNS provider cannot hold every slot. This keeps an instance well
  under Let's Encrypt's new-order, failed-validation and
  duplicate-certificate limits. Tests use Pebble or Let's Encrypt staging,
  never production.
- **Uploads** are validated: the key must match the leaf, the chain must
  link (each certificate signed by the next; it is reordered leaf first),
  the certificate must be valid now and cover the names it is assigned to;
  encrypted keys are refused. Uploading needs `domain:manage` at the org.
- **Expiry**: `certificate.expiring` audit events at 21/7/3/1 days (see
  `architecture.md`), before outages (spec §10). A routed name whose first
  order failed three times raises one `certificate.issue_failed`
  notification (until it is issued).

## Customer domains (Cloudflare for SaaS, n79)

- **No certificate for customers' names.** Cloudflare connects to the
  app's own domain (the custom origin: SNI = that name) with the customer's
  name as `Host`; route from any server passes TLS by SNI to the app's
  server, which presents the app's certificate. Customer names exist only
  in the app's HTTP router rules, in the same router as the origin name, so
  they share its TLS options (Traefik's `421` domain-fronting check passes)
  and never become TLS names, certificate orders or passthrough routers.
  A client that sends a customer's name as `Host` straight to a server
  reaches the same app it would through Cloudflare, nothing else.
- **Names.** A customer domain takes the same hostname locks and the same
  instance-name check as a domain: never the panel's name, the public base
  URL's host, an instance or org wildcard base, a name under another org's
  wildcard or base, a name any org routes as a domain or redirect, or
  another customer domain (unique across the instance); and a domain can
  never take a customer domain's name. Ownership of a customer's name is
  proved to Cloudflare (CNAME or TXT pre-validation), not to Kubeify: an
  org can reserve a name it does not own inside Kubeify (as with domains,
  see "Domains"), but Cloudflare only sends it traffic once the name's
  owner points it at the zone.
- **Who.** Switching on/off and choosing the zone and origin need
  `domain:manage` on the resource; the connection must be the resource's
  org's (instance connections: instance admins, and on a single-org
  instance that org's members for zones its own connections lack — the
  same rule as n78's DNS names), checked again for every new customer
  domain and every new SSL exception (an instance connection keeps
  serving only while the single-organization rule holds, unless an
  instance admin chose it — an explicit delegation; existing ones keep
  working and are still removed). Each customer domain is created, polled
  and removed through its settings' connection only, one operation at a
  time (a lease on the row: the API and the sync job never both talk to
  Cloudflare about it); policy — `ssl: full` rules — is written only
  through the connection serving that customer domain's organization, the
  zone's fallback origin only through the connection holding the zone's
  setup, never one organization's token for another's names. Customer domains need
  `custom_hostname:manage` (reads also `resource:read`). Caps per resource
  and org bound what a leaked app token can cost at Cloudflare ($0.10 per
  domain beyond 100). Every change is audited.
- **Cloudflare objects.** Kubeify only adopts, changes or removes what
  this instance created, by proof, never by name alone:
  - *Custom hostnames*: Cloudflare's ID as answered to Kubeify's create.
    Kubeify looks the name up before every create: one already there is
    someone else's (refused, nothing sent). The pre-check's moment and the
    latest moment the request can answer are recorded before it, the real
    answer after; without an ID (a lost answer, a crash, a duplicate
    answer) a custom hostname found under the name is **never** taken by
    matching (review round 3, Sol H5: another operator or installation can
    create the same name with the same settings in the same minute): the
    row is a `conflict` that shows the candidate's ID and settings, and
    Cloudflare's object is never touched by Kubeify on its own; the owner
    may say it is the app's ("This is ours", `domain:manage`, bound to the
    Cloudflare ID shown) or forget it ("Not ours"), both audited (custom
    metadata, a better marker, is Enterprise-only). A removal without an
    ID that finds one waits for the same choice instead of deleting it.
  - *Fallback origin*: its name carries this installation's marker (n76's
    random installation marker, the same one record comments and rule refs
    carry; `kubeify-saas-fallback-<marker>.<zone>`), but a fallback origin
    is Kubeify's only after Cloudflare answered Kubeify's own `PUT`, with
    the identity Cloudflare returned (its creation time; review round 3,
    Sol H5), and cleanup removes it only while it still has that identity
    — never inferred from the name or the records there. The attempt is
    stored before the `PUT` (review round 4): while its outcome is
    unknown the zone row and the record stay, and cleanup reads the
    setting first — one naming the attempted record is still not
    Kubeify's (an operator may have set the same one since; review round
    5), someone else's is kept, an unreadable one is tried again. One
    without a confirmed identity is kept with its record and shown for
    review; only the owner's explicit, audited "This is ours — remove it"
    removes it.
    Another installation's or the owner's is used and never changed or
    removed. A connection no longer eligible for the organization creates
    no zone setup, publishes no fallback record and sets no fallback
    origin (Sol H6), and never creates the fallback record again once it
    is gone (review round 4; the setup shows `fallback_record_missing`);
    it still reads and cleans up what exists.
  - *SSL rules*: only rules whose `ref` starts with this installation's
    and the connection's `kubeify_saas_full_<marker>_<connection>_` (see
    "SSL mode").
  Switching customer domains on lets the chosen connection write the one
  fallback record even when it does not manage DNS otherwise. Removal is
  retried until Cloudflare confirms it, and the rows are the only record of
  what to remove: neither their connection nor their org can be deleted
  meanwhile (`409`, foreign keys `RESTRICT` as a backstop); a zone setup
  another connection's customer domains still use moves to that
  connection. A failed lookup or removal is never taken for "gone". Only
  when a removal can no longer succeed (the token refused, the zone gone
  from the account, or failing for more than a day) may the owner delete
  the connection or org anyway (`leave_at_cloudflare`, the name typed),
  which leaves them at Cloudflare — still billed, still sending visitors to
  the app's servers — and lists them with their Cloudflare IDs in the
  audit entry. Deleting an app or an org's projects removes their customer
  domains at Cloudflare.
- **Visitors' addresses.** Customer traffic always comes from Cloudflare;
  customer names count as proxied for the Cloudflare-only firewall, and the
  instance is behind Cloudflare once a managed record (Kubeify's fallback
  record included) is proxied, else the setup check asks for "Behind
  Cloudflare" (n77) so allowlists and rate limits see the visitor.
- **SSL mode.** Kubeify's per-host Full (strict) rules (n78) never cover
  customer names (their `Host`). Each active customer domain is checked
  end to end: the control plane resolves the name itself and connects
  only when every address is Cloudflare's (to one of them; no redirects,
  at most 8 KiB read), asking for a fresh nonce on
  `/.well-known/kubeify-origin-check/`, which the edges route for customer
  domains to the control plane; only the HMAC of the name and nonce under
  the installation's key (never cached) counts as reaching the app.
  Cloudflare's `526` counts only as Cloudflare's structured error (an app's
  own `526` does not), and only on two checks at least 10 minutes apart;
  then Kubeify writes its own rule `ssl: full` for exactly that customer
  domain (`http.host in {…}` of the customer domains with the exception,
  per connection), never the zone's mode, other names or other customer
  domains, notifies the org and audits it; the owner can remove it per
  customer domain. A customer who controls their name's DNS can make
  Cloudflare answer `526` for it (their own zone in front), which relaxes
  only their own name. Full still encrypts Cloudflare → origin; what it
  gives up is the name check, for names Cloudflare only routes to the
  app's own domain (the custom origin) anyway. The proof route answers
  only customer domains Kubeify has and reveals nothing secret.
- **Shared origin-pull trust.** An origin domain with customer domains
  accepts Cloudflare's shared origin-pull certificate besides Kubeify's
  own (Cloudflare does not document which it presents for custom
  hostnames), so its IP allowlist or rate limit is only as strong as
  Cloudflare's shared trust boundary: the setup (`origin_ip_restrictions`)
  and the switch-on dialog say so.

## Cloudflare connections (n76)

- **The token** is pasted once, verified with Cloudflare before anything
  is stored (a refused token is not saved), encrypted with the owner's data
  key (context `cloudflare_connection.token`, bound to the connection's
  ID), write-only (no response, log or audit entry contains it; the
  client's `Debug` redacts it) and erased when the connection is deleted.
  A token migrated from a Cloudflare DNS provider stays sealed in the
  provider's format (context `dns_provider.credentials`, same ID) until its
  first successful check reseals it; replacing the token reseals at once.
- **Who.** An org's connections need `provider:manage` to see or change;
  instance connections need instance admin; another org's connection
  answers `404`. The DNS-01 rule of DNS providers applies: an instance
  connection validates instance certificates and org names only under the
  instance's wildcard base — and, while the instance has a single org, that
  org's names whose zone none of its own sources hold (n78). Every change is audited; checks are audited as
  `cloudflare_connection.check`, alerts as system entries.
- **Least privilege.** The token needs only zone-level permissions (Zone
  Read, DNS Edit, SSL and Certificates Edit, Config Rules Edit, Zone
  Settings Edit), on the zones Kubeify should manage; Kubeify never asks
  for account-level or "API Tokens" permissions. Missing permissions only
  disable the features that need them (shown per zone).
- **Checks change nothing.** Capabilities are probed with requests
  Cloudflare must refuse — an `A` record whose content is not an address,
  an Origin CA request whose CSR is not one, a ruleset whose expression
  does not parse, a zone setting value that does not exist, an empty custom
  hostname — so a token's permission shows as `403` versus a validation
  error. Should Cloudflare ever accept one, Kubeify deletes what it
  created and logs it. DNS records Kubeify creates carry the comment
  `Managed by Kubeify…`; later phases never touch records or rules without
  Kubeify's marker.
- **Bounded calls.** Answers are read up to 8 MiB, lists up to 20 000
  items (more is an error, never a silent cut); `429` and temporary
  failures of repeatable requests are retried a few times with backoff,
  honouring `Retry-After` up to 60 s. The client follows no redirects.
- **Cloudflare's address ranges** come from `GET /ips` (no token) and are
  accepted only when every entry parses, both families are present and no
  range is wider than /8 (IPv4) or /16 (IPv6) or touches private or
  special-use space (the same check routing documents and agents apply,
  `cloudflare_ips::range_problem`): the list decides who may
  reach servers whose firewall admits only Cloudflare, so a broken or
  hostile answer must not open it. A failed or refused fetch keeps the last
  good list (or the built-in one); a change raises `NOTIFY
  kubeify_cloudflare_ips`, on which every instance re-syncs the edges'
  trust, the Cloudflare-only firewalls and the panel's
  `CF-Connecting-IP` trust.

## Kubernetes workloads (Phase 6)

**Two layers enforce runtime policies** (`crates/server/src/k8s/policy.rs`),
so neither a renderer bug nor an override patch can run what a policy
blocks:

1. *Pod Security Admission* labels on each environment's namespace:

   | Runtime policy (project) | `enforce` | `warn` / `audit` |
   |---|---|---|
   | privileged, host network, host path and runtime socket rules on (default) | `baseline` | `baseline` |
   | … plus `block_root_user` | `baseline` | `restricted` |
   | any of those four rules off (only on a cluster dedicated to the org; see the instance ceiling above) | `privileged` | `privileged` |

   `restricted` is never enforced on a namespace: one-click databases share
   it and are exempt from `block_root_user` (their images start as root and
   drop privileges).
2. *Kubeify's own check* of every pod template it applies (after override
   patches), the same rules as Docker mode read from the pod spec:
   `privileged`, added capabilities outside the `baseline` set, unmasked
   `/proc`, unconfined seccomp or AppArmor (pod or container level),
   sysctls outside the `baseline` safe set, Windows `hostProcess`
   (`block_privileged`); `hostNetwork`,
   `hostPID`, `hostIPC`, `hostPort` (`block_host_network`); `hostPath`
   volumes (`block_host_path_mounts`) and runtime sockets
   (`block_docker_socket_mounts`, checked separately); `runAsUser: 0`,
   `runAsNonRoot: false`, a container without effective `runAsNonRoot`, and
   `allowPrivilegeEscalation` (`block_root_user`, per kind).

Rendered pods always get `seccompProfile: RuntimeDefault`,
`allowPrivilegeEscalation: false` (unless privileged is allowed and asked
for), no service links, and the `kubeify-workload` ServiceAccount with
`automountServiceAccountToken: false` (a resource opts in with
`kubernetes.service_account_token`; the account has no RBAC bindings).
Under `block_root_user` pods run with `runAsNonRoot` and every capability
dropped. A user name (not `uid[:gid]`) cannot be mapped to `runAsUser`; with
`runAsNonRoot` the kubelet then refuses images whose user is not numeric.

**Network isolation.** Each environment's namespace gets
`kubeify-default-deny` (no ingress), `kubeify-allow-same-namespace` and
`kubeify-allow-ingress` (from the cluster Traefik's namespace — or, on an
imported cluster that keeps its own Traefik, that controller's namespace).
Published ports add a per-resource policy admitting any source on exactly
those ports. Tested end to end: a pod of another project's namespace cannot
reach a Service the same namespace can. **Egress** (since Phase 10 review
B #2): `kubeify-egress` lets pods open connections to pods of their own
namespace, to the cluster DNS (`kube-system`, `k8s-app: kube-dns`, port
53) and anywhere else **except** the cluster's pod and Service networks
(other namespaces: other tenants, Longhorn's unauthenticated manager API,
the ingress controller's pods), Kubeify's mesh (the nodes' API server,
kubelets, agents and relay) and cloud metadata (`169.254.0.0/16`,
`100.100.100.200`, `168.63.129.16`, `fe80::/10`, `fd00:ec2::254`,
`fd20:ce::/48`), plus Tailscale's ranges (`100.64.0.0/10`,
`fd7a:115c:a1e0::/48`) on a Tailscale mesh. What stays reachable: the
internet, the nodes' own public and LAN addresses (and what listens
there), and other machines of the LAN or VPC, Docker's default address
pools (`172.16.0.0/12`, `192.168.0.0/16`) included: pods and Docker-mode
workloads on one node are kept apart by the host firewall (see "Pods and
Docker workloads on one node"), not by the egress policy. Residual: k3s's policy controller (kube-router) programs a new
pod's rules a few seconds after the pod starts, so a pod's first seconds
are not yet filtered (the host firewall's mesh and metadata rules apply
throughout). Longhorn is installed with its chart's own NetworkPolicies
(`networkPolicies.enabled`, k3s flavour); existing clusters get them with
"Reinstall components". An imported cluster's pod and Service networks
are recorded at import: detected (the nodes' `podCIDR`s, the
`ServiceCIDR` objects, the k3s defaults for a detected k3s) or required as
`cluster_cidr`/`service_cidr`. Clusters imported before that (no networks
recorded) get the metadata and mesh exceptions only. A brand-new
namespace is unfiltered until its policy objects exist (they are applied
with its first deploy), on top of the per-pod start-up gap above.

**Quotas.** Kubeify enforces its quotas before every deploy (unchanged).
The namespace also gets a ResourceQuota (`limits.cpu` and `limits.memory`
at **twice** the Kubeify quota — rolling surges and blue-green run old and
new pods side by side — and `requests.storage` at the quota) and, with a CPU
or memory quota, a LimitRange giving containers without limits a default.
These cap what an override patch or a pod outside Kubeify's accounting
could take.

**Override patches** (`crates/server/src/k8s/overrides.rs`). Per resource,
JSON Patch or merge patch, at most 32 × 64 KiB, validated against an
**allow-list** (since the Phase 6 review; a deny-list let patches re-point
IngressRoutes at other orgs' domains, add Service `externalIPs`, mount any
Secret of the namespace, swap images, set `priorityClassName` and turn
Middlewares into `forwardAuth` probes). The patched object is compared
with the rendered one field by field; every changed field must be one of:

| Kind | Patchable |
|---|---|
| every kind | `metadata.annotations` and `metadata.labels`, except reserved keys: prefixes of Kubeify (`kubeify.dev`), Kubernetes (`kubernetes.io`, `k8s.io`, e.g. the ingress class, AppArmor, kube-proxy labels), Traefik (`traefik.io`, `containo.us`, anything with `traefik`), k3s/ServiceLB (`cattle.io`, `k3s.io`) and MetalLB, and keys without a prefix that name one of those owners (`traefik-…`, `kubeify-…`); `app.kubernetes.io/*` labels are allowed except `managed-by` |
| Deployment, StatefulSet, CronJob | pod template annotations and labels (same rules); per container `resources` and probe timing (`initialDelaySeconds`, `periodSeconds`, `timeoutSeconds`, `failureThreshold`, `successThreshold`); `terminationGracePeriodSeconds`; `affinity` (no `node-role.kubernetes.io/*` keys, no `matchFields`, no *required* node affinity on node-identity keys — `kubernetes.io/hostname`, `k3s.io/hostname`, `k3s.io/internal-ip`/`external-ip`, `kubeify.dev/server-id` — and no pod (anti-)affinity term with `namespaces` or a `namespaceSelector`); `topologySpreadConstraints`; `tolerations` (none for every taint, `node-role.kubernetes.io/*`, `CriticalAddonsOnly`, `node.kubernetes.io/unschedulable` or Kubeify taints) |
| Deployment | `strategy.rollingUpdate.maxSurge` / `maxUnavailable`, `revisionHistoryLimit`, `minReadySeconds`, `progressDeadlineSeconds` |
| StatefulSet | `revisionHistoryLimit`, `minReadySeconds` |
| CronJob | `successfulJobsHistoryLimit`, `failedJobsHistoryLimit` |
| HorizontalPodAutoscaler | `metrics` (no `External` metrics), `behavior` (not `scaleTargetRef`, not the replica bounds) |
| PersistentVolumeClaim | `resources.requests.storage`, increases only (applied when the class allows expansion) |

Everything else is refused with the JSON pointer and a reason
(`field_not_patchable`, `annotation_reserved`, `label_reserved`,
`toleration_refused`, `affinity_refused`, `metric_refused`,
`storage_shrink`): images, commands, arguments, environment, `envFrom`,
volumes and mounts, security contexts, ServiceAccounts and token mounts,
host aliases, DNS settings, `priorityClassName`, `runtimeClassName`,
`nodeName`, `nodeSelector`, init and ephemeral containers, replicas and
selectors; any change to a Service's spec (type, `externalIPs`,
`externalName`, load balancer fields, node ports, traffic policy, selector,
ports), to an IngressRoute's spec (`match`, routes, TLS, entry points,
services, priority), to a Middleware, NetworkPolicy or PodDisruptionBudget
spec. Secrets, ConfigMaps, the namespace, its ServiceAccount, quotas and
limit ranges cannot be targeted at all. A merge patch replaces lists
whole, so container fields need a JSON Patch. A patch saved for one
track's workload (`Deployment/<slug>-blue`, `-green`, `-canary`) is stored
as the main workload's, and each track runs **its own release's** patches
(the canary the new release's, the stable track the current one's, each
color its own), so a strategy change or a canary never runs without the
patches its release was approved with.

After the allow-list the patched objects pass the runtime policy check
above and the **final checks of the rendered set** (`check_rendered`,
also on every deploy and reconciler pass whatever produced the objects):
every container image is one of the releases' images (pinned by digest
under `require_pinned_digest`), pods reference only Secrets rendered for
the resource, Services never carry `externalIPs`, an `externalName`,
a requested load balancer address, source ranges or class, and pods are
scheduled by the tenant rules below (no `nodeName`, no node selector or
required node affinity on node-identity keys, nothing on
`node-role.kubernetes.io/*`, none of the refused tolerations, no pod
affinity across namespaces). Deploys also
check the allowed sources (images) again on what they apply. Validation
then runs a server-side `dryRun=All` apply of the patched objects when the
namespace exists. Saving needs `resource:update` and is audited
(`resource.kubernetes_overrides` with before/after); patches take effect
with the next deploy, so approvals in protected environments cover them.
A release whose stored patches cannot be read fails instead of running
without them.

**Scheduling in the resource spec** (`kubernetes.scheduling`) follows the
same rules as the override patches, from one rule set
(`kubeify_core::deploy::kubernetes::refused_toleration` and
`refused_node_key`, used by both): `node_selector` (a required selection)
refuses `node-role.kubernetes.io/*` and the node-identity keys
(`kubernetes.io/hostname`, `k3s.io/hostname`, `k3s.io/internal-ip`,
`k3s.io/external-ip`, `kubeify.dev/server-id`); `preferred_node_labels`
refuses `node-role.kubernetes.io/*` only (a preference does not pin);
`tolerations` refuse an empty key with `exists` (every taint),
`node-role.kubernetes.io/*`, `CriticalAddonsOnly`,
`node.kubernetes.io/unschedulable` and any key containing `kubeify`
(`node_key_refused`, `toleration_refused` on save). Before, the spec only
checked syntax and the renderer copied these into every pod template, so
a tenant could tolerate every taint and pin pods to a control-plane
server. The final checks above repeat the rules on the rendered pod specs,
so a release saved before them is refused whenever it would be applied
again (a deploy, the reconciler) instead of being re-applied as it was.

**Preemption.** Every environment namespace gets a `kubeify-priority`
ResourceQuota of zero pods scoped to the PriorityClasses above the
cluster's default (the `globalDefault` class's value, else 0;
`system-cluster-critical` and `system-node-critical` always): no pod in a
tenant namespace can preempt other tenants' pods or the cluster's own,
whatever created it.

**Service addresses (CVE-2020-8554).** Provisioned clusters' API servers
run the `DenyServiceExternalIPs` admission plugin (with k3s's
`NodeRestriction`); servers installed earlier get it on their next
`reconfigure` or upgrade. Kubeify never renders `externalIPs` and refuses
published ports below 1024 or in the reserved set (6443, 8443–8448, 10250,
…), so no Service — LoadBalancer addresses included — can capture a node's
traffic to the control plane's mesh entrypoint (the registry token realm,
`http://<mesh address>:8445`). Imported clusters: enable the plugin
yourself.

**Routes in the cluster.** IngressRoute `match` rules and Middleware
options are built only from routes that pass `HttpRoute::validate()` (the
Phase 5 validators: host names, path prefixes, header names and values,
basic-auth lines, CIDRs — no backticks, braces or quotes); a route failing
it is skipped with a warning. A renderer test checks that a hostile host,
path, header or auth line cannot change a rule or add a route.

**Secrets in the cluster.** Secret variables, secret files, basic-auth lines,
TLS keys and pull credentials become Kubernetes Secrets (stored as the
cluster stores Secrets — encrypt them at rest in the cluster if that
matters). The YAML view and the API never return their values (redacted).
Without `env:read` the YAML view also hides the values of the ConfigMaps
that become environment variables (`envFrom` / `configMapKeyRef`), as
deployment snapshots do; names stay visible.
Pod logs read from the cluster and collected into the store are scrubbed of
the release's secret values like agent logs.

**Pod terminals** use the same permission (`terminal:open`), limits (5 per
user, 15 min idle, 8 h), audit entries (with cluster, namespace and pod) and
optional encrypted recording as container terminals; only pods labelled with
the resource's ID can be opened. **The claim browser** is read-only: a
helper pod mounts only the claim, read-only, runs `find`/`stat`/`head` with
argument vectors on normalized paths, has no service account token, drops
every capability except `DAC_OVERRIDE` and ends after ten minutes. It is
the documented exception to Kubeify's pod check: it runs as root (with
only `DAC_OVERRIDE`, so it can read files of any owner on the claim),
Kubeify's own pinned image, a fixed command, the runtime's seccomp profile,
no privilege escalation and the namespace's egress policy.

**Names in a namespace.** Resources of an environment share its
namespace, and Kubeify derives object names from slugs (`<slug>-public`,
`-blue`, `-green`, `-canary`, `-pull`, `-env`, …). Slugs ending in one of
those suffixes are refused in Kubernetes environments, and every apply
(deploy and reconciler) first checks that no object it renders already
belongs to another resource of the namespace (`apply::foreign`), so one
resource can never take over another's Service selector or routes.

**Leftovers.** A first release that fails removes the objects it applied
(claims stay; nothing would otherwise find them). A resource's teardown
works without a recorded release (it uses the environment's cluster). Hard
deletes record what to remove (`k8s_purges`, written by triggers on
`resources` and `environments`, so every purge path is covered and a
database restored from an older backup never deletes what it did not
record): the k8s leader removes a purged resource's objects and claims, and
a purged environment's whole namespace — only a namespace labelled as
Kubeify's for that very environment.

**Cluster access.** Kubeify talks to the API server with the credentials the
clusters half holds (`ClusterAccess`); workloads never see them. Field
manager `kubeify`, force only on the fields it renders; it never deletes an
object without both `app.kubernetes.io/managed-by=kubeify` and the
resource's ID label.

## Kubernetes clusters (Phase 6)

**Cluster exposure (D7).** Provisioned k3s binds the API server
(`bind-address`/`advertise-address`), the kubelet (`address`), etcd (node IP)
and flannel's VXLAN (`flannel-iface`) to the node's **mesh address**;
kube-proxy's health and metrics endpoints stay on loopback; pod traffic
between nodes is VXLAN inside the mesh (WireGuard encrypts it). The API
server reaches kubelets directly over the mesh (`egress-selector-mode:
disabled`). The VXLAN socket is a kernel socket on every address; the host
firewall drops it everywhere but the mesh interface, like every other
non-public port. Kubeify reaches the API at `https://<mesh address>:6443`
from the control plane (D9: the control plane never runs in the cluster).

**Pods and Docker workloads on one node.** A k3s node may also run
Docker-mode workloads. Docker before 28 routes to unpublished container
addresses (Kubeify supports Docker from 24.0), and kube-proxy DNATs a
Service address such as `10.43.0.1:443` (the API server) to its endpoint
before the host firewall's mesh guard, which matches the *original*
destination, sees it. So the host firewall, in the `forward` chain on
every backend and before any bridge is trusted, drops **new connections
between the pod interfaces and the bridges of Kubeify's workload, stack
and build networks in both directions**, except DNATed connections to
public ports (reachable from the internet anyway); and in `input` and
`forward` it drops those bridges' connections whose original destination
is the cluster's **Service network** (recorded at install, k3s's
`10.43.0.0/16` when an older install did not record it). Established
connections are unaffected. These rules are what isolates pods from
Docker-mode workloads: the namespaces' egress policies do not exclude
Docker's address pools (`172.16.0.0/12`, `192.168.0.0/16`), so pods keep
reaching LAN and VPC machines in those ranges (e.g. AWS's default VPC
`172.31.0.0/16`, a home LAN in `192.168.0.0/16`). Residual: a container
address on *another* host is not covered by these rules; it is reachable
from a pod only if the network routes those ranges to that host, as it
would be from any machine there.

**Host firewall.** A k3s node's pod interfaces (`cni0`, `flannel.1`) are
trusted like container bridges (pods reach the host and leave through
NAT; DNATed Service traffic is not mistaken for a Docker-published port),
but they reach the mesh overlay **only** on the API server and kubelet
ports (6443, 10250: node addresses are mesh addresses, and pods such as
metrics-server or anything calling the API by node IP need them); the rest
of the mesh (the control endpoint, the managed registry, other nodes'
services) is dropped — with one exception, port 8448: the agent's
HTTP-01 relay on each node's mesh address (below), the narrowest way for
the cluster's Traefik pods to reach the challenge responder: what crosses
it is a challenge `GET` rebuilt from a base64url token, and what comes
back is a key authorization (public by design), nothing else. The relay
serves at most 64 connections at once and 8 per source address, and a
client has 2 s to send its request head. Its slots are shared fairly: 64
in all, 6 per source address, 24 per source network (an IPv4 /24 — one
node's pod range — or an IPv6 /64), and once only 16 are left a source
already holding two is refused, so a new source (another node's Traefik)
still gets in while others hold many. Tenant pods cannot reach it at all
under the namespaces' egress policy (the mesh is excluded); the limits are
the second line. **Cloud metadata**: the host firewall drops forwarded
traffic from every container and pod bridge (Docker and k3s alike) to
`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fd20:ce::/48` and
`168.63.129.16` (except DNS on port 53, which Azure hosts resolve through).
Containers and pods still reach services the host itself listens on (its
public and LAN addresses: the bridges are trusted towards the host) and
other machines of its networks; on the mesh only the ports above.
**Published ports** of the cluster's resources (the `-public` Services:
ServiceLB, MetalLB or node ports) are opened on every node's firewall: the
control plane keeps a per-cluster registry of them (`K3sInstall.public_ports`,
sent by a `reconfigure` operation when it changes), built from each
resource's **deployed** release (never a saved, undeployed spec), leaving
out any port the checks below refuse and counting stopped resources (their
`-public` Service keeps its node port); saves in Kubernetes environments
refuse those ports too; it refuses a deploy
that would publish a port another resource of the cluster already
publishes, a reserved or privileged one, or — on clusters without a load
balancer — one outside the node port range (30000–32767). In that range
the node port is the published number on every cluster, so the port
answers on every node. ServiceLB answers only on nodes labelled
`svccontroller.k3s.cattle.io/enablelb=true`; every provisioned node carries
the label explicitly (`false` on control-plane hosts, whose 443 belongs to
the installer's Traefik), because with no labelled node ServiceLB would
take every node.

**Binaries.** Only versions in the pinned catalogue
(`kubeify_core::cluster::k3s::RELEASES`, each release's own
`sha256sum-<arch>.txt` values) are installed. The control plane sends the
checksum, and the agent checks it against **its own** compiled-in copy of
the catalogue before downloading, so a control plane cannot make an agent
run another binary; the download (GitHub releases or a mirror,
`clusters.k3s_download_url`) is verified before it is renamed into place.
There is no `curl | sh`.

**Join tokens.** Each cluster has a random server token (joins
control-plane nodes) and a separate agent token (joins workers only), 32
bytes each, encrypted with the instance data key and bound to the cluster
ID. They travel only inside **sealed** agent commands (payload encrypted in
`agent_commands`) and land in 0600 files that `config.yaml` references
(`token-file`, `agent-token-file`): never on a command line, in the unit
file or in logs (the agent drops journal lines mentioning tokens from error
messages). Joining nodes get the secure form `K10<CA hash>::<user>:<secret>`
and verify the cluster CA before trusting it.

**Kubeconfigs.** The first server's admin kubeconfig comes back **sealed**
to a one-time X25519 key held in the provisioning job's memory (the command
result row holds only ciphertext); Kubeify uses it once to create its own
service account (`kubeify-system/kubeify-control-plane`), requests a
**short-lived token** for it (TokenRequest, 90 days asked; the expiry the
API server grants is recorded) and stores a kubeconfig for that token,
encrypted (`cluster.kubeconfig`, instance data key, bound to the cluster
ID). No `service-account-token` Secret exists in the cluster: the ingress
controller reads Secrets cluster-wide (TLS and basic-auth Secrets), and a
compromised Traefik must not find Kubeify's token among them. The clusters
leader renews the token with itself 30 days before it expires (a Role lets
the account request tokens for itself only). Clusters provisioned with the
long-lived Secret token move over on their next `reconfigure` (queued
automatically): the first server hands over its admin kubeconfig sealed
again, Kubeify mints a token with it and deletes the Secret. **Expired or
rejected tokens** recover the same way: when the control plane stayed down
past the token's expiry (so the leader could not renew it with itself), or
the API server answers `401` to it (revoked, account recreated), the
clusters leader queues a `reconfigure` even though the cluster then reports
unreachable; it reconfigures a server node first, which hands over its
admin kubeconfig sealed, and Kubeify mints and stores a new token (cluster
event: why). A reconfigure that could not reissue the token fails and is
retried every 10 minutes. Imported clusters replace their kubeconfig
through the API (`PUT /clusters/{id}/kubeconfig`). k3s's
own admin kubeconfig stays on the node (0600). Imported kubeconfigs are
validated before use: inline material only (a token, or a client
certificate and key; an optional CA bundle and TLS server name); exec
plugins, auth providers, local file references, proxies, impersonation,
basic auth and `insecure-skip-tls-verify` are refused naming the field; the
stored copy is a normalized kubeconfig with only the chosen context.
Kubeconfigs are never returned by the API and never logged.

**Kubeify's role in provisioned clusters** (since the Phase 6 review; see
`control_plane_cluster_role`): the `kubeify-control-plane` ClusterRole,
not `cluster-admin`. It covers the kinds Kubeify renders, namespaces,
nodes (cordon, labels, removal), pods with logs, exec, attach, eviction and
proxy, EndpointSlices and Traefik's objects, the add-ons (CRDs, Traefik's
ClusterRole and binding, k3s HelmCharts, MetalLB pools), backup runners'
Roles, and reads of storage and priority classes, events and metrics. It
has no wildcard group or verb, no `escalate`, `bind` or `impersonate`, no
node proxy, CSRs or admission webhooks. It may request service account
tokens (its own renewals; the per-run backup accounts of Phase 7, whose
grant is tested under this role). What stays broad,
by necessity: Secrets, pods and exec cluster-wide, CRDs and ClusterRoles,
and HelmCharts — the k3s Helm controller installs charts with its own
cluster-admin rights, so this credential is still powerful and is kept
encrypted, mesh-only and out of every API answer. Clusters provisioned
before keep their `cluster-admin` binding until they are provisioned again
(Kubeify does not downgrade its own access in place: a missing rule could
lock it out for good); their next `reconfigure` still replaces the
long-lived token. The cluster page shows which: "Kubeify's access" is
*Scoped role* or *cluster-admin* (from the RBAC self-check: whether the
credential may impersonate), with the token's renewal date.

**Shared clusters: the trust model.** A cluster shared by several orgs is
one security boundary for host access: any pod that escapes to a node
(privileged, host paths, host network) can read k3s's admin credentials
and every namespace. Kubeify therefore never lets an org's policy loosen
those rules on a shared cluster (the instance ceiling above); namespaces,
NetworkPolicies (ingress and egress), Pod Security `baseline`, quotas, the
priority quota, the override allow-list and the rendered-set checks
separate the orgs. A cluster dedicated to one org (`dedicated_org_id`)
takes only its environments and may run its privileged workloads. Kernel
and container-runtime escapes are out of scope, as in Docker mode.

**Imported clusters keeping their own Traefik.** `install_ingress: false`
is accepted only with the controller's namespace and ingress class and
only when the cluster serves the `traefik.io/v1alpha1` IngressRoute and
Middleware CRDs and a Traefik pod runs in that namespace; tenant
NetworkPolicies then admit that namespace and routes carry its class.
Kubeify does not configure that controller (cross-namespace references,
default certificate, metrics are its owner's).

**API server addresses (SSRF).** An imported (or stored) API server URL
must be `https://`; its host is resolved and every address checked: no
loopback, unspecified, multicast, link-local or cloud metadata address
(AWS, GCP, Azure, Alibaba; IPv4-mapped forms too), not the control plane's
internal Docker network, unless an instance admin allowlists it
(`deploy.allowed_internal_hosts`). The mesh and ordinary private networks
are allowed (that is where clusters are). The client connects to the
checked address and verifies TLS against the original name, so the name
cannot be rebound to another address between the check and the
connection.

**Permissions.** Cluster lifecycle (provision, import, nodes, upgrades,
deletion) needs `instance:servers`; reading clusters needs
`instance:servers` or an org-level `server:read`; binding an environment
needs `settings:manage` on it. Every change is audited (`cluster.provision`,
`cluster.import`, `cluster.kubeconfig.replace`, `cluster.update`,
`cluster.addons.install`, `cluster.node.add`, `cluster.node.cordon`,
`cluster.node.uncordon`, `cluster.node.drain`, `cluster.node.remove`,
`cluster.node.update`, `cluster.upgrade`, `cluster.operation.cancel`,
`cluster.uninstall`, `cluster.delete`, `environment.runtime.update`). A
server that is a cluster node cannot be removed from the pool until it left
the cluster (`server_in_cluster`). Clusters are shared by the pool: an org
bound to a cluster shares its nodes with other orgs bound to it (namespaces,
NetworkPolicies and quotas are the workloads half's isolation; dedicated
clusters per org are the stronger option).

**Kubeify's installs.** Traefik in `kubeify-system` (Pod Security
`restricted`): non-root, read-only root filesystem, all capabilities
dropped, no dashboard, no ACME, CRD provider limited to same-namespace
references (`allowCrossNamespace=false`,
`allowExternalNameServices=false`). MetalLB and Longhorn come from their
upstream charts (pinned chart versions) through k3s's Helm controller.

**Pulling Kubeify-built images on nodes.** Each provisioned cluster has
its own node credential for the managed registry (random 256 bits; stored
as SHA-256 and sealed under the instance data key bound to the cluster;
sent only in sealed `K3sInstall` commands; written to `registries.yaml`
0600 on each node). It can only be exchanged at the token endpoint for
**pull** tokens (five minutes, ES256, `sub` = `cluster:<id>`) of the
repositories of live resources in environments bound to *that* cluster —
never another cluster's, another org's or an unbound resource's; push and
other actions are never granted (dropped scopes are audited as
`refused`). The endpoint `/registry/token` is routed only by the
control-plane Traefik's `mesh` entrypoint (no public entrypoint routes
`/registry/`), is rate limited there (20/s) and in the server (120/min per
client address and per credential), compares credentials in constant
time and audits every issuance and refusal (`registry.token.issue`,
`registry.token.denied`). It speaks plain HTTP on the mesh, like the
HTTP-01 mesh route: the mesh itself is encrypted and peer-authenticated
(WireGuard or Tailscale), and pods and workload containers never reach
that port (host firewall); a node holding the credential reads it from its
own `registries.yaml` anyway. *Residual*: anyone with root on a node of the
cluster can pull that cluster's images — the images that node runs.
Rotation every 30 days (`clusters.registry_credential_rotation`) rewrites
the nodes one at a time (k3s restarts on each; running pods are kept) and
expires the previous credential once all have the new one (at the latest
after 7 days); deleting a cluster revokes its credentials in the same
statement that marks it deleted.

**Imported clusters and the managed registry.** Imported clusters get no
node credential: their nodes are not on the mesh and do not trust the
internal CA, so the managed registry (mesh-only, D7) is out of their reach
by design. Deploying a managed-registry image to an imported cluster is
refused with a plain reason; such orgs set an external registry (`PUT
/orgs/{id}/registry`), whose credentials become per-resource
`dockerconfigjson` pull Secrets (`decisions.md`, 2026-12-03 Phase 6
finish). A long-lived robot credential for clusters outside the mesh would
need the registry reachable outside the mesh, which D7 rules out.

**Certificates for names routed in a cluster.** Provisioned clusters route
HTTP-01 challenges through their Traefik to the agent's relay on the nodes
(above) and on to the control plane over the mesh; the route's rule is a
constant and its upstreams are typed IP addresses (no user input, no rule
injection). It has priority 1 000 000: every route the renderer produces is
below it, and override patches that raise a route to it (or change an
IngressRoute's ingress class) are refused. Certificates for a cluster's
names are delivered as TLS Secrets in the namespace of the resource that
routes them only when the certificate belongs to the resource's org (org
isolation), re-delivered on renewal and pruned when the name is no longer
routed. **Instance-owned certificates** (an instance-wide preview wildcard,
for example) never go into a tenant namespace, where any workload of the
namespace could mount the key: on provisioned clusters the reconciler puts
them as Secrets `kubeify-instance-tls-<id>` into the ingress namespace
(`kubeify-system`, Kubeify's own) listed by Traefik's `default` TLSStore,
and routes on those names carry `tls: {}` (Traefik picks the certificate by
SNI). Imported clusters do not receive instance certificates (their
ingress namespace is not Kubeify's): names covered only by one are served
with the cluster's default certificate there.

**Ingress class.** Traefik's `ingressClass` filter applies to
**IngressRoutes** (and TCP/UDP routes) only: Kubeify's Traefik serves only
routes annotated `kubernetes.io/ingress.class: kubeify` (every rendered
route carries it), so in an imported cluster that runs its own Traefik the
two never serve each other's routes. Middlewares, TLSOptions, TLSStores,
TraefikServices and ServersTransports are read from every namespace
whatever their class; that is why references cannot cross namespaces
(`allowCrossNamespace=false`), ExternalName services are off, tenants
cannot create these kinds (Kubeify renders only Middlewares, and their
specs are not patchable), and the cluster-wide `default` TLSStore is
Kubeify's (in `kubeify-system`).

## Workload backups (Phase 7): encryption, keys, destinations

What protects a backup of a database or volume (`docs/architecture.md`,
"Workload backups" and the artifact contract):

| Threat | Control |
|---|---|
| Someone reads a destination (bucket, SFTP account, disk, the storing server) | Client-side encryption on the agent before upload: zstd, then XChaCha20-Poly1305 in 1 MiB frames under a per-artifact key derived (HKDF-SHA256) from a random per-backup content key (CEK). The destination only ever holds ciphertext and a manifest whose readable part is the backup ID, time and labels (org, project, environment, resource ID and slug, engine, version, database name, volume) |
| The CEK leaks with the backup | It is never stored in clear: the manifest and the `backups` row hold it wrapped by the org's data key (`SecretContext::org(org, "backup.cek")`, bound to the backup ID, so a wrap copied to another backup does not open) and, when an instance recovery key is set, sealed to it (X25519, label `cek/<backup id>`). Agents receive the CEK only inside sealed commands; it is zeroed after use |
| Tampering, truncation, swapped or replayed objects | Each frame's AEAD binds the backup ID, artifact name, frame index and a final-frame flag; the manifest is MAC'd (HMAC-SHA256 under a key derived from the CEK) over every field; the stored object's SHA-256 and the plaintext SHA-256 are in the manifest **and** in the control plane's row. A restore verifies all of it (and that the manifest is the one recorded at backup time) before it touches the target; a mismatch fails the restore and leaves the target unchanged |
| A restore overwrites live data by mistake | `backup:restore` on the target, typing the target's slug, a safety backup of the target first (default on), audit entries for the request and the outcome. The target volume is resolved once, when the restore is requested (one of the target's own volumes, stored on the restore), and both the safety backup and the write use it (n48) |
| A restore reads or overwrites another resource's volume with a colliding name | Docker volume names carry the resource ID and the agent checks the volume's `kubeify.resource` label before reading or writing. Kubernetes claim names are built from slug and mount name (`web` + `cache-data` = `web-cache` + `data`), so archive backups, the safety backup and the restore refuse a claim without the target's `kubeify.dev/resource-id` label, before anything changes (n48) |
| A control-plane crash in the middle of a Kubernetes restore | The restore records its plan before the first change — the original replica counts, the helper and grant names, for CSI restores the replacement claim with its snapshot source — and each step when done (`scaled`, `helper`, `grant`, `claim_deleted`, `claim_created`). A re-run resumes from the steps (never reads replica counts of 0 from the first attempt, never reads a claim it deleted); the sweep's cleanup creates the recorded claim when the original is gone and scales back to the recorded counts (n48) |
| A restore copies data where its readers should not see it | Restoring into **another** or a **new** resource needs `backup:restore` on the backup's own resource (its environment once the resource was deleted) as well as on the target: a Viewer of production who administers staging cannot copy production data into staging. For a **new** resource it is checked on the target environment *before* the database or volume is created, so a refusal leaves nothing behind (a Maintainer of the target, who may create resources but not restore, gets 403 and no new database). In-place restores need it on the target, which is the source |
| Retention deletes a backup that is being restored | Retention takes a backup out of service under its row lock before deleting its copies and skips backups with a queued or running restore or restore test; restores and restore tests are queued under the same lock and refused while a backup is being pruned. Retention counts copies per destination, so `partial` backups that reached one destination never push the last copies off another |
| Destination credentials leak | S3 secret keys, SFTP passwords and private keys, mesh tokens: encrypted with the org's data key (instance key for instance-scope destinations), bound to the destination row; write-only in the API (the view shows `<field>_set`); omitted on update means "keep"; never logged. They reach agents only in sealed commands |
| SSRF through a destination | S3 endpoints and SFTP hosts are resolved and every address checked before connecting; the connection goes to the checked addresses (no second lookup), redirects are not followed, and proxy settings from the environment are ignored (`no_proxy`: a proxy would connect elsewhere and resolve the name again). Cloud metadata, link-local, unspecified and multicast addresses are always refused; loopback, RFC 1918, CGNAT and ULA only with the instance setting `backup.allow_private_endpoints` (instance admins; off by default). Without that setting, the machine's own addresses are refused too: on agents their interface addresses, and in the control plane (whose container cannot see the host's) the control-plane hosts' addresses as their agents report them, the mesh and the stack's Docker networks — the same list as the Git, GitHub and notification guards (`internal_networks`); a destination test or backup fails closed when it cannot be loaded |
| SFTP man-in-the-middle | The host key is pinned per destination; nothing authenticates until it is. The connection test of an unpinned destination only reports the key and its SHA-256 fingerprint (the handshake is aborted before authentication); pinning is an explicit update by a `provider:manage` user. A changed key fails every operation |
| Another tenant's agent reads mesh backups | The mesh store accepts only node certificates of the Kubeify CA **and** the destination's token (stored as SHA-256 on the storing server); clients pin the store's identity URI. The control plane records every server it hands a namespace's token to (`backup_destination_holders`: backup runs, restores, prunes) and the store serves the namespace only to those servers and itself (by the identity URI of the presented certificate); certificates of removed servers are refused whatever token they bring. Removing a server rotates the token of every mesh destination it held and pushes the new state to every store. Objects are ciphertext anyway |
| A mesh store kept busy or stuck | At most 64 connections at once and 8 per address (more are closed at once); the request line must arrive within 30 s and a connection without progress for 120 s is closed; frames stay capped at 1 MiB and lines at 4 MiB |
| A store serving an expired certificate | The store's certificate and CA bundle follow the node identity: re-read at most every minute on a new connection, so a renewal (about every two weeks) or CA rotation needs no agent restart |
| Local destinations used to write into system paths or other users' files | Absolute, normalized paths; `/bin`, `/boot`, `/dev`, `/etc`, `/lib*`, `/proc`, `/run`, `/sbin`, `/sys`, `/usr`, `/var/lib/{docker,containerd,kubelet,rancher,kubeify-agent}`, `/var/run` and `/` are refused, and so are home, temporary and other services' directories (`/root`, `/home`, `/tmp`, `/var/tmp`, `/var/log`, `/var/spool`, `/var/mail`, `/var/cache`, `/var/lib/{postgresql,mysql,redis,mongodb,kubeify,systemd,apt,dpkg}`, `/opt/kubeify`). The agent refuses a symlink, a directory owned by a user other than root, a world-writable directory or one writable by a group other than root's anywhere from `/` to the root (such a user could swap a directory for a link and redirect root's writes) — checked again on **every** operation, walking from `/` with `openat(O_NOFOLLOW)` and checking each directory it opened, and every key below the root is walked the same way (a link planted inside the destination is refused, never followed; files are created `O_EXCL|O_NOFOLLOW`, read only when they are regular files). Objects are written as root with 0600 files in 0700 directories, under keys Kubeify generates (`workloads/<resource>/<backup>/...`). Disaster recovery only *reads* a copy and accepts any non-system path (still without following links below it) |
| Org admins writing to any pool server's disk | Servers are a shared pool (no server belongs to an org), so creating or re-configuring a `local` or `mesh` destination in an org also needs the instance permission `instance:servers`; instance-scope destinations need `instance:settings` |
| Plaintext on disk | Dumps stream from the container's stdout into the encryptor and restores stream from the decryptor into the container's stdin. Restores spool **ciphertext** (0600, removed afterwards). Exceptions: Redis restores write the RDB into the (stopped) database's own data volume, where the data lives anyway; restore tests write into a throwaway volume that is removed |
| Credentials in process lists | Dump/restore commands run `sh -c` in the database container and read credentials from its environment (`MYSQL_PWD`, `REDISCLI_AUTH`, MongoDB's password in a private config file). Throwaway restore-test containers use generated passwords that die with them, kept in their environment (the MongoDB check authenticates from `process.env` inside `mongosh`, never with `-p`) |
| Helper containers as an escape hatch | busybox pinned by digest, no network, read-only root filesystem, all capabilities dropped except file ownership/permission ones, `no-new-privileges`, PID and memory limits; they mount only the one volume (read-only for archives) |
| Kubernetes mode: what the cluster gets | No Kubeify secret. The content key and destination credentials go only to the runner agent (sealed command), as in Docker mode; the control plane never sees backup data. Dump credentials stay in the database pod's environment. The runner is a node of the cluster, else the server that pinned the release, else another server (the org's own dedicated ones first), and only one that is online, shared or dedicated to the resource's org and not a dedicated build server (`backup::kube::may_run`; before, the fallback took any online server, even one dedicated to another org or a build server); with none the run fails |
| Kubernetes mode: the runner's cluster access | A per-run ServiceAccount whose Role allows only `pods/exec` (`create`, `get`) on the pods named for that run (the database pod, the run's helper pod or the restore-test pod) — no reads of Secrets, no other verbs or resources. Its token comes from the TokenRequest API (expires within 5 h, never stored in a Secret) and travels only in the sealed command; the agent pins the cluster CA and uses no proxy. The ServiceAccount (owning the Role and binding) is deleted when the run ends, which revokes the token; leftovers of a crashed run are swept by their `kubeify.dev/expires-at` annotation on the next run in that namespace |
| Kubernetes mode: helper and restore-test pods | Helper: busybox pinned by digest, root with every capability dropped except `DAC_OVERRIDE` (archives) or `CHOWN`/`DAC_OVERRIDE`/`FOWNER`/`FSETID` (restores), no privilege escalation, no service-account token, CPU/memory limits, `activeDeadlineSeconds`, only the one claim (read-only for archives), not selected by any Service. Restore tests: their own namespace (PSA baseline, deny-all NetworkPolicy), generated credentials in a Secret of that namespace, no token; the namespace is deleted afterwards |
| Kubernetes mode: CSI snapshots mistaken for backups | Opt-in per backup or schedule (`method: snapshot`); documented and shown as in-cluster restore points (often on the same storage system), not off-site backups — they have no destinations, no Kubeify encryption (the storage system's applies) and no restore tests; they restore only within their namespace |

Permissions: `backup:read` (history, schedules, org destinations),
`backup:create` (run now, restore tests), `backup:manage` (schedules and
retention, deleting backups), `backup:restore` (on the target; for
restores into another or a new resource also on the source),
`provider:manage` (destinations; `local`/`mesh` also `instance:servers`),
instance admin `instance:settings`
(instance destinations, `backup.allow_private_endpoints`, the mesh store
port). Disaster recovery of workload backups without the control plane:
with the recovery key, `kubeify_backup` opens any backup that carries a
`recovery` wrap (set the recovery key before relying on this).

**Council round 1 additions (Phases 7–8).** Plain `http://` S3 endpoints
are accepted only when private backup endpoints are allowed and every
resolved address is private (the SigV4 `Authorization` header crosses the
network in the clear; contents stay encrypted). Org-scope local/mesh
destinations need `instance:servers` for testing and deleting too, not
only for creating and changing. A restore is dispatched only with the
manifest MAC recorded when the backup was made. Manifest labels a
destination supplies (`kubeify restore --list`, DR progress) are printed
with control characters escaped. Replacing the self-backup recovery key
through the API needs `rotate: true` and is audited with the previous key
ID and how many stored backups stay sealed to it; `kubeify backup
recovery-key export` writes the private key before it registers the
public half. Restoring a volume or Redis/Valkey backup over live data
without a safety backup needs the typed phrase `no safety backup`; a
restore stops on cancellation only before it writes to the target.

## Host maintenance (Phase 8): privileged host operations

The agent runs as root (D5) and, for host maintenance, drives the host's
package manager, the Docker Engine and — only on an explicit request —
`systemctl reboot`. What bounds it:

- **Who**: every change (update runs, reboots, windows, the policy, prunes,
  detection) needs `instance:servers`. An org-level `server:manage` is not
  enough: one server runs every org's workloads. Reads (`server:read` on
  any org) show versions and history, which hold no secrets. Every change
  is audited with the exact items, versions, affected resources and, for
  prunes, every object removed.
- **What the package manager runs**: only the named packages at the
  versions the admin confirmed, plus what their resolved transaction
  needs: the agent resolves it first (`apt-get -s`, `dnf --assumeno`) and
  installs exactly that, every package pinned (`NAME=VERSION`,
  `NAME-EVR.ARCH`); never a full or distribution upgrade, never
  `autoremove`. Automatic runs never remove a package, except an older
  kernel dnf prunes past `installonly_limit`; any removal needs the
  removed version saved as a package file. A rollback restores each
  changed version (name and architecture; a kernel's versions as a set)
  in one transaction that is simulated first and must do exactly that,
  and is verified against a snapshot taken under the package manager's
  lock right before the change — a package another program (e.g.
  `unattended-upgrades`) changed after the agent resolved its
  transaction makes it resolve again, so a rollback never undoes it; a
  dpkg package that is only unpacked or half-configured never counts as
  restored (n70). Writes run under the package manager's lock (apt: the
  agent holds dpkg's frontend lock and runs apt with its own locking off,
  which skips apt's "dpkg was interrupted" check, so the agent refuses
  itself when dpkg's journal or `dpkg --audit` shows an unfinished run:
  `dpkg_interrupted`). Packages are downloaded before the lock and
  installed from the cache only. Package names and
  versions are checked on the agent (letters, digits, `+-._~:^`; never a
  leading `-`, so nothing reaches the tool as an option) and passed as
  separate arguments, never through a shell. Changed configuration files
  are kept (`--force-confold`), Ubuntu's `needrestart` is told not to
  restart services by itself, and a running dpkg/rpm is never interrupted
  (cancellation and timeouts take effect between steps; a package tool
  that still exceeds its own 45-minute limit is killed with its whole
  process group, so no maintainer script is left running on its own). Rollback package
  files live under the agent's state directory (root-only) for 7 days.
- **Reboots**: Kubeify never reboots a server on its own. The only path is
  `POST /servers/{id}/reboot` with the server's name typed, which creates a
  reboot run; the agent reboots only on that run's `HostReboot` command. A
  kernel update only stages the package and reports `reboot_required`.
  Workloads are stopped in order before and started after; a failure before
  the reboot puts everything back.
- **Workload-affecting updates** (Docker, containerd, k3s) show the exact
  affected resources and need the server's name typed; in Docker mode they
  are a planned outage (D11: nowhere to migrate). Only Kubeify replica
  containers are stopped and started.
- **Prune**: an exact plan first, then a subset of it, typed confirmation;
  volumes are never implied (each named, plus their own typed phrase).
  Images of retained releases and rollback targets, Kubeify's pinned system
  images, data of live resources and anything in use are never candidates.
  When the prune runs, the server recomputes what must stay (retained and
  system images, the resources that exist now) and the agent re-checks
  each object against a fresh inventory right before removing it —
  including the labels of each volume against the live resources (images
  are untagged, never force-removed). Objects Kubeify did not create are listed
  but never pre-selected.
- **Detection** writes only the package lists (`apt-get update` /
  `dnf makecache`).
- **Test hook**: `kubeify-agent` built with the `hostmaint-sim` feature
  (only the server's integration tests enable it) runs host maintenance
  against a simulated package manager when
  `<state dir>/hostmaint/simulate.json` exists. Release builds do not have
  the feature, so the file has no effect there.

## Self-update (Phase 8): signature chain and rollback

**What is trusted.** One minisign (ed25519) public key, compiled into the
CLI, `kubeify-server` and `kubeify-agent` at build time
(`KUBEIFY_RELEASE_PUBKEY`; the release workflow refuses to build without
it). Everything an update installs hangs off a manifest signed with the
matching key (decision D6):

| Item | Checked how | By |
|---|---|---|
| Release manifest (`manifest.json`) | minisign signature with the embedded key; the signed trusted comment binds version and channel (a signature cannot be moved to another release); the version asked for must match | server (discovery, upload, again before each use), agent (before starting a host update or replacing itself), CLI (`update`, `install`) |
| `kubeify` and `kubeify-agent` binaries | SHA-256 and size from the signed manifest | CLI (new release's CLI), agent (its own binary) |
| `kubeify-server`, `kubeify-web`, Postgres, Traefik images | pulled **by digest** from the signed manifest; a `--registry` mirror keeps path and digest, so it cannot substitute content | CLI (Docker pulls by digest) |
| Channel pointer (`channel/<channel>.json`) | **not trusted**: it only names a version; updates only move forward and only to signed releases | — |

The updater does **not** run cosign: an air-gapped or offline install has no
Sigstore/Rekor to ask, and the digests are already fixed by the minisign
signature, which is what binds the images to the release (cosign keyless
signatures and provenance stay available for manual verification,
`docs/release.md`). Development builds embed no key; they accept only a
configured development key (`--dev-trust-key`, kept by the installer at
`/etc/kubeify/release/dev-trust.pub`, `/run/secrets/kubeify/dev-trust.pub`
for the server and `/etc/kubeify-agent/dev-trust.pub` for agents) and
never the official release location, so a development binary cannot be
made to "verify" a real release with someone else's key.

**Who may update.** `instance:update` (instance admins): start, cancel,
roll back, change settings, upload a release, update an agent. Reading
agent versions also works with `instance:servers`. Every action is audited
(`self_update.*`, `agent.update*`), including starting without a recent
self-backup and its reason; `self_update.available` is a system event
(Phase 9 notifications).

**Agent commands.** `SelfUpdateHost` runs only `kubeify update` /
`kubeify rollback` from `/usr/local/bin/kubeify` with fixed arguments after
the agent verified the manifest itself; the run ID is restricted to
`[A-Za-z0-9-]`. `ReleaseFetch` serves only `channel/{stable,beta}.json`
and `v<semver>/manifest.json(.minisig)` under the base URL (no arbitrary
host files), and only from a local `file://` mirror: the control plane
fetches HTTP(S) sources itself, so an agent never requests a URL it is
handed. A compromised control plane can already run commands on
agents; these commands add no new capability beyond installing a release
the embedded key signed.

**Rollback.** Expand-only migrations keep the previous release working, so
until the contract migrations run, a failed health check (readiness, a live
instance on the new release, the host's agent back on it) restores the
previous release's containers with that release's own installer; the
dashboard and `kubeify rollback` can do the same on request. After the
contract migrations a rollback is refused (the database no longer fits the
previous release): restore a self-backup instead, which is why updates
require a recent one by default. A new agent binary that does not reach the
control plane within five minutes is replaced by the previous one: its own
watchdog (armed first thing at start) does it, and so does a transient
systemd timer the *old* binary arms before it swaps (`systemd-run
--on-active`, running the kept previous binary as `kubeify-agent
update-guard`), which covers a new binary that crashes at start; the swap is
refused when that guard cannot be armed. An agent update never installs a
release older than the running agent (going back is the explicit rollback
command). A failed canary stops the agent rollout whatever the failure
threshold allows. A swap or rollback holds an exclusive `flock` on the
agent's self-update directory and a swap is refused while another update is
`pending`, so the kept previous binary is never replaced by a new one; the
control plane claims an agent for one update at a time and refuses "Update
this agent" during an update run. When no control endpoint accepts a TCP
connection, a new agent past its deadline keeps running up to 30 more
minutes (an outage is not the binary's fault; the external guard leaves a
binary alone whose watchdog wrote its marker in the last minute). Agents
without systemd need a supervisor that restarts them.

**Host replacement on several control-plane hosts.** `kubeify update` on a
host takes a replacement lease (checked under a Postgres advisory lock
together with the dashboard's update runs): refused during an update run,
while another host's `kubeify update` holds it, or when no other healthy
instance would keep serving. `--force --reason` skips these guards and is
audited (`self_update.cli_forced`).

**Self-backups the update counts on** must carry a manifest signature the
control plane verifies with the current verify key; an unsigned backup (an
agent too old to sign) fails, is removed, and never satisfies the
"recent self-backup" check.

**Contract migrations** wait until every control-plane host (by its
recorded agent version, offline hosts included) and every instance row
(stale heartbeats included, until purged) runs the new release; a host that
is gone for good is declared gone by an `instance:update` admin with a
reason (audited `server.declare_gone`, or `self_update.contract_host_ignored`
on a run; only offline control-plane hosts, which cannot be removed from the
pool), and counts again once its agent reports in.
After they ran, each control-plane host's agent records it in the host's
`update.json`, and `kubeify rollback` refuses; it also asks the control
plane and fails closed (unless `--force`) when it cannot. A multi-host
update verifies each host against its own agent (by server ID), not the
other hosts still on the old release.

## Notifications (Phase 9): webhook signing, SSRF, secrets

**Who configures what.** Channels and org rules need `notification:manage`
(owners and admins); project rules `notification:manage` or
`project:update` on the project, and may only name channels of the same
org. With `project:update` alone (Maintainers) a project may add channels
and widen an org default, but muting or narrowing an org default for the
project (fewer events, a higher lowest severity) needs
`notification:manage`: the org's alerting is not a project's to switch
off (`403`). A narrowing rule stored earlier may be kept unchanged. Members with `org:read` see channel names and kinds, not where they
send, their errors or their delivery health (failure count, last
failure, last success, why Kubeify turned one off: `notification:manage`
only). Every
change, test send and automatic shut-off is
audited (`notification_channel.*`, `notification_rules.update`,
`notification_settings.update`).

**Who receives what.** Org channels receive what the org's rules select.
Personal email is only sent to people the central policy allows to read
the event's scope (`resource:read`, approvers, pool readers, instance
admins — `docs/architecture.md`, Notifications); a project member hears
nothing about projects they can't see, and approval mail never goes to the
requester. Security alerts about one's own account are always mailed by
the sign-in flows and can't be turned off. These checks run when the event
is planned **and again before every delivery attempt** (retries too): a
personal email whose recipient lost access in between, and a user's own
security event for an org's channel when that user no longer administers
the org, are marked `skipped` with the reason instead of being sent.

**What an event carries to a channel.** A channel's receiver sees the
event's title, detail and metadata, so routing a group to a channel
shares it with whoever runs that receiver:

- `security.*` events name the account (its email address) and, for
  sign-ins and failed sign-ins, the IP address and device. Routing
  `security.*` to a Slack, Discord, Telegram or generic webhook channel
  sends members' email addresses and sign-in IPs to that service or
  endpoint; route them only to receivers your organization controls.
- Backup and restore failures carry a stable code and a one-line
  summary (`destination_unreachable`: "A destination could not be
  reached."), the same codes as the Activity feed, never the raw error:
  agent and destination messages can name hosts, buckets, paths and dump
  output, and a channel can reach people without `backup:read`. The full
  text stays on the backup's page and in the audit log.

**Credentials.** Slack/Discord webhook URLs, the Telegram bot token and
the generic webhook's URL and signing secret are credentials: stored only
encrypted (org data key, bound to the channel ID), never returned by the
API (the host, chat ID or address is shown instead), zeroized after use,
and never in logs or errors — HTTP errors are built with
`reqwest::Error::without_url` and receivers' answers are cut to a
control-character-free summary of 200 characters. A generated signing
secret is returned once (create, or `rotate_signing_secret`).
Event metadata goes through the audit redaction, so a secret-looking key
can't reach a channel.

**SSRF.** Every channel URL is checked when it is saved and again at every
send (`notify::net`):

- `https` only for Slack, Discord and Telegram, and only their official
  hosts and paths (`hooks.slack.com/services/…`,
  `discord.com|discordapp.com/api/webhooks/…`, the configured Bot API
  base) unless `notifications.official_hosts_only` is off; generic
  webhooks may use `http` (receivers on a LAN). No user info, no fragment.
- Addresses: names resolve through a guarded resolver that drops
  loopback, link-local and cloud metadata addresses (including
  `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, IPv4-mapped and
  NAT64 forms) and Kubeify's private networks (the mesh, the control
  plane's internal and edge networks, the control-plane host's own
  addresses and Docker bridge gateways) unless the URL's host **and port**
  match `deploy.allowed_internal_hosts` (`host:9000` allows port 9000
  only); IP literals are checked before connecting and refused at save
  time. Ordinary LAN addresses stay allowed. If Kubeify's networks cannot
  be loaded the last loaded list is kept; with none, nothing is sent.
- Answers: at most 16 KiB of an error body is read (streamed; the rest
  is dropped), only for the summary.
- Redirects are never followed; timeouts 5 s to connect, 15 s per request.
- Proxy variables from the environment (`HTTPS_PROXY`, `HTTP_PROXY`,
  `ALL_PROXY`) are ignored (`no_proxy`, like the backup S3 client): a
  proxy resolves the host again and connects wherever it likes, which
  would bypass the guarded resolver. Receivers must be reachable
  directly.

**Webhook signatures.** Each generic webhook request carries
`X-Kubeify-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`,
plus `X-Kubeify-Event`, `X-Kubeify-Delivery` and `X-Kubeify-Timestamp`.
The timestamp is inside the MAC, so receivers that reject timestamps more
than 5 minutes off defeat replays; the delivery ID dedupes retries.
Verification example: `docs/api.md` (Webhook payloads).

**Injection.** Event text (resource names, error messages) is escaped
per channel: Slack `&<>` (no `<!channel>` or forged links), Discord
Markdown plus a word joiner after `@` and `allowed_mentions: {parse: []}`,
Telegram MarkdownV2, email HTML-escaped (subject without line breaks).
Links are only the dashboard's public URL (the panel domain once one is
set, else `server.public_base_url`) + a dashboard path.

**Abuse.** Per-channel rate limits (reserved under a lock, so they hold
across workers and instances; a delivery on its final attempt is sent
even at the limit rather than lost, so a sustained backlog can exceed a
channel's limit by its retries running out), per-person and instance-wide limits on
personal emails (a burst is held back and summed up in the next email),
coalescing of repeated alerts, and automatic shut-off after 5
consecutive failures keep a broken or hostile receiver from turning
into a retry storm, and a flood of events from turning into a flood of
mail.

## Panel headers (Phase 10)

Every dashboard page carries a per-request `Content-Security-Policy`
(`script-src 'self' 'nonce-…' 'strict-dynamic'`, no `unsafe-eval`; the
theme boot script carries the nonce; styles keep `'unsafe-inline'` for
style attributes; `connect-src` same origin and its WebSocket;
`frame-ancestors 'none'`; `form-action 'self' https:` for the GitHub App
manifest post), set by the server (`crates/server/src/http/ui.rs`). On the panel
domain (its own certificate) Traefik adds
`Strict-Transport-Security: max-age=31536000` (no `includeSubDomains`:
tenant apps may live below it); never on the bootstrap port with its
self-signed certificate.

## Known residual risks

Every risk Kubeify knowingly leaves open, in one place. Each is either an
accepted trade-off recorded in [`decisions.md`](decisions.md) or a limit
described in the section linked. Items marked *operator* have a mitigation
you apply on your installation.

### Network exposure and the mesh

- **Public control endpoint until the mesh is up.** From the first install
  until the control-plane host's agent is on the mesh, the mTLS agent
  control endpoint is passed through on the public join port and the
  bootstrap port (node certificate required, 20 connections per client
  address). A mesh that is down on a re-run brings the public route back.
  `kubeify status` and the mesh/firewall views report
  `control_endpoint_public`. (D7, [n4](decisions.md#n4); [Network exposure](#network-exposure-d7-d8-d9).)
- **Public WireGuard port and join endpoint.** UDP 51820 is public
  (firewall-restricted to known peers where possible); the join endpoint on
  443 accepts only join tokens and node certificates. (D7)
- **Self-signed bootstrap certificate.** The bootstrap port (8443) uses the
  installer's self-signed certificate; first visits must compare the
  fingerprint the CLI prints. *Operator*: set a panel domain and close the
  bootstrap port for the dashboard. (D8, [n2](decisions.md#n2), [n16](decisions.md#n16))
- **Cloudflare-only firewall and the control-plane host.** The join
  endpoint, the mesh relay and the bootstrap port can never go through
  Cloudflare, so a control-plane host always reveals its address; with the
  default join port 443 even its web port 443 stays open to everyone
  (`GET /servers/{id}/origin` says so). Kubernetes environments' ingress
  does not trust Cloudflare's headers yet (allowlists there see
  Cloudflare's addresses), and Kubernetes nodes are never restricted.
  ([n77](decisions.md#n77))
- **Relay pairs share an instance.** Two NAT'd nodes relay only through
  the same control-plane instance; there is no per-node bandwidth limit on
  the relay. ([n3](decisions.md#n3))
- **Tailscale trusts the whole tailnet interface.** The host firewall
  trusts `tailscale0`: any tailnet device the ACLs let through reaches
  every node's mesh services (still behind mTLS or tokens). *Operator*:
  restrict `tag:kubeify` to `tag:kubeify` in tailnet ACLs
  ([`install.md`](install.md#private-mesh-and-firewall)). The Tailscale
  *mesh* was tested with a fake `tailscale` binary only; Tailscale-only
  domains with a real one ([n94](decisions.md#n94)).
- **Managed registry token realm over plain HTTP on the mesh.** Encrypted
  and peer-authenticated by WireGuard/Tailscale; pods and workload
  containers never reach that port. Anyone with root on a provisioned
  cluster node can pull that cluster's images. ([n29](decisions.md#n29), [n34](decisions.md#n34))
- **In-memory rate limits per instance.** Enrollment, renewal, ping,
  control lookup and GitHub webhook limits are per control-plane instance
  and reset on restart (N instances allow N times the rate). The limit
  that matters for renewals, at most 3 unconfirmed renewals within 24 h, is
  in the database. ([n8](decisions.md#n8))
- **Terminal relay across instances** uses Postgres `NOTIFY` (best
  effort, 256 KiB/s).

### Tenancy and workloads

- **Plain connections on public PostgreSQL, MySQL, MariaDB and MongoDB
  ports.** These engines offer TLS on their public port but cannot refuse
  plaintext there: public clients arrive through the edge router over
  the environment network, from the same subnet as the environment's own
  resources, whose internal connection strings use no TLS. Options
  examined: (1) reject non-TLS from the edge's address (`pg_hba`
  `hostnossl … <edge-ip>/32 reject`; a MySQL account bound to the edge's
  host with `REQUIRE SSL`) — environment networks get Docker-assigned
  subnets and the edge router is recreated on routing changes, so its
  address is not fixed; giving it a static address needs networks with
  configured subnets (existing ones would have to be recreated) and a
  stale address would either let plaintext through or refuse an
  unrelated container; (2) match the edge by name (`pg_hba` host names,
  resolved per connection through Docker's reverse DNS) — depends on
  Docker DNS PTR behaviour, and the MySQL image runs with
  `skip-name-resolve` and would need a second account kept in sync with
  password rotation; (3) a dedicated edge network per database with a
  configured subnet — a larger edge and network change; MongoDB has no
  per-client rule at all. None was clean enough to ship with this change,
  so these engines keep "TLS offered, not required" (`connection.tls.required
  = false`, said in the warning and on the Database page). *Users*: use
  the public connection string, which requires and verifies TLS; Redis
  and Valkey's public port is TLS-only.
- **Database certificate delivery by redeploy.** MySQL databases and
  every database in Kubernetes mode get a renewed certificate by a
  redeploy (a restart, seconds of downtime), within the 30-day renewal
  window; freeze windows and approvals can hold it back, and the
  organization is notified as expiry nears. *Operator*: approve renewal
  deployment requests in protected environments.

- **Shared servers.** On a server or cluster shared between orgs the
  host-escape rules (privileged, host network, host paths, runtime
  sockets) always apply, and dedication is explicit. The agent's own
  switches `allow_host_shell` and `allow_privileged_workloads` are `false`
  on servers joined as shared (the join question; the default once the
  instance has more than one org) and `true` otherwise. *Operator*: answer
  the join question truthfully, and set both to `false` in
  `/etc/kubeify-agent/agent.toml` on servers joined earlier that run
  several orgs' work
  ([`install.md`](install.md#servers-shared-between-organizations)).
- **Returning a dedicated host to the pool.** Kubeify refuses while the
  dedicated org's host-access workloads or builds run there and asks for
  an acknowledgement once host access was possible, but it cannot undo
  what such a workload did to the host, and per-org BuildKit state (layer
  cache) of an org that built there stays until the daemon's least-recently
  used eviction. *Operator*: reprovision the host before acknowledging
  ([n48](decisions.md#n48)). Other orgs' resources placed on a host
  before it was dedicated (an upgrade from a release that dedicated only
  the cluster) keep running until their org moves or deletes them; their
  deploys there are refused, the host shows a `dedication_conflict`
  event, and the shared host-escape ceiling applies to the dedicated org
  there until they are gone. *Operator*: have them moved, or release the
  dedication ([n49](decisions.md#n49), [n50](decisions.md#n50)).
  Dedicating the control-plane host lets its org's admins take over the
  instance (the dashboard warns). ([n37](decisions.md#n37), [n38](decisions.md#n38))
- **Shared build servers.** Each org has its own BuildKit daemon, state
  and build network, but orgs still share the build server's kernel,
  CPU/memory/disk and privileged daemons, and RUN steps reach the internet.
  *Operator*: give untrusted tenants their own build servers
  (`build.server_id`, labels). Rootless and network-less builds are not
  built. ([n5](decisions.md#n5))
- **Run as root.** `block_root_user` requires an explicit non-root `user`;
  the image's own `USER` is not inspected. Kubernetes namespaces enforce
  Pod Security `baseline` at most and only warn on `restricted` (Kubeify's
  own check enforces non-root per workload). ([n10](decisions.md#n10), [n23](decisions.md#n23))
- **Kubernetes isolation.** Egress NetworkPolicies still allow the
  internet, the nodes' public and LAN addresses and other LAN machines
  (Docker's default pools included: pods and Docker workloads on one node
  are kept apart by the host firewall); a
  new pod's first seconds are unfiltered until kube-router programs it.
  Traefik reads all Secrets of every namespace (it serves every
  namespace's TLS and basic-auth Secrets, but a Traefik compromise also
  reaches tenants' environment and registry pull Secrets); its class
  filter covers IngressRoutes only. Kubeify's scoped role may request a
  token for any service account (`serviceaccounts/token`, needed for the
  backup accounts it creates per namespace; RBAC cannot grant it per
  namespace without Kubeify holding it first): with its cluster-wide
  Secret read and `pods/exec` that adds no power, but a privileged service
  account another tool installed is reachable through it. Clusters
  provisioned before the scoped role keep `cluster-admin` until provisioned
  again. Two concurrent deploys can race for one published port (the
  second LoadBalancer stays pending). ([n34](decisions.md#n34), [n38](decisions.md#n38))
- **HTTP-01 relay on k3s nodes.** The agent listens on
  `<mesh address>:8448` for challenge `GET`s only (connection limits per
  source and network). ([n29](decisions.md#n29), [n38](decisions.md#n38))
- **Docker volume sizes are not capped.** Storage quotas count declared
  sizes (`storage_mb`, else 1 GiB per volume).
- **Domain ownership is not verified.** Names are checked across orgs and
  against the instance's names; a TXT-token proof is not built. ([n22](decisions.md#n22))

### User-supplied URLs (SSRF)

- **DNS rebinding.** Git and registry host checks resolve names right
  before use (a name they cannot resolve is refused,
  `git_unreachable` / `registry_unreachable`, [n47](decisions.md#n47));
  git, BuildKit and the Docker Engine resolve again
  themselves, so a name that changes between the two lookups is not
  caught. Image pulls by the Engine are not resolved by the agent (only
  never-allowed IP literals are refused when saved). Docker's default
  insecure-registry list includes `127.0.0.0/8`, so a registry name that
  resolves to loopback gets a blind plain-HTTP `GET` to the host's
  loopback services. *Operator*: `"insecure-registries": []` in
  `/etc/docker/daemon.json`. ([n8](decisions.md#n8))
- **Admin-only URLs** (OIDC/OAuth providers, DNS-provider APIs, the ACME
  directory, imported clusters' API servers) are not behind the user-URL
  SSRF guard; only instance admins set them. DNS-01 propagation checks
  query the name servers a zone's owner chose (bounded, blind). ([n40](decisions.md#n40))

### Secrets and logs

- **Short secrets are not masked.** Values under 4 bytes are accepted
  with a warning and are not scrubbed from logs. Scrubbing matches exact
  values (multi-line line by line); encoded variants (base64, URL) are not
  masked. ([n11](decisions.md#n11))
- **The master key is in memory, and the KMS is Vault/OpenBao Transit
  only.** With the `vault_transit` provider Vault wraps the master key; each
  running instance holds the unwrapped key in memory, so root on a
  control-plane host (or a memory dump) still reveals it, as with a key
  file. Whoever holds Vault access to the Transit key **and** a database
  dump can decrypt every secret. The self-backup copy is sealed to the
  recovery key, which therefore decrypts everything without Vault. AWS KMS
  and GCP KMS are not built. ([n44](decisions.md#n44))
- **Whoever controls a resource reads its attached variable groups**
  (through its own variables or the running container). Attaching a group
  that holds secrets needs `env:read_secret` on it, but the check is made
  when attaching: a secret written later into an already-attached group
  reaches those resources too (the writer is warned). ([n7](decisions.md#n7))
- **Crypto-shredding is as fast as the eviction notification.** Another
  control-plane instance drops a deleted org's unwrapped data keys when it
  receives the `kubeify_keys` notification, normally within milliseconds of
  the commit; until then it could still decrypt ciphertext copied before
  the deletion. Root on that host also reads the keys from memory. ([n47](decisions.md#n47))

### Releases, updates and recovery

- **Images are not cosign-checked by the updater.** They are bound to the
  signed manifest by digest and pulled by digest; cosign stays the manual
  check ([`release.md`](release.md)). `install.sh` checks cosign only when
  `cosign` is installed. (D6, [n32](decisions.md#n32))
- **No minisign key-transition record.** After a release-key rotation
  older installs reinstall with `install.sh`. ([n32](decisions.md#n32))
- **The recovery key is the only way back after losing the control-plane
  host.** Kubeify never stores its private half; lose it and the
  self-backups cannot be opened. *Operator*: keep it offline, in two
  places ([`install.md`](install.md#1-create-the-recovery-key-once)). ([n25](decisions.md#n25))
- **`kubeify uninstall --purge` recognises Kubeify's objects by labels**
  (`kubeify.managed=true` plus a resource/environment UUID or a system
  role), not cryptographically. ([n8](decisions.md#n8))
- **Approved tag-based images** are resolved to a digest when the
  deployment starts, not when it was approved. *Operator*: turn on
  `require_pinned_digest` in protected environments. ([n10](decisions.md#n10))

### Restores and updates ([n45](decisions.md#n45), [n46](decisions.md#n46))

Accepted residuals of making restores and host updates survive restarts
and crashes:

- **Two sweeps during a leadership overlap** (an old leader not yet aware
  it lost the lease) may both run one restore's recorded cleanup. The
  steps are idempotent (scale back, delete the helper), so the effect is
  doubled work, not damage.
- **The relay's second look** 10 s past a command's deadline cannot rescue
  a "write started" report that was lost entirely at the deadline, and a
  steady frame stream postpones the deadline (the agent's own timeout
  still ends the command).
- A hard abort inside a Kubernetes restore's preparation no longer
  leaves anything unrecorded: the plan (original replica counts, helper,
  grant, a CSI restore's replacement claim) is recorded before the first
  change and each step when done ([n48](decisions.md#n48)).
- **A live `kubeify restore --force --reason` is not in the audit log**:
  the log lives in the database that restore replaces. The override and its
  reason are printed and written to the CLI log; `restore-fixup` records
  only `self_backup.restored` afterwards.
- No test has a second instance adopt a live Kubernetes restore.
- **Rolling upgrades and CSI restores.** The recorded plan and its pending
  recovery ([n48](decisions.md#n48), [n49](decisions.md#n49)) are read
  only by releases that know them. While instances of an older release
  still run, one of them can lead the backup sweep: a release before n48
  cannot read a CSI restore's run state (`server_id: null`) and a release
  before n49 does not know `recovery`, so if a new instance dies in the
  middle of a claim replacement (or a recovery is pending), the old leader
  can finish that restore as failed without recreating the claim. The
  target is then unlocked without the restored claim (the snapshot still
  holds the data; restore it again). Narrow: a CSI restore, a crash or an
  unreachable cluster, and an old backups leader during the upgrade
  window. *Operator*: avoid starting CSI snapshot restores during a
  rolling upgrade. An older release's queued deploy or stop also lacks
  the claim guard of [n50](decisions.md#n50) (3) and can create an empty
  claim under the name; the restore then stays pending until it is
  removed. A plan written before n49 has no claim UID: it never deletes
  a claim, and one that may have deleted the original stays pending for
  an admin (n50 (4)).

### Kubernetes networks

- **Imported clusters whose pod and Service networks were not recorded**
  (imports made before Kubeify recorded them at import) get namespace
  egress policies without exclusions for those networks, so workloads
  there can reach other namespaces' pods and Services by address.
  Provisioned clusters and newer imports are not affected.

### Verified only partly

- Host firewall: nftables on Debian 13; ufw and firewalld by unit tests
  only. Host maintenance: apt on Debian 13; dnf with simulated output,
  plus the restore transaction (`dnf shell` on AlmaLinux 9's dnf 4, `dnf
  do` on Fedora 42's dnf 5, with an install-only package at its limit) and
  download-then-cache installs checked by hand in containers.
  Multi-node k3s, HA Postgres failover, real Let's Encrypt and real GitHub
  Apps are on the [owner checklist](owner-checklist.md).
