# Security model

What Kubeify protects, how, and what is not built yet. This describes the
system **as built through Phase 0 and the Phase 1 backend**: authorization,
audit, secrets encryption, mail and authentication (sessions, passwords,
TOTP, passkeys, OAuth/OIDC, API tokens, lockout, account recovery), and the
first half of Phase 2 (internal CA, join tokens, agent enrollment and the
mTLS control channel); later phases are listed at the end.
Decisions D1–D14 refer to [`decisions.md`](decisions.md). Report
vulnerabilities privately to the maintainers, not in public issues.

## Trust boundaries

| Boundary | Trusted side | Untrusted side | Controls (Phase 0) |
|---|---|---|---|
| Internet → control-plane host | the host and its Docker daemon | anyone reaching the published port | only Traefik publishes a port (TLS); everything else is on Docker networks |
| Traefik → `kubeify-server` | Traefik | the HTTP request contents | input validation, body/time limits, rate limits, problem+json without internals |
| Browser → API | the dashboard origin | other web origins | same-origin deployment (no CORS); `__Host-` `HttpOnly` `SameSite=Lax` session cookie; CSRF token on every write; `Origin` check on writes and WebSocket handshakes |
| Release source → host | the minisign release key embedded in the CLI | GitHub, mirrors, the network | signature + SHA-256 verification chain (below) |
| CI → releases | the tagged commit and pinned toolchains/actions | caches and artifacts from other workflows | no caches in release jobs, actions pinned by SHA |
| New server → control plane (enrollment) | the CA root pinned by the join token | the network between them, the join endpoint's other clients | TLS passthrough to the server, root fingerprint pinning, single-use hashed tokens, CSR (key never leaves the host), rate limits, audit |
| Agent ↔ control plane | node certificates from the internal CA | the network, other agents | mTLS (TLS 1.3) both ways, identity from the URI SAN, revocation at the handshake, outbound-only agents |

Root on the control-plane host, the Docker daemon and the Postgres superuser
are fully trusted: anyone with them controls Kubeify.

## Network exposure (D7, D8, D9)

What the installer creates today:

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
  remembered mesh address: they start from the public route and switch
  only after the same live check, and restore the public route
  (withdrawing the mesh entrypoint) on any failure. The flag reports the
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
  an external database and, later, registries and nodes. It has no alias
  and no published port there; Traefik routes to it only through
  `kubeify-internal` (`server` alias). A connection arriving over the edge
  network comes from an untrusted address, so it cannot spoof
  `X-Forwarded-For`. Admin-supplied provider URLs are checked (below); a
  general egress policy is Phase 10.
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

The agent never listens on any TCP port; WireGuard's UDP socket belongs to
the kernel.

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
  a container before `forward` sees them (found on a real host). Kubeify's labelled system build network (`kubeify-build`,
  role `buildkit`) may reach the overlay only on the managed registry's TCP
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
  `--firewall=skip` leaves the firewall entirely to the operator.
- **Persistence and drift**: `kubeify-network.service` re-applies the
  mesh and firewall at boot before Docker; the agent re-applies when the
  peer set changes and reports drift (live rules differ from what it
  applied) in `GET /servers/{id}/firewall`.
- **Revert**: `kubeify uninstall` (and `kubeify-agent network down`)
  removes the mesh interface, leaves the tailnet if Kubeify joined it
  (`tailscale logout`; a tailnet the admin joined outside Kubeify is left
  alone) and restores the firewall exactly (nftables: delete `inet
  kubeify`; ufw/firewalld: delete the recorded rules, restore ufw's
  default incoming policy if Kubeify changed it). Decommissioning (server removed) tears down the mesh but keeps
  the firewall, so a removed host does not suddenly open up.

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
  decrypts only with the master key. Phase 7's self-backup must capture the
  database **and** `/etc/kubeify/secrets/master-key`; restoring one without
  the other loses the CA, and every server would have to join again.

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
- Talks to Docker only through the local socket; never listens on a port.
- Commands are a closed, typed set; unknown kinds are answered
  `UNSUPPORTED`. Every command has a deadline (at most an hour) unless its
  kind is explicitly long-running, and it is only claimed by the
  control-plane instance holding the agent's current stream, so no command
  can stay `running` forever on a dead stream.

## Release signing and verification (D6)

```text
install.sh ──SHA-256 (SHA256SUMS)──▶ kubeify CLI binary ──(+ cosign keyless, if cosign installed)
kubeify CLI ──minisign (embedded public key)──▶ manifest.json ──SHA-256──▶ binaries
                                                           └──digest──▶ images (pulled by digest only)
```

1. `install.sh` downloads the CLI over **HTTPS only** (redirects included;
   `KUBEIFY_ALLOW_INSECURE_HTTP=1` opts into plain HTTP for a trusted mirror)
   and checks it against `SHA256SUMS`. With `cosign` installed it also
   verifies the keyless signature against the release workflow identity.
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
master key (file or env; KMS later)  ──wraps──▶  data keys (data_keys table)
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
  (preferred) or `secrets.master_key`; never stored in the database. Its ID
  (`mk-` + 16 hex of a domain-separated SHA-256) is stored with each wrapped
  data key. A KMS only has to implement the `MasterKeyProvider` trait.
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
  them from the deleting instance's in-memory cache (other server
  instances drop their copies on restart; cross-instance eviction is
  Phase 10). Key rotation creates the new versions and its audit entry in
  one transaction.
- Decrypted values are `SecretString`/`SecretBytes`: zeroed on drop,
  `Debug` and `Serialize` print `[redacted]`.
- **Without a master key** the server runs, but storing secrets (mail
  provider, sign-in providers, TOTP enrollment) answers `503` explaining
  the missing setting.
- **Installer** (to be wired by the CLI): generate the key once with 32
  bytes from the OS CSPRNG, write it base64-encoded to
  `/etc/kubeify/secrets/master.key` (mode `0400`, owned by the server
  container's user 65532), mount it read-only and set
  `KUBEIFY_SECRETS_MASTER_KEY_FILE`; never regenerate it on repair or
  upgrade, and include it in Kubeify self-backups (Phase 7) separately from
  the database dump. `kubeify_server::secrets::generate_master_key()`
  produces the file body.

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
  SHA-256 at rest, earlier links invalidated) is mailed. Using it sets the
  password, signs out everywhere, **revokes every live API token** (whoever
  had the account before recovery may have minted them; audited as
  `tokens_revoked`) and clears the account lockout (not the second-factor
  counter); it does not sign in (the second factor still applies).
- **Email verification**: single-use `kbv_` links (24 hours). Accounts
  created by self sign-up (no invite) cannot sign in until verified when
  mail is configured; `email_domain` registration requires mail.
- **Registration policy**: the mode (`disabled` by default, `invite_only`,
  `email_domain`, `open`) governs sign-up *without* an invite. A valid,
  pending invite always allows creating an account for the invited
  address, in every mode (spec §2 treats public registration and invite
  links separately); the invite is bound to that email and single use.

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
  every request.
- **Session management**: `GET /me/sessions` (device, IP, sign-in methods,
  last seen), `DELETE /me/sessions/{id}` (remote revoke),
  `POST /me/sessions/revoke-all` (sign out everywhere, optionally keeping
  the current one, and with `revoke_tokens: true` also revoking every live
  API token; the dashboard offers that checked; the count is returned and
  audited as `tokens_revoked`), `POST /auth/logout`. Disabled users' sessions and
  tokens stop working immediately.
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
  `auth.webauthn_origins`, any port. WebAuthn needs a domain: on a bare-IP
  bootstrap URL passkeys report `passkeys_unavailable` until a domain is
  configured. User verification is required, so a passkey is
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
  callback URL replayed in another browser fails. ID tokens are verified by
  `openidconnect` (JWKS signature, issuer, audience, expiry, nonce;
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

### Abuse protection

- **Rate limits**: sign-in, sign-up, setup, recovery and OAuth routes have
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
  settings and the invite). Token comparisons
  (setup, CSRF, TOTP, binding cookie) are constant time.

### Security notifications

Mailed (when a mail provider is configured): new sign-in from a device/IP
not seen in 90 days (`auth.notify_new_sign_in`), a new sign-in method
added (authenticator app, passkey or linked provider), two-factor disabled (last factor
removed), API token created, repeated failed sign-ins (password or second
factor). Messages are
queued in the same transaction as the change.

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
- Stored secrets are envelope-encrypted (above). Later phases use the same
  keyring for env vars, registry credentials and certificates and never
  store plaintext secrets (spec §10).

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
Tightening it (capabilities, read-only root) is planned.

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
  `3 × check_interval + op_timeout` (default 20 s), releasing its lock.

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
when a variable becomes secret its earlier history values are scrubbed.
(Audit entries written while it was not secret keep the value: the audit
log is append-only.) Registry passwords are write-only.

**Secrets on the server.** Environment variables are visible to whoever
can run `docker inspect` (root). For values that must not be, set
`secret_env: file`: secret variables are then delivered as
`/run/secrets/<NAME>` (mode 0400) plus `<NAME>_FILE`, and are absent from
the container's environment and `docker inspect`. Secret file mounts are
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
through a group attached to the resource being resolved (attaching needs
`env:read` on the group); otherwise it is `reference_group_not_attached`
(a warning when written, a refused deploy). Writing a reference to a group
the author cannot read is refused outright (`reference_group_forbidden`,
on create, update and `.env` import), so a later attachment by someone
else does not hand the author a group they were never allowed to see. An
attached group is visible to whoever controls the resource it is attached
to (they can reference it from the resource's own variables and read the
running container's environment): attach a group only where its readers
should be.

**Workload isolation.** Each environment gets its own Docker bridge
network; Docker isolates bridge networks from each other, so projects and
environments cannot reach each other's containers. The per-server helpers
`kubeify-edge` (Traefik; no capabilities, `no-new-privileges`, its API
bound to its own loopback) and `kubeify-probe` (busybox, read-only root
filesystem, no capabilities, nobody user, 32 MiB) are attached to every
environment network that needs them; they do not forward between networks.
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

**Images.** Deploys always run an image pinned by digest (the tag is
resolved when the deployment starts and recorded in its snapshot);
rollbacks reuse the digest. Old images are removed only outside the
rollback window and only if unused; the releases whose images were
removed (from the server or the managed registry) are recorded, so raising
`keep_images` later never offers a rollback whose image is gone.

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
secret is neither in the logs nor in `docker history`/`inspect`.

**BuildKit: one daemon per org.** Each org builds on its own daemon,
`kubeify-buildkitd-<org>`, with its own state volume: the layer cache and
`RUN --mount=type=cache` mounts never cross orgs (the integration test
writes a cache mount in one org and reads it back as empty in another;
inside one org, resources share them, as with any BuildKit). The daemon is
started on the org's first build, stopped after 15 minutes without one
(its state is kept), and beyond 8 orgs per build server the least recently
used org's daemon and state are removed; each daemon garbage-collects its
cache to `deploy.builder_cache_gb`. Daemons run privileged (BuildKit needs
it to create build containers); they are Kubeify's own pinned image, never
a user workload, and each is reachable only through a unix socket on the
org's own volume, mounted into that org's build containers — not a TCP
port, because RUN steps share the daemon's network namespace (the
`kubeify-build` bridge) and must not be able to drive it. RUN steps can
reach the internet and the build server's public addresses like any
container, and the private mesh only on the managed registry's port (see
"Host firewall"). What orgs still share on a build server: its kernel, CPU,
memory and disk, and the privileged daemons' host access — give untrusted
tenants their own build servers (`build.server_id`, labels). Builds never
run on the app's (production) server unless the resource or the
environment allows it.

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
`::ffff:a.b.c.d` and IPv4-compatible `::a.b.c.d` forms are checked as
the IPv4 address they carry), fixed cloud platform addresses outside
those ranges (Azure's WireServer `168.63.129.16`, Alibaba Cloud's
metadata `100.100.100.200`) and non-unicast addresses are always
refused, and so are the private mesh (overlay, tailnet ranges) and the
control plane's internal Docker network (`agent.mesh.avoid_cidrs`) unless
an instance admin lists the host in `deploy.allowed_internal_hosts`
(`host_not_allowed`). Ordinary LAN and private Git servers outside those
networks keep working. IP literals are refused when the resource or org
registry is saved. Git errors shown to users are one short line, never the
remote's own output (`remote: ...`), and scrubbed. Git never follows HTTP
redirects (`http.followRedirects=false`): an allowed host cannot send the
fetch to an address that was never checked. *Residual*: a name can
resolve differently between the check and git's own lookup (DNS
rebinding); the agent's check narrows probing, it does not pin addresses.
Image pulls (`docker pull` by the Engine) are not resolved by the agent;
registry IP literals in the never-allowed ranges are refused when saved —
the image of an image source and every service image of an inline compose
file — and, for a compose file read from a repository, when the deploy
pins its images, before any pull (the managed registry is allowed); IPv6
literals in brackets (`[::1]:5000/x`) are split bracket-aware and checked
like any other. A resource's registry credentials are sent only to the
registry they name — for a compose stack's pulls and rollouts, and for a
single image too (an image moved to another registry pulls anonymously).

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
  concurrent opens cannot exceed it).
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
(base64, URL-encoded, split) is not caught — don't log secrets. An agent
can only add lines for resources placed on its own server (checked per
line). Logs are `log:read`; retention and size caps bound what is kept.
Job output is masked by the agent the same way before it leaves the host.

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
Databases are **not published** by default: only resources of the same
environment reach them, by name, on the environment network. Publishing
requires `resource:update` + `deploy:create` and typing the slug; the
answer carries a warning; the published port comes from the server's
allocated range and the host firewall opens it (and closes it again when
unpublished). Redis/Valkey passwords are passed through a config file, not
the command line (visible in the host's process list). Database rollouts
stop the old server before starting the new one (no two servers on one
data directory).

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
(request again) instead of deploying a diff nobody approved. Allowed
sources, runtime policy and quotas are checked again at dispatch; nothing
deploys into a deleted environment. A one-click database's exposure change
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
privileges, referenced by catalogue tag — `block_root_user` and
`require_pinned_digest` do not apply to them; the other four rules do.

**Quotas.** Per project and per environment: resources, replicas, CPU,
memory, storage. With a CPU or memory quota, workloads must declare the
matching limit (unlimited usage cannot be counted). Checked in the
mutating transaction under a per-project advisory lock, so concurrent
requests cannot both take the last slot. Lowering a quota below current
usage keeps what runs and refuses growth. Restart counts too, and is
refused on a stopped resource (`resource_stopped`: use start), so a restart
cannot run a workload the quota no longer has room for. Pull request
preview copies count like any resource: a preview that does not fit is
skipped, and the pull request comment says why.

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
  `pull_request`. No `administration`, `checks` or `deployments`.
- **Webhook verification.** `POST /api/v1/github/webhooks/{app}` is public
  and unauthenticated by design. Before anything else it applies a per
  client address limit (600/min, burst 300; IPv6 by /64, `X-Forwarded-For`
  only from `server.rate_limit.trusted_proxies`), then streams the body —
  at most GitHub's 25 MB, eight deliveries read at a time; the router-wide
  `server.body_limit` does not apply to this route — through HMAC-SHA256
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
  (mesh overlay, the control plane's internal network) unless the host is
  in `deploy.allowed_internal_hosts`; IP-literal hosts are checked the same
  way; redirects are never followed; answers are read in chunks and refused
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
  counts as a fork. Inside a preview environment, `${{ RESOURCE.NAME }}`
  references between its own (copied) resources resolve although the copies
  have no author and the event no person: their values were copied under
  the preview's secret policy, so a fork's preview resolves them to empty
  secrets. References never reach outside the environment. Build error
  text in pull request comments is escaped (no Markdown, HTML, links or
  `@mentions` from build output). Previews are torn down when their pull
  request closes (straight from the preview rows, whatever the settings
  say now), when they idle past their TTL (maintenance leader, rows
  locked), with their app or installation, with their template
  environment, and by a leader sweep for preview environments nothing
  tracks any more.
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
  redelivery (they contain commit messages and author names/emails).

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
  with normal certificate verification); otherwise `412 panel_not_ready`.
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
- **Input that reaches Traefik rules** is validated at the API: host names
  (LDH, lowercase, punycode), path prefixes (`[A-Za-z0-9._~-]` segments),
  header names and printable header values (no CR/LF; hop-by-hop and
  `Host` refused), CIDRs parsed, rate limits bounded. Reserved and internal
  names (`*.kubeify.internal`, `localhost`, `local`, `internal`, `test`, …)
  are refused, as is a name another org uses or the panel domain.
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
  the overlay; the control endpoint still requires mTLS.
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
  the names, and only the certificates for those names.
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
  with the account if a key is suspected compromised.
- **DNS provider credentials** (Cloudflare token, AWS keys, TSIG secret):
  encrypted with the owner's data key, write-only (the API returns only
  which fields are set), never logged; errors are reported without URLs.
  Managing an org's providers needs `provider:manage`; instance providers
  need instance admin. Use least privilege: a Cloudflare token limited to
  `Zone:DNS:Edit` on the zones, an IAM policy limited to
  `route53:ChangeResourceRecordSets`/`ListResourceRecordSets`/`GetChange` on
  the hosted zone (plus `ListHostedZonesByName` without a configured zone
  ID), a TSIG key allowed to update only `_acme-challenge` names. Route 53
  can assume a role (STS, 15-minute credentials) instead of using the keys
  directly. Records are removed after every validation, successful or not.
- **SSRF.** Cloudflare and Route 53 endpoints are fixed by configuration.
  An org's RFC 2136 server may not be a loopback, link-local or metadata
  address, the mesh or the internal network (instance admins may point an
  instance provider anywhere, e.g. a local BIND). The ACME directory is set
  by instance admins only (https). Propagation checks only send DNS queries
  to the configured resolvers and the zone's name servers.
- **HTTP-01 responder** (`/.well-known/acme-challenge/{token}` on
  `kubeify-server`, reached through Traefik on port 80): unauthenticated by
  design; returns only the key authorization of a live token (public per
  RFC 8555, nothing secret), validates the token's characters, and sits
  behind the router-wide rate limit and Traefik's rate limit on the route.
  Tokens expire after an hour and are deleted after each order.
- **Rate limits (CA).** Failed orders back off from 10 minutes to a day (at
  least an hour after `rateLimited`); automatic orders are created once per
  routed name; "renew now" is limited to once a minute per certificate.
  This keeps an instance well under Let's Encrypt's failed-validation and
  duplicate-certificate limits. Tests use Pebble or Let's Encrypt staging,
  never production.
- **Uploads** are validated: the key must match the leaf, the chain must
  link (each certificate signed by the next; it is reordered leaf first),
  the certificate must be valid now and cover the names it is assigned to;
  encrypted keys are refused. Uploading needs `domain:manage` at the org.
- **Expiry**: `certificate.expiring` audit events at 21/7/3/1 days (see
  `architecture.md`), before outages (spec §10).

## Not yet built

| Area | Status | Planned |
|---|---|---|
| Authentication, sessions, API tokens | built (above); job routes stay **dev-only** (`server.dev_endpoints`) until jobs are scoped to orgs | Phase 10: full review of the auth flows |
| Authorization, audit | built (above), with deploy controls (approvals, freeze windows, allowed sources, runtime policies, quotas) | Phase 10: RBAC bypass review |
| Run-as-root detection | `block_root_user` requires an explicit non-root `user`; the image's own `USER` is not inspected | inspect the image config at pull time on the agent |
| Volume sizes | storage quotas count declared `storage_mb` (or 1 GiB per volume); Docker does not cap volume size | Phase 6: PVC sizes and Kubernetes ResourceQuotas |
| Approval of tag-based images | an approved image tag is resolved to a digest when the deployment starts (not when requested) unless `require_pinned_digest` is on | resolve at request time if needed |
| Sign-in provider SSRF | `https` only (loopback `http`), no redirects, 1 MiB responses, discovered endpoints checked the same way; URLs set by instance admins | Phase 10: egress policy for admin-supplied URLs |
| Host firewall | built (above): nftables (tested on Debian 13), ufw/firewalld (unit-tested only; real-host tests pending); published app ports (Phase 3) follow the edge router's routes; a refresh that fails before containers join a new network fails the command (closed) | HTTP/HTTPS entrypoints with domains (Phase 5) |
| Rate limits | per control-plane instance and in memory (enrollment, renewal, ping, control lookup): N instances allow N times the rate, a restart resets them. The bound on certificate renewals that matters is in the database (an unconfirmed chain renews at most 3 times within 24 h, across instances) | a shared limiter only if multi-instance deployments need one |
| Node identity | built (above): internal CA, join tokens, mTLS agent gRPC, rotation, revocation, mesh-only control endpoint | Phase 7: CA in self-backups |
| Mesh relay | single-instance pairing (relayed pairs must share a control-plane instance; see `decisions.md`); no per-node bandwidth limit | cross-instance forwarding with HA control planes |
| Bootstrap certificate | self-signed by the installer | internal-CA-issued (D8) |
| Secrets at rest | keyring built (Phase 3): secret variables, secret files, registry credentials, deployment secret bundles, terminal recordings, mail secrets | KMS master keys later |
| Build isolation | one BuildKit daemon (layer cache, cache mounts) per org per build server; contexts confined to the checkout; per-resource build caches; RUN steps reach the internet but the mesh only on the registry port | per-org build servers through `build.server_id`/labels for full isolation; network-less builds and rootless BuildKit later |
| Registry access for people | none (tokens are minted for builds and pulls only) | a token endpoint (`docker login` with an API token) later |
| Self-update | manual `kubeify install` | Phase 8: signed rolling updates with rollback |
| Terminal relay across instances | Postgres `NOTIFY` (best effort, 256 KiB/s); tested by unit tests only | a direct instance-to-instance channel if HA control planes need more |
| Log scrubbing | exact matches of secret values (≥ 4 bytes; multi-line values line by line) on the agent, again on the control plane before deployment logs and stored command output; shorter secrets are accepted with a warning and are not masked (`decisions.md`) | encoded variants (base64/URL) if needed |
| Database backups | the hook only (`backup.hook`) | Phase 7 |
| GitHub webhooks on 443 | with a panel domain (Phase 5) the panel and webhook path are served with a public (ACME) certificate; without one, the bootstrap (self-signed) certificate as before; deliveries rate limited per IP and per app (in memory, per instance); replays deduplicated by body hash for 90 days | — |
| Public certificates | built (above): ACME HTTP-01/DNS-01, uploads, renewal, distribution; DNS providers Cloudflare, Route 53, RFC 2136; certificates in Kubernetes Secrets come with Phase 6 | more DNS providers on demand; ARI (RFC 9773) renewal windows; revocation from the dashboard |
| GitHub API egress | resolver drops loopback, metadata and Kubeify's private networks; no redirects; 8 MiB answers | Phase 10: egress policy for admin-supplied URLs |

A full security review (auth flows, RBAC bypass, secret leakage, SSRF,
container escape vectors) is Phase 10.
