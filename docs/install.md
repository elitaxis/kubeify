# Installing Kubeify

> The installer checks the server first (preflight), offers to install what
> is missing (Docker Engine, WireGuard tools, time sync) and asks before each
> step, then brings up the control plane on this server, its private mesh
> address and (after asking) the host firewall. More servers join with
> `kubeify join`.

## One-line install

```sh
curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/install.sh | sh
```

`https://get.kubeify.dev` is the planned short URL; until it exists, use the
GitHub URL above. Run as root (`| sudo sh` from a normal account).

Pass flags to the installer after `sh -s --`:

```sh
curl -fsSL <url> | sh -s -- --yes --mode=k8s --mesh=wireguard --domain=example.com
curl -fsSL <url> | sh -s -- --dry-run             # preflight and plan only
curl -fsSL <url> | sh -s -- --version 0.2.0       # a specific release
curl -fsSL <url> | sh -s -- --uninstall           # or: uninstall, preflight, status, ...
```

### What `install.sh` does

The script is short POSIX `sh`; all logic lives in the `kubeify` binary.

1. Checks for Linux on `x86_64` or `aarch64` and root.
2. Downloads `kubeify-<arch>-unknown-linux-musl` and `SHA256SUMS` from the
   release (latest, or `--version` / `KUBEIFY_VERSION`).
3. Verifies the SHA-256 checksum. If `cosign` is installed, it also verifies the
   binary's keyless signature, which must come from this repository's release
   workflow.
4. Installs the binary to `/usr/local/bin/kubeify` and runs
   `kubeify install <your flags>`.

### What `kubeify install` does

1. **Preflight** (read-only): checks the server and prints a table — see
   [Preflight](#preflight). `kubeify preflight` runs the same checks alone.
2. **Prerequisites**: for each missing item it explains what it is, why
   Kubeify needs it and exactly what will be installed (packages, repository
   URL, signing-key fingerprint), then asks `[y/N]` on the terminal
   (`/dev/tty`, so it works with `curl | sh`). `--yes` answers yes;
   `--dry-run` only prints. If you decline Docker, or something cannot be
   installed automatically, the installer stops and prints the exact manual
   steps. It never reboots, never upgrades or replaces an existing Docker, and
   never touches containers it did not create.
3. Downloads this version's signed **release manifest** and verifies its
   minisign signature with the public key built into the binary. The manifest
   pins every image by digest.
4. Prints the plan: containers to create, replace or keep, the database, the
   secrets master key and setup token. With `--dry-run` it stops here.
5. Asks for confirmation (skipped with `--yes`), then:
   - writes configuration, secrets and a bootstrap TLS certificate to
     `/etc/kubeify` (mode 0700, root only)
   - creates the **secrets master key** on the first install (never again)
   - issues a **one-time setup token** and stores only its hash
   - pulls the images **by digest**
   - starts the containers in order and waits until each one is ready
   - checks `https://localhost:<port>/api/v1/ready` and `/` through Traefik
   - enrolls this host's own **agent** (`kubeify-agent`, systemd) so the
     control-plane host appears as a server; skipped without systemd
6. Prints the dashboard URL, the TLS certificate's SHA-256 fingerprint and the
   setup token. Open the URL, compare the fingerprint, and enter the token to
   create the owner account. The token is shown once; it is not written to the
   log.

Everything is logged to `/var/log/kubeify/install.log` (secrets excluded).

If a step fails, the error names the step and nothing is deleted.
`/etc/kubeify/install.json` records the failure. Run `kubeify install` again to
continue; it repairs the partial install. Prerequisites installed before a
failure stay installed.

## Preflight

```sh
kubeify preflight                 # table; exit 0 ready, 1 blocked, 2 prerequisites missing
kubeify preflight --json          # the report, the install plan and manual steps
kubeify preflight --fix [--yes]   # install the missing prerequisites (asks first), check again
kubeify preflight --mode=k8s --kubeconfig ~/.kube/config --database-url-file /root/db-url
```

Example on a fresh Debian 13 server (`+` = can be installed for you, `!` =
warning, `✗` = blocks the install, `–` = not applicable):

```text
   Check             Found                              Required
✓  Operating system  Debian GNU/Linux 13 (trixie)       Ubuntu 22.04/24.04, Debian 12/13,
                                                        Rocky/AlmaLinux 9/10
✓  CPU architecture  x86_64                             x86_64 or aarch64
✓  Privileges        root                               root
✓  Kernel            6.12.57+deb13-amd64                5.4 or newer
✓  Service manager   systemd                            systemd
✓  cgroups           v2 (unified)                       v2
✓  CPU               4 logical CPUs                     2+ recommended
✓  Memory            7.7 GiB                            1 GiB min, 2 GiB recommended
✓  Free disk         76.0 GiB on /var/lib               5 GiB min, 20 GiB recommended
✓  Time sync         synchronized (systemd-timesyncd)   NTP synchronization (chrony or
                                                        systemd-timesyncd)
+  Docker Engine     not installed                      24.0 or newer, running
                     → will install Docker CE from download.docker.com (asks first)
+  containerd        not installed                      installed with Docker
                     → installed together with Docker (containerd.io)
+  WireGuard         module available, no wg tool       kernel module + wireguard-tools
                     → will install wireguard-tools (asks first)
✓  Port 8443/tcp     free                               free (bootstrap dashboard)
✓  Port 80/tcp       free                               free (apps and panel domain, later)
✓  Port 443/tcp      free                               free (apps and panel domain, later)
✓  Firewall tool     nft                                nftables, ufw or firewalld
–  Kubernetes        -                                  not needed (--mode=docker)
✓  PostgreSQL        bundled container (postgres:16)    16 or newer
```

| Check | Requirement | If missing |
|---|---|---|
| Operating system | Ubuntu 22.04/24.04, Debian 12/13, Rocky Linux 9/10, AlmaLinux 9/10 | Warning: other distributions work when Docker is already installed, but nothing is installed for you |
| CPU architecture | x86_64 or aarch64 | Blocks |
| Kernel | 5.4 or newer | Warning |
| cgroups | v2 | Warning, with the kernel parameter to set (you reboot when convenient) |
| CPU | 2+ logical CPUs recommended | Warning |
| Memory | 1 GiB minimum (fails below ~900 MiB), 2 GiB recommended | Blocks / warning |
| Free disk | on Docker's filesystem: 5 GiB minimum, 20 GiB recommended | Blocks / warning |
| Time sync | NTP synchronized (chrony, systemd-timesyncd, ntpd) | Enabled for you (in containers the host keeps time) |
| Docker Engine | 24.0 or newer, running | Installed from Docker's repository, or started; an older Docker blocks (upgrade it yourself) |
| containerd | comes with Docker | Installed with Docker |
| WireGuard (`--mesh=wireguard`) | kernel module + `wireguard-tools` | Tools installed for you; a kernel without the module blocks |
| Tailscale (`--mesh=tailscale`) | `tailscale` | Warning with the official install steps (install it yourself; not installed automatically) |
| Ports | `--port` (default 8443) free; 80/443 free | The dashboard port blocks; 80/443 warn (needed later for apps and the panel domain) |
| Firewall tool | nftables, ufw or firewalld | Warning (needed for the host firewall step; the installer asks before changing rules) |
| Kubernetes (`--mode=k8s`) | k3s, or a reachable `--kubeconfig` API server | Unreachable kubeconfig blocks; no k3s warns (Kubernetes features arrive later) |
| PostgreSQL | bundled container, or `--database-url` reachable and 16+ | External: unreachable or older than 16 blocks. The password is never printed |

### What gets installed automatically

Only on the supported distributions, and only after you say yes:

| Item | Ubuntu / Debian | Rocky / AlmaLinux |
|---|---|---|
| Docker Engine | `docker-ce docker-ce-cli containerd.io docker-buildx-plugin` from `https://download.docker.com/linux/{ubuntu,debian}` (`<codename> stable`), key `https://download.docker.com/linux/{ubuntu,debian}/gpg` saved as `/etc/apt/keyrings/docker.asc`, repository `/etc/apt/sources.list.d/docker.sources` | same packages from `https://download.docker.com/linux/rhel/<major>/<arch>/stable`, key saved as `/etc/pki/rpm-gpg/docker-ce.asc`, repository `/etc/yum.repos.d/docker-ce.repo` |
| Docker's signing key | fingerprint `9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88` | fingerprint `060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35` |
| WireGuard tools | `wireguard-tools` (distribution repository) | `wireguard-tools` (distribution repository) |
| Time sync | enable the installed `chrony` or `systemd-timesyncd`; otherwise install `systemd-timesyncd` | enable `chronyd`; otherwise install `chrony` |

The installer downloads Docker's key over HTTPS and refuses to write it unless
it contains exactly one primary key with the pinned fingerprint. Then
`systemctl enable --now docker`. Package installs use `apt-get`/`dnf` with
`-y`; nothing is removed. `kubeify uninstall` keeps these packages.

### Manual steps

When something cannot be installed for you (unsupported distribution, no
systemd, you answered no), the installer prints the exact commands. For
Docker, follow <https://docs.docker.com/engine/install/> for your
distribution, then `systemctl enable --now docker`. For example, the Debian
steps the installer would run are:

```sh
apt-get update
apt-get install -y --no-install-recommends ca-certificates
install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
gpg --show-keys /etc/apt/keyrings/docker.asc   # must show 9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin
systemctl enable --now docker
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-y`, `--yes` | ask | Confirm automatically, including installing prerequisites. Never deletes data. A firewall change is confirmed on its own only with proof that your SSH port stays open (see [Host firewall](#private-mesh-and-firewall)). |
| `--dry-run` | | Print the preflight and the full plan and exit. Changes nothing and does not need root. |
| `--mode docker\|k8s` | `docker` | Runtime mode. `k8s` also checks for k3s or `--kubeconfig` (Kubernetes features arrive in a later phase). |
| `--mesh wireguard\|tailscale` | `wireguard` | Private network between servers (see [Private mesh and firewall](#private-mesh-and-firewall)). Fixed after the first install: a different value is refused. |
| `--mesh-cidr CIDR` | `10.213.128.0/17` | WireGuard overlay network (private IPv4, /16–/26, must not overlap `--internal-subnet` or Docker's default pools). Fixed once a server has a mesh address. |
| `--headscale-url URL` | Tailscale's | `--mesh=tailscale`: your Headscale (or other control server). |
| `--tailscale-auth-key-file FILE` | | `--mesh=tailscale`: auth key servers join the tailnet with (stored encrypted; changeable later in the API). |
| `--mesh-port PORT` | `51820` | WireGuard UDP port on every server (`--mesh=wireguard`). Fixed after the first install; every node is told to use it and firewalls follow. |
| `--firewall ask\|skip` | `ask` | `ask`: show the host firewall rule set and ask (`--yes` agrees). `skip`: you manage the firewall yourself; Kubeify never touches it (`--no-firewall` is the old spelling). |
| `--port PORT` | `8443` | HTTPS port for the dashboard (the bootstrap entrypoint, decision D8). |
| `--domain DOMAIN` | | Panel domain, stored for later: once DNS points here and you enable it in Settings, Traefik serves it on 443 with Let's Encrypt. |
| `--database-url URL` | bundled | External PostgreSQL 16+ (`postgres://user:pass@host:5432/db?sslmode=require`). Also `KUBEIFY_DATABASE_URL`. Prefer `--database-url-file FILE`: command lines are visible to other users. Checked for connectivity and version; never printed or logged. |
| `--kubeconfig FILE` | | `--mode=k8s` with an existing cluster: checks that its API server is reachable. |
| `--registry HOST[/PATH]` | | Pull every image through a mirror (see below). |
| `--new-setup-token` | | Issue a new one-time setup token (only useful before the owner account exists). |
| `--bind ADDR` | `0.0.0.0` | Host address the dashboard port is published on. |
| `--host NAME` | primary IP | Host name or IP used in the dashboard URL and certificate. |
| `--san NAME` | | Extra certificate name or IP. Repeatable. |
| `--download-url URL` | GitHub Releases | Mirror of the release files (see below). |
| `--internal-subnet CIDR` | `10.213.37.0/24` | Private IPv4 subnet (/16–/28) of the `kubeify-internal` network. The server trusts `X-Forwarded-For` only from this subnet (i.e. from Traefik). Change it only if it clashes with a network on the host; an existing network keeps its subnet. |
| `-v`, `--verbose` | | Show debug output on the terminal. |

The bundled database cannot be switched to an external one (or back) by
re-running the installer: that needs a dump and restore.

Settings are remembered. A later `kubeify install` (repair or upgrade) reuses
them unless you pass new values.

Environment variables for `install.sh`: `KUBEIFY_VERSION`,
`KUBEIFY_DOWNLOAD_URL`, `KUBEIFY_NO_COSIGN=1` (skip cosign even when it is
installed) and `KUBEIFY_ALLOW_INSECURE_HTTP=1` (permit a plain `http://`
mirror; by default `install.sh` only downloads over `https://`, or `file://`
with curl). `KUBEIFY_REGISTRY` and `KUBEIFY_DOWNLOAD_URL` are also read by
`kubeify install`.

## What gets installed

| Container | Image (pinned by digest) | Network | Published port |
|---|---|---|---|
| `kubeify-postgres` | `postgres:16-alpine` (not with `--database-url`) | `kubeify-internal` | none |
| `kubeify-server` | `ghcr.io/elitaxis/kubeify-server` | `kubeify-internal` + `kubeify-edge` (outbound only) | none |
| `kubeify-web` | `ghcr.io/elitaxis/kubeify-web` | `kubeify-internal` | none |
| `kubeify-traefik` | `traefik:v3` | `kubeify-edge` + `kubeify-internal` | `--port` (default 8443/tcp) |

- `kubeify-internal` is a Docker `internal` network with no route to the
  internet. The API and Postgres are reachable only from Kubeify's own
  containers (decisions D7 and D8).
- The server is also attached to `kubeify-edge` so it can make **outbound**
  connections: sign-in providers (OIDC/OAuth), Resend or an SMTP server,
  an external database. It publishes nothing and has no alias there;
  Traefik reaches it only over `kubeify-internal`. Postgres and the web app
  have no outbound access. If you filter egress on the host, allow the
  server to reach your identity provider and mail service.
- Traefik is the only container that publishes a port. It serves the dashboard
  and `/api` on the same HTTPS origin. Its routes are files written by the
  installer; it gets **no Docker socket**.
- All containers drop capabilities where they can, set `no-new-privileges`, use
  read-only root filesystems (except Postgres), and run as non-root users.
- Data lives in the Docker volumes `kubeify-postgres-data` and
  `kubeify-server-data`.
- Host files:
  - `/etc/kubeify/install.json`: install state
  - `/etc/kubeify/release/`: the verified manifest and its signature
  - `/etc/kubeify/secrets/`: the generated database password (or the
    external database URL), readable only by the consuming container's user
  - `/etc/kubeify/secrets/master-key`: the secrets-encryption master key
    (below)
  - `/etc/kubeify/secrets/server/setup-token-hash`: SHA-256 of the one-time
    setup token
  - `/etc/kubeify/traefik/`: Traefik configuration and the bootstrap certificate
  - `/usr/local/bin/kubeify`
  - `/var/log/kubeify/install.log`

### Secrets master key and setup token

- **Master key**: 32 random bytes, stored as standard base64 (44
  characters, no newline) in
  `/etc/kubeify/secrets/master-key` (owner uid 65532, mode 0400, inside the
  root-only `/etc/kubeify`). The server reads it from a read-only file mount
  at `/run/secrets/kubeify-master-key` (`KUBEIFY_SECRETS_MASTER_KEY_FILE`),
  never from an environment variable. Every secret Kubeify stores is
  encrypted with it, so the installer creates it once and **never replaces
  it**: if the file is missing while the database exists, `kubeify install`
  refuses and tells you to restore it. Back it up with your database
  backups.
- **Setup token**: `kubeify_setup_` plus 52 base32 characters (256 bits),
  printed once at the end of the first install. Only its SHA-256 (hex) is
  stored, mounted read-only at `/run/secrets/kubeify/setup-token-hash`
  (`KUBEIFY_SETUP_TOKEN_HASH_FILE`). The dashboard's setup screen asks for it
  before creating the owner account; once an owner exists the setup route is
  disabled. Lost it before that? `kubeify install --new-setup-token`.

### Ports

| Port | Who | Notes |
|---|---|---|
| `8443/tcp` (or `--port`) | Traefik, public | Bootstrap dashboard over HTTPS. Allow it in your cloud firewall or security group. |
| `443/tcp` (or `--join-port`; `0` = not published) | Traefik, public | Agent join endpoint (D7): TLS passthrough for `join.kubeify.internal` (join tokens only) and, with the WireGuard mesh, `relay.kubeify.internal` (agent mTLS, relay for NAT'd servers). Until this host's agent is on the mesh it also routes `control.kubeify.internal`; afterwards that route exists only on the mesh address. With `--join-port 0`, servers join through the dashboard port, which routes the same names. |
| `51820/udp` | kernel WireGuard (`kubeify0`) | Built-in mesh. The host firewall allows it only from known peers. Allow it in your cloud firewall for servers that should connect directly (others use the relay). |
| `8445/tcp` on the mesh address only | Traefik `mesh` entrypoint | Agent control endpoint (mTLS), reachable only over the mesh. |
| `8447/tcp` on the mesh address only | `kubeify-registry` (started with the first build) | The Kubeify-managed image registry (TLS from the internal CA, short-lived tokens), reachable only over the mesh. Nothing to open in cloud firewalls. Runs on the control-plane host unless an admin chooses another server (`PUT /api/v1/instance/registry`). |

Later phases route apps and the panel domain on 80/443; since Phase 4 the one
HTTP path routed on 443 is the GitHub webhook receiver (see "Connecting
GitHub"). Agents never listen on any TCP port.

**Builds.** The installer does not change for builds: the agent starts the
BuildKit daemon of the org (`kubeify-buildkitd-<org>`, one per org that builds there; idle ones stop after 15 minutes) on a build server and the registry on
the control-plane host the first time something is built, pulling the
pinned images from `mirror.gcr.io` (override with `deploy.buildkit_image`
/ `deploy.registry_image`, e.g. for air-gapped mirrors). Label servers that
should build with `role=builder`; with a single server, allow builds on it
per resource (`build.allow_app_server`) or per environment. To build for
other CPU architectures, install QEMU emulation on the build server
yourself (`docker run --privileged --rm tonistiigi/binfmt --install all`).

## Private mesh and firewall

**WireGuard (default).** During step 9 the control-plane host's agent
enrolls and creates `kubeify0` with the first overlay address
(`10.213.128.1`). Step 10 then publishes the agent control endpoint only on
that address (`10.213.128.1:8445`), removes the public
`control.kubeify.internal` route and waits until the agent reconnects over
the mesh. Every server that joins generates its WireGuard key locally,
gets the next address and the full peer list; the control plane pushes
updated peer lists to every server when servers join or leave, change
endpoints or rotate keys (every 30 days by default, staged so tunnels stay
up; `POST /api/v1/servers/{id}/mesh/rotate` rotates now). Servers that
cannot reach each other over UDP (both behind NAT, UDP filtered) fall back
to a relay through the control plane on 443 automatically (slower: see
`docs/security.md`). `kubeify-network.service` restores `kubeify0` and the
firewall at boot, before Docker. Check it with:

```sh
kubeify-agent mesh status   # address, peers, handshake age, relay
wg show kubeify0
```

Peers dial each server at the address the control plane sees it connect
from (if public), else at the endpoints the server advertises — but only
endpoints that are public, equal that observed address (e.g. servers in one
private network/VPC joining over their private addresses), or lie in the
control plane's `agent.mesh.endpoint_networks` (environment
`KUBEIFY_AGENT_MESH_ENDPOINT_NETWORKS` of `kubeify-server`, comma-separated
CIDRs). Other advertised endpoints are ignored and shown as a
`mesh_endpoint_rejected` event on the server page; such servers still
connect (peers learn their address when they reach out, or use the relay).
If the host has a public address it cannot see (1:1 NAT), set
`mesh_endpoint = "203.0.113.7:51820"` in `/etc/kubeify-agent/agent.toml`.

**Tailscale / Headscale.** Install Tailscale on every server first
(<https://tailscale.com/download/linux>; Kubeify does not install it), then
`kubeify install --mesh=tailscale --tailscale-auth-key-file key.txt
[--headscale-url https://hs.example.com]`. Use a **tagged, pre-approved**
key limited to `tag:kubeify` (the default tag; change tags and the key
under `PATCH /api/v1/mesh`), with tailnet ACLs that let `tag:kubeify` reach
only `tag:kubeify`. Prefer **ephemeral** keys, and **single-use** keys if
you join servers one at a time (replace the key before each join). The
key is sent to each server once, when it joins (audited); a server that
could not use it (e.g. Tailscale was not installed yet) needs a re-key:
`POST /api/v1/servers/{id}/mesh/rotate`, which also lets it report a new
tailnet address (a changed address is refused otherwise). A compromised
server can use a reusable key to add machines to your tailnet with the
key's tags until you revoke the key in the Tailscale/Headscale admin —
keep the tags' ACLs narrow. Each agent runs `tailscale up` with the key and
reports its tailnet address; the control endpoint moves to the control
plane's tailnet address. *Tailscale was tested with a fake `tailscale`
binary only (no tailnet credentials available); treat it as preview.*

**Until the mesh is up** the agent control endpoint (SNI
`control.kubeify.internal`) is passed through on the public join port, so
the first agents can connect. It needs a node certificate (mTLS) and allows
20 connections per address, but it should only be on the mesh (D7): the
installer prints a warning, `kubeify status` shows "control endpoint public
(mesh not up)" with the ports it is on (the bootstrap port too, so also
with `--join-port 0`) and reports the install as degraded while this host's
agent runs, and re-running `kubeify install` once the mesh works removes it.
The switch never leaves agents without a route: the installer publishes the
mesh endpoint while keeping the public route, waits until this host's agent
is connected through the mesh endpoint (the control plane advertises it
only once that agent reports its mesh working), and only then removes the
public route; if anything fails on the way, the public route comes back.
A re-run (repair, upgrade) never trusts the mesh address it remembered:
it starts from the public route without the mesh endpoint and switches
again only after the same live check, so a mesh that went down keeps (or
gets back) the public route and the install state stops claiming the
mesh. A re-run is also triggered when the recorded mesh route is no
longer live. `kubeify status` asks this host's agent live (the same check
as `kubeify-agent self-check`: an assignment, an address and no error) and
reports the install as degraded — with the reason — when the mesh is down,
also after a successful switch, when the agent cannot be asked, or when it
is not connected through the recorded mesh endpoint; a re-run repairs the
same conditions. The installer records each route change in
the control plane (`kubeify-server agent control-route`), which the API
reports as `control_endpoint_public` / `control_route`.

**Host firewall.** After the mesh step the installer shows the rule set the
agent would apply and asks (`--yes` agrees, `--firewall=skip` skips):

- inbound is dropped except SSH (every port sshd listens on — also a
  socket-activated sshd (`ssh.socket`) — including the one you are
  connected to), Traefik's 80/443 and the dashboard/join ports, everything
  on the mesh interface, traffic from Docker's own bridge networks to the
  host, WireGuard from known peers, ICMP and DHCP;
- Docker-published ports are limited to those public ports too (Docker's
  own rules are not touched);
- nftables gets one table, `inet kubeify`; with ufw or firewalld active,
  Kubeify adds rules through them instead. ufw must deny incoming traffic
  by default (`ufw status verbose` → `Default: deny (incoming)`): if it
  allows, the installer asks to set it to deny (`--yes` agrees; restored
  on uninstall). firewalld's default zone must not accept everything
  (`trusted`, or target `ACCEPT`) — choose another with
  `firewall-cmd --set-default-zone=public`. Both need **nftables** as
  well, because Docker-published ports bypass ufw and firewalld: without
  `nft` the installer does not apply anything and tells you to install it
  (`apt-get install nftables` / `dnf install nftables`). *ufw and
  firewalld are unit-tested; tests on real hosts are still pending.*

The change reverts itself after 3 minutes unless confirmed. Interactively
the installer asks you to open a **new** SSH session first; if your current
session dies, the timer restores the old rules (the policy Kubeify applied
before, or your own rules if there was none). With `--yes` it confirms on
its own only when the port of the SSH session it runs in is allowed (or,
without a session, when `sshd -T` and sshd's listening sockets agree on
allowed ports); otherwise it leaves the change armed, prints a warning and
you confirm with `kubeify-agent firewall confirm` after checking a new SSH
session — or let it revert. If an apply fails, the agent keeps the
previous rules, retries every 30 s and reports the error
(`kubeify-agent firewall status`, `GET /servers/{id}/firewall` →
`last_error`). Once confirmed, the SSH
ports are stored in `/etc/kubeify-agent/agent.toml`
(`[firewall] confirmed_ssh_ports`); the agent keeps them open in every
later re-apply (peer changes, reboots) even if it cannot detect sshd then.
If sshd no longer listens on one of them, remove it there and run
`kubeify-agent firewall apply`. Inspect or undo it with
`kubeify-agent firewall status` / `kubeify-agent firewall revert`;
`kubeify uninstall` restores the original rules. `kubeify join` asks the
same question (ports 80/443 and SSH).

### Publishing a port

The firewall also governs ports that containers publish on the host
(`docker run -p 9000:9000`, `ports:` in a compose file): Docker forwards
them before ufw/nftables input rules would see them, so Kubeify drops every
forwarded connection whose port is not on its public list. A port you
publish by hand is therefore **blocked from outside** until you list it:

```sh
kubeify-agent firewall apply --public-tcp 80,443,8443,9000   # the full list
kubeify-agent firewall apply --public-udp 3478               # UDP likewise
kubeify-agent firewall status                                # check
```

The list replaces the previous one (include 80, 443 and the dashboard/join
ports), is stored in `/etc/kubeify-agent/agent.toml` and kept across
reboots; the apply arms the usual revert timer (`kubeify-agent firewall
confirm`). Containers can always reach each other and the host. Apps
deployed through Kubeify are routed by Traefik on 80/443 and need no extra
port.

### The bootstrap certificate

The installer uses a self-signed ECDSA certificate for the dashboard host/IP,
`localhost` and `127.0.0.1`, valid for one year. Repairs reuse it and renew it
within 30 days of expiry. Your browser warns once. Before you accept the
warning, compare the SHA-256 fingerprint in the browser with the one the
installer printed (also shown by `kubeify status`). It stays self-signed for
now (see the D8 notes in `decisions.md`: Traefik serves this port before the
server that holds the internal CA runs); agent traffic already uses the
internal CA end to end. Once you set a panel domain, Traefik
serves it on 443 with Let's Encrypt.

## Domains and the panel domain (Phase 5)

Every server's edge router (`kubeify-edge`) serves the domains of the apps
placed on it on ports **80 and 443**; the installer's host firewall already
lists both. On the control-plane host the edge takes 80 and the installer's
Traefik keeps 443, passing app names through to the edge.

**DNS.** For each domain create an `A` (and `AAAA`) record pointing at the
public address of the server the app runs on (or a `CNAME` to a name that
does). A wildcard base for generated names needs `*.apps.example.com` →
your servers. The Domains tab checks DNS and shows a hint ("points here",
"points elsewhere", "not resolving"); it never blocks saving. Behind NAT,
set the server's public address in *Server → Settings → Domains and edge
router* so the hints (and sslip.io-style names) use it. Certificates are
issued automatically once the name resolves (HTTP-01 on port 80; wildcards
need a DNS provider) — see "TLS certificates".

**Panel domain** (D8). After install the dashboard is on the bootstrap port
(`https://<host>:8443`, self-signed certificate). To serve it under your own
name with a trusted certificate:

1. Create `A`/`AAAA` records for the name (e.g. `kubeify.example.com`)
   pointing at the control-plane host(s).
2. *Settings → Domains → Panel domain*: enter the name and save. Within
   seconds the control-plane Traefik routes it on 443 (redirecting 80); the
   certificate follows once DNS resolves.
3. *Check panel domain*: DNS, certificate and HTTPS must all pass.
4. Optionally *Disable bootstrap port* (type the panel domain to confirm).
   The port then answers 403 for the dashboard; it keeps carrying the
   agents' join endpoint, and `/api/v1/ready` for `kubeify status`.

Set `server.public_base_url` (re-run `kubeify install --host
kubeify.example.com`) so emails, OAuth callbacks and GitHub webhooks use the
panel domain.

**If the panel domain stops working** after the bootstrap port was
disabled, re-open the port from the control-plane host:

```sh
docker exec kubeify-server /usr/local/bin/kubeify-server admin open-bootstrap
```

The control plane applies it within seconds (audited as
`instance.routing.open_bootstrap`).

**Generated names.** *Settings → Domains → Generated names*: a wildcard base
(`apps.example.com`) gives apps of environments with *Generated domains* on
(environment settings) and pull request previews names like
`web-production-shop.apps.example.com`. Without a base you may turn on
sslip.io-style names (`web.203-0-113-7.sslip.io`): no DNS setup, but a
third-party DNS service sees every lookup and the names are guessable, so
keep them for trying things out.

## TLS certificates (Phase 5)

Kubeify's control plane obtains and renews certificates itself (D12) and
delivers them to the Traefik of every server that routes the name. Nothing
to install; the defaults issue certificates from **Let's Encrypt** for
every routed name.

**Certificate authority** (*Settings → Instance → Certificates → ACME*,
instance admins): Let's Encrypt (default), Let's Encrypt staging (untrusted
certificates; use it to try things without touching production rate
limits), ZeroSSL (needs the EAB key ID and HMAC key from its dashboard), or
any ACME directory URL. A private ACME CA (step-ca, Pebble) whose HTTPS
certificate is not publicly trusted needs its root in a PEM file named by
`certs.acme_ca_file` in `server.toml`. Set a contact email so the CA can
warn you. Turning off *Issue certificates for routed names* stops automatic
orders (ordered and uploaded certificates still work).

**HTTP-01 (default).** For a name to be issued, its DNS must point at the
server that routes it and port **80** must be reachable from the internet
(the CA fetches `/.well-known/acme-challenge/...`, which Traefik forwards to
the control plane). A `CAA` record, if you have one, must allow the CA
(`0 issue "letsencrypt.org"`). The Domains tab shows each name's state;
a failed order shows the CA's message (for example "DNS problem: NXDOMAIN"
or "Timeout during connect") and is retried automatically (10 minutes,
doubling up to a day), or now with *Retry now*.

**Wildcards and DNS-01.** `*.example.com` (and any name you choose to
validate through DNS) needs a **DNS provider** for the zone: *Settings →
Certificates → DNS providers* (org, `provider:manage`) or *Settings →
Instance → Certificates* (instance-wide, e.g. for a generated-names base).
Give it the zones it holds; Kubeify picks the provider by zone, adds the
`_acme-challenge` TXT record, waits until every authoritative name server
answers it, and removes it afterwards. *Test connection* checks the
credentials.

- **Cloudflare**: an API token with *Zone → DNS → Edit* (and *Zone → Zone →
  Read*) on the zones.
- **Amazon Route 53**: an access key with
  `route53:ChangeResourceRecordSets`, `route53:ListResourceRecordSets` and
  `route53:GetChange` on the hosted zone (plus
  `route53:ListHostedZonesByName` unless you enter the hosted zone ID).
  Optionally a role ARN that Kubeify assumes for each change.
- **RFC 2136** (BIND, Knot, PowerDNS): the primary's IP and port, a TSIG
  key name and secret (base64, `hmac-sha256` default). In BIND, for example:

  ```text
  key "kubeify-acme." { algorithm hmac-sha256; secret "<base64>"; };
  zone "example.com" {
      type primary; file "example.com.zone";
      update-policy { grant kubeify-acme. name _acme-challenge.example.com. TXT; };
  };
  ```

  (`tsig-keygen kubeify-acme.` prints such a key.) Organizations cannot
  point a provider at the control-plane host or its private networks.

If the control plane resolves names differently from the internet
(split-horizon DNS), set `certs.dns_resolvers` to public resolvers so the
propagation check finds the zone's real name servers.

**Your own certificates.** *Upload* takes the PEM chain (leaf and
intermediates, any order) and the private key (PKCS#8, `EC PRIVATE KEY`
or `RSA PRIVATE KEY`, not encrypted). Kubeify checks the key matches, the
chain links, the certificate is valid now and covers the names you assign
it to, and warns when it expires within 30 days. An uploaded certificate is
used in preference to an issued one for the names it is assigned to; renew
it by uploading the new one and deleting the old.

**Renewal and alerts.** Issued certificates renew 30 days before expiry
(configurable; short-lived ones at half their lifetime). An expiring
certificate that has not been renewed, and every uploaded certificate
nearing expiry, raises a `certificate.expiring` event at 21, 7, 3 and 1
days (Activity; notifications arrive in Phase 9).

**Panel domain.** The panel domain gets its certificate the same way
(HTTP-01 through the control-plane host's port 80) and is delivered to the
installer's Traefik; *Check panel domain* waits for it. The bootstrap port
keeps its self-signed certificate.

## Connecting GitHub (Phase 4)

GitHub must be able to reach Kubeify to deliver webhooks (pushes, pull
requests, installations). That needs:

1. **A public URL.** Set `server.public_base_url` (D8: the panel's URL,
   e.g. `https://panel.example.com`); the GitHub App's webhook URL is
   `<public_base_url>/api/v1/github/webhooks/<app id>` and the manifest flow
   redirects the browser to `<public_base_url>/settings/integrations/github/callback`.
   Starting the flow without it fails with `409`.
2. **A route on 443.** The installer routes exactly one HTTP path on the
   public `websecure` entrypoint (host port 443): `POST
   /api/v1/github/webhooks/*`, rate limited by Traefik (20/s average, burst
   100) and then by Kubeify per app; everything else on 443 stays agent
   passthrough or `404`. The server verifies every delivery's HMAC
   signature. On the bootstrap port (8443) the whole API is routed as
   before.
3. **A certificate GitHub trusts.** Until panel domains with Let's Encrypt
   arrive (Phase 5), 443 presents the installer's self-signed bootstrap
   certificate, which GitHub refuses. Either point the panel domain's DNS at
   a TLS-terminating proxy you trust (forwarding to port 443 or 8443), or —
   for testing only — turn off "SSL verification" in the app's webhook
   settings on GitHub. Pushes made while GitHub could not deliver can be
   re-sent from the app's "Advanced → Recent deliveries" page on GitHub;
   deliveries Kubeify received can be reprocessed with `POST
   /api/v1/github/deliveries/{id}/redeliver`.

Webhook payloads larger than `server.body_limit` (2 MiB by default) are
refused with `413`; raise it for very large pushes.

### Manual end-to-end check (owner, with a real GitHub account)

The automated tests use an in-process mock of GitHub's API. To check the
real thing once:

1. With `server.public_base_url` reachable from the internet over trusted
   TLS (see above), open Settings → Integrations → GitHub and start
   "Create GitHub App" (or `POST /api/v1/orgs/{org}/github/apps/manifest`
   with `{"organization": "<your GitHub org>"}` and submit the returned
   `manifest` to `post_url` in a browser form). Confirm on GitHub; you land
   back on the dashboard and the app shows `active`.
2. Install the app (`install_url`) on one test repository with a
   `Dockerfile`. Within seconds `GET /api/v1/orgs/{org}/github/installations`
   lists it and its repository.
3. Create an app resource with `{"type": "dockerfile", "repository":
   {"type": "github", "installation_id": "<id>", "repository":
   "<owner>/<repo>", "ref": "main"}}` and deploy it once by hand: the commit
   on GitHub shows a `kubeify/<project>/<env>/<resource>` status going
   `pending` → `success`.
4. Push a commit to `main`: a deploy starts by itself (deliveries list:
   `processed`), and the status follows it. Push with `[skip deploy]` in
   the message: no deploy.
5. Enable previews on the environment (`PUT
   /api/v1/environments/{id}/github/preview-settings` with `{"enabled":
   true}`), open a pull request: environment `pr-<n>-<env>` appears, the
   pull request gets one Kubeify comment with the URL, and new commits
   update it. Merge or close it: the environment disappears and the comment
   says so.
6. In the app's settings on GitHub, "Recent deliveries": every delivery is
   `200`/`202`. Redeliver one: Kubeify answers `200 duplicate`.

## Status, repair and upgrade

```sh
kubeify status          # containers, health, image digests, versions, URL, fingerprint
kubeify status --json   # machine-readable; exit code 2 when degraded
kubeify install         # on an installed server: repair (reconcile to the manifest)
```

To upgrade, run the installer from a newer release:
`curl ... | sh -s -- --version X.Y.Z`. That binary installs its own release.
The installer refuses to:

- downgrade
- skip past a release's `min_compatible_version`
- change Postgres' major version

## Uninstall

```sh
kubeify uninstall                 # asks about the agent, the containers, then separately about data
kubeify uninstall --yes           # removes containers and networks, keeps data
kubeify uninstall --yes --purge   # also deletes volumes and /etc/kubeify (irreversible)
kubeify uninstall --purge --delete-workload-volumes   # also app/database data, without asking
curl -fsSL <url> | sh -s -- --uninstall
```

**Workloads.** Apps, databases, scheduled-job runs, the edge router, the
probe and file helpers, build and registry containers — everything the
agent created carries `kubeify.managed=true` plus a resource or environment
ID or a Kubeify system role (both are required; a container that only
copies the managed label is not Kubeify's). Without `--purge`, uninstall
only says how many there are and leaves them running. With `--purge` it
lists every such container (name, role, resource, running or stopped) and
network, asks before removing them (`--yes` answers that), and lists the
workload volumes (application and database data) separately: they are
deleted only after their own confirmation, which `--yes` never gives — or
with `--delete-workload-volumes`. Containers, networks and volumes without
the label (yours) are never touched. On a server that only joined,
`kubeify uninstall --purge` removes its workloads the same way.

If the Kubeify agent is installed (a joined server, or the control-plane
host's own agent), uninstall first asks to remove it: it stops and disables
`kubeify-agent.service` and `kubeify-network.service`, removes the mesh
interface, leaves a tailnet Kubeify joined (never one the host was on
before), restores the host firewall to its state before Kubeify
(`kubeify-agent network down`; each part is reported on its own, so a
failed mesh teardown does not hide a restored firewall), and deletes the
units, the binary, `/etc/kubeify-agent` and `/var/lib/kubeify-agent`. On a
server that only joined, that is all it removes. On the control-plane host
with data kept, the agent's identity stays; with Tailscale, a later
`kubeify install` re-keys this host (it left the tailnet) so it can rejoin
with the stored auth key.

Uninstall never touches Docker itself, containers it did not create, the
prerequisites it installed (Docker, wireguard-tools, time sync) or an external
database. With data kept (including the master key), a later
`kubeify install` picks up the same database.

## Account recovery

If the owner (or any user) is locked out — lost password, lost
authenticator, account disabled — run on the control-plane host, as root:

```sh
sudo kubeify admin list-admins                     # who the instance admins are
sudo kubeify admin reset --email owner@example.com # prints a reset link
sudo kubeify admin reset --email owner@example.com --disable-2fa --remove-passkeys
```

`kubeify admin reset` runs `kubeify-server admin reset --json` inside the
`kubeify-server` container (through the Docker API) and prints a
**single-use password reset link, valid for 1 hour** (or the bare token when
no dashboard URL is known). It also signs the account out everywhere (keep
sessions with `--keep-sessions`), clears its sign-in lockout, re-enables a
disabled account and re-enables password sign-in if it was turned off.
`--disable-2fa` removes the authenticator app and recovery codes;
`--remove-passkeys` removes every passkey. `--json` prints the raw result.
The action is audited as `system` (`auth.admin_reset`). The link is a
credential: hand it only to the account's owner. The server container must
be running (`kubeify status`).

Before setup has completed (no owner yet), use
`kubeify install --new-setup-token` instead.

## Adding servers (`kubeify join`)

In the dashboard: Servers → Add server (or `POST /api/v1/join-tokens`). Run
the command it shows, as root, on the new server:

```sh
curl -fsSL https://github.com/elitaxis/kubeify/releases/download/vX.Y.Z/install.sh \
  | KUBEIFY_JOIN_TOKEN='kbj1_...' sh -s -- --version X.Y.Z join --server 'cp.example.com:443'
```

The token travels in the environment, so it never shows up in the process
list (`ps`); start the line with a space if your shell keeps such lines out
of its history (`HISTCONTROL=ignorespace`). Run it as root (`sudo -i`
first: plain `sudo sh` drops the variable). The token is single use and
expires after 15 minutes (configurable per token); a server that enrolled
but never connected is removed after 24 hours (`agent.pending_expiry`).
`kubeify join`:

1. checks the token and prints the control plane's CA fingerprint it pins;
2. downloads the signed release manifest and `kubeify-agent` for this
   platform (same version as the CLI), verifies the signature and the
   binary's SHA-256, installs it to `/usr/local/bin/kubeify-agent`;
3. runs `kubeify-agent enroll`: the key is generated on this server, only a
   CSR is sent, over TLS that must chain to the pinned CA; the certificate,
   key and CA bundle go to `/etc/kubeify-agent/` (root-only);
4. installs and starts `kubeify-agent.service` (and
   `kubeify-network.service` for boot) and waits until the agent is
   connected (through the control-plane endpoints the control plane
   announced: once its mesh is up, that is its mesh address, so the new
   server must bring its own mesh interface up first); it installs
   `wireguard-tools` first if missing (asks; `--yes` agrees);
5. shows the host firewall rule set and applies it if you agree (`--yes`,
   with the same SSH proof as `install`; `--firewall=skip` skips), with the
   same revert timer as `install`.

If the mesh cannot come up (e.g. the WireGuard kernel module is missing),
the server stays enrolled: the agent keeps its identity and the stored
assignment and retries with backoff, `kubeify-agent self-check` and
`kubeify-agent mesh status` show the error with a hint, and the control
plane records a `mesh_error` event once the agent can report. Fix the cause
and run `kubeify join` again — **no new token is needed**; it resumes with
the existing identity.

It needs systemd. Docker is not required to join, but apps can only be
deployed to servers with Docker. Re-running it on a joined, connected server
does nothing; `--force` enrolls again (after the server was removed, create
a new token). Mirrors and development builds work as for `install`
(`KUBEIFY_DOWNLOAD_URL`, `--dev-trust-key`).

The control-plane host itself is enrolled by `kubeify install` (step 9),
through Traefik on the dashboard port, and appears in the list as the
control-plane server. Without systemd (e.g. inside a container) that step is
skipped with a warning.

On a server:

```sh
systemctl status kubeify-agent
kubeify-agent status        # connected? to which instance? last error
kubeify-agent self-check    # files and permissions, certificate, Docker, mTLS to the control plane
journalctl -u kubeify-agent # JSON logs
```

To remove a server: remove it in the dashboard (its certificate is revoked
at once; a connected agent deletes its identity and stops), then run
`kubeify uninstall` on it to remove the agent's files (it asks first;
containers and data on the server are not touched).

## A second control-plane instance

Several `kubeify-server` instances can serve one installation (D10): they
must share an **external, highly available Postgres** and the **same
secrets master key** (the internal CA and every stored secret are encrypted
with it). Each instance runs the API, job workers and agent endpoints;
leader-elected work (maintenance, the `agents` sweeps, CA renewal) runs on
one instance at a time; agents can be connected to any instance and
commands are routed to the instance holding the agent's stream.

1. Install the first control plane with `--database-url-file` pointing at
   the HA Postgres.
2. On the second host, copy `/etc/kubeify/secrets/master-key` (0400, root)
   from the first, then run the installer with the same
   `--database-url-file`. (Run both at the same release.)
3. Put both behind the same name (DNS round robin or a TCP load balancer on
   443 and the dashboard port) and set it as the join address
   (`agent.join_address`) so agents can fail over between instances.

The bundled Postgres is single-node and cannot be shared. Automating this
(and rolling updates across instances) is Phase 8.

## Mirrors and air-gapped installs

- **Release files**: copy the release assets into the same layout as GitHub,
  `<base>/download/v<version>/<file>` (plus `<base>/latest/download/` if you
  want "latest"). Then set `KUBEIFY_DOWNLOAD_URL=<base>`. `https://`, `http://`
  and `file:///path` all work for `kubeify install`: the manifest is
  signature-checked, so the transport is not the trust anchor. `install.sh`
  is stricter, because it verifies the CLI binary only against `SHA256SUMS`
  from the same source (plus cosign when installed): it refuses `http://`
  unless `KUBEIFY_ALLOW_INSECURE_HTTP=1` is set.
- **Images**: mirror `ghcr.io/elitaxis/kubeify-server`,
  `ghcr.io/elitaxis/kubeify-web`, `docker.io/library/postgres` and
  `docker.io/library/traefik` with their digests intact, for example with
  `docker buildx imagetools create` or `crane copy`. Then pass
  `--registry mirror.example.com[:port][/prefix]`. The registry host is
  replaced and the path kept:
  `ghcr.io/elitaxis/kubeify-server@sha256:…` becomes
  `mirror.example.com/elitaxis/kubeify-server@sha256:…`. Docker Hub images
  map to `mirror.example.com/library/<name>`. Images are still pulled by
  digest, so a mirror cannot substitute different content.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `Docker Engine is not available` | Run `kubeify preflight --fix` (supported distributions) or install Docker Engine and start it (`systemctl start docker`), then run again. |
| `refusing the signing key from https://download.docker.com/…` | The downloaded key does not match Docker's published fingerprint (proxy, mirror or tampering). Nothing from that repository was installed. |
| `the secrets master key … is missing` | Restore `/etc/kubeify/secrets/master-key` from a backup (mode 0400, owner 65532). Without it stored secrets cannot be decrypted. |
| `no terminal is available to ask` | The installer asks on `/dev/tty`. In automation pass `--yes` (or `--dry-run`). |
| `port 8443 … is already in use` | Free the port or pass `--port`. |
| `signature is INVALID` | The manifest does not match the release key: wrong mirror contents or tampering. Do not proceed; re-download from GitHub. |
| `development build` errors | You are running a locally built `kubeify`. Use the official installer. |
| `container kubeify-… is not healthy` | The error includes the container's last log lines. `docker logs kubeify-server` shows more. Fix the cause and run `kubeify install` to resume. |
| `database volume … exists but its password file … is missing` | `/etc/kubeify` was removed while the data was kept. Restore it from a backup, or delete the old data with `kubeify uninstall --purge`. |
| Dashboard does not load from your browser | Check your cloud firewall or security group for `--port`. `kubeify status` should show every component as running. |
| Anything else | Read `/var/log/kubeify/install.log`. |

## How the installer is tested

- **Unit tests** (`cargo test -p kubeify-cli`): preflight evaluation for each
  distribution and failure (fake probe), the remedy plans per distribution
  (apt/dnf commands, repository files, pinned key fingerprints), applying
  them through a recording executor (a wrong key aborts before anything is
  written), master-key and setup-token rules, external-database redaction.
- **Fresh distributions** (`deploy/test/distros.sh`, CI job *Installer on
  fresh distros*, on native x86_64 and aarch64 runners): Ubuntu 22.04/24.04,
  Debian 12/13, Rocky Linux 9/10 and AlmaLinux 9/10 each run in a privileged
  systemd container that starts with nothing but systemd. The script checks
  the preflight table and JSON, checks that `install --dry-run` changes
  nothing, then really installs Docker CE from download.docker.com and
  wireguard-tools with `preflight --fix --yes`, and confirms that a second
  run has nothing to do.
- **End to end** (`deploy/ci/install-e2e.sh`, CI job *Images and installer
  end-to-end*): `install.sh` → install → no-op re-run → repair → uninstall
  keeping data → reinstall (same master key) → purge, on a disposable runner.
- **Real server** (`deploy/test/remote.sh <ssh-target> <host> <server-image>
  <web-image> <kubeify>`): the same cycle over SSH on a disposable VM. It
  uses a throwaway signing key, a loopback-only temporary registry and a
  `file://` mirror, so nothing gets published. It checks the dashboard from
  outside with the printed fingerprint and the listening sockets (only SSH
  and the dashboard port may be public). It also checks that the setup token
  is not in the log and that the installer refuses to run when the master key
  is missing. Afterwards it removes everything it created, including packages
  the installer added.

## Local development

For development, use the Compose stack in `deploy/dev/` (see
[deploy/dev/README.md](../deploy/dev/README.md)), not the installer.
