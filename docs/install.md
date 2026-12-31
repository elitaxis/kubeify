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
2. Downloads `kubeify-<arch>-unknown-linux-musl`, `SHA256SUMS` and
   `SHA256SUMS.minisig` from the release (latest, or `--version` /
   `KUBEIFY_VERSION`).
3. Verifies that `SHA256SUMS` is signed by the Kubeify release key (its
   public key is written into the script; checked with `minisign` when it is
   installed, otherwise with OpenSSL 3, which current distributions ship)
   and, for `--version`, that the signature names that release; then the
   binary's SHA-256 against it. If `cosign` is installed, it also verifies
   the binary's keyless signature, which must come from this repository's
   release workflow. Without minisign or OpenSSL 3 (or for a release before
   1.2 without the signature) the GitHub source falls back to HTTPS and the
   checksum with a warning; a mirror then needs cosign.
4. Installs the binary to `/usr/local/bin/kubeify` and runs
   `kubeify install <your flags>`.

A `kubeify` binary installs its own release: `kubeify install --version
X.Y.Z` for another release refuses and changes nothing (run the script with
`--version`, or `kubeify update --version` on an installed host);
`kubeify --version` prints the binary's own version.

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
| Time sync | NTP synchronized (chrony, systemd-timesyncd, ntpd). Required, not only recommended, on every server: certificates, sessions and the maintenance-window deadline of host updates (the agent compares the window's end, set by the control plane, with its own clock; [n70](decisions.md#n70)) all rely on it | Enabled for you (in containers the host keeps time) |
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
| `--mode docker\|k8s` | `docker` | Runtime mode. `k8s` also checks for k3s or `--kubeconfig`; clusters are provisioned or imported from the dashboard after setup (see [Kubernetes mode](#kubernetes-mode)). |
| `--mesh wireguard\|tailscale` | `wireguard` | Private network between servers (see [Private mesh and firewall](#private-mesh-and-firewall)). Fixed after the first install: a different value is refused. |
| `--mesh-cidr CIDR` | `10.213.128.0/17` | WireGuard overlay network (private IPv4, /16–/26, must not overlap `--internal-subnet` or Docker's default pools). Fixed once a server has a mesh address. |
| `--headscale-url URL` | Tailscale's | `--mesh=tailscale`: your Headscale (or other control server). |
| `--tailscale-auth-key-file FILE` | | `--mesh=tailscale`: auth key servers join the tailnet with (stored encrypted; changeable later in the API). |
| `--mesh-port PORT` | `51820` | WireGuard UDP port on every server (`--mesh=wireguard`). Fixed after the first install; every node is told to use it and firewalls follow. |
| `--firewall ask\|skip` | remembered, else `ask` | `ask`: show the host firewall rule set and ask (`--yes` agrees). `skip`: you manage the firewall yourself; a firewall Kubeify applied earlier is removed and Kubeify never touches it again (`--no-firewall` is the old spelling). The choice is remembered in `install.json`: re-runs, upgrades and `kubeify update` keep it until you pass the other value ([n83](decisions.md#n83)). |
| `--port PORT` | `8443` | HTTPS port for the dashboard (the bootstrap entrypoint, decision D8). |
| `--domain DOMAIN` | | Panel domain, stored for later: once DNS points here and you enable it in Settings, Traefik serves it on 443 with Let's Encrypt. |
| `--public-url URL` | `https://<host>:<port>` | Kubeify's public URL (`server.public_base_url`), e.g. `https://cloud.example.com` once the panel domain serves the dashboard on 443. Used for new GitHub Apps' webhook and callback URLs, the dashboard origin, passkeys and links when no panel domain is set. `https://`, host and optional port only. Remembered across repairs, upgrades and restores; `--public-url ""` returns to the default. See [Public URL](#public-url). |
| `--allow-passkey-domain-change` | off | Allow `--public-url` or `--host` to move the public URL to another host name; passkeys registered under the old one stop working. |
| `--database-url URL` | bundled | External PostgreSQL 16+ (`postgres://user:pass@host:5432/db?sslmode=verify-full`, with `&sslrootcert=/run/secrets/kubeify/db-ca.pem` for a private CA). Also `KUBEIFY_DATABASE_URL`. Prefer `--database-url-file FILE`: command lines are visible to other users. Checked for connectivity, version and TLS (see [External database](#external-database)); never printed or logged. |
| `--database-allow-insecure-tls` | off | Accept an external database on a public network whose `sslmode` may fall back to plaintext (`disable`, `allow`, `prefer`, or none). Remembered; also `KUBEIFY_DATABASE_ALLOW_INSECURE_TLS=true`. |
| `--kubeconfig FILE` | | `--mode=k8s` with an existing cluster: checks that its API server is reachable. |
| `--registry HOST[/PATH]` | | Pull every image through a mirror (see below). |
| `--new-setup-token` | | Issue a new one-time setup token (only useful before the owner account exists). |
| `--bind ADDR` | `0.0.0.0` | Host address the dashboard port is published on. |
| `--host NAME` | primary IP | Host name or IP used in the dashboard URL and certificate. |
| `--san NAME` | | Extra certificate name or IP. Repeatable. |
| `--download-url URL` | GitHub Releases | Mirror of the release files (see below). |
| `--internal-subnet CIDR` | `10.213.37.0/24` | Private IPv4 subnet (/16–/28) of the `kubeify-internal` network. The server trusts `X-Forwarded-For` only from this subnet (i.e. from Traefik). Change it only if it clashes with a network on the host; an existing network keeps its subnet. The `kubeify-edge` network gets a fixed subnet too (`10.213.38.0/24`, or the next of `10.213.39.0/24`, `10.213.36.0/24`, `10.214.38.0/24` that does not overlap; an existing edge network keeps its subnet): the server's SSRF guard refuses both. |
| `--jobs-class CLASS=SLOTS[/CAP]` | built-in sizes | Background job class size for the control plane, e.g. `workload=8/3` (`/0` removes the per-key cap). Repeatable; given at all, the list replaces the remembered one, and `--jobs-class default` clears it. See [Tuning background jobs](#tuning-background-jobs). |
| `--jobs-class-kind KIND=CLASS` | | Move a job kind to another class, e.g. `cron.run=maintenance`. Repeatable, remembered like `--jobs-class`. |
| `--master-key-provider file\|vault-transit` | `file` | Where the secrets master key lives: a key file on this host, or wrapped by a HashiCorp Vault / OpenBao Transit key (no key file). Switching an existing installation moves the key while the server runs. See [Master key in Vault or OpenBao](#master-key-in-vault-or-openbao). |
| `--vault-addr URL` | | `vault-transit`: Vault/OpenBao address, e.g. `https://vault.internal:8200`. Must be `https://` (the Vault token and the unwrapped master key cross it). |
| `--vault-allow-insecure-http` | off | `vault-transit`: accept a plain `http://` `--vault-addr`. **Development only** (a local OpenBao dev server): the token and the master key then cross the network in cleartext; the server logs a warning at every start. Remembered while the address stays `http://`. |
| `--vault-transit-key NAME` | | `vault-transit`: the Transit key that wraps the master key. |
| `--vault-transit-mount PATH` | `transit` | `vault-transit`: mount path of the Transit engine. |
| `--vault-namespace NS` | | `vault-transit`: Vault Enterprise / OpenBao namespace (an empty value clears it). |
| `--vault-token-file FILE` | | `vault-transit`: a Vault token for the server (copied to the server's secrets directory, mode 0400). |
| `--vault-approle-role-id-file FILE`, `--vault-approle-secret-id-file FILE` | | `vault-transit`: AppRole credentials instead of a token (both required). |
| `--vault-ca-file FILE` | | `vault-transit`: PEM bundle of a private CA that signed Vault's certificate. |
| `-v`, `--verbose` | | Show debug output on the terminal. |

The bundled database cannot be switched to an external one (or back) by
re-running the installer: that needs a dump and restore.

### External database

The control-plane database holds every encrypted secret, session and audit
record, so the connection to it must be encrypted **and** must check the
server's certificate:

```text
postgres://kubeify:PASSWORD@db.example.com:5432/kubeify?sslmode=verify-full
```

That trusts the public CAs. For a database whose certificate a private CA
signed (most managed databases publish theirs), copy the CA certificate to
`/etc/kubeify/secrets/server/db-ca.pem` (readable by uid 65532) and add
`&sslrootcert=/run/secrets/kubeify/db-ca.pem` — the path inside the server
container. The preflight reads it from the host path, and self-backups and
`kubeify restore` hand its contents to their `pg_dump`/`pg_restore`
helper containers. The preflight (`Database TLS` row) and
the server at start-up classify the URL:

| Host | `sslmode` | Result |
|---|---|---|
| loopback, private (RFC 1918, 100.64/10, fc00::/7, link-local), a Unix socket, a single-label name, or `*.internal`, `*.local`, `*.lan`, `*.svc`, `*.cluster.local`, … | any | OK |
| anything else | `verify-full`, or `verify-ca` with `sslrootcert` | OK |
| anything else | `require`, or `verify-ca` without `sslrootcert` | a loud warning (encrypted, but anyone on the path can present a certificate) |
| anything else | `disable`, `allow`, `prefer`, or none (libpq's default, `prefer`) | **refused** (can send the password in plaintext) unless `--database-allow-insecure-tls` / `database.allow_insecure_tls = true` |

An existing installation whose external URL is refused stops at the
preflight of its next `kubeify install`/`kubeify update` (nothing is
changed): fix the URL (`--database-url-file`) or pass
`--database-allow-insecure-tls`.

**Minimum privileges.** The role in the URL needs no superuser rights: it
must be able to log in and **own** the database (or at least its `public`
schema and every object Kubeify creates), because migrations create and
alter tables. Create it like this (as the database's administrator):

```sql
CREATE ROLE kubeify LOGIN PASSWORD '…' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE DATABASE kubeify OWNER kubeify;
-- PostgreSQL 15+: the owner of a database also owns its public schema's
-- rights through pg_database_owner; nothing else is needed.
```

Kubeify needs no extensions, no `CREATEROLE`/`CREATEDB`, no replication and
no `ALTER SYSTEM`. Self-backups run `pg_dump` with the same URL, which the
owner can do.

Settings are remembered. A later `kubeify install` (repair or upgrade) reuses
them unless you pass new values.

Environment variables for `install.sh`: `KUBEIFY_VERSION`,
`KUBEIFY_DOWNLOAD_URL`, `KUBEIFY_NO_COSIGN=1` (skip cosign even when it is
installed) and `KUBEIFY_ALLOW_INSECURE_HTTP=1` (permit a plain `http://`
mirror; by default `install.sh` only downloads over `https://`, or
`file://`, redirects included). `install.sh` downloads with curl only (the
documented `curl … | sh` brings it); without curl it stops and says so.
`KUBEIFY_REGISTRY` and `KUBEIFY_DOWNLOAD_URL` are also read by
`kubeify install`.

## What gets installed

| Container | Image (pinned by digest) | Network | Published port |
|---|---|---|---|
| `kubeify-postgres` | `postgres:16-alpine` (not with `--database-url`) | `kubeify-internal` | none |
| `kubeify-server` | `ghcr.io/elitaxis/kubeify-server` (API and dashboard) | `kubeify-internal` + `kubeify-edge` (outbound only) | none |
| `kubeify-traefik` | `traefik:v3` | `kubeify-edge` + `kubeify-internal` | `--port` (default 8443/tcp) |

- `kubeify-internal` is a Docker `internal` network with no route to the
  internet. The API and Postgres are reachable only from Kubeify's own
  containers (decisions D7 and D8).
- The server is also attached to `kubeify-edge` so it can make **outbound**
  connections: sign-in providers (OIDC/OAuth), Resend or an SMTP server,
  an external database. It publishes nothing and has no alias there;
  Traefik reaches it only over `kubeify-internal`. Postgres has no
  outbound access. If you filter egress on the host, allow the
  server to reach your identity provider and mail service.
- Traefik is the only container that publishes a port. It serves the dashboard
  and `/api` on the same HTTPS origin, both answered by the server (the
  dashboard is a static build inside the server image; no Node.js runs). Its
  routes are files written by the installer; it gets **no Docker socket**.
- Upgrading from 1.1, which ran the dashboard as its own container
  (`kubeify-web`): the installer keeps the dashboard on that container until
  the new server is ready, then moves it to the server and removes the old
  container. Its image is kept so `kubeify rollback` to 1.1 can recreate it
  (also offline); remove it with `docker image rm` once you no longer need
  to roll back.
- All containers drop capabilities where they can, set `no-new-privileges`, use
  read-only root filesystems (except Postgres), and run as non-root users.
- Data lives in the Docker volumes `kubeify-postgres-data` and
  `kubeify-server-data`.
- Host files:
  - `/etc/kubeify/install.json`: install state
  - `/etc/kubeify/release/`: the verified manifest and its signature
  - `/etc/kubeify/secrets/`: the generated database passwords (or the
    external database URL), readable only by the consuming container's user:
    `postgres/password` is the bundled Postgres's bootstrap superuser
    (only the installer uses it), `postgres/server-role-password` and
    `server/server-role-password` the password of `kubeify_server`, the
    non-superuser role that owns the `kubeify` database and that the
    server logs in as. Every `kubeify install` (first install, upgrade,
    repair, restore) creates or repairs that role before the server starts
    and moves any object someone else created over to it; an upgrade from
    a release before it also deletes the server's old copy of the superuser
    password (`server/database-password`) once the new server answers
  - `/etc/kubeify/secrets/master-key`: the secrets-encryption master key
    (below; absent with `--master-key-provider vault-transit`, whose Vault
    credentials live in `/etc/kubeify/secrets/server/vault-*`)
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
  refuses and tells you to restore it. Kubeify self-backups (below) carry
  it sealed to your offline recovery key, so a self-backup plus the
  recovery key is enough to rebuild everything. With
  `--master-key-provider vault-transit` there is no key file: see
  [Master key in Vault or OpenBao](#master-key-in-vault-or-openbao).
- **Setup token**: `kubeify_setup_` plus 52 base32 characters (256 bits),
  printed once at the end of the first install. Only its SHA-256 (hex) is
  stored, mounted read-only at `/run/secrets/kubeify/setup-token-hash`
  (`KUBEIFY_SETUP_TOKEN_HASH_FILE`). The dashboard's setup screen asks for it
  before creating the owner account; once an owner exists the setup route is
  disabled. Lost it before that? `kubeify install --new-setup-token`.

### Master key in Vault or OpenBao

Instead of a key file on the host, the master key can be kept wrapped by a
[Transit](https://openbao.org/docs/secrets/transit/) key of HashiCorp Vault
or OpenBao (decision [n44](decisions.md#n44)). Kubeify still has one 32-byte
master key, but its plaintext never touches a disk: the database stores it
encrypted by Vault (`vault:v1:…`), and every control-plane instance asks
Vault to decrypt it once at start-up and keeps it in memory. Vault is not
contacted again until the next start, so a Vault outage does not affect a
running server; a server that cannot reach Vault (or is denied) **refuses
to start** with an error naming the cause. It never falls back to
anything else.

**1. Prepare Vault**: one Transit key, a policy limited to it, and a token
or an AppRole for Kubeify.

```sh
vault secrets enable transit                    # once, if not enabled
vault write -f transit/keys/kubeify             # aes256-gcm96, not exportable
vault policy write kubeify-master-key - <<'POLICY'
path "transit/encrypt/kubeify" { capabilities = ["update"] }
path "transit/decrypt/kubeify" { capabilities = ["update"] }
path "transit/rewrap/kubeify"  { capabilities = ["update"] }
POLICY
# Either a token ...
vault token create -policy=kubeify-master-key -no-default-policy -period=768h \
  -field=token > /root/kubeify-vault-token
# ... or AppRole (Kubeify logs in at every start; keep token_ttl short):
vault auth enable approle
vault write auth/approle/role/kubeify token_policies=kubeify-master-key token_ttl=5m
vault read -field=role_id auth/approle/role/kubeify/role-id > /root/kubeify-role-id
vault write -f -field=secret_id auth/approle/role/kubeify/secret-id > /root/kubeify-secret-id
```

(`bao` instead of `vault` for OpenBao.) Kubeify needs nothing else: no
`read` on the key, no `transit/keys/*` access, no export. Use a periodic
token or renew it (a Vault agent may rewrite the token file; Kubeify
re-reads it each time it uses it). An expired token only matters at the
next start.

**2. Install or switch:**

```sh
sudo kubeify install --master-key-provider vault-transit \
  --vault-addr https://vault.internal:8200 --vault-transit-key kubeify \
  --vault-token-file /root/kubeify-vault-token      # or the two --vault-approle-* flags
# optional: --vault-ca-file /root/vault-ca.pem --vault-namespace team-a --vault-transit-mount transit
```

- **First install**: no key file is created; the first server start
  generates the master key, wraps it with Vault and stores the wrapping.
- **Existing installation (key file to Vault)**: the installer copies the
  credentials into `/etc/kubeify/secrets/server/` (mode 0400, uid 65532)
  and runs `kubeify-server admin master-key migrate --to kms` inside the
  running server. That command checks that every data key opens with the
  key, wraps the key, checks that Vault decrypts it back, and stores the
  wrapping and an audit entry in one transaction. The installer then rolls
  the server out with the Vault settings and **deletes
  `/etc/kubeify/secrets/master-key`** once the dashboard answers and the
  server confirms it unwrapped the same key. No secret is re-encrypted. If
  anything fails before that, the key file stays and the server keeps
  working with it.
- The settings are remembered; later repairs and upgrades need no flags.
  Pass new credential flags to replace the stored credentials.
- **Back to a key file**: `sudo kubeify install --master-key-provider file`
  asks the server for the key (`migrate --to file`), writes
  `/etc/kubeify/secrets/master-key`, rolls the server out with it, then
  deletes the stored wrapping (`forget-kms`) and the Vault credentials.

**Rotating the Transit key** (on the Vault side) does not change Kubeify's
master key. Re-wrap the stored copy with the new version, then retire the
old one:

```sh
vault write -f transit/keys/kubeify/rotate
sudo docker exec kubeify-server kubeify-server admin master-key rewrap   # audited
sudo docker exec kubeify-server kubeify-server admin master-key status   # kms_key_version
vault write transit/keys/kubeify/config min_decryption_version=2
```

Rotating Kubeify's own master key still works with a key file: switch to
`file`, rotate as in [`security.md`](security.md#secrets-encryption-phase-1),
and switch back.

**Several control-plane instances** share the wrapping through the
database: give each instance the same Vault settings (`kubeify install`
with the same flags on each host). No key file is copied between hosts.

**Disaster recovery does not need Vault.** Kubeify self-backups still seal
the master key to your offline recovery key, so `kubeify restore` rebuilds
the installation with a key file even if the Vault server or its key is
gone. Run `kubeify install --master-key-provider vault-transit ...` after
the restore to move the key back into Vault. The flip side: whoever holds a
self-backup and the recovery key can read every secret without Vault, so
protect the recovery key accordingly.

Without the installer, set the server settings yourself
(`kubeify-server config-reference` lists them):
`secrets.master_key_provider = "vault_transit"` and
`secrets.vault_transit.*` (`address`, `key`, `mount`, `namespace`,
`token_file` or `role_id`/`role_id_file` with `secret_id_file`, `ca_file`,
`timeout`, `retries`; environment `KUBEIFY_SECRETS_VAULT_TRANSIT_*`).

### Ports

| Port | Who | Notes |
|---|---|---|
| `8443/tcp` (or `--port`) | Traefik, public | Bootstrap dashboard over HTTPS. Allow it in your cloud firewall or security group. |
| `443/tcp` (or `--join-port`; `0` = not published) | Traefik, public | Agent join endpoint (D7): TLS passthrough for `join.kubeify.internal` (join tokens only) and, with the WireGuard mesh, `relay.kubeify.internal` (agent mTLS, relay for NAT'd servers). Until this host's agent is on the mesh it also routes `control.kubeify.internal`; afterwards that route exists only on the mesh address. With `--join-port 0`, servers join through the dashboard port, which routes the same names. |
| `51820/udp` | kernel WireGuard (`kubeify0`) | Built-in mesh. The host firewall allows it only from known peers. Allow it in your cloud firewall for servers that should connect directly (others use the relay). |
| `8445/tcp` on the mesh address only | Traefik `mesh` entrypoint | Agent control endpoint (mTLS), the HTTP-01 challenge route for other servers' edges and clusters, and the managed registry's token endpoint for k3s nodes (`/registry/token`), reachable only over the mesh. |
| `8447/tcp` on the mesh address only | `kubeify-registry` (started with the first build) | The Kubeify-managed image registry (TLS from the internal CA, short-lived tokens), reachable only over the mesh. Nothing to open in cloud firewalls. Runs on the control-plane host unless an admin chooses another server (`PUT /api/v1/instance/registry`). |
| `8450/tcp`, `8451/tcp` on the mesh address only | `kubeify-edge` mesh entrypoints (`meshweb`, `meshsecure`) | Route from any server (n60): other servers' edges forward the domains this server runs here (plain HTTP to 8450, TLS passed through with PROXY protocol to 8451). Bound to the mesh address; the forwarded client address (PROXY protocol, `X-Forwarded-For`) is trusted only from the other Kubeify servers' exact mesh addresses; the host firewall accepts the mesh interface and never lists them as public. If another program already holds one of them, the edge serves its own domains only and reports a warning. Nothing to open in cloud firewalls. |
| `8452/tcp`, `8453/tcp` on `127.0.0.1` only | `kubeify-edge` Tailscale entrypoints (`tailweb`, `tailsecure`) | Only on servers with Tailscale-only domains (n94): `tailscale serve` leads ports 80 and 443 of the server's Tailscale address here, with the device's address in a PROXY protocol header. Never public, nothing to open in cloud firewalls. If another program holds one of them, the Tailscale-only domains of the server can't be reached and Kubeify says so. |
| `8449/tcp` on the mesh address only | `kubeify-agent` mesh backup store (servers used as a mesh backup destination) | Other agents write backups here over the mesh (TLS 1.3, mutual node certificates, a token per destination). Port `backup_settings.mesh_store_port`; it may never equal the managed registry's port. Nothing to open in cloud firewalls. |

Every server's `kubeify-edge` serves app domains on 80 and 443 (on a
control-plane host 80 only; 443 stays with the installer's Traefik, which
passes app names through, see [Domains and the panel domain](#domains-and-the-panel-domain)),
plus the raw ports users publish. Agents listen on no TCP port, except on
k3s nodes: `8448/tcp` on
the node's mesh address, the HTTP-01 relay for the cluster's Traefik
(challenge requests only; nothing to open in cloud firewalls).

**Builds.** The installer does not change for builds: the agent starts the
BuildKit daemon of the org (`kubeify-buildkitd-<org>`, one per org that builds there; idle ones stop after 15 minutes) on a build server and the registry on
the control-plane host the first time something is built, pulling the
pinned images from `mirror.gcr.io` (override with `deploy.buildkit_image`
/ `deploy.registry_image`, e.g. for air-gapped mirrors). Builds run on a
dedicated build server when one is online (Add server or the server's
Settings → Purpose → Dedicated build server; it then runs builds only),
else on the app's own server, so a single server builds its own apps. An
environment can require a build server (its Settings → Builds). Each app
builds for the CPU architecture of the server it runs on, natively; see
[Multi-arch builds and build capacity](#multi-arch-builds-and-build-capacity)
for several platforms, emulation and limits.

### Multi-arch builds and build capacity

Kubeify builds every target platform **natively** on a server of that
architecture when one may build it, all platforms in parallel, and pushes one
multi-platform image (an OCI image index) that every server pulls its own
platform from ([n86](decisions.md#n86)). No external build service is
involved.

**What gets built.** With no platforms set, an app builds for the platform of
the server it runs on (an arm64 server gets an arm64 image even when the
build server is amd64). Kubernetes-mode apps build for every architecture
among the cluster's schedulable nodes. Of those inferred platforms, only
the ones some server may build (natively, or by emulation where a server
has QEMU; natively only for Railpack) are built: the rest are left out
with a warning in the deployment log, and with none buildable the build
server's own platform is built, as before. **Upgrade note:** a mixed
cluster (amd64 and arm64 nodes) whose build servers are all amd64 without
emulation therefore keeps building amd64 only, as it did, instead of
failing; list `build.platforms` (and add an arm64 build server or QEMU) to
get both. Set platforms to build several:
Settings → Build → Platforms, e.g. `linux/amd64, linux/arm64`. Under the
field, *Where it builds* shows which server would build each platform now.
From the API:

```sh
# Build linux/amd64 and linux/arm64 from now on (PATCH replaces the spec: send it whole).
curl -s https://kubeify.example.com/api/v1/resources/<app id> \
  -H "Authorization: Bearer $KUBEIFY_TOKEN" > app.json
jq '{spec: (.spec | .build.platforms = ["linux/amd64", "linux/arm64"])}' app.json |
  curl -X PATCH https://kubeify.example.com/api/v1/resources/<app id> \
    -H "Authorization: Bearer $KUBEIFY_TOKEN" -H 'Content-Type: application/json' -d @-

# Where each platform would build now (nothing is reserved).
curl https://kubeify.example.com/api/v1/resources/<app id>/build-plan \
  -H "Authorization: Bearer $KUBEIFY_TOKEN"
# {"platforms":["linux/amd64","linux/arm64"],"source":"build_platforms",
#  "groups":[{"platforms":["linux/amd64"],"native":true,"server_name":"build-x86","busy":false,...},
#            {"platforms":["linux/arm64"],"native":true,"server_name":"build-arm","busy":false,...}]}
```

**Where each platform builds.** The same rule as single builds, per
platform: the resource's chosen build server for the platforms it runs
natively, else the least busy dedicated build server of that architecture,
else the app's own server. amd64 servers also build `linux/386`, arm64
servers `linux/arm/v7` and `linux/arm/v6` (on CPUs that run 32-bit code).
So for amd64 + arm64 add one dedicated build server of each architecture
(Add server on the arm64 machine, then Settings → Purpose → Dedicated build
server). A platform no server runs natively builds by QEMU emulation on a
server that has it installed (`docker run --privileged --rm
tonistiigi/binfmt --install all`; the server's facts list it), which the
deployment log says, and is much slower; with neither, the deploy fails with
`no_builder_for_platform` before anything builds. Railpack apps (no
Dockerfile) can build `linux/amd64` and `linux/arm64` together only when
each has a server of its own.

**The deployment.** The log first says what it builds where (`building for
linux/amd64, linux/arm64 (the resource's build platforms): linux/amd64
natively on a linux/amd64 server; linux/arm64 natively on a linux/arm64
server`), then prefixes each platform's lines (`[linux/arm64] #7 [3/5] RUN
npm ci`). If one platform fails or you cancel, the other builds stop too.
The per-platform images are tagged `<deployment>-linux-amd64` and so on next
to the index; registry garbage collection keeps and removes them with it
(each is recorded as soon as its platform pushed, so those of a build that
failed or was cancelled later are collected too). A build resumed on
another control-plane instance keeps the platform groups it was first
given.
Rollbacks reuse the index. Building several native groups needs current agents on
those build servers (Servers → Update agent), else the deploy fails with
`agent_outdated`.

**Build capacity.** Each server runs a limited number of builds at once: by
default half its CPU cores, at least 1 and at most 8 (2 cores: 1 build, 4:
2, 8: 4, 16 or more: 8). Further builds **wait in line** (first come, first
served per server: only earlier builds that may use one of the same servers
are ahead, so another organization's busy build server never holds yours
up): the deployment's Build stage shows *waiting for a build server (2
ahead)*, and Cancel works while it waits. A build waiting
longer than `deploy.build_queue_timeout` (30 minutes) fails with
`build_queue_timeout`. Change the limit, and cap the CPU and memory each
BuildKit daemon on the server may use, under Servers → the server →
Settings → Builds (empty fields: automatic / no limit), or:

```sh
curl -X PATCH https://kubeify.example.com/api/v1/servers/<server id> \
  -H "Authorization: Bearer $KUBEIFY_TOKEN" -H 'Content-Type: application/json' \
  -d '{"build": {"concurrency": 3, "cpus": 6, "memory_mb": 12288}}'
# The server's "build" now reads
# {"concurrency":3,"effective_concurrency":3,"running":0,"cpus":6.0,"memory_mb":12288,
#  "platform":"linux/amd64","emulated_platforms":[]}

# Back to automatic, no limits:
curl -X PATCH https://kubeify.example.com/api/v1/servers/<server id> \
  -H "Authorization: Bearer $KUBEIFY_TOKEN" -H 'Content-Type: application/json' \
  -d '{"build": {}}'
```

CPU and memory limits apply to each org's daemon when it is next started
(after 15 idle minutes, or right away when no build of that org runs). A
build that needs more memory than its daemon may use fails (out of memory);
raise the limit or remove it.

Each platform keeps its own build cache, and with the cache on the build
server Kubeify prefers the server that holds that platform's cache when it
has a free slot: see [Build cache and build insights](#build-cache-and-build-insights).
Builds from your machine (`kubeify build --platform …`) fan out the same
way: see [Building from your machine or CI](#building-from-your-machine-or-ci-kubeify-build).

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
keep the tags' ACLs narrow. The host firewall trusts the whole
`tailscale0` interface, so any tailnet device the ACLs let through reaches
every node's mesh services (agent control endpoint with mTLS, registry,
backup store): restrict `tag:kubeify` to `tag:kubeify`. Each agent runs `tailscale up` with the key and
reports its tailnet address; the control endpoint moves to the control
plane's tailnet address. *Tailscale was tested with a fake `tailscale`
binary only (no tailnet credentials available); treat it as preview.*

**Servers shared between orgs**: see
[Servers shared between organizations](#servers-shared-between-organizations)
for dedication and the agent's hardening switches.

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
A re-run (repair, upgrade) never trusts the mesh address it remembered
on its own: it keeps the mesh route (and Traefik, untouched, with its mesh
endpoint) only when, before it changes anything, the mesh is up on exactly
that address and this host's agent is connected through the mesh endpoint
on it, and checks the agent's connection again afterwards. Otherwise it
starts from the public route without the mesh endpoint and switches again
only after the same live check, so a mesh that went down keeps (or gets
back) the public route and the install state stops claiming the mesh. A re-run is also triggered when the recorded mesh route is no
longer live. `kubeify status` asks this host's agent live (the same check
as `kubeify-agent self-check`: an assignment, an address and no error) and
reports the install as degraded — with the reason — when the mesh is down,
also after a successful switch, when the agent cannot be asked, or when it
is not connected through the recorded mesh endpoint; a re-run repairs the
same conditions. If the agent times out while its mesh endpoint is
unavailable, the installer restarts it once to retry with the same
identity. A second timeout stops the install and keeps the identity and
workload assignments. Only a confirmed removal triggers re-enrollment.
The installer records each route change in
the control plane (`kubeify-server agent control-route`), which the API
reports as `control_endpoint_public` / `control_route`.

**Host firewall.** After the mesh step the installer shows the rule set the
agent would apply and asks (`--yes` agrees, `--firewall=skip` skips;
answering no is remembered like `--firewall=skip`, see below):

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
session — or let it revert. If you answer after the 3 minutes (the timer
already restored the old rules), the installer says so instead of
"confirmed" and records the question as still open: `kubeify status`
reports it and the next `kubeify install` asks again. With
`--firewall=skip` the installer records that you manage the firewall,
removes a Kubeify firewall an earlier run applied (`kubeify-agent
firewall revert`: the agent stops managing it, so it does not come back),
and the firewall never makes a re-run repair anything. The choice is
remembered: every later run without `--firewall` — a repair, `kubeify
install` as an upgrade, `kubeify update` and the panel's self-update —
leaves the firewall alone; `--firewall=ask` hands it back to Kubeify
(offered again; `--yes` applies it). Answering no to the firewall (or to
ufw's default-deny question) is remembered the same way, so `kubeify
update` does not apply it later; without `nft`, or after a change that was
reverted or left unconfirmed, the next run asks again. `kubeify status` also degrades when
the agent reports a failed apply or no backend. If an apply fails, the agent keeps the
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

**Recovery: a skipped firewall that was applied anyway.** Up to 1.4.5 the
skip was not remembered, so a host installed with `--firewall=skip` got
Kubeify's firewall from any later run without the flag (a repair, an
upgrade, `kubeify update`): `install.json` then says `"firewall": true` and
`nft list tables` shows `table inet kubeify`. The installer cannot tell
that from a deliberate opt-in, so it does not undo it on its own. On such
a host, with 1.4.6 or later, run once:

```sh
kubeify install --firewall=skip
```

It removes Kubeify's table (and any ufw/firewalld rules it added), stops
the agent from managing the firewall and records `"firewall_skip": true`;
your own rules are not touched. Check with `nft list tables` (no `inet
kubeify`) and `kubeify-agent firewall status` (not managed). Later updates
keep the skip. If the removal fails, the run fails and says so; the agent keeps
managing the firewall, and every later `kubeify install` (and `kubeify
update`) tries the removal again until it succeeds. Fix the cause shown and
re-run `kubeify install --firewall=skip`.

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

A port published from the dashboard ("Publish on the server" on a
resource's port) is opened in the firewall for you. Turning it on or off,
or changing its host port, restarts that server's edge router
(`kubeify-edge`, which owns every published host port; Docker cannot change
the ports of a running container), so every site on that server is
unreachable for a few seconds (sites behind Cloudflare show a 525
meanwhile).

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

## Domains and the panel domain

Every server's edge router (`kubeify-edge`) serves the domains of the apps
placed on it on ports **80 and 443**; the installer's host firewall already
lists both. On the control-plane host the edge takes 80 and the installer's
Traefik keeps 443, passing app names through to the edge. Installed with
`--join-port 0` or another join port (the installer's Traefik does not
publish 443), the edge publishes 443 itself and passes the panel domain
through to the installer's Traefik, so the panel domain still works on 443.
Re-run `kubeify install` (repair) on hosts installed before this release so
the installer's Traefik keeps the panel's client addresses in that setup.

**DNS.** With *route from any server* (on by default once the private
mesh is up), every server's edge answers every domain: a request that
reaches a server not running the app is passed over the mesh to the one
that does (TLS untouched, certificates stay on the app's server). So point
each domain at **any** Kubeify server, or, simpler, at one **ingress host
name** (next paragraph). With the setting off, create an `A` (and `AAAA`)
record pointing at the public address of the server the app runs on (or a
`CNAME` to a name that does). A wildcard base for generated names needs `*.apps.example.com` →
your servers. The Domains tab checks DNS and shows a hint ("points here",
"points elsewhere", "not resolving"); it never blocks saving. Behind NAT,
set the server's public address in *Server → Settings → Domains and edge
router* so the hints (and sslip.io-style names) use it. Certificates are
issued automatically once the name resolves (HTTP-01 on port 80; wildcards
need a DNS provider) — see "TLS certificates".

**One ingress name for everything** (n60). Example: the panel at
`cloud.example.com`, apps on one or more node servers, everything served
through `prod.example.com`:

1. DNS: `prod.example.com` → `A`/`AAAA` records of one or more Kubeify
   servers (the control-plane host and/or nodes; more records spread the
   load and survive one server being down). Then `*.example.com` and each
   app domain → `CNAME prod.example.com`. Cloudflare's proxy (orange cloud)
   is fine: Cloudflare connects with the app's name as SNI, which is all
   the edges need; keep Cloudflare's SSL mode at *Full (strict)* once the
   certificates are issued. With a [Cloudflare connection](#cloudflare)
   holding the zone, Kubeify creates and maintains all of these records
   itself (and the per-name SSL settings).
2. *Settings → Instance → Domains → Ingress*: keep *Route from any server*
   on and set *Ingress host name* to `prod.example.com`. Domain dialogs then
   say "CNAME to prod.example.com", and the DNS check accepts names that
   resolve like it (or to any Kubeify server).
3. Certificates need nothing more: HTTP-01 challenges are answered by every
   edge for every name (the control plane holds the tokens), so it does not
   matter which server the CA (or Cloudflare) reaches.
4. The panel domain may also land on a node (through `*.example.com`): node
   edges pass it on to the control plane.

Ports: nothing new to open publicly (80 and 443 on every server, as
before); the forwarding uses 8450/8451 on the mesh only. Requirements and
limits: the private mesh (WireGuard or Tailscale) and agents of this
release on every server (older agents keep per-server routing, and their
routes with middlewares or HTTPS backends are not served until updated:
update the agents first); build servers and Kubernetes nodes do not
forward; a server dedicated to an organization forwards only its names;
Kubernetes environments' domains point at their cluster as before.
Turning the setting on recreates each edge once (about a second). If the
app's server is unreachable, plain HTTP answers 502/504 within 3 seconds
and HTTPS connections are closed.

**Generated names under your apex.** On an instance with one organization,
the organization's wildcard base (*Settings → Domains and certificates →
Generated domains*) may be the apex itself, `example.com`, even with the
panel at `cloud.example.com`: generated names skip the panel's name and the
organization can still add custom names like `app.example.com` (n63).

**Middlewares** (n61). *Settings → Domains and certificates →
Middlewares* defines reusable steps (forward auth, basic auth, IP
allowlists, headers, rate limits, redirects); a domain's dialog attaches
them in order. A forward-auth service such as TinyAuth must be reachable
at a public `https://` name (e.g.
`https://auth.example.com/api/auth/traefik`), not an internal container
name: the edge runs next to every app on its server. A domain whose app
serves only HTTPS (a self-signed one, e.g. Warpgate's web UI) sets
*Backend protocol* to HTTPS and, for a self-signed certificate, *Skip the
backend's certificate check* (Docker mode only) (n62).

**Panel domain** (D8). After install the dashboard is on the bootstrap port
(`https://<host>:8443`, self-signed certificate). To serve it under your own
name with a trusted certificate:

1. Create `A`/`AAAA` records for the name (e.g. `kubeify.example.com`)
   pointing at the control-plane host(s).
2. *Settings → Domains → Panel domain*: enter the name and save. Within
   seconds the control-plane Traefik routes it on 443 (redirecting 80); the
   certificate follows once DNS resolves.
3. *Check panel domain*: DNS, certificate and HTTPS must all pass, and the
   HTTPS answer must come from this installation (a one-time probe only it
   can answer: a CDN or load balancer in front is fine, another server
   behind the name or a stale DNS record is not).
4. Optionally *Disable bootstrap port* (type the panel domain to confirm).
   The port then answers 403 for the dashboard; it keeps carrying the
   agents' join endpoint, and `/api/v1/ready` for `kubeify status`.

Once a panel domain is saved (not while it is only *pending*), the links
Kubeify builds use `https://<panel domain>` with no port, whether or not
the bootstrap port is still open: sign-in provider redirect URIs, invite
and password-reset links, notification links and GitHub commit-status and
preview-comment links. Every server instance picks the change up without a
restart. **Sign-in providers:** register the new redirect URI (shown on
the provider's settings page) at the provider when you set or change the
panel domain; sign-ins started before the change still finish on the old
one. Sign-in from the bootstrap address keeps working only while it has
the same host name as the panel domain (the browser-binding cookie is per
host).

GitHub Apps' webhook URLs are built from `server.public_base_url` (the
bootstrap URL by default), not from the panel domain. To move webhooks to
the panel domain, set the public URL to it (see [Public URL](#public-url)):
when the server restarts it points each app's webhook at the new URL on
GitHub (see [Connecting GitHub](#connecting-github)).

**Changing the panel domain** while the bootstrap port is disabled: the new
name does not replace the current one until it works. Saving it keeps it as
the *pending* panel domain (Settings shows "Switching to …"): both names are
routed on 443 and the new one's certificate is ordered once its DNS points
at the control plane. *Switch now* re-runs the panel check (DNS, valid
certificate on every control-plane host, HTTPS answering) and switches only
when it passes; until then the dashboard stays at the current name.
*Cancel switch* drops the pending name.

**If the panel domain stops working** after the bootstrap port was
disabled, re-open the port from the control-plane host:

```sh
docker exec kubeify-server /usr/local/bin/kubeify-server admin open-bootstrap
```

The control plane applies it within seconds (audited as
`instance.routing.open_bootstrap`).

Names the instance takes cannot belong to an organization: saving a panel
domain or wildcard base that an organization already routes, covers with a
wildcard domain or uses as its own base is refused with the conflicting
name; remove (or rename) it there first.

**Generated names.** *Settings → Domains → Generated names*: a wildcard base
(`apps.example.com`) lets an app be published in one click (*Generate
domain* on its Domains tab) under a name like
`web-production-shop.apps.example.com`; pull request previews and
environments set to publish every app (environment settings → Domains, off
by default) get them automatically. Apps are private until then: only
resources in their environment reach them. Without a base you may turn on
sslip.io-style names (`web.203-0-113-7.sslip.io`): no DNS setup, but a
third-party DNS service sees every lookup and the names are guessable, so
keep them for trying things out.

**Previews and certificate limits.** Every generated or preview name needs
a certificate, and Let's Encrypt limits how many certificates one
registered domain gets per week (50) and how often the same name set is
issued (5 per week). Pull request previews come and go quickly, so with a
wildcard base also add an **instance DNS provider** holding the base's zone
(*Settings → Instance → Certificates*): Kubeify then orders a single
`*.apps.example.com` certificate (DNS-01) and serves every name under the
base with it. Without one, each name gets its own HTTP-01 certificate,
which busy repositories can run into the limits with. sslip.io-style names
share `sslip.io`'s limits with everyone and often get no certificate.

**Order budget.** All organizations share the instance's ACME account. Each
organization may start `certs.org_orders_burst` (30) new orders at once,
then `certs.org_orders_per_hour` (20) per hour (first issuances and
"Renew now"; renewals of issued certificates are not counted); further
orders wait and the certificate's status says so. "Renew now" works once a
minute and three times a day per certificate. A name whose first order
fails three times sends a *Certificate not issued* notification.

**Who may use which names.** Organizations cannot route a name another
organization uses, a wildcard covering one, the panel domain, or names
directly under the instance's wildcard base (generated names live there).
Kubeify does not verify that an organization controls a domain; keep
untrusted organizations off shared instances, or check new domains.

### Public URL

`server.public_base_url` is the installer's bootstrap URL,
`https://<host>:<port>`, unless you set it. The installer passes it to the
server in its environment, which takes precedence over
`/etc/kubeify/server.toml`, so set it with the installer:

```sh
kubeify install --public-url https://kubeify.example.com
```

It is remembered: later `kubeify install` runs, `kubeify update`,
`kubeify rollback` and `kubeify restore` keep it, and `kubeify status`
shows it when it differs from the dashboard URL. `kubeify install
--public-url ""` returns to the bootstrap URL. It changes no routing: the
URL must already reach this dashboard (normally the panel domain, enabled
in Settings). Only `https://`, a host and an optional port are accepted
(`:443` and a trailing `/` are dropped).

Passkeys are bound to the public URL's host (the relying party ID), not to
its port: going from `https://kubeify.example.com:8443` to
`https://kubeify.example.com` keeps them. Moving it to another host name
makes registered passkeys stop working, so the installer refuses that
(also a `--host` change that would move it) unless you add
`--allow-passkey-domain-change`; users then sign in with their password or
a provider and register new passkeys. GitHub Apps created before a change
are pointed at the new webhook URL when the server restarts.

## Domains behind Tailscale

A domain can be **Tailscale only**: just the devices on your tailnet open it.
A project can be too, and then every domain in it is, and nothing in it can
be opened to the internet another way. It works with any private mesh; you do
not need `--mesh=tailscale`.

1. **Install Tailscale on the server that runs the app**, version 1.92 or
   newer (<https://tailscale.com/download/linux>), and connect it:

   ```sh
   curl -fsSL https://tailscale.com/install.sh | sh
   tailscale up
   ```

   Kubeify notices within five minutes, or as soon as you make a domain on it
   Tailscale only, and shows the server's Tailscale addresses on its page. It never asks for your Tailscale login. In the Tailscale
   admin console, turn off key expiry for the server, or its domains stop
   working when the key expires. With Headscale, use your own
   `--login-server`; if it hands out other addresses than `100.64.0.0/10`,
   list them in `agent.mesh.tailscale_prefixes`.
2. **Choose the access.** On the app's Domains tab, set the domain to
   *Tailscale only*. For a whole project, use the switch in the project's
   settings. It is refused while something in the project is open another way
   (a published port, the server's network, a public database, customer
   domains) and lists what.
3. **Point the name at the server's Tailscale addresses**, both of them:

   ```text
   wiki.example.com.  A     100.101.102.103
   wiki.example.com.  AAAA  fd7a:115c:a1e0::6601:6667
   ```

   A public DNS record is fine: the addresses mean nothing outside your
   tailnet. Your tailnet's own DNS works too. With a
   [Cloudflare connection](#cloudflare) holding the zone, Kubeify keeps the
   records itself, DNS only. Some home routers drop DNS answers with such
   addresses ("rebind protection"); allow the domain there if a device cannot
   resolve it.
4. **Certificate.** Let's Encrypt cannot reach the name over the web, so
   Kubeify needs a DNS provider for its zone (*Settings → Domains and
   certificates*, or a Cloudflare connection), or upload your own
   certificate. The domain's certificate status says so while neither is
   there.

What changes on the server: Kubeify runs `tailscale serve` for ports 80 and
443 of the server's Tailscale address and leads them to its web router on
`127.0.0.1` (8452 and 8453). Public domains, the dashboard and joining servers
keep working through that address. The first and the last Tailscale-only
domain on a server restart its web router once (about a second). When the last
one is gone, or the server is removed, Kubeify takes its two handlers away
again.

If a domain says that something is wrong:

| Reason | What to do |
|---|---|
| May still be open to the internet | A server that answered the name has not confirmed the change: it is offline, or its web router could not be changed (the Domains tab shows the error). Bring it back online. Until then it may go on answering the name publicly. |
| Not installed, or signed out | Install Tailscale on that server, run `tailscale up`. |
| Too old | `tailscale update` (1.92 or newer). After an update by the package manager, `systemctl restart tailscaled`: the program that runs counts. |
| Conflict | Something else uses `tailscale serve` on port 80 or 443, or Funnel is on for them. `tailscale serve status` shows it. Kubeify never changes what isn't its own: move it to another port, or turn it off. A program on the server's ports 8452 or 8453 is reported the same way; once it is gone, the domains come back by themselves. |
| Agent too old | Update the agent (Settings → Updates). |

Except for the first row, nobody reaches the domain until
then. A Tailscale-only domain never becomes public on its own.

Limits: not for apps on Kubernetes, sslip.io-style addresses, database
domains, or domains behind Cloudflare's proxy. All paths of one domain need
the same access and the same server. A wildcard base for generated addresses
usually points at your public addresses: in a Tailscale-only project, each
generated name needs its own record at the server's Tailscale addresses
(Kubeify makes it when it manages the zone). A public certificate's name can
be looked up in Certificate Transparency logs; see
[security.md](security.md#routing-and-domains-phase-5).

## TLS certificates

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
doubling up to a day), or now with *Retry now*. A name you just added (an
app domain, or the panel domain) is ordered only once the server routing it
has confirmed that its edge router serves the new routing, usually a few
seconds; until then the name shows *pending* with "waiting for server …
to load its routing". The order is placed right after, so the CA never
validates against an edge that is still starting (no failed validation, no
10-minute wait). If the server does not confirm within 5 minutes (it is
offline, or applying its routing keeps failing), the order goes out anyway.

**Names nothing is linked to.** A name whose DNS points straight at a server
but that no app uses shows "This site doesn't exist". Kubeify gets a
certificate for that page too, shortly after the first visit: the instance's
generated-names wildcard when it covers the name, else one of its own (at most
20 a day, and 5 a week per domain). Like every certificate, these names appear
in public certificate logs. They are not listed under Certificates. Turning off
*Issue certificates for routed names* stops these orders as well.

**Wildcards and DNS-01.** `*.example.com` (and any name you choose to
validate through DNS) needs a **Cloudflare connection** or a **DNS
provider** for the zone. For Cloudflare, connect it under *Settings →
Cloudflare* (see [Cloudflare](#cloudflare) below); its zones are found for
you. Other providers: *Settings → Certificates → DNS providers* (org,
`provider:manage`) or *Settings → Instance → Certificates* (instance-wide,
e.g. for a generated-names base); give each the zones it holds. Kubeify
picks the connection or provider by zone, adds the `_acme-challenge` TXT
record, waits until every authoritative name server answers it, and
removes it afterwards. *Test connection* checks the credentials.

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

## Cloudflare

Two parts: a **Cloudflare connection** (an API token) that Kubeify uses for
every zone the token can see, and **origin protection**, which hides your
servers' addresses behind Cloudflare's proxy. With a connection Kubeify
keeps your domains' DNS records itself — proxied through Cloudflare where
it can, with a Cloudflare origin certificate and SSL Full (strict) for each
of those names — validates wildcard certificates (DNS-01) in those zones,
and lets your apps' customers bring their own domains (Cloudflare for SaaS,
below). Origin protection works with or without a connection.

### Connecting Cloudflare

**Connect.** *Settings → Cloudflare* (an org's zones; owners and admins,
`provider:manage`) or *Settings → Instance → Cloudflare* (instance admins;
the panel domain and the instance's wildcard base). *Connect Cloudflare* →
*Create token in Cloudflare* opens Cloudflare's "create API token" form
with the permissions filled in:

| Permission | What it unlocks |
|---|---|
| Zone → Zone → Read | Finding the zones |
| Zone → DNS → Edit | DNS-01 certificates; DNS records Kubeify manages |
| Zone → SSL and Certificates → Edit | Cloudflare Origin CA certificates; customer domains |
| Zone → Config Rules → Edit | SSL "Full (strict)" per host name, leaving the zone's own SSL mode alone; SSL "Full" for customer domains when Cloudflare refuses strict for them (526) |
| Zone → Zone Settings → Edit | Authenticated origin pulls |

Under *Zone Resources* pick *All zones* or the zones Kubeify may manage,
create the token, and paste it into Kubeify. It is checked right away
(a token Cloudflare refuses is not saved), encrypted, and never shown
again. An account-owned token (Cloudflare → *Manage account → API tokens*)
works the same and outlives the person who made it; if Kubeify cannot find
its account, give the account ID too.

**What Kubeify sees.** The page lists the accounts and zones the token
sees and, per zone, what it may do — checked without changing anything
(Kubeify sends deliberately invalid requests that Cloudflare refuses
either for a missing permission or for their content). A capability
missing on a zone says which permission to add; *Customer domains* also
needs Cloudflare for SaaS enabled on the zone and is otherwise "not
available", which is fine. Connections are checked again every day and
with *Check now*; when Cloudflare refuses the token (deleted, disabled,
expired) or it expires within 14 days you get one notification
(`cloudflare.connection_failing`, `cloudflare.token_expiring`); replace the
token from the connection's menu.

**From a Cloudflare DNS provider.** Upgrading turns every Cloudflare DNS
provider into a connection with the same name, owner, token and zones; no
action needed. Its first check (within a day, or *Check now*) lists its
zones and permissions. Certificates that named the provider keep using it.
Such a connection does not manage DNS records until you say so: its card
on *Settings → Cloudflare* offers *Let Kubeify manage DNS records for these
zones* with one click (or the *Manage DNS records* switch).

### Managed DNS records, origin certificates and per-host SSL

Once a connection holds a zone, every name in it gets its DNS record from
Kubeify within seconds ([n78](decisions.md#n78)): app and compose domains
(and their www aliases), public databases' domains, the panel domain, the
ingress host name and, with route from any server, one wildcard record for
the generated names. An organization's names use its own connections; the
instance's names (panel domain, ingress host name, generated names'
wildcard) use instance connections. While the instance has a **single
organization**, instance connections also keep that organization's names
(records, origin certificates, SSL rules, and wildcard certificates by
DNS-01), so one connection is enough on a one-team install. Once a second
organization exists, Kubeify stops using the instance connection for
organizations' names (the records stay as they are) and both Cloudflare
pages say which organization should connect its own token. *Settings → Cloudflare* lists every
managed name with its state and records, and each zone's SSL rules and
authenticated origin pulls; the Domains tab shows the state of each domain
in its DNS column.

- **Proxied by default.** A name in a connected zone is proxied (orange
  cloud) when Cloudflare's free certificate covers it: the zone itself and
  one level below it (`app.example.com`). Deeper names
  (`a.b.example.com`) stay DNS only, since proxying them needs Cloudflare's
  Advanced Certificate Manager; choose *Proxied* in the domain's dialog if
  you have it. Database domains are always DNS only. The ingress host name
  is DNS only unless you choose otherwise (*Settings → Cloudflare*, instance;
  or *Proxy it* in the origin exposure list): names outside your Cloudflare
  account may point at it, and proxying it breaks those.
- **What a proxied name gets.** Its record points at your servers (their
  addresses, proxied; a CNAME to the ingress host name only while that one
  is proxied too, so no proxied name ever leads to a DNS-only record that
  lists the servers), a **Cloudflare Origin CA certificate** (the key never
  leaves Kubeify; 15-year validity by default, renewed and revoked
  automatically), and **SSL Full (strict) for that name only**: Kubeify
  adds its own configuration rules (`kubeify_ssl_<installation>_<connection>_…`),
  keeps them after any other rule that sets the SSL mode (a later rule
  would win for its names; only Kubeify's rules move), and never changes
  the zone's SSL mode or rules someone else made.
- **Never published DNS only first.** A name meant to be proxied gets no
  record at all until its rule and certificate are in place (the domain
  says "Not published yet" and why); then Kubeify creates it already
  proxied, so your servers' addresses never appear in DNS (DNS history
  services keep what they once saw). A name that is already DNS only stays
  so until it can turn orange. Kubeify turns a name orange only on a
  Full (strict) it checked at Cloudflare within the last 15 minutes (its
  rule in place and last, or the zone's own mode together with a read of
  the zone's Configuration Rules that found none overriding it), and only
  in a zone it read within the last 5 minutes as **active and not
  paused** (the same goes for changing an orange name's records, e.g.
  when a server's address changes: while the zone's status cannot be
  read, the name waits and its records stay as they are): a zone still pending (its nameservers not yet at Cloudflare)
  publishes nothing proxied, and its names say so. If you pause
  Cloudflare for a zone, its records are served DNS only: Kubeify marks
  the proxied names *blocked: zone paused*, stops counting them as
  protected (the firewall's *Automatic* opens 80/443 again for them) and
  notifies you; it continues once the zone is resumed.
- **When Kubeify cannot set Full (strict).** If the token lacks *Config
  Rules Edit* and the zone's SSL mode is not Full (strict), names meant to
  be proxied are **blocked** (never published DNS only instead): each says
  so, *Settings → Cloudflare* shows the zone with the fixes, and you
  get one notification. Either add *Zone → Config Rules → Edit* to the
  token (Kubeify then sets Full (strict) for its own names only), or use
  *Set zone SSL to Full (strict)…* (type the zone's name): it changes the
  zone's own mode, so every site in the zone — also ones Kubeify doesn't
  run — must then present a certificate Cloudflare trusts. The zone's own
  mode counts only while Kubeify can verify that no Configuration Rule
  overrides it for the name: the token needs at least *Zone → Config
  Rules → Read* for that (Edit includes it); without it, or when another
  rule sets the SSL mode and Kubeify cannot write its own after it, the
  names stay blocked.
- **Explicit wildcard domains** (`*.shop.example.com`): Cloudflare's
  wildcard rule also matches deeper names (`api.team.shop.example.com`).
  Kubeify looks for records under the wildcard's base that aren't its own
  (judged by the records at Cloudflare, also for names it tracks as a
  conflict) and, if there are any, waits with the list (*Apply anyway…* on
  the domain applies Full (strict) to them too). Once the wildcard is
  live, names that appear under it later don't take its rule away: the
  domain lists them with *Apply anyway…* and you get a notification. The
  generated names' wildcard always lists its names exactly, and leaves out
  a name someone else has a record for.
- **Authenticated origin pulls.** For proxied names Kubeify uploads a
  client certificate of its own per zone (a CA it generates; the private
  keys are not kept) and has Cloudflare present it for exactly those names
  (per-hostname authenticated origin pulls; other names of the zone are
  untouched). Your servers then accept HTTPS connections for them only from
  *your* zones: Cloudflare's shared origin-pull certificate, which every
  Cloudflare customer's zones present, no longer passes. While it deploys
  (and for names with customer domains) both are accepted. Where the upload
  is not possible (no *SSL and Certificates Edit*, or Cloudflare refuses it)
  Kubeify falls back to the shared certificate (global authenticated origin
  pulls, `origin-pull.cloudflare.net`, built in until November 2029,
  `cloudflare.origin_pull_ca_file` replaces it) and the name warns that IP
  allowlists and per-visitor rate limits are then only as strong as that.
  Kubeify reads a name's association before writing it: a name already
  associated with someone else's client certificate is left alone, and
  since Cloudflare then presents that certificate for it, your servers
  require no client certificate for that name (so the site keeps
  working); the domain shows *uses another origin-pull certificate* with
  the certificate's ID: remove that association in Cloudflare, or *Take
  over origin pulls…* (typed confirmation, audited) to have Kubeify
  replace exactly that one with its own. A name Cloudflare refuses falls
  back alone, not the whole zone. Not covered (known
  limitation): the panel domain (served by the installer's Traefik) and
  wildcard domains — their allowlists and rate limits are only as strong
  as the shared certificate. A domain whose app carries customer domains
  also accepts the shared certificate (which one Cloudflare presents for a
  customer domain is not documented) and says so on the domain.
  Turn it all off with `cloudflare.authenticated_origin_pulls = false`.
  Kubeify re-reads the zone every 30 minutes while it proxies names there
  (a setting switched off at Cloudflare is turned on again, and the
  servers stop asking for a certificate Cloudflare stopped sending).
- **Conflicts on live names.** When records Kubeify didn't create appear
  at a name Cloudflare proxies with Kubeify's SSL rule (someone adds an
  IPv6 record by hand), Kubeify shows the conflict and notifies you, but
  keeps the rule and the origin-pull association: dropping Full (strict)
  from a live site could break it. It adds a name to its rule or
  association only right after listing the name's records and finding
  only its own.
- **Turning the proxy off** for a name (*DNS only* in its dialog) first gets
  it a Let's Encrypt certificate and stops requiring Cloudflare's client
  certificate, then turns the cloud grey; the name says "Turning the proxy
  off" meanwhile. Its SSL rule and origin-pull association stay until
  Cloudflare stopped proxying it, plus 10 minutes for resolvers that still
  hold Cloudflare's addresses.
- **Records already there.** When you connect Cloudflare to an existing
  installation, records you made that already point where Kubeify would
  point the name (same type and content: your servers' addresses, or a
  CNAME to the ingress host name) are adopted without asking and keep their
  proxy: an orange record never turns grey (only *DNS only* on the domain
  does that), and a DNS-only one stays DNS only — *Settings → Cloudflare*
  lists those as "DNS only – adopted" with *Switch to proxied*. One proxied
  record proxies a name at Cloudflare, and Kubeify counts it so. Any other
  A, AAAA or CNAME record is left alone and the domain shows "Records
  Kubeify didn't create" with *Take over records*: exactly the records
  shown are rewritten, once — if they changed while you looked, nothing is
  taken over and the list is shown again; a record added at the name later
  is a conflict again. *Take over all in <zone>* (Settings →
  Cloudflare) does that for every listed conflict of a zone (audited). A
  record another Kubeify installation manages (its comment names that
  installation) is never Kubeify's: two installations can share a zone.
  Kubeify never touches other records (TXT, MX, …) or other names.
- **Certificate changes.** When Kubeify replaces or removes an Origin CA
  certificate, it waits for the servers that could still serve it to
  confirm the change before revoking it. An offline server can delay
  revocation until it reconnects or you remove the server. Failed
  revocations are retried and appear in the disconnect review. For a
  new proxied name awaiting publication, Kubeify switches an automatic
  first order from HTTP-01 to DNS-01 if needed.
- **Removing a domain** removes Kubeify's records for it. Turning off
  *Manage DNS records* on a connection keeps every record as it is; Kubeify
  stops changing them but keeps watching whether Cloudflare proxies them
  (*Not managed*), so a proxied name keeps its Origin CA certificate and
  SSL rule and HTTPS keeps working. Disconnecting a connection through which
  Kubeify still keeps records, SSL rules, certificates or customer domains
  at Cloudflare is refused with one list of all of them (customer domains
  whose removal is stuck say why); *Disconnect anyway* leaves them there
  (listed with their Cloudflare IDs in the audit log) — except customer
  domains Kubeify is still removing, which are never left. A connection that fails its check for a while is not
  a reason to forget anything: Kubeify keeps what it owns and finishes
  removals once the token works again (or you disconnect it). An
  organization is deleted only after Kubeify removed its records, rules,
  certificates and customer domains at Cloudflare (a minute after its
  projects); otherwise the same list and *Delete anyway*
  (`leave_at_cloudflare`) apply. *Harmless residue*: removing an
  origin-pull association (`enabled: null`, the only way Cloudflare's API
  offers) leaves the host name's entry under *SSL/TLS → Origin Server →
  Authenticated Origin Pulls* with no certificate (`enabled: null`,
  certificate `deleted`); Cloudflare has no call to delete it, and it
  presents nothing. Such entries stay after a name is removed, after a
  disconnect and after uninstalling; they are not listed as left behind.
- **Cloning a database** (a staging copy of production): the copy would
  believe production's records, rules and certificates are its own. Run
  `kubeify-server admin reset-cloudflare-ownership --yes` (or `POST
  /api/v1/instance/cloudflare/reset-ownership`) on the copy before it
  connects to Cloudflare: it gets its own marker and forgets every stored
  Cloudflare ID, so it never changes or deletes production's objects.
  Customer domains then show a conflict: answer *This is ours* only for
  those the copy really serves. A restore of the same installation does
  not need it. The reset waits (up to 20 seconds) for Kubeify's own
  Cloudflare passes to finish and none starts until it is done, so it is
  also safe while servers of the copy are running.
- **Each name through its owner's token.** Records are written only with
  the connection that holds the name for its owner; a zone shared by two
  organizations' connections gets each one's SSL rules separately.
- **Missing permissions** are named on each domain: without *DNS Edit*
  nothing is created; without *SSL and Certificates Edit* names get Let's
  Encrypt certificates (through DNS-01 while not published yet) and the
  shared origin-pull certificate; without *Config Rules Edit* a name meant
  to be proxied is blocked (unless the zone's own SSL mode is already
  Full (strict) and the token can read Configuration Rules; see above); without *Zone Settings Edit* there is no global
  authenticated origin pull fallback.
- **Upgrading from a Cloudflare DNS provider**: the migrated connection does
  not manage records until you turn on *Manage DNS records* on it, so the
  upgrade itself changes nothing in your zones.

Configuration: `cloudflare.dns_interval` (60s; changes apply at once),
`cloudflare.authenticated_origin_pulls` (true),
`cloudflare.origin_pull_ca_file`, `cloudflare.origin_ca_validity_days`
(5475; 7, 30, 90, 365, 730, 1095 or 5475).

**Cloudflare's addresses.** The control plane fetches Cloudflare's edge
address ranges (`api.cloudflare.com/client/v4/ips`, no token) once a day
and falls back to a built-in list (a fetched list is used only when every
range is plausible: none wider than /8 or /16, none private). The DNS hints
(Domains tab, panel domain) use them to recognize proxied names, and
[origin protection](#origin-protection-hide-the-servers-behind-cloudflare)
uses them for the edges' trust, the Cloudflare-only firewalls and the
panel's visitor address; a changed list reaches every server within
moments. An air-gapped control plane keeps the built-in list. Configuration: `cloudflare.api_url` (default
`https://api.cloudflare.com/client/v4`; the older
`certs.cloudflare_api_url` is still read), `cloudflare.check_interval`
(24h), `cloudflare.ips_refresh_interval` (24h), `cloudflare.max_retries`
(4; calls refused with 429 are retried with backoff, honouring
`Retry-After`). Kubeify's daily check costs at most 6 calls per zone (first
50 zones) of Cloudflare's 1200 calls per 5 minutes.

### Origin protection: hide the servers behind Cloudflare

With Cloudflare's proxy (orange cloud) in front of your names, visitors see
Cloudflare's addresses, not your servers'. Two things make that hold
([n77](decisions.md#n77)):

1. **Kubeify knows the instance is behind Cloudflare** as soon as a record
   it manages through a connection is proxied (see above). If you keep your
   DNS at Cloudflare yourself, turn on *Settings → Domains → Behind
   Cloudflare* (`PUT /api/v1/instance/routing` `{"behind_cloudflare":
   true}`). Every server's edge then trusts
   `X-Forwarded-For` from Cloudflare's address ranges only, so IP
   allowlists, rate limits (a domain's own and named middlewares) and your
   apps see the visitor, not Cloudflare; a client that does not come from
   Cloudflare still cannot claim an address. The panel reads the visitor
   from `CF-Connecting-IP` the same way (sign-in limits, audit log). Each
   edge is recreated once (≈1 s) when you switch it.
2. **Let only Cloudflare reach ports 80 and 443.** Each server has a
   *Cloudflare-only firewall* setting (*Server → Settings → Domains and
   edge router*, `PUT /api/v1/servers/{id}/origin`): **Auto** (default)
   turns it on once the instance is behind Cloudflare and every name the
   server's edge answers is proxied — with route from any server that is
   every routed name of the instance, plus the panel domain. A name counts
   as proxied when Kubeify manages its record and Cloudflare proxies it (or
   it is meant to be and not published yet), or, for a name you manage
   yourself, when it resolves only to Cloudflare's addresses (looked up
   every 10 minutes); the *Behind Cloudflare* switch alone never makes a
   name count, so a DNS-only site of yours keeps its direct visitors; **On** forces
   it (visitors of names Cloudflare does not proxy are refused); **Off**
   keeps 80/443 open. The agent applies it with the host firewall Kubeify
   manages (nftables, ufw or firewalld): the edge's 80 and 443 accept only
   Cloudflare's IPv4 and IPv6 ranges. SSH, the mesh, other servers' edges,
   your containers and every other public port are unaffected. If you
   manage the firewall yourself, allow only
   [Cloudflare's ranges](https://www.cloudflare.com/ips/) on 80/443 there.

*Settings → Domains → Origin exposure* (`GET /api/v1/instance/origin`)
lists what still reveals an address: names Cloudflare does not proxy
(sslip.io-style names never are), ports published directly, public
databases' domains (database connections never go through Cloudflare), the
join endpoint of control-plane hosts, the installer's `--host` name (below),
80/443 still open (and why).

**What your apps receive behind Cloudflare.** `X-Forwarded-For` ends with
the visitor and then Cloudflare's address (the visitor is the right-most
entry that is not Cloudflare's); `CF-Connecting-IP` is the visitor (Kubeify
removes it, and `True-Client-IP`, from requests that do not come from
Cloudflare, so it can be trusted); `X-Forwarded-Proto` is the visitor's
scheme. `X-Real-Ip` is the Cloudflare edge that connected, and
`X-Forwarded-Host`, `-Port` and `-Uri` are not sent on requests from
Cloudflare (a visitor could have set them): use `Host`.

**Control-plane hosts.** Servers join and relay through the control
plane's join endpoint directly, never through Cloudflare. With the default
`--join-port 443` the installer's Traefik owns 443, so 443 there stays open
to everyone and *On* is refused. To restrict it too, re-run the installer
with `--join-port 0` (servers then join through the dashboard port) or
another join port; the edge then owns 443. The join and dashboard ports
still reveal the host, so put apps that must stay hidden on other servers.
The name you gave the installer with `--host` (e.g. `cp.example.com`, the
dashboard at `https://cp.example.com:8443`) only serves the dashboard port
and the join endpoint, not visitors on 80/443, so it does not keep *Auto*
off; while Cloudflare does not proxy it, the exposure list names it (its
DNS shows the host's address). To reach the panel through Cloudflare, set
a panel domain in a zone a Cloudflare connection holds (Kubeify creates it
proxied) and close the dashboard port. If you installed with the dashboard
on 443 itself, the name is served on 443 and counts like any other: proxy
it, or use a panel domain.

**Limits.** Anyone can send requests from Cloudflare's network (Cloudflare
Workers) with headers of their choice; authenticated origin pulls (above)
prove a connection comes from Cloudflare, not from whom, so an IP allowlist
behind Cloudflare is only as strong as Cloudflare's own `X-Forwarded-For`.
Authenticated origin pulls are not checked for wildcard domains
(`*.example.com` routes) or the panel domain. Kubernetes environments' ingress does
not trust Cloudflare's headers yet (allowlists there see Cloudflare's
addresses), and Kubernetes nodes' 80/443 are never restricted. Cloudflare's
ranges are the ones described under
[Cloudflare's addresses](#connecting-cloudflare) (published at
<https://www.cloudflare.com/ips/>); servers whose agent is older than this
release ignore all of this until upgraded.

### Customer domains (Cloudflare for SaaS)

Let an app's customers use their own domains: Alice adds
`store.alice.com CNAME shop.example.com`, Cloudflare issues the
certificate, and her visitors reach your app with `Host: store.alice.com`
([n79](decisions.md#n79)). Your app can add and remove its customers'
domains itself through the API.

1. **Once per zone, in Cloudflare** (only the owner can): *SSL/TLS →
   Custom Hostnames → Enable Cloudflare for SaaS*. Cloudflare asks for a
   payment method; 100 customer domains are included, then $0.10 each per
   month. The connection's token needs *Zone → SSL and Certificates → Edit*
   (in the pre-filled token) and, so Kubeify can create the fallback origin,
   *Zone → DNS → Edit*.
2. **The app's own domain** (e.g. `shop.example.com`) must be in that zone
   with a **proxied** (orange cloud) record pointing at your servers: it is
   Cloudflare's custom origin for every customer domain, so the app's own
   certificate keeps serving them. When Kubeify manages the zone's records
   it does this itself: the origin domain's *Cloudflare proxy* setting
   *Automatic* means proxied, and *DNS only* is refused while customer
   domains use it.
3. **Switch on**: the app's *Domains* tab → *Customer domains* → pick that
   domain → *Turn on*. Kubeify checks the zone and sets a fallback origin
   when it has none (a proxied `kubeify-saas-fallback-<marker>.<zone>`
   record it owns — the 10-character marker is this installation's, so two
   Kubeify instances sharing a zone never take each other's — kept like
   its other managed records, also through a connection that does not
   manage your other records; it goes once no app uses the zone). A
   fallback origin you (or another Kubeify instance) set is used and never
   changed or removed — Kubeify removes only one Cloudflare confirmed
   setting for it, and only while it is still that very setting (same
   creation time). If Kubeify's request to set it got no answer, the
   setup says so (*fallback unconfirmed*) and Kubeify never removes it by
   itself; once no app uses the zone, *Settings → Cloudflare* lists it for
   your choice: *This is ours – remove it* or *Not ours – forget it*. A zone set up through one connection is only read
   through the others (another organization's apps on the same zone). Anything left for you (Cloudflare for SaaS off, the
   origin record missing or grey, the SSL mode Off/Flexible) is listed
   with a link into Cloudflare's dashboard; *Check setup again* after
   fixing it. Turn on *Behind Cloudflare* (above) too, so your app sees
   visitors' addresses. The setup shows *Not verified yet* until an HTTPS
   request to an active customer domain has gone through Cloudflare to
   Kubeify (Kubeify checks each active customer domain, only through
   Cloudflare's addresses, and only Kubeify's own answer on the path
   `/.well-known/kubeify-origin-check/` counts), and *Ready* after. If the
   app's domain has an IP allowlist or a rate limit, switching on warns:
   with customer domains on, its servers also accept Cloudflare's shared
   origin-pull certificate, so those restrictions are only as strong as
   Cloudflare's shared trust — protect private paths with basic auth or on
   another domain.
4. **Add customer domains** in the section (or from the app, below): each
   shows the records to send the customer — the CNAME, an optional TXT that
   validates the name before they switch, and with *TXT* certificate
   validation the certificate's TXT record. Status turns *Active* once
   Cloudflare validated the name and issued the certificate (minutes after
   the CNAME is in place); you are notified if Cloudflare gives up. Kubeify
   looks the name up before asking: if Cloudflare already has a custom
   hostname of that name (yours, or another Kubeify instance's), Kubeify
   refuses it and leaves Cloudflare's alone. When Cloudflare's answer is
   unclear (unreachable, an error after it may have created it) the domain
   stays *Validating* while Kubeify finds out. Kubeify owns a custom
   hostname only by the ID Cloudflare returned to its own request, so one
   it finds then (its own with a lost answer, or someone else's created
   meanwhile with the same settings) shows as *Taken at Cloudflare* with
   its ID and settings, *This is ours…* (adopt the one shown) and *Not
   ours…* (forget it here; Cloudflare's stays). The same choice appears
   when you remove such a domain: *This is ours* removes it at Cloudflare,
   *Not ours* only forgets it.
5. **From the app**: *Create a token for the app* (section menu) mints a
   token that can only manage this app's customer domains:

   ```sh
   curl -X POST https://kubeify.example.com/api/v1/resources/<app id>/custom-hostnames \
     -H "Authorization: Bearer $KUBEIFY_TOKEN" -H 'Content-Type: application/json' \
     -d '{"hostname": "store.alice.com"}'
   ```

   The answer has `records` (what the customer adds) and `state`; `GET
   /api/v1/custom-hostnames/<id>` follows it, `DELETE` removes it.

Limits: Docker mode only; one origin domain per app; customers at a zone's
apex need a DNS provider with CNAME flattening or ALIAS records; caps
`cloudflare.custom_hostnames_per_resource` (100) and
`cloudflare.custom_hostnames_per_org` (1000).

**Full (strict) and customer domains.** Cloudflare's documentation says
both that Full (strict) accepts a certificate for "the requested or target
host name" and that a custom origin (how Kubeify sends customer domains to
the app's own domain) cannot use Full (strict). Kubeify's per-name Full
(strict) rules cover the app's own names, never customer domains, and the
end-to-end check settles it per customer domain: if Cloudflare answers
**its own 526** (its structured error, not an app's) for an active
customer domain on two checks at least 10 minutes apart, Kubeify adds its
own configuration rule (`kubeify_saas_full_<installation marker>_<connection>_<n>`,
SSL *Full*, kept after the zone's other SSL rules, written through the
connection that serves that app's organization) matching **only the
customer domains Cloudflare refused** — the zone's SSL mode, its other
names, the other customer domains and anyone else's rules stay as they
are — notifies the organization (*Customer domain … uses SSL Full*), and
shows it on the customer domain. *Remove SSL Full exception…* on the
customer domain takes it back (Kubeify then does not add it again by
itself). The rule follows those customer domains and goes with them. It
needs *Zone → Config Rules → Edit*; without it the setup says so. Full (not strict) still encrypts Cloudflare's connection
to the app; Cloudflare then does not check the certificate's name.

**Removal.** Switching customer domains off (or deleting the app) removes
them at Cloudflare in the background. Until that is confirmed, their
Cloudflare connection and the organization cannot be deleted
(`customer_domains_remain`), because
Cloudflare bills each custom hostname and Kubeify's records are the only
list of them; Kubeify retries until Cloudflare answers. If the token
stopped working, update it. Only when the removal can no longer succeed —
Cloudflare refuses the token, the zone left the account, or it has failed
for more than a day — do *Disconnect anyway* and the organization's
*Delete anyway* leave them at Cloudflare (typed name, listed in the audit
log): remove them in Cloudflare's dashboard, which keeps billing them
until then. With Authenticated Origin Pulls on, Cloudflare presents its
client certificate for customer domains too and the servers require it
for them like for the origin domain.

## Choosing an AI provider

Open **AI chat → Model settings** and enter the model ID your provider
accepts. OpenRouter requires your own API key. For an OpenAI-compatible
provider, enter the base URL including the version path, for example
`https://api.example.com/v1`. Kubeify appends `/chat/completions`.
Choose a model with function calling (tools) for live questions about
resources, deployments, logs, domains, servers and backups. **Thinking**
sets the reasoning effort; a provider that rejects it gets the request
again without it.

The control plane connects to public HTTPS providers by default. To use
a private service, set `server.trusted_ai_base_url` in the server config
or `KUBEIFY_SERVER_TRUSTED_AI_BASE_URL` in its environment and restart
each control-plane instance. Use the exact base URL as reached from the
server container. All users can select that service. Prefer HTTPS because
HTTP sends prompts and any provider key in clear text. The setting allows
only that URL, with no redirects. Link-local and cloud metadata addresses
remain blocked.

Read [AI chat privacy and permissions](security.md#ai-chat) before sending
organization data to a provider.

## Connecting GitHub

GitHub must be able to reach Kubeify to deliver webhooks (pushes, pull
requests, installations). That needs:

1. **A public URL.** Set `server.public_base_url` (D8: the panel's URL,
   e.g. `https://panel.example.com`); the GitHub App's webhook URL is
   `<public_base_url>/api/v1/github/webhooks/<app id>` and the manifest flow
   redirects the browser to `<public_base_url>/settings/integrations/github/callback`.
   Starting the flow without it fails with `409`.

   When the public URL changes (`kubeify install --public-url`), GitHub
   keeps the URL the app was registered with. At start-up the server reads
   each app's webhook settings on GitHub (with the app's own key) and, when
   GitHub still has a Kubeify webhook URL of that app under another address,
   changes it to the current one. A URL Kubeify did not set (a relay of your
   own) is left alone. Either way, and when GitHub can't be reached, the
   app's page under Settings → Integrations → GitHub shows a warning, and
   owners and admins can point the app at Kubeify's URL from there
   (**Update webhook URL**, `POST /api/v1/github/apps/{id}/webhook/sync`).
   Decision [n82](decisions.md#n82).
2. **A route on 443.** The installer routes exactly one HTTP path on the
   public `websecure` entrypoint (host port 443): `POST
   /api/v1/github/webhooks/*`, rate limited by Traefik (20/s average, burst
   100) and then by Kubeify per app; everything else on 443 stays agent
   passthrough or `404`. The server verifies every delivery's HMAC
   signature. On the bootstrap port (8443) the whole API is routed as
   before.

   The per-address part of that limit (and the server's own) keys on the
   sender's real address: the installer's Traefik does not trust incoming
   `X-Forwarded-For` headers (it replaces them with the address it saw),
   and the server trusts `X-Forwarded-For` only from the stack's internal
   network (`--internal-subnet`, i.e. from Traefik). Do not put another
   proxy in front of port 443 that rewrites the client address unless you
   also add it to `server.rate_limit.trusted_proxies`; otherwise every
   delivery shares that proxy's bucket.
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

### Automatic pull requests for image vulnerabilities

Kubeify can open a pull request in a deployed image's GitHub source
repository or file an issue when it can't propose a safe edit. This is
off by default. **Anyone who can read the repository can see the findings**,
including package names and installed versions. Use a private repository
if these details are sensitive.

1. Connect your GitHub App and enable image scanning under
   **Settings → Updates → Security updates**. Choose trusted repositories only. A
   branch or pull request can trigger the repository's normal workflows
   and previews.
2. In the GitHub App's repository permissions, set **Contents**, **Pull
   requests** and **Issues** to **Read and write**. Approve the new
   permissions on the installation. Enable Issues in the repository for
   the fallback. For issue-only reporting, keep **Contents** read-only.
3. Go to **Settings → GitHub → GitHub Apps**, open the app, and select
   an account under **Installations**. You need `provider:manage`.
4. Choose the default for this installation, review the repository list
   and select **Save**. Changes apply without restarting the control plane.

| Include repositories by default | Default | Always include | Exclude |
|---|---|---|---|
| Off (allowlist) | Off | On | Off |
| On | On | On | Off |

The default applies to repositories synced later, including public ones.
Kubeify syncs up to 1,000 repositories per installation. Only synced
repositories can receive reports.
Overrides survive a change of default. To stop all reports, turn the
default off and clear any **Always include** choices. This leaves existing
pull requests and issues in place.

**Optional server configuration.** Before the first save for an installation,
Kubeify uses `deploy.vulnerability_remediation` as an initial allowlist.
For example, in the server's TOML file, set

```toml
[deploy]
vulnerability_remediation = ["59516caf-8df2-4144-9ef0-a4b46f49f023:12345678"]
```

Each pair combines the Kubeify installation's `id` from
`GET /api/v1/orgs/{org_id}/github/installations` with the numeric
`repository_id` from `GET /api/v1/github/installations/{id}/repositories`.
The equivalent environment variable is `KUBEIFY_DEPLOY_VULNERABILITY_REMEDIATION`
with comma-separated pairs. A saved policy replaces these entries for
that installation, even if both lists are empty.

Every five minutes, Kubeify checks recent successful scans of running
Docker releases built from the repository. This includes existing scans
when you first opt in. It skips pull request previews, uploaded builds
and Compose services that only pull an image.

Kubeify groups high and critical findings by repository, including those
without a known fix. Each image summary holds up to 50 findings. For a
build with the repository root as its Dockerfile context, Kubeify looks
for matching exact version pins on the default branch in a root
`requirements.txt` or `package.json`. It skips manifests with known
lockfiles. Subdirectory builds and built Compose services get issues
for manual review. A pull request lists findings that still need
manual work. Changes can include major upgrades, so review compatibility
before merging. Kubeify never merges these pull requests.

Kubeify publishes up to 50 new findings per repository per pass. It
skips findings already covered by a previous report, even if
you closed it. A newly available fix can trigger a new report. If GitHub
refuses a pull request after branch creation, the branch remains. If
neither route succeeds, check the control-plane log for GitHub errors.
Delivery retries up to ten times per set of findings.

### Self-hosted GitHub Actions runners

Every server starts with runners disabled. Use a separate Linux Docker
host for CI and only allow repositories whose workflows and contributors
you trust. A job can reach destinations allowed by the host network and
write to any cache you enable. In particular, review fork and pull
request policies before enabling a repository. A container shares the
host kernel.

1. Update the control plane and each participating agent. The host needs
   access to `ghcr.io/actions/actions-runner` and the runner needs outbound
   HTTPS to GitHub and the services used by the workflow.
2. In **Settings → Integrations → GitHub**, select **Request self-hosted
   runner permissions** when creating the app. For an existing GitHub App,
   set repository permissions **Administration** to **Read and write** and
   **Actions** to **Read-only**, subscribe to **Workflow job**, and approve
   the new permissions on the installation. Limit the installation to the
   repositories that need it. GitHub requires administration write access
   for [repository runner registration](https://docs.github.com/en/rest/actions/self-hosted-runners#create-configuration-for-a-just-in-time-runner-for-a-repository).
3. Open **Servers**, choose a server and enable **Run GitHub Actions on
   this server**. Select trusted repositories, set the maximum simultaneous
   jobs (1–8), optionally enable the local cache and save. Repeat on each
   participating server. Public repositories require a separate opt-in.
   They cannot use persistent caches, Docker builds or services. Enabling a repository
   requires both instance server administration and permission to manage
   the organization's providers.
4. Use `runs-on: kubeify` for regular jobs,
   [`runs-on: kubeify-docker`](#docker-builds-and-layer-caching) for Docker
   builds or [`runs-on: kubeify-services`](#docker-service-containers) for
   services. Use only one label. To check the local package cache, enable it
   for a private repository on one server with one slot. Save this workflow
   under `.github/workflows/` and run it twice. The second run should report
   a local cache hit.

```yaml
name: Kubeify runner check
on: workflow_dispatch
permissions:
  contents: read
jobs:
  check:
    runs-on: kubeify
    steps:
      - run: |
          marker="$KUBEIFY_CACHE_DIR/kubeify-example"
          if test -f "$marker"; then echo "Local cache hit"; fi
          touch "$marker"
```

Kubeify prioritizes organizations and repositories with fewer active jobs,
then older requests. It prefers healthy servers with the lowest fraction of
slots in use. On ties, it favors a free slot with a recent cache for the
repository, then the server that has waited longest. A startup failure
lowers that server's priority for ten minutes. If a runner times out
without receiving a job, Kubeify retries any remaining demand on another
eligible server or slot when possible. Retries skip cache affinity.
Use the same GitHub App installation for a repository on every server.
GitHub assigns each new runner one matching job in its repository. Use a
unique pool for each Kubeify label. Reserve the repository for trusted jobs
even if they use other labels, since GitHub controls final job matching.
A host may be x86-64 or ARM64, so choose compatible servers for the
repository. An offline server, an older agent or a server with a pending
or running host update gets no new work.
Disabling cancels undelivered assignments and lets running workers finish. See
GitHub Actions for logs and cancellation. If a job stays queued, check
GitHub App permissions, the `workflow_job` delivery, online agents and free
slots. The server settings show the latest provisioning error. Sync
repositories after a rename and redeliver a missed event after correcting
the problem. Agents recheck Docker availability during a session. With a
managed firewall, jobs can reach public destinations but lose access to
the host, private networks and metadata endpoints. Only configured DNS
resolvers may receive private DNS queries. A private GitHub Enterprise
Server or registry may therefore be unreachable. On unmanaged hosts,
configure equivalent isolation before enabling CI.

**Maintenance.** Disable assignments and wait for the active count to
reach zero before manual maintenance. Scheduled host updates and reboots
wait for running workers. A lost connection keeps each active slot reserved
until the agent reconnects or the command reaches its five-hour deadline.
If GitHub has not reported pickup after 30 minutes, another free slot can
retry the job once Kubeify verifies that it is still queued on GitHub.
Agent self-update and rollback requests are refused while workers are active. Retry once they finish. A forced
restart, manual agent stop or host reboot can interrupt jobs.

Each slot runs a fresh, non-root container from GitHub's Linux runner
image, limited to 2 CPUs, 4 GiB RAM and 1,024 processes. The agent pulls
`ghcr.io/actions/actions-runner:latest` and runs the resolved digest.
During temporary registry outages the agent can reuse a locally present
digest it pulled successfully in the last 24 hours.
Allow up to five hours including startup. An idle runner exits after ten
minutes. Allow at least 4 GiB of memory per slot plus headroom for
other services. If the agent can measure free space, it requires at least
4 GiB free on Docker's filesystem to start a job. If measurable free space
falls below that level, the agent stops active jobs and attempts to
reclaim idle caches. This check does not enforce a hard quota. The runner image is
minimal. Use setup actions for tools. Jobs run directly on the worker.
There is no sudo, job-level `container:` or support for Docker actions that
need to bind-mount the workspace. Only service workers have a Docker Engine.

**Cache behavior.** `actions/cache` uses GitHub's cache service and follows
its repository and branch rules across servers. For private repositories
the optional local cache is a Docker volume per installation, repository,
server and slot. It persists `$KUBEIFY_CACHE_DIR` (`/home/runner/.cache`) across jobs and sets
the npm, pip, Go build, XDG and `RUNNER_TOOL_CACHE` paths. Cached tools
are executable by later jobs. Workspaces are always fresh.
Local caches can be cold after placement changes. All branches and
workflows using that slot share its contents. Keep credentials out and
validate dependencies using lockfiles.

**Cache cleanup.** Use **Clear runner caches** in the server's runner
settings to clear all package and Docker build caches on that server.
If sharing is enabled, this also clears the selected repositories’ shared
snapshots across all servers. Existing jobs cannot republish a cleared snapshot.
New assignments pause while running jobs finish. The agent also removes
unused cache volumes after a grant is revoked, capacity is reduced or
caching is switched off. Re-enabling a retired cache always starts fresh,
even if cleanup is still pending. An offline server applies cleanup after it
reconnects. The agent evicts tracked caches after seven idle days and
can evict them sooner under disk pressure. Keep monitoring disk usage,
especially on hosts where the agent cannot measure Docker's filesystem.

#### Cross-server package caching

Turn on **Share package caches across servers** for the same private
repository on two or more updated servers. This works with all three
runner labels. The agent restores `$KUBEIFY_CACHE_DIR` into a fresh
volume before the worker starts. After the listener exits normally, the
agent uploads the directory and discards the volume. No workflow token
or storage configuration is needed. The last complete upload wins.
To verify, run the marker workflow above, wait for the active count to
reach zero and run it again on a different participating host.

Snapshots are scoped to a GitHub installation, repository and CPU
architecture. **All branches and participating hosts can affect later
jobs.** Only share caches between trusted workflows and hosts. Never
put credentials there. Shared mode takes precedence over local package
caching. GitHub's `actions/cache` and BuildKit's layer store remain separate.

A snapshot can contain up to 512 MiB of tar data and 64 MiB compressed.
The control plane keeps up to 1 GiB of compressed payloads in PostgreSQL,
evicting the oldest uploads first. Snapshots expire seven days after upload.
Allow extra space for database overhead, WAL and backups. Transfers are
best effort. Workers wait up to 15 seconds for a transfer slot. A worker
that times out waiting starts cold and can still upload afterward.
Each transfer has about 45 seconds including the wait. On slower links,
keep the cache small enough to transfer within that window.
Oversized uploads leave the previous snapshot in place.
In server settings, each participating repository shows the current snapshot
size and age and the latest transfer result on that server. A successful
upload can still be evicted later to make room for other jobs. Removing the last
participating grant removes its shared snapshots.

#### Docker service containers

Turn on **Enable Docker service containers** on a dedicated Linux Docker server
for a trusted private repository. The host needs user namespaces, access
to `/dev/net/tun` and the pinned rootless Docker image from `mirror.gcr.io`.
Kubeify checks that a nested container can respond on a mapped port before
routing `kubeify-services` jobs to the server. Each job gets a disposable
rootless daemon and a private Unix socket. All steps can control this
daemon. The host Docker socket stays inaccessible.

Use GitHub's `services:` syntax with published ports. For example, add
this job under `jobs:` to test Redis from the worker.

```yaml
integration:
  runs-on: kubeify-services
  services:
    redis:
      image: redis:8-alpine
      ports:
        - 6379:6379
      options: >-
        --health-cmd "redis-cli ping"
        --health-interval 5s
        --health-timeout 3s
        --health-retries 10
  steps:
    - name: Verify Redis
      shell: bash
      run: |
        exec 3<>/dev/tcp/127.0.0.1/6379
        printf 'PING\r\n' >&3
        grep -q '^+PONG' <&3
```

Use high ports on `127.0.0.1`. Each job has its own network namespace,
so separate jobs can use the same port. The runner gets 1 CPU and 2 GiB
RAM. The daemon and all services share another 1 CPU and 2 GiB. The
daemon cannot bind-mount paths from the worker container. Its images,
layers and service data are discarded after each job.

#### CI analytics

Open **Settings → Integrations → GitHub → CI analytics**. Choose 7 or 30
UTC calendar days to compare job outcomes, queue time, run duration and
server usage. The page lists the ten busiest repositories and 25 most
recent jobs with links back to GitHub. Success rate counts successes and
failures. Durations use jobs with the corresponding timestamps. The
dashboard uses signed workflow events received since tracking began.
If two GitHub Apps report the same job during a handoff, the dashboard
counts it once. Repositories on different GitHub hosts stay separate.
A missed completion may leave a stale status until redelivery or expiry.
Kubeify keeps 30 days of job metadata. Logs stay on GitHub.

#### Docker builds and layer caching

On a dedicated Linux Docker server, select a trusted **private** repository
and turn on **Enable Docker builds and layer caching**. This setting is
independent of the local package cache. The host must allow unprivileged
user namespaces and be able to pull the pinned rootless BuildKit image
from `mirror.gcr.io`. See the [isolation settings](security.md#github-app-integration-phase-4)
before enabling it. Public repositories cannot use this pool. On each agent
connection, Kubeify verifies that a networkless rootless builder can start
before registering Docker workers. A failed probe appears in server settings
and retries after five minutes, doubling up to 80 minutes. Regular jobs
can run during the check and between retries. Any step in a Docker job can operate its
builder. Only allow trusted workflows.

Use `kubeify-docker` as the only label. Kubeify configures a Buildx remote
builder named `kubeify` before the runner takes the job. Use it directly
and skip any step that creates a second builder. For a repository with
a Dockerfile at its root, try this job twice and look for `CACHED` in
the second build's output.

```yaml
jobs:
  image:
    runs-on: kubeify-docker
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - run: docker buildx build --progress=plain --output type=oci,dest=/tmp/image.tar .
```

For registry publication, authenticate in the job and replace the output
option with `--tag <registry>/<image>:<tag> --push`. To share layers across
servers, supply a [registry cache](https://docs.docker.com/build/cache/backends/registry/)
with `--cache-from type=registry,ref=<cache-image>` and
`--cache-to type=registry,ref=<cache-image>,mode=max`. Grant cache write
access only to trusted workflows. The builder supports Dockerfile
`RUN --mount=type=cache` directories locally. There is no Docker Engine in
the job, so `--load`, `docker run`, Compose and service containers are
unavailable.

Each job starts a new rootless BuildKit container. The runner and builder
each get 1 CPU, 2 GiB RAM and 512 processes. Kubeify removes both containers
and their private socket volume after the job. Layers and cache mounts
persist in a separate volume per installation, repository, server and
slot. All branches using the slot can reuse that data. Keep secrets out
of layers and use BuildKit secret mounts for credentials.

BuildKit garbage collection targets 10 GB per active layer store and
4,096 MB of free disk. These are soft targets. The same cleanup rules as
for package caches apply to inactive layer stores.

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

## Build cache and build insights

Kubeify keeps a BuildKit cache per resource, branch and architecture, and
records every build's steps ([n87](decisions.md#n87)).

**Where the cache lives.** By default (`auto`) it is **shared through the
registry** when your org pushes to Kubeify's managed registry: every build
server reads it, so a build that lands on another build server, or on a
fresh one, starts warm. With an external registry it stays **on the build
server** that built (Kubeify then prefers that server for the next build)
unless you opt in. A new branch starts from the default branch's cache
(the GitHub repository's default branch, else `main`, then `master`).
Pull requests from forks never read or write the shared cache.

Dashboard: open the resource, **Settings → Build cache**. Pick a
**Location** (Automatic, Shared in the registry, On the build server) and
**Save**; the table lists each branch's cache (where it is, its size, hit
rate, last use), with **Clear** per branch and **Clear all build caches**.
The size cap is **Settings → Build → Cache (MB)** (0 turns the cache off);
the least recently used branches go first.

API (a token with `resource:update` on the resource):

```sh
# Share the cache in the registry (also on an external registry).
spec=$(curl -fsS -H "Authorization: Bearer $KUBEIFY_TOKEN" \
  https://kubeify.example.com/api/v1/resources/$RESOURCE | jq '.spec | .build.cache_backend = "registry"')
curl -fsS -X PATCH -H "Authorization: Bearer $KUBEIFY_TOKEN" -H 'Content-Type: application/json' \
  https://kubeify.example.com/api/v1/resources/$RESOURCE -d "{\"spec\": $spec}"

# What is cached (resource:read is enough).
curl -fsS -H "Authorization: Bearer $KUBEIFY_TOKEN" \
  https://kubeify.example.com/api/v1/resources/$RESOURCE/build-cache | jq '.items[] | {branch, backend, size_bytes, hit_rate}'

# Clear one branch, or everything.
curl -fsS -X POST -H "Authorization: Bearer $KUBEIFY_TOKEN" \
  "https://kubeify.example.com/api/v1/resources/$RESOURCE/build-cache/clear?branch=feature/login"
curl -fsS -X POST -H "Authorization: Bearer $KUBEIFY_TOKEN" \
  https://kubeify.example.com/api/v1/resources/$RESOURCE/build-cache/clear
```

A cleared shared cache is never used again at once; its registry tags go
at the next registry garbage collection (**Settings → Instance → Registry**,
or `POST /api/v1/instance/registry/gc`). If the registry refuses or loses
the cache, the build still succeeds: its log says `[cache] warning: …`. On
an external registry Kubeify neither measures nor deletes cache tags
(`buildcache-…` next to your images): use the registry's own retention.
Builds need agents of this release for the shared cache; older agents keep
building with their local cache (the deploy log says so).

**Build insights.** Each deployment that built has a **Build** section
(Resource → Deployments → a deploy): build time, steps cached, cache hit
rate, time saved, and every BuildKit step with its duration — cached steps
are marked and show the time they took when they last ran. The **Builds**
page in the sidebar (shortcut `G` then `U`) shows the org's builds over 7 or
30 days — count, success rate, p50/p95 duration, cache hit rate, time
saved — and the history, filtered by outcome, resource or branch.

```sh
# One deployment's steps.
curl -fsS -H "Authorization: Bearer $KUBEIFY_TOKEN" \
  https://kubeify.example.com/api/v1/deployments/$DEPLOYMENT/build-insights \
  | jq '{cached_steps, total_steps, time_saved_ms, steps: [.steps[] | select(.cached) | .name]}'

# The org's analytics and its failed builds of the last 7 days.
curl -fsS -H "Authorization: Bearer $KUBEIFY_TOKEN" \
  "https://kubeify.example.com/api/v1/orgs/$ORG/builds/analytics?days=30" | jq .summary
curl -fsS -H "Authorization: Bearer $KUBEIFY_TOKEN" \
  "https://kubeify.example.com/api/v1/orgs/$ORG/builds?state=failed&days=7" | jq '.items[] | {resource_name, git_ref, error_code}'
```

Builds that fail report no steps (their log has the details). Analytics
and history only include resources you may read.

A build split by platform ([Multi-arch builds and build
capacity](#multi-arch-builds-and-build-capacity)) caches each platform
separately (each cache row names its architecture) and shows one Build section
with every platform's steps. Builds from `kubeify build` use a cache of
their own per uploader (branch `kubeify build (<you>)`), starting from the
resource's branch cache, so local changes never end up in the cache your
Git builds use.

## Building from your machine or CI (kubeify build)

`kubeify build` builds a local directory on your Kubeify build servers,
the way `docker build` does locally (and `depot build .` does on Depot's
builders): it packs the directory, uploads it, builds it on the resource's
build server with BuildKit (the same placement, cache and settings as the
resource's own builds), streams the build log and prints the image digest.
With `--deploy` the image rolls out as a new release of the resource,
rolled back like any other. Nothing is installed on your machine but the
`kubeify` binary; no Docker is needed locally. Design:
[n88](decisions.md#n88).

The resource must build from a Dockerfile or Git source (an image resource
has nothing to build; compose stacks build from their repository). Build
arguments and secret build variables of the resource apply, as do its
target stage, platforms and timeout, unless the flags below change them.

### Sign in

Create an API token in the dashboard (**Account → API tokens**) with
`deploy:create` and `project:read` (a token not limited to one resource
sees resources only with `project:read`), plus `resource:read` and
`log:read` to follow the build and `org:read` to find resources by name.
A token limited to one resource (the resource's **Build from CLI**, below)
needs no `project:read`. Then:

```sh
kubeify login https://kubeify.example.com     # asks for the token (hidden)
kubeify whoami
kubeify logout                                # forgets it locally
```

`kubeify login` checks the token and stores the URL and token in
`~/.config/kubeify/config.json` (`$XDG_CONFIG_HOME/kubeify/config.json`,
or `$KUBEIFY_CONFIG`), readable only by you; a config file others can read
is refused. Pipe the token with `--token-stdin` in scripts. If your install
uses a private CA (no public certificate on the panel), pass
`--ca-file ca.pem` (stored with the login) or set `KUBEIFY_CA_FILE`; TLS is
always verified. `KUBEIFY_URL` and `KUBEIFY_TOKEN` override the stored
login, so CI needs no config file. Logging out does not revoke the token:
revoke it in the dashboard.

### Build, and deploy

```sh
kubeify build . --resource shop/production/web             # build only
kubeify build . -r shop/production/web --deploy            # build and deploy
kubeify build app -f app/docker/Dockerfile --target prod \
  --build-arg NODE_ENV=production \
  --secret id=NPM_TOKEN,env=NPM_TOKEN \
  --platform linux/amd64,linux/arm64 -r 0190c0de-…
```

| Flag | Meaning |
|---|---|
| `PATH` | The build context directory (default `.`). `.dockerignore` in it is honoured (Docker's rules); the Dockerfile and `.dockerignore` are always sent. |
| `-r`, `--resource` | The resource: its ID, or `name`, `environment/name`, `project/environment/name` (or `KUBEIFY_RESOURCE`). Resource-scoped tokens need the ID. |
| `--deploy` | Deploy the built image as a new release (freeze windows, policies and quotas apply). Without it the build is a build-only deployment: nothing rolls out. |
| `-f`, `--file` | The Dockerfile, relative to the current directory and inside `PATH` (default `PATH/Dockerfile`). |
| `--target` | Target stage. |
| `--build-arg NAME=VALUE` | Build argument (repeatable); `NAME` alone takes the variable's value. |
| `--secret id=ID,src=FILE` / `id=ID,env=VAR` | A BuildKit secret for this build (`RUN --mount=type=secret,id=ID`); `id=ID` alone reads the variable `ID`. Sent encrypted, masked in logs, not kept with the release. |
| `--platform` | Platforms instead of the resource's (repeatable or comma-separated). |
| `--no-cache` | No cached layers; base images are resolved again. |
| `--json` | Print the result as JSON on stdout (`deployment_id`, `state`, `image`, `digest`, `deployed`, `error_code`, …). The build log goes to stderr. |
| `-q`, `--quiet` | Do not stream the build log. |
| `--override-freeze --reason TEXT` | With `--deploy`, deploy during a freeze window (needs `deploy:override_freeze`). |
| `--url`, `--ca-file` | Another control plane or CA than the stored login's. |

Ctrl-C cancels the build. The build appears in the resource's deployments
in the dashboard (trigger `build`, or `deploy` with `--deploy`), with a
log line naming who uploaded the context, and on the **Builds** page.
Each upload builds on a BuildKit daemon of its own, removed when the
build ends, so it never shares layers or cache mounts with your Git
builds, pull requests from forks, other uploads or your own earlier
uploads; its speed comes from the shared build cache it imports (read
only). Build servers need a current agent for uploads.

With several platforms (`--platform linux/amd64,linux/arm64`, or the
resource's own) each builds natively on a build server of its architecture
and waits in line when they are busy, as described in [Multi-arch builds and
build capacity](#multi-arch-builds-and-build-capacity); the upload stays
available while it waits. Uploads get their own build cache per user,
warmed from the resource's branch cache ([Build cache and build
insights](#build-cache-and-build-insights)); `--no-cache` skips it.

Exit codes, for scripts: `0` success, `1` the build or deploy failed (or
was cancelled), `2` invalid flags or files, `3` not signed in, the token
was refused or lacks a permission, `4` the control plane could not be
reached, `5` the control plane refused the request (e.g. `413` context too
large, `409` resource cannot build from an upload), `130` interrupted.

### CI (GitHub Actions)

Create a token that can only build and deploy the one resource: the
resource's **Settings → Build → Build from CLI** (permissions
`deploy:create`, `resource:read`, `log:read`, scoped to that resource; it
also shows the commands and this workflow step). Store it as the
repository secret `KUBEIFY_TOKEN`:

```yaml
name: deploy
on:
  push:
    branches: [main]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install the Kubeify CLI
        run: |
          curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/kubeify-x86_64-unknown-linux-musl -o kubeify
          chmod +x kubeify
      - name: Build and deploy
        env:
          KUBEIFY_URL: https://kubeify.example.com
          KUBEIFY_TOKEN: ${{ secrets.KUBEIFY_TOKEN }}
          KUBEIFY_RESOURCE: 0190c0de-0000-7000-8000-000000000000
        run: ./kubeify build . --deploy --json > result.json
```

Use the same step without `--deploy` on pull requests to check that the
image builds. A deploy waits for the resource's other deployments: one
deployment of a resource runs at a time.

### Troubleshooting

- **`413 context_too_large`**: the packed context is over
  `deploy.build_context_max_mb` (default 512 MiB compressed; an instance
  admin can raise it). Add build outputs, `node_modules`, `.git` and data
  to `.dockerignore`; the CLI prints the context size before uploading.
- **`422 context_link_invalid` / the CLI refuses a link**: a symbolic link
  points outside the directory; make it relative and inside, or ignore it.
- **`409 source_not_buildable`**: the resource runs a prebuilt image (or a
  compose stack); change its source to a Dockerfile or Git repository.
- **`agent_outdated`**: update the build server's agent (Servers → the
  server → Update agent).
- **`403 source_not_allowed`**: the environment only deploys from allowed
  repositories; build from the repository instead.
- **`409 approval_required`**: protected environments need approval,
  which CLI deploys cannot wait for; build without `--deploy` or deploy
  from the repository.
- **`context_unavailable`**: the upload expired (`deploy.build_context_ttl`,
  1 h) or was already used; run `kubeify build` again.
- **`429 context_uploads_busy`** / **`413 context_quota_exceeded`**: the
  organization already has `deploy.build_context_max_uploads` (4) uploads
  running, or `deploy.build_context_org_max_mb` (2 GiB) of contexts
  stored (unused uploads expire after the TTL; a build's goes when it
  ends). **`400 context_incomplete`** also means the upload sent nothing
  for 60 s or ran over 30 min (`deploy.build_context_idle_timeout`,
  `deploy.build_context_upload_timeout`).
- **`warning: the resource's secret build variables … are not passed`**:
  your token lacks `env:read_secret`, so the resource's secret build
  variables are not given to a Dockerfile you uploaded; pass what the
  build needs with `--secret`, or use a token that may read secrets.
- **`--secret` file inside the directory**: it is left out of the upload
  (the CLI says so); the build sees it only as the secret. Each `--secret`
  names its source once (`src=` or `source=`, not both).
- **`403 upload_deploy_needs_secret_read`**: the resource has secret
  runtime variables or secret files, and `--deploy` would run your
  uploaded code with them; that needs `env:read_secret`. Build without
  `--deploy`, deploy from the repository, or use a token that may read
  secrets.
- **`409 upload_needs_upgrade`**: a control-plane instance of an earlier
  release is still running (mid-upgrade); retry once every instance runs
  this release.
- **`413 context_paths_too_large`**: the context's paths take more than
  64 MiB to check (very many, very long paths); ignore what the build does
  not need in `.dockerignore`.
- **Certificate errors**: use `--ca-file` with your install's CA, or fix
  the panel's certificate; TLS verification cannot be turned off.
- `--load` (download the image into the local Docker) and pushing to
  other registries are not available yet.

## Kubernetes mode

`--mode=k8s` keeps the control plane in Docker (D9); Kubernetes runs your
workloads. The preflight reports `no k3s yet` (fine: Kubeify installs it
later), a k3s Kubeify installed, or a k3s it did **not** install (a warning:
Kubeify does not adopt it). `--kubeconfig` is checked for reachability.

**Create a cluster** (Servers → Clusters → Create cluster, or `POST
/api/v1/clusters`): choose online servers of the pool and their roles —
one control-plane node, or three or more for a highly available control
plane (embedded etcd; two are refused) — plus workers. Each server must
have its mesh up: the API server, kubelet, etcd and pod network bind to the
mesh address. Kubeify downloads the pinned k3s binary on each server
(GitHub releases; for air-gapped installs set `clusters.k3s_download_url`
to a mirror with the same layout, `https://` or `file://` on the servers;
the checksum must still match), installs Traefik as the ingress
controller, and ServiceLB (node addresses; control-plane hosts never
answer, their 443 is the installer's) or MetalLB with an address pool.
Optional Longhorn needs `open-iscsi` on the nodes. Registry mirrors
(`{"docker.io": ["https://mirror.gcr.io"]}`) are written to every node.

**Import a cluster** (Servers → Clusters → Import cluster, or `POST
/api/v1/clusters/import`): paste a kubeconfig with inline credentials (a
service account token or a client certificate). Its API server must be
reachable from the control plane over the mesh or a private network;
loopback and metadata addresses are refused (allowlist a host with
`deploy.allowed_internal_hosts` if you really mean it). The credentials
need at least `nodes:list`; cluster-admin is recommended so the reconciler
can deploy. Kubeify then installs its Traefik (optional; it serves only
routes of the `kubeify` ingress class, so a Traefik the cluster already
runs keeps its own routes) and shows the nodes read-only. Imported
clusters cannot pull images from Kubeify's managed registry (it is
reachable only on the mesh): set an external registry for the org
(Settings → Registry) before deploying built images there, and use
uploaded or DNS-01 certificates for their domains. A k3s's `/etc/rancher/k3s/k3s.yaml` points at
`127.0.0.1`: replace the address with one the control plane reaches (the
node's mesh address) and make sure it is in the API certificate
(`--tls-san`).

**Built images and certificates on provisioned clusters**: each cluster's
nodes hold a registry credential (in `/etc/rancher/k3s/registries.yaml`,
0600) for pulling images Kubeify built; it is rotated every 30 days
(`clusters.registry_credential_rotation`; k3s restarts on each node in
turn, running pods are kept). Domains routed in the cluster get
certificates automatically through the cluster's Traefik (HTTP-01), as on
servers.

**Environments**: an environment deploys to Docker (default) or to one
cluster (Environment settings → Runtime, `PUT
/environments/{id}/runtime`), in a namespace Kubeify creates. The target
can change only while the environment has no resources.

**Nodes and upgrades**: cordon, drain (PodDisruptionBudgets hold), add and
remove nodes from the cluster page; upgrades go one node at a time,
control plane first, one minor version at a time, and roll a failing node
back. Removing the cluster uninstalls k3s from every node (its workloads and
volumes go with it); a cluster with bound environments cannot be removed.

**Tested on**: Debian 13 x86_64 (k3s v1.35.10+k3s1 → v1.36.6+k3s1 on a
control-plane host, `deploy/test/remote-clusters.sh`).

## Backing up Kubeify itself and disaster recovery

A **self-backup** is everything a new machine needs to rebuild this
control plane: a consistent `pg_dump` of the control-plane database (users,
orgs, projects, resources, the internal CA, certificates, every encrypted
secret and the wrapped data keys), the secrets master key and the host's
install settings. What is in it and how it is encrypted:
`docs/security.md` ("Kubeify self-backups and the recovery key").

### 1. Create the recovery key (once)

On the control-plane host:

```sh
sudo kubeify backup recovery-key export             # prints the key ONCE
sudo kubeify backup recovery-key export --out /root/kubeify-recovery.key   # or writes it (0600)
```

The private key (`KUBEIFY-RECOVERY-2-…`) is generated on this host and
**never stored by Kubeify**: only its public half is registered (shown in
Backups → Kubeify itself as `rk-…`). Store it **offline and away from the
backups** — a password manager entry, a printed copy in a safe, ideally
both. Whoever holds the key *and* a backup can read every secret Kubeify
stores; without the key a self-backup cannot be restored. Self-backups
refuse to run until a recovery key is set.

The exported text also carries the **manifest verify key**: every
self-backup is signed by a key the control plane keeps, and `kubeify
restore` checks that signature with the verify key from *your* key text, so
someone who can write to the destination and knows the public half cannot
plant a backup that restores. A key set from the dashboard ("Use a key
generated elsewhere") gets its verify key there (`kubeify-sv1-…`): put that
line into the key file under the private key. Keys exported by earlier
pre-releases (`KUBEIFY-RECOVERY-1-…` alone) cannot authenticate backups:
export a new key with `--rotate` and take a new backup.

`--rotate` replaces the key; backups taken before keep needing the old one
(their `recovery_key_id` says which), so keep it until they have expired.

### 2. Destinations and schedule

Self-backups use instance-scoped backup destinations (S3-compatible, SFTP,
a directory on a server's disk; Backups → Kubeify itself → Destinations,
`/api/v1/instance/backup-destinations`). For disaster recovery choose at
least one that **survives the machine**: S3/R2/B2/MinIO elsewhere, SFTP to
another host, or a local directory on a disk you can move. A mesh
destination (another server's agent) works for backups but cannot be read
by `kubeify restore` directly (copy its directory first).

Then in Backups → Kubeify itself (or `PATCH
/api/v1/instance/self-backup`): pick the destinations, the cron schedule
(default `0 3 * * *` UTC, off until enabled) and retention (keep the last
N, plus daily/weekly/monthly).

```sh
sudo kubeify backup create      # take one now and wait (exit 1 if it failed)
sudo kubeify backup list
```

Each backup is a directory `self/<backup id>/` on every destination:
`manifest.json` (plaintext labels: Kubeify version, schema version,
installation ID, recovery key ID; the rest is MAC'd) and `postgres.kbk`
(compressed, encrypted). Failed and missed runs are recorded and audited
(`self_backup.failed`, `self_backup.missed`) for notifications.

### 3. Restore on a new machine

On a fresh Linux server (same requirements as an install; the preflight
runs):

```sh
curl -fsSL https://get.kubeify.dev | sudo KUBEIFY_S3_ACCESS_KEY_ID=… KUBEIFY_S3_SECRET_ACCESS_KEY=… \
  sh -s -- restore --from s3://my-bucket/kubeify \
    --s3-endpoint https://minio.example:9000 --s3-path-style \
    --recovery-key-file /root/kubeify-recovery.key
```

(`install.sh` installs the verified `kubeify` CLI and runs `kubeify restore`
with your arguments; with the CLI already installed run `sudo kubeify
restore …` directly. Restore with the release the backup came from or a
newer one: `KUBEIFY_VERSION=<version>`.)

`--from` takes `/path` (a directory on this machine), `s3://bucket[/prefix]`
(keys in `KUBEIFY_S3_ACCESS_KEY_ID`/`KUBEIFY_S3_SECRET_ACCESS_KEY`),
`sftp://user@host[:port]/path` (`--sftp-host-key` pinned, `--sftp-key-file`
or `KUBEIFY_SFTP_PASSWORD`), or `--from-config dest.json`. Add `--list` to
only list the backups there; `--backup <id>` picks one (default: the
newest that opens with the key and verifies; newer ones that do not are
skipped and reported). The key can also come from `KUBEIFY_RECOVERY_KEY`
or a prompt (not echoed).
Destinations on private addresses need `--allow-private-endpoints`.

What it does, in order:

1. Refuses if Kubeify is already installed here, unless `--force`. Over a
   running installation whose control plane is in an update run (or whose
   replacement lease another host holds) it refuses even then, unless
   `--force --reason "…"`; a control plane that does not answer does not
   block it.
2. Lists `self/` and picks the backup (see `--backup` above).
3. Verifies the manifest signature with the verify key from your key text,
   opens the backup with the recovery key, verifies the manifest MAC and
   every object's SHA-256, then checks the (now authenticated) labels: a
   backup from a **newer** Kubeify or schema than this `kubeify` is refused
   (use that release or newer); same or older is fine (the server migrates
   it on start). Nothing on the machine changes before this — also not with
   `--force`: only after the plan is confirmed and you type the existing
   install's host name (`--confirm <host>` for scripts) are that
   installation's containers, database and secrets deleted.
4. Writes the master key from the backup and an install state with the
   backup's settings (prefix, port, mode, mesh, CIDR, panel domain,
   public URL, mirror). The dashboard host becomes this machine's IP unless
   the old host was a DNS name (`--host` overrides). A `--public-url` is
   kept as it was (passkeys are bound to its host): point its DNS here.
5. Runs the installer (signed release manifest, `--dev-trust-key`,
   `--download-url`, `--registry`, `--firewall` as for `install`; the
   version rules of `install` apply: no downgrade, Postgres major must
   match). After the images are pulled the bundled Postgres starts alone and
   the dump is loaded into an empty schema; only then do the server and
   the dashboard start (on the restored data, with the restored CA).
6. Enrolls this host's agent and lets it **take over the lost
   control-plane host**: resources that were placed there move to this
   host, the old server record is removed (its certificate revoked, its
   mesh address released) and this host takes its name. Those resources
   need a **redeploy** (their containers were on the lost machine); the
   summary lists how many.

`/etc/kubeify/restore.json` records the progress. If anything fails, fix it
and run the same command again: it resumes (the dump is loaded once);
`kubeify install` refuses to run while a restore is unfinished. Running it
again after success does nothing.

External database: pass `--database-url-file` with the (new or emptied)
database to restore into; the dump is loaded there with the release's
Postgres image.

### 4. Other servers

Joined servers keep their identity: the CA is restored, so their
certificates stay valid and they reconnect by themselves when they can reach
the new control plane at an address they know (the join address they
enrolled with, or the control endpoints it announced). If the control
plane's address changed (new IP, no DNS name), on each server:

```sh
sudo kubeify-agent repoint --server <new-host>:443   # the join port (443 unless --join-port)
sudo systemctl restart kubeify-agent
```

`repoint` keeps the server's identity and only replaces where it connects;
the new control plane then announces its mesh endpoints. Servers that were
removed after the backup was taken come back as removed records; servers
that joined after it must join again.

### What a restore does not bring back

- Containers and volumes on the lost machine (apps, one-click databases
  that ran there): redeploy apps; restore databases and volumes from their
  workload backups (Backups).
- Images built into the Kubeify-managed registry on the lost host: rebuild
  (redeploy builds them again).
- Audit entries and deployments after the backup was taken.

## Status, repair and upgrade

```sh
kubeify status          # containers, health, image digests, versions, URL, fingerprint
kubeify status --json   # machine-readable; exit code 2 when degraded
kubeify install         # on an installed server: repair (reconcile to the manifest)
```

The installer refuses to:

- downgrade
- skip past a release's `min_compatible_version`
- change Postgres' major version

## Updating Kubeify

Kubeify updates itself from signed releases. Three ways, all the same
procedure underneath:

- **Dashboard** — Settings → Updates: the running release, the release
  channel (**stable** or **beta**; beta also gets stable releases), the
  newest release offered with its notes, **Update to X.Y.Z** with the plan
  (images by digest, the expand and contract migrations, control-plane
  hosts in order, agent batches, the self-backup check), progress per step
  with the host's output, cancel before the first host is replaced,
  history, and **Roll back** while that is still possible. Optional
  **automatic updates** in a weekly window (days, local start time, length,
  time zone). Every server's agent version is listed with **Update agent**.
- **On the control-plane host** (single-host installs, recovery, scripts):

  ```sh
  sudo kubeify update --check            # the plan for the newest release on the channel
  sudo kubeify update                    # update (asks first; --yes for scripts)
  sudo kubeify update --version 1.4.2    # a specific release
  sudo kubeify update --channel beta
  sudo kubeify rollback                  # back to the previous release (see below)
  ```

- **Re-running the installer** of a newer release (`curl … | sh -s --
  --version X.Y.Z`) still works. On a single control-plane host it applies
  the contract migrations at the end (once the control plane reports
  nothing still on the old release); with more control-plane hosts it
  leaves them to the control plane or the next `kubeify update`.

With several control-plane hosts, `kubeify update` on one of them asks the
control plane first: it refuses while a dashboard update run is active,
while `kubeify update` on another host is replacing it, or when no other
healthy instance would keep serving (update from the dashboard then, which
replaces the hosts one at a time). `--force --reason "…"` overrides this
and is recorded in the audit log.

Agents are restarted by systemd after an agent update (and for a
rollback). On a host without systemd, run `kubeify-agent` under a
supervisor that restarts it when it exits.

What an update does, on each control-plane host in turn:

1. verifies the release's signed manifest with the key compiled into
   Kubeify (and refuses downgrades, releases that require an intermediate
   one — `min_compatible_version` —, and a Postgres major change);
2. downloads that release's `kubeify` binary (SHA-256 from the signed
   manifest), pulls its images **by digest**, and applies its **expand**
   migrations in a one-off container while the current release keeps
   serving;
3. replaces the containers with the new release, each waiting for its
   readiness check, and checks the dashboard through Traefik and this
   host's agent;
4. if anything fails, it **rolls back on its own**: the previous release's
   installer brings the previous containers back (the expand migrations
   are backward compatible, so the previous release works with the
   database);
5. once every control-plane host and instance runs the new release, the
   **contract** migrations run — from then on a rollback is refused;
6. the other servers' agents are updated in batches (one canary first —
   a failed canary always stops the rollout; the batch size, pause and
   failure limit are in Settings → Updates). An agent downloads its new
   binary from the release source, checks the signature and SHA-256,
   refuses a release older than itself, swaps it atomically and restarts;
   if the new binary does not reach the control plane within five minutes
   the previous one comes back — by the new binary's own watchdog, or, if
   the new binary crashes before it gets that far, by a transient systemd
   timer the old binary armed before the swap
   (`kubeify-agent-update-guard-*`).

**Railpack builds across versions.** Railpack builds (`builder: auto` or
`railpack`) and source detection need agents that announce Railpack
support: update the build servers' agents with the control plane (a build
on an older agent fails with "update that agent", detection skips it).
While a rolling update of several control-plane hosts is still running,
don't create or edit resources with a `builder` or let them build with a
default port: the previous release cannot read those settings until every
instance runs the new one.

**Build servers after the update that adds server purposes.** Builds now
run on the app's own server unless a dedicated build server is online
(decision n54). The update's migration changes existing data once, in this
order, and nothing else:

1. Servers labelled `role=builder` become **dedicated build servers**
   (purpose *builds*, Servers → the server → Settings) and lose that label,
   but only when they host nothing (no live resource placed there, not a
   cluster node), are not the control-plane host, and every organization
   that could use them keeps another server to run apps (a shared one, or
   one dedicated to that organization). A labelled server that fails any of these
   stays an app server and keeps the label, which no longer means anything:
   move its apps elsewhere and change its purpose by hand if you want it to
   only build. An install whose only server is labelled `role=builder`
   keeps it as its app server. Unused join tokens asking for
   `role=builder` enroll build servers.
2. Environments set to build only on build servers (the old default of
   `builds_on_app_servers`) are switched to **build on the app's server**,
   because before the update such an environment could only fail a build
   when no builder was free. The exception: in organizations that still
   have a dedicated build server after step 1 (in the shared pool or
   dedicated to that organization), environments keep **Require a build
   server** (Environment → Settings → Builds), so their builds stay off
   app servers. Every other environment setting is kept as it was.

Afterwards a server becomes a build server only through its Settings, which
refuses while apps run on it and when it is the last server that runs apps
for some organization (`last_app_server`, naming them; a server or cluster
dedicated to one organization counts only for it; an install with a shared
Kubernetes cluster can make every Docker server a build server, its apps
run on the cluster).

**Route from any server after the update (ports 8450/8451).** Each
server's edge now publishes 8450 and 8451 on its mesh address (n60), and
new workloads can no longer publish those host ports. A workload that
already publishes one of them keeps running: that server's edge then
serves its own domains only, without the mesh entrypoints (it neither
forwards other servers' domains nor receives forwarded ones), and the
server's routing status shows a warning naming the port and the container
holding it. Move that workload to another host port; the next routing
change (or the 3-minute re-sync) brings the mesh entrypoints up.

**Public databases after the update to 1.2 (TLS).** Public one-click
databases now serve TLS with a certificate from Kubeify's CA (or the
linked domain's Let's Encrypt certificate). A database made public under
1.1 keeps running as it is after the update; its **next deploy** switches
it to TLS on the same host port (audited as `database.tls_enable`; a
deploy refused by a freeze window, quota or approval leaves it unswitched
until one goes through):

- **Redis and Valkey become TLS-only on their public port.** Plain
  `redis://` clients connecting from outside stop working: use
  `rediss://` and verify against the Kubeify CA (Database page →
  *Download CA*, or `connection.tls.ca_certificate`), or link a domain so
  the server presents a publicly trusted certificate. The new
  `DATABASE_PUBLIC_URL` is already in that form. Resources inside the
  environment keep connecting without TLS on the unpublished port.
- **PostgreSQL, MySQL, MariaDB and MongoDB start offering TLS** on the
  same port and still accept unencrypted connections, so existing clients
  keep working; switch them to the new `DATABASE_PUBLIC_URL`
  (`sslmode=verify-full`, `ssl-mode=VERIFY_IDENTITY`, `tls=true`) to get
  verified encryption.

Deploy each public database when its external clients are ready (Redis
and Valkey above all), or make it private first.

**Self-backup first.** By default an update refuses to start without a
Kubeify self-backup from the last 24 hours (Settings → Updates; the
dashboard lets an administrator go ahead with a reason, which is audited;
automatic updates take a backup first; `kubeify update --skip-backup-check`
on the host).

**Rollback.** `kubeify rollback` (or **Roll back** in the dashboard)
returns to the release before the last update with that release's own
installer, as long as the newer release's contract migrations have not run.
After them, restore a self-backup (`kubeify restore`) instead. The host
learns about contract migrations the control plane ran (its agent records
them in `update.json`) and also asks the control plane; when Docker or the
server is down it refuses unless `--force` (only when you know they did not
run). Like `kubeify update`, it takes the control-plane replacement lease
first: it refuses while an update run is active or another host is being
replaced, and when the control plane cannot be asked it goes ahead only on
a known single host; `--force --reason "…"` overrides (audited when the
control plane answers). A down control plane therefore needs `--force
--reason "…"`.

**Rolling back past automatic security updates.** Automatic host updates
wait to start in the run state `queued_guarded`, which releases before
automatic security updates (1.2 and earlier) do not know: they never start
such a run, cannot cancel it, and its row keeps them from queueing any
other update or reboot on that server (decision n70). Before `kubeify
rollback` (or a rolling downgrade of several control-plane hosts) to such
a release:

1. turn automatic security updates off — Settings → Security updates, and
   any server or cluster that turns them on for itself
   (`PUT /host-maintenance/policy` `{"auto_security_updates": false}`,
   `PUT /servers/{id}/maintenance-policy`,
   `PUT /clusters/{id}/maintenance-policy`) — so no new run is queued;
2. cancel the automatic runs still waiting: on each server's Updates tab
   (`POST /servers/{id}/updates/runs/{run}/cancel`), or with the statement
   below, which touches only them (a person's waiting runs can stay: the
   older release runs those);
3. then roll back.

If the older release is already running, cancel them in the database
(bundled Postgres; with an external database, run the statement with
`psql` against it):

```sh
docker exec -i kubeify-postgres psql -U kubeify kubeify <<'SQL'
UPDATE host_update_runs
   SET state = 'cancelled',
       cancel_requested_at = coalesce(cancel_requested_at, now()),
       finished_at = now(),
       error_code = 'downgraded',
       error_message = 'cancelled for a rollback to a release without guarded runs'
 WHERE state = 'queued_guarded';
SQL
```

Such a run never changed the host (a run that began is `running`), so
cancelling it loses nothing: its packages are offered again by detection.
Once the newer release runs again, automatic updates can be turned back
on.

**Rolling back past `kubeify build`.** Releases before `kubeify build`
(n88) do not run its `deploy.upload` jobs: an upload queued or building
when the control plane rolls back stays queued and holds its resource's
deployment slot, and an older release counts build-only rows (stored as
`restart`) as if they ran replicas, so its replica display and quota
checks can be off for those resources. While any control-plane instance
of an earlier release is live (also mid-upgrade), new uploads are refused
with `409 upload_needs_upgrade`. Before `kubeify rollback`:

1. let running `kubeify build`s finish, or cancel them (the resource's
   deployments, Cancel; `POST /deployments/{id}/cancel`);
2. then roll back.

If the older release is already running, cancel what is left in the
database (the statement touches only uploads that never ended):

```sh
docker exec -i kubeify-postgres psql -U kubeify kubeify <<'SQL'
UPDATE deployments
   SET state = 'cancelled', finished_at = now(),
       error_code = 'downgraded',
       error_message = 'cancelled for a rollback to a release without kubeify build'
 WHERE config ? 'upload' AND state IN ('queued', 'building', 'pushing', 'deploying');
SQL
```

Their `deploy.upload` jobs stay queued under the older release (nothing
claims them); after the next upgrade they find their deployment ended and
finish.

**Rolling back past Tailscale-only domains.** Releases before them (n94)
do not know the setting and would open every such domain to the internet.
So `kubeify rollback` and **Roll back** refuse to return to one while any
domain or project is Tailscale only, and say which. Before rolling back:

1. turn off *Tailscale only* in each project's settings and for each domain
   that has it, or remove those domains. **Turning it off makes the domain
   public**: remove the domain instead if nobody else may open it;
2. then roll back.

`--force` does not skip this while the control plane answers. When it does
not answer, `kubeify rollback --force --reason "…"` warns and goes ahead.
What is private stays private then: while anything is Tailscale only, the
database refuses the web traffic settings of a release that does not know
it. That goes for all of them, so on that release no domain can be added or
changed on any server (its log says `routing refused`), and it does not keep
a published port or a public database out of a Tailscale-only project.
Update again as soon as the control plane runs.

An update that fails its checks returns to the older release by itself.
Nothing can be made Tailscale only before it is confirmed: `kubeify update`
holds the replacement lease until then, and when the running release cannot
give one (`--force` with the control plane down) the new release takes it
right before it replaces the old one (after a failed update it can last up to
three hours; the next `kubeify update` on that host is not held up by it).
The same holds while a main server or control-plane instance runs another
release (`409 tailscale_needs_upgrade`), one that is switched off included. A
main server that is gone for good can be marked as gone: see below.

**Several control-plane hosts.** Each host is updated in turn; a host's
update checks only that host's own agent. Contract migrations run once
every control-plane host and instance runs the new release; the control
plane waits up to 30 minutes for that and otherwise leaves them to the next
update.

**A main server that is gone for good** cannot be removed like another
server. Mark it as gone: *Servers → the server → Settings → Mark as gone*
(`POST /servers/{id}/declare-gone`, `instance:update`, audited with a reason;
only while it is offline). Updates, contract migrations and Tailscale-only
domains no longer wait for it, and names it may still answer are no longer
reported. It counts again as soon as its agent reports in. **Do not start
the machine again without reinstalling it.** If it comes back on a release
that does not know Tailscale-only domains, it cannot open them to the
internet (the database refuses its web traffic settings), but its dashboard
and API work and do not stop anyone from publishing a port or a database of a
Tailscale-only project; after contract migrations it may not work with the
database at all.

**Files** on the control-plane host: `/etc/kubeify/update.json` (current
and previous release, whether the contract migrations are pending),
`/etc/kubeify/releases/<version>/` (the `kubeify` binary and signed
manifest of the last few releases). A dashboard update runs `kubeify
update` as the transient systemd unit `kubeify-self-update-<run>`
(`journalctl -u 'kubeify-self-update-*'`).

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
with `--delete-workload-volumes`. Kubeify's own cache volume (the
vulnerability scanner's database, `kubeify-vulndb`) holds no application
data and goes with the containers; the images Kubeify's own containers ran
and Kubeify's pinned system images (the edge router's Traefik, the probe
and file helpers' busybox, the Trivy scanner, BuildKit, the registry —
removed by their pinned references even when their containers are gone
already, as scans and idle BuildKit daemons are) are removed after the
stack (one still used by any container, yours included, is kept);
application images are not touched. Containers,
networks and volumes without the label (yours) are never touched. On a server that only joined,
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
  | KUBEIFY_JOIN_TOKEN='kbj1_...' sh -s -- --version X.Y.Z join --server 'cp.example.com:443' --shared
```

The command answers whether other orgs' work may run on the server
(`--shared`, or `--shared=false`; see
[Servers shared between organizations](#servers-shared-between-organizations)).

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
   key and CA bundle go to `/etc/kubeify-agent/` (root-only); a shared
   server (`--shared`, or "yes" to the question) gets `allow_host_shell`
   and `allow_privileged_workloads` set to `false` in `agent.toml`;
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

## Servers shared between organizations

Servers (and clusters) are an install-wide pool: by default any org may
place resources and builds on any of them. Two things decide how much an
org's admins can do to a server's host:

**Dedication.** An instance admin can dedicate a server or cluster to one
org (server or cluster page → Dedication, or `PUT /api/v1/servers/{id}/dedication`
/ `PUT /api/v1/clusters/{id}/dedication`). A dedicated target takes only
that org's resources, builds and environments, and only there may the org
(or a project, with the org's approval) turn off the host-escape runtime
rules: privileged containers, host network, host paths and runtime
sockets. On shared targets those rules always apply and a deploy that
breaks them is refused with the rule named. Dedicating is refused while
another org uses the target. Single-org installs dedicate explicitly too,
so a second org created later never inherits host access. Dedicating the
**control-plane host** is allowed with a warning: that org's admins could
then take over the whole installation.

Dedication holds on the machines themselves:

- A cluster's dedication is its nodes' too. The servers of a k3s cluster
  dedicated to an org take only that org's Docker resources and builds as
  well; a node's dedication changes only with its cluster's. A server
  dedicated to another org cannot join the cluster, nor can a shared
  server that still runs other orgs' resources or builds. A new cluster
  whose servers are all dedicated to one org is dedicated to it. A server
  removed from a cluster keeps the cluster's dedication.
- Changing or removing a dedication is refused while the dedicated org
  runs workloads there that use host-level access (privileged, host
  network, host paths, runtime sockets), deploys them, or builds there:
  stop or move them first. An empty target changes freely.
- Once the dedicated org could use host-level access there (its policy
  turned a host-escape rule off and it deployed), the change also needs a
  confirmation: that org may have changed the host itself. **Reprovision
  the server (or the cluster's nodes) before sharing it with other orgs**,
  then confirm in the dashboard (or `acknowledge_host_access: true`); the
  confirmation is audited.
- Deleted apps count until they are purged (a restore would bring them
  back onto the same server), so a server holding another org's deleted
  apps cannot be dedicated until then. Restoring, deploying or starting an
  app on a server (or in a cluster) dedicated to another org is refused:
  move it first. An organization that still owns dedicated servers or
  clusters cannot be deleted; return them to the shared pool first.
  Apps of other orgs left on a dedicated server by an upgrade show as an
  event on the server page.

**Joining a shared server.** Servers → Add server asks whether other
orgs' apps or builds may run on the new server (on by default once the
instance has more than one org). When they may, the join command carries
`--shared` and the new agent's `agent.toml` gets both switches below set to
`false`; otherwise it carries `--shared=false`. `kubeify join` without the
flag asks the same question on the terminal; with no terminal, or with
`--yes`, the answer chosen for the join token in the dashboard applies
(tokens from older releases: not shared). The join prints which it was.

**Agent switches.** Two settings in `/etc/kubeify-agent/agent.toml` make
the agent refuse work whatever the control plane sends (defence in depth if
the control plane is misconfigured or compromised):

```toml
allow_host_shell = false           # no root shells on this host from the dashboard
allow_privileged_workloads = false # no privileged containers, host path mounts or host network
```

They default to `true` on servers joined as not shared (and on the
control-plane host), so single-org installs keep working unchanged. Set
them on every server that runs several orgs' work (joining with `--shared`
does it), then `systemctl restart kubeify-agent`; a re-join keeps them.
Refused commands fail with `refused_by_agent`.

**Also on shared servers:**

- Builds: each org gets its own BuildKit daemon and build network, but the
  kernel, CPU/memory/disk and privileged daemons are shared. Give orgs you
  do not trust their own build servers (dedicated build servers, dedicated
  to the org, and `build.server_id`).
- Docker's default `insecure-registries` list includes `127.0.0.0/8`; add
  `"insecure-registries": []` to `/etc/docker/daemon.json` so a registry
  name that resolves to loopback cannot get a plain-HTTP request to the
  host's own services.
- With Tailscale, restrict `tag:kubeify` to `tag:kubeify` in the tailnet
  ACLs ([Private mesh and firewall](#private-mesh-and-firewall)).

What remains possible on shared servers is listed in
[`security.md` § Known residual risks](security.md#known-residual-risks).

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
   `--database-url-file`. (Run both at the same release.) With the master
   key in Vault ([Master key in Vault or OpenBao](#master-key-in-vault-or-openbao))
   there is nothing to copy: pass the same `--master-key-provider
   vault-transit` flags instead; every instance unwraps the key itself.
3. Put both behind the same name (DNS round robin or a TCP load balancer on
   443 and the dashboard port) and set it as the join address
   (`agent.join_address`) so agents can fail over between instances.

The bundled Postgres is single-node and cannot be shared. Adding the second
instance stays manual; **updates** roll across the instances one host at a
time (Settings → Updates): a host is replaced only while another instance
serves, and the contract migrations wait until every instance runs the new
release.

## Tuning background jobs

Deploys, backups, certificate work, mail and notifications run as jobs on
every control-plane instance, grouped into concurrency classes with their
own slots (`docs/architecture.md`, "Job concurrency classes"): short
`control` jobs keep running while every deploy slot is busy, backup
retention runs in its own small `retention` class, and one
organization runs at most 2 deploys and 2 backups at a time across the
whole installation. The defaults suit a few dozen servers; the load test
in `docs/testing/load.md` ran 50+ apps on 6 servers with them.

Change them with the installer, which validates the values, remembers
them and passes them to `kubeify-server` (re-run it on every control-plane
host):

```sh
kubeify install --jobs-class workload=8/3 --jobs-class control=6 \
  --jobs-class-kind cron.run=maintenance
kubeify install --jobs-class default --jobs-class-kind default   # back to the built-in sizes
```

They are the server settings `jobs.classes` (`<class>=<slots>[/<per-key
cap>]`; `/0` removes the cap) and `jobs.class_kinds` (`<kind>=<class>`),
`KUBEIFY_JOBS_CLASSES` / `KUBEIFY_JOBS_CLASS_KINDS` (comma-separated) in the
server's environment; `jobs.concurrency` sizes kinds without a class
(`kubeify-server config-reference` lists them all). Self-backups record the
installer's values, so a disaster recovery restores them. Raise
`database.max_connections` along with large slot counts.

## Mirrors and air-gapped installs

- **Release files**: copy the release assets into the same layout as GitHub,
  `<base>/download/v<version>/<file>` (plus `<base>/latest/download/` if you
  want "latest", and `<base>/download/channel/stable.json` /
  `beta.json` for update checks). Then set `KUBEIFY_DOWNLOAD_URL=<base>`. `https://`, `http://`
  and `file:///path` all work for `kubeify install`: the manifest is
  signature-checked, so the transport is not the trust anchor. `install.sh`
  checks `SHA256SUMS.minisig` against the release key too, so copy it
  along; a mirror without it (or a host with neither minisign nor OpenSSL
  3) is refused unless cosign is installed. It still refuses `http://`
  unless `KUBEIFY_ALLOW_INSECURE_HTTP=1` is set.
- **Images**: mirror `ghcr.io/elitaxis/kubeify-server` (it carries the
  dashboard too), `docker.io/library/postgres` and
  `docker.io/library/traefik` with their digests intact, for example with
  `docker buildx imagetools create` or `crane copy`. Then pass
  `--registry mirror.example.com[:port][/prefix]`. The registry host is
  replaced and the path kept:
  `ghcr.io/elitaxis/kubeify-server@sha256:…` becomes
  `mirror.example.com/elitaxis/kubeify-server@sha256:…`. Docker Hub images
  map to `mirror.example.com/library/<name>`. Images are still pulled by
  digest, so a mirror cannot substitute different content.
- **Updates**: the control plane checks the mirror the install recorded
  (`--download-url`; override with `updates.download_url`, turn checks off
  with `updates.enabled=false`). A `file://` mirror on the control-plane
  host is read through that host's agent; other servers' agents download
  their binaries from the same base, so for agents on other machines use an
  `http(s)://` mirror they can reach. Without any mirror, upload a release's
  `manifest.json` and `manifest.json.minisig` in Settings → Updates
  (**Upload a release**) or pass `kubeify update --manifest-dir <dir>`: the
  signature is verified exactly as for a discovered release.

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
