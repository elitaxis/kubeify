# Installing Kubeify

> Phase 0: the installer brings up the control plane on one Linux server that
> already runs Docker. The full preflight (checking and installing Docker,
> firewall, mesh, k3s, ask-before-install) arrives in Phase 1.

## One-line install

```sh
curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/install.sh | sh
```

`https://get.kubeify.dev` is the planned short URL; until it exists, use the
GitHub URL above. Run as root (`| sudo sh` from a normal account).

Pass flags to the installer after `sh -s --`:

```sh
curl -fsSL <url> | sh -s -- --yes --port 9443
curl -fsSL <url> | sh -s -- --version 0.2.0       # a specific release
curl -fsSL <url> | sh -s -- uninstall             # any other kubeify subcommand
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

1. Checks the server (Linux, root, architecture) and that Docker Engine is
   running. If Docker is missing, it explains what to do and stops.
2. Downloads this version's signed **release manifest**, then verifies its
   minisign signature with the public key built into the binary. The manifest
   pins every image by digest.
3. Prints the plan: what it will create, replace or keep. With `--dry-run` it
   stops here.
4. Asks for confirmation (skipped with `--yes`), then:
   - writes configuration, secrets and a bootstrap TLS certificate to
     `/etc/kubeify` (mode 0700, root only)
   - pulls the images **by digest**
   - starts the containers in order and waits until each one is ready
   - checks `https://localhost:<port>/api/v1/ready` and `/` through Traefik
5. Prints the dashboard URL and the TLS certificate's SHA-256 fingerprint.

Everything is logged to `/var/log/kubeify/install.log`.

If a step fails, the error names the step and nothing is deleted.
`/etc/kubeify/install.json` records the failure. Run `kubeify install` again to
continue; it repairs the partial install.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-y`, `--yes` | ask | Confirm automatically. Never deletes data. |
| `--dry-run` | | Print the plan and exit. Changes nothing and does not need root. |
| `--port PORT` | `8443` | HTTPS port for the dashboard (the bootstrap entrypoint). |
| `--bind ADDR` | `0.0.0.0` | Host address the dashboard port is published on. |
| `--host NAME` | primary IP | Host name or IP used in the dashboard URL and certificate. |
| `--san NAME` | | Extra certificate name or IP. Repeatable. |
| `--registry HOST[/PATH]` | | Pull every image through a mirror (see below). |
| `--download-url URL` | GitHub Releases | Mirror of the release files (see below). |
| `--internal-subnet CIDR` | `10.213.37.0/24` | Private IPv4 subnet (/16–/28) of the `kubeify-internal` network. The server trusts `X-Forwarded-For` only from this subnet (i.e. from Traefik). Change it only if it clashes with a network on the host; an existing network keeps its subnet. |
| `-v`, `--verbose` | | Show debug output on the terminal. |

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
| `kubeify-postgres` | `postgres:16-alpine` | `kubeify-internal` | none |
| `kubeify-server` | `ghcr.io/elitaxis/kubeify-server` | `kubeify-internal` | none |
| `kubeify-web` | `ghcr.io/elitaxis/kubeify-web` | `kubeify-internal` | none |
| `kubeify-traefik` | `traefik:v3` | `kubeify-edge` + `kubeify-internal` | `--port` (default 8443/tcp) |

- `kubeify-internal` is a Docker `internal` network with no route to the
  internet. The API and Postgres are reachable only from Kubeify's own
  containers (decisions D7 and D8).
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
  - `/etc/kubeify/secrets/`: the generated database password, readable only by
    the consuming container's user
  - `/etc/kubeify/traefik/`: Traefik configuration and the bootstrap certificate
  - `/usr/local/bin/kubeify`
  - `/var/log/kubeify/install.log`

### Ports

| Port | Who | Notes |
|---|---|---|
| `8443/tcp` (or `--port`) | Traefik, public | Bootstrap dashboard over HTTPS. Allow it in your cloud firewall or security group. |

Later phases add 80/443 for apps and the panel domain, and the WireGuard port.

### The bootstrap certificate

Phase 0 uses a self-signed ECDSA certificate for the dashboard host/IP,
`localhost` and `127.0.0.1`, valid for one year. Repairs reuse it and renew it
within 30 days of expiry. Your browser warns once. Before you accept the
warning, compare the SHA-256 fingerprint in the browser with the one the
installer printed (also shown by `kubeify status`). Phase 2 replaces this with a
certificate from the internal Kubeify CA. Once you set a panel domain, Traefik
serves it on 443 with Let's Encrypt.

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
kubeify uninstall                 # asks, then asks again separately about data
kubeify uninstall --yes           # removes containers and networks, keeps data
kubeify uninstall --yes --purge   # also deletes volumes and /etc/kubeify (irreversible)
```

Uninstall never touches Docker itself or containers it did not create. With
data kept, a later `kubeify install` picks up the same database.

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
| `Docker Engine is not available` | Install Docker Engine and start it (`systemctl start docker`), then run again. |
| `port 8443 … is already in use` | Free the port or pass `--port`. |
| `signature is INVALID` | The manifest does not match the release key: wrong mirror contents or tampering. Do not proceed; re-download from GitHub. |
| `development build` errors | You are running a locally built `kubeify`. Use the official installer. |
| `container kubeify-… is not healthy` | The error includes the container's last log lines. `docker logs kubeify-server` shows more. Fix the cause and run `kubeify install` to resume. |
| `database volume … exists but its password file … is missing` | `/etc/kubeify` was removed while the data was kept. Restore it from a backup, or delete the old data with `kubeify uninstall --purge`. |
| Dashboard does not load from your browser | Check your cloud firewall or security group for `--port`. `kubeify status` should show every component as running. |
| Anything else | Read `/var/log/kubeify/install.log`. |

## Local development

For development, use the Compose stack in `deploy/dev/` (see
[deploy/dev/README.md](../deploy/dev/README.md)), not the installer.
