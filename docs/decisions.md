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
