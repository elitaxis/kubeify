# Owner checklist

Checks that could not be done during development: they need accounts,
hardware or decisions only the project owner has. Development tests ran on
a workstation (no host changes, decision D3), in CI-style containers, and
on one disposable Debian 13 x86_64 server. Nothing was pushed, tagged or
published: every commit is local.

Tick each item when done and note the result (and any issue filed).

## Before the first release

- [ ] **Back up the release signing key.** The minisign key pair lives in
  `~/.config/kubeify-release` on the development workstation, and the
  repository secrets `MINISIGN_SECRET_KEY` / `MINISIGN_PASSWORD` hold the
  secret key. Copy that directory to offline storage (two places, for
  example an encrypted USB drive and a password manager). Do not paste its
  contents anywhere, and never commit it. Losing it means installs cannot
  verify new releases until they reinstall with `install.sh`
  ([`release.md` § Rotating the minisign key](release.md#rotating-the-minisign-key)).
- [ ] **Review and push the commits.** All phases are local commits on
  `main`. Push when you are satisfied; CI (`.github/workflows/ci.yml`) has
  never run against the real repository.
- [ ] **Repository settings** from [`release.md` § One-time setup](release.md#one-time-setup-repository-owner):
  public key committed, secrets set, GitHub Actions permissions, ghcr.io
  package visibility.
- [ ] **Run CI once by hand** (`workflow_dispatch`) so the weekly
  reproducible-build job runs, and check every job is green, including
  `installer-distros` on the arm64 runner.
- [ ] **Cut the first release** ([`release.md` § Cutting a release](release.md#cutting-a-release)):
  tag `v<version>` on a commit whose CI passed (the release's `ci-passed`
  job refuses to build otherwise; it has never run against the real
  repository, so check it waits for and finds that run), then check the GitHub Release (binaries, `SHA256SUMS`,
  manifest and `.minisig`, cosign bundles), the multi-arch images on
  ghcr.io with signatures, SBOM and provenance, and the `channel` pointers.
  Verify a download as a user would ([`release.md` § Verifying a release](release.md#verifying-a-release-users)).
- [ ] **Install domain.** `get.kubeify.dev` is a placeholder (D1). Either
  set it up to serve `install.sh` or keep using the GitHub Releases URL.

## On real hosts

Use disposable servers; the installer changes the host firewall and
installs packages.

- [ ] **Fresh install from the published release** with the one-line
  command ([`install.md` § One-line install](install.md#one-line-install)), then repair
  (re-run), upgrade to a later release and uninstall.
- [ ] **aarch64**: install and join on a real ARM64 server (CI covered the
  preflight and Docker install in containers on an arm64 runner only).
- [ ] **Rocky Linux / AlmaLinux** (9 or 10): full install, join a second
  server, host maintenance with `dnf` (updates and rollback were tested
  with simulated `dnf` output only).
- [ ] **ufw and firewalld hosts**: the host firewall with each backend
  (only nftables ran on a real host). Check that SSH stays reachable, that
  `kubeify-agent firewall confirm` works, and that the printed rule set
  matches the host.
- [ ] **Tailscale / Headscale mesh**: install with `--mesh=tailscale` and a
  real tagged auth key (tested with a fake `tailscale` binary only), join a
  second server, and set the tailnet ACLs from
  [`install.md` § Private mesh and firewall](install.md#private-mesh-and-firewall).
- [ ] **Several real servers** (the load test used five simulated servers
  in Docker-in-Docker on one host): join three or more, deploy across
  them, kill one and check notifications and recovery.

## External services

- [ ] **Connect a real GitHub App**: follow
  [`install.md` § Connecting GitHub](install.md#connecting-github) and its
  "Manual end-to-end check" (manifest flow, installation, push deploys,
  commit statuses, pull request previews with the comment, redelivery).
  The automated tests use a mock of GitHub's API.
- [ ] **Let's Encrypt production**: with a real domain pointing at a
  server, issue a certificate over HTTP-01, a wildcard over DNS-01 with
  Cloudflare or Route 53, and the panel domain; then close the bootstrap
  port for the dashboard
  ([`install.md` § TLS certificates](install.md#tls-certificates)). Tests used
  Pebble; staging first avoids production rate limits.
- [ ] **Mail**: send a test message through a real SMTP server and through
  Resend (Settings → Mail → Send test).
- [ ] **Notifications**: one real Slack, Discord and Telegram channel
  (tests used mock receivers).
- [ ] **Off-site backups**: a real S3-compatible bucket (AWS, R2 or B2) and
  a real SFTP server as destinations; run a backup, a restore test and a
  restore (tests used MinIO and an SFTP container).

## Kubernetes and high availability

- [ ] **Multi-node k3s**: provision a cluster across three servers (HA
  control plane with embedded etcd) plus a worker, deploy with two or more
  replicas, drain and remove a node, and upgrade k3s node by node. Only a
  single-node cluster ran on a real host ([n29](decisions.md#n29), point 6).
- [ ] **MetalLB and Longhorn** on that cluster.
- [ ] **Import an existing cluster** (for example a managed one) by
  kubeconfig and deploy into it.
- [ ] **HA control plane**: an external HA Postgres (for example Patroni or
  a managed service), a second control-plane instance
  ([`install.md` § A second control-plane instance](install.md#a-second-control-plane-instance)),
  a Postgres failover while deploys run, and a rolling self-update across
  both hosts. The chaos test killed instances against a single Postgres
  only.
- [ ] **Disaster recovery on a new machine** from an off-site destination
  with the recovery key ([`install.md` § Backing up Kubeify itself](install.md#backing-up-kubeify-itself-and-disaster-recovery)).

## Decisions waiting for you

- [ ] The open items in [`decisions.md` § Current deviations](decisions.md#current-deviations),
  for example moving the bootstrap certificate to the internal CA (D8).
