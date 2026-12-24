# Releasing Kubeify

Releases are built, signed and published by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) when a `v*`
tag is pushed. Nothing is signed or published from a developer machine.

## What a release contains

| Artifact | Where | Signed with |
|---|---|---|
| `kubeify`, `kubeify-server`, `kubeify-agent` for `x86_64`/`aarch64` (static musl) | GitHub Release, named `<bin>-<target>` | cosign keyless (`<file>.sigstore.json`) and SLSA provenance |
| `install.sh` | GitHub Release | cosign keyless and SLSA provenance |
| `manifest.json`: version, channel, date, binary URLs + SHA-256, images by digest, `min_compatible_version`, every database migration with its expand/contract phase, release notes URL | GitHub Release | **minisign** (`manifest.json.minisig`, decision D6), cosign keyless |
| `stable.json` / `beta.json`: the channel pointer (newest version on the channel) | the fixed `channel` pre-release (replaced on each channel-head release) | not signed (see "Releases that self-update cleanly") |
| `SHA256SUMS` (every file above) | GitHub Release | **minisign** (`SHA256SUMS.minisig`, trusted comment `kubeify-release-sums version=<v>`; `install.sh` checks it with the key written into the script), cosign keyless (`SHA256SUMS.sigstore.json`) |
| `sbom-server.spdx.json` | GitHub Release | (also attached to the image) |
| `ghcr.io/elitaxis/kubeify-server` (`linux/amd64` + `linux/arm64`; API and dashboard) | ghcr.io: immutable `X.Y.Z` tag, moving `stable` or `beta` tag | cosign keyless signature, SPDX SBOM attestation (syft), SLSA provenance (GitHub attestations, also pushed to the registry) |

Channels: `vX.Y.Z` is **stable** and becomes the GitHub "latest" release.
`vX.Y.Z-alpha.N`, `-beta.N` and `-rc.N` are **beta** and are marked as
pre-releases. The moving `stable`/`beta` image tags move only after the GitHub
Release has been created, and only when the release is newer than every
existing release on its channel (`cargo xtask channel-head`): a backport such
as 1.2.5 after 1.3.0 is published normally but moves neither "latest" nor
`stable`. Kubeify itself always deploys by digest, never by those tags.

No release job restores a cache (Rust build cache or Docker layer cache).
Caches can be written by other workflows, and these jobs build what gets
signed and published or hold the minisign key / an OIDC token, so every
release build starts from a clean runner.

## Pipeline

0. **ci-passed**: nothing is built or published until the CI workflow
   ([`ci.yml`](../.github/workflows/ci.yml)) has passed for the tagged commit.
   The job asks the GitHub API (`GITHUB_TOKEN`, `actions: read`) for CI runs
   of that exact SHA and needs one that completed with `success`: a push to
   `main`, a manual dispatch on the tag, or the weekly schedule. Pull request
   runs do not count (they test a merge commit). A run still in progress is
   waited for (up to 140 minutes). A tag on a commit CI never ran on fails
   here: run CI on the tag (*Actions → CI → Run workflow*, pick the tag),
   wait for it to pass, then re-run the release. `binaries` (and so every
   later job) needs `ci-passed`.
1. **prepare**
   - `cargo xtask release-check` checks that the tag is semver and equals
     `[workspace.package].version`.
   - Checks that `deploy/release/minisign.pub` is committed.
   - Fails if `MINISIGN_SECRET_KEY` is missing or does not match that public
     key (`cargo xtask check-signing-key`).
2. **binaries** (x86_64, aarch64; next to `prepare`, whose checks `images`
   and everything after it still wait for): `cargo xtask dist` builds the release
   binaries with `cargo-zigbuild` (pinned zig) and these reproducibility
   settings:
   - `--locked` and the pinned toolchain
   - `--remap-path-prefix`
   - `SOURCE_DATE_EPOCH` = commit time
   - fat LTO, one codegen unit, stripped
   - `panic = "unwind"` (required: `kubeify-server` isolates panicking HTTP
     and job handlers; it refuses to compile with `panic = "abort"`)
   - `KUBEIFY_RELEASE_PUBKEY` from `deploy/release/minisign.pub` and
     `KUBEIFY_REQUIRE_RELEASE_KEY=1`, so the build **fails** if the key is
     missing
3. **images**: each image is built on a native runner for its architecture.
   - `kubeify-server` copies the exact release binary into
     `distroless/static:nonroot`, with the dashboard: the web app's static
     export (`web/out`, precompressed) in `/usr/share/kubeify/web`. Its
     Next.js build ID is the commit SHA (`KUBEIFY_BUILD_ID` build arg, read
     by `web/next.config.ts`), not a random per-build value, so a commit
     always yields the same output. There is no separate web image since
     1.1; the manifest's `web` entry repeats the server image, because 1.1
     refuses a manifest without one (`cargo xtask release-manifest`
     defaults `--web-image` to `--server-image`).
   - Each image is pushed by digest, with `rewrite-timestamp` for
     reproducible layers.
4. **publish-images** creates the multi-arch index under the version tag, then
   cosign signs it, attests a syft SPDX SBOM and adds SLSA provenance.
5. **release**
   - `cargo xtask release-manifest` writes the manifest with the index
     digests, and `cargo xtask sign-manifest` signs it with minisign. The
     signature is checked against the committed public key before anything is
     published.
   - cosign `sign-blob` signs the release files, then `SHA256SUMS` is written
     and signed with cosign and, by `cargo xtask sign-sums`, with the minisign
     release key (checked against the committed public key before anything
     is published). `install.sh` embeds that public key and checks the
     signature with `minisign` or, without it, OpenSSL 3 alone; a test
     (`install_sh_embeds_the_release_key`) keeps the two equal, so a new
     release key means updating `RELEASE_PUBKEY` in `install.sh` too.
     `install_sh_verifies_minisign_signatures_with_openssl` and
     `deploy/test/install-sh.sh` (throwaway containers: signed, tampered,
     wrong version, no OpenSSL, no curl) cover the check; CI keeps
     `install.sh` at 200 lines or fewer (curl only, no wget fallback).
   - The GitHub Release is created and, if it is the newest on its channel,
     marked "latest" (stable only) and the `stable`/`beta` image tags move.
   - Then (channel head only) `cargo xtask channel-pointer` writes
     `<channel>.json` and it replaces the asset on the `channel`
     pre-release, which installs read to discover the release.

## One-time setup (repository owner)

### 1. Generate the minisign release key pair

Do this on a trusted machine, **outside the repository**. Keep the secret key
offline as well, for example in a password manager.

```sh
# Official tool (https://jedisct1.github.io/minisign/):
minisign -G -p kubeify-release.pub -s kubeify-release.key   # prompts for a password

# Or with this repository's helper (refuses to write inside the repo):
MINISIGN_PASSWORD='<strong password>' cargo xtask keygen --out ~/kubeify-release-key
```

### 2. Commit the public key

Copy the public key file to `deploy/release/minisign.pub` and commit it. That
file is what release builds embed: the CLI, and later the agent and the
self-updater, verify every release manifest against it, offline. Changing it
means older binaries will not trust newer releases, so rotate deliberately (see
below).

### 3. Add the repository secrets

In GitHub, open Settings → Secrets and variables → Actions:

| Secret | Value |
|---|---|
| `MINISIGN_SECRET_KEY` | Full contents of the secret key file (both lines). |
| `MINISIGN_PASSWORD` | The key's password. Omit it only for an unencrypted key, which is not recommended. |

No other secrets are needed:

- ghcr.io pushes use the workflow's `GITHUB_TOKEN`
- cosign and attestations use GitHub OIDC (keyless)

### 4. Repository settings

- Actions → General → Workflow permissions: the workflow requests what it
  needs per job (`contents: write`, `packages: write`, `id-token: write`,
  `attestations: write`), so the default *read* permission is fine.
- After the first release, open each package page on ghcr.io
  (`kubeify-server`, `kubeify-web`) → Package settings and set the visibility to
  **Public**, so servers can pull without credentials. Also link each package to
  the repository if GitHub has not done so.
- Recommended: protect `v*` tags (Settings → Rules → Rulesets) so only
  maintainers can create them, and protect `main`.

## Cutting a release

```sh
# 1. Set the version in Cargo.toml ([workspace.package] version), e.g. 0.2.0-rc.1
cargo update --workspace          # refresh Cargo.lock for the new version
git commit -am "Release 0.2.0-rc.1"
# 2. Tag that commit and push the tag
git tag -s v0.2.0-rc.1 -m "Kubeify 0.2.0-rc.1"
git push origin v0.2.0-rc.1
```

Watch the **Release** workflow. If it fails before the **release** job, nothing
user-visible was published. Delete the tag, fix the problem and tag again.
Images pushed by digest without a tag are harmless.

Other files to keep current:

- `deploy/release/release.json`: `min_compatible_version` (raise it when an
  upgrade path needs an intermediate release), and the pinned Postgres and
  Traefik images (tag plus multi-arch index digest; see
  `docker buildx imagetools inspect postgres:16-alpine`). A Postgres **major**
  change needs a data-migration path first; the installer refuses one.

### Rehearsing locally

All of this works without secrets:

```sh
cargo xtask keygen --out target/devkey --unencrypted        # throwaway key
cargo xtask dist --target x86_64-unknown-linux-musl --dev   # needs zig + cargo-zigbuild
cargo xtask release-manifest --allow-missing \
  --server-image ghcr.io/elitaxis/kubeify-server@sha256:<64 hex>
MINISIGN_SECRET_KEY="$(cat target/devkey/minisign.key)" \
  cargo xtask sign-manifest --pubkey target/devkey/minisign.pub
cargo xtask verify-manifest --pubkey target/devkey/minisign.pub
cargo xtask channel-pointer --version 0.2.0-rc.1 --out dist/channel   # beta.json
```

The CI job **Images and installer end-to-end** runs
[`deploy/ci/install-e2e.sh`](../deploy/ci/install-e2e.sh) on a disposable
runner, with binaries from `cargo xtask dist --dev --profile ci-release`.
That profile is release without fat LTO and one codegen unit, so it builds
much faster; `dist` refuses it without `--dev`
([testing/ci.md](testing/ci.md#build-profiles)). It goes through `install.sh` and `kubeify install` → repair →
uninstall → reinstall → purge. It uses a local registry (`--registry`), a
`file://` release mirror and a throwaway key.

## Development builds and the embedded key

| Build | Embedded key | Can install |
|---|---|---|
| Release (`KUBEIFY_RELEASE_PUBKEY` set, as in CI) | The release key | Official releases (and mirrors of them) |
| Local `cargo build` (no key) | None | Nothing by default. With `--dev-trust-key <minisign.pub>` it accepts a test mirror signed with that key, prints a loud warning, and always refuses the official release location. |

A development binary can never "verify" a real release with a key someone
else controls. A release binary never accepts `--dev-trust-key`.
`kubeify version` shows which kind you have.

## Verifying a release (users)

```sh
V=0.2.0
BASE=https://github.com/elitaxis/kubeify/releases/download/v$V
ID='^https://github\.com/elitaxis/kubeify/\.github/workflows/release\.yml@refs/tags/v'
ISSUER=https://token.actions.githubusercontent.com
curl -fsSLO "$BASE/SHA256SUMS" -O "$BASE/SHA256SUMS.sigstore.json" \
     -O "$BASE/kubeify-x86_64-unknown-linux-musl" \
     -O "$BASE/manifest.json" -O "$BASE/manifest.json.minisig"

# 1. Checksums, and the cosign signature over them
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS

# 2. The release manifest and the checksums, with the minisign public key from the repository
curl -fsSLO https://raw.githubusercontent.com/elitaxis/kubeify/main/deploy/release/minisign.pub
curl -fsSLO "$BASE/SHA256SUMS.minisig"
minisign -Vm manifest.json -p minisign.pub    # trusted comment: kubeify-release-manifest version=… channel=…
minisign -Vm SHA256SUMS -p minisign.pub       # trusted comment: kubeify-release-sums version=…

# 3. Images: signature, SBOM attestation, provenance
IMG=$(jq -r '.images.server | "\(.repository)@\(.digest)"' manifest.json)
cosign verify --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" "$IMG"
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER" "$IMG" > /dev/null
gh attestation verify "oci://$IMG" --repo elitaxis/kubeify

# 4. Provenance of a binary
gh attestation verify kubeify-x86_64-unknown-linux-musl --repo elitaxis/kubeify
```

## Releases that self-update cleanly (Phase 8)

Installs find new releases through the **channel pointer**
`<base>/download/channel/<stable|beta>.json` (`{"schema":1,"channel":…,
"version":…}`), then fetch `download/v<version>/manifest.json` and its
signature and verify them with the key compiled into their binaries. The
pointer is not signed: it only says which signed manifest to fetch. A
source that lies about it can at worst hide a release (an install never
updates to an older or equal version, and never to anything the key did
not sign). Mirrors copy `download/channel/` along with the release
directories.

An update replaces control-plane instances one at a time while the old and
new releases share the database, then rolls agents in batches. Before
tagging:

1. **Migrations** (`docs/migrations.md`): everything the previous release
   still uses stays; destructive changes go into a later migration marked
   `-- kubeify:phase=contract` (the test in `kubeify_db::migrate` refuses
   unmarked destructive statements). Contract migrations of release N
   should remove only what release N-1 stopped using.
2. **APIs between components**: agent protocol changes stay additive (new
   command kinds; old agents answer `UNSUPPORTED`); job payloads only gain
   optional fields; the dashboard talks to the API of either release during
   the update.
3. **`min_compatible_version`** in `deploy/release/release.json`: raise it
   when a release needs an intermediate one (for example a contract
   migration that assumes a backfill a later release did). `kubeify update`,
   the dashboard and `kubeify install` refuse to skip past it.
4. **Postgres major**: never changes in a self-update (refused); it needs a
   data-migration path first.
5. **CLI and installer**: the new release's own CLI performs the host side
   (`kubeify update` downloads it, verified by SHA-256 from the signed
   manifest, and runs its `update-stage expand` and `install`), so changes
   to the stack (new environment, mounts) arrive with the release itself.
   The previous release's CLI is kept for an automatic rollback, so a
   release must be able to *install* itself over the next one's
   containers while the next one's contract migrations have not run.

6. **Self-backups**: the control plane refuses self-backups whose manifest
   it cannot verify; the control-plane host's agent must be at least
   `MIN_SIGNING_AGENT` (`crates/server/src/selfbackup/mod.rs`), so raise it
   (and `min_compatible_version`) if a release changes how agents sign.

Rehearse on a disposable server with `deploy/test/remote-selfupdate.sh`
(three locally built releases, a throwaway key, a file:// mirror: an
update, then a broken release that rolls back on its own).

## Rotating the minisign key

1. Generate a new pair and commit the new `minisign.pub`.
2. Replace `MINISIGN_SECRET_KEY` and `MINISIGN_PASSWORD`.
3. Cut a release.

Binaries from older releases trust only the old key, so they cannot verify
manifests signed with the new one: the self-updater reports the new
release as untrusted. Users install the new release with `install.sh`, which
still checks SHA-256 and cosign; from then on `kubeify update` and the
dashboard trust the new key. A signed key-transition record (so installs
follow a rotation on their own) is not built ([`decisions.md` n32](decisions.md#n32)).
