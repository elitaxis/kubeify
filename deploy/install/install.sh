#!/bin/sh
# Kubeify installer. Downloads the `kubeify` CLI for this server, verifies it,
# installs it to /usr/local/bin and runs `kubeify install` with your arguments.
# All real logic lives in the CLI; this script only fetches it safely.
#
#   curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/install.sh | sh
#   curl -fsSL <same URL> | sh -s -- --yes --port 9443      # flags for `kubeify install`
#   curl -fsSL <same URL> | sh -s -- --version 0.2.0        # a specific release
#   curl -fsSL <same URL> | sh -s -- --dry-run --mode=k8s   # preflight + plan only
#   curl -fsSL <same URL> | sh -s -- --uninstall            # or any kubeify subcommand
#   curl -fsSL <same URL> | sh -s -- restore --from s3://bucket/kubeify --recovery-key-file /root/rk
#   curl -fsSL <same URL> | KUBEIFY_JOIN_TOKEN='kbj1_...' sh -s -- join --server cp:443
#                          # add a server (the dashboard shows this command; the
#                          # token stays out of every process's arguments)
#
# Environment:
#   KUBEIFY_VERSION        release to install (default: latest; same as --version)
#   KUBEIFY_DOWNLOAD_URL   mirror of https://github.com/elitaxis/kubeify/releases
#   KUBEIFY_NO_COSIGN=1    skip cosign verification even if cosign is installed
#   KUBEIFY_ALLOW_INSECURE_HTTP=1  permit a plain http:// mirror (default: https
#                          only, plus file:// with curl)
#   KUBEIFY_JOIN_TOKEN     join token for `join` (read by the kubeify CLI; passed
#                          through untouched, never put on a command line)
set -eu

BASE_URL="${KUBEIFY_DOWNLOAD_URL:-https://github.com/elitaxis/kubeify/releases}"
VERSION="${KUBEIFY_VERSION:-latest}"
INSTALL_DIR="/usr/local/bin"
LOG_FILE="/var/log/kubeify/install.log"
CERT_IDENTITY='^https://github\.com/elitaxis/kubeify/\.github/workflows/release\.yml@refs/tags/v'
CERT_ISSUER="https://token.actions.githubusercontent.com"
STEP="read arguments"
TMP=""
LOGGING=0
UNINSTALL=0

log() {
  printf '%s\n' "$*" >&2
  if [ "$LOGGING" = 1 ]; then
    printf '%s install.sh: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG_FILE" || true
  fi
}

die() {
  log "error: step \"$STEP\" failed: $*"
  printf 'Nothing was installed or changed by this script.\n' >&2
  if [ "$LOGGING" = 1 ]; then printf 'Log: %s\n' "$LOG_FILE" >&2; fi
  exit 1
}

step() {
  STEP=$1
  log "==> $1"
}

cleanup() {
  if [ -n "$TMP" ]; then rm -rf "$TMP"; fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

# Take --version and --uninstall out of the arguments; pass the rest to kubeify.
n=$#
while [ "$n" -gt 0 ]; do
  arg=$1
  shift
  n=$((n - 1))
  case $arg in
    --version)
      [ "$n" -gt 0 ] || die "--version needs a value, e.g. --version 0.2.0"
      VERSION=$1
      shift
      n=$((n - 1))
      ;;
    --version=*) VERSION=${arg#--version=} ;;
    --uninstall) UNINSTALL=1 ;;
    *) set -- "$@" "$arg" ;;
  esac
done
VERSION=${VERSION#v}

step "check this server"
[ "$(uname -s)" = "Linux" ] || die "Kubeify servers must run Linux (this is $(uname -s))"
case $(uname -m) in
  x86_64 | amd64) ARCH=x86_64 ;;
  aarch64 | arm64) ARCH=aarch64 ;;
  *) die "unsupported CPU architecture $(uname -m) (supported: x86_64, aarch64)" ;;
esac
[ "$(id -u)" -eq 0 ] || die "run this as root, for example: curl -fsSL <url> | sudo sh"
FILE="kubeify-$ARCH-unknown-linux-musl"

if mkdir -p "$(dirname "$LOG_FILE")" && chmod 700 "$(dirname "$LOG_FILE")" \
  && touch "$LOG_FILE" && chmod 600 "$LOG_FILE"; then
  LOGGING=1
else
  log "warning: cannot write $LOG_FILE; continuing without a log"
fi
log "kubeify installer: version=$VERSION arch=$ARCH source=$BASE_URL"

# The binary is checked against SHA256SUMS from the same source, so the
# transport must be authenticated: https only (redirects included), unless
# explicitly overridden for a trusted local mirror.
case $BASE_URL in
  https://* | file://*) ;;
  http://*)
    [ "${KUBEIFY_ALLOW_INSECURE_HTTP:-0}" = "1" ] \
      || die "refusing plain http:// download URL $BASE_URL (use https://, or set KUBEIFY_ALLOW_INSECURE_HTTP=1 for a trusted mirror)"
    log "warning: downloading over plain http (KUBEIFY_ALLOW_INSECURE_HTTP=1)"
    ;;
  *) die "unsupported download URL $BASE_URL (expected https://...)" ;;
esac
PROTO='=https,file'
if [ "${KUBEIFY_ALLOW_INSECURE_HTTP:-0}" = "1" ]; then PROTO='=https,http,file'; fi
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 --proto "$PROTO" --proto-redir "$PROTO" -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  if [ "${KUBEIFY_ALLOW_INSECURE_HTTP:-0}" = "1" ]; then
    fetch() { wget -q -O "$2" "$1"; }
  elif wget --help 2>&1 | grep -q -- --https-only; then
    fetch() { wget -q --https-only -O "$2" "$1"; }
  else
    die "this wget cannot refuse insecure redirects (no --https-only); install curl"
  fi
else
  die "neither curl nor wget is installed"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  die "sha256sum (coreutils) or shasum is required to verify the download"
fi

if [ "$VERSION" = "latest" ]; then
  REL="$BASE_URL/latest/download"
else
  REL="$BASE_URL/download/v$VERSION"
fi
TMP=$(mktemp -d) || die "cannot create a temporary directory"

step "download kubeify ($FILE)"
fetch "$REL/SHA256SUMS" "$TMP/SHA256SUMS" \
  || die "could not download $REL/SHA256SUMS (does release '$VERSION' exist?)"
fetch "$REL/$FILE" "$TMP/$FILE" || die "could not download $REL/$FILE"

step "verify SHA-256 checksum"
expected=$(awk -v f="$FILE" '$2 == f || $2 == "*" f { print $1; exit }' "$TMP/SHA256SUMS")
[ -n "$expected" ] || die "$FILE is not listed in SHA256SUMS"
actual=$(sha256 "$TMP/$FILE")
[ "$expected" = "$actual" ] \
  || die "checksum mismatch for $FILE (expected $expected, got $actual): the download is corrupt or was tampered with"
log "checksum OK: $actual"

if [ "${KUBEIFY_NO_COSIGN:-0}" != "1" ] && command -v cosign >/dev/null 2>&1; then
  step "verify cosign signature"
  fetch "$REL/$FILE.sigstore.json" "$TMP/$FILE.sigstore.json" \
    || die "could not download the signature bundle $FILE.sigstore.json"
  cosign verify-blob --bundle "$TMP/$FILE.sigstore.json" \
    --certificate-identity-regexp "$CERT_IDENTITY" \
    --certificate-oidc-issuer "$CERT_ISSUER" "$TMP/$FILE" >/dev/null 2>&1 \
    || die "cosign could not verify $FILE against the Kubeify release workflow identity (cosign 2.4 or newer is required; set KUBEIFY_NO_COSIGN=1 to rely on the SHA-256 check only)"
  log "cosign signature OK (signed by the Kubeify release workflow)"
else
  log "cosign is not installed: verified the SHA-256 checksum only (the kubeify CLI verifies the signed release manifest itself)"
fi

step "install $INSTALL_DIR/kubeify"
mkdir -p "$INSTALL_DIR" || die "cannot create $INSTALL_DIR"
if ! { cp "$TMP/$FILE" "$INSTALL_DIR/.kubeify.new.$$" \
  && chmod 0755 "$INSTALL_DIR/.kubeify.new.$$" \
  && mv -f "$INSTALL_DIR/.kubeify.new.$$" "$INSTALL_DIR/kubeify"; }; then
  rm -f "$INSTALL_DIR/.kubeify.new.$$"
  die "cannot write $INSTALL_DIR/kubeify"
fi
"$INSTALL_DIR/kubeify" version >/dev/null 2>&1 || die "$INSTALL_DIR/kubeify does not run on this system"
log "installed $("$INSTALL_DIR/kubeify" version | head -n 1)"

cleanup
TMP=""
trap - EXIT INT TERM
if [ "$UNINSTALL" = 1 ]; then exec "$INSTALL_DIR/kubeify" uninstall "$@"; fi
case ${1:-} in
  install | uninstall | status | version | preflight | join | admin | restore | backup)
    exec "$INSTALL_DIR/kubeify" "$@"
    ;;
  *) exec "$INSTALL_DIR/kubeify" install "$@" ;;
esac
