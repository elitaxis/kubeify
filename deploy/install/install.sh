#!/bin/sh
# Kubeify installer. Downloads the `kubeify` CLI for this server, verifies it,
# installs it to /usr/local/bin and runs `kubeify install` with your arguments.
# All real logic lives in the CLI; this script only fetches it safely.
#
#   curl -fsSL https://github.com/elitaxis/kubeify/releases/latest/download/install.sh | sh
#   curl ... | sh -s -- --yes --port 9443    # flags for `kubeify install`; also --version 0.2.0,
#                                            # --dry-run --mode=k8s, --uninstall
#   curl ... | sh -s -- restore --from s3://bucket/kubeify --recovery-key-file /root/rk
#   curl ... | KUBEIFY_JOIN_TOKEN='kbj1_...' sh -s -- join --server cp:443  # token off command lines
#
# Environment: KUBEIFY_VERSION (default latest, like --version); KUBEIFY_DOWNLOAD_URL,
# a mirror of the GitHub releases (its SHA256SUMS must carry the release key's
# signature, checked with minisign or OpenSSL 3, or cosign must be installed);
# KUBEIFY_NO_COSIGN=1 skips cosign; KUBEIFY_ALLOW_INSECURE_HTTP=1 permits a plain
# http:// mirror (default: https:// or file://, redirects included); KUBEIFY_JOIN_TOKEN.
set -eu

DEFAULT_BASE_URL="https://github.com/elitaxis/kubeify/releases"
BASE_URL="${KUBEIFY_DOWNLOAD_URL:-$DEFAULT_BASE_URL}"
# The Kubeify release key (minisign; also built into the kubeify CLI). It signs
# SHA256SUMS, so a mirror cannot change what is installed.
RELEASE_PUBKEY='RWR/RIP6oYPo7gd7nMvbO+KxtIcD7NQNetcJbX5uRuNzsYh4hp+tPZSm'
VERSION="${KUBEIFY_VERSION:-latest}"
INSTALL_DIR="/usr/local/bin"
LOG_FILE="/var/log/kubeify/install.log"
CERT_IDENTITY='^https://github\.com/elitaxis/kubeify/\.github/workflows/release\.yml@refs/tags/v'
CERT_ISSUER="https://token.actions.githubusercontent.com"
STEP="read arguments" TMP="" LOGGING=0 UNINSTALL=0

log() {
  printf '%s\n' "$*" >&2
  [ "$LOGGING" != 1 ] || printf '%s install.sh: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$LOG_FILE" || true
}
die() {
  log "error: step \"$STEP\" failed: $*"
  printf 'Nothing was installed or changed by this script.\n' >&2 && [ "$LOGGING" != 1 ] || printf 'Log: %s\n' "$LOG_FILE" >&2
  exit 1
}
step() { STEP=$1; log "==> $1"; }
cleanup() { if [ -n "$TMP" ]; then rm -rf "$TMP"; fi; }

# Whether this host's OpenSSL can check a minisign signature: Ed25519 over
# raw input (`pkeyutl -rawin`, OpenSSL 3) and BLAKE2b-512.
openssl_can_verify() {
  command -v openssl >/dev/null 2>&1 && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin' \
    && printf '' | openssl dgst -blake2b512 -binary >/dev/null 2>&1
}

# minisig_verify FILE SIG PUBKEY: checks the minisign signature SIG of FILE
# with PUBKEY (base64, as in minisign.pub) using OpenSSL only, as minisign
# does: same key ID; algorithm "ED", Ed25519 over the BLAKE2b-512 hash of FILE
# (the legacy unhashed "Ed" is refused); and the global signature over the
# signature and its trusted comment, which is printed on success.
minisig_verify() (
  w=$(mktemp -d) || exit 1
  trap 'rm -rf "$w"' EXIT
  b64d() { tr -d '\r' | openssl base64 -d -A >"$w/$1" 2>/dev/null && [ "$(wc -c <"$w/$1" | tr -d ' ')" -eq "$2" ]; }
  part() { dd if="$w/$1" bs=1 skip="$2" count="$3" 2>/dev/null; }
  ed25519() { openssl pkeyutl -verify -pubin -inkey "$w/pk.pem" -rawin -in "$w/$1" -sigfile "$w/$2" >/dev/null 2>&1; }
  printf '%s' "$3" | b64d pk 42 && [ "$(part pk 0 2)" = Ed ] || exit 1
  [ "$(sed -n 1p "$2" | cut -c 1-19)" = "untrusted comment: " ] && sed -n 2p "$2" | b64d sig 74 || exit 1
  [ "$(part sig 0 2)" = ED ] && [ "$(part sig 2 8 | od -An -tx1)" = "$(part pk 2 8 | od -An -tx1)" ] || exit 1
  # SubjectPublicKeyInfo of an Ed25519 key: a fixed 12-byte prefix + the key.
  { printf '\060\052\060\005\006\003\053\145\160\003\041\000'; part pk 10 32; } >"$w/der"
  openssl pkey -pubin -inform DER -in "$w/der" -out "$w/pk.pem" 2>/dev/null && part sig 10 64 >"$w/s" || exit 1
  openssl dgst -blake2b512 -binary "$1" >"$w/h" 2>/dev/null && ed25519 h s || exit 1
  tc=$(sed -n 3p "$2" | tr -d '\r')
  case $tc in "trusted comment: "*) tc=${tc#trusted comment: } ;; *) exit 1 ;; esac
  sed -n 4p "$2" | b64d g 64 && { cat "$w/s"; printf '%s' "$tc"; } >"$w/gm" && ed25519 gm g || exit 1
  printf '%s\n' "$tc"
)

# Tests source this file with KUBEIFY_INSTALL_SH_FUNCTIONS_ONLY=1 (functions only).
if [ "${KUBEIFY_INSTALL_SH_FUNCTIONS_ONLY:-0}" = "1" ]; then
  # shellcheck disable=SC2317 # reached when the file is run, not sourced
  return 0 2>/dev/null || exit 0
fi
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

# Take --version and --uninstall out of the arguments; pass the rest to kubeify.
n=$#
while [ "$n" -gt 0 ]; do
  arg=$1 && shift && n=$((n - 1))
  case $arg in
    --version) [ "$n" -gt 0 ] || die "--version needs a value, e.g. --version 0.2.0"
      VERSION=$1 && shift && n=$((n - 1)) ;;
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
if mkdir -p "${LOG_FILE%/*}" && chmod 700 "${LOG_FILE%/*}" && touch "$LOG_FILE" && chmod 600 "$LOG_FILE"; then
  LOGGING=1
else log "warning: cannot write $LOG_FILE; continuing without a log"; fi
log "kubeify installer: version=$VERSION arch=$ARCH source=$BASE_URL"

# https only (redirects included), unless overridden for a trusted local mirror.
PROTO='=https,file'
case $BASE_URL in
  https://* | file://*) ;;
  http://*)
    [ "${KUBEIFY_ALLOW_INSECURE_HTTP:-0}" = "1" ] \
      || die "refusing plain http:// download URL $BASE_URL (use https://, or set KUBEIFY_ALLOW_INSECURE_HTTP=1 for a trusted mirror)"
    log "warning: downloading over plain http (KUBEIFY_ALLOW_INSECURE_HTTP=1)"
    PROTO='=https,http,file' ;;
  *) die "unsupported download URL $BASE_URL (expected https://...)" ;;
esac
command -v curl >/dev/null 2>&1 || die "curl is required (e.g. apt-get install curl)"
fetch() { curl -fsSL --retry 3 --proto "$PROTO" --proto-redir "$PROTO" -o "$2" "$1"; }
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 \
  || die "sha256sum (coreutils) or shasum is required to verify the download"
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1; }
COSIGN=0
if [ "${KUBEIFY_NO_COSIGN:-0}" != "1" ] && command -v cosign >/dev/null 2>&1; then COSIGN=1; fi
REL="$BASE_URL/download/v$VERSION" && [ "$VERSION" != "latest" ] || REL="$BASE_URL/latest/download"
TMP=$(mktemp -d) || die "cannot create a temporary directory"

step "download kubeify ($FILE)"
fetch "$REL/SHA256SUMS" "$TMP/SHA256SUMS" \
  || die "could not download $REL/SHA256SUMS (does release '$VERSION' exist?)"
fetch "$REL/$FILE" "$TMP/$FILE" || die "could not download $REL/$FILE"

step "verify the release signature of SHA256SUMS"
# Signed by the release key: the checksums (and so the binary) are the ones
# the Kubeify release workflow published, whoever serves the files.
SIG="$TMP/SHA256SUMS.minisig"
TAMPERED="SHA256SUMS is not signed by the Kubeify release key: the download was tampered with"
why=""
if ! fetch "$REL/SHA256SUMS.minisig" "$SIG"; then
  why="$REL/SHA256SUMS.minisig is missing (releases before 1.2.0 have none)"
elif command -v minisign >/dev/null 2>&1; then
  minisign -V -q -P "$RELEASE_PUBKEY" -m "$TMP/SHA256SUMS" -x "$SIG" >/dev/null 2>&1 || die "$TAMPERED"
  comment=$(sed -n 3p "$SIG" | tr -d '\r') && comment=${comment#trusted comment: }
elif openssl_can_verify; then
  comment=$(minisig_verify "$TMP/SHA256SUMS" "$SIG" "$RELEASE_PUBKEY") || die "$TAMPERED"
else why="neither minisign nor OpenSSL 3 is installed"; fi
if [ -z "$why" ]; then
  case $comment in
    "kubeify-release-sums version="*) signed=${comment#kubeify-release-sums version=} ;;
    *) die "the SHA256SUMS signature is for something else ($comment)" ;;
  esac
  [ "$VERSION" = "latest" ] || [ "$signed" = "$VERSION" ] \
    || die "SHA256SUMS is signed for release $signed, not $VERSION"
  log "SHA256SUMS signed by the Kubeify release key (release $signed)"
elif [ "$BASE_URL" = "$DEFAULT_BASE_URL" ]; then
  log "warning: cannot check the release signature ($why); relying on HTTPS to github.com"
elif [ "$COSIGN" = 1 ]; then
  log "warning: cannot check the release signature ($why); cosign checks the binary below"
else die "cannot check the release signature for the mirror $BASE_URL ($why); install minisign, OpenSSL 3 or cosign"; fi

step "verify SHA-256 checksum"
expected=$(awk -v f="$FILE" '$2 == f || $2 == "*" f { print $1; exit }' "$TMP/SHA256SUMS")
[ -n "$expected" ] || die "$FILE is not listed in SHA256SUMS"
actual=$(sha256 "$TMP/$FILE")
[ "$expected" = "$actual" ] \
  || die "checksum mismatch for $FILE (expected $expected, got $actual): the download is corrupt or was tampered with"
log "checksum OK: $actual"

if [ "$COSIGN" = 1 ]; then
  step "verify cosign signature"
  fetch "$REL/$FILE.sigstore.json" "$TMP/$FILE.sigstore.json" \
    || die "could not download the signature bundle $FILE.sigstore.json"
  cosign verify-blob --bundle "$TMP/$FILE.sigstore.json" \
    --certificate-identity-regexp "$CERT_IDENTITY" \
    --certificate-oidc-issuer "$CERT_ISSUER" "$TMP/$FILE" >/dev/null 2>&1 \
    || die "cosign could not verify $FILE against the Kubeify release workflow identity (cosign 2.4 or newer is required; set KUBEIFY_NO_COSIGN=1 to rely on the checks above)"
  log "cosign signature OK (signed by the Kubeify release workflow)"
fi

step "install $INSTALL_DIR/kubeify"
NEW="$INSTALL_DIR/.kubeify.new.$$"
if ! { mkdir -p "$INSTALL_DIR" && cp "$TMP/$FILE" "$NEW" && chmod 0755 "$NEW" && mv -f "$NEW" "$INSTALL_DIR/kubeify"; }
then rm -f "$NEW" && die "cannot write $INSTALL_DIR/kubeify"; fi
"$INSTALL_DIR/kubeify" version >/dev/null 2>&1 || die "$INSTALL_DIR/kubeify does not run on this system"
log "installed $("$INSTALL_DIR/kubeify" version | head -n 1)"

cleanup && TMP="" && trap - EXIT INT TERM
if [ "$UNINSTALL" = 1 ]; then exec "$INSTALL_DIR/kubeify" uninstall "$@"; fi
case ${1:-} in
  install | uninstall | status | version | preflight | join | admin | restore | backup) exec "$INSTALL_DIR/kubeify" "$@" ;;
esac
exec "$INSTALL_DIR/kubeify" install "$@"
