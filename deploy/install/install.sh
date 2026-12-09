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
#                          (its SHA256SUMS must carry the release key's signature,
#                          checked with minisign or OpenSSL 3, or cosign must be
#                          installed)
#   KUBEIFY_NO_COSIGN=1    skip cosign verification even if cosign is installed
#   KUBEIFY_ALLOW_INSECURE_HTTP=1  permit a plain http:// mirror (default: https
#                          only, plus file:// with curl)
#   KUBEIFY_JOIN_TOKEN     join token for `join` (read by the kubeify CLI; passed
#                          through untouched, never put on a command line)
set -eu

DEFAULT_BASE_URL="https://github.com/elitaxis/kubeify/releases"
BASE_URL="${KUBEIFY_DOWNLOAD_URL:-$DEFAULT_BASE_URL}"
# The Kubeify release key (minisign; the same key is built into the kubeify
# CLI). SHA256SUMS is signed with it, so a mirror cannot change what is
# installed.
RELEASE_PUBKEY='RWR/RIP6oYPo7gd7nMvbO+KxtIcD7NQNetcJbX5uRuNzsYh4hp+tPZSm'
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

# Bytes of a file as lowercase hex (no spaces or newlines).
hex_of() { od -An -v -tx1 | tr -d ' \n'; }

# Whether this host's OpenSSL can check a minisign signature: Ed25519 over
# raw input (`pkeyutl -rawin`, OpenSSL 3) and BLAKE2b-512.
openssl_can_verify() {
  command -v openssl >/dev/null 2>&1 \
    && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin' \
    && printf '' | openssl dgst -blake2b512 -binary >/dev/null 2>&1
}

# minisig_verify FILE SIG PUBKEY: checks the minisign signature SIG of FILE
# with PUBKEY (base64, as in minisign.pub) using OpenSSL only, the way
# minisign does: the key ID must match, the signature (algorithm "ED":
# Ed25519 over the BLAKE2b-512 hash of FILE; the legacy unhashed "Ed" form
# is refused) must verify, and so must the global signature over the
# signature and its trusted comment. Prints the trusted comment on success.
minisig_verify() {
  _d=$(mktemp -d) || return 1
  if _minisig_verify "$1" "$2" "$3" "$_d"; then
    cat "$_d/comment"
    rm -rf "$_d"
    return 0
  fi
  rm -rf "$_d"
  return 1
}

_minisig_verify() {
  _f=$1 _s=$2 _k=$3 _w=$4
  printf '%s' "$_k" | openssl base64 -d -A >"$_w/pk" 2>/dev/null || return 1
  [ "$(wc -c <"$_w/pk" | tr -d ' ')" -eq 42 ] || return 1
  [ "$(dd if="$_w/pk" bs=1 count=2 2>/dev/null)" = "Ed" ] || return 1
  [ "$(sed -n 1p "$_s" | cut -c 1-19)" = "untrusted comment: " ] || return 1
  sed -n 2p "$_s" | tr -d '\r' | openssl base64 -d -A >"$_w/sig" 2>/dev/null || return 1
  [ "$(wc -c <"$_w/sig" | tr -d ' ')" -eq 74 ] || return 1
  [ "$(dd if="$_w/sig" bs=1 count=2 2>/dev/null)" = "ED" ] || return 1
  [ "$(dd if="$_w/sig" bs=1 skip=2 count=8 2>/dev/null | hex_of)" \
    = "$(dd if="$_w/pk" bs=1 skip=2 count=8 2>/dev/null | hex_of)" ] || return 1
  # SubjectPublicKeyInfo of an Ed25519 key: a fixed 12-byte prefix + the key.
  { printf '\060\052\060\005\006\003\053\145\160\003\041\000'
    dd if="$_w/pk" bs=1 skip=10 count=32 2>/dev/null; } >"$_w/pk.der" || return 1
  openssl pkey -pubin -inform DER -in "$_w/pk.der" -out "$_w/pk.pem" 2>/dev/null || return 1
  dd if="$_w/sig" bs=1 skip=10 count=64 2>/dev/null >"$_w/s" || return 1
  openssl dgst -blake2b512 -binary "$_f" >"$_w/hash" 2>/dev/null || return 1
  openssl pkeyutl -verify -pubin -inkey "$_w/pk.pem" -rawin -in "$_w/hash" \
    -sigfile "$_w/s" >/dev/null 2>&1 || return 1
  _tc=$(sed -n 3p "$_s" | tr -d '\r')
  case $_tc in "trusted comment: "*) ;; *) return 1 ;; esac
  _tc=${_tc#trusted comment: }
  sed -n 4p "$_s" | tr -d '\r' | openssl base64 -d -A >"$_w/g" 2>/dev/null || return 1
  [ "$(wc -c <"$_w/g" | tr -d ' ')" -eq 64 ] || return 1
  { cat "$_w/s"; printf '%s' "$_tc"; } >"$_w/gm" || return 1
  openssl pkeyutl -verify -pubin -inkey "$_w/pk.pem" -rawin -in "$_w/gm" \
    -sigfile "$_w/g" >/dev/null 2>&1 || return 1
  printf '%s\n' "$_tc" >"$_w/comment"
}

# wget_fetch URL OUT: GNU wget following at most 10 redirects itself, so
# that every hop is checked like the first (https only, unless
# KUBEIFY_ALLOW_INSECURE_HTTP=1): wget's own redirect handling would follow
# https -> http.
wget_fetch() {
  _u=$1 _n=0
  while :; do
    case $_u in
      https://*) ;;
      http://*) [ "${KUBEIFY_ALLOW_INSECURE_HTTP:-0}" = "1" ] || return 1 ;;
      *) return 1 ;;
    esac
    if _h=$(wget -q -S --max-redirect=0 -O "$2" "$_u" 2>&1); then return 0; fi
    _l=$(printf '%s\n' "$_h" | sed -n 's/^ *[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]: *//p' | tail -n 1 | tr -d '\r')
    [ -n "$_l" ] || return 1
    case $_l in
      *://*) _u=$_l ;;
      /*) _u="$(printf '%s' "$_u" | sed 's|^\([a-z]*://[^/]*\).*|\1|')$_l" ;;
      *) return 1 ;;
    esac
    _n=$((_n + 1))
    [ "$_n" -le 10 ] || return 1
  done
}

# Tests source this file with KUBEIFY_INSTALL_SH_FUNCTIONS_ONLY=1 to check
# the functions above; nothing below runs then.
if [ "${KUBEIFY_INSTALL_SH_FUNCTIONS_ONLY:-0}" = "1" ]; then
  # shellcheck disable=SC2317 # reached when the file is run, not sourced
  return 0 2>/dev/null || exit 0
fi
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

# The binary is checked against SHA256SUMS, whose release-key signature is
# checked below; the transport is https only all the same (redirects
# included), unless explicitly overridden for a trusted local mirror.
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
  case $BASE_URL in file://*) die "a file:// download URL needs curl" ;; esac
  # Redirects are followed one by one (wget_fetch), which needs GNU wget.
  wget --help 2>&1 | grep -q -- --max-redirect \
    || die "this wget cannot check redirects (no --max-redirect, e.g. BusyBox wget); install curl"
  fetch() { wget_fetch "$1" "$2"; }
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

step "verify the release signature of SHA256SUMS"
# Signed by the release key: the checksums (and so the binary) are the ones
# the Kubeify release workflow published, whoever serves the files.
SIGNED=0
if fetch "$REL/SHA256SUMS.minisig" "$TMP/SHA256SUMS.minisig"; then
  if command -v minisign >/dev/null 2>&1; then
    minisign -V -q -P "$RELEASE_PUBKEY" -m "$TMP/SHA256SUMS" -x "$TMP/SHA256SUMS.minisig" >/dev/null 2>&1 \
      || die "SHA256SUMS is not signed by the Kubeify release key: the download was tampered with"
    comment=$(sed -n 3p "$TMP/SHA256SUMS.minisig" | tr -d '\r')
    comment=${comment#trusted comment: }
    SIGNED=1
  elif openssl_can_verify; then
    comment=$(minisig_verify "$TMP/SHA256SUMS" "$TMP/SHA256SUMS.minisig" "$RELEASE_PUBKEY") \
      || die "SHA256SUMS is not signed by the Kubeify release key: the download was tampered with"
    SIGNED=1
  else
    why="neither minisign nor OpenSSL 3 is installed"
  fi
else
  why="$REL/SHA256SUMS.minisig is missing (releases before 1.2.0 have none)"
fi
if [ "$SIGNED" = 1 ]; then
  case $comment in
    "kubeify-release-sums version="*) signed_version=${comment#kubeify-release-sums version=} ;;
    *) die "the SHA256SUMS signature is for something else ($comment)" ;;
  esac
  if [ "$VERSION" != "latest" ] && [ "$signed_version" != "$VERSION" ]; then
    die "SHA256SUMS is signed for release $signed_version, not $VERSION"
  fi
  log "SHA256SUMS signed by the Kubeify release key (release $signed_version)"
elif [ "$BASE_URL" = "$DEFAULT_BASE_URL" ]; then
  log "warning: cannot check the release signature ($why); relying on HTTPS to github.com"
elif [ "${KUBEIFY_NO_COSIGN:-0}" != "1" ] && command -v cosign >/dev/null 2>&1; then
  log "warning: cannot check the release signature ($why); cosign checks the binary below"
else
  die "cannot check the release signature for the mirror $BASE_URL ($why); install minisign, OpenSSL 3 or cosign"
fi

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
