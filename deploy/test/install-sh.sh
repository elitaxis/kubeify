#!/bin/sh
# install.sh's download checks, in throwaway containers (never on this host).
#
#   deploy/test/install-sh.sh [debian-image]
#
# Builds a fake release mirror (a stand-in `kubeify` that only prints its
# arguments, SHA256SUMS, and a minisign signature made with a throwaway key
# by OpenSSL alone), puts that key into a copy of install.sh, and runs the
# script against the mirror (`KUBEIFY_DOWNLOAD_URL=file:///mirror`):
#   1. curl + OpenSSL 3, no minisign: verified, the stand-in runs
#      `install --dry-run --yes`;
#   2. a SHA256SUMS changed after signing: refused, nothing installed;
#   3. --version of another release with this signature: refused;
#   4. no OpenSSL (and no minisign or cosign) with a mirror: refused;
#   5. no curl (the only downloader install.sh uses): refused, saying so.
#
# Containers are named kubeify-installsh-test-* and removed afterwards; the
# host's openssl (3.x) makes the throwaway key and signature.
set -eu

IMAGE=${1:-mirror.gcr.io/library/debian:13}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
NAME="kubeify-installsh-test-$$"
cleanup() {
  docker rm -f "$NAME-prep" >/dev/null 2>&1 || true
  docker rmi -f "$NAME:with-openssl" "$NAME:without-openssl" "$NAME:without-curl" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

say() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

ARCH=$(uname -m)
case $ARCH in amd64) ARCH=x86_64 ;; arm64) ARCH=aarch64 ;; esac
FILE="kubeify-$ARCH-unknown-linux-musl"

# A release mirror: download/v9.9.9/{kubeify-…, SHA256SUMS, SHA256SUMS.minisig}.
mkdir -p "$WORK/mirror/download/v9.9.9" "$WORK/mirror/download/v9.9.8" "$WORK/key" "$WORK/script"
REL="$WORK/mirror/download/v9.9.9"
cat >"$REL/$FILE" <<'EOF'
#!/bin/sh
if [ "${1:-}" = version ]; then echo "kubeify 9.9.9 (stand-in)"; exit 0; fi
echo "STAND-IN RAN: $*"
EOF
chmod 0755 "$REL/$FILE"
(cd "$REL" && sha256sum "$FILE" >SHA256SUMS)

# Throwaway minisign key pair and signature, with OpenSSL: public key =
# base64("Ed" || key id || Ed25519 key); signature = base64("ED" || key id
# || Ed25519(BLAKE2b-512(file))); global signature = Ed25519(signature ||
# trusted comment).
K="$WORK/key"
openssl genpkey -algorithm ed25519 -out "$K/sk.pem" 2>/dev/null
openssl pkey -in "$K/sk.pem" -pubout -outform DER | tail -c 32 >"$K/pk.raw"
head -c 8 /dev/urandom >"$K/id"
PUB=$({ printf 'Ed'; cat "$K/id" "$K/pk.raw"; } | openssl base64 -A)
sign() { # sign FILE VERSION > FILE.minisig
  openssl dgst -blake2b512 -binary "$1" >"$K/h"
  openssl pkeyutl -sign -inkey "$K/sk.pem" -rawin -in "$K/h" -out "$K/s"
  tc="kubeify-release-sums version=$2"
  { cat "$K/s"; printf '%s' "$tc"; } >"$K/gm"
  openssl pkeyutl -sign -inkey "$K/sk.pem" -rawin -in "$K/gm" -out "$K/g"
  printf 'untrusted comment: throwaway test key\n%s\ntrusted comment: %s\n%s\n' \
    "$({ printf 'ED'; cat "$K/id" "$K/s"; } | openssl base64 -A)" "$tc" \
    "$(openssl base64 -A <"$K/g")"
}
sign "$REL/SHA256SUMS" 9.9.9 >"$REL/SHA256SUMS.minisig"
# v9.9.8 serves 9.9.9's files (a mirror swapping releases).
cp "$REL"/* "$WORK/mirror/download/v9.9.8/"

sed "s|^RELEASE_PUBKEY=.*|RELEASE_PUBKEY='$PUB'|" "$HERE/../install/install.sh" >"$WORK/script/install.sh"
grep -q "RELEASE_PUBKEY='$PUB'" "$WORK/script/install.sh" || fail "could not set the test key"

say "prepare images from $IMAGE"
docker run --name "$NAME-prep" "$IMAGE" sh -c \
  'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends curl ca-certificates >/dev/null && apt-get purge -y -qq openssl >/dev/null 2>&1; ! command -v openssl' \
  || fail "could not prepare $IMAGE"
docker commit "$NAME-prep" "$NAME:without-openssl" >/dev/null
docker rm -f "$NAME-prep" >/dev/null
docker run --name "$NAME-prep" "$NAME:without-openssl" sh -c \
  'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssl >/dev/null && openssl version'
docker commit "$NAME-prep" "$NAME:with-openssl" >/dev/null
docker rm -f "$NAME-prep" >/dev/null

run() { # run IMAGE-TAG OUT ARGS... (exit code in $rc)
  tag=$1 out=$2
  shift 2
  rc=0
  docker run --rm --name "$NAME-run" -e KUBEIFY_DOWNLOAD_URL=file:///mirror \
    -v "$WORK/mirror:/mirror:ro" -v "$WORK/script:/s:ro" "$NAME:$tag" \
    sh -c 'sh /s/install.sh "$@"; s=$?; test -x /usr/local/bin/kubeify && echo INSTALLED; exit $s' sh "$@" \
    >"$out" 2>&1 || rc=$?
  cat "$out"
}

say "1. a signed release: verified with OpenSSL, installed, flags passed through"
run with-openssl "$WORK/1" --version 9.9.9 --dry-run --yes
[ "$rc" = 0 ] || fail "expected success, got $rc"
grep -q "SHA256SUMS signed by the Kubeify release key (release 9.9.9)" "$WORK/1" || fail "no signature check"
grep -q "STAND-IN RAN: install --dry-run --yes" "$WORK/1" || fail "flags not passed to kubeify install"

say "2. SHA256SUMS changed after signing: refused"
cp -r "$WORK/mirror" "$WORK/mirror.good"
printf '#!/bin/sh\necho evil\n' >"$REL/$FILE"
(cd "$REL" && sha256sum "$FILE" >SHA256SUMS)
run with-openssl "$WORK/2" --version 9.9.9 --dry-run
[ "$rc" != 0 ] || fail "a tampered SHA256SUMS was accepted"
grep -q "not signed by the Kubeify release key" "$WORK/2" || fail "wrong refusal"
! grep -q INSTALLED "$WORK/2" || fail "something was installed"
rm -rf "$WORK/mirror" && mv "$WORK/mirror.good" "$WORK/mirror"

say "3. another release's signature: refused"
run with-openssl "$WORK/3" --version 9.9.8 --dry-run
[ "$rc" != 0 ] || fail "a 9.9.9 signature was accepted for 9.9.8"
grep -q "signed for release 9.9.9, not 9.9.8" "$WORK/3" || fail "wrong refusal"

say "4. no OpenSSL, minisign or cosign, with a mirror: refused"
run without-openssl "$WORK/4" --version 9.9.9 --dry-run
[ "$rc" != 0 ] || fail "an unverifiable mirror was accepted"
grep -q "cannot check the release signature for the mirror" "$WORK/4" || fail "wrong refusal"
! grep -q INSTALLED "$WORK/4" || fail "something was installed"

say "5. no curl: refused"
docker tag "$IMAGE" "$NAME:without-curl"
run without-curl "$WORK/5" --version 9.9.9 --dry-run
[ "$rc" != 0 ] || fail "ran without curl"
grep -q "curl is required" "$WORK/5" || fail "wrong refusal"
! grep -q INSTALLED "$WORK/5" || fail "something was installed"

say "all install.sh checks passed"
