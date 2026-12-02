#!/bin/sh
# Real-server installer test over SSH, without publishing anything.
#
#   deploy/test/remote.sh <ssh-target> <public-host> <server-image> <web-image> <kubeify-binary>
#   e.g. deploy/test/remote.sh root@test.example test.example kubeify-server:dev kubeify-web:dev \
#          target/p1/kubeify-x86_64-unknown-linux-musl
#
# The target must be a DISPOSABLE server you may install Kubeify on (it really
# installs, repairs, uninstalls and purges). From this machine the script:
#   - signs a release manifest with a throwaway minisign key under target/
#     (never the real release key) and builds a file:// release mirror;
#   - copies the images (docker save | ssh docker load), the mirror and
#     install.sh to /root/kubeify-remote-test;
#   - on the server, runs a temporary registry on 127.0.0.1:5000 holding the
#     Kubeify images and the pinned Postgres/Traefik digests (--registry);
# then runs: preflight, --dry-run, install.sh (real install), dashboard checks
# from here through https://<public-host>:8443 with the printed fingerprint,
# listening-socket check, re-run (no-op), uninstall keeping data, reinstall
# (same master key, no new setup token), uninstall --purge, and cleanup of
# everything it created on the server (containers, images, files, and
# packages the installer added that were not there before).
set -eu

[ $# -eq 5 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-test"
R=/root/kubeify-remote-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R REG=$REG REGISTRY_IMAGE=$REGISTRY_IMAGE sh -s" <<'EOF' || true
/usr/local/bin/kubeify uninstall --yes --purge >/dev/null 2>&1 || true
docker rm -f -v kubeify-remote-test-registry >/dev/null 2>&1 || true
for img in $(cat "$R/images-created" 2>/dev/null); do docker rmi "$img" >/dev/null 2>&1 || true; done
if [ -f "$R/packages-before" ]; then
  added=$(dpkg-query -W -f='${Package}\n' 2>/dev/null | sort | comm -13 "$R/packages-before" -)
  if [ -n "$added" ]; then
    echo "removing packages the installer added: $added"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get purge -y $added >/dev/null 2>&1 || true
  fi
fi
rm -rf "$R" /usr/local/bin/kubeify /var/log/kubeify
echo "server cleaned"
EOF
}

say "throwaway signing key and release mirror ($VERSION) in $WORK"
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "copy images to the server and start a temporary registry"
on "mkdir -p $R && : > $R/images-created && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && echo nft ruleset before: \$(nft -s list ruleset 2>/dev/null | sha256sum)"
trap cleanup_remote EXIT
docker save "$SERVER_IMAGE" "$WEB_IMAGE" | gzip -1 | on "gunzip | docker load"
echo "$SERVER_IMAGE $WEB_IMAGE" | tr ' ' '\n' | on "cat >> $R/images-created"
python3 -c 'import json, sys
for d in json.load(open(sys.argv[1]))["dependencies"].values():
    print(d["repository"].removeprefix("docker.io/") + ":" + d["tag"] + "@" + d["digest"])' \
  "$ROOT/deploy/release/release.json" | on "cat > $R/deps"
# shellcheck disable=SC2016 # expanded remotely
DIGESTS=$(on "R=$R REG=$REG REGISTRY_IMAGE=$REGISTRY_IMAGE SERVER_IMAGE=$SERVER_IMAGE WEB_IMAGE=$WEB_IMAGE sh -s" <"$ROOT/deploy/test/remote-registry.sh")
SERVER_DIGEST=$(printf '%s\n' "$DIGESTS" | sed -n 's/^server=//p')
WEB_DIGEST=$(printf '%s\n' "$DIGESTS" | sed -n 's/^web=//p')
[ -n "$SERVER_DIGEST" ] && [ -n "$WEB_DIGEST" ] || fail "no digests from the server: $DIGESTS"
echo "server image $SERVER_DIGEST, web image $WEB_DIGEST"

REL="$WORK/mirror/download/v$VERSION"
mkdir -p "$REL"
cp "$BIN" "$REL/kubeify-x86_64-unknown-linux-musl"
cp "$ROOT/deploy/install/install.sh" "$REL/install.sh"
(cd "$ROOT" && cargo xtask release-manifest --version "$VERSION" --dist "$REL" --allow-missing \
  --server-image "ghcr.io/elitaxis/kubeify-server@$SERVER_DIGEST" \
  --web-image "ghcr.io/elitaxis/kubeify-web@$WEB_DIGEST" --out "$REL/manifest.json")
(cd "$ROOT" && MINISIGN_SECRET_KEY=$(cat "$WORK/key/minisign.key") \
  cargo xtask sign-manifest --manifest "$REL/manifest.json" --pubkey "$WORK/key/minisign.pub")
(cd "$REL" && sha256sum kubeify-x86_64-unknown-linux-musl install.sh manifest.json manifest.json.minisig >SHA256SUMS)
tar -C "$WORK" -czf - mirror key/minisign.pub | on "tar -C $R -xzf -"
scp -q "$BIN" "$SSH_TARGET:$R/kubeify"

FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --host $PUBLIC_HOST --port $PORT"
ENV="KUBEIFY_DOWNLOAD_URL=file://$R/mirror KUBEIFY_NO_COSIGN=1"

say "preflight (read-only)"
on "chmod +x $R/kubeify && LANG=C.UTF-8 $R/kubeify preflight" || echo "(preflight exit code $?)"

say "install.sh --dry-run (prints the plan, changes nothing)"
on "env $ENV sh $R/mirror/download/v$VERSION/install.sh --version $VERSION --dry-run --yes $FLAGS --download-url file://$R/mirror"
on "test ! -e /etc/kubeify && test -z \"\$(docker ps -aq --filter label=dev.kubeify.instance=kubeify)\"" \
  || fail "the dry run changed the server"

say "real install through install.sh"
on "env $ENV LANG=C.UTF-8 sh $R/mirror/download/v$VERSION/install.sh --version $VERSION --yes $FLAGS" | tee "$WORK/install.out"
grep -q "is running" "$WORK/install.out" || fail "install did not report success"
TOKEN=$(sed -n 's/^ *Setup token: \(kubeify_setup_[a-z2-7]*\)$/\1/p' "$WORK/install.out")
[ -n "$TOKEN" ] || fail "no setup token printed"
on "grep -c kubeify_setup_ /var/log/kubeify/install.log" >/dev/null 2>&1 && fail "the setup token is in the install log"
WANT_HASH=$(printf '%s' "$TOKEN" | sha256sum | cut -d ' ' -f 1)
[ "$(on cat /etc/kubeify/secrets/server/setup-token-hash)" = "$WANT_HASH" ] || fail "stored hash does not match the printed token"
on "stat -c '%a %u %n' /etc/kubeify /etc/kubeify/secrets /etc/kubeify/secrets/master-key /etc/kubeify/secrets/server/setup-token-hash"
[ "$(on stat -c %a /etc/kubeify/secrets/master-key)" = 400 ] || fail "master key must be 0400"
[ "$(on 'wc -c < /etc/kubeify/secrets/master-key')" = 44 ] || fail "master key must be base64 of 32 bytes (44 characters)"
MK1=$(on sha256sum /etc/kubeify/secrets/master-key)
on "docker inspect kubeify-server --format '{{range .Mounts}}{{.Source}} -> {{.Destination}} ro={{not .RW}}{{println}}{{end}}'"
on "docker inspect kubeify-server --format '{{range .Config.Env}}{{println .}}{{end}}'" | grep -E 'MASTER_KEY|SETUP_TOKEN'
on "docker inspect kubeify-server --format '{{range .Config.Env}}{{println .}}{{end}}'" | grep -qE '^[A-Z_]*MASTER_KEY=' && fail "master key passed as a value"

say "dashboard from this machine: https://$PUBLIC_HOST:$PORT"
on cat /etc/kubeify/traefik/certs/bootstrap.crt >"$WORK/ca.pem"
FP=$(openssl x509 -in "$WORK/ca.pem" -noout -fingerprint -sha256 | cut -d = -f 2)
grep -q "$FP" "$WORK/install.out" || fail "printed fingerprint differs from the served certificate"
for path in /api/v1/health /api/v1/ready /; do
  curl -fsS --cacert "$WORK/ca.pem" -o /dev/null -w "%{http_code} $path\n" "https://$PUBLIC_HOST:$PORT$path" || fail "GET $path"
done
SERVED=$(echo | openssl s_client -connect "$PUBLIC_HOST:$PORT" -servername "$PUBLIC_HOST" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d = -f 2)
[ "$SERVED" = "$FP" ] || fail "served certificate $SERVED != printed $FP"
echo "served certificate fingerprint matches: $FP"

say "listening sockets on the server (only 22 and $PORT may be public)"
on "ss -ltnH" | tee "$WORK/ss.out"
PUBLIC=$(awk '{print $4}' "$WORK/ss.out" | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | sed 's/.*://' | sort -un | tr '\n' ' ')
echo "public TCP ports: $PUBLIC"
for p in $PUBLIC; do
  case $p in 22 | "$PORT") ;; 5000) fail "the test registry must listen on loopback only" ;; *) fail "unexpected public port $p" ;; esac
done
on /usr/local/bin/kubeify status

say "re-run is a no-op"
on "env $ENV /usr/local/bin/kubeify install $FLAGS --yes" | tee "$WORK/again.out"
grep -q "up to date" "$WORK/again.out" || fail "second install was not a no-op"

say "uninstall keeps data; reinstall reuses it (same master key, no new token)"
on "/usr/local/bin/kubeify uninstall --yes"
on "docker volume inspect kubeify-postgres-data >/dev/null && test -f /etc/kubeify/secrets/master-key" || fail "data removed without --purge"
on "env $ENV /usr/local/bin/kubeify install $FLAGS --yes" | tee "$WORK/reinstall.out"
grep -q "kubeify_setup_" "$WORK/reinstall.out" && fail "reinstall printed a new setup token"
[ "$(on sha256sum /etc/kubeify/secrets/master-key)" = "$MK1" ] || fail "master key changed on reinstall"
curl -fsS --cacert "$WORK/ca.pem" "https://$PUBLIC_HOST:$PORT/api/v1/ready" >/dev/null || fail "not ready after reinstall"

say "a missing master key with existing data is refused"
on "mv /etc/kubeify/secrets/master-key $R/master-key.bak"
if on "env $ENV /usr/local/bin/kubeify install $FLAGS --yes" >"$WORK/refuse.out" 2>&1; then
  fail "install must refuse without the master key"
fi
grep -q "will not create a new one" "$WORK/refuse.out" || { cat "$WORK/refuse.out"; fail "wrong refusal"; }
on "mv $R/master-key.bak /etc/kubeify/secrets/master-key"
echo "refused as expected; key restored"

say "uninstall --purge removes everything Kubeify created"
on "/usr/local/bin/kubeify uninstall --yes --purge"
on "test -z \"\$(docker ps -aq --filter label=dev.kubeify.instance=kubeify)\" && test -z \"\$(docker volume ls -q --filter label=dev.kubeify.instance=kubeify)\" && test -z \"\$(docker network ls -q --filter label=dev.kubeify.instance=kubeify)\" && test ! -e /etc/kubeify" \
  || fail "something was left behind"

# cleanup_remote also purges packages the installer added (e.g.
# wireguard-tools) so the test server ends as it started.
cleanup_remote
trap - EXIT
on "echo nft ruleset after: \$(nft -s list ruleset 2>/dev/null | sha256sum); ss -ltnH | awk '{print \$4}' | tr '\n' ' '; echo; docker ps -a --format '{{.Names}}' | grep -c kubeify || true"
say "PASS"
