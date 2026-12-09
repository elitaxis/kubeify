#!/bin/sh
# End-to-end test of install.sh and the kubeify installer on a DISPOSABLE host
# (a CI runner, or a throwaway VM/container with Docker). It really installs
# Kubeify (/usr/local/bin, /etc/kubeify, /var/log/kubeify, Docker objects),
# repairs it, uninstalls it keeping data, reinstalls, then purges everything.
# Never run it on a workstation (decision D3).
#
#   KUBEIFY_E2E_DISPOSABLE_HOST=1 deploy/ci/install-e2e.sh <server-image> <kubeify-binary> [<kubeify-agent-binary>]
#
# The server image carries the dashboard (there is no web image).
#
# With the agent binary, the release mirror carries it too: the installer
# enrolls this host's own agent when systemd runs here, and a second
# "server" in a container joins through the 443 TLS passthrough (join token
# issued inside the server container), connects over mTLS and reports facts
# and metrics.
#
# Runs as a normal user with passwordless sudo and Docker access. A local
# registry on 127.0.0.1:5000 stands in for ghcr.io/Docker Hub (exercising
# --registry), and a file:// mirror signed with a throwaway minisign key
# (manifest and SHA256SUMS; install.sh runs from a copy embedding that key)
# stands in for GitHub Releases (exercising KUBEIFY_DOWNLOAD_URL and the
# development-build --dev-trust-key path). Needs: docker, curl, jq, openssl,
# sudo and `cargo xtask` (override with XTASK=/path/to/xtask).
set -eu

[ "${KUBEIFY_E2E_DISPOSABLE_HOST:-}" = "1" ] || {
  echo "refusing to run: this installs and removes Kubeify on this machine." >&2
  echo "Set KUBEIFY_E2E_DISPOSABLE_HOST=1 only on a throwaway host." >&2
  exit 2
}
[ $# -eq 2 ] || [ $# -eq 3 ] || {
  echo "usage: $0 <server-image> <kubeify-binary> [<kubeify-agent-binary>]" >&2
  exit 2
}
SERVER_IMAGE=$1
BIN=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
AGENT_BIN=
if [ $# -eq 3 ]; then AGENT_BIN=$(cd "$(dirname "$3")" && pwd)/$(basename "$3"); fi
NODE_IMAGE=mirror.gcr.io/library/alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
XTASK=${XTASK:-cargo xtask}
REG=127.0.0.1:5000
PORT=${KUBEIFY_E2E_PORT:-8443}
WORK=$(mktemp -d)
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
MIRROR="$WORK/mirror"
REL="$MIRROR/download/v$VERSION"

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
cleanup() {
  sudo /usr/local/bin/kubeify uninstall --yes --purge >/dev/null 2>&1 || true
  docker rm -f kubeify-e2e-registry kubeify-e2e-node >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

say "local registry on $REG"
docker run -d --name kubeify-e2e-registry -p "$REG:5000" \
  mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c >/dev/null
i=0
until curl -fsS "http://$REG/v2/" >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || fail "registry did not start"
  sleep 1
done

push() { # <local-image> <repository path> -> prints digest
  docker tag "$1" "$REG/$2:e2e"
  docker push -q "$REG/$2:e2e" >/dev/null
  docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REG/$2:e2e" \
    | grep "^$REG/$2@" | head -n 1 | cut -d @ -f 2
}
say "push Kubeify images"
SERVER_DIGEST=$(push "$SERVER_IMAGE" elitaxis/kubeify-server)
[ -n "$SERVER_DIGEST" ] || fail "could not determine the pushed digest"

say "mirror pinned third-party images (digests unchanged)"
for dep in postgres traefik; do
  repo=$(jq -r ".dependencies.$dep.repository" "$ROOT/deploy/release/release.json")
  tag=$(jq -r ".dependencies.$dep.tag" "$ROOT/deploy/release/release.json")
  digest=$(jq -r ".dependencies.$dep.digest" "$ROOT/deploy/release/release.json")
  path=${repo#docker.io/}
  docker buildx imagetools create -t "$REG/$path:$tag" "mirror.gcr.io/$path@$digest"
  got=$(docker buildx imagetools inspect "$REG/$path:$tag" --format '{{json .Manifest}}' | jq -r .digest)
  [ "$got" = "$digest" ] || fail "$dep digest changed while mirroring ($got != $digest)"
done

say "signed release mirror for $VERSION"
mkdir -p "$REL"
cp "$BIN" "$REL/kubeify-x86_64-unknown-linux-musl"
if [ -n "$AGENT_BIN" ]; then cp "$AGENT_BIN" "$REL/kubeify-agent-x86_64-unknown-linux-musl"; fi
cp "$ROOT/deploy/install/install.sh" "$REL/install.sh"
(cd "$ROOT" && $XTASK keygen --out "$WORK/key" --unencrypted)
(cd "$ROOT" && $XTASK release-manifest --version "$VERSION" --dist "$REL" --allow-missing \
  --server-image "ghcr.io/elitaxis/kubeify-server@$SERVER_DIGEST" --out "$REL/manifest.json")
(cd "$ROOT" && MINISIGN_SECRET_KEY=$(cat "$WORK/key/minisign.key") \
  $XTASK sign-manifest --manifest "$REL/manifest.json" --pubkey "$WORK/key/minisign.pub")
(cd "$REL" && sha256sum kubeify-x86_64-unknown-linux-musl install.sh manifest.json manifest.json.minisig > SHA256SUMS)
(cd "$ROOT" && MINISIGN_SECRET_KEY=$(cat "$WORK/key/minisign.key") \
  $XTASK sign-sums --file "$REL/SHA256SUMS" --version "$VERSION" --pubkey "$WORK/key/minisign.pub")
# install.sh trusts only the release key: run a copy that embeds the
# throwaway key instead (the mirror keeps serving the real script).
TEST_PUBKEY=$(sed -n 2p "$WORK/key/minisign.pub")
mkdir -p "$WORK/script"
sed "s|^RELEASE_PUBKEY=.*|RELEASE_PUBKEY='$TEST_PUBKEY'|" "$ROOT/deploy/install/install.sh" >"$WORK/script/install.sh"
grep -q "^RELEASE_PUBKEY='$TEST_PUBKEY'\$" "$WORK/script/install.sh" || fail "could not put the test key into install.sh"

ARGS="--yes --registry $REG --dev-trust-key $WORK/key/minisign.pub --host 127.0.0.1 --port $PORT"
# With --yes the installer confirms the host firewall only with proof that
# SSH stays reachable (an SSH session's port, or sshd -T agreeing with its
# listening sockets). A CI runner is not an SSH session, so the change stays
# armed to revert in 180 s. Nobody uses SSH here: do what the installer tells
# the admin to (confirm, then re-run `kubeify install` to record it). Any
# other unconfirmed state is left alone and fails `kubeify status`.
confirm_firewall() {
  if grep -q "firewall is applied but NOT confirmed: --yes could not prove that your SSH port stays open" "$1"; then
    say "confirm the host firewall (no SSH session on this runner) and record it"
    sudo /usr/local/bin/kubeify-agent firewall confirm || fail "kubeify-agent firewall confirm"
    # shellcheck disable=SC2086 # ARGS is a list of flags
    sudo /usr/local/bin/kubeify install $ARGS --download-url "file://$MIRROR" \
      || fail "the re-run that records the confirmed firewall"
  fi
}
say "fresh install through install.sh"
# shellcheck disable=SC2086 # ARGS is a list of flags
sudo env KUBEIFY_DOWNLOAD_URL="file://$MIRROR" KUBEIFY_NO_COSIGN=1 \
  sh "$WORK/script/install.sh" --version "$VERSION" $ARGS 2>&1 | tee "$WORK/install.out"
grep -q "SHA256SUMS signed by the Kubeify release key (release $VERSION)" "$WORK/install.out" \
  || fail "install.sh did not check the SHA256SUMS signature"
grep -q "is running" "$WORK/install.out" || fail "install did not report success"
confirm_firewall "$WORK/install.out"

say "dashboard over HTTPS with the printed fingerprint"
# shellcheck disable=SC2024 # read as root, write the copy as this user
sudo cat /etc/kubeify/traefik/certs/bootstrap.crt > "$WORK/ca.pem"
want=$(openssl x509 -in "$WORK/ca.pem" -noout -fingerprint -sha256 | cut -d = -f 2)
grep -q "$want" "$WORK/install.out" || fail "printed fingerprint does not match the served certificate ($want)"
for path in /api/v1/health /api/v1/ready /; do
  curl -fsS --cacert "$WORK/ca.pem" -o /dev/null -w "%{http_code} $path\n" "https://localhost:$PORT$path" \
    || fail "GET $path"
done
sudo /usr/local/bin/kubeify status || fail "status reports problems"
sudo stat -c '%a %U %n' /etc/kubeify /etc/kubeify/install.json /etc/kubeify/secrets/postgres/password
[ "$(sudo stat -c %a /etc/kubeify)" = 700 ] || fail "/etc/kubeify must be 0700"
published=$(docker ps --filter label=dev.kubeify.instance=kubeify --format '{{.Names}} {{.Ports}}' | grep -c -- '->' || true)
[ "$published" = 1 ] || fail "only Traefik may publish ports (found $published)"

if [ -n "$AGENT_BIN" ]; then
  psql_q() { docker exec kubeify-postgres psql -U kubeify -d kubeify -tAc "$1"; }
  if [ -d /run/systemd/system ]; then
    say "this host's own agent was enrolled by the installer"
    systemctl is-active --quiet kubeify-agent || fail "kubeify-agent.service is not active"
    sudo /usr/local/bin/kubeify-agent status
    [ "$(psql_q "select count(*) from servers where is_control_plane and status = 'online'")" = 1 ] \
      || fail "the control-plane host is not an online server"
  fi
  say "a server in a container joins through the 443 passthrough"
  JOIN=$(docker exec kubeify-server /usr/local/bin/kubeify-server agent issue-join-token --name e2e-node --json)
  NODE_TOKEN=$(printf '%s\n' "$JOIN" | jq -r 'select(.token != null) | .token' | tail -n 1)
  case $NODE_TOKEN in kbj1_*) ;; *) fail "no join token from kubeify-server: $JOIN" ;; esac
  GW=$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
  docker run -d --name kubeify-e2e-node -e KUBEIFY_JOIN_TOKEN="$NODE_TOKEN" -e GW="$GW" \
    -v "$AGENT_BIN:/usr/local/bin/kubeify-agent:ro" "$NODE_IMAGE" \
    sh -c 'kubeify-agent enroll --server "$GW:443" && exec kubeify-agent run' >/dev/null
  i=0
  until [ "$(psql_q "select status from servers where name = 'e2e-node'")" = online ]; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { docker logs kubeify-e2e-node; fail "the containerized server did not come online"; }
    sleep 1
  done
  i=0
  until [ "$(psql_q "select count(*) from server_metrics m join servers s on s.id = m.server_id where s.name = 'e2e-node'")" -ge 1 ] \
    && [ "$(psql_q "select facts is not null from servers where name = 'e2e-node'")" = t ]; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || fail "no facts/metrics from the containerized server"
    sleep 1
  done
  psql_q "select name, status, arch, os_id, agent_version, enrolled_from from servers order by enrolled_at"
  docker exec kubeify-e2e-node kubeify-agent status
  # The enrollment endpoint saw the client's address through PROXY v2, not Traefik's.
  [ "$(psql_q "select enrolled_from from servers where name = 'e2e-node'")" != "" ] || fail "no enrollment address"
  # A replayed token is refused.
  if docker run --rm -e KUBEIFY_JOIN_TOKEN="$NODE_TOKEN" -v "$AGENT_BIN:/usr/local/bin/kubeify-agent:ro" \
    "$NODE_IMAGE" kubeify-agent enroll --server "$GW:443" >/dev/null 2>&1; then
    fail "a used join token was accepted again"
  fi
  # Only the two SNI names are routed on 443: the API is not (Traefik 404).
  code=$(curl -sk --max-time 5 -o /dev/null -w '%{http_code}' "https://$GW:443/api/v1/health" || true)
  [ "$code" = 404 ] || [ "$code" = 000 ] || fail "443 served the API (HTTP $code) for a name other than the agent endpoints"
  docker rm -f kubeify-e2e-node >/dev/null
fi

say "setup token printed once (only its hash stored); master key is a 0400 file"
TOKEN=$(sed -n 's/^ *Setup token: \(kubeify_setup_[a-z2-7]*\)$/\1/p' "$WORK/install.out")
[ -n "$TOKEN" ] || fail "no setup token printed"
[ "$(sudo cat /etc/kubeify/secrets/server/setup-token-hash)" = "$(printf '%s' "$TOKEN" | sha256sum | cut -d ' ' -f 1)" ] \
  || fail "stored setup-token hash does not match the printed token"
if sudo grep -q kubeify_setup_ /var/log/kubeify/install.log; then fail "the setup token leaked into the install log"; fi
[ "$(sudo stat -c %a /etc/kubeify/secrets/master-key)" = 400 ] || fail "master key must be 0400"
MASTER_KEY=$(sudo sha256sum /etc/kubeify/secrets/master-key)

say "re-run is a no-op"
# shellcheck disable=SC2086
sudo /usr/local/bin/kubeify install $ARGS --download-url "file://$MIRROR" | tee "$WORK/again.out"
grep -q "up to date" "$WORK/again.out" || fail "second install was not a no-op"

say "the dashboard is served by kubeify-server (static pages, CSP nonce, id routes)"
[ -z "$(docker ps -aq --filter name=^/kubeify-web$)" ] || fail "a kubeify-web container exists"
curl -fsS --cacert "$WORK/ca.pem" -D "$WORK/page.h" -o "$WORK/page.html" "https://localhost:$PORT/projects/0198c1f0-aaaa-7000-8000-000000000001"
nonce=$(tr -d '\r' < "$WORK/page.h" | sed -n "s/^content-security-policy:.*'nonce-\([^']*\)'.*/\1/Ip")
[ -n "$nonce" ] || fail "no CSP nonce on the dashboard page"
grep -q "<script nonce=\"$nonce\"" "$WORK/page.html" || fail "the page's scripts lack the CSP nonce"
tr -d '\r' < "$WORK/page.h" | grep -qi '^cache-control: no-cache' || fail "dashboard pages must not be cached"
[ "$(curl -sS --cacert "$WORK/ca.pem" -o /dev/null -w '%{http_code} %{redirect_url}' "https://localhost:$PORT/")" = "307 https://localhost:$PORT/projects" ] \
  || fail "/ does not redirect to /projects"

say "repair after a container is removed"
docker rm -f kubeify-traefik >/dev/null
# shellcheck disable=SC2086
sudo /usr/local/bin/kubeify install $ARGS --download-url "file://$MIRROR"
sudo /usr/local/bin/kubeify status

say "uninstall keeps data; reinstall reuses it"
sudo /usr/local/bin/kubeify uninstall --yes
docker volume inspect kubeify-postgres-data >/dev/null || fail "data volume was removed without --purge"
[ -z "$(docker ps -aq --filter label=dev.kubeify.instance=kubeify)" ] || fail "containers left after uninstall"
# shellcheck disable=SC2086
sudo /usr/local/bin/kubeify install $ARGS --download-url "file://$MIRROR" 2>&1 | tee "$WORK/reinstall.out"
grep -q "is running" "$WORK/reinstall.out" || fail "reinstall did not report success"
confirm_firewall "$WORK/reinstall.out"
sudo /usr/local/bin/kubeify status || fail "status reports problems after the reinstall"
curl -fsS --cacert "$WORK/ca.pem" "https://localhost:$PORT/api/v1/ready" >/dev/null || fail "not ready after reinstall"
[ "$(sudo sha256sum /etc/kubeify/secrets/master-key)" = "$MASTER_KEY" ] || fail "the master key changed on reinstall"

if [ -n "$AGENT_BIN" ] && [ -d /run/systemd/system ]; then
  say "uninstall --yes also removed the agent; the reinstall enrolled it again"
  systemctl is-active --quiet kubeify-agent || fail "kubeify-agent.service is not active after the reinstall"
fi

say "purge removes everything Kubeify created"
sudo /usr/local/bin/kubeify uninstall --yes --purge
[ -z "$(docker ps -aq --filter label=dev.kubeify.instance=kubeify)" ] || fail "containers left"
[ -z "$(docker volume ls -q --filter label=dev.kubeify.instance=kubeify)" ] || fail "volumes left"
[ -z "$(docker network ls -q --filter label=dev.kubeify.instance=kubeify)" ] || fail "networks left"
sudo test ! -e /etc/kubeify || fail "/etc/kubeify left behind"
sudo test ! -e /etc/kubeify-agent || fail "/etc/kubeify-agent left behind"
test ! -e /usr/local/bin/kubeify-agent || fail "the agent binary was left behind"

say "PASS"
