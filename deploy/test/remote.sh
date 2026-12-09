#!/bin/sh
# Real-server installer test over SSH, without publishing anything.
#
#   deploy/test/remote.sh <ssh-target> <public-host> <server-image> <web-image> <kubeify-binary> [<kubeify-agent-binary>]
#   (<web-image>: releases since the server image carries the dashboard ignore
#   it; pass the server image again. It is still listed in the manifest, which
#   1.1 requires.)
#   e.g. deploy/test/remote.sh root@test.example test.example kubeify-server:dev kubeify-web:dev \
#          target/p1/kubeify-x86_64-unknown-linux-musl target/p1/kubeify-agent-x86_64-unknown-linux-musl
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
#
# With the agent binary (Phase 2) it also checks that the installer enrolled
# the server's own agent, completes first-admin setup through the API,
# creates a join token through the API and joins a second "server": a
# privileged systemd container on the test server running install.sh join
# against the public 443 join endpoint. Then: online with facts and metrics,
# a ping routed through the command framework, removal (the agent is
# decommissioned and its certificate refused), `kubeify uninstall` on the
# node, and the agent identity surviving uninstall/reinstall of the control
# plane.
set -eu

[ $# -eq 5 ] || [ $# -eq 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=${6:-}
NODE=kubeify-remote-node
NODE_IMAGE=mirror.gcr.io/library/debian:13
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
docker rm -f -v kubeify-remote-test-registry kubeify-remote-node >/dev/null 2>&1 || true
if [ -f "$R/node-image-pulled" ]; then docker rmi mirror.gcr.io/library/debian:13 >/dev/null 2>&1 || true; fi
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
{ [ -n "$SERVER_DIGEST" ] && [ -n "$WEB_DIGEST" ]; } || fail "no digests from the server: $DIGESTS"
echo "server image $SERVER_DIGEST, web image $WEB_DIGEST"

REL="$WORK/mirror/download/v$VERSION"
mkdir -p "$REL"
cp "$BIN" "$REL/kubeify-x86_64-unknown-linux-musl"
if [ -n "$AGENT_BIN" ]; then cp "$AGENT_BIN" "$REL/kubeify-agent-x86_64-unknown-linux-musl"; fi
# install.sh trusts only the release key: the mirror serves a copy
# that trusts the throwaway key its SHA256SUMS is signed with.
sed "s|^RELEASE_PUBKEY=.*|RELEASE_PUBKEY='$(sed -n 2p "$WORK/key/minisign.pub")'|" \
  "$ROOT/deploy/install/install.sh" >"$REL/install.sh"
(cd "$ROOT" && cargo xtask release-manifest --version "$VERSION" --dist "$REL" --allow-missing \
  --server-image "ghcr.io/elitaxis/kubeify-server@$SERVER_DIGEST" \
  --web-image "ghcr.io/elitaxis/kubeify-web@$WEB_DIGEST" --out "$REL/manifest.json")
(cd "$ROOT" && MINISIGN_SECRET_KEY=$(cat "$WORK/key/minisign.key") \
  cargo xtask sign-manifest --manifest "$REL/manifest.json" --pubkey "$WORK/key/minisign.pub")
(cd "$REL" && sha256sum kubeify-*-unknown-linux-musl install.sh manifest.json manifest.json.minisig >SHA256SUMS)
(cd "$ROOT" && MINISIGN_SECRET_KEY=$(cat "$WORK/key/minisign.key") \
  cargo xtask sign-sums --file "$REL/SHA256SUMS" --version "$VERSION" --pubkey "$WORK/key/minisign.pub")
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

check_ports() {
  say "listening sockets on the server (only 22, $PORT and the 443 join endpoint may be public)"
  on "ss -ltnpH" | tee "$WORK/ss.out"
  PUBLIC=$(awk '{print $4}' "$WORK/ss.out" | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' | sed 's/.*://' | sort -un | tr '\n' ' ')
  echo "public TCP ports: $PUBLIC"
  for p in $PUBLIC; do
    case $p in 22 | "$PORT" | 443) ;; 5000) fail "the test registry must listen on loopback only" ;; *) fail "unexpected public port $p" ;; esac
  done
}
check_ports
on /usr/local/bin/kubeify status

if [ -n "$AGENT_BIN" ]; then
  BASE="https://$PUBLIC_HOST:$PORT"
  JAR="$WORK/cookies"
  api() { # <method> <path> [json] -> body; fails on HTTP errors
    csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" 2>/dev/null | tail -n 1)
    curl -fsS --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X "$1" \
      -H "Origin: $BASE" -H "X-CSRF-Token: ${csrf:-none}" -H 'Content-Type: application/json' \
      ${3:+--data "$3"} "$BASE/api/v1$2"
  }
  # JSON from stdin through Python (no jq needed on this machine).
  py() { python3 -c "import json, sys; d = json.load(sys.stdin); $1"; }
  wait_for() { # <description> <seconds> <command...>
    what=$1; n=$2; shift 2; i=0
    until "$@"; do
      i=$((i + 1)); [ "$i" -lt "$n" ] || fail "timed out waiting for $what"; sleep 1
    done
  }

  say "the installer enrolled this server's own agent"
  on "systemctl is-active kubeify-agent && kubeify-agent status && kubeify-agent self-check"
  on "stat -c '%a %U %n' /etc/kubeify-agent /etc/kubeify-agent/identity /etc/kubeify-agent/identity/node.key /etc/kubeify-agent/agent.toml"
  [ "$(on stat -c %a /etc/kubeify-agent/identity/node.key)" = 600 ] || fail "node key must be 0600"

  say "first-admin setup through the API (session cookie + CSRF)"
  api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"correct horse battery staple 1\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
  cp_online() { api GET /servers | py "sys.exit(0 if len([s for s in d if s['is_control_plane'] and s['status'] == 'online' and s['facts'] and s['metrics']]) == 1 else 1)"; }
  wait_for "the control-plane server online with facts and metrics" 90 cp_online
  api GET /servers | py "[print(s['name'], s['status'], 'control-plane' if s['is_control_plane'] else '-', '|', s['facts']['os']['pretty_name'], s['facts']['os']['kernel'], '| docker', s['facts']['docker']['version'], '| cpu %', s['metrics']['cpu_percent'], '| mem', s['facts']['memory_total_bytes'], '| cert until', s['cert_not_after']) for s in d]"
  CP_ID=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane']][0])")

  say "join token through the API and a second server (privileged systemd container on the test server)"
  api POST /join-tokens '{"server_name":"node-2","labels":{"role":"builder"}}' >"$WORK/join.json"
  py "print('expires_at', d['expires_at'], '| ca', d['ca_fingerprint'], '| join', d['join_address']); print(d['command'].replace(d['secret'], 'kbj1_[redacted]'))" <"$WORK/join.json"
  NODE_TOKEN=$(py "print(d['secret'])" <"$WORK/join.json")
  py "print(d['command'])" <"$WORK/join.json" | grep -q "join --token '$NODE_TOKEN' --server '$PUBLIC_HOST:443'" \
    || fail "the join command does not carry the token and the 443 join address"
  on "{ docker image inspect $NODE_IMAGE >/dev/null 2>&1 || { docker pull -q $NODE_IMAGE >/dev/null && touch $R/node-image-pulled; }; } && docker run -d --name $NODE --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock $NODE_IMAGE \
    sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv curl ca-certificates openssl >/dev/null && exec /sbin/init' >/dev/null"
  wait_for "systemd in the node container" 180 on "docker exec $NODE test -d /run/systemd/system"
  on "docker cp $R/mirror $NODE:/mirror && docker cp $R/key $NODE:/key"
  # Exactly the dashboard's command, with the release source pointed at the test mirror.
  on "docker exec -e KUBEIFY_DOWNLOAD_URL=file:///mirror -e KUBEIFY_NO_COSIGN=1 $NODE \
    sh /mirror/download/v$VERSION/install.sh --version $VERSION join --token '$NODE_TOKEN' \
    --server '$PUBLIC_HOST:443' --dev-trust-key /key/minisign.pub" | tee "$WORK/join.out"
  grep -q "joined Kubeify as node-2" "$WORK/join.out" || fail "join did not report success"
  node_online() { api GET /servers | py "sys.exit(0 if len([s for s in d if s['name'] == 'node-2' and s['status'] == 'online' and s['facts']]) == 1 else 1)"; }
  wait_for "node-2 online" 60 node_online
  NODE_ID=$(api GET /servers | py "print([s['id'] for s in d if s['name'] == 'node-2'][0])")
  api GET "/servers/$NODE_ID" | py "print(d['name'], d['status'], d['labels'], '| from', d['enrolled_from'], '|', d['facts']['os']['pretty_name'], '| docker', d['facts']['docker']['state'])"
  api POST "/servers/$NODE_ID/ping" '{}' | py "print('ping', d)"
  api GET "/servers/$CP_ID/events" | py "[print(e['at'], e['kind'], '-', e['message']) for e in d]"
  on "docker exec $NODE sh -c 'systemctl is-active kubeify-agent && kubeify-agent status && stat -c \"%a %n\" /etc/kubeify-agent/identity/node.key'"
  # Re-running join on a joined server changes nothing.
  on "docker exec -e KUBEIFY_DOWNLOAD_URL=file:///mirror $NODE kubeify join --token '$NODE_TOKEN' --dev-trust-key /key/minisign.pub" | grep -q "Nothing to do" \
    || fail "a second join was not a no-op"
  check_ports

  say "removing node-2 revokes it: the agent is decommissioned and stays stopped"
  api DELETE "/servers/$NODE_ID" '{"confirm":"node-2"}' >/dev/null
  wait_for "the node agent to stop" 30 on "docker exec $NODE sh -c '! systemctl is-active --quiet kubeify-agent'"
  on "docker exec $NODE kubeify-agent status" | tee "$WORK/node-status.out"
  grep -q "Decommissioned" "$WORK/node-status.out" || fail "the node agent was not decommissioned"
  on "docker exec $NODE test ! -e /etc/kubeify-agent/identity/node.key" || fail "the node identity was not deleted"
  on "docker exec $NODE kubeify uninstall --yes" | tail -n 3
  on "docker exec $NODE sh -c 'test ! -e /usr/local/bin/kubeify-agent && test ! -e /etc/kubeify-agent && test ! -e /etc/systemd/system/kubeify-agent.service'" \
    || fail "kubeify uninstall left agent files on the node"
  on "docker rm -f $NODE >/dev/null"
  api GET '/instance/audit?limit=100' | py "[print(e['action']) for e in d['items']]" | sort | uniq -c | grep -E 'server\.' || fail "no server audit events"
fi

say "re-run is a no-op"
on "env $ENV /usr/local/bin/kubeify install $FLAGS --yes" | tee "$WORK/again.out"
grep -q "up to date" "$WORK/again.out" || fail "second install was not a no-op"

say "uninstall keeps data; reinstall reuses it (same master key, no new token)"
on "/usr/local/bin/kubeify uninstall --yes"
on "docker volume inspect kubeify-postgres-data >/dev/null && test -f /etc/kubeify/secrets/master-key" || fail "data removed without --purge"
on "env $ENV /usr/local/bin/kubeify install $FLAGS --yes" | tee "$WORK/reinstall.out"
grep -q "kubeify_setup_" "$WORK/reinstall.out" && fail "reinstall printed a new setup token"
if [ -n "$AGENT_BIN" ]; then
  say "the control-plane host's agent kept its identity across uninstall/reinstall"
  same_cp() { api GET /servers | CP_ID=$CP_ID py "import os; c = [s for s in d if s['is_control_plane']]; sys.exit(0 if len(c) == 1 and c[0]['id'] == os.environ['CP_ID'] and c[0]['status'] == 'online' else 1)"; }
  wait_for "the same control-plane server online again" 60 same_cp
fi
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
