#!/bin/sh
# Phase 3 real-server test over SSH: Docker deployments end to end.
#
#   deploy/test/remote-deploy.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary>
#
# The target must be a DISPOSABLE server. Like remote.sh it signs a release
# manifest with a throwaway key (never the real release key), serves the
# images from a temporary loopback registry on the server and installs the
# control plane with install.sh. Then, through the API:
#   - first-admin setup; the control-plane host's agent comes online;
#   - a project and an nginx app with a published port and an HTTP health
#     check; deploy; reachable from this machine through the host firewall;
#   - app replicas cannot reach the mesh (control endpoint) through the host
#     firewall; a published port another program holds fails only its own
#     deploy while the edge keeps serving the others;
#   - scale to 2;
#   - rolling update to a new image under two probe loops (on the server and
#     from this machine), counting failed requests;
#   - rollback to the first deployment under the probe loops;
#   - delete (type the slug): the containers go;
# and finally uninstall --purge and removal of everything it created
# (workload containers, the edge/probe helpers, networks, volumes, images it
# pulled, packages the installer added). Other containers are not touched.
set -eu

[ $# -eq 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-deploy-test"
R=/root/kubeify-remote-deploy-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
NGINX_OLD=mirror.gcr.io/library/nginx:1.28-alpine
NGINX_NEW=mirror.gcr.io/library/nginx:1.29-alpine
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R sh -s" <<'EOF' || true
touch "$R/stop-probe" 2>/dev/null
/usr/local/bin/kubeify uninstall --yes --purge >/dev/null 2>&1 || true
# Phase 3 objects (labelled kubeify.managed) the purge does not know yet.
for c in $(docker ps -aq --filter label=kubeify.managed=true); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
for n in $(docker network ls -q --filter label=kubeify.managed=true); do docker network rm "$n" >/dev/null 2>&1 || true; done
for v in $(docker volume ls -q --filter label=kubeify.managed=true); do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
docker rm -f -v kubeify-remote-test-registry >/dev/null 2>&1 || true
if [ -f "$R/images-before" ]; then
  docker images --format '{{.ID}}' | sort -u | comm -13 "$R/images-before" - | while read -r id; do
    docker rmi -f "$id" >/dev/null 2>&1 || true
  done
fi
if [ -f "$R/packages-before" ]; then
  added=$(dpkg-query -W -f='${Package}\n' 2>/dev/null | sort | comm -13 "$R/packages-before" -)
  if [ -n "$added" ]; then
    echo "removing packages the installer added: $added"
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get purge -y $added >/dev/null 2>&1 || true
  fi
fi
rm -rf "$R" /usr/local/bin/kubeify /var/log/kubeify /var/lib/kubeify-agent
echo "server cleaned"
EOF
}

say "throwaway signing key and release mirror ($VERSION) in $WORK"
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "record the server's state, copy images, start a temporary registry"
on "mkdir -p $R && : > $R/images-created && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker ps -a --format '{{.Names}}' > $R/containers-before && cat $R/containers-before"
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

REL="$WORK/mirror/download/v$VERSION"
mkdir -p "$REL"
cp "$BIN" "$REL/kubeify-x86_64-unknown-linux-musl"
cp "$AGENT_BIN" "$REL/kubeify-agent-x86_64-unknown-linux-musl"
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

FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --host $PUBLIC_HOST --port $PORT"
ENV="KUBEIFY_DOWNLOAD_URL=file://$R/mirror KUBEIFY_NO_COSIGN=1"

say "install through install.sh"
on "env $ENV LANG=C.UTF-8 sh $R/mirror/download/v$VERSION/install.sh --version $VERSION --yes $FLAGS" >"$WORK/install.out"
grep -q "is running" "$WORK/install.out" || { tail -n 30 "$WORK/install.out"; fail "install did not report success"; }
TOKEN=$(sed -n 's/^ *Setup token: \(kubeify_setup_[a-z2-7]*\)$/\1/p' "$WORK/install.out")
[ -n "$TOKEN" ] || fail "no setup token printed"
on cat /etc/kubeify/traefik/certs/bootstrap.crt >"$WORK/ca.pem"

BASE="https://$PUBLIC_HOST:$PORT"
JAR="$WORK/cookies"
api() { # <method> <path> [json] -> body; fails on HTTP errors
  csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" 2>/dev/null | tail -n 1)
  curl -fsS --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X "$1" \
    -H "Origin: $BASE" -H "X-CSRF-Token: ${csrf:-none}" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} "$BASE/api/v1$2"
}
py() { python3 -c "import json, sys; d = json.load(sys.stdin); $1"; }
wait_for() { # <description> <seconds> <command...>
  what=$1; n=$2; shift 2; i=0
  until "$@"; do
    i=$((i + 1)); [ "$i" -lt "$n" ] || fail "timed out waiting for $what"; sleep 1
  done
}
wait_deployment() { # <id> -> prints the final state line, fails unless succeeded
  i=0
  while :; do
    state=$(api GET "/deployments/$1" | py "print(d['deployment']['state'])")
    case $state in succeeded | failed | cancelled) break ;; esac
    i=$((i + 1)); [ "$i" -lt 600 ] || fail "deployment $1 stuck in $state"; sleep 1
  done
  api GET "/deployments/$1" | py "x = d['deployment']; print('#%s %s %s %ss image %s' % (x['number'], x['trigger'], x['state'], x['duration_seconds'], x['image_digest'])); [print('   ', s['stage'], s['state'], s['message']) for s in x['stages']]; x['state'] == 'succeeded' or print('    error:', x['error_code'], x['error_message'])"
  [ "$state" = succeeded ] || { api GET "/deployments/$1/logs" | py "[print('   |', l['line']) for l in d['items']]"; fail "deployment $1 $state"; }
}

say "first-admin setup; the control-plane host's agent comes online with Docker"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"correct horse battery staple 1\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
cp_ready() { api GET /servers | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' and s['facts'] and s['facts']['docker']['state'] == 'running' for s in d) else 1)"; }
wait_for "the control-plane server online with Docker" 120 cp_ready
ORG=$(api GET /orgs | py "print((d['items'] if isinstance(d, dict) else d)[0]['id'])")

say "project, environment and an nginx app with a published port"
ENV_ID=$(api POST "/orgs/$ORG/projects" '{"name":"Shop"}' | py "print(d['environments'][0]['id'])")
# shellcheck disable=SC2016 # the ${{ }} reference is literal API input
api POST "/environments/$ENV_ID/variables" '{"name":"GREETING","value":"hello ${{ KUBEIFY_RESOURCE }}"}' >/dev/null
RES=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Web\",\"slug\":\"web\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"image\",\"image\":\"$NGINX_OLD\"},\"ports\":[{\"container_port\":80,\"publish\":{}}],\"health_check\":{\"probe\":{\"type\":\"http\",\"port\":80,\"path\":\"/\"},\"interval_seconds\":2,\"timeout_seconds\":2,\"retries\":3},\"drain_seconds\":2}}")
RID=$(printf '%s' "$RES" | py "print(d['id'])")
APP_PORT=$(printf '%s' "$RES" | py "print(d['ports'][0]['host_port'])")
printf '%s' "$RES" | py "print('resource', d['slug'], 'on server', d['server_id'], 'published', d['ports'])"
api POST "/resources/$RID/variables" '{"name":"API_TOKEN","value":"vps3-secret-value","secret":true}' >/dev/null

say "deploy #1 ($NGINX_OLD)"
D1=$(api POST "/resources/$RID/deploy" '{}' | py "print(d['id'])")
wait_deployment "$D1"
wait_for "nginx through the edge router from this machine (host firewall)" 60 \
  curl -fsS -o /dev/null -m 5 "http://$PUBLIC_HOST:$APP_PORT/"
curl -sSI -m 5 "http://$PUBLIC_HOST:$APP_PORT/" | grep -i '^server:'
on "docker ps --filter label=kubeify.resource=$RID --format '{{.Names}} {{.Image}} {{.Status}}'"
on "docker inspect \$(docker ps -q --filter label=kubeify.resource=$RID) --format '{{range .Config.Env}}{{println .}}{{end}}'" | grep -E '^(GREETING|API_TOKEN)='
on "docker logs kubeify-edge 2>&1 | tail -n 5" || true

say "workloads never reach the mesh (host firewall)"
MESH=$(on "ip -4 -o addr show dev kubeify0" | awk '{print $4}' | cut -d / -f 1)
[ -n "$MESH" ] || fail "no mesh address on kubeify0"
REPLICA=$(on "docker ps -q --filter label=kubeify.resource=$RID | head -n 1")
on "nft list table inet kubeify" | grep "never reach the mesh" | sed 's/^/   /'
on "nc -z -w 3 $MESH 8445" || fail "the host cannot reach the control endpoint on its own mesh address"
echo "the host reaches the control endpoint on $MESH:8445"
OUT=$(on "docker exec $REPLICA sh -c 'nc -w 3 $PUBLIC_HOST $APP_PORT </dev/null >/dev/null 2>&1; echo rc=\$?'")
echo "replica -> $PUBLIC_HOST:$APP_PORT (control): $OUT"
[ "$OUT" = rc=0 ] || fail "the replica cannot open TCP connections at all ($OUT)"
OUT=$(on "docker exec $REPLICA sh -c 'nc -w 3 $MESH 8445 </dev/null >/dev/null 2>&1; echo rc=\$?'")
echo "replica -> $MESH:8445 (mesh control endpoint): $OUT"
[ "$OUT" != rc=0 ] || fail "an app replica reached the control endpoint on the mesh"

say "a published port another program holds fails only its own deploy"
BUSY=$((APP_PORT + 7))
on "ss -ltnH | awk '{print \$4}' | grep -q ':$BUSY\$'" && fail "port $BUSY is already in use on the server"
LATE=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Late\",\"slug\":\"late\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"image\",\"image\":\"$NGINX_OLD\"},\"ports\":[{\"container_port\":80,\"publish\":{\"host_port\":$BUSY}}]}}" | py "print(d['id'])")
# shellcheck disable=SC2016 # expanded remotely
on "nohup python3 -c 'import socket, time; s = socket.socket(); s.bind((\"0.0.0.0\", $BUSY)); s.listen(); time.sleep(300)' >/dev/null 2>&1 & echo \$! > $R/squatter.pid"
sleep 1
DL=$(api POST "/resources/$LATE/deploy" '{}' | py "print(d['id'])")
i=0
while :; do
  STATE=$(api GET "/deployments/$DL" | py "print(d['deployment']['state'])")
  case $STATE in succeeded | failed | cancelled) break ;; esac
  i=$((i + 1)); [ "$i" -lt 300 ] || fail "deployment $DL stuck in $STATE"; sleep 1
done
api GET "/deployments/$DL" | py "x = d['deployment']; print('late deploy:', x['state'], x['error_code'], x['error_message']); sys.exit(0 if x['state'] == 'failed' and x['error_code'] == 'host_port_in_use' else 1)" || fail "the occupied port did not fail its deploy cleanly"
[ "$(on "docker inspect -f '{{.State.Running}}' kubeify-edge")" = true ] || fail "the edge router is down"
curl -fsS -o /dev/null -m 5 "http://$PUBLIC_HOST:$APP_PORT/" || fail "the other published port stopped serving"
echo "the edge router keeps serving $APP_PORT"
on "kill \$(cat $R/squatter.pid) 2>/dev/null; rm -f $R/squatter.pid"
api DELETE "/resources/$LATE" '{"confirm":"late"}' >/dev/null
edge_without_busy() { ! on "docker inspect -f '{{index .Config.Labels \"kubeify.edge.ports\"}}' kubeify-edge" | grep -q "$BUSY/tcp"; }
wait_for "the edge router without port $BUSY" 120 edge_without_busy
wait_for "nginx through the edge router again" 60 curl -fsS -o /dev/null -m 5 "http://$PUBLIC_HOST:$APP_PORT/"

say "scale to 2"
D2=$(api POST "/resources/$RID/scale" '{"replicas":2}' | py "print(d['deployment']['id'])")
wait_deployment "$D2"
[ "$(on "docker ps -q --filter label=kubeify.resource=$RID | wc -l")" = 2 ] || fail "not 2 replicas"
api GET "/resources/$RID/containers" | py "s = d['status']; print(s['summary']); [print('   ', c['name'], c['state'], c['health'], 'cpu', c['cpu_percent'], 'mem', c['memory_bytes']) for c in s['containers']]"

start_probes() { # on the server (loopback) and from this machine (public address)
  # shellcheck disable=SC2016 # expanded remotely
  on "rm -f $R/stop-probe $R/probe.txt; nohup sh -c 'while [ ! -f $R/stop-probe ]; do curl -s -o /dev/null -m 5 -w \"%{http_code}\n\" http://127.0.0.1:$APP_PORT/ >> $R/probe.txt; sleep 0.02; done' >/dev/null 2>&1 &"
  rm -f "$WORK/stop-probe" "$WORK/probe.txt"
  (while [ ! -f "$WORK/stop-probe" ]; do curl -s -o /dev/null -m 5 -w '%{http_code}\n' "http://$PUBLIC_HOST:$APP_PORT/" >>"$WORK/probe.txt"; sleep 0.05; done) &
}
stop_probes() { # <label>
  sleep 2
  on "touch $R/stop-probe"
  touch "$WORK/stop-probe"
  sleep 2
  remote_total=$(on "wc -l < $R/probe.txt"); remote_bad=$(on "grep -vc '^200$' $R/probe.txt || true")
  local_total=$(wc -l <"$WORK/probe.txt"); local_bad=$(grep -vc '^200$' "$WORK/probe.txt" || true)
  echo "$1: server-side probe loop $remote_total requests, $remote_bad failed; external probe loop $local_total requests, $local_bad failed"
  echo "$1 remote=$remote_total/$remote_bad external=$local_total/$local_bad" >>"$WORK/probe-summary.txt"
  echo "  status codes (server side):"; on "sort $R/probe.txt | uniq -c"
  echo "  status codes (external):"; sort "$WORK/probe.txt" | uniq -c
  [ "$remote_bad" = 0 ] || fail "$1: failed requests on the server-side probe loop"
  [ "$local_bad" = 0 ] || fail "$1: failed requests on the external probe loop"
}

say "rolling update to $NGINX_NEW under probe loops"
SPEC=$(api GET "/resources/$RID" | py "s = d['spec']; s['source']['image'] = '$NGINX_NEW'; print(json.dumps({'spec': s}))")
api PATCH "/resources/$RID" "$SPEC" >/dev/null
api GET "/resources/$RID/deploy/preview" | py "print('preview changed:', d['changed'], json.dumps(d['diff'].get('spec', {})))"
start_probes
D3=$(api POST "/resources/$RID/deploy" '{}' | py "print(d['id'])")
wait_deployment "$D3"
stop_probes "rolling update"
curl -sSI -m 5 "http://$PUBLIC_HOST:$APP_PORT/" | grep -i '^server:'
api GET "/deployments/$D3/logs" | py "[print('   |', l['line']) for l in d['items']]" | tail -n 20

say "rollback to deployment #1 under probe loops"
start_probes
D4=$(api POST "/resources/$RID/rollback" "{\"deployment_id\":\"$D1\"}" | py "print(d['id'])")
wait_deployment "$D4"
stop_probes "rollback"
curl -sSI -m 5 "http://$PUBLIC_HOST:$APP_PORT/" | grep -i '^server:' | grep -q '1.28' || fail "not serving the rolled-back image"
api GET "/resources/$RID/deployments" | py "[print('   #%s %-8s %-9s %s' % (x['number'], x['trigger'], x['state'], (x['image_digest'] or '')[-20:])) for x in d['items']]"

say "remove the app (type the slug); its containers go"
api DELETE "/resources/$RID" '{"confirm":"web"}' >/dev/null
gone() { [ "$(on "docker ps -aq --filter label=kubeify.resource=$RID | wc -l")" = 0 ]; }
wait_for "the app's containers to be removed" 120 gone
if curl -fsS -o /dev/null -m 5 "http://$PUBLIC_HOST:$APP_PORT/" 2>/dev/null; then echo "(the port answers: edge HTTP fallback until purge)"; fi
api GET "/orgs/$ORG/audit?limit=200" | py "import collections; c = collections.Counter(e['action'] for e in d['items'] if e['action'].startswith(('resource.', 'deployment.', 'variable', 'secret'))); [print('   ', k, v) for k, v in sorted(c.items())]"

cleanup_remote
trap - EXIT
say "the server after cleanup"
on "docker ps -a --format '{{.Names}}' | sort > /tmp/kp3-after; docker ps -a --format '{{.Names}}'; docker network ls --format '{{.Name}}' | grep -c kubeify || true; docker volume ls -q | grep -c kubeify || true; ss -ltnH | awk '{print \$4}' | tr '\n' ' '; echo; rm -f /tmp/kp3-after"
cat "$WORK/probe-summary.txt"
say "PASS"
