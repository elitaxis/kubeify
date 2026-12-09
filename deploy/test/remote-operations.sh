#!/bin/sh
# Phase 3 operations, real-server test over SSH.
#
#   deploy/test/remote-operations.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary>
#
# The target must be a DISPOSABLE server. Like remote-deploy.sh it signs a
# release manifest with a throwaway key (never the real release key), serves
# the images from a temporary loopback registry on the server and installs
# the control plane with install.sh. Then, through the API:
#   - a one-click Postgres and an app (Postgres client image) that reaches it
#     by name through `${{ db.DATABASE_URL }}`, checked by a cron job run;
#   - live logs over WebSocket and historical search (the app's secret is
#     scrubbed);
#   - a container terminal over WebSocket (command, output, exit status,
#     audit row) and a host shell (re-authentication, ticket);
#   - a scheduled cron run;
#   - the database exposed publicly (reachable from this machine, the host
#     firewall lists the port) and un-exposed again (closed);
#   - `kubeify uninstall --yes --purge`: workloads removed, data volumes kept,
#     then `--delete-workload-volumes`; only the server's pre-existing
#     containers remain.
set -eu

[ $# -eq 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-operations-test"
R=/root/kubeify-remote-operations-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
PG_CLIENT=mirror.gcr.io/library/postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443
PASSWORD="correct horse battery staple 1"
SECRET="vps3-ops-secret-0451"

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R sh -s" <<'EOF' || true
/usr/local/bin/kubeify uninstall --yes --purge --delete-workload-volumes >/dev/null 2>&1 || true
for c in $(docker ps -aq --filter label=kubeify.managed=true); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
for n in $(docker network ls -q --filter label=kubeify.managed=true); do docker network rm "$n" >/dev/null 2>&1 || true; done
for v in $(docker volume ls -q --filter label=kubeify.managed=true); do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
docker rm -f -v kubeify-remote-test-registry >/dev/null 2>&1 || true
if [ -f "$R/images-before" ]; then
  docker images --format '{{.ID}}' | sort -u | comm -13 "$R/images-before" - | while read -r id; do
    docker rmi -f "$id" >/dev/null 2>&1 || true
  done
fi
if [ -f "$R/volumes-before" ]; then
  docker volume ls -q | sort -u | comm -13 "$R/volumes-before" - | while read -r v; do
    docker volume rm -f "$v" >/dev/null 2>&1 || true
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
on "mkdir -p $R && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker volume ls -q | sort -u > $R/volumes-before && docker ps -a --format '{{.Names}}' | sort > $R/containers-before && cat $R/containers-before"
trap cleanup_remote EXIT
docker save "$SERVER_IMAGE" "$WEB_IMAGE" | gzip -1 | on "gunzip | docker load"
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
WSBASE="wss://$PUBLIC_HOST:$PORT"
JAR="$WORK/cookies"
api() { # <method> <path> [json] -> body; fails on HTTP errors
  csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" 2>/dev/null | tail -n 1)
  curl -fsS --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X "$1" \
    -H "Origin: $BASE" -H "X-CSRF-Token: ${csrf:-none}" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} "$BASE/api/v1$2"
}
ws() { # <path> <steps...>
  p=$1; shift
  python3 "$ROOT/deploy/test/ws.py" "$WSBASE/api/v1$p" --cacert "$WORK/ca.pem" --jar "$JAR" \
    --origin "$BASE" --timeout 60 "$@"
}
py() { python3 -c "import json, sys; d = json.load(sys.stdin); $1"; }
wait_for() { # <description> <seconds> <command...>
  what=$1; n=$2; shift 2; i=0
  until "$@"; do
    i=$((i + 1)); [ "$i" -lt "$n" ] || fail "timed out waiting for $what"; sleep 1
  done
}
wait_deployment() { # <id>
  i=0
  while :; do
    state=$(api GET "/deployments/$1" | py "print(d['deployment']['state'])")
    case $state in succeeded | failed | cancelled) break ;; esac
    i=$((i + 1)); [ "$i" -lt 600 ] || fail "deployment $1 stuck in $state"; sleep 1
  done
  api GET "/deployments/$1" | py "x = d['deployment']; print('#%s %s %s %ss' % (x['number'], x['trigger'], x['state'], x['duration_seconds']))"
  [ "$state" = succeeded ] || { api GET "/deployments/$1/logs" | py "[print('   |', l['line']) for l in d['items']]"; fail "deployment $1 $state"; }
}
wait_run() { # <run id> -> prints state
  i=0
  while :; do
    st=$(api GET "/cron-runs/$1" | py "print(d['state'])")
    case $st in queued | running) ;; *) break ;; esac
    i=$((i + 1)); [ "$i" -lt 300 ] || fail "run $1 stuck in $st"; sleep 1
  done
  echo "$st"
}
tcp_open() { python3 -c "import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)" "$PUBLIC_HOST" "$1" 2>/dev/null; }

say "first-admin setup; the control-plane host's agent comes online with Docker"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"$PASSWORD\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
cp_ready() { api GET /servers | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' and s['facts'] and s['facts']['docker']['state'] == 'running' for s in d) else 1)"; }
wait_for "the control-plane server online with Docker" 120 cp_ready
SERVER_ID=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane']][0])")
ORG=$(api GET /orgs | py "print((d['items'] if isinstance(d, dict) else d)[0]['id'])")
ENV_ID=$(api POST "/orgs/$ORG/projects" '{"name":"Ops"}' | py "print(d['environments'][0]['id'])")

say "one-click Postgres"
DB=$(api POST "/environments/$ENV_ID/databases" '{"name":"Main DB","slug":"db","engine":"postgres"}')
DB_ID=$(printf '%s' "$DB" | py "print(d['id'])")
printf '%s' "$DB" | py "c = d['connection']; print(d['engine'], d['version'], d['image']); print('   url', c['url']); print('   reference', c['reference']); assert d['public'] is False and c['password'] == '****'"
wait_deployment "$(api GET "/resources/$DB_ID/deployments" | py "print(d['items'][0]['id'])")"

say "an app that reaches the database by name"
APP=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Client\",\"slug\":\"client\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"image\",\"image\":\"$PG_CLIENT\"},\"command\":[\"sh\",\"-c\",\"i=0; while true; do i=\$((i+1)); echo \\\"tick \$i token=\$API_TOKEN\\\"; sleep 1; done\"],\"volumes\":[{\"name\":\"data\",\"path\":\"/data\"}],\"drain_seconds\":0,\"stop_grace_seconds\":2}}")
RID=$(printf '%s' "$APP" | py "print(d['id'])")
api POST "/resources/$RID/variables" "{\"name\":\"API_TOKEN\",\"value\":\"$SECRET\",\"secret\":true}" >/dev/null
# shellcheck disable=SC2016 # the ${{ }} reference is literal API input
api POST "/resources/$RID/variables" '{"name":"DATABASE_URL","value":"${{ db.DATABASE_URL }}"}' >/dev/null
wait_deployment "$(api POST "/resources/$RID/deploy" '{}' | py "print(d['id'])")"
# shellcheck disable=SC2016 # $DATABASE_URL and $API_TOKEN expand inside the cron container
JOB=$(api POST "/resources/$RID/cron-jobs" '{"name":"Check DB","schedule":"* * * * *","timezone":"Europe/Berlin","command":["sh","-c","psql \"$DATABASE_URL\" -tAc \"select 40+2\"; echo token=$API_TOKEN"],"timeout_seconds":60}')
JOB_ID=$(printf '%s' "$JOB" | py "print(d['id'])")
RUN=$(api POST "/cron-jobs/$JOB_ID/run" '{}' | py "print(d['id'])")
st=$(wait_run "$RUN")
api GET "/cron-runs/$RUN/logs" | py "[print('   |', l['stream'], l['line']) for l in d['lines']]" | tee "$WORK/run.txt"
[ "$st" = succeeded ] || fail "the run-now job $st"
grep -q '| stdout 42$' "$WORK/run.txt" || fail "the app's job did not reach Postgres by name"
grep -q "token=\[redacted\]" "$WORK/run.txt" || fail "job output not masked"
! grep -q "$SECRET" "$WORK/run.txt" || fail "secret leaked into job output"

say "live logs over WebSocket"
ws "/resources/$RID/logs/live?tail=3&stream=stdout" "expect:token=[redacted]" "wait:2" >"$WORK/live.txt" || { cat "$WORK/live.txt"; fail "no live logs"; }
head -c 600 "$WORK/live.txt"; echo
! grep -q "$SECRET" "$WORK/live.txt" || fail "secret leaked into live logs"
api GET "/resources/$RID/logs?q=tick&limit=3" | py "[print('   ', l['at'], l['container'], l['line']) for l in d['items']]; assert len(d['items']) == 3"
api GET "/resources/$RID/logs?q=$SECRET" | py "assert d['items'] == [], d"

say "container terminal over WebSocket"
# shellcheck disable=SC2016 # the command runs in the remote terminal
ws "/resources/$RID/terminal?cols=100&rows=30" 'expect:"opened"' 'send:stty size; echo kube$((40+2)); ls -la /data; exit 3\n' "expect:kube42" 'expect:"closed"' >"$WORK/term.txt" || { cat "$WORK/term.txt"; fail "terminal"; }
grep -q '"exit_code":3' "$WORK/term.txt" || { cat "$WORK/term.txt"; fail "no exit status 3"; }
grep -q '30 100' "$WORK/term.txt" || fail "terminal size not applied"
sleep 2
api GET "/orgs/$ORG/terminal-sessions" | py "s = d['items'][0]; print('   session', s['id'], s['user_label'], s['container'], s['state'], 'in', s['bytes_in'], 'out', s['bytes_out'], 'exit', s['exit_code'], s['duration_seconds'], 's'); assert s['state'] == 'closed' and s['exit_code'] == 3"
api GET "/orgs/$ORG/audit?action=terminal.*" | py "print('   audit:', sorted({e['action'] for e in d['items']}))"

say "host shell (re-authentication, single-use ticket)"
TICKET=$(api POST "/servers/$SERVER_ID/host-shell/tickets" "{\"current_password\":\"$PASSWORD\"}" | py "print(d['ticket'])")
# shellcheck disable=SC2016 # the command runs in the remote host shell
ws "/servers/$SERVER_ID/host-shell?ticket=$TICKET&cols=100&rows=30" 'expect:"opened"' 'send:echo host-$(hostname)-$(id -u); exit 0\n' 'expect:"closed"' >"$WORK/host.txt" || { cat "$WORK/host.txt"; fail "host shell"; }
grep -q "host-.*-0" "$WORK/host.txt" || { cat "$WORK/host.txt"; fail "host shell did not run as root"; }
if ws "/servers/$SERVER_ID/host-shell?ticket=$TICKET" 'expect:"opened"' >/dev/null 2>&1; then fail "a used ticket opened a shell"; fi
echo "   host shell ran as root; the ticket cannot be reused"

say "a scheduled run (cron, Europe/Berlin)"
sched() { api GET "/cron-jobs/$JOB_ID/runs" | py "sys.exit(0 if any(r['trigger'] == 'schedule' and r['state'] == 'succeeded' for r in d['items']) else 1)"; }
wait_for "a scheduled run" 150 sched
api GET "/cron-jobs/$JOB_ID/runs" | py "[print('   ', r['trigger'], r['state'], r['exit_code'], r['duration_ms'], 'ms', r['slot_at']) for r in d['items'][:4]]"
api PATCH "/cron-jobs/$JOB_ID" '{"enabled":false}' >/dev/null

say "expose the database publicly, then take it off again"
EXP=$(api PUT "/databases/$DB_ID/exposure" '{"public":true,"confirm":"db"}')
printf '%s' "$EXP" | py "print('   warning:', d['warning'][:80], '...')"
wait_deployment "$(printf '%s' "$EXP" | py "print(d['deployment_id'])")"
PUB=$(api GET "/databases/$DB_ID" | py "print(d['connection']['public_port'])")
echo "   public port $PUB"
wait_for "the public port reachable from this machine" 60 tcp_open "$PUB"
on "nft list ruleset 2>/dev/null | grep -w $PUB" || fail "the host firewall does not list port $PUB"
api POST "/databases/$DB_ID/connection/reveal" '{}' | py "print('   public url', d['connection']['public_url'].split('@')[1])"
UNEXP=$(api PUT "/databases/$DB_ID/exposure" '{"public":false}')
wait_deployment "$(printf '%s' "$UNEXP" | py "print(d['deployment_id'])")"
closed() { ! tcp_open "$PUB"; }
wait_for "the public port closed" 60 closed
if on "nft list ruleset 2>/dev/null | grep -qw $PUB"; then fail "port $PUB still in the firewall"; fi
echo "   port $PUB closed and gone from the firewall"
RUN2=$(api POST "/cron-jobs/$JOB_ID/run" '{}' | py "print(d['id'])")
[ "$(wait_run "$RUN2")" = succeeded ] || fail "the database is unreachable by name after the redeploys"

say "uninstall --yes --purge: workloads go, data volumes stay"
on "docker ps -a --format '{{.Names}}' | sort" | sed 's/^/   before: /'
on "/usr/local/bin/kubeify uninstall --yes --purge" | tee "$WORK/purge.txt"
grep -q "Kubeify-managed workloads on this server" "$WORK/purge.txt" || fail "no workload listing"
# The test's own temporary registry is removed by the cleanup below.
on "docker ps -a --format '{{.Names}}' | grep -vx kubeify-remote-test-registry | sort" >"$WORK/after.txt"
on "cat $R/containers-before" >"$WORK/before.txt"
diff "$WORK/before.txt" "$WORK/after.txt" || fail "containers other than the pre-existing ones remain"
echo "   only the pre-existing containers remain: $(tr '\n' ' ' <"$WORK/after.txt")"
KEPT=$(on "docker volume ls -q --filter label=kubeify.managed=true | wc -l")
[ "$KEPT" -gt 0 ] || fail "workload data volumes were deleted without confirmation"
echo "   $KEPT workload volume(s) kept"
on "/usr/local/bin/kubeify uninstall --yes --purge --delete-workload-volumes" | tail -n 8
[ "$(on "docker volume ls -q --filter label=kubeify.managed=true | wc -l")" = 0 ] || fail "workload volumes remain"

cleanup_remote
trap - EXIT
say "the server after cleanup"
on "docker ps -a --format '{{.Names}}'; docker volume ls -q; docker network ls --format '{{.Name}}' | grep -c kubeify || true; ss -ltnH | awk '{print \$4}' | tr '\n' ' '; echo"
say "PASS"
