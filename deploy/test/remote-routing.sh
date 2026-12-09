#!/bin/sh
# Phase 5 real-server test over SSH: domains through the edge router.
#
#   deploy/test/remote-routing.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary> [--staging-certs]
#
# The target must be a DISPOSABLE server. Like remote-deploy.sh it signs a
# release manifest with a throwaway key (never the real release key),
# serves the images from a temporary loopback registry on the server and
# installs the control plane with install.sh. Host names are sslip.io-style
# names of the server's public address (<name>.<ip-dashed>.sslip.io), so DNS
# resolves without any account. Then, from this machine:
#   - ACME is pointed at Let's Encrypt *staging* with automatic issuance off
#     right after setup (nothing ever reaches a production CA);
#   - two apps on several domains: Host routing on 80, HTTPS on 443 through
#     the installer's Traefik (SNI passthrough to kubeify-edge), the HTTP→HTTPS
#     and www→apex redirects, basic auth, an IP allowlist, the ACME
#     challenge route reaching the control plane's responder;
#   - the agents' join endpoint, the GitHub webhook route and the bootstrap
#     port keep working beside it;
#   - adding domains under probe loops (server side and external): zero
#     failed requests, same Traefik container;
#   - a rolling deploy through a domain under probe loops: zero failures;
#   - the panel domain on 443 (and its HTTP redirect), the bootstrap port
#     gate and the `kubeify-server admin open-bootstrap` recovery;
#   - with --staging-certs: automatic issuance from Let's Encrypt staging
#     through the HTTP-01 route, for an app domain and the panel domain,
#     checked on the wire;
#   - a raw TCP port published on the same edge (replaces the edge once;
#     the interruption is measured and reported);
# and finally uninstall --purge and removal of everything it created. Other
# containers are not touched.
#
# JOIN_PORT=0 (environment) installs with `--join-port 0`: the installer's
# Traefik does not publish 443, so kubeify-edge publishes it and must pass
# the panel domain through to the installer's Traefik (with PROXY v2, so the
# server still sees client addresses); the join endpoint is then only on the
# bootstrap port.
set -eu

[ $# -ge 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
STAGING=${7:-}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-routing-test"
R=/root/kubeify-remote-routing-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
NGINX_OLD=mirror.gcr.io/library/nginx:1.28-alpine
NGINX_NEW=mirror.gcr.io/library/nginx:1.29-alpine
WHOAMI=mirror.gcr.io/traefik/whoami:v1.11.0
LE_STAGING=https://acme-staging-v02.api.letsencrypt.org/directory
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

IP=$(getent ahostsv4 "$PUBLIC_HOST" | awk 'NR == 1 {print $1}')
[ -n "$IP" ] || fail "cannot resolve $PUBLIC_HOST"
D="$(printf '%s' "$IP" | tr . -).sslip.io"

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R sh -s" <<'EOF' || true
touch "$R/stop-probe" 2>/dev/null
/usr/local/bin/kubeify uninstall --yes --purge >/dev/null 2>&1 || true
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
docker volume prune -f >/dev/null 2>&1 || true
rm -rf "$R" /usr/local/bin/kubeify /var/log/kubeify /var/lib/kubeify-agent
echo "server cleaned"
EOF
}

say "throwaway signing key and release mirror ($VERSION) in $WORK; names under $D"
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "record the server's state, copy images, start a temporary registry"
on "mkdir -p $R && : > $R/images-created && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker ps -a --format '{{.Names}}' > $R/containers-before && cat $R/containers-before"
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

FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --host $PUBLIC_HOST --port $PORT${JOIN_PORT:+ --join-port $JOIN_PORT}"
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
api_status() { # <method> <path> [json] -> HTTP status only
  csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" 2>/dev/null | tail -n 1)
  curl -sS -o /dev/null -w '%{http_code}' --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X "$1" \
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
code() { # <url> [curl args...] -> status code
  u=$1; shift
  curl -sS -o /dev/null -m 10 -w '%{http_code}' "$@" "$u" || true
}

say "first-admin setup; ACME to Let's Encrypt staging, automatic issuance off"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"correct horse battery staple 1\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
api PUT /instance/acme "{\"directory_url\":\"$LE_STAGING\",\"auto_issue\":false}" | py "print('acme:', d.get('directory_url'), 'auto_issue', d.get('auto_issue'))"
cp_ready() { api GET /servers | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' and s['facts'] and s['facts']['docker']['state'] == 'running' for s in d) else 1)"; }
wait_for "the control-plane server online with Docker" 120 cp_ready
SERVER_ID=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane']][0])")
ORG=$(api GET /orgs | py "print((d['items'] if isinstance(d, dict) else d)[0]['id'])")
api PUT "/servers/$SERVER_ID/routing" "{\"public_address\":\"$IP\"}" | py "print('public address', d['public_address'])"

say "project, two apps, domains under $D"
ENV_ID=$(api POST "/orgs/$ORG/projects" '{"name":"Shop"}' | py "print(d['environments'][0]['id'])")
HEALTH='{"probe":{"type":"tcp","port":80},"interval_seconds":2,"timeout_seconds":2,"retries":3}'
WHO=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Who\",\"slug\":\"who\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"image\",\"image\":\"$WHOAMI\"},\"replicas\":2,\"ports\":[{\"container_port\":80}],\"health_check\":$HEALTH,\"drain_seconds\":2}}" | py "print(d['id'])")
SITE_SPEC="{\"source\":{\"type\":\"image\",\"image\":\"$NGINX_OLD\"},\"ports\":[{\"container_port\":80}],\"health_check\":$HEALTH,\"drain_seconds\":2}"
SITE=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Site\",\"slug\":\"site\",\"kind\":\"app\",\"spec\":$SITE_SPEC}" | py "print(d['id'])")
dom() { api POST "/resources/$1/domains" "$2" | py "print('  domain', d['hostname'] + d['path_prefix'], '->', d['target_port'], '|', d['url'])"; }
dom "$WHO" "{\"hostname\":\"who.$D\",\"https_redirect\":false,\"request_headers\":{\"X-Kubeify-Test\":\"routing\"}}"
dom "$SITE" "{\"hostname\":\"site.$D\"}"
dom "$SITE" "{\"hostname\":\"app.$D\",\"www_redirect\":\"www_to_apex\",\"https_redirect\":false}"
dom "$WHO" "{\"hostname\":\"auth.$D\",\"https_redirect\":false,\"basic_auth\":[{\"username\":\"ops\",\"password\":\"correct horse\"}]}"
dom "$WHO" "{\"hostname\":\"deny.$D\",\"https_redirect\":false,\"ip_allowlist\":[\"192.0.2.0/24\"]}"
api POST "/resources/$WHO/domains/dns-check" "{\"hostname\":\"who.$D\"}" | py "print('  DNS hint:', d['status'], '-', d['message'])"

say "deploy both"
D1=$(api POST "/resources/$WHO/deploy" '{}' | py "print(d['id'])"); wait_deployment "$D1"
D2=$(api POST "/resources/$SITE/deploy" '{}' | py "print(d['id'])"); wait_deployment "$D2"
in_sync() { api GET "/servers/$SERVER_ID/routing" | py "sys.exit(0 if d['in_sync'] and d['revision'] > 0 else 1)"; }
wait_for "routing applied" 120 in_sync
api GET "/servers/$SERVER_ID/routing" | py "print('routing: revision', d['applied_revision'], 'front door', d['front_door'], 'published', d['published'], 'warnings', d['warnings'])"
on "docker inspect -f '{{index .Config.Labels \"kubeify.edge.ports\"}}' kubeify-edge; ls -l /etc/kubeify/traefik/dynamic/"

say "HTTP routing, redirects, middlewares (from this machine, real DNS)"
wait_for "who.$D" 60 sh -c "[ \"\$(curl -sS -o /dev/null -m 5 -w '%{http_code}' http://who.$D/)\" = 200 ]"
curl -sS -m 5 "http://who.$D/" | grep -E '^(Hostname|X-Kubeify-Test|X-Forwarded-For|X-Real-Ip)' | sed 's/^/   /'
curl -sS -m 5 "http://who.$D/" | grep -q '^X-Kubeify-Test: routing' || fail "request header missing"
R1=$(curl -sS -o /dev/null -m 5 -w '%{http_code} %{redirect_url}' "http://site.$D/x?y=1")
echo "   http://site.$D/x?y=1 -> $R1"
case $R1 in "301 https://site.$D/x?y=1" | "308 https://site.$D/x?y=1") ;; *) fail "HTTP -> HTTPS redirect: $R1" ;; esac
R2=$(curl -sS -o /dev/null -m 5 -w '%{http_code} %{redirect_url}' "http://www.app.$D/p")
echo "   http://www.app.$D/p -> $R2"
case $R2 in "301 http://app.$D/p" | "308 http://app.$D/p") ;; *) fail "www -> apex redirect: $R2" ;; esac
[ "$(code "http://app.$D/")" = 200 ] || fail "apex does not serve"
[ "$(code "http://auth.$D/")" = 401 ] || fail "basic auth not enforced"
[ "$(code "http://auth.$D/" -u ops:correct\ horse)" = 200 ] || fail "basic auth rejects the right password"
[ "$(code "http://deny.$D/")" = 403 ] || fail "IP allowlist not enforced"
echo "   basic auth 401/200, allowlist 403: ok"
CH=$(curl -sS -m 5 -w ' %{http_code} %{content_type}' "http://who.$D/.well-known/acme-challenge/kubeify-test")
echo "   ACME challenge route -> $CH"
# kubeify-server answers (its 404 for an unknown token; the API's problem
# safety net may wrap it), not Traefik's own "404 page not found".
case $CH in "not found"*404*text/plain* | *acme-challenge*404*problem+json*) ;; *) fail "the ACME challenge route does not reach the control plane's responder: $CH" ;; esac

say "HTTPS on 443: the installer's Traefik passes app names through to kubeify-edge"
S=$(curl -sk -o /dev/null -m 10 -w '%{http_code}' "https://site.$D/")
echo "   https://site.$D/ -> $S (Traefik's default certificate until one is issued)"
[ "$S" = 200 ] || fail "HTTPS through the front door: $S"
curl -sk -m 10 "https://who.$D/" | grep -E '^X-Forwarded-For' | sed 's/^/   client address seen by the app (PROXY protocol): /'
if [ "${JOIN_PORT:-}" = 0 ]; then
  api GET "/servers/$SERVER_ID/routing" | py "sys.exit(1 if d['front_door'] else 0)" || fail "front door with --join-port 0"
  on "docker port kubeify-edge" | grep -q '443/tcp' || fail "kubeify-edge does not publish 443 with --join-port 0"
  echo "   --join-port 0: kubeify-edge publishes 443 itself"
else
  JOIN=$(echo | openssl s_client -connect "$IP:443" -servername join.kubeify.internal 2>/dev/null | openssl x509 -noout -issuer 2>/dev/null || true)
  echo "   join.kubeify.internal on 443: $JOIN"
  case $JOIN in *Kubeify*) ;; *) fail "the join endpoint is not the control plane's" ;; esac
  HOOK=$(curl -sk -o /dev/null -m 10 -w '%{http_code} %{content_type}' -X POST "https://$IP/api/v1/github/webhooks/00000000-0000-0000-0000-000000000000")
  echo "   GitHub webhook route on 443 (by IP) -> $HOOK"
  case $HOOK in *problem+json*) ;; *) fail "the webhook route no longer reaches kubeify-server: $HOOK" ;; esac
fi
[ "$(code "$BASE/api/v1/ready" --cacert "$WORK/ca.pem")" = 200 ] || fail "bootstrap port"
on "nft list table inet kubeify 2>/dev/null | grep -E 'tcp dport .*(80|443)' | head -n 3" | sed 's/^/   firewall: /'

start_probes() { # <host> on the server and from this machine
  # shellcheck disable=SC2016 # expanded remotely
  on "rm -f $R/stop-probe $R/probe.txt; nohup sh -c 'while [ ! -f $R/stop-probe ]; do curl -s -o /dev/null -m 5 -w \"%{http_code}\n\" -H \"Host: $1\" http://127.0.0.1/ >> $R/probe.txt; sleep 0.02; done' >/dev/null 2>&1 &"
  rm -f "$WORK/stop-probe" "$WORK/probe.txt"
  (while [ ! -f "$WORK/stop-probe" ]; do curl -s -o /dev/null -m 5 -w '%{http_code}\n' "http://$1/" >>"$WORK/probe.txt"; sleep 0.05; done) &
}
stop_probes() { # <label> [allow-failures]
  sleep 2
  on "touch $R/stop-probe"
  touch "$WORK/stop-probe"
  sleep 2
  remote_total=$(on "wc -l < $R/probe.txt"); remote_bad=$(on "grep -vc '^200$' $R/probe.txt || true")
  local_total=$(wc -l <"$WORK/probe.txt"); local_bad=$(grep -vc '^200$' "$WORK/probe.txt" || true)
  echo "$1: server-side probe loop $remote_total requests, $remote_bad failed; external probe loop $local_total requests, $local_bad failed"
  echo "$1 remote=$remote_total/$remote_bad external=$local_total/$local_bad" >>"$WORK/probe-summary.txt"
  if [ -z "${2:-}" ]; then
    [ "$remote_bad" = 0 ] || fail "$1: failed requests on the server-side probe loop"
    [ "$local_bad" = 0 ] || fail "$1: failed requests on the external probe loop"
  fi
}
edge_id() { on "docker inspect -f '{{.Id}} {{.State.StartedAt}}' kubeify-edge"; }

say "adding domains never restarts Traefik (probe loops through who.$D)"
BEFORE=$(edge_id)
start_probes "who.$D"
sleep 2
dom "$WHO" "{\"hostname\":\"extra1.$D\",\"https_redirect\":false}"
dom "$WHO" "{\"hostname\":\"extra2.$D\",\"https_redirect\":false}"
wait_for "routing applied" 120 in_sync
wait_for "extra2.$D" 60 sh -c "[ \"\$(curl -sS -o /dev/null -m 5 -w '%{http_code}' http://extra2.$D/)\" = 200 ]"
stop_probes "adding 2 domains"
[ "$(edge_id)" = "$BEFORE" ] || fail "the edge router was restarted"
echo "   same kubeify-edge container: $BEFORE"

say "Go-template injection through a header value is refused; other routes survive"
# Traefik renders dynamic files as Go templates. The review's payload: a
# printable header value whose template actions leak the proxy's
# environment (and, crafted further, break out of the JSON string).
# shellcheck disable=SC2016 # a literal Go template, not shell
PAYLOAD='{{env `PATH`}}'
BODY=$(PAYLOAD="$PAYLOAD" D="$D" python3 -c 'import json, os; print(json.dumps({"hostname": "evil." + os.environ["D"], "https_redirect": False, "response_headers": {"X-Leak": os.environ["PAYLOAD"]}}))')
ST=$(api_status POST "/resources/$WHO/domains" "$BODY")
[ "$ST" = 422 ] || fail "the API accepted a template payload ($ST)"
echo "   API: 422 for a header value with template actions"
# A row that slipped past validation (written behind the API's back): the
# control plane leaves that domain out, the agent never writes it, the
# others keep serving.
on "docker exec kubeify-postgres psql -qtAU kubeify -d kubeify -c \"UPDATE domains SET response_headers = jsonb_build_object('X-Leak', '{{env ' || chr(96) || 'PATH' || chr(96) || '}}') WHERE hostname = 'extra2.$D'\""
gone2() { [ "$(code "http://extra2.$D/")" = 404 ]; }
wait_for "the planted domain left out" 90 gone2
[ "$(code "http://who.$D/")" = 200 ] || fail "who.$D stopped working"
[ "$(code "http://extra1.$D/")" = 200 ] || fail "extra1.$D stopped working"
on "docker exec kubeify-edge sh -c 'grep -l \"{{\" /etc/kubeify-edge/dynamic/* 2>/dev/null'" && fail "a dynamic file contains a template action"
on "docker exec kubeify-edge wget -qO- 'http://127.0.0.1:9180/api/http/middlewares?per_page=1000'" | grep -q '/usr/local/sbin' && fail "the proxy environment leaked into a middleware"
echo "   planted payload left out; who/extra1 still 200; no template action in the edge's files"
on "docker exec kubeify-postgres psql -qtAU kubeify -d kubeify -c \"UPDATE domains SET response_headers = '{}'::jsonb WHERE hostname = 'extra2.$D'\""
wait_for "extra2.$D back" 90 sh -c "[ \"\$(curl -sS -o /dev/null -m 5 -w '%{http_code}' http://extra2.$D/)\" = 200 ]"

say "rolling deploy through a domain (probe loops through app.$D)"
SPEC=$(api GET "/resources/$SITE" | py "s = d['spec']; s['source']['image'] = '$NGINX_NEW'; print(json.dumps({'spec': s}))")
api PATCH "/resources/$SITE" "$SPEC" >/dev/null
start_probes "app.$D"
D3=$(api POST "/resources/$SITE/deploy" '{}' | py "print(d['id'])"); wait_deployment "$D3"
stop_probes "rolling deploy"
curl -sSI -m 5 "http://app.$D/" | grep -i '^server:' | sed 's/^/   /'
[ "$(edge_id)" = "$BEFORE" ] || fail "a deploy restarted the edge router"

say "panel domain panel.$D on 443"
api PUT /instance/routing "{\"panel_domain\":\"panel.$D\"}" | py "print('panel domain', d['panel_domain'])"
wait_for "routing applied" 120 in_sync
panel_ok() { [ "$(curl -sk -o /dev/null -m 5 -w '%{http_code}' "https://panel.$D/api/v1/ready")" = 200 ]; }
wait_for "https://panel.$D/api/v1/ready" 60 panel_ok
P=$(curl -sS -o /dev/null -m 5 -w '%{http_code} %{redirect_url}' "http://panel.$D/login")
echo "   https://panel.$D/api/v1/ready -> 200; http://panel.$D/login -> $P"
case $P in "301 https://panel.$D/login" | "308 https://panel.$D/login") ;; *) fail "panel HTTP redirect: $P" ;; esac
[ "$(code "http://panel.$D/.well-known/acme-challenge/x")" = 404 ] || fail "panel challenge route"
on "cat /etc/kubeify/traefik/dynamic/kubeify-routing.yml" | python3 -c 'import json, sys; d = json.load(sys.stdin); print("   control-plane routing: http", sorted(d["http"]["routers"]), "tcp", sorted(d.get("tcp", {}).get("routers", {})))'
if [ "${JOIN_PORT:-}" = 0 ]; then
  # The panel answered on 443 through kubeify-edge's passthrough to the
  # installer's Traefik, which trusts the edge's PROXY v2 header (were the
  # header not trusted, the TLS handshake above would have failed).
  on "grep -A3 'websecure:' /etc/kubeify/traefik/traefik.yml | grep -q proxyProtocol" || fail "the installer's websecure does not trust PROXY from the edge network"
  on "docker exec kubeify-edge cat /etc/kubeify-edge/dynamic/kubeify-routing.yml" | python3 -c 'import json, sys; d = json.load(sys.stdin); r = d["tcp"]["routers"]["kubeify-control-plane-tls"]; print("   edge passthrough:", r["rule"], "->", d["tcp"]["services"]["kubeify-control-plane-tls"]["loadBalancer"]["servers"])'
fi

if [ "$STAGING" = --staging-certs ]; then
  say "certificates from Let's Encrypt STAGING through the HTTP-01 route (joint check)"
  api PUT /instance/acme "{\"directory_url\":\"$LE_STAGING\",\"auto_issue\":true}" | py "print('acme:', d.get('directory_url'), 'auto_issue', d.get('auto_issue'))"
  cert_state() { # <path> -> state + applied
    api GET "$1" | py "x = d['items'][0]; ok = x['state'] == 'valid' and x['deliveries'] and all(y['applied'] for y in x['deliveries']); print(x['state'], (x.get('reason') or '')[:300]); sys.exit(0 if ok else 2 if x['state'] == 'failed' else 1)"
  }
  for spec in "/orgs/$ORG/certificates/status?hostnames=site.$D" "/instance/certificates/status?hostnames=panel.$D"; do
    i=0
    while :; do
      set +e; out=$(cert_state "$spec"); rc=$?; set -e
      [ "$rc" = 0 ] && break
      [ "$rc" = 2 ] && { on "docker logs kubeify-server 2>&1 | grep -i -E 'certif|acme' | tail -n 50"; fail "issuance failed: $out"; }
      i=$((i + 1)); [ "$i" -lt 300 ] || fail "certificate not valid in time: $out"; sleep 2
    done
    echo "   $spec: $out"
  done
  for name in "site.$D" "panel.$D"; do
    echo "   $name on the wire:"
    echo | openssl s_client -connect "$IP:443" -servername "$name" 2>/dev/null | openssl x509 -noout -issuer -subject -enddate -fingerprint -sha256 | sed 's/^/      /'
  done
  for p in "/orgs/$ORG/certificates/status?hostnames=site.$D" "/instance/certificates/status?hostnames=panel.$D"; do
    id=$(api GET "$p" | py "print(d['items'][0]['certificate']['id'])")
    api GET "/certificates/$id" | py "print('   API:', d.get('issuer'), d.get('fingerprint_sha256'), d.get('not_after'))"
  done
  on "stat -c '%a %U %n' /var/lib/kubeify-agent/edge/certs /var/lib/kubeify-agent/edge/certs/* /etc/kubeify/traefik/certs/managed /etc/kubeify/traefik/certs/managed/* /etc/kubeify/traefik/dynamic/kubeify-certs.yml 2>&1; docker exec kubeify-edge ls -l /etc/kubeify-edge/certs /etc/kubeify-edge/dynamic" | sed 's/^/   /'
  api POST /instance/routing/panel-check | py "print('   panel check:', d['certificate'], 'https_ok', d['https_ok'], 'ready', d['ready'], '-', d['message'])"
fi

say "bootstrap port gate and recovery"
ST=$(api_status PUT /instance/routing "{\"bootstrap_disabled\":true,\"confirm\":\"panel.$D\"}")
echo "   disabling without a trusted panel certificate -> $ST"
[ "$ST" = 412 ] || fail "the bootstrap port could be disabled without a working panel domain"
# Simulate an admin who disabled it, then recover from the host.
on "docker exec kubeify-postgres psql -qtAU kubeify -d kubeify -c 'UPDATE routing_settings SET bootstrap_disabled = true'"
closed() { [ "$(curl -s -o /dev/null -m 5 -w '%{http_code}' --cacert "$WORK/ca.pem" "$BASE/login")" = 403 ]; }
wait_for "the bootstrap port closed for the dashboard" 90 closed
[ "$(code "$BASE/api/v1/ready" --cacert "$WORK/ca.pem")" = 200 ] || fail "the readiness probe must stay open"
echo "   bootstrap port: dashboard 403, /api/v1/ready 200"
on "docker exec kubeify-server /usr/local/bin/kubeify-server admin open-bootstrap" | sed 's/^/   /'
opened() { [ "$(curl -s -o /dev/null -m 5 -w '%{http_code}' --cacert "$WORK/ca.pem" "$BASE/login")" = 200 ]; }
wait_for "the bootstrap port serving the dashboard again" 90 opened
echo "   bootstrap port serves the dashboard again"

say "raw TCP passthrough on the same edge (a new entrypoint replaces the edge once)"
start_probes "who.$D"
SPEC=$(api GET "/resources/$SITE" | py "s = d['spec']; s['ports'] = [{'container_port': 80, 'publish': {}}]; print(json.dumps({'spec': s}))")
RAW=$(api PATCH "/resources/$SITE" "$SPEC" | py "print(d['ports'][0]['host_port'])")
D4=$(api POST "/resources/$SITE/deploy" '{}' | py "print(d['id'])"); wait_deployment "$D4"
stop_probes "publishing raw port $RAW (edge replaced)" allow-failures
[ "$(code "http://$PUBLIC_HOST:$RAW/")" = 200 ] || fail "raw TCP port $RAW"
[ "$(code "http://who.$D/")" = 200 ] || fail "domains after the edge replacement"
echo "   raw port $RAW and the domains answer"

say "remove a domain; the edge stops routing it"
DID=$(api GET "/resources/$WHO/domains" | py "print([x['id'] for x in d['domains'] if x['hostname'] == 'extra1.$D'][0])")
api DELETE "/domains/$DID" >/dev/null
gone() { [ "$(code "http://extra1.$D/")" = 404 ]; }
wait_for "extra1.$D gone" 60 gone
api GET "/orgs/$ORG/audit?limit=200" | py "import collections; c = collections.Counter(e['action'] for e in d['items'] if e['action'].startswith(('domain.', 'instance.routing', 'server.routing'))); [print('   ', k, v) for k, v in sorted(c.items())]"

cleanup_remote
trap - EXIT
say "the server after cleanup"
on "docker ps -a --format '{{.Names}}'; docker network ls --format '{{.Name}}' | grep -c kubeify || true; docker volume ls -q | grep -c kubeify || true; ss -ltnH | awk '{print \$4}' | tr '\n' ' '; echo"
cat "$WORK/probe-summary.txt"
say "PASS"
