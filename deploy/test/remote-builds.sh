#!/bin/sh
# Phase 3 builds, real-server test over SSH.
#
#   deploy/test/remote-builds.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary>
#
# The target must be a DISPOSABLE server. Like remote-deploy.sh it signs a
# release manifest with a throwaway key (never the real release key), serves
# the images from a temporary loopback registry on the server and installs
# the control plane with install.sh. Then, through the API:
#   - a throwaway bare Git repository is served over SSH from a container on
#     the server, bound to the docker0 gateway address only (no external Git
#     hosting; a Git server on the mesh address is refused, checked too);
#   - a Dockerfile app from that repository: deploy key, connection check
#     (host key recorded on first use), build with a build argument, a build
#     secret and a target stage, push to the Kubeify-managed registry (which
#     must listen on the mesh address only: `ss -lntp`), deploy by digest,
#     reachable from this machine;
#   - the host firewall keeps app replicas off the mesh (registry, control
#     endpoint) while the host itself and builds reach the registry;
#   - a build context that links out of the checkout (`ctx -> /cache`) is
#     refused; builds run on a per-org BuildKit daemon;
#   - rebuild served from the cache; rollback without a rebuild;
#   - a compose stack from the same repository (a built and a pulled service
#     that talk by name);
# and finally uninstall --purge and removal of everything it created
# (workloads, the builder, the registry, caches, the Git server, the
# registry's CA in /etc/docker/certs.d, images it pulled, packages the
# installer added). Other containers are not touched.
set -eu

[ $# -eq 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-builds-test"
R=/root/kubeify-remote-builds-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
ALPINE=mirror.gcr.io/library/alpine:3.22
BUSYBOX=mirror.gcr.io/library/busybox:1.37
SECRET=vps3-build-secret-0xF00D
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R sh -s" <<'EOF' || true
/usr/local/bin/kubeify uninstall --yes --purge >/dev/null 2>&1 || true
docker rm -f -v kubeify-test-gitsrv >/dev/null 2>&1 || true
# Phase 3 objects (labelled kubeify.managed) the purge may not know yet.
for c in $(docker ps -aq --filter label=kubeify.managed=true); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
for n in $(docker network ls -q --filter label=kubeify.managed=true); do docker network rm "$n" >/dev/null 2>&1 || true; done
for v in $(docker volume ls -q --filter label=kubeify.managed=true); do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
docker rm -f -v kubeify-remote-test-registry >/dev/null 2>&1 || true
# The managed registry's CA the agent gave the Engine.
if [ -f "$R/certs-before" ]; then
  ls /etc/docker/certs.d 2>/dev/null | sort | comm -13 "$R/certs-before" - | while read -r d; do
    rm -rf "/etc/docker/certs.d/$d"
  done
  [ -s "$R/certs-before" ] || rmdir /etc/docker/certs.d 2>/dev/null || true
fi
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

say "throwaway signing key, release mirror ($VERSION) and Git repository in $WORK"
rm -rf "$WORK"
mkdir -p "$WORK/repo"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)
(
  cd "$WORK/repo"
  git init -q -b main
  git config user.email test@kubeify.invalid
  git config user.name test
  cat >Dockerfile <<EOF
FROM $BUSYBOX AS base
ARG GREETING=default
RUN --mount=type=secret,id=NPM_TOKEN,required=true echo "token: \$(cat /run/secrets/NPM_TOKEN)"
RUN mkdir -p /www && echo "\$GREETING from kubeify" > /www/index.html
FROM base AS prod
EXPOSE 8080
CMD ["httpd", "-f", "-p", "8080", "-h", "/www"]
FROM base AS broken
RUN false
EOF
  cat >compose.yaml <<EOF
services:
  web:
    build:
      context: .
      target: prod
      args:
        GREETING: compose
  client:
    image: $BUSYBOX
    command: ["sh", "-c", "while true; do sleep 3600; done"]
    depends_on: [web]
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://web:8080/ | grep -q compose"]
      interval: 2s
      retries: 20
EOF
  # A build context that escapes the checkout (refused).
  ln -s /cache ctx
  cat >Dockerfile.leak <<EOF
FROM $BUSYBOX
COPY . /leak
RUN find /leak | head -50
EOF
  git add .
  git commit -q -m app
)
MAIN_SHA=$(git -C "$WORK/repo" rev-parse HEAD)
git clone -q --bare "$WORK/repo" "$WORK/app.git"

say "record the server's state, copy images, start a temporary registry"
on "mkdir -p $R && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && (ls /etc/docker/certs.d 2>/dev/null | sort > $R/certs-before; true) && docker ps -a --format '{{.Names}}' > $R/containers-before && cat $R/containers-before"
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
tar -C "$WORK" -czf - mirror key/minisign.pub app.git | on "tar -C $R -xzf -"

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
wait_deployment() { # <id> -> prints the result, fails unless succeeded
  i=0
  while :; do
    state=$(api GET "/deployments/$1" | py "print(d['deployment']['state'])")
    case $state in succeeded | failed | cancelled) break ;; esac
    i=$((i + 1)); [ "$i" -lt 1200 ] || fail "deployment $1 stuck in $state"; sleep 1
  done
  api GET "/deployments/$1" | py "x = d['deployment']; print('#%s %s %s %ss commit %s image %s' % (x['number'], x['trigger'], x['state'], x['duration_seconds'], x['commit'], x['image_digest'])); [print('   ', s['stage'], s['state'], s['started_at'], s['finished_at'], s['message']) for s in x['stages']]; x['state'] == 'succeeded' or print('    error:', x['error_code'], x['error_message'])"
  [ "$state" = succeeded ] || { api GET "/deployments/$1/logs?limit=5000" | py "[print('   |', l['line']) for l in d['items']]" | tail -n 60; fail "deployment $1 $state"; }
}
logs() { api GET "/deployments/$1/logs?limit=10000" | py "[print(l['line']) for l in d['items']]"; }

say "first-admin setup; the control-plane host's agent comes online with Docker and a mesh address"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"correct horse battery staple 1\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
cp_ready() { api GET /servers | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' and s['facts'] and s['facts']['docker']['state'] == 'running' for s in d) else 1)"; }
wait_for "the control-plane server online with Docker" 120 cp_ready
SERVER_ID=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane']][0])")
mesh_ip() { api GET "/servers/$SERVER_ID/mesh" | py "print(d.get('overlay_ip') or '')"; }
has_mesh() { [ -n "$(mesh_ip)" ]; }
wait_for "the control-plane host's mesh address" 120 has_mesh
MESH=$(mesh_ip)
echo "mesh address: $MESH"
ORG=$(api GET /orgs | py "print((d['items'] if isinstance(d, dict) else d)[0]['id'])")

# Git servers on the private mesh are refused unless an admin allows them
# (deploy.allowed_internal_hosts); this one listens on the docker0 gateway.
GW=$(on "docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'")
[ -n "$GW" ] || fail "no docker0 gateway address"
say "a throwaway Git server on the docker0 gateway ($GW:2222)"
on "docker pull -q $ALPINE >/dev/null && docker create --name kubeify-test-gitsrv -p $GW:2222:2222 $ALPINE sh -c \"apk add --no-cache openssh-server git >/dev/null && ssh-keygen -A >/dev/null && adduser -D -s /bin/sh git && sed -i 's/^git:!/git:*/' /etc/shadow && mkdir -p /home/git/.ssh && touch /home/git/.ssh/authorized_keys && chmod 700 /home/git/.ssh && chmod 600 /home/git/.ssh/authorized_keys && chown -R git:git /home/git /srv/app.git && exec /usr/sbin/sshd -D -e -p 2222 -o PasswordAuthentication=no\" >/dev/null && docker cp $R/app.git kubeify-test-gitsrv:/srv/app.git && docker start kubeify-test-gitsrv >/dev/null"
git_up() { on "docker logs kubeify-test-gitsrv 2>&1" | grep -q "Server listening"; }
wait_for "the Git server" 120 git_up
add_key() { on "docker exec kubeify-test-gitsrv sh -c 'echo \"$1\" >> /home/git/.ssh/authorized_keys'"; }
URL="ssh://git@$GW:2222/srv/app.git"

say "a Dockerfile app from the repository"
ENV_ID=$(api POST "/orgs/$ORG/projects" '{"name":"Builds"}' | py "print(d['environments'][0]['id'])")
RES=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Hello\",\"slug\":\"hello\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"dockerfile\",\"repository\":{\"type\":\"git\",\"url\":\"$URL\",\"ref\":\"main\"},\"build_args\":{\"GREETING\":\"hi\"},\"target\":\"prod\"},\"ports\":[{\"container_port\":8080,\"publish\":{}}],\"health_check\":{\"probe\":{\"type\":\"http\",\"port\":8080},\"interval_seconds\":2},\"build\":{\"allow_app_server\":true,\"timeout_seconds\":1200}}}")
RID=$(printf '%s' "$RES" | py "print(d['id'])")
APP_PORT=$(printf '%s' "$RES" | py "print(d['ports'][0]['host_port'])")
api POST "/resources/$RID/variables" "{\"name\":\"NPM_TOKEN\",\"value\":\"$SECRET\",\"secret\":true,\"build\":true,\"runtime\":false}" >/dev/null
KEY=$(api POST "/resources/$RID/git/deploy-key" '{}' | py "print(d['public_key'])")
echo "deploy key: $KEY"
add_key "$KEY"
api POST "/resources/$RID/git/check" '{}' | py "print('check:', d); sys.exit(0 if d['ok'] and d['host_keys_recorded'] else 1)" || fail "connection check"
api GET "/resources/$RID/deploy/preview" | py "print('preview commit:', d['diff'].get('commit'))"

say "deploy #1: build (arg, secret, target), push to the managed registry, deploy by digest"
D1=$(api POST "/resources/$RID/deploy" '{}' | py "print(d['id'])")
wait_deployment "$D1"
logs "$D1" >"$WORK/d1.log"
grep -q "token: \[redacted\]" "$WORK/d1.log" || fail "the build secret was not used or not masked"
if grep -q "$SECRET" "$WORK/d1.log"; then fail "the build secret leaked into the logs"; fi
COMMIT=$(api GET "/deployments/$D1" | py "print(d['deployment']['commit'])")
[ "$COMMIT" = "$MAIN_SHA" ] || fail "built $COMMIT, not $MAIN_SHA"
DIGEST1=$(api GET "/deployments/$D1" | py "print(d['deployment']['image_digest'])")
case $DIGEST1 in "$MESH:8447/"*@sha256:*) ;; *) fail "not deployed from the managed registry by digest: $DIGEST1" ;; esac
if on "docker history --no-trunc $DIGEST1; docker image inspect $DIGEST1" | grep -q "$SECRET"; then fail "the build secret is in the image"; fi
wait_for "the app through the edge router from this machine" 60 \
  curl -fsS -o /dev/null -m 5 "http://$PUBLIC_HOST:$APP_PORT/"
PAGE=$(curl -fsS -m 5 "http://$PUBLIC_HOST:$APP_PORT/")
[ "$PAGE" = "hi from kubeify" ] || fail "unexpected page: $PAGE"
echo "page: $PAGE"

say "the managed registry listens on the mesh address only"
on "ss -lntp | grep ':8447 '" | tee "$WORK/ss.txt"
grep -q "$MESH:8447" "$WORK/ss.txt" || fail "the registry is not on $MESH:8447"
if grep -Eq '(0\.0\.0\.0|\[::\]|\*):8447' "$WORK/ss.txt"; then fail "the registry listens on every address"; fi
if curl -sk -m 5 "https://$PUBLIC_HOST:8447/v2/" >/dev/null 2>&1; then fail "the registry answers on the public address"; fi
echo "the public address does not answer on 8447"
api GET /instance/registry | py "print('registry:', d['address'], 'tls until', d['tls_not_after'], 'error', d['last_error'])"

say "workloads never reach the mesh (host firewall); builds push to the registry on it"
REPLICA=$(on "docker ps -q --filter label=kubeify.resource=$RID --filter label=kubeify.role=replica | head -n 1")
on "nft list table inet kubeify" | grep "never reach the mesh" | sed 's/^/   /'
on "nft list table inet kubeify" | grep -q "workloads never reach the mesh" || fail "no mesh guard in the firewall"
CODE=$(on "curl -sk -m 5 -o /dev/null -w '%{http_code}' https://$MESH:8447/v2/" || true)
echo "the host reaches the registry on $MESH:8447 (HTTP $CODE)"
[ "$CODE" = 401 ] || fail "the host cannot reach the registry on the mesh"
OUT=$(on "docker exec $REPLICA sh -c 'nc -w 3 $GW 2222 </dev/null >/dev/null 2>&1; echo rc=\$?'")
echo "app replica -> the docker0 gateway $GW:2222 (control): $OUT"
[ "$OUT" = rc=0 ] || fail "the replica cannot open TCP connections at all ($OUT): the mesh check would prove nothing"
for target in "$MESH 8447" "$MESH 8445"; do
  OUT=$(on "docker exec $REPLICA sh -c 'nc -w 3 $target </dev/null >/dev/null 2>&1; echo rc=\$?'")
  echo "app replica -> $target: $OUT"
  [ "$OUT" != rc=0 ] || fail "an app replica reached the mesh service $target"
done

say "a Git server on the mesh address is refused (when saved)"
csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" | tail -n 1)
MRES=$(curl -sS --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X POST -H "Origin: $BASE" -H "X-CSRF-Token: $csrf" \
  -H 'Content-Type: application/json' -w '\n%{http_code}' \
  --data "{\"name\":\"Mesh git\",\"slug\":\"meshgit\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"git\",\"url\":\"ssh://git@$MESH:2222/srv/app.git\"},\"build\":{\"allow_app_server\":true}}}" \
  "$BASE/api/v1/environments/$ENV_ID/resources")
echo "$MRES" | tail -n 1 | grep -q '^422$' || fail "a mesh Git host was accepted: $MRES"
echo "$MRES" | grep -q host_not_allowed || fail "a mesh Git host was refused for another reason: $MRES"
echo "$MRES" | head -n 1 | py "print('refused:', d['errors'][0]['code'], '-', d['errors'][0]['message'])"

say "a build context that links out of the checkout (ctx -> /cache) is refused"
LRES=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Leak\",\"slug\":\"leak\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"dockerfile\",\"repository\":{\"type\":\"git\",\"url\":\"$URL\",\"ref\":\"main\"},\"dockerfile\":\"Dockerfile.leak\",\"context\":\"ctx\"},\"build\":{\"allow_app_server\":true}}}")
LID=$(printf '%s' "$LRES" | py "print(d['id'])")
add_key "$(api POST "/resources/$LID/git/deploy-key" '{}' | py "print(d['public_key'])")"
DL=$(api POST "/resources/$LID/deploy" '{}' | py "print(d['id'])")
i=0
while :; do
  STATE=$(api GET "/deployments/$DL" | py "print(d['deployment']['state'])")
  case $STATE in succeeded | failed | cancelled) break ;; esac
  i=$((i + 1)); [ "$i" -lt 600 ] || fail "deployment $DL stuck in $STATE"; sleep 1
done
api GET "/deployments/$DL" | py "x = d['deployment']; print('leak build:', x['state'], x['error_code'], x['error_message']); sys.exit(0 if x['state'] == 'failed' and x['error_code'] == 'build_context_outside' else 1)" || fail "the escaping build context was not refused"
if logs "$DL" | grep -q "/leak/"; then fail "the escaping build context was sent to BuildKit"; fi
on "docker ps --filter label=kubeify.role=buildkit --format '{{.Names}}'" | tee "$WORK/builders.txt"
grep -q "^kubeify-buildkitd-" "$WORK/builders.txt" || fail "no per-org BuildKit daemon"
on "docker volume ls -q --filter label=kubeify.managed=true" | grep -E 'build-cache|buildkit' | sed 's/^/   volume /'

say "deploy #2: same commit, from the build cache"
D2=$(api POST "/resources/$RID/deploy" '{}' | py "print(d['id'])")
wait_deployment "$D2"
logs "$D2" | grep -c CACHED | sed 's/^/cached steps (log lines): /'
logs "$D2" | grep -q CACHED || fail "no cache hit"

say "rollback to #1: no rebuild"
D3=$(api POST "/resources/$RID/rollback" "{\"deployment_id\":\"$D1\"}" | py "print(d['id'])")
wait_deployment "$D3"
api GET "/deployments/$D3" | py "x = d['deployment']; st = {s['stage']: s['state'] for s in x['stages']}; print('build', st['build'], 'push', st['push']); sys.exit(0 if st['build'] == 'skipped' and st['push'] == 'skipped' and x['image_digest'] == '$DIGEST1' else 1)" || fail "the rollback rebuilt or changed the image"
curl -fsS -m 5 "http://$PUBLIC_HOST:$APP_PORT/" | grep -q "hi from kubeify" || fail "not serving after the rollback"

say "a compose stack from the repository (built + pulled service, by name)"
SRES=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Stack\",\"slug\":\"stack\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"compose\",\"repository\":{\"type\":\"git\",\"url\":\"$URL\",\"ref\":\"main\"}},\"build\":{\"allow_app_server\":true}}}")
SID=$(printf '%s' "$SRES" | py "print(d['id'])")
api POST "/resources/$SID/variables" "{\"name\":\"NPM_TOKEN\",\"value\":\"$SECRET\",\"secret\":true,\"build\":true,\"runtime\":false}" >/dev/null
add_key "$(api POST "/resources/$SID/git/deploy-key" '{}' | py "print(d['public_key'])")"
DS=$(api POST "/resources/$SID/deploy" '{}' | py "print(d['id'])")
wait_deployment "$DS"
on "docker ps --filter label=kubeify.resource=$SID --format '{{.Names}} {{.Label \"kubeify.component\"}} {{.Status}}'" | tee "$WORK/stack.txt"
{ grep -q " web Up" "$WORK/stack.txt" && grep -q " client Up" "$WORK/stack.txt"; } || fail "the stack is not running"
api GET "/resources/$SID" | py "print('status:', (d.get('status') or {}).get('summary'))"

say "registry garbage collection plan (nothing a kept release uses)"
api GET /instance/registry/gc | py "print('would delete:', d['delete'])"
api GET "/orgs/$ORG/audit?limit=200" | py "import collections; c = collections.Counter(e['action'] for e in d['items'] if e['action'].startswith(('resource.git', 'resource.build', 'instance.registry', 'deployment.'))); [print('   ', k, v) for k, v in sorted(c.items())]"

cleanup_remote
trap - EXIT
say "the server after cleanup"
on "docker ps -a --format '{{.Names}}'; echo networks: \$(docker network ls --format '{{.Name}}' | grep -c kubeify || true); echo volumes: \$(docker volume ls -q | grep -c kubeify || true); ls /etc/docker/certs.d 2>/dev/null || echo 'no certs.d'; ss -ltnH | awk '{print \$4}' | tr '\n' ' '; echo"
say "PASS"
