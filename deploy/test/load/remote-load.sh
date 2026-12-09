#!/bin/sh
# Phase 10 load and chaos tests on a DISPOSABLE server, over SSH.
#
#   deploy/test/load/remote-load.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary> [load|chaos|all]
#
# Environment: NODES (simulated servers, default 5), LOCK_OWNER (default
# p10load), LATENCY_SECONDS (default 60). For iterating on the phases:
# KEEP=1 leaves everything (and the lock) in place when the script ends,
# RESUME=1 reuses such an environment (skips the setup), and the mode
# `cleanup` only cleans up and releases the lock.
#
# Holds the shared test lock (/root/.kubeify-test-lock) for the whole run.
# Like the other remote tests it signs a release with a throwaway key
# (never the real release key), serves the images from a temporary loopback
# registry and installs the control plane with install.sh, here with:
#   - an EXTERNAL Postgres (container kload-pg on 172.17.0.1:55432) whose
#     data lives on a 3 GiB loop-mounted ext4 image (the chaos test fills
#     it; the host's real disk is never filled);
#   - --mesh=wireguard, --no-firewall.
# Then NODES privileged Docker-in-Docker containers (node.Dockerfile) join
# through the real join flow (join token -> `kubeify-agent enroll` against
# <public-host>:443 -> WireGuard mesh). The last node keeps its whole root
# (Docker data, agent state and backup spool) on a 4 GiB loop-mounted image.
# Workload images are pinned by digest and pre-seeded into the nodes, so
# mirror.gcr.io's quota is not the bottleneck being measured. A MinIO
# container (172.17.0.1:9000) is the backup destination.
#
# load:  populate 54 resources in 3 orgs / 6 projects, deploy all, churn
#        (config/image changes, redeploys, rollbacks), latency rounds,
#        dashboard view timings, backups; a sampler records CPU/RSS of the
#        server/agents/Postgres, connections and the job queue.
# chaos: see kload.py chaos-* (HA failover, agent kill, disk full,
#        Postgres restart).
# Results: target/remote-load-test/{results.json,samples.jsonl,*.log}.
#
# Cleanup removes exactly what the run created (containers, volumes,
# networks, images, loop mounts and files, packages the installer added),
# uninstalls Kubeify and releases the lock. Other containers are untouched.
set -eu

[ $# -ge 6 ] || { sed -n '2,8p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
MODE=${7:-all}
NODES=${NODES:-5}
LOCK_OWNER=${LOCK_OWNER:-p10load}
LATENCY_SECONDS=${LATENCY_SECONDS:-60}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
HERE="$ROOT/deploy/test/load"
WORK="$ROOT/target/remote-load-test"
R=/root/kload
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
PG_IMAGE=mirror.gcr.io/library/postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
MINIO_IMAGE=sourcemation/minio@sha256:538065d2dd0ef360fe3f22f25d2384e6bae9075b6d2603cb5587193bd73e6276
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443
GW=172.17.0.1
PG_PASSWORD=kload-pg-password-0123456789
S3_KEY=kloadminio
S3_SECRET=kload-minio-secret-0123456789

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes -o ServerAliveInterval=30 "$SSH_TARGET" "$@"; }
kl() { on "cd $R && python3 kload.py --base https://$PUBLIC_HOST:$PORT --ca $R/ca.pem --state $R/state.json $*"; }

# ---------------------------------------------------------------- lock
KEEP=${KEEP:-0}
RESUME=${RESUME:-0}
if [ "$RESUME" = 1 ] || [ "$MODE" = cleanup ]; then
  [ "$(on 'cat /root/.kubeify-test-lock/owner' 2>/dev/null)" = "$LOCK_OWNER" ] ||
    fail "the test lock is not held by $LOCK_OWNER"
else
  on "mkdir /root/.kubeify-test-lock 2>/dev/null && echo $LOCK_OWNER > /root/.kubeify-test-lock/owner" ||
    fail "the test lock is held by $(on 'cat /root/.kubeify-test-lock/owner' 2>/dev/null || echo '?'); try later"
fi

cleanup_remote() {
  set +e
  if [ "$KEEP" = 1 ] && [ "$MODE" != cleanup ]; then
    say "KEEP=1: environment and lock left in place (run with mode cleanup to remove them)"
    return
  fi
  say "collect results"
  mkdir -p "$WORK"
  on "cat $R/samples.jsonl" >"$WORK/samples.jsonl" 2>/dev/null
  on "cd $R && python3 kload.py --base https://$PUBLIC_HOST:$PORT --ca $R/ca.pem --state $R/state.json report" >"$WORK/results.json" 2>/dev/null
  for i in $(seq 1 "$NODES"); do
    on "docker exec kload-node-$i tail -n 300 /var/log/kubeify-agent.log" >"$WORK/node-$i-agent.log" 2>/dev/null
  done
  on "docker logs --tail 3000 kubeify-server" >"$WORK/server-a.log" 2>&1
  on "docker logs --tail 3000 kubeify-server-b" >"$WORK/server-b.log" 2>&1
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R NODES=$NODES sh -s" <<'EOF'
pkill -f "^python3 sample.py" 2>/dev/null || true
pkill -f "^python3 $R/hook.py" 2>/dev/null || true
for i in $(seq 1 "$NODES"); do docker rm -f -v "kload-node-$i" >/dev/null 2>&1 || true; done
docker rm -f -v kubeify-server-b kload-hook >/dev/null 2>&1 || true
/usr/local/bin/kubeify uninstall --yes --purge --delete-workload-volumes >/dev/null 2>&1 || true
for c in $(docker ps -aq --filter label=kubeify.managed=true); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
for n in $(docker network ls -q --filter label=kubeify.managed=true); do docker network rm "$n" >/dev/null 2>&1 || true; done
for v in $(docker volume ls -q --filter label=kubeify.managed=true); do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
docker rm -f -v kload-pg kload-minio kload-hook kubeify-remote-test-registry >/dev/null 2>&1 || true
for m in /mnt/kload-pg /mnt/kload-disk; do
  if mountpoint -q "$m"; then umount -l "$m" || true; fi
  rmdir "$m" 2>/dev/null || true
done
for d in $(losetup -j "$R/pg.img" -O NAME -n 2>/dev/null) $(losetup -j "$R/disk.img" -O NAME -n 2>/dev/null); do losetup -d "$d" 2>/dev/null || true; done
if [ -f "$R/images-before" ]; then
  docker images --format '{{.ID}}' | sort -u | comm -13 "$R/images-before" - | while read -r id; do
    docker rmi -f "$id" >/dev/null 2>&1 || true
  done
fi
if [ -f "$R/volumes-before" ]; then
  docker volume ls -q | sort | comm -13 "$R/volumes-before" - | while read -r v; do
    docker volume rm -f "$v" >/dev/null 2>&1 || true
  done
fi
if [ -f "$R/networks-before" ]; then
  docker network ls -q | sort | comm -13 "$R/networks-before" - | while read -r n; do
    docker network rm "$n" >/dev/null 2>&1 || true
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
docker builder prune -f >/dev/null 2>&1 || true
rm -rf "$R" /usr/local/bin/kubeify /var/log/kubeify /var/lib/kubeify-agent
echo "containers left:"; docker ps -a --format '  {{.Names}}'
echo "server cleaned"
EOF
  on "[ \"\$(cat /root/.kubeify-test-lock/owner 2>/dev/null)\" = $LOCK_OWNER ] && rm -rf /root/.kubeify-test-lock && echo 'lock released'"
}
trap cleanup_remote EXIT
[ "$MODE" = cleanup ] && exit 0

if [ "$RESUME" = 1 ]; then
  scp -q -o BatchMode=yes "$HERE/kload.py" "$HERE/sample.py" "$HERE/hook.py" "$SSH_TARGET:$R/"
else
# ---------------------------------------------------------------- prepare
say "throwaway signing key and release mirror ($VERSION) in $WORK"
rm -rf "$WORK"
mkdir -p "$WORK/node"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "record the server's state"
on "test ! -e /etc/kubeify && test ! -e $R" || fail "/etc/kubeify or $R already exists on the server"
on "mkdir -p $R && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker volume ls -q | sort > $R/volumes-before && docker network ls -q | sort > $R/networks-before && docker ps -a --format '{{.Names}}'"
scp -q -o BatchMode=yes "$HERE/kload.py" "$HERE/sample.py" "$HERE/hook.py" "$SSH_TARGET:$R/"

say "copy images, start the temporary registry"
docker save "$SERVER_IMAGE" "$WEB_IMAGE" | gzip -1 | on "gunzip | docker load"
if ! on "docker image inspect $MINIO_IMAGE >/dev/null 2>&1"; then
  docker save "$MINIO_IMAGE" | gzip -1 | on "gunzip | docker load" >/dev/null
fi
python3 -c 'import json, sys
for d in json.load(open(sys.argv[1]))["dependencies"].values():
    print(d["repository"].removeprefix("docker.io/") + ":" + d["tag"] + "@" + d["digest"])' \
  "$ROOT/deploy/release/release.json" | on "cat > $R/deps"
: | on "cat > $R/images-created"
DIGESTS=
for attempt in 1 2 3 4 5; do
  # shellcheck disable=SC2016 # expanded remotely
  if DIGESTS=$(on "R=$R REG=$REG REGISTRY_IMAGE=$REGISTRY_IMAGE SERVER_IMAGE=$SERVER_IMAGE WEB_IMAGE=$WEB_IMAGE sh -s" <"$ROOT/deploy/test/remote-registry.sh"); then
    break
  fi
  [ "$attempt" -lt 5 ] || fail "could not fill the temporary registry"
  echo "registry seeding failed (attempt $attempt); retrying in 120 s"
  on "docker rm -f -v kubeify-remote-test-registry >/dev/null 2>&1 || true"
  sleep 120
done
SERVER_DIGEST=$(printf '%s\n' "$DIGESTS" | sed -n 's/^server=//p')
WEB_DIGEST=$(printf '%s\n' "$DIGESTS" | sed -n 's/^web=//p')
[ -n "$SERVER_DIGEST" ] && [ -n "$WEB_DIGEST" ] || fail "no digests from the server: $DIGESTS"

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

say "external Postgres on a 3 GiB loop filesystem, MinIO"
# shellcheck disable=SC2016 # expanded remotely
on "R=$R GW=$GW PG_IMAGE=$PG_IMAGE PG_PASSWORD=$PG_PASSWORD MINIO_IMAGE=$MINIO_IMAGE S3_KEY=$S3_KEY S3_SECRET=$S3_SECRET sh -s" <<'EOF'
set -eu
truncate -s 3G "$R/pg.img" && mkfs.ext4 -q -F "$R/pg.img"
mkdir -p /mnt/kload-pg && mount -o loop "$R/pg.img" /mnt/kload-pg
mkdir -p /mnt/kload-pg/data && chown 70:70 /mnt/kload-pg/data
docker run -d --name kload-pg --restart unless-stopped -e POSTGRES_PASSWORD="$PG_PASSWORD" -e POSTGRES_DB=kubeify \
  -e PGDATA=/var/lib/postgresql/data/pgdata -v /mnt/kload-pg/data:/var/lib/postgresql/data \
  -p "$GW:55432:5432" "$PG_IMAGE" -c max_connections=300 >/dev/null
docker run -d --name kload-minio --user 0 -e MINIO_ROOT_USER="$S3_KEY" -e MINIO_ROOT_PASSWORD="$S3_SECRET" \
  -p "$GW:9000:9000" --entrypoint minio "$MINIO_IMAGE" server /data >/dev/null
i=0; until docker exec kload-pg pg_isready -U postgres -d kubeify >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done
printf 'postgres://postgres:%s@%s:55432/kubeify?sslmode=disable\n' "$PG_PASSWORD" "$GW" > "$R/db-url"
chmod 600 "$R/db-url"
df -h /mnt/kload-pg | tail -n 1
EOF

say "install the control plane (external database, WireGuard mesh, no firewall)"
FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --host $PUBLIC_HOST --port $PORT --mesh=wireguard --no-firewall --database-url-file $R/db-url"
ENV="KUBEIFY_DOWNLOAD_URL=file://$R/mirror KUBEIFY_NO_COSIGN=1"
on "env $ENV LANG=C.UTF-8 sh $R/mirror/download/v$VERSION/install.sh --version $VERSION --yes $FLAGS 2>&1" | tee "$WORK/install.out" | tail -n 25
grep -q "is running" "$WORK/install.out" || fail "install did not report success"
TOKEN=$(sed -n 's/^ *Setup token: \(kubeify_setup_[a-z2-7]*\)$/\1/p' "$WORK/install.out")
[ -n "$TOKEN" ] || fail "no setup token printed"
on "cp /etc/kubeify/traefik/certs/bootstrap.crt $R/ca.pem"
kl setup --token "$TOKEN"
kl wait-servers --count 1 --timeout 300

say "workload images (pinned, pre-seeded into the nodes)"
# shellcheck disable=SC2016 # expanded remotely
on "R=$R sh -s" <<'EOF'
set -eu
pin() { # <image:tag> -> image:tag@digest (pulled through mirror.gcr.io, retried on 429)
  i=0
  until docker pull -q "$1" >/dev/null 2>&1; do
    i=$((i+1)); [ $i -lt 6 ] || { echo "cannot pull $1" >&2; exit 1; }; sleep 60
  done
  d=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$1" | head -n 1)
  printf '%s@%s' "$1" "${d#*@}"
}
WHOAMI=$(pin mirror.gcr.io/traefik/whoami:v1.11.0)
NGINX_OLD=$(pin mirror.gcr.io/library/nginx:1.28-alpine)
NGINX_NEW=$(pin mirror.gcr.io/library/nginx:1.29-alpine)
BUSYBOX=mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
TRAEFIK=mirror.gcr.io/library/traefik:v3.5@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2
PG17=mirror.gcr.io/library/postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
REDIS=mirror.gcr.io/library/redis:8-alpine@sha256:5af80107c1eeecb484a2269b80a26d12bfa6521787da4663bd9f19f60a163483
for x in "$BUSYBOX" "$TRAEFIK" "$PG17" "$REDIS"; do
  i=0; until docker pull -q "$x" >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 6 ] || { echo "cannot pull $x" >&2; exit 1; }; sleep 60; done
done
mkdir -p "$R/seed"
docker save -o "$R/seed/images.tar" "${WHOAMI%@*}" "${NGINX_OLD%@*}" "${NGINX_NEW%@*}" "$BUSYBOX" "$TRAEFIK" "$PG17" "$REDIS"
printf '{"whoami": "%s", "nginx_old": "%s", "nginx_new": "%s", "busybox": "%s"}\n' \
  "$WHOAMI" "$NGINX_OLD" "$NGINX_NEW" "$BUSYBOX" > "$R/images.json"
cat "$R/images.json"
ls -la "$R/seed"
EOF

say "build the node image and start $NODES simulated servers"
cp "$AGENT_BIN" "$WORK/node/kubeify-agent"
cp "$HERE/node.Dockerfile" "$HERE/node-entrypoint.sh" "$WORK/node/"
tar -C "$WORK/node" -czf - . | on "mkdir -p $R/node && tar -C $R/node -xzf - && docker build -q -t kload-node:test -f $R/node/node.Dockerfile $R/node"
JOIN=$(kl join-tokens --count "$NODES" --prefix kload-node-)
# shellcheck disable=SC2016 # expanded remotely
printf '%s\n' "$JOIN" | on "umask 077 && cat > $R/join-tokens"
on "R=$R NODES=$NODES PUBLIC_HOST=$PUBLIC_HOST sh -s" <<'EOF'
set -eu
truncate -s 4G "$R/disk.img" && mkfs.ext4 -q -F "$R/disk.img"
mkdir -p /mnt/kload-disk && mount -o loop "$R/disk.img" /mnt/kload-disk
i=0
while read -r token; do
  i=$((i+1))
  extra=
  [ "$i" = "$NODES" ] && extra="-v /mnt/kload-disk:/disk"
  # shellcheck disable=SC2086
  docker run -d --name "kload-node-$i" --hostname "kload-node-$i" --privileged \
    -e KUBEIFY_JOIN_TOKEN="$token" -e KUBEIFY_JOIN_SERVER="$PUBLIC_HOST:443" \
    -v "$R/seed:/seed:ro" -v "kload-node-$i-docker:/var/lib/docker" -v "kload-node-$i-etc:/etc/kubeify-agent" \
    $extra kload-node:test >/dev/null
done <"$R/join-tokens"
rm -f "$R/join-tokens"
EOF
kl wait-servers --count $((NODES + 1)) --timeout 900
on "for i in \$(seq 1 $NODES); do docker exec kload-node-\$i sh -c 'ip -brief addr show dev kubeify0 2>/dev/null; wg show kubeify0 latest-handshakes 2>/dev/null | wc -l'; done" | tee "$WORK/mesh.txt"

on "cd $R && setsid -f python3 sample.py --out $R/samples.jsonl --interval 5 </dev/null >/dev/null 2>&1"
fi

# ---------------------------------------------------------------- load
if [ "$MODE" = load ] || [ "$MODE" = all ]; then
  say "populate"
  kl populate --images "$R/images.json"
  say "deploy everything at once"
  kl deploy-all --label initial
  say "latency while idle (through Traefik, one client address)"
  kl latency --label idle-traefik --seconds "$LATENCY_SECONDS" --clients 6 --rps 15
  # Its address on the internal network: the host reaches it from that
  # network's gateway, which the server trusts as a proxy (installer:
  # server.rate_limit.trusted_proxies = the internal subnet).
  SERVER_IP=$(on "docker inspect -f '{{(index .NetworkSettings.Networks \"kubeify-internal\").IPAddress}}' kubeify-server")
  say "latency while idle (direct, 20 simulated users)"
  kl latency --label idle-direct --seconds "$LATENCY_SECONDS" --direct "http://$SERVER_IP:8080" --users 20 --rps 80
  kl pages --label idle
  say "churn (config/image changes, redeploys, rollbacks) with concurrent API load"
  kl latency --label during-churn --seconds 120 --direct "http://$SERVER_IP:8080" --users 20 --rps 40 &
  LAT=$!
  kl churn --images "$R/images.json"
  wait "$LAT" || true
  say "backups to MinIO"
  kl mkbucket --s3-endpoint "http://$GW:9000" --s3-key "$S3_KEY" --s3-secret "$S3_SECRET" --bucket kload
  kl backups --s3-endpoint "http://$GW:9000" --s3-key "$S3_KEY" --s3-secret "$S3_SECRET" --bucket kload
  kl pages --label after-churn
fi

# ---------------------------------------------------------------- chaos
if [ "$MODE" = chaos ] || [ "$MODE" = all ]; then
  if [ "$MODE" = chaos ] && [ "$RESUME" != 1 ]; then
    kl populate --images "$R/images.json" --orgs 1 --apps 8 --compose 0 --dbs 2 --cron 0
    kl deploy-all --label chaos-initial
    kl mkbucket --s3-endpoint "http://$GW:9000" --s3-key "$S3_KEY" --s3-secret "$S3_SECRET" --bucket kload
  fi
  # The webhook receiver runs in its own container (a LAN neighbour) on the
  # installer's edge network, which the server can reach (Docker isolates
  # the other bridges from it). Kubeify (rightly) refuses to notify the
  # control-plane host's own addresses (its public IP, its bridges'
  # gateways) and its private networks (mesh, internal network).
  # shellcheck disable=SC2016 # expanded remotely
  HOOK_IP=$(on "R=$R sh -s" <<'EOF'
set -eu
docker rm -f kload-hook >/dev/null 2>&1 || true
img=mirror.gcr.io/library/python:3.13-alpine
i=0; until docker pull -q "$img" >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 6 ] || exit 1; sleep 60; done
docker run -d --name kload-hook --network kubeify-edge -v "$R:/w" "$img" python3 /w/hook.py --bind 0.0.0.0 --port 18099 --out /w/hooks.jsonl >/dev/null
docker inspect -f '{{(index .NetworkSettings.Networks "kubeify-edge").IPAddress}}' kload-hook
EOF
)
  kl chaos-prepare --hook "http://$HOOK_IP:18099/hook" --s3-endpoint "http://$GW:9000" --s3-key "$S3_KEY" --s3-secret "$S3_SECRET" --bucket kload
  say "chaos (d): Postgres restart while jobs run"
  kl chaos-pg
  say "chaos (a): kill a control-plane instance mid-deploy"
  kl chaos-ha
  say "chaos (b): kill an agent during a deploy and during a backup"
  kl chaos-agent --nodes "$NODES"
  say "chaos (c): fill disks (a node's root, the Postgres volume)"
  kl chaos-disk --node "kload-node-$NODES" --nodes "$NODES"
fi

say "results"
kl report | tee "$WORK/results.json" | head -c 4000
echo
