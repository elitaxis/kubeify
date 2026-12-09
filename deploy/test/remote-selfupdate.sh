#!/bin/sh
# Phase 8 rehearsal over SSH: Kubeify updating itself.
#
#   deploy/test/remote-selfupdate.sh <ssh-target> <public-host> <web-image> <dir-A> <dir-B> <dir-C>
#   (<web-image>: the dashboard image of a 1.1 release A, built from its tag;
#   releases since then serve the dashboard from the server image, and their
#   installer removes the old web container on the way up.)
#
# Each release directory holds what a release build produces for x86_64:
#   kubeify, kubeify-agent   static musl binaries (development builds)
#   server.image             the local name of its kubeify-server image
#   VERSION                  its version
# A is the release to install, B a newer one with a harmless expand
# migration (`selfupdate_probe`, version in B/PROBE_MIGRATION), C a newer one
# whose server never passes readiness.
#
# The target must be a DISPOSABLE server. Like remote-dr.sh it signs the
# release manifests with a throwaway key (never the real release key),
# serves the images from a temporary loopback registry on the server and the
# release files from a file:// mirror, and installs A with install.sh. Then:
#   - the channel pointer moves to B; the control plane finds B (through its
#     agent, the mirror is file://), verifies it, shows the plan (the expand
#     migration, digests), and the update runs from the API: the host's agent
#     starts `kubeify update`, which pulls B, applies the expand migration
#     while A serves, swaps the stack readiness-gated, and the control plane
#     checks the new instance and agent; afterwards the API, the CLI, the
#     host's agent and the server image are B and the migration is applied;
#   - the agent update guard (run under systemd as the transient timer would)
#     restores a kept agent binary over one that exits at start;
#   - the pointer moves to C; its update fails readiness on the host, which
#     rolls back to B by itself; the run ends `rolled_back` and B serves;
# and finally uninstall --purge and removal of everything it created.
set -eu

[ $# -eq 6 ] || { sed -n '2,13p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
WEB_IMAGE=$3
A=$4
B=$5
C=$6
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-selfupdate-test"
R=/root/kubeify-remote-selfupdate-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
PORT=8443
PASSWORD="correct horse battery staple 1"
TARGET=x86_64-unknown-linux-musl
VA=$(cat "$A/VERSION")
VB=$(cat "$B/VERSION")
VC=$(cat "$C/VERSION")
PROBE=$(cat "$B/PROBE_MIGRATION")

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R sh -s" <<'EOF' || true
/usr/local/bin/kubeify uninstall --yes --purge --delete-workload-volumes >/dev/null 2>&1 || true
for u in $(systemctl list-units --all --plain --no-legend 'kubeify-self-update-*' 2>/dev/null | awk '{print $1}'); do
  systemctl stop "$u" >/dev/null 2>&1 || true
done
systemctl reset-failed 'kubeify-self-update-*' >/dev/null 2>&1 || true
for u in $(systemctl list-units --all --plain --no-legend 'kubeify-agent-update-guard-*' 2>/dev/null | awk '{print $1}'); do
  systemctl stop "$u" >/dev/null 2>&1 || true
done
systemctl reset-failed 'kubeify-agent-update-guard-*' >/dev/null 2>&1 || true
for c in $(docker ps -aq --filter label=kubeify.managed=true); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
for c in $(docker ps -aq --filter label=dev.kubeify.managed=true); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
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
if [ -f "$R/volumes-before" ]; then
  docker volume ls -q | sort | comm -13 "$R/volumes-before" - | while read -r v; do
    docker volume rm -f "$v" >/dev/null 2>&1 || true
  done
fi
rm -rf "$R" /usr/local/bin/kubeify /usr/local/bin/kubeify-agent /var/log/kubeify /var/lib/kubeify-agent /etc/kubeify-agent
# Releases built before uninstall --purge knew the self-update files.
rm -rf /etc/kubeify/releases /etc/kubeify/update.json
rmdir /etc/kubeify 2>/dev/null || true
systemctl stop kubeify-network.service >/dev/null 2>&1 || true
echo "server cleaned"
EOF
}

say "throwaway signing key and a release mirror with $VA, $VB and $VC in $WORK"
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "record the server's state, copy the images, start a temporary registry"
on "mkdir -p $R && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker volume ls -q | sort > $R/volumes-before"
on "test ! -e /etc/kubeify && test ! -e /etc/kubeify-agent" || fail "Kubeify is already installed on the server"
trap cleanup_remote EXIT
SA=$(cat "$A/server.image")
SB=$(cat "$B/server.image")
SC=$(cat "$C/server.image")
docker save "$SA" "$SB" "$SC" "$WEB_IMAGE" | gzip -1 | on "gunzip | docker load"
python3 -c 'import json, sys
for d in json.load(open(sys.argv[1]))["dependencies"].values():
    print(d["repository"].removeprefix("docker.io/") + ":" + d["tag"] + "@" + d["digest"])' \
  "$ROOT/deploy/release/release.json" | on "cat > $R/deps"
DIGESTS=
for attempt in 1 2 3 4 5; do
  # shellcheck disable=SC2016 # expanded remotely
  if DIGESTS=$(on "R=$R REG=$REG REGISTRY_IMAGE=$REGISTRY_IMAGE SERVER_IMAGE=$SA WEB_IMAGE=$WEB_IMAGE sh -s" <"$ROOT/deploy/test/remote-registry.sh"); then
    break
  fi
  [ "$attempt" -lt 5 ] || fail "could not fill the temporary registry"
  echo "registry seeding failed (attempt $attempt); retrying in 120 s"
  on "docker rm -f -v kubeify-remote-test-registry >/dev/null 2>&1 || true"
  sleep 120
done
WEB_DIGEST=$(printf '%s\n' "$DIGESTS" | sed -n 's/^web=//p')
DA=$(printf '%s\n' "$DIGESTS" | sed -n 's/^server=//p')
push_server() { # <image> <tag> -> digest
  # shellcheck disable=SC2016 # expanded remotely
  on "REG=$REG IMG=$1 TAG=$2 R=$R sh -s" <<'EOF'
docker tag "$IMG" "$REG/elitaxis/kubeify-server:$TAG"
printf '%s\n' "$REG/elitaxis/kubeify-server:$TAG" >>"$R/images-created"
docker push -q "$REG/elitaxis/kubeify-server:$TAG" >/dev/null
docker buildx imagetools inspect "$REG/elitaxis/kubeify-server:$TAG" --format '{{json .Manifest}}' |
  sed -n 's/.*"digest": *"\(sha256:[0-9a-f]*\)".*/\1/p' | head -n 1
EOF
}
DB=$(push_server "$SB" b)
DC=$(push_server "$SC" c)
{ [ -n "$DA" ] && [ -n "$DB" ] && [ -n "$DC" ] && [ -n "$WEB_DIGEST" ]; } || fail "missing digests"
echo "   server $VA=$DA $VB=$DB $VC=$DC"

release() { # <dir> <version> <server digest> <with probe migration: yes|no>
  rel="$WORK/mirror/download/v$2"
  mkdir -p "$rel"
  cp "$1/kubeify" "$rel/kubeify-$TARGET"
  cp "$1/kubeify-agent" "$rel/kubeify-agent-$TARGET"
  # install.sh trusts only the release key: the mirror serves a copy
  # that trusts the throwaway key its SHA256SUMS is signed with.
  sed "s|^RELEASE_PUBKEY=.*|RELEASE_PUBKEY='$(sed -n 2p "$WORK/key/minisign.pub")'|" \
    "$ROOT/deploy/install/install.sh" >"$rel/install.sh"
  (cd "$ROOT" && cargo xtask release-manifest --version "$2" --dist "$rel" --allow-missing \
    --server-image "ghcr.io/elitaxis/kubeify-server@$3" \
    --web-image "ghcr.io/elitaxis/kubeify-web@$WEB_DIGEST" --out "$rel/manifest.json")
  if [ "$4" = yes ]; then
    python3 - "$rel/manifest.json" "$PROBE" <<'EOF'
import json, sys
p, v = sys.argv[1], int(sys.argv[2])
m = json.load(open(p))
m["migrations"].append({"version": v, "description": "selfupdate probe", "phase": "expand"})
json.dump(m, open(p, "w"), indent=2)
open(p, "a").write("\n")
EOF
  fi
  (cd "$ROOT" && MINISIGN_SECRET_KEY=$(cat "$WORK/key/minisign.key") \
    cargo xtask sign-manifest --manifest "$rel/manifest.json" --pubkey "$WORK/key/minisign.pub")
  (cd "$rel" && sha256sum kubeify-*-unknown-linux-musl install.sh manifest.json manifest.json.minisig >SHA256SUMS)
  (cd "$ROOT" && MINISIGN_SECRET_KEY=$(cat "$WORK/key/minisign.key") \
    cargo xtask sign-sums --file "$rel/SHA256SUMS" --version "$2" --pubkey "$WORK/key/minisign.pub")
}
release "$A" "$VA" "$DA" no
release "$B" "$VB" "$DB" yes
release "$C" "$VC" "$DC" yes
mkdir -p "$WORK/mirror/download/channel"
(cd "$ROOT" && cargo xtask channel-pointer --version "$VA" --out "$WORK/mirror/download/channel")
tar -C "$WORK" -czf - mirror key/minisign.pub | on "tar -C $R -xzf -"
point() { # <version>: move the stable pointer on the server's mirror
  on "printf '{\"schema\":1,\"channel\":\"stable\",\"version\":\"%s\"}\n' $1 > $R/mirror/download/channel/stable.json"
}

FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --port $PORT"
ENV="KUBEIFY_DOWNLOAD_URL=file://$R/mirror KUBEIFY_NO_COSIGN=1"

say "install $VA through install.sh"
on "env $ENV LANG=C.UTF-8 sh $R/mirror/download/v$VA/install.sh --version $VA --yes $FLAGS --host $PUBLIC_HOST" >"$WORK/install.out"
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
cp_on() { # <version>: the control-plane host's agent is online on <version>
  api GET /servers 2>/dev/null | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' and s['agent_version'] == '$1' for s in d) else 1)"
}
api_version() { curl -fsS --cacert "$WORK/ca.pem" -m 5 "$BASE/api/v1/version" 2>/dev/null | py "print(d['version'])" 2>/dev/null || true; }
wait_run() { # <run id> -> final state (progress on stderr); tolerates the API going away during the swap
  i=0; last=
  while :; do
    st=$(api GET "/instance/updates/runs/$1" 2>/dev/null | py "print(d['state'] + ' ' + (d.get('current_step') or ''))" 2>/dev/null || echo "unreachable")
    if [ "$st" != "$last" ]; then echo "   $(date -u +%H:%M:%S) $st" >&2; last=$st; fi
    case $st in succeeded* | failed* | rolled_back* | cancelled*) break ;; esac
    i=$((i + 1)); [ "$i" -lt 900 ] || fail "run $1 did not finish"; sleep 2
  done
  api GET "/instance/updates/runs/$1" >"$WORK/run-$1.json"
  py "print(d['state'])" <"$WORK/run-$1.json"
}
show_run() { # <run id>
  py "
print('   run', d['kind'], d['from_version'], '->', d['to_version'], d['state'], d.get('error') or '')
for s in d['steps']:
    print('     -', s['key'], s['state'], s['detail'])
" <"$WORK/run-$1.json"
}

say "first-admin setup; the control plane runs $VA"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"$PASSWORD\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
wait_for "the control-plane agent online on $VA" 180 cp_on "$VA"
[ "$(api_version)" = "$VA" ] || fail "the API is not $VA"
api GET /instance/updates | py "print('  current', d['current_version'], d['build_kind'], 'source', d['source_url']); sys.exit(0 if d['available'] is None else 1)" || fail "an update is offered before any newer release exists"

say "$VB is published: found on the channel, verified, planned"
point "$VB"
api POST /instance/updates/check | py "print('  available', d['available'] and d['available']['version'], 'error', d['last_check_error']); sys.exit(0 if d['available'] and d['available']['version'] == '$VB' else 1)" || fail "$VB is not offered"
api GET "/instance/updates/plan?version=$VB" >"$WORK/plan-b.json"
py "
print('  blockers', d['blockers'], 'warnings', d['warnings'])
print('  expand', [m['version'] for m in d['expand_migrations']], 'contract', [m['version'] for m in d['contract_migrations']])
print('  server image', [i['reference'] for i in d['images'] if i['name'] == 'server'][0])
sys.exit(0 if not d['blockers'] and any(m['version'] == $PROBE for m in d['expand_migrations']) else 1)
" <"$WORK/plan-b.json" || fail "unexpected plan for $VB"
if api POST /instance/updates/runs "{\"version\":\"$VB\"}" >/dev/null 2>&1; then
  fail "the update started without a self-backup or a reason"
fi

say "update to $VB (rolling, from the API)"
RUN_B=$(api POST /instance/updates/runs "{\"version\":\"$VB\",\"backup_override_reason\":\"vps3 rehearsal: no backup destination\"}" | py "print(d['id'])")
STATE=$(wait_run "$RUN_B")
show_run "$RUN_B"
[ "$STATE" = succeeded ] || fail "the update to $VB ended $STATE"
[ "$(api_version)" = "$VB" ] || fail "the API does not report $VB"
wait_for "the control-plane agent online on $VB" 120 cp_on "$VB"
on "kubeify version | head -n 1" | grep -q "$VB" || fail "the host's CLI is not $VB"
on "docker inspect kubeify-server --format '{{.Config.Image}}'" | grep -q "$DB" || fail "kubeify-server does not run $VB's image"
on "docker exec kubeify-postgres psql -U kubeify -d kubeify -tAc \"SELECT count(*) FROM _sqlx_migrations WHERE version = $PROBE AND success\"" | grep -qx 1 || fail "the expand migration of $VB is not applied"
on "docker exec kubeify-postgres psql -U kubeify -d kubeify -tAc 'SELECT count(*) FROM selfupdate_probe'" >/dev/null || fail "the probe table is missing"
on "cat /etc/kubeify/update.json"
on "kubeify update --check" | tail -n 2

say "agent update guard: a new agent binary that crashes at start is replaced by the kept one"
# A scratch agent layout (not the host's agent): the "new" binary exits 1
# at once (it never arms its own watchdog), the kept previous binary is the
# host's real kubeify-agent, and the pending marker is past its deadline.
# The guard runs under systemd the way the transient timer would start it.
# shellcheck disable=SC2016 # expanded remotely
on "R=$R VB=$VB sh -s" <<'EOF' || fail "the update guard did not restore the previous binary"
set -eu
G=$R/guard
rm -rf "$G"
mkdir -p "$G/etc" "$G/var/self-update" "$G/bin"
chmod 700 "$G/var" "$G/var/self-update"
printf '#!/bin/sh\nexit 1\n' > "$G/bin/kubeify-agent"
chmod 755 "$G/bin/kubeify-agent"
install -m 0755 /usr/local/bin/kubeify-agent "$G/var/self-update/kubeify-agent.previous"
printf '{"from":"%s","to":"99.0.0","deadline":%s,"state":"pending","error":""}' "$VB" "$(( $(date +%s) - 10 ))" > "$G/var/self-update/pending.json"
if "$G/bin/kubeify-agent"; then echo "the crashing binary did not crash"; exit 1; fi
systemd-run --unit=kubeify-agent-update-guard-rehearsal --collect --wait --quiet -- \
  "$G/var/self-update/kubeify-agent.previous" --config-dir "$G/etc" --state-dir "$G/var" \
  update-guard --binary "$G/bin/kubeify-agent"
cmp -s "$G/bin/kubeify-agent" /usr/local/bin/kubeify-agent
"$G/bin/kubeify-agent" version
grep -q '"rolled_back"' "$G/var/self-update/pending.json"
rm -rf "$G"
echo "   the guard restored the previous binary and marked the update rolled back"
EOF
wait_for "the control-plane agent online on $VB after the guard restarted the service" 120 cp_on "$VB"

say "$VC is published; its server never becomes ready: automatic rollback to $VB"
point "$VC"
api POST /instance/updates/check | py "sys.exit(0 if d['available'] and d['available']['version'] == '$VC' else 1)" || fail "$VC is not offered"
RUN_C=$(api POST /instance/updates/runs "{\"version\":\"$VC\",\"backup_override_reason\":\"vps3 rehearsal: broken release\"}" | py "print(d['id'])")
STATE=$(wait_run "$RUN_C")
show_run "$RUN_C"
[ "$STATE" = rolled_back ] || fail "the update to $VC ended $STATE, not rolled_back"
wait_for "the API on $VB again" 300 sh -c "[ \"\$(curl -fsS --cacert '$WORK/ca.pem' -m 5 '$BASE/api/v1/version' 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"version\"])' 2>/dev/null)\" = '$VB' ]"
wait_for "the control-plane agent online on $VB again" 300 cp_on "$VB"
on "kubeify version | head -n 1" | grep -q "$VB" || fail "the host's CLI is not $VB after the rollback"
on "docker inspect kubeify-server --format '{{.Config.Image}}'" | grep -q "$DB" || fail "kubeify-server does not run $VB's image after the rollback"
DASH=$(curl -sS --cacert "$WORK/ca.pem" -o /dev/null -m 10 -w '%{http_code}' "$BASE/")
case $DASH in 200 | 307 | 308) echo "   dashboard $DASH" ;; *) fail "the dashboard answers $DASH" ;; esac
api GET /instance/updates | py "print('  history', [(r['kind'], r['to_version'], r['state']) for r in d['history']])"

say "status"
on "kubeify status" | head -n 12

say "PASS"
