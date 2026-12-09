#!/bin/sh
# Phase 7 disaster-recovery rehearsal over SSH (Kubeify self-backups).
#
#   deploy/test/remote-dr.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary>
#
# The target must be a DISPOSABLE server. Like remote-routing.sh it signs a
# release manifest with a throwaway key (never the real release key),
# serves the images from a temporary loopback registry on the server and
# installs the control plane with install.sh. Then:
#   - state: the owner, a project with an image app and an sslip.io domain,
#     deployed and reachable from this machine, an encrypted secret
#     variable, the internal CA (the host's agent);
#   - the recovery key is exported on the host, copied here and REMOVED from
#     the server (offline);
#   - a local-disk destination on the server (/srv/kubeify-dr-backups) and a
#     self-backup with `kubeify backup create`;
#   - a postgres database backed up to a mesh destination on the same host
#     (the agent's store under /var/lib/kubeify-agent/backups) and
#     restore-tested from it;
#   - the machine is "lost": `kubeify uninstall --yes --purge
#     --delete-workload-volumes` (only the backup directory survives);
#   - `install.sh restore --from /srv/kubeify-dr-backups` with the recovery
#     key: same owner password, same project/app/domain/secret, the
#     backup marked restored, the new host took over the old one
#     (placement moved, old record removed, same name), the app redeployed
#     and reachable again through its domain; a second run is a no-op;
#   - `restore --force` with a wrong (well-formed) key over the live
#     installation is refused before anything is removed;
# and finally uninstall --purge and removal of everything it created
# (backup directory, registry, images, packages). Other containers are not
# touched.
set -eu

[ $# -eq 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-dr-test"
R=/root/kubeify-remote-dr-test
BK=/srv/kubeify-dr-backups
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
WHOAMI=mirror.gcr.io/traefik/whoami:v1.11.0
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443
PASSWORD="correct horse battery staple 1"
SECRET=vps3-dr-secret-0xC0FFEE

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

IP=$(getent ahostsv4 "$PUBLIC_HOST" | awk 'NR == 1 {print $1}')
[ -n "$IP" ] || fail "cannot resolve $PUBLIC_HOST"
D="$(printf '%s' "$IP" | tr . -).sslip.io"

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R BK=$BK sh -s" <<'EOF' || true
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
rm -rf "$R" "$BK" /usr/local/bin/kubeify /var/log/kubeify /var/lib/kubeify-agent
echo "server cleaned"
EOF
}

say "throwaway signing key and release mirror ($VERSION) in $WORK; names under $D"
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "record the server's state, copy images, start a temporary registry"
on "mkdir -p $R && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker volume ls -q | sort > $R/volumes-before && docker ps -a --format '{{.Names}}' > $R/containers-before && cat $R/containers-before"
on "test ! -e $BK && test ! -e /etc/kubeify" || fail "$BK or /etc/kubeify already exists on the server"
trap cleanup_remote EXIT
docker save "$SERVER_IMAGE" "$WEB_IMAGE" | gzip -1 | on "gunzip | docker load"
python3 -c 'import json, sys
for d in json.load(open(sys.argv[1]))["dependencies"].values():
    print(d["repository"].removeprefix("docker.io/") + ":" + d["tag"] + "@" + d["digest"])' \
  "$ROOT/deploy/release/release.json" | on "cat > $R/deps"
# mirror.gcr.io answers 429 under quota pressure: retry the seeding.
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

FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --port $PORT"
ENV="KUBEIFY_DOWNLOAD_URL=file://$R/mirror KUBEIFY_NO_COSIGN=1"
INSTALL_SH="$R/mirror/download/v$VERSION/install.sh"

say "install through install.sh"
on "env $ENV LANG=C.UTF-8 sh $INSTALL_SH --version $VERSION --yes $FLAGS --host $PUBLIC_HOST" >"$WORK/install.out"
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
in_sync() { # <server id>
  api GET "/servers/$1/routing" | py "sys.exit(0 if d['in_sync'] and d['revision'] > 0 else 1)"
}
serves() { [ "$(curl -sS -o /dev/null -m 5 -w '%{http_code}' "$1" 2>/dev/null)" = 200 ]; }
code() { # <url> -> status code
  curl -sS -o /dev/null -m 10 -w '%{http_code}' "$1" || true
}
cp_ready() { api GET /servers | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' and s['facts'] and s['facts']['docker']['state'] == 'running' for s in d) else 1)"; }

say "first-admin setup, a project with an app, a domain and a secret"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"$PASSWORD\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
wait_for "the control-plane server online with Docker" 120 cp_ready
OLD_SERVER=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane']][0])")
OLD_NAME=$(api GET /servers | py "print([s['name'] for s in d if s['is_control_plane']][0])")
ORG=$(api GET /orgs | py "print((d['items'] if isinstance(d, dict) else d)[0]['id'])")
api PUT "/servers/$OLD_SERVER/routing" "{\"public_address\":\"$IP\"}" | py "print('  public address', d['public_address'])"
ENV_ID=$(api POST "/orgs/$ORG/projects" '{"name":"Disaster"}' | py "print(d['environments'][0]['id'])")
HEALTH='{"probe":{"type":"tcp","port":80},"interval_seconds":2,"timeout_seconds":2,"retries":3}'
WHO=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"Who\",\"slug\":\"who\",\"kind\":\"app\",\"spec\":{\"source\":{\"type\":\"image\",\"image\":\"$WHOAMI\"},\"ports\":[{\"container_port\":80}],\"health_check\":$HEALTH,\"drain_seconds\":1}}" | py "print(d['id'])")
api POST "/resources/$WHO/variables" "{\"name\":\"DR_SECRET\",\"value\":\"$SECRET\",\"secret\":true,\"build\":false,\"runtime\":true}" >/dev/null
api POST "/resources/$WHO/domains" "{\"hostname\":\"who.$D\",\"https_redirect\":false}" | py "print('  domain', d['hostname'], '->', d['target_port'])"
D1=$(api POST "/resources/$WHO/deploy" '{}' | py "print(d['id'])")
wait_deployment "$D1"
wait_for "routing applied (before)" 300 in_sync "$OLD_SERVER"
wait_for "http://who.$D/ (before)" 120 serves "http://who.$D/"
curl -sS -m 5 "http://who.$D/" | grep -q "^Hostname:" || fail "the app does not answer through its domain"
echo "   http://who.$D/ -> 200"
snapshot() { # -> JSON of what must survive
  P=$(api GET "/orgs/$ORG/projects" | py "print(json.dumps(sorted(p['name'] for p in (d['items'] if isinstance(d, dict) else d))))")
  RS=$(api GET "/resources/$WHO" | py "print(json.dumps({'name': d['name'], 'image': d['spec']['source']['image']}))")
  DOM=$(api GET "/resources/$WHO/domains" | py "print(json.dumps(sorted(x['hostname'] for x in d['domains'])))")
  ME=$(api GET /me | py "print(json.dumps(d.get('email') or d.get('user', {}).get('email')))")
  printf '{"projects":%s,"resource":%s,"domains":%s,"me":%s}\n' "$P" "$RS" "$DOM" "$ME"
}
BEFORE=$(snapshot)
echo "   before: $BEFORE"
REVEAL_BEFORE=$(api GET "/resources/$WHO/variables" | py "print(json.dumps(sorted(v['name'] for v in (d['items'] if isinstance(d, dict) else d))))")

say "recovery key: exported on the host, kept here, removed from the server"
on "kubeify backup recovery-key export --yes --out $R/recovery.key" | tee "$WORK/rk.out"
on "cat $R/recovery.key" >"$WORK/recovery.key"
on "shred -u $R/recovery.key 2>/dev/null || rm -f $R/recovery.key"
grep -q '^KUBEIFY-RECOVERY-2-' "$WORK/recovery.key" || fail "no recovery key (with the manifest verify key)"
# The secret part of the key text (base64url: safe to quote) must not be
# anywhere Kubeify keeps files or logs on the server.
KEY_BODY=$(sed -n 's/^KUBEIFY-RECOVERY-2-//p' "$WORK/recovery.key")
[ -n "$KEY_BODY" ] || fail "cannot read the recovery key"
if on "grep -rqsF '$KEY_BODY' /etc/kubeify /var/log/kubeify"; then fail "the recovery key is stored on the server"; fi
RK_ID=$(sed -n 's/.*recovery key (\(rk-[0-9a-f]*\)).*/\1/p' "$WORK/rk.out" | head -n 1)
echo "   recovery key $RK_ID"

say "self-backup to a local directory on the server ($BK)"
DEST=$(api POST /instance/backup-destinations "{\"name\":\"DR disk\",\"server_id\":\"$OLD_SERVER\",\"config\":{\"kind\":\"local\",\"path\":\"$BK\"}}" | py "print(d['id'])")
api PATCH /instance/self-backup "{\"destination_ids\":[\"$DEST\"],\"enabled\":true}" | py "print('  problems:', d['problems'], 'next run', d['next_run_at'])"
on "kubeify backup create" | tee "$WORK/backup.out"
grep -q succeeded "$WORK/backup.out" || fail "the self-backup did not succeed"
BACKUP=$(api GET /instance/self-backups | py "print([b['id'] for b in d['items'] if b['status'] == 'succeeded'][0])")
api GET /instance/self-backup | py "print('  last success:', d['last_success_at']); sys.exit(0 if d['last_success_at'] else 1)" || fail "no last-success indicator"
on "find $BK -type f | sort; ls -la $BK/self/$BACKUP"
if on "grep -rqs '$SECRET' $BK"; then fail "a secret is readable in the backup"; fi
if on "grep -rqs \"\$(cat /etc/kubeify/secrets/master-key)\" $BK"; then fail "the master key is readable in the backup"; fi
on "kubeify restore --from $BK --list" | tee "$WORK/list.out"
grep -q "$BACKUP" "$WORK/list.out" || fail "restore --list does not show the backup"

say "mesh destination on the host (store under the agent's state dir): backup + restore test"
# Council R1 (GLM H1): the store must accept its own root in a release
# build (/var/lib/kubeify-agent/backups/<namespace>).
DB=$(api POST "/environments/$ENV_ID/databases" "{\"name\":\"drdb\",\"slug\":\"drdb\",\"engine\":\"postgres\",\"placement\":{\"server_id\":\"$OLD_SERVER\"}}" | py "print(d['id'])")
wait_deployment "$(api GET "/resources/$DB/deployments" | py "print(d['items'][0]['id'])")"
MESH=$(api POST "/orgs/$ORG/backup-destinations" "{\"name\":\"mesh store\",\"server_id\":\"$OLD_SERVER\",\"config\":{\"kind\":\"mesh\"}}" | py "print(d['id'])") || fail "cannot create a mesh destination"
api POST "/backup-destinations/$MESH/test" '{}' | py "print('  test:', d['ok'], d['message']); sys.exit(0 if d['ok'] else 1)" || fail "the mesh store refuses its own root"
MB=$(api POST "/resources/$DB/backups" "{\"destination_ids\":[\"$MESH\"]}" | py "print(d['id'])")
backup_done() { st=$(api GET "/backups/$MB" | py "print(d['status'])"); [ "$st" != queued ] && [ "$st" != running ]; }
wait_for "the backup to the mesh store" 300 backup_done
api GET "/backups/$MB" | py "print('  backup', d['status'], [c['status'] for c in d['copies']]); sys.exit(0 if d['status'] == 'succeeded' else 1)" || fail "the backup to the mesh store failed"
on "find /var/lib/kubeify-agent/backups -name manifest.json | grep -q ." || fail "nothing in the mesh store"
api POST "/backups/$MB/restore-test" '{}' >/dev/null
test_done() { st=$(api GET "/backups/$MB" | py "print(d.get('restore_test_status') or '')"); [ "$st" = passed ] || [ "$st" = failed ]; }
wait_for "the restore test from the mesh store" 600 test_done
api GET "/backups/$MB" | py "print('  restore test', d['restore_test_status'], d.get('restore_test_message') or ''); sys.exit(0 if d['restore_test_status'] == 'passed' else 1)" || fail "the restore test from the mesh store failed"

say "the machine is lost: uninstall --purge (only $BK survives)"
on "kubeify uninstall --yes --purge --delete-workload-volumes" >"$WORK/uninstall.out" 2>&1 || { tail -n 20 "$WORK/uninstall.out"; fail "uninstall"; }
on "test ! -e /etc/kubeify && ! docker ps -a --format '{{.Names}}' | grep -Eq '^kubeify-(postgres|server|web|traefik|edge|probe)\$' && test -d $BK/self/$BACKUP" || fail "the purge left Kubeify behind (or removed the backups)"
if [ "$(code "http://who.$D/")" = 200 ]; then fail "the app still answers after the purge"; fi
rm -f "$JAR"

say "kubeify restore without the recovery key, with a wrong key: refused, nothing changed"
on "printf 'KUBEIFY-RECOVERY-1-%s\n' AAAA > $R/wrong.key"
if on "env $ENV sh $INSTALL_SH --version $VERSION restore --from $BK --recovery-key-file $R/wrong.key --yes $FLAGS" >"$WORK/wrong.out" 2>&1; then
  fail "a restore with a wrong key succeeded"
fi
on "test ! -e /etc/kubeify/install.json" || fail "a refused restore changed the machine"

say "kubeify restore --from $BK with the recovery key (through install.sh)"
on "cat > $R/rk && chmod 600 $R/rk" <"$WORK/recovery.key"
on "env $ENV LANG=C.UTF-8 sh $INSTALL_SH --version $VERSION restore --from $BK --recovery-key-file $R/rk --yes $FLAGS --host $PUBLIC_HOST" >"$WORK/restore.out" 2>&1 || { tail -n 40 "$WORK/restore.out"; fail "restore"; }
tail -n 25 "$WORK/restore.out"
grep -q "Restored Kubeify from backup $BACKUP" "$WORK/restore.out" || fail "the restore did not report success"
if grep -q "kubeify_setup_" "$WORK/restore.out"; then fail "a restore printed a setup token"; fi
on cat /etc/kubeify/traefik/certs/bootstrap.crt >"$WORK/ca.pem"

say "the same owner signs in; data, secrets and the backup history are back"
api POST /auth/login "{\"email\":\"owner@example.com\",\"password\":\"$PASSWORD\"}" | py "print('  signed in:', 'mfa' not in json.dumps(d))"
AFTER=$(snapshot)
echo "   after:  $AFTER"
[ "$AFTER" = "$BEFORE" ] || fail "state differs after the restore"
REVEAL_AFTER=$(api GET "/resources/$WHO/variables" | py "print(json.dumps(sorted(v['name'] for v in (d['items'] if isinstance(d, dict) else d))))")
[ "$REVEAL_AFTER" = "$REVEAL_BEFORE" ] || fail "variables differ"
VID=$(api GET "/resources/$WHO/variables" | py "print([v['id'] for v in (d['items'] if isinstance(d, dict) else d) if v['name'] == 'DR_SECRET'][0])")
VAL=$(api POST "/variables/$VID/reveal" '{}' | py "print(d.get('value'))")
[ "$VAL" = "$SECRET" ] || fail "the secret variable does not decrypt after the restore (got '$VAL')"
echo "   the secret variable decrypts with the restored master key"
api GET "/instance/self-backups/$BACKUP" | py "print('  backup', d['id'], d['status'], 'restored_at', d['restored_at']); sys.exit(0 if d['restored_at'] else 1)" || fail "the backup is not marked restored"

say "the new host took over the lost one"
wait_for "the control-plane server online" 180 cp_ready
api GET '/servers?include_removed=true' | py "[print('  ', s['id'], s['name'], s['status'], 'cp' if s['is_control_plane'] else '') for s in d]" || true
NEW_SERVER=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane'] and s['status'] == 'online'][0])")
NEW_NAME=$(api GET /servers | py "print([s['name'] for s in d if s['id'] == '$NEW_SERVER'][0])")
[ "$NEW_SERVER" != "$OLD_SERVER" ] || fail "no new control-plane host"
[ "$NEW_NAME" = "$OLD_NAME" ] || fail "the new host is '$NEW_NAME', not '$OLD_NAME'"
api GET /servers | py "sys.exit(1 if any(s['id'] == '$OLD_SERVER' for s in d) else 0)" || fail "the old host is still in the pool"
PLACED=$(api GET "/resources/$WHO" | py "print(d.get('server_id') or '')")
[ "$PLACED" = "$NEW_SERVER" ] || fail "the app is placed on '$PLACED', not the new host"

say "redeploy the app on the new host; it answers through its domain again"
D2=$(api POST "/resources/$WHO/deploy" '{}' | py "print(d['id'])")
wait_deployment "$D2"
wait_for "routing applied (after)" 300 in_sync "$NEW_SERVER"
wait_for "http://who.$D/ (after)" 180 serves "http://who.$D/"
curl -sS -m 5 "http://who.$D/" | grep -E '^(Hostname|Host):' | sed 's/^/   /'
DASH=$(curl -sS --cacert "$WORK/ca.pem" -o /dev/null -m 10 -w '%{http_code}' "$BASE/")
echo "   dashboard $DASH"
case $DASH in 200 | 307 | 308) ;; *) fail "the dashboard answers $DASH" ;; esac

say "running the restore again does nothing"
on "env $ENV sh $INSTALL_SH --version $VERSION restore --from $BK --recovery-key-file $R/rk --yes $FLAGS --host $PUBLIC_HOST" >"$WORK/again.out" 2>&1 || { tail -n 20 "$WORK/again.out"; fail "second restore"; }
grep -q "already restored" "$WORK/again.out" || fail "the second restore did not recognize the finished one"

say "a restore over a live installation is refused without --force"
if on "env $ENV sh $INSTALL_SH --version $VERSION restore --from $BK --recovery-key-file $R/rk --backup $BACKUP --yes $FLAGS" >"$WORK/over.out" 2>&1; then
  grep -q "already restored" "$WORK/over.out" || fail "a restore over a live install was not refused"
fi

say "--force with a wrong recovery key leaves the live installation intact (H1)"
# A well-formed key with the right verify key but another X25519 secret.
python3 - "$WORK/recovery.key" >"$WORK/wrong-force.key" <<'PY'
import base64, hashlib, os, sys
text = open(sys.argv[1]).read().strip()
body = text[len("KUBEIFY-RECOVERY-2-"):]
raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
new = os.urandom(32) + raw[32:64]
new += hashlib.sha256(new).digest()[:4]
print("KUBEIFY-RECOVERY-2-" + base64.urlsafe_b64encode(new).decode().rstrip("="))
PY
on "cat > $R/wrong-force.key && chmod 600 $R/wrong-force.key" <"$WORK/wrong-force.key"
# The restore above ran with --host $PUBLIC_HOST: that is what --force asks to type.
HOSTNAME_CONFIRM=$PUBLIC_HOST
if on "env $ENV sh $INSTALL_SH --version $VERSION restore --from $BK --recovery-key-file $R/wrong-force.key --backup $BACKUP --force --confirm $HOSTNAME_CONFIRM --yes $FLAGS" >"$WORK/force-wrong.out" 2>&1; then
  tail -n 20 "$WORK/force-wrong.out"
  fail "a --force restore with a wrong key succeeded"
fi
grep -q "does not open" "$WORK/force-wrong.out" || { tail -n 20 "$WORK/force-wrong.out"; fail "the wrong key was not the reason for the refusal"; }
if grep -q "removing the existing installation" "$WORK/force-wrong.out"; then fail "--force removed the installation before verifying"; fi
on "test -e /etc/kubeify/install.json && docker ps --format '{{.Names}}' | grep -Eq '^kubeify-server\$' && docker ps --format '{{.Names}}' | grep -Eq '^kubeify-postgres\$'" || fail "the installation was changed by a refused --force restore"
AFTER_FORCE=$(snapshot)
[ "$AFTER_FORCE" = "$BEFORE" ] || fail "state differs after a refused --force restore"
echo "   refused before anything changed; the installation still serves"
on "rm -f $R/wrong-force.key"

say "status"
on "kubeify status" | head -n 20
on "kubeify backup list" | head -n 5

say "PASS"
