#!/bin/sh
# External-KMS master key rehearsal over SSH (decision n44, docs/install.md
# "Master key in Vault or OpenBao").
#
#   deploy/test/remote-kms.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary>
#
# The target must be a DISPOSABLE server; hold /root/.kubeify-test-lock
# while it runs (this script does not take it). Like remote-dr.sh it signs
# a release manifest with a throwaway key (never the real release key),
# serves the images from a temporary loopback registry on the server and
# installs the control plane with install.sh (file provider). Then:
#   1. state: owner, project, a secret environment variable, a Postgres
#      database (generated password); both read back;
#   2. OpenBao in production mode (file storage, TLS from a throwaway CA,
#      pinned image) attached to the stack's edge network as `openbao`:
#      Transit key, a policy limited to encrypt/decrypt/rewrap on it, a
#      periodic token and an AppRole; credential files 0600; the policy
#      is checked to deny reading/rotating the key;
#   3. `kubeify install --master-key-provider vault-transit` (token, with
#      --vault-ca-file): key file gone, credentials 0400 uid 65532, status
#      names the provider, migrate audit entry, secrets read back, a new
#      secret written under Vault; then again with AppRole;
#   4. stack restart (unwrap again); OpenBao stopped -> a server restart
#      fails closed (no API, no key file, an error naming Vault); OpenBao
#      started + unsealed -> the server recovers by itself;
#   5. Transit key rotated, `admin master-key rewrap` (version 2, audited),
#      min_decryption_version=2, server restart unwraps;
#   6. `--master-key-provider file`: the same key file is back, wrapping
#      forgotten (audited), Vault credentials removed, secrets intact;
#   7. back to Vault, a self-backup with the recovery key, the machine is
#      purged, OpenBao is STOPPED, `restore` brings it back on the file
#      provider with every secret; then `install --master-key-provider
#      vault-transit` moves it into Vault again (as docs/install.md says).
# Every phase checks that no Vault token, AppRole secret ID, root token,
# unseal key or master key shows up in logs, install output or
# /etc/kubeify outside the secrets directory. Secrets are never printed.
# Finally uninstall --purge and removal of everything it created (OpenBao
# container + volume, registry, images, packages, files). Other containers
# are not touched.
set -eu

[ $# -eq 6 ] || { sed -n '4,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-kms-test"
R=/root/kubeify-remote-kms-test
BK=/srv/kubeify-kms-backups
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
# OpenBao 2.4.4 (same pin as crates/server/tests/master_key_kms.rs).
OPENBAO_IMAGE=${KUBEIFY_TEST_OPENBAO_IMAGE:-ghcr.io/openbao/openbao@sha256:595c83b42614a4d2b044608e4593c05b019c5db25bc9c185d8fff3ac96c03ddd}
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443
PASSWORD="correct horse battery staple 1"
SECRET1=vps3-kms-env-secret-0xC0FFEE
SECRET2=vps3-kms-written-under-vault-0xBEEF
SERVER=kubeify-server
VAULT_FLAGS="--master-key-provider vault-transit --vault-addr https://openbao:8200 --vault-transit-key kubeify --vault-ca-file $R/bao/conf/ca.crt"

say() { printf '\n=== %s\n' "$*"; }
ok() { printf '   ok: %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

# Runs ON the server: OpenBao helpers. Secrets stay in files under $R
# (0600) and reach curl through header/body files, never argv or output.
BAO_SH=$(cat <<'EOF'
B=$R/bao
ADDR=https://127.0.0.1:8200
BAO=kmsrehearse-openbao
umask 077
jget() { python3 -c "import json, sys; d = json.load(sys.stdin); print($1)"; }
bcurl() { curl -sS --cacert "$B/conf/ca.crt" "$@"; }
bao() { # <method> <path> [body|@file] -> body; fails on HTTP errors (bodies carry no secrets)
  out=$(bcurl -H @"$B/root-header" -X "$1" ${3:+--data "$3"} -w '\n%{http_code}' "$ADDR/v1/$2") || return 1
  code=$(printf '%s' "$out" | tail -n 1)
  body=$(printf '%s' "$out" | sed '$d')
  case $code in
    2*) printf '%s' "$body" ;;
    *) echo "openbao $1 $2: HTTP $code $(printf '%s' "$body" | head -c 300)" >&2; return 1 ;;
  esac
}
as_kubeify() { # <method> <path> [body] -> HTTP code, with the Kubeify token
  bcurl -o /dev/null -w '%{http_code}' -H @"$B/kubeify-header" -X "$1" ${3:+--data "$3"} "$ADDR/v1/$2"
}
health() { bcurl -o /dev/null -w '%{http_code}' "$ADDR/v1/sys/health" 2>/dev/null || true; }
wait_health() { # <code...>: waits until /sys/health answers one of them
  i=0
  while :; do
    c=$(health)
    for want in "$@"; do [ "$c" = "$want" ] && return 0; done
    i=$((i + 1)); [ "$i" -lt 90 ] || { echo "openbao health $c, wanted $*" >&2; return 1; }
    sleep 1
  done
}
bao_files() {
  mkdir -p "$B/conf" "$B/ca" "$R/creds"
  cd "$B/ca"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt \
    -days 2 -subj /CN=kmsrehearse-ca -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr \
    -subj /CN=openbao 2>/dev/null
  printf '%s\n' 'subjectAltName=DNS:openbao,DNS:localhost,IP:127.0.0.1' \
    'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt \
    -days 2 -extfile ext 2>/dev/null
  cp ca.crt server.crt server.key "$B/conf/"
  # Read by the openbao user in the container (throwaway test key).
  chmod 0755 "$B/conf"; chmod 0644 "$B/conf/"*
  cat > "$B/conf/config.hcl" <<'HCL'
ui            = false
disable_mlock = true
api_addr      = "https://openbao:8200"
storage "file" { path = "/openbao/file" }
listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/openbao/rehearse/server.crt"
  tls_key_file  = "/openbao/rehearse/server.key"
}
HCL
  chmod 0644 "$B/conf/config.hcl"
}
bao_run() { # <image> <edge network>
  docker volume create kmsrehearse-openbao-data >/dev/null
  docker run -d --name "$BAO" --label kubeify.test=remote-kms -p 127.0.0.1:8200:8200 \
    -v kmsrehearse-openbao-data:/openbao/file -v "$B/conf:/openbao/rehearse:ro" \
    "$1" server -config=/openbao/rehearse/config.hcl >/dev/null
  docker network connect --alias openbao "$2" "$BAO"
  wait_health 501
}
bao_init() {
  bcurl -X PUT --data '{"secret_shares":1,"secret_threshold":1}' "$ADDR/v1/sys/init" > "$B/init.json"
  jget "json.dumps({'key': d['keys_base64'][0]})" < "$B/init.json" > "$B/unseal.json"
  jget "d['root_token']" < "$B/init.json" > "$R/creds/root-token"
  jget "d['keys_base64'][0]" < "$B/init.json" > "$R/creds/unseal-key"
  printf 'X-Vault-Token: %s\n' "$(cat "$R/creds/root-token")" > "$B/root-header"
}
bao_unseal() {
  bcurl -X PUT --data @"$B/unseal.json" "$ADDR/v1/sys/unseal" | jget "'sealed' if d['sealed'] else 'unsealed'"
  wait_health 200
}
bao_setup() {
  bao POST sys/mounts/transit '{"type":"transit"}' >/dev/null
  bao POST transit/keys/kubeify '{}' >/dev/null
  python3 -c 'import json; print(json.dumps({"policy": "path \"transit/encrypt/kubeify\" { capabilities = [\"update\"] }\npath \"transit/decrypt/kubeify\" { capabilities = [\"update\"] }\npath \"transit/rewrap/kubeify\" { capabilities = [\"update\"] }\n"}))' > "$B/policy.json"
  bao PUT sys/policies/acl/kubeify-master-key @"$B/policy.json" >/dev/null
  bao POST auth/token/create '{"policies":["kubeify-master-key"],"no_default_policy":true,"period":"768h"}' |
    jget "d['auth']['client_token']" > "$R/creds/vault-token"
  bao POST sys/auth/approle '{"type":"approle"}' >/dev/null
  bao POST auth/approle/role/kubeify '{"token_policies":["kubeify-master-key"],"token_ttl":"5m"}' >/dev/null
  bao GET auth/approle/role/kubeify/role-id | jget "d['data']['role_id']" > "$R/creds/role-id"
  bao POST auth/approle/role/kubeify/secret-id '{}' | jget "d['data']['secret_id']" > "$R/creds/secret-id"
  chmod 0600 "$R/creds/"*
  printf 'X-Vault-Token: %s\n' "$(cat "$R/creds/vault-token")" > "$B/kubeify-header"
  for f in vault-token role-id secret-id; do
    [ -s "$R/creds/$f" ] || { echo "no $f" >&2; return 1; }
  done
  stat -c '   %n %a' "$R/creds/vault-token" "$R/creds/role-id" "$R/creds/secret-id"
  # Least privilege: the Kubeify token encrypts, nothing else.
  printf '   policy: encrypt %s, read key %s, rotate %s, other key %s\n' \
    "$(as_kubeify POST transit/encrypt/kubeify '{"plaintext":"cHJvYmU="}')" \
    "$(as_kubeify GET transit/keys/kubeify)" \
    "$(as_kubeify POST transit/keys/kubeify/rotate '{}')" \
    "$(as_kubeify POST transit/encrypt/other '{"plaintext":"cHJvYmU="}')"
}
leakcheck() { # fails when a secret value is in logs, outputs or /etc/kubeify (outside secrets/)
  found=0
  logs=$(mktemp)
  for c in $(docker ps -a --format '{{.Names}}' | grep -E '^kubeify-'); do docker logs "$c" >>"$logs" 2>&1 || true; done
  journalctl -u kubeify-agent --no-pager >>"$logs" 2>/dev/null || true
  for f in "$R/creds/"*; do
    s=$(cat "$f"); [ -n "$s" ] || continue
    if grep -qF -- "$s" "$logs" || grep -rqsF -- "$s" /var/log/kubeify "$R/logs" ||
      grep -rqsF --exclude-dir=secrets -- "$s" /etc/kubeify; then
      echo "LEAK: the value of $(basename "$f") was found" >&2; found=1
    fi
  done
  rm -f "$logs"
  return "$found"
}
EOF
)
bao_do() { # <function...>: runs OpenBao helpers on the server
  # shellcheck disable=SC2029 # expanded remotely on purpose
  printf '%s\n%s\n' "$BAO_SH" "$*" | on "R=$R sh -s"
}

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R BK=$BK sh -s" <<'EOF' || true
docker rm -f -v kmsrehearse-openbao >/dev/null 2>&1 || true
docker volume rm -f kmsrehearse-openbao-data >/dev/null 2>&1 || true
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

say "throwaway signing key and release mirror ($VERSION) in $WORK"
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "record the server's state, copy images, start a temporary registry"
on "test ! -e $R && test ! -e $BK && test ! -e /etc/kubeify" || fail "$R, $BK or /etc/kubeify already exists on the server"
on "mkdir -p $R/logs && chmod 700 $R && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker volume ls -q | sort > $R/volumes-before && docker ps -a --format '{{.Names}}' > $R/containers-before && cat $R/containers-before"
trap cleanup_remote EXIT
docker save "$SERVER_IMAGE" "$WEB_IMAGE" | gzip -1 | on "gunzip | docker load"
python3 -c 'import json, sys
for d in json.load(open(sys.argv[1]))["dependencies"].values():
    print(d["repository"].removeprefix("docker.io/") + ":" + d["tag"] + "@" + d["digest"])' \
  "$ROOT/deploy/release/release.json" | on "cat > $R/deps"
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
N=0
kinstall() { # <label> <extra flags...>: re-runs the installer, output kept on the server for the leak check
  N=$((N + 1)); label="$N-$1"; shift
  if ! on "env $ENV LANG=C.UTF-8 kubeify install --yes $FLAGS $* >$R/logs/$label.out 2>&1"; then
    on "cat $R/logs/$label.out" >"$WORK/$label.out" || true
    tail -n 40 "$WORK/$label.out"
    fail "kubeify install ($label)"
  fi
  on "cat $R/logs/$label.out" >"$WORK/$label.out"
  grep -q "is running" "$WORK/$label.out" || { tail -n 30 "$WORK/$label.out"; fail "kubeify install ($label) did not report success"; }
  grep -E 'Master key|master key|deleted|wrote|wrapped|kept' "$WORK/$label.out" | sed 's/^/   | /' || true
}
leakcheck() {
  bao_do leakcheck || fail "a secret value leaked (see above)"
  ok "no token, secret ID, root token, unseal key or master key in logs/outputs/config"
}
mk() { # stderr (the server's start-up warnings) stays on the server unless the command fails
  on "docker exec $SERVER kubeify-server admin master-key $* 2>>$R/logs/master-key.err || { tail -n 5 $R/logs/master-key.err >&2; exit 1; }"
}
status_line() {
  mk status | python3 -c 'import json, sys; d = json.load(sys.stdin); w = d["wrapping"]
print("provider=%s master_key=%s data_keys=%s wrapping=%s" % (d["provider"], d["master_key_id"], d["data_keys"],
  "none" if w is None else "%s v%s" % (w["kms_key"], w["kms_key_version"])))'
}
expect_status() { # <provider> <wrapping version|none>
  st=$(status_line)
  echo "   status: $st"
  case $st in "provider=$1 master_key=$MKID "*) ;; *) fail "master-key status is not provider=$1 with $MKID" ;; esac
  case $2 in
    none) case $st in *wrapping=none) ;; *) fail "a Transit wrapping is still stored" ;; esac ;;
    *) case $st in *"wrapping=transit/kubeify v$2") ;; *) fail "the wrapping is not transit/kubeify v$2" ;; esac ;;
  esac
}
key_file() { on "test -f /etc/kubeify/secrets/master-key"; }

say "install through install.sh (file provider)"
on "env $ENV LANG=C.UTF-8 sh $INSTALL_SH --version $VERSION --yes $FLAGS --host $PUBLIC_HOST >$R/logs/0-install.out 2>&1" || true
on "cat $R/logs/0-install.out" >"$WORK/install.out"
grep -q "is running" "$WORK/install.out" || { tail -n 30 "$WORK/install.out"; fail "install did not report success"; }
TOKEN=$(sed -n 's/^ *Setup token: \(kubeify_setup_[a-z2-7]*\)$/\1/p' "$WORK/install.out")
[ -n "$TOKEN" ] || fail "no setup token printed"
# The setup token is one-time and printed by design: drop it from the leak-checked log.
on "sed -i 's/kubeify_setup_[a-z2-7]*/kubeify_setup_<redacted>/' $R/logs/0-install.out"
on cat /etc/kubeify/traefik/certs/bootstrap.crt >"$WORK/ca.pem"
key_file || fail "no master key file after a file-provider install"
on "mkdir -p $R/creds && chmod 700 $R/creds && install -m 600 /etc/kubeify/secrets/master-key $R/creds/master-key-orig"

BASE="https://$PUBLIC_HOST:$PORT"
JAR="$WORK/cookies"
api() { # <method> <path> [json] -> body; fails on HTTP errors
  csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" 2>/dev/null | tail -n 1)
  curl -fsS --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X "$1" \
    -H "Origin: $BASE" -H "X-CSRF-Token: ${csrf:-none}" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} "$BASE/api/v1$2"
}
api_code() { # <path> -> HTTP status of a GET (000 when nothing answers)
  curl -sS -o /dev/null -m 10 -w '%{http_code}' --cacert "$WORK/ca.pem" -b "$JAR" "$BASE/api/v1$1" 2>/dev/null || true
}
py() { python3 -c "import json, sys; d = json.load(sys.stdin); $1"; }
items() { py "[print(x) for x in [$1 for v in (d['items'] if isinstance(d, dict) else d)]]"; }
wait_for() { # <description> <seconds> <command...>
  what=$1; n=$2; shift 2; i=0
  until "$@"; do
    i=$((i + 1)); [ "$i" -lt "$n" ] || fail "timed out waiting for $what"; sleep 1
  done
}
cp_ready() { api GET /servers 2>/dev/null | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' and s['facts'] and s['facts']['docker']['state'] == 'running' for s in d) else 1)"; }
api_up() { [ "$(api_code /me)" = 200 ]; }

say "1. owner, project, a secret variable and a database (file provider)"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"$PASSWORD\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
wait_for "the control-plane server online with Docker" 180 cp_ready
CP=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane']][0])")
ORG=$(api GET /orgs | py "print((d['items'] if isinstance(d, dict) else d)[0]['id'])")
ENV_ID=$(api POST "/orgs/$ORG/projects" '{"name":"Vault"}' | py "print(d['environments'][0]['id'])")
V1=$(api POST "/environments/$ENV_ID/variables" "{\"name\":\"ENV_SECRET\",\"value\":\"$SECRET1\",\"secret\":true,\"build\":false,\"runtime\":true}" | py "print(d['items'][0]['id'])")
DB=$(api POST "/environments/$ENV_ID/databases" "{\"name\":\"kmsdb\",\"slug\":\"kmsdb\",\"engine\":\"postgres\",\"placement\":{\"server_id\":\"$CP\"}}" | py "print(d['id'])")
api GET "/environments/$ENV_ID/variables" | py "v = [x for x in (d['items'] if isinstance(d, dict) else d) if x['name'] == 'ENV_SECRET'][0]; print('   listed masked:', v.get('value') != '$SECRET1')"
DBPW_FILE="$WORK/dbpw"
api POST "/databases/$DB/connection/reveal" '{}' | py "print(d['connection']['password'])" >"$DBPW_FILE"
[ -s "$DBPW_FILE" ] || fail "no database password revealed"
# The database password is a secret too: the leak check looks for it.
on "cat > $R/creds/db-password && chmod 600 $R/creds/db-password" <"$DBPW_FILE"
reveal_var() { api POST "/variables/$1/reveal" '{}' | py "print(d['value'])"; }
check_secrets() { # <phase>: every secret reads back
  [ "$(reveal_var "$V1")" = "$SECRET1" ] || fail "$1: ENV_SECRET does not read back"
  [ "$(api POST "/databases/$DB/connection/reveal" '{}' | py "print(d['connection']['password'])")" = "$(cat "$DBPW_FILE")" ] ||
    fail "$1: the database password does not read back"
  if [ -n "${V2:-}" ]; then
    [ "$(reveal_var "$V2")" = "$SECRET2" ] || fail "$1: VAULT_SECRET does not read back"
  fi
  ok "$1: secrets read back (ENV_SECRET, database password${V2:+, VAULT_SECRET})"
}
check_secrets "file provider"
MKID=$(mk status | py "print(d['master_key_id'])")
expect_status file none
db_deployed() {
  dep=$(api GET "/resources/$DB/deployments" | py "print(d['items'][0]['id'] if d['items'] else '')")
  [ -n "$dep" ] || return 1
  st=$(api GET "/deployments/$dep" | py "print(d['deployment']['state'])")
  case $st in succeeded) return 0 ;; failed | cancelled) fail "the database deployment $st" ;; *) return 1 ;; esac
}
wait_for "the database deployment" 600 db_deployed
ok "database kmsdb deployed with its encrypted password"

say "2. OpenBao (production mode, TLS, file storage) on the stack's edge network"
bao_do bao_files
bao_do "bao_run $OPENBAO_IMAGE kubeify-edge"
bao_do bao_init
bao_do bao_unseal
bao_do bao_setup | tee "$WORK/bao-setup.out"
grep -q 'policy: encrypt 200, read key 403, rotate 403, other key 403' "$WORK/bao-setup.out" ||
  fail "the Kubeify policy is not limited to encrypt/decrypt/rewrap on transit/kubeify"

say "3a. switch to Vault Transit with a token"
kinstall to-vault-token "$VAULT_FLAGS --vault-token-file $R/creds/vault-token"
if key_file; then fail "the master key file is still on disk after the switch"; fi
ok "/etc/kubeify/secrets/master-key is gone"
on "stat -c '%n %a %u' /etc/kubeify/secrets/server/vault-token /etc/kubeify/secrets/server/vault-ca.pem /etc/kubeify/secrets/server/vault-transit.toml" | tee "$WORK/creds.stat" | sed 's/^/   /'
[ "$(grep -c ' 400 65532$' "$WORK/creds.stat")" = 3 ] || fail "the Vault credential files are not 0400 uid 65532"
on "python3 -c 'import json; print(json.load(open(\"/etc/kubeify/install.json\")).get(\"vault_transit\"))'" | sed 's/^/   install.json vault_transit: /'
expect_status vault_transit 1
wait_for "the API" 120 api_up
check_secrets "vault (token)"
audit() { # <action> -> count
  api GET "/instance/audit?action=$1&limit=50" | py "print(len(d['items']))"
}
[ "$(audit instance.master_key_migrate)" -ge 1 ] || fail "no instance.master_key_migrate audit entry"
api GET "/instance/audit?action=instance.master_key_migrate&limit=1" |
  py "e = d['items'][0]; print('   audit:', e['action'], e['actor']['kind'] if isinstance(e['actor'], dict) and 'kind' in e['actor'] else e['actor'], json.dumps(e['metadata'], sort_keys=True))"
V2=$(api POST "/environments/$ENV_ID/variables" "{\"name\":\"VAULT_SECRET\",\"value\":\"$SECRET2\",\"secret\":true,\"build\":false,\"runtime\":true}" | py "print(d['items'][0]['id'])")
check_secrets "vault (token), after a write"
on "docker logs $SERVER 2>&1 | grep -i 'master key\|vault' | tail -n 3" | sed 's/^/   log| /' || true
leakcheck

say "3b. same provider, AppRole credentials instead of the token"
kinstall to-vault-approle "--master-key-provider vault-transit --vault-approle-role-id-file $R/creds/role-id --vault-approle-secret-id-file $R/creds/secret-id"
on "test ! -e /etc/kubeify/secrets/server/vault-token && stat -c '%n %a %u' /etc/kubeify/secrets/server/vault-role-id /etc/kubeify/secrets/server/vault-secret-id" | sed 's/^/   /' ||
  fail "the AppRole credentials are not in place (or the token file is left)"
on "docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $SERVER | grep -E '^KUBEIFY_SECRETS_(MASTER_KEY_PROVIDER|VAULT_TRANSIT_(ROLE_ID_FILE|SECRET_ID_FILE|TOKEN_FILE|ADDRESS))='" | sed 's/^/   env /'
if key_file; then fail "a key file appeared"; fi
expect_status vault_transit 1
wait_for "the API" 120 api_up
check_secrets "vault (approle)"
leakcheck

say "4a. restart the whole stack: the key is unwrapped again"
on "docker restart \$(docker ps --format '{{.Names}}' | grep -E '^kubeify-(postgres|server|web|traefik)\$')" >/dev/null
wait_for "the API after a stack restart" 300 api_up
check_secrets "after a stack restart"
kinstall repair-no-flags ""
expect_status vault_transit 1
check_secrets "after a repair run without flags"

say "4b. OpenBao down: a server restart fails closed"
bao_do 'docker stop kmsrehearse-openbao >/dev/null'
SINCE=$(on "touch $R/marker && date -u +%Y-%m-%dT%H:%M:%SZ")
on "sleep 1 && docker restart $SERVER >/dev/null"
vault_error() { docker_logs_since | grep -i vault | grep -Eqi 'error|fail|cannot|refus|unreach|denied|connect'; }
docker_logs_since() { on "docker logs --since $SINCE $SERVER 2>&1"; }
fails_closed() {
  c=$(api_code /me)
  [ "$c" != 200 ] && [ "$c" != 401 ] && vault_error
}
wait_for "the server to fail closed" 180 fails_closed
sleep 20
on "docker inspect -f 'state={{.State.Status}} restarts={{.RestartCount}} exit={{.State.ExitCode}}' $SERVER" | sed 's/^/   /'
docker_logs_since | grep -i vault | tail -n 3 | cut -c 1-400 | sed 's/^/   log| /'
for i in 1 2 3; do
  c=$(api_code /me); echo "   GET /me -> $c"
  [ "$c" != 200 ] || fail "the API answers while Vault is down"
  sleep 5
done
REVEAL=$(curl -sS -o /dev/null -m 10 -w '%{http_code}' --cacert "$WORK/ca.pem" -b "$JAR" -X POST -H "Origin: $BASE" \
  -H "X-CSRF-Token: $(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" | tail -n 1)" "$BASE/api/v1/variables/$V1/reveal" || true)
echo "   POST reveal ENV_SECRET -> $REVEAL"
[ "$REVEAL" != 200 ] || fail "a secret was served while Vault is down"
if key_file; then fail "a master key file was written while Vault is down"; fi
on "find /etc/kubeify -type f -newer $R/marker" | sed 's/^/   changed: /'
[ -z "$(on "find /etc/kubeify -type f -newer $R/marker")" ] || fail "files under /etc/kubeify changed while failing closed"
ok "no API, no secrets, no key file written"

say "4c. OpenBao back (unsealed): the server recovers by itself"
bao_do 'docker start kmsrehearse-openbao >/dev/null && wait_health 503 200'
bao_do bao_unseal
T0=$(date +%s)
wait_for "the server to recover" 420 api_up
echo "   recovered $(($(date +%s) - T0)) s after the unseal"
expect_status vault_transit 1
check_secrets "after the Vault outage"

say "5. rotate the Transit key, rewrap, retire version 1"
bao_do 'bao POST transit/keys/kubeify/rotate "{}" >/dev/null'
mk rewrap | py "print('   rewrap:', {k: d[k] for k in sorted(d) if 'key' in k or 'version' in k})"
expect_status vault_transit 2
[ "$(audit instance.master_key_rewrap)" -ge 1 ] || fail "no instance.master_key_rewrap audit entry"
ok "instance.master_key_rewrap audited"
bao_do 'bao POST transit/keys/kubeify/config "{\"min_decryption_version\":2}" >/dev/null'
on "docker restart $SERVER >/dev/null"
wait_for "the server after retiring version 1" 300 api_up
expect_status vault_transit 2
check_secrets "after the Transit key rotation"
leakcheck

say "6. back to a key file"
kinstall to-file "--master-key-provider file"
key_file || fail "no master key file after switching back"
on "cmp -s /etc/kubeify/secrets/master-key $R/creds/master-key-orig" || fail "the key file is not the original master key"
ok "the original master key file is back"
on "ls /etc/kubeify/secrets/server/" | sed 's/^/   secrets\/server: /'
[ -z "$(on "ls /etc/kubeify/secrets/server/ | grep '^vault-' || true")" ] || fail "Vault credentials are left in /etc/kubeify/secrets/server"
ok "Vault credentials removed"
expect_status file none
[ "$(audit instance.master_key_forget_kms)" -ge 1 ] || fail "no instance.master_key_forget_kms audit entry"
check_secrets "file provider again"
on "python3 -c 'import json; print(json.load(open(\"/etc/kubeify/install.json\")).get(\"vault_transit\"))'" | sed 's/^/   install.json vault_transit: /'
leakcheck

say "7a. back to Vault (token), self-backup with the recovery key"
kinstall to-vault-again "$VAULT_FLAGS --vault-token-file $R/creds/vault-token"
if key_file; then fail "the key file survived the second switch"; fi
expect_status vault_transit 2
check_secrets "vault again"
on "kubeify backup recovery-key export --yes --out $R/creds/recovery.key" | grep -v 'KUBEIFY-RECOVERY' | sed 's/^/   /'
on "grep -q '^KUBEIFY-RECOVERY-' $R/creds/recovery.key" || fail "no recovery key exported"
DEST=$(api POST /instance/backup-destinations "{\"name\":\"KMS disk\",\"server_id\":\"$CP\",\"config\":{\"kind\":\"local\",\"path\":\"$BK\"}}" | py "print(d['id'])")
api PATCH /instance/self-backup "{\"destination_ids\":[\"$DEST\"],\"enabled\":true}" >/dev/null
on "kubeify backup create" | tee "$WORK/backup.out" | sed 's/^/   /'
grep -q succeeded "$WORK/backup.out" || fail "the self-backup under Vault did not succeed"
BACKUP=$(api GET /instance/self-backups | py "print([b['id'] for b in d['items'] if b['status'] == 'succeeded'][0])")
on "grep -rqsF -f $R/creds/master-key-orig $BK" && fail "the master key is readable in the backup"
on "grep -rqsF '$SECRET1' $BK" && fail "a secret is readable in the backup"
ok "self-backup $BACKUP (no plaintext key or secret in it)"

say "7b. the machine is lost and Vault is down: restore comes back on the key file"
bao_do 'docker network disconnect kubeify-edge kmsrehearse-openbao && docker stop kmsrehearse-openbao >/dev/null'
on "kubeify uninstall --yes --purge --delete-workload-volumes" >"$WORK/uninstall.out" 2>&1 || { tail -n 20 "$WORK/uninstall.out"; fail "uninstall"; }
on "test ! -e /etc/kubeify && test -d $BK/self/$BACKUP" || fail "the purge left /etc/kubeify behind (or removed the backup)"
rm -f "$JAR"
on "env $ENV LANG=C.UTF-8 sh $INSTALL_SH --version $VERSION restore --from $BK --recovery-key-file $R/creds/recovery.key --yes $FLAGS --host $PUBLIC_HOST >$R/logs/restore.out 2>&1" ||
  { on "tail -n 40 $R/logs/restore.out"; fail "restore"; }
on "cat $R/logs/restore.out" >"$WORK/restore.out"
grep -q "Restored Kubeify from backup $BACKUP" "$WORK/restore.out" || { tail -n 30 "$WORK/restore.out"; fail "the restore did not report success"; }
grep -iE 'master key|vault' "$WORK/restore.out" | sed 's/^/   | /' || true
on cat /etc/kubeify/traefik/certs/bootstrap.crt >"$WORK/ca.pem"
key_file || fail "no key file after the restore"
on "cmp -s /etc/kubeify/secrets/master-key $R/creds/master-key-orig" || fail "the restored key file is not the original master key"
on "python3 -c 'import json; print(json.load(open(\"/etc/kubeify/install.json\")).get(\"vault_transit\"))'" | sed 's/^/   install.json vault_transit: /'
api POST /auth/login "{\"email\":\"owner@example.com\",\"password\":\"$PASSWORD\"}" >/dev/null
wait_for "the API after the restore" 180 api_up
status_line | sed 's/^/   status: /'
case $(status_line) in "provider=file master_key=$MKID "*) ;; *) fail "the restore is not on the file provider with $MKID" ;; esac
check_secrets "restored without Vault"

say "7c. move the restored installation back into Vault (docs/install.md)"
bao_do 'docker start kmsrehearse-openbao >/dev/null && wait_health 503 200 && docker network connect --alias openbao kubeify-edge kmsrehearse-openbao'
bao_do bao_unseal
kinstall restored-to-vault "$VAULT_FLAGS --vault-token-file $R/creds/vault-token"
if key_file; then fail "the key file survived the switch after the restore"; fi
expect_status vault_transit 2
check_secrets "restored, then moved to Vault"
leakcheck

say "status"
on "kubeify status" | head -n 15

say "PASS"
