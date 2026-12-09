#!/bin/sh
# Real-server test of the private mesh and the host firewall (Phase 2b),
# over SSH, without publishing anything.
#
#   deploy/test/remote-mesh.sh <ssh-target> <public-host> <server-image> <web-image> <kubeify-binary> <kubeify-agent-binary>
#
# The target must be a DISPOSABLE server (Debian/Ubuntu with Docker) you may
# install Kubeify on. Like deploy/test/remote.sh it signs a release manifest
# with a throwaway key under target/ (never the real release key), serves
# the images from a temporary registry on 127.0.0.1:5000 and installs from
# a file:// mirror. Then:
#
#   1. records `nft list ruleset` and the listening sockets;
#   2. installs with --mesh=wireguard --mesh-port 51999 --yes (firewall
#      accepted; confirmed on its own only because the SSH session's port is
#      allowed — the plan reports that proof): kubeify0 on the control-plane
#      host listening on the non-default port, the agent control channel on
#      the mesh address, the public control.kubeify.internal route gone
#      — removed only after this host's agent was connected through the
#      mesh endpoint (the install output shows public+mesh, then connected
#      via the mesh, then mesh only) — (checked from this machine by SNI
#      on 443 and the bootstrap port),
#      only 22, 443, 8443 and 51999/udp public, the firewall applied without
#      breaking SSH, `kubeify status` reporting the mesh-only control
#      endpoint; removing the control-plane server is refused (409
#      control_plane_server);
#   2b. (F2/F1, Phase 2 council round 3) takes the control-plane host's mesh
#      down on purpose (agent stopped; kubeify0 replaced by a dummy link the
#      agent cannot configure): `kubeify status` is degraded and names the
#      mesh problem; re-running `kubeify install` keeps/restores the PUBLIC
#      control route (no mesh entrypoint published, state not claiming the
#      mesh, the API reporting control_route=public); then the mesh is
#      repaired and a third run moves the route back to the mesh;
#   2c. (N3/N2, round 4) the firewall is reverted behind the installer's
#      back: `kubeify status` is degraded and a `--yes` re-run without SSH
#      proof re-offers it, records it as unconfirmed and `kubeify status`
#      says so; its real revert timer fires, and the next run re-offers
#      and confirms it (status healthy again);
#   2d. (F1, Phase 2 council round 5) an interactive re-run (driven through a
#      pty) accepts the re-offered firewall but answers the SSH question only
#      after the revert timer fired: the installer says it is NOT in force
#      (never "confirmed"), records it unsettled (install.json `firewall`
#      null, `firewall_pending` true), `kubeify status` degrades, and the
#      next run re-offers and confirms it;
#   3. a Docker-published port outside the policy is unreachable from here
#      (the forward chain drops it before Docker's rules);
#   4. joins a second server (privileged systemd container with its own
#      network namespace): a real WireGuard tunnel (handshake, ping both
#      ways over the overlay), its agent on the mesh, its own firewall;
#      the peer-set change re-applies the control-plane host's firewall
#      (confirmed SSH ports kept, only Docker's bridges trusted) and SSH
#      still works, also after the boot-time re-apply (`network up`);
#   5. rotates the node's key through the API while pinging over the tunnel
#      (no dropped tunnel); the push carries the control endpoints, which
#      the node persists (its stale copy is overwritten);
#   5b. strands the node's agent (stored control endpoints all wrong) and
#      restarts it: it looks the endpoints up on the public join endpoint
#      (LocateControl, node certificate) and reconnects over the mesh;
#   6. blocks the node's direct WireGuard UDP (a NAT'd node) and waits for
#      the relay fallback over 443, then pings over the overlay again;
#   6b. (N1, round 4) an unconfirmed apply on the node loses its revert
#      timer: inside its window `network up` re-arms it; past its deadline
#      the restarted agent reverts it;
#   7. uninstalls the node and purges the control plane, and compares the
#      final `nft list ruleset` with the one from step 1.
set -eu

[ $# -eq 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
NODE=kubeify-mesh-node
NODE_IMAGE=mirror.gcr.io/library/debian:13
PROBE=kubeify-mesh-probe
PROBE_IMAGE=mirror.gcr.io/traefik/whoami:v1.11
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/target/remote-mesh-test"
R=/root/kubeify-mesh-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443
WG_PORT=51999

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }
node() { on "docker exec $NODE sh -c '$1'"; }
# Runs stdin as a script in the node container (for commands that need quotes).
node_script() { on "docker exec -i $NODE sh -s"; }
# Points the node's stored control endpoints at a mesh address nobody has.
STALE_ENDPOINTS='sed -i "s|^control_endpoints = .*|control_endpoints = [\"10.213.128.99:8445\"]|" /etc/kubeify-agent/agent.toml; grep "^control_endpoints" /etc/kubeify-agent/agent.toml'
wait_for() { # <description> <seconds> <command...>
  what=$1; n=$2; shift 2; i=0
  until "$@"; do
    i=$((i + 1)); [ "$i" -lt "$n" ] || fail "timed out waiting for $what"; sleep 1
  done
}

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R REG=$REG NODE=$NODE PROBE=$PROBE sh -s" <<'EOF' || true
/usr/local/bin/kubeify uninstall --yes --purge >/dev/null 2>&1 || true
docker rm -f -v kubeify-remote-test-registry "$NODE" "$PROBE" >/dev/null 2>&1 || true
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

say "server state before anything (firewall, sockets)"
on "mkdir -p $R && : > $R/images-created && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && nft -s list ruleset > $R/nft-before.txt && ss -lntupH > $R/ss-before.txt && wc -l $R/nft-before.txt"
on cat "$R/nft-before.txt" >"$WORK/nft-before.txt"
trap cleanup_remote EXIT

say "copy images to the server and start a temporary registry"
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

FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --host $PUBLIC_HOST --port $PORT --mesh=wireguard --mesh-port $WG_PORT"
ENV="KUBEIFY_DOWNLOAD_URL=file://$R/mirror KUBEIFY_NO_COSIGN=1"

say "install with --mesh=wireguard --yes (the firewall is accepted)"
on "env $ENV LANG=C.UTF-8 sh $R/mirror/download/v$VERSION/install.sh --version $VERSION --yes $FLAGS 2>&1" | tee "$WORK/install.out"
grep -q "is running" "$WORK/install.out" || fail "install did not report success"
grep -q "agents now reach the control plane over the mesh" "$WORK/install.out" || fail "the control channel did not move to the mesh"
grep -q "host firewall applied and confirmed" "$WORK/install.out" || fail "the firewall was not applied"
grep -q "NOT confirmed" "$WORK/install.out" && fail "--yes left the firewall unconfirmed despite the SSH session"
say "the public control route was removed only after the mesh endpoint worked"
line_of() { grep -n "$1" "$WORK/install.out" | head -n 1 | cut -d: -f1; }
N_BOTH=$(line_of "control route: public and on the mesh address")
N_CONN=$(line_of "connected through the mesh endpoint")
N_MESH=$(line_of "control route: mesh only")
{ [ -n "$N_BOTH" ] && [ -n "$N_CONN" ] && [ -n "$N_MESH" ]; } || fail "the route switch steps are missing from the install output"
{ [ "$N_BOTH" -lt "$N_CONN" ] && [ "$N_CONN" -lt "$N_MESH" ]; } || fail "the public control route was removed before the mesh endpoint worked"
grep -q "control route: public again" "$WORK/install.out" && fail "the switch to the mesh was rolled back"
echo "public + mesh (line $N_BOTH) -> agent connected via the mesh (line $N_CONN) -> mesh only (line $N_MESH)"
say "--yes confirmed only because this SSH session's port is allowed (the proof)"
on "kubeify-agent firewall plan --json --public-tcp 80,443,$PORT" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("ssh evidence", d["ssh_evidence"], "proven", d["ssh_proven"]); sys.exit(0 if d["ssh_proven"] and d["ssh_evidence"]["session"] in d["ssh_ports"] else 1)' \
  || fail "the plan does not prove the SSH session's port"
TOKEN=$(sed -n 's/^ *Setup token: \(kubeify_setup_[a-z2-7]*\)$/\1/p' "$WORK/install.out")
[ -n "$TOKEN" ] || fail "no setup token printed"
echo "SSH still works after the firewall change: $(on hostname)"

say "the control-plane host on the mesh"
on "ip -brief addr show dev kubeify0; wg show kubeify0 | sed -n '1,4p'"
[ "$(on "wg show kubeify0 listen-port")" = "$WG_PORT" ] || fail "kubeify0 does not listen on the configured port $WG_PORT"
echo "kubeify0 listens on the configured port $WG_PORT"
on "kubeify-agent status" | tee "$WORK/cp-status.out"
grep -q "endpoint: 10.213.128.1:8445" "$WORK/cp-status.out" || fail "the control-plane agent is not on the mesh endpoint"
on "cat /etc/kubeify/traefik/dynamic/agents.yml" | tee "$WORK/agents.yml" | sed -n '1,40p'
grep -A1 'kubeify-agent-control:' "$WORK/agents.yml" | grep -q 'entryPoints: \[mesh\]' || fail "the control route is still public"
on "docker port kubeify-traefik"

say "listening sockets (public: 22, 443, $PORT, $WG_PORT/udp only)"
on "ss -lntupH" | tee "$WORK/ss.out"
awk '{print $1, $5}' "$WORK/ss.out" | while read -r proto local; do
  case $local in 127.* | \[::1\]* | \[::ffff:127.* | 10.213.128.*) continue ;; esac
  port=${local##*:}
  case "$proto/$port" in
    tcp/22 | tcp/443 | "tcp/$PORT" | "udp/$WG_PORT" | udp/68 | udp/546 | udp/323) ;;
    *) echo "unexpected public socket: $proto $local" >&2; exit 1 ;;
  esac
done || fail "unexpected public socket"
echo "public sockets OK"
on "ss -lntH | grep -q '10.213.128.1:8445'" || fail "8445 is not on the mesh address"

say "from here: the public 443 serves join and relay by SNI, but no longer control"
cert_issuer() { echo | openssl s_client -connect "$PUBLIC_HOST:443" -servername "$1" 2>/dev/null | openssl x509 -noout -issuer -subject 2>/dev/null | tr '\n' ' '; }
echo "join:    $(cert_issuer join.kubeify.internal)"
echo "relay:   $(cert_issuer relay.kubeify.internal)"
echo "control: $(cert_issuer control.kubeify.internal)"
cert_issuer join.kubeify.internal | grep -qi kubeify || fail "join endpoint not served"
cert_issuer relay.kubeify.internal | grep -qi kubeify || fail "relay endpoint not served"
cert_issuer control.kubeify.internal | grep -q "kubeify-server" && fail "the control endpoint is still public"
boot_issuer() { echo | openssl s_client -connect "$PUBLIC_HOST:$PORT" -servername "$1" 2>/dev/null | openssl x509 -noout -issuer -subject 2>/dev/null | tr '\n' ' '; }
echo "control on $PORT: $(boot_issuer control.kubeify.internal)"
boot_issuer control.kubeify.internal | grep -q "kubeify-server" && fail "the control endpoint is public on the bootstrap port"
echo "control.kubeify.internal is not routed publicly (443 or $PORT)"
on "kubeify status" | tee "$WORK/status.out" | sed -n '1,14p'
grep -q "Agent control: mesh only (10.213.128.1:8445)" "$WORK/status.out" || fail "kubeify status does not report the mesh-only control endpoint"
on "kubeify status --json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("healthy", d["healthy"], "control_endpoint_public", d["control_endpoint_public"], d["control_endpoint_public_ports"], "agent", d["agent"], "firewall pending", d["firewall"]["pending"], "problems", d["problems"]); sys.exit(0 if d["healthy"] and not d["control_endpoint_public"] and not d["control_endpoint_public_ports"] and d["agent"]["endpoint"] == "10.213.128.1:8445" and not d["firewall"]["pending"] and not d["problems"] else 1)' \
  || fail "kubeify status --json does not report a healthy, mesh-only control endpoint (agent on the mesh endpoint, firewall confirmed)"

say "the firewall on the control-plane host"
on "nft list table inet kubeify" | tee "$WORK/cp-nft.txt"
on "kubeify-agent firewall status --json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("managed", d["managed"], "backend", d["backend"], "drift", d["drift"]); sys.exit(0 if d["managed"] and not d["drift"] else 1)' \
  || fail "firewall not managed or drifted"

fw_applied_at() { on "kubeify-agent firewall status --json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["applied_at"])'; }
CP_FW_BEFORE=$(fw_applied_at)
on "sed -n '/^\[firewall\]/,\$p' /etc/kubeify-agent/agent.toml" | tee "$WORK/cp-agent-toml.txt"
grep -q '^confirmed_ssh_ports = \[.*22' "$WORK/cp-agent-toml.txt" || fail "the confirmed SSH ports were not stored"
grep -q 'iifname "br-\*"' "$WORK/cp-nft.txt" && fail "the firewall trusts every br-* interface"
grep -q 'iifname {.*"docker0".*} accept comment "kubeify: containers to host"' "$WORK/cp-nft.txt" || fail "Docker's bridges are not listed by name"

say "a Docker-published port outside the policy is not reachable from outside"
on "docker run -d --name $PROBE -p 18080:80 $PROBE_IMAGE >/dev/null && echo $PROBE_IMAGE >> $R/images-created"
wait_for "the probe container locally" 30 on "curl -fsS -o /dev/null http://127.0.0.1:18080/"
if curl -fsS -m 5 -o /dev/null "http://$PUBLIC_HOST:18080/"; then fail "18080 is reachable from outside"; fi
echo "18080 is not reachable from outside (published by Docker, dropped by the policy)"
on "nft list chain inet kubeify forward | grep 'not in the policy'"
on "docker rm -f $PROBE >/dev/null"

BASE="https://$PUBLIC_HOST:$PORT"
JAR="$WORK/cookies"
on cat /etc/kubeify/traefik/certs/bootstrap.crt >"$WORK/ca.pem"
api() { # <method> <path> [json]
  csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" 2>/dev/null | tail -n 1)
  curl -fsS --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X "$1" \
    -H "Origin: $BASE" -H "X-CSRF-Token: ${csrf:-none}" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} "$BASE/api/v1$2"
}
py() { python3 -c "import json, sys; d = json.load(sys.stdin); $1"; }

say "first-admin setup and a join token"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"correct horse battery staple 1\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
api GET /mesh | py "print('mesh settings:', d); sys.exit(0 if d['listen_port'] == $WG_PORT and not d['control_endpoint_public'] and d['control_route'] == 'mesh' else 1)" \
  || fail "the API reports the wrong port or a public control endpoint (or no recorded mesh route)"

say "the control-plane server cannot be removed"
CP=$(api GET /servers | py "s = [x for x in d if x['is_control_plane']][0]; print(s['id'], s['name'])")
CP_ID=${CP%% *}
CP_NAME=${CP#* }
csrf=$(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" | tail -n 1)
code=$(curl -sS -o "$WORK/remove-cp.json" -w '%{http_code}' --cacert "$WORK/ca.pem" -b "$JAR" -c "$JAR" -X DELETE \
  -H "Origin: $BASE" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
  --data "{\"confirm\":\"$CP_NAME\"}" "$BASE/api/v1/servers/$CP_ID")
cat "$WORK/remove-cp.json"; echo
[ "$code" = 409 ] || fail "removing the control-plane server answered $code"
grep -q '"reason":"control_plane_server"' "$WORK/remove-cp.json" || fail "no control_plane_server reason"
on "kubeify-agent status | grep state" | grep -qi connected || fail "the control-plane agent lost its connection"

say "F2: the mesh goes down after the install: kubeify status degrades"
on "systemctl stop kubeify-agent.service && ip link del kubeify0 && ip link add kubeify0 type dummy && ip -brief link show kubeify0"
set +e
on "kubeify status" >"$WORK/status-down.out" 2>&1
code=$?
set -e
sed -n '1,14p' "$WORK/status-down.out"
[ "$code" = 2 ] || fail "kubeify status exited $code with the mesh down (want 2, degraded)"
grep -q "this host's mesh is NOT up" "$WORK/status-down.out" || fail "kubeify status does not say the mesh is down"
on "kubeify status --json" | py "m = d['mesh']; print('mesh check', m, 'problems', d['problems']); sys.exit(0 if not d['healthy'] and not m['up'] and m['error'] and any('not connected' in p for p in d['problems']) else 1)" \
  || fail "kubeify status --json does not report the live mesh check as down (and the agent as not connected)"

say "F1: re-run install with the mesh down: the public route is kept, nothing claims the mesh"
on "env $ENV LANG=C.UTF-8 /usr/local/bin/kubeify install --yes $FLAGS 2>&1" | tee "$WORK/install-down.out" || fail "the re-run failed"
grep -q "is running" "$WORK/install-down.out" || fail "the re-run did not report success"
grep -q "agents now reach the control plane over the mesh" "$WORK/install-down.out" && fail "the re-run claims the mesh although it is down"
grep -q "SECURITY: until this host's mesh is up" "$WORK/install-down.out" || fail "the re-run did not warn about the public control route"
grep -q "control route: mesh only" "$WORK/install-down.out" && fail "the re-run wrote a mesh-only route"
on "cat /etc/kubeify/traefik/dynamic/agents.yml" >"$WORK/agents-down.yml"
grep -A1 'kubeify-agent-control:' "$WORK/agents-down.yml" | grep -q 'entryPoints: \[websecure, bootstrap\]' || fail "the control route is not public after the re-run"
on "docker port kubeify-traefik" | tee "$WORK/ports-down.txt"
grep -q 8445 "$WORK/ports-down.txt" && fail "the mesh entrypoint is still published"
on "cat /etc/kubeify/install.json" | py "print('state mesh_address', d.get('mesh_address'), 'mesh_joined', d.get('mesh_joined')); sys.exit(0 if d.get('mesh_address') is None and d.get('mesh_joined') else 1)" \
  || fail "the install state still claims the mesh (or forgot it was joined)"
cert_issuer control.kubeify.internal | grep -q "kubeify-server" || fail "the public control route is not served on 443"
echo "control.kubeify.internal is public again: $(cert_issuer control.kubeify.internal)"
api GET /mesh | py "print('control_route', d['control_route'], 'public', d['control_endpoint_public']); sys.exit(0 if d['control_route'] == 'public' and d['control_endpoint_public'] else 1)" \
  || fail "the API does not report the public control route"
set +e
on "kubeify status" >"$WORK/status-public.out" 2>&1
code=$?
set -e
[ "$code" = 2 ] || fail "kubeify status exited $code with the public route (want 2)"
grep -q "WARNING control endpoint public (mesh not up" "$WORK/status-public.out" || fail "kubeify status does not warn about the public route"
on "kubeify-agent status | grep state" | grep -qi connected || fail "the control-plane agent is not connected over the public route"

say "the mesh is repaired: a third run moves the control route back to the mesh"
on "systemctl stop kubeify-agent.service && ip link del kubeify0 && systemctl start kubeify-agent.service"
on "env $ENV LANG=C.UTF-8 /usr/local/bin/kubeify install --yes $FLAGS 2>&1" | tee "$WORK/install-up.out" || fail "the repair run failed"
grep -q "agents now reach the control plane over the mesh" "$WORK/install-up.out" || fail "the repair run did not move the route back to the mesh"
on "kubeify status" | grep -q "Agent control: mesh only (10.213.128.1:8445)" || fail "kubeify status does not report the mesh-only route after the repair"
api GET /mesh | py "sys.exit(0 if d['control_route'] == 'mesh' and not d['control_endpoint_public'] else 1)" || fail "the API does not report the mesh route after the repair"
on "kubeify-agent status | grep endpoint" | grep -q "10.213.128.1:8445" || fail "the control-plane agent is not back on the mesh endpoint"
healthy_route() { api GET /mesh | py "print('control_route_healthy', d['control_route_healthy'], d['control_route_problem']); sys.exit(0 if d['control_route_healthy'] and d['control_route_problem'] is None else 1)"; }
wait_for "the API to report the mesh route healthy" 90 healthy_route

say "N3: the firewall is reverted behind the installer's back: status degrades, a re-run re-offers it"
on "kubeify-agent firewall revert"
set +e
on "kubeify status" >"$WORK/status-fw-off.out" 2>&1
code=$?
set -e
grep WARNING "$WORK/status-fw-off.out" || true
[ "$code" = 2 ] || fail "kubeify status exited $code with the firewall reverted (want 2)"
grep -q "does not manage the host firewall" "$WORK/status-fw-off.out" || fail "kubeify status does not say the firewall is not managed"
# --yes without SSH proof: no SSH_CONNECTION, and an `sshd` that cannot
# report its configuration (the listening socket alone proves nothing).
on "mkdir -p $R/nosshd && printf '#!/bin/sh\nexit 1\n' > $R/nosshd/sshd && chmod +x $R/nosshd/sshd"
on "env -u SSH_CONNECTION PATH=$R/nosshd:\$PATH $ENV LANG=C.UTF-8 /usr/local/bin/kubeify install --yes $FLAGS 2>&1" | tee "$WORK/install-unconfirmed.out" || fail "the unconfirmed re-run failed"
grep -q "Kubeify would apply this rule set" "$WORK/install-unconfirmed.out" || fail "the re-run did not re-offer the firewall"
grep -q "NOT confirmed" "$WORK/install-unconfirmed.out" || fail "the re-run confirmed without SSH proof"
on "cat /etc/kubeify/install.json" | py "print('firewall', d.get('firewall'), 'firewall_pending', d.get('firewall_pending')); sys.exit(0 if d.get('firewall') and d.get('firewall_pending') else 1)" \
  || fail "install.json does not record the unconfirmed firewall"
on "kubeify-agent firewall status --json" | py "print('pending', d['pending'], 'deadline', d['pending_deadline']); sys.exit(0 if d['managed'] and d['pending'] and d['pending_deadline'] else 1)" \
  || fail "the agent does not report the pending apply"
set +e
on "kubeify status" >"$WORK/status-fw-pending.out" 2>&1
code=$?
set -e
[ "$code" = 2 ] || fail "kubeify status exited $code with an unconfirmed firewall (want 2)"
grep -q "Firewall:    applied, NOT confirmed" "$WORK/status-fw-pending.out" || fail "kubeify status does not show the unconfirmed firewall"
echo "SSH still works while the change is unconfirmed: $(on hostname)"
say "N3: the revert timer fires (the change is not confirmed): unmanaged again, the next run re-offers it"
fw_unmanaged() { on "kubeify-agent firewall status --json" | py "sys.exit(0 if not d['managed'] and not d['pending'] else 1)"; }
wait_for "the revert timer to restore the host's rules" 260 fw_unmanaged
set +e
on "kubeify status" >"$WORK/status-fw-reverted.out" 2>&1
code=$?
set -e
[ "$code" = 2 ] || fail "kubeify status exited $code after the revert (want 2)"
grep -q "does not manage the host firewall" "$WORK/status-fw-reverted.out" || fail "kubeify status does not say the firewall was reverted"
on "env $ENV LANG=C.UTF-8 /usr/local/bin/kubeify install --yes $FLAGS 2>&1" | tee "$WORK/install-reoffer.out" || fail "the re-offer run failed"
grep -q "host firewall applied and confirmed" "$WORK/install-reoffer.out" || fail "the next run did not re-offer and confirm the firewall"
on "cat /etc/kubeify/install.json" | py "sys.exit(0 if d.get('firewall') and not d.get('firewall_pending') else 1)" || fail "install.json still records an unconfirmed firewall"
on "kubeify status" >"$WORK/status-fw-back.out" 2>&1 || { cat "$WORK/status-fw-back.out"; fail "kubeify status is not healthy after the firewall was confirmed"; }
on "rm -rf $R/nosshd"

say "F1: accepted interactively, but the SSH question is answered after the revert timer fired"
on "kubeify-agent firewall revert"
# A pty stands in for the admin's terminal: every question is answered
# "y", the SSH question only once the revert timer restored the rules.
on "cat > $R/pty-driver.py" <<'EOF'
import json, os, pty, subprocess, sys, time

pid, fd = pty.fork()
if pid == 0:
    os.execvp("sh", ["sh", "-c", sys.argv[1]])
buf = b""
while True:
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    sys.stdout.buffer.write(data)
    sys.stdout.flush()
    buf += data
    if b"[y/N]" not in buf:
        continue
    if b"can you still log in" in buf:
        deadline = time.time() + 320
        while time.time() < deadline:
            st = json.loads(subprocess.run(["kubeify-agent", "firewall", "status", "--json"],
                                           capture_output=True, text=True).stdout or "{}")
            if not st.get("managed") and not st.get("pending"):
                break
            time.sleep(2)
        print("\n[pty driver] the revert timer fired; answering yes now", flush=True)
    os.write(fd, b"y\n")
    buf = b""
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
EOF
on "python3 $R/pty-driver.py 'env $ENV LANG=C.UTF-8 /usr/local/bin/kubeify install $FLAGS'" | tee "$WORK/install-late-confirm.out" || fail "the interactive re-run failed"
grep -q "Kubeify would apply this rule set" "$WORK/install-late-confirm.out" || fail "the interactive re-run did not re-offer the firewall"
grep -q "answering yes now" "$WORK/install-late-confirm.out" || fail "the revert timer did not fire while the SSH question was open"
grep -q "host firewall applied and confirmed" "$WORK/install-late-confirm.out" && fail "the installer claimed a reverted firewall was confirmed"
grep -q "NOT in force" "$WORK/install-late-confirm.out" || fail "the installer did not say the accepted firewall is not in force"
on "cat /etc/kubeify/install.json" | py "print('firewall', d.get('firewall'), 'firewall_pending', d.get('firewall_pending')); sys.exit(0 if d.get('firewall') is None and d.get('firewall_pending') else 1)" \
  || fail "install.json does not record the accepted-but-reverted firewall as unsettled"
set +e
on "kubeify status" >"$WORK/status-fw-unsettled.out" 2>&1
code=$?
set -e
[ "$code" = 2 ] || fail "kubeify status exited $code with an unsettled firewall (want 2)"
grep -q "accepted but reverted" "$WORK/status-fw-unsettled.out" || fail "kubeify status does not say the firewall was accepted but reverted"
on "env $ENV LANG=C.UTF-8 /usr/local/bin/kubeify install --yes $FLAGS 2>&1" | tee "$WORK/install-after-unsettled.out" || fail "the run after the unsettled answer failed"
grep -q "Kubeify would apply this rule set" "$WORK/install-after-unsettled.out" || fail "the next run did not re-offer the unsettled firewall"
grep -q "host firewall applied and confirmed" "$WORK/install-after-unsettled.out" || fail "the next run did not confirm the firewall"
on "cat /etc/kubeify/install.json" | py "sys.exit(0 if d.get('firewall') is True and not d.get('firewall_pending') else 1)" || fail "install.json does not record the confirmed firewall"
on "kubeify status" >"$WORK/status-fw-settled.out" 2>&1 || { cat "$WORK/status-fw-settled.out"; fail "kubeify status is not healthy after the firewall was settled"; }
on "rm -f $R/pty-driver.py"
CP_FW_BEFORE=$(fw_applied_at)

api POST /join-tokens '{"server_name":"node-2"}' >"$WORK/join.json"
NODE_TOKEN=$(py "print(d['secret'])" <"$WORK/join.json")

say "a second server: privileged systemd container with its own network namespace"
on "docker image inspect $NODE_IMAGE >/dev/null 2>&1 || docker pull -q $NODE_IMAGE >/dev/null; docker run -d --name $NODE --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock $NODE_IMAGE \
  sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv curl ca-certificates openssl iproute2 iputils-ping nftables openssh-server >/dev/null && exec /sbin/init' >/dev/null"
wait_for "systemd in the node container" 240 on "docker exec $NODE test -d /run/systemd/system"
node "nft -s list ruleset" >"$WORK/node-nft-before.txt"
on "docker cp $R/mirror $NODE:/mirror && docker cp $R/key $NODE:/key"
# The token goes through the environment, as in the dashboard's command.
on "docker exec -e KUBEIFY_DOWNLOAD_URL=file:///mirror -e KUBEIFY_NO_COSIGN=1 -e KUBEIFY_JOIN_TOKEN='$NODE_TOKEN' $NODE \
  sh /mirror/download/v$VERSION/install.sh --version $VERSION join \
  --server '$PUBLIC_HOST:443' --dev-trust-key /key/minisign.pub --yes 2>&1" | tee "$WORK/join.out"
grep -q "joined Kubeify as node-2" "$WORK/join.out" || fail "join did not report success"
if grep -q "host firewall applied and confirmed" "$WORK/join.out"; then
  echo "node firewall confirmed (no SSH session there: sshd -T and its listening socket agreed)"
else
  grep -q "NOT confirmed" "$WORK/join.out" || fail "the node firewall was not applied"
  echo "node firewall left armed without SSH proof, as designed; confirming like an operator would"
  node "kubeify-agent firewall confirm"
fi
say "without proof (sshd stopped, no session) --yes would not confirm"
node "systemctl stop ssh.service ssh.socket 2>/dev/null; kubeify-agent firewall plan --json --public-tcp 80,443" | tee "$WORK/node-plan.json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("ssh evidence", d["ssh_evidence"], "proven", d["ssh_proven"]); sys.exit(0 if not d["ssh_proven"] else 1)' \
  || fail "the plan claims SSH proof with sshd stopped"
node "systemctl start ssh.service 2>/dev/null || systemctl start ssh.socket 2>/dev/null || true"
NODE_ID=$(api GET /servers | py "print([s['id'] for s in d if s['name'] == 'node-2'][0])")

say "a real WireGuard tunnel"
node "kubeify-agent status | grep endpoint" | tee "$WORK/node-status.out"
grep -q "10.213.128.1:8445" "$WORK/node-status.out" || fail "the node agent is not on the mesh endpoint"
NODE_IP=$(node "ip -4 -o addr show dev kubeify0" | awk '{print $4}' | cut -d / -f 1)
echo "node overlay address: $NODE_IP"
on "wg show kubeify0"
node "wg show kubeify0"
node "ping -c 3 -W 2 10.213.128.1" || fail "node -> control plane over the mesh"
on "ping -c 3 -W 2 $NODE_IP" || fail "control plane -> node over the mesh"
[ "$(node "wg show kubeify0 listen-port")" = "$WG_PORT" ] || fail "the node does not listen on the configured port"
node "nft list table inet kubeify" | grep -q "udp dport $WG_PORT" || fail "the node firewall does not follow the configured port"
node "grep mesh_listen_port /etc/kubeify-agent/agent.toml"
echo "the node uses the control plane's port $WG_PORT (it offered 51820)"
echo "now $(on date +%s); latest handshakes:"; on "wg show kubeify0 latest-handshakes"
node "nft list table inet kubeify" | sed -n '1,30p'
api GET "/servers/$NODE_ID/mesh" | py "print('API:', d['provider'], d['overlay_ip'], 'in_sync', d['in_sync'], 'relay', d['relay_in_use'], [(p['name'], p['handshake_age_secs'], p['endpoint']) for p in d['peers']])"
api GET "/servers/$NODE_ID/firewall" | py "print('API firewall:', d['report'] and (d['report']['backend'], d['report']['drift']))"

say "the peer-set change re-applied the control-plane firewall; SSH still works"
fw_reapplied() { [ "$(fw_applied_at)" != "$CP_FW_BEFORE" ]; }
wait_for "the control-plane firewall to be re-applied" 60 fw_reapplied
on "nft list table inet kubeify" | tee "$WORK/cp-nft-after-join.txt" | sed -n '/chain input/,/}/p'
# nft prints a one-port set as `tcp dport 22`.
ssh_rule='tcp dport (22|\{[^}]*\<22\>[^}]*\}) accept comment "kubeify: ssh"'
grep -Eq "$ssh_rule" "$WORK/cp-nft-after-join.txt" || fail "SSH is not allowed after the peer change"
on "kubeify-agent firewall status --json" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d["managed"] and not d["drift"] else 1)' || fail "firewall drifted after the peer change"
echo "a new SSH session after the peer change: $(on hostname)"
on "kubeify-agent network up"
on "nft list table inet kubeify" | grep -Eq "$ssh_rule" || fail "SSH is not allowed after the boot-time re-apply"
echo "a new SSH session after the boot-time re-apply: $(on hostname)"
node "ping -c 2 -W 2 10.213.128.1" || fail "tunnel broken after the boot-time re-apply"

say "key rotation of node-2 while pinging over the tunnel"
# A stale copy of the control endpoints: the rotation's pushes carry the
# current ones and the node stores them (without reconnecting).
echo "$STALE_ENDPOINTS" | node_script
on "nohup ping -i 0.2 -w 150 $NODE_IP > $R/ping-rotation.txt 2>&1 < /dev/null &"
OLD_KEY=$(node "wg show kubeify0 public-key")
api POST "/servers/$NODE_ID/mesh/rotate" '{}' | py "print(d)"
rotated() { api GET "/servers/$NODE_ID/mesh" | py "sys.exit(0 if d['last_rotated_at'] and not d['rotation_stage'] else 1)"; }
wait_for "the rotation to finish" 300 rotated
NEW_KEY=$(node "wg show kubeify0 public-key")
[ "$OLD_KEY" != "$NEW_KEY" ] || fail "the key did not change"
echo "node key: $OLD_KEY -> $NEW_KEY"
on "wg show kubeify0 peers" | grep -q "$NEW_KEY" || fail "the control plane does not know the new key"
on "wg show kubeify0 peers" | grep -q "$OLD_KEY" && fail "the old key is still configured"
node "ping -c 3 -W 2 10.213.128.1" || fail "tunnel broken after the rotation"
wait_for "the background ping" 200 on "! pgrep -x ping >/dev/null"
on "tail -n 3 $R/ping-rotation.txt"
pushed() { node "grep ^control_endpoints /etc/kubeify-agent/agent.toml" | grep -q '"10.213.128.1:8445"'; }
wait_for "the pushed control endpoints on the node" 60 pushed
node "grep ^control_endpoints /etc/kubeify-agent/agent.toml"
echo "the node follows the control endpoints pushed with the mesh assignment"

say "a stranded agent finds the control plane through the join endpoint"
printf 'systemctl stop kubeify-agent\n%s\nsystemctl start kubeify-agent\n' "$STALE_ENDPOINTS" | node_script
back() { node "kubeify-agent status" | grep -q "endpoint: 10.213.128.1:8445" && node "kubeify-agent status" | grep -q "state: Connected"; }
wait_for "the agent to look up the control endpoints and reconnect" 180 back
node "grep ^control_endpoints /etc/kubeify-agent/agent.toml; kubeify-agent status | grep -e state -e endpoint"
on "docker logs --since 5m kubeify-server 2>&1 | grep -c 'looked up the control endpoints'" || fail "the server saw no LocateControl"
echo "LocateControl over the public join endpoint brought the agent back"

say "a NAT'd node: block its direct WireGuard UDP, expect the relay over 443"
node "nft add table inet natsim && nft add chain inet natsim out { type filter hook output priority 0 \; } && nft add chain inet natsim in { type filter hook input priority 0 \; } && nft add rule inet natsim out oifname != lo udp dport $WG_PORT drop && nft add rule inet natsim out oifname != lo udp sport $WG_PORT drop && nft add rule inet natsim in iifname != lo udp dport $WG_PORT drop && nft add rule inet natsim in iifname != lo udp sport $WG_PORT drop"
relayed() { node "kubeify-agent mesh status" | grep -q "(relay)"; }
i=0
until relayed; do
  i=$((i + 1))
  if [ "$i" -ge 300 ]; then
    node "kubeify-agent mesh status; wg show kubeify0; journalctl -u kubeify-agent --no-pager -n 30" || true
    on "kubeify-agent mesh status; wg show kubeify0; docker logs --tail 30 kubeify-server 2>&1 | grep -i relay" || true
    fail "timed out waiting for the relay fallback"
  fi
  sleep 1
done
node "kubeify-agent mesh status"
node "ping -c 5 -W 3 10.213.128.1" || fail "no traffic over the relay"
on "ping -c 3 -W 3 $NODE_IP" || fail "control plane -> node over the relay"
node "kubeify-agent status | grep -e state -e endpoint"
api GET "/servers/$NODE_ID/mesh" | py "print('API relay_in_use', d['relay_in_use'])"
node "nft delete table inet natsim"

say "N1: an unconfirmed apply on the node never outlives its revert timer"
fw_json() { node "kubeify-agent firewall status --json" | py "$1"; }
node "kubeify-agent firewall apply --public-tcp 80,443 --confirm-within 600 | tail -n 1"
fw_json "print('pending', d['pending'], 'deadline', d['pending_deadline']); sys.exit(0 if d['pending'] and d['pending_deadline'] else 1)" || fail "the node reports no pending apply"
# The timer is lost inside the window (a reboot drops transient units):
# the boot-time `network up` (agent not running yet) re-arms it.
node_script <<'EOF'
systemctl stop kubeify-agent
systemctl stop "kubeify-firewall-revert*.timer"
systemctl list-units --all --no-legend "kubeify-firewall-revert*" || true
EOF
node "kubeify-agent network up" | tee "$WORK/node-network-up.out"
grep -q "re-armed the revert timer" "$WORK/node-network-up.out" || fail "network up did not re-arm the lost timer"
node "systemctl list-units --state=active --no-legend \"kubeify-firewall-revert-*.timer\" | grep -q ." || fail "no revert timer after network up"
fw_json "sys.exit(0 if d['pending'] else 1)" || fail "the apply is no longer pending"
# Past its deadline with the timer gone: the starting agent reverts it to
# the confirmed policy.
node_script <<'EOF'
systemctl stop "kubeify-firewall-revert*.timer"
sed -i 's/"pending_deadline": [0-9]*/"pending_deadline": 1000/' /var/lib/kubeify-agent/firewall.json
grep pending /var/lib/kubeify-agent/firewall.json
systemctl start kubeify-agent
EOF
not_pending() { fw_json "sys.exit(0 if not d['pending'] and d['managed'] and not d['drift'] else 1)"; }
wait_for "the starting agent to revert the overdue apply" 60 not_pending
node_script <<'EOF' || fail "the agent did not log the revert"
journalctl -u kubeify-agent --no-pager -n 80 | grep -i -e 'outlived its revert timer' -e 'settled an unconfirmed'
EOF
node "ping -c 2 -W 2 10.213.128.1" || fail "tunnel broken after the revert"
echo "the overdue apply was reverted to the confirmed policy"

say "uninstall the node: its firewall is restored"
node "kubeify uninstall --yes" | tee "$WORK/node-uninstall.out" | tail -n 8
grep -q "Host firewall: the rules Kubeify added were removed" "$WORK/node-uninstall.out" || fail "uninstall did not say the firewall was restored"
node "nft -s list ruleset" >"$WORK/node-nft-after.txt"
diff -u "$WORK/node-nft-before.txt" "$WORK/node-nft-after.txt" && echo "node ruleset identical to before"
node "ip link show kubeify0" 2>/dev/null && fail "kubeify0 left on the node"
on "docker rm -f $NODE >/dev/null"

say "purge the control plane: firewall and sockets as before"
on "/usr/local/bin/kubeify uninstall --yes --purge" | tail -n 8
on "ip link show kubeify0" 2>/dev/null && fail "kubeify0 left on the control-plane host"
cleanup_remote
trap - EXIT
on "nft -s list ruleset" >"$WORK/nft-after.txt"
if diff -u "$WORK/nft-before.txt" "$WORK/nft-after.txt"; then
  echo "nft ruleset identical to the one before the install"
else
  fail "the nft ruleset differs from before the install"
fi
on "ss -lntupH | awk '{print \$1, \$5}' | sort -u; docker ps -a --format '{{.Names}}'"
say "PASS"
