#!/bin/sh
# Phase 6 (clusters) real-server test over SSH: k3s provisioned by Kubeify.
#
#   deploy/test/remote-clusters.sh <ssh-target> <public-host> <server-image> <web-image> \
#       <kubeify-binary> <kubeify-agent-binary>
#
# The target must be a DISPOSABLE server. Like remote-deploy.sh it signs a
# release manifest with a throwaway key (never the real release key), serves
# the images from a temporary loopback registry on the server and installs
# the control plane with install.sh (--mode=k8s). Then, through the API:
#   - provision a k3s cluster (v1.35.10+k3s1, checksum-verified) on the
#     control-plane host (cluster-init, embedded etcd), Kubeify's service
#     account, its Traefik;
#   - the kube API, kubelet and etcd listen on the mesh address or loopback
#     only (`ss -lntp`), the API is unreachable from this machine, the host
#     firewall carries the pod rules;
#   - pods resolve and reach Services through the firewall (CoreDNS, a pod
#     calling the API through its ClusterIP), `kubectl logs` works (kubelet
#     on the mesh);
#   - cordon / uncordon / drain through the API;
#   - upgrade to v1.36.6+k3s1 node by node (plan preview first);
#   - an environment bound to the cluster gets its namespace;
#   - Phase 6 finish: the node's registries.yaml holds the cluster's node
#     credential (0600) for the managed registry; the token endpoint answers
#     it on the control-plane Traefik's mesh entrypoint only (pull scopes),
#     refuses a wrong password; the agent's HTTP-01 relay listens on
#     <mesh>:8448, pods reach it (and only it) on the mesh, the cluster's
#     Traefik serves only the `kubeify` ingress class and carries the
#     HTTP-01 route to the relay;
#   - Phase 6 review: the API server refuses Services with externalIPs
#     (DenyServiceExternalIPs, CVE-2020-8554); Kubeify's service account is
#     bound to its scoped ClusterRole (not cluster-admin); an app publishing
#     port 30080 in an environment bound to the cluster answers from this
#     machine (the node's firewall opens the cluster's published ports),
#     and a second resource publishing the same port is refused;
#   - Phase 6 council R1: no service-account-token Secret in kubeify-system
#     (Kubeify's kubeconfig holds a TokenRequest token, shown with its
#     expiry; the scoped role may request tokens), the host firewall drops
#     pods' and containers' traffic to cloud metadata, and an environment
#     namespace's egress policy lets a pod resolve names and reach the
#     internet but not the mesh (6443) or metadata;
#   - delete the cluster: k3s is uninstalled (no binary, listeners, CNI
#     interfaces, KUBE-/CNI-/FLANNEL iptables rules, data directories);
# and finally uninstall --purge and removal of everything it created. Other
# containers are not touched. Holds /root/.kubeify-test-lock (owner
# p6cluster) for the whole run.
set -eu

[ $# -eq 6 ] || { sed -n '2,6p' "$0" >&2; exit 2; }
SSH_TARGET=$1
PUBLIC_HOST=$2
SERVER_IMAGE=$3
WEB_IMAGE=$4
BIN=$5
AGENT_BIN=$6
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="${WORK:-$ROOT/target/remote-clusters-test}"
R=/root/kubeify-remote-clusters-test
REG=127.0.0.1:5000
REGISTRY_IMAGE=mirror.gcr.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
FROM_VERSION=v1.35.10+k3s1
TO_VERSION=v1.36.6+k3s1
VERSION=$("$BIN" version | head -n 1 | cut -d ' ' -f 2)
PORT=8443
LOCK_OWNER=${LOCK_OWNER:-p6cluster}

say() { printf '\n=== %s\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; exit 1; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

say "take the test lock (/root/.kubeify-test-lock)"
i=0
until on "mkdir /root/.kubeify-test-lock 2>/dev/null && echo $LOCK_OWNER > /root/.kubeify-test-lock/owner"; do
  i=$((i + 1)); [ "$i" -lt 45 ] || fail "the test lock is held by $(on cat /root/.kubeify-test-lock/owner 2>/dev/null)"
  echo "lock held by $(on cat /root/.kubeify-test-lock/owner 2>/dev/null || echo '?'); waiting"; sleep 120
done

cleanup_remote() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R sh -s" <<'EOF' || true
/usr/local/bin/kubeify uninstall --yes --purge >/dev/null 2>&1 || true
# A cluster the test could not delete through the API.
for u in k3s k3s-agent; do systemctl disable --now "$u" >/dev/null 2>&1 || true; done
pkill -9 -f /var/lib/rancher/k3s/data/ 2>/dev/null || true
for m in $(awk '{print $2}' /proc/self/mounts | grep -E '^(/run/k3s|/var/lib/kubelet|/var/lib/rancher/k3s|/run/netns/cni-)' | sort -r); do umount -l "$m" 2>/dev/null || true; done
for l in cni0 flannel.1 flannel-v6.1 kube-ipvs0; do ip link delete "$l" 2>/dev/null || true; done
if command -v iptables-save >/dev/null; then iptables-save | grep -v -e KUBE- -e CNI- -e FLANNEL -e flannel | iptables-restore || true; fi
rm -rf /etc/rancher /var/lib/rancher /var/lib/kubelet /run/k3s /run/flannel /var/lib/cni /usr/local/bin/k3s /usr/local/bin/k3s.kubeify-previous \
  /etc/systemd/system/k3s.service /etc/systemd/system/k3s-agent.service
systemctl daemon-reload || true
for c in $(docker ps -aq --filter label=kubeify.managed=true); do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
for n in $(docker network ls -q --filter label=kubeify.managed=true); do docker network rm "$n" >/dev/null 2>&1 || true; done
for v in $(docker volume ls -q --filter label=kubeify.managed=true); do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
docker rm -f -v kubeify-test-registry >/dev/null 2>&1 || true
if [ -f "$R/containers-before" ]; then
  docker ps -a --format '{{.Names}}' | sort | comm -13 "$(sort "$R/containers-before" > "$R/cb" && echo "$R/cb")" - | while read -r c; do
    echo "removing leftover container $c"; docker rm -f -v "$c" >/dev/null 2>&1 || true
  done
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
docker volume prune -f >/dev/null 2>&1 || true
rm -rf "$R" /usr/local/bin/kubeify /var/log/kubeify /var/lib/kubeify-agent
echo "server cleaned"
EOF
  on "[ \"\$(cat /root/.kubeify-test-lock/owner 2>/dev/null)\" = $LOCK_OWNER ] && rm -rf /root/.kubeify-test-lock" || true
}

say "throwaway signing key and release mirror ($VERSION) in $WORK"
rm -rf "$WORK"
mkdir -p "$WORK"
(cd "$ROOT" && cargo xtask keygen --out "$WORK/key" --unencrypted)

say "record the server's state, copy images, start a temporary registry"
trap cleanup_remote EXIT
on "mkdir -p $R && dpkg-query -W -f='\${Package}\n' 2>/dev/null | sort > $R/packages-before && docker images --format '{{.ID}}' | sort -u > $R/images-before && docker ps -a --format '{{.Names}}' > $R/containers-before && cat $R/containers-before"
on "command -v k3s || test -e /var/lib/rancher" && fail "the server already has k3s or /var/lib/rancher"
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

FLAGS="--registry $REG --dev-trust-key $R/key/minisign.pub --host $PUBLIC_HOST --port $PORT --mode=k8s"
ENV="KUBEIFY_DOWNLOAD_URL=file://$R/mirror KUBEIFY_NO_COSIGN=1"

say "install through install.sh (--mode=k8s)"
on "env $ENV LANG=C.UTF-8 sh $R/mirror/download/v$VERSION/install.sh --version $VERSION --yes $FLAGS" >"$WORK/install.out"
grep -q "is running" "$WORK/install.out" || { tail -n 30 "$WORK/install.out"; fail "install did not report success"; }
grep -i kubernetes "$WORK/install.out" | head -n 3 || true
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
wait_op() { # <cluster> <seconds> -> prints the operation's steps; fails unless it succeeded
  i=0
  while :; do
    state=$(api GET "/clusters/$1/operations?limit=1" | py "print(d[0]['state'])")
    case $state in succeeded | failed | cancelled) break ;; esac
    i=$((i + 1)); [ "$i" -lt "$2" ] || { api GET "/clusters/$1/operations?limit=1" | py "[print('   ', s['message']) for s in d[0]['steps']]"; fail "operation stuck in $state"; }
    sleep 1
  done
  api GET "/clusters/$1/operations?limit=1" | py "o = d[0]; print('%s %s' % (o['kind'], o['state'])); [print('    %s %s' % (s['at'][11:19], s['message'])) for s in o['steps']]; o['error'] and print('    error:', o['error'])"
  [ "$state" = succeeded ] || fail "operation $state"
}

say "first-admin setup; the control-plane host's agent comes online"
api POST /setup "{\"token\":\"$TOKEN\",\"email\":\"owner@example.com\",\"password\":\"correct horse battery staple 1\",\"display_name\":\"Owner\",\"org_name\":\"Test\"}" >/dev/null
cp_ready() { api GET /servers | py "sys.exit(0 if any(s['is_control_plane'] and s['status'] == 'online' for s in d) else 1)"; }
wait_for "the control-plane server online" 120 cp_ready
SERVER_ID=$(api GET /servers | py "print([s['id'] for s in d if s['is_control_plane']][0])")
ORG=$(api GET /orgs | py "print((d['items'] if isinstance(d, dict) else d)[0]['id'])")
MESH=$(on "ip -4 -o addr show dev kubeify0" | awk '{print $4}' | cut -d / -f 1)
[ -n "$MESH" ] || fail "no mesh address on kubeify0"
echo "server $SERVER_ID, mesh address $MESH"
api GET /k3s-versions | py "print('catalogue:', d['versions'], 'default', d['default'])"

say "refusals: two control-plane nodes, ingress on the control-plane host"
code=$(curl -s -o "$WORK/r.json" -w '%{http_code}' --cacert "$WORK/ca.pem" -b "$JAR" -X POST -H "Origin: $BASE" \
  -H "X-CSRF-Token: $(awk '$6 ~ /kubeify_csrf$/ {print $7}' "$JAR" | tail -n 1)" -H 'Content-Type: application/json' \
  --data "{\"name\":\"bad\",\"nodes\":[{\"server_id\":\"$SERVER_ID\",\"role\":\"server\",\"ingress\":true}]}" "$BASE/api/v1/clusters")
[ "$code" = 422 ] || fail "ingress on the control-plane host was not refused ($code)"
py "print('   ', [e['code'] for e in d['errors']])" <"$WORK/r.json"

say "start the managed registry (its address and CA go to the nodes)"
api POST /instance/registry/ensure '{}' | py "print('   registry', d.get('address'), d.get('running_on'))"

say "provision k3s $FROM_VERSION on the control-plane host"
ACC=$(api POST /clusters "{\"name\":\"vps\",\"version\":\"$FROM_VERSION\",\"nodes\":[{\"server_id\":\"$SERVER_ID\",\"role\":\"server\"}],\"registry_mirrors\":{\"docker.io\":[\"https://mirror.gcr.io\"]}}")
CID=$(printf '%s' "$ACC" | py "print(d['cluster_id'])")
wait_op "$CID" 1200
api GET "/clusters/$CID" | py "c = d['cluster']; print('cluster', c['name'], c['status'], c['kubernetes_version'], c['api_url'], 'addons', c['addons_state']); [print('   node', n['name'], n['role'], n['status']['label'], n['kubelet_version'], n['internal_ip']) for n in d['nodes']]"
api GET "/clusters/$CID" | py "sys.exit(0 if d['cluster']['api_url'] == 'https://$MESH:6443' else 1)" || fail "the API URL is not the mesh address"

KC="k3s kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml --server https://$MESH:6443"
on "$KC get nodes -o wide"
on "$KC get node -o jsonpath='{.items[0].metadata.labels}'" | tr ',' '\n' | grep -E 'kubeify|enablelb' || true
on "$KC get node -o jsonpath='{.items[0].metadata.labels.svccontroller\\.k3s\\.cattle\\.io/enablelb}'" | grep -qx false \
  || fail "the control-plane host is not excluded from ServiceLB"

say "D7: k3s listens on the mesh address or loopback only"
on "ss -Hlntp" | grep '"k3s' | awk '{print $4}' | sort -u | tee "$WORK/k3s-listeners.txt"
while read -r a; do
  case $a in
    "$MESH":* | 127.0.0.1:* | "[::1]":*) ;;
    *) fail "k3s listens on $a (not the mesh or loopback)" ;;
  esac
done <"$WORK/k3s-listeners.txt"
grep -q "^$MESH:6443$" "$WORK/k3s-listeners.txt" || fail "the API server is not on $MESH:6443"
grep -q "^$MESH:10250$" "$WORK/k3s-listeners.txt" || fail "the kubelet is not on $MESH:10250"
if curl -sk -m 5 -o /dev/null "https://$PUBLIC_HOST:6443/version"; then fail "the kube API answers on the public address"; fi
echo "https://$PUBLIC_HOST:6443 does not answer from this machine"
if curl -sk -m 5 -o /dev/null "https://$PUBLIC_HOST:10250/healthz"; then fail "the kubelet answers on the public address"; fi
on "nft list table inet kubeify" | grep -E 'pods (reach|never)' | sed 's/^/   /'
on "nft list table inet kubeify" | grep -q "pods reach the API server and kubelets" || fail "no pod rules in the firewall"
on "stat -c '%a %n' /etc/rancher/k3s/kubeify-token /etc/rancher/k3s/kubeify-agent-token /etc/rancher/k3s/config.yaml"
on "pgrep -a k3s | grep -c token" | grep -qx 0 || fail "a token is on a k3s command line"

say "Phase 6 review: DenyServiceExternalIPs (CVE-2020-8554), scoped service account"
on "grep -q 'enable-admission-plugins=NodeRestriction,DenyServiceExternalIPs' /etc/rancher/k3s/config.yaml" \
  || fail "config.yaml does not enable DenyServiceExternalIPs"
extip=$(on "printf '%s' '{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"name\":\"p6x-extip\"},\"spec\":{\"ports\":[{\"port\":8445}],\"externalIPs\":[\"$MESH\"]}}' | $KC -n default create -f - 2>&1" || true)
printf '   %s\n' "$extip"
case $extip in
  *[Ff]orbidden*) echo "a Service with externalIPs is refused at admission" ;;
  *) on "$KC -n default delete svc p6x-extip --ignore-not-found" >/dev/null 2>&1 || true; fail "a Service with externalIPs was admitted" ;;
esac
role=$(on "$KC get clusterrolebinding kubeify-control-plane -o jsonpath='{.roleRef.name}'")
[ "$role" = kubeify-control-plane ] || fail "Kubeify's service account is bound to $role"
on "$KC auth can-i '*' '*' --as=system:serviceaccount:kubeify-system:kubeify-control-plane" | grep -qx no \
  || fail "Kubeify's service account can do everything"
echo "service account bound to the scoped ClusterRole"

say "Phase 6 council R1: short-lived credential, no token Secret, metadata dropped"
on "$KC -n kubeify-system get secrets --field-selector type=kubernetes.io/service-account-token --no-headers 2>/dev/null" | grep -q . \
  && fail "a service-account-token Secret exists in kubeify-system"
api GET "/clusters/$CID" | py "c = d['cluster']; print('   access', c['credential_scope'], 'token expires', c['credential_expires_at']); assert c['credential_expires_at'], 'no token expiry recorded'"
on "$KC auth can-i create serviceaccounts/token --as=system:serviceaccount:kubeify-system:kubeify-control-plane -n kubeify-system" | grep -qx yes \
  || fail "Kubeify's service account cannot renew its token"
on "nft list table inet kubeify" | grep "no cloud metadata" | grep -q "169.254.0.0/16" || fail "the firewall does not drop metadata from pod bridges"
echo "TokenRequest credential, no token Secret, metadata dropped for pods and containers"

say "node credential, token endpoint (mesh only), HTTP-01 relay"
REGADDR=$(api GET /instance/registry | py "print(d['address'])")
on "stat -c '%a' /etc/rancher/k3s/registries.yaml" | grep -qx 600 || fail "registries.yaml is not 0600"
on "grep -A3 '\"$REGADDR\":' /etc/rancher/k3s/registries.yaml" | grep -q 'username: "kc-' || fail "no node credential for $REGADDR in registries.yaml"
NUSER=$(on "grep -A3 '\"$REGADDR\":' /etc/rancher/k3s/registries.yaml" | sed -n 's/^ *username: "\(.*\)"$/\1/p')
NPASS=$(on "grep -A4 '\"$REGADDR\":' /etc/rancher/k3s/registries.yaml" | sed -n 's/^ *password: "\(.*\)"$/\1/p')
{ [ -n "$NUSER" ] && [ -n "$NPASS" ]; } || fail "cannot read the node credential"
SCOPE="repository:$(printf '%s' "$ORG" | tr -d -)/0123456789abcdef0123456789abcdef:pull"
code=$(on "curl -s -o /tmp/p6f-tok.json -w '%{http_code}' -u '$NUSER:$NPASS' 'http://$MESH:8445/registry/token?service=kubeify-registry&scope=$SCOPE'")
[ "$code" = 200 ] || fail "the token endpoint did not answer the node credential on the mesh ($code)"
on "python3 -c 'import json,base64; t=json.load(open(\"/tmp/p6f-tok.json\"))[\"token\"]; p=t.split(\".\")[1]; print(\"    token claims:\", json.loads(base64.urlsafe_b64decode(p+\"==\")))'; rm -f /tmp/p6f-tok.json"
code=$(on "curl -s -o /dev/null -w '%{http_code}' -u '$NUSER:wrong' 'http://$MESH:8445/registry/token?service=kubeify-registry'")
[ "$code" = 401 ] || fail "a wrong node password was not refused ($code)"
pub=$(curl -s --cacert "$WORK/ca.pem" -u "$NUSER:$NPASS" "$BASE/registry/token?service=kubeify-registry" | head -c 200)
case $pub in *access_token*) fail "the token endpoint answers on the public port" ;; esac
echo "token endpoint: mesh only, node credential accepted, wrong password refused"
on "ss -Hlnt" | awk '{print $4}' | grep -qx "$MESH:8448" || fail "the HTTP-01 relay does not listen on $MESH:8448"
code=$(on "curl -s -o /dev/null -w '%{http_code}' http://$MESH:8448/.well-known/acme-challenge/p6fUnknownToken")
[ "$code" = 404 ] || fail "the relay did not forward a challenge to the responder ($code)"
code=$(on "curl -s -o /dev/null -w '%{http_code}' http://$MESH:8448/registry/token")
[ "$code" = 404 ] || fail "the relay answered something other than a challenge ($code)"
on "nft list table inet kubeify" | grep "pods reach the API server" | grep -q 8448 || fail "pods may not reach the relay port"
on "$KC -n kubeify-system get deploy -o jsonpath='{.items[*].spec.template.spec.containers[*].args}'" | grep -q 'ingressClass=kubeify' \
  || fail "Kubeify's Traefik does not filter on its ingress class"
acme_route() { on "$KC -n kubeify-system get ingressroute kubeify-acme-http01 -o jsonpath='{.metadata.annotations}'" 2>/dev/null | grep -q kubeify; }
wait_for "the HTTP-01 route in the cluster" 150 acme_route
on "$KC -n kubeify-system get endpointslices -l kubernetes.io/service-name=kubeify-acme-http01 -o jsonpath='{.items[*].endpoints[*].addresses}{\" \"}{.items[*].ports[*].port}'" | tee "$WORK/acme-eps.txt"
echo
if ! grep -q "$MESH" "$WORK/acme-eps.txt" || ! grep -q 8448 "$WORK/acme-eps.txt"; then
  fail "the HTTP-01 route does not point at the relay"
fi

say "pods: DNS, Services and the API through the firewall; kubectl logs"
ready_pods() { on "$KC get pods -A --no-headers" | awk '{split($3, r, "/"); if (r[1] != r[2] || $4 != "Running") bad = 1} END {exit bad}'; }
wait_for "every pod Running and Ready" 300 ready_pods
on "$KC get pods -A -o wide"
on "$KC -n default run p6c-dns --image=mirror.gcr.io/library/busybox:1.37 --restart=Never --command -- sh -c 'nslookup kubernetes.default.svc.cluster.local; nc -w 3 kubernetes.default.svc 443 </dev/null && echo api=open; wget -q -T 5 -O /dev/null http://$MESH:8448/.well-known/acme-challenge/p6fpod 2>&1 | grep -q 404 && echo relay=404; nc -w 3 $MESH 8445 </dev/null && echo control=open || echo control=closed'"
pod_done() { on "$KC -n default get pod p6c-dns -o jsonpath='{.status.phase}'" | grep -qE 'Succeeded|Failed'; }
wait_for "the DNS test pod" 180 pod_done
on "$KC -n default logs p6c-dns" | tee "$WORK/dns.txt" | tail -n 8
grep -q 'Address' "$WORK/dns.txt" || fail "no DNS answer inside the cluster"
grep -q 'api=open' "$WORK/dns.txt" || fail "the API (ClusterIP → mesh address) is not reachable from a pod"
# The relay port is the pods' only way onto the rest of the mesh.
grep -q 'relay=404' "$WORK/dns.txt" || fail "a pod cannot reach the HTTP-01 relay"
grep -q 'control=closed' "$WORK/dns.txt" || fail "a pod reaches the mesh entrypoint (8445)"
on "$KC -n default delete pod p6c-dns --wait=false" >/dev/null
TRAEFIK_POD=$(on "$KC -n kubeify-system get pods -o jsonpath='{.items[0].metadata.name}'")
on "$KC -n kubeify-system logs --tail 3 $TRAEFIK_POD" || fail "kubectl logs does not work (API server → kubelet on the mesh)"

say "cordon / uncordon / drain through the API"
NODE=$(api GET "/clusters/$CID" | py "print(d['nodes'][0]['name'])")
api POST "/clusters/$CID/nodes/$NODE/cordon" '{}' | py "print('   ', d['status']['label'])"
on "$KC get node $NODE -o jsonpath='{.spec.unschedulable}'" | grep -qx true || fail "not cordoned"
api POST "/clusters/$CID/nodes/$NODE/uncordon" '{}' | py "print('   ', d['status']['label'])"
api GET "/clusters/$CID/nodes/$NODE/drain-plan" | py "print('   drain plan: evict', len(d['evict']), 'skip', len(d['skipped']), 'blockers', [b['pod'] for b in d['blockers']])"
api POST "/clusters/$CID/nodes/$NODE/drain" '{"timeout_secs":300}' >/dev/null
wait_op "$CID" 400
api POST "/clusters/$CID/nodes/$NODE/uncordon" '{}' >/dev/null
wait_for "every pod Running and Ready after the drain" 300 ready_pods

say "upgrade $FROM_VERSION → $TO_VERSION"
api GET "/clusters/$CID/upgrade-plan?version=$(printf '%s' "$TO_VERSION" | sed 's/+/%2B/')" | py "[print('   step', s['node'], s['role'], s['from'], '->', s['to']) for s in d['steps']]"
api POST "/clusters/$CID/upgrade" "{\"version\":\"$TO_VERSION\"}" >/dev/null
wait_op "$CID" 1500
on "$KC get nodes -o wide"
on "$KC get node $NODE -o jsonpath='{.status.nodeInfo.kubeletVersion}'" | grep -qx "$TO_VERSION" || fail "the node does not run $TO_VERSION"
on "k3s --version | head -n 1"
on "test -x /usr/local/bin/k3s.kubeify-previous" && echo "the previous binary is kept for a rollback"
wait_for "every pod Running and Ready after the upgrade" 300 ready_pods
api GET "/clusters/$CID" | py "c = d['cluster']; print('cluster', c['status'], c['k3s_version'], c['kubernetes_version'])"

say "an environment bound to the cluster"
ENV_ID=$(api POST "/orgs/$ORG/projects" '{"name":"Shop"}' | py "print(d['environments'][0]['id'])")
api PUT "/environments/$ENV_ID/runtime" "{\"cluster_id\":\"$CID\"}" | py "print('   ', d['mode'], d['cluster_name'], d['namespace'])"
ENV_NS=$(api GET "/environments/$ENV_ID/runtime" | py "print(d['namespace'])")

say "Phase 6 review: a published port answers from outside; a second publisher is refused"
BUSYBOX=mirror.gcr.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
APP_SPEC="{\"source\":{\"type\":\"image\",\"image\":\"$BUSYBOX\"},\"command\":[\"sh\",\"-c\",\"echo p6fix-published > /tmp/index.html; exec httpd -f -p 8080 -h /tmp\"],\"ports\":[{\"container_port\":8080,\"publish\":{\"host_port\":30080}}],\"replicas\":1,\"stop_grace_seconds\":1}"
deploy_app() { # <slug> -> prints the deployment's final state and error code
  rid=$(api POST "/environments/$ENV_ID/resources" "{\"name\":\"$1\",\"slug\":\"$1\",\"kind\":\"app\",\"spec\":$APP_SPEC}" | py "print(d['id'])")
  did=$(api POST "/resources/$rid/deploy" '{}' | py "print(d['id'])")
  i=0
  while :; do
    st=$(api GET "/deployments/$did" | py "print(d['deployment']['state'])")
    case $st in succeeded | failed | cancelled) break ;; esac
    i=$((i + 1)); [ "$i" -lt 600 ] || fail "deployment of $1 stuck in $st"; sleep 1
  done
  api GET "/deployments/$did" | py "x = d['deployment']; print(x['state'], x.get('error_code') or '-', (x.get('error_message') or '')[:160])"
  echo "$rid" >"$WORK/rid-$1"
}
deploy_app pub | tee "$WORK/pub.txt"
grep -q '^succeeded' "$WORK/pub.txt" || fail "the publishing app did not deploy"
reach() { curl -s -m 5 "http://$PUBLIC_HOST:30080/" 2>/dev/null | grep -q p6fix-published; }
wait_for "port 30080 from this machine" 420 reach
echo "http://$PUBLIC_HOST:30080 answers from outside"
on "nft list table inet kubeify" | grep -q 30080 || fail "the firewall does not list the published port"
on "python3 -c 'import json; print(\"    node state public_ports:\", json.load(open(\"/var/lib/kubeify-agent/k3s.json\")).get(\"public_ports\"))'" || true
deploy_app pub2 | tee "$WORK/pub2.txt"
grep -q '^failed port_conflict' "$WORK/pub2.txt" || fail "a second resource publishing 30080 was not refused"
say "Phase 6 council R1 / Sec B #2: the namespace's egress policy"
on "$KC -n $ENV_NS get networkpolicy kubeify-egress -o jsonpath='{.spec.policyTypes}'" | grep -q Egress || fail "no egress policy in $ENV_NS"
on "$KC -n $ENV_NS get networkpolicy kubeify-egress -o jsonpath='{.spec.egress[2].to[0].ipBlock.except}'" | tee "$WORK/egress-except.txt"
echo
grep -q "$(printf '%s' "$MESH" | cut -d. -f1-2)" "$WORK/egress-except.txt" || fail "the egress policy does not except the mesh"
# The probe waits first: kube-router programs a new pod's chains a few
# seconds after it starts.
on "$KC -n $ENV_NS run p6c-egress --image=$BUSYBOX --restart=Never --command -- sh -c 'sleep 20; nslookup kubernetes.default.svc.cluster.local >/dev/null 2>&1 && echo dns=ok; nc -w 3 1.1.1.1 443 </dev/null && echo internet=open; nc -w 3 $MESH 6443 </dev/null && echo mesh=open || echo mesh=closed; wget -q -T 3 -O /dev/null http://169.254.169.254/ && echo metadata=open || echo metadata=closed'"
egress_done() { on "$KC -n $ENV_NS get pod p6c-egress -o jsonpath='{.status.phase}'" | grep -qE 'Succeeded|Failed'; }
wait_for "the egress probe pod" 180 egress_done
on "$KC -n $ENV_NS logs p6c-egress" | tee "$WORK/egress.txt"
grep -q 'dns=ok' "$WORK/egress.txt" || fail "a pod of the environment cannot resolve names"
grep -q 'internet=open' "$WORK/egress.txt" || fail "a pod of the environment cannot reach the internet"
grep -q 'mesh=closed' "$WORK/egress.txt" || fail "a pod of the environment reaches the mesh (API server)"
grep -q 'metadata=closed' "$WORK/egress.txt" || fail "a pod of the environment reaches cloud metadata"
on "$KC -n $ENV_NS delete pod p6c-egress --wait=false" >/dev/null
for slug in pub2 pub; do
  api DELETE "/resources/$(cat "$WORK/rid-$slug")" "{\"confirm\":\"$slug\"}" >/dev/null || true
done
gone() { on "$KC get svc -A --no-headers 2>/dev/null" | grep -q pub-public && return 1; return 0; }
wait_for "the published app's objects removed" 180 gone
api PUT "/environments/$ENV_ID/runtime" '{"cluster_id":null}' | py "print('   ', d['mode'])"
api GET "/clusters/$CID/events?limit=10" | py "[print('   event', e['level'], e['message']) for e in d]"

say "delete the cluster: k3s leaves the server"
api DELETE "/clusters/$CID" '{"confirm":"vps"}' >/dev/null
wait_op "$CID" 600
on "command -v k3s" && fail "k3s is still installed"
on "ss -Hlntp | grep -c '\"k3s'" | grep -qx 0 || fail "k3s still listens"
if on "test -e /var/lib/rancher || test -e /etc/rancher"; then
  on "find /var/lib/rancher /etc/rancher -maxdepth 3 | head -n 20; grep -E 'rancher|kubelet' /proc/self/mounts | head -n 10; pgrep -a -f 'rancher|containerd-shim' | head -n 10" || true
  fail "k3s's directories remain"
fi
on "ip link show cni0" 2>/dev/null && fail "cni0 remains"
on "iptables-save | grep -c -e KUBE- -e CNI- -e FLANNEL" | grep -qx 0 || fail "k3s's iptables rules remain"
on "nft list table inet kubeify" | grep -q "pods reach" && fail "the firewall still has pod rules"
on "docker inspect -f '{{.State.Running}}' kubeify-server" 2>/dev/null | head -n 1 || true
echo "k3s removed; the firewall no longer lists pod interfaces"

say "done"
