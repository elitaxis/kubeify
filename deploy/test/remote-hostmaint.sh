#!/bin/sh
# Phase 8 host maintenance, real-server test over SSH.
#
#   deploy/test/remote-hostmaint.sh <ssh-target> <hostmaint-remote-test-binary>
#
# The test binary is `crates/agent/tests/hostmaint_remote.rs` built for the
# target (`cargo test -p kubeify-agent --test hostmaint_remote --no-run`).
# The target must be a DISPOSABLE Debian server. Holds /root/.kubeify-test-lock
# for the whole run. On the server:
#   - picks a small package that is NOT installed and whose security suite
#     carries an older build than the main suite (default: rsync), installs
#     that older build (recording every package the install added);
#   - runs the agent's detection (`apt-get update`, `apt list --upgradable`,
#     security flags, reboot state), updates that one package through the
#     agent, rolls it back from the saved package file and forward again,
#     and checks nothing else was upgraded and nothing rebooted;
#   - runs the Docker prune (inventory, plan, execution) against images,
#     containers and a volume it creates (labelled), with one image
#     protected as a retained release;
#   - purges exactly the packages it added and removes its Docker objects.
# It never upgrades the whole OS and never touches the server's other
# containers or volumes.
set -eu

[ $# -eq 2 ] || { sed -n '2,4p' "$0" >&2; exit 2; }
SSH_TARGET=$1
TEST_BIN=$2
OWNER=p8host
R=/root/kubeify-remote-hostmaint-test
PKG=${P8_PKG:-rsync}
LABEL=p8$(date +%s)

say() { printf '\n=== %s\n' "$*"; }
on() { ssh -o BatchMode=yes "$SSH_TARGET" "$@"; }

say "taking the test lock"
tries=0
until on "mkdir /root/.kubeify-test-lock 2>/dev/null && echo $OWNER > /root/.kubeify-test-lock/owner"; do
  tries=$((tries + 1))
  [ "$tries" -lt 45 ] || { echo "the lock is held by $(on 'cat /root/.kubeify-test-lock/owner' || true)" >&2; exit 1; }
  sleep 120
done

cleanup() {
  say "cleanup on the server"
  # shellcheck disable=SC2016 # expanded remotely
  on "R=$R LABEL=$LABEL sh -s" <<'EOF' || true
if [ -f "$R/added" ] && [ -s "$R/added" ]; then
  DEBIAN_FRONTEND=noninteractive apt-get -q -y purge $(cat "$R/added") >/dev/null 2>&1 || true
fi
for c in $(docker ps -aq --filter "label=p8test=$LABEL"); do docker rm -f "$c" >/dev/null 2>&1 || true; done
for i in $(docker images -q --filter "label=p8test=$LABEL" | sort -u); do docker rmi -f "$i" >/dev/null 2>&1 || true; done
for v in $(docker volume ls -q --filter "label=p8test=$LABEL"); do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
rm -rf "$R"
EOF
  if [ "$(on 'cat /root/.kubeify-test-lock/owner 2>/dev/null' || true)" = "$OWNER" ]; then
    on 'rm -rf /root/.kubeify-test-lock'
  fi
}
trap cleanup EXIT INT TERM

say "preparing $PKG at an older version"
on "mkdir -p $R"
scp -q -o BatchMode=yes "$TEST_BIN" "$SSH_TARGET:$R/hostmaint-remote"
# shellcheck disable=SC2016 # expanded remotely
VERSIONS=$(on "R=$R PKG=$PKG sh -s" <<'EOF'
set -eu
if dpkg-query -W -f='${Status}' "$PKG" 2>/dev/null | grep -q 'install ok installed'; then
  echo "$PKG is already installed; choose a package that is not (P8_PKG)" >&2
  exit 1
fi
apt-get -q update >/dev/null
NEW=$(apt-cache policy "$PKG" | awk '/Candidate:/ {print $2}')
OLD=$(apt-cache madison "$PKG" | awk -F'|' '/amd64 Packages/ {gsub(/ /, "", $2); print $2}' | grep -vx "$NEW" | head -n 1)
[ -n "$NEW" ] && [ -n "$OLD" ] || { echo "no older build of $PKG in the repositories" >&2; exit 1; }
dpkg-query -W -f='${Package}\n' | sort -u > "$R/before"
DEBIAN_FRONTEND=noninteractive apt-get -q -y install --no-install-recommends "$PKG=$OLD" >/dev/null
dpkg-query -W -f='${Package}\n' | sort -u | comm -13 "$R/before" - > "$R/added"
echo "$OLD $NEW"
EOF
)
OLD=${VERSIONS% *}
NEW=${VERSIONS#* }
echo "$PKG: installed $OLD, candidate $NEW; added: $(on "tr '\n' ' ' < $R/added")"
BOOT=$(on 'cat /proc/sys/kernel/random/boot_id')

say "agent detection, update, rollback (real apt)"
on "cd $R && KUBEIFY_REMOTE_HOSTMAINT=1 P8_PKG=$PKG P8_OLD=$OLD P8_NEW=$NEW P8_LABEL=$LABEL ./hostmaint-remote --ignored --nocapture --test-threads 1 remote_package_update_and_rollback"

say "Docker prune against this test's objects"
on "cd $R && KUBEIFY_REMOTE_HOSTMAINT=1 P8_LABEL=$LABEL ./hostmaint-remote --ignored --nocapture --test-threads 1 remote_docker_prune"

say "no reboot happened"
[ "$(on 'cat /proc/sys/kernel/random/boot_id')" = "$BOOT" ] || { echo "the boot ID changed" >&2; exit 1; }
on 'docker ps -a --format "{{.Names}}"'
echo "PASS"
