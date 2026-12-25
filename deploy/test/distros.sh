#!/bin/sh
# Installer tests on fresh distributions, in throwaway systemd containers.
#
#   deploy/test/distros.sh [--arch amd64|arm64] [--install-docker] [--jobs N] <kubeify-binary> [distro ...]
#
# distro: ubuntu-22.04 ubuntu-24.04 debian-12 debian-13 rocky-9 rocky-10
#         alma-9 alma-10 (default: ubuntu-22.04 ubuntu-24.04 debian-12 debian-13
#         rocky-9 alma-9)
#
# For each distro it builds deploy/test/distro.Dockerfile (base image + systemd
# only), starts it privileged with systemd as PID 1, copies in the static
# kubeify binary and checks:
#   1. `kubeify preflight` (table) and `--json`: Docker is "fix", with Docker's
#      official repository and pinned key fingerprint for that distribution.
#   2. `kubeify install --dry-run --yes`: prints the plan, changes nothing.
#   3. with --install-docker: `kubeify preflight --fix --yes` really installs
#      Docker CE (+ wireguard-tools) from download.docker.com, then the
#      preflight reports Docker running and a second --fix has nothing to do.
#
# --jobs N checks N distributions at a time (default 1); each one's output is
# printed in one piece when it finishes.
#
# Only objects named kubeify-distro-test-* are created and removed. The host's
# Docker is used to run the containers; nothing else on the host changes
# (the inner Docker's data lives in a named volume removed afterwards).
# --arch arm64 on an x86_64 host needs QEMU binfmt already registered.
set -eu

ARCH=amd64
INSTALL_DOCKER=0
JOBS=1
while [ $# -gt 0 ]; do
  case $1 in
    --arch) ARCH=$2; shift 2 ;;
    --arch=*) ARCH=${1#--arch=}; shift ;;
    --install-docker) INSTALL_DOCKER=1; shift ;;
    --jobs) JOBS=$2; shift 2 ;;
    --jobs=*) JOBS=${1#--jobs=}; shift ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -ge 1 ] || { echo "usage: $0 [--arch amd64|arm64] [--install-docker] [--jobs N] <kubeify-binary> [distro ...]" >&2; exit 2; }
BIN=$1
shift
case $JOBS in '' | *[!0-9]* | 0) echo "--jobs needs a positive number" >&2; exit 2 ;; esac
[ -x "$BIN" ] || { echo "$BIN is not an executable" >&2; exit 2; }
[ $# -gt 0 ] || set -- ubuntu-22.04 ubuntu-24.04 debian-12 debian-13 rocky-9 alma-9
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
FAILED=""
CURRENT=""

base_image() {
  case $1 in
    ubuntu-*) echo "mirror.gcr.io/library/ubuntu:${1#ubuntu-}" ;;
    debian-*) echo "mirror.gcr.io/library/debian:${1#debian-}" ;;
    rocky-*) echo "quay.io/rockylinux/rockylinux:${1#rocky-}" ;;
    alma-*) echo "quay.io/almalinuxorg/almalinux:${1#alma-}" ;;
    *) return 1 ;;
  esac
}

expect_repo() {
  case $1 in
    ubuntu-*) echo "https://download.docker.com/linux/ubuntu" ;;
    debian-*) echo "https://download.docker.com/linux/debian" ;;
    rocky-* | alma-*) echo "https://download.docker.com/linux/rhel/${1#*-}" ;;
  esac
}

remove() {
  [ -n "$CURRENT" ] || return 0
  docker rm -f "$CURRENT" >/dev/null 2>&1 || true
  docker volume rm "$CURRENT-docker" >/dev/null 2>&1 || true
  CURRENT=""
}
PIDS=""
cleanup() {
  # shellcheck disable=SC2086 # a list of process ids
  [ -z "$PIDS" ] || { kill $PIDS 2>/dev/null || true; wait $PIDS 2>/dev/null || true; }
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say() { printf '\n=== [%s/%s] %s\n' "$D" "$ARCH" "$*"; }
in_c() { docker exec "$CURRENT" "$@"; }

check_distro() {
  D=$1
  base=$(base_image "$D") || { echo "unknown distro $D" >&2; return 1; }
  image="kubeify-distro-test:$D-$ARCH"
  CURRENT="kubeify-distro-test-$D-$ARCH"
  say "build $image from $base"
  docker build -q --platform "linux/$ARCH" --build-arg BASE="$base" \
    -t "$image" -f "$HERE/distro.Dockerfile" "$HERE" >/dev/null
  docker volume create "$CURRENT-docker" >/dev/null
  docker run -d --name "$CURRENT" --platform "linux/$ARCH" --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
    -v "$CURRENT-docker:/var/lib/docker" "$image" >/dev/null
  i=0
  until in_c sh -c 'systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"'; do
    i=$((i + 1))
    [ "$i" -lt 120 ] || { echo "systemd did not start"; in_c systemctl --failed || true; return 1; }
    sleep 1
  done
  docker cp "$BIN" "$CURRENT:/usr/local/bin/kubeify"

  say "kubeify preflight"
  rc=0
  in_c env LANG=C.UTF-8 kubeify preflight >"$WORK/$D.preflight" 2>&1 || rc=$?
  cat "$WORK/$D.preflight"
  [ "$rc" = 2 ] || { echo "expected exit 2 (prerequisites missing), got $rc"; return 1; }
  grep -q "Docker Engine.*not installed" "$WORK/$D.preflight" || { echo "Docker should be missing"; return 1; }

  say "kubeify preflight --json"
  in_c kubeify preflight --json >"$WORK/$D.json" || true
  python3 - "$WORK/$D.json" "$(expect_repo "$D")" "$D" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
checks = {c["id"]: c for c in r["checks"]}
assert checks["os"]["status"] == "ok", checks["os"]
assert checks["docker"]["status"] == "fix" and checks["docker"]["fix"] == "install-docker", checks["docker"]
assert checks["arch"]["status"] == "ok", checks["arch"]
plan = {p["fix"]: p for p in r["install_plan"]}
docker = plan["install-docker"]
assert any(sys.argv[2] in s for s in docker["sources"]), docker["sources"]
keys = [a for a in docker["actions"] if a["action"] == "key"]
fp = "9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88" if sys.argv[3].split("-")[0] in ("ubuntu", "debian") else "060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35"
assert keys and keys[0]["fingerprint"] == fp, keys
print("json OK:", r["distro"], "fixes:", sorted(plan))
EOF

  say "kubeify install --dry-run --yes (changes nothing)"
  rc=0
  in_c kubeify install --dry-run --yes >"$WORK/$D.dry" 2>&1 || rc=$?
  cat "$WORK/$D.dry"
  [ "$rc" = 0 ] || { echo "dry run failed ($rc)"; return 1; }
  grep -q "Docker Engine is not running yet" "$WORK/$D.dry" || { echo "dry run did not stop before Docker"; return 1; }
  in_c sh -c '! test -e /etc/apt/sources.list.d/docker.sources && ! test -e /etc/yum.repos.d/docker-ce.repo && ! test -e /etc/kubeify && ! command -v dockerd' \
    || { echo "the dry run changed the system"; return 1; }

  if [ "$INSTALL_DOCKER" = 1 ]; then
    say "kubeify preflight --fix --yes (installs Docker CE from download.docker.com)"
    rc=0
    in_c env LANG=C.UTF-8 kubeify preflight --fix --yes >"$WORK/$D.fix" 2>&1 || rc=$?
    cat "$WORK/$D.fix"
    echo "preflight --fix exit code: $rc"
    in_c systemctl is-active docker || { in_c journalctl -u docker --no-pager -n 40 || true; return 1; }
    in_c docker version --format 'client {{.Client.Version}} / server {{.Server.Version}}'
    in_c wg --version
    in_c kubeify preflight --json >"$WORK/$D.after.json" || true
    python3 - "$WORK/$D.after.json" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
c = {c["id"]: c for c in r["checks"]}
assert c["docker"]["status"] == "ok", c["docker"]
assert c["containerd"]["status"] == "ok", c["containerd"]
assert c["mesh"]["status"] in ("ok", "warn"), c["mesh"]
assert not [p for p in r["install_plan"] if p["fix"] in ("install-docker", "start-docker")], r["install_plan"]
print("after --fix:", c["docker"]["found"], "| containerd", c["containerd"]["found"], "|", c["mesh"]["found"])
EOF
    say "second --fix is a no-op"
    in_c kubeify preflight --fix --yes >"$WORK/$D.fix2" 2>&1 || true
    if grep -q "Install Docker Engine" "$WORK/$D.fix2"; then echo "Docker offered again"; return 1; fi
  fi
  say "PASS"
}

one() {
  if check_distro "$1"; then
    : >"$WORK/$1.ok"
  else
    D=$1
    say "FAIL"
  fi
}

# One worker per job slot, each taking every JOBS-th distribution. A
# distribution counts as passed only when its worker wrote "<distro>.ok".
worker() {
  slot=$1
  shift
  trap remove EXIT
  trap 'exit 130' INT TERM
  n=0
  for d in "$@"; do
    n=$((n + 1))
    [ $((n % JOBS)) = $((slot % JOBS)) ] || continue
    if [ "$JOBS" = 1 ]; then
      one "$d"
    else
      one "$d" >"$WORK/$d.log" 2>&1
      cat "$WORK/$d.log"
    fi
    remove
  done
}
i=1
while [ "$i" -le "$JOBS" ]; do
  worker "$i" "$@" &
  PIDS="$PIDS $!"
  i=$((i + 1))
done
for pid in $PIDS; do wait "$pid" || true; done
PIDS=""
for d in "$@"; do [ -e "$WORK/$d.ok" ] || FAILED="$FAILED $d"; done
if [ -n "$FAILED" ]; then
  printf '\nFAILED (%s):%s\n' "$ARCH" "$FAILED" >&2
  exit 1
fi
printf '\nAll distributions passed (%s): %s\n' "$ARCH" "$*"
