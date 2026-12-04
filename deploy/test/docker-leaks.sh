#!/bin/sh
# Lists Docker objects that Kubeify's test suites left behind on this
# machine (cheap check; run after `cargo test`).
#
#   deploy/test/docker-leaks.sh [--min-age <minutes>] [--clean]
#
# Test objects are recognised by name (kubeify-env-*, kubeify-r*-*, the
# per-test prefixes kp5c-/kp5x-/kp6*-/kubeify-p6*-/kubeify-p8*-, the browser
# core flows' kubeify-cf-*) or by the
# kubeify.managed=true label, and must be older than --min-age (default 30)
# minutes, so tests that are running right now are left alone. Networks
# count only while no container is attached (attached ones belong to a
# live container and are reported with it).
#
# Exit status: 0 nothing left, 1 leftovers found (and, with --clean,
# removed: containers first, then volumes and networks).
#
# Never run --clean on a host where a real Kubeify installation lives:
# its objects carry the same label.
set -eu

MIN_AGE=30
CLEAN=0
while [ $# -gt 0 ]; do
  case $1 in
    --min-age) MIN_AGE=$2; shift 2 ;;
    --clean) CLEAN=1; shift ;;
    *) sed -n '2,19p' "$0" >&2; exit 2 ;;
  esac
done
command -v docker >/dev/null 2>&1 || { echo "docker CLI not found" >&2; exit 2; }
if [ -e /etc/kubeify/install.json ]; then
  echo "refusing: this host has a Kubeify installation (/etc/kubeify/install.json)" >&2
  exit 2
fi

NAMES='^(kubeify-env-|kubeify-r[0-9a-f]+-|kubeify-cf-|kp5c-|kp5x-|kp6[a-z0-9]*-|kubeify-p[0-9][a-z0-9]*-)'
now=$(date +%s)
cutoff=$((now - MIN_AGE * 60))

age_ok() { # <rfc3339-ish created timestamp>
  t=$(date -d "$(printf '%s' "$1" | sed 's/\.[0-9]*//; s/ [A-Z]*$//')" +%s 2>/dev/null || echo "$now")
  [ "$t" -le "$cutoff" ]
}

list="${TMPDIR:-/tmp}/kubeify-leaks.$$"
trap 'rm -f "$list"' EXIT
: >"$list"

# Containers (by label or name). One loop per object type, each appending.
# shellcheck disable=SC2129
docker ps -aq | while read -r id; do
  info=$(docker inspect -f '{{.Name}}|{{index .Config.Labels "kubeify.managed"}}|{{.Created}}' "$id" 2>/dev/null) || continue
  name=$(printf '%s' "$info" | cut -d'|' -f1 | sed 's#^/##')
  managed=$(printf '%s' "$info" | cut -d'|' -f2)
  created=$(printf '%s' "$info" | cut -d'|' -f3)
  if [ "$managed" = true ] || printf '%s' "$name" | grep -Eq "$NAMES"; then
    if age_ok "$created"; then echo "container $name"; fi
  fi
done >>"$list"

# Networks without attached containers.
docker network ls --format '{{.Name}}' | while read -r n; do
  info=$(docker network inspect -f '{{len .Containers}}|{{index .Labels "kubeify.managed"}}|{{.Created}}' "$n" 2>/dev/null) || continue
  attached=$(printf '%s' "$info" | cut -d'|' -f1)
  managed=$(printf '%s' "$info" | cut -d'|' -f2)
  created=$(printf '%s' "$info" | cut -d'|' -f3)
  [ "$attached" = 0 ] || continue
  if [ "$managed" = true ] || printf '%s' "$n" | grep -Eq "$NAMES"; then
    if age_ok "$created"; then echo "network $n"; fi
  fi
done >>"$list"

docker volume ls -q --filter label=kubeify.managed=true | while read -r v; do
  created=$(docker volume inspect -f '{{.CreatedAt}}' "$v" 2>/dev/null) || continue
  if age_ok "$created"; then echo "volume $v"; fi
done >>"$list"

found=$(wc -l <"$list" | tr -d ' ')
if [ "$found" = 0 ]; then
  echo "no leftover test objects (older than $MIN_AGE min)"
  exit 0
fi
echo "leftover test objects (older than $MIN_AGE min):"
sed 's/^/  /' "$list"
if [ "$CLEAN" = 1 ]; then
  grep '^container ' "$list" | cut -d' ' -f2 | while read -r c; do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
  grep '^volume ' "$list" | cut -d' ' -f2 | while read -r v; do docker volume rm -f "$v" >/dev/null 2>&1 || true; done
  grep '^network ' "$list" | cut -d' ' -f2 | while read -r n; do docker network rm "$n" >/dev/null 2>&1 || true; done
  echo "removed"
fi
exit 1
