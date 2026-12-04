#!/bin/sh
# Entrypoint of a simulated server (node.Dockerfile).
#
# 1. starts dockerd (its data under /var/lib/docker, which the chaos test
#    may put on a small loop-mounted filesystem);
# 2. enrolls the agent once with KUBEIFY_JOIN_TOKEN against
#    KUBEIFY_JOIN_SERVER (the real join flow: key generated here, CSR sent,
#    certificate and mesh assignment received);
# 3. supervises `kubeify-agent run`: if the agent dies (the chaos test
#    SIGKILLs it) it is restarted after 2 s — unless /run/kubeify-hold
#    exists, in which case the restart waits until the file is removed.
#
# The container's own death (docker kill/stop) takes dockerd and every
# workload down with it, like a host losing power.
#
# Small-disk mode (chaos test): when a filesystem is mounted at /disk (a
# loop-mounted image on the test host), the node's root moves there: the
# container's files are copied to /disk/root once, dockerd keeps its data in
# /disk/root/var/lib/docker and the agent runs chrooted in /disk/root, so
# statvfs("/") — what the agent reports as the server's disk — and Docker's
# data and the agent's state/backup spool all share the small filesystem.
set -eu

log() { printf '%s node-entrypoint: %s\n' "$(date -u +%FT%TZ)" "$*"; }

DOCKERD_ARGS=${DOCKERD_ARGS:-}
R=
if mountpoint -q /disk 2>/dev/null; then
  R=/disk/root
  if [ ! -e "$R/.seeded" ]; then
    mkdir -p "$R"
    for d in bin etc home lib root sbin usr var; do
      cp -a "/$d" "$R/" 2>/dev/null || true
    done
    mkdir -p "$R/proc" "$R/sys" "$R/dev" "$R/run" "$R/tmp" "$R/var/lib/docker"
    touch "$R/.seeded"
  fi
  for m in proc sys dev run; do
    mountpoint -q "$R/$m" || mount --rbind "/$m" "$R/$m"
  done
  DOCKERD_ARGS="$DOCKERD_ARGS --data-root $R/var/lib/docker"
  log "small-disk mode: root in $R ($(df -h /disk | awk 'NR == 2 {print $2}'))"
fi
inroot() { if [ -n "$R" ]; then chroot "$R" "$@"; else "$@"; fi; }
# shellcheck disable=SC2086 # word splitting intended
dockerd-entrypoint.sh dockerd $DOCKERD_ARGS >/var/log/dockerd.log 2>&1 &
i=0
until docker info >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 120 ] || { log "dockerd did not start"; tail -n 50 /var/log/dockerd.log; exit 1; }
  sleep 1
done
log "dockerd ready"

# Images pre-seeded by the test (docker save | docker load into /seed).
for f in /seed/*.tar; do
  [ -e "$f" ] || continue
  docker load -i "$f" >/dev/null && log "loaded $(basename "$f")"
done

if [ ! -s "$R/etc/kubeify-agent/agent.toml" ]; then
  [ -n "${KUBEIFY_JOIN_TOKEN:-}" ] || { log "no join token"; exit 1; }
  log "enrolling against ${KUBEIFY_JOIN_SERVER:-<token address>}"
  inroot kubeify-agent enroll ${KUBEIFY_JOIN_SERVER:+--server "$KUBEIFY_JOIN_SERVER"}
fi
unset KUBEIFY_JOIN_TOKEN

while :; do
  while [ -e /run/kubeify-hold ]; do sleep 1; done
  log "starting kubeify-agent"
  set +e
  inroot kubeify-agent run >>/var/log/kubeify-agent.log 2>&1
  code=$?
  set -e
  log "kubeify-agent exited with $code"
  [ "$code" = 78 ] && { log "decommissioned; idling"; while :; do sleep 3600; done; }
  sleep 2
done
