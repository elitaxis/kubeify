# A "fresh server" for installer tests: the distribution's base image plus
# systemd (which every real server has) and nothing else — no Docker, no
# curl, no CA certificates, empty apt lists. Used by deploy/test/distros.sh.
ARG BASE
FROM ${BASE}

RUN set -eux; \
    if command -v apt-get >/dev/null 2>&1; then \
      apt-get update; \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv dbus iproute2; \
      apt-get clean; rm -rf /var/lib/apt/lists/*; \
    else \
      dnf -y install systemd dbus-broker iproute procps-ng; \
      dnf clean all; \
    fi; \
    # Units that only make sense on real hardware or consoles.
    systemctl mask getty.target console-getty.service systemd-logind.service \
      systemd-udevd.service systemd-udev-trigger.service systemd-firstboot.service \
      systemd-remount-fs.service sys-kernel-config.mount 2>/dev/null || true

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
