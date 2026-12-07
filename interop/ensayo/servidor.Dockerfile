# Simulacro de servidor para el ensayo: Ubuntu 26.04 con systemd como PID 1. Solo pruebas locales.
FROM ubuntu:26.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus ca-certificates openssl iproute2 python3 curl rclone procps \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl mask systemd-logind.service getty.target console-getty.service systemd-firstboot.service \
       systemd-udevd.service systemd-networkd-wait-online.service 2>/dev/null || true
COPY arranque.sh /usr/local/sbin/arranque
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/local/sbin/arranque"]
