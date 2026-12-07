#!/bin/sh
# Respaldo diario: archivo cifrado local (se guardan 2) y, si existe /etc/quantum-mail/rclone.conf, copia a R2.
set -eu
dir=/var/backups/quantum-mail
f="$dir/qm-$(date -u +%Y%m%d-%H%M%S).qmb"
/usr/local/bin/quantum-mail backup --data /var/lib/quantum-mail --key /etc/quantum-mail/respaldo.key --out "$f"
ls -1t "$dir"/qm-*.qmb | tail -n +3 | xargs -r rm -f
if [ -s /etc/quantum-mail/rclone.conf ] && [ -s /etc/quantum-mail/respaldo-destino ]; then
  rclone --config /etc/quantum-mail/rclone.conf copy "$f" "$(cat /etc/quantum-mail/respaldo-destino)"
fi
echo "respaldo $f"
