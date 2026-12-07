#!/bin/sh
# Hook de certbot (deploy): copia el certificado a /etc/quantum-mail/tls con permisos para el servicio y lo recarga.
# certbot corre los hooks de renewal-hooks/deploy con CADA certificado renovado: este solo actúa con el del
# `hostname` de quantum-mail (por ejemplo /etc/letsencrypt/live/mail.midominio.example) y deja pasar los demás.
# A mano: QM_CERT_DIR=/etc/letsencrypt/live/<hostname> certbot-hook.sh
set -eu
conf=${QM_CONFIG:-/etc/quantum-mail/quantum-mail.toml}
host=$(sed -n 's/^hostname *= *"\(.*\)"/\1/p' "$conf" | head -1)
[ -n "$host" ] || { echo "certbot-hook: no encontré hostname en $conf" >&2; exit 1; }
if [ -n "${RENEWED_LINEAGE:-}" ]; then
    [ "$(basename "$RENEWED_LINEAGE")" = "$host" ] || exit 0
    src=$RENEWED_LINEAGE
else
    src=${QM_CERT_DIR:?falta RENEWED_LINEAGE o QM_CERT_DIR}
fi
dst=/etc/quantum-mail/tls
install -d -m 0750 -o root -g quantum-mail "$dst"
install -m 0640 -o root -g quantum-mail "$src/fullchain.pem" "$dst/fullchain.pem.new"
install -m 0640 -o root -g quantum-mail "$src/privkey.pem" "$dst/privkey.pem.new"
mv -f "$dst/privkey.pem.new" "$dst/privkey.pem"
mv -f "$dst/fullchain.pem.new" "$dst/fullchain.pem"
systemctl reload quantum-mail.service 2>/dev/null || true
