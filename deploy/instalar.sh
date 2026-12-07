#!/bin/sh
# Instala o actualiza quantum-mail en un servidor con systemd. Repetible; nunca pisa configuración, llaves ni datos.
# Uso (root): instalar.sh <binario> <hostname> <correo-de-avisos> [--arrancar]
# No abre puertos en el firewall, no toca otros servicios y no reinicia nada que no sea quantum-mail.
set -eu
bin=${1:?binario}; host=${2:?hostname}; notify=${3:?correo de avisos}; start=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "hace falta root" >&2; exit 1; }
"$bin" --version >/dev/null

getent group quantum-mail >/dev/null || groupadd --system quantum-mail
getent passwd quantum-mail >/dev/null || useradd --system --gid quantum-mail --home-dir /var/lib/quantum-mail \
  --no-create-home --shell /usr/sbin/nologin quantum-mail
install -d -m 0750 -o root -g quantum-mail /etc/quantum-mail /usr/local/lib/quantum-mail
install -d -m 0700 -o quantum-mail -g quantum-mail /var/lib/quantum-mail /var/backups/quantum-mail

# Binario: reemplazo atómico.
install -m 0755 "$bin" /usr/local/bin/quantum-mail.nuevo
mv -f /usr/local/bin/quantum-mail.nuevo /usr/local/bin/quantum-mail
install -m 0755 "$here/respaldo.sh" "$here/certbot-hook.sh" /usr/local/lib/quantum-mail/

as_qm() { runuser -u quantum-mail -- "$@"; }
for k in maestra respaldo; do
  if [ ! -s /etc/quantum-mail/$k.key ]; then
    as_qm /usr/local/bin/quantum-mail admin --data /var/lib/quantum-mail key init /var/lib/quantum-mail/.$k.key
    install -m 0600 -o quantum-mail -g quantum-mail /var/lib/quantum-mail/.$k.key /etc/quantum-mail/$k.key
    rm -f /var/lib/quantum-mail/.$k.key
    echo "llave nueva: /etc/quantum-mail/$k.key (guarda una copia fuera de este servidor)"
  fi
done
if [ ! -s /etc/quantum-mail/quantum-mail.toml ]; then
  sed -e "s|@HOSTNAME@|$host|g" -e "s|@NOTIFY@|$notify|g" "$here/quantum-mail.toml.ejemplo" \
    > /etc/quantum-mail/quantum-mail.toml
  chown root:quantum-mail /etc/quantum-mail/quantum-mail.toml
  chmod 0640 /etc/quantum-mail/quantum-mail.toml
fi
for u in quantum-mail.service quantum-mail-respaldo.service quantum-mail-respaldo.timer \
         quantum-mail-doctor.service quantum-mail-doctor.timer; do
  install -m 0644 "$here/$u" /etc/systemd/system/$u
done
systemctl daemon-reload
systemctl enable quantum-mail.service quantum-mail-respaldo.timer quantum-mail-doctor.timer >/dev/null 2>&1
systemctl start quantum-mail-respaldo.timer quantum-mail-doctor.timer >/dev/null 2>&1 || true
if [ "$start" = "--arrancar" ]; then
  systemctl restart quantum-mail.service
  systemctl start quantum-mail-respaldo.timer quantum-mail-doctor.timer
fi
echo "instalado: $(/usr/local/bin/quantum-mail --version)"
