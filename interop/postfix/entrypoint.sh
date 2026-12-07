#!/bin/sh
# Postfix de referencia: reenvía todo a RELAYHOST (por omisión, Mailpit).
set -e
postconf -e "myhostname=postfix.interop.test" "mydestination=" "inet_interfaces=all" \
  "inet_protocols=ipv4" "mynetworks=0.0.0.0/0" "relayhost=${RELAYHOST:-[mailpit]:1025}" \
  "maillog_file=/dev/stdout" "smtp_tls_security_level=none" "message_size_limit=52428800" \
  "smtputf8_enable=yes" "smtp_host_lookup=native" "lmtp_host_lookup=native" "default_destination_concurrency_limit=${CONCURRENCY:-20}"
postconf -F "*/*/chroot = n"
# Rutas por dominio (p. ej. "correo.test smtp:[10.231.72.25]:2525" para entregar a quantum-mail).
if [ -n "${TRANSPORT:-}" ]; then
  printf '%s\n' "$TRANSPORT" > /etc/postfix/transport
  postmap /etc/postfix/transport
  postconf -e "transport_maps=hash:/etc/postfix/transport"
fi
newaliases || true
exec postfix start-fg
