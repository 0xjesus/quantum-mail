#!/usr/bin/env bash
# Corte de un Stalwart en Docker (compose) a quantum-mail en el mismo servidor, y su vuelta atrás.
# Uso (root): corte-stalwart.sh <paso>
#   preparar   instala quantum-mail detenido, importa la configuración y fija las contraseñas (repetible)
#   espejo     una pasada del espejo con quantum-mail detenido y verificación completa
#   cortar     Stalwart deja de escuchar en internet (solo 127.0.0.1:1994), última pasada, verificación,
#              quantum-mail toma 25/465/993 y Stalwart se detiene (volúmenes intactos)
#   web        el sitio nginx del hostname pasa de la administración de Stalwart a la API y el MCP de quantum-mail
#   volver     vuelta atrás: quantum-mail se detiene, Stalwart vuelve a 25/465/993 y recibe lo que llegó aquí
# CORTE es la carpeta de trabajo (0700): inventario.json, claves.tsv, el binario quantum-mail, deploy/ y corte.env.
# corte.env define (ver deploy/corte.env.ejemplo):
#   QM_HOSTNAME          nombre del servidor de correo (por ejemplo mail.example.com)
#   QM_AVISOS            cuenta que recibe los avisos
#   STALWART_CONTAINER   nombre del contenedor de Stalwart
#   STALWART_COMPOSE_DIR carpeta con su compose.yaml
#   STALWART_VOLUMES     volúmenes de Docker de Stalwart (separados por espacio)
#   STALWART_WEB_PORT    puerto local de su administración web detrás de nginx (por ejemplo 8088)
#   STALWART_CERT_HOOK   (opcional) hook de certbot que reinicia Stalwart al renovar
set -euo pipefail
CORTE=${CORTE:-$(cd "$(dirname "$0")/.." && pwd)}
# shellcheck source=/dev/null
. "$CORTE/corte.env"
: "${QM_HOSTNAME:?} ${QM_AVISOS:?} ${STALWART_CONTAINER:?} ${STALWART_COMPOSE_DIR:?} ${STALWART_VOLUMES:?} ${STALWART_WEB_PORT:?}"
COMPOSE_DIR=$STALWART_COMPOSE_DIR
CERT_HOOK=${STALWART_CERT_HOOK:-}
TOML=/etc/quantum-mail/quantum-mail.toml
QM=/usr/local/bin/quantum-mail
qm() { runuser -u quantum-mail -- "$QM" "$@"; }
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$CORTE/corte.log"; }

mirror_section() { # $1 = puerto IMAP de Stalwart en loopback
  cat <<EOF

[mirror]
host = "127.0.0.1"
port = $1
server_name = "$QM_HOSTNAME"
# Stalwart acepta AUTHENTICATE PLAIN con identidad de autorización pero abre el buzón del admin, no el de la
# cuenta: el espejo entra con la contraseña de cada cuenta.
passwords_file = "/etc/quantum-mail/espejo-claves.tsv"
interval_secs = 0
EOF
}

case ${1:-} in
preparar)
  [[ -x $CORTE/quantum-mail ]] || { echo "falta $CORTE/quantum-mail"; exit 1; }
  "$CORTE/deploy/instalar.sh" "$CORTE/quantum-mail" "$QM_HOSTNAME" "$QM_AVISOS"
  QM_CERT_DIR=/etc/letsencrypt/live/$QM_HOSTNAME /usr/local/lib/quantum-mail/certbot-hook.sh
  install -m 0755 /usr/local/lib/quantum-mail/certbot-hook.sh /etc/letsencrypt/renewal-hooks/deploy/quantum-mail
  (umask 077; cp "$CORTE/claves.tsv" /etc/quantum-mail/espejo-claves.tsv)
  chown quantum-mail:quantum-mail /etc/quantum-mail/espejo-claves.tsv; chmod 0600 /etc/quantum-mail/espejo-claves.tsv
  if ! grep -q '^\[mirror\]' "$TOML"; then mirror_section 993 >>"$TOML"; fi
  systemctl is-active -q quantum-mail && { echo "quantum-mail está corriendo; deténlo antes"; exit 1; }
  inv=/etc/quantum-mail/.inventario.json
  install -m 0600 -o quantum-mail -g quantum-mail "$CORTE/inventario.json" "$inv"
  trap 'rm -f "$inv"' EXIT
  qm migrate --config "$TOML" import-config "$inv"
  rm -f "$inv"
  while IFS=$'\t' read -r a p; do
    printf '%s' "$p" | qm admin --data /var/lib/quantum-mail account passwd "$a" --password-stdin >/dev/null
  done <"$CORTE/claves.tsv"
  log "preparado: instalación, configuración y contraseñas"
  ;;
espejo)
  systemctl is-active -q quantum-mail && { echo "quantum-mail está corriendo; deténlo antes"; exit 1; }
  t0=$(date +%s.%N)
  qm migrate --config "$TOML" mirror | tee -a "$CORTE/corte.log"
  qm migrate --config "$TOML" verify | tee "$CORTE/verificacion-$(date -u +%H%M%S).txt" | tail -1 | tee -a "$CORTE/corte.log"
  log "espejo y verificación en $(python3 -c "import time;print(f'{time.time()-$t0:.1f}')") s"
  ;;
cortar)
  t0=$(date +%s.%N)
  systemctl stop quantum-mail
  cp -n "$COMPOSE_DIR/compose.yaml" "$COMPOSE_DIR/compose.yaml.antes-quantum-mail"
  # Stalwart sigue vivo para la última pasada, pero solo en loopback: deja de recibir de internet.
  python3 - "$COMPOSE_DIR/compose.yaml" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read()
s = s.replace('      - "25:25"\n', '').replace('      - "465:465"\n', '').replace('      - "993:993"\n', '      - "127.0.0.1:1994:993"\n')
open(p, "w").write(s)
PY
  (cd "$COMPOSE_DIR" && docker compose up -d >/dev/null 2>&1)
  for _ in $(seq 60); do timeout 2 bash -c '</dev/tcp/127.0.0.1/1994' 2>/dev/null && break; sleep 1; done
  log "Stalwart fuera de internet (solo 127.0.0.1:1994)"
  sed -i 's/^port = 993$/port = 1994/' "$TOML"
  qm migrate --config "$TOML" mirror | tee -a "$CORTE/corte.log"
  v=$(qm migrate --config "$TOML" verify | tee "$CORTE/verificacion-corte.txt" | tail -1)
  log "verificación final: $v"
  if [[ $v != PARIDAD\ TOTAL* ]]; then
    log "SIN PARIDAD: se detiene el corte (Stalwart sigue en loopback; para volver: corte-stalwart.sh volver)"
    exit 1
  fi
  # Configuración de vuelta (espejo hacia Stalwart en 993 cuando vuelva) y configuración de producción.
  install -m 0640 -g quantum-mail "$TOML" /etc/quantum-mail/vuelta.toml
  sed -i 's/^port = 1994$/port = 993/' /etc/quantum-mail/vuelta.toml
  python3 - "$TOML" <<'PY'
import re, sys
p = sys.argv[1]; s = open(p).read()
s = s.replace('listen = ["127.0.0.1:2525"]', 'listen = ["0.0.0.0:25"]')
s = s.replace('listen = ["127.0.0.1:4650"]', 'listen = ["0.0.0.0:465"]')
s = s.replace('listen = ["127.0.0.1:1993"]', 'listen = ["0.0.0.0:993"]')
s = re.sub(r"\n\[mirror\][^\[]*", "\n", s)
open(p, "w").write(s)
PY
  docker stop "$STALWART_CONTAINER" >/dev/null
  docker update --restart=no "$STALWART_CONTAINER" >/dev/null
  systemctl start quantum-mail
  for _ in $(seq 50); do ss -ltn | grep -q ':993 ' && break; sleep 0.2; done
  log "quantum-mail en 25/465/993; servicio sin recibir $(python3 -c "import time;print(f'{time.time()-$t0:.1f}')") s"
  # El hook de certbot de Stalwart lo reiniciaría al renovar: se aparta (reversible).
  if [[ -n $CERT_HOOK && -f $CERT_HOOK ]]; then mv "$CERT_HOOK" "$COMPOSE_DIR/certbot-hook-stalwart.apartado"; fi
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  # shellcheck disable=SC2086
  (cd /var/lib/docker/volumes && tar -czf "$CORTE/stalwart-detenido-$ts.tar.gz" $STALWART_VOLUMES)
  chmod 600 "$CORTE/stalwart-detenido-$ts.tar.gz"
  log "respaldo de Stalwart detenido: stalwart-detenido-$ts.tar.gz"
  ;;
web)
  f=/etc/nginx/sites-available/$QM_HOSTNAME
  cp -n "$f" "$COMPOSE_DIR/nginx-sitio.antes-quantum-mail"
  sed -i "s#proxy_pass http://127.0.0.1:$STALWART_WEB_PORT;#proxy_pass http://127.0.0.1:7380;#" "$f"
  nginx -t && systemctl reload nginx
  log "$QM_HOSTNAME -> quantum-mail (127.0.0.1:7380)"
  ;;
volver)
  t0=$(date +%s.%N)
  systemctl stop quantum-mail
  cp "$COMPOSE_DIR/compose.yaml.antes-quantum-mail" "$COMPOSE_DIR/compose.yaml"
  if [[ -n $CERT_HOOK && -f $COMPOSE_DIR/certbot-hook-stalwart.apartado ]]; then
    mv "$COMPOSE_DIR/certbot-hook-stalwart.apartado" "$CERT_HOOK"
  fi
  docker update --restart=unless-stopped "$STALWART_CONTAINER" >/dev/null
  (cd "$COMPOSE_DIR" && docker compose up -d >/dev/null 2>&1)
  for _ in $(seq 60); do timeout 2 bash -c '</dev/tcp/127.0.0.1/993' 2>/dev/null && break; sleep 1; done
  if [[ -f $COMPOSE_DIR/nginx-sitio.antes-quantum-mail ]]; then
    cp "$COMPOSE_DIR/nginx-sitio.antes-quantum-mail" "/etc/nginx/sites-available/$QM_HOSTNAME" && nginx -t && systemctl reload nginx
  fi
  qm migrate --config /etc/quantum-mail/vuelta.toml export | tee -a "$CORTE/corte.log"
  log "vuelta atrás en $(python3 -c "import time;print(f'{time.time()-$t0:.1f}')") s"
  ;;
*)
  sed -n '2,20p' "$0"; exit 2 ;;
esac
