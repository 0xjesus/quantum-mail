#!/usr/bin/env bash
# Interoperabilidad IMAP (fase 4): quantum-mail en la red de pruebas frente a imaptest, imapsync, mbsync e imaplib.
# Uso: scripts/interop-imap.sh [todo|preparar|imaptest|imapsync|mbsync|mcp|idle|testssl] — requiere `scripts/interop-smtp.sh preparar`.
# Todo es sintético; nada sale de la laptop.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
out=interop/out
rel=target/x86_64-unknown-linux-musl/release
export QM_UID=${QM_UID:-$(id -u)} QM_GID=${QM_GID:-$(id -g)}
IMAPTEST_SECS=${QM_IMAPTEST_SECS:-600}
PASS=clave-imap-de-prueba

dc() { docker compose -f interop/compose.yaml --profile qm "$@"; }
admin() {
  docker run --rm -i -u "$QM_UID:$QM_GID" -v "$root/$out/qm-data:/data" -v "$root/$rel:/qm:ro" \
    alpine:3.22 /qm/quantum-mail admin --data /data "$@"
}
qm_stop() { dc stop -t 20 quantum-mail >/dev/null; }
qm_start() { dc up -d --wait quantum-mail >/dev/null 2>&1; }

preparar() {
  qm_stop
  local a
  for a in prueba1 prueba2 prueba3 prueba4 prueba5 espejo mcp; do
    admin account add "$a@correo.test" >/dev/null 2>&1 || true
    admin account passwd "$a@correo.test" --password-stdin <<<"$PASS" >/dev/null
  done
  [[ -s $out/imaptest.mbox ]] || python3 bench/gen-mbox.py "$out/imaptest.mbox" 300 >/dev/null
  qm_start
  echo "ok    cuentas IMAP de prueba listas (IMAP en claro 10.231.72.25:1430, con TLS :9930)"
}

imaptest() {
  # Modo estrés: 10 clientes, 5 cuentas, todas las operaciones al azar; imaptest compara el estado entre sesiones.
  local log=$out/imaptest.log
  docker run --rm --network qm-interop_default -v "$root/$out:/out" dovecot/imaptest \
    host=10.231.72.25 port=1430 'user=prueba%d@correo.test' users=1-5 pass="$PASS" mbox=/out/imaptest.mbox \
    clients=10 secs="$IMAPTEST_SECS" >"$log" 2>&1 || true
  local errors
  errors=$(grep -c '^Error' "$log" || true)
  local cmds
  cmds=$(awk '/^Totals:/{getline; getline; getline; getline; s=0; for(i=1;i<=NF;i++) s+=$i; print s}' "$log")
  if [[ $errors != 0 ]]; then
    grep '^Error' "$log" | sed -E 's/\[[0-9]+\]//; s/ [0-9]+\.[0-9]+ / /' | sort | uniq -c | sort -rn | head -20 || true
    echo "MAL   imaptest: $errors errores en ${IMAPTEST_SECS} s"; exit 1
  fi
  echo "ok    imaptest ${IMAPTEST_SECS} s, 10 clientes: 0 errores (${cmds:-?} comandos)"
}

FOLDERS=(INBOX Archivo Archivo/2025 Proyectos "Con espacio")
QM=(10.231.72.25 1430)
tools() { dc exec -T tools "$@"; }
imapsync_run() {
  # $1..$4 origen (host puerto usuario clave), $5..$8 destino.
  docker run --rm --network qm-interop_default gilleslamiral/imapsync imapsync \
    --host1 "$1" --port1 "$2" --user1 "$3" --password1 "$4" --nossl1 --notls1 \
    --host2 "$5" --port2 "$6" --user2 "$7" --password2 "$8" --nossl2 --notls2 \
    --nolog --noreleasecheck --nofoldersizes
}

imapsync_step() {
  # Dovecot (origen) → quantum-mail (espejo) → Dovecot (destino), 5000 mensajes en 5 carpetas.
  local n=${QM_SYNC_MSGS:-5000} log=$out/imapsync.log
  dc up -d --wait dovecot tools >/dev/null 2>&1
  tools sh -c 'rm -rf /var/mail/origen@example.test /var/mail/destino@example.test' 2>/dev/null || true
  dc exec -T dovecot sh -c 'rm -rf /var/mail/origen@example.test /var/mail/destino@example.test'
  qm_stop; admin account rm espejo@correo.test >/dev/null 2>&1 || true
  admin account add espejo@correo.test >/dev/null; admin account passwd espejo@correo.test --password-stdin <<<"$PASS" >/dev/null
  qm_start
  tools python3 /interop/imap/fill.py dovecot 143 origen@example.test origen-sintetico "$n"
  local t0 t1
  t0=$(date +%s)
  imapsync_run dovecot 143 origen@example.test origen-sintetico "${QM[@]}" espejo@correo.test "$PASS" >"$log" 2>&1 \
    || { tail -30 "$log"; echo "MAL   imapsync Dovecot → quantum-mail"; exit 1; }
  t1=$(date +%s)
  grep -E '^(Messages transferred|Detected [0-9]+ errors)' "$log" | sed 's/^/      /'
  imapsync_run "${QM[@]}" espejo@correo.test "$PASS" dovecot 143 destino@example.test destino-sintetico >>"$log" 2>&1 \
    || { tail -30 "$log"; echo "MAL   imapsync quantum-mail → Dovecot"; exit 1; }
  # Segunda pasada: no debe copiar nada.
  local again
  again=$(imapsync_run dovecot 143 origen@example.test origen-sintetico "${QM[@]}" espejo@correo.test "$PASS" 2>&1 \
    | awk -F: '/^Messages transferred/{gsub(/ /,"",$2); print $2}')
  [[ $again == 0 ]] || { echo "MAL   la segunda pasada de imapsync copió $again mensajes"; exit 1; }
  tools python3 /interop/imap/compare.py dovecot 143 origen@example.test origen-sintetico \
    "${QM[@]}" espejo@correo.test "$PASS" "${FOLDERS[@]}" | sed 's/^ok    /ok    origen = quantum-mail: /'
  tools python3 /interop/imap/compare.py dovecot 143 origen@example.test origen-sintetico \
    dovecot 143 destino@example.test destino-sintetico "${FOLDERS[@]}" | sed 's/^ok    /ok    origen = destino (ida y vuelta): /'
  echo "ok    imapsync: $n mensajes Dovecot → quantum-mail en $((t1 - t0)) s; segunda pasada copió 0"
}

mbsync_step() {
  # Dos pasadas contra un Maildir local: la segunda no debe cambiar nada. Luego un cambio de cada lado.
  tools sh -c "rm -rf /tmp/mb && mkdir -p /tmp/mb && cat > /tmp/mbsyncrc" <<CONF
IMAPAccount qm
Host ${QM[0]}
Port ${QM[1]}
User espejo@correo.test
Pass $PASS
SSLType None
AuthMechs LOGIN
PipelineDepth 20

IMAPStore remoto
Account qm

MaildirStore local
Path /tmp/mb/
Inbox /tmp/mb/INBOX
SubFolders Verbatim

Channel espejo
Far :remoto:
Near :local:
Patterns *
Create Both
SyncState *
Sync All
Expunge Both
CONF
  # mbsync solo imprime sus contadores con terminal: `script` le da una. Queda la última línea de progreso,
  # «C: canales  B: carpetas  F: +nuevos *banderas #recortes  N: ...» (F = servidor, N = Maildir local).
  sync() { tools sh -c "script -qec 'mbsync -c /tmp/mbsyncrc -a' /dev/null" | tr '\r' '\n' | grep -a '^C: ' | tail -1; }
  local p1 p2 p3 p4 zero='F: \+0/0 \*0/0 #0/0 +N: \+0/0 \*0/0 #0/0'
  p1=$(sync)
  p2=$(sync)
  echo "      pasada 1: $p1"
  echo "      pasada 2: $p2"
  [[ $p2 =~ $zero ]] || { echo "MAL   mbsync: la segunda pasada cambió algo"; exit 1; }
  # Un cambio local (marcar como respondido un mensaje sin esa bandera) viaja al servidor y nada más.
  tools sh -c 'f=$(ls /tmp/mb/Proyectos/cur | grep -v ":2,[A-Z]*R" | head -1); fl=$(printf "%sR" "${f##*:2,}" | grep -o . | sort | tr -d "\n"); mv "/tmp/mb/Proyectos/cur/$f" "/tmp/mb/Proyectos/cur/${f%:2,*}:2,$fl"'
  p3=$(sync)
  p4=$(sync)
  echo "      cambio local: $p3"
  echo "      pasada 4: $p4"
  [[ $p3 =~ F:\ \+0/0\ \*1/1\ #0/0\ +N:\ \+0/0\ \*0/0 ]] || { echo "MAL   mbsync: el cambio local no subió como un solo cambio"; exit 1; }
  [[ $p4 =~ $zero ]] || { echo "MAL   mbsync: cambios espurios después del cambio local"; exit 1; }
  echo "ok    mbsync: dos pasadas sin cambios espurios; un cambio local sube como 1 y nada más"
}

mcp_step() {
  # La suite de un MCP de correo externo (QM_MAILMCP=<carpeta con mail_mcp.py>, sin modificar) por IMAP 9930 y envío 4650 con TLS.
  local mcp=${QM_MAILMCP:-/nonexistent}
  if [[ ! -f $mcp/mail_mcp.py ]]; then
    # En CI no está el MCP externo: se corre solo si se indica QM_MAILMCP.
    [[ ${QM_MCP_OPTIONAL:-} == 1 ]] && { echo "--    MCP omitido: falta $mcp/mail_mcp.py"; return 0; }
    echo "MAL   falta $mcp/mail_mcp.py (QM_MAILMCP)"; exit 1
  fi
  docker run --rm --network qm-interop_default -u "$QM_UID:$QM_GID" -v "$mcp:/mcp:ro" -v "$root/interop/imap:/suite:ro" \
    -v "$root/$out/tls/ca.pem:/ca.pem:ro" -e HOME=/tmp -e QM_MAILMCP_CONFIG_DIR -e QM_MAILMCP_NAME qm-interop-tools \
    python3 -I /suite/mcp_suite.py /mcp 10.231.72.25 mcp@correo.test "$PASS" /ca.pem
}

idle_step() {
  docker run --rm --network qm-interop_default -v "$root/interop/imap:/suite:ro" -v "$root/$out/tls/ca.pem:/ca.pem:ro" \
    qm-interop-tools python3 -I /suite/idle_e2e.py 10.231.72.25 mcp@correo.test "$PASS" /ca.pem 20
}

testssl_step() {
  # IMAP con TLS desde el primer byte (993 en producción, 9930 aquí): misma configuración TLS que SMTP.
  rm -f "$out/testssl-imap.json"
  docker run --rm -u "$QM_UID:$QM_GID" --network qm-interop_default -v "$root/$out:/out" ghcr.io/testssl/testssl.sh:3.2 \
    --quiet --color 0 --warnings off --add-ca /out/tls/ca.pem --jsonfile /out/testssl-imap.json \
    10.231.72.25:9930 >"$out/testssl-imap.txt" 2>&1 || true
  python3 scripts/interop-check.py testssl "$out" imap
}

case "${1:-todo}" in
  preparar) preparar ;;
  imaptest) imaptest ;;
  imapsync) imapsync_step ;;
  mbsync) mbsync_step ;;
  mcp) mcp_step ;;
  testssl) testssl_step ;;
  idle) idle_step ;;
  todo) preparar && imaptest && imapsync_step && mbsync_step && mcp_step && idle_step && testssl_step ;;
  *) echo "uso: $0 [todo|preparar|imaptest|imapsync|mbsync|mcp|idle|testssl]"; exit 2 ;;
esac
