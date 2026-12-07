#!/usr/bin/env bash
# Interoperabilidad SMTP (fases 2 y 3): quantum-mail en un contenedor de la red de pruebas, frente a swaks, Postfix,
# smtp-source, testssl.sh, un relevo de salida (Mailpit con STARTTLS y credencial) y OpenDKIM.
# Uso: scripts/interop-smtp.sh [todo|preparar|swaks|postfix|carga|testssl|envio]
# Necesita el binario estático (scripts/build-musl.sh). Todo es sintético; nada sale de la laptop.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
out=interop/out
rel=target/x86_64-unknown-linux-musl/release
export QM_UID=${QM_UID:-$(id -u)} QM_GID=${QM_GID:-$(id -g)}
export QM_POSTFIX_TRANSPORT="correo.test smtp:[10.231.72.25]:2525"
N_POSTFIX=${QM_N_POSTFIX:-10000}
N_CARGA=${QM_N_CARGA:-10000}

dc() { docker compose -f interop/compose.yaml --profile qm "$@"; }
admin() {
  docker run --rm -i -u "$QM_UID:$QM_GID" -v "$root/$out/qm-data:/data" -v "$root/$rel:/qm:ro" \
    -v "$root/$out/qm-key:/qmkey" -v "$root/$out/tls:/tls:ro" \
    alpine:3.22 /qm/quantum-mail admin --data /data --master-key /qmkey/master.key "$@"
}
# Contraseñas sintéticas, solo de este entorno.
ENVIO_PASS=clave-de-prueba-envio
RELEVO_USER=usuario-relevo RELEVO_PASS=clave-relevo-de-prueba
export_box() { # export_box <cuenta> <carpeta> <dir>
  rm -rf "${out:?}/$3"
  docker run --rm -u "$QM_UID:$QM_GID" -v "$root/$out/qm-data:/data" -v "$root/$rel:/qm:ro" -v "$root/$out:/out" \
    alpine:3.22 /qm/quantum-mail admin --data /data mailbox export "$1" "$2" "/out/$3" >/dev/null
}
qm_stop() { dc stop -t 20 quantum-mail >/dev/null; }
qm_start() { dc up -d --wait quantum-mail >/dev/null; }

preparar() {
  [[ -x $rel/quantum-mail && -x $rel/qm-test-dns ]] || scripts/build-musl.sh 4
  dc stop -t 20 quantum-mail >/dev/null 2>&1 || true
  dc build >/dev/null # la imagen de herramientas hace falta para los certificados de prueba
  rm -rf "${out:?}/qm-data" "${out:?}/qm-key" && mkdir -p "$out/qm-data" "$out/qm-key" "$out/tls"
  if [[ ! -s $out/tls/server.pem ]]; then
    docker run --rm -u "$QM_UID:$QM_GID" -v "$root/$out/tls:/tls" -w /tls qm-interop-tools bash -c '
      set -e
      openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 60 -subj "/CN=quantum-mail CA de prueba" 2>/dev/null
      openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=mx.correo.test" 2>/dev/null
      printf "subjectAltName=DNS:mx.correo.test,IP:10.231.72.25\nbasicConstraints=CA:FALSE\ncrlDistributionPoints=URI:http://ca.correo.test/ca.crl\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" >ext.cnf
      openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 60 -extfile ext.cnf 2>/dev/null
      rm -f server.csr ext.cnf ca.srl'
  fi
  if [[ ! -s $out/tls/relevo.pem ]]; then
    docker run --rm -u "$QM_UID:$QM_GID" -v "$root/$out/tls:/tls" -w /tls qm-interop-tools bash -c '
      set -e
      openssl req -newkey rsa:2048 -nodes -keyout relevo.key -out relevo.csr -subj "/CN=relevo" 2>/dev/null
      printf "subjectAltName=DNS:relevo,IP:10.231.72.30\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" >ext.cnf
      openssl x509 -req -in relevo.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out relevo.pem -days 60 -extfile ext.cnf 2>/dev/null
      chmod 644 relevo.key
      rm -f relevo.csr ext.cnf ca.srl'
  fi
  admin domain add correo.test >/dev/null
  admin domain add otro.test >/dev/null
  admin domain-alias add correo.example correo.test >/dev/null
  for a in sofia@correo.test ana@otro.test p10k@correo.test carga@correo.test; do admin account add "$a" >/dev/null; done
  admin alias add ventas@correo.test sofia@correo.test >/dev/null
  admin alias add postmaster@correo.test sofia@correo.test >/dev/null
  # Salida (fase 3): llave maestra, llaves DKIM (ed25519 y RSA), relevo con STARTTLS + credencial y ruta por omisión.
  admin key init /qmkey/master.key >/dev/null
  admin account passwd sofia@correo.test --password-stdin <<<"$ENVIO_PASS" >/dev/null
  cp interop/qm/zone.toml "$out/zone.toml"
  local alg sel rec
  for alg in ed25519 rsa; do
    sel=${alg%25519}
    rec=$(admin dkim generate correo.test "$sel" --algorithm "$alg")
    printf '\n[[record]]\nname = "%s._domainkey.correo.test"\ntype = "TXT"\nvalue = "%s"\n' "$sel" \
      "$(sed -E 's/^[^"]*"(.*)"$/\1/' <<<"$rec")" >>"$out/zone.toml"
  done
  admin relay add relevo --host 10.231.72.30 --port 1025 --tls starttls --user "$RELEVO_USER" \
    --password-stdin --ca-file /tls/ca.pem <<<"$RELEVO_PASS" >/dev/null
  admin route set '*' relevo >/dev/null
  dc up -d --build --force-recreate --wait mailpit relevo postfix tools qm-dns quantum-mail >/dev/null
  echo "ok    entorno listo: quantum-mail en 10.231.72.25:2525 (127.0.0.1:7292), envío en :4650, relevo de salida en 10.231.72.30"
}

swaks_cases() {
  dc exec -T tools bash /interop/qm/swaks-cases.sh
  dc exec -T tools cat /tmp/qm-expected >"$out/swaks-expected.txt"
  qm_stop
  export_box sofia@correo.test INBOX swaks-inbox
  export_box sofia@correo.test "Junk Mail" swaks-junk
  export_box ana@otro.test INBOX swaks-ana
  qm_start
  python3 scripts/interop-check.py swaks "$out"
}

postfix_10k() {
  local src=$out/p10k-src
  if [[ $(find "$src" -name '*.eml' 2>/dev/null | wc -l) != "$N_POSTFIX" ]]; then
    rm -rf "$src" && python3 bench/gen-messages.py "$src" "$N_POSTFIX" 20480
  fi
  local t0=$SECONDS
  dc exec -T tools python3 - "$N_POSTFIX" <<'PY'
import os, smtplib, sys, threading
src = "/interop/out/p10k-src"
files = sorted(os.listdir(src))
assert len(files) == int(sys.argv[1]), len(files)
errors = []
def worker(part):
    s = smtplib.SMTP("postfix", 25, timeout=120)
    for i, f in enumerate(part):
        try:
            s.sendmail("remitente@remoto.test", ["p10k@correo.test"], open(os.path.join(src, f), "rb").read())
        except Exception as e:
            errors.append((f, repr(e)))
        if i % 200 == 199:
            s.quit(); s = smtplib.SMTP("postfix", 25, timeout=120)
    s.quit()
ts = [threading.Thread(target=worker, args=(files[k::8],)) for k in range(8)]
[t.start() for t in ts]; [t.join() for t in ts]
assert not errors, errors[:5]
print(f"ok    {len(files)} mensajes entregados a Postfix")
PY
  local deadline=$((SECONDS + 1800))
  until dc exec -T postfix postqueue -p 2>/dev/null | grep -q 'Mail queue is empty'; do
    ((SECONDS < deadline)) || { echo "MAL: la cola de Postfix no se vació"; dc exec -T postfix postqueue -p | tail -5; exit 1; }
    sleep 2
  done
  echo "ok    Postfix vació su cola en $((SECONDS - t0)) s (de la inyección a la entrega en quantum-mail)"
  qm_stop
  export_box p10k@correo.test INBOX p10k-export
  qm_start
  python3 scripts/interop-check.py postfix "$out"
}

carga() {
  dc exec -T quantum-mail sh -c 'grep -E "VmRSS|VmHWM" /proc/1/status' | sed 's/^/      antes: /'
  local t0 t1
  t0=$(date +%s.%N)
  dc exec -T tools smtp-source -l 20480 -m "$N_CARGA" -s 20 -f ana@remoto.test -t carga@correo.test 10.231.72.25:2525 | tail -1
  t1=$(date +%s.%N)
  dc exec -T quantum-mail sh -c 'grep -E "VmRSS|VmHWM" /proc/1/status' | sed 's/^/      después: /'
  qm_stop
  local n
  n=$(admin mailbox list carga@correo.test | awk -F'\t' '$1=="INBOX"{print $3}')
  qm_start
  python3 - "$t0" "$t1" "$n" "$N_CARGA" <<'PY'
import sys
t0, t1, n, want = float(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rate = want / (t1 - t0)
print(f"ok    carga: {n} de {want} mensajes de 20 KB guardados en {t1 - t0:.1f} s = {rate:.0f} mensajes/s (meta >= 50)")
assert n == want, f"faltan {want - n}"
assert rate >= 50, "por debajo de 50 mensajes/s"
PY
}

testssl() {
  # Dos pasadas con la misma configuración TLS: STARTTLS (25) y TLS implícito (465).
  local name target extra
  for name in starttls implicito; do
    if [[ $name == starttls ]]; then target=10.231.72.25:2525 extra=(--starttls smtp); else target=10.231.72.25:4650 extra=(); fi
    rm -f "$out/testssl-$name.json"
    docker run --rm -u "$QM_UID:$QM_GID" --network qm-interop_default -v "$root/$out:/out" ghcr.io/testssl/testssl.sh:3.2 \
      --quiet --color 0 --warnings off "${extra[@]}" --add-ca /out/tls/ca.pem --jsonfile "/out/testssl-$name.json" \
      "$target" >"$out/testssl-$name.txt" 2>&1 || true
    python3 scripts/interop-check.py testssl "$out" "$name"
  done
}

envio() {
  # Envío autenticado por el puerto con TLS implícito -> cola -> relevo (STARTTLS + AUTH) con firma DKIM.
  local relevo_api=http://10.231.72.30:8025/api/v1
  dc exec -T tools curl -sf -X DELETE "$relevo_api/messages" >/dev/null
  local base=(swaks --server 10.231.72.25 --port 4650 --tls-on-connect --timeout 30)
  # 1) Envío correcto.
  dc exec -T tools "${base[@]}" --auth PLAIN --auth-user sofia@correo.test --auth-password "$ENVIO_PASS" \
    -f sofia@correo.test -t destino@remoto.test --header "From: Sofia <sofia@correo.test>" \
    --header "Subject: envio-fase-3" --body $'Hola desde quantum-mail.\r\nAcentos: ñandú.' >"$out/envio-swaks.txt" 2>&1 \
    || { tail -20 "$out/envio-swaks.txt"; echo "MAL   swaks no pudo enviar"; exit 1; }
  grep -q '<~  250 2.0.0 en cola' "$out/envio-swaks.txt" || { tail "$out/envio-swaks.txt"; echo "MAL   sin 250 en cola"; exit 1; }
  echo "ok    envío por TLS implícito con AUTH PLAIN aceptado y en cola"
  # 2) Lo que no debe pasar.
  local t
  t=$(dc exec -T tools "${base[@]}" --auth PLAIN --auth-user sofia@correo.test --auth-password "$ENVIO_PASS" \
    -f ana@otro.test -t destino@remoto.test 2>&1 || true)
  grep -Eq '<~?\* ?\*? ?553' <<<"$t" && echo "ok    no puede enviar como otra cuenta (553)" || { echo "$t" | tail; echo "MAL   envió como otra cuenta"; exit 1; }
  t=$(dc exec -T tools "${base[@]}" -f sofia@correo.test -t destino@remoto.test 2>&1 || true)
  grep -Eq '<~?\* ?\*? ?530' <<<"$t" && echo "ok    sin AUTH no se envía (530)" || { echo "$t" | tail; echo "MAL   envió sin AUTH"; exit 1; }
  t=$(dc exec -T tools swaks --server 10.231.72.25 --port 2525 --timeout 30 -f sofia@correo.test -t destino@remoto.test 2>&1 || true)
  grep -Eq '<~?\* ?\*? ?550' <<<"$t" && echo "ok    el puerto de entrada sigue sin hacer de relevo (550)" || { echo "$t" | tail; echo "MAL   relevo abierto en 2525"; exit 1; }
  # 3) Llegó al relevo, con su credencial, y la firma valida con OpenDKIM.
  local id deadline=$((SECONDS + 60))
  until id=$(dc exec -T tools curl -sf "$relevo_api/messages" | python3 -c 'import json,sys; m=json.load(sys.stdin)["messages"]; print(m[0]["ID"] if m else "")') && [[ -n $id ]]; do
    ((SECONDS < deadline)) || { echo "MAL   no llegó al relevo en 60 s"; dc logs --tail 30 quantum-mail; exit 1; }
    sleep 1
  done
  dc exec -T tools curl -sf "$relevo_api/message/$id/raw" >"$out/envio-relevo.eml"
  echo "ok    llegó al relevo de pruebas ($(wc -c <"$out/envio-relevo.eml") bytes)"
  grep -c '^DKIM-Signature:' "$out/envio-relevo.eml" | grep -qx 2 || { echo "MAL   se esperaban 2 firmas (ed25519 y RSA)"; exit 1; }
  python3 - "$out/envio-relevo.eml" <<'PY' || { echo "MAL   el Received de salida deja ver la IP del cliente"; exit 1; }
import re, sys
head = open(sys.argv[1], "rb").read().split(b"\r\n\r\n", 1)[0]
ours = [f for f in re.split(rb"\r\n(?![ \t])", head) if f.startswith(b"Received:") and b"(quantum-mail)" in f]
assert ours and not any(b"10.231.72." in f for f in ours), ours
PY
  echo "ok    el Received de salida no lleva la IP del cliente"
  local alg
  for alg in ed rsa; do
    # Solo la firma de ese selector: OpenDKIM valida la primera que encuentra.
    python3 - "$out/envio-relevo.eml" "$alg" >"$out/envio-$alg.eml" <<'PY'
import re, sys
raw = open(sys.argv[1], "rb").read()
head, body = raw.split(b"\r\n\r\n", 1)
fields = re.split(rb"\r\n(?![ \t])", head)
keep = [f for f in fields if not f.lower().startswith(b"dkim-signature:") or b"s=" + sys.argv[2].encode() + b";" in f.replace(b" ", b"")]
sys.stdout.buffer.write(b"\r\n".join(keep) + b"\r\n\r\n" + body)
PY
    docker run --rm -i --network qm-interop_default --dns 10.231.72.53 qm-interop-tools opendkim-testmsg -C <"$out/envio-$alg.eml" \
      >"$out/opendkim-$alg.txt" 2>&1 && echo "ok    OpenDKIM valida la firma $alg (s=$alg, d=correo.test)" \
      || { cat "$out/opendkim-$alg.txt"; echo "MAL   OpenDKIM rechaza la firma $alg"; exit 1; }
  done
  # Fuerza bruta: desde un contenedor aparte (otra IP), 10 contraseñas malas y la siguiente, aunque sea buena, espera.
  docker run --rm --network qm-interop_default qm-interop-tools bash -c '
    for i in $(seq 1 10); do
      swaks --server 10.231.72.25 --port 4650 --tls-on-connect --timeout 20 --auth PLAIN --auth-user sofia@correo.test \
        --auth-password "mala-$i" --quit-after AUTH 2>&1 | grep -Eq "<~?\* ?\*? ?535" || { echo "intento $i sin 535"; exit 1; }
    done
    swaks --server 10.231.72.25 --port 4650 --tls-on-connect --timeout 20 --auth PLAIN --auth-user sofia@correo.test \
      --auth-password "$1" --quit-after AUTH 2>&1 | grep -Eq "<~?\* ?\*? ?454"' _ "$ENVIO_PASS" \
    && echo "ok    fuerza bruta: tras 10 fallos la cuenta queda en espera (454) aunque la contraseña sea buena" \
    || { echo "MAL   la fuerza bruta no se bloquea"; exit 1; }
  # 4) Y mail-auth (el verificador de quantum-mail): se reinyecta lo que recibió el relevo por la entrada.
  dc exec -T tools python3 - <<'PY'
import smtplib
raw = open("/interop/out/envio-relevo.eml", "rb").read()
s = smtplib.SMTP("10.231.72.25", 2525, timeout=60)
s.sendmail("sofia@correo.test", ["carga@correo.test"], raw)
s.quit()
PY
  qm_stop
  export_box carga@correo.test INBOX envio-reinyectado
  qm_start
  local f
  f=$(grep -l 'Subject: envio-fase-3' "$out"/envio-reinyectado/* | head -1)
  grep -q 'dkim=pass header.d=correo.test header.s=ed' "$f" && grep -q 'dkim=pass header.d=correo.test header.s=rsa' "$f" \
    && echo "ok    mail-auth valida las dos firmas (dkim=pass ed y rsa)" \
    || { grep -A8 '^Authentication-Results' "$f"; echo "MAL   mail-auth no valida"; exit 1; }
}

case "${1:-todo}" in
  preparar) preparar ;;
  swaks) swaks_cases ;;
  postfix) postfix_10k ;;
  carga) carga ;;
  testssl) testssl ;;
  envio) envio ;;
  todo) preparar && swaks_cases && postfix_10k && carga && testssl && envio ;;
  *) echo "uso: $0 [todo|preparar|swaks|postfix|carga|testssl|envio]"; exit 2 ;;
esac
