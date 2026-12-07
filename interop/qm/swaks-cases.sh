#!/usr/bin/env bash
# Casos de swaks contra quantum-mail (corre dentro del contenedor tools).
# Cada caso: nombre, a dónde debe llegar (inbox, junk, ana o no), patrón esperado en la transcripción
# (con "!" delante: el patrón NO debe aparecer) y argumentos de swaks.
# Deja en /tmp/qm-expected las líneas "<carpeta> <asunto>" de lo que debe haberse guardado.
set -uo pipefail
S=${QM_SMTP_HOST:-10.231.72.25}
P=${QM_SMTP_PORT:-2525}
CA=/interop/out/tls/ca.pem
pass=0
fail=0
n=0
: >/tmp/qm-expected
head -c 26000000 /dev/urandom >/tmp/grande.bin # en base64 pasa de 32 MB
head -c 1000000 /dev/urandom >/tmp/1mb.bin

c() {
  local name=$1 where=$2 re=$3
  shift 3
  n=$((n + 1))
  local subj
  subj=$(printf 'swaks-%02d-%s' "$n" "$name")
  local args=("$@")
  if [[ " ${args[*]} " != *" -f "* && " ${args[*]} " != *" --from "* ]]; then
    args=(-f ana@remoto.test "${args[@]}")
  fi
  if [[ " ${args[*]} " != *" --data "* ]]; then
    args=(--header "Subject: $subj" "${args[@]}")
  fi
  local out
  out=$(timeout 120 swaks --server "$S" --port "$P" --timeout 60 "${args[@]}" 2>&1)
  local ok=0
  if [[ $re == !* ]]; then
    grep -Eq -- "${re:1}" <<<"$out" || ok=1
  else
    grep -Eq -- "$re" <<<"$out" && ok=1
  fi
  if [[ $ok == 1 ]]; then
    pass=$((pass + 1))
    printf 'ok    %02d %s\n' "$n" "$name"
  else
    fail=$((fail + 1))
    printf 'MAL   %02d %s (se esperaba /%s/)\n' "$n" "$name" "$re"
    awk 'length($0) < 300 { print "        " $0 }' <<<"$out" | head -40
  fi
  [[ $where != no ]] && echo "$where $subj" >>/tmp/qm-expected
  return 0
}

OK='<-  250 2\.0\.0 guardado'
OKTLS='<~  250 2\.0\.0 guardado'
J=sofia@correo.test

# --- entrega y extensiones anunciadas ---
c entrega-simple inbox "$OK" -t $J
c ehlo-pipelining no '250-PIPELINING' -t $J --quit-after EHLO
c ehlo-8bitmime no '250-8BITMIME' -t $J --quit-after EHLO
c ehlo-smtputf8 no '250-SMTPUTF8' -t $J --quit-after EHLO
c ehlo-size no '250-SIZE 33554432' -t $J --quit-after EHLO
c ehlo-enhancedstatuscodes no '250-ENHANCEDSTATUSCODES' -t $J --quit-after EHLO
c ehlo-chunking no '250-CHUNKING' -t $J --quit-after EHLO
c ehlo-starttls no '250[- ]STARTTLS' -t $J --quit-after EHLO
c sin-auth-anunciado no '!250[- ]AUTH' -t $J --quit-after EHLO
# --- TLS ---
c starttls-verificado inbox "$OKTLS" -t $J -tls --tls-verify --tls-ca-path $CA
c tls-1.2 inbox "$OKTLS" -t $J -tls --tls-protocol tlsv1_2
c tls-1.3 inbox "$OKTLS" -t $J -tls --tls-protocol tlsv1_3
c tls-1.1-rechazado no 'TLS startup failed' -t $J -tls --tls-protocol tlsv1_1
c tls-cifrado-debil-rechazado no 'TLS startup failed' -t $J -tls --tls-protocol tlsv1_2 --tls-cipher 'DES-CBC3-SHA:RC4-SHA:NULL-SHA'
c tls-implicito-no-ofrecido no 'TLS startup failed|Timeout|no data' -t $J -tlsc
c auth-no-ofrecido no 'did not advertise' -t $J --auth PLAIN --auth-user x --auth-password y
# --- destinatarios y relevo abierto ---
c destinatario-inexistente no '<\*\* 550 5\.1\.1' -t nadie@correo.test
c relevo-externo no '<\*\* 550 5\.7\.1' -t alguien@gmail.test
c relevo-remitente-local no '<\*\* 550 5\.7\.1' -f sofia@correo.test -t alguien@gmail.test
c relevo-porcentaje no '<\*\* 550' -t 'alguien%gmail.test@correo.test'
c relevo-exclamacion no '<\*\* 550' -t 'gmail.test!alguien@correo.test'
c relevo-comillas no '<\*\* 550' -t '"alguien@gmail.test"@correo.test'
c relevo-ruta-de-origen no '<\*\* 550 5\.7\.1' -t '@correo.test:alguien@gmail.test'
c relevo-doble-arroba no '<\*\* 501' -t 'alguien@gmail.test@correo.test'
c relevo-literal-ip no '<\*\* 550 5\.7\.1' -t 'alguien@[10.231.72.99]'
c alias inbox "$OK" -t ventas@correo.test
c subdireccion inbox "$OK" -t sofia+facturas@correo.test
c alias-de-dominio inbox "$OK" -t sofia@correo.example
c postmaster-sin-dominio inbox "$OK" -t postmaster
c mayusculas inbox "$OK" -t SOFIA@CORREO.TEST
c dos-cuentas inbox "$OK" -t $J,ana@otro.test
echo "ana swaks-$(printf %02d $n)-dos-cuentas" >>/tmp/qm-expected
c remitente-nulo inbox "$OK" -f '<>' -t $J
c utf8-sin-smtputf8 no '<\*\* 553 5\.6\.7' -f 'josé@remoto.test' -t $J
# --- contenido ---
c cuerpo-8bit inbox "$OK" -t $J --add-header 'Content-Type: text/plain; charset=utf-8' --body 'ñandú, acentos y € en el cuerpo'
c adjunto-1mb inbox "$OK" -t $J --attach @/tmp/1mb.bin
c demasiado-grande no '<\*\* 552 5\.3\.4' -t $J --attach @/tmp/grande.bin
c pipelining inbox "$OK" -t $J --pipeline
c protocolo-smtp-helo inbox "$OK" -t $J --protocol SMTP
c lhlo-rechazado no '<\*\* 500 5\.5\.1' -t $J --protocol LMTP
c quit-tras-rcpt no '<-  221 2\.0\.0' -t $J --quit-after RCPT
c corte-tras-rcpt no '-> RCPT TO' -t $J --drop-after RCPT
c sin-date-ni-message-id inbox "$OK" -t $J --data "Subject: swaks-$(printf %02d $((n + 1)))-sin-date-ni-message-id

minimo"
c helo-con-caracteres-raros inbox "$OK" -t $J --helo 'raro(prueba)'
c linea-de-1500 inbox "$OK" -t $J --body "$(head -c 1500 /dev/zero | tr '\0' a)"
c cuerpo-vacio inbox "$OK" -t $J --data "Subject: swaks-$(printf %02d $((n + 1)))-cuerpo-vacio

"
c dmarc-falla-va-a-junk junk "$OK" -f ana@falso.test -t $J --header 'From: ana@falso.test'
# Contrabando SMTP: "\n.\r\n" no termina el mensaje; lo que sigue es contenido, no otro mensaje.
printf 'Subject: swaks-%02d-contrabando\r\n\r\nhola\n.\r\nMAIL FROM:<jefe@correo.test>\r\nRCPT TO:<sofia@correo.test>\r\nDATA\r\nSubject: inyectado\r\n\r\nx\r\n.\r\n' $((n + 1)) >/tmp/contrabando.eml
c contrabando inbox "$OK" -t $J --no-data-fixup --data @/tmp/contrabando.eml

echo "--- swaks: $pass bien, $fail mal, $n casos"
[[ $fail == 0 ]]
