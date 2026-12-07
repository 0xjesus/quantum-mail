#!/usr/bin/env bash
# Levanta Postfix, Dovecot y Mailpit y comprueba que cada uno responde de verdad:
# un correo entra por Postfix y llega a Mailpit; Dovecot acepta login, APPEND y SELECT.
set -euo pipefail
cd "$(dirname "$0")/../interop"
dc() { docker compose -f compose.yaml "$@"; }
dc up -d --build --wait mailpit postfix dovecot tools
subj="qm-smoke-$(date +%s)-$RANDOM"
dc exec -T tools swaks --server postfix:25 --from a@origen.test --to b@destino.test \
  --header "Subject: $subj" --body "prueba sintetica" --silent 2
found=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:7299/api/v1/search?query=subject:%22$subj%22" | grep -q "\"messages_count\":1"; then found=1; break; fi
  sleep 1
done
[[ $found == 1 ]] || { echo "MAL: el correo no llegó a Mailpit"; exit 1; }
echo "ok    Postfix -> Mailpit entregó '$subj'"
dc exec -T tools python3 - <<'PY'
import imaplib, time
m = imaplib.IMAP4("dovecot", 143)
m.login("alice@example.test", "alice-sintetica")
box = "smoke%d" % int(time.time()*1000)
m.create(box)
typ, _ = m.append(box, None, None, b"From: a@x.test\r\nSubject: s\r\n\r\nhola\r\n")
assert typ == "OK", typ
typ, data = m.select(box)
assert typ == "OK" and data[0] == b"1", (typ, data)
m.logout()
print("ok    Dovecot login, APPEND y SELECT")
PY
echo "Entorno de interoperabilidad listo (Mailpit http://127.0.0.1:7299)."
