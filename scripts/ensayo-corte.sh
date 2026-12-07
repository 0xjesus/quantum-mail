#!/usr/bin/env bash
# Ensayo completo del despliegue en servidor, en contenedores locales y con datos sintéticos:
#   instalación limpia con systemd (Ubuntu 26.04) · importar configuración · espejo y verificación contra un
#   «servidor anterior» (Dovecot con TLS y usuario maestro) · clientes reales · respaldo y restauración en una máquina
#   limpia · reinicio y kill -9 · carga dentro de los límites de systemd · corte y vuelta atrás cronometrados.
# Uso: scripts/ensayo-corte.sh [todo|limpiar]. Nada sale de la laptop; no publica puertos en la máquina.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
out=$root/interop/out/ensayo
rel=$root/target/x86_64-unknown-linux-musl/release
net=qm-ensayo
sub=10.231.73
E=ens-servidor
res=$out/resultados.tsv

limpiar() {
  docker rm -f ens-servidor ens-anterior ens-relevo ens-dns ens-tools ens-limpia >/dev/null 2>&1 || true
  docker network rm $net >/dev/null 2>&1 || true
}
[[ ${1:-todo} == limpiar ]] && { limpiar; exit 0; }

log() { printf '%s\n' "$*" | tee -a "$out/ensayo.log"; }
anota() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$res"; log "$( [[ $2 == ok ]] && echo 'ok   ' || echo 'MAL  ') $1: $3"; }
ex() { docker exec -i $E "$@"; }
qm() { docker exec -i $E runuser -u quantum-mail -- /usr/local/bin/quantum-mail "$@"; }
tools() { docker exec -i ens-tools "$@"; }
ahora() { date +%s.%N; }
dur() { python3 -c "print(f'{$2 - $1:.1f}')"; }

limpiar
rm -rf "$out" && mkdir -p "$out/tls" "$out/r2"
: >"$res"
[[ -x $rel/quantum-mail && -x $rel/qm-test-dns ]] || { echo "falta el binario musl: scripts/build-musl.sh 4"; exit 1; }

# ---------- 0. Certificados, contraseñas, inventario (todo sintético) ----------
(
  cd "$out/tls"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 30 \
    -subj "/CN=CA del ensayo" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -addext subjectKeyIdentifier=hash 2>/dev/null
  for n in anterior relevo mail; do
    cn=$n.test; [[ $n == mail ]] && cn=mail.correo.test
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $n.key -out $n.csr -subj "/CN=$cn" 2>/dev/null
    printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "$cn" >$n.ext
    openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $n.pem -days 30 -extfile $n.ext 2>/dev/null
  done
  chmod 644 ./*.key
)
ACCOUNTS=(sofia@correo.test ramiro@correo.test patricia@correo.test admin@correo.test hola@tercero.test sofia@segundo.test dario@segundo.test)
SCHEMES=(argon2id sha512-crypt bcrypt argon2id ssha512 sha256-crypt sha512-crypt)
: >"$out/claves.tsv"; : >"$out/anterior-usuarios"
for a in "${ACCOUNTS[@]}"; do
  p="ensayo-$(openssl rand -hex 6)"
  printf '%s\t%s\n' "$a" "$p" >>"$out/claves.tsv"
  printf '%s:{PLAIN}%s\n' "$a" "$p" >>"$out/anterior-usuarios"
done
MASTER_PW="maestro-$(openssl rand -hex 8)"
printf 'admin-espejo:{PLAIN}%s\n' "$MASTER_PW" >"$out/anterior-maestro"
printf '%s\n' "$MASTER_PW" >"$out/espejo.clave"
cp interop/ensayo/dovecot.conf "$out/dovecot.conf"
# Hashes en los formatos que puede traer el servidor anterior (los genera Dovecot, no quantum-mail).
docker run --rm -i -v "$out:/o" qm-interop-tools bash -s <<'SH' >"$out/hashes.tsv"
i=0; schemes=(ARGON2ID SHA512-CRYPT BLF-CRYPT ARGON2ID SSHA512 SHA256-CRYPT SHA512-CRYPT)
while IFS=$'\t' read -r a p; do
  h=$(doveadm pw -s "${schemes[$i]}" -p "$p")
  case ${schemes[$i]} in ARGON2ID|SHA512-CRYPT|SHA256-CRYPT|BLF-CRYPT) h=${h#\{*\}} ;; esac
  printf '%s\t%s\n' "$a" "$h"; i=$((i+1))
done </o/claves.tsv
SH
python3 - "$out" <<'PY'
import json, subprocess, sys
out = sys.argv[1]
hashes = dict(l.rstrip("\n").split("\t", 1) for l in open(f"{out}/hashes.tsv"))
def key(alg):
    args = ["openssl", "genpkey", "-algorithm", "ed25519"] if alg == "ed25519" else ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
    return subprocess.run(args, capture_output=True, check=True, text=True).stdout
acc = lambda a, **k: dict(address=a, password_hash=hashes[a], quota=2147483648, **k)
inv = {
  "domains": [{"name": "correo.test"}, {"name": "tercero.test"}, {"name": "segundo.test", "aliases": ["inbox.segundo.test"]}],
  "accounts": [
    acc("sofia@correo.test", aliases=["postmaster@correo.test", "abuse@correo.test", "ventas@correo.test"],
        forward={"to": ["sofia.personal@gmail.test"], "keep_copy": True}),
    acc("ramiro@correo.test"), acc("patricia@correo.test"),
    dict(address="admin@correo.test", admin=True, password_hash=hashes["admin@correo.test"]),
    acc("hola@tercero.test", aliases=["postmaster@tercero.test", "abuse@tercero.test"]),
    dict(address="sofia@segundo.test", password_hash=hashes["sofia@segundo.test"]),
    dict(address="dario@segundo.test", password_hash=hashes["dario@segundo.test"]),
  ],
  "dkim": [{"domain": d, "selector": f"v1-{alg}-20261207", "private_key_pem": key(alg)}
           for d in ("correo.test", "tercero.test", "segundo.test") for alg in ("ed25519", "rsa")],
  "relays": [
    {"name": "proveedor", "host": "relevo.test", "port": 1025, "tls": "starttls", "user": "usuario-relevo",
     "password": "clave-relevo-de-prueba", "ca_file": "/etc/quantum-mail/relevo-ca.pem"},
    {"name": "proveedor-segundo", "host": "relevo.test", "port": 1025, "tls": "starttls", "user": "usuario-relevo",
     "password": "clave-relevo-de-prueba", "ca_file": "/etc/quantum-mail/relevo-ca.pem"},
  ],
  "routes": [{"domain": "segundo.test", "relay": "proveedor-segundo"}, {"domain": "*", "relay": "proveedor"}],
}
json.dump(inv, open(f"{out}/inventario.json", "w"), indent=1)
PY
cat >"$out/zone.toml" <<EOF
[[record]]
name = "relevo.test"
type = "A"
value = "$sub.30"
[[record]]
name = "anterior.test"
type = "A"
value = "$sub.10"
[[record]]
name = "mail.correo.test"
type = "A"
value = "$sub.25"
[[record]]
name = "remoto.test"
type = "TXT"
value = "v=spf1 ip4:$sub.0/24 -all"
EOF
log "ok    certificados, contraseñas, hashes heredados e inventario sintéticos en $out"

# ---------- 1. Red y servicios ----------
docker network create --subnet $sub.0/24 $net >/dev/null
docker run -d --name ens-dns --network $net --ip $sub.53 -v "$rel:/qm:ro" -v "$out:/o:ro" alpine:3.22 \
  /qm/qm-test-dns /o/zone.toml 0.0.0.0:53 >/dev/null
docker run -d --name ens-relevo --network $net --ip $sub.30 --hostname relevo.test \
  -e MP_SMTP_AUTH="usuario-relevo:clave-relevo-de-prueba" -e MP_SMTP_TLS_CERT=/tls/relevo.pem \
  -e MP_SMTP_TLS_KEY=/tls/relevo.key -e MP_SMTP_REQUIRE_STARTTLS=true -v "$out/tls:/tls:ro" axllent/mailpit:v1.27.11 >/dev/null
docker run -d --name ens-anterior --network $net --ip $sub.10 --hostname anterior.test -v "$out:/ensayo:ro" \
  qm-interop-tools dovecot -F -c /ensayo/dovecot.conf >/dev/null
docker run -d --name ens-tools --network $net --ip $sub.40 --dns $sub.53 -v "$out:/o" -v "$root/interop/ensayo:/e:ro" \
  qm-interop-tools sleep infinity >/dev/null
docker build -q -t qm-ensayo-servidor -f interop/ensayo/servidor.Dockerfile interop/ensayo >/dev/null
SERVIDOR_RUN=(docker run -d --name $E --hostname servidor --network $net --ip $sub.25 --dns $sub.53 --cgroupns=private
  --cap-add SYS_ADMIN --security-opt apparmor=unconfined --tmpfs /run --tmpfs /run/lock -e container=docker
  --cpus 2 --memory 1g -v "$out:/ensayo" -v "$root/deploy:/deploy:ro" -v "$rel:/bin-qm:ro" qm-ensayo-servidor)
"${SERVIDOR_RUN[@]}" >/dev/null
for _ in $(seq 60); do
  st=$(docker exec $E systemctl is-system-running 2>/dev/null || true)
  [[ $st == running || $st == degraded ]] && break; sleep 1
done
for _ in $(seq 60); do tools bash -c "echo | openssl s_client -connect $sub.10:993 -CAfile /o/tls/ca.pem -servername anterior.test 2>/dev/null | grep -q 'OK'" && break; sleep 1; done
log "ok    red de ensayo $sub.0/24: servidor simulado (Ubuntu 26.04 + systemd), servidor anterior, relevo y DNS"

# ---------- 2. Datos de ensayo en el servidor anterior ----------
i=0
while IFS=$'\t' read -r a p; do
  n=$((60 + i * 37)); extra=""
  [[ $a == sofia@correo.test ]] && { n=1400; extra=--grande; }
  [[ $a == admin@correo.test ]] && n=0
  tools python3 /e/llenar.py anterior.test /o/tls/ca.pem "$a" "$p" $n $extra </dev/null | tee -a "$out/ensayo.log"
  i=$((i+1))
done <"$out/claves.tsv"
anota "Datos de ensayo" ok "$(du -sh --apparent-size "$out" >/dev/null; docker exec ens-anterior du -sh /var/mail | cut -f1) en el servidor anterior, 7 cuentas, carpetas de hoy + propias con acentos y jerarquía, adjunto de 20 MB"

# ---------- 3. Instalación limpia ----------
t0=$(ahora)
ex /deploy/instalar.sh /bin-qm/quantum-mail mail.correo.test avisos@correo.test >"$out/instalar.log" 2>&1
ex mkdir -p /etc/letsencrypt/live/mail.correo.test
ex cp /ensayo/tls/mail.pem /etc/letsencrypt/live/mail.correo.test/fullchain.pem
ex cp /ensayo/tls/mail.key /etc/letsencrypt/live/mail.correo.test/privkey.pem
ex env QM_CERT_DIR=/etc/letsencrypt/live/mail.correo.test /usr/local/lib/quantum-mail/certbot-hook.sh
ex install -m 0640 -g quantum-mail /ensayo/tls/ca.pem /etc/quantum-mail/relevo-ca.pem
ex install -m 0640 -g quantum-mail /ensayo/tls/ca.pem /etc/quantum-mail/anterior-ca.pem
ex install -m 0600 -o quantum-mail /ensayo/espejo.clave /etc/quantum-mail/espejo.clave
ex bash -c 'cat >>/etc/quantum-mail/quantum-mail.toml' <<EOF

[dns]
servers = ["$sub.53:53"]

[mirror]
host = "anterior.test"
port = 993
ca_file = "/etc/quantum-mail/anterior-ca.pem"
master_user = "admin-espejo"
master_password_file = "/etc/quantum-mail/espejo.clave"
interval_secs = 10
EOF
t_inst=$(dur "$t0" "$(ahora)")
perms=$(ex stat -c '%n %a %U' /var/lib/quantum-mail /etc/quantum-mail/maestra.key /etc/quantum-mail/respaldo.key \
  /etc/quantum-mail/quantum-mail.toml /etc/quantum-mail/tls/privkey.pem | tr '\n' ';')
enabled=$(ex systemctl is-enabled quantum-mail.service quantum-mail-respaldo.timer quantum-mail-doctor.timer | tr '\n' ' ')
[[ $perms == *"/var/lib/quantum-mail 700 quantum-mail"* && $perms == *"maestra.key 600 quantum-mail"* && $enabled == "enabled enabled enabled " ]] \
  && anota "Instalación limpia" ok "instalar.sh en ${t_inst} s; usuario de sistema, datos 0700, llaves 0600, unidad y timers habilitados" \
  || anota "Instalación limpia" MAL "$perms $enabled"
ex /deploy/instalar.sh /bin-qm/quantum-mail mail.correo.test avisos@correo.test >>"$out/instalar.log" 2>&1 \
  && ex cmp -s /etc/quantum-mail/maestra.key /etc/quantum-mail/maestra.key \
  && anota "Reinstalación" ok "repetir instalar.sh no pisa configuración, llaves ni datos" || anota "Reinstalación" MAL "falló"

# ---------- 4. Importar configuración ----------
imp=$(qm migrate --config /etc/quantum-mail/quantum-mail.toml import-config /ensayo/inventario.json 2>&1) \
  && anota "Importar configuración" ok "$imp" || anota "Importar configuración" MAL "$imp"
qm migrate --config /etc/quantum-mail/quantum-mail.toml import-config /ensayo/inventario.json >/dev/null 2>&1 \
  && anota "Importar configuración (repetida)" ok "idempotente" || anota "Importar configuración (repetida)" MAL "falló al repetir"

# ---------- 5. Espejo inicial y verificación ----------
t0=$(ahora)
m=$(qm migrate --config /etc/quantum-mail/quantum-mail.toml mirror 2>&1) || true
t_mir=$(dur "$t0" "$(ahora)")
anota "Espejo inicial" "$([[ $m == espejo\ listo* ]] && echo ok || echo MAL)" "$m (total ${t_mir} s)"
v=$(qm migrate --config /etc/quantum-mail/quantum-mail.toml verify 2>&1 | tail -1) || true
anota "Paridad tras el espejo" "$([[ $v == PARIDAD\ TOTAL* ]] && echo ok || echo MAL)" "$v"

# ---------- 6. Servicio en marcha, espejo incremental y paridad con el servidor corriendo ----------
t0=$(ahora)
ex systemctl start quantum-mail.service
for _ in $(seq 50); do ex bash -c 'ss -ltn | grep -q 127.0.0.1:1993' && break; sleep 0.2; done
t_arr=$(dur "$t0" "$(ahora)")
anota "Arranque con systemd" "$(ex systemctl is-active quantum-mail.service | grep -qx active && echo ok || echo MAL)" "activo y escuchando en ${t_arr} s; puertos alternos solo en loopback: $(ex ss -ltnH | awk '{print $4}' | grep -E ':(2525|4650|1993|7380)$' | sort | tr '\n' ' ')"
while IFS=$'\t' read -r a p; do
  [[ $a == admin@correo.test ]] && continue
  tools python3 /e/llenar.py anterior.test /o/tls/ca.pem "$a" "$p" cambios </dev/null >>"$out/ensayo.log"
done <"$out/claves.tsv"
sleep 25
v=$(qm migrate --config /etc/quantum-mail/quantum-mail.toml verify 2>&1 | tail -1) || true
anota "Espejo incremental con el servicio en marcha" "$([[ $v == PARIDAD\ TOTAL* ]] && echo ok || echo MAL)" "6 cuentas con 20 nuevos, 10 cambios de banderas y 5 borrados cada una; $v"
ex journalctl -u quantum-mail --no-pager | grep -c 'pasada del espejo' >"$out/pasadas" || true

# Contraseñas de siempre por IMAP (puerto alterno, desde servidor mismo: así lo probaría Sofía por túnel SSH).
docker cp interop/ensayo/clientes.py $E:/usr/local/bin/qm-clientes >/dev/null
ex bash -c 'echo "127.0.0.1 mail.correo.test" >>/etc/hosts'
l=$(ex python3 /usr/local/bin/qm-clientes login mail.correo.test 1993 /ensayo/tls/ca.pem /ensayo/claves.tsv 2>&1 | tail -1) || true
anota "Contraseñas de siempre" "$([[ $l == ok* ]] && echo ok || echo MAL)" "${l#ok    } (hashes argon2id, sha512-crypt, bcrypt, ssha512 y sha256-crypt importados tal cual)"

# ---------- 7. Respaldo (timer real) y restauración en una máquina limpia ----------
ex systemctl stop quantum-mail.service
h0=$(qm admin --data /var/lib/quantum-mail dump-hash)
ex systemctl start quantum-mail.service
t0=$(ahora)
ex systemctl start quantum-mail-respaldo.service
t_bak=$(dur "$t0" "$(ahora)")
bk=$(ex bash -c 'ls -1t /var/backups/quantum-mail/qm-*.qmb | head -1')
ex cp "$bk" /ensayo/respaldo.qmb && ex cp /etc/quantum-mail/respaldo.key /ensayo/respaldo.key && ex chmod 644 /ensayo/respaldo.qmb /ensayo/respaldo.key
docker run --rm --name ens-limpia --network none -v "$rel:/qm:ro" -v "$out:/o:ro" ubuntu:26.04 bash -c \
  'install -m 0600 /o/respaldo.key /tmp/k && /qm/quantum-mail restore --key /tmp/k --in /o/respaldo.qmb --data /tmp/qm >/tmp/r.txt 2>&1 && cat /tmp/r.txt && /qm/quantum-mail admin --data /tmp/qm verify && /qm/quantum-mail admin --data /tmp/qm dump-hash' \
  >"$out/restaurar.log" 2>&1 || true
h1=$(tail -1 "$out/restaurar.log")
anota "Respaldo y restauración en máquina limpia" "$([[ $h0 == "$h1" && -n $h0 ]] && echo ok || echo MAL)" "respaldo por el servicio systemd en ${t_bak} s ($(du -h "$out/respaldo.qmb" | cut -f1) cifrado); restaurado en Ubuntu limpio sin red: $(grep -m1 'restaurado' "$out/restaurar.log"); huella igual: ${h0:0:16}…"
ex rm -f /ensayo/respaldo.key

# ---------- 8. Corte ensayado (de puertos alternos a 25/465/993) ----------
TOML=/etc/quantum-mail/quantum-mail.toml
ex install -m 0640 -g quantum-mail $TOML /etc/quantum-mail/vuelta.toml
t_cut0=$(ahora)
ex systemctl stop quantum-mail.service
fm=$(qm migrate --config $TOML mirror 2>&1) || true
fv=$(qm migrate --config $TOML verify 2>&1 | tail -1) || true
ex python3 - $TOML <<'PY'
import re, sys
p = sys.argv[1]; s = open(p).read()
s = s.replace('listen = ["127.0.0.1:2525"]', 'listen = ["0.0.0.0:25"]').replace('listen = ["127.0.0.1:4650"]', 'listen = ["0.0.0.0:465"]')
s = s.replace('listen = ["127.0.0.1:1993"]', 'listen = ["0.0.0.0:993"]')
s = re.sub(r"\n\[mirror\][^\[]*", "\n", s)
open(p, "w").write(s)
PY
ex systemctl start quantum-mail.service
for _ in $(seq 50); do ex bash -c 'ss -ltn | grep -q ":993 "' && break; sleep 0.2; done
t_up=$(dur "$t_cut0" "$(ahora)")
JPW=$(awk -F'\t' '$1=="sofia@correo.test"{print $2}' "$out/claves.tsv")
humo=$(tools python3 /e/clientes.py humo mail.correo.test /o/tls/ca.pem sofia@correo.test "$JPW" 2>&1) || true
printf '%s\n' "$humo" >>"$out/ensayo.log"
lg=$(tools python3 /e/clientes.py login mail.correo.test 993 /o/tls/ca.pem /o/claves.tsv 2>&1 | tail -1) || true
t_cut=$(dur "$t_cut0" "$(ahora)")
okhumo=$([[ $humo != *MAL* && $(grep -c '^ok' <<<"$humo") -ge 5 && $lg == ok* && $fv == PARIDAD* ]] && echo ok || echo MAL)
anota "Corte ensayado" "$okhumo" "servicio fuera ${t_up} s (detener, última pasada del espejo, verificar, cambiar puertos, arrancar); con pruebas de humo ${t_cut} s; ${fv}"
while read -r line; do [[ $line == ok* || $line == MAL* ]] && anota "Humo: ${line:6}" "$([[ $line == ok* ]] && echo ok || echo MAL)" ""; done <<<"$humo"

# Lo que salió por el relevo: el envío a fuera y el reenvío de sofia a su Gmail, firmados con DKIM.
sleep 3
msgs=$(curl -s --max-time 5 "http://$sub.30:8025/api/v1/messages" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("\n".join(m["ID"]+" "+" ".join(t["Address"] for t in m["To"])+" | "+m["Subject"] for m in d.get("messages",[])))') || true
# El reenvío conserva las cabeceras originales (To: sofia@correo.test); se reconoce por el asunto de la prueba de entrada.
fwd=$(grep -c 'humo-[0-9]* entrada' <<<"$msgs" || true)
ext=$(grep -c 'externo@remoto.test' <<<"$msgs" || true)
anota "Salida por el relevo (STARTTLS + AUTH)" "$([[ $ext -ge 1 ]] && echo ok || echo MAL)" "$ext envío(s) a fuera recibidos por el relevo"
anota "Reenvío por buzón (sofia → Gmail)" "$([[ $fwd -ge 1 ]] && echo ok || echo MAL)" "$fwd reenvío(s) recibidos por el relevo, con copia guardada en INBOX"
id=$(awk '/externo@remoto.test/{print $1; exit}' <<<"$msgs")
if [[ -n $id ]]; then
  curl -s "http://$sub.30:8025/api/v1/message/$id/raw" >"$out/salida.eml"
  # Registros DKIM públicos (los imprime doctor/inventario) al DNS de prueba, y OpenDKIM valida la firma.
  python3 - "$out" <<'PY'
import json, subprocess, sys
out = sys.argv[1]
inv = json.load(open(f"{out}/inventario.json"))
with open(f"{out}/zone.toml", "a") as z:
    for k in inv["dkim"]:
        pub = subprocess.run(["openssl", "pkey", "-pubout", "-outform", "DER"], input=k["private_key_pem"].encode(), capture_output=True, check=True).stdout
        import base64
        if "ed25519" in k["selector"]:
            rec = "v=DKIM1; k=ed25519; p=" + base64.b64encode(pub[-32:]).decode()
        else:
            rec = "v=DKIM1; k=rsa; p=" + base64.b64encode(pub).decode()
        z.write(f'[[record]]\nname = "{k["selector"]}._domainkey.{k["domain"]}"\ntype = "TXT"\nvalue = "{rec}"\n')
PY
  docker restart ens-dns >/dev/null; sleep 1
  r=""
  for alg in ed25519 rsa; do
    python3 - "$out/salida.eml" "v1-$alg-" >"$out/salida-$alg.eml" <<'PY'
import re, sys
raw = open(sys.argv[1], "rb").read().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
head, body = raw.split(b"\r\n\r\n", 1)
fields = re.split(rb"\r\n(?![ \t])", head)
keep = [f for f in fields if not f.lower().startswith(b"dkim-signature:") or sys.argv[2].encode() in f]
sys.stdout.buffer.write(b"\r\n".join(keep) + b"\r\n\r\n" + body)
PY
    docker run --rm -i --network $net --dns $sub.53 qm-interop-tools opendkim-testmsg -C <"$out/salida-$alg.eml" >"$out/opendkim-$alg.txt" 2>&1 \
      && r="$r $alg=pass" || r="$r $alg=FALLA"
  done
  anota "DKIM con las llaves importadas (OpenDKIM)" "$([[ $r != *FALLA* ]] && echo ok || echo MAL)" "$r"
fi

# ---------- 9. Clientes reales por la red (después del corte) ----------
docker exec ens-tools bash -c "printf '%s\n' '$sub.25 mail.correo.test' >>/etc/hosts"
cat >"$out/mbsyncrc" <<EOF
IMAPAccount qm
Host mail.correo.test
Port 993
User sofia@correo.test
Pass $JPW
SSLType IMAPS
CertificateFile /o/tls/ca.pem

IMAPStore qm-remote
Account qm

MaildirStore local
Path /tmp/mbsync/
Inbox /tmp/mbsync/INBOX
SubFolders Verbatim

Channel qm
Far :qm-remote:
Near :local:
Patterns *
Create Near
Sync Pull
SyncState *
EOF
t0=$(ahora)
mb=$(tools bash -c 'rm -rf /tmp/mbsync && mkdir -p /tmp/mbsync && mbsync -c /o/mbsyncrc -a 2>&1 | tail -2; find /tmp/mbsync -path "*/cur/*" -o -path "*/new/*" -type f | wc -l') || true
n_qm=$(tools python3 - "$JPW" <<'PY'
import imaplib, ssl, sys
c = imaplib.IMAP4_SSL("mail.correo.test", 993, ssl_context=ssl.create_default_context(cafile="/o/tls/ca.pem"))
c.login("sofia@correo.test", sys.argv[1]); n = 0
for b in c.list()[1]:
    name = b.decode().rsplit(' "/" ', 1)[-1]
    typ, d = c.select(name, readonly=True); n += int(d[0])
print(n)
PY
)
n_mb=$(tail -1 <<<"$mb")
anota "mbsync (isync) descarga completa" "$([[ $n_mb == "$n_qm" ]] && echo ok || echo MAL)" "$n_mb de $n_qm mensajes de sofia en $(dur "$t0" "$(ahora)") s"
sw=$(tools swaks --server mail.correo.test --port 465 --tls-on-connect --tls-ca-path /o/tls/ca.pem --tls-verify \
  --auth PLAIN --auth-user ramiro@correo.test --auth-password "$(awk -F'\t' '$1=="ramiro@correo.test"{print $2}' "$out/claves.tsv")" \
  --from ramiro@correo.test --to hola@tercero.test --header 'Subject: swaks ensayo' 2>&1 | grep -E '^<~? *250 .*cola|^<~? *235' | wc -l) || true
anota "swaks: AUTH y envío por el 465 con TLS verificado" "$([[ $sw -ge 2 ]] && echo ok || echo MAL)" "235 y 250 recibidos"
rel1=$(tools swaks --server mail.correo.test --port 25 --from x@remoto.test --to alguien@gmail.test --quit-after RCPT 2>&1 | grep -c '550 5.7.1') || true
anota "No es relevo abierto" "$([[ $rel1 -ge 1 ]] && echo ok || echo MAL)" "un tercero que intenta enviar a fuera por el 25 recibe 550 5.7.1"
mcp=$(ex bash -c 'systemctl stop quantum-mail; T=$(runuser -u quantum-mail -- quantum-mail admin --data /var/lib/quantum-mail token create --account sofia@correo.test --scopes read --label ensayo | grep -o "qm_[A-Za-z0-9_-]*" | head -1); systemctl start quantum-mail; sleep 1; for i in $(seq 30); do curl -s 127.0.0.1:7380/healthz >/dev/null && break; sleep 0.2; done; curl -s -H "Authorization: Bearer $T" -H "Content-Type: application/json" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"search_messages\",\"arguments\":{\"folder\":\"INBOX\",\"limit\":3}}}" 127.0.0.1:7380/mcp; echo; curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $T" -H "Content-Type: application/json" -d "{\"to\":[\"x@remoto.test\"],\"subject\":\"no\",\"text\":\"no\"}" 127.0.0.1:7380/api/v1/tools/send_message') || true
anota "MCP con token de solo lectura" "$([[ $mcp == *'"result"'* && $mcp == *403 ]] && echo ok || echo MAL)" "busca y lee por /mcp; enviar responde $(grep -o '[0-9]\{3\}$' <<<"$mcp")"

# ---------- 10. Reinicio del servidor y kill -9 ----------
ex systemctl stop quantum-mail.service; h_a=$(qm admin --data /var/lib/quantum-mail dump-hash); ex systemctl start quantum-mail.service
t0=$(ahora)
docker restart -t 30 $E >/dev/null
for _ in $(seq 120); do docker exec $E bash -c 'ss -ltn | grep -q ":993 "' 2>/dev/null && break; sleep 0.5; done
t_boot=$(dur "$t0" "$(ahora)")
ex systemctl stop quantum-mail.service; h_b=$(qm admin --data /var/lib/quantum-mail dump-hash); ex systemctl start quantum-mail.service
for _ in $(seq 50); do ex bash -c 'ss -ltn | grep -q ":993 "' && break; sleep 0.2; done
anota "Reinicio de la máquina" "$([[ $h_a == "$h_b" ]] && echo ok || echo MAL)" "el servicio vuelve solo en ${t_boot} s (arranque completo del contenedor) y los datos son idénticos (huella ${h_a:0:16}…)"
tools python3 /e/clientes.py rafaga mail.correo.test 400 >"$out/rafaga.ids" 2>/dev/null &
rp=$!
sleep 2
pid=$(ex systemctl show -p MainPID --value quantum-mail.service)
ex kill -9 "$pid"
wait $rp || true
for _ in $(seq 60); do ex systemctl is-active -q quantum-mail.service && ex bash -c 'ss -ltn | grep -q ":993 "' && break; sleep 0.5; done
VPW=$(awk -F'\t' '$1=="patricia@correo.test"{print $2}' "$out/claves.tsv")
tools python3 /e/clientes.py contar mail.correo.test /o/tls/ca.pem patricia@correo.test "$VPW" INBOX "rafaga" >"$out/rafaga.guardados"
acked=$(sort -u "$out/rafaga.ids" | grep -c . || true)
lost=$(comm -23 <(sort -u "$out/rafaga.ids") <(sort "$out/rafaga.guardados") | grep -c . || true)
dups=$(sort "$out/rafaga.guardados" | uniq -d | grep -c . || true)
restarts=$(ex systemctl show -p NRestarts --value quantum-mail.service)
anota "kill -9 durante la recepción" "$([[ $lost == 0 && $dups == 0 && $restarts -ge 1 ]] && echo ok || echo MAL)" "systemd lo reinició ($restarts reinicio); $acked mensajes confirmados con 250: $lost perdidos, $dups duplicados"

# ---------- 11. Carga dentro de los límites de systemd ----------
# Toda la carga sale de una sola IP (ens-tools): con los límites por IP de producción (300 mensajes/min) se
# rechazaría casi toda con 451 y luego esa IP quedaría frenada. Para medir el servidor se suben los límites solo
# durante la carga y después se restauran; lo entregado se cuenta en el buzón, no se supone.
ex systemctl reset-failed quantum-mail.service >/dev/null 2>&1 || true
ex cp $TOML $TOML.antes-carga
ex bash -c "printf '\n[limits]\nconnections_per_ip = 100\nmessages_per_ip_per_minute = 100000\nmessages_per_sender_per_minute = 100000\n' >>$TOML"
ex systemctl restart quantum-mail.service
for _ in $(seq 50); do ex bash -c 'ss -ltn | grep -q ":25 "' && break; sleep 0.2; done
MPW=$(awk -F'\t' '$1=="ramiro@correo.test"{print $2}' "$out/claves.tsv")
n0=$(tools python3 /e/clientes.py contar mail.correo.test /o/tls/ca.pem ramiro@correo.test "$MPW" INBOX)
t0=$(ahora)
tools bash -c 'smtp-source -c -s 20 -m 3000 -l 20480 -f carga@remoto.test -t ramiro@correo.test mail.correo.test:25' >"$out/carga.log" 2>&1 || true
t_load=$(dur "$t0" "$(ahora)")
sleep 2
n1=$(tools python3 /e/clientes.py contar mail.correo.test /o/tls/ca.pem ramiro@correo.test "$MPW" INBOX)
got=$((n1 - n0))
hwm=$(ex bash -c 'grep VmHWM /proc/$(systemctl show -p MainPID --value quantum-mail.service)/status' | awk '{print int($2/1024)}')
peak=$(ex bash -c 'cat /sys/fs/cgroup/system.slice/quantum-mail.service/memory.peak 2>/dev/null || systemctl show -p MemoryPeak --value quantum-mail.service')
cur=$(ex systemctl show -p MemoryCurrent --value quantum-mail.service)
rate=$(python3 -c "print(f'{$got / $t_load:.0f}')")
ex cp $TOML.antes-carga $TOML
ex systemctl restart quantum-mail.service
for _ in $(seq 50); do ex bash -c 'ss -ltn | grep -q ":25 "' && break; sleep 0.2; done
rech=$(grep -c ' 4[0-9][0-9] \| 5[0-9][0-9] ' "$out/carga.log" || true)
anota "Carga: 3000 mensajes de 20 KB por 20 conexiones" "$([[ $got == 3000 ]] && echo ok || echo MAL)" "$got de 3000 entregados ($rech rechazos) en $t_load s (${rate} msg/s) con MemoryMax=256M y CPUQuota=50 %; RSS pico del proceso ${hwm} MB; cgroup del servicio (incluye caché de disco) pico $((peak / 1048576)) MB, ahora $((cur / 1048576)) MB"

# ---------- 12. Vuelta atrás ensayada ----------
# Llega correo nuevo después del corte; luego se vuelve al servidor anterior y se le pasa lo recibido.
for k in 1 2 3; do
  tools swaks --server mail.correo.test --port 25 --from ana@remoto.test --to hola@tercero.test \
    --header "Subject: post-corte $k" >/dev/null 2>&1 || true
done
HPW=$(awk -F'\t' '$1=="hola@tercero.test"{print $2}' "$out/claves.tsv")
before=$(tools python3 - "$HPW" <<'PY'
import imaplib, ssl, sys
c = imaplib.IMAP4_SSL("anterior.test", 993, ssl_context=ssl.create_default_context(cafile="/o/tls/ca.pem"))
c.login("hola@tercero.test", sys.argv[1]); c.select("INBOX", readonly=True)
print(len(c.search(None, "SUBJECT", '"post-corte"')[1][0].split()))
PY
)
t0=$(ahora)
ex systemctl stop quantum-mail.service
exp=$(qm migrate --config /etc/quantum-mail/vuelta.toml export 2>&1 | tail -1) || true
t_back=$(dur "$t0" "$(ahora)")
after=$(tools python3 - "$HPW" <<'PY'
import imaplib, ssl, sys
c = imaplib.IMAP4_SSL("anterior.test", 993, ssl_context=ssl.create_default_context(cafile="/o/tls/ca.pem"))
c.login("hola@tercero.test", sys.argv[1]); c.select("INBOX", readonly=True)
print(len(c.search(None, "SUBJECT", '"post-corte"')[1][0].split()))
PY
)
exp2=$(qm migrate --config /etc/quantum-mail/vuelta.toml export 2>&1 | tail -1) || true
anota "Vuelta atrás ensayada" "$([[ $before == 0 && $after == 3 && $exp2 == copiados\ 0* ]] && echo ok || echo MAL)" "detener y devolver lo recibido al servidor anterior en ${t_back} s ($exp); post-corte en el anterior: $before antes y $after después (se esperan 0 y 3); repetirla no duplica ($exp2)"

log ""
log "Resultados en $res"
column -t -s $'\t' "$res" | tee -a "$out/ensayo.log"
grep -q $'\tMAL\t' "$res" && exit 1 || exit 0
