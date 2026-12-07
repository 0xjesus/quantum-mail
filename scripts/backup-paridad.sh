#!/usr/bin/env bash
# Respaldo en esta máquina y restauración en un contenedor limpio (debian:bookworm-slim, sin red, sin nada más que el
# binario estático, el respaldo y la llave). Compara el volcado canónico y verifica cada cuerpo.
# Uso: scripts/backup-paridad.sh [mensajes por buzón=3000]
set -euo pipefail
cd "$(dirname "$0")/.."
per=${1:-3000}
bin=target/x86_64-unknown-linux-musl/release/quantum-mail
bench=target/release/examples/bench-imap
dir=$PWD/target/backup-paridad
[[ -x $bin ]] || { echo "falta $bin (scripts/build-musl.sh)"; exit 1; }
cargo build -j "${JOBS:-4}" -q --release -p qm-imap --example bench-imap
rm -rf "$dir"; mkdir -p "$dir/salida"
"$bench" fill7 "$dir/data" "$per"
q() { "$bin" admin --data "$dir/data" --master-key "$dir/maestra.key" "$@"; }
"$bin" admin --data "$dir/data" key init "$dir/maestra.key" >/dev/null
"$bin" admin --data "$dir/data" key init "$dir/respaldo.key" >/dev/null
q domain add otro.test >/dev/null
q alias add ventas@correo.test u0@correo.test >/dev/null
q dkim generate correo.test qm1 >/dev/null
q token create --account u1@correo.test --scopes read,send --label agente >/dev/null
origen=$(q dump-hash)
t0=$(date +%s%N)
"$bin" backup --data "$dir/data" --key "$dir/respaldo.key" --out "$dir/salida/respaldo.qmb"
t1=$(date +%s%N)
echo "respaldo: $(( (t1 - t0) / 1000000 )) ms; datos $(du -sm "$dir/data" | cut -f1) MB, archivo $(du -sm "$dir/salida/respaldo.qmb" | cut -f1) MB"
cp "$bin" "$dir/salida/quantum-mail"
cp "$dir/respaldo.key" "$dir/salida/respaldo.key"
chmod 600 "$dir/salida/respaldo.key"
out=$(docker run --rm --network none -u "$(id -u):$(id -g)" -v "$dir/salida:/r:ro" debian:bookworm-slim sh -c '
  set -e
  /r/quantum-mail restore --key /r/respaldo.key --in /r/respaldo.qmb --data /tmp/restaurado
  /r/quantum-mail admin --data /tmp/restaurado verify
  echo "huella $(/r/quantum-mail admin --data /tmp/restaurado dump-hash)"
')
echo "$out"
destino=$(echo "$out" | awk '/^huella [0-9a-f]+$/{print $2}')
echo "origen  $origen"
echo "destino $destino"
if [[ "$origen" == "$destino" ]]; then echo "PARIDAD TOTAL"; else echo "NO COINCIDEN"; exit 1; fi
