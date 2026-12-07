#!/usr/bin/env bash
# Rendimiento IMAP con el binario estático real: SELECT, FETCH y SEARCH sobre un buzón de N mensajes, y memoria (RSS) del
# proceso. Uso: bench/imap.sh [n=50000] [corridas=20] [realista|estres]. Datos sintéticos en target/bench-imap (se borran
# al empezar). «realista»: lenguaje con distribución de Zipf; «estres»: 15 palabras en todos los mensajes (peor caso).
set -euo pipefail
cd "$(dirname "$0")/.."
n=${1:-50000} runs=${2:-20} corpus=${3:-realista}
bin=target/x86_64-unknown-linux-musl/release/quantum-mail
bench=target/release/examples/bench-imap
dir=$PWD/target/bench-imap
[[ -x $bin ]] || { echo "falta $bin (scripts/build-musl.sh)"; exit 1; }
cargo build -j "${JOBS:-4}" -q --release -p qm-imap --example bench-imap
rm -rf "$dir"; mkdir -p "$dir"
echo "corpus: $corpus"
"$bench" fill "$dir/data" "$n" "$corpus"
cat >"$dir/qm.toml" <<CONF
hostname = "mx.correo.test"
data_dir = "$dir/data"
[smtp]
listen = ["127.0.0.1:0"]
[imap]
listen_plain = ["127.0.0.1:0"]
[dns]
servers = ["127.0.0.1:9"]
CONF
t0=$(date +%s%N)
QM_LOG=info "$bin" serve --config "$dir/qm.toml" 2>"$dir/serve.log" &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
until grep -q 'quantum-mail listo' "$dir/serve.log"; do
  kill -0 $pid 2>/dev/null || { cat "$dir/serve.log"; exit 1; }
  sleep 0.02
done
t1=$(date +%s%N)
addr=$(grep -o 'imap EN CLARO escuchando en [0-9.:]*' "$dir/serve.log" | awk '{print $NF}')
rss() { awk -v k="$1" '$1==k":"{printf "%.1f MB", $2/1024}' /proc/$pid/status; }
echo "arranque con $n mensajes: $(( (t1 - t0) / 1000000 )) ms"
# El índice de búsqueda se arma en segundo plano la primera vez (aquí, desde cero).
until grep -q 'índice de búsqueda al día' "$dir/serve.log"; do
  kill -0 $pid 2>/dev/null || { cat "$dir/serve.log"; exit 1; }
  sleep 0.2
done
t2=$(date +%s%N)
echo "índice de búsqueda desde cero: $(( (t2 - t1) / 1000000 )) ms, $(du -sm "$dir/data/search.db" | cut -f1) MB en disco (cuerpos: $(du -sm "$dir/data/blobs" | cut -f1) MB)"
echo "RSS tras indexar: $(rss VmRSS); pico al indexar: $(rss VmHWM)"
sleep 3
echo "RSS en reposo: $(rss VmRSS)"
cpu0=$(awk '{print $14+$15}' /proc/$pid/stat)
sleep 10
cpu1=$(awk '{print $14+$15}' /proc/$pid/stat)
echo "CPU en reposo (10 s): $(awk -v a="$cpu0" -v b="$cpu1" -v hz="$(getconf CLK_TCK)" 'BEGIN{printf "%.2f %%", (b-a)/hz/10*100}')"
"$bench" measure "$addr" "$runs"
echo "RSS después: $(rss VmRSS); pico: $(rss VmHWM)"
kill -TERM $pid; wait $pid || true
trap - EXIT
