#!/usr/bin/env bash
# Carga de la sección 7 con el binario estático real: 7 buzones, 100 sesiones IMAP en IDLE, 20 con FETCH y SEARCH, y
# mensajes de ~20 KB entrando por SMTP (con fsync). Mide RSS (cada segundo y VmHWM), CPU, arranque, reposo y pérdidas.
# Uso: bench/carga.sh [segundos=200] [msg/s=50] [mensajes por buzón=2000] [minutos de reposo=10]
set -euo pipefail
cd "$(dirname "$0")/.."
secs=${1:-200} rate=${2:-50} per=${3:-2000} idle_min=${4:-10}
bin=${QM_BIN:-target/x86_64-unknown-linux-musl/release/quantum-mail}
bench=target/release/examples/bench-imap
dir=$PWD/target/bench-carga
[[ -x $bin ]] || { echo "falta $bin (scripts/build-musl.sh)"; exit 1; }
cargo build -j "${JOBS:-4}" -q --release -p qm-imap --example bench-imap
rm -rf "$dir"; mkdir -p "$dir"
"$bench" fill7 "$dir/data" "$per"
cat >"$dir/qm.toml" <<CONF
hostname = "mx.correo.test"
data_dir = "$dir/data"
[smtp]
listen = ["127.0.0.1:0"]
verify = false
[imap]
listen_plain = ["127.0.0.1:0"]
max_connections_per_ip = 300
[limits]
connections_per_ip = 100
messages_per_ip_per_minute = 100000
messages_per_sender_per_minute = 100000
[dns]
servers = ["127.0.0.1:9"]
CONF
echo "binario: $(stat -c %s "$bin" | awk '{printf "%.1f MB", $1/1048576}') ($bin)"
t0=$(date +%s%N)
# Como en un servidor pequeño (2 vCPU): el servidor en dos núcleos; el generador de carga en otros.
QM_LOG=${QM_LOG:-info} taskset -c 0,1 "$bin" serve --config "$dir/qm.toml" 2>"$dir/serve.log" &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
until grep -q 'quantum-mail listo' "$dir/serve.log"; do
  kill -0 $pid 2>/dev/null || { cat "$dir/serve.log"; exit 1; }
  sleep 0.01
done
t1=$(date +%s%N)
echo "arranque hasta aceptar conexiones: $(( (t1 - t0) / 1000000 )) ms (7 buzones, $((per * 7)) mensajes)"
imap=$(grep -o 'imap EN CLARO escuchando en [0-9.:]*' "$dir/serve.log" | awk '{print $NF}')
smtp=$(grep -o 'smtp escuchando en [0-9.:]*' "$dir/serve.log" | awk '{print $NF}')
until grep -q 'índice de búsqueda al día' "$dir/serve.log"; do sleep 0.2; done
kb() { awk -v k="$1" '$1==k":"{print $2}' /proc/$pid/status; }
cpu() { awk '{print $14+$15}' /proc/$pid/stat; }
hz=$(getconf CLK_TCK)
# Muestreo de RSS durante la carga.
( while kill -0 $pid 2>/dev/null; do echo "$(date +%s) $(kb VmRSS)"; sleep 1; done ) >"$dir/rss.log" &
sampler=$!
taskset -c 2-7 "$bench" load "$imap" "$smtp" "$secs" "$rate" >"$dir/load.log" 2>&1 &
lp=$!
until grep -q 'carga estable' "$dir/load.log"; do kill -0 $lp 2>/dev/null || { cat "$dir/load.log"; exit 1; }; sleep 0.2; done
c0=$(cpu); l0=$(date +%s%N)
until grep -q 'fin del envío' "$dir/load.log"; do kill -0 $lp 2>/dev/null || { cat "$dir/load.log"; exit 1; }; sleep 0.2; done
c1=$(cpu); l1=$(date +%s%N)
wait $lp
grep -v 'carga estable\|fin del envío' "$dir/load.log"
echo "CPU con la carga estable (100 IDLE + 20 FETCH/SEARCH + SMTP): $(awk -v a="$c0" -v b="$c1" -v hz="$hz" -v t="$(( (l1 - l0) / 1000000 ))" 'BEGIN{printf "%.1f %% de un núcleo (de 200 %% disponibles)", (b-a)/hz/(t/1000)*100}')"
echo "RSS bajo carga: máx muestreado $(awk '{if($2>m)m=$2}END{printf "%.1f MB", m/1024}' "$dir/rss.log"); VmHWM $(awk -v k=$(kb VmHWM) 'BEGIN{printf "%.1f MB", k/1024}')"
if [[ $idle_min == 0 ]]; then kill -TERM $pid; wait $pid || true; trap - EXIT; exit 0; fi
echo "reposo: $idle_min min sin tráfico…"
sleep 60
c0=$(cpu)
sleep $(( idle_min * 60 - 60 ))
c1=$(cpu)
echo "CPU en reposo ($(( idle_min - 1 )) min tras 1 min de calma): $(awk -v a="$c0" -v b="$c1" -v hz="$hz" -v t="$(( (idle_min - 1) * 60 ))" 'BEGIN{printf "%.3f %% de un núcleo", (b-a)/hz/t*100}')"
echo "RSS en reposo tras $idle_min min: $(awk -v k=$(kb VmRSS) 'BEGIN{printf "%.1f MB", k/1024}'); VmHWM $(awk -v k=$(kb VmHWM) 'BEGIN{printf "%.1f MB", k/1024}')"
kill $sampler 2>/dev/null || true
grep -cE ' ERROR | WARN ' "$dir/serve.log" | xargs echo "líneas ERROR/WARN en el log:"
kill -TERM $pid; wait $pid || true
trap - EXIT
