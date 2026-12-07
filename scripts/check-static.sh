#!/usr/bin/env bash
# Falla si el binario dado no está enlazado de forma estática.
set -euo pipefail
bin="$1"
desc="$(file -b "$bin")"
echo "$desc"
if ! grep -qE 'statically linked|static-pie linked' <<<"$desc"; then echo "MAL: $bin no es estático"; exit 1; fi
if ldd "$bin" >/dev/null 2>&1 && ! ldd "$bin" 2>&1 | grep -qE 'not a dynamic|statically linked'; then
  echo "MAL: ldd encontró bibliotecas dinámicas"; ldd "$bin"; exit 1
fi
echo "ok    binario estático ($(stat -c %s "$bin") bytes)"
