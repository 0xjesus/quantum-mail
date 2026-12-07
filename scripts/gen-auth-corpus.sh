#!/usr/bin/env bash
# Regenera crates/qm-smtp/tests/auth-corpus con dkimpy (herramienta independiente) dentro de un contenedor.
# Las llaves privadas viven solo dentro del contenedor y se descartan.
set -euo pipefail
cd "$(dirname "$0")/.."
out=crates/qm-smtp/tests/auth-corpus
rm -rf "$out"
mkdir -p "$out"
docker run --rm -u 0 -v "$PWD/scripts:/scripts:ro" -v "$PWD/$out:/out" debian:bookworm-slim bash -c '
  set -e
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends python3-dkim python3-authres python3-nacl python3-dnspython openssl >/dev/null
  python3 /scripts/gen-auth-corpus.py /out
  chown -R '"$(id -u):$(id -g)"' /out
'
ls "$out" | wc -l
