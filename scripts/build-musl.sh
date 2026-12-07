#!/usr/bin/env bash
# Binario estático (musl) dentro de rust:alpine, igual en la laptop y en CI. Uso: scripts/build-musl.sh [jobs]
set -euo pipefail
cd "$(dirname "$0")/.."
jobs="${1:-4}"
mkdir -p "$HOME/.cargo/registry" target
docker run --rm -u "$(id -u):$(id -g)" -e CARGO_HOME=/cargo -v "$HOME/.cargo/registry:/cargo/registry" \
  -v "$PWD:/src" -w /src rust:1.100-alpine \
  sh -c "cargo build -j $jobs --release --locked --target x86_64-unknown-linux-musl -p quantum-mail -p qm-testkit"
scripts/check-static.sh target/x86_64-unknown-linux-musl/release/quantum-mail
