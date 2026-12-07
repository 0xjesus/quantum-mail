# Tareas de quantum-mail. Compila con pocos jobs: la laptop es compartida.
jobs := env_var_or_default("QM_JOBS", "4")
musl := "x86_64-unknown-linux-musl"

default:
    @just --list

# Formato, clippy y pruebas: lo mismo que CI.
check: fmt-check clippy test deny deny-selftest

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy -j {{jobs}} --workspace --all-targets -- -D warnings

test:
    cargo test -j {{jobs}} --workspace

deny:
    cargo deny check

# Prueba que la política de licencias rechaza AGPL, GPL, LGPL, SSPL y sieve-rs.
deny-selftest:
    scripts/deny-selftest.sh

# Binario estático (musl) dentro de un contenedor Alpine: no toca el sistema.
build-musl:
    scripts/build-musl.sh {{jobs}}

# Levanta Postfix, Dovecot y Mailpit y comprueba que responden.
test-interop:
    scripts/interop-smoke.sh

interop-down:
    docker compose -f interop/compose.yaml down -t 2

# Interoperabilidad SMTP completa: swaks (47 casos), Postfix 10 000, carga con smtp-source y testssl.sh.
test-interop-smtp:
    scripts/interop-smtp.sh todo

# Interoperabilidad IMAP: imaptest 10 min, imapsync 5000 ida y vuelta, mbsync, suite del MCP y testssl.sh.
test-interop-imap:
    scripts/interop-smtp.sh preparar
    scripts/interop-imap.sh todo

# Rendimiento IMAP con 50 000 mensajes (SELECT, FETCH, SEARCH, memoria).
bench-imap n="50000":
    bench/imap.sh {{n}} 20

# Fuzzing de las sesiones SMTP e IMAP y de sus analizadores (segundos por objetivo; el plan pide 600).
fuzz secs="600":
    #!/usr/bin/env bash
    set -euo pipefail
    cd fuzz
    for t in smtp_session smtp_parsers imap_session imap_parsers; do
      cargo +nightly fuzz run -O --target x86_64-unknown-linux-gnu $t -- -max_total_time={{secs}} -rss_limit_mb=1024 -max_len=8192 -print_final_stats=1
    done

# Regenera el corpus de autenticación con dkimpy (las llaves privadas no salen del contenedor).
auth-corpus:
    scripts/gen-auth-corpus.sh
