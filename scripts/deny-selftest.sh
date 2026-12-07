#!/usr/bin/env bash
# Prueba que deny.toml rechaza dependencias con licencias prohibidas (AGPL, GPL, LGPL, SSPL)
# y el crate sieve-rs por nombre, y que acepta una dependencia MIT (control).
# Usa crates de ensayo locales: no descarga nada de terceros.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cfg="$root/deny.toml"
cases="$root/tests/deny-selftest/cases"
fail=0
check() { # caso esperado(pass|fail) chequeo [motivo esperado en la salida]
  local c="$1" want="$2" what="$3" reason="${4:-}" out got
  if out=$(cargo deny --manifest-path "$cases/$c/Cargo.toml" --config "$cfg" check "$what" 2>&1); then got=pass; else got=fail; fi
  if [[ "$got" == "$want" ]] && { [[ -z "$reason" ]] || grep -q "$reason" <<<"$out"; }; then
    echo "ok    $c ($what): $got ${reason:+[$reason]}"
  else
    echo "MAL   $c ($what): esperado $want ${reason:+[$reason]}, salió $got"; echo "$out" | tail -5; fail=1
  fi
}
check control-mit pass licenses
check control-mit pass bans
for c in gpl gpl2 agpl lgpl sspl; do check "$c" fail licenses "error\\[rejected\\]"; done
check sieve fail bans "explicitly banned"
rm -rf "$cases"/*/target "$cases"/*/Cargo.lock
exit $fail
