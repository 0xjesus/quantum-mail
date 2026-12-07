#!/usr/bin/env bash
# Genera vectores de hashes de contraseña con herramientas independientes (no con quantum-mail).
# Contraseñas sintéticas. Salida: crates/qm-auth/tests/vectors/hashes.tsv (esquema, contraseña, hash).
set -euo pipefail
out="$(cd "$(dirname "$0")/.." && pwd)/crates/qm-auth/tests/vectors/hashes.tsv"
docker run --rm -i debian:bookworm-slim bash -s > "$out" <<'IN'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq argon2 apache2-utils whois openssl python3 >/dev/null 2>&1
P1='contraseña-de-prueba-1'
P2='Otra Clave #2 ñ'
emit() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }
for P in "$P1" "$P2"; do
  emit argon2id "$P" "$(printf %s "$P" | argon2 'saltsaltsalt1234' -id -t 2 -m 15 -p 1 -e)"
  emit argon2i  "$P" "$(printf %s "$P" | argon2 'saltsaltsalt5678' -i -t 3 -m 12 -p 2 -e)"
  emit argon2d  "$P" "$(printf %s "$P" | argon2 'saltsaltsalt9012' -d -t 2 -m 12 -p 1 -e)"
  emit bcrypt-2y "$P" "$(htpasswd -nbB -C 6 u "$P" | cut -d: -f2)"
  emit bcrypt-2b "$P" "$(mkpasswd -m bcrypt -R 6 "$P")"
  emit sha512-crypt "$P" "$(openssl passwd -6 -salt 'sal512' "$P")"
  emit sha512-crypt-rounds "$P" "$(mkpasswd -m sha512crypt -R 7000 -S 'salrounds' "$P")"
  emit sha256-crypt "$P" "$(openssl passwd -5 -salt 'sal256' "$P")"
  emit md5-crypt "$P" "$(openssl passwd -1 -salt 'salmd5' "$P")"
  P="$P" python3 - <<'PY'
import base64, hashlib, os, crypt
P = os.environ["P"].encode()
b64 = lambda b: base64.b64encode(b).decode()
b64n = lambda b: base64.b64encode(b).decode().rstrip("=")
out = []
salt = b"sal-de-ldap"
out.append(("ldap-sha", "{SHA}" + b64(hashlib.sha1(P).digest())))
out.append(("ldap-ssha", "{SSHA}" + b64(hashlib.sha1(P + salt).digest() + salt)))
out.append(("ldap-sha256", "{SHA256}" + b64(hashlib.sha256(P).digest())))
out.append(("ldap-ssha256", "{SSHA256}" + b64(hashlib.sha256(P + salt).digest() + salt)))
out.append(("ldap-sha512", "{SHA512}" + b64(hashlib.sha512(P).digest())))
out.append(("ldap-ssha512", "{SSHA512}" + b64(hashlib.sha512(P + salt).digest() + salt)))
out.append(("ldap-md5", "{MD5}" + b64(hashlib.md5(P).digest())))
out.append(("ldap-smd5", "{SMD5}" + b64(hashlib.md5(P + salt).digest() + salt)))
out.append(("ldap-crypt", "{CRYPT}" + crypt.crypt(P.decode(), "$6$cryptsal$")))
out.append(("ldap-plain", "{PLAIN}" + P.decode()))
s = b"scryptsalt123456"
out.append(("scrypt-phc", "$scrypt$ln=10,r=8,p=1$%s$%s" % (b64n(s), b64n(hashlib.scrypt(P, salt=s, n=1024, r=8, p=1, dklen=32)))))
s = b"pbkdf2salt123456"
out.append(("pbkdf2-sha256-phc", "$pbkdf2-sha256$i=10000,l=32$%s$%s" % (b64n(s), b64n(hashlib.pbkdf2_hmac("sha256", P, s, 10000, 32)))))
out.append(("pbkdf2-sha512-phc", "$pbkdf2-sha512$i=5000,l=64$%s$%s" % (b64n(s), b64n(hashlib.pbkdf2_hmac("sha512", P, s, 5000, 64)))))
for k, v in out:
    print("%s\t%s\t%s" % (k, P.decode(), v))
PY
done
IN
wc -l "$out"
