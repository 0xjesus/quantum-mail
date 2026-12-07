#!/usr/bin/env python3
"""Genera el corpus de autenticación (SPF, DKIM, DMARC, ARC) con una herramienta independiente (dkimpy).

Corre dentro de un contenedor (ver scripts/gen-auth-corpus.sh). Las llaves privadas se crean en un directorio temporal
y se descartan: al repo solo van los mensajes firmados, la zona DNS de prueba (llaves PÚBLICAS) y los veredictos
esperados, que salen de cómo se construyó cada caso (RFC 7208, 6376, 7489, 8617), no de quantum-mail.
"""
import base64
import os
import subprocess
import sys
import tempfile

import dkim
import nacl.signing

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
tmp = tempfile.mkdtemp()

IP_OK = "192.0.2.10"  # autorizada por SPF en la mayoría de los dominios
IP_MALA = "198.51.100.7"  # no autorizada
IP_REENVIO = "203.0.113.5"
IP_LISTA = "203.0.113.6"

zone = []  # (nombre, tipo, valor)
servfail = []


def rec(name, kind, value):
    zone.append((name, kind, value))


def rsa_key(name):
    path = os.path.join(tmp, name + ".pem")
    subprocess.run(["openssl", "genrsa", "-out", path, "2048"], check=True, capture_output=True)
    der = subprocess.run(["openssl", "rsa", "-in", path, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    return open(path, "rb").read(), base64.b64encode(der).decode()


def ed_key():
    sk = nacl.signing.SigningKey.generate()
    return base64.b64encode(bytes(sk)), base64.b64encode(bytes(sk.verify_key)).decode()


# ---- llaves y zona ----
RSA_PASS, RSA_PASS_PUB = rsa_key("pass")
ED_PASS, ED_PASS_PUB = ed_key()
RSA_MAILPASS, RSA_MAILPASS_PUB = rsa_key("mailpass")
RSA_STRICT, RSA_STRICT_PUB = rsa_key("strict")
RSA_REENVIO, RSA_REENVIO_PUB = rsa_key("reenvio")
RSA_LISTA, RSA_LISTA_PUB = rsa_key("lista")

rec("r1._domainkey.pass.test", "TXT", f"v=DKIM1; k=rsa; p={RSA_PASS_PUB}")
rec("e1._domainkey.pass.test", "TXT", f"v=DKIM1; k=ed25519; p={ED_PASS_PUB}")
rec("revocada._domainkey.pass.test", "TXT", "v=DKIM1; k=rsa; p=")
servfail.append("caida._domainkey.pass.test")
rec("r1._domainkey.mail.pass.test", "TXT", f"v=DKIM1; k=rsa; p={RSA_MAILPASS_PUB}")
rec("r1._domainkey.mail.strict.test", "TXT", f"v=DKIM1; k=rsa; p={RSA_STRICT_PUB}")
rec("a1._domainkey.reenvio.test", "TXT", f"v=DKIM1; k=rsa; p={RSA_REENVIO_PUB}")
rec("a1._domainkey.lista.test", "TXT", f"v=DKIM1; k=rsa; p={RSA_LISTA_PUB}")

rec("pass.test", "TXT", f"v=spf1 ip4:{IP_OK} -all")
rec("_dmarc.pass.test", "TXT", "v=DMARC1; p=reject")
rec("mx.pass.test", "TXT", f"v=spf1 ip4:{IP_OK} -all")
rec("soft.test", "TXT", f"v=spf1 ip4:{IP_OK} ~all")
rec("neutral.test", "TXT", "v=spf1 ?all")
rec("nospf.test", "A", IP_OK)
rec("perm.test", "TXT", "v=spf1 -all")
rec("perm.test", "TXT", "v=spf1 +all")
servfail.append("temp.test")
rec("incl.test", "TXT", "v=spf1 include:_spf.pass.test -all")
rec("_spf.pass.test", "TXT", "v=spf1 ip4:192.0.2.0/24 -all")
rec("amech.test", "TXT", "v=spf1 a:smtp.amech.test -all")
rec("smtp.amech.test", "A", IP_OK)
rec("mxmech.test", "TXT", "v=spf1 mx -all")
rec("mxmech.test", "MX", "10 mx.mxmech.test")
rec("mx.mxmech.test", "A", IP_OK)
rec("redir.test", "TXT", "v=spf1 redirect=pass.test")
rec("strict.test", "TXT", f"v=spf1 ip4:{IP_OK} -all")
rec("_dmarc.strict.test", "TXT", "v=DMARC1; p=reject; adkim=s; aspf=s")
rec("quar.test", "TXT", f"v=spf1 ip4:{IP_OK} -all")
rec("_dmarc.quar.test", "TXT", "v=DMARC1; p=quarantine")
rec("_dmarc.org.test", "TXT", "v=DMARC1; p=none; sp=reject")
rec("reenvio.test", "TXT", f"v=spf1 ip4:{IP_REENVIO} -all")
rec("lista.test", "TXT", f"v=spf1 ip4:{IP_LISTA} -all")

KEYS = {
    ("pass.test", "r1"): (RSA_PASS, b"rsa-sha256"),
    ("pass.test", "e1"): (ED_PASS, b"ed25519-sha256"),
    ("pass.test", "nokey"): (RSA_PASS, b"rsa-sha256"),
    ("pass.test", "revocada"): (RSA_PASS, b"rsa-sha256"),
    ("pass.test", "caida"): (RSA_PASS, b"rsa-sha256"),
    ("mail.pass.test", "r1"): (RSA_MAILPASS, b"rsa-sha256"),
    ("mail.strict.test", "r1"): (RSA_STRICT, b"rsa-sha256"),
    ("reenvio.test", "a1"): (RSA_REENVIO, b"rsa-sha256"),
    ("lista.test", "a1"): (RSA_LISTA, b"rsa-sha256"),
}


def message(name, from_addr):
    dom = from_addr.split("@")[1]
    return (
        f"From: Ana <{from_addr}>\r\n"
        "To: sofia@correo.test\r\n"
        f"Subject: caso {name}\r\n"
        "Date: Sat, 05 Dec 2026 10:00:00 +0000\r\n"
        f"Message-ID: <{name}@{dom}>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"Hola, este es el caso {name}.\r\n"
        "Segunda línea con acentos: ñandú.\r\n"
    ).encode()


def sign(msg, domain, selector, canon=(b"relaxed", b"relaxed")):
    key, alg = KEYS[(domain, selector)]
    sig = dkim.sign(
        msg,
        selector.encode(),
        domain.encode(),
        key,
        canonicalize=canon,
        signature_algorithm=alg,
        include_headers=[b"from", b"to", b"subject", b"date", b"message-id"],
    )
    return sig + msg


def seal(msg, domain, ar):
    """Un salto de reenvío: añade Authentication-Results del reenviador y lo sella con ARC."""
    key, alg = KEYS[(domain, "a1")]
    msg = f"Authentication-Results: {domain}; {ar}\r\n".encode() + msg
    headers = dkim.arc_sign(msg, b"a1", domain.encode(), key, domain.encode(), signature_algorithm=alg)
    return b"".join(headers) + msg


def replace(msg, old, new):
    assert old in msg, old
    return msg.replace(old, new, 1)


cases = []


def case(name, msg, ip, helo, mail_from, spf, dkim_res, dmarc, arc, policy="none"):
    path = os.path.join(OUT, f"{len(cases) + 1:02d}-{name}.eml")
    open(path, "wb").write(msg)
    cases.append(dict(file=os.path.basename(path), ip=ip, helo=helo, mail_from=mail_from, spf=spf, dkim=dkim_res,
                      dmarc=dmarc, arc=arc, policy=policy))


# ---- SPF ----
case("spf-pass", message("spf-pass", "ana@pass.test"), IP_OK, "mx.pass.test", "ana@pass.test", "pass", [], "pass", "none", "reject")
case("spf-fail", message("spf-fail", "ana@pass.test"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", [], "fail", "none", "reject")
case("spf-softfail", message("spf-softfail", "ana@soft.test"), IP_MALA, "mx.malo.test", "ana@soft.test", "softfail", [], "none", "none")
case("spf-neutral", message("spf-neutral", "ana@neutral.test"), IP_MALA, "mx.malo.test", "ana@neutral.test", "neutral", [], "none", "none")
case("spf-none", message("spf-none", "ana@nospf.test"), IP_MALA, "mx.malo.test", "ana@nospf.test", "none", [], "none", "none")
case("spf-permerror", message("spf-permerror", "ana@perm.test"), IP_MALA, "mx.malo.test", "ana@perm.test", "permerror", [], "none", "none")
case("spf-temperror", message("spf-temperror", "ana@temp.test"), IP_MALA, "mx.malo.test", "ana@temp.test", "temperror", [], "none", "none")
case("spf-include", message("spf-include", "ana@incl.test"), "192.0.2.55", "mx.incl.test", "ana@incl.test", "pass", [], "none", "none")
case("spf-a", message("spf-a", "ana@amech.test"), IP_OK, "smtp.amech.test", "ana@amech.test", "pass", [], "none", "none")
case("spf-mx", message("spf-mx", "ana@mxmech.test"), IP_OK, "mx.mxmech.test", "ana@mxmech.test", "pass", [], "none", "none")
case("spf-redirect-fail", message("spf-redirect-fail", "ana@redir.test"), IP_MALA, "mx.malo.test", "ana@redir.test", "fail", [], "none", "none")
case("spf-helo-remitente-nulo", message("spf-helo-remitente-nulo", "ana@pass.test"), IP_OK, "mx.pass.test", "", "pass", [], "pass", "none", "reject")

# ---- DKIM ----
m = message("dkim-rsa", "ana@pass.test")
case("dkim-rsa", sign(m, "pass.test", "r1"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["pass"], "pass", "none", "reject")
m = message("dkim-ed25519", "ana@pass.test")
case("dkim-ed25519", sign(m, "pass.test", "e1"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["pass"], "pass", "none", "reject")
m = message("dkim-simple", "ana@pass.test")
case("dkim-simple", sign(m, "pass.test", "r1", (b"simple", b"simple")), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["pass"], "pass", "none", "reject")
m = sign(message("dkim-cuerpo-cambiado", "ana@pass.test"), "pass.test", "r1")
m = replace(m, b"Segunda l", b"Segunda L")
case("dkim-cuerpo-cambiado", m, IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["neutral"], "fail", "none", "reject")
m = sign(message("dkim-asunto-cambiado", "ana@pass.test"), "pass.test", "r1")
m = replace(m, b"Subject: caso", b"Subject: CASO")
case("dkim-asunto-cambiado", m, IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["fail"], "fail", "none", "reject")
m = message("dkim-sin-llave", "ana@pass.test")
case("dkim-sin-llave", sign(m, "pass.test", "nokey"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["permerror"], "fail", "none", "reject")
m = message("dkim-llave-revocada", "ana@pass.test")
case("dkim-llave-revocada", sign(m, "pass.test", "revocada"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["permerror"], "fail", "none", "reject")
m = message("dkim-dns-caido", "ana@pass.test")
case("dkim-dns-caido", sign(m, "pass.test", "caida"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["temperror"], "temperror", "none", "reject")
m = sign(sign(message("dkim-dos-firmas", "ana@pass.test"), "pass.test", "r1"), "pass.test", "nokey")
case("dkim-dos-firmas", m, IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["permerror", "pass"], "pass", "none", "reject")
m = message("dkim-tercero", "ana@pass.test")
case("dkim-tercero", sign(m, "reenvio.test", "a1"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["pass"], "fail", "none", "reject")
m = message("dkim-subdominio-relajado", "ana@pass.test")
case("dkim-subdominio-relajado", sign(m, "mail.pass.test", "r1"), IP_MALA, "mx.malo.test", "ana@pass.test", "fail", ["pass"], "pass", "none", "reject")

# ---- DMARC ----
m = message("dmarc-estricto", "ana@strict.test")
case("dmarc-estricto", sign(m, "mail.strict.test", "r1"), IP_MALA, "mx.malo.test", "ana@strict.test", "fail", ["pass"], "fail", "none", "reject")
case("dmarc-spf-alineado", message("dmarc-spf-alineado", "ana@quar.test"), IP_OK, "mx.quar.test", "ana@quar.test", "pass", [], "pass", "none", "quarantine")
case("dmarc-cuarentena", message("dmarc-cuarentena", "ana@quar.test"), IP_MALA, "mx.malo.test", "ana@quar.test", "fail", [], "fail", "none", "quarantine")
case("dmarc-spf-no-alineado", message("dmarc-spf-no-alineado", "ana@pass.test"), "192.0.2.55", "mx.incl.test", "rebotes@incl.test", "pass", [], "fail", "none", "reject")
case("dmarc-politica-subdominio", message("dmarc-politica-subdominio", "ana@sub.org.test"), IP_MALA, "mx.malo.test", "ana@sub.org.test", "none", [], "fail", "none", "reject")
case("dmarc-p-none", message("dmarc-p-none", "ana@org.test"), IP_MALA, "mx.malo.test", "ana@org.test", "none", [], "fail", "none", "none")

# ---- ARC ----
m = sign(message("arc-lista-de-correo", "ana@pass.test"), "pass.test", "r1")
m = replace(m, b"Subject: caso", b"Subject: [lista] caso")
m = seal(m, "reenvio.test", "dkim=pass header.d=pass.test; spf=pass smtp.mailfrom=pass.test; arc=none")
case("arc-lista-de-correo", m, IP_REENVIO, "mx.reenvio.test", "rebotes@reenvio.test", "pass", ["fail"], "fail", "pass", "reject")

m = sign(message("arc-cambiado-despues", "ana@pass.test"), "pass.test", "r1")
m = seal(m, "reenvio.test", "dkim=pass header.d=pass.test; arc=none")
m = replace(m, b"Segunda l", b"Segunda L")
case("arc-cambiado-despues", m, IP_REENVIO, "mx.reenvio.test", "rebotes@reenvio.test", "pass", ["neutral"], "fail", "fail", "reject")

m = sign(message("arc-dos-saltos", "ana@pass.test"), "pass.test", "r1")
m = replace(m, b"Subject: caso", b"Subject: [a] caso")
m = seal(m, "reenvio.test", "dkim=pass header.d=pass.test; arc=none")
m = seal(m, "lista.test", "dkim=fail header.d=pass.test; arc=pass")
case("arc-dos-saltos", m, IP_LISTA, "mx.lista.test", "rebotes@lista.test", "pass", ["fail"], "fail", "pass", "reject")

m = sign(message("arc-sello-roto", "ana@pass.test"), "pass.test", "r1")
m = seal(m, "reenvio.test", "dkim=pass header.d=pass.test; arc=none")
i = m.index(b"ARC-Seal:")
j = m.index(b" b=", i) + 3
m = m[:j] + (b"A" if m[j:j + 1] != b"A" else b"B") + m[j + 1:]
case("arc-sello-roto", m, IP_REENVIO, "mx.reenvio.test", "rebotes@reenvio.test", "pass", ["pass"], "pass", "fail", "reject")

m = sign(message("arc-sin-cambios", "ana@pass.test"), "pass.test", "r1")
m = seal(m, "reenvio.test", "dkim=pass header.d=pass.test; arc=none")
case("arc-sin-cambios", m, IP_REENVIO, "mx.reenvio.test", "rebotes@reenvio.test", "pass", ["pass"], "pass", "pass", "reject")


def q(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


with open(os.path.join(OUT, "zone.toml"), "w") as f:
    f.write("# Zona DNS de prueba del corpus (solo llaves públicas). Generada por scripts/gen-auth-corpus.sh.\n")
    f.write("servfail = [" + ", ".join(q(s) for s in servfail) + "]\n\n")
    for name, kind, value in zone:
        f.write(f"[[record]]\nname = {q(name)}\ntype = {q(kind)}\nvalue = {q(value)}\n\n")

with open(os.path.join(OUT, "cases.toml"), "w") as f:
    f.write("# Veredictos esperados (por construcción, según los RFC). Generado por scripts/gen-auth-corpus.sh.\n\n")
    for c in cases:
        f.write("[[case]]\n")
        for k in ["file", "ip", "helo", "mail_from", "spf"]:
            f.write(f"{k} = {q(c[k])}\n")
        f.write("dkim = [" + ", ".join(q(x) for x in c["dkim"]) + "]\n")
        for k in ["dmarc", "policy", "arc"]:
            f.write(f"{k} = {q(c[k])}\n")
        f.write("\n")

print(f"{len(cases)} casos en {OUT}")
