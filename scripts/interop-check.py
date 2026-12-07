#!/usr/bin/env python3
"""Revisa lo que quedó guardado tras las pruebas de interoperabilidad SMTP. Uso: interop-check.py <swaks|postfix|testssl> <out>"""
import email.parser
import json
import os
import sys

mode, out = sys.argv[1], sys.argv[2]
parser = email.parser.BytesHeaderParser()


def load(d):
    msgs = []
    for f in sorted(os.listdir(os.path.join(out, d))):
        raw = open(os.path.join(out, d, f), "rb").read()
        msgs.append((raw, parser.parsebytes(raw)))
    return msgs


def fail(msg):
    print("MAL   " + msg)
    sys.exit(1)


if mode == "swaks":
    boxes = {"inbox": load("swaks-inbox"), "junk": load("swaks-junk"), "ana": load("swaks-ana")}
    subjects = {k: [str(h.get("Subject", "")) for _, h in v] for k, v in boxes.items()}
    expected = [line.split(" ", 1) for line in open(os.path.join(out, "swaks-expected.txt")).read().splitlines() if line]
    for where, subj in expected:
        n = subjects[where].count(subj)
        if n != 1:
            fail(f"{subj}: {n} copias en {where} (se esperaba 1)")
    wanted = {s for _, s in expected}
    for where, subs in subjects.items():
        for s in subs:
            if s.startswith("swaks-") and s not in wanted:
                fail(f"llegó algo que no debía: {s} en {where}")
            if s == "inyectado":
                fail("el mensaje de contrabando se convirtió en un mensaje aparte")
    for raw, h in boxes["inbox"] + boxes["junk"] + boxes["ana"]:
        if not raw.startswith(b"Return-Path: <"):
            fail(f"{h['Subject']}: no empieza con Return-Path")
        if b"\r\nAuthentication-Results: mx.correo.test;" not in raw:
            fail(f"{h['Subject']}: sin Authentication-Results")
    by = {str(h.get("Subject", "")): raw for raw, h in boxes["inbox"] + boxes["junk"]}

    def get(suffix):
        return next(raw for s, raw in by.items() if s.endswith(suffix))

    checks = [
        ("helo saneado en Received", b"Received: from raroprueba (" in get("-helo-con-caracteres-raros")),
        ("protocolo SMTP con HELO", b"with SMTP id" in get("-protocolo-smtp-helo")),
        ("STARTTLS anotado", b"with ESMTPS id" in get("-starttls-verificado") and b"(using tls TLSv1.3" in get("-starttls-verificado")),
        ("DMARC con p=reject va a Junk", b"dmarc=fail policy.dmarc=reject" in get("-dmarc-falla-va-a-junk")),
        ("SPF pass desde la red de pruebas", b"spf=pass smtp.mailfrom=ana@remoto.test" in get("-entrega-simple")),
        ("contrabando queda dentro del primer mensaje", b"MAIL FROM:<jefe@correo.test>" in get("-contrabando")),
        ("remitente nulo", get("-remitente-nulo").startswith(b"Return-Path: <>\r\n")),
        ("cuerpo 8bit intacto", "ñandú".encode() in get("-cuerpo-8bit")),
    ]
    for name, ok in checks:
        if not ok:
            fail(name)
    total = sum(len(v) for v in boxes.values())
    print(f"ok    lo guardado coincide: {total} mensajes en su carpeta, nada de más, {len(checks)} revisiones de cabeceras")

elif mode == "postfix":
    src = os.path.join(out, "p10k-src")
    originals = {}
    for f in os.listdir(src):
        raw = open(os.path.join(src, f), "rb").read()
        lines = raw.split(b"\r\n")
        if b"\n" in raw.replace(b"\r\n", b"") or b"\r" in raw.replace(b"\r\n", b"") or max(map(len, lines)) > 998:
            fail(f"{f}: el original no es RFC 5322 válido (CR/LF sueltos o líneas > 998); arreglar el generador")
        originals[str(parser.parsebytes(raw)["Message-ID"])] = raw
    stored = load("p10k-export")
    seen = {}
    for raw, h in stored:
        mid = str(h["Message-ID"])
        seen[mid] = seen.get(mid, 0) + 1
        o = originals.get(mid)
        if o is None:
            fail(f"mensaje desconocido {mid}")
        if not raw.endswith(o):
            fail(f"{mid}: el cuerpo no es idéntico byte a byte al enviado")
    dups = [m for m, n in seen.items() if n > 1]
    missing = [m for m in originals if m not in seen]
    if dups or missing:
        fail(f"{len(missing)} faltan, {len(dups)} duplicados")
    print(f"ok    Postfix entregó {len(stored)} de {len(originals)}: todos presentes, sin duplicados, cada original intacto al final del guardado")

elif mode == "testssl":
    name = sys.argv[3]
    data = json.load(open(os.path.join(out, f"testssl-{name}.json")))
    by = {f["id"]: f for f in data}
    caps = [f["finding"] for f in data if f["id"].startswith("grade_cap_reason")]
    starttls_cap_only = bool(caps) and all("STARTTLS is prone to MITM downgrade" in c for c in caps)
    high = []
    for f in data:
        if f.get("severity") not in ("HIGH", "CRITICAL"):
            continue
        # La nota tope "T" que testssl.sh pone a TODO servicio con STARTTLS no es un hallazgo de la configuración:
        # en el puerto 25 STARTTLS es obligatorio (RFC 3207/8314). Solo se exime si es su ÚNICA causa.
        if f["id"] == "overall_grade" and name == "starttls" and starttls_cap_only:
            continue
        high.append(f)
    proto = {k: by[k]["finding"] for k in ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3") if k in by}
    print(f"      [{name}] protocolos:", ", ".join(f"{k}={v}" for k, v in proto.items()))
    grade = by.get("overall_grade", {}).get("finding", "?")
    score = by.get("final_score", {}).get("finding", "?")
    print(f"      [{name}] nota {grade} (puntaje {score})" + (" — tope por usar STARTTLS: " + caps[0][:90] + "…" if caps else ""))
    for f in data:
        if f.get("severity") == "MEDIUM":
            print(f"      [{name}] medio: {f['id']}: {f['finding']}")
    if high:
        for f in high:
            print(f"      [{name}] ALTO: {f['id']}: {f['finding']}")
        fail(f"testssl.sh [{name}]: {len(high)} hallazgos altos o críticos")
    print(f"ok    testssl.sh [{name}]: 0 hallazgos altos o críticos ({len(data)} revisiones)")
