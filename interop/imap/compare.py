#!/usr/bin/env python3
"""Compara dos cuentas IMAP carpeta por carpeta: número de mensajes y, por Message-ID, sha256 del mensaje
completo, banderas (sin \\Recent) y fecha interna. Uso: compare.py h1 p1 u1 c1 h2 p2 u2 c2 carpeta [carpeta...]"""
import hashlib, imaplib, re, sys

def snapshot(host, port, user, pw, folders):
    c = imaplib.IMAP4(host, int(port))
    c.login(user, pw)
    sep = c.list()[1][0].decode().split('"')[1]
    out = {}
    for f in folders:
        typ, d = c.select('"' + f.replace("/", sep) + '"', readonly=True)
        assert typ == "OK", (user, f, d)
        n = int(d[0])
        msgs = {}
        if n:
            typ, data = c.fetch("1:*", "(FLAGS INTERNALDATE BODY.PEEK[])")
            for item in data:
                if not isinstance(item, tuple):
                    continue
                meta, raw = item[0].decode(), item[1]
                flags = sorted(x for x in re.search(r"FLAGS \(([^)]*)\)", meta).group(1).split() if x != "\\Recent")
                date = re.search(r'INTERNALDATE "([^"]+)"', meta).group(1)
                mid = re.search(rb"(?im)^Message-ID:\s*(\S+)", raw).group(1).decode()
                msgs[mid] = (hashlib.sha256(raw).hexdigest(), flags, imaplib.Internaldate2tuple(f'INTERNALDATE "{date}"'.encode()))
        out[f] = (n, msgs)
    c.logout()
    return out

a = snapshot(*sys.argv[1:5], sys.argv[9:])
b = snapshot(*sys.argv[5:9], sys.argv[9:])
bad = 0
total = 0
for f in sys.argv[9:]:
    (na, ma), (nb, mb) = a[f], b[f]
    total += na
    if na != nb:
        print(f"MAL   {f}: {na} frente a {nb} mensajes"); bad += 1
    for mid, (h, fl, dt) in ma.items():
        o = mb.get(mid)
        if o is None:
            print(f"MAL   {f}: falta {mid}"); bad += 1
        elif o[0] != h:
            print(f"MAL   {f}: {mid} cambió de contenido"); bad += 1
        elif o[1] != fl:
            print(f"MAL   {f}: {mid} banderas {fl} → {o[1]}"); bad += 1
        elif o[2] != dt:
            print(f"MAL   {f}: {mid} fecha {dt} → {o[2]}"); bad += 1
        if bad > 20:
            sys.exit(1)
if bad:
    sys.exit(1)
print(f"ok    {total} mensajes en {len(sys.argv) - 9} carpetas: mismos conteos, sha256, banderas y fechas")
