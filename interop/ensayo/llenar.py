#!/usr/bin/env python3
"""Datos de ensayo para el servidor anterior (sintéticos): por cuenta, carpetas como las de hoy y alguna propia,
banderas, palabras clave, fechas internas repartidas en dos años, adjuntos y, en la cuenta grande, uno de 20 MB.
Uso: llenar.py host ca cuenta clave n [--grande]
     llenar.py host ca cuenta clave cambios   (nuevos, banderas y borrados, para probar el espejo incremental)"""
import base64, imaplib, random, ssl, sys, time

host, ca, user, pw, n = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
grande = "--grande" in sys.argv
ctx = ssl.create_default_context(cafile=ca)
c = imaplib.IMAP4_SSL(host, 993, ssl_context=ctx)
c.login(user, pw)
rnd = random.Random(hash(user) & 0xFFFF)
WORDS = ("hola factura cuenta reunión mañana proyecto envío correo pedido cliente pago contrato entrega "
         "año niño café señal acción revisión propuesta Toluca impresión pieza modelo cotización").split()
FOLDERS = ["INBOX", "INBOX", "INBOX", "Sent Items", "Archive", "Drafts", "Junk Mail", "Deleted Items",
           "Proyectos/2026", "Clientes/Ñandú & Cía"]
FLAGS = [(), ("\\Seen",), ("\\Seen",), ("\\Seen", "\\Answered"), ("\\Flagged",), ("\\Seen", "$Factura"), ("Pendiente",)]


def q(name):
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def utf7(s):
    out, buf = [], ""
    def flush():
        nonlocal buf
        if buf:
            b = base64.b64encode(buf.encode("utf-16-be")).decode().rstrip("=").replace("/", ",")
            out.append("&" + b + "-")
            buf = ""
    for ch in s:
        if 0x20 <= ord(ch) <= 0x7e:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf += ch
    flush()
    return "".join(out)


def message(i, size_extra=0):
    date = 1_733_000_000 + rnd.randint(0, 2 * 365 * 86400)
    subj = " ".join(rnd.choice(WORDS) for _ in range(rnd.randint(2, 7)))
    body = "\r\n".join(" ".join(rnd.choice(WORDS) for _ in range(rnd.randint(4, 16))) for _ in range(rnd.randint(2, 30)))
    hdr = (f"From: Persona {i} <persona{i}@remoto.test>\r\nTo: {user}\r\n"
           f"Subject: =?UTF-8?B?{base64.b64encode(subj.encode()).decode()}?=\r\n"
           f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime(date))}\r\n"
           f"Message-ID: <{user.split('@')[0]}-{i}-{rnd.getrandbits(32)}@remoto.test>\r\nMIME-Version: 1.0\r\n")
    if size_extra or i % 9 == 0:
        blob = rnd.randbytes(size_extra or rnd.randint(2_000, 300_000))
        b64 = base64.encodebytes(blob).decode().replace("\n", "\r\n")
        raw = (hdr + f"Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n"
               "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + body +
               f"\r\n--b{i}\r\nContent-Type: application/pdf; name=\"cotización-{i}.pdf\"\r\n"
               "Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment\r\n\r\n" + b64 + f"--b{i}--\r\n")
    else:
        raw = hdr + "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + body + "\r\n"
    return raw.encode(), date


def append(folder, raw, date, flags):
    d = imaplib.Time2Internaldate(date)
    typ, r = c.append(q(utf7(folder)), "(" + " ".join(flags) + ")" if flags else None, d, raw)
    assert typ == "OK", r


if n == "cambios":
    # 20 nuevos en INBOX, banderas en 10 y 5 borrados, como un día normal en el servidor anterior.
    for i in range(20):
        raw, date = message(100_000 + i)
        append("INBOX", raw, date, ())
    c.select("INBOX")
    typ, d = c.uid("SEARCH", None, "ALL")
    uids = d[0].split()
    for u in uids[:10]:
        c.uid("STORE", u, "+FLAGS", "(\\Seen \\Flagged)")
    for u in uids[10:15]:
        c.uid("STORE", u, "+FLAGS", "(\\Deleted)")
    c.expunge()
    c.logout()
    print(f"cambios en {user}: 20 nuevos, 10 con banderas, 5 borrados")
    sys.exit(0)

n = int(n)
for f in FOLDERS:
    if f not in ("INBOX", "Sent Items", "Archive", "Drafts", "Junk Mail", "Deleted Items"):
        c.create(q(utf7(f)))
        c.subscribe(q(utf7(f)))
total = 0
for i in range(n):
    raw, date = message(i)
    append(rnd.choice(FOLDERS), raw, date, rnd.choice(FLAGS))
    total += len(raw)
if grande:
    raw, date = message(999_999, size_extra=20 * 1024 * 1024)
    append("INBOX", raw, date, ("\\Seen",))
    total += len(raw)
c.logout()
print(f"{user}: {n + grande} mensajes, {total / 1e6:.1f} MB")
