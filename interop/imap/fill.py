#!/usr/bin/env python3
"""Llena una cuenta IMAP con mensajes sintéticos: varias carpetas, banderas, palabras clave y fechas internas
distintas. Uso: fill.py host port usuario clave n"""
import imaplib, random, sys, time

host, port, user, pw, n = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5])
rnd = random.Random(7)
FOLDERS = ["INBOX", "Archivo", "Archivo/2025", "Proyectos", "Con espacio"]
FLAGS = ["\\Seen", "\\Flagged", "\\Answered", "\\Draft", "$Etiqueta", "$Factura"]
words = "hola factura cuenta reunión mañana proyecto envío correo prueba servidor año niño café".split()

c = imaplib.IMAP4(host, port)
c.login(user, pw)
sep = c.list()[1][0].decode().split('"')[1]
for f in FOLDERS[1:]:
    c.create('"' + f.replace("/", sep) + '"')
for i in range(n):
    f = FOLDERS[i % len(FOLDERS)].replace("/", sep)
    body = "\r\n".join(" ".join(rnd.choice(words) for _ in range(rnd.randint(3, 14))) for _ in range(rnd.randint(1, 40)))
    att = ""
    if i % 7 == 0:
        blob = bytes(rnd.getrandbits(8) for _ in range(rnd.randint(200, 6000)))
        import base64
        b64 = base64.encodebytes(blob).decode().replace("\n", "\r\n")
        msg = (
            f"From: Origen <origen@example.test>\r\nTo: destino@example.test\r\nSubject: =?UTF-8?Q?adjunto_n=C3=BAmero_{i}?=\r\n"
            f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime(1_600_000_000 + i * 7919))}\r\n"
            f"Message-ID: <sync-{i}@example.test>\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\nContent-Type: text/plain; charset=utf-8\r\n"
            f"Content-Transfer-Encoding: 8bit\r\n\r\n{body}\r\n--b{i}\r\nContent-Type: application/octet-stream\r\n"
            f"Content-Disposition: attachment; filename=\"d{i}.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}--b{i}--\r\n"
        )
    else:
        msg = (
            f"From: Origen <origen@example.test>\r\nTo: destino@example.test\r\nSubject: mensaje {i} {rnd.choice(words)}\r\n"
            f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime(1_600_000_000 + i * 7919))}\r\n"
            f"Message-ID: <sync-{i}@example.test>\r\nContent-Type: text/plain; charset=utf-8\r\n"
            f"Content-Transfer-Encoding: 8bit\r\n\r\n{body}\r\n"
        )
    flags = " ".join(x for x in FLAGS if rnd.random() < 0.3)
    when = imaplib.Time2Internaldate(1_500_000_000 + rnd.randint(0, 250_000_000))
    typ, _ = c.append('"' + f + '"', f"({flags})", when, msg.encode())
    assert typ == "OK", (i, typ)
c.logout()
print(f"ok    {n} mensajes en {user}")
