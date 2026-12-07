#!/usr/bin/env python3
"""IDLE de punta a punta: un cliente en IDLE (IMAP con TLS) y una entrega por SMTP; mide desde que se abre la conexión
SMTP (conservador: incluye toda la transacción) hasta el `* N EXISTS`. Uso: idle_e2e.py <host> <usuario> <clave> <ca.pem> [veces]"""
import smtplib
import socket
import ssl
import sys
import time

host, user, pw, ca = sys.argv[1:5]
n = int(sys.argv[5]) if len(sys.argv) > 5 else 20
ctx = ssl.create_default_context(cafile=ca)
s = ctx.wrap_socket(socket.create_connection((host, 9930)), server_hostname=host)
f = s.makefile("rb")


def line():
    return f.readline().decode("utf-8", "replace").rstrip("\r\n")


def until(tag):
    while True:
        l = line()
        if l.startswith(tag + " "):
            assert " OK " in l, l
            return


line()
s.sendall(f'a LOGIN {user} "{pw}"\r\n'.encode()); until("a")
s.sendall(b"b SELECT INBOX\r\n"); until("b")
times = []
for i in range(n):
    s.sendall(f"i{i} IDLE\r\n".encode())
    assert line().startswith("+"), "IDLE"
    t0 = time.monotonic()
    smtp = smtplib.SMTP(host, 2525, timeout=10)
    smtp.sendmail("remoto@otro.test", [user], f"Subject: idle {i}\r\n\r\nhola\r\n".encode())
    smtp.quit()
    while True:
        l = line()
        if l.endswith(" EXISTS"):
            times.append(time.monotonic() - t0)
            break
    s.sendall(b"DONE\r\n"); until(f"i{i}")
times.sort()
print(f"ok    IDLE de punta a punta ({n} entregas por SMTP): p50 {times[n // 2] * 1000:.1f} ms, "
      f"máx {times[-1] * 1000:.1f} ms (meta ≤ 2000 ms)")
assert times[-1] < 2.0
