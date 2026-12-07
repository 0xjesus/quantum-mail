#!/usr/bin/env python3
"""Genera N mensajes sintéticos de ~SIZE bytes en un directorio (uno por archivo .eml).
Uso: gen-messages.py <dir> <n> [size]"""
import base64, os, random, sys, textwrap
d, n = sys.argv[1], int(sys.argv[2])
size = int(sys.argv[3]) if len(sys.argv) > 3 else 20 * 1024
os.makedirs(d, exist_ok=True)
rnd = random.Random(42)
words = "hola correo prueba factura reunión proyecto envío servidor quantum lunes martes informe datos".split()
for i in range(n):
    head = (f"From: Remitente {i % 97} <r{i % 97}@origen.test>\r\nTo: sofia@midominio.example\r\n"
            f"Subject: Mensaje sintético {i} {rnd.choice(words)}\r\nDate: Mon, 7 Dec 2026 10:{i % 60:02d}:00 +0000\r\n"
            f"Message-ID: <{i}.bench@origen.test>\r\nMIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
    # Líneas de 76 caracteres como máximo (RFC 5322 pide <= 998; Postfix parte las más largas).
    text = "\r\n".join(textwrap.wrap(" ".join(rnd.choice(words) for _ in range(300)), 76)) + "\r\n--b1\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n"
    body = (head + text).encode()
    remaining = max(0, size - len(body) - 8)
    raw = rnd.randbytes(remaining * 3 // 4)
    b64 = base64.encodebytes(raw).replace(b"\n", b"\r\n")[:remaining]
    b64 = b64[: b64.rfind(b"\r\n") + 2]  # cortar en fin de línea: nunca un CR suelto
    with open(os.path.join(d, f"{i:06d}.eml"), "wb") as f:
        f.write(body + b64 + b"\r\n--b1--\r\n")
