#!/usr/bin/env python3
"""Pruebas de cliente del ensayo (imaplib y smtplib de Python, clientes IMAP/SMTP reales).
  clientes.py login HOST PUERTO CA claves.tsv        entra con la contraseña de siempre en cada cuenta y lista carpetas
  clientes.py humo HOST CA usuario clave             recibir (25) con aviso IDLE, enviar (465) fuera y dentro, mover,
                                                     borrar, buscar, adjunto de 20 MB ida y vuelta, reconexión
  clientes.py rafaga HOST N                          N mensajes por el 25; imprime los Message-ID con 250
  clientes.py contar HOST CA usuario clave carpeta [prefijo]  cuántos mensajes hay; con prefijo, sus Message-ID"""
import hashlib, imaplib, os, smtplib, socket, ssl, sys, time

cmd = sys.argv[1]


def imap(host, port, ca):
    return imaplib.IMAP4_SSL(host, int(port), ssl_context=ssl.create_default_context(cafile=ca), timeout=60)


def ok(msg):
    print("ok    " + msg, flush=True)


def fail(msg):
    print("MAL   " + msg, flush=True)
    sys.exit(1)


if cmd == "login":
    host, port, ca, tsv = sys.argv[2:6]
    n = 0
    for line in open(tsv, encoding="utf-8"):
        if not line.strip():
            continue
        user, pw = line.rstrip("\n").split("\t")
        c = imap(host, port, ca)
        try:
            c.login(user, pw)
        except imaplib.IMAP4.error as e:
            fail(f"{user}: no entra con su contraseña de siempre ({e})")
        typ, boxes = c.list()
        names = [b.decode().rsplit(' "/" ', 1)[-1].strip('"') for b in boxes]
        for want in ("INBOX", "Sent Items", "Drafts", "Deleted Items", "Junk Mail", "Archive"):
            if want not in names:
                fail(f"{user}: falta la carpeta {want} ({names})")
        c.logout()
        n += 1
    ok(f"{n} cuentas entran con su contraseña de siempre y ven sus carpetas")

elif cmd == "humo":
    host, ca, user, pw = sys.argv[2:6]
    ctx = ssl.create_default_context(cafile=ca)
    tag = f"humo-{int(time.time())}"
    # Aviso inmediato: una sesión en IDLE espera mientras llega un mensaje por el 25.
    c = imap(host, 993, ca)
    c.login(user, pw)
    c.select("INBOX")
    t = c._new_tag()
    c.send(t + b" IDLE\r\n")
    assert c.readline().startswith(b"+")
    s = smtplib.SMTP(host, 25, timeout=60)
    s.starttls(context=ctx)
    t0 = time.monotonic()
    s.sendmail("ana@remoto.test", [user], f"From: ana@remoto.test\r\nTo: {user}\r\nSubject: {tag} entrada\r\n\r\nhola\r\n".encode())
    s.quit()
    c.sock.settimeout(10)
    line = c.readline()
    dt = time.monotonic() - t0
    if b"EXISTS" not in line:
        fail(f"IDLE no avisó: {line!r}")
    c.send(b"DONE\r\n")
    while not c.readline().startswith(t):
        pass
    ok(f"recibido por el 25 y avisado por IDLE en {dt * 1000:.0f} ms")
    # Envío autenticado por el 465: a fuera (sale por el relevo) y a otra cuenta local.
    s = smtplib.SMTP_SSL(host, 465, context=ctx, timeout=60)
    s.login(user, pw)
    s.sendmail(user, ["externo@remoto.test", "ramiro@correo.test"],
               f"From: {user}\r\nTo: externo@remoto.test, ramiro@correo.test\r\nSubject: {tag} salida\r\n\r\nprueba de salida\r\n".encode())
    ok("enviado por el 465 a una dirección de fuera y a una cuenta local")
    # Adjunto de 20 MB: se envía por el 465 a sí mismo y se compara byte por byte al leerlo.
    blob = os.urandom(20 * 1024 * 1024)
    import base64
    b64 = base64.encodebytes(blob).decode().replace("\n", "\r\n")
    raw = (f"From: {user}\r\nTo: {user}\r\nSubject: {tag} grande\r\nMIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=\"zz\"\r\n\r\n--zz\r\nContent-Type: text/plain\r\n\r\nadjunto\r\n"
           "--zz\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64 + "--zz--\r\n").encode()
    s.sendmail(user, [user], raw)
    s.quit()
    for _ in range(100):
        c.noop()
        typ, d = c.search(None, "SUBJECT", f'"{tag} grande"')
        if d[0]:
            break
        time.sleep(0.2)
    else:
        fail("el adjunto de 20 MB no llegó")
    typ, d = c.fetch(d[0].split()[-1], "(BODY.PEEK[])")
    got = d[0][1]
    part = got.split(b"Content-Transfer-Encoding: base64\r\n\r\n", 1)[1].split(b"--zz--", 1)[0]
    if hashlib.sha256(base64.b64decode(part)).digest() != hashlib.sha256(blob).digest():
        fail("el adjunto de 20 MB llegó distinto")
    ok(f"adjunto de 20 MB ida y vuelta idéntico ({len(got) / 1e6:.1f} MB con codificación)")
    # Buscar, mover a Archive y borrar.
    typ, d = c.search(None, "SUBJECT", f'"{tag} entrada"')
    uid = d[0].split()[-1]
    typ, r = c._simple_command("MOVE", uid, "Archive")
    if typ != "OK":
        fail(f"MOVE: {r}")
    c.select("Archive")
    typ, d = c.search(None, "SUBJECT", f'"{tag} entrada"')
    if not d[0]:
        fail("no está en Archive después de moverlo")
    c.store(d[0].split()[-1], "+FLAGS", "\\Deleted")
    c.expunge()
    typ, d = c.search(None, "SUBJECT", f'"{tag} entrada"')
    if d[0]:
        fail("sigue en Archive después de borrarlo")
    ok("buscar, mover a Archive y borrar")
    # Reconexión: se corta el socket a la fuerza y se vuelve a entrar.
    c.sock.shutdown(socket.SHUT_RDWR)
    c = imap(host, 993, ca)
    c.login(user, pw)
    c.select("INBOX")
    c.logout()
    ok("reconexión tras cortar la conexión")

elif cmd == "rafaga":
    host, n = sys.argv[2], int(sys.argv[3])
    ids = []
    for i in range(n):
        try:
            s = smtplib.SMTP(host, 25, timeout=10)
            mid = f"<rafaga-{i}-{time.time_ns()}@remoto.test>"
            s.sendmail("ana@remoto.test", ["patricia@correo.test"],
                       f"From: ana@remoto.test\r\nTo: patricia@correo.test\r\nSubject: rafaga {i}\r\nMessage-ID: {mid}\r\n\r\nx\r\n".encode())
            s.quit()
            ids.append(mid)
        except Exception:
            time.sleep(0.2)
    print("\n".join(ids))

elif cmd == "contar":
    host, ca, user, pw, folder = sys.argv[2:7]
    prefix = sys.argv[7] if len(sys.argv) > 7 else None
    c = imap(host, 993, ca)
    c.login(user, pw)
    typ, d = c.select('"' + folder + '"', readonly=True)
    if prefix:
        typ, d = c.search(None, "SUBJECT", f'"{prefix}"')
        nums = d[0].split()
        for i in range(0, len(nums), 200):
            typ, r = c.fetch(b",".join(nums[i:i + 200]), "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
            for x in r:
                if isinstance(x, tuple):
                    print(x[1].decode().split(":", 1)[1].strip())
    else:
        print(int(d[0]))
    c.logout()
