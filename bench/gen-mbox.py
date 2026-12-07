#!/usr/bin/env python3
"""mbox sintético y variado para imaptest: texto, multipart/alternative, adjuntos, mensaje anidado, cabeceras
codificadas y cuerpos 8bit. Uso: gen-mbox.py <salida> <n>"""
import email.message, email.policy, email.utils, random, sys

out, n = sys.argv[1], int(sys.argv[2])
rnd = random.Random(42)
words = "hola factura cuenta reunión mañana proyecto envío correo prueba servidor año niño ñandú lista café".split()
names = [("Ana Pérez", "ana@otro.test"), ("Sofia", "sofia@correo.test"), ("Équipe Ventas", "ventas@remoto.test"), ("", "x@y.test")]


def text(k):
    lines = []
    for _ in range(k):
        lines.append(" ".join(rnd.choice(words) for _ in range(rnd.randint(3, 12))))
    return "\n".join(lines) + "\n"


def make(i):
    kind = i % 5
    m = email.message.EmailMessage(policy=email.policy.SMTP)
    n1, a1 = rnd.choice(names)
    m["From"] = email.utils.formataddr((n1, a1))
    m["To"] = ", ".join(email.utils.formataddr(x) for x in rnd.sample(names, rnd.randint(1, 3)))
    if rnd.random() < 0.3:
        m["Cc"] = "Lista: a@x.test, b@y.test;"
    m["Subject"] = f"{rnd.choice(words)} {i} " + ("ñandú café" if i % 3 == 0 else "prueba")
    m["Date"] = email.utils.formatdate(1_780_000_000 + i * 3600, localtime=False)
    m["Message-ID"] = f"<imaptest-{i}@correo.test>"
    if kind == 0:
        m.set_content(text(rnd.randint(1, 30)))
    elif kind == 1:
        m.set_content(text(5))
        m.add_alternative(f"<html><body><p>{text(3)}</p></body></html>", subtype="html")
    elif kind == 2:
        m.set_content(text(4))
        m.add_attachment(bytes(rnd.getrandbits(8) for _ in range(rnd.randint(100, 4000))), maintype="application", subtype="octet-stream", filename=f"datos-{i}.bin")
    elif kind == 3:
        inner = email.message.EmailMessage(policy=email.policy.SMTP)
        inner["From"] = "otro@remoto.test"
        inner["Subject"] = "reenviado"
        inner.set_content(text(3))
        m.set_content(text(2))
        m.add_attachment(inner)
    else:
        m.set_content(text(6), cte="8bit")
    return m.as_bytes(policy=email.policy.SMTP.clone(linesep="\n"))


with open(out, "wb") as f:
    for i in range(n):
        body = make(i)
        # Escapado mboxrd de líneas "From ".
        lines = [(b">" + l if l.lstrip(b">").startswith(b"From ") else l) for l in body.split(b"\n")]
        f.write(b"From imaptest@correo.test Mon Dec  7 10:00:00 2026\n" + b"\n".join(lines).rstrip(b"\n") + b"\n\n")
print(f"ok    {n} mensajes en {out}")
