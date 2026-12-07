#!/usr/bin/env python3
"""Suite del MCP de correo actual (MailMCP/mail_mcp.py, sin modificar) contra quantum-mail local.

Levanta el MCP por stdio con un HOME temporal (ahí van su configuración, borradores y descargas), apuntado al IMAP con
TLS (9930) y al envío con TLS implícito (4650) de la red de pruebas, y recorre todas sus herramientas. Comprueba los
efectos también con imaplib directo. Uso: mcp_suite.py <dir de MailMCP> <host> <usuario> <clave> <ca.pem>
"""
import hashlib
import imaplib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

mcp_dir, host, user, password, ca = sys.argv[1:6]
home = Path(tempfile.mkdtemp(prefix="mcp-home-"))
cfg_dir = home / os.environ.get("QM_MAILMCP_CONFIG_DIR", ".config/mail-mcp")
cfg_dir.mkdir(parents=True)
cfg = cfg_dir / "account.json"
cfg.write_text(json.dumps({
    "host": host, "port": 9930, "username": user, "password": password,
    "smtp_host": host, "smtp_port": 4650, "smtp_security": "ssl", "smtp_ca": ca,
    "sent_folder": "Sent Items",
}))
cfg.chmod(0o600)
env = dict(os.environ, HOME=str(home), SSL_CERT_FILE=ca, PYTHONDONTWRITEBYTECODE="1")
proc = subprocess.Popen([sys.executable, "-I", "-c",
                         f"import sys; sys.path.insert(0, {mcp_dir!r}); import mail_mcp; mail_mcp.main()"],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, cwd=str(home))
ids = iter(range(1, 10**6))
checks = 0


def rpc(method, params=None):
    req = {"jsonrpc": "2.0", "id": next(ids), "method": method, "params": params or {}}
    proc.stdin.write((json.dumps(req) + "\n").encode())
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, "el MCP terminó"
    return json.loads(line)


def tool(name, args=None, error=False):
    global checks
    r = rpc("tools/call", {"name": name, "arguments": args or {}})["result"]
    text = r["content"][0]["text"]
    if r["isError"] != error:
        raise AssertionError(f"{name}: {'se esperaba error' if error else 'falló'}: {text}")
    checks += 1
    return text if error else json.loads(text)


def ok(cond, what):
    global checks
    if not cond:
        raise AssertionError(what)
    checks += 1


def imap():
    c = imaplib.IMAP4_SSL(host, 9930, ssl_context=ssl.create_default_context(cafile=ca))
    c.login(user, password)
    return c


def wait_for(subject, folder="INBOX"):
    for _ in range(40):
        rows = tool("search_messages", {"folder": folder, "query": subject, "limit": 5})
        hit = next((r for r in rows if r["subject"] == subject), None)
        if hit:
            return hit
        time.sleep(0.25)
    raise AssertionError(f"no llegó: {subject}")


run = uuid.uuid4().hex[:8]
try:
    r = rpc("initialize", {"protocolVersion": "2025-06-18"})
    ok(r["result"]["serverInfo"]["name"] == os.environ.get("QM_MAILMCP_NAME", r["result"]["serverInfo"]["name"]) and r["result"]["serverInfo"]["name"], "initialize")
    names = {t["name"] for t in rpc("tools/list")["result"]["tools"]}
    expected = {"get_profile", "list_folders", "search_messages", "read_message", "get_attachment", "check_access",
                "create_draft", "list_drafts", "get_draft", "delete_draft", "send_draft", "send_message",
                "modify_message_flags", "move_message"}
    ok(expected <= names, f"faltan herramientas: {expected - names}")

    ok(tool("get_profile")["email"] == user, "get_profile")
    a = tool("check_access")
    ok(a["imap"] and a["smtp"] and a["tls_verified"], "check_access")
    folders = "\n".join(tool("list_folders")["folders"])
    for f in ["INBOX", '"Sent Items"', '"Deleted Items"', '"Junk Mail"', '"Drafts"', '"Archive"']:
        ok(f in folders, f"list_folders sin {f}")

    # Envío con adjunto a sí mismo.
    att = home / "prueba-correo.txt"
    att.write_text(f"Adjunto sintético {run} con acentos: año, niño.\n", encoding="utf-8")
    sha = hashlib.sha256(att.read_bytes()).hexdigest()
    subject = f"Prueba MCP {run} ñandú"
    sent = tool("send_message", {"to": user, "subject": subject, "body": f"Cuerpo de prueba {run}.\nSegunda línea.",
                                 "attachments": [{"path": str(att), "filename": "prueba-correo.txt",
                                                  "content_type": "text/plain"}]})
    ok(sent["sent"] and "warning" not in sent, f"send_message: {sent}")
    hit = wait_for(subject)
    ok(any(x["id"] == hit["id"] for x in tool("search_messages", {"query": f"MCP {run}"})), "búsqueda ASCII")
    ok(any(x["id"] == hit["id"] for x in tool("search_messages", {"query": "ñandú", "limit": 50})), "búsqueda UTF-8")
    ok(any(x["subject"] == subject for x in tool("search_messages", {"limit": 50})), "listado sin consulta")

    msg = tool("read_message", {"folder": "INBOX", "message_id": hit["id"]})
    ok(msg["subject"] == subject and f"Cuerpo de prueba {run}" in msg["body"], "read_message")
    ok(msg["from"].endswith(user) or user in msg["from"], "read_message: remitente")
    a0 = next(x for x in msg["attachments"] if x["filename"] == "prueba-correo.txt")
    c = imap()
    c.select('"INBOX"', readonly=True)
    uid = hit["id"].split(":")[1]
    flags = c.uid("fetch", uid, "(FLAGS)")[1][0].decode()
    ok("\\Seen" not in flags, f"read_message marcó como leído: {flags}")
    got = tool("get_attachment", {"folder": "INBOX", "message_id": hit["id"], "attachment_id": a0["attachment_id"]})
    ok(hashlib.sha256(Path(got["path"]).read_bytes()).hexdigest() == sha, "get_attachment: sha256")

    # Copia en enviados.
    ok(any(x["subject"] == subject for x in tool("search_messages", {"folder": "Sent Items", "query": run})),
       "copia en Sent Items")

    # Borrador de respuesta, envío y recibo repetible.
    d = tool("create_draft", {"to": user, "body": "respuesta", "reply_to_message_id": hit["id"], "folder": "INBOX"})
    did = d["draftId"]
    ok(any(x["draftId"] == did for x in tool("list_drafts")["drafts"]), "list_drafts")
    g = tool("get_draft", {"draft_id": did})
    ok("Re: " + subject in json.dumps(g, ensure_ascii=False), "get_draft: asunto de respuesta")
    s1 = tool("send_draft", {"draft_id": did})
    s2 = tool("send_draft", {"draft_id": did})
    ok(s1["sent"] and s1.get("messageId") == s2.get("messageId"), "send_draft repetido devuelve el mismo recibo")
    reply = wait_for("Re: " + subject)
    rm = tool("read_message", {"folder": "INBOX", "message_id": reply["id"]})
    ok(msg["message-id"] in rm["references"], "la respuesta enlaza al original")
    d2 = tool("create_draft", {"to": user, "subject": "borrador a borrar"})
    tool("delete_draft", {"draft_id": d2["draftId"]})
    tool("get_draft", {"draft_id": d2["draftId"]}, error=True)

    # Banderas y mover.
    tool("modify_message_flags", {"folder": "INBOX", "message_id": hit["id"], "add_flags": ["\\Seen", "\\Flagged"]})
    flags = c.uid("fetch", uid, "(FLAGS)")[1][0].decode()
    ok("\\Seen" in flags and "\\Flagged" in flags, f"banderas puestas: {flags}")
    tool("modify_message_flags", {"folder": "INBOX", "message_id": hit["id"], "remove_flags": ["\\Seen"]})
    c.noop()
    flags = c.uid("fetch", uid, "(FLAGS)")[1][0].decode()
    ok("\\Seen" not in flags and "\\Flagged" in flags, f"bandera quitada: {flags}")
    tool("modify_message_flags", {"folder": "INBOX", "message_id": hit["id"], "add_flags": ["$Otra"]}, error=True)
    mv = tool("move_message", {"folder": "INBOX", "message_id": hit["id"], "destination": "Archive"})
    ok(mv["ok"], "move_message")
    moved = wait_for(subject, "Archive")
    ok(not any(x["subject"] == subject for x in tool("search_messages", {"query": run, "limit": 50})),
       "el original ya no está en INBOX")
    ok(tool("read_message", {"folder": "Archive", "message_id": moved["id"]})["attachments"], "adjunto tras mover")
    # Identificador viejo: el MCP debe negarse, no leer otro mensaje.
    tool("read_message", {"folder": "INBOX", "message_id": "1:" + uid}, error=True)
    tool("move_message", {"folder": "INBOX", "message_id": reply["id"], "destination": "No existe"}, error=True)
    tool("no_existe", error=True)
    c.logout()
    print(f"ok    MCP correo-mail contra quantum-mail: {len(expected)} herramientas, {checks} comprobaciones")
finally:
    proc.stdin.close()
    proc.wait(timeout=10)
