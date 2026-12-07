//! Herramientas de correo para agentes y para la API de usuario. Las mismas funciones sirven al MCP (`/mcp`) y a
//! `POST /api/v1/tools/<nombre>`. Cada una pide al menos uno de sus permisos; el resto se niega.
//!
//! Identificador de mensaje: `<id de carpeta>.<uid>` (las carpetas no reusan id, así que no hace falta UIDVALIDITY).
use crate::compose::{Attachment, Draft};
use crate::{Api, ApiError, Caller};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use qm_auth::token::Scope;
use qm_imap::fts::{self, Field};
use qm_imap::search::Parsed;
use qm_store::{FlagMode, Mailbox, MailboxEntry, Store, queries};
use qm_types::{AccountId, EmailAddress, Flag, FlagSet, MailboxId, Uid};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    /// Basta con uno de estos permisos.
    pub scopes: &'static [Scope],
    pub schema: fn() -> Value,
}

const DRAFTS: &str = "Drafts";
const SENT: &str = "Sent Items";
const TRASH: &str = "Deleted Items";
const JUNK: &str = "Junk Mail";
const PENDING: &str = "pending_send:";
const MAX_ATTACHMENT: usize = 32 * 1024 * 1024;

fn obj(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn s() -> Value {
    json!({"type": "string"})
}

fn sl() -> Value {
    json!({"type": "array", "items": {"type": "string"}})
}

fn draft_props() -> Value {
    json!({
        "to": sl(), "cc": sl(), "bcc": sl(), "subject": s(), "text": s(),
        "html": {"type": "string", "description": "Versión HTML opcional"},
        "from": {"type": "string", "description": "Dirección propia o alias; por omisión la de la cuenta"},
        "reply_to_id": {"type": "string", "description": "Id del mensaje al que se responde"},
        "attachments": {"type": "array", "items": obj(json!({
            "filename": s(), "content_type": s(), "content_base64": s()
        }), &["filename", "content_base64"])},
    })
}

pub fn catalog() -> Vec<Tool> {
    use Scope::*;
    vec![
        Tool {
            name: "get_profile",
            description: "Cuenta, permisos del token y alias.",
            scopes: &Scope::ALL,
            schema: || obj(json!({}), &[]),
        },
        Tool {
            name: "list_folders",
            description: "Carpetas con total y no leídos.",
            scopes: &[Read],
            schema: || obj(json!({}), &[]),
        },
        Tool {
            name: "search_messages",
            description: "Busca mensajes (más nuevos primero). `query` busca en cabeceras y cuerpo; los demás filtros se combinan con Y. `folder` = \"*\" busca en todas.",
            scopes: &[Read],
            schema: || {
                obj(
                    json!({
                        "folder": s(), "query": s(), "from": s(), "to": s(), "subject": s(), "body": s(),
                        "unseen": {"type": "boolean"}, "flagged": {"type": "boolean"},
                        "since": {"type": "string", "description": "AAAA-MM-DD"}, "before": {"type": "string", "description": "AAAA-MM-DD"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                    }),
                    &[],
                )
            },
        },
        Tool {
            name: "read_message",
            description: "Lee un mensaje: cabeceras, texto y lista de adjuntos. No lo marca como leído salvo `mark_seen` (necesita `organize`).",
            scopes: &[Read],
            schema: || {
                obj(
                    json!({"id": s(), "include_html": {"type": "boolean"}, "mark_seen": {"type": "boolean"}}),
                    &["id"],
                )
            },
        },
        Tool {
            name: "get_thread",
            description: "Todos los mensajes del hilo (por Message-ID, In-Reply-To y References), en todas las carpetas, por fecha.",
            scopes: &[Read],
            schema: || obj(json!({"id": s()}), &["id"]),
        },
        Tool {
            name: "get_attachment",
            description: "Contenido de un adjunto en base64 (`index` de read_message).",
            scopes: &[Read],
            schema: || {
                obj(
                    json!({"id": s(), "index": {"type": "integer", "minimum": 0}}),
                    &["id", "index"],
                )
            },
        },
        Tool {
            name: "create_draft",
            description: "Guarda un borrador en Drafts. No envía.",
            scopes: &[Draft],
            schema: || obj(draft_props(), &[]),
        },
        Tool {
            name: "update_draft",
            description: "Reemplaza campos de un borrador (lo no dado se conserva, también los adjuntos). Devuelve el id nuevo.",
            scopes: &[Draft],
            schema: || {
                let mut p = draft_props();
                p["draft_id"] = s();
                obj(p, &["draft_id"])
            },
        },
        Tool {
            name: "list_drafts",
            description: "Borradores guardados.",
            scopes: &[Read, Draft],
            schema: || obj(json!({"limit": {"type": "integer"}}), &[]),
        },
        Tool {
            name: "delete_draft",
            description: "Borra un borrador.",
            scopes: &[Draft],
            schema: || obj(json!({"draft_id": s()}), &["draft_id"]),
        },
        Tool {
            name: "send_draft",
            description: "Envía un borrador. Con permiso `send_confirm` queda pendiente hasta que alguien con `send` lo confirme.",
            scopes: &[Send, SendConfirm],
            schema: || obj(json!({"draft_id": s()}), &["draft_id"]),
        },
        Tool {
            name: "send_message",
            description: "Arma y envía un mensaje (queda copia en Sent Items). Con `send_confirm` se guarda como borrador pendiente de confirmación.",
            scopes: &[Send, SendConfirm],
            schema: || obj(draft_props(), &["to", "subject"]),
        },
        Tool {
            name: "list_pending_sends",
            description: "Envíos que esperan confirmación.",
            scopes: &[Read, Send, SendConfirm],
            schema: || obj(json!({}), &[]),
        },
        Tool {
            name: "confirm_send",
            description: "Confirma un envío pendiente y lo manda.",
            scopes: &[Send],
            schema: || obj(json!({"pending_id": s()}), &["pending_id"]),
        },
        Tool {
            name: "cancel_send",
            description: "Cancela un envío pendiente (el borrador se queda).",
            scopes: &[Draft, Send, SendConfirm],
            schema: || obj(json!({"pending_id": s()}), &["pending_id"]),
        },
        Tool {
            name: "move_message",
            description: "Mueve un mensaje a otra carpeta. Devuelve el id nuevo.",
            scopes: &[Organize],
            schema: || obj(json!({"id": s(), "folder": s()}), &["id", "folder"]),
        },
        Tool {
            name: "set_flags",
            description: "Pone o quita banderas (\\\\Seen, \\\\Flagged, \\\\Answered) y etiquetas ($Factura).",
            scopes: &[Organize],
            schema: || obj(json!({"id": s(), "add": sl(), "remove": sl()}), &["id"]),
        },
        Tool {
            name: "delete_message",
            description: "Manda un mensaje a Deleted Items. `permanent` borra del todo, solo desde Deleted Items o Junk Mail.",
            scopes: &[Organize],
            schema: || {
                obj(
                    json!({"id": s(), "permanent": {"type": "boolean"}}),
                    &["id"],
                )
            },
        },
        Tool {
            name: "list_aliases",
            description: "Alias de la cuenta.",
            scopes: &[Read, Aliases],
            schema: || obj(json!({}), &[]),
        },
        Tool {
            name: "create_alias",
            description: "Crea un alias en el dominio de la cuenta (p. ej. tienda.x7k2@dominio).",
            scopes: &[Aliases],
            schema: || obj(json!({"alias": s()}), &["alias"]),
        },
        Tool {
            name: "delete_alias",
            description: "Borra un alias de la cuenta.",
            scopes: &[Aliases],
            schema: || obj(json!({"alias": s()}), &["alias"]),
        },
        Tool {
            name: "delivery_status",
            description: "Estado de entrega de lo enviado: pendientes en cola e intentos recientes con la respuesta del servidor remoto.",
            scopes: &[Read, Send, SendConfirm],
            schema: || obj(json!({"limit": {"type": "integer"}}), &[]),
        },
    ]
}

/// Herramientas que este token puede usar.
pub fn allowed(c: &Caller) -> Vec<Tool> {
    catalog()
        .into_iter()
        .filter(|t| t.scopes.iter().any(|s| c.info.has(*s)))
        .collect()
}

// ---------- argumentos ----------

fn arg_s(a: &Value, k: &str) -> Option<String> {
    a.get(k).and_then(Value::as_str).map(str::to_string)
}

fn req(a: &Value, k: &str) -> Result<String, ApiError> {
    arg_s(a, k)
        .filter(|x| !x.trim().is_empty())
        .ok_or_else(|| ApiError::bad(format!("falta `{k}`")))
}

fn arg_list(a: &Value, k: &str) -> Vec<String> {
    match a.get(k) {
        Some(Value::String(s)) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        Some(Value::Array(v)) => v
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => vec![],
    }
}

fn arg_b(a: &Value, k: &str) -> Option<bool> {
    a.get(k).and_then(Value::as_bool)
}

fn arg_n(a: &Value, k: &str, def: u64, max: u64) -> u64 {
    a.get(k)
        .and_then(Value::as_u64)
        .unwrap_or(def)
        .clamp(1, max)
}

fn day(s: &str) -> Result<i64, ApiError> {
    let p: Vec<&str> = s.trim().split('-').collect();
    let bad = || ApiError::bad(format!("fecha inválida: {s} (AAAA-MM-DD)"));
    if p.len() != 3 {
        return Err(bad());
    }
    let (y, m, d): (i64, i64, i64) = (
        p[0].parse().map_err(|_| bad())?,
        p[1].parse().map_err(|_| bad())?,
        p[2].parse().map_err(|_| bad())?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(bad());
    }
    // Días desde 1970 (Howard Hinnant, dominio público).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok((era * 146_097 + doe - 719_468) * 86_400)
}

// ---------- utilidades de almacén ----------

pub(crate) fn mid(mb: MailboxId, uid: Uid) -> String {
    format!("{}.{}", mb.0, uid.0)
}

fn parse_mid(s: &str) -> Result<(MailboxId, Uid), ApiError> {
    let bad = || ApiError::bad(format!("id de mensaje inválido: {s}"));
    let (a, b) = s.trim().split_once('.').ok_or_else(bad)?;
    Ok((
        MailboxId(a.parse().map_err(|_| bad())?),
        Uid(b.parse().map_err(|_| bad())?),
    ))
}

fn folders(store: &Store, acc: AccountId) -> Result<Vec<Mailbox>, ApiError> {
    Ok(store.read(|c| queries::list_mailboxes(c, acc))?)
}

fn folder(store: &Store, acc: AccountId, name: &str) -> Result<Mailbox, ApiError> {
    let all = folders(store, acc)?;
    all.iter()
        .find(|m| m.name == name)
        .or_else(|| all.iter().find(|m| m.name.eq_ignore_ascii_case(name)))
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no existe la carpeta {name}")))
}

/// Carpeta y entrada de un id, comprobando que son de la cuenta.
fn locate(store: &Store, acc: AccountId, id: &str) -> Result<(Mailbox, MailboxEntry), ApiError> {
    let (mb, uid) = parse_mid(id)?;
    let gone = || ApiError::not_found(format!("no existe el mensaje {id}"));
    let m = store.read(|c| queries::mailbox(c, mb))?.ok_or_else(gone)?;
    if m.account != acc {
        return Err(gone());
    }
    let e = store
        .read(|c| queries::mailbox_entry(c, mb, uid))?
        .ok_or_else(gone)?;
    Ok((m, e))
}

fn raw(store: &Store, e: &MailboxEntry) -> Result<Vec<u8>, ApiError> {
    store
        .blobs()
        .get(&e.blob)
        .map_err(|e| ApiError::internal(format!("no se pudo leer el mensaje: {e}")))
}

fn addr_list(l: Option<mail_parser::AddressList<'_>>) -> Vec<String> {
    l.map(|l| {
        l.mailboxes()
            .map(|m| match (m.name(), m.address()) {
                (Some(n), Some(a)) if !n.is_empty() => format!("{n} <{a}>"),
                (_, Some(a)) => a.to_string(),
                (Some(n), None) => n.to_string(),
                _ => String::new(),
            })
            .filter(|x| !x.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn bare(l: Option<mail_parser::AddressList<'_>>) -> Vec<String> {
    l.map(|l| {
        l.mailboxes()
            .filter_map(|m| m.address().map(str::to_ascii_lowercase))
            .collect()
    })
    .unwrap_or_default()
}

fn flags_json(f: &FlagSet) -> Vec<String> {
    f.iter().map(|x| x.to_string()).collect()
}

fn rfc3339(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn ids_of(l: Option<mail_parser::TextList<'_>>) -> Vec<String> {
    l.map(|l| {
        l.iter()
            .map(|x| x.trim_matches(['<', '>']).to_string())
            .collect()
    })
    .unwrap_or_default()
}

fn summary(folder: &Mailbox, e: &MailboxEntry, raw: &[u8]) -> Value {
    let m = mail_parser::MessageParser::default().parse(raw);
    let (from, to, subject, date, has_att, preview, message_id) = match &m {
        Some(m) => (
            addr_list(m.from()).into_iter().next().unwrap_or_default(),
            addr_list(m.to()),
            m.subject().unwrap_or("").to_string(),
            m.date()
                .map(|d| d.to_rfc3339())
                .unwrap_or_else(|| rfc3339(e.internal_date)),
            m.attachments().len() > 0,
            m.body_preview(160)
                .map(|p| p.trim().to_string())
                .unwrap_or_default(),
            m.message_id().unwrap_or("").to_string(),
        ),
        None => Default::default(),
    };
    json!({
        "id": mid(folder.id, e.uid), "folder": folder.name, "uid": e.uid.0, "from": from, "to": to,
        "subject": subject, "date": date, "received": rfc3339(e.internal_date), "flags": flags_json(&e.flags),
        "size": e.size, "has_attachments": has_att, "preview": preview, "message_id": message_id,
    })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("generador aleatorio");
    hex::encode(b)
}

/// Mensajes que contienen `needle` en `field`, de una carpeta. Usa el índice para lo indexado y lee el resto.
fn text_filter(
    api: &Api,
    entries: Vec<MailboxEntry>,
    conds: &[(Field, String)],
) -> Result<Vec<MailboxEntry>, ApiError> {
    if conds.is_empty() {
        return Ok(entries);
    }
    let usable: Vec<(Field, String)> = conds
        .iter()
        .filter(|(_, n)| fts::indexable(n))
        .cloned()
        .collect();
    let hits = match (&api.index, usable.len() == conds.len()) {
        (Some(ix), true) => Some(ix.lookup(&usable, false).map_err(ApiError::internal)?),
        _ => None,
    };
    let mut out = vec![];
    for e in entries {
        let ok = match &hits {
            Some(h) if h.covers(e.message.0) => h.sets.iter().all(|s| s.contains(&e.message.0)),
            _ => {
                let Ok(r) = api.store.blobs().get(&e.blob) else {
                    continue;
                };
                let p = Parsed::new(&r);
                conds.iter().all(|(f, n)| p.has_text(*f, n))
            }
        };
        if ok {
            out.push(e);
        }
    }
    Ok(out)
}

// ---------- herramientas ----------

pub async fn call(api: &Api, c: &Caller, name: &str, args: Value) -> Result<Value, ApiError> {
    let tool = catalog()
        .into_iter()
        .find(|t| t.name == name)
        .ok_or_else(|| ApiError::not_found(format!("no existe la herramienta {name}")))?;
    if !tool.scopes.iter().any(|s| c.info.has(*s)) {
        qm_observe::metrics::API_DENIED.inc();
        let need: Vec<&str> = tool.scopes.iter().map(|s| s.name()).collect();
        return Err(ApiError::forbidden(format!(
            "este token no puede usar {name} (necesita uno de: {})",
            need.join(", ")
        )));
    }
    if !args.is_object() && !args.is_null() {
        return Err(ApiError::bad("los argumentos van en un objeto JSON"));
    }
    let args = if args.is_null() { json!({}) } else { args };
    match name {
        "send_draft" | "send_message" | "confirm_send" => send_tool(api, c, name, args).await,
        _ => {
            let (api2, c2, name) = (api.clone_handle(), c.clone(), name.to_string());
            tokio::task::spawn_blocking(move || blocking_tool(&api2, &c2, &name, &args))
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?
        }
    }
}

fn blocking_tool(api: &Api, c: &Caller, name: &str, a: &Value) -> Result<Value, ApiError> {
    let store = &api.store;
    let acc = c.account.id;
    match name {
        "get_profile" => {
            let aliases = account_aliases(store, acc)?;
            let scopes: Vec<&str> = c.info.scopes.iter().map(|s| s.name()).collect();
            Ok(json!({"email": c.account.address, "scopes": scopes, "aliases": aliases}))
        }
        "list_folders" => {
            let mut out = vec![];
            for m in folders(store, acc)? {
                let e = store.read(|cn| queries::mailbox_entries(cn, m.id))?;
                let unseen = e.iter().filter(|x| !x.flags.contains(&Flag::Seen)).count();
                out.push(json!({"name": m.name, "special_use": m.special_use, "total": e.len(), "unseen": unseen}));
            }
            Ok(json!({"folders": out}))
        }
        "search_messages" => {
            let limit = arg_n(a, "limit", 20, 200) as usize;
            let which = arg_s(a, "folder").unwrap_or_else(|| "INBOX".into());
            let boxes = if which == "*" {
                folders(store, acc)?
            } else {
                vec![folder(store, acc, &which)?]
            };
            let since = arg_s(a, "since").map(|d| day(&d)).transpose()?;
            let before = arg_s(a, "before").map(|d| day(&d)).transpose()?;
            let mut conds = vec![];
            for (k, f) in [
                ("query", Field::Text),
                ("from", Field::From),
                ("to", Field::To),
                ("subject", Field::Subject),
                ("body", Field::Body),
            ] {
                if let Some(v) = arg_s(a, k).filter(|v| !v.trim().is_empty()) {
                    conds.push((f, v.to_lowercase()));
                }
            }
            let mut found: Vec<(Mailbox, MailboxEntry)> = vec![];
            for m in boxes {
                let e: Vec<MailboxEntry> = store
                    .read(|cn| queries::mailbox_entries(cn, m.id))?
                    .into_iter()
                    .filter(|e| {
                        arg_b(a, "unseen").is_none_or(|u| u == !e.flags.contains(&Flag::Seen))
                    })
                    .filter(|e| {
                        arg_b(a, "flagged").is_none_or(|f| f == e.flags.contains(&Flag::Flagged))
                    })
                    .filter(|e| since.is_none_or(|s| e.internal_date >= s))
                    .filter(|e| before.is_none_or(|b| e.internal_date < b))
                    .collect();
                for e in text_filter(api, e, &conds)? {
                    found.push((m.clone(), e));
                }
            }
            found.sort_by_key(|x| std::cmp::Reverse((x.1.internal_date, x.1.uid.0)));
            let total = found.len();
            let mut out = vec![];
            for (m, e) in found.into_iter().take(limit) {
                out.push(summary(&m, &e, &raw(store, &e)?));
            }
            Ok(json!({"total": total, "messages": out}))
        }
        "read_message" => read_message(api, c, a),
        "get_thread" => thread(api, c, &req(a, "id")?),
        "get_attachment" => {
            let (_, e) = locate(store, acc, &req(a, "id")?)?;
            let idx = a
                .get("index")
                .and_then(Value::as_u64)
                .ok_or_else(|| ApiError::bad("falta `index`"))? as usize;
            let r = raw(store, &e)?;
            let m = mail_parser::MessageParser::default()
                .parse(&r)
                .ok_or_else(|| ApiError::internal("mensaje ilegible"))?;
            let p = m
                .attachments()
                .nth(idx)
                .ok_or_else(|| ApiError::not_found(format!("no hay adjunto {idx}")))?;
            let data = p.decoded();
            if data.len() > MAX_ATTACHMENT {
                return Err(ApiError::bad("adjunto demasiado grande para la API"));
            }
            Ok(json!({
                "filename": p.attachment_name().unwrap_or(""),
                "content_type": content_type(&p),
                "size": data.len(),
                "content_base64": B64.encode(&data),
            }))
        }
        "create_draft" => {
            let d = draft_from(api, c, a, None)?;
            save_draft(api, c, &d)
        }
        "update_draft" => {
            let id = req(a, "draft_id")?;
            let (m, e) = locate(store, acc, &id)?;
            if m.name != DRAFTS {
                return Err(ApiError::bad("eso no es un borrador"));
            }
            let old = raw(store, &e)?;
            let d = draft_from(api, c, a, Some(&old))?;
            let r = save_draft(api, c, &d)?;
            store.write_blocking(move |tx| tx.expunge(m.id, &[e.uid]).map(|_| ()))?;
            Ok(r)
        }
        "list_drafts" => {
            let m = folder(store, acc, DRAFTS)?;
            let limit = arg_n(a, "limit", 50, 500) as usize;
            let mut e = store.read(|cn| queries::mailbox_entries(cn, m.id))?;
            e.reverse();
            let mut out = vec![];
            for x in e.into_iter().take(limit) {
                out.push(summary(&m, &x, &raw(store, &x)?));
            }
            Ok(json!({"drafts": out}))
        }
        "delete_draft" => {
            let (m, e) = locate(store, acc, &req(a, "draft_id")?)?;
            if m.name != DRAFTS {
                return Err(ApiError::bad("eso no es un borrador"));
            }
            store.write_blocking(move |tx| tx.expunge(m.id, &[e.uid]).map(|_| ()))?;
            Ok(json!({"deleted": true}))
        }
        "list_pending_sends" => {
            let rows = store.read(|cn| queries::settings_with_prefix(cn, PENDING))?;
            let mut out = vec![];
            for (k, v) in rows {
                let p: Value = serde_json::from_str(&v).unwrap_or_default();
                if p["account"].as_i64() == Some(acc.0) {
                    out.push(json!({"pending_id": &k[PENDING.len()..], "message_id": p["message_id"], "subject": p["subject"], "to": p["to"], "created": p["created"]}));
                }
            }
            Ok(json!({"pending": out}))
        }
        "cancel_send" => {
            let id = req(a, "pending_id")?;
            pending(store, acc, &id)?;
            let k = format!("{PENDING}{id}");
            store.write_blocking(move |tx| tx.remove_setting(&k))?;
            Ok(json!({"cancelled": true}))
        }
        "move_message" => {
            let (m, e) = locate(store, acc, &req(a, "id")?)?;
            let dst = folder(store, acc, &req(a, "folder")?)?;
            if dst.id == m.id {
                return Ok(json!({"id": mid(m.id, e.uid)}));
            }
            let pairs = store.write_blocking(move |tx| tx.move_messages(m.id, &[e.uid], dst.id))?;
            let (_, new) = pairs
                .first()
                .copied()
                .ok_or_else(|| ApiError::not_found("el mensaje ya no está"))?;
            Ok(json!({"id": mid(dst.id, new), "folder": dst.name}))
        }
        "set_flags" => {
            let (m, e) = locate(store, acc, &req(a, "id")?)?;
            let parse = |k: &str| -> Result<FlagSet, ApiError> {
                let mut f = FlagSet::new();
                for x in arg_list(a, k) {
                    let name = match x.to_ascii_lowercase().as_str() {
                        "seen" | "answered" | "flagged" | "draft" | "deleted" => format!("\\{x}"),
                        _ => x.clone(),
                    };
                    f.insert(
                        Flag::parse(&name)
                            .ok_or_else(|| ApiError::bad(format!("bandera inválida: {x}")))?,
                    );
                }
                Ok(f)
            };
            let (add, remove) = (parse("add")?, parse("remove")?);
            if add.is_empty() && remove.is_empty() {
                return Err(ApiError::bad("nada que cambiar: usa `add` o `remove`"));
            }
            store.write_blocking(move |tx| {
                if !add.is_empty() {
                    tx.store_flags(m.id, &[e.uid], FlagMode::Add, &add)?;
                }
                if !remove.is_empty() {
                    tx.store_flags(m.id, &[e.uid], FlagMode::Remove, &remove)?;
                }
                Ok(())
            })?;
            let e = store
                .read(|cn| queries::mailbox_entry(cn, m.id, e.uid))?
                .ok_or_else(|| ApiError::not_found("el mensaje ya no está"))?;
            Ok(json!({"id": mid(m.id, e.uid), "flags": flags_json(&e.flags)}))
        }
        "delete_message" => {
            let (m, e) = locate(store, acc, &req(a, "id")?)?;
            if arg_b(a, "permanent") == Some(true) {
                if m.name != TRASH && m.name != JUNK {
                    return Err(ApiError::bad(format!(
                        "solo se borra del todo desde {TRASH} o {JUNK}; primero mándalo a {TRASH}"
                    )));
                }
                store.write_blocking(move |tx| tx.expunge(m.id, &[e.uid]).map(|_| ()))?;
                return Ok(json!({"deleted": true, "permanent": true}));
            }
            let dst = folder(store, acc, TRASH)?;
            if dst.id == m.id {
                return Ok(json!({"id": mid(m.id, e.uid), "folder": dst.name}));
            }
            let pairs = store.write_blocking(move |tx| tx.move_messages(m.id, &[e.uid], dst.id))?;
            let new = pairs
                .first()
                .map(|p| p.1)
                .ok_or_else(|| ApiError::not_found("el mensaje ya no está"))?;
            Ok(json!({"id": mid(dst.id, new), "folder": dst.name}))
        }
        "list_aliases" => Ok(json!({"aliases": account_aliases(store, acc)?})),
        "create_alias" | "delete_alias" => {
            let alias = EmailAddress::parse(&req(a, "alias")?.to_ascii_lowercase())
                .map_err(|e| ApiError::bad(format!("alias inválido: {e}")))?;
            let own = EmailAddress::parse(&c.account.address)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            if alias.domain() != own.domain() {
                return Err(ApiError::forbidden(format!(
                    "solo se pueden crear alias en {}",
                    own.domain()
                )));
            }
            if name == "create_alias" {
                let (a2, o2) = (alias.clone(), own.clone());
                if store
                    .read(|cn| queries::resolve_recipient(cn, &a2))?
                    .is_some()
                {
                    return Err(ApiError::conflict(format!("{alias} ya existe")));
                }
                store.write_blocking(move |tx| tx.add_alias(&a2, &o2))?;
                Ok(json!({"alias": alias.to_string(), "created": true}))
            } else {
                if !account_aliases(store, acc)?.contains(&alias.to_string()) {
                    return Err(ApiError::not_found(format!(
                        "{alias} no es alias de esta cuenta"
                    )));
                }
                let a2 = alias.clone();
                store.write_blocking(move |tx| tx.remove_alias(&a2))?;
                Ok(json!({"alias": alias.to_string(), "deleted": true}))
            }
        }
        "delivery_status" => {
            let Some(q) = &api.queue else {
                return Ok(json!({"pending": [], "log": []}));
            };
            let limit = arg_n(a, "limit", 50, 500) as usize;
            let mut senders = account_aliases(store, acc)?;
            senders.push(c.account.address.to_ascii_lowercase());
            let log = q
                .delivery_log_for(&senders, limit)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let pending = q.pending().map_err(|e| ApiError::internal(e.to_string()))?;
            let pending: Vec<Value> = pending
                .into_iter()
                .filter(|p| p.sender.as_deref().is_some_and(|s| senders.contains(&s.to_ascii_lowercase())))
                .map(|p| json!({
                    "queue_id": p.id, "route": p.route, "created": rfc3339(p.created),
                    "recipients": p.rcpts.iter().map(|r| json!({"rcpt": r.0, "attempts": r.1, "next_attempt": rfc3339(r.2), "last_response": r.3})).collect::<Vec<_>>(),
                }))
                .collect();
            let log: Vec<Value> = log
                .into_iter()
                .map(|l| json!({"ts": rfc3339(l.ts), "queue_id": l.msg, "rcpt": l.rcpt, "route": l.route, "outcome": l.outcome, "response": l.response}))
                .collect();
            Ok(json!({"pending": pending, "log": log}))
        }
        _ => Err(ApiError::not_found(format!(
            "no existe la herramienta {name}"
        ))),
    }
}

fn content_type(p: &mail_parser::MessagePart<'_>) -> String {
    p.content_type()
        .map(|c| match c.subtype() {
            Some(s) => format!("{}/{s}", c.ctype()),
            None => c.ctype().to_string(),
        })
        .unwrap_or_else(|| "application/octet-stream".into())
}

fn account_aliases(store: &Store, acc: AccountId) -> Result<Vec<String>, ApiError> {
    Ok(store
        .read(queries::list_aliases)?
        .into_iter()
        .filter(|a| a.account == acc)
        .map(|a| a.address)
        .collect())
}

fn read_message(api: &Api, c: &Caller, a: &Value) -> Result<Value, ApiError> {
    let store = &api.store;
    let (m, e) = locate(store, c.account.id, &req(a, "id")?)?;
    if arg_b(a, "mark_seen") == Some(true) {
        if !c.info.has(Scope::Organize) {
            return Err(ApiError::forbidden(
                "marcar como leído necesita el permiso organize",
            ));
        }
        let mut f = FlagSet::new();
        f.insert(Flag::Seen);
        store.write_blocking(move |tx| {
            tx.store_flags(m.id, &[e.uid], FlagMode::Add, &f)
                .map(|_| ())
        })?;
    }
    let r = raw(store, &e)?;
    let mut v = summary(&m, &e, &r);
    let msg = mail_parser::MessageParser::default()
        .parse(&r)
        .ok_or_else(|| ApiError::internal("mensaje ilegible"))?;
    v["cc"] = json!(addr_list(msg.cc()));
    v["reply_to"] = json!(addr_list(msg.reply_to()));
    if m.name == DRAFTS || m.name == SENT {
        v["bcc"] = json!(addr_list(msg.bcc()));
    }
    v["in_reply_to"] = json!(ids_of(msg.in_reply_to()));
    v["references"] = json!(ids_of(msg.references()));
    v["text"] = json!(msg.body_text(0).map(|t| t.to_string()).unwrap_or_default());
    if arg_b(a, "include_html") == Some(true) {
        v["html"] = json!(msg.body_html(0).map(|t| t.to_string()));
    }
    v["attachments"] = json!(msg
        .attachments()
        .enumerate()
        .map(|(i, p)| json!({"index": i, "filename": p.attachment_name().unwrap_or(""), "content_type": content_type(&p), "size": p.decoded_len()}))
        .collect::<Vec<_>>());
    let unsub = msg.list_unsubscribe().map(|l| {
        l.mailboxes()
            .filter_map(|x| x.address().map(str::to_string))
            .collect::<Vec<_>>()
    });
    if let Some(u) = unsub {
        v["list_unsubscribe"] = json!(u);
    }
    Ok(v)
}

fn thread(api: &Api, c: &Caller, id: &str) -> Result<Value, ApiError> {
    let store = &api.store;
    let acc = c.account.id;
    let (m0, e0) = locate(store, acc, id)?;
    let boxes = folders(store, acc)?;
    // Todos los mensajes de la cuenta por id del almacén (para pasar de un hit del índice a carpeta y uid).
    let mut all: Vec<(Mailbox, MailboxEntry)> = vec![];
    for b in &boxes {
        for e in store.read(|cn| queries::mailbox_entries(cn, b.id))? {
            all.push((b.clone(), e));
        }
    }
    let mut by_msg: HashMap<i64, Vec<usize>> = HashMap::new();
    for (i, (_, e)) in all.iter().enumerate() {
        by_msg.entry(e.message.0).or_default().push(i);
    }
    struct Hdr {
        id: String,
        refs: Vec<String>,
    }
    let mut parsed: HashMap<usize, Hdr> = HashMap::new();
    let hdr = |i: usize, parsed: &mut HashMap<usize, Hdr>| -> Option<()> {
        if parsed.contains_key(&i) {
            return Some(());
        }
        let r = store.blobs().get(&all[i].1.blob).ok()?;
        let m = mail_parser::MessageParser::default().parse(&r)?;
        let mut refs = ids_of(m.references());
        refs.extend(ids_of(m.in_reply_to()));
        parsed.insert(
            i,
            Hdr {
                id: m.message_id().unwrap_or("").to_ascii_lowercase(),
                refs: refs.into_iter().map(|x| x.to_ascii_lowercase()).collect(),
            },
        );
        Some(())
    };
    let start = all
        .iter()
        .position(|(b, e)| b.id == m0.id && e.uid == e0.uid)
        .expect("el mensaje está en la cuenta");
    hdr(start, &mut parsed);
    let mut ids: HashSet<String> = HashSet::new();
    if let Some(h) = parsed.get(&start) {
        if !h.id.is_empty() {
            ids.insert(h.id.clone());
        }
        ids.extend(h.refs.iter().cloned());
    }
    let mut members: HashSet<usize> = HashSet::from([start]);
    let mut searched: HashSet<String> = HashSet::new();
    for _round in 0..4 {
        let fresh: Vec<String> = ids.difference(&searched).cloned().collect();
        if fresh.is_empty() {
            break;
        }
        searched.extend(fresh.iter().cloned());
        // Candidatos: mensajes cuyo texto contiene alguno de los ids (índice), más los aún no indexados.
        let mut cand: HashSet<usize> = HashSet::new();
        let covered: Option<fts::Hits> = match &api.index {
            Some(ix) => {
                let q: Vec<(Field, String)> = fresh
                    .iter()
                    .filter(|x| fts::indexable(x))
                    .map(|x| (Field::Text, x.clone()))
                    .collect();
                // En tandas de 64 agujas; se queda con la marca más baja de las lecturas.
                let mut cov: Option<fts::Hits> = None;
                for chunk in q.chunks(64).chain(q.is_empty().then_some(&q[..])) {
                    let h = ix.lookup(chunk, false).map_err(ApiError::internal)?;
                    for set in &h.sets {
                        for m in set {
                            if let Some(v) = by_msg.get(m) {
                                cand.extend(v.iter().copied());
                            }
                        }
                    }
                    cov = match cov {
                        Some(c) if c.watermark <= h.watermark => Some(c),
                        _ => Some(h),
                    };
                }
                cov
            }
            None => None,
        };
        for (i, (_, e)) in all.iter().enumerate() {
            if !covered.as_ref().is_some_and(|h| h.covers(e.message.0)) {
                cand.insert(i);
            }
        }
        for i in cand {
            if hdr(i, &mut parsed).is_none() {
                continue;
            }
            let h = &parsed[&i];
            if (ids.contains(&h.id) || h.refs.iter().any(|r| ids.contains(r))) && members.insert(i)
            {
                if !h.id.is_empty() {
                    ids.insert(h.id.clone());
                }
                ids.extend(h.refs.iter().cloned());
            }
        }
        if members.len() > 500 {
            break;
        }
    }
    let mut out: Vec<(i64, Value)> = vec![];
    for i in members {
        let (b, e) = &all[i];
        let s = summary(b, e, &raw(store, e)?);
        out.push((e.internal_date, s));
    }
    out.sort_by_key(|x| x.0);
    Ok(json!({"messages": out.into_iter().map(|x| x.1).collect::<Vec<_>>()}))
}

/// Arma un borrador con los argumentos; con `old`, lo no dado sale del borrador anterior.
fn draft_from(api: &Api, c: &Caller, a: &Value, old: Option<&[u8]>) -> Result<Draft, ApiError> {
    let store = &api.store;
    let prev = old.and_then(|r| mail_parser::MessageParser::default().parse(r));
    let mut d = Draft {
        message_id: format!("<{}@{}>", random_hex(12), api.hostname),
        date: crate::rfc5322(now()),
        keep_bcc: true,
        ..Default::default()
    };
    // Remitente: la cuenta o un alias suyo.
    d.from = match arg_s(a, "from") {
        Some(f) => {
            let addr = f
                .rsplit_once('<')
                .map(|x| x.1.trim_end_matches('>'))
                .unwrap_or(&f)
                .trim()
                .to_string();
            let e = EmailAddress::parse(&addr)
                .map_err(|_| ApiError::bad(format!("remitente inválido: {f}")))?;
            if store.read(|cn| queries::resolve_recipient(cn, &e))? != Some(c.account.id) {
                return Err(ApiError::forbidden(format!("{addr} no es de tu cuenta")));
            }
            f
        }
        None => prev
            .as_ref()
            .and_then(|p| addr_list(p.from()).into_iter().next())
            .unwrap_or_else(|| c.account.address.clone()),
    };
    let pick = |k: &str, prev_v: Vec<String>| -> Vec<String> {
        if a.get(k).is_some() {
            arg_list(a, k)
        } else {
            prev_v
        }
    };
    d.to = pick(
        "to",
        prev.as_ref().map(|p| addr_list(p.to())).unwrap_or_default(),
    );
    d.cc = pick(
        "cc",
        prev.as_ref().map(|p| addr_list(p.cc())).unwrap_or_default(),
    );
    d.bcc = pick(
        "bcc",
        prev.as_ref()
            .map(|p| addr_list(p.bcc()))
            .unwrap_or_default(),
    );
    d.subject = arg_s(a, "subject")
        .or_else(|| prev.as_ref().and_then(|p| p.subject().map(str::to_string)))
        .unwrap_or_default();
    d.text = arg_s(a, "text")
        .or_else(|| {
            prev.as_ref()
                .and_then(|p| p.body_text(0).map(|t| t.to_string()))
        })
        .unwrap_or_default();
    d.html = arg_s(a, "html").or_else(|| {
        prev.as_ref()
            .filter(|p| {
                p.html_body().len() > 0 && p.html_body().any(|x| x.is_content_type("text", "html"))
            })
            .and_then(|p| p.body_html(0).map(|t| t.to_string()))
    });
    if let Some(p) = &prev {
        d.in_reply_to = p.in_reply_to().and_then(|l| {
            l.first()
                .map(|x| format!("<{}>", x.trim_matches(['<', '>'])))
        });
        d.references = ids_of(p.references())
            .into_iter()
            .map(|x| format!("<{x}>"))
            .collect();
    }
    if let Some(rid) = arg_s(a, "reply_to_id") {
        let (_, e) = locate(store, c.account.id, &rid)?;
        let r = raw(store, &e)?;
        let orig = mail_parser::MessageParser::default()
            .parse(&r)
            .ok_or_else(|| ApiError::internal("mensaje original ilegible"))?;
        let omid = orig
            .message_id()
            .map(|x| format!("<{}>", x.trim_matches(['<', '>'])));
        d.references = ids_of(orig.references())
            .into_iter()
            .map(|x| format!("<{x}>"))
            .collect();
        if let Some(m) = &omid {
            d.references.push(m.clone());
        }
        d.in_reply_to = omid;
        if a.get("subject").is_none() {
            let s = orig.subject().unwrap_or("");
            d.subject = if s.to_ascii_lowercase().starts_with("re:") {
                s.to_string()
            } else {
                format!("Re: {s}")
            };
        }
        if a.get("to").is_none() {
            let rt = addr_list(orig.reply_to());
            d.to = if rt.is_empty() {
                addr_list(orig.from())
            } else {
                rt
            };
        }
    }
    if let Some(list) = a.get("attachments").and_then(Value::as_array) {
        for x in list {
            let filename =
                arg_s(x, "filename").ok_or_else(|| ApiError::bad("adjunto sin `filename`"))?;
            let data = B64
                .decode(
                    arg_s(x, "content_base64")
                        .unwrap_or_default()
                        .replace(['\r', '\n', ' '], ""),
                )
                .map_err(|_| ApiError::bad(format!("{filename}: base64 inválido")))?;
            d.attachments.push(Attachment {
                filename,
                content_type: arg_s(x, "content_type")
                    .unwrap_or_else(|| "application/octet-stream".into()),
                data,
            });
        }
    } else if let Some(p) = &prev {
        for x in p.attachments() {
            d.attachments.push(Attachment {
                filename: x.attachment_name().unwrap_or("adjunto").to_string(),
                content_type: content_type(&x),
                data: x.decoded().to_vec(),
            });
        }
    }
    let total: usize = d.attachments.iter().map(|x| x.data.len()).sum::<usize>() + d.text.len();
    if total > api.max_message_size {
        return Err(ApiError::bad("el mensaje pasa del tamaño máximo"));
    }
    Ok(d)
}

fn save_draft(api: &Api, c: &Caller, d: &Draft) -> Result<Value, ApiError> {
    let m = folder(&api.store, c.account.id, DRAFTS)?;
    let mut f = FlagSet::new();
    f.insert(Flag::Draft);
    f.insert(Flag::Seen);
    let r = api
        .store
        .append_bytes(c.account.id, m.id, &d.build(), now(), f)?;
    Ok(json!({"draft_id": mid(m.id, r.uid), "message_id": d.message_id}))
}

fn pending(store: &Store, acc: AccountId, id: &str) -> Result<Value, ApiError> {
    if !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad("id de envío pendiente inválido"));
    }
    let k = format!("{PENDING}{id}");
    let v = store
        .read(|cn| queries::setting(cn, &k))?
        .ok_or_else(|| ApiError::not_found(format!("no hay envío pendiente {id}")))?;
    let p: Value = serde_json::from_str(&v).map_err(|e| ApiError::internal(e.to_string()))?;
    if p["account"].as_i64() != Some(acc.0) {
        return Err(ApiError::not_found(format!("no hay envío pendiente {id}")));
    }
    Ok(p)
}

/// Quita la cabecera `Bcc` (con sus líneas de continuación) antes de enviar.
fn strip_bcc(raw: &[u8]) -> Vec<u8> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .unwrap_or(raw.len());
    let mut out = Vec::with_capacity(raw.len());
    let mut skip = false;
    for line in raw[..end].split_inclusive(|b| *b == b'\n') {
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            if !skip {
                out.extend_from_slice(line);
            }
            continue;
        }
        skip = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"bcc:");
        if !skip {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(&raw[end..]);
    out
}

async fn send_tool(api: &Api, c: &Caller, name: &str, a: Value) -> Result<Value, ApiError> {
    let direct = c.info.has(Scope::Send);
    let (api2, c2) = (api.clone_handle(), c.clone());
    let acc = c.account.id;
    // Paso 1 (bloqueante): ubicar o crear el borrador.
    let name2 = name.to_string();
    let a2 = a.clone();
    let (draft_id, pending_key) =
        tokio::task::spawn_blocking(move || -> Result<(String, Option<String>), ApiError> {
            match name2.as_str() {
                "send_draft" => Ok((req(&a2, "draft_id")?, None)),
                "confirm_send" => {
                    let pid = req(&a2, "pending_id")?;
                    let p = pending(&api2.store, acc, &pid)?;
                    let msgid = p["message_id"].as_str().unwrap_or("").to_string();
                    let m = folder(&api2.store, acc, DRAFTS)?;
                    for e in api2.store.read(|cn| queries::mailbox_entries(cn, m.id))? {
                        let r = raw(&api2.store, &e)?;
                        if mail_parser::MessageParser::default()
                            .parse(&r)
                            .and_then(|x| x.message_id().map(|y| format!("<{y}>") == msgid))
                            == Some(true)
                        {
                            return Ok((mid(m.id, e.uid), Some(format!("{PENDING}{pid}"))));
                        }
                    }
                    Err(ApiError::not_found(
                        "el borrador del envío pendiente ya no existe",
                    ))
                }
                _ => {
                    let d = draft_from(&api2, &c2, &a2, None)?;
                    let v = save_draft(&api2, &c2, &d)?;
                    Ok((v["draft_id"].as_str().unwrap_or_default().to_string(), None))
                }
            }
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;

    let (api3, draft2) = (api.clone_handle(), draft_id.clone());
    let (mb, e) = tokio::task::spawn_blocking(move || locate(&api3.store, acc, &draft2))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    if mb.name != DRAFTS {
        return Err(ApiError::bad("eso no es un borrador"));
    }
    let r = {
        let (s, e2) = (api.store.clone(), e.clone());
        tokio::task::spawn_blocking(move || raw(&s, &e2))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))??
    };
    let parsed = mail_parser::MessageParser::default()
        .parse(&r)
        .ok_or_else(|| ApiError::internal("borrador ilegible"))?;
    let mut rcpts: Vec<String> = bare(parsed.to());
    rcpts.extend(bare(parsed.cc()));
    rcpts.extend(bare(parsed.bcc()));
    let mut seen = HashSet::new();
    rcpts.retain(|r| seen.insert(r.clone()));
    if rcpts.is_empty() {
        return Err(ApiError::bad("el borrador no tiene destinatarios"));
    }
    let message_id = parsed
        .message_id()
        .map(|x| format!("<{x}>"))
        .unwrap_or_default();
    let subject = parsed.subject().unwrap_or("").to_string();
    let from = bare(parsed.from())
        .into_iter()
        .next()
        .unwrap_or_else(|| c.account.address.clone());

    if !direct {
        // Solo `send_confirm`: queda pendiente.
        let pid = random_hex(8);
        let v = json!({"account": acc.0, "message_id": message_id, "subject": subject, "to": rcpts, "created": now(), "draft_id": draft_id});
        let (k, val) = (format!("{PENDING}{pid}"), v.to_string());
        api.store.write(move |tx| tx.set_setting(&k, &val)).await?;
        tracing::info!(cuenta = %c.account.address, pendiente = %pid, "envío pendiente de confirmación");
        return Ok(json!({
            "sent": false, "needs_confirmation": true, "pending_id": pid, "draft_id": draft_id,
            "message_id": message_id,
            "how_to_confirm": "Alguien con permiso `send` llama a confirm_send con este pending_id, o el administrador corre `quantum-mail admin outbox confirm <pending_id>`.",
        }));
    }

    let Some(sub) = &api.submission else {
        return Err(ApiError::unavailable(
            "el envío no está configurado en este servidor",
        ));
    };
    let body = strip_bcc(&r);
    let env = qm_smtp::Envelope {
        session_id: format!("api-{}", random_hex(6)),
        peer: std::net::IpAddr::from([127, 0, 0, 1]),
        helo: "api".into(),
        esmtp: true,
        tls: Some("HTTP".into()),
        mail_from: qm_smtp::command::Path::Address(
            EmailAddress::parse(&from)
                .map_err(|e| ApiError::bad(format!("remitente inválido: {e}")))?,
        ),
        params: Default::default(),
        rcpts: rcpts
            .iter()
            .map(|r| {
                EmailAddress::parse(r)
                    .map(|address| qm_smtp::Recipient {
                        address,
                        account: None,
                    })
                    .map_err(|e| ApiError::bad(format!("destinatario inválido {r}: {e}")))
            })
            .collect::<Result<_, _>>()?,
        auth: Some(qm_smtp::session::Authenticated {
            account: acc,
            login: c.account.address.clone(),
        }),
    };
    use qm_smtp::Backend;
    let reply = sub.deliver(&env, body.clone()).await;
    if reply.code != 250 {
        return Err(ApiError::new(
            if reply.code >= 500 { 422 } else { 503 },
            "envio_rechazado",
            format!("{} {} {}", reply.code, reply.enhanced, reply.text),
        ));
    }
    let queue_ids: Vec<String> = reply
        .text
        .strip_prefix("en cola ")
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    // Copia en enviados, fuera el borrador y el pendiente.
    let (api4, mbid, uid) = (api.clone_handle(), mb.id, e.uid);
    let sent_id = tokio::task::spawn_blocking(move || -> Result<String, ApiError> {
        let sent = folder(&api4.store, acc, SENT)?;
        let mut f = FlagSet::new();
        f.insert(Flag::Seen);
        let r = api4.store.append_bytes(acc, sent.id, &body, now(), f)?;
        api4.store.write_blocking(move |tx| {
            tx.expunge(mbid, &[uid])?;
            if let Some(k) = &pending_key {
                tx.remove_setting(k)?;
            }
            Ok(())
        })?;
        Ok(mid(sent.id, r.uid))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    tracing::info!(cuenta = %c.account.address, rcpts = rcpts.len(), cola = ?queue_ids, "envío por la API");
    Ok(
        json!({"sent": true, "message_id": message_id, "queue_ids": queue_ids, "sent_id": sent_id, "recipients": rcpts}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_and_dates() {
        assert_eq!(day("1970-01-01").unwrap(), 0);
        assert_eq!(day("2026-12-07").unwrap(), 1_796_601_600);
        assert!(day("2026-13-01").is_err());
        assert_eq!(rfc3339(1_796_644_800), "2026-12-07T12:00:00Z");
    }

    #[test]
    fn bcc_is_removed_with_its_continuation_lines() {
        let r = b"From: a@x\r\nBcc: uno@x,\r\n dos@x\r\nSubject: s\r\n\r\nBcc: en el cuerpo\r\n";
        let o = String::from_utf8(strip_bcc(r)).unwrap();
        assert_eq!(o, "From: a@x\r\nSubject: s\r\n\r\nBcc: en el cuerpo\r\n");
    }
}
