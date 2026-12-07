//! Consultas de lectura sobre una conexión.
use crate::{Account, Alias, Credential, Mailbox, MailboxEntry, Result, Role, schema};
use qm_types::{AccountId, BlobId, EmailAddress, FlagSet, MailboxId, MessageId, ModSeq, Uid};
use rusqlite::{Connection, OptionalExtension, Row, params};

fn account_row(r: &Row) -> rusqlite::Result<Account> {
    Ok(Account {
        id: AccountId(r.get(0)?),
        address: r.get(1)?,
        role: Role::parse(&r.get::<_, String>(2)?).unwrap_or(Role::User),
        quota: r.get::<_, Option<i64>>(3)?.map(|q| q as u64),
        created: r.get(4)?,
    })
}

const ACCOUNT_COLS: &str = "id, address, role, quota, created";

pub fn account_by_address(c: &Connection, addr: &str) -> Result<Option<Account>> {
    Ok(c.prepare_cached(&format!(
        "SELECT {ACCOUNT_COLS} FROM accounts WHERE address = ?1"
    ))?
    .query_row([addr.to_lowercase()], account_row)
    .optional()?)
}

pub fn account(c: &Connection, id: AccountId) -> Result<Option<Account>> {
    Ok(c.prepare_cached(&format!(
        "SELECT {ACCOUNT_COLS} FROM accounts WHERE id = ?1"
    ))?
    .query_row([id.0], account_row)
    .optional()?)
}

pub fn list_accounts(c: &Connection) -> Result<Vec<Account>> {
    Ok(c.prepare(&format!(
        "SELECT {ACCOUNT_COLS} FROM accounts ORDER BY address"
    ))?
    .query_map([], account_row)?
    .collect::<rusqlite::Result<_>>()?)
}

pub fn list_domains(c: &Connection) -> Result<Vec<String>> {
    Ok(c.prepare("SELECT name FROM domains ORDER BY name")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub fn list_domain_aliases(c: &Connection) -> Result<Vec<(String, String)>> {
    Ok(
        c.prepare("SELECT alias, target FROM domain_aliases ORDER BY alias")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?,
    )
}

pub fn list_aliases(c: &Connection) -> Result<Vec<Alias>> {
    Ok(
        c.prepare("SELECT address, account FROM aliases ORDER BY address")?
            .query_map([], |r| {
                Ok(Alias {
                    address: r.get(0)?,
                    account: AccountId(r.get(1)?),
                })
            })?
            .collect::<rusqlite::Result<_>>()?,
    )
}

pub fn credentials(c: &Connection, a: AccountId) -> Result<Vec<Credential>> {
    Ok(c.prepare_cached(
        "SELECT account, kind, label, hash, created FROM credentials WHERE account = ?1 ORDER BY kind, label",
    )?
    .query_map([a.0], |r| {
        Ok(Credential {
            account: AccountId(r.get(0)?),
            kind: r.get(1)?,
            label: r.get(2)?,
            hash: r.get(3)?,
            created: r.get(4)?,
        })
    })?
    .collect::<rusqlite::Result<_>>()?)
}

fn mailbox_row(r: &Row) -> rusqlite::Result<Mailbox> {
    Ok(Mailbox {
        id: MailboxId(r.get(0)?),
        account: AccountId(r.get(1)?),
        name: r.get(2)?,
        special_use: r.get(3)?,
        uidvalidity: r.get(4)?,
        uidnext: r.get(5)?,
        highestmodseq: r.get::<_, i64>(6)? as u64,
        subscribed: r.get(7)?,
    })
}

const MAILBOX_COLS: &str =
    "id, account, name, special_use, uidvalidity, uidnext, highestmodseq, subscribed";

pub fn list_mailboxes(c: &Connection, a: AccountId) -> Result<Vec<Mailbox>> {
    Ok(c.prepare_cached(&format!(
        "SELECT {MAILBOX_COLS} FROM mailboxes WHERE account = ?1 ORDER BY name"
    ))?
    .query_map([a.0], mailbox_row)?
    .collect::<rusqlite::Result<_>>()?)
}

pub fn mailbox(c: &Connection, id: MailboxId) -> Result<Option<Mailbox>> {
    Ok(c.prepare_cached(&format!(
        "SELECT {MAILBOX_COLS} FROM mailboxes WHERE id = ?1"
    ))?
    .query_row([id.0], mailbox_row)
    .optional()?)
}

/// Busca por nombre sin distinguir mayúsculas.
pub fn mailbox_by_name(c: &Connection, a: AccountId, name: &str) -> Result<Option<Mailbox>> {
    Ok(c.prepare_cached(&format!(
        "SELECT {MAILBOX_COLS} FROM mailboxes WHERE account = ?1 AND lower(name) = lower(?2)"
    ))?
    .query_row(params![a.0, name], mailbox_row)
    .optional()?)
}

fn entry_row(r: &Row) -> rusqlite::Result<MailboxEntry> {
    let blob: String = r.get(4)?;
    Ok(MailboxEntry {
        uid: Uid(r.get(0)?),
        message: MessageId(r.get(1)?),
        modseq: ModSeq(r.get::<_, i64>(2)? as u64),
        flags: FlagSet::parse(&r.get::<_, String>(3)?),
        blob: BlobId::from_hex(&blob).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
        })?,
        size: r.get::<_, i64>(5)? as u64,
        internal_date: r.get(6)?,
    })
}

const ENTRY_SQL: &str =
    "SELECT mm.uid, mm.message, mm.modseq, mm.flags, m.blob, m.size, m.internal_date
     FROM mailbox_messages mm JOIN messages m ON m.id = mm.message";

/// Mensajes de una carpeta, por UID ascendente.
pub fn mailbox_entries(c: &Connection, id: MailboxId) -> Result<Vec<MailboxEntry>> {
    Ok(c.prepare_cached(&format!(
        "{ENTRY_SQL} WHERE mm.mailbox = ?1 ORDER BY mm.uid"
    ))?
    .query_map([id.0], entry_row)?
    .collect::<rusqlite::Result<_>>()?)
}

/// Mensajes con UID entre `lo` y `hi` (inclusive), por UID ascendente.
pub fn mailbox_entries_range(
    c: &Connection,
    id: MailboxId,
    lo: Uid,
    hi: Uid,
) -> Result<Vec<MailboxEntry>> {
    Ok(c.prepare_cached(&format!(
        "{ENTRY_SQL} WHERE mm.mailbox = ?1 AND mm.uid BETWEEN ?2 AND ?3 ORDER BY mm.uid"
    ))?
    .query_map(params![id.0, lo.0, hi.0], entry_row)?
    .collect::<rusqlite::Result<_>>()?)
}

/// (UID, banderas) de una carpeta, por UID ascendente; con `since`, solo lo cambiado después de ese MODSEQ.
pub fn mailbox_flags(
    c: &Connection,
    id: MailboxId,
    since: Option<u64>,
) -> Result<Vec<(Uid, FlagSet)>> {
    // Con `since` se usa el índice (mailbox, modseq) y se ordena aquí: con ORDER BY uid, SQLite prefiere recorrer la
    // carpeta entera por la clave primaria, y esto corre en cada aviso de IDLE.
    let sql = if since.is_some() {
        "SELECT uid, flags FROM mailbox_messages WHERE mailbox = ?1 AND modseq > ?2"
    } else {
        "SELECT uid, flags FROM mailbox_messages WHERE mailbox = ?1 AND modseq > ?2 ORDER BY uid"
    };
    let mut st = c.prepare_cached(sql)?;
    let rows = st.query_map(params![id.0, since.unwrap_or(0) as i64], |r| {
        Ok((
            Uid(r.get::<_, i64>(0)? as u32),
            FlagSet::parse(&r.get::<_, String>(1)?),
        ))
    })?;
    let mut v: Vec<(Uid, FlagSet)> = rows.collect::<rusqlite::Result<_>>()?;
    if since.is_some() {
        v.sort_unstable_by_key(|x| x.0);
    }
    Ok(v)
}

/// UID de los mensajes de una carpeta, ascendentes.
pub fn mailbox_uids(c: &Connection, id: MailboxId) -> Result<Vec<Uid>> {
    let mut st =
        c.prepare_cached("SELECT uid FROM mailbox_messages WHERE mailbox = ?1 ORDER BY uid")?;
    let rows = st.query_map([id.0], |r| Ok(Uid(r.get::<_, i64>(0)? as u32)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn mailbox_count(c: &Connection, id: MailboxId) -> Result<usize> {
    Ok(
        c.prepare_cached("SELECT count(*) FROM mailbox_messages WHERE mailbox = ?1")?
            .query_row([id.0], |r| r.get::<_, i64>(0))? as usize,
    )
}

pub fn mailbox_entry(c: &Connection, id: MailboxId, uid: Uid) -> Result<Option<MailboxEntry>> {
    Ok(c.prepare_cached(&format!(
        "{ENTRY_SQL} WHERE mm.mailbox = ?1 AND mm.uid = ?2"
    ))?
    .query_row(params![id.0, uid.0], entry_row)
    .optional()?)
}

/// El dominio es nuestro (propio o alias de dominio).
pub fn is_local_domain(c: &Connection, d: &str) -> Result<bool> {
    let d = d.to_lowercase();
    Ok(c.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM domains WHERE name = ?1) OR EXISTS(SELECT 1 FROM domain_aliases WHERE alias = ?1)",
    )?
    .query_row([d], |r| r.get(0))?)
}

/// Dominio real si `d` es un alias de dominio.
pub fn domain_target(c: &Connection, d: &str) -> Result<Option<String>> {
    Ok(
        c.prepare_cached("SELECT target FROM domain_aliases WHERE alias = ?1")?
            .query_row([d.to_lowercase()], |r| r.get(0))
            .optional()?,
    )
}

fn lookup_exact(c: &Connection, canonical: &str) -> Result<Option<AccountId>> {
    let a: Option<i64> = c
        .prepare_cached(
            "SELECT id FROM accounts WHERE address = ?1
             UNION ALL SELECT account FROM aliases WHERE address = ?1 LIMIT 1",
        )?
        .query_row([canonical], |r| r.get(0))
        .optional()?;
    Ok(a.map(AccountId))
}

/// A qué cuenta va un destinatario: cuenta, alias, alias de dominio y `+etiqueta`.
pub fn resolve_recipient(c: &Connection, a: &EmailAddress) -> Result<Option<AccountId>> {
    let a = match domain_target(c, a.domain())? {
        Some(target) => a.with_domain(&target),
        None => a.clone(),
    };
    let known: bool = c
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM domains WHERE name = ?1)")?
        .query_row([a.domain()], |r| r.get(0))?;
    if !known {
        return Ok(None);
    }
    if let Some(id) = lookup_exact(c, &a.canonical())? {
        return Ok(Some(id));
    }
    match a.without_subaddress() {
        (base, Some(_)) => lookup_exact(c, &base.canonical()),
        _ => Ok(None),
    }
}

pub fn account_usage(c: &Connection, a: AccountId) -> Result<u64> {
    Ok(
        c.prepare_cached("SELECT coalesce(sum(size), 0) FROM messages WHERE account = ?1")?
            .query_row([a.0], |r| r.get::<_, i64>(0))? as u64,
    )
}

pub fn meta(c: &Connection, key: &str) -> Result<i64> {
    Ok(c.prepare_cached("SELECT value FROM meta WHERE key = ?1")?
        .query_row([key], |r| r.get(0))
        .optional()?
        .unwrap_or(0))
}

/// Todos los cuerpos que algún mensaje usa.
pub fn referenced_blobs(c: &Connection) -> Result<Vec<BlobId>> {
    let v: Vec<String> = c
        .prepare("SELECT DISTINCT blob FROM messages ORDER BY blob")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    v.iter()
        .map(|h| BlobId::from_hex(h).map_err(|_| crate::StoreError::Corrupt(format!("blob {h}"))))
        .collect()
}

/// Texto con todas las filas de todas las tablas en orden fijo: dos bases son iguales si su volcado lo es.
pub fn canonical_dump(c: &Connection) -> Result<String> {
    use std::fmt::Write;
    let mut out = String::new();
    for (table, order) in schema::DUMP {
        writeln!(out, "## {table}").ok();
        let mut st = c.prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))?;
        let n = st.column_count();
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let mut cols = Vec::with_capacity(n);
            for i in 0..n {
                let v: rusqlite::types::Value = r.get(i)?;
                cols.push(format!("{v:?}"));
            }
            writeln!(out, "{}", cols.join("\t")).ok();
        }
    }
    Ok(out)
}

pub fn setting(c: &Connection, key: &str) -> Result<Option<String>> {
    Ok(
        c.prepare_cached("SELECT value FROM settings WHERE key = ?1")?
            .query_row([key], |r| r.get(0))
            .optional()?,
    )
}

/// Ajustes cuya clave empieza con `prefix`, en orden de clave.
pub fn settings_with_prefix(c: &Connection, prefix: &str) -> Result<Vec<(String, String)>> {
    let mut st = c.prepare_cached(
        "SELECT key, value FROM settings WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key",
    )?;
    let rows = st.query_map([prefix], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Mensajes con id mayor que `after`, en orden de id, como mucho `limit` (para índices derivados, como el de búsqueda).
pub fn messages_after(
    c: &Connection,
    after: i64,
    limit: usize,
) -> Result<Vec<(MessageId, BlobId)>> {
    let mut st =
        c.prepare_cached("SELECT id, blob FROM messages WHERE id > ?1 ORDER BY id LIMIT ?2")?;
    let rows = st.query_map(params![after, limit as i64], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out = vec![];
    for row in rows {
        let (id, hex) = row?;
        let blob = BlobId::from_hex(&hex).map_err(|e| crate::StoreError::Corrupt(e.to_string()))?;
        out.push((MessageId(id), blob));
    }
    Ok(out)
}

/// Todos los (id, cuerpo) de mensajes, en orden de id.
pub fn message_blobs(c: &Connection) -> Result<Vec<(i64, String)>> {
    let mut st = c.prepare_cached("SELECT id, blob FROM messages ORDER BY id")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
