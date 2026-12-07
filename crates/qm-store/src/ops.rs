//! Cambios atómicos. Cada uno se guarda en la bitácora y se aplica a SQLite con `apply`, que es
//! determinista: aplicar la misma lista de cambios a una base vacía da siempre la misma base.
use qm_types::{AccountId, BlobId, FlagSet, MailboxId, MessageId, ModSeq, Uid};
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "t")]
pub enum Op {
    DomainAdd {
        name: String,
    },
    DomainRemove {
        name: String,
    },
    DomainAliasAdd {
        alias: String,
        target: String,
    },
    DomainAliasRemove {
        alias: String,
    },
    AccountAdd {
        id: AccountId,
        address: String,
        role: crate::Role,
        quota: Option<u64>,
        created: i64,
    },
    AccountRemove {
        id: AccountId,
    },
    AccountSetQuota {
        id: AccountId,
        quota: Option<u64>,
    },
    CredentialSet {
        account: AccountId,
        kind: String,
        label: String,
        hash: String,
        created: i64,
    },
    CredentialRemove {
        account: AccountId,
        kind: String,
        label: String,
    },
    AliasAdd {
        address: String,
        account: AccountId,
    },
    AliasRemove {
        address: String,
    },
    MailboxCreate {
        id: MailboxId,
        account: AccountId,
        name: String,
        special_use: Option<String>,
        uidvalidity: u32,
    },
    MailboxRename {
        id: MailboxId,
        name: String,
    },
    MailboxDelete {
        id: MailboxId,
    },
    MailboxSubscribe {
        id: MailboxId,
        subscribed: bool,
    },
    MessageAppend {
        message: MessageId,
        account: AccountId,
        mailbox: MailboxId,
        uid: Uid,
        modseq: ModSeq,
        blob: BlobId,
        size: u64,
        internal_date: i64,
        flags: FlagSet,
    },
    MessageCopy {
        message: MessageId,
        mailbox: MailboxId,
        uid: Uid,
        modseq: ModSeq,
        flags: FlagSet,
    },
    FlagsSet {
        mailbox: MailboxId,
        uid: Uid,
        flags: FlagSet,
        modseq: ModSeq,
    },
    Expunge {
        mailbox: MailboxId,
        uids: Vec<Uid>,
        modseq: ModSeq,
    },
    /// Ajuste de operación (rutas, relevos, llaves DKIM). Los secretos llegan ya cifrados.
    SettingSet {
        key: String,
        value: String,
    },
    SettingRemove {
        key: String,
    },
}

fn bump(c: &Connection, key: &str, value: i64) -> crate::Result<()> {
    c.prepare_cached(
        "INSERT INTO meta(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = max(value, excluded.value)",
    )?
    .execute(params![key, value])?;
    Ok(())
}

fn touch_mailbox(
    c: &Connection,
    mailbox: MailboxId,
    uidnext: Option<u32>,
    modseq: ModSeq,
) -> crate::Result<()> {
    c.prepare_cached(
        "UPDATE mailboxes SET uidnext = max(uidnext, coalesce(?2, uidnext)),
         highestmodseq = max(highestmodseq, ?3) WHERE id = ?1",
    )?
    .execute(params![mailbox.0, uidnext, modseq.0 as i64])?;
    Ok(())
}

fn drop_orphans(c: &Connection, ids: &[i64]) -> crate::Result<()> {
    let mut st = c.prepare_cached(
        "DELETE FROM messages WHERE id = ?1
         AND NOT EXISTS (SELECT 1 FROM mailbox_messages WHERE message = ?1)",
    )?;
    for id in ids {
        st.execute([id])?;
    }
    Ok(())
}

/// Aplica un cambio a la base. Determinista: no lee el reloj ni genera valores.
pub fn apply(c: &Connection, op: &Op) -> crate::Result<()> {
    match op {
        Op::DomainAdd { name } => {
            c.execute("INSERT INTO domains(name) VALUES (?1)", [name])?;
        }
        Op::DomainRemove { name } => {
            c.execute("DELETE FROM domain_aliases WHERE target = ?1", [name])?;
            c.execute("DELETE FROM domains WHERE name = ?1", [name])?;
        }
        Op::DomainAliasAdd { alias, target } => {
            c.execute(
                "INSERT INTO domain_aliases(alias, target) VALUES (?1, ?2)",
                [alias, target],
            )?;
        }
        Op::DomainAliasRemove { alias } => {
            c.execute("DELETE FROM domain_aliases WHERE alias = ?1", [alias])?;
        }
        Op::AccountAdd {
            id,
            address,
            role,
            quota,
            created,
        } => {
            c.execute(
                "INSERT INTO accounts(id, address, role, quota, created) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id.0, address, role.as_str(), quota.map(|q| q as i64), created],
            )?;
            bump(c, "next_account", id.0 + 1)?;
        }
        Op::AccountRemove { id } => {
            c.execute(
                "DELETE FROM mailbox_messages WHERE mailbox IN (SELECT id FROM mailboxes WHERE account = ?1)",
                [id.0],
            )?;
            c.execute("DELETE FROM messages WHERE account = ?1", [id.0])?;
            c.execute("DELETE FROM mailboxes WHERE account = ?1", [id.0])?;
            c.execute("DELETE FROM aliases WHERE account = ?1", [id.0])?;
            c.execute("DELETE FROM credentials WHERE account = ?1", [id.0])?;
            c.execute("DELETE FROM accounts WHERE id = ?1", [id.0])?;
        }
        Op::AccountSetQuota { id, quota } => {
            c.execute(
                "UPDATE accounts SET quota = ?2 WHERE id = ?1",
                params![id.0, quota.map(|q| q as i64)],
            )?;
        }
        Op::CredentialSet {
            account,
            kind,
            label,
            hash,
            created,
        } => {
            c.execute(
                "INSERT OR REPLACE INTO credentials(account, kind, label, hash, created)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![account.0, kind, label, hash, created],
            )?;
        }
        Op::CredentialRemove {
            account,
            kind,
            label,
        } => {
            c.execute(
                "DELETE FROM credentials WHERE account = ?1 AND kind = ?2 AND label = ?3",
                params![account.0, kind, label],
            )?;
        }
        Op::AliasAdd { address, account } => {
            c.execute(
                "INSERT INTO aliases(address, account) VALUES (?1, ?2)",
                params![address, account.0],
            )?;
        }
        Op::SettingSet { key, value } => {
            c.execute(
                "INSERT INTO settings(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [key, value],
            )?;
        }
        Op::SettingRemove { key } => {
            c.execute("DELETE FROM settings WHERE key = ?1", [key])?;
        }
        Op::AliasRemove { address } => {
            c.execute("DELETE FROM aliases WHERE address = ?1", [address])?;
        }
        Op::MailboxCreate {
            id,
            account,
            name,
            special_use,
            uidvalidity,
        } => {
            c.execute(
                "INSERT INTO mailboxes(id, account, name, special_use, uidvalidity, uidnext, highestmodseq, subscribed)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, 1)",
                params![id.0, account.0, name, special_use, uidvalidity],
            )?;
            bump(c, "next_mailbox", id.0 + 1)?;
            bump(c, "last_uidvalidity", *uidvalidity as i64)?;
        }
        Op::MailboxRename { id, name } => {
            c.execute(
                "UPDATE mailboxes SET name = ?2 WHERE id = ?1",
                params![id.0, name],
            )?;
        }
        Op::MailboxDelete { id } => {
            let ids: Vec<i64> = c
                .prepare("SELECT message FROM mailbox_messages WHERE mailbox = ?1")?
                .query_map([id.0], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            c.execute("DELETE FROM mailbox_messages WHERE mailbox = ?1", [id.0])?;
            drop_orphans(c, &ids)?;
            c.execute("DELETE FROM mailboxes WHERE id = ?1", [id.0])?;
        }
        Op::MailboxSubscribe { id, subscribed } => {
            c.execute(
                "UPDATE mailboxes SET subscribed = ?2 WHERE id = ?1",
                params![id.0, subscribed],
            )?;
        }
        Op::MessageAppend {
            message,
            account,
            mailbox,
            uid,
            modseq,
            blob,
            size,
            internal_date,
            flags,
        } => {
            c.prepare_cached(
                "INSERT INTO messages(id, account, blob, size, internal_date) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![message.0, account.0, blob.to_hex(), *size as i64, internal_date])?;
            c.prepare_cached(
                "INSERT INTO mailbox_messages(mailbox, uid, message, modseq, flags) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![mailbox.0, uid.0, message.0, modseq.0 as i64, flags.to_string()])?;
            touch_mailbox(c, *mailbox, Some(uid.0 + 1), *modseq)?;
            bump(c, "next_message", message.0 + 1)?;
        }
        Op::MessageCopy {
            message,
            mailbox,
            uid,
            modseq,
            flags,
        } => {
            c.prepare_cached(
                "INSERT INTO mailbox_messages(mailbox, uid, message, modseq, flags) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![mailbox.0, uid.0, message.0, modseq.0 as i64, flags.to_string()])?;
            touch_mailbox(c, *mailbox, Some(uid.0 + 1), *modseq)?;
        }
        Op::FlagsSet {
            mailbox,
            uid,
            flags,
            modseq,
        } => {
            c.prepare_cached(
                "UPDATE mailbox_messages SET flags = ?3, modseq = ?4 WHERE mailbox = ?1 AND uid = ?2",
            )?
            .execute(params![mailbox.0, uid.0, flags.to_string(), modseq.0 as i64])?;
            touch_mailbox(c, *mailbox, None, *modseq)?;
        }
        Op::Expunge {
            mailbox,
            uids,
            modseq,
        } => {
            let mut ids = Vec::with_capacity(uids.len());
            {
                let mut get = c.prepare_cached(
                    "SELECT message FROM mailbox_messages WHERE mailbox = ?1 AND uid = ?2",
                )?;
                let mut del = c.prepare_cached(
                    "DELETE FROM mailbox_messages WHERE mailbox = ?1 AND uid = ?2",
                )?;
                for uid in uids {
                    if let Some(id) = get
                        .query_row(params![mailbox.0, uid.0], |r| r.get::<_, i64>(0))
                        .optional()?
                    {
                        ids.push(id);
                    }
                    del.execute(params![mailbox.0, uid.0])?;
                }
            }
            drop_orphans(c, &ids)?;
            touch_mailbox(c, *mailbox, None, *modseq)?;
        }
    }
    Ok(())
}
