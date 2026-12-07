//! Esquema de la base. Si cambia `VERSION`, la base se reconstruye desde la bitácora.
pub const VERSION: i64 = 2;

pub const DDL: &str = r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE domains (name TEXT PRIMARY KEY);
CREATE TABLE domain_aliases (alias TEXT PRIMARY KEY, target TEXT NOT NULL);
CREATE TABLE accounts (
  id INTEGER PRIMARY KEY, address TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
  quota INTEGER, created INTEGER NOT NULL
);
CREATE TABLE credentials (
  account INTEGER NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL, hash TEXT NOT NULL,
  created INTEGER NOT NULL, PRIMARY KEY (account, kind, label)
);
CREATE TABLE aliases (address TEXT PRIMARY KEY, account INTEGER NOT NULL);
CREATE INDEX aliases_account ON aliases(account);
CREATE TABLE mailboxes (
  id INTEGER PRIMARY KEY, account INTEGER NOT NULL, name TEXT NOT NULL, special_use TEXT,
  uidvalidity INTEGER NOT NULL, uidnext INTEGER NOT NULL, highestmodseq INTEGER NOT NULL,
  subscribed INTEGER NOT NULL, UNIQUE (account, name)
);
CREATE TABLE messages (
  id INTEGER PRIMARY KEY, account INTEGER NOT NULL, blob TEXT NOT NULL, size INTEGER NOT NULL,
  internal_date INTEGER NOT NULL
);
CREATE INDEX messages_account ON messages(account);
CREATE INDEX messages_blob ON messages(blob);
CREATE TABLE mailbox_messages (
  mailbox INTEGER NOT NULL, uid INTEGER NOT NULL, message INTEGER NOT NULL, modseq INTEGER NOT NULL,
  flags TEXT NOT NULL, PRIMARY KEY (mailbox, uid)
) WITHOUT ROWID;
CREATE INDEX mailbox_messages_message ON mailbox_messages(message);
CREATE INDEX mailbox_messages_modseq ON mailbox_messages(mailbox, modseq);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#;

/// Tablas y orden para el volcado canónico (comparar bases).
pub const DUMP: &[(&str, &str)] = &[
    ("meta", "key"),
    ("domains", "name"),
    ("domain_aliases", "alias"),
    ("accounts", "id"),
    ("credentials", "account, kind, label"),
    ("aliases", "address"),
    ("mailboxes", "id"),
    ("messages", "id"),
    ("mailbox_messages", "mailbox, uid"),
    ("settings", "key"),
];
