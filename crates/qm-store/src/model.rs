use qm_types::{AccountId, BlobId, FlagSet, MailboxId, MessageId, ModSeq, Uid};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Admin,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::User => "user",
            Role::Admin => "admin",
        }
    }
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "user" => Some(Role::User),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Account {
    pub id: AccountId,
    pub address: String,
    pub role: Role,
    pub quota: Option<u64>,
    pub created: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Credential {
    pub account: AccountId,
    pub kind: String,
    pub label: String,
    pub hash: String,
    pub created: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Alias {
    pub address: String,
    pub account: AccountId,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mailbox {
    pub id: MailboxId,
    pub account: AccountId,
    pub name: String,
    pub special_use: Option<String>,
    pub uidvalidity: u32,
    pub uidnext: u32,
    pub highestmodseq: u64,
    pub subscribed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MailboxEntry {
    pub uid: Uid,
    pub message: MessageId,
    pub modseq: ModSeq,
    pub flags: FlagSet,
    pub blob: BlobId,
    pub size: u64,
    pub internal_date: i64,
}

/// Carpetas que se crean con cada cuenta: mismos nombres que el servidor actual.
pub const DEFAULT_MAILBOXES: &[(&str, Option<&str>)] = &[
    ("INBOX", None),
    ("Drafts", Some("\\Drafts")),
    ("Sent Items", Some("\\Sent")),
    ("Deleted Items", Some("\\Trash")),
    ("Junk Mail", Some("\\Junk")),
    ("Archive", Some("\\Archive")),
];

/// Separador de jerarquía de carpetas.
pub const HIERARCHY_DELIMITER: char = '/';
