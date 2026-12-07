//! Tipos de dominio: direcciones, ids, banderas, UID y MODSEQ.
#![forbid(unsafe_code)]

mod address;
mod flags;
mod ids;

pub use address::{AddressError, EmailAddress};
pub use flags::{Flag, FlagSet};
pub use ids::{AccountId, BlobId, BlobIdError, MailboxId, MessageId, ModSeq, Uid};
