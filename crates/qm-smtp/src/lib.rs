//! SMTP: recepción (puerto 25) y envío autenticado.
#![forbid(unsafe_code)]

pub mod auth;
pub mod command;
pub mod data;
pub mod forward;
pub mod inbound;
pub mod limits;
pub mod reply;
pub mod server;
pub mod session;

pub use reply::Reply;
pub use session::{Backend, BoxIo, Envelope, Recipient, SessionConfig};
