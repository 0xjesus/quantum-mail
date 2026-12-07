//! Cola de salida: mensajes persistentes en SQLite y archivos, reintentos con espera creciente, vencimiento a
//! 3 días con aviso de no entrega (DSN, RFC 3464), bitácora de cada intento y alertas (relevo que rechaza la
//! credencial, mensaje atorado). El reloj es inyectable para probar el calendario sin esperar.
#![forbid(unsafe_code)]

mod client;
mod clock;
pub mod dkim;
mod dsn;
pub mod forward;
pub mod outbound;
mod queue;
pub mod submission;
mod worker;

pub use client::{RelayConfig, SmtpRelay, TlsMode};
pub use clock::{Clock, FakeClock, SystemClock};
pub use queue::{
    DeliveryLogEntry, Job, NewMessage, Outcome, Pending, Queue, QueueConfig, QueueError,
    RetryPolicy,
};
pub use worker::{
    Alert, AlertSink, BoxFuture, LogAlerts, Quota, Transport, TransportError, Worker,
};
