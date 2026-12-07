//! Almacenamiento: metadatos en SQLite, cuerpos como archivos por hash y una bitácora de cambios
//! que es la fuente de verdad (la base se reconstruye desde ella).
#![forbid(unsafe_code)]

pub mod blob;
pub mod journal;
mod model;
pub mod ops;
pub mod queries;
mod schema;
mod store;

pub use model::*;
pub use store::{AppendResult, FlagMode, Store, StoreOptions, Tx, VerifyReport, open_read_only};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("no existe: {0}")]
    NotFound(String),
    #[error("ya existe: {0}")]
    Conflict(String),
    #[error("inválido: {0}")]
    Invalid(String),
    #[error("cuota excedida")]
    QuotaExceeded,
    #[error("bitácora dañada: {0}")]
    Corrupt(String),
    #[error("el almacén se cerró")]
    Closed,
    #[error(
        "el directorio de datos ya está en uso por otro proceso (¿quantum-mail serve sigue corriendo?)"
    )]
    Locked,
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("e/s: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, StoreError>;
