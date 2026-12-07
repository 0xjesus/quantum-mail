//! Cuentas y autenticación: verificación de hashes (argon2 y formatos heredados), contraseñas de
//! aplicación, regrabado a argon2id y bloqueo por intentos fallidos.
#![forbid(unsafe_code)]

mod hash;
mod throttle;
pub mod token;
pub mod vault;

pub use hash::{HashError, hash_password, needs_rehash, scheme_of, verify_password};
pub use throttle::{Blocked, Throttle, ThrottlePolicy};

use qm_store::{Store, queries};
use qm_types::{AccountId, EmailAddress};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("usuario o contraseña incorrectos")]
    Invalid,
    #[error("bloqueado temporalmente")]
    Blocked,
    #[error("error interno: {0}")]
    Internal(String),
}

/// Hash fijo para gastar el mismo tiempo cuando el usuario no existe (no revelar qué cuentas existen).
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Comprueba usuario y contraseña. `login` es la dirección de la cuenta. Acepta la contraseña
/// principal y las de aplicación. Si la principal estaba en un formato heredado, la regraba en argon2id.
/// Hace trabajo de CPU (argon2): desde código asíncrono, llamarla con `spawn_blocking`.
pub fn authenticate(store: &Store, login: &str, password: &str) -> Result<AccountId, AuthError> {
    let internal = |e: qm_store::StoreError| AuthError::Internal(e.to_string());
    let Ok(addr) = EmailAddress::parse(login) else {
        let _ = verify_password(DUMMY_HASH, password);
        return Err(AuthError::Invalid);
    };
    let canonical = addr.canonical();
    let account = store
        .read(|c| queries::account_by_address(c, &canonical))
        .map_err(internal)?;
    let Some(account) = account else {
        let _ = verify_password(DUMMY_HASH, password);
        return Err(AuthError::Invalid);
    };
    let creds = store
        .read(|c| queries::credentials(c, account.id))
        .map_err(internal)?;
    for cred in &creds {
        if verify_password(&cred.hash, password) == Ok(true) {
            if cred.kind == "password" && needs_rehash(&cred.hash) {
                let fresh = hash_password(password);
                let (id, kind, label) = (account.id, cred.kind.clone(), cred.label.clone());
                store
                    .write_blocking(move |tx| tx.set_credential(id, &kind, &label, &fresh))
                    .map_err(internal)?;
            }
            return Ok(account.id);
        }
    }
    if creds.is_empty() {
        let _ = verify_password(DUMMY_HASH, password);
    }
    Err(AuthError::Invalid)
}

/// Verificaciones de contraseña que pueden correr a la vez. argon2id con los parámetros actuales reserva 19 MiB por
/// verificación: sin este tope, una ráfaga de inicios de sesión (o de fuerza bruta) dispara la memoria.
pub const MAX_CONCURRENT_VERIFICATIONS: usize = 2;

static GATE: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_VERIFICATIONS);
static IN_PROGRESS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Verificaciones en curso en este momento (para pruebas y métricas).
pub fn verifications_in_progress() -> usize {
    IN_PROGRESS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Como [`authenticate`], desde código asíncrono: espera turno (como mucho
/// [`MAX_CONCURRENT_VERIFICATIONS`] a la vez) y hace el trabajo de CPU fuera del runtime.
pub async fn authenticate_async(
    store: &Store,
    login: &str,
    password: &str,
) -> Result<AccountId, AuthError> {
    let _turn = GATE
        .acquire()
        .await
        .map_err(|_| AuthError::Internal("cerrado".into()))?;
    let (store, login, password) = (store.clone(), login.to_string(), password.to_string());
    tokio::task::spawn_blocking(move || {
        use std::sync::atomic::Ordering;
        IN_PROGRESS.fetch_add(1, Ordering::Relaxed);
        let r = authenticate(&store, &login, &password);
        IN_PROGRESS.fetch_sub(1, Ordering::Relaxed);
        r
    })
    .await
    .unwrap_or_else(|_| Err(AuthError::Internal("tarea".into())))
}
