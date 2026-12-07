//! Tokens de API con permisos. Se guardan solo como SHA-256 (`settings`, clave `token:<hash>`), con su cuenta, sus
//! permisos y su vencimiento. El token en claro se muestra una sola vez, al crearlo.
use qm_store::{Store, StoreError, queries};
use qm_types::AccountId;
use sha2::{Digest, Sha256};

const PREFIX: &str = "token:";

/// Permisos. Son independientes: un token de agente típico es `read` + `draft`.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Buscar, leer, hilos, carpetas, adjuntos, estado de entrega de lo propio.
    Read,
    /// Crear, cambiar y borrar borradores. No envía.
    Draft,
    /// Mover, banderas y etiquetas, borrar (a la papelera).
    Organize,
    /// Enviar directamente.
    Send,
    /// Enviar con confirmación: el envío queda pendiente hasta que alguien con `send` (o el administrador) lo
    /// confirme.
    SendConfirm,
    /// Ver y crear alias propios.
    Aliases,
    /// API de administración (dominios, cuentas, cola, alertas). No lee correo.
    Admin,
    /// Leer `/metrics`.
    Metrics,
}

impl Scope {
    pub const ALL: [Scope; 8] = [
        Scope::Read,
        Scope::Draft,
        Scope::Organize,
        Scope::Send,
        Scope::SendConfirm,
        Scope::Aliases,
        Scope::Admin,
        Scope::Metrics,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Draft => "draft",
            Scope::Organize => "organize",
            Scope::Send => "send",
            Scope::SendConfirm => "send_confirm",
            Scope::Aliases => "aliases",
            Scope::Admin => "admin",
            Scope::Metrics => "metrics",
        }
    }

    pub fn parse(s: &str) -> Option<Scope> {
        Scope::ALL.into_iter().find(|x| x.name() == s.trim())
    }

    /// Permisos que solo tienen sentido con una cuenta.
    pub fn needs_account(self) -> bool {
        !matches!(self, Scope::Admin | Scope::Metrics)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TokenInfo {
    pub account: Option<AccountId>,
    pub scopes: Vec<Scope>,
    pub label: String,
    pub created: i64,
    pub expires: Option<i64>,
}

impl TokenInfo {
    pub fn has(&self, s: Scope) -> bool {
        self.scopes.contains(&s)
    }
}

fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Crea un token y devuelve el texto en claro (no se puede volver a ver) y su id corto (para revocarlo).
pub fn create(
    store: &Store,
    account: Option<AccountId>,
    scopes: &[Scope],
    label: &str,
    expires: Option<i64>,
) -> Result<(String, String), TokenError> {
    if scopes.is_empty() {
        return Err(TokenError::Invalid(
            "un token necesita al menos un permiso".into(),
        ));
    }
    if account.is_none() && scopes.iter().any(|s| s.needs_account()) {
        return Err(TokenError::Invalid(
            "los permisos de correo necesitan una cuenta".into(),
        ));
    }
    if account.is_some() && scopes.contains(&Scope::Admin) {
        return Err(TokenError::Invalid(
            "un token de administración no va atado a una cuenta".into(),
        ));
    }
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| TokenError::Invalid(e.to_string()))?;
    use base64::Engine;
    let token = format!(
        "qm_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let h = hash(&token);
    let mut scopes = scopes.to_vec();
    scopes.sort();
    scopes.dedup();
    let info = TokenInfo {
        account,
        scopes,
        label: label.to_string(),
        created: now(),
        expires,
    };
    let value = serde_json::to_string(&info).map_err(|e| TokenError::Invalid(e.to_string()))?;
    let key = format!("{PREFIX}{h}");
    store.write_blocking(move |tx| tx.set_setting(&key, &value))?;
    Ok((token, h[..12].to_string()))
}

/// Comprueba un token: existe, no venció y su cuenta sigue existiendo.
pub fn verify(store: &Store, token: &str) -> Result<Option<TokenInfo>, TokenError> {
    if !token.starts_with("qm_") || token.len() > 100 {
        return Ok(None);
    }
    let key = format!("{PREFIX}{}", hash(token));
    let Some(v) = store.read(|c| queries::setting(c, &key))? else {
        return Ok(None);
    };
    let info: TokenInfo =
        serde_json::from_str(&v).map_err(|e| TokenError::Invalid(e.to_string()))?;
    if info.expires.is_some_and(|e| e <= now()) {
        return Ok(None);
    }
    if let Some(a) = info.account
        && store.read(|c| queries::account(c, a))?.is_none()
    {
        return Ok(None);
    }
    Ok(Some(info))
}

/// Tokens guardados: (id corto, datos). Nunca el token.
pub fn list(store: &Store) -> Result<Vec<(String, TokenInfo)>, TokenError> {
    let rows = store.read(|c| queries::settings_with_prefix(c, PREFIX))?;
    let mut out = vec![];
    for (k, v) in rows {
        let h = &k[PREFIX.len()..];
        if let Ok(info) = serde_json::from_str(&v) {
            out.push((h[..12.min(h.len())].to_string(), info));
        }
    }
    Ok(out)
}

/// Revoca por id corto (los 12 primeros caracteres del hash). Devuelve si había uno.
pub fn revoke(store: &Store, id: &str) -> Result<bool, TokenError> {
    if id.len() < 8 {
        return Err(TokenError::Invalid("id demasiado corto".into()));
    }
    let rows = store.read(|c| queries::settings_with_prefix(c, PREFIX))?;
    let hits: Vec<String> = rows
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| k[PREFIX.len()..].starts_with(id))
        .collect();
    if hits.len() > 1 {
        return Err(TokenError::Invalid("id ambiguo".into()));
    }
    let Some(k) = hits.into_iter().next() else {
        return Ok(false);
    };
    store.write_blocking(move |tx| tx.remove_setting(&k))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qm_store::{Role, StoreOptions};
    use qm_types::EmailAddress;

    fn store() -> (tempfile::TempDir, Store, AccountId) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(
            d.path(),
            StoreOptions {
                sync: false,
                readers: 2,
            },
        )
        .unwrap();
        let id = s
            .write_blocking(|tx| {
                tx.add_domain("correo.test")?;
                tx.create_account(
                    &EmailAddress::parse("a@correo.test").unwrap(),
                    Role::User,
                    None,
                )
            })
            .unwrap();
        (d, s, id)
    }

    #[test]
    fn create_verify_list_revoke() {
        let (_d, s, a) = store();
        let (t, id) = create(
            &s,
            Some(a),
            &[Scope::Read, Scope::Draft, Scope::Read],
            "agente",
            None,
        )
        .unwrap();
        let info = verify(&s, &t).unwrap().unwrap();
        assert_eq!(info.scopes, vec![Scope::Read, Scope::Draft]);
        assert!(info.has(Scope::Read) && !info.has(Scope::Send));
        assert_eq!(verify(&s, "qm_otro").unwrap(), None);
        assert_eq!(verify(&s, &t[..t.len() - 1]).unwrap(), None);
        // Lo guardado es el hash, nunca el token.
        let all = s
            .read(|c| queries::settings_with_prefix(c, "token:"))
            .unwrap();
        assert!(
            all.iter()
                .all(|(k, v)| !k.contains(&t[3..]) && !v.contains(&t[3..]))
        );
        assert_eq!(list(&s).unwrap()[0].0, id);
        assert!(revoke(&s, &id).unwrap());
        assert_eq!(verify(&s, &t).unwrap(), None);
    }

    #[test]
    fn expired_tokens_and_tokens_of_removed_accounts_do_not_work() {
        let (_d, s, a) = store();
        let (t, _) = create(&s, Some(a), &[Scope::Read], "viejo", Some(now() - 1)).unwrap();
        assert_eq!(verify(&s, &t).unwrap(), None);
        let (t, _) = create(&s, Some(a), &[Scope::Read], "x", None).unwrap();
        s.write_blocking(|tx| tx.remove_account(&EmailAddress::parse("a@correo.test").unwrap()))
            .unwrap();
        assert_eq!(verify(&s, &t).unwrap(), None);
    }

    #[test]
    fn scope_rules() {
        let (_d, s, a) = store();
        assert!(create(&s, None, &[Scope::Read], "x", None).is_err());
        assert!(create(&s, Some(a), &[Scope::Admin], "x", None).is_err());
        assert!(create(&s, None, &[], "x", None).is_err());
        assert!(create(&s, None, &[Scope::Admin, Scope::Metrics], "x", None).is_ok());
    }
}
