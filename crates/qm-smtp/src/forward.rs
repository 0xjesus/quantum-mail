//! Reenvíos por buzón: una cuenta puede reenviar lo que recibe a otras direcciones, guardando o no su copia.
//!
//! La regla vive en el ajuste `forward:<dirección>` con el formato `copia a@x,b@y` o `sin-copia a@x`.
//! El mensaje reenviado sale sin cambios salvo una cabecera `Delivered-To: <cuenta>` al principio, como el `redirect`
//! de Sieve. Si un mensaje ya trae `Delivered-To` de esa cuenta, es un bucle: no se reenvía y se guarda la copia
//! aunque la regla diga «sin copia», para que nunca se pierda.

use std::future::Future;
use std::pin::Pin;

use qm_store::{Result, StoreError, queries};
use qm_types::{AccountId, EmailAddress};
use rusqlite::Connection;

pub const SETTING_PREFIX: &str = "forward:";
/// Más saltos que esto es un bucle aunque las direcciones no se repitan.
pub const MAX_HOPS: usize = 10;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Quien pone en cola los reenvíos (lo implementa la cola de salida).
pub trait Forward: Send + Sync {
    /// Pone en cola `message` desde `from` hacia `to`. Solo devuelve Ok cuando quedó guardado en la cola.
    fn forward<'a>(
        &'a self,
        from: &'a str,
        to: &'a [String],
        message: Vec<u8>,
    ) -> BoxFuture<'a, std::result::Result<(), String>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub to: Vec<String>,
    pub keep_copy: bool,
}

pub fn setting_key(address: &str) -> String {
    format!("{SETTING_PREFIX}{}", address.to_ascii_lowercase())
}

impl Rule {
    pub fn encode(&self) -> String {
        format!(
            "{} {}",
            if self.keep_copy { "copia" } else { "sin-copia" },
            self.to.join(",")
        )
    }

    pub fn decode(s: &str) -> Option<Rule> {
        let (mode, list) = s.split_once(' ')?;
        let keep_copy = match mode {
            "copia" => true,
            "sin-copia" => false,
            _ => return None,
        };
        let to: Vec<String> = list
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect();
        if to.is_empty() {
            return None;
        }
        Some(Rule { to, keep_copy })
    }

    /// Valida y normaliza las direcciones de destino.
    pub fn new(to: &[String], keep_copy: bool) -> std::result::Result<Rule, String> {
        let mut out = Vec::new();
        for t in to {
            let a = EmailAddress::parse(t.trim()).map_err(|e| format!("{t}: {e}"))?;
            let s = a.to_string();
            if !out.iter().any(|o: &String| o.eq_ignore_ascii_case(&s)) {
                out.push(s);
            }
        }
        if out.is_empty() {
            return Err("falta al menos una dirección de destino".into());
        }
        Ok(Rule { to: out, keep_copy })
    }
}

/// Qué hacer con cada cuenta destinataria de una entrega local.
#[derive(Clone, Debug)]
pub struct Plan {
    pub account: AccountId,
    pub address: String,
    pub store_copy: bool,
    pub forward_to: Vec<String>,
}

/// Decide, para cada cuenta, si se guarda copia y a quién se reenvía.
/// `delivered` son las cabeceras `Delivered-To` que ya trae el mensaje (ver [`delivered_to`]).
pub fn plan(c: &Connection, accounts: &[AccountId], delivered: &[String]) -> Result<Vec<Plan>> {
    let mut out = Vec::with_capacity(accounts.len());
    for &acc in accounts {
        let a = queries::account(c, acc)?
            .ok_or_else(|| StoreError::NotFound(format!("cuenta {}", acc.0)))?;
        let rule = queries::setting(c, &setting_key(&a.address))?
            .as_deref()
            .and_then(Rule::decode);
        let looped = delivered.len() >= MAX_HOPS
            || delivered.iter().any(|d| d.eq_ignore_ascii_case(&a.address));
        let p = match rule {
            Some(r) if !looped => Plan {
                account: acc,
                address: a.address,
                store_copy: r.keep_copy,
                forward_to: r.to,
            },
            Some(_) => {
                tracing::warn!(cuenta = %a.address, "reenvío en bucle: se guarda la copia y no se reenvía");
                Plan {
                    account: acc,
                    address: a.address,
                    store_copy: true,
                    forward_to: Vec::new(),
                }
            }
            None => Plan {
                account: acc,
                address: a.address,
                store_copy: true,
                forward_to: Vec::new(),
            },
        };
        out.push(p);
    }
    Ok(out)
}

/// El mensaje tal como sale reenviado desde `address`.
pub fn prepare(message: &[u8], address: &str) -> Vec<u8> {
    let head = format!("Delivered-To: {address}\r\n");
    let mut v = Vec::with_capacity(head.len() + message.len());
    v.extend_from_slice(head.as_bytes());
    v.extend_from_slice(message);
    v
}

/// Valores de las cabeceras `Delivered-To` de la sección de cabeceras.
pub fn delivered_to(message: &[u8]) -> Vec<String> {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| message.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(message.len());
    let head = String::from_utf8_lossy(&message[..end]);
    head.lines()
        .filter_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("Delivered-To")
                .then(|| value.trim().trim_matches(['<', '>']).to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_round_trip_and_reject_garbage() {
        let r = Rule::new(&["A@Gmail.test".into(), "a@gmail.test".into()], false).unwrap();
        assert_eq!(r.to.len(), 1);
        assert_eq!(Rule::decode(&r.encode()), Some(r));
        assert!(Rule::decode("quizá a@x.test").is_none());
        assert!(Rule::decode("copia ").is_none());
        assert!(Rule::new(&["no es dirección".into()], true).is_err());
        assert!(Rule::new(&[], true).is_err());
    }

    #[test]
    fn delivered_to_is_read_only_from_the_header() {
        let m = b"Delivered-To: a@x.test\r\ndelivered-to:  <B@x.test>\r\nSubject: s\r\n\r\nDelivered-To: c@x.test\r\n";
        assert_eq!(delivered_to(m), vec!["a@x.test", "B@x.test"]);
        let p = prepare(b"Subject: s\r\n\r\nhola", "z@x.test");
        assert_eq!(delivered_to(&p), vec!["z@x.test"]);
    }
}
