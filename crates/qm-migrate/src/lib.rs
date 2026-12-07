//! Migración desde otro servidor IMAP (Stalwart hoy): espejo de una sola vía, verificación de paridad y
//! exportación de vuelta (para la vuelta atrás tras un corte).
//!
//! Reglas:
//! - Del origen solo se lee (`EXAMINE` y `BODY.PEEK[]`), salvo en [`export`], que solo agrega con `APPEND`.
//! - El espejo es repetible: guarda en `mirror.db` qué UID del origen corresponde a qué UID local; si ese archivo
//!   se pierde, vuelve a emparejar por contenido y fecha, sin duplicar.
//! - El espejo nunca toca mensajes locales que no vinieron del origen.
#![forbid(unsafe_code)]

pub mod export;
pub mod imap;
pub mod mirror;
pub mod state;
pub mod verify;

pub use imap::{MasterMode, SourceConfig};

use qm_types::{Flag, FlagSet};
use sha2::{Digest, Sha256};

/// Banderas del origen tal como se guardan aquí (sin `\Recent` ni `\*`).
pub fn flags_from_imap<'a>(it: impl Iterator<Item = async_imap::types::Flag<'a>>) -> FlagSet {
    use async_imap::types::Flag as F;
    let mut out = FlagSet::new();
    for f in it {
        let g = match f {
            F::Seen => Flag::Seen,
            F::Answered => Flag::Answered,
            F::Flagged => Flag::Flagged,
            F::Deleted => Flag::Deleted,
            F::Draft => Flag::Draft,
            F::Recent | F::MayCreate => continue,
            F::Custom(s) => match Flag::parse(&s) {
                Some(k @ Flag::Keyword(_)) => k,
                _ => continue,
            },
        };
        out.insert(g);
    }
    out
}

/// Lista de banderas para `APPEND` o `STORE`, con paréntesis.
pub fn flags_to_imap(f: &FlagSet) -> String {
    format!("({f})")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Fecha interna en el formato de IMAP (`"07-Dec-2026 10:00:00 +0000"`), en UTC.
pub fn imap_date(ts: i64) -> String {
    let d = chrono::DateTime::from_timestamp(ts, 0).unwrap_or_default();
    format!("\"{}\"", d.format("%d-%b-%Y %H:%M:%S +0000"))
}

/// Nombre local de una carpeta del origen: UTF-7 modificado a UTF-8 y separador `/`.
pub fn local_name(raw: &str, delimiter: Option<&str>) -> String {
    let decoded = qm_imap::utf7::decode(raw).unwrap_or_else(|| raw.to_string());
    let name = match delimiter {
        Some(d) if d != "/" && !d.is_empty() => decoded.replace(d, "/"),
        _ => decoded,
    };
    if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        name
    }
}

/// Uso especial (RFC 6154) que anuncia el origen para una carpeta.
pub fn special_use(attrs: &[async_imap::types::NameAttribute<'_>]) -> Option<&'static str> {
    for a in attrs {
        let s = format!("{a:?}");
        let u = match s.as_str() {
            "Sent" => "\\Sent",
            "Drafts" => "\\Drafts",
            "Trash" => "\\Trash",
            "Junk" => "\\Junk",
            "Archive" => "\\Archive",
            _ => continue,
        };
        return Some(u);
    }
    None
}

pub fn is_selectable(attrs: &[async_imap::types::NameAttribute<'_>]) -> bool {
    !attrs.iter().any(|a| {
        let s = format!("{a:?}").to_ascii_lowercase();
        s == "noselect" || s.contains("nonexistent")
    })
}

/// Junta UIDs en un conjunto IMAP compacto (`1:5,8,10:12`).
pub fn uid_set(uids: &[u32]) -> String {
    let mut v = uids.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out = String::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_sets_are_compact() {
        assert_eq!(uid_set(&[5, 1, 2, 3, 8, 10, 11, 12, 3]), "1:3,5,8,10:12");
        assert_eq!(uid_set(&[7]), "7");
        assert_eq!(uid_set(&[]), "");
    }

    #[test]
    fn names_and_dates() {
        assert_eq!(local_name("inbox", Some(".")), "INBOX");
        assert_eq!(local_name("Archivo.2026", Some(".")), "Archivo/2026");
        assert_eq!(local_name("Env&AO0-os", Some("/")), "Envíos");
        assert_eq!(imap_date(1_796_465_400), "\"05-Dec-2026 10:10:00 +0000\"");
    }
}
