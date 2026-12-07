//! Paridad entre el origen y quantum-mail, por carpeta: número de mensajes, SHA-256 de cada cuerpo, banderas y
//! fecha interna. Lee la base local sin candado (sirve con el servidor en marcha).

use std::collections::BTreeMap;
use std::path::Path;

use qm_store::queries;
use qm_types::FlagSet;
use rusqlite::Connection;
use serde::Serialize;

use crate::imap::Session;
use crate::mirror::{source_bodies, source_folders, source_meta};
use crate::sha256_hex;

const BATCH: usize = 100;

#[derive(Debug, Default, Serialize)]
pub struct FolderReport {
    pub folder: String,
    pub source: usize,
    pub target: usize,
    /// Cuerpos que están en el origen y no aquí (SHA-256).
    pub missing: Vec<String>,
    /// Cuerpos que están aquí y no en el origen.
    pub extra: Vec<String>,
    /// Mismo cuerpo con otras banderas: (sha, origen, aquí).
    pub flags: Vec<(String, String, String)>,
    /// Mismo cuerpo con otra fecha interna: (sha, origen, aquí).
    pub dates: Vec<(String, i64, i64)>,
}

impl FolderReport {
    pub fn ok(&self) -> bool {
        self.source == self.target
            && self.missing.is_empty()
            && self.extra.is_empty()
            && self.flags.is_empty()
            && self.dates.is_empty()
    }
}

#[derive(Debug, Default, Serialize)]
pub struct AccountReport {
    pub account: String,
    pub folders: Vec<FolderReport>,
    /// Carpetas del origen que no existen aquí.
    pub missing_folders: Vec<String>,
}

impl AccountReport {
    pub fn ok(&self) -> bool {
        self.missing_folders.is_empty() && self.folders.iter().all(FolderReport::ok)
    }
    pub fn messages(&self) -> (usize, usize) {
        self.folders
            .iter()
            .fold((0, 0), |(a, b), f| (a + f.source, b + f.target))
    }
}

type Side = BTreeMap<String, Vec<(i64, String)>>;

fn blob_path(root: &Path, id: &qm_types::BlobId) -> std::path::PathBuf {
    let h = id.to_hex();
    root.join(&h[..2]).join(h)
}

/// Compara una cuenta. `db` es una conexión de solo lectura a la base local y `blobs` la carpeta de cuerpos.
pub async fn verify_account(
    db: &Connection,
    blobs: &Path,
    s: &mut Session,
    account: &str,
) -> Result<AccountReport, String> {
    let se = |e: qm_store::StoreError| format!("almacén: {e}");
    let acc = queries::account_by_address(db, account)
        .map_err(se)?
        .ok_or_else(|| format!("{account} no existe aquí"))?
        .id;
    let local = queries::list_mailboxes(db, acc).map_err(se)?;
    let mut rep = AccountReport {
        account: account.to_string(),
        ..Default::default()
    };
    for (raw, name, _, _) in source_folders(s).await? {
        let Some(mb) = local.iter().find(|m| m.name == name) else {
            rep.missing_folders.push(name);
            continue;
        };
        let sel = s.examine(&raw).await.map_err(|e| format!("origen: {e}"))?;
        let meta = source_meta(s, sel.exists).await?;
        let mut uids: Vec<u32> = meta.keys().copied().collect();
        uids.sort_unstable();
        let mut src: Side = BTreeMap::new();
        for chunk in uids.chunks(BATCH) {
            let bodies = source_bodies(s, chunk).await?;
            for u in chunk {
                let Some(b) = bodies.get(u) else {
                    return Err(format!("{name}: el origen no entregó el UID {u}"));
                };
                let (f, d) = &meta[u];
                src.entry(sha256_hex(b))
                    .or_default()
                    .push((*d, f.to_string()));
            }
        }
        let mut dst: Side = BTreeMap::new();
        for e in queries::mailbox_entries(db, mb.id).map_err(se)? {
            let p = blob_path(blobs, &e.blob);
            let b = std::fs::read(&p).map_err(|x| format!("{}: {x}", p.display()))?;
            dst.entry(sha256_hex(&b))
                .or_default()
                .push((e.internal_date, e.flags.to_string()));
        }
        rep.folders.push(compare(&name, src, dst));
    }
    Ok(rep)
}

fn compare(name: &str, mut src: Side, mut dst: Side) -> FolderReport {
    let mut r = FolderReport {
        folder: name.to_string(),
        source: src.values().map(Vec::len).sum(),
        target: dst.values().map(Vec::len).sum(),
        ..Default::default()
    };
    let keys: std::collections::BTreeSet<String> = src.keys().chain(dst.keys()).cloned().collect();
    for k in keys {
        let mut a = src.remove(&k).unwrap_or_default();
        let mut b = dst.remove(&k).unwrap_or_default();
        a.sort();
        b.sort();
        // Primero se emparejan los idénticos; lo que sobra de cada lado se compara campo por campo.
        let mut rest_a = Vec::new();
        for x in a {
            if let Some(i) = b.iter().position(|y| *y == x) {
                b.remove(i);
            } else {
                rest_a.push(x);
            }
        }
        let n = rest_a.len().min(b.len());
        for (x, y) in rest_a.iter().zip(b.iter()).take(n) {
            if x.0 != y.0 {
                r.dates.push((k.clone(), x.0, y.0));
            }
            if FlagSet::parse(&x.1) != FlagSet::parse(&y.1) {
                r.flags.push((k.clone(), x.1.clone(), y.1.clone()));
            }
        }
        for _ in n..rest_a.len() {
            r.missing.push(k.clone());
        }
        for _ in n..b.len() {
            r.extra.push(k.clone());
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side(v: &[(&str, i64, &str)]) -> Side {
        let mut s: Side = BTreeMap::new();
        for (k, d, f) in v {
            s.entry(k.to_string())
                .or_default()
                .push((*d, f.to_string()));
        }
        s
    }

    #[test]
    fn compare_finds_every_kind_of_difference() {
        let src = side(&[
            ("a", 1, "\\Seen"),
            ("a", 1, ""),
            ("b", 5, ""),
            ("c", 7, "\\Flagged"),
            ("d", 9, ""),
        ]);
        let dst = side(&[
            ("a", 1, ""),
            ("a", 1, "\\Seen"),
            ("b", 6, ""),
            ("c", 7, ""),
            ("e", 1, ""),
        ]);
        let r = compare("INBOX", src, dst);
        assert!(!r.ok());
        assert_eq!(r.missing, vec!["d"]);
        assert_eq!(r.extra, vec!["e"]);
        assert_eq!(r.dates, vec![("b".to_string(), 5, 6)]);
        assert_eq!(
            r.flags,
            vec![("c".to_string(), "\\Flagged".to_string(), String::new())]
        );
        let same = compare(
            "x",
            side(&[("a", 1, "\\Seen kw")]),
            side(&[("a", 1, "\\Seen kw")]),
        );
        assert!(same.ok());
    }
}
