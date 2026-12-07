//! Vuelta atrás: copia al servidor de origen, con `APPEND`, los mensajes que llegaron a quantum-mail y no vinieron
//! del origen (lo recibido después del corte). No borra ni cambia nada en el origen. Es repetible: lo que ya está
//! allá (mismo cuerpo y fecha) no se vuelve a copiar.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use futures_util::TryStreamExt;
use qm_store::queries;
use rusqlite::Connection;
use serde::Serialize;

use crate::imap::Session;
use crate::mirror::{source_bodies, source_folders};
use crate::state::State;
use crate::{flags_to_imap, imap_date, sha256_hex};

#[derive(Debug, Default, Serialize)]
pub struct ExportReport {
    pub account: String,
    /// (carpeta, mensajes copiados).
    pub copied: Vec<(String, usize)>,
    /// Ya estaban en el origen.
    pub already: usize,
    pub created_folders: Vec<String>,
}

/// Exporta los mensajes de `account` posteriores al espejo. Con `dry_run` solo cuenta.
pub async fn export_account(
    db: &Connection,
    blobs: &Path,
    state: &State,
    s: &mut Session,
    account: &str,
    dry_run: bool,
) -> Result<ExportReport, String> {
    let se = |e: qm_store::StoreError| format!("almacén: {e}");
    let ie = |e: async_imap::error::Error| format!("origen: {e}");
    let acc = queries::account_by_address(db, account)
        .map_err(se)?
        .ok_or_else(|| format!("{account} no existe aquí"))?
        .id;
    let mirrored: HashMap<String, HashSet<u32>> = state
        .mirrored(account)?
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();
    let remote = source_folders(s).await?;
    let mut rep = ExportReport {
        account: account.to_string(),
        ..Default::default()
    };
    for mb in queries::list_mailboxes(db, acc).map_err(se)? {
        let done = mirrored.get(&mb.name);
        let pending: Vec<_> = queries::mailbox_entries(db, mb.id)
            .map_err(se)?
            .into_iter()
            .filter(|e| done.is_none_or(|d| !d.contains(&e.uid.0)))
            .collect();
        if pending.is_empty() {
            continue;
        }
        // Nombre en el origen: el mismo si ya existe; si no, se crea (separador `/`, UTF-7 modificado).
        let raw = match remote.iter().find(|r| r.1 == mb.name) {
            Some(r) => r.0.clone(),
            None => {
                let raw = qm_imap::utf7::encode(&mb.name);
                if !dry_run {
                    s.create(&raw).await.map_err(ie)?;
                }
                rep.created_folders.push(mb.name.clone());
                raw
            }
        };
        // Lo que ya hay allá con la misma fecha y tamaño se compara por contenido.
        let mut there: HashSet<String> = HashSet::new();
        if remote.iter().any(|r| r.0 == raw) {
            let sel = s.examine(&raw).await.map_err(ie)?;
            if sel.exists > 0 {
                let wanted: HashSet<(i64, u64)> =
                    pending.iter().map(|e| (e.internal_date, e.size)).collect();
                let meta: Vec<_> = s
                    .uid_fetch("1:*", "(UID INTERNALDATE RFC822.SIZE)")
                    .await
                    .map_err(ie)?
                    .try_collect()
                    .await
                    .map_err(ie)?;
                let candidates: Vec<u32> = meta
                    .iter()
                    .filter(|f| {
                        let d = f.internal_date().map(|d| d.timestamp()).unwrap_or(0);
                        wanted.contains(&(d, f.size.unwrap_or(0) as u64))
                    })
                    .filter_map(|f| f.uid)
                    .collect();
                for b in source_bodies(s, &candidates).await?.values() {
                    there.insert(sha256_hex(b));
                }
            }
        }
        let mut n = 0;
        for e in pending {
            let h = e.blob.to_hex();
            let p = blobs.join(&h[..2]).join(&h);
            let body = std::fs::read(&p).map_err(|x| format!("{}: {x}", p.display()))?;
            if !there.insert(sha256_hex(&body)) {
                rep.already += 1;
                continue;
            }
            if !dry_run {
                let flags = flags_to_imap(&e.flags);
                s.append(&raw, Some(&flags), Some(&imap_date(e.internal_date)), &body)
                    .await
                    .map_err(ie)?;
            }
            n += 1;
        }
        if n > 0 {
            rep.copied.push((mb.name.clone(), n));
        }
    }
    Ok(rep)
}
