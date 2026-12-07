//! Espejo de una sola vía, origen → quantum-mail, repetible.
//!
//! Por carpeta: crea la carpeta local si falta (con su uso especial y suscripción), trae los mensajes nuevos con
//! banderas y fecha interna, iguala las banderas de los que ya estaban y quita los que el origen ya no tiene.
//! Solo toca mensajes locales que vinieron del origen.

use std::collections::{HashMap, HashSet};

use futures_util::TryStreamExt;
use qm_store::blob::BlobStore;
use qm_store::{FlagMode, Store, StoreError, queries};
use qm_types::{AccountId, FlagSet, Uid};

use crate::imap::Session;
use crate::state::State;
use crate::{flags_from_imap, is_selectable, local_name, special_use, uid_set};

/// Mensajes por tanda al traer cuerpos.
const BATCH: usize = 50;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub folders: u64,
    pub added: u64,
    pub adopted: u64,
    pub flags: u64,
    pub removed: u64,
}

impl std::ops::AddAssign for Stats {
    fn add_assign(&mut self, o: Stats) {
        self.folders += o.folders;
        self.added += o.added;
        self.adopted += o.adopted;
        self.flags += o.flags;
        self.removed += o.removed;
    }
}

fn se(e: StoreError) -> String {
    format!("almacén: {e}")
}

fn ie(e: async_imap::error::Error) -> String {
    format!("origen: {e}")
}

/// Carpetas seleccionables del origen: (nombre crudo, nombre local, uso especial, suscrita).
pub async fn source_folders(
    s: &mut Session,
) -> Result<Vec<(String, String, Option<&'static str>, bool)>, String> {
    let names: Vec<_> = s
        .list(Some(""), Some("*"))
        .await
        .map_err(ie)?
        .try_collect()
        .await
        .map_err(ie)?;
    let subs: HashSet<String> = s
        .lsub(Some(""), Some("*"))
        .await
        .map_err(ie)?
        .try_collect::<Vec<_>>()
        .await
        .map_err(ie)?
        .iter()
        .map(|n| n.name().to_string())
        .collect();
    let mut out = Vec::new();
    for n in &names {
        if !is_selectable(n.attributes()) {
            continue;
        }
        let raw = n.name().to_string();
        let local = local_name(&raw, n.delimiter());
        let sub = subs.contains(&raw) || local == "INBOX";
        out.push((raw, local, special_use(n.attributes()), sub));
    }
    Ok(out)
}

/// UID → (banderas, fecha interna) de la carpeta abierta.
pub async fn source_meta(
    s: &mut Session,
    exists: u32,
) -> Result<HashMap<u32, (FlagSet, i64)>, String> {
    let mut out = HashMap::new();
    if exists == 0 {
        return Ok(out);
    }
    let fetches: Vec<_> = s
        .uid_fetch("1:*", "(UID FLAGS INTERNALDATE)")
        .await
        .map_err(ie)?
        .try_collect()
        .await
        .map_err(ie)?;
    for f in &fetches {
        let Some(uid) = f.uid else { continue };
        let date = f.internal_date().map(|d| d.timestamp()).unwrap_or(0);
        out.insert(uid, (flags_from_imap(f.flags()), date));
    }
    Ok(out)
}

/// Cuerpos de los UID pedidos.
pub async fn source_bodies(s: &mut Session, uids: &[u32]) -> Result<HashMap<u32, Vec<u8>>, String> {
    let mut out = HashMap::new();
    if uids.is_empty() {
        return Ok(out);
    }
    let fetches: Vec<_> = s
        .uid_fetch(uid_set(uids), "(UID BODY.PEEK[])")
        .await
        .map_err(ie)?
        .try_collect()
        .await
        .map_err(ie)?;
    for f in &fetches {
        if let (Some(uid), Some(b)) = (f.uid, f.body()) {
            out.insert(uid, b.to_vec());
        }
    }
    Ok(out)
}

async fn ensure_mailbox(
    store: &Store,
    acc: AccountId,
    name: &str,
    special: Option<&'static str>,
    subscribed: bool,
) -> Result<qm_types::MailboxId, String> {
    let n = name.to_string();
    let found = store
        .read_async(move |c| {
            let all = queries::list_mailboxes(c, acc)?;
            let used: Vec<String> = all.iter().filter_map(|m| m.special_use.clone()).collect();
            Ok((all.into_iter().find(|m| m.name == n), used))
        })
        .await
        .map_err(se)?;
    let n = name.to_string();
    match found {
        (Some(m), _) => {
            if subscribed && !m.subscribed {
                store
                    .write(move |tx| tx.subscribe(m.id, true))
                    .await
                    .map_err(se)?;
            }
            Ok(m.id)
        }
        (None, used) => {
            let su = special.filter(|s| !used.iter().any(|u| u == s));
            store
                .write(move |tx| {
                    let id = tx.create_mailbox(acc, &n, su)?;
                    if subscribed {
                        tx.subscribe(id, true)?;
                    }
                    Ok(id)
                })
                .await
                .map_err(se)
        }
    }
}

/// Espeja una cuenta. La sesión debe haber entrado como esa cuenta.
pub async fn mirror_account(
    store: &Store,
    state: &State,
    s: &mut Session,
    account: &str,
) -> Result<Stats, String> {
    let a = account.to_string();
    let acc = store
        .read_async(move |c| queries::account_by_address(c, &a))
        .await
        .map_err(se)?
        .ok_or_else(|| format!("{account} no existe aquí (importa la configuración primero)"))?
        .id;
    let mut total = Stats::default();
    for (raw, local, special, subscribed) in source_folders(s).await? {
        let mbid = ensure_mailbox(store, acc, &local, special, subscribed).await?;
        let mb = s.examine(&raw).await.map_err(ie)?;
        let uidvalidity = mb.uid_validity.unwrap_or(0);
        state.set_folder(account, &raw, &local, uidvalidity)?;
        let src = source_meta(s, mb.exists).await?;
        let mut map = state.map(account, &raw)?;
        let entries = store
            .read_async(move |c| queries::mailbox_entries(c, mbid))
            .await
            .map_err(se)?;
        let by_uid: HashMap<u32, (FlagSet, qm_types::BlobId, i64)> = entries
            .iter()
            .map(|e| (e.uid.0, (e.flags.clone(), e.blob, e.internal_date)))
            .collect();
        let mut st = Stats {
            folders: 1,
            ..Default::default()
        };

        // Emparejamientos que ya no valen: el mensaje local se borró a mano o el del origen desapareció.
        let mut gone_src = Vec::new();
        let mut expunge = Vec::new();
        for (&su, &tu) in &map {
            if !src.contains_key(&su) {
                gone_src.push(su);
                if by_uid.contains_key(&tu) {
                    expunge.push(Uid(tu));
                }
            } else if !by_uid.contains_key(&tu) {
                gone_src.push(su);
            }
        }
        if !expunge.is_empty() {
            let n = expunge.len() as u64;
            store
                .write(move |tx| tx.expunge(mbid, &expunge))
                .await
                .map_err(se)?;
            st.removed += n;
        }
        state.forget(account, &raw, &gone_src)?;
        for su in &gone_src {
            map.remove(su);
        }

        // Banderas: el origen manda.
        let mut by_flags: HashMap<FlagSet, Vec<Uid>> = HashMap::new();
        for (&su, &tu) in &map {
            let (sf, _) = &src[&su];
            if let Some((tf, _, _)) = by_uid.get(&tu)
                && tf != sf
            {
                by_flags.entry(sf.clone()).or_default().push(Uid(tu));
            }
        }
        for (flags, uids) in by_flags {
            st.flags += uids.len() as u64;
            store
                .write(move |tx| {
                    tx.store_flags(mbid, &uids, FlagMode::Replace, &flags)
                        .map(|_| ())
                })
                .await
                .map_err(se)?;
        }

        // Nuevos, en orden de UID del origen. Antes de copiar se busca un local igual sin emparejar (por si se
        // perdió mirror.db o se repite una pasada cortada).
        let mapped_t: HashSet<u32> = map.values().copied().collect();
        let mut free: HashMap<(qm_types::BlobId, i64), Vec<u32>> = HashMap::new();
        for e in &entries {
            if !mapped_t.contains(&e.uid.0) {
                free.entry((e.blob, e.internal_date))
                    .or_default()
                    .push(e.uid.0);
            }
        }
        let mut new: Vec<u32> = src
            .keys()
            .filter(|u| !map.contains_key(u))
            .copied()
            .collect();
        new.sort_unstable();
        for chunk in new.chunks(BATCH) {
            let bodies = source_bodies(s, chunk).await?;
            let mut pairs = Vec::new();
            let mut items = Vec::new();
            let mut item_src = Vec::new();
            for su in chunk {
                let Some(body) = bodies.get(su) else {
                    // Se borró en el origen entre el listado y la descarga; la próxima pasada lo resuelve.
                    continue;
                };
                let (flags, date) = src[su].clone();
                let key = (BlobStore::id_of(body), date);
                if let Some(tu) = free.get_mut(&key).and_then(|v| v.pop()) {
                    pairs.push((*su, tu));
                    st.adopted += 1;
                    if by_uid.get(&tu).map(|x| &x.0) != Some(&flags) {
                        let f = flags.clone();
                        store
                            .write(move |tx| {
                                tx.store_flags(mbid, &[Uid(tu)], FlagMode::Replace, &f)
                                    .map(|_| ())
                            })
                            .await
                            .map_err(se)?;
                        st.flags += 1;
                    }
                    continue;
                }
                items.push((body.clone(), date, flags));
                item_src.push(*su);
            }
            if !items.is_empty() {
                let st2 = store.clone();
                let res = tokio::task::spawn_blocking(move || st2.import_batch(acc, mbid, items))
                    .await
                    .map_err(|_| "tarea".to_string())?
                    .map_err(se)?;
                st.added += res.len() as u64;
                for (su, r) in item_src.iter().zip(res) {
                    pairs.push((*su, r.uid.0));
                }
            }
            state.put(account, &raw, &pairs)?;
        }
        total += st;
    }
    Ok(total)
}
