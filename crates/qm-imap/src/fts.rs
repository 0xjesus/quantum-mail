//! Índice de búsqueda de texto (FTS5 con tokenizador trigram) en `search.db`.
//!
//! Es un dato derivado: vive aparte de `index.db`, no pasa por la bitácora y, si falta, está dañado o cambia de
//! versión, se rehace desde los cuerpos. Mientras se rehace, la búsqueda lee los mensajes (más lento, mismo resultado).
//!
//! **Exacto, no aproximado.** Con trigram, una frase entre comillas equivale a «contiene esta subcadena». Cada
//! columna guarda, en minúsculas, las mismas representaciones que compara `search::matches`, unidas por `\n`. Solo
//! se consultan agujas de 3 o más caracteres sin `\r` ni `\n`: una aguja así no puede cruzar un `\n`, así que unir
//! representaciones con `\n` y juntar cada racha de `\r`/`\n` en un solo `\n` no cambia ningún resultado.
use crate::search::Parsed;
use qm_store::{Store, queries};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Si cambia lo que se indexa o cómo, subir la versión: el índice se rehace solo.
pub const VERSION: i64 = 2;
const FILE: &str = "search.db";
/// Un mensaje más grande que esto (casi siempre por adjuntos) no entra al índice de texto: se marca «sin indexar» y la
/// búsqueda lo lee. Indexar megas de base64 con trigramas infla el índice y la memoria sin ayudar a nadie.
pub const MAX_INDEXED_BYTES: usize = 2 * 1024 * 1024;
/// Tope de bytes de mensajes por transacción del indexador (además del tope de mensajes).
const BATCH_BYTES: usize = 8 * 1024 * 1024;

const DDL: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE docs (id INTEGER PRIMARY KEY, blob TEXT NOT NULL, sent_day INTEGER, indexed INTEGER NOT NULL DEFAULT 1);
CREATE VIRTUAL TABLE fts USING fts5(
  f_from, f_to, f_cc, f_bcc, f_subject, f_header, f_body,
  content='', contentless_delete=1, tokenize='trigram case_sensitive 1'
);
";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    From,
    To,
    Cc,
    Bcc,
    Subject,
    Body,
    /// Cabeceras y cuerpo.
    Text,
}

impl Field {
    fn filter(self) -> &'static str {
        match self {
            Field::From => "f_from",
            Field::To => "f_to",
            Field::Cc => "f_cc",
            Field::Bcc => "f_bcc",
            Field::Subject => "f_subject",
            Field::Body => "f_body",
            Field::Text => "{f_header f_body}",
        }
    }

    /// Campo de cabecera con columna propia (`HEADER <campo> <texto>` también la usa).
    pub fn header(name: &str) -> Option<Field> {
        Some(match name.to_ascii_lowercase().as_str() {
            "from" => Field::From,
            "to" => Field::To,
            "cc" => Field::Cc,
            "bcc" => Field::Bcc,
            "subject" => Field::Subject,
            _ => return None,
        })
    }
}

/// ¿Se puede contestar con el índice? (La aguja ya va en minúsculas.)
pub fn indexable(needle: &str) -> bool {
    needle.chars().count() >= 3 && !needle.contains(['\r', '\n'])
}

/// Junta cada racha de `\r`/`\n` en un solo `\n`.
fn squash(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut nl = false;
    for c in s.chars() {
        if c == '\r' || c == '\n' {
            if !nl {
                out.push('\n');
            }
            nl = true;
        } else {
            out.push(c);
            nl = false;
        }
    }
    out
}

/// Columnas de un mensaje, en el orden de la tabla.
pub struct Doc {
    pub cols: [String; 7],
    pub sent_day: Option<i64>,
}

impl Doc {
    pub fn new(p: &Parsed) -> Doc {
        let field = |name: &str| {
            let mut parts: Vec<String> = p.raw_values(name).map(|v| squash(&v)).collect();
            parts.extend(p.decoded_values(name).map(squash));
            parts.join("\n")
        };
        let mut header = squash(p.raw_header());
        for v in p.decoded_all() {
            header.push('\n');
            header.push_str(&squash(v));
        }
        let text = squash(p.body_text());
        let raw = squash(p.raw_body());
        let t = text.trim_matches('\n');
        let body = if raw.contains(t) {
            raw
        } else if text.contains(raw.trim_matches('\n')) {
            text
        } else {
            format!("{text}\n{raw}")
        };
        Doc {
            cols: [
                field("from"),
                field("to"),
                field("cc"),
                field("bcc"),
                field("subject"),
                header,
                body,
            ],
            sent_day: p.sent_day(),
        }
    }

    fn empty() -> Doc {
        Doc {
            cols: Default::default(),
            sent_day: None,
        }
    }
}

/// Resultado de consultar el índice, todo dentro de una misma lectura.
#[derive(Debug, Default)]
pub struct Hits {
    /// Mensajes con id ≤ `watermark` están indexados; los demás se leen.
    pub watermark: i64,
    /// Un conjunto de ids por consulta, en el mismo orden.
    pub sets: Vec<HashSet<i64>>,
    /// Día de la cabecera `Date` (días desde el año 1), si se pidió.
    pub sent: Option<HashMap<i64, i64>>,
    /// Mensajes procesados pero fuera del índice de texto (enormes): hay que leerlos.
    pub unindexed: HashSet<i64>,
}

impl Hits {
    /// ¿El índice contesta por este mensaje sin leerlo?
    pub fn covers(&self, id: i64) -> bool {
        id <= self.watermark && !self.unindexed.contains(&id)
    }
}

pub struct Index {
    path: PathBuf,
    writer: Mutex<Connection>,
}

/// Largo de la sección de cabeceras (hasta la línea vacía, incluida).
fn header_end(raw: &[u8]) -> Option<usize> {
    let crlf = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|n| n + 4);
    let lf = raw.windows(2).position(|w| w == b"\n\n").map(|n| n + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn setup(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-2000; PRAGMA busy_timeout=5000;
         PRAGMA journal_size_limit=16777216;",
    )
}

fn version(c: &Connection) -> Option<i64> {
    c.query_row("SELECT value FROM meta WHERE key = 'version'", [], |r| {
        r.get(0)
    })
    .ok()
}

fn remove(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
}

impl Index {
    /// Devuelve al sistema la caché de páginas del escritor (para llamar en reposo).
    pub fn release_memory(&self) {
        if let Ok(c) = self.writer.try_lock() {
            let _ = c.execute_batch("PRAGMA shrink_memory");
        }
    }

    /// Abre `search.db` en `dir`; si no sirve (otra versión, dañado), lo borra y lo crea vacío.
    pub fn open(dir: &Path) -> Result<Index, String> {
        let path = dir.join(FILE);
        let ok = Connection::open(&path)
            .ok()
            .filter(|c| version(c) == Some(VERSION));
        let conn = match ok {
            Some(c) => c,
            None => {
                remove(&path);
                let c = Connection::open(&path).map_err(|e| e.to_string())?;
                c.execute_batch(DDL).map_err(|e| e.to_string())?;
                c.execute(
                    "INSERT INTO meta(key, value) VALUES ('version', ?1), ('watermark', 0)",
                    [VERSION],
                )
                .map_err(|e| e.to_string())?;
                c
            }
        };
        setup(&conn).map_err(|e| e.to_string())?;
        Ok(Index {
            path,
            writer: Mutex::new(conn),
        })
    }

    pub fn watermark(&self) -> i64 {
        let c = self.writer.lock().expect("lock");
        c.query_row("SELECT value FROM meta WHERE key = 'watermark'", [], |r| {
            r.get(0)
        })
        .unwrap_or(0)
    }

    /// Indexa hasta `batch` mensajes nuevos. Devuelve cuántos.
    pub fn index_pending(&self, store: &Store, batch: usize) -> Result<usize, String> {
        let w = self.watermark();
        let rows = store
            .read(|c| queries::messages_after(c, w, batch))
            .map_err(|e| e.to_string())?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut c = self.writer.lock().expect("lock");
        let tx = c.transaction().map_err(|e| e.to_string())?;
        let mut done = 0;
        {
            let mut ins = tx
                .prepare_cached(
                    "INSERT INTO fts(rowid, f_from, f_to, f_cc, f_bcc, f_subject, f_header, f_body)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .map_err(|e| e.to_string())?;
            let mut doc_ins = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO docs(id, blob, sent_day, indexed) VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| e.to_string())?;
            let mut bytes = 0usize;
            let mut last = w;
            // Uno por uno dentro de la transacción: en memoria hay a lo sumo un mensaje analizado a la vez.
            for (id, blob) in &rows {
                if done > 0 && bytes >= BATCH_BYTES {
                    break;
                }
                match store.blobs().get(blob) {
                    Ok(raw) if raw.len() > MAX_INDEXED_BYTES => {
                        bytes += MAX_INDEXED_BYTES;
                        // Solo las cabeceras: alcanzan para la fecha.
                        let head = header_end(&raw).map_or(&raw[..0], |n| &raw[..n]);
                        let day = Parsed::new(head).sent_day();
                        doc_ins
                            .execute(params![id.0, blob.to_hex(), day, 0])
                            .map_err(|e| e.to_string())?;
                    }
                    r => {
                        // Cuerpo ilegible: tampoco lo encontraría la búsqueda sin índice.
                        let d = match r {
                            Ok(raw) => {
                                bytes += raw.len();
                                Doc::new(&Parsed::new(&raw))
                            }
                            Err(_) => Doc::empty(),
                        };
                        let [a, b, cc, bcc, s, h, body] = &d.cols;
                        ins.execute(params![id.0, a, b, cc, bcc, s, h, body])
                            .map_err(|e| e.to_string())?;
                        doc_ins
                            .execute(params![id.0, blob.to_hex(), d.sent_day, 1])
                            .map_err(|e| e.to_string())?;
                    }
                }
                last = id.0;
                done += 1;
            }
            tx.execute("UPDATE meta SET value = ?1 WHERE key = 'watermark'", [last])
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(done)
    }

    /// Quita del índice los mensajes que ya no existen. Si un id apunta a otro cuerpo (el almacén se reemplazó), el
    /// índice se vacía y se rehace. Devuelve cuántos quitó.
    pub fn cleanup(&self, store: &Store) -> Result<usize, String> {
        let live: HashMap<i64, String> = store
            .read(queries::message_blobs)
            .map_err(|e| e.to_string())?
            .into_iter()
            .collect();
        let mut c = self.writer.lock().expect("lock");
        let docs: Vec<(i64, String, bool)> = {
            let mut st = c
                .prepare("SELECT id, blob, indexed FROM docs")
                .map_err(|e| e.to_string())?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| e.to_string())?
                .collect::<rusqlite::Result<_>>()
                .map_err(|e| e.to_string())?
        };
        let replaced = docs
            .iter()
            .any(|(id, b, _)| live.get(id).is_some_and(|x| x != b));
        let tx = c.transaction().map_err(|e| e.to_string())?;
        let n = if replaced {
            tx.execute_batch(
                "DELETE FROM fts; DELETE FROM docs; UPDATE meta SET value = 0 WHERE key = 'watermark';",
            )
            .map_err(|e| e.to_string())?;
            docs.len()
        } else {
            let gone: Vec<(i64, bool)> = docs
                .iter()
                .filter(|(id, _, _)| !live.contains_key(id))
                .map(|(id, _, ix)| (*id, *ix))
                .collect();
            for (id, indexed) in &gone {
                if *indexed {
                    tx.execute("DELETE FROM fts WHERE rowid = ?1", [id])
                        .map_err(|e| e.to_string())?;
                }
                tx.execute("DELETE FROM docs WHERE id = ?1", [id])
                    .map_err(|e| e.to_string())?;
            }
            gone.len()
        };
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n)
    }

    /// Consulta varias agujas (ya en minúsculas e `indexable`) en una sola lectura.
    pub fn lookup(&self, queries: &[(Field, String)], want_sent: bool) -> Result<Hits, String> {
        let c = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| e.to_string())?;
        c.execute_batch("PRAGMA cache_size=-2000; PRAGMA busy_timeout=5000; BEGIN")
            .map_err(|e| e.to_string())?;
        let watermark: i64 = c
            .query_row("SELECT value FROM meta WHERE key = 'watermark'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?
            .unwrap_or(0);
        let mut sets = vec![];
        {
            let mut st = c
                .prepare("SELECT rowid FROM fts WHERE fts MATCH ?1")
                .map_err(|e| e.to_string())?;
            for (f, needle) in queries {
                debug_assert!(indexable(needle));
                let q = format!("{} : \"{}\"", f.filter(), needle.replace('"', "\"\""));
                let set: HashSet<i64> = st
                    .query_map([q], |r| r.get(0))
                    .map_err(|e| e.to_string())?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(|e| e.to_string())?;
                sets.push(set);
            }
        }
        let sent = if want_sent {
            let mut st = c
                .prepare("SELECT id, sent_day FROM docs WHERE sent_day IS NOT NULL")
                .map_err(|e| e.to_string())?;
            Some(
                st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(|e| e.to_string())?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };
        let unindexed: HashSet<i64> = {
            let mut st = c
                .prepare("SELECT id FROM docs WHERE indexed = 0")
                .map_err(|e| e.to_string())?;
            st.query_map([], |r| r.get(0))
                .map_err(|e| e.to_string())?
                .collect::<rusqlite::Result<_>>()
                .map_err(|e| e.to_string())?
        };
        let _ = c.execute_batch("COMMIT");
        Ok(Hits {
            watermark,
            sets,
            sent,
            unindexed,
        })
    }
}

/// Mantiene el índice al día: indexa lo nuevo tras cada cambio del almacén y limpia lo borrado cada minuto.
pub fn spawn_indexer(
    store: Store,
    index: Arc<Index>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        const CLEAN_EVERY: Duration = Duration::from_secs(60);
        let mut rx = store.subscribe();
        // Al arrancar se limpia siempre: el almacén pudo cambiar con el servidor apagado.
        let mut pending_clean = true;
        let mut last_clean: Option<std::time::Instant> = None;
        let mut tick = tokio::time::interval(CLEAN_EVERY);
        let mut first = true;
        loop {
            let clean = pending_clean && last_clean.is_none_or(|t| t.elapsed() >= CLEAN_EVERY);
            let (s, i) = (store.clone(), index.clone());
            let r = tokio::task::spawn_blocking(move || -> Result<(usize, usize), String> {
                let removed = if clean { i.cleanup(&s)? } else { 0 };
                let mut added = 0;
                loop {
                    let n = i.index_pending(&s, 256)?;
                    added += n;
                    if n == 0 {
                        return Ok((added, removed));
                    }
                }
            })
            .await;
            match r {
                Ok(Ok((added, removed))) => {
                    if clean {
                        pending_clean = false;
                        last_clean = Some(std::time::Instant::now());
                    }
                    if first {
                        tracing::info!(added, removed, "índice de búsqueda al día");
                        first = false;
                    } else if added + removed > 0 {
                        tracing::debug!(added, removed, "índice de búsqueda al día");
                    }
                }
                Ok(Err(e)) => tracing::warn!(error = %e, "índice de búsqueda: falló, se reintenta"),
                Err(e) => tracing::warn!(error = %e, "índice de búsqueda: la tarea falló"),
            }
            tokio::select! {
                _ = shutdown.changed() => return,
                r = rx.recv() => match r {
                    // Los borrados se limpian al minuto siguiente: no estorban, la búsqueda solo mira la vista.
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        pending_clean = true;
                        while rx.try_recv().is_ok() {}
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                },
                _ = tick.tick() => {}
            }
        }
    })
}
