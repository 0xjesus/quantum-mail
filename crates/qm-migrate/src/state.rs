//! `mirror.db`: qué UID del origen corresponde a qué UID local. Es estado derivado: si se pierde, el espejo
//! vuelve a emparejar por contenido y fecha.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

pub struct State {
    db: Mutex<Connection>,
}

const DDL: &str = "
CREATE TABLE IF NOT EXISTS folders (
  account TEXT NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL, uidvalidity INTEGER NOT NULL,
  PRIMARY KEY (account, source)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS map (
  account TEXT NOT NULL, source TEXT NOT NULL, src_uid INTEGER NOT NULL, target_uid INTEGER NOT NULL,
  PRIMARY KEY (account, source, src_uid)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS runs (
  ts INTEGER NOT NULL, account TEXT NOT NULL, added INTEGER NOT NULL, flags INTEGER NOT NULL,
  removed INTEGER NOT NULL, error TEXT
);
";

fn e(x: rusqlite::Error) -> String {
    format!("mirror.db: {x}")
}

impl State {
    pub fn open(data_dir: &Path) -> Result<State, String> {
        let c = Connection::open(data_dir.join("mirror.db")).map_err(e)?;
        c.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;",
        )
        .map_err(e)?;
        c.execute_batch(DDL).map_err(e)?;
        Ok(State { db: Mutex::new(c) })
    }

    /// Solo lectura (para verificar o exportar con el servidor en marcha). Si no existe, un estado vacío.
    pub fn open_read_only(data_dir: &Path) -> Result<State, String> {
        let p = data_dir.join("mirror.db");
        let c = if p.exists() {
            let c = Connection::open_with_flags(&p, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(e)?;
            c.execute_batch("PRAGMA busy_timeout=5000;").map_err(e)?;
            c
        } else {
            let c = Connection::open_in_memory().map_err(e)?;
            c.execute_batch(DDL).map_err(e)?;
            c
        };
        Ok(State { db: Mutex::new(c) })
    }

    pub fn folder(&self, account: &str, source: &str) -> Result<Option<(String, u32)>, String> {
        self.db
            .lock()
            .unwrap()
            .query_row(
                "SELECT target, uidvalidity FROM folders WHERE account = ?1 AND source = ?2",
                params![account, source],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(e)
    }

    /// Fija la carpeta; si cambió la UIDVALIDITY o el destino, olvida el emparejamiento anterior.
    pub fn set_folder(
        &self,
        account: &str,
        source: &str,
        target: &str,
        uidvalidity: u32,
    ) -> Result<(), String> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(e)?;
        let old: Option<(String, u32)> = tx
            .query_row(
                "SELECT target, uidvalidity FROM folders WHERE account = ?1 AND source = ?2",
                params![account, source],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(e)?;
        if old.as_ref() != Some(&(target.to_string(), uidvalidity)) {
            tx.execute(
                "DELETE FROM map WHERE account = ?1 AND source = ?2",
                params![account, source],
            )
            .map_err(e)?;
            tx.execute(
                "INSERT OR REPLACE INTO folders (account, source, target, uidvalidity) VALUES (?1, ?2, ?3, ?4)",
                params![account, source, target, uidvalidity],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    /// UID del origen → UID local.
    pub fn map(&self, account: &str, source: &str) -> Result<HashMap<u32, u32>, String> {
        let db = self.db.lock().unwrap();
        let mut st = db
            .prepare_cached(
                "SELECT src_uid, target_uid FROM map WHERE account = ?1 AND source = ?2",
            )
            .map_err(e)?;
        st.query_map(params![account, source], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)
    }

    pub fn put(&self, account: &str, source: &str, pairs: &[(u32, u32)]) -> Result<(), String> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(e)?;
        for (s, t) in pairs {
            tx.execute(
                "INSERT OR REPLACE INTO map (account, source, src_uid, target_uid) VALUES (?1, ?2, ?3, ?4)",
                params![account, source, s, t],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    pub fn forget(&self, account: &str, source: &str, src_uids: &[u32]) -> Result<(), String> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(e)?;
        for s in src_uids {
            tx.execute(
                "DELETE FROM map WHERE account = ?1 AND source = ?2 AND src_uid = ?3",
                params![account, source, s],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)
    }

    /// Carpeta local → UIDs locales que vinieron del origen.
    pub fn mirrored(&self, account: &str) -> Result<HashMap<String, Vec<u32>>, String> {
        let db = self.db.lock().unwrap();
        let mut st = db
            .prepare_cached(
                "SELECT f.target, m.target_uid FROM map m JOIN folders f
                 ON f.account = m.account AND f.source = m.source WHERE m.account = ?1",
            )
            .map_err(e)?;
        let mut out: HashMap<String, Vec<u32>> = HashMap::new();
        for r in st
            .query_map(params![account], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
            })
            .map_err(e)?
        {
            let (f, u) = r.map_err(e)?;
            out.entry(f).or_default().push(u);
        }
        Ok(out)
    }

    pub fn record_run(
        &self,
        ts: i64,
        account: &str,
        added: u64,
        flags: u64,
        removed: u64,
        error: Option<&str>,
    ) -> Result<(), String> {
        self.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO runs (ts, account, added, flags, removed, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![ts, account, added as i64, flags as i64, removed as i64, error],
            )
            .map(|_| ())
            .map_err(e)
    }
}
