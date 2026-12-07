use crate::journal::Journal;
use crate::ops::{Op, apply};
use crate::{
    DEFAULT_MAILBOXES, HIERARCHY_DELIMITER, Mailbox, Result, Role, StoreError, blob::BlobStore,
    queries, schema,
};
use qm_types::{AccountId, BlobId, EmailAddress, Flag, FlagSet, MailboxId, MessageId, ModSeq, Uid};
use rusqlite::{Connection, OpenFlags};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
pub struct StoreOptions {
    /// Sincronizar a disco (fsync). Solo se apaga en pruebas de lógica.
    pub sync: bool,
    /// Conexiones de lectura que se conservan abiertas.
    pub readers: usize,
}

impl Default for StoreOptions {
    fn default() -> Self {
        StoreOptions {
            sync: true,
            // Tantas como hilos de bloqueo puedan leer a la vez: con menos, cada aviso de IDLE a varias sesiones
            // abre y cierra conexiones (y pierde las consultas preparadas).
            readers: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendResult {
    pub uid: Uid,
    pub modseq: ModSeq,
    pub blob: BlobId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagMode {
    Add,
    Remove,
    Replace,
}

/// Resultado del commit que recibe cada orden: `None` si se guardó.
type Finisher = Box<dyn FnOnce(Option<&str>) + Send>;
type Job = Box<dyn FnOnce(&mut Tx) -> (bool, Finisher) + Send>;

/// Almacén. Clonarlo es barato; todas las copias comparten el mismo escritor.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    dir: PathBuf,
    blobs: BlobStore,
    sender: Mutex<Option<mpsc::Sender<Job>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
    readers: Mutex<Vec<Connection>>,
    max_readers: usize,
    sync: bool,
    /// Aviso de carpetas cambiadas, después de cada commit (para IDLE y sesiones abiertas).
    changes: tokio::sync::broadcast::Sender<MailboxId>,
    /// Candado exclusivo del directorio; se suelta al cerrar.
    _lock: std::fs::File,
}

/// Candado exclusivo (`flock`) sobre `<dir>/lock`: un solo proceso abre el almacén a la vez.
fn lock_dir(dir: &Path) -> Result<std::fs::File> {
    std::fs::create_dir_all(dir)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("lock"))?;
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(f),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(StoreError::Locked),
        Err(e) => Err(StoreError::Io(e.into())),
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.sender.lock().expect("lock").take();
        if let Some(h) = self.writer.lock().expect("lock").take() {
            let _ = h.join();
        }
    }
}

/// Contexto de escritura: las órdenes leen el estado y emiten cambios que se aplican y se anotan.
pub struct Tx<'a> {
    conn: &'a Connection,
    ops: Vec<Op>,
    now: i64,
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn db_path(dir: &Path) -> PathBuf {
    dir.join("index.db")
}

fn configure(c: &Connection, sync: bool) -> Result<()> {
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "synchronous", if sync { "FULL" } else { "OFF" })?;
    Ok(())
}

fn remove_db(dir: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(dir.join(format!("index.db{suffix}")));
    }
}

/// Abre la base; si no existe o su esquema es otro, la crea vacía (luego se rellena desde la bitácora).
/// Conexión de solo lectura a la base, sin tomar el candado: para herramientas que corren junto al servidor
/// (`doctor`). Ve el último estado confirmado.
pub fn open_read_only(dir: &Path) -> Result<Connection> {
    let path = db_path(dir);
    if !path.exists() {
        return Err(StoreError::NotFound(format!("base en {}", dir.display())));
    }
    let c = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version != schema::VERSION {
        return Err(StoreError::Corrupt(format!(
            "la base es de la versión {version}; abra el servidor para migrarla"
        )));
    }
    Ok(c)
}

fn open_db(dir: &Path, sync: bool) -> Result<Connection> {
    let path = db_path(dir);
    let c = Connection::open(&path)?;
    configure(&c, sync)?;
    let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version == schema::VERSION {
        return Ok(c);
    }
    let has_tables: bool =
        c.query_row("SELECT count(*) > 0 FROM sqlite_master", [], |r| r.get(0))?;
    let c = if has_tables {
        drop(c);
        remove_db(dir);
        let c = Connection::open(&path)?;
        configure(&c, sync)?;
        c
    } else {
        c
    };
    c.execute_batch(&format!(
        "BEGIN; {} PRAGMA user_version = {}; COMMIT;",
        schema::DDL,
        schema::VERSION
    ))?;
    Ok(c)
}

fn set_last_seq(c: &Connection, seq: u64) -> Result<()> {
    c.prepare_cached("INSERT OR REPLACE INTO meta(key, value) VALUES ('last_seq', ?1)")?
        .execute([seq as i64])?;
    Ok(())
}

impl Store {
    /// Abre el almacén en `dir`. Aplica a la base los cambios de la bitácora que le falten;
    /// si la base no existe, la reconstruye entera desde la bitácora.
    pub fn open(dir: &Path, opts: StoreOptions) -> Result<Store> {
        let lock = lock_dir(dir)?;
        Self::open_locked(dir, opts, lock)
    }

    fn open_locked(dir: &Path, opts: StoreOptions, lock: std::fs::File) -> Result<Store> {
        let blobs = BlobStore::open(&dir.join("blobs"), opts.sync)?;
        let (journal, entries) = Journal::open(&dir.join("journal.log"), opts.sync)?;
        let conn = open_db(dir, opts.sync)?;
        let applied = queries::meta(&conn, "last_seq")? as u64;
        if applied > journal.last_seq() {
            return Err(StoreError::Corrupt(format!(
                "la base va en el cambio {applied} y la bitácora solo llega al {}",
                journal.last_seq()
            )));
        }
        let pending: Vec<_> = entries.into_iter().filter(|e| e.seq > applied).collect();
        for chunk in pending.chunks(20_000) {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            for e in chunk {
                apply(&conn, &e.op)?;
            }
            set_last_seq(&conn, chunk.last().expect("no vacío").seq)?;
            conn.execute_batch("COMMIT")?;
        }
        let (sender, receiver) = mpsc::channel::<Job>();
        let (changes, _) = tokio::sync::broadcast::channel(4096);
        let notify = changes.clone();
        let writer = std::thread::Builder::new()
            .name("qm-store-writer".into())
            .spawn(move || writer_loop(conn, journal, receiver, notify))?;
        Ok(Store {
            inner: Arc::new(Inner {
                dir: dir.to_path_buf(),
                blobs,
                sender: Mutex::new(Some(sender)),
                writer: Mutex::new(Some(writer)),
                readers: Mutex::new(Vec::new()),
                max_readers: opts.readers.max(1),
                sync: opts.sync,
                changes,
                _lock: lock,
            }),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.inner.dir
    }

    pub fn blobs(&self) -> &BlobStore {
        &self.inner.blobs
    }

    /// Recibe el id de cada carpeta cuyo contenido cambió (mensajes, banderas, borrados), ya confirmado.
    /// Si el receptor se atrasa (`Lagged`), debe volver a leer todo lo que le interese.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<MailboxId> {
        self.inner.changes.subscribe()
    }

    /// Lee con una conexión de solo lectura (ve lo último confirmado).
    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.inner.readers.lock().expect("lock").pop();
        let conn = match conn {
            Some(c) => c,
            None => {
                let c = Connection::open_with_flags(
                    db_path(&self.inner.dir),
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                c.busy_timeout(std::time::Duration::from_secs(10))?;
                // Caché de páginas acotada (1 MB por lector): el sistema ya guarda el archivo en memoria.
                c.pragma_update(None, "cache_size", -1024)?;
                c
            }
        };
        let r = f(&conn);
        let mut pool = self.inner.readers.lock().expect("lock");
        if pool.len() < self.inner.max_readers {
            pool.push(conn);
        }
        r
    }

    /// Devuelve al sistema la caché de páginas de los lectores guardados (para llamar en reposo).
    /// En reposo se quedan 2 lectores abiertos; los demás se cierran y se vuelven a abrir cuando hagan falta.
    pub fn release_memory(&self) {
        let mut pool = std::mem::take(&mut *self.inner.readers.lock().expect("lock"));
        pool.truncate(2);
        for c in &pool {
            let _ = c.execute_batch("PRAGMA shrink_memory");
        }
        let mut p = self.inner.readers.lock().expect("lock");
        p.extend(pool);
        p.truncate(self.inner.max_readers);
    }

    /// Lectura desde código asíncrono, sin bloquear el hilo del runtime.
    pub async fn read_async<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let s = self.clone();
        tokio::task::spawn_blocking(move || s.read(f))
            .await
            .map_err(|_| StoreError::Closed)?
    }

    fn submit<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Tx) -> Result<T> + Send + 'static,
    ) -> Result<oneshot::Receiver<Result<T>>> {
        let (tx, rx) = oneshot::channel();
        let job: Job = Box::new(move |t: &mut Tx| {
            let r = f(t);
            let ok = r.is_ok();
            let fin: Finisher = Box::new(move |commit_err: Option<&str>| {
                let out = match (commit_err, r) {
                    (Some(e), Ok(_)) => {
                        Err(StoreError::Corrupt(format!("no se pudo confirmar: {e}")))
                    }
                    (_, r) => r,
                };
                let _ = tx.send(out);
            });
            (ok, fin)
        });
        let guard = self.inner.sender.lock().expect("lock");
        guard
            .as_ref()
            .ok_or(StoreError::Closed)?
            .send(job)
            .map_err(|_| StoreError::Closed)?;
        Ok(rx)
    }

    /// Ejecuta una orden de escritura y espera a que esté en disco.
    pub fn write_blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Tx) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.submit(f)?
            .blocking_recv()
            .map_err(|_| StoreError::Closed)?
    }

    pub async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Tx) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.submit(f)?.await.map_err(|_| StoreError::Closed)?
    }

    /// Guarda el cuerpo y lo añade a la carpeta. Vuelve cuando todo está en disco.
    pub fn append_bytes(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        bytes: &[u8],
        internal_date: i64,
        flags: FlagSet,
    ) -> Result<AppendResult> {
        let blob = self.inner.blobs.put(bytes)?;
        let size = bytes.len() as u64;
        self.write_blocking(move |tx| tx.append(account, mailbox, blob, size, internal_date, flags))
    }

    pub async fn append_bytes_async(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        bytes: Vec<u8>,
        internal_date: i64,
        flags: FlagSet,
    ) -> Result<AppendResult> {
        let s = self.clone();
        let size = bytes.len() as u64;
        let blob = tokio::task::spawn_blocking(move || s.inner.blobs.put(&bytes))
            .await
            .map_err(|_| StoreError::Closed)??;
        self.write(move |tx| tx.append(account, mailbox, blob, size, internal_date, flags))
            .await
    }

    /// Importa muchos mensajes de una vez: cuerpos en paralelo, una sincronización y un commit.
    pub fn import_batch(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        items: Vec<(Vec<u8>, i64, FlagSet)>,
    ) -> Result<Vec<AppendResult>> {
        let bodies: Vec<Vec<u8>> = items.iter().map(|i| i.0.clone()).collect();
        let ids = self.inner.blobs.put_many(&bodies)?;
        drop(bodies);
        let meta: Vec<(BlobId, u64, i64, FlagSet)> = items
            .into_iter()
            .zip(ids)
            .map(|((b, d, f), id)| (id, b.len() as u64, d, f))
            .collect();
        self.write_blocking(move |tx| {
            meta.into_iter()
                .map(|(blob, size, date, flags)| {
                    tx.append(account, mailbox, blob, size, date, flags)
                })
                .collect()
        })
    }

    pub fn is_sync(&self) -> bool {
        self.inner.sync
    }

    /// Borra la base y la reconstruye entera desde la bitácora (`admin reindex`).
    pub fn rebuild(dir: &Path, opts: StoreOptions) -> Result<Store> {
        if !dir.join("journal.log").exists() {
            return Err(StoreError::NotFound(format!(
                "bitácora en {}",
                dir.display()
            )));
        }
        let lock = lock_dir(dir)?;
        remove_db(dir);
        Store::open_locked(dir, opts, lock)
    }

    /// Revisa la base (integrity_check) y que cada cuerpo usado exista y tenga el hash de su nombre.
    pub fn verify(&self) -> Result<VerifyReport> {
        let integrity: String =
            self.read(|c| Ok(c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?))?;
        let blobs = self.read(queries::referenced_blobs)?;
        let mut report = VerifyReport {
            integrity,
            checked: 0,
            missing: Vec::new(),
            damaged: Vec::new(),
        };
        for id in blobs {
            report.checked += 1;
            match self.inner.blobs.verify(&id) {
                Ok(true) => {}
                Ok(false) => report.damaged.push(id),
                Err(StoreError::NotFound(_)) => report.missing.push(id),
                Err(e) => return Err(e),
            }
        }
        Ok(report)
    }
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub integrity: String,
    pub checked: usize,
    pub missing: Vec<BlobId>,
    pub damaged: Vec<BlobId>,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.integrity == "ok" && self.missing.is_empty() && self.damaged.is_empty()
    }
}

fn touched_mailboxes(ops: &[Op]) -> Vec<MailboxId> {
    let mut v: Vec<MailboxId> = ops
        .iter()
        .filter_map(|op| match op {
            Op::MessageAppend { mailbox, .. }
            | Op::MessageCopy { mailbox, .. }
            | Op::FlagsSet { mailbox, .. }
            | Op::Expunge { mailbox, .. } => Some(*mailbox),
            Op::MailboxDelete { id } | Op::MailboxRename { id, .. } => Some(*id),
            _ => None,
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn writer_loop(
    conn: Connection,
    mut journal: Journal,
    rx: mpsc::Receiver<Job>,
    changes: tokio::sync::broadcast::Sender<MailboxId>,
) {
    const MAX_BATCH: usize = 512;
    while let Ok(first) = rx.recv() {
        let mut jobs = vec![first];
        while jobs.len() < MAX_BATCH {
            match rx.try_recv() {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }
        let mut finishers: Vec<Finisher> = Vec::with_capacity(jobs.len());
        if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
            let msg = e.to_string();
            for job in jobs {
                // Se descarta la orden sin ejecutarla: quien espera recibe el error.
                drop(job);
            }
            eprintln!("qm-store: no se pudo abrir transacción: {msg}");
            continue;
        }
        let mut tx = Tx {
            conn: &conn,
            ops: Vec::new(),
            now: now_secs(),
        };
        for job in jobs {
            let mark = tx.ops.len();
            if conn.execute_batch("SAVEPOINT job").is_err() {
                continue;
            }
            match catch_unwind(AssertUnwindSafe(|| job(&mut tx))) {
                Ok((true, fin)) => {
                    let _ = conn.execute_batch("RELEASE job");
                    finishers.push(fin);
                }
                Ok((false, fin)) => {
                    let _ = conn.execute_batch("ROLLBACK TO job; RELEASE job");
                    tx.ops.truncate(mark);
                    finishers.push(fin);
                }
                Err(_) => {
                    let _ = conn.execute_batch("ROLLBACK TO job; RELEASE job");
                    tx.ops.truncate(mark);
                }
            }
        }
        let ops = std::mem::take(&mut tx.ops);
        let touched = touched_mailboxes(&ops);
        let outcome: std::result::Result<(), String> = (|| {
            if !ops.is_empty() {
                let written = journal.append(ops).map_err(|e| e.to_string())?;
                set_last_seq(&conn, written.last().expect("no vacío").seq)
                    .map_err(|e| e.to_string())?;
            }
            conn.execute_batch("COMMIT").map_err(|e| e.to_string())
        })();
        let poisoned = match &outcome {
            Ok(()) => false,
            Err(_) => {
                let _ = conn.execute_batch("ROLLBACK");
                true
            }
        };
        let err = outcome.err();
        if err.is_none() {
            for m in touched {
                let _ = changes.send(m);
            }
        }
        for fin in finishers {
            fin(err.as_deref());
        }
        if poisoned {
            // La bitácora pudo quedar por delante de la base: se deja de escribir y se recupera al reabrir.
            eprintln!(
                "qm-store: fallo al confirmar; el escritor se detiene hasta reabrir el almacén"
            );
            break;
        }
    }
}

fn validate_mailbox_name(name: &str) -> Result<String> {
    let bad = name.is_empty()
        || name.starts_with(HIERARCHY_DELIMITER)
        || name.ends_with(HIERARCHY_DELIMITER)
        || name.contains("//")
        || name.chars().any(|c| c.is_control() || c == '*' || c == '%')
        || name.len() > 512;
    if bad {
        return Err(StoreError::Invalid(format!("nombre de carpeta: {name:?}")));
    }
    if name.eq_ignore_ascii_case("INBOX") {
        return Ok("INBOX".into());
    }
    if name
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("INBOX/"))
    {
        return Ok(format!("INBOX/{}", &name[6..]));
    }
    Ok(name.to_string())
}

impl Tx<'_> {
    pub fn conn(&self) -> &Connection {
        self.conn
    }

    /// Hora de la transacción (segundos Unix).
    pub fn now(&self) -> i64 {
        self.now
    }

    /// Aplica y anota un cambio.
    pub fn emit(&mut self, op: Op) -> Result<()> {
        apply(self.conn, &op)?;
        self.ops.push(op);
        Ok(())
    }

    fn counter(&self, key: &str) -> Result<i64> {
        Ok(queries::meta(self.conn, key)?.max(1))
    }

    fn domain_exists(&self, d: &str) -> Result<bool> {
        Ok(queries::list_domains(self.conn)?.iter().any(|x| x == d))
    }

    fn address_taken(&self, canonical: &str) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM accounts WHERE address = ?1) OR EXISTS(SELECT 1 FROM aliases WHERE address = ?1)",
            )?
            .query_row([canonical], |r| r.get(0))?)
    }

    fn account_of(&self, a: &EmailAddress) -> Result<crate::Account> {
        queries::account_by_address(self.conn, &a.canonical())?
            .ok_or_else(|| StoreError::NotFound(a.to_string()))
    }

    fn mailbox(&self, id: MailboxId) -> Result<Mailbox> {
        queries::mailbox(self.conn, id)?
            .ok_or_else(|| StoreError::NotFound(format!("carpeta {id}")))
    }

    // ---- dominios ----

    pub fn add_domain(&mut self, name: &str) -> Result<()> {
        let name = name.trim().to_lowercase();
        EmailAddress::parse(&format!("x@{name}"))
            .map_err(|_| StoreError::Invalid(format!("dominio {name}")))?;
        if queries::is_local_domain(self.conn, &name)? {
            return Err(StoreError::Conflict(name));
        }
        self.emit(Op::DomainAdd { name })
    }

    pub fn remove_domain(&mut self, name: &str) -> Result<()> {
        let name = name.trim().to_lowercase();
        if !self.domain_exists(&name)? {
            return Err(StoreError::NotFound(name));
        }
        let suffix = format!("%@{name}");
        let used: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE address LIKE ?1) OR EXISTS(SELECT 1 FROM aliases WHERE address LIKE ?1)",
            [&suffix],
            |r| r.get(0),
        )?;
        if used {
            return Err(StoreError::Invalid(format!(
                "{name} todavía tiene cuentas o alias"
            )));
        }
        self.emit(Op::DomainRemove { name })
    }

    pub fn add_domain_alias(&mut self, alias: &str, target: &str) -> Result<()> {
        let alias = alias.trim().to_lowercase();
        let target = target.trim().to_lowercase();
        EmailAddress::parse(&format!("x@{alias}"))
            .map_err(|_| StoreError::Invalid(format!("dominio {alias}")))?;
        if !self.domain_exists(&target)? {
            return Err(StoreError::NotFound(target));
        }
        if queries::is_local_domain(self.conn, &alias)? {
            return Err(StoreError::Conflict(alias));
        }
        self.emit(Op::DomainAliasAdd { alias, target })
    }

    pub fn remove_domain_alias(&mut self, alias: &str) -> Result<()> {
        let alias = alias.trim().to_lowercase();
        if queries::domain_target(self.conn, &alias)?.is_none() {
            return Err(StoreError::NotFound(alias));
        }
        self.emit(Op::DomainAliasRemove { alias })
    }

    // ---- cuentas ----

    pub fn create_account(
        &mut self,
        a: &EmailAddress,
        role: Role,
        quota: Option<u64>,
    ) -> Result<AccountId> {
        let address = a.canonical();
        if !self.domain_exists(a.domain())? {
            return Err(StoreError::NotFound(format!("dominio {}", a.domain())));
        }
        if self.address_taken(&address)? {
            return Err(StoreError::Conflict(address));
        }
        let id = AccountId(self.counter("next_account")?);
        self.emit(Op::AccountAdd {
            id,
            address,
            role,
            quota,
            created: self.now,
        })?;
        for (name, special) in DEFAULT_MAILBOXES {
            self.create_mailbox(id, name, *special)?;
        }
        Ok(id)
    }

    pub fn remove_account(&mut self, a: &EmailAddress) -> Result<()> {
        let acc = self.account_of(a)?;
        self.emit(Op::AccountRemove { id: acc.id })
    }

    pub fn set_quota(&mut self, a: &EmailAddress, quota: Option<u64>) -> Result<()> {
        let acc = self.account_of(a)?;
        self.emit(Op::AccountSetQuota { id: acc.id, quota })
    }

    /// Guarda el hash de la contraseña principal (nunca la contraseña).
    pub fn set_password(&mut self, a: &EmailAddress, hash: &str) -> Result<()> {
        let acc = self.account_of(a)?;
        self.set_credential(acc.id, "password", "", hash)
    }

    pub fn set_credential(
        &mut self,
        account: AccountId,
        kind: &str,
        label: &str,
        hash: &str,
    ) -> Result<()> {
        self.emit(Op::CredentialSet {
            account,
            kind: kind.into(),
            label: label.into(),
            hash: hash.into(),
            created: self.now,
        })
    }

    pub fn remove_credential(&mut self, account: AccountId, kind: &str, label: &str) -> Result<()> {
        self.emit(Op::CredentialRemove {
            account,
            kind: kind.into(),
            label: label.into(),
        })
    }

    pub fn add_alias(&mut self, alias: &EmailAddress, target: &EmailAddress) -> Result<()> {
        let address = alias.canonical();
        if !self.domain_exists(alias.domain())? {
            return Err(StoreError::NotFound(format!("dominio {}", alias.domain())));
        }
        if self.address_taken(&address)? {
            return Err(StoreError::Conflict(address));
        }
        let acc = self.account_of(target)?;
        self.emit(Op::AliasAdd {
            address,
            account: acc.id,
        })
    }

    pub fn set_setting(&mut self, key: &str, value: &str) -> Result<()> {
        self.emit(Op::SettingSet {
            key: key.to_string(),
            value: value.to_string(),
        })
    }

    pub fn remove_setting(&mut self, key: &str) -> Result<()> {
        self.emit(Op::SettingRemove {
            key: key.to_string(),
        })
    }

    pub fn remove_alias(&mut self, alias: &EmailAddress) -> Result<()> {
        let address = alias.canonical();
        let exists = queries::list_aliases(self.conn)?
            .iter()
            .any(|a| a.address == address);
        if !exists {
            return Err(StoreError::NotFound(address));
        }
        self.emit(Op::AliasRemove { address })
    }

    // ---- carpetas ----

    pub fn create_mailbox(
        &mut self,
        account: AccountId,
        name: &str,
        special_use: Option<&str>,
    ) -> Result<MailboxId> {
        let name = validate_mailbox_name(name)?;
        if queries::mailbox_by_name(self.conn, account, &name)?.is_some() {
            return Err(StoreError::Conflict(name));
        }
        // Crea los niveles superiores que falten.
        if let Some((parent, _)) = name.rsplit_once(HIERARCHY_DELIMITER)
            && queries::mailbox_by_name(self.conn, account, parent)?.is_none()
        {
            self.create_mailbox(account, parent, None)?;
        }
        let id = MailboxId(self.counter("next_mailbox")?);
        let last = queries::meta(self.conn, "last_uidvalidity")?;
        let uidvalidity = (self.now.max(last + 1)).clamp(1, u32::MAX as i64) as u32;
        self.emit(Op::MailboxCreate {
            id,
            account,
            name,
            special_use: special_use.map(str::to_string),
            uidvalidity,
        })?;
        Ok(id)
    }

    pub fn rename_mailbox(&mut self, account: AccountId, from: &str, to: &str) -> Result<()> {
        let to = validate_mailbox_name(to)?;
        let src = queries::mailbox_by_name(self.conn, account, from)?
            .ok_or_else(|| StoreError::NotFound(from.to_string()))?;
        if src.name == "INBOX" {
            return Err(StoreError::Invalid(
                "renombrar INBOX no está soportado".into(),
            ));
        }
        if queries::mailbox_by_name(self.conn, account, &to)?.is_some() {
            return Err(StoreError::Conflict(to));
        }
        if let Some((parent, _)) = to.rsplit_once(HIERARCHY_DELIMITER)
            && queries::mailbox_by_name(self.conn, account, parent)?.is_none()
        {
            self.create_mailbox(account, parent, None)?;
        }
        let prefix = format!("{}{HIERARCHY_DELIMITER}", src.name);
        let children: Vec<Mailbox> = queries::list_mailboxes(self.conn, account)?
            .into_iter()
            .filter(|m| m.name.starts_with(&prefix))
            .collect();
        self.emit(Op::MailboxRename {
            id: src.id,
            name: to.clone(),
        })?;
        for ch in children {
            let name = format!("{to}{HIERARCHY_DELIMITER}{}", &ch.name[prefix.len()..]);
            self.emit(Op::MailboxRename { id: ch.id, name })?;
        }
        Ok(())
    }

    pub fn delete_mailbox(&mut self, account: AccountId, name: &str) -> Result<()> {
        let mb = queries::mailbox_by_name(self.conn, account, name)?
            .ok_or_else(|| StoreError::NotFound(name.to_string()))?;
        if mb.name == "INBOX" {
            return Err(StoreError::Invalid("INBOX no se puede borrar".into()));
        }
        self.emit(Op::MailboxDelete { id: mb.id })
    }

    pub fn subscribe(&mut self, mailbox: MailboxId, subscribed: bool) -> Result<()> {
        self.mailbox(mailbox)?;
        self.emit(Op::MailboxSubscribe {
            id: mailbox,
            subscribed,
        })
    }

    // ---- mensajes ----

    /// Añade un mensaje cuyo cuerpo ya está guardado.
    pub fn append(
        &mut self,
        account: AccountId,
        mailbox: MailboxId,
        blob: BlobId,
        size: u64,
        internal_date: i64,
        flags: FlagSet,
    ) -> Result<AppendResult> {
        let mb = self.mailbox(mailbox)?;
        if mb.account != account {
            return Err(StoreError::Invalid("la carpeta no es de esa cuenta".into()));
        }
        let acc = queries::account(self.conn, account)?
            .ok_or_else(|| StoreError::NotFound(format!("cuenta {account}")))?;
        if let Some(q) = acc.quota
            && queries::account_usage(self.conn, account)? + size > q
        {
            return Err(StoreError::QuotaExceeded);
        }
        let uid = Uid(mb.uidnext);
        let modseq = ModSeq(mb.highestmodseq + 1);
        let message = MessageId(self.counter("next_message")?);
        self.emit(Op::MessageAppend {
            message,
            account,
            mailbox,
            uid,
            modseq,
            blob,
            size,
            internal_date,
            flags,
        })?;
        Ok(AppendResult { uid, modseq, blob })
    }

    /// Cambia banderas. Devuelve solo los mensajes que cambiaron, con su nuevo MODSEQ.
    pub fn store_flags(
        &mut self,
        mailbox: MailboxId,
        uids: &[Uid],
        mode: FlagMode,
        flags: &FlagSet,
    ) -> Result<Vec<(Uid, ModSeq)>> {
        let mb = self.mailbox(mailbox)?;
        let modseq = ModSeq(mb.highestmodseq + 1);
        let mut uids = uids.to_vec();
        uids.sort();
        uids.dedup();
        let mut changed = Vec::new();
        for uid in uids {
            let Some(e) = queries::mailbox_entry(self.conn, mailbox, uid)? else {
                continue;
            };
            let new = match mode {
                FlagMode::Replace => flags.clone(),
                FlagMode::Add => FlagSet::from_flags(e.flags.iter().chain(flags.iter()).cloned()),
                FlagMode::Remove => {
                    FlagSet::from_flags(e.flags.iter().filter(|f| !flags.contains(f)).cloned())
                }
            };
            if new != e.flags {
                self.emit(Op::FlagsSet {
                    mailbox,
                    uid,
                    flags: new,
                    modseq,
                })?;
                changed.push((uid, modseq));
            }
        }
        Ok(changed)
    }

    /// Borra definitivamente los mensajes dados. Devuelve los que existían.
    pub fn expunge(&mut self, mailbox: MailboxId, uids: &[Uid]) -> Result<Vec<Uid>> {
        let mb = self.mailbox(mailbox)?;
        let mut present = Vec::new();
        let mut uids = uids.to_vec();
        uids.sort();
        uids.dedup();
        for uid in uids {
            if queries::mailbox_entry(self.conn, mailbox, uid)?.is_some() {
                present.push(uid);
            }
        }
        if !present.is_empty() {
            self.emit(Op::Expunge {
                mailbox,
                uids: present.clone(),
                modseq: ModSeq(mb.highestmodseq + 1),
            })?;
        }
        Ok(present)
    }

    /// Borra los mensajes con `\Deleted` (EXPUNGE de IMAP).
    pub fn expunge_deleted(&mut self, mailbox: MailboxId) -> Result<Vec<Uid>> {
        let uids: Vec<Uid> = queries::mailbox_entries(self.conn, mailbox)?
            .into_iter()
            .filter(|e| e.flags.contains(&Flag::Deleted))
            .map(|e| e.uid)
            .collect();
        self.expunge(mailbox, &uids)
    }

    /// Copia a otra carpeta de la misma cuenta. Devuelve (uid origen, uid destino).
    pub fn copy(
        &mut self,
        from: MailboxId,
        uids: &[Uid],
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>> {
        let src = self.mailbox(from)?;
        let dst = self.mailbox(to)?;
        if src.account != dst.account {
            return Err(StoreError::Invalid("copia entre cuentas".into()));
        }
        let modseq = ModSeq(dst.highestmodseq + 1);
        let mut next = dst.uidnext;
        let mut uids = uids.to_vec();
        uids.sort();
        uids.dedup();
        let mut out = Vec::new();
        for uid in uids {
            let Some(e) = queries::mailbox_entry(self.conn, from, uid)? else {
                continue;
            };
            let new_uid = Uid(next);
            next += 1;
            self.emit(Op::MessageCopy {
                message: e.message,
                mailbox: to,
                uid: new_uid,
                modseq,
                flags: e.flags,
            })?;
            out.push((uid, new_uid));
        }
        Ok(out)
    }

    pub fn move_messages(
        &mut self,
        from: MailboxId,
        uids: &[Uid],
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>> {
        let pairs = self.copy(from, uids, to)?;
        let moved: Vec<Uid> = pairs.iter().map(|p| p.0).collect();
        self.expunge(from, &moved)?;
        Ok(pairs)
    }
}
