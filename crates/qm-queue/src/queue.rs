//! Cola persistente. Cada mensaje es un archivo `msgs/<id>.eml` (escrito y sincronizado antes de registrarlo) y
//! filas en `queue.db` (SQLite, `synchronous=FULL`): el mensaje, sus destinatarios con el siguiente intento, la
//! bitácora de entregas y las alertas. Un destinatario termina entregado o fallido; cuando ya no queda ninguno
//! pendiente el mensaje se borra, y si alguno falló se encola en la misma transacción el DSN para el remitente.
use crate::clock::Clock;
use crate::dsn;
use rusqlite::{Connection, OptionalExtension, params};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    #[error("base de la cola: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("archivos de la cola: {0}")]
    Io(#[from] std::io::Error),
    #[error("mensaje sin destinatarios")]
    NoRecipients,
}

type Result<T> = std::result::Result<T, QueueError>;

/// Esperas tras cada fallo temporal y vencimiento. Tras la última espera de la lista se repite la última.
#[derive(Clone, Debug)]
pub struct RetryPolicy {
    pub delays: Vec<i64>,
    pub expire_after: i64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            delays: vec![60, 300, 900, 1800, 3600, 7200, 14_400],
            expire_after: 3 * 86_400,
        }
    }
}

impl RetryPolicy {
    /// Espera después del fallo número `failures` (1 = el primero).
    pub fn delay(&self, failures: i64) -> i64 {
        let i = (failures.max(1) - 1) as usize;
        *self.delays.get(i).or(self.delays.last()).unwrap_or(&3600)
    }
}

type DsnRoute = Arc<dyn Fn(&str) -> String + Send + Sync>;

#[derive(Clone)]
pub struct QueueConfig {
    pub hostname: String,
    pub policy: RetryPolicy,
    /// Ruta por la que sale el DSN según la dirección del remitente original. Por omisión, "local".
    pub dsn_route: DsnRoute,
}

impl QueueConfig {
    pub fn new(hostname: &str) -> Self {
        QueueConfig {
            hostname: hostname.to_string(),
            policy: RetryPolicy::default(),
            dsn_route: Arc::new(|_| "local".to_string()),
        }
    }
}

pub struct NewMessage {
    pub route: String,
    /// `None` = remitente nulo (`<>`).
    pub sender: Option<String>,
    pub rcpts: Vec<String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Job {
    pub id: String,
    pub route: String,
    pub sender: Option<String>,
    /// Solo los destinatarios que tocan ahora.
    pub rcpts: Vec<String>,
    pub body: Vec<u8>,
    pub created: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered(String),
    Temporary(String),
    Permanent(String),
}

#[derive(Clone, Debug)]
pub struct Pending {
    pub id: String,
    pub route: String,
    pub sender: Option<String>,
    pub created: i64,
    pub size: u64,
    pub rcpts: Vec<(String, i64, i64, Option<String>)>,
}

#[derive(Clone, Debug)]
pub struct DeliveryLogEntry {
    pub ts: i64,
    pub sender: Option<String>,
    pub msg: String,
    pub rcpt: String,
    pub route: String,
    pub outcome: String,
    pub response: String,
}

const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY, route TEXT NOT NULL, sender TEXT, created INTEGER NOT NULL, size INTEGER NOT NULL,
  stuck_alerted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS recipients (
  msg TEXT NOT NULL, rcpt TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL,
  next_attempt INTEGER NOT NULL, last_response TEXT, PRIMARY KEY (msg, rcpt)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS recipients_due ON recipients(status, next_attempt);
CREATE TABLE IF NOT EXISTS delivery_log (
  seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, msg TEXT NOT NULL, rcpt TEXT NOT NULL, route TEXT NOT NULL,
  outcome TEXT NOT NULL, response TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS quota_usage (
  route TEXT NOT NULL, period TEXT NOT NULL, used INTEGER NOT NULL, PRIMARY KEY (route, period)
) WITHOUT ROWID;
"#;

/// Fecha civil (año, mes, día) de un día contado desde 1970-01-01 (algoritmo de H. Hinnant).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Días desde 1970-01-01 de una fecha civil.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Periodos de cupo (día y mes UTC) de un instante: claves y el momento en que empieza el siguiente.
pub fn quota_periods(now: i64) -> ((String, i64), (String, i64)) {
    let day = now.div_euclid(86_400);
    let (y, m, d) = civil(day);
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    (
        (format!("d:{y:04}-{m:02}-{d:02}"), (day + 1) * 86_400),
        (
            format!("m:{y:04}-{m:02}"),
            days_from_civil(ny, nm, 1) * 86_400,
        ),
    )
}

pub struct Queue {
    db: Mutex<Connection>,
    dir: PathBuf,
    cfg: QueueConfig,
    clock: Arc<dyn Clock>,
    notify: tokio::sync::Notify,
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

fn new_id() -> String {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).expect("generador aleatorio del sistema");
    hex::encode(b)
}

impl Queue {
    /// Abre (o crea) la cola en `dir`. Borra archivos huérfanos de un corte entre escribir el archivo y registrarlo.
    pub fn open(dir: &Path, cfg: QueueConfig, clock: Arc<dyn Clock>) -> Result<Queue> {
        std::fs::create_dir_all(dir.join("msgs"))?;
        let c = Connection::open(dir.join("queue.db"))?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.pragma_update(None, "synchronous", "FULL")?;
        c.busy_timeout(std::time::Duration::from_secs(10))?;
        c.execute_batch(DDL)?;
        // Colas creadas antes de la fase 5: la bitácora no tenía remitente.
        let has_sender: bool = c
            .prepare("SELECT 1 FROM pragma_table_info('delivery_log') WHERE name = 'sender'")?
            .exists([])?;
        if !has_sender {
            c.execute_batch("ALTER TABLE delivery_log ADD COLUMN sender TEXT")?;
        }
        let q = Queue {
            db: Mutex::new(c),
            dir: dir.to_path_buf(),
            cfg,
            clock,
            notify: tokio::sync::Notify::new(),
        };
        q.remove_orphans()?;
        Ok(q)
    }

    fn remove_orphans(&self) -> Result<()> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT 1 FROM messages WHERE id = ?1")?;
        for e in std::fs::read_dir(self.dir.join("msgs"))? {
            let p = e?.path();
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            let id = name.strip_suffix(".eml").unwrap_or("");
            if id.is_empty() || st.query_row([id], |_| Ok(())).optional()?.is_none() {
                let _ = std::fs::remove_file(&p);
            }
        }
        Ok(())
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join("msgs").join(format!("{id}.eml"))
    }

    fn write_file(&self, id: &str, body: &[u8]) -> Result<()> {
        let tmp = self.dir.join("msgs").join(format!(".{id}.tmp"));
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, self.path(id))?;
        sync_dir(&self.dir.join("msgs"))?;
        Ok(())
    }

    pub fn config(&self) -> &QueueConfig {
        &self.cfg
    }

    /// Despierta al trabajador cuando entra algo nuevo.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    /// Guarda el mensaje (archivo sincronizado, luego filas). Al volver, el mensaje está a salvo.
    pub fn enqueue(&self, m: NewMessage) -> Result<String> {
        if m.rcpts.is_empty() {
            return Err(QueueError::NoRecipients);
        }
        let id = new_id();
        self.write_file(&id, &m.body)?;
        let now = self.clock.now();
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        insert(&tx, &id, &m, now)?;
        tx.commit()?;
        drop(db);
        self.notify.notify_one();
        Ok(id)
    }

    /// Mensajes con destinatarios que ya tocan, en orden de llegada.
    pub fn due(&self, limit: usize) -> Result<Vec<Job>> {
        let now = self.clock.now();
        let rows: Vec<(String, String, Option<String>, i64, String)> = {
            let db = self.db.lock().unwrap();
            let mut st = db.prepare_cached(
                "SELECT m.id, m.route, m.sender, m.created, r.rcpt FROM recipients r JOIN messages m ON m.id = r.msg
                 WHERE r.status = 'pending' AND r.next_attempt <= ?1 ORDER BY m.created, m.id, r.rcpt",
            )?;
            st.query_map([now], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<std::result::Result<_, _>>()?
        };
        let mut jobs: Vec<Job> = Vec::new();
        for (id, route, sender, created, rcpt) in rows {
            match jobs.last_mut() {
                Some(j) if j.id == id => j.rcpts.push(rcpt),
                _ => {
                    if jobs.len() == limit {
                        break;
                    }
                    let body = std::fs::read(self.path(&id))?;
                    jobs.push(Job {
                        id,
                        route,
                        sender,
                        rcpts: vec![rcpt],
                        body,
                        created,
                    });
                }
            }
        }
        Ok(jobs)
    }

    /// Registra el resultado de un intento (un `Outcome` por destinatario de `job`, en el mismo orden).
    pub fn record(&self, job: &Job, outcomes: &[Outcome]) -> Result<()> {
        let now = self.clock.now();
        let p = &self.cfg.policy;
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for (rcpt, o) in job.rcpts.iter().zip(outcomes) {
            let (kind, resp) = match o {
                Outcome::Delivered(r) => ("entregado", r),
                Outcome::Temporary(r) => ("temporal", r),
                Outcome::Permanent(r) => ("permanente", r),
            };
            tx.prepare_cached(
                "INSERT INTO delivery_log(ts, msg, rcpt, route, outcome, response, sender) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![now, job.id, rcpt, job.route, kind, resp, job.sender])?;
            match o {
                Outcome::Delivered(r) => {
                    tx.execute(
                        "UPDATE recipients SET status = 'delivered', attempts = attempts + 1, last_response = ?3
                         WHERE msg = ?1 AND rcpt = ?2",
                        params![job.id, rcpt, r],
                    )?;
                    if job.route != "local" {
                        let ((day, _), (month, _)) = quota_periods(now);
                        for period in [day, month] {
                            tx.prepare_cached(
                                "INSERT INTO quota_usage(route, period, used) VALUES (?1, ?2, 1)
                                 ON CONFLICT(route, period) DO UPDATE SET used = used + 1",
                            )?
                            .execute(params![job.route, period])?;
                        }
                    }
                }
                Outcome::Permanent(r) => {
                    tx.execute(
                        "UPDATE recipients SET status = 'failed', attempts = attempts + 1, last_response = ?3
                         WHERE msg = ?1 AND rcpt = ?2",
                        params![job.id, rcpt, r],
                    )?;
                }
                Outcome::Temporary(r) => {
                    let failures: i64 = tx.query_row(
                        "SELECT attempts + 1 FROM recipients WHERE msg = ?1 AND rcpt = ?2",
                        params![job.id, rcpt],
                        |r| r.get(0),
                    )?;
                    let deadline = job.created + p.expire_after;
                    if now >= deadline {
                        tx.execute(
                            "UPDATE recipients SET status = 'expired', attempts = ?3, last_response = ?4
                             WHERE msg = ?1 AND rcpt = ?2",
                            params![job.id, rcpt, failures, r],
                        )?;
                    } else {
                        let next = (now + p.delay(failures)).min(deadline);
                        tx.execute(
                            "UPDATE recipients SET attempts = ?3, next_attempt = ?4, last_response = ?5
                             WHERE msg = ?1 AND rcpt = ?2",
                            params![job.id, rcpt, failures, next, r],
                        )?;
                    }
                }
            }
        }
        let open: i64 = tx.query_row(
            "SELECT count(*) FROM recipients WHERE msg = ?1 AND status = 'pending'",
            [&job.id],
            |r| r.get(0),
        )?;
        let mut finished = false;
        let mut dsn_file = None;
        if open == 0 {
            finished = true;
            let failed: Vec<(String, String, String)> = tx
                .prepare("SELECT rcpt, status, coalesce(last_response, '') FROM recipients WHERE msg = ?1 AND status IN ('failed', 'expired') ORDER BY rcpt")?
                .query_map([&job.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<_, _>>()?;
            if let (Some(sender), false) = (&job.sender, failed.is_empty()) {
                let token = new_id();
                let failed: Vec<dsn::Failed> = failed
                    .into_iter()
                    .map(|(rcpt, status, resp)| dsn::Failed {
                        status: if status == "expired" {
                            "4.4.7".into()
                        } else {
                            dsn::status_of(&resp)
                        },
                        diagnostic: if resp.is_empty() {
                            "sin respuesta".into()
                        } else {
                            resp
                        },
                        rcpt,
                    })
                    .collect();
                let body = dsn::build(
                    &self.cfg.hostname,
                    now,
                    job.created,
                    sender,
                    &job.body,
                    &failed,
                    &token,
                );
                let id = new_id();
                self.write_file(&id, &body)?;
                insert(
                    &tx,
                    &id,
                    &NewMessage {
                        route: (self.cfg.dsn_route)(sender),
                        sender: None,
                        rcpts: vec![sender.clone()],
                        body: vec![],
                    },
                    now,
                )?;
                tx.execute(
                    "UPDATE messages SET size = ?2 WHERE id = ?1",
                    params![id, body.len() as i64],
                )?;
                dsn_file = Some(id);
            } else if !failed.is_empty() {
                tracing::warn!(msg = %job.id, "mensaje con remitente nulo no entregado; no se genera DSN");
            }
            tx.execute("DELETE FROM recipients WHERE msg = ?1", [&job.id])?;
            tx.execute("DELETE FROM messages WHERE id = ?1", [&job.id])?;
        }
        tx.commit()?;
        drop(db);
        if finished {
            let _ = std::fs::remove_file(self.path(&job.id));
        }
        if dsn_file.is_some() {
            self.notify.notify_one();
        }
        Ok(())
    }

    /// Envíos aceptados por el relevo `route` en el día y el mes (UTC) de `now`.
    pub fn quota_used(&self, route: &str, now: i64) -> Result<(u32, u32)> {
        let ((day, _), (month, _)) = quota_periods(now);
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare_cached("SELECT used FROM quota_usage WHERE route = ?1 AND period = ?2")?;
        let mut get = |p: &str| -> Result<u32> {
            Ok(st
                .query_row(params![route, p], |r| r.get::<_, i64>(0))
                .optional()?
                .unwrap_or(0) as u32)
        };
        Ok((get(&day)?, get(&month)?))
    }

    /// Aplaza los destinatarios de `job` hasta `until` sin contarlo como intento (por ejemplo, tope del relevo).
    pub fn postpone(&self, job: &Job, until: i64, reason: &str) -> Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for rcpt in &job.rcpts {
            tx.execute(
                "UPDATE recipients SET next_attempt = ?3, last_response = ?4
                 WHERE msg = ?1 AND rcpt = ?2 AND status = 'pending'",
                params![job.id, rcpt, until, reason],
            )?;
        }
        // Ya hay un aviso del tope: que no salga además el de «mensaje atorado».
        tx.execute(
            "UPDATE messages SET stuck_alerted = 1 WHERE id = ?1",
            [&job.id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Momento del próximo intento pendiente.
    pub fn next_wakeup(&self) -> Result<Option<i64>> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row(
            "SELECT min(next_attempt) FROM recipients WHERE status = 'pending'",
            [],
            |r| r.get(0),
        )?)
    }

    /// ¿No queda ningún mensaje? (barato: no lee destinatarios).
    pub fn is_empty(&self) -> Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db
            .query_row("SELECT 1 FROM messages LIMIT 1", [], |_| Ok(()))
            .optional()?
            .is_none())
    }

    /// Devuelve al sistema la caché de páginas (para llamar en reposo).
    pub fn release_memory(&self) {
        if let Ok(c) = self.db.try_lock() {
            let _ = c.execute_batch("PRAGMA shrink_memory");
        }
    }

    /// Mensajes en cola (para métricas).
    pub fn pending_count(&self) -> Result<u64> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))? as u64)
    }

    pub fn pending(&self) -> Result<Vec<Pending>> {
        let db = self.db.lock().unwrap();
        let mut out: Vec<Pending> = db
            .prepare("SELECT id, route, sender, created, size FROM messages ORDER BY created, id")?
            .query_map([], |r| {
                Ok(Pending {
                    id: r.get(0)?,
                    route: r.get(1)?,
                    sender: r.get(2)?,
                    created: r.get(3)?,
                    size: r.get::<_, i64>(4)? as u64,
                    rcpts: vec![],
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut st = db.prepare(
            "SELECT rcpt, attempts, next_attempt, last_response FROM recipients WHERE msg = ?1 AND status = 'pending' ORDER BY rcpt",
        )?;
        for p in &mut out {
            p.rcpts = st
                .query_map([&p.id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<std::result::Result<_, _>>()?;
        }
        Ok(out)
    }

    /// Mensajes que llevan más de `age` segundos en cola y aún no se avisaron; quedan marcados como avisados.
    pub fn take_stuck(&self, age: i64) -> Result<Vec<(String, i64)>> {
        let now = self.clock.now();
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let rows: Vec<(String, i64)> = tx
            .prepare("SELECT id, created FROM messages WHERE stuck_alerted = 0 AND created <= ?1 ORDER BY created")?
            .query_map([now - age], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        for (id, _) in &rows {
            tx.execute("UPDATE messages SET stuck_alerted = 1 WHERE id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(rows.into_iter().map(|(id, c)| (id, now - c)).collect())
    }

    pub fn record_alert(&self, kind: &str, detail: &str) -> Result<()> {
        let now = self.clock.now();
        self.db.lock().unwrap().execute(
            "INSERT INTO alerts(ts, kind, detail) VALUES (?1, ?2, ?3)",
            params![now, kind, detail],
        )?;
        Ok(())
    }

    /// Últimas `limit` entradas de la bitácora de entregas, de la más vieja a la más nueva.
    pub fn delivery_log(&self, limit: usize) -> Result<Vec<DeliveryLogEntry>> {
        self.log_where("1", &[], limit)
    }

    /// Como `delivery_log`, solo de los remitentes dados (lo que mandó una cuenta).
    pub fn delivery_log_for(
        &self,
        senders: &[String],
        limit: usize,
    ) -> Result<Vec<DeliveryLogEntry>> {
        if senders.is_empty() {
            return Ok(vec![]);
        }
        let marks = vec!["?"; senders.len()].join(", ");
        let vals: Vec<&dyn rusqlite::ToSql> =
            senders.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        self.log_where(&format!("lower(sender) IN ({marks})"), &vals, limit)
    }

    fn log_where(
        &self,
        cond: &str,
        vals: &[&dyn rusqlite::ToSql],
        limit: usize,
    ) -> Result<Vec<DeliveryLogEntry>> {
        let db = self.db.lock().unwrap();
        let mut p: Vec<&dyn rusqlite::ToSql> = vals.to_vec();
        let lim = limit as i64;
        p.push(&lim);
        let mut v: Vec<DeliveryLogEntry> = db
            .prepare(&format!(
                "SELECT ts, msg, rcpt, route, outcome, response, sender FROM delivery_log WHERE {cond} ORDER BY seq DESC LIMIT ?"
            ))?
            .query_map(p.as_slice(), |r| {
                Ok(DeliveryLogEntry {
                    ts: r.get(0)?,
                    msg: r.get(1)?,
                    rcpt: r.get(2)?,
                    route: r.get(3)?,
                    outcome: r.get(4)?,
                    response: r.get(5)?,
                    sender: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        v.reverse();
        Ok(v)
    }
}

fn insert(tx: &rusqlite::Transaction<'_>, id: &str, m: &NewMessage, now: i64) -> Result<()> {
    tx.execute(
        "INSERT INTO messages(id, route, sender, created, size) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, m.route, m.sender, now, m.body.len() as i64],
    )?;
    let mut st = tx.prepare_cached(
        "INSERT OR IGNORE INTO recipients(msg, rcpt, status, attempts, next_attempt) VALUES (?1, ?2, 'pending', 0, ?3)",
    )?;
    for r in &m.rcpts {
        st.execute(params![id, r, now])?;
    }
    Ok(())
}
