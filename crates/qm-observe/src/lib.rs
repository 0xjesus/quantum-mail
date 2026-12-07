//! Eventos estructurados, métricas y alertas.
//!
//! - Métricas: contadores globales (sin dependencias, atómicos) que cada servicio incrementa, y `render` en el
//!   formato de texto de Prometheus. Los valores que se calculan al momento (tamaño de la cola, memoria) los pasa
//!   quien llama.
//! - Alertas: `Alerter` las registra (log de nivel error y lista en memoria para la API), las cuenta y, si hay
//!   buzón de aviso, deja un correo en su bandeja de entrada directamente en el almacén: así llegan aunque la cola o
//!   el relevo estén caídos, que es justo cuando hacen falta.
#![forbid(unsafe_code)]

pub mod metrics;

use qm_store::{Store, queries};
use qm_types::{EmailAddress, FlagSet};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AlertRecord {
    pub ts: i64,
    /// Tipo estable (`relevo_caido`, `cola_atorada`, `certificado_por_vencer`, `disco`…).
    pub kind: String,
    pub detail: String,
}

pub struct Alerter {
    store: Option<Store>,
    notify: Option<EmailAddress>,
    hostname: String,
    /// No repetir la misma alerta (`kind` + `key`) antes de este tiempo.
    pub repeat_after: i64,
    last: Mutex<HashMap<String, i64>>,
    recent: Mutex<VecDeque<AlertRecord>>,
}

const KEEP: usize = 200;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn rfc5322(t: i64) -> String {
    // Fecha en UTC, sin depender de crates de fechas.
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    format!(
        "{wd}, {d} {mon} {y} {:02}:{:02}:{:02} +0000",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Días desde 1970-01-01 → (año, mes, día). Algoritmo de Howard Hinnant (dominio público).
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

impl Alerter {
    /// `notify`: buzón local que recibe cada alerta como correo (por ejemplo, el del administrador).
    pub fn new(store: Option<Store>, notify: Option<EmailAddress>, hostname: &str) -> Alerter {
        Alerter {
            store,
            notify,
            hostname: hostname.to_string(),
            repeat_after: 3600,
            last: Mutex::new(HashMap::new()),
            recent: Mutex::new(VecDeque::new()),
        }
    }

    /// Levanta una alerta. `key` distingue instancias del mismo tipo (la ruta, el dominio): la misma no se repite
    /// antes de `repeat_after` segundos. Devuelve si se emitió.
    pub fn raise(&self, kind: &str, key: &str, detail: &str) -> bool {
        self.raise_at(now(), kind, key, detail)
    }

    pub fn raise_at(&self, ts: i64, kind: &str, key: &str, detail: &str) -> bool {
        {
            let mut last = self.last.lock().expect("lock");
            let k = format!("{kind}:{key}");
            if last.get(&k).is_some_and(|t| ts - t < self.repeat_after) {
                return false;
            }
            last.insert(k, ts);
        }
        tracing::error!(alerta = kind, "ALERTA: {detail}");
        metrics::ALERTS.inc();
        let rec = AlertRecord {
            ts,
            kind: kind.to_string(),
            detail: detail.to_string(),
        };
        {
            let mut r = self.recent.lock().expect("lock");
            r.push_back(rec);
            while r.len() > KEEP {
                r.pop_front();
            }
        }
        if let Err(e) = self.mail(ts, kind, detail) {
            tracing::error!("no se pudo dejar la alerta en el buzón de aviso: {e}");
        }
        true
    }

    /// Últimas alertas, de la más vieja a la más nueva.
    pub fn recent(&self) -> Vec<AlertRecord> {
        self.recent.lock().expect("lock").iter().cloned().collect()
    }

    fn mail(&self, ts: i64, kind: &str, detail: &str) -> Result<(), String> {
        let (Some(store), Some(to)) = (&self.store, &self.notify) else {
            return Ok(());
        };
        let body = format!(
            "From: quantum-mail <postmaster@{h}>\r\nTo: <{to}>\r\nSubject: [quantum-mail] ALERTA: {kind}\r\nDate: {date}\r\nMessage-ID: <alerta-{ts}-{kind}@{h}>\r\nAuto-Submitted: auto-generated\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{detail}\r\n\r\nServidor: {h}\r\n",
            h = self.hostname,
            date = rfc5322(ts),
        );
        let (store, to) = (store.clone(), to.clone());
        let deliver = move || -> Result<(), String> {
            let to2 = to.clone();
            let account = store
                .read(move |c| queries::resolve_recipient(c, &to2))
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("{to} no es un buzón local"))?;
            let inbox = store
                .read(move |c| queries::mailbox_by_name(c, account, "INBOX"))
                .map_err(|e| e.to_string())?
                .ok_or("sin INBOX")?;
            store
                .append_bytes(account, inbox.id, body.as_bytes(), ts, FlagSet::new())
                .map_err(|e| e.to_string())?;
            Ok(())
        };
        // Desde una tarea async no se puede bloquear el hilo: se entrega en uno de bloqueo.
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn_blocking(move || {
                    if let Err(e) = deliver() {
                        tracing::error!("no se pudo dejar la alerta en el buzón de aviso: {e}");
                    }
                });
                Ok(())
            }
            Err(_) => deliver(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_rfc5322() {
        assert_eq!(rfc5322(0), "Thu, 1 Jan 1970 00:00:00 +0000");
        assert_eq!(rfc5322(1_796_644_800), "Mon, 7 Dec 2026 12:00:00 +0000");
        assert_eq!(rfc5322(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
    }

    #[test]
    fn the_same_alert_is_not_repeated_within_the_window() {
        let a = Alerter::new(None, None, "mx.test");
        assert!(a.raise_at(1000, "relevo_caido", "proveedor", "x"));
        assert!(!a.raise_at(1500, "relevo_caido", "proveedor", "x"));
        assert!(a.raise_at(1500, "relevo_caido", "otro", "y"));
        assert!(a.raise_at(1000 + 3600, "relevo_caido", "proveedor", "x"));
        assert_eq!(a.recent().len(), 3);
    }

    #[test]
    fn an_alert_lands_in_the_notify_mailbox() {
        let d = tempfile::tempdir().unwrap();
        let store = Store::open(
            d.path(),
            qm_store::StoreOptions {
                sync: false,
                readers: 2,
            },
        )
        .unwrap();
        let a = EmailAddress::parse("admin@correo.test").unwrap();
        let a2 = a.clone();
        store
            .write_blocking(move |tx| {
                tx.add_domain("correo.test")?;
                tx.create_account(&a2, qm_store::Role::Admin, None)?;
                Ok(())
            })
            .unwrap();
        let al = Alerter::new(Some(store.clone()), Some(a), "mx.correo.test");
        assert!(al.raise("disco", "/datos", "quedan 300 MB libres en /datos"));
        let acc = store
            .read(|c| queries::account_by_address(c, "admin@correo.test"))
            .unwrap()
            .unwrap();
        let inbox = store
            .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
            .unwrap()
            .unwrap();
        let e = store
            .read(|c| queries::mailbox_entries(c, inbox.id))
            .unwrap();
        assert_eq!(e.len(), 1);
        let raw = String::from_utf8(store.blobs().get(&e[0].blob).unwrap()).unwrap();
        assert!(raw.contains("Subject: [quantum-mail] ALERTA: disco"));
        assert!(raw.contains("quedan 300 MB libres"));
    }
}
