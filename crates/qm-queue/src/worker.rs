//! Trabajador de entrega: toma lo que toca, lo pasa al transporte de su ruta, registra el resultado y levanta
//! alertas (relevo que rechaza la credencial, mensaje atorado más de 30 min).
use crate::clock::Clock;
use crate::queue::{Job, Outcome, Queue};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error de toda la sesión con el siguiente salto: todos los destinatarios quedan en fallo temporal.
#[derive(Clone, Debug, thiserror::Error)]
pub enum TransportError {
    #[error("conexión: {0}")]
    Connect(String),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("el relevo rechazó la credencial: {0}")]
    Auth(String),
    #[error("protocolo: {0}")]
    Protocol(String),
}

/// Entrega un trabajo. Devuelve un resultado por destinatario de `job.rcpts`, en el mismo orden.
pub trait Transport: Send + Sync {
    fn send<'a>(&'a self, job: &'a Job) -> BoxFuture<'a, Result<Vec<Outcome>, TransportError>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    RelayAuth {
        route: String,
        detail: String,
    },
    /// Varias sesiones seguidas con el relevo fallaron (conexión, TLS o protocolo).
    RelayDown {
        route: String,
        failures: u32,
        detail: String,
    },
    Stuck {
        id: String,
        age_secs: i64,
    },
    UnknownRoute {
        route: String,
    },
    /// El relevo llegó a su tope del periodo; lo demás espera en cola al siguiente.
    RelayQuota {
        route: String,
        /// `día` o `mes`.
        period: String,
        used: u32,
        limit: u32,
    },
}

/// Tope de envíos de un relevo (por ejemplo, un plan gratuito con cuota compartida con otra aplicación).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Quota {
    pub daily: Option<u32>,
    pub monthly: Option<u32>,
}

impl Alert {
    pub fn kind(&self) -> &'static str {
        match self {
            Alert::RelayAuth { .. } => "relevo_credencial",
            Alert::RelayDown { .. } => "relevo_caido",
            Alert::Stuck { .. } => "cola_atorada",
            Alert::UnknownRoute { .. } => "ruta_desconocida",
            Alert::RelayQuota { .. } => "relevo_tope",
        }
    }

    /// Qué instancia es (la ruta, el mensaje): la misma alerta no se repite en menos de una hora.
    pub fn key(&self) -> &str {
        match self {
            Alert::RelayAuth { route, .. }
            | Alert::RelayDown { route, .. }
            | Alert::UnknownRoute { route }
            | Alert::RelayQuota { route, .. } => route,
            Alert::Stuck { id, .. } => id,
        }
    }
}

impl std::fmt::Display for Alert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Alert::RelayAuth { route, detail } => {
                write!(f, "el relevo {route} rechazó la credencial: {detail}")
            }
            Alert::RelayDown {
                route,
                failures,
                detail,
            } => write!(
                f,
                "el relevo {route} no responde ({failures} intentos seguidos fallidos): {detail}"
            ),
            Alert::Stuck { id, age_secs } => {
                write!(f, "el mensaje {id} lleva {} min en cola", age_secs / 60)
            }
            Alert::UnknownRoute { route } => write!(f, "no hay transporte para la ruta {route}"),
            Alert::RelayQuota {
                route,
                period,
                used,
                limit,
            } => write!(
                f,
                "el relevo {route} llegó a su tope del {period} ({used} de {limit}); lo demás espera en cola"
            ),
        }
    }
}

pub trait AlertSink: Send + Sync {
    fn alert(&self, a: Alert);
}

/// Alertas al log (nivel error). La fase 5 añade los canales de aviso.
pub struct LogAlerts;
impl AlertSink for LogAlerts {
    fn alert(&self, a: Alert) {
        tracing::error!(alerta = a.kind(), "ALERTA: {a}");
    }
}

/// Log, métricas y correo al buzón de aviso.
impl AlertSink for qm_observe::Alerter {
    fn alert(&self, a: Alert) {
        self.raise(a.kind(), a.key(), &a.to_string());
    }
}

const STUCK_AFTER: i64 = 30 * 60;
/// Sesiones fallidas seguidas con un relevo antes de avisar que está caído.
pub const RELAY_DOWN_AFTER: u32 = 3;
const REALERT_AFTER: i64 = 3600;

pub struct Worker {
    queue: Arc<Queue>,
    transports: HashMap<String, Arc<dyn Transport>>,
    alerts: Arc<dyn AlertSink>,
    clock: Arc<dyn Clock>,
    last_alert: Mutex<HashMap<String, i64>>,
    /// Sesiones fallidas seguidas por ruta.
    failures: Mutex<HashMap<String, u32>>,
    quotas: HashMap<String, Quota>,
    /// Topes ya avisados («ruta periodo»): un aviso por periodo.
    quota_alerted: Mutex<std::collections::HashSet<String>>,
}

impl Worker {
    pub fn new(
        queue: Arc<Queue>,
        transports: HashMap<String, Arc<dyn Transport>>,
        alerts: Arc<dyn AlertSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Worker {
            queue,
            transports,
            alerts,
            clock,
            last_alert: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
            quotas: HashMap::new(),
            quota_alerted: Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// Fija el tope de envíos de una ruta.
    pub fn set_quota(&mut self, route: &str, q: Quota) {
        self.quotas.insert(route.to_string(), q);
    }

    /// Si `job` pasaría el tope de su ruta: hasta cuándo esperar, y el aviso si es el primero del periodo.
    fn over_quota(&self, job: &Job) -> Option<i64> {
        let q = self.quotas.get(&job.route)?;
        let now = self.clock.now();
        let (used_d, used_m) = match self.queue.quota_used(&job.route, now) {
            Ok(u) => u,
            Err(e) => {
                tracing::error!("cola: {e}");
                return None;
            }
        };
        let ((day, next_day), (month, next_month)) = crate::queue::quota_periods(now);
        let n = job.rcpts.len() as u32;
        let hit = if q.monthly.is_some_and(|l| used_m + n > l) {
            Some(("mes", month, next_month, used_m, q.monthly.unwrap_or(0)))
        } else if q.daily.is_some_and(|l| used_d + n > l) {
            Some(("día", day, next_day, used_d, q.daily.unwrap_or(0)))
        } else {
            None
        };
        let (period, key, until, used, limit) = hit?;
        let first = self
            .quota_alerted
            .lock()
            .unwrap()
            .insert(format!("{} {key}", job.route));
        if first {
            self.emit(Alert::RelayQuota {
                route: job.route.clone(),
                period: period.into(),
                used,
                limit,
            });
        }
        Some(until)
    }

    fn alert_once_per_hour(&self, key: String, a: Alert) {
        let now = self.clock.now();
        let mut last = self.last_alert.lock().unwrap();
        if last.get(&key).is_some_and(|t| now - t < REALERT_AFTER) {
            return;
        }
        last.insert(key, now);
        drop(last);
        self.emit(a);
    }

    fn emit(&self, a: Alert) {
        if let Err(e) = self.queue.record_alert(a.kind(), &a.to_string()) {
            tracing::error!("no se pudo registrar la alerta: {e}");
        }
        self.alerts.alert(a);
    }

    /// Una pasada: entrega todo lo que toca ahora y revisa mensajes atorados. Devuelve cuántos trabajos hizo.
    pub async fn tick(&self) -> usize {
        self.tick_until(None).await
    }

    /// Como `tick`, pero deja de tomar trabajos nuevos en cuanto `stop` cambia a `true` (el trabajo en curso
    /// termina y queda registrado: un reinicio no corta una entrega a la mitad).
    async fn tick_until(&self, stop: Option<&tokio::sync::watch::Receiver<bool>>) -> usize {
        let jobs = match self.queue.due(256) {
            Ok(j) => j,
            Err(e) => {
                tracing::error!("cola: {e}");
                return 0;
            }
        };
        let n = jobs.len();
        // Una ruta cuya sesión falló no se reintenta en la misma pasada.
        let mut broken: HashMap<String, TransportError> = HashMap::new();
        for job in jobs {
            if stop.is_some_and(|s| *s.borrow()) {
                break;
            }
            if let Some(until) = self.over_quota(&job) {
                tracing::info!(msg = %job.id, route = %job.route, until, "tope del relevo: espera en cola");
                if let Err(e) = self.queue.postpone(
                    &job,
                    until,
                    "451 4.7.0 tope del relevo; sale al abrir el siguiente periodo",
                ) {
                    tracing::error!(msg = %job.id, "no se pudo aplazar: {e}");
                }
                continue;
            }
            let outcomes = if let Some(e) = broken.get(&job.route) {
                vec![Outcome::Temporary(e.to_string()); job.rcpts.len()]
            } else {
                match self.transports.get(&job.route) {
                    None => {
                        self.alert_once_per_hour(
                            format!("ruta:{}", job.route),
                            Alert::UnknownRoute {
                                route: job.route.clone(),
                            },
                        );
                        vec![
                            Outcome::Temporary(format!(
                                "451 4.3.5 ruta {} no configurada",
                                job.route
                            ));
                            job.rcpts.len()
                        ]
                    }
                    Some(t) => match t.send(&job).await {
                        Ok(o) if o.len() == job.rcpts.len() => {
                            self.failures.lock().unwrap().remove(&job.route);
                            o
                        }
                        Ok(_) => vec![
                            Outcome::Temporary(
                                "451 4.3.0 respuesta incompleta del transporte".into()
                            );
                            job.rcpts.len()
                        ],
                        Err(e) => {
                            if let TransportError::Auth(d) = &e {
                                self.alert_once_per_hour(
                                    format!("auth:{}", job.route),
                                    Alert::RelayAuth {
                                        route: job.route.clone(),
                                        detail: d.clone(),
                                    },
                                );
                            } else if job.route != "local" {
                                let n = {
                                    let mut f = self.failures.lock().unwrap();
                                    let n = f.entry(job.route.clone()).or_default();
                                    *n += 1;
                                    *n
                                };
                                if n >= RELAY_DOWN_AFTER {
                                    self.alert_once_per_hour(
                                        format!("caido:{}", job.route),
                                        Alert::RelayDown {
                                            route: job.route.clone(),
                                            failures: n,
                                            detail: e.to_string(),
                                        },
                                    );
                                }
                            }
                            tracing::warn!(route = %job.route, msg = %job.id, "entrega aplazada: {e}");
                            broken.insert(job.route.clone(), e.clone());
                            vec![Outcome::Temporary(e.to_string()); job.rcpts.len()]
                        }
                    },
                }
            };
            for (r, o) in job.rcpts.iter().zip(&outcomes) {
                tracing::info!(msg = %job.id, rcpt = %r, route = %job.route, "entrega: {o:?}");
                let outcome = match o {
                    Outcome::Delivered(_) => "entregado",
                    Outcome::Temporary(_) => "temporal",
                    _ => "permanente",
                };
                qm_observe::metrics::DELIVERIES.inc(&[("route", &job.route), ("outcome", outcome)]);
            }
            if let Err(e) = self.queue.record(&job, &outcomes) {
                tracing::error!(msg = %job.id, "no se pudo registrar el intento: {e}");
            }
        }
        match self.queue.take_stuck(STUCK_AFTER) {
            Ok(stuck) => {
                for (id, age_secs) in stuck {
                    self.emit(Alert::Stuck { id, age_secs });
                }
            }
            Err(e) => tracing::error!("cola: {e}"),
        }
        n
    }

    /// Bucle de entrega hasta que `shutdown` cambie a `true`. Termina el trabajo en curso antes de salir.
    pub async fn run(&self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                return;
            }
            let notified = self.queue.notified();
            self.tick_until(Some(&shutdown)).await;
            let now = self.clock.now();
            let wait = match self.queue.next_wakeup() {
                Ok(Some(t)) => (t - now).clamp(0, 30),
                _ => 30,
            };
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(std::time::Duration::from_secs(wait as u64).max(std::time::Duration::from_millis(50))) => {}
                _ = shutdown.changed() => {}
            }
        }
    }
}
