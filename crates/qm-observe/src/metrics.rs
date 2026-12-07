//! Contadores globales y formato de texto de Prometheus (versión 0.0.4).
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

pub struct Counter(AtomicU64);

impl Counter {
    pub const fn new() -> Self {
        Counter(AtomicU64::new(0))
    }
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Gauge(AtomicI64);

impl Gauge {
    pub const fn new() -> Self {
        Gauge(AtomicI64::new(0))
    }
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    pub fn dec(&self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Default for Gauge {
    fn default() -> Self {
        Self::new()
    }
}

/// Mientras vive, el indicador cuenta uno más (sesiones abiertas).
pub struct GaugeGuard(&'static Gauge);

impl GaugeGuard {
    pub fn new(g: &'static Gauge) -> Self {
        g.inc();
        GaugeGuard(g)
    }
}

impl Drop for GaugeGuard {
    fn drop(&mut self) {
        self.0.dec();
    }
}

/// Contador con etiquetas (pocas combinaciones: ruta × resultado).
pub struct Labeled(Mutex<BTreeMap<Vec<(&'static str, String)>, u64>>);

impl Labeled {
    pub const fn new() -> Self {
        Labeled(Mutex::new(BTreeMap::new()))
    }
    pub fn inc(&self, labels: &[(&'static str, &str)]) {
        let k = labels.iter().map(|(n, v)| (*n, v.to_string())).collect();
        *self.0.lock().expect("lock").entry(k).or_default() += 1;
    }
    pub fn get(&self, labels: &[(&'static str, &str)]) -> u64 {
        let k: Vec<(&'static str, String)> =
            labels.iter().map(|(n, v)| (*n, v.to_string())).collect();
        self.0.lock().expect("lock").get(&k).copied().unwrap_or(0)
    }
}

impl Default for Labeled {
    fn default() -> Self {
        Self::new()
    }
}

pub static SMTP_ACCEPTED: Counter = Counter::new();
pub static SMTP_REJECTED: Counter = Counter::new();
pub static SUBMISSION_ACCEPTED: Counter = Counter::new();
pub static AUTH_FAILURES: Counter = Counter::new();
pub static IMAP_LOGINS: Counter = Counter::new();
pub static IMAP_SESSIONS: Gauge = Gauge::new();
pub static SMTP_SESSIONS: Gauge = Gauge::new();
pub static API_REQUESTS: Counter = Counter::new();
pub static API_DENIED: Counter = Counter::new();
pub static ALERTS: Counter = Counter::new();
/// Intentos de entrega de la cola, por ruta y resultado (`entregado`, `temporal`, `permanente`).
pub static DELIVERIES: Labeled = Labeled::new();

/// Valor calculado al momento de pedir las métricas.
pub struct Sample {
    pub name: &'static str,
    pub help: &'static str,
    pub gauge: bool,
    pub value: f64,
}

fn esc(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Todas las métricas en texto de Prometheus.
pub fn render(extra: &[Sample]) -> String {
    let mut o = String::new();
    let mut one = |name: &str, help: &str, kind: &str, v: String| {
        let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}");
    };
    for (name, help, c) in [
        (
            "qm_smtp_accepted_total",
            "Mensajes recibidos por SMTP (250).",
            &SMTP_ACCEPTED,
        ),
        (
            "qm_smtp_rejected_total",
            "Mensajes rechazados al recibir.",
            &SMTP_REJECTED,
        ),
        (
            "qm_submission_accepted_total",
            "Mensajes aceptados para envío (465 y API).",
            &SUBMISSION_ACCEPTED,
        ),
        (
            "qm_auth_failures_total",
            "Contraseñas o tokens rechazados.",
            &AUTH_FAILURES,
        ),
        (
            "qm_imap_logins_total",
            "Inicios de sesión IMAP correctos.",
            &IMAP_LOGINS,
        ),
        (
            "qm_api_requests_total",
            "Peticiones a la API y al MCP.",
            &API_REQUESTS,
        ),
        (
            "qm_api_denied_total",
            "Peticiones negadas por falta de permiso.",
            &API_DENIED,
        ),
        ("qm_alerts_total", "Alertas levantadas.", &ALERTS),
    ] {
        one(name, help, "counter", c.get().to_string());
    }
    for (name, help, g) in [
        (
            "qm_imap_sessions",
            "Sesiones IMAP abiertas.",
            &IMAP_SESSIONS,
        ),
        (
            "qm_smtp_sessions",
            "Sesiones SMTP abiertas.",
            &SMTP_SESSIONS,
        ),
    ] {
        one(name, help, "gauge", g.get().to_string());
    }
    let _ = writeln!(
        o,
        "# HELP qm_deliveries_total Intentos de entrega de la cola por ruta y resultado.\n# TYPE qm_deliveries_total counter"
    );
    for (labels, v) in DELIVERIES.0.lock().expect("lock").iter() {
        let l: Vec<String> = labels
            .iter()
            .map(|(n, v)| format!("{n}=\"{}\"", esc(v)))
            .collect();
        let _ = writeln!(o, "qm_deliveries_total{{{}}} {v}", l.join(","));
    }
    for s in extra {
        let _ = writeln!(
            o,
            "# HELP {n} {h}\n# TYPE {n} {k}\n{n} {v}",
            n = s.name,
            h = s.help,
            k = if s.gauge { "gauge" } else { "counter" },
            v = s.value
        );
    }
    o
}

/// Memoria del proceso (`VmRSS`, `VmHWM`) en bytes, de `/proc/self/status`.
pub fn process_memory() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |k: &str| {
        s.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    (get("VmRSS:"), get("VmHWM:"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_text() {
        DELIVERIES.inc(&[("route", "proveedor"), ("outcome", "entregado")]);
        DELIVERIES.inc(&[("route", "proveedor"), ("outcome", "entregado")]);
        let t = render(&[Sample {
            name: "qm_queue_pending",
            help: "Mensajes en cola.",
            gauge: true,
            value: 3.0,
        }]);
        assert!(t.contains("# TYPE qm_smtp_accepted_total counter\nqm_smtp_accepted_total "));
        assert!(t.contains("qm_deliveries_total{route=\"proveedor\",outcome=\"entregado\"} 2"));
        assert!(t.contains("# TYPE qm_queue_pending gauge\nqm_queue_pending 3"));
        let (rss, hwm) = process_memory();
        assert!(rss > 0 && hwm >= rss);
    }
}
