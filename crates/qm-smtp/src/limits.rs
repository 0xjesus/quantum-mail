//! Límites por IP y por remitente, y bloqueo temporal por abuso. Reloj inyectable para las pruebas.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct LimitsConfig {
    /// Conexiones simultáneas por IP.
    pub max_connections_per_ip: u32,
    /// Mensajes por IP en `window`.
    pub messages_per_ip: u32,
    /// Mensajes por remitente (MAIL FROM) en `window`.
    pub messages_per_sender: u32,
    pub window: Duration,
    /// Destinatarios rechazados (inexistentes o relevo) en `window` antes de bloquear la IP.
    pub failures_before_block: u32,
    pub block_for: Duration,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            max_connections_per_ip: 20,
            messages_per_ip: 300,
            messages_per_sender: 120,
            window: Duration::from_secs(60),
            failures_before_block: 20,
            block_for: Duration::from_secs(900),
        }
    }
}

pub type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

#[derive(Default)]
struct Counter {
    start: Option<Instant>,
    n: u32,
}

impl Counter {
    /// Suma uno en la ventana actual; devuelve el total.
    fn hit(&mut self, now: Instant, window: Duration) -> u32 {
        match self.start {
            Some(s) if now.duration_since(s) < window => {}
            _ => {
                self.start = Some(now);
                self.n = 0;
            }
        }
        self.n += 1;
        self.n
    }
    fn stale(&self, now: Instant, window: Duration) -> bool {
        self.start.is_none_or(|s| now.duration_since(s) >= window)
    }
}

#[derive(Default)]
struct IpState {
    connections: u32,
    messages: Counter,
    failures: Counter,
    blocked_until: Option<Instant>,
}

#[derive(Default)]
struct State {
    ips: HashMap<IpAddr, IpState>,
    senders: HashMap<String, Counter>,
}

pub struct Limiter {
    cfg: LimitsConfig,
    clock: Clock,
    state: Mutex<State>,
}

/// Mientras exista, la conexión cuenta para el límite de su IP.
pub struct ConnGuard {
    limiter: Arc<Limiter>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut st = self.limiter.state.lock().expect("lock");
        if let Some(s) = st.ips.get_mut(&self.ip) {
            s.connections = s.connections.saturating_sub(1);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Blocked,
    TooManyConnections,
    TooManyMessages,
}

impl Limiter {
    pub fn new(cfg: LimitsConfig) -> Arc<Limiter> {
        Self::with_clock(cfg, Arc::new(Instant::now))
    }

    pub fn with_clock(cfg: LimitsConfig, clock: Clock) -> Arc<Limiter> {
        Arc::new(Limiter {
            cfg,
            clock,
            state: Mutex::new(State::default()),
        })
    }

    fn gc(&self, st: &mut State, now: Instant) {
        if st.ips.len() > 50_000 {
            let w = self.cfg.window;
            st.ips.retain(|_, s| {
                s.connections > 0
                    || s.blocked_until.is_some_and(|b| b > now)
                    || !s.messages.stale(now, w)
                    || !s.failures.stale(now, w)
            });
        }
        if st.senders.len() > 50_000 {
            let w = self.cfg.window;
            st.senders.retain(|_, c| !c.stale(now, w));
        }
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        let now = (self.clock)();
        let st = self.state.lock().expect("lock");
        st.ips
            .get(&ip)
            .and_then(|s| s.blocked_until)
            .is_some_and(|b| b > now)
    }

    /// Nueva conexión. Falla si la IP está bloqueada o tiene demasiadas abiertas.
    pub fn connect(self: &Arc<Self>, ip: IpAddr) -> Result<ConnGuard, Refusal> {
        let now = (self.clock)();
        let mut st = self.state.lock().expect("lock");
        self.gc(&mut st, now);
        let s = st.ips.entry(ip).or_default();
        if s.blocked_until.is_some_and(|b| b > now) {
            return Err(Refusal::Blocked);
        }
        if s.connections >= self.cfg.max_connections_per_ip {
            return Err(Refusal::TooManyConnections);
        }
        s.connections += 1;
        Ok(ConnGuard {
            limiter: self.clone(),
            ip,
        })
    }

    /// Un mensaje nuevo (MAIL FROM) de esa IP y ese remitente.
    pub fn message(&self, ip: IpAddr, sender: &str) -> Result<(), Refusal> {
        let now = (self.clock)();
        let w = self.cfg.window;
        let mut st = self.state.lock().expect("lock");
        let s = st.ips.entry(ip).or_default();
        if s.blocked_until.is_some_and(|b| b > now) {
            return Err(Refusal::Blocked);
        }
        if s.messages.hit(now, w) > self.cfg.messages_per_ip {
            return Err(Refusal::TooManyMessages);
        }
        if !sender.is_empty()
            && st
                .senders
                .entry(sender.to_ascii_lowercase())
                .or_default()
                .hit(now, w)
                > self.cfg.messages_per_sender
        {
            return Err(Refusal::TooManyMessages);
        }
        Ok(())
    }

    /// Un destinatario rechazado. Devuelve `true` si con esto la IP quedó bloqueada.
    pub fn failure(&self, ip: IpAddr) -> bool {
        let now = (self.clock)();
        let mut st = self.state.lock().expect("lock");
        let s = st.ips.entry(ip).or_default();
        if s.failures.hit(now, self.cfg.window) >= self.cfg.failures_before_block {
            s.blocked_until = Some(now + self.cfg.block_for);
            s.failures = Counter::default();
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fake() -> (Clock, Arc<AtomicU64>) {
        let base = Instant::now();
        let ms = Arc::new(AtomicU64::new(0));
        let m = ms.clone();
        (
            Arc::new(move || base + Duration::from_millis(m.load(Ordering::SeqCst))),
            ms,
        )
    }

    fn cfg() -> LimitsConfig {
        LimitsConfig {
            max_connections_per_ip: 2,
            messages_per_ip: 3,
            messages_per_sender: 2,
            window: Duration::from_secs(60),
            failures_before_block: 3,
            block_for: Duration::from_secs(600),
        }
    }

    #[test]
    fn connections_per_ip_are_capped_and_released() {
        let (c, _) = fake();
        let l = Limiter::with_clock(cfg(), c);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let a = l.connect(ip).unwrap();
        let _b = l.connect(ip).unwrap();
        assert_eq!(l.connect(ip).err(), Some(Refusal::TooManyConnections));
        assert!(
            l.connect("192.0.2.2".parse().unwrap()).is_ok(),
            "otra IP no se ve afectada"
        );
        drop(a);
        assert!(l.connect(ip).is_ok());
    }

    #[test]
    fn message_rate_per_ip_and_sender_resets_with_window() {
        let (c, ms) = fake();
        let l = Limiter::with_clock(cfg(), c);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(l.message(ip, "a@x.test").is_ok());
        assert!(l.message(ip, "A@x.test").is_ok());
        assert_eq!(
            l.message(ip, "a@x.test"),
            Err(Refusal::TooManyMessages),
            "remitente sobre el límite"
        );
        assert_eq!(
            l.message(ip, "b@x.test"),
            Err(Refusal::TooManyMessages),
            "IP sobre el límite (4 > 3)"
        );
        ms.store(61_000, Ordering::SeqCst);
        assert!(l.message(ip, "a@x.test").is_ok(), "nueva ventana");
    }

    #[test]
    fn repeated_failures_block_the_ip_temporarily() {
        let (c, ms) = fake();
        let l = Limiter::with_clock(cfg(), c);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(!l.failure(ip));
        assert!(!l.failure(ip));
        assert!(l.failure(ip));
        assert!(l.is_blocked(ip));
        assert_eq!(l.connect(ip).err(), Some(Refusal::Blocked));
        assert_eq!(l.message(ip, ""), Err(Refusal::Blocked));
        ms.store(599_000, Ordering::SeqCst);
        assert!(l.is_blocked(ip));
        ms.store(601_000, Ordering::SeqCst);
        assert!(!l.is_blocked(ip));
        assert!(l.connect(ip).is_ok());
    }
}
