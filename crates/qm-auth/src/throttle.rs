//! Bloqueo por intentos fallidos, por clave (IP o cuenta). El reloj lo pasa quien llama.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct ThrottlePolicy {
    /// Fallos permitidos dentro de la ventana antes de bloquear.
    pub max_failures: u32,
    pub window: Duration,
    pub block_for: Duration,
}

impl Default for ThrottlePolicy {
    fn default() -> Self {
        ThrottlePolicy {
            max_failures: 5,
            window: Duration::from_secs(600),
            block_for: Duration::from_secs(900),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocked {
    /// Segundos (reloj de quien llama) hasta los que dura el bloqueo.
    pub until: u64,
}

pub struct Throttle {
    policy: ThrottlePolicy,
    state: Mutex<HashMap<String, Entry>>,
}

#[derive(Debug, Default)]
struct Entry {
    failures: Vec<u64>,
    blocked_until: u64,
}

impl Throttle {
    pub fn new(policy: ThrottlePolicy) -> Self {
        Throttle {
            policy,
            state: Mutex::new(HashMap::new()),
        }
    }
    pub fn check(&self, key: &str, now: u64) -> Result<(), Blocked> {
        let st = self.state.lock().expect("lock");
        match st.get(key) {
            Some(e) if e.blocked_until > now => Err(Blocked {
                until: e.blocked_until,
            }),
            _ => Ok(()),
        }
    }
    pub fn record_failure(&self, key: &str, now: u64) {
        let mut st = self.state.lock().expect("lock");
        // Poda periódica para que el mapa no crezca sin tope.
        if st.len() > 100_000 {
            let w = self.policy.window.as_secs();
            st.retain(|_, e| e.blocked_until > now || e.failures.iter().any(|&t| t + w > now));
        }
        let e = st.entry(key.to_string()).or_default();
        let w = self.policy.window.as_secs();
        e.failures.retain(|&t| t + w > now);
        e.failures.push(now);
        if e.failures.len() as u32 >= self.policy.max_failures {
            e.blocked_until = now + self.policy.block_for.as_secs();
            e.failures.clear();
        }
    }
    pub fn record_success(&self, key: &str) {
        self.state.lock().expect("lock").remove(key);
    }
    /// Claves bloqueadas ahora mismo.
    pub fn blocked(&self, now: u64) -> Vec<String> {
        let st = self.state.lock().expect("lock");
        let mut v: Vec<String> = st
            .iter()
            .filter(|(_, e)| e.blocked_until > now)
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Throttle {
        Throttle::new(ThrottlePolicy {
            max_failures: 3,
            window: Duration::from_secs(60),
            block_for: Duration::from_secs(300),
        })
    }

    #[test]
    fn blocks_after_max_failures_within_window_and_unblocks_later() {
        let t = t();
        for s in 0..3 {
            assert!(t.check("192.0.2.4", 100 + s).is_ok());
            t.record_failure("192.0.2.4", 100 + s);
        }
        assert_eq!(t.check("192.0.2.4", 103), Err(Blocked { until: 402 }));
        assert!(t.check("198.51.100.8", 103).is_ok(), "otra IP no se afecta");
        assert_eq!(t.blocked(103), vec!["192.0.2.4".to_string()]);
        assert!(t.check("192.0.2.4", 402).is_ok());
    }

    #[test]
    fn failures_outside_the_window_do_not_count() {
        let t = t();
        t.record_failure("k", 0);
        t.record_failure("k", 10);
        t.record_failure("k", 100);
        assert!(t.check("k", 100).is_ok());
    }

    #[test]
    fn success_clears_failures() {
        let t = t();
        t.record_failure("k", 0);
        t.record_failure("k", 1);
        t.record_success("k");
        t.record_failure("k", 2);
        assert!(t.check("k", 2).is_ok());
    }
}
