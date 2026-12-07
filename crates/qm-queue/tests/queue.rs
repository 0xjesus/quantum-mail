//! Cola de salida con reloj falso: calendario de reintentos, vencimiento a 3 días con DSN, fallos permanentes,
//! entregas parciales, alertas de relevo y de cola atorada, y persistencia al reabrir.
use qm_queue::{
    Alert, AlertSink, BoxFuture, Clock, FakeClock, Job, NewMessage, Outcome, Queue, QueueConfig,
    Transport, TransportError, Worker,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const T0: i64 = 1_800_000_000;

type Decide = dyn Fn(&str, usize) -> Outcome + Send + Sync;

struct Mock {
    clock: Arc<FakeClock>,
    decide: Box<Decide>,
    fail_session: Mutex<Option<TransportError>>,
    attempts: Mutex<Vec<(i64, Vec<String>)>>,
    sent: Mutex<Vec<Job>>,
}

impl Mock {
    fn new(
        clock: &Arc<FakeClock>,
        decide: impl Fn(&str, usize) -> Outcome + Send + Sync + 'static,
    ) -> Arc<Mock> {
        Arc::new(Mock {
            clock: clock.clone(),
            decide: Box::new(decide),
            fail_session: Mutex::new(None),
            attempts: Mutex::new(vec![]),
            sent: Mutex::new(vec![]),
        })
    }
}

impl Transport for Mock {
    fn send<'a>(&'a self, job: &'a Job) -> BoxFuture<'a, Result<Vec<Outcome>, TransportError>> {
        Box::pin(async move {
            let n = {
                let mut a = self.attempts.lock().unwrap();
                a.push((self.clock.now() - T0, job.rcpts.clone()));
                a.len()
            };
            if let Some(e) = self.fail_session.lock().unwrap().clone() {
                return Err(e);
            }
            let out: Vec<Outcome> = job.rcpts.iter().map(|r| (self.decide)(r, n)).collect();
            if out.iter().any(|o| matches!(o, Outcome::Delivered(_))) {
                self.sent.lock().unwrap().push(job.clone());
            }
            Ok(out)
        })
    }
}

#[derive(Default)]
struct Alerts(Mutex<Vec<(i64, Alert)>>, Option<Arc<FakeClock>>);
impl AlertSink for Alerts {
    fn alert(&self, a: Alert) {
        let t = self.1.as_ref().map(|c| c.now() - T0).unwrap_or(0);
        self.0.lock().unwrap().push((t, a));
    }
}

struct Env {
    _d: tempfile::TempDir,
    clock: Arc<FakeClock>,
    queue: Arc<Queue>,
    relay: Arc<Mock>,
    local: Arc<Mock>,
    alerts: Arc<Alerts>,
    worker: Worker,
}

fn env(relay: impl Fn(&str, usize) -> Outcome + Send + Sync + 'static) -> Env {
    let d = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock::new(T0));
    let queue =
        Arc::new(Queue::open(d.path(), QueueConfig::new("mx.correo.test"), clock.clone()).unwrap());
    let relay = Mock::new(&clock, relay);
    let local = Mock::new(&clock, |_, _| Outcome::Delivered("250 guardado".into()));
    let alerts = Arc::new(Alerts(Mutex::new(vec![]), Some(clock.clone())));
    let mut t: HashMap<String, Arc<dyn Transport>> = HashMap::new();
    t.insert("proveedor".into(), relay.clone());
    t.insert("local".into(), local.clone());
    let worker = Worker::new(queue.clone(), t, alerts.clone(), clock.clone());
    Env {
        _d: d,
        clock,
        queue,
        relay,
        local,
        alerts,
        worker,
    }
}

fn msg(sender: Option<&str>, rcpts: &[&str]) -> NewMessage {
    NewMessage {
        route: "proveedor".into(),
        sender: sender.map(str::to_string),
        rcpts: rcpts.iter().map(|s| s.to_string()).collect(),
        body: b"From: sofia@correo.test\r\nTo: x@remoto.test\r\nSubject: Factura 42\r\nMessage-ID: <f42@correo.test>\r\n\r\nhola\r\n".to_vec(),
    }
}

/// Avanza el reloj de evento en evento hasta que la cola se vacía (o `limit` vueltas).
async fn drain(e: &Env, limit: usize) {
    for _ in 0..limit {
        e.worker.tick().await;
        match e.queue.next_wakeup().unwrap() {
            Some(t) => e.clock.set(t.max(e.clock.now())),
            None => return,
        }
    }
    panic!("la cola no se vació en {limit} vueltas");
}

fn temp() -> Outcome {
    Outcome::Temporary("451 4.3.0 intente más tarde".into())
}

#[tokio::test]
async fn retry_schedule_and_dsn_after_exactly_three_days() {
    let e = env(|_, _| temp());
    e.queue
        .enqueue(msg(Some("sofia@correo.test"), &["x@remoto.test"]))
        .unwrap();
    drain(&e, 100).await;

    // Esperas: 1, 5, 15, 30 min, 1, 2, 4 h y luego cada 4 h; el último intento es justo a los 3 días.
    let mut expected = vec![0i64];
    for d in [60, 300, 900, 1800, 3600, 7200] {
        expected.push(expected.last().unwrap() + d);
    }
    while expected.last().unwrap() + 14400 < 259_200 {
        expected.push(expected.last().unwrap() + 14400);
    }
    expected.push(259_200);
    let got: Vec<i64> = e
        .relay
        .attempts
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.0)
        .collect();
    assert_eq!(got, expected);

    // El DSN sale por la ruta local hacia el remitente, con remitente nulo, justo a los 3 días.
    let local = e.local.attempts.lock().unwrap().clone();
    assert_eq!(
        local,
        vec![(259_200, vec!["sofia@correo.test".to_string()])]
    );
    let dsn = e.local.sent.lock().unwrap()[0].clone();
    assert_eq!(dsn.sender, None);
    let text = String::from_utf8(dsn.body.clone()).unwrap();
    assert!(
        text.contains("Content-Type: multipart/report; report-type=delivery-status;"),
        "{text}"
    );
    assert!(text.contains("Auto-Submitted: auto-replied"));
    assert!(text.contains("Final-Recipient: rfc822; x@remoto.test"));
    assert!(text.contains("Action: failed"));
    assert!(text.contains("Status: 4.4.7"));
    assert!(text.contains("Diagnostic-Code: smtp; 451 4.3.0 intente más tarde"));
    assert!(
        text.contains("Subject: Factura 42"),
        "incluye las cabeceras del original"
    );
    assert!(
        !text.contains("\r\nhola\r\n"),
        "no incluye el cuerpo del original"
    );
    assert!(e.queue.pending().unwrap().is_empty());
}

#[tokio::test]
async fn permanent_failure_gives_an_immediate_dsn_and_null_sender_never_gets_one() {
    let e = env(|_, _| Outcome::Permanent("550 5.1.1 no existe".into()));
    e.queue
        .enqueue(msg(Some("sofia@correo.test"), &["x@remoto.test"]))
        .unwrap();
    e.queue.enqueue(msg(None, &["y@remoto.test"])).unwrap();
    drain(&e, 10).await;
    assert_eq!(e.relay.attempts.lock().unwrap().len(), 2);
    let local = e.local.sent.lock().unwrap().clone();
    assert_eq!(
        local.len(),
        1,
        "solo un DSN: al remitente nulo no se le avisa (evita bucles)"
    );
    let text = String::from_utf8(local[0].body.clone()).unwrap();
    assert!(text.contains("Status: 5.1.1"));
    assert!(text.contains("Final-Recipient: rfc822; x@remoto.test"));
    assert_eq!(e.clock.now(), T0, "el DSN no espera");
}

#[tokio::test]
async fn partial_delivery_retries_only_the_recipients_that_failed() {
    let e = env(|r, n| {
        if r.starts_with('a') || n >= 2 {
            Outcome::Delivered("250 ok".into())
        } else {
            temp()
        }
    });
    e.queue
        .enqueue(msg(
            Some("sofia@correo.test"),
            &["a@remoto.test", "b@remoto.test"],
        ))
        .unwrap();
    drain(&e, 10).await;
    let a = e.relay.attempts.lock().unwrap().clone();
    assert_eq!(
        a,
        vec![
            (
                0,
                vec!["a@remoto.test".to_string(), "b@remoto.test".to_string()]
            ),
            (60, vec!["b@remoto.test".to_string()])
        ]
    );
    assert!(e.local.sent.lock().unwrap().is_empty(), "sin DSN");
    let log = e.queue.delivery_log(10).unwrap();
    assert_eq!(log.len(), 3);
    assert!(
        log.iter()
            .all(|l| l.response.starts_with("250") || l.response.starts_with("451"))
    );
}

#[tokio::test]
async fn relay_auth_failure_alerts_at_once_and_keeps_messages_queued() {
    let e = env(|_, _| Outcome::Delivered("250 ok".into()));
    *e.relay.fail_session.lock().unwrap() = Some(TransportError::Auth(
        "535 5.7.8 credenciales inválidas".into(),
    ));
    for i in 0..5 {
        e.queue
            .enqueue(msg(
                Some("sofia@correo.test"),
                &[&format!("x{i}@remoto.test")],
            ))
            .unwrap();
    }
    e.worker.tick().await;
    let alerts = e.alerts.0.lock().unwrap().clone();
    assert_eq!(
        alerts.len(),
        1,
        "una alerta, no una por mensaje: {alerts:?}"
    );
    assert!(alerts[0].0 <= 300, "en ≤ 5 min");
    assert!(matches!(&alerts[0].1, Alert::RelayAuth { route, .. } if route == "proveedor"));
    assert_eq!(
        e.queue.pending().unwrap().len(),
        5,
        "nada se pierde ni se da por fallido"
    );

    // Arreglada la credencial, todo sale.
    *e.relay.fail_session.lock().unwrap() = None;
    drain(&e, 20).await;
    assert_eq!(e.relay.sent.lock().unwrap().len(), 5);
    assert!(e.local.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_relay_that_cannot_be_reached_raises_relay_down_after_three_failed_sessions() {
    let e = env(|_, _| Outcome::Delivered("250 ok".into()));
    *e.relay.fail_session.lock().unwrap() = Some(TransportError::Connect(
        "smtp.relevo.example:2525: conexión rechazada".into(),
    ));
    e.queue
        .enqueue(msg(Some("sofia@correo.test"), &["x@remoto.test"]))
        .unwrap();
    let mut passes = 0;
    while e.relay.attempts.lock().unwrap().len() < 6 {
        e.worker.tick().await;
        let t = e.queue.next_wakeup().unwrap().unwrap();
        e.clock.set(t.max(e.clock.now()));
        passes += 1;
        assert!(passes < 50);
    }
    let alerts = e.alerts.0.lock().unwrap().clone();
    let down: Vec<_> = alerts
        .iter()
        .filter(|(_, a)| matches!(a, Alert::RelayDown { route, .. } if route == "proveedor"))
        .collect();
    // Al tercer intento fallido (con la espera creciente, a los pocos minutos), y no más de una por hora.
    assert!(
        matches!(&down[0].1, Alert::RelayDown { failures: 3, .. }),
        "{alerts:?}"
    );
    assert!(down[0].0 <= 900, "aviso en ≤ 15 min: {alerts:?}");
    assert!(
        down.windows(2).all(|w| w[1].0 - w[0].0 >= 3600),
        "{alerts:?}"
    );
    assert_eq!(a_kind(&down[0].1), "relevo_caido");
    // Con una sesión buena el contador vuelve a cero: otra caída necesita otras tres.
    *e.relay.fail_session.lock().unwrap() = None;
    drain(&e, 20).await;
    assert_eq!(e.relay.sent.lock().unwrap().len(), 1);
}

fn a_kind(a: &Alert) -> &'static str {
    a.kind()
}

#[tokio::test]
async fn a_message_stuck_for_30_minutes_raises_one_alert() {
    let e = env(|_, _| temp());
    e.queue
        .enqueue(msg(Some("sofia@correo.test"), &["x@remoto.test"]))
        .unwrap();
    for t in [0, 60, 360, 1260, 1799] {
        e.clock.set(T0 + t);
        e.worker.tick().await;
    }
    assert!(e.alerts.0.lock().unwrap().is_empty());
    for t in [1800, 3060, 6660] {
        e.clock.set(T0 + t);
        e.worker.tick().await;
    }
    let alerts = e.alerts.0.lock().unwrap().clone();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(matches!(&alerts[0].1, Alert::Stuck { age_secs, .. } if *age_secs >= 1800));
}

#[tokio::test]
async fn queue_survives_reopening_with_body_and_schedule() {
    let d = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock::new(T0));
    let id = {
        let q = Queue::open(d.path(), QueueConfig::new("mx.correo.test"), clock.clone()).unwrap();
        q.enqueue(msg(Some("sofia@correo.test"), &["x@remoto.test"]))
            .unwrap()
    };
    let q = Queue::open(d.path(), QueueConfig::new("mx.correo.test"), clock.clone()).unwrap();
    let p = q.pending().unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].id, id);
    let due = q.due(10).unwrap();
    assert_eq!(due[0].body, msg(None, &[]).body);
    assert_eq!(due[0].sender.as_deref(), Some("sofia@correo.test"));
}

/// Relevo con tope (por ejemplo un plan gratuito con cuota diaria compartida). Al llegar al tope del día se avisa una vez, lo
/// demás espera en cola hasta el día siguiente sin contar como fallo, y nada se pierde ni vence por eso.
#[tokio::test]
async fn a_relay_quota_holds_mail_until_the_next_day_and_alerts_once() {
    let mut e = env(|_, _| Outcome::Delivered("250 ok".into()));
    // T0 = 2027-01-15 08:00:00 UTC.
    e.worker.set_quota(
        "proveedor",
        qm_queue::Quota {
            daily: Some(3),
            monthly: Some(100),
        },
    );
    for i in 0..5 {
        e.queue
            .enqueue(msg(
                Some("sofia@correo.test"),
                &[&format!("x{i}@remoto.test")],
            ))
            .unwrap();
    }
    e.worker.tick().await;
    assert_eq!(e.relay.sent.lock().unwrap().len(), 3, "solo hasta el tope");
    assert_eq!(e.queue.quota_used("proveedor", T0).unwrap(), (3, 3));
    let alerts = e.alerts.0.lock().unwrap().clone();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(
        matches!(&alerts[0].1, Alert::RelayQuota { route, used: 3, limit: 3, .. } if route == "proveedor"),
        "{alerts:?}"
    );
    assert_eq!(alerts[0].1.kind(), "relevo_tope");
    // Lo retenido espera a medianoche UTC y no gasta intentos.
    let midnight = T0 - T0.rem_euclid(86_400) + 86_400;
    assert_eq!(e.queue.next_wakeup().unwrap(), Some(midnight));
    let held = e.queue.pending().unwrap();
    assert_eq!(held.len(), 2);
    assert!(
        held.iter().all(|p| p.rcpts[0].1 == 0),
        "sin intentos: {held:?}"
    );
    // Más pasadas ese mismo día no envían nada ni repiten la alerta.
    e.clock.set(T0 + 3600);
    e.worker.tick().await;
    assert_eq!(e.relay.sent.lock().unwrap().len(), 3);
    assert_eq!(e.alerts.0.lock().unwrap().len(), 1);
    // Al día siguiente sale lo retenido.
    e.clock.set(midnight);
    drain(&e, 10).await;
    assert_eq!(e.relay.sent.lock().unwrap().len(), 5);
    assert_eq!(e.queue.quota_used("proveedor", midnight).unwrap(), (2, 5));
    // El correo local no cuenta ni se detiene.
    assert!(e.queue.quota_used("local", midnight).unwrap().0 == 0);
}

#[tokio::test]
async fn a_monthly_quota_holds_until_the_first_of_next_month() {
    let mut e = env(|_, _| Outcome::Delivered("250 ok".into()));
    e.worker.set_quota(
        "proveedor",
        qm_queue::Quota {
            daily: None,
            monthly: Some(2),
        },
    );
    for i in 0..3 {
        e.queue
            .enqueue(msg(
                Some("sofia@correo.test"),
                &[&format!("x{i}@remoto.test")],
            ))
            .unwrap();
    }
    e.worker.tick().await;
    assert_eq!(e.relay.sent.lock().unwrap().len(), 2);
    // 2027-02-01 00:00:00 UTC.
    assert_eq!(e.queue.next_wakeup().unwrap(), Some(1_801_440_000));
    let alerts = e.alerts.0.lock().unwrap().clone();
    assert!(
        matches!(&alerts[0].1, Alert::RelayQuota { period, .. } if period == "mes"),
        "{alerts:?}"
    );
}
