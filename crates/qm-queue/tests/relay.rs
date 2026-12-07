//! Cliente SMTP hacia el relevo, contra el relevo de pruebas de qm-testkit.
use qm_queue::{
    Alert, AlertSink, Clock, FakeClock, Job, NewMessage, Outcome, Queue, QueueConfig, RelayConfig,
    SmtpRelay, TlsMode, Transport, TransportError, Worker,
};
use qm_testkit::smtp_sink::{SinkConfig, SmtpSink, self_signed};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

fn job(rcpts: &[&str], body: &[u8]) -> Job {
    Job {
        id: "j1".into(),
        route: "proveedor".into(),
        sender: Some("sofia@correo.test".into()),
        rcpts: rcpts.iter().map(|s| s.to_string()).collect(),
        body: body.to_vec(),
        created: 0,
    }
}

fn relay(port: u16, tls: TlsMode, ca: Option<String>, pass: &str) -> SmtpRelay {
    SmtpRelay::new(RelayConfig {
        host: "localhost".into(),
        port,
        tls,
        username: Some("usuario".into()),
        password: Some(pass.into()),
        ca_pem: ca,
        helo: "mx.correo.test".into(),
        ..RelayConfig::default()
    })
    .unwrap()
}

async fn sink(implicit: bool, reject: Vec<(&str, &str)>) -> (SmtpSink, String) {
    let (acceptor, ca) = self_signed(&["localhost"]);
    let s = SmtpSink::start(SinkConfig {
        auth: Some(("usuario".into(), "secreta".into())),
        tls: Some(acceptor),
        implicit_tls: implicit,
        reject: reject
            .into_iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        data_reply: None,
    })
    .await;
    (s, ca)
}

const BODY: &[u8] = b"From: sofia@correo.test\r\nSubject: prueba\r\n\r\nlinea\r\n.empieza con punto\r\n..dos\r\nfin \xc3\xb1\r\n";

#[tokio::test]
async fn starttls_auth_and_dot_stuffing() {
    let (s, ca) = sink(false, vec![]).await;
    let r = relay(s.addr.port(), TlsMode::StartTls, Some(ca), "secreta");
    let out = r
        .send(&job(&["a@remoto.test", "b@remoto.test"], BODY))
        .await
        .unwrap();
    assert!(
        out.iter()
            .all(|o| matches!(o, Outcome::Delivered(r) if r.starts_with("250"))),
        "{out:?}"
    );
    let m = s.messages();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].data, BODY, "el relevo recibe el mensaje byte a byte");
    assert_eq!(m[0].from, "sofia@correo.test");
    assert_eq!(m[0].rcpts, vec!["a@remoto.test", "b@remoto.test"]);
    assert_eq!(m[0].auth.as_deref(), Some("usuario"));
    assert!(m[0].tls);
}

#[tokio::test]
async fn implicit_tls() {
    let (s, ca) = sink(true, vec![]).await;
    let r = relay(s.addr.port(), TlsMode::Implicit, Some(ca), "secreta");
    let out = r.send(&job(&["a@remoto.test"], BODY)).await.unwrap();
    assert!(matches!(&out[0], Outcome::Delivered(_)));
    assert!(s.messages()[0].tls);
}

#[tokio::test]
async fn wrong_password_is_an_auth_error() {
    let (s, ca) = sink(false, vec![]).await;
    let r = relay(s.addr.port(), TlsMode::StartTls, Some(ca), "mala");
    match r.send(&job(&["a@remoto.test"], BODY)).await {
        Err(TransportError::Auth(m)) => assert!(m.contains("535"), "{m}"),
        o => panic!("{o:?}"),
    }
    assert!(s.messages().is_empty());
}

#[tokio::test]
async fn never_sends_credentials_without_tls() {
    // Relevo sin STARTTLS: el cliente se niega antes de AUTH.
    let s = SmtpSink::start(SinkConfig {
        auth: Some(("usuario".into(), "secreta".into())),
        ..Default::default()
    })
    .await;
    let r = relay(s.addr.port(), TlsMode::StartTls, None, "secreta");
    assert!(matches!(
        r.send(&job(&["a@remoto.test"], BODY)).await,
        Err(TransportError::Tls(_))
    ));
    assert_eq!(s.auth_in_clear.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn untrusted_certificate_is_refused() {
    let (s, _ca) = sink(false, vec![]).await;
    let (_, otra_ca) = self_signed(&["localhost"]);
    let r = relay(s.addr.port(), TlsMode::StartTls, Some(otra_ca), "secreta");
    assert!(matches!(
        r.send(&job(&["a@remoto.test"], BODY)).await,
        Err(TransportError::Tls(_))
    ));
    assert_eq!(s.auth_failures.load(Ordering::SeqCst), 0);
    assert_eq!(s.auth_in_clear.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn per_recipient_results() {
    let (s, ca) = sink(
        false,
        vec![
            ("rechazado@", "550 5.1.1 no existe"),
            ("luego@", "451 4.2.0 buzón ocupado"),
        ],
    )
    .await;
    let r = relay(s.addr.port(), TlsMode::StartTls, Some(ca), "secreta");
    let out = r
        .send(&job(
            &[
                "rechazado@remoto.test",
                "ok@remoto.test",
                "luego@remoto.test",
            ],
            BODY,
        ))
        .await
        .unwrap();
    assert!(
        matches!(&out[0], Outcome::Permanent(r) if r.starts_with("550 5.1.1")),
        "{out:?}"
    );
    assert!(matches!(&out[1], Outcome::Delivered(_)), "{out:?}");
    assert!(
        matches!(&out[2], Outcome::Temporary(r) if r.starts_with("451")),
        "{out:?}"
    );
    assert_eq!(s.messages()[0].rcpts, vec!["ok@remoto.test"]);
}

#[tokio::test]
async fn unreachable_relay_is_a_temporary_connect_error() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let r = relay(port, TlsMode::StartTls, None, "secreta");
    assert!(matches!(
        r.send(&job(&["a@remoto.test"], BODY)).await,
        Err(TransportError::Connect(_))
    ));
}

#[derive(Default)]
struct Alerts(Mutex<Vec<Alert>>);
impl AlertSink for Alerts {
    fn alert(&self, a: Alert) {
        self.0.lock().unwrap().push(a);
    }
}

/// Criterio de la fase 3: relevo con credencial inválida → alerta en ≤ 5 min y los mensajes siguen en cola.
#[tokio::test]
async fn bad_relay_credential_alerts_within_five_minutes_and_loses_nothing() {
    let (s, ca) = sink(false, vec![]).await;
    let d = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock::new(1_800_000_000));
    let q =
        Arc::new(Queue::open(d.path(), QueueConfig::new("mx.correo.test"), clock.clone()).unwrap());
    for i in 0..20 {
        q.enqueue(NewMessage {
            route: "proveedor".into(),
            sender: Some("sofia@correo.test".into()),
            rcpts: vec![format!("x{i}@remoto.test")],
            body: BODY.to_vec(),
        })
        .unwrap();
    }
    let alerts = Arc::new(Alerts::default());
    let mut t: HashMap<String, Arc<dyn Transport>> = HashMap::new();
    t.insert(
        "proveedor".into(),
        Arc::new(relay(
            s.addr.port(),
            TlsMode::StartTls,
            Some(ca.clone()),
            "mala",
        )),
    );
    let w = Worker::new(q.clone(), t, alerts.clone(), clock.clone());
    let t0 = clock.now();
    while alerts.0.lock().unwrap().is_empty() && clock.now() - t0 <= 300 {
        w.tick().await;
        clock.advance(30);
    }
    let a = alerts.0.lock().unwrap().clone();
    assert!(
        matches!(a.first(), Some(Alert::RelayAuth { route, .. }) if route == "proveedor"),
        "{a:?}"
    );
    assert!(clock.now() - t0 <= 300);
    assert_eq!(
        s.auth_failures.load(Ordering::SeqCst),
        1,
        "una sola sesión fallida por pasada, no 20"
    );
    assert_eq!(q.pending().unwrap().len(), 20);

    // Con la credencial correcta salen los 20, una vez cada uno.
    let mut t: HashMap<String, Arc<dyn Transport>> = HashMap::new();
    t.insert(
        "proveedor".into(),
        Arc::new(relay(s.addr.port(), TlsMode::StartTls, Some(ca), "secreta")),
    );
    let w = Worker::new(q.clone(), t, alerts.clone(), clock.clone());
    clock.advance(3600);
    w.tick().await;
    assert!(q.pending().unwrap().is_empty());
    let mut got: Vec<String> = s.messages().into_iter().flat_map(|m| m.rcpts).collect();
    got.sort();
    got.dedup();
    assert_eq!(got.len(), 20);
    assert_eq!(s.messages().len(), 20);
}
