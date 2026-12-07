//! Reinicios con la cola llena (criterio de la fase 3): 100 ciclos de arrancar, entregar un rato y detener.
//! - Con SIGTERM (reinicio normal): ni pérdidas ni duplicados.
//! - Con SIGKILL: ni pérdidas; los duplicados posibles son los del hueco inevitable de SMTP entre el "250" del
//!   relevo y el registro local (RFC 1047). Se cuentan y se informan; no deben pasar de uno por corte.
use qm_queue::{NewMessage, Queue, QueueConfig, SystemClock};
use qm_testkit::smtp_sink::{SinkConfig, SmtpSink};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

/// Mensajes al empezar; si una máquina rápida vacía la cola antes del ciclo 100, se agregan otros tantos.
const N: usize = 3000;

fn fill(dir: &std::path::Path, from: usize, n: usize) {
    let q = Queue::open(
        dir,
        QueueConfig::new("mx.correo.test"),
        Arc::new(SystemClock),
    )
    .unwrap();
    for i in from..from + n {
        let body = format!(
            "From: sofia@correo.test\r\nMessage-ID: <{i}@tortura>\r\nSubject: {i}\r\n\r\n{}\r\n",
            "x".repeat(1500)
        );
        q.enqueue(NewMessage {
            route: "relay".into(),
            sender: Some("sofia@correo.test".into()),
            rcpts: vec![format!("r{i}@remoto.test")],
            body: body.into_bytes(),
        })
        .unwrap();
    }
}

fn counts(sink: &SmtpSink) -> HashMap<String, usize> {
    let mut c = HashMap::new();
    for m in sink.messages() {
        let text = String::from_utf8_lossy(&m.data);
        let id = text
            .lines()
            .find_map(|l| l.strip_prefix("Message-ID: "))
            .unwrap()
            .to_string();
        *c.entry(id).or_insert(0) += 1;
    }
    c
}

/// Devuelve las entregas por Message-ID, los cortes y el total de mensajes encolados.
async fn cycles(signal: &str) -> (HashMap<String, usize>, usize, usize) {
    let d = tempfile::tempdir().unwrap();
    fill(d.path(), 0, N);
    let mut total = N;
    let sink = SmtpSink::start(SinkConfig::default()).await;
    let port = sink.addr.port().to_string();
    let bin = env!("CARGO_BIN_EXE_qm-queue-torture");
    let mut rng = 0x2545f4914f6cdd1du64;
    let mut kills = 0;
    for cycle in 0..100 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let mut child = Command::new(bin)
            .args([d.path().to_str().unwrap(), &port])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "LISTO", "ciclo {cycle}");
        tokio::time::sleep(Duration::from_millis(10 + rng % 40)).await;
        Command::new("kill")
            .args([signal, &child.id().to_string()])
            .status()
            .unwrap();
        let st = child.wait().unwrap();
        let out = lines.map_while(Result::ok).collect::<Vec<_>>();
        if signal == "-TERM" {
            assert!(st.success(), "ciclo {cycle}: salida {st:?}");
        }
        kills += 1;
        if out.iter().any(|l| l == "VACIA") {
            // La cola se vació: se vuelve a llenar para que el próximo corte también la encuentre llena.
            fill(d.path(), total, N);
            total += N;
        }
    }
    let delivered_during_cycles = counts(&sink).len();
    // Último arranque: hasta vaciar.
    let out = Command::new(bin)
        .args([d.path().to_str().unwrap(), &port])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "LISTO\nVACIA");
    let q = Queue::open(
        d.path(),
        QueueConfig::new("mx.correo.test"),
        Arc::new(SystemClock),
    )
    .unwrap();
    assert!(q.pending().unwrap().is_empty());
    assert!(
        delivered_during_cycles > 100,
        "los ciclos entregaron muy poco ({delivered_during_cycles})"
    );
    eprintln!(
        "{signal}: {kills} cortes, {delivered_during_cycles} entregados durante los ciclos, {total} en total"
    );
    (counts(&sink), kills, total)
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_with_sigterm_100_times_loses_and_duplicates_nothing() {
    let (c, _, total) = cycles("-TERM").await;
    assert_eq!(c.len(), total, "faltan {}", total - c.len());
    let dups: Vec<_> = c.iter().filter(|(_, n)| **n > 1).collect();
    assert!(dups.is_empty(), "duplicados: {dups:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_9_100_times_loses_nothing() {
    let (c, kills, total) = cycles("-KILL").await;
    assert_eq!(c.len(), total, "faltan {}", total - c.len());
    let dups: usize = c.values().map(|n| n - 1).sum();
    eprintln!("kill -9: {dups} duplicados en {kills} cortes");
    assert!(dups <= kills, "más de un duplicado por corte: {dups}");
}
