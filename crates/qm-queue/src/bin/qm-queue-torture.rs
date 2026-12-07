//! Ayudante de la prueba de reinicios: abre la cola, entrega al relevo de pruebas y se detiene con SIGTERM
//! (o muere con SIGKILL). Imprime "VACIA" y sale cuando ya no queda nada.
//! Uso: qm-queue-torture <dir-de-la-cola> <puerto-del-relevo>
use qm_queue::{
    LogAlerts, Queue, QueueConfig, RelayConfig, SmtpRelay, SystemClock, TlsMode, Transport, Worker,
};
use std::collections::HashMap;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(&args[1]);
    let port: u16 = args[2].parse().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let clock = Arc::new(SystemClock);
        let q =
            Arc::new(Queue::open(&dir, QueueConfig::new("mx.correo.test"), clock.clone()).unwrap());
        let relay = SmtpRelay::new(RelayConfig {
            host: "127.0.0.1".into(),
            port,
            tls: TlsMode::None,
            helo: "mx.correo.test".into(),
            ..RelayConfig::default()
        })
        .unwrap();
        let mut t: HashMap<String, Arc<dyn Transport>> = HashMap::new();
        t.insert("relay".into(), Arc::new(relay));
        let w = Arc::new(Worker::new(q.clone(), t, Arc::new(LogAlerts), clock));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let task = {
            let w = w.clone();
            tokio::spawn(async move { w.run(rx).await })
        };
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        println!("LISTO");
        loop {
            tokio::select! {
                _ = term.recv() => {
                    let _ = tx.send(true);
                    task.await.unwrap();
                    println!("PARADO");
                    return;
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {
                    if q.is_empty().unwrap() {
                        let _ = tx.send(true);
                        task.await.unwrap();
                        println!("VACIA");
                        return;
                    }
                }
            }
        }
    });
}
