#![no_main]
//! Sesión SMTP completa con bytes arbitrarios del cliente: sin pánicos, sin cuelgues, salida acotada.
use libfuzzer_sys::fuzz_target;
use qm_smtp::Reply;
use qm_smtp::command::Path;
use qm_smtp::session::{self, Backend, Envelope, Recipient, SessionConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct B;

impl Backend for B {
    async fn rcpt(&self, _env: &Envelope, to: &Path) -> Result<Recipient, Reply> {
        match to {
            Path::Address(a) if a.domain() == "correo.test" => Ok(Recipient {
                address: a.clone(),
                account: None,
            }),
            _ => Err(Reply::new(550, "5.7.1", "no")),
        }
    }
    async fn deliver(&self, _env: &Envelope, message: Vec<u8>) -> Reply {
        assert!(message.len() <= 2048);
        Reply::new(250, "2.0.0", "ok")
    }
}

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    })
}

fuzz_target!(|input: &[u8]| {
    rt().block_on(async {
        let mut cfg = SessionConfig::new("mx.correo.test");
        cfg.max_message_size = 2048;
        cfg.max_recipients = 5;
        cfg.command_timeout = Duration::from_millis(50);
        cfg.data_timeout = Duration::from_millis(50);
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(session::run(
            Box::new(server),
            "192.0.2.1".parse().unwrap(),
            Arc::new(cfg),
            Arc::new(B),
        ));
        let _ = client.write_all(input).await;
        let _ = client.shutdown().await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out)).await;
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("la sesión no terminó")
            .unwrap();
        // Cada respuesta es corta: la salida no crece sin tope con la entrada.
        assert!(
            out.len() <= 512 + input.len() * 64,
            "{} bytes de salida para {} de entrada",
            out.len(),
            input.len()
        );
    });
});
