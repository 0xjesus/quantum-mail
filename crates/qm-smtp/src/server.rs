//! Bucle de aceptación TCP: límite de conexiones (total y por IP) y apagado ordenado.
use crate::limits::{Limiter, Refusal};
use crate::session::{self, Backend, SessionConfig};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub max_connections: usize,
    /// TLS desde el primer byte (465) en lugar de STARTTLS.
    pub implicit_tls: bool,
    /// Cuánto se espera a las sesiones abiertas al apagar.
    pub drain_timeout: Duration,
}

impl Default for ServerOptions {
    fn default() -> Self {
        ServerOptions {
            max_connections: 1000,
            implicit_tls: false,
            drain_timeout: Duration::from_secs(30),
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

pub async fn serve<B: Backend>(
    listener: TcpListener,
    cfg: Arc<SessionConfig>,
    backend: Arc<B>,
    limiter: Arc<Limiter>,
    opts: ServerOptions,
    mut shutdown: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(opts.max_connections));
    loop {
        let (sock, addr) = tokio::select! {
            _ = shutdown.changed() => break,
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "accept falló");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let _ = sock.set_nodelay(true);
        let ip = canonical_ip(addr.ip());
        let refuse = |mut sock: tokio::net::TcpStream, text: &'static str| {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    let _ = sock.write_all(text.as_bytes()).await;
                    let _ = sock.shutdown().await;
                })
                .await;
            });
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            refuse(sock, "421 4.3.2 servidor ocupado, intente más tarde\r\n");
            continue;
        };
        let guard = match limiter.connect(ip) {
            Ok(g) => g,
            Err(Refusal::Blocked) => {
                refuse(sock, "421 4.7.0 IP bloqueada temporalmente por abuso\r\n");
                continue;
            }
            Err(_) => {
                refuse(sock, "421 4.7.0 demasiadas conexiones desde su IP\r\n");
                continue;
            }
        };
        let cfg = cfg.clone();
        let backend = backend.clone();
        let implicit = opts.implicit_tls;
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = guard;
            if implicit {
                session::run_implicit_tls(Box::new(sock), ip, cfg, backend).await;
            } else {
                session::run(Box::new(sock), ip, cfg, backend).await;
            }
        });
    }
    // Apagado: no se aceptan más; se espera a las sesiones abiertas.
    let _ = tokio::time::timeout(
        opts.drain_timeout,
        sem.acquire_many(opts.max_connections as u32),
    )
    .await;
}
