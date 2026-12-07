//! Bucle de aceptación IMAP: TLS desde el primer byte (993) o en claro (solo pruebas), límites y apagado ordenado.
use crate::session::{Imap, Session};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

#[derive(Clone)]
pub struct ImapListenOptions {
    /// `Some`: TLS desde el primer byte. `None`: en claro.
    pub tls: Option<tokio_rustls::TlsAcceptor>,
    pub max_connections: usize,
    pub max_per_ip: usize,
    pub drain_timeout: Duration,
}

impl Default for ImapListenOptions {
    fn default() -> Self {
        ImapListenOptions {
            tls: None,
            max_connections: 1000,
            max_per_ip: 50,
            drain_timeout: Duration::from_secs(10),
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

struct PerIp {
    map: Mutex<HashMap<IpAddr, usize>>,
}

struct IpGuard(Arc<PerIp>, IpAddr);

impl Drop for IpGuard {
    fn drop(&mut self) {
        let mut m = self.0.map.lock().expect("lock");
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

pub async fn serve(
    listener: TcpListener,
    imap: Arc<Imap>,
    opts: ImapListenOptions,
    mut shutdown: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(opts.max_connections));
    let per_ip = Arc::new(PerIp {
        map: Mutex::new(HashMap::new()),
    });
    loop {
        let (sock, addr) = tokio::select! {
            _ = shutdown.changed() => break,
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "imap: accept falló");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let _ = sock.set_nodelay(true);
        let ip = canonical_ip(addr.ip());
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            refuse(sock);
            continue;
        };
        {
            let mut m = per_ip.map.lock().expect("lock");
            let n = m.entry(ip).or_insert(0);
            if *n >= opts.max_per_ip {
                drop(m);
                refuse(sock);
                continue;
            }
            *n += 1;
        }
        let guard = IpGuard(per_ip.clone(), ip);
        let (imap, tls, sd) = (imap.clone(), opts.tls.clone(), shutdown.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = guard;
            match tls {
                Some(acc) => {
                    let Ok(Ok(s)) =
                        tokio::time::timeout(Duration::from_secs(20), acc.accept(sock)).await
                    else {
                        return;
                    };
                    Session::new(s, imap, ip, true, sd).run().await;
                }
                None => Session::new(sock, imap, ip, false, sd).run().await,
            }
        });
    }
    let _ = tokio::time::timeout(
        opts.drain_timeout,
        sem.acquire_many(opts.max_connections as u32),
    )
    .await;
}

fn refuse(mut sock: tokio::net::TcpStream) {
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = sock.write_all(b"* BYE demasiadas conexiones\r\n").await;
            let _ = sock.shutdown().await;
        })
        .await;
    });
}
