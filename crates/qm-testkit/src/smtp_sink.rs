//! Relevo SMTP de pruebas: acepta lo que le llega y lo guarda en memoria. Configurable: credencial exigida,
//! STARTTLS o TLS implícito, rechazos por destinatario y respuesta al final de DATA.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Clone, Default)]
pub struct SinkConfig {
    /// Usuario y contraseña exigidos. Sin esto no se anuncia AUTH.
    pub auth: Option<(String, String)>,
    /// Certificado para STARTTLS (o TLS implícito si `implicit_tls`).
    pub tls: Option<tokio_rustls::TlsAcceptor>,
    pub implicit_tls: bool,
    /// (fragmento del destinatario, respuesta completa), p. ej. ("rechazado@", "550 5.1.1 no existe").
    pub reject: Vec<(String, String)>,
    /// Respuesta tras el punto final (por omisión "250 2.0.0 en cola").
    pub data_reply: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Received {
    pub from: String,
    pub rcpts: Vec<String>,
    pub data: Vec<u8>,
    pub auth: Option<String>,
    pub tls: bool,
}

pub struct SmtpSink {
    pub addr: SocketAddr,
    pub received: Arc<Mutex<Vec<Received>>>,
    pub auth_failures: Arc<AtomicUsize>,
    /// Comandos AUTH vistos sin TLS (deben ser 0 si el cliente exige TLS).
    pub auth_in_clear: Arc<AtomicUsize>,
}

/// Certificado autofirmado para `names`: (acceptor, certificado PEM para confiar en él).
pub fn self_signed(names: &[&str]) -> (tokio_rustls::TlsAcceptor, String) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let ck =
        rcgen::generate_simple_self_signed(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    (
        tokio_rustls::TlsAcceptor::from(Arc::new(server)),
        ck.cert.pem(),
    )
}

impl SmtpSink {
    pub async fn start(cfg: SinkConfig) -> SmtpSink {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s = SmtpSink {
            addr: l.local_addr().unwrap(),
            received: Arc::default(),
            auth_failures: Arc::default(),
            auth_in_clear: Arc::default(),
        };
        let (rx, af, ac) = (
            s.received.clone(),
            s.auth_failures.clone(),
            s.auth_in_clear.clone(),
        );
        let cfg = Arc::new(cfg);
        tokio::spawn(async move {
            while let Ok((sock, _)) = l.accept().await {
                let (cfg, rx, af, ac) = (cfg.clone(), rx.clone(), af.clone(), ac.clone());
                tokio::spawn(async move {
                    let mut io: Box<dyn Io> = Box::new(sock);
                    let mut tls = false;
                    if cfg.implicit_tls {
                        match cfg.tls.as_ref().unwrap().accept(io).await {
                            Ok(t) => io = Box::new(t),
                            Err(_) => return,
                        }
                        tls = true;
                    }
                    let _ = session(io, tls, &cfg, &rx, &af, &ac).await;
                });
            }
        });
        s
    }

    pub fn messages(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

async fn session(
    io: Box<dyn Io>,
    mut tls: bool,
    cfg: &SinkConfig,
    rx: &Mutex<Vec<Received>>,
    auth_failures: &AtomicUsize,
    auth_in_clear: &AtomicUsize,
) -> std::io::Result<()> {
    let mut s = BufReader::new(io);
    s.get_mut().write_all(b"220 relevo.test ESMTP\r\n").await?;
    let mut auth: Option<String> = None;
    let mut from = String::new();
    let mut rcpts: Vec<String> = vec![];
    loop {
        let mut line = String::new();
        if s.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let l = line.trim_end().to_string();
        let up = l.to_ascii_uppercase();
        let reply: String = if up.starts_with("EHLO") {
            let mut r = String::from(
                "250-relevo.test\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n",
            );
            if cfg.tls.is_some() && !tls {
                r.push_str("250-STARTTLS\r\n");
            }
            if cfg.auth.is_some() {
                r.push_str("250-AUTH PLAIN LOGIN\r\n");
            }
            r.push_str("250 SIZE 52428800");
            r
        } else if up == "STARTTLS" && cfg.tls.is_some() && !tls {
            s.get_mut().write_all(b"220 2.0.0 adelante\r\n").await?;
            let inner = s.into_inner();
            let t = cfg.tls.as_ref().unwrap().accept(inner).await?;
            s = BufReader::new(Box::new(t));
            tls = true;
            continue;
        } else if up.starts_with("AUTH ") {
            if !tls {
                auth_in_clear.fetch_add(1, Ordering::SeqCst);
            }
            let parts: Vec<&str> = l.split_whitespace().collect();
            let (user, pass) = match parts.get(1).map(|m| m.to_ascii_uppercase()).as_deref() {
                Some("PLAIN") => {
                    let ir = match parts.get(2) {
                        Some(ir) => ir.to_string(),
                        None => {
                            s.get_mut().write_all(b"334 \r\n").await?;
                            let mut x = String::new();
                            s.read_line(&mut x).await?;
                            x.trim().to_string()
                        }
                    };
                    let raw = B64.decode(ir).unwrap_or_default();
                    let f: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
                    if f.len() == 3 {
                        (
                            String::from_utf8_lossy(f[1]).into(),
                            String::from_utf8_lossy(f[2]).into(),
                        )
                    } else {
                        (String::new(), String::new())
                    }
                }
                Some("LOGIN") => {
                    s.get_mut().write_all(b"334 VXNlcm5hbWU6\r\n").await?;
                    let mut u = String::new();
                    s.read_line(&mut u).await?;
                    s.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
                    let mut p = String::new();
                    s.read_line(&mut p).await?;
                    let d = |x: &str| {
                        String::from_utf8_lossy(&B64.decode(x.trim()).unwrap_or_default())
                            .into_owned()
                    };
                    (d(&u), d(&p))
                }
                _ => (String::new(), String::new()),
            };
            match &cfg.auth {
                Some((u, p)) if *u == user && *p == pass => {
                    auth = Some(user);
                    "235 2.7.0 adelante".into()
                }
                _ => {
                    auth_failures.fetch_add(1, Ordering::SeqCst);
                    "535 5.7.8 credenciales inválidas".into()
                }
            }
        } else if up.starts_with("MAIL FROM:") {
            if cfg.auth.is_some() && auth.is_none() {
                "530 5.7.0 autenticación requerida".into()
            } else {
                from = l[10..]
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(['<', '>'])
                    .to_string();
                rcpts.clear();
                "250 2.1.0 ok".into()
            }
        } else if up.starts_with("RCPT TO:") {
            let r = l[8..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(['<', '>'])
                .to_string();
            match cfg
                .reject
                .iter()
                .find(|(frag, _)| r.contains(frag.as_str()))
            {
                Some((_, reply)) => reply.clone(),
                None => {
                    rcpts.push(r);
                    "250 2.1.5 ok".into()
                }
            }
        } else if up == "DATA" {
            if rcpts.is_empty() {
                "554 5.5.1 sin destinatarios".into()
            } else {
                s.get_mut().write_all(b"354 adelante\r\n").await?;
                let mut data = Vec::new();
                loop {
                    let mut l = Vec::new();
                    if s.read_until(b'\n', &mut l).await? == 0 {
                        return Ok(());
                    }
                    if l == b".\r\n" {
                        break;
                    }
                    if l.starts_with(b"..") {
                        l.remove(0);
                    }
                    data.extend_from_slice(&l);
                }
                rx.lock().unwrap().push(Received {
                    from: from.clone(),
                    rcpts: std::mem::take(&mut rcpts),
                    data,
                    auth: auth.clone(),
                    tls,
                });
                cfg.data_reply
                    .clone()
                    .unwrap_or_else(|| "250 2.0.0 en cola".into())
            }
        } else if up == "RSET" {
            rcpts.clear();
            "250 2.0.0 ok".into()
        } else if up == "QUIT" {
            s.get_mut().write_all(b"221 2.0.0 adios\r\n").await?;
            return Ok(());
        } else if up == "NOOP" {
            "250 2.0.0 ok".into()
        } else {
            "500 5.5.1 no entiendo".into()
        };
        s.get_mut()
            .write_all(format!("{reply}\r\n").as_bytes())
            .await?;
    }
}
