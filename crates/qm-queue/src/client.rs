//! Cliente SMTP hacia un relevo (un proveedor de envío): STARTTLS o TLS implícito, AUTH PLAIN/LOGIN, resultado por
//! destinatario. Nunca manda la credencial sin TLS verificado.
use crate::queue::{Job, Outcome};
use crate::worker::{BoxFuture, Transport, TransportError};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsMode {
    /// Sin cifrar (solo redes de prueba; nunca con credencial).
    None,
    #[default]
    StartTls,
    Implicit,
}

#[derive(Clone)]
pub struct RelayConfig {
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Certificados (PEM) en los que confiar. Sin esto, los del sistema.
    pub ca_pem: Option<String>,
    /// Nombre propio para EHLO.
    pub helo: String,
    pub timeout: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            host: String::new(),
            port: 587,
            tls: TlsMode::StartTls,
            username: None,
            password: None,
            ca_pem: None,
            helo: "localhost".into(),
            timeout: Duration::from_secs(120),
        }
    }
}

impl std::fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "…"))
            .finish()
    }
}

pub struct SmtpRelay {
    cfg: RelayConfig,
    connector: tokio_rustls::TlsConnector,
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn text(&self) -> String {
        self.lines.join(" ")
    }
    fn ok(&self) -> bool {
        (200..400).contains(&self.code)
    }
}

impl SmtpRelay {
    pub fn new(cfg: RelayConfig) -> Result<SmtpRelay, TransportError> {
        if cfg.tls == TlsMode::None && cfg.username.is_some() {
            return Err(TransportError::Tls(
                "credencial configurada sin TLS: se niega a enviarla en claro".into(),
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        match &cfg.ca_pem {
            Some(pem) => {
                use rustls::pki_types::{CertificateDer, pem::PemObject};
                for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    let c = c.map_err(|e| TransportError::Tls(format!("CA: {e}")))?;
                    roots
                        .add(c)
                        .map_err(|e| TransportError::Tls(format!("CA: {e}")))?;
                }
            }
            None => {
                let found = rustls_native_certs::load_native_certs();
                for c in found.certs {
                    let _ = roots.add(c);
                }
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TransportError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(SmtpRelay {
            cfg,
            connector: tokio_rustls::TlsConnector::from(Arc::new(tls)),
        })
    }

    async fn read(&self, s: &mut BufReader<Box<dyn Io>>) -> Result<Reply, TransportError> {
        let mut lines = Vec::new();
        loop {
            let mut l = String::new();
            let n = tokio::time::timeout(self.cfg.timeout, s.read_line(&mut l))
                .await
                .map_err(|_| TransportError::Protocol("el relevo no respondió a tiempo".into()))?
                .map_err(|e| TransportError::Connect(e.to_string()))?;
            if n == 0 {
                return Err(TransportError::Protocol(
                    "el relevo cerró la conexión".into(),
                ));
            }
            let l = l.trim_end().to_string();
            if l.len() < 3 || l.len() > 2048 {
                return Err(TransportError::Protocol(format!(
                    "respuesta inválida: {l:.80}"
                )));
            }
            let code: u16 = l[..3]
                .parse()
                .map_err(|_| TransportError::Protocol(format!("respuesta inválida: {l:.80}")))?;
            let last = l.as_bytes().get(3) != Some(&b'-');
            lines.push(l);
            if last {
                return Ok(Reply { code, lines });
            }
            if lines.len() > 100 {
                return Err(TransportError::Protocol("respuesta demasiado larga".into()));
            }
        }
    }

    async fn cmd(
        &self,
        s: &mut BufReader<Box<dyn Io>>,
        line: &str,
    ) -> Result<Reply, TransportError> {
        self.write(s, format!("{line}\r\n").as_bytes()).await?;
        self.read(s).await
    }

    async fn write(&self, s: &mut BufReader<Box<dyn Io>>, b: &[u8]) -> Result<(), TransportError> {
        tokio::time::timeout(self.cfg.timeout, async {
            s.get_mut().write_all(b).await?;
            s.get_mut().flush().await
        })
        .await
        .map_err(|_| TransportError::Protocol("el relevo no recibe datos".into()))?
        .map_err(|e| TransportError::Connect(e.to_string()))
    }

    async fn tls(&self, io: Box<dyn Io>) -> Result<Box<dyn Io>, TransportError> {
        let name = rustls::pki_types::ServerName::try_from(self.cfg.host.clone())
            .map_err(|e| TransportError::Tls(e.to_string()))?;
        let t = tokio::time::timeout(self.cfg.timeout, self.connector.connect(name, io))
            .await
            .map_err(|_| TransportError::Tls("el saludo TLS no terminó".into()))?
            .map_err(|e| TransportError::Tls(e.to_string()))?;
        Ok(Box::new(t))
    }

    async fn ehlo(&self, s: &mut BufReader<Box<dyn Io>>) -> Result<Vec<String>, TransportError> {
        let r = self.cmd(s, &format!("EHLO {}", self.cfg.helo)).await?;
        if r.code != 250 {
            return Err(TransportError::Protocol(format!("EHLO: {}", r.text())));
        }
        Ok(r.lines
            .iter()
            .skip(1)
            .map(|l| l[4.min(l.len())..].to_ascii_uppercase())
            .collect())
    }

    async fn deliver(&self, job: &Job) -> Result<Vec<Outcome>, TransportError> {
        let addr = (self.cfg.host.as_str(), self.cfg.port);
        let tcp = tokio::time::timeout(self.cfg.timeout, tokio::net::TcpStream::connect(addr))
            .await
            .map_err(|_| {
                TransportError::Connect(format!("{}:{} no respondió", self.cfg.host, self.cfg.port))
            })?
            .map_err(|e| {
                TransportError::Connect(format!("{}:{}: {e}", self.cfg.host, self.cfg.port))
            })?;
        let _ = tcp.set_nodelay(true);
        let mut io: Box<dyn Io> = Box::new(tcp);
        if self.cfg.tls == TlsMode::Implicit {
            io = self.tls(io).await?;
        }
        let mut s = BufReader::new(io);
        let greet = self.read(&mut s).await?;
        if greet.code != 220 {
            return Err(TransportError::Protocol(format!(
                "saludo: {}",
                greet.text()
            )));
        }
        let mut ext = self.ehlo(&mut s).await?;
        if self.cfg.tls == TlsMode::StartTls {
            if !ext.iter().any(|e| e == "STARTTLS") {
                return Err(TransportError::Tls("el relevo no ofrece STARTTLS".into()));
            }
            let r = self.cmd(&mut s, "STARTTLS").await?;
            if r.code != 220 {
                return Err(TransportError::Tls(format!("STARTTLS: {}", r.text())));
            }
            // Lo que el relevo haya mandado antes del saludo TLS se descarta (no se lee del búfer en claro).
            let io = s.into_inner();
            s = BufReader::new(self.tls(io).await?);
            ext = self.ehlo(&mut s).await?;
        }
        if let (Some(user), Some(pass)) = (&self.cfg.username, &self.cfg.password) {
            let mechs: Vec<&str> = ext
                .iter()
                .filter_map(|e| e.strip_prefix("AUTH ").or_else(|| e.strip_prefix("AUTH=")))
                .flat_map(|m| m.split_whitespace())
                .collect();
            let r = if mechs.contains(&"PLAIN") {
                let ir = B64.encode(format!("\0{user}\0{pass}"));
                self.cmd(&mut s, &format!("AUTH PLAIN {ir}")).await?
            } else if mechs.contains(&"LOGIN") {
                let r = self.cmd(&mut s, "AUTH LOGIN").await?;
                if r.code != 334 {
                    return Err(TransportError::Auth(r.text()));
                }
                let r = self.cmd(&mut s, &B64.encode(user)).await?;
                if r.code != 334 {
                    return Err(TransportError::Auth(r.text()));
                }
                self.cmd(&mut s, &B64.encode(pass)).await?
            } else {
                return Err(TransportError::Auth(
                    "el relevo no ofrece AUTH PLAIN ni LOGIN".into(),
                ));
            };
            match r.code {
                235 => {}
                c if (500..600).contains(&c) => return Err(TransportError::Auth(r.text())),
                _ => return Err(TransportError::Protocol(format!("AUTH: {}", r.text()))),
            }
        }

        let has = |e: &str| {
            ext.iter()
                .any(|x| x == e || x.starts_with(&format!("{e} ")))
        };
        let sender = job.sender.clone().unwrap_or_default();
        let utf8 = !sender.is_ascii() || job.rcpts.iter().any(|r| !r.is_ascii());
        if utf8 && !has("SMTPUTF8") {
            let r = "553 5.6.7 el relevo no acepta direcciones UTF-8 (SMTPUTF8)".to_string();
            let _ = self.cmd(&mut s, "QUIT").await;
            return Ok(vec![Outcome::Permanent(r); job.rcpts.len()]);
        }
        let mut mail = format!("MAIL FROM:<{sender}>");
        if has("SIZE") {
            mail.push_str(&format!(" SIZE={}", job.body.len()));
        }
        if job.body.iter().any(|b| *b > 127) && has("8BITMIME") {
            mail.push_str(" BODY=8BITMIME");
        }
        if utf8 {
            mail.push_str(" SMTPUTF8");
        }
        let r = self.cmd(&mut s, &mail).await?;
        if !r.ok() {
            let o = classify(&r);
            let _ = self.cmd(&mut s, "QUIT").await;
            return Ok(vec![o; job.rcpts.len()]);
        }
        let mut out: Vec<Option<Outcome>> = Vec::with_capacity(job.rcpts.len());
        for rcpt in &job.rcpts {
            let r = self.cmd(&mut s, &format!("RCPT TO:<{rcpt}>")).await?;
            out.push(if r.ok() { None } else { Some(classify(&r)) });
        }
        if out.iter().all(Option::is_some) {
            let _ = self.cmd(&mut s, "QUIT").await;
            return Ok(out.into_iter().map(Option::unwrap).collect());
        }
        let r = self.cmd(&mut s, "DATA").await?;
        if r.code != 354 {
            let o = classify(&r);
            let _ = self.cmd(&mut s, "QUIT").await;
            return Ok(out
                .into_iter()
                .map(|x| x.unwrap_or_else(|| o.clone()))
                .collect());
        }
        self.write(&mut s, &dot_stuff(&job.body)).await?;
        let r = self.read(&mut s).await?;
        let o = if r.code / 100 == 2 {
            Outcome::Delivered(r.text())
        } else {
            classify(&r)
        };
        // Tras el "250" hay que registrar la entrega cuanto antes: si el proceso muere en ese hueco, el mensaje
        // se reenvía (duplicado). Por eso QUIT se manda sin esperar la respuesta.
        let mut io = s.into_inner();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                let _ = io.write_all(b"QUIT\r\n").await;
                let _ = io.shutdown().await;
            })
            .await;
        });
        Ok(out
            .into_iter()
            .map(|x| x.unwrap_or_else(|| o.clone()))
            .collect())
    }
}

fn classify(r: &Reply) -> Outcome {
    if r.code / 100 == 5 {
        Outcome::Permanent(r.text())
    } else {
        Outcome::Temporary(r.text())
    }
}

/// Cuerpo listo para DATA: CRLF al final, punto duplicado al inicio de línea y `.CRLF` de cierre.
fn dot_stuff(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 64);
    let mut bol = true;
    for &b in body {
        if bol && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        bol = b == b'\n';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

impl Transport for SmtpRelay {
    fn send<'a>(&'a self, job: &'a Job) -> BoxFuture<'a, Result<Vec<Outcome>, TransportError>> {
        Box::pin(self.deliver(job))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dot_stuffing() {
        assert_eq!(
            super::dot_stuff(b".a\r\nb\r\n..c"),
            b"..a\r\nb\r\n...c\r\n.\r\n"
        );
    }
}
