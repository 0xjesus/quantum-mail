//! Sesión SMTP sobre cualquier flujo de bytes (TCP, TLS o memoria en las pruebas).
use crate::command::{self, Command, MailParams, ParseError, Path};
use crate::data::DataDecoder;
use crate::reply::Reply;
use qm_types::{AccountId, EmailAddress};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;

#[derive(Clone)]
pub struct SessionConfig {
    pub hostname: String,
    pub max_message_size: usize,
    pub max_recipients: usize,
    pub max_errors: u32,
    pub command_timeout: Duration,
    pub data_timeout: Duration,
    /// Si hay TLS se anuncia STARTTLS.
    pub tls: Option<tokio_rustls::TlsAcceptor>,
    /// Puerto de envío: anuncia AUTH (solo con TLS) y exige autenticación antes de MAIL.
    pub submission: bool,
}

impl SessionConfig {
    pub fn new(hostname: impl Into<String>) -> Self {
        SessionConfig {
            hostname: hostname.into(),
            max_message_size: 32 * 1024 * 1024,
            max_recipients: 100,
            max_errors: 10,
            command_timeout: Duration::from_secs(300),
            data_timeout: Duration::from_secs(600),
            tls: None,
            submission: false,
        }
    }
}

/// Cuenta autenticada con AUTH en la sesión de envío.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    pub account: AccountId,
    pub login: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    pub address: EmailAddress,
    pub account: Option<AccountId>,
}

/// Todo lo que se sabe de la transacción en curso.
#[derive(Debug, Clone)]
pub struct Envelope {
    pub session_id: String,
    pub peer: IpAddr,
    pub helo: String,
    pub esmtp: bool,
    /// Versión y cifrado, si la sesión va por TLS.
    pub tls: Option<String>,
    pub mail_from: Path,
    pub params: MailParams,
    pub rcpts: Vec<Recipient>,
    /// Cuenta autenticada (solo en el puerto de envío).
    pub auth: Option<Authenticated>,
}

impl Envelope {
    /// Nombre del protocolo para la cabecera `Received` (RFC 3848).
    pub fn protocol(&self) -> &'static str {
        match (
            self.params.smtputf8,
            self.esmtp,
            self.tls.is_some(),
            self.auth.is_some(),
        ) {
            (true, _, true, true) => "UTF8SMTPSA",
            (true, _, false, true) => "UTF8SMTPA",
            (true, _, true, false) => "UTF8SMTPS",
            (true, _, false, false) => "UTF8SMTP",
            (false, true, true, true) => "ESMTPSA",
            (false, true, false, true) => "ESMTPA",
            (false, true, true, false) => "ESMTPS",
            (false, true, false, false) => "ESMTP",
            (false, false, _, _) => "SMTP",
        }
    }
}

/// Lo que la sesión necesita del resto del servidor.
pub trait Backend: Send + Sync + 'static {
    /// Comprueba usuario y contraseña (AUTH en el puerto de envío). La contraseña nunca se registra.
    fn authenticate(
        &self,
        _peer: IpAddr,
        _login: &str,
        _password: &str,
    ) -> impl Future<Output = Result<Authenticated, Reply>> + Send {
        async { Err(Reply::new(502, "5.5.1", "AUTH no disponible")) }
    }
    /// Al conectar. `Err` cierra la conexión con esa respuesta.
    fn connect(&self, _peer: IpAddr) -> impl Future<Output = Result<(), Reply>> + Send {
        async { Ok(()) }
    }
    /// Después de `MAIL FROM` válido (límites por remitente).
    fn mail(&self, _env: &Envelope) -> impl Future<Output = Result<(), Reply>> + Send {
        async { Ok(()) }
    }
    fn rcpt(
        &self,
        env: &Envelope,
        to: &Path,
    ) -> impl Future<Output = Result<Recipient, Reply>> + Send;
    /// Entrega el mensaje. Solo debe responder 2xx cuando ya está en disco.
    fn deliver(&self, env: &Envelope, message: Vec<u8>) -> impl Future<Output = Reply> + Send;
}

/// Línea de comando más larga que se acepta (RFC 5321 pide 512; con extensiones se deja margen).
pub const MAX_LINE: usize = 4096;

fn session_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let h = blake3::hash(format!("{t}-{n}-{}", std::process::id()).as_bytes());
    h.to_hex()[..16].to_string()
}

struct Tx {
    from: Path,
    params: MailParams,
    rcpts: Vec<Recipient>,
    /// Mensaje armándose por BDAT; `None` si no empezó.
    bdat: Option<Vec<u8>>,
    bdat_exceeded: bool,
}

/// La conexión terminó (cierre, error de E/S o tiempo agotado ya avisado).
struct Closed;

struct Session<B: Backend> {
    io: Option<BoxIo>,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    cfg: Arc<SessionConfig>,
    backend: Arc<B>,
    peer: IpAddr,
    id: String,
    helo: Option<String>,
    esmtp: bool,
    tls: Option<String>,
    tx: Option<Tx>,
    errors: u32,
    auth: Option<Authenticated>,
}

fn has_non_ascii(p: &Path) -> bool {
    matches!(p, Path::Address(a) if !a.local().is_ascii() || !a.domain().is_ascii())
}

pub async fn run<B: Backend>(io: BoxIo, peer: IpAddr, cfg: Arc<SessionConfig>, backend: Arc<B>) {
    run_inner(io, peer, cfg, backend, None).await
}

/// Describe la sesión TLS negociada: "TLSv1.3 TLS13_AES_256_GCM_SHA384".
fn tls_description(conn: &rustls::ServerConnection) -> String {
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
        Some(v) => format!("{v:?}"),
        None => "TLS".into(),
    };
    let suite = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_default();
    format!("{version} {suite}").trim().to_string()
}

/// Sesión con TLS desde el primer byte (puerto 465). Sin certificado configurado, se cierra.
pub async fn run_implicit_tls<B: Backend>(
    io: BoxIo,
    peer: IpAddr,
    cfg: Arc<SessionConfig>,
    backend: Arc<B>,
) {
    let Some(acceptor) = cfg.tls.clone() else {
        return;
    };
    let tls = match tokio::time::timeout(cfg.command_timeout, acceptor.accept(io)).await {
        Ok(Ok(t)) => t,
        _ => return,
    };
    let desc = tls_description(tls.get_ref().1);
    run_inner(Box::new(tls), peer, cfg, backend, Some(desc)).await
}

async fn run_inner<B: Backend>(
    io: BoxIo,
    peer: IpAddr,
    cfg: Arc<SessionConfig>,
    backend: Arc<B>,
    tls: Option<String>,
) {
    let _active = qm_observe::metrics::GaugeGuard::new(&qm_observe::metrics::SMTP_SESSIONS);
    let mut s = Session {
        io: Some(io),
        inbuf: Vec::with_capacity(1024),
        out: Vec::with_capacity(1024),
        cfg,
        backend,
        peer,
        id: session_id(),
        helo: None,
        esmtp: false,
        tls,
        tx: None,
        errors: 0,
        auth: None,
    };
    let _ = s.main().await;
    let _ = s.flush().await;
    if let Some(mut io) = s.io.take() {
        let _ = tokio::time::timeout(Duration::from_secs(5), io.shutdown()).await;
    }
}

impl<B: Backend> Session<B> {
    fn reply(&mut self, r: Reply) {
        self.out.extend_from_slice(r.to_wire().as_bytes());
    }

    fn reply_raw(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    /// Error de protocolo: cuenta para el límite; al llegar al tope se despide.
    fn error(&mut self, r: Reply) -> Result<(), Closed> {
        self.errors += 1;
        if self.errors >= self.cfg.max_errors {
            self.reply(Reply::new(421, "4.7.0", "demasiados errores, adiós"));
            return Err(Closed);
        }
        self.reply(r);
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), Closed> {
        if self.out.is_empty() {
            return Ok(());
        }
        let io = self.io.as_mut().ok_or(Closed)?;
        let out = std::mem::take(&mut self.out);
        match tokio::time::timeout(self.cfg.command_timeout, async {
            io.write_all(&out).await?;
            io.flush().await
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            _ => Err(Closed),
        }
    }

    /// Lee más bytes. Antes envía lo pendiente (así funciona PIPELINING).
    async fn fill(&mut self, timeout: Duration) -> Result<(), Closed> {
        self.flush().await?;
        let io = self.io.as_mut().ok_or(Closed)?;
        let mut chunk = [0u8; 16 * 1024];
        match tokio::time::timeout(timeout, io.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) => Err(Closed),
            Ok(Ok(n)) => {
                self.inbuf.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Err(_) => {
                let r = Reply::new(
                    421,
                    "4.4.2",
                    format!("{} tiempo agotado", self.cfg.hostname),
                );
                self.reply(r);
                Err(Closed)
            }
        }
    }

    /// Siguiente línea de comando, sin el fin de línea. `None` = línea demasiado larga (ya descartada).
    async fn next_line(&mut self) -> Result<Option<Vec<u8>>, Closed> {
        let mut skipping = false;
        loop {
            if let Some(pos) = self.inbuf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.inbuf.drain(..=pos).collect();
                if skipping || line.len() > MAX_LINE + 2 {
                    return Ok(None);
                }
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            if self.inbuf.len() > MAX_LINE + 2 {
                skipping = true;
                self.inbuf.clear();
            }
            self.fill(self.cfg.command_timeout).await?;
        }
    }

    fn envelope(&self) -> Envelope {
        let (from, params, rcpts) = match &self.tx {
            Some(t) => (t.from.clone(), t.params.clone(), t.rcpts.clone()),
            None => (Path::Null, MailParams::default(), Vec::new()),
        };
        Envelope {
            session_id: self.id.clone(),
            peer: self.peer,
            helo: self.helo.clone().unwrap_or_default(),
            esmtp: self.esmtp,
            tls: self.tls.clone(),
            mail_from: from,
            params,
            rcpts,
            auth: self.auth.clone(),
        }
    }

    async fn main(&mut self) -> Result<(), Closed> {
        if let Err(r) = self.backend.connect(self.peer).await {
            self.reply(r);
            return Err(Closed);
        }
        let greeting = format!("220 {} ESMTP quantum-mail\r\n", self.cfg.hostname);
        self.reply_raw(&greeting);
        loop {
            let Some(line) = self.next_line().await? else {
                self.error(Reply::new(500, "5.5.2", "línea demasiado larga"))?;
                continue;
            };
            let cmd = match command::parse(&line) {
                Ok(c) => c,
                Err(e) => {
                    let r = match e {
                        ParseError::Unknown => Reply::new(500, "5.5.1", "comando no reconocido"),
                        ParseError::Syntax(m) => Reply::new(501, "5.5.4", m),
                        ParseError::BadAddress => Reply::new(501, "5.1.3", "dirección inválida"),
                        ParseError::BadParam(p) => {
                            Reply::new(555, "5.5.4", format!("parámetro no admitido: {p}"))
                        }
                    };
                    self.error(r)?;
                    continue;
                }
            };
            self.command(cmd).await?;
        }
    }

    async fn command(&mut self, cmd: Command) -> Result<(), Closed> {
        match cmd {
            Command::Ehlo(h) => {
                self.helo = Some(h);
                self.esmtp = true;
                self.tx = None;
                let mut lines = vec![
                    format!("{} hola [{}]", self.cfg.hostname, self.peer),
                    "PIPELINING".into(),
                    format!("SIZE {}", self.cfg.max_message_size),
                    "8BITMIME".into(),
                    "SMTPUTF8".into(),
                    "ENHANCEDSTATUSCODES".into(),
                    "CHUNKING".into(),
                ];
                if self.cfg.tls.is_some() && self.tls.is_none() {
                    lines.push("STARTTLS".into());
                }
                if self.cfg.submission && self.tls.is_some() && self.auth.is_none() {
                    lines.push("AUTH PLAIN LOGIN".into());
                }
                let n = lines.len();
                let mut s = String::new();
                for (i, l) in lines.iter().enumerate() {
                    s.push_str(&format!("250{}{l}\r\n", if i + 1 == n { ' ' } else { '-' }));
                }
                self.reply_raw(&s);
            }
            Command::Helo(h) => {
                self.helo = Some(h);
                self.esmtp = false;
                self.tx = None;
                let r = format!("250 {}\r\n", self.cfg.hostname);
                self.reply_raw(&r);
            }
            Command::Mail { from, params } => self.mail(from, params).await?,
            Command::Rcpt { to } => self.rcpt(to).await?,
            Command::Data => self.data().await?,
            Command::Bdat { size, last } => self.bdat(size, last).await?,
            Command::Rset => {
                self.tx = None;
                self.reply(Reply::new(250, "2.0.0", "OK"));
            }
            Command::Noop => self.reply(Reply::new(250, "2.0.0", "OK")),
            Command::Vrfy => self.reply(Reply::new(252, "2.5.0", "no se verifican direcciones")),
            Command::Expn => self.error(Reply::new(502, "5.5.1", "EXPN no disponible"))?,
            Command::Help => self.reply(Reply::new(214, "2.0.0", "ver RFC 5321")),
            Command::Quit => {
                self.reply(Reply::new(221, "2.0.0", "adiós"));
                return Err(Closed);
            }
            Command::Auth { mechanism, initial } => self.auth(mechanism, initial).await?,
            Command::StartTls => self.starttls().await?,
        }
        Ok(())
    }

    async fn mail(&mut self, from: Path, params: MailParams) -> Result<(), Closed> {
        if self.helo.is_none() {
            return self.error(Reply::new(503, "5.5.1", "primero EHLO o HELO"));
        }
        if self.tx.is_some() {
            return self.error(Reply::new(503, "5.5.1", "ya hay una transacción abierta"));
        }
        if self.cfg.submission && self.auth.is_none() {
            return self.error(Reply::new(530, "5.7.0", "autenticación requerida"));
        }
        if !self.esmtp && params != MailParams::default() {
            return self.error(Reply::new(555, "5.5.4", "parámetros solo con EHLO"));
        }
        if params
            .size
            .is_some_and(|s| s > self.cfg.max_message_size as u64)
        {
            self.reply(Reply::new(552, "5.3.4", "mensaje demasiado grande"));
            return Ok(());
        }
        if has_non_ascii(&from) && !params.smtputf8 {
            return self.error(Reply::new(553, "5.6.7", "dirección UTF-8 sin SMTPUTF8"));
        }
        self.tx = Some(Tx {
            from,
            params,
            rcpts: Vec::new(),
            bdat: None,
            bdat_exceeded: false,
        });
        let env = self.envelope();
        match self.backend.mail(&env).await {
            Ok(()) => self.reply(Reply::new(250, "2.1.0", "OK")),
            Err(r) => {
                self.tx = None;
                self.reply(r);
            }
        }
        Ok(())
    }

    async fn rcpt(&mut self, to: Path) -> Result<(), Closed> {
        let Some(tx) = &self.tx else {
            return self.error(Reply::new(503, "5.5.1", "primero MAIL"));
        };
        if tx.rcpts.len() >= self.cfg.max_recipients {
            self.reply(Reply::new(452, "4.5.3", "demasiados destinatarios"));
            return Ok(());
        }
        if has_non_ascii(&to) && !tx.params.smtputf8 {
            return self.error(Reply::new(553, "5.6.7", "dirección UTF-8 sin SMTPUTF8"));
        }
        let env = self.envelope();
        match self.backend.rcpt(&env, &to).await {
            Ok(r) => {
                if let Some(tx) = self.tx.as_mut() {
                    tx.rcpts.push(r);
                }
                self.reply(Reply::new(250, "2.1.5", "OK"));
            }
            Err(r) => self.reply(r),
        }
        Ok(())
    }

    async fn data(&mut self) -> Result<(), Closed> {
        match &self.tx {
            None => return self.error(Reply::new(503, "5.5.1", "primero MAIL")),
            Some(t) if t.bdat.is_some() => {
                return self.error(Reply::new(503, "5.5.1", "no se mezcla DATA con BDAT"));
            }
            Some(t) if t.rcpts.is_empty() => {
                return self.error(Reply::new(503, "5.5.1", "sin destinatarios válidos"));
            }
            _ => {}
        }
        self.reply_raw("354 Termine con <CRLF>.<CRLF>\r\n");
        let mut dec = DataDecoder::new(self.cfg.max_message_size);
        loop {
            let used = dec.feed(&self.inbuf);
            self.inbuf.drain(..used);
            if dec.is_done() {
                break;
            }
            self.fill(self.cfg.data_timeout).await?;
        }
        if dec.exceeded() {
            self.tx = None;
            self.reply(Reply::new(552, "5.3.4", "mensaje demasiado grande"));
            return Ok(());
        }
        let msg = dec.into_message();
        self.finish(msg).await;
        Ok(())
    }

    async fn finish(&mut self, msg: Vec<u8>) {
        let env = self.envelope();
        self.tx = None;
        let r = self.backend.deliver(&env, msg).await;
        self.reply(r);
    }

    /// Lee exactamente `n` bytes del cliente, guardándolos solo si `keep`.
    async fn read_chunk(
        &mut self,
        mut n: u64,
        mut sink: Option<&mut Vec<u8>>,
    ) -> Result<(), Closed> {
        loop {
            let take = (self.inbuf.len() as u64).min(n) as usize;
            if let Some(s) = sink.as_deref_mut() {
                s.extend_from_slice(&self.inbuf[..take]);
            }
            self.inbuf.drain(..take);
            n -= take as u64;
            if n == 0 {
                return Ok(());
            }
            self.fill(self.cfg.data_timeout).await?;
        }
    }

    async fn bdat(&mut self, size: u64, last: bool) -> Result<(), Closed> {
        let max = self.cfg.max_message_size as u64;
        let problem = match &self.tx {
            None => Some(Reply::new(503, "5.5.1", "primero MAIL")),
            Some(t) if t.rcpts.is_empty() => {
                Some(Reply::new(503, "5.5.1", "sin destinatarios válidos"))
            }
            _ => None,
        };
        if let Some(r) = problem {
            // RFC 3030: el bloque se lee y se descarta aunque se rechace.
            self.read_chunk(size, None).await?;
            return self.error(r);
        }
        let mut buf = self
            .tx
            .as_mut()
            .and_then(|t| t.bdat.take())
            .unwrap_or_default();
        let mut exceeded = self.tx.as_ref().is_some_and(|t| t.bdat_exceeded);
        if exceeded || buf.len() as u64 + size > max {
            exceeded = true;
            buf = Vec::new();
            self.read_chunk(size, None).await?;
        } else {
            self.read_chunk(size, Some(&mut buf)).await?;
        }
        if let Some(t) = self.tx.as_mut() {
            t.bdat = Some(buf);
            t.bdat_exceeded = exceeded;
        }
        if !last {
            self.reply(Reply::new(250, "2.0.0", format!("{size} bytes recibidos")));
            return Ok(());
        }
        if exceeded {
            self.tx = None;
            self.reply(Reply::new(552, "5.3.4", "mensaje demasiado grande"));
            return Ok(());
        }
        let msg = self
            .tx
            .as_mut()
            .and_then(|t| t.bdat.take())
            .unwrap_or_default();
        self.finish(msg).await;
        Ok(())
    }

    async fn starttls(&mut self) -> Result<(), Closed> {
        let Some(acceptor) = self.cfg.tls.clone() else {
            return self.error(Reply::new(502, "5.5.1", "STARTTLS no disponible"));
        };
        if self.tls.is_some() {
            return self.error(Reply::new(503, "5.5.1", "la sesión ya va cifrada"));
        }
        self.reply(Reply::new(220, "2.0.0", "listo para TLS"));
        self.flush().await?;
        // Lo que el cliente haya mandado en claro después de STARTTLS se descarta (inyección de comandos).
        self.inbuf.clear();
        let io = self.io.take().ok_or(Closed)?;
        let tls = match tokio::time::timeout(self.cfg.command_timeout, acceptor.accept(io)).await {
            Ok(Ok(t)) => t,
            _ => return Err(Closed),
        };
        let (_, conn) = tls.get_ref();
        let version = match conn.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
            Some(v) => format!("{v:?}"),
            None => "TLS".into(),
        };
        let suite = conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
            .unwrap_or_default();
        self.tls = Some(format!("{version} {suite}").trim().to_string());
        self.io = Some(Box::new(tls));
        // RFC 3207: se olvida todo lo anterior.
        self.helo = None;
        self.esmtp = false;
        self.tx = None;
        self.auth = None;
        Ok(())
    }

    /// Respuesta del cliente a un desafío 334, decodificada. `Ok(None)` = canceló con "*" o base64 inválido
    /// (ya se respondió).
    async fn sasl_response(&mut self, challenge: &str) -> Result<Option<Vec<u8>>, Closed> {
        self.reply_raw(&format!("334 {challenge}\r\n"));
        let Some(line) = self.next_line().await? else {
            self.error(Reply::new(500, "5.5.6", "respuesta demasiado larga"))?;
            return Ok(None);
        };
        if line == b"*" {
            self.reply(Reply::new(501, "5.0.0", "autenticación cancelada"));
            return Ok(None);
        }
        self.decode_b64(&line)
    }

    fn decode_b64(&mut self, b: &[u8]) -> Result<Option<Vec<u8>>, Closed> {
        use base64::Engine;
        if b == b"=" {
            return Ok(Some(Vec::new()));
        }
        match base64::engine::general_purpose::STANDARD.decode(b) {
            Ok(v) => Ok(Some(v)),
            Err(_) => {
                self.error(Reply::new(501, "5.5.2", "base64 inválido"))?;
                Ok(None)
            }
        }
    }

    /// AUTH PLAIN (RFC 4616) y LOGIN, solo en el puerto de envío y con TLS (RFC 4954).
    async fn auth(&mut self, mechanism: String, initial: Option<String>) -> Result<(), Closed> {
        if !self.cfg.submission {
            return self.error(Reply::new(
                503,
                "5.5.1",
                "AUTH no disponible en este puerto",
            ));
        }
        if self.tls.is_none() {
            return self.error(Reply::new(538, "5.7.11", "AUTH solo con TLS"));
        }
        if self.helo.is_none() {
            return self.error(Reply::new(503, "5.5.1", "primero EHLO"));
        }
        if self.auth.is_some() {
            return self.error(Reply::new(503, "5.5.1", "ya autenticado"));
        }
        if self.tx.is_some() {
            return self.error(Reply::new(503, "5.5.1", "no durante una transacción"));
        }
        let (login, password) = match mechanism.to_ascii_uppercase().as_str() {
            "PLAIN" => {
                let raw = match initial {
                    Some(i) => self.decode_b64(i.as_bytes())?,
                    None => self.sasl_response("").await?,
                };
                let Some(raw) = raw else { return Ok(()) };
                let parts: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
                if parts.len() != 3 {
                    return self.error(Reply::new(501, "5.5.2", "respuesta PLAIN mal formada"));
                }
                let (authz, user, pass) = (parts[0], parts[1], parts[2]);
                if !authz.is_empty() && authz != user {
                    // No se permite actuar en nombre de otra identidad.
                    return self.error(Reply::new(
                        535,
                        "5.7.8",
                        "usuario o contraseña incorrectos",
                    ));
                }
                (
                    String::from_utf8_lossy(user).into_owned(),
                    String::from_utf8_lossy(pass).into_owned(),
                )
            }
            "LOGIN" => {
                let user = match initial {
                    Some(i) => self.decode_b64(i.as_bytes())?,
                    None => self.sasl_response("VXNlcm5hbWU6").await?,
                };
                let Some(user) = user else { return Ok(()) };
                let Some(pass) = self.sasl_response("UGFzc3dvcmQ6").await? else {
                    return Ok(());
                };
                (
                    String::from_utf8_lossy(&user).into_owned(),
                    String::from_utf8_lossy(&pass).into_owned(),
                )
            }
            _ => return self.error(Reply::new(504, "5.5.4", "mecanismo no admitido")),
        };
        match self
            .backend
            .authenticate(self.peer, &login, &password)
            .await
        {
            Ok(a) => {
                self.auth = Some(a);
                self.reply(Reply::new(235, "2.7.0", "autenticado"));
                Ok(())
            }
            Err(r) => self.error(r),
        }
    }
}
