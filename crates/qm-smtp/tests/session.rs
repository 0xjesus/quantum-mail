//! Pruebas de la sesión SMTP con un cliente en memoria y un backend falso.
use qm_smtp::Reply;
use qm_smtp::command::Path;
use qm_smtp::session::{self, Backend, Envelope, Recipient, SessionConfig};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

#[derive(Default)]
struct Mock {
    delivered: Mutex<Vec<(Envelope, Vec<u8>)>>,
    mails: Mutex<u32>,
}

impl Backend for Mock {
    async fn connect(&self, peer: IpAddr) -> Result<(), Reply> {
        if peer.to_string() == "10.9.9.9" {
            return Err(Reply::new(421, "4.7.0", "bloqueado"));
        }
        Ok(())
    }
    async fn mail(&self, env: &Envelope) -> Result<(), Reply> {
        *self.mails.lock().unwrap() += 1;
        if let Path::Address(a) = &env.mail_from
            && a.local() == "limitado"
        {
            return Err(Reply::new(451, "4.7.1", "demasiados mensajes"));
        }
        Ok(())
    }
    async fn rcpt(&self, _env: &Envelope, to: &Path) -> Result<Recipient, Reply> {
        let a = match to {
            Path::Address(a) => a.clone(),
            Path::Postmaster => qm_types::EmailAddress::parse("postmaster@correo.test").unwrap(),
            Path::Null => return Err(Reply::new(501, "5.1.3", "nulo")),
        };
        if a.domain() != "correo.test" {
            return Err(Reply::new(550, "5.7.1", "relevo no permitido"));
        }
        match a.local() {
            "nadie" => Err(Reply::new(550, "5.1.1", "no existe")),
            "lleno" => Err(Reply::new(452, "4.2.2", "buzón lleno")),
            _ => Ok(Recipient {
                address: a,
                account: None,
            }),
        }
    }
    async fn deliver(&self, env: &Envelope, message: Vec<u8>) -> Reply {
        if message.windows(14).any(|w| w == b"FALLA-TEMPORAL") {
            return Reply::new(451, "4.3.0", "intente más tarde");
        }
        self.delivered.lock().unwrap().push((env.clone(), message));
        Reply::new(250, "2.0.0", "guardado")
    }
}

struct Client {
    s: BufReader<DuplexStream>,
}

impl Client {
    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(5), self.s.read_line(&mut line))
                .await
                .expect("sin respuesta del servidor")
                .unwrap();
            if n == 0 {
                return if all.is_empty() { "EOF".into() } else { all };
            }
            assert!(line.ends_with("\r\n"), "respuesta sin CRLF: {line:?}");
            all.push_str(&line);
            if line.as_bytes().get(3) == Some(&b' ') {
                return all;
            }
        }
    }
    async fn send(&mut self, s: &str) {
        self.s.get_mut().write_all(s.as_bytes()).await.unwrap();
    }
    async fn cmd(&mut self, s: &str) -> String {
        self.send(&format!("{s}\r\n")).await;
        self.reply().await
    }
    async fn code(&mut self, s: &str) -> u16 {
        code(&self.cmd(s).await)
    }
}

fn code(r: &str) -> u16 {
    let last = r.lines().last().unwrap_or("");
    last.get(..3).and_then(|c| c.parse().ok()).unwrap_or(0)
}

fn cfg() -> SessionConfig {
    let mut c = SessionConfig::new("mx.correo.test");
    c.max_message_size = 1000;
    c.max_recipients = 3;
    c.max_errors = 20;
    c.command_timeout = Duration::from_millis(400);
    c
}

async fn start_with(
    cfg: SessionConfig,
    peer: &str,
) -> (Client, Arc<Mock>, tokio::task::JoinHandle<()>) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let mock = Arc::new(Mock::default());
    let h = tokio::spawn(session::run(
        Box::new(b),
        peer.parse().unwrap(),
        Arc::new(cfg),
        mock.clone(),
    ));
    (
        Client {
            s: BufReader::new(a),
        },
        mock,
        h,
    )
}

async fn start() -> (Client, Arc<Mock>) {
    let (mut c, m, _) = start_with(cfg(), "192.0.2.10").await;
    let g = c.reply().await;
    assert!(g.starts_with("220 mx.correo.test ESMTP"), "{g}");
    (c, m)
}

#[tokio::test]
async fn ehlo_announces_extensions() {
    let (mut c, _) = start().await;
    let r = c.cmd("EHLO cliente.test").await;
    for ext in [
        "PIPELINING",
        "8BITMIME",
        "SMTPUTF8",
        "SIZE 1000",
        "ENHANCEDSTATUSCODES",
        "CHUNKING",
    ] {
        assert!(r.lines().any(|l| &l[4..] == ext), "falta {ext} en {r}");
    }
    assert!(r.starts_with("250-mx.correo.test"));
    assert!(
        !r.contains("STARTTLS"),
        "sin certificado no se anuncia STARTTLS"
    );
    assert!(!r.contains("AUTH"), "en el puerto de entrada no hay AUTH");
    assert_eq!(c.code("HELO otro.test").await, 250);
}

#[tokio::test]
async fn full_transaction_delivers_exact_bytes() {
    let (mut c, m) = start().await;
    c.cmd("EHLO cliente.test").await;
    assert_eq!(
        c.cmd("MAIL FROM:<ana@remoto.test>").await,
        "250 2.1.0 OK\r\n"
    );
    assert_eq!(
        c.cmd("RCPT TO:<sofia@correo.test>").await,
        "250 2.1.5 OK\r\n"
    );
    assert_eq!(c.code("RCPT TO:<Sofia+facturas@CORREO.test>").await, 250);
    assert!(c.cmd("DATA").await.starts_with("354 "));
    c.send("Subject: hola\r\n\r\n..punto\r\nñandú\r\n.\r\n")
        .await;
    assert_eq!(c.reply().await, "250 2.0.0 guardado\r\n");
    let d = m.delivered.lock().unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(
        d[0].1,
        "Subject: hola\r\n\r\n.punto\r\nñandú\r\n".as_bytes()
    );
    assert_eq!(d[0].0.rcpts.len(), 2);
    assert_eq!(d[0].0.helo, "cliente.test");
    assert_eq!(d[0].0.protocol(), "ESMTP");
    assert_eq!(d[0].0.peer.to_string(), "192.0.2.10");
}

#[tokio::test]
async fn second_transaction_on_same_connection() {
    let (mut c, m) = start().await;
    c.cmd("EHLO a.test").await;
    for i in 0..2 {
        c.cmd("MAIL FROM:<>").await;
        c.cmd("RCPT TO:<sofia@correo.test>").await;
        c.cmd("DATA").await;
        c.send(&format!("Subject: {i}\r\n\r\nx\r\n.\r\n")).await;
        assert_eq!(code(&c.reply().await), 250);
    }
    assert_eq!(m.delivered.lock().unwrap().len(), 2);
    assert_eq!(m.delivered.lock().unwrap()[1].0.mail_from, Path::Null);
}

#[tokio::test]
async fn sequence_errors() {
    let (mut c, _) = start().await;
    assert_eq!(
        c.cmd("MAIL FROM:<a@b.test>").await,
        "503 5.5.1 primero EHLO o HELO\r\n"
    );
    c.cmd("EHLO a.test").await;
    assert_eq!(c.code("RCPT TO:<sofia@correo.test>").await, 503);
    assert_eq!(c.code("DATA").await, 503);
    assert_eq!(c.code("MAIL FROM:<a@b.test>").await, 250);
    assert_eq!(c.code("MAIL FROM:<a@b.test>").await, 503);
    assert_eq!(c.code("DATA").await, 503, "DATA sin destinatarios");
    assert_eq!(c.code("RSET").await, 250);
    assert_eq!(
        c.code("RCPT TO:<sofia@correo.test>").await,
        503,
        "RSET borra el remitente"
    );
}

#[tokio::test]
async fn misc_commands() {
    let (mut c, _) = start().await;
    assert_eq!(c.code("NOOP").await, 250);
    assert_eq!(c.code("VRFY sofia").await, 252);
    assert_eq!(c.code("EXPN lista").await, 502);
    assert_eq!(c.code("HELP").await, 214);
    assert_eq!(c.code("AUTH PLAIN AGFAYg==").await, 503);
    assert_eq!(c.code("STARTTLS").await, 502);
    assert_eq!(c.code("XYZZY").await, 500);
    assert_eq!(c.code("EHLO").await, 501);
    assert_eq!(c.cmd("QUIT").await, "221 2.0.0 adiós\r\n");
    assert_eq!(c.reply().await, "EOF");
}

#[tokio::test]
async fn recipient_replies_come_from_backend() {
    let (mut c, _) = start().await;
    c.cmd("EHLO a.test").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    assert_eq!(
        c.cmd("RCPT TO:<nadie@correo.test>").await,
        "550 5.1.1 no existe\r\n"
    );
    assert_eq!(
        c.cmd("RCPT TO:<otro@gmail.test>").await,
        "550 5.7.1 relevo no permitido\r\n"
    );
    assert_eq!(c.code("RCPT TO:<lleno@correo.test>").await, 452);
    assert_eq!(c.code("RCPT TO:<Postmaster>").await, 250);
    assert_eq!(c.code("RCPT TO:<>").await, 501);
    assert_eq!(c.code("RCPT TO:<a@correo.test> NOTIFY=NEVER").await, 555);
}

#[tokio::test]
async fn too_many_recipients() {
    let (mut c, _) = start().await;
    c.cmd("EHLO a.test").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    for i in 0..3 {
        assert_eq!(c.code(&format!("RCPT TO:<u{i}@correo.test>")).await, 250);
    }
    assert_eq!(
        c.cmd("RCPT TO:<u4@correo.test>").await,
        "452 4.5.3 demasiados destinatarios\r\n"
    );
}

#[tokio::test]
async fn size_limits() {
    let (mut c, m) = start().await;
    c.cmd("EHLO a.test").await;
    assert_eq!(
        c.cmd("MAIL FROM:<a@remoto.test> SIZE=5000").await,
        "552 5.3.4 mensaje demasiado grande\r\n"
    );
    c.cmd("MAIL FROM:<a@remoto.test> SIZE=500").await;
    c.cmd("RCPT TO:<sofia@correo.test>").await;
    c.cmd("DATA").await;
    let big = "x".repeat(70);
    let mut body = String::new();
    for _ in 0..20 {
        body.push_str(&big);
        body.push_str("\r\n");
    }
    c.send(&format!("{body}.\r\n")).await;
    assert_eq!(c.reply().await, "552 5.3.4 mensaje demasiado grande\r\n");
    assert!(m.delivered.lock().unwrap().is_empty());
    assert_eq!(c.code("NOOP").await, 250, "la sesión sigue utilizable");
}

#[tokio::test]
async fn pipelined_commands_get_replies_in_order() {
    let (mut c, m) = start().await;
    c.cmd("EHLO a.test").await;
    c.send("MAIL FROM:<a@remoto.test>\r\nRCPT TO:<sofia@correo.test>\r\nRCPT TO:<nadie@correo.test>\r\nRCPT TO:<ana@correo.test>\r\nDATA\r\n")
        .await;
    let codes: Vec<u16> = [
        c.reply().await,
        c.reply().await,
        c.reply().await,
        c.reply().await,
        c.reply().await,
    ]
    .iter()
    .map(|r| code(r))
    .collect();
    assert_eq!(codes, vec![250, 250, 550, 250, 354]);
    c.send("Subject: p\r\n\r\nx\r\n.\r\nQUIT\r\n").await;
    assert_eq!(code(&c.reply().await), 250);
    assert_eq!(code(&c.reply().await), 221);
    assert_eq!(m.delivered.lock().unwrap()[0].0.rcpts.len(), 2);
}

#[tokio::test]
async fn bdat_chunks() {
    let (mut c, m) = start().await;
    c.cmd("EHLO a.test").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    c.cmd("RCPT TO:<sofia@correo.test>").await;
    c.send("BDAT 10\r\nSubject: b").await;
    assert_eq!(c.reply().await, "250 2.0.0 10 bytes recibidos\r\n");
    c.send("BDAT 11 LAST\r\n\r\n\r\n.cuerpo").await;
    assert_eq!(c.reply().await, "250 2.0.0 guardado\r\n");
    assert_eq!(
        m.delivered.lock().unwrap()[0].1,
        b"Subject: b\r\n\r\n.cuerpo"
    );
    // BDAT sin transacción: se rechaza pero sus bytes se consumen (RFC 3030). Y BDAT mezclado con DATA.
    c.send("BDAT 3\r\nabc").await;
    assert_eq!(code(&c.reply().await), 503);
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    c.cmd("RCPT TO:<sofia@correo.test>").await;
    c.send("BDAT 2\r\nab").await;
    c.reply().await;
    assert_eq!(c.code("DATA").await, 503);
    c.send("BDAT 0 LAST\r\n").await;
    assert_eq!(code(&c.reply().await), 250);
    assert_eq!(m.delivered.lock().unwrap()[1].1, b"ab");
}

#[tokio::test]
async fn bdat_too_big_is_consumed_and_rejected() {
    let (mut c, m) = start().await;
    c.cmd("EHLO a.test").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    c.cmd("RCPT TO:<sofia@correo.test>").await;
    c.send(&format!("BDAT 1500 LAST\r\n{}", "y".repeat(1500)))
        .await;
    assert_eq!(c.reply().await, "552 5.3.4 mensaje demasiado grande\r\n");
    assert_eq!(
        c.code("NOOP").await,
        250,
        "los 1500 bytes se consumieron y no se leen como comandos"
    );
    assert!(m.delivered.lock().unwrap().is_empty());
}

#[tokio::test]
async fn smuggling_attempt_is_a_single_message() {
    let (mut c, m) = start().await;
    c.cmd("EHLO a.test").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    c.cmd("RCPT TO:<sofia@correo.test>").await;
    c.cmd("DATA").await;
    c.send("Subject: 1\r\n\r\nhola\n.\r\nMAIL FROM:<admin@correo.test>\r\nRCPT TO:<sofia@correo.test>\r\nDATA\r\nSubject: falso\r\n\r\nx\r\n.\r\n")
        .await;
    assert_eq!(code(&c.reply().await), 250);
    assert_eq!(c.code("NOOP").await, 250);
    let d = m.delivered.lock().unwrap();
    assert_eq!(
        d.len(),
        1,
        "el mensaje escondido no se convierte en otro mensaje"
    );
    assert!(String::from_utf8_lossy(&d[0].1).contains("MAIL FROM:<admin@correo.test>"));
}

#[tokio::test]
async fn delivery_failure_is_passed_through() {
    let (mut c, _) = start().await;
    c.cmd("EHLO a.test").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    c.cmd("RCPT TO:<sofia@correo.test>").await;
    c.cmd("DATA").await;
    c.send("Subject: FALLA-TEMPORAL\r\n\r\nx\r\n.\r\n").await;
    assert_eq!(c.reply().await, "451 4.3.0 intente más tarde\r\n");
}

#[tokio::test]
async fn sender_limit_from_backend() {
    let (mut c, _) = start().await;
    c.cmd("EHLO a.test").await;
    assert_eq!(
        c.cmd("MAIL FROM:<limitado@remoto.test>").await,
        "451 4.7.1 demasiados mensajes\r\n"
    );
    assert_eq!(
        c.code("RCPT TO:<sofia@correo.test>").await,
        503,
        "MAIL rechazado no abre transacción"
    );
}

#[tokio::test]
async fn utf8_address_requires_smtputf8() {
    let (mut c, _) = start().await;
    c.cmd("EHLO a.test").await;
    assert_eq!(c.code("MAIL FROM:<josé@remoto.test>").await, 553);
    assert_eq!(c.code("MAIL FROM:<josé@remoto.test> SMTPUTF8").await, 250);
    assert_eq!(c.code("RCPT TO:<núñez@correo.test>").await, 250);
    c.cmd("RSET").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    assert_eq!(c.code("RCPT TO:<núñez@correo.test>").await, 553);
}

#[tokio::test]
async fn too_many_errors_disconnects() {
    let mut cf = cfg();
    cf.max_errors = 4;
    let (mut c, _, _) = start_with(cf, "192.0.2.10").await;
    c.reply().await;
    for _ in 0..3 {
        assert_eq!(c.code("BASURA").await, 500);
    }
    assert_eq!(
        c.cmd("BASURA").await,
        "421 4.7.0 demasiados errores, adiós\r\n"
    );
    assert_eq!(c.reply().await, "EOF");
}

#[tokio::test]
async fn long_line_is_rejected_without_closing() {
    let (mut c, _) = start().await;
    assert_eq!(
        c.cmd(&format!("NOOP {}", "a".repeat(5000))).await,
        "500 5.5.2 línea demasiado larga\r\n"
    );
    assert_eq!(c.code("NOOP").await, 250);
}

#[tokio::test]
async fn idle_timeout_closes_with_421() {
    let (mut c, _) = start().await;
    assert_eq!(
        c.reply().await,
        "421 4.4.2 mx.correo.test tiempo agotado\r\n"
    );
    assert_eq!(c.reply().await, "EOF");
}

#[tokio::test]
async fn blocked_peer_gets_reply_and_close() {
    let (mut c, _, h) = start_with(cfg(), "10.9.9.9").await;
    assert_eq!(c.reply().await, "421 4.7.0 bloqueado\r\n");
    assert_eq!(c.reply().await, "EOF");
    h.await.unwrap();
}

#[tokio::test]
async fn client_closing_mid_data_delivers_nothing() {
    let (mut c, m, h) = start_with(cfg(), "192.0.2.10").await;
    c.reply().await;
    c.cmd("EHLO a.test").await;
    c.cmd("MAIL FROM:<a@remoto.test>").await;
    c.cmd("RCPT TO:<sofia@correo.test>").await;
    c.cmd("DATA").await;
    c.send("Subject: cortado\r\n\r\nmitad").await;
    drop(c);
    h.await.unwrap();
    assert!(m.delivered.lock().unwrap().is_empty());
}

// ---------- STARTTLS ----------

fn tls_pair() -> (tokio_rustls::TlsAcceptor, tokio_rustls::TlsConnector) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let ck = rcgen::generate_simple_self_signed(vec!["mx.correo.test".into()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        tokio_rustls::TlsAcceptor::from(Arc::new(server)),
        tokio_rustls::TlsConnector::from(Arc::new(client)),
    )
}

#[tokio::test]
async fn starttls_upgrade_and_envelope_records_tls() {
    let (acceptor, connector) = tls_pair();
    let mut cf = cfg();
    cf.tls = Some(acceptor);
    let (mut c, m, _) = start_with(cf, "192.0.2.10").await;
    c.reply().await;
    let r = c.cmd("EHLO a.test").await;
    assert!(
        r.contains("250-STARTTLS") || r.contains("250 STARTTLS"),
        "{r}"
    );
    assert_eq!(c.cmd("STARTTLS").await, "220 2.0.0 listo para TLS\r\n");
    let stream = c.s.into_inner();
    let tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            stream,
        )
        .await
        .unwrap();
    let mut t = BufReader::new(tls);
    t.get_mut().write_all(b"EHLO a.test\r\n").await.unwrap();
    let mut ehlo = String::new();
    loop {
        let mut l = String::new();
        t.read_line(&mut l).await.unwrap();
        ehlo.push_str(&l);
        if l.as_bytes()[3] == b' ' {
            break;
        }
    }
    assert!(
        !ehlo.contains("STARTTLS"),
        "después de TLS ya no se anuncia"
    );
    assert_eq!(code(&ehlo), 250);
    t.get_mut()
        .write_all(b"MAIL FROM:<a@remoto.test>\r\nRCPT TO:<sofia@correo.test>\r\nDATA\r\n")
        .await
        .unwrap();
    for want in ["250", "250", "354"] {
        let mut l = String::new();
        t.read_line(&mut l).await.unwrap();
        assert!(l.starts_with(want), "{l}");
    }
    t.get_mut()
        .write_all(b"Subject: t\r\n\r\nx\r\n.\r\n")
        .await
        .unwrap();
    let mut l = String::new();
    t.read_line(&mut l).await.unwrap();
    assert!(l.starts_with("250"), "{l}");
    let d = m.delivered.lock().unwrap();
    assert_eq!(d[0].0.protocol(), "ESMTPS");
    assert!(
        d[0].0.tls.as_deref().unwrap().starts_with("TLSv1.3"),
        "{:?}",
        d[0].0.tls
    );
}

#[tokio::test]
async fn starttls_discards_pipelined_plaintext() {
    // Inyección de comandos (CVE-2011-0411): lo que venga pegado a STARTTLS en claro se descarta.
    let (acceptor, connector) = tls_pair();
    let mut cf = cfg();
    cf.tls = Some(acceptor);
    let (mut c, m, _) = start_with(cf, "192.0.2.10").await;
    c.reply().await;
    c.cmd("EHLO a.test").await;
    c.send("STARTTLS\r\nMAIL FROM:<inyectado@remoto.test>\r\n")
        .await;
    assert!(c.reply().await.starts_with("220"));
    let tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            c.s.into_inner(),
        )
        .await
        .unwrap();
    let mut t = BufReader::new(tls);
    t.get_mut()
        .write_all(b"EHLO a.test\r\nRCPT TO:<sofia@correo.test>\r\n")
        .await
        .unwrap();
    let last = loop {
        let mut l = String::new();
        t.read_line(&mut l).await.unwrap();
        if l.as_bytes()[3] == b' ' {
            break l;
        }
    };
    assert!(last.starts_with("250"));
    let mut l = String::new();
    t.read_line(&mut l).await.unwrap();
    assert!(l.starts_with("503"), "el MAIL inyectado no cuenta: {l}");
    assert_eq!(*m.mails.lock().unwrap(), 0);
}

#[tokio::test]
async fn implicit_tls_session() {
    let (acceptor, connector) = tls_pair();
    let mut cf = cfg();
    cf.tls = Some(acceptor);
    let (a, b) = tokio::io::duplex(1 << 20);
    let mock = Arc::new(Mock::default());
    tokio::spawn(session::run_implicit_tls(
        Box::new(b),
        "192.0.2.10".parse().unwrap(),
        Arc::new(cf),
        mock.clone(),
    ));
    let tls = connector
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            a,
        )
        .await
        .unwrap();
    let mut t = BufReader::new(tls);
    let mut l = String::new();
    t.read_line(&mut l).await.unwrap();
    assert!(l.starts_with("220 mx.correo.test"), "{l}");
    t.get_mut().write_all(b"EHLO a.test\r\n").await.unwrap();
    let mut ehlo = String::new();
    loop {
        let mut l = String::new();
        t.read_line(&mut l).await.unwrap();
        ehlo.push_str(&l);
        if l.as_bytes()[3] == b' ' {
            break;
        }
    }
    assert!(!ehlo.contains("STARTTLS"), "{ehlo}");
    t.get_mut()
        .write_all(b"MAIL FROM:<a@remoto.test>\r\nRCPT TO:<sofia@correo.test>\r\nDATA\r\nSubject: i\r\n\r\nx\r\n.\r\n")
        .await
        .unwrap();
    for want in ["250", "250", "354", "250"] {
        let mut l = String::new();
        t.read_line(&mut l).await.unwrap();
        assert!(l.starts_with(want), "{l}");
    }
    let d = mock.delivered.lock().unwrap();
    assert_eq!(d[0].0.protocol(), "ESMTPS");
}

#[tokio::test]
async fn implicit_tls_with_plaintext_client_just_closes() {
    let (acceptor, _) = tls_pair();
    let mut cf = cfg();
    cf.tls = Some(acceptor);
    let (mut a, b) = tokio::io::duplex(1 << 20);
    let mock = Arc::new(Mock::default());
    let h = tokio::spawn(session::run_implicit_tls(
        Box::new(b),
        "192.0.2.10".parse().unwrap(),
        Arc::new(cf),
        mock,
    ));
    a.write_all(b"EHLO texto-plano\r\n").await.unwrap();
    let mut out = Vec::new();
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(5), a.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(!out.starts_with(b"220"), "nunca se habla SMTP en claro");
    assert_eq!(
        out.first(),
        Some(&0x15),
        "responde con una alerta TLS y cierra"
    );
    tokio::time::timeout(Duration::from_secs(5), h)
        .await
        .unwrap()
        .unwrap();
}
