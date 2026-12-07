//! Sesión de envío (465): AUTH PLAIN/LOGIN solo con TLS, MAIL exige autenticación y el sobre lleva la cuenta.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use qm_smtp::Reply;
use qm_smtp::command::Path;
use qm_smtp::session::{self, Authenticated, Backend, Envelope, Recipient, SessionConfig};
use qm_types::AccountId;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

#[derive(Default)]
struct Mock {
    delivered: Mutex<Vec<(Envelope, Vec<u8>)>>,
    logins: Mutex<Vec<(String, String)>>,
}

impl Backend for Mock {
    async fn authenticate(
        &self,
        _peer: IpAddr,
        login: &str,
        password: &str,
    ) -> Result<Authenticated, Reply> {
        self.logins
            .lock()
            .unwrap()
            .push((login.into(), password.into()));
        if login == "sofia@correo.test" && password == "clave buena" {
            Ok(Authenticated {
                account: AccountId(7),
                login: login.into(),
            })
        } else {
            Err(Reply::new(535, "5.7.8", "usuario o contraseña incorrectos"))
        }
    }
    async fn rcpt(&self, _env: &Envelope, to: &Path) -> Result<Recipient, Reply> {
        match to {
            Path::Address(a) => Ok(Recipient {
                address: a.clone(),
                account: None,
            }),
            _ => Err(Reply::new(501, "5.1.3", "no")),
        }
    }
    async fn deliver(&self, env: &Envelope, message: Vec<u8>) -> Reply {
        self.delivered.lock().unwrap().push((env.clone(), message));
        Reply::new(250, "2.0.0", "en cola")
    }
}

struct Client<T> {
    s: BufReader<T>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Client<T> {
    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(5), self.s.read_line(&mut line))
                .await
                .expect("sin respuesta")
                .unwrap();
            if n == 0 {
                return if all.is_empty() { "EOF".into() } else { all };
            }
            all.push_str(&line);
            if line.as_bytes().get(3) == Some(&b' ') {
                return all;
            }
        }
    }
    async fn cmd(&mut self, s: &str) -> String {
        self.s
            .get_mut()
            .write_all(format!("{s}\r\n").as_bytes())
            .await
            .unwrap();
        self.s.get_mut().flush().await.unwrap();
        self.reply().await
    }
}

fn tls_pair() -> (tokio_rustls::TlsAcceptor, tokio_rustls::TlsConnector) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let ck = rcgen::generate_simple_self_signed(vec!["mx.correo.test".into()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ck.cert.der().clone()).unwrap();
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

fn cfg(tls: tokio_rustls::TlsAcceptor) -> SessionConfig {
    let mut c = SessionConfig::new("mx.correo.test");
    c.tls = Some(tls);
    c.submission = true;
    c.max_errors = 20;
    c.command_timeout = Duration::from_millis(800);
    c
}

/// Sesión de envío con TLS implícito; devuelve el cliente ya saludado (220 leído).
async fn tls_session() -> (
    Client<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>,
    Arc<Mock>,
) {
    let (acc, conn) = tls_pair();
    let (a, b) = tokio::io::duplex(1 << 20);
    let mock = Arc::new(Mock::default());
    tokio::spawn(session::run_implicit_tls(
        Box::new(b),
        "192.0.2.10".parse().unwrap(),
        Arc::new(cfg(acc)),
        mock.clone(),
    ));
    let t = conn
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            a,
        )
        .await
        .unwrap();
    let mut c = Client {
        s: BufReader::new(t),
    };
    assert!(c.reply().await.starts_with("220"));
    (c, mock)
}

fn plain(user: &str, pass: &str) -> String {
    B64.encode(format!("\0{user}\0{pass}"))
}

#[tokio::test]
async fn auth_is_advertised_only_over_tls() {
    let (acc, _) = tls_pair();
    let (a, b) = tokio::io::duplex(1 << 20);
    tokio::spawn(session::run(
        Box::new(b),
        "192.0.2.10".parse().unwrap(),
        Arc::new(cfg(acc)),
        Arc::new(Mock::default()),
    ));
    let mut c = Client {
        s: BufReader::new(a),
    };
    c.reply().await;
    let ehlo = c.cmd("EHLO cliente").await;
    assert!(
        ehlo.contains("STARTTLS") && !ehlo.contains("AUTH"),
        "{ehlo}"
    );
    let r = c
        .cmd(&format!(
            "AUTH PLAIN {}",
            plain("sofia@correo.test", "clave buena")
        ))
        .await;
    assert!(r.starts_with("538 5.7.11"), "{r}");
    assert!(
        c.cmd("MAIL FROM:<sofia@correo.test>")
            .await
            .starts_with("530 5.7.0")
    );

    let (mut c, _) = tls_session().await;
    let ehlo = c.cmd("EHLO cliente").await;
    assert!(
        ehlo.contains("250-AUTH PLAIN LOGIN") || ehlo.contains("250 AUTH PLAIN LOGIN"),
        "{ehlo}"
    );
    assert!(!ehlo.contains("STARTTLS"));
}

#[tokio::test]
async fn mail_requires_auth_and_the_envelope_carries_the_account() {
    let (mut c, mock) = tls_session().await;
    c.cmd("EHLO cliente").await;
    assert!(
        c.cmd("MAIL FROM:<sofia@correo.test>")
            .await
            .starts_with("530 5.7.0")
    );
    let r = c
        .cmd(&format!(
            "AUTH PLAIN {}",
            plain("sofia@correo.test", "clave buena")
        ))
        .await;
    assert!(r.starts_with("235 2.7.0"), "{r}");
    assert!(
        c.cmd(&format!(
            "AUTH PLAIN {}",
            plain("sofia@correo.test", "clave buena")
        ))
        .await
        .starts_with("503")
    );
    assert!(
        c.cmd("MAIL FROM:<sofia@correo.test>")
            .await
            .starts_with("250")
    );
    assert!(
        c.cmd("RCPT TO:<alguien@gmail.test>")
            .await
            .starts_with("250")
    );
    assert!(c.cmd("DATA").await.starts_with("354"));
    assert!(
        c.cmd("Subject: x\r\n\r\nhola\r\n.")
            .await
            .starts_with("250")
    );
    let d = mock.delivered.lock().unwrap();
    assert_eq!(
        d[0].0.auth,
        Some(Authenticated {
            account: AccountId(7),
            login: "sofia@correo.test".into()
        })
    );
    assert_eq!(d[0].0.protocol(), "ESMTPSA");
}

#[tokio::test]
async fn plain_with_continuation_login_and_cancel() {
    let (mut c, mock) = tls_session().await;
    c.cmd("EHLO cliente").await;
    assert!(c.cmd("AUTH PLAIN").await.starts_with("334"));
    assert!(c.cmd("*").await.starts_with("501"));
    assert!(c.cmd("AUTH LOGIN").await.starts_with("334 VXNlcm5hbWU6"));
    assert!(
        c.cmd(&B64.encode("sofia@correo.test"))
            .await
            .starts_with("334 UGFzc3dvcmQ6")
    );
    assert!(c.cmd(&B64.encode("clave buena")).await.starts_with("235"));
    assert_eq!(
        mock.logins.lock().unwrap().len(),
        1,
        "el cancelado no llega al backend"
    );

    let (mut c, _) = tls_session().await;
    c.cmd("EHLO cliente").await;
    assert!(c.cmd("AUTH PLAIN").await.starts_with("334"));
    assert!(
        c.cmd(&plain("sofia@correo.test", "clave buena"))
            .await
            .starts_with("235")
    );
}

#[tokio::test]
async fn bad_password_bad_base64_bad_mechanism_and_authzid() {
    let (mut c, _) = tls_session().await;
    c.cmd("EHLO cliente").await;
    assert!(
        c.cmd(&format!(
            "AUTH PLAIN {}",
            plain("sofia@correo.test", "mala")
        ))
        .await
        .starts_with("535 5.7.8")
    );
    assert!(
        c.cmd("AUTH PLAIN %%%no-es-base64")
            .await
            .starts_with("501 5.5.2")
    );
    assert!(c.cmd("AUTH CRAM-MD5").await.starts_with("504 5.5.4"));
    let other = B64.encode("otra@correo.test\0sofia@correo.test\0clave buena");
    assert!(
        c.cmd(&format!("AUTH PLAIN {other}"))
            .await
            .starts_with("535"),
        "no se actúa en nombre de otra cuenta"
    );
    assert!(
        c.cmd("MAIL FROM:<sofia@correo.test>")
            .await
            .starts_with("530")
    );
}

#[tokio::test]
async fn inbound_port_still_refuses_auth() {
    let (a, b) = tokio::io::duplex(1 << 20);
    let mut cf = SessionConfig::new("mx.correo.test");
    cf.command_timeout = Duration::from_millis(800);
    tokio::spawn(session::run(
        Box::new(b),
        "192.0.2.10".parse().unwrap(),
        Arc::new(cf),
        Arc::new(Mock::default()),
    ));
    let mut c = Client {
        s: BufReader::new(a),
    };
    c.reply().await;
    assert!(!c.cmd("EHLO cliente").await.contains("AUTH"));
    assert!(c.cmd("AUTH PLAIN AGEAYg==").await.starts_with("503"));
}
