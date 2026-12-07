//! `quantum-mail serve` de punta a punta: binario real, TCP, STARTTLS, recarga del certificado y apagado.
use qm_store::{Store, StoreOptions, queries};
use qm_testkit::dns::{TestDns, Zone};
use std::io::{BufRead, BufReader as StdBufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_quantum-mail")
}

fn admin(data: &Path, args: &[&str], stdin: Option<&str>) {
    let mut c = Command::new(bin())
        .arg("admin")
        .arg("--data")
        .arg(data)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    if let Some(s) = stdin {
        c.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    assert!(c.wait().unwrap().success(), "admin {args:?}");
}

fn admin_out(data: &Path, args: &[&str]) -> String {
    let o = Command::new(bin())
        .arg("admin")
        .arg("--data")
        .arg(data)
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "admin {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

/// GET o POST mínimo por HTTP/1.1; devuelve (estado, cuerpo).
async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: &str,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = vec![];
    tokio::io::AsyncReadExt::read_to_end(&mut s, &mut out)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap();
    (
        head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        rest.to_string(),
    )
}

struct Server {
    child: Child,
    smtp: std::net::SocketAddr,
    smtps: Option<std::net::SocketAddr>,
    imaps: Option<std::net::SocketAddr>,
    http: Option<std::net::SocketAddr>,
    started_in: Duration,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(config: &Path) -> Server {
    let t0 = Instant::now();
    let mut child = Command::new(bin())
        .args(["serve", "--config"])
        .arg(config)
        .env("QM_LOG", "info")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = StdBufReader::new(child.stderr.take().unwrap());
    let mut log = String::new();
    let addr = |line: &str, tag: &str| {
        line.split(tag)
            .nth(1)
            .map(|rest| rest.split_whitespace().next().unwrap().parse().unwrap())
    };
    let (mut smtp, mut smtps, mut imaps, mut http) = (None, None, None, None);
    loop {
        let mut line = String::new();
        assert!(
            err.read_line(&mut line).unwrap() > 0,
            "el servidor terminó sin quedar listo:\n{log}"
        );
        log.push_str(&line);
        smtp = smtp.or(addr(&line, "smtp escuchando en "));
        smtps = smtps.or(addr(&line, "envío escuchando en "));
        imaps = imaps.or(addr(&line, "imap escuchando en "));
        http = http.or(addr(&line, "http escuchando en "));
        if line.contains("quantum-mail listo") {
            break;
        }
    }
    let smtp = smtp.expect("sin puerto smtp");
    let started_in = t0.elapsed();
    // El resto del log se descarta en un hilo para que el proceso no se bloquee.
    std::thread::spawn(move || for _ in err.lines() {});
    Server {
        child,
        smtp,
        smtps,
        imaps,
        http,
        started_in,
    }
}

fn sigterm(s: &mut Server) -> std::process::ExitStatus {
    Command::new("kill")
        .args(["-TERM", &s.child.id().to_string()])
        .status()
        .unwrap();
    let t0 = Instant::now();
    loop {
        if let Some(st) = s.child.try_wait().unwrap() {
            return st;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "no se detuvo con SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

async fn read_reply<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> String {
    let mut all = String::new();
    loop {
        let mut l = String::new();
        tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut l))
            .await
            .unwrap()
            .unwrap();
        all.push_str(&l);
        if l.len() < 4 || l.as_bytes()[3] == b' ' {
            return all;
        }
    }
}

fn setup(dir: &Path, dns: std::net::SocketAddr, tls: Option<(&Path, &Path)>) -> std::path::PathBuf {
    let data = dir.join("data");
    admin(&data, &["domain", "add", "correo.test"], None);
    admin(&data, &["account", "add", "sofia@correo.test"], None);
    let mut cfg = format!(
        "hostname = \"mx.correo.test\"\ndata_dir = \"{}\"\n\n[smtp]\nlisten = [\"127.0.0.1:0\"]\n\n[dns]\nservers = [\"{dns}\"]\n",
        data.display()
    );
    if let Some((c, k)) = tls {
        cfg.push_str(&format!(
            "\n[tls]\ncert = \"{}\"\nkey = \"{}\"\n",
            c.display(),
            k.display()
        ));
    }
    let p = dir.join("quantum-mail.toml");
    std::fs::write(&p, cfg).unwrap();
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn receives_over_tcp_and_stops_cleanly() {
    let d = tempfile::tempdir().unwrap();
    let mut z = Zone::new();
    z.txt("remoto.test", "v=spf1 ip4:127.0.0.1 -all");
    let dns = TestDns::start(z, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cfg = setup(d.path(), dns.addr, None);
    let mut srv = start(&cfg);
    eprintln!("arranque hasta aceptar conexiones: {:?}", srv.started_in);
    assert!(srv.started_in < Duration::from_secs(5));

    let s = TcpStream::connect(srv.smtp).await.unwrap();
    let mut s = BufReader::new(s);
    assert!(read_reply(&mut s).await.starts_with("220 mx.correo.test"));
    s.get_mut()
        .write_all(b"EHLO cliente.test\r\nMAIL FROM:<ana@remoto.test>\r\nRCPT TO:<sofia@correo.test>\r\nRCPT TO:<nadie@correo.test>\r\nRCPT TO:<x@gmail.test>\r\nDATA\r\n")
        .await
        .unwrap();
    let mut codes = Vec::new();
    for _ in 0..6 {
        codes.push(read_reply(&mut s).await[..3].to_string());
    }
    assert_eq!(codes, ["250", "250", "250", "550", "550", "354"]);
    s.get_mut()
        .write_all(b"From: ana@remoto.test\r\nSubject: hola\r\n\r\nprueba\r\n.\r\nQUIT\r\n")
        .await
        .unwrap();
    assert!(read_reply(&mut s).await.starts_with("250 2.0.0"));
    assert!(read_reply(&mut s).await.starts_with("221"));

    let st = sigterm(&mut srv);
    assert!(st.success(), "{st:?}");
    let store = Store::open(&d.path().join("data"), StoreOptions::default()).unwrap();
    let blobs = store
        .read(|c| {
            let a = queries::account_by_address(c, "sofia@correo.test")?.unwrap();
            let mb = queries::mailbox_by_name(c, a.id, "INBOX")?.unwrap();
            queries::mailbox_entries(c, mb.id)
        })
        .unwrap();
    assert_eq!(blobs.len(), 1);
    let m = String::from_utf8(store.blobs().get(&blobs[0].blob).unwrap()).unwrap();
    assert!(m.contains("spf=pass smtp.mailfrom=ana@remoto.test"), "{m}");
    assert!(m.ends_with("From: ana@remoto.test\r\nSubject: hola\r\n\r\nprueba\r\n"));
}

fn write_cert(dir: &Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["mx.correo.test".into()]).unwrap();
    let c = dir.join(format!("{name}.crt"));
    let k = dir.join(format!("{name}.key"));
    std::fs::write(&c, ck.cert.pem()).unwrap();
    std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
    (c, k, ck.cert.der().to_vec())
}

fn accept_all_client() -> tokio_rustls::TlsConnector {
    #[derive(Debug)]
    struct AcceptAll(Arc<rustls::crypto::CryptoProvider>);
    impl rustls::client::danger::ServerCertVerifier for AcceptAll {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &rustls::pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &rustls::pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAll(provider)))
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

async fn served_cert(addr: std::net::SocketAddr) -> Vec<u8> {
    let s = TcpStream::connect(addr).await.unwrap();
    let mut s = BufReader::new(s);
    read_reply(&mut s).await;
    s.get_mut().write_all(b"EHLO a.test\r\n").await.unwrap();
    assert!(read_reply(&mut s).await.contains("STARTTLS"));
    s.get_mut().write_all(b"STARTTLS\r\n").await.unwrap();
    assert!(read_reply(&mut s).await.starts_with("220"));
    let tls = accept_all_client()
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            s.into_inner(),
        )
        .await
        .unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn starttls_certificate_reloads_on_sighup() {
    let d = tempfile::tempdir().unwrap();
    let dns = TestDns::start(Zone::new(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (c, k, der_a) = write_cert(d.path(), "a");
    let cfg = setup(d.path(), dns.addr, Some((&c, &k)));
    let srv = start(&cfg);
    assert_eq!(served_cert(srv.smtp).await, der_a);
    let (c2, k2, der_b) = write_cert(d.path(), "b");
    std::fs::copy(&c2, &c).unwrap();
    std::fs::copy(&k2, &k).unwrap();
    Command::new("kill")
        .args(["-HUP", &srv.child.id().to_string()])
        .status()
        .unwrap();
    let t0 = Instant::now();
    loop {
        if served_cert(srv.smtp).await == der_b {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "no recargó el certificado"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn implicit_tls_port_speaks_tls_from_the_first_byte() {
    let d = tempfile::tempdir().unwrap();
    let dns = TestDns::start(Zone::new(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (c, k, der) = write_cert(d.path(), "a");
    let cfg = setup(d.path(), dns.addr, Some((&c, &k)));
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str("\n[submission]\nlisten = [\"127.0.0.1:0\"]\n");
    std::fs::write(&cfg, text).unwrap();
    let srv = start(&cfg);
    let smtps = srv.smtps.expect("no abrió el puerto con TLS implícito");
    let tcp = TcpStream::connect(smtps).await.unwrap();
    let tls = accept_all_client()
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.peer_certificates().unwrap()[0].to_vec(),
        der
    );
    let mut t = BufReader::new(tls);
    assert!(read_reply(&mut t).await.starts_with("220 mx.correo.test"));
    t.get_mut().write_all(b"EHLO a.test\r\n").await.unwrap();
    let ehlo = read_reply(&mut t).await;
    assert!(
        !ehlo.contains("STARTTLS") && ehlo.contains("AUTH PLAIN LOGIN"),
        "{ehlo}"
    );
}

#[test]
fn submission_without_certificate_is_a_config_error() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("c.toml");
    std::fs::write(
        &p,
        format!(
            "hostname = \"mx.correo.test\"\ndata_dir = \"{}\"\n[submission]\nlisten = [\"127.0.0.1:0\"]\n",
            d.path().join("data").display()
        ),
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["serve", "--config"])
        .arg(&p)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[submission] necesita [tls]"));
}

#[test]
fn bad_config_fails_with_a_clear_message() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("c.toml");
    std::fs::write(
        &p,
        "hostname = \"x\"\ndata_dir = \"/tmp/x\"\nnoexiste = 1\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["serve", "--config"])
        .arg(&p)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("noexiste"), "{err}");
}

/// Criterio de la fase 3: un mensaje enviado por el puerto de envío sale por el relevo de pruebas (STARTTLS +
/// AUTH) con una firma DKIM que mail-auth valida; y un usuario no puede enviar como otra cuenta.
#[tokio::test(flavor = "multi_thread")]
async fn submission_goes_out_through_the_relay_signed_with_dkim() {
    use qm_testkit::smtp_sink::{SinkConfig, SmtpSink, self_signed};
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let (acc, ca) = self_signed(&["localhost"]);
    let sink = SmtpSink::start(SinkConfig {
        auth: Some(("usuario".into(), "secreta".into())),
        tls: Some(acc),
        ..Default::default()
    })
    .await;
    std::fs::write(d.join("relevo-ca.pem"), ca).unwrap();
    let pem = qm_queue::dkim::generate_key(qm_queue::dkim::DkimAlgorithm::Ed25519).unwrap();
    std::fs::write(d.join("dkim.pem"), &pem).unwrap();
    let mut zone = Zone::new();
    zone.txt(
        "ed._domainkey.correo.test",
        &qm_queue::dkim::public_record(&pem).unwrap(),
    );
    let dns = TestDns::start(zone, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (c, k, _) = write_cert(d, "srv");
    let cfg = setup(d, dns.addr, Some((&c, &k)));
    let data = d.join("data");
    let key = d.join("master.key");
    let ks = key.to_str().unwrap();
    admin(
        &data,
        &["account", "passwd", "sofia@correo.test", "--password-stdin"],
        Some("clave buena\n"),
    );
    admin(&data, &["account", "add", "ana@correo.test"], None);
    admin(&data, &["key", "init", ks], None);
    admin(
        &data,
        &[
            "--master-key",
            ks,
            "dkim",
            "add",
            "correo.test",
            "ed",
            d.join("dkim.pem").to_str().unwrap(),
        ],
        None,
    );
    let port = sink.addr.port().to_string();
    admin(
        &data,
        &[
            "--master-key",
            ks,
            "relay",
            "add",
            "proveedor",
            "--host",
            "localhost",
            "--port",
            &port,
            "--tls",
            "starttls",
            "--user",
            "usuario",
            "--password-stdin",
            "--ca-file",
            d.join("relevo-ca.pem").to_str().unwrap(),
        ],
        Some("secreta\n"),
    );
    admin(&data, &["route", "set", "*", "proveedor"], None);
    let text = std::fs::read_to_string(&cfg).unwrap().replacen(
        "\n\n[smtp]",
        &format!("\nmaster_key = \"{ks}\"\n\n[smtp]"),
        1,
    );
    std::fs::write(
        &cfg,
        format!("{text}\n[submission]\nlisten = [\"127.0.0.1:0\"]\n"),
    )
    .unwrap();
    std::fs::remove_file(d.join("dkim.pem")).unwrap();

    let srv = start(&cfg);
    let tcp = TcpStream::connect(srv.smtps.unwrap()).await.unwrap();
    let tls = accept_all_client()
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let mut s = BufReader::new(tls);
    read_reply(&mut s).await;
    let mut cmd = async |c: &str| {
        s.get_mut()
            .write_all(format!("{c}\r\n").as_bytes())
            .await
            .unwrap();
        read_reply(&mut s).await
    };
    cmd("EHLO laptop").await;
    // AUTH PLAIN de "\0sofia@correo.test\0clave buena".
    assert!(
        cmd("AUTH PLAIN AHNvZmlhQGNvcnJlby50ZXN0AGNsYXZlIGJ1ZW5h")
            .await
            .starts_with("235")
    );
    assert!(
        cmd("MAIL FROM:<ana@correo.test>").await.starts_with("553"),
        "no puede enviar como ana"
    );
    assert!(
        cmd("MAIL FROM:<sofia@correo.test>")
            .await
            .starts_with("250")
    );
    assert!(
        cmd("RCPT TO:<alguien@remoto.test>")
            .await
            .starts_with("250")
    );
    assert!(cmd("DATA").await.starts_with("354"));
    let r = cmd("From: Sofia <sofia@correo.test>\r\nTo: alguien@remoto.test\r\nSubject: prueba de salida\r\n\r\nhola desde quantum-mail\r\n.").await;
    assert!(r.starts_with("250 2.0.0 en cola"), "{r}");
    cmd("QUIT").await;

    let t0 = Instant::now();
    while sink.messages().is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(10), "no llegó al relevo");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let m = sink.messages().remove(0);
    assert_eq!(m.auth.as_deref(), Some("usuario"));
    assert!(m.tls);
    assert_eq!(m.from, "sofia@correo.test");
    assert_eq!(m.rcpts, vec!["alguien@remoto.test"]);
    let v = qm_smtp::auth::Verifier::new(
        "mx.remoto.test",
        qm_smtp::auth::Dns::Servers(vec![dns.addr]),
    )
    .unwrap();
    let verdict = v
        .verify(
            "192.0.2.1".parse().unwrap(),
            "mx.correo.test",
            "sofia@correo.test",
            &m.data,
        )
        .await;
    assert_eq!(
        verdict.dkim,
        vec!["pass"],
        "{}",
        String::from_utf8_lossy(&m.data)
    );
}

/// IMAP por 993 (TLS desde el primer byte): saludo, LOGIN y una entrega por SMTP que se ve al seleccionar.
#[tokio::test(flavor = "multi_thread")]
async fn imap_over_tls_sees_mail_delivered_by_smtp() {
    let d = tempfile::tempdir().unwrap();
    let dns = TestDns::start(Zone::new(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (c, k, _) = write_cert(d.path(), "i");
    let cfg = setup(d.path(), dns.addr, Some((&c, &k)));
    admin(
        &d.path().join("data"),
        &["account", "passwd", "sofia@correo.test", "--password-stdin"],
        Some("clave buena\n"),
    );
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str("\n[imap]\nlisten = [\"127.0.0.1:0\"]\n");
    std::fs::write(&cfg, text).unwrap();
    let srv = start(&cfg);
    // Entrega por SMTP.
    let mut s = BufReader::new(TcpStream::connect(srv.smtp).await.unwrap());
    read_reply(&mut s).await;
    for c in [
        "EHLO a.test",
        "MAIL FROM:<x@remoto.test>",
        "RCPT TO:<sofia@correo.test>",
        "DATA",
    ] {
        s.get_mut()
            .write_all(format!("{c}\r\n").as_bytes())
            .await
            .unwrap();
        read_reply(&mut s).await;
    }
    s.get_mut()
        .write_all(b"Subject: por imap\r\n\r\nhola\r\n.\r\n")
        .await
        .unwrap();
    assert!(read_reply(&mut s).await.starts_with("250"));
    // Lectura por IMAP con TLS.
    let tcp = TcpStream::connect(srv.imaps.expect("sin puerto imap"))
        .await
        .unwrap();
    let tls = accept_all_client()
        .connect(
            rustls::pki_types::ServerName::try_from("mx.correo.test").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let mut t = BufReader::new(tls);
    let mut line = String::new();
    t.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("* OK [CAPABILITY IMAP4rev1") && line.contains("AUTH=PLAIN"),
        "{line}"
    );
    let mut all = String::new();
    t.get_mut()
        .write_all(b"a LOGIN sofia@correo.test \"clave buena\"\r\nb SELECT INBOX\r\nc LOGOUT\r\n")
        .await
        .unwrap();
    loop {
        let mut l = String::new();
        if t.read_line(&mut l).await.unwrap() == 0 {
            break;
        }
        all.push_str(&l);
        if l.starts_with("c ") {
            break;
        }
    }
    assert!(
        all.contains("a OK") && all.contains("* 1 EXISTS") && all.contains("c OK"),
        "{all}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_api_serves_health_and_metrics_and_warns_of_an_expiring_certificate() {
    let d = tempfile::tempdir().unwrap();
    let dns = TestDns::start(Zone::new(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    // Certificado que vence en 5 días: debe llegar una alerta al buzón de aviso.
    let mut p = rcgen::CertificateParams::new(vec!["mx.correo.test".into()]).unwrap();
    let soon = std::time::SystemTime::now() + Duration::from_secs(5 * 86_400);
    p.not_after = soon.into();
    let k = rcgen::KeyPair::generate().unwrap();
    let cert = p.self_signed(&k).unwrap();
    let (c, kp) = (d.path().join("v.crt"), d.path().join("v.key"));
    std::fs::write(&c, cert.pem()).unwrap();
    std::fs::write(&kp, k.serialize_pem()).unwrap();
    let cfg = setup(d.path(), dns.addr, Some((&c, &kp)));
    let data = d.path().join("data");
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(
        "\n[http]\nlisten = [\"127.0.0.1:0\"]\n\n[alerts]\nnotify = \"sofia@correo.test\"\n# Sin umbral de disco: en CI el disco libre varía y aquí solo se prueba la alerta del certificado.\ndisk_min_free_mb = 0\ndisk_min_free_percent = 0\n",
    );
    std::fs::write(&cfg, text).unwrap();
    let metrics = admin_out(
        &data,
        &[
            "token",
            "create",
            "--scopes",
            "metrics",
            "--label",
            "prometheus",
        ],
    );
    let metrics = metrics
        .lines()
        .find(|l| l.starts_with("qm_"))
        .unwrap()
        .to_string();
    let reader = admin_out(
        &data,
        &[
            "token",
            "create",
            "--account",
            "sofia@correo.test",
            "--scopes",
            "read",
        ],
    );
    let reader = reader
        .lines()
        .find(|l| l.starts_with("qm_"))
        .unwrap()
        .to_string();
    assert!(admin_out(&data, &["token", "list"]).contains("prometheus"));

    let srv = start(&cfg);
    let h = srv.http.expect("sin puerto http");
    assert_eq!(http(h, "GET", "/healthz", "", "").await.0, 200);
    assert_eq!(http(h, "GET", "/metrics", "qm_malo", "").await.0, 401);
    // Un mensaje por SMTP se cuenta.
    let mut s = BufReader::new(TcpStream::connect(srv.smtp).await.unwrap());
    read_reply(&mut s).await;
    for c in [
        "EHLO a.test",
        "MAIL FROM:<x@remoto.test>",
        "RCPT TO:<sofia@correo.test>",
        "DATA",
    ] {
        s.get_mut()
            .write_all(format!("{c}\r\n").as_bytes())
            .await
            .unwrap();
        read_reply(&mut s).await;
    }
    s.get_mut()
        .write_all(b"Subject: hola\r\n\r\nhola\r\n.\r\n")
        .await
        .unwrap();
    assert!(read_reply(&mut s).await.starts_with("250"));
    let (st, m) = http(h, "GET", "/metrics", &metrics, "").await;
    assert_eq!(st, 200, "{m}");
    for k in [
        "qm_smtp_accepted_total 1",
        "qm_process_resident_bytes",
        "qm_queue_pending",
        "qm_alerts_total 1",
    ] {
        assert!(m.contains(k), "falta {k} en:\n{m}");
    }
    // La alerta del certificado quedó como correo en el buzón de aviso, y se puede leer por la API.
    let mut found = String::new();
    for _ in 0..100 {
        let (_, b) = http(
            h,
            "POST",
            "/api/v1/tools/search_messages",
            &reader,
            r#"{"query":"certificado"}"#,
        )
        .await;
        if b.contains("certificado") {
            found = b;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        found.contains("[quantum-mail]"),
        "no llegó la alerta: {found}"
    );
}

/// Reenvíos por buzón: copia y reenvío externo por el relevo, reenvío a otra cuenta local sin copia,
/// y un bucle entre dos cuentas que se corta sin perder el mensaje.
#[tokio::test(flavor = "multi_thread")]
async fn mailbox_forwards_keep_a_copy_go_out_through_the_relay_and_never_loop() {
    use qm_testkit::smtp_sink::{SinkConfig, SmtpSink};
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    let sink = SmtpSink::start(SinkConfig::default()).await;
    let dns = TestDns::start(Zone::new(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cfg = setup(d, dns.addr, None);
    let data = d.join("data");
    for a in ["ana@correo.test", "beto@correo.test", "carla@correo.test"] {
        admin(&data, &["account", "add", a], None);
    }
    let port = sink.addr.port().to_string();
    admin(
        &data,
        &[
            "relay",
            "add",
            "proveedor",
            "--host",
            "127.0.0.1",
            "--port",
            &port,
            "--tls",
            "none",
        ],
        None,
    );
    admin(&data, &["route", "set", "*", "proveedor"], None);
    // sofia guarda copia y reenvía a un Gmail; ana no guarda y pasa todo a sofia;
    // beto y carla se reenvían entre sí sin copia (bucle).
    admin(
        &data,
        &[
            "forward",
            "set",
            "sofia@correo.test",
            "sofia.personal@gmail.test",
        ],
        None,
    );
    admin(
        &data,
        &[
            "forward",
            "set",
            "ana@correo.test",
            "sofia@correo.test",
            "--no-copy",
        ],
        None,
    );
    admin(
        &data,
        &[
            "forward",
            "set",
            "beto@correo.test",
            "carla@correo.test",
            "--no-copy",
        ],
        None,
    );
    admin(
        &data,
        &[
            "forward",
            "set",
            "carla@correo.test",
            "beto@correo.test",
            "--no-copy",
        ],
        None,
    );
    let list = admin_out(&data, &["forward", "list"]);
    assert!(
        list.contains("sofia@correo.test\tcopia\tsofia.personal@gmail.test"),
        "{list}"
    );
    assert!(
        list.contains("ana@correo.test\tsin copia\tsofia@correo.test"),
        "{list}"
    );

    let mut srv = start(&cfg);
    for (to, subject) in [
        ("sofia@correo.test", "directo a sofia"),
        ("ana@correo.test", "para ana"),
        ("beto@correo.test", "bucle"),
    ] {
        let s = TcpStream::connect(srv.smtp).await.unwrap();
        let mut s = BufReader::new(s);
        read_reply(&mut s).await;
        s.get_mut()
            .write_all(
                format!(
                    "EHLO cliente.test\r\nMAIL FROM:<x@remoto.test>\r\nRCPT TO:<{to}>\r\nDATA\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        for _ in 0..4 {
            read_reply(&mut s).await;
        }
        s.get_mut()
            .write_all(
                format!("From: x@remoto.test\r\nSubject: {subject}\r\n\r\nhola\r\n.\r\nQUIT\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let r = read_reply(&mut s).await;
        assert!(r.starts_with("250"), "{to}: {r}");
    }
    // Al relevo llegan dos: el directo a sofia y el de ana (que pasó por sofia).
    let t0 = Instant::now();
    while sink.messages().len() < 2 {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "no llegaron los reenvíos al relevo"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let out = sink.messages();
    assert_eq!(out.len(), 2, "sobran reenvíos");
    for m in &out {
        assert_eq!(m.from, "sofia@correo.test");
        assert_eq!(m.rcpts, vec!["sofia.personal@gmail.test"]);
        let text = String::from_utf8_lossy(&m.data);
        assert!(
            text.starts_with("Delivered-To: sofia@correo.test\r\n"),
            "{text}"
        );
    }
    let subjects: Vec<String> = out
        .iter()
        .map(|m| {
            let t = String::from_utf8_lossy(&m.data).to_string();
            t.lines()
                .find(|l| l.starts_with("Subject:"))
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(
        subjects.contains(&"Subject: directo a sofia".to_string()),
        "{subjects:?}"
    );
    assert!(
        subjects.contains(&"Subject: para ana".to_string()),
        "{subjects:?}"
    );

    assert!(sigterm(&mut srv).success());
    let count = |a: &str| -> usize {
        admin_out(&data, &["mailbox", "list", a])
            .lines()
            .filter_map(|l| l.split('\t').nth(2)?.parse::<usize>().ok())
            .sum()
    };
    assert_eq!(count("sofia@correo.test"), 2, "sofia guarda copia de ambos");
    assert_eq!(count("ana@correo.test"), 0, "ana no guarda copia");
    // El bucle se corta: el mensaje queda guardado una sola vez, no se pierde ni se multiplica.
    assert_eq!(count("beto@correo.test") + count("carla@correo.test"), 1);
}
