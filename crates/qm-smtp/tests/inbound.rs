//! Entrega local: destinatarios contra la base real, anti-relevo, cuota, cabeceras y carpeta según DMARC.
use qm_smtp::auth::{Dns, Verifier};
use qm_smtp::command::{MailParams, Path};
use qm_smtp::inbound::InboundBackend;
use qm_smtp::limits::{Limiter, LimitsConfig};
use qm_smtp::session::{Backend, Envelope};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_testkit::dns::{TestDns, Zone};
use qm_types::EmailAddress;
use std::sync::Arc;
use std::time::Duration;

fn addr(s: &str) -> EmailAddress {
    EmailAddress::parse(s).unwrap()
}

async fn store(dir: &std::path::Path) -> Store {
    let s = Store::open(
        dir,
        StoreOptions {
            sync: false,
            ..Default::default()
        },
    )
    .unwrap();
    s.write(|tx| {
        tx.add_domain("correo.test")?;
        tx.add_domain("otro.test")?;
        tx.add_domain_alias("correo.example", "correo.test")?;
        tx.create_account(&addr("sofia@correo.test"), Role::Admin, None)?;
        tx.create_account(&addr("ana@otro.test"), Role::User, None)?;
        tx.create_account(&addr("lleno@correo.test"), Role::User, Some(10))?;
        tx.create_account(&addr("postmaster@correo.test"), Role::User, None)?;
        tx.add_alias(&addr("ventas@correo.test"), &addr("sofia@correo.test"))?;
        Ok(())
    })
    .await
    .unwrap();
    s
}

fn env(from: &str) -> Envelope {
    Envelope {
        session_id: "s1".into(),
        peer: "192.0.2.10".parse().unwrap(),
        helo: "mx.remoto.test".into(),
        esmtp: true,
        tls: Some("TLSv1.3 TLS13_AES_256_GCM_SHA384".into()),
        mail_from: if from.is_empty() {
            Path::Null
        } else {
            Path::Address(addr(from))
        },
        params: MailParams::default(),
        rcpts: vec![],
        auth: None,
    }
}

fn backend(s: &Store, verifier: Option<Arc<Verifier>>, limits: LimitsConfig) -> InboundBackend {
    InboundBackend::new(s.clone(), "mx.correo.test", Limiter::new(limits), verifier)
}

fn inbox(s: &Store, account: &str, mailbox: &str) -> Vec<Vec<u8>> {
    let a = account.to_string();
    let m = mailbox.to_string();
    let entries = s
        .read(move |c| {
            let acc = queries::account_by_address(c, &a)?.unwrap();
            let mb = queries::mailbox_by_name(c, acc.id, &m)?.unwrap();
            queries::mailbox_entries(c, mb.id)
        })
        .unwrap();
    entries
        .iter()
        .map(|e| s.blobs().get(&e.blob).unwrap())
        .collect()
}

#[tokio::test]
async fn recipients_resolve_through_aliases_and_tags() {
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let b = backend(&s, None, LimitsConfig::default());
    let e = env("a@remoto.test");
    for to in [
        "sofia@correo.test",
        "SOFIA@CORREO.TEST",
        "ventas@correo.test",
        "sofia+facturas@correo.test",
        "sofia@correo.example",
    ] {
        let r = b
            .rcpt(&e, &Path::Address(addr(to)))
            .await
            .unwrap_or_else(|r| panic!("{to}: {r}"));
        assert!(r.account.is_some(), "{to}");
    }
    let pm = b.rcpt(&e, &Path::Postmaster).await.unwrap();
    assert_eq!(pm.address.to_string(), "postmaster@correo.test");
}

#[tokio::test]
async fn unknown_and_relay_recipients_are_rejected() {
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let b = backend(&s, None, LimitsConfig::default());
    let e = env("a@remoto.test");
    let r = b
        .rcpt(&e, &Path::Address(addr("nadie@correo.test")))
        .await
        .unwrap_err();
    assert_eq!((r.code, r.enhanced), (550, "5.1.1"));
    let r = b
        .rcpt(&e, &Path::Address(addr("alguien@gmail.test")))
        .await
        .unwrap_err();
    assert_eq!((r.code, r.enhanced), (550, "5.7.1"));
    // Los 6 trucos clásicos de relevo abierto: ninguno se acepta.
    for trick in [
        "alguien%gmail.test@correo.test",
        "gmail.test!alguien@correo.test",
        "\"alguien@gmail.test\"@correo.test",
        "alguien@gmail.test",
        "sofia@correo.test.gmail.test",
        "alguien@[192.0.2.99]",
    ] {
        let p = match EmailAddress::parse(trick) {
            Ok(a) => Path::Address(a),
            Err(_) => continue,
        };
        let r = b.rcpt(&e, &p).await;
        assert!(r.is_err(), "se aceptó {trick}");
        assert!(r.unwrap_err().code >= 500, "{trick}");
    }
}

#[tokio::test]
async fn full_mailbox_is_a_temporary_failure() {
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let b = backend(&s, None, LimitsConfig::default());
    let mut e = env("a@remoto.test");
    let r = b
        .rcpt(&e, &Path::Address(addr("lleno@correo.test")))
        .await
        .unwrap();
    e.rcpts.push(r);
    let r = b
        .deliver(&e, b"Subject: grande\r\n\r\nmas de diez bytes\r\n".to_vec())
        .await;
    assert_eq!((r.code, r.enhanced), (452, "4.2.2"), "{r}");
    let r = b.rcpt(&e, &Path::Address(addr("lleno@correo.test"))).await;
    assert!(
        r.is_ok(),
        "la cuota se revisa al entregar, cuando se conoce el tamaño"
    );
}

#[tokio::test]
async fn delivery_prepends_trace_headers_and_keeps_original_bytes() {
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let b = backend(&s, None, LimitsConfig::default());
    let mut e = env("ana@remoto.test");
    for to in ["sofia@correo.test", "ventas@correo.test", "ana@otro.test"] {
        let r = b.rcpt(&e, &Path::Address(addr(to))).await.unwrap();
        e.rcpts.push(r);
    }
    let original = b"From: ana@remoto.test\r\nSubject: hola\r\n\r\ncuerpo \xc3\xb1\r\n".to_vec();
    let r = b.deliver(&e, original.clone()).await;
    assert_eq!(r.code, 250, "{r}");
    let j = inbox(&s, "sofia@correo.test", "INBOX");
    assert_eq!(j.len(), 1, "dos direcciones de la misma cuenta = una copia");
    let a = inbox(&s, "ana@otro.test", "INBOX");
    assert_eq!(a.len(), 1);
    let stored = &j[0];
    assert!(
        stored.ends_with(&original),
        "el original queda intacto al final"
    );
    let head = String::from_utf8_lossy(&stored[..stored.len() - original.len()]).to_string();
    assert!(
        head.starts_with("Return-Path: <ana@remoto.test>\r\n"),
        "{head}"
    );
    assert!(head.contains("Received: from mx.remoto.test ([192.0.2.10])\r\n\tby mx.correo.test (quantum-mail) with ESMTPS"), "{head}");
    assert!(head.contains("tls TLSv1.3"), "{head}");
    assert!(
        !head.contains("for <"),
        "con varios destinatarios no se revela la lista"
    );
    assert!(head.lines().all(|l| l.len() < 998));
}

#[tokio::test]
async fn null_sender_gets_empty_return_path() {
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let b = backend(&s, None, LimitsConfig::default());
    let mut e = env("");
    e.rcpts.push(
        b.rcpt(&e, &Path::Address(addr("sofia@correo.test")))
            .await
            .unwrap(),
    );
    assert_eq!(
        b.deliver(&e, b"Subject: rebote\r\n\r\nx\r\n".to_vec())
            .await
            .code,
        250
    );
    let m = String::from_utf8(inbox(&s, "sofia@correo.test", "INBOX").remove(0)).unwrap();
    assert!(m.starts_with("Return-Path: <>\r\n"));
    assert!(
        m.contains("for <sofia@correo.test>;"),
        "con un destinatario sí se anota"
    );
}

#[tokio::test]
async fn dmarc_reject_goes_to_junk_and_pass_to_inbox() {
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let mut z = Zone::new();
    z.txt("remoto.test", "v=spf1 ip4:192.0.2.10 -all")
        .txt("_dmarc.remoto.test", "v=DMARC1; p=reject");
    let dns = TestDns::start(z, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let v = Arc::new(Verifier::new("mx.correo.test", Dns::Servers(vec![dns.addr])).unwrap());
    let b = backend(&s, Some(v), LimitsConfig::default());
    let msg = b"From: ana@remoto.test\r\nSubject: x\r\n\r\nx\r\n".to_vec();

    let mut ok = env("ana@remoto.test");
    ok.rcpts.push(
        b.rcpt(&ok, &Path::Address(addr("sofia@correo.test")))
            .await
            .unwrap(),
    );
    assert_eq!(b.deliver(&ok, msg.clone()).await.code, 250);

    let mut bad = env("ana@remoto.test");
    bad.peer = "198.51.100.7".parse().unwrap();
    bad.rcpts.push(
        b.rcpt(&bad, &Path::Address(addr("sofia@correo.test")))
            .await
            .unwrap(),
    );
    assert_eq!(
        b.deliver(&bad, msg).await.code,
        250,
        "se acepta (no se pierde) pero va a Junk"
    );

    let inbox_msgs = inbox(&s, "sofia@correo.test", "INBOX");
    let junk = inbox(&s, "sofia@correo.test", "Junk Mail");
    assert_eq!((inbox_msgs.len(), junk.len()), (1, 1));
    let good = String::from_utf8_lossy(&inbox_msgs[0]);
    assert!(
        good.contains("Authentication-Results: mx.correo.test;\r\n\tdkim=none;\r\n\tspf=pass"),
        "{good}"
    );
    assert!(good.contains("dmarc=pass"));
    assert!(String::from_utf8_lossy(&junk[0]).contains("dmarc=fail policy.dmarc=reject"));
}

#[tokio::test]
async fn forged_authentication_results_from_outside_are_neutralized() {
    // Un remitente externo no puede colar su propio "Authentication-Results: mx.correo.test; dkim=pass".
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let dns = TestDns::start(Zone::new(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let v = Arc::new(Verifier::new("mx.correo.test", Dns::Servers(vec![dns.addr])).unwrap());
    let b = backend(&s, Some(v), LimitsConfig::default());
    let mut e = env("ana@remoto.test");
    e.rcpts.push(
        b.rcpt(&e, &Path::Address(addr("sofia@correo.test")))
            .await
            .unwrap(),
    );
    let forged = b"Authentication-Results: mx.correo.test; dkim=pass; spf=pass; dmarc=pass\r\nSubject: x\r\n\r\nx\r\n".to_vec();
    assert_eq!(b.deliver(&e, forged).await.code, 250);
    let m = String::from_utf8(inbox(&s, "sofia@correo.test", "INBOX").remove(0)).unwrap();
    assert_eq!(
        m.lines()
            .filter(|l| l.starts_with("Authentication-Results: mx.correo.test;"))
            .count(),
        1,
        "{m}"
    );
    assert!(
        m.contains("X-Original-Authentication-Results: mx.correo.test; dkim=pass"),
        "{m}"
    );
}

#[tokio::test]
async fn abusive_ip_gets_blocked_and_rate_limits_apply() {
    let d = tempfile::tempdir().unwrap();
    let s = store(d.path()).await;
    let limits = LimitsConfig {
        failures_before_block: 3,
        messages_per_sender: 2,
        block_for: Duration::from_secs(600),
        ..Default::default()
    };
    let b = backend(&s, None, limits);
    let e = env("a@remoto.test");
    assert!(b.connect(e.peer).await.is_ok());
    for _ in 0..3 {
        let _ = b.rcpt(&e, &Path::Address(addr("nadie@correo.test"))).await;
    }
    let r = b.connect(e.peer).await.unwrap_err();
    assert_eq!((r.code, r.enhanced), (421, "4.7.0"));
    assert!(b.connect("192.0.2.77".parse().unwrap()).await.is_ok());

    let mut e2 = env("spam@remoto.test");
    e2.peer = "192.0.2.77".parse().unwrap();
    assert!(b.mail(&e2).await.is_ok());
    assert!(b.mail(&e2).await.is_ok());
    let r = b.mail(&e2).await.unwrap_err();
    assert_eq!((r.code, r.enhanced), (451, "4.7.1"));
}
