//! Backend de envío (465): autenticación con bloqueo, el remitente (sobre y cabecera From) debe ser de la cuenta,
//! firma DKIM, Message-ID y Date si faltan, y reparto en la cola (local o relevo según el dominio del remitente).
use qm_queue::dkim::{DkimAlgorithm, DkimSigner, generate_key};
use qm_queue::submission::{LocalTransport, Routes, SubmissionBackend};
use qm_queue::{FakeClock, Job, Outcome, Queue, QueueConfig, Transport};
use qm_smtp::command::{MailParams, Path};
use qm_smtp::session::{Authenticated, Backend, Envelope, Recipient};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::{AccountId, EmailAddress};
use std::sync::Arc;

fn addr(s: &str) -> EmailAddress {
    EmailAddress::parse(s).unwrap()
}

struct Env {
    _d: tempfile::TempDir,
    store: Store,
    queue: Arc<Queue>,
    b: SubmissionBackend,
    sofia: AccountId,
}

async fn env() -> Env {
    let d = tempfile::tempdir().unwrap();
    let store = Store::open(&d.path().join("data"), StoreOptions::default()).unwrap();
    let hash = qm_auth::hash_password("clave buena");
    let sofia = store
        .write(move |tx| {
            tx.add_domain("correo.test")?;
            tx.add_domain("otro.test")?;
            tx.add_domain_alias("correo.example", "correo.test")?;
            let j = tx.create_account(&addr("sofia@correo.test"), Role::User, None)?;
            tx.create_account(&addr("ana@otro.test"), Role::User, None)?;
            tx.add_alias(&addr("ventas@correo.test"), &addr("sofia@correo.test"))?;
            tx.set_password(&addr("sofia@correo.test"), &hash)?;
            Ok(j)
        })
        .await
        .unwrap();
    let clock = Arc::new(FakeClock::new(1_800_000_000));
    let queue = Arc::new(
        Queue::open(
            &d.path().join("queue"),
            QueueConfig::new("mx.correo.test"),
            clock,
        )
        .unwrap(),
    );
    let mut signer = DkimSigner::default();
    signer
        .add(
            "correo.test",
            "ed",
            &generate_key(DkimAlgorithm::Ed25519).unwrap(),
        )
        .unwrap();
    let mut routes = Routes::default();
    routes.set("*", "proveedor");
    routes.set("otro.test", "proveedor-otro");
    let b = SubmissionBackend::new(
        store.clone(),
        queue.clone(),
        "mx.correo.test",
        Arc::new(signer),
        routes,
    );
    Env {
        _d: d,
        store,
        queue,
        b,
        sofia,
    }
}

fn envelope(e: &Env, from: &str, rcpts: &[&str]) -> Envelope {
    Envelope {
        session_id: "s1".into(),
        peer: "198.51.100.7".parse().unwrap(),
        helo: "laptop".into(),
        esmtp: true,
        tls: Some("TLSv1.3 TLS13_AES_256_GCM_SHA384".into()),
        mail_from: if from.is_empty() {
            Path::Null
        } else {
            Path::Address(addr(from))
        },
        params: MailParams::default(),
        rcpts: rcpts
            .iter()
            .map(|r| Recipient {
                address: addr(r),
                account: None,
            })
            .collect(),
        auth: Some(Authenticated {
            account: e.sofia,
            login: "sofia@correo.test".into(),
        }),
    }
}

#[tokio::test]
async fn authentication_and_brute_force_block() {
    let e = env().await;
    let ip = "198.51.100.7".parse().unwrap();
    let ok =
        e.b.authenticate(ip, "sofia@correo.test", "clave buena")
            .await
            .unwrap();
    assert_eq!(ok.account, e.sofia);
    assert_eq!(
        e.b.authenticate(ip, "sofia@correo.test", "mala")
            .await
            .unwrap_err()
            .code,
        535
    );
    assert_eq!(
        e.b.authenticate(ip, "nadie@correo.test", "x")
            .await
            .unwrap_err()
            .code,
        535
    );
    let mut last = 0;
    for _ in 0..20 {
        last =
            e.b.authenticate(ip, "sofia@correo.test", "mala")
                .await
                .unwrap_err()
                .code;
    }
    assert_eq!(last, 454, "tras muchos fallos se bloquea");
    assert_eq!(
        e.b.authenticate(ip, "sofia@correo.test", "clave buena")
            .await
            .unwrap_err()
            .code,
        454,
        "bloqueado aunque la clave sea buena"
    );
}

#[tokio::test]
async fn a_user_cannot_send_as_another_account() {
    let e = env().await;
    for own in [
        "sofia@correo.test",
        "ventas@correo.test",
        "sofia+facturas@correo.test",
        "sofia@correo.example",
        "SOFIA@CORREO.TEST",
    ] {
        assert!(e.b.mail(&envelope(&e, own, &[])).await.is_ok(), "{own}");
    }
    for other in [
        "ana@otro.test",
        "alguien@gmail.test",
        "nadie@correo.test",
        "",
    ] {
        let r = e.b.mail(&envelope(&e, other, &[])).await.unwrap_err();
        assert_eq!((r.code, r.enhanced), (553, "5.7.1"), "{other}");
    }
    // Sobre propio pero cabecera From ajena: rechazado y nada en cola.
    let env_ok = envelope(&e, "sofia@correo.test", &["x@remoto.test"]);
    for from in [
        "From: ana@otro.test",
        "From: Sofia <sofia@correo.test>, Ana <ana@otro.test>",
        "Subject: sin from",
    ] {
        let r =
            e.b.deliver(
                &env_ok,
                format!("{from}\r\nSubject: x\r\n\r\nhola\r\n").into_bytes(),
            )
            .await;
        assert_eq!((r.code, r.enhanced), (550, "5.7.1"), "{from}");
    }
    let r =
        e.b.deliver(
            &env_ok,
            b"From: sofia@correo.test\r\nSender: ana@otro.test\r\n\r\nx\r\n".to_vec(),
        )
        .await;
    assert_eq!(r.code, 550);
    assert!(e.queue.pending().unwrap().is_empty());
}

#[tokio::test]
async fn delivery_signs_adds_ids_and_routes_by_destination() {
    let e = env().await;
    let env1 = envelope(
        &e,
        "sofia@correo.test",
        &["x@remoto.test", "ana@otro.test", "y@remoto.test"],
    );
    let body =
        b"From: Sofia <sofia@correo.test>\r\nTo: x@remoto.test\r\nSubject: hola\r\n\r\ncuerpo\r\n"
            .to_vec();
    let r = e.b.deliver(&env1, body.clone()).await;
    assert_eq!(r.code, 250, "{r:?}");
    let p = e.queue.pending().unwrap();
    assert_eq!(p.len(), 2);
    let jobs = e.queue.due(10).unwrap();
    let remote = jobs.iter().find(|j| j.route == "proveedor").unwrap();
    let local = jobs.iter().find(|j| j.route == "local").unwrap();
    assert_eq!(remote.rcpts, vec!["x@remoto.test", "y@remoto.test"]);
    assert_eq!(local.rcpts, vec!["ana@otro.test"]);
    assert_eq!(remote.body, local.body);
    assert_eq!(remote.sender.as_deref(), Some("sofia@correo.test"));
    let text = String::from_utf8(remote.body.clone()).unwrap();
    assert!(text.starts_with("DKIM-Signature: "), "{text}");
    assert!(text.contains("d=correo.test"));
    assert!(text.contains("Received: by mx.correo.test (quantum-mail) with ESMTPSA id s1"));
    assert!(
        !text.contains("198.51.100.7"),
        "la IP del cliente no sale en el correo"
    );
    assert!(text.contains("\r\nMessage-ID: <"));
    assert!(text.contains("\r\nDate: "));
    assert!(text.ends_with("\r\n\r\ncuerpo\r\n"));
}

#[tokio::test]
async fn sender_domain_picks_the_relay() {
    let e = env().await;
    // ana@otro.test no es de la cuenta de sofia, así que se prueba la tabla de rutas directamente.
    let routes = {
        let mut r = Routes::default();
        r.set("*", "proveedor");
        r.set("otro.test", "proveedor-otro");
        r
    };
    assert_eq!(
        routes.for_sender("ana@otro.test"),
        Some("proveedor-otro".into())
    );
    assert_eq!(
        routes.for_sender("sofia@correo.test"),
        Some("proveedor".into())
    );
    assert_eq!(Routes::default().for_sender("sofia@correo.test"), None);
    let _ = e;
}

#[tokio::test]
async fn local_transport_appends_to_inbox_and_rejects_unknown_mailboxes() {
    let e = env().await;
    let t = LocalTransport::new(e.store.clone());
    let job = Job {
        id: "q1".into(),
        route: "local".into(),
        sender: None,
        rcpts: vec![
            "ana@otro.test".into(),
            "nadie@otro.test".into(),
            "SOFIA+x@correo.example".into(),
        ],
        body: b"From: MAILER-DAEMON@mx.correo.test\r\nSubject: aviso\r\n\r\nx\r\n".to_vec(),
        created: 0,
    };
    let out = t.send(&job).await.unwrap();
    assert!(matches!(&out[0], Outcome::Delivered(_)), "{out:?}");
    assert!(
        matches!(&out[1], Outcome::Permanent(r) if r.starts_with("550 5.1.1")),
        "{out:?}"
    );
    assert!(matches!(&out[2], Outcome::Delivered(_)), "{out:?}");
    let (ana, sofia) = e
        .store
        .read(|c| {
            let a = queries::account_by_address(c, "ana@otro.test")?.unwrap().id;
            let ia = queries::mailbox_by_name(c, a, "INBOX")?.unwrap();
            let ij = queries::mailbox_by_name(c, e.sofia, "INBOX")?.unwrap();
            Ok((
                queries::mailbox_entries(c, ia.id)?.len(),
                queries::mailbox_entries(c, ij.id)?.len(),
            ))
        })
        .unwrap();
    assert_eq!((ana, sofia), (1, 1));
    let e1 = e.store.read(|c| {
        let a = queries::account_by_address(c, "ana@otro.test")?.unwrap().id;
        let ia = queries::mailbox_by_name(c, a, "INBOX")?.unwrap();
        Ok(queries::mailbox_entries(c, ia.id)?[0].clone())
    });
    let blob = e.store.blobs().get(&e1.unwrap().blob).unwrap();
    assert!(
        blob.starts_with(b"Return-Path: <>\r\n"),
        "{}",
        String::from_utf8_lossy(&blob)
    );
}
