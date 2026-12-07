#![no_main]
//! Sesión IMAP autenticada con bytes arbitrarios del cliente, sobre un almacén real con mensajes: sin pánicos, sin
//! cuelgues y con salida acotada.
use libfuzzer_sys::fuzz_target;
use qm_imap::{Imap, ImapConfig, Session};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::{AccountId, EmailAddress, FlagSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Env {
    _dir: tempfile::TempDir,
    imap: Arc<Imap>,
    account: AccountId,
    rt: tokio::runtime::Runtime,
}

fn env() -> &'static Env {
    static E: std::sync::OnceLock<Env> = std::sync::OnceLock::new();
    E.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreOptions { sync: false, readers: 2 }).unwrap();
        store
            .write_blocking(|tx| {
                tx.add_domain("correo.test")?;
                tx.create_account(&EmailAddress::parse("sofia@correo.test").unwrap(), Role::User, None)
                    .map(|_| ())
            })
            .unwrap();
        let acc = store.read(|c| queries::account_by_address(c, "sofia@correo.test")).unwrap().unwrap();
        let inbox = store.read(|c| queries::mailbox_by_name(c, acc.id, "INBOX")).unwrap().unwrap();
        let samples: [&[u8]; 3] = [
            b"From: a@b.test\r\nSubject: hola\r\n\r\ncuerpo\r\n",
            b"Subject: =?UTF-8?Q?a=C3=B1o?=\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nuno\r\n--x\r\nContent-Type: message/rfc822\r\n\r\nSubject: dentro\r\n\r\ndos\r\n--x--\r\n",
            b"sin cabeceras",
        ];
        for s in samples {
            store.append_bytes(acc.id, inbox.id, s, 1_700_000_000, FlagSet::new()).unwrap();
        }
        let imap = Imap::new(
            store,
            ImapConfig {
                hostname: "mx.correo.test".into(),
                max_message_size: 4096,
                login_timeout: Duration::from_millis(50),
                idle_timeout: Duration::from_millis(50),
                ..Default::default()
            },
        );
        Env { _dir: dir, imap, account: acc.id, rt }
    })
}

fuzz_target!(|input: &[u8]| {
    let e = env();
    e.rt.block_on(async {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let s = Session::new(server, e.imap.clone(), "192.0.2.1".parse().unwrap(), true, rx)
            .preauthenticated(e.account, "sofia@correo.test");
        let task = tokio::spawn(s.run());
        let mut out = Vec::new();
        let reader = async {
            let _ = client.write_all(b"s SELECT INBOX\r\n").await;
            let _ = client.write_all(input).await;
            let _ = client.write_all(b"\r\nz LOGOUT\r\n").await;
            let (mut r, _w) = tokio::io::split(client);
            let _ = r.read_to_end(&mut out).await;
        };
        let _ = tokio::time::timeout(Duration::from_secs(10), reader).await;
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("la sesión no terminó")
            .unwrap();
        // Solo FETCH de los mensajes de prueba puede crecer; nada crece sin tope con la entrada.
        assert!(out.len() <= 64 * 1024 + input.len() * 256, "{} bytes de salida", out.len());
    });
});
