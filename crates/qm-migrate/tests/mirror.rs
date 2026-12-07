//! Espejo, verificación y exportación contra un servidor IMAP real (el de quantum-mail) como origen.
use qm_imap::{Imap, ImapConfig, ImapListenOptions};
use qm_migrate::imap::{Credentials, connect};
use qm_migrate::state::State;
use qm_migrate::{SourceConfig, export, mirror, verify};
use qm_store::{FlagMode, Role, Store, StoreOptions, queries};
use qm_types::{EmailAddress, Flag, FlagSet, Uid};
use std::path::Path;

const USERS: [&str; 2] = ["sofia@correo.test", "ana@correo.test"];

fn open(dir: &Path) -> Store {
    Store::open(
        dir,
        StoreOptions {
            sync: false,
            readers: 4,
        },
    )
    .unwrap()
}

async fn accounts(store: &Store, password: bool) {
    let h = qm_auth::hash_password("clave del origen");
    store
        .write(move |tx| {
            tx.add_domain("correo.test")?;
            for a in USERS {
                let e = EmailAddress::parse(a).unwrap();
                tx.create_account(&e, Role::User, None)?;
                if password {
                    tx.set_password(&e, &h)?;
                }
            }
            Ok(())
        })
        .await
        .unwrap();
}

fn msg(i: usize, extra: &str) -> Vec<u8> {
    format!(
        "From: alguien{i}@remoto.test\r\nTo: sofia@correo.test\r\nSubject: mensaje {i} {extra}\r\nMessage-ID: <{i}.{extra}@remoto.test>\r\n\r\ncuerpo {i} con acentos: canción\r\n"
    )
    .into_bytes()
}

async fn put(store: &Store, account: &str, folder: &str, items: Vec<(Vec<u8>, i64, FlagSet)>) {
    let a = account.to_string();
    let f = folder.to_string();
    let (acc, mb) = store
        .read_async(move |c| {
            let acc = queries::account_by_address(c, &a)?.unwrap().id;
            Ok((acc, queries::mailbox_by_name(c, acc, &f)?.map(|m| m.id)))
        })
        .await
        .unwrap();
    let mb = match mb {
        Some(m) => m,
        None => {
            let f = folder.to_string();
            store
                .write(move |tx| {
                    let id = tx.create_mailbox(acc, &f, None)?;
                    tx.subscribe(id, true)?;
                    Ok(id)
                })
                .await
                .unwrap()
        }
    };
    let s = store.clone();
    tokio::task::spawn_blocking(move || s.import_batch(acc, mb, items).unwrap())
        .await
        .unwrap();
}

fn flags(v: &[&str]) -> FlagSet {
    FlagSet::from_flags(v.iter().filter_map(|s| Flag::parse(s)))
}

fn cfg(addr: std::net::SocketAddr, pw_file: &Path) -> SourceConfig {
    let text = format!(
        "host = \"127.0.0.1\"\nport = {}\ntls = \"none\"\npasswords_file = \"{}\"\n",
        addr.port(),
        pw_file.display()
    );
    toml::from_str(&text).unwrap()
}

async fn mirror_all(target: &Store, state: &State, c: &SourceConfig) -> mirror::Stats {
    let creds = Credentials::load(c).unwrap();
    let mut total = mirror::Stats::default();
    for a in USERS {
        let mut s = connect(c, &creds, a).await.unwrap();
        total += mirror::mirror_account(target, state, &mut s, a)
            .await
            .unwrap();
        s.logout().await.unwrap();
    }
    total
}

async fn verify_all(dir: &Path, c: &SourceConfig) -> Vec<verify::AccountReport> {
    let creds = Credentials::load(c).unwrap();
    let db = qm_store::open_read_only(dir).unwrap();
    let mut out = Vec::new();
    for a in USERS {
        let mut s = connect(c, &creds, a).await.unwrap();
        out.push(
            verify::verify_account(&db, &dir.join("blobs"), &mut s, a)
                .await
                .unwrap(),
        );
        s.logout().await.unwrap();
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn mirror_is_repeatable_verifies_and_exports_back() {
    let t = tempfile::tempdir().unwrap();
    let (sdir, tdir) = (t.path().join("origen"), t.path().join("destino"));
    let source = open(&sdir);
    accounts(&source, true).await;
    let target = open(&tdir);
    accounts(&target, false).await;

    // Origen: varias carpetas, banderas, palabras clave, nombres con acentos y jerarquía.
    let d0 = 1_790_000_000;
    put(
        &source,
        "sofia@correo.test",
        "INBOX",
        (0..120)
            .map(|i| {
                (
                    msg(i, "a"),
                    d0 + i as i64 * 3600,
                    if i % 3 == 0 {
                        flags(&["\\Seen"])
                    } else {
                        FlagSet::new()
                    },
                )
            })
            .collect(),
    )
    .await;
    put(
        &source,
        "sofia@correo.test",
        "Sent Items",
        (0..10)
            .map(|i| {
                (
                    msg(1000 + i, "s"),
                    d0 + i as i64,
                    flags(&["\\Seen", "$Etiqueta"]),
                )
            })
            .collect(),
    )
    .await;
    put(
        &source,
        "sofia@correo.test",
        "Envíos/2026",
        (0..5)
            .map(|i| (msg(2000 + i, "e"), d0, flags(&["\\Flagged"])))
            .collect(),
    )
    .await;
    // Dos mensajes idénticos (mismo cuerpo y fecha) en la misma carpeta: deben quedar dos.
    put(
        &source,
        "ana@correo.test",
        "INBOX",
        vec![
            (msg(7, "dup"), d0, FlagSet::new()),
            (msg(7, "dup"), d0, FlagSet::new()),
        ],
    )
    .await;

    let imap = Imap::new(
        source.clone(),
        ImapConfig {
            hostname: "origen.test".into(),
            allow_plaintext_auth: true,
            max_message_size: 1 << 20,
            ..Default::default()
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (_stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(qm_imap::serve(l, imap, ImapListenOptions::default(), rx));
    let pw = t.path().join("claves.tsv");
    std::fs::write(
        &pw,
        USERS.map(|a| format!("{a}\tclave del origen\n")).concat(),
    )
    .unwrap();
    let c = cfg(addr, &pw);
    let state = State::open(&tdir).unwrap();

    // 1. Primera pasada: todo llega.
    let st = mirror_all(&target, &state, &c).await;
    assert_eq!(st.added, 137, "{st:?}");
    for r in verify_all(&tdir, &c).await {
        assert!(r.ok(), "{r:#?}");
    }
    let jr = &verify_all(&tdir, &c).await[0];
    assert_eq!(jr.messages(), (135, 135));
    let names: Vec<_> = target
        .read(|c| {
            let a = queries::account_by_address(c, "sofia@correo.test")?
                .unwrap()
                .id;
            queries::list_mailboxes(c, a)
        })
        .unwrap()
        .into_iter()
        .filter(|m| m.subscribed)
        .map(|m| m.name)
        .collect();
    assert!(names.contains(&"Envíos/2026".to_string()), "{names:?}");

    // 2. Cambios en el origen: uno nuevo, banderas, uno borrado.
    put(
        &source,
        "sofia@correo.test",
        "INBOX",
        vec![(msg(500, "nuevo"), d0 + 999_999, FlagSet::new())],
    )
    .await;
    let s2 = source.clone();
    s2.write(|tx| {
        let a = queries::account_by_address(tx.conn(), "sofia@correo.test")?
            .unwrap()
            .id;
        let mb = queries::mailbox_by_name(tx.conn(), a, "INBOX")?.unwrap().id;
        tx.store_flags(
            mb,
            &[Uid(2), Uid(3)],
            FlagMode::Add,
            &flags(&["\\Answered", "Trabajo"]),
        )?;
        tx.expunge(mb, &[Uid(10)])?;
        Ok(())
    })
    .await
    .unwrap();
    let st = mirror_all(&target, &state, &c).await;
    assert_eq!((st.added, st.flags, st.removed), (1, 2, 1), "{st:?}");
    for r in verify_all(&tdir, &c).await {
        assert!(r.ok(), "{r:#?}");
    }

    // 3. Otra pasada sin cambios: no hace nada.
    let st = mirror_all(&target, &state, &c).await;
    assert_eq!(
        (st.added, st.flags, st.removed, st.adopted),
        (0, 0, 0, 0),
        "{st:?}"
    );

    // 4. Se pierde mirror.db: empareja por contenido y no duplica.
    drop(state);
    for f in ["mirror.db", "mirror.db-wal", "mirror.db-shm"] {
        let _ = std::fs::remove_file(tdir.join(f));
    }
    let state = State::open(&tdir).unwrap();
    let st = mirror_all(&target, &state, &c).await;
    assert_eq!((st.added, st.adopted), (0, 137), "{st:?}");
    for r in verify_all(&tdir, &c).await {
        assert!(r.ok(), "{r:#?}");
    }

    // 5. Algo cambia aquí y no allá: la verificación lo detecta.
    put(
        &target,
        "ana@correo.test",
        "INBOX",
        vec![(msg(9, "solo-aqui"), d0, FlagSet::new())],
    )
    .await;
    let r = &verify_all(&tdir, &c).await[1];
    assert!(!r.ok());
    assert_eq!(r.folders.iter().map(|f| f.extra.len()).sum::<usize>(), 1);

    // 6. Vuelta atrás: lo que llegó aquí después del espejo se copia al origen, una sola vez.
    put(
        &target,
        "sofia@correo.test",
        "Archive",
        vec![(msg(77, "post-corte"), d0 + 5, flags(&["\\Seen"]))],
    )
    .await;
    let creds = Credentials::load(&c).unwrap();
    let db = qm_store::open_read_only(&tdir).unwrap();
    let ro = State::open_read_only(&tdir).unwrap();
    let mut copied = 0;
    for _ in 0..2 {
        copied = 0;
        for a in USERS {
            let mut s = connect(&c, &creds, a).await.unwrap();
            let rep = export::export_account(&db, &tdir.join("blobs"), &ro, &mut s, a, false)
                .await
                .unwrap();
            copied += rep.copied.iter().map(|x| x.1).sum::<usize>();
            s.logout().await.unwrap();
        }
        if copied == 0 {
            break;
        }
        assert_eq!(copied, 2, "primera exportación");
    }
    assert_eq!(copied, 0, "la segunda exportación no copia nada");
    for r in verify_all(&tdir, &c).await {
        assert!(r.ok(), "{r:#?}");
    }
}
