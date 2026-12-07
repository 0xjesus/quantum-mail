use qm_store::{Role, Store, StoreError, StoreOptions, queries};
use qm_types::{EmailAddress, Flag, FlagSet, Uid};

fn addr(s: &str) -> EmailAddress {
    EmailAddress::parse(s).unwrap()
}

fn open(dir: &std::path::Path) -> Store {
    Store::open(dir, StoreOptions::default()).unwrap()
}

fn setup() -> (tempfile::TempDir, Store) {
    let d = tempfile::tempdir().unwrap();
    let s = open(d.path());
    s.write_blocking(|tx| {
        tx.add_domain("midominio.example")?;
        tx.add_domain("segundo.example")?;
        tx.add_domain_alias("inbox.segundo.example", "segundo.example")?;
        tx.create_account(&addr("sofia@midominio.example"), Role::User, Some(2 << 30))?;
        tx.create_account(&addr("dario@segundo.example"), Role::User, None)?;
        tx.add_alias(
            &addr("postmaster@midominio.example"),
            &addr("sofia@midominio.example"),
        )?;
        Ok(())
    })
    .unwrap();
    (d, s)
}

fn msg(i: usize) -> Vec<u8> {
    format!("From: a@b.test\r\nSubject: m{i}\r\n\r\ncuerpo {i}\r\n").into_bytes()
}

#[test]
fn new_account_gets_the_six_standard_folders() {
    let (_d, s) = setup();
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let boxes = s.read(|c| queries::list_mailboxes(c, acc.id)).unwrap();
    let names: Vec<(String, Option<String>)> = boxes
        .iter()
        .map(|m| (m.name.clone(), m.special_use.clone()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("Archive".into(), Some("\\Archive".into())),
            ("Deleted Items".into(), Some("\\Trash".into())),
            ("Drafts".into(), Some("\\Drafts".into())),
            ("INBOX".into(), None),
            ("Junk Mail".into(), Some("\\Junk".into())),
            ("Sent Items".into(), Some("\\Sent".into())),
        ]
    );
    assert!(
        boxes
            .iter()
            .all(|m| m.uidvalidity > 0 && m.uidnext == 1 && m.subscribed)
    );
}

#[test]
fn account_rules_unknown_domain_and_duplicates() {
    let (_d, s) = setup();
    let e = s.write_blocking(|tx| tx.create_account(&addr("x@nolocal.test"), Role::User, None));
    assert!(matches!(e, Err(StoreError::NotFound(_))), "{e:?}");
    let e = s
        .write_blocking(|tx| tx.create_account(&addr("SOFIA@midominio.example"), Role::User, None));
    assert!(matches!(e, Err(StoreError::Conflict(_))), "{e:?}");
    let e = s.write_blocking(|tx| {
        tx.add_alias(
            &addr("sofia@midominio.example"),
            &addr("dario@segundo.example"),
        )
    });
    assert!(matches!(e, Err(StoreError::Conflict(_))), "{e:?}");
}

#[test]
fn recipients_resolve_through_aliases_subaddresses_and_domain_aliases() {
    let (_d, s) = setup();
    let sofia = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap()
        .id;
    let dog = s
        .read(|c| queries::account_by_address(c, "dario@segundo.example"))
        .unwrap()
        .unwrap()
        .id;
    let r = |a: &str| s.read(|c| queries::resolve_recipient(c, &addr(a))).unwrap();
    assert_eq!(r("sofia@midominio.example"), Some(sofia));
    assert_eq!(r("Sofia@MIDOMINIO.EXAMPLE"), Some(sofia));
    assert_eq!(r("sofia+tienda@midominio.example"), Some(sofia));
    assert_eq!(r("postmaster@midominio.example"), Some(sofia));
    assert_eq!(r("postmaster+x@midominio.example"), Some(sofia));
    assert_eq!(r("dario@inbox.segundo.example"), Some(dog));
    assert_eq!(r("nadie@midominio.example"), None);
    assert_eq!(r("sofia@externo.example"), None);
    assert!(
        s.read(|c| queries::is_local_domain(c, "inbox.segundo.example"))
            .unwrap()
    );
    assert!(
        !s.read(|c| queries::is_local_domain(c, "externo.example"))
            .unwrap()
    );
}

#[test]
fn appends_get_increasing_uids_and_modseqs_and_survive_reopen() {
    let d = tempfile::tempdir().unwrap();
    {
        let s = open(d.path());
        s.write_blocking(|tx| {
            tx.add_domain("midominio.example")?;
            tx.create_account(&addr("sofia@midominio.example"), Role::User, None)?;
            Ok(())
        })
        .unwrap();
        let acc = s
            .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
            .unwrap()
            .unwrap();
        let inbox = s
            .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
            .unwrap()
            .unwrap();
        let mut last = (0u32, 0u64);
        for i in 0..5 {
            let r = s
                .append_bytes(
                    acc.id,
                    inbox.id,
                    &msg(i),
                    1_700_000_000 + i as i64,
                    FlagSet::new(),
                )
                .unwrap();
            assert!(r.uid.0 > last.0 && r.modseq.0 > last.1);
            last = (r.uid.0, r.modseq.0);
        }
        let mb = s.read(|c| queries::mailbox(c, inbox.id)).unwrap().unwrap();
        assert_eq!(mb.uidnext, 6);
        assert_eq!(mb.highestmodseq, last.1);
    }
    let s = open(d.path());
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let inbox = s
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    let entries = s.read(|c| queries::mailbox_entries(c, inbox.id)).unwrap();
    assert_eq!(entries.len(), 5);
    assert_eq!(s.blobs().get(&entries[3].blob).unwrap(), msg(3));
    assert_eq!(entries[3].size, msg(3).len() as u64);
}

#[test]
fn flags_expunge_and_uids_are_never_reused() {
    let (_d, s) = setup();
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let inbox = s
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    for i in 0..3 {
        s.append_bytes(acc.id, inbox.id, &msg(i), 0, FlagSet::new())
            .unwrap();
    }
    let before = s
        .read(|c| queries::mailbox(c, inbox.id))
        .unwrap()
        .unwrap()
        .highestmodseq;
    let changed = s
        .write_blocking(move |tx| {
            tx.store_flags(
                inbox.id,
                &[Uid(2)],
                qm_store::FlagMode::Add,
                &FlagSet::from_flags([Flag::Seen]),
            )
        })
        .unwrap();
    assert_eq!(changed.len(), 1);
    assert!(changed[0].1.0 > before);
    let again = s
        .write_blocking(move |tx| {
            tx.store_flags(
                inbox.id,
                &[Uid(2)],
                qm_store::FlagMode::Add,
                &FlagSet::from_flags([Flag::Seen]),
            )
        })
        .unwrap();
    assert!(again.is_empty(), "sin cambios no debe subir MODSEQ");
    let gone = s
        .write_blocking(move |tx| tx.expunge(inbox.id, &[Uid(3)]))
        .unwrap();
    assert_eq!(gone, vec![Uid(3)]);
    let r = s
        .append_bytes(acc.id, inbox.id, &msg(9), 0, FlagSet::new())
        .unwrap();
    assert_eq!(r.uid, Uid(4));
    let e = s.read(|c| queries::mailbox_entries(c, inbox.id)).unwrap();
    assert_eq!(e.iter().map(|x| x.uid.0).collect::<Vec<_>>(), vec![1, 2, 4]);
    assert!(e[1].flags.contains(&Flag::Seen));
}

#[test]
fn copy_and_move_between_folders() {
    let (_d, s) = setup();
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let inbox = s
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    let arch = s
        .read(|c| queries::mailbox_by_name(c, acc.id, "Archive"))
        .unwrap()
        .unwrap();
    s.append_bytes(
        acc.id,
        inbox.id,
        &msg(1),
        0,
        FlagSet::from_flags([Flag::Flagged]),
    )
    .unwrap();
    s.append_bytes(acc.id, inbox.id, &msg(2), 0, FlagSet::new())
        .unwrap();
    let copied = s
        .write_blocking(move |tx| tx.copy(inbox.id, &[Uid(1)], arch.id))
        .unwrap();
    assert_eq!(copied, vec![(Uid(1), Uid(1))]);
    let moved = s
        .write_blocking(move |tx| tx.move_messages(inbox.id, &[Uid(2)], arch.id))
        .unwrap();
    assert_eq!(moved, vec![(Uid(2), Uid(2))]);
    let a = s.read(|c| queries::mailbox_entries(c, arch.id)).unwrap();
    assert_eq!(a.len(), 2);
    assert!(a[0].flags.contains(&Flag::Flagged));
    let i = s.read(|c| queries::mailbox_entries(c, inbox.id)).unwrap();
    assert_eq!(i.iter().map(|x| x.uid.0).collect::<Vec<_>>(), vec![1]);
}

#[test]
fn mailbox_create_rename_with_children_and_delete() {
    let (_d, s) = setup();
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap()
        .id;
    s.write_blocking(move |tx| {
        tx.create_mailbox(acc, "Proyectos", None)?;
        tx.create_mailbox(acc, "Proyectos/Mail", None)?;
        Ok(())
    })
    .unwrap();
    let e = s.write_blocking(move |tx| tx.create_mailbox(acc, "proyectos", None).map(|_| ()));
    assert!(matches!(e, Err(StoreError::Conflict(_))), "{e:?}");
    s.write_blocking(move |tx| tx.rename_mailbox(acc, "Proyectos", "Trabajo"))
        .unwrap();
    let names: Vec<String> = s
        .read(|c| queries::list_mailboxes(c, acc))
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert!(names.contains(&"Trabajo".to_string()) && names.contains(&"Trabajo/Mail".to_string()));
    assert!(!names.iter().any(|n| n.starts_with("Proyectos")));
    let e = s.write_blocking(move |tx| tx.delete_mailbox(acc, "INBOX"));
    assert!(matches!(e, Err(StoreError::Invalid(_))), "{e:?}");
    s.write_blocking(move |tx| tx.delete_mailbox(acc, "Trabajo/Mail"))
        .unwrap();
    assert!(
        s.read(|c| queries::mailbox_by_name(c, acc, "Trabajo/Mail"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn deleting_the_database_and_reopening_rebuilds_an_identical_one() {
    let d = tempfile::tempdir().unwrap();
    let before = {
        let s = open(d.path());
        s.write_blocking(|tx| {
            tx.add_domain("midominio.example")?;
            tx.create_account(&addr("sofia@midominio.example"), Role::User, None)?;
            tx.create_account(&addr("ramiro@midominio.example"), Role::User, None)?;
            tx.add_alias(
                &addr("abuse@midominio.example"),
                &addr("sofia@midominio.example"),
            )?;
            tx.set_password(
                &addr("sofia@midominio.example"),
                "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA",
            )?;
            Ok(())
        })
        .unwrap();
        let acc = s
            .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
            .unwrap()
            .unwrap();
        let inbox = s
            .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
            .unwrap()
            .unwrap();
        for i in 0..20 {
            s.append_bytes(acc.id, inbox.id, &msg(i), i as i64, FlagSet::new())
                .unwrap();
        }
        s.write_blocking(move |tx| tx.expunge(inbox.id, &[Uid(5), Uid(7)]).map(|_| ()))
            .unwrap();
        s.write_blocking(move |tx| {
            tx.store_flags(
                inbox.id,
                &[Uid(1), Uid(2)],
                qm_store::FlagMode::Replace,
                &FlagSet::parse("\\Seen $Etiqueta"),
            )
            .map(|_| ())
        })
        .unwrap();
        s.read(queries::canonical_dump).unwrap()
    };
    for f in ["index.db", "index.db-wal", "index.db-shm"] {
        let _ = std::fs::remove_file(d.path().join(f));
    }
    let s = open(d.path());
    let after = s.read(queries::canonical_dump).unwrap();
    assert_eq!(before, after);
    assert!(before.contains("$Etiqueta"));
}

#[test]
fn concurrent_async_appends_get_unique_uids() {
    let (_d, s) = setup();
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let inbox = s
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .build()
        .unwrap();
    let uids = rt.block_on(async {
        let mut hs = Vec::new();
        for i in 0..64 {
            let s = s.clone();
            hs.push(tokio::spawn(async move {
                s.append_bytes_async(acc.id, inbox.id, msg(i), 0, FlagSet::new())
                    .await
                    .unwrap()
                    .uid
                    .0
            }));
        }
        let mut v = Vec::new();
        for h in hs {
            v.push(h.await.unwrap());
        }
        v
    });
    let mut sorted = uids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, (1..=64).collect::<Vec<u32>>());
}

#[test]
fn quota_usage_and_account_removal_cascade() {
    let (_d, s) = setup();
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let inbox = s
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    s.append_bytes(acc.id, inbox.id, &msg(1), 0, FlagSet::new())
        .unwrap();
    assert_eq!(
        s.read(|c| queries::account_usage(c, acc.id)).unwrap(),
        msg(1).len() as u64
    );
    s.write_blocking(|tx| tx.remove_account(&addr("sofia@midominio.example")))
        .unwrap();
    assert!(
        s.read(|c| queries::account_by_address(c, "sofia@midominio.example"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        s.read(|c| queries::resolve_recipient(c, &addr("postmaster@midominio.example")))
            .unwrap(),
        None
    );
    assert!(
        s.read(|c| queries::list_mailboxes(c, acc.id))
            .unwrap()
            .is_empty()
    );
    s.write_blocking(|tx| {
        tx.create_account(&addr("sofia@midominio.example"), Role::User, None)
            .map(|_| ())
    })
    .unwrap();
}

#[test]
fn failed_command_in_a_batch_does_not_leave_partial_changes() {
    let (_d, s) = setup();
    let e = s.write_blocking(|tx| {
        tx.add_domain("nuevo.test")?;
        tx.create_account(&addr("sofia@midominio.example"), Role::User, None)?; // conflicto
        Ok(())
    });
    assert!(e.is_err());
    assert!(
        !s.read(|c| queries::is_local_domain(c, "nuevo.test"))
            .unwrap()
    );
    // y el almacén sigue funcionando
    s.write_blocking(|tx| tx.add_domain("nuevo.test")).unwrap();
}

#[test]
fn a_second_open_of_the_same_directory_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let opts = || StoreOptions {
        sync: false,
        ..Default::default()
    };
    let s = Store::open(d.path(), opts()).unwrap();
    assert!(matches!(
        Store::open(d.path(), opts()),
        Err(qm_store::StoreError::Locked)
    ));
    assert!(matches!(
        Store::rebuild(d.path(), opts()),
        Err(qm_store::StoreError::Locked)
    ));
    assert!(d.path().join("qm.db").exists() || d.path().read_dir().unwrap().count() > 0);
    drop(s);
    assert!(Store::open(d.path(), opts()).is_ok(), "al cerrar se libera");
}

#[test]
fn settings_are_journaled_and_survive_a_rebuild() {
    let (d, s) = setup();
    s.write_blocking(|tx| {
        tx.set_setting("route:midominio.example", "proveedor")?;
        tx.set_setting("route:*", "proveedor")?;
        tx.set_setting("relay:proveedor", "{\"host\":\"a\"}")?;
        tx.set_setting("route:midominio.example", "local")?;
        tx.set_setting("route:segundo.example", "x")?;
        tx.remove_setting("route:segundo.example")?;
        Ok(())
    })
    .unwrap();
    let check = |s: &Store| {
        s.read(|c| {
            assert_eq!(
                queries::setting(c, "route:midominio.example")?.as_deref(),
                Some("local")
            );
            assert_eq!(queries::setting(c, "route:segundo.example")?, None);
            let routes = queries::settings_with_prefix(c, "route:")?;
            assert_eq!(
                routes,
                vec![
                    ("route:*".to_string(), "proveedor".to_string()),
                    ("route:midominio.example".to_string(), "local".to_string())
                ]
            );
            Ok(())
        })
        .unwrap()
    };
    check(&s);
    drop(s);
    std::fs::remove_file(d.path().join("index.db")).unwrap();
    check(&open(d.path()));
}

#[test]
fn committed_changes_are_announced_per_mailbox() {
    let (_d, s) = setup();
    let a = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let inbox = s
        .read(|c| queries::mailbox_by_name(c, a.id, "INBOX"))
        .unwrap()
        .unwrap();
    let archive = s
        .read(|c| queries::mailbox_by_name(c, a.id, "Archive"))
        .unwrap()
        .unwrap();
    let mut rx = s.subscribe();
    s.append_bytes(a.id, inbox.id, &msg(1), 1, FlagSet::new())
        .unwrap();
    assert_eq!(rx.try_recv().unwrap(), inbox.id);
    s.write_blocking(move |tx| tx.move_messages(inbox.id, &[Uid(1)], archive.id))
        .unwrap();
    let mut got = vec![rx.try_recv().unwrap(), rx.try_recv().unwrap()];
    got.sort();
    assert_eq!(
        got,
        vec![inbox.id.min(archive.id), inbox.id.max(archive.id)]
    );
    // Una orden que falla no avisa nada.
    assert!(
        s.write_blocking(move |tx| tx.store_flags(
            qm_types::MailboxId(999),
            &[Uid(1)],
            qm_store::FlagMode::Add,
            &FlagSet::new()
        ))
        .is_err()
    );
    assert!(rx.try_recv().is_err());
}
