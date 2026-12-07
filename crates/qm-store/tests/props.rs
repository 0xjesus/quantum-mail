//! Propiedades: UID estrictamente creciente y nunca reutilizado, MODSEQ monótono,
//! y la base reconstruida desde la bitácora es idéntica. 10 000 casos.
use proptest::prelude::*;
use qm_store::{FlagMode, Role, Store, StoreOptions, queries};
use qm_types::{EmailAddress, Flag, FlagSet, MailboxId, Uid};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone)]
enum Step {
    Append(usize),
    Flags(usize, usize, u8, u8),
    Expunge(usize, usize),
    Copy(usize, usize, usize),
    Move(usize, usize, usize),
    Reopen,
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (0..3usize).prop_map(Step::Append),
        3 => (0..3usize, any::<usize>(), 0..3u8, 0..16u8).prop_map(|(m, p, mode, f)| Step::Flags(m, p, mode, f)),
        2 => (0..3usize, any::<usize>()).prop_map(|(m, p)| Step::Expunge(m, p)),
        1 => (0..3usize, any::<usize>(), 0..3usize).prop_map(|(a, p, b)| Step::Copy(a, p, b)),
        1 => (0..3usize, any::<usize>(), 0..3usize).prop_map(|(a, p, b)| Step::Move(a, p, b)),
        1 => Just(Step::Reopen),
    ]
}

fn flagset(bits: u8) -> FlagSet {
    let all = [
        Flag::Seen,
        Flag::Flagged,
        Flag::Deleted,
        Flag::Keyword("$Etiqueta".into()),
    ];
    FlagSet::from_flags(
        all.into_iter()
            .enumerate()
            .filter(|(i, _)| bits & (1 << i) != 0)
            .map(|x| x.1),
    )
}

fn opts() -> StoreOptions {
    StoreOptions {
        sync: false,
        readers: 1,
    }
}

struct Seen {
    max_uid: u32,
    present: BTreeSet<u32>,
    highest: u64,
}

fn check(
    s: &Store,
    boxes: &[MailboxId],
    seen: &mut HashMap<MailboxId, Seen>,
    changed: &[MailboxId],
) -> Result<(), TestCaseError> {
    for &b in boxes {
        let mb = s.read(|c| queries::mailbox(c, b)).unwrap().unwrap();
        let entries = s.read(|c| queries::mailbox_entries(c, b)).unwrap();
        let st = seen.entry(b).or_insert(Seen {
            max_uid: 0,
            present: BTreeSet::new(),
            highest: mb.highestmodseq,
        });
        let uids: Vec<u32> = entries.iter().map(|e| e.uid.0).collect();
        prop_assert!(
            uids.windows(2).all(|w| w[0] < w[1]),
            "UID no crecientes: {uids:?}"
        );
        for &u in &uids {
            prop_assert!(u < mb.uidnext, "uid {u} >= uidnext {}", mb.uidnext);
        }
        // Todo UID que aparece debe ser mayor que cualquiera asignado antes en esta carpeta.
        for &u in &uids {
            if !st.present.contains(&u) {
                prop_assert!(
                    u > st.max_uid,
                    "UID {u} reutilizado (máximo previo {})",
                    st.max_uid
                );
            }
        }
        prop_assert!(mb.uidnext > st.max_uid, "uidnext retrocedió");
        st.max_uid = st
            .max_uid
            .max(mb.uidnext - 1)
            .max(uids.iter().copied().max().unwrap_or(0));
        st.present = uids.iter().copied().collect();
        prop_assert!(mb.highestmodseq >= st.highest, "HIGHESTMODSEQ bajó");
        if changed.contains(&b) {
            prop_assert!(
                mb.highestmodseq > st.highest,
                "un cambio no subió HIGHESTMODSEQ"
            );
        }
        for e in &entries {
            prop_assert!(e.modseq.0 <= mb.highestmodseq);
        }
        st.highest = mb.highestmodseq;
    }
    Ok(())
}

fn pick(s: &Store, b: MailboxId, p: usize) -> Option<Uid> {
    let e = s.read(|c| queries::mailbox_entries(c, b)).unwrap();
    if e.is_empty() {
        None
    } else {
        Some(e[p % e.len()].uid)
    }
}

proptest! {
    // 10 000 casos (criterio de la fase 1). QM_PROP_CASES permite bajar el número al probar mutaciones.
    #![proptest_config(ProptestConfig {
        cases: std::env::var("QM_PROP_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(10_000),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn uid_and_modseq_invariants_hold(steps in prop::collection::vec(step(), 1..30)) {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path(), opts()).unwrap();
        let acc = s.write_blocking(|tx| {
            tx.add_domain("midominio.example")?;
            tx.create_account(&EmailAddress::parse("sofia@midominio.example").unwrap(), Role::User, None)
        }).unwrap();
        let boxes: Vec<MailboxId> = ["INBOX", "Archive", "Drafts"].iter()
            .map(|n| s.read(|c| queries::mailbox_by_name(c, acc, n)).unwrap().unwrap().id).collect();
        let mut seen = HashMap::new();
        check(&s, &boxes, &mut seen, &[])?;
        for (i, st) in steps.iter().enumerate() {
            let mut changed = Vec::new();
            match *st {
                Step::Append(m) => {
                    let body = format!("Subject: {i}\r\n\r\n{i}\r\n");
                    s.append_bytes(acc, boxes[m], body.as_bytes(), i as i64, FlagSet::new()).unwrap();
                    changed.push(boxes[m]);
                }
                Step::Flags(m, p, mode, bits) => {
                    if let Some(u) = pick(&s, boxes[m], p) {
                        let mode = [FlagMode::Add, FlagMode::Remove, FlagMode::Replace][mode as usize];
                        let b = boxes[m];
                        let fs = flagset(bits);
                        let r = s.write_blocking(move |tx| tx.store_flags(b, &[u], mode, &fs)).unwrap();
                        if !r.is_empty() { changed.push(b); }
                    }
                }
                Step::Expunge(m, p) => {
                    if let Some(u) = pick(&s, boxes[m], p) {
                        let b = boxes[m];
                        s.write_blocking(move |tx| tx.expunge(b, &[u])).unwrap();
                        changed.push(b);
                    }
                }
                Step::Copy(a, p, b) | Step::Move(a, p, b) => {
                    if a != b
                        && let Some(u) = pick(&s, boxes[a], p) {
                            let (fa, fb) = (boxes[a], boxes[b]);
                            if matches!(st, Step::Copy(..)) {
                                s.write_blocking(move |tx| tx.copy(fa, &[u], fb)).unwrap();
                            } else {
                                s.write_blocking(move |tx| tx.move_messages(fa, &[u], fb)).unwrap();
                                changed.push(fa);
                            }
                            changed.push(fb);
                        }
                }
                Step::Reopen => {
                    drop(s);
                    s = Store::open(d.path(), opts()).unwrap();
                }
            }
            check(&s, &boxes, &mut seen, &changed)?;
        }
        let before = s.read(queries::canonical_dump).unwrap();
        drop(s);
        for f in ["index.db", "index.db-wal", "index.db-shm"] {
            let _ = std::fs::remove_file(d.path().join(f));
        }
        let s = Store::open(d.path(), opts()).unwrap();
        prop_assert_eq!(before, s.read(queries::canonical_dump).unwrap());
    }
}
