//! Durabilidad: 20 veces seguidas se lanza un escritor de 1 000 mensajes y se le mata con SIGKILL
//! a mitad de camino. Todo mensaje confirmado (ACK) debe estar, íntegro y una sola vez.
use qm_store::{Store, StoreOptions, queries};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

fn body(tag: &str) -> Vec<u8> {
    let mut b = format!("X-Torture-Tag: {tag}\r\nSubject: tortura {tag}\r\n\r\n").into_bytes();
    let seed = blake3::hash(tag.as_bytes());
    for i in 0..64 {
        b.extend_from_slice(format!("{}{i}\r\n", seed.to_hex()).as_bytes());
    }
    b
}

fn tag_of(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    s.lines()
        .next()
        .unwrap()
        .strip_prefix("X-Torture-Tag: ")
        .unwrap()
        .to_string()
}

#[test]
fn kill_9_during_writes_loses_nothing_confirmed_20_times_in_a_row() {
    let d = tempfile::tempdir().unwrap();
    let mut acked_total = 0usize;
    let mut rng = 0x9e3779b97f4a7c15u64;
    for run in 0..20 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let kill_after = 20 + (rng % 900) as usize;
        let mut child = Command::new(env!("CARGO_BIN_EXE_qm-store-torture"))
            .args([d.path().to_str().unwrap(), &format!("r{run}"), "1000", "8"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut acked = Vec::new();
        while acked.len() < kill_after {
            match lines.next() {
                Some(Ok(l)) => acked.push(l.strip_prefix("ACK ").unwrap().to_string()),
                _ => break,
            }
        }
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
        for l in lines.map_while(Result::ok) {
            acked.push(l.strip_prefix("ACK ").unwrap().to_string());
        }
        assert!(
            acked.len() < 1000,
            "el proceso terminó antes del SIGKILL (run {run})"
        );

        let s = Store::open(d.path(), StoreOptions::default()).unwrap();
        let integrity: String = s
            .read(|c| Ok(c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(integrity, "ok");
        let acc = s
            .read(|c| queries::account_by_address(c, "tortura@midominio.example"))
            .unwrap()
            .unwrap();
        let inbox = s
            .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
            .unwrap()
            .unwrap();
        let entries = s.read(|c| queries::mailbox_entries(c, inbox.id)).unwrap();
        let mut count: HashMap<String, usize> = HashMap::new();
        for e in &entries {
            let bytes = s.blobs().get(&e.blob).unwrap();
            assert!(s.blobs().verify(&e.blob).unwrap(), "cuerpo dañado");
            let tag = tag_of(&bytes);
            assert_eq!(bytes, body(&tag), "cuerpo distinto para {tag}");
            *count.entry(tag).or_default() += 1;
        }
        let dups: Vec<_> = count.iter().filter(|(_, n)| **n > 1).collect();
        assert!(dups.is_empty(), "duplicados: {dups:?}");
        let lost: Vec<_> = acked.iter().filter(|t| !count.contains_key(*t)).collect();
        assert!(
            lost.is_empty(),
            "run {run}: {} confirmados perdidos: {:?}",
            lost.len(),
            &lost[..lost.len().min(5)]
        );
        acked_total += acked.len();
        eprintln!(
            "run {run:2}: SIGKILL tras {kill_after:3} ACK; confirmados {:4}; en buzón {:5}; perdidos 0; duplicados 0",
            acked.len(),
            entries.len()
        );
    }
    eprintln!("total confirmados verificados: {acked_total}");
}
