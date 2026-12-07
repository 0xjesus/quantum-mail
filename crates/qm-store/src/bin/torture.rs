//! Escribe mensajes sin parar e imprime `ACK <etiqueta>` solo después de que cada uno está confirmado.
//! Lo usa la prueba de durabilidad, que lo mata con SIGKILL a mitad de camino.
//! Uso: qm-store-torture <dir> <run> <total> <hilos>
#![forbid(unsafe_code)]

use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::{EmailAddress, FlagSet};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Cuerpo determinista para una etiqueta: la prueba lo regenera y compara byte a byte.
pub fn body(tag: &str) -> Vec<u8> {
    let mut b = format!("X-Torture-Tag: {tag}\r\nSubject: tortura {tag}\r\n\r\n").into_bytes();
    let seed = blake3::hash(tag.as_bytes());
    for i in 0..64 {
        b.extend_from_slice(format!("{}{i}\r\n", seed.to_hex()).as_bytes());
    }
    b
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(&a[1]);
    let run = a[2].clone();
    let total: usize = a[3].parse().expect("total");
    let threads: usize = a[4].parse().expect("hilos");
    let store = Store::open(&dir, StoreOptions::default()).expect("abrir");
    let addr = EmailAddress::parse("tortura@midominio.example").unwrap();
    let acc = match store
        .read(|c| queries::account_by_address(c, &addr.canonical()))
        .unwrap()
    {
        Some(a) => a.id,
        None => {
            let addr2 = addr.clone();
            store
                .write_blocking(move |tx| {
                    if !queries::is_local_domain(tx.conn(), "midominio.example")? {
                        tx.add_domain("midominio.example")?;
                    }
                    tx.create_account(&addr2, Role::User, None)
                })
                .expect("cuenta")
        }
    };
    let inbox = store
        .read(|c| queries::mailbox_by_name(c, acc, "INBOX"))
        .unwrap()
        .unwrap()
        .id;
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= total {
                        break;
                    }
                    let tag = format!("{run}-{i}");
                    store
                        .append_bytes(acc, inbox, &body(&tag), 0, FlagSet::new())
                        .expect("append");
                    let mut out = std::io::stdout().lock();
                    writeln!(out, "ACK {tag}").unwrap();
                    out.flush().unwrap();
                }
            });
        }
    });
}
