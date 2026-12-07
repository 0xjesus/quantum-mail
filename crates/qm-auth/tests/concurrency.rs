//! Las verificaciones de contraseña (argon2id usa 19 MiB cada una) nunca corren más de
//! `MAX_CONCURRENT_VERIFICATIONS` a la vez, aunque lleguen muchos inicios de sesión juntos.
use qm_store::{Role, Store, StoreOptions};
use qm_types::EmailAddress;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_logins_are_bounded() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::open(
        d.path(),
        StoreOptions {
            sync: false,
            readers: 2,
        },
    )
    .unwrap();
    let h = qm_auth::hash_password("clave");
    store
        .write(move |tx| {
            tx.add_domain("correo.test")?;
            let a = EmailAddress::parse("sofia@correo.test").unwrap();
            tx.create_account(&a, Role::User, None)?;
            tx.set_password(&a, &h)
        })
        .await
        .unwrap();
    let peak = Arc::new(AtomicUsize::new(0));
    let probe = {
        let peak = peak.clone();
        tokio::spawn(async move {
            loop {
                peak.fetch_max(qm_auth::verifications_in_progress(), Ordering::Relaxed);
                tokio::time::sleep(std::time::Duration::from_micros(200)).await;
            }
        })
    };
    let tasks: Vec<_> = (0..12)
        .map(|i| {
            let s = store.clone();
            tokio::spawn(async move {
                let pw = if i % 2 == 0 { "clave" } else { "mala" };
                qm_auth::authenticate_async(&s, "sofia@correo.test", pw).await
            })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        if t.await.unwrap().is_ok() {
            ok += 1;
        }
    }
    probe.abort();
    assert_eq!(ok, 6);
    let p = peak.load(Ordering::Relaxed);
    assert!(
        (1..=qm_auth::MAX_CONCURRENT_VERIFICATIONS).contains(&p),
        "pico {p}"
    );
}
