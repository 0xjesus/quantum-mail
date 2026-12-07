use qm_auth::{AuthError, authenticate, hash_password, needs_rehash};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::EmailAddress;

fn setup(hash: &str) -> (tempfile::TempDir, Store) {
    let d = tempfile::tempdir().unwrap();
    let s = Store::open(
        d.path(),
        StoreOptions {
            sync: false,
            readers: 2,
        },
    )
    .unwrap();
    let hash = hash.to_string();
    s.write_blocking(move |tx| {
        tx.add_domain("midominio.example")?;
        let a = EmailAddress::parse("sofia@midominio.example").unwrap();
        let id = tx.create_account(&a, Role::User, None)?;
        tx.set_password(&a, &hash)?;
        tx.set_credential(id, "app", "telefono", &hash_password("clave-de-app"))?;
        Ok(())
    })
    .unwrap();
    (d, s)
}

#[test]
fn correct_password_returns_the_account() {
    let (_d, s) = setup(&hash_password("secreta"));
    let id = authenticate(&s, "Sofia@MIDOMINIO.example", "secreta").unwrap();
    let acc = s.read(|c| queries::account(c, id)).unwrap().unwrap();
    assert_eq!(acc.address, "sofia@midominio.example");
}

#[test]
fn wrong_password_and_unknown_user_give_the_same_error() {
    let (_d, s) = setup(&hash_password("secreta"));
    assert_eq!(
        authenticate(&s, "sofia@midominio.example", "mala"),
        Err(AuthError::Invalid)
    );
    assert_eq!(
        authenticate(&s, "nadie@midominio.example", "secreta"),
        Err(AuthError::Invalid)
    );
    assert_eq!(
        authenticate(&s, "no es correo", "secreta"),
        Err(AuthError::Invalid)
    );
}

#[test]
fn app_passwords_also_work() {
    let (_d, s) = setup(&hash_password("secreta"));
    assert!(authenticate(&s, "sofia@midominio.example", "clave-de-app").is_ok());
}

#[test]
fn legacy_hash_is_rewritten_as_argon2id_after_a_correct_login() {
    // {SSHA} de "contraseña-de-prueba-1" generado con Python (vectors/hashes.tsv).
    let legacy = "{SSHA}xvNNXJD+SohYt1rmpM4uc7XA/5FzYWwtZGUtbGRhcA==";
    let (_d, s) = setup(legacy);
    assert!(authenticate(&s, "sofia@midominio.example", "contraseña-de-prueba-1").is_ok());
    let acc = s
        .read(|c| queries::account_by_address(c, "sofia@midominio.example"))
        .unwrap()
        .unwrap();
    let creds = s.read(|c| queries::credentials(c, acc.id)).unwrap();
    let pw = creds.iter().find(|c| c.kind == "password").unwrap();
    assert!(pw.hash.starts_with("$argon2id$"), "{}", pw.hash);
    assert!(!needs_rehash(&pw.hash));
    assert!(authenticate(&s, "sofia@midominio.example", "contraseña-de-prueba-1").is_ok());
}
