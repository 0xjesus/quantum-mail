use qm_auth::vault::{MasterKey, SecretError};
use std::os::unix::fs::PermissionsExt;

#[test]
fn generate_writes_a_0600_file_and_refuses_to_overwrite() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("master.key");
    MasterKey::generate(&p).unwrap();
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(matches!(
        MasterKey::generate(&p),
        Err(SecretError::Exists(_))
    ));
}

#[test]
fn seal_and_open_round_trip_with_random_nonces() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("master.key");
    MasterKey::generate(&p).unwrap();
    let k = MasterKey::load(&p).unwrap();
    let a = k.seal("relay:proveedor", b"clave-de-relevo").unwrap();
    let b = k.seal("relay:proveedor", b"clave-de-relevo").unwrap();
    assert_ne!(a, b, "cada sellado usa un nonce nuevo");
    assert!(a.starts_with("qm1:"));
    assert!(!a.contains("clave"));
    assert_eq!(k.open("relay:proveedor", &a).unwrap(), b"clave-de-relevo");
}

#[test]
fn opening_fails_with_another_key_another_label_or_tampering() {
    let d = tempfile::tempdir().unwrap();
    let (p1, p2) = (d.path().join("1.key"), d.path().join("2.key"));
    MasterKey::generate(&p1).unwrap();
    MasterKey::generate(&p2).unwrap();
    let (k1, k2) = (MasterKey::load(&p1).unwrap(), MasterKey::load(&p2).unwrap());
    let s = k1.seal("dkim:midominio.example:ed", b"llave").unwrap();
    assert!(matches!(
        k2.open("dkim:midominio.example:ed", &s),
        Err(SecretError::Decrypt)
    ));
    assert!(matches!(
        k1.open("dkim:otro:ed", &s),
        Err(SecretError::Decrypt)
    ));
    let mut t = s.clone().into_bytes();
    let n = t.len() - 3;
    t[n] = if t[n] == b'A' { b'B' } else { b'A' };
    assert!(
        k1.open("dkim:midominio.example:ed", &String::from_utf8(t).unwrap())
            .is_err()
    );
}

#[test]
fn load_refuses_group_or_world_readable_files_and_bad_lengths() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("master.key");
    MasterKey::generate(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        MasterKey::load(&p),
        Err(SecretError::Permissions(_))
    ));
    std::fs::write(d.path().join("corta.key"), b"abc").unwrap();
    std::fs::set_permissions(
        d.path().join("corta.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(matches!(
        MasterKey::load(&d.path().join("corta.key")),
        Err(SecretError::Format)
    ));
}
