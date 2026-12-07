//! Vectores generados con herramientas independientes (scripts/gen-hash-vectors.sh).
use qm_auth::verify_password;

#[test]
fn every_vector_verifies_with_its_password_and_rejects_another() {
    let data = include_str!("vectors/hashes.tsv");
    let mut n = 0;
    let mut schemes = std::collections::BTreeSet::new();
    for line in data.lines().filter(|l| !l.trim().is_empty()) {
        let mut it = line.splitn(3, '\t');
        let (scheme, pw, hash) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
        assert_eq!(
            verify_password(hash, pw),
            Ok(true),
            "{scheme} no verifica: {hash}"
        );
        assert_eq!(
            verify_password(hash, &format!("{pw}x")),
            Ok(false),
            "{scheme} acepta una clave mala"
        );
        assert_eq!(
            verify_password(hash, ""),
            Ok(false),
            "{scheme} acepta clave vacía"
        );
        schemes.insert(scheme.to_string());
        n += 1;
    }
    assert_eq!(n, 44);
    assert_eq!(schemes.len(), 22);
}
