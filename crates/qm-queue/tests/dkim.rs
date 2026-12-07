//! Firma DKIM: llaves ed25519 y RSA (generadas aquí, nunca guardadas), verificadas con mail-auth contra DNS de pruebas.
use qm_queue::dkim::{DkimAlgorithm, DkimSigner, generate_key, public_record};
use qm_smtp::auth::{Dns, Verifier};
use qm_testkit::dns::{TestDns, Zone};

const MSG: &[u8] = b"From: Sofia <sofia@correo.test>\r\nTo: alguien@remoto.test\r\nSubject: hola\r\nDate: Mon, 7 Dec 2026 10:00:00 +0000\r\nMessage-ID: <a1@correo.test>\r\n\r\ncuerpo\r\n";

async fn verify(zone: Zone, signed: &[u8]) -> Vec<&'static str> {
    let dns = TestDns::start(zone, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let v = Verifier::new("mx.remoto.test", Dns::Servers(vec![dns.addr])).unwrap();
    v.verify(
        "192.0.2.1".parse().unwrap(),
        "mx.correo.test",
        "sofia@correo.test",
        signed,
    )
    .await
    .dkim
}

#[tokio::test]
async fn signs_with_ed25519_and_rsa_and_both_verify() {
    let ed = generate_key(DkimAlgorithm::Ed25519).unwrap();
    let rsa = generate_key(DkimAlgorithm::Rsa2048).unwrap();
    let mut zone = Zone::new();
    zone.txt("ed._domainkey.correo.test", &public_record(&ed).unwrap());
    zone.txt("rsa._domainkey.correo.test", &public_record(&rsa).unwrap());
    let mut s = DkimSigner::default();
    s.add("correo.test", "ed", &ed).unwrap();
    s.add("correo.test", "rsa", &rsa).unwrap();
    let headers = s.sign("correo.test", MSG).unwrap();
    assert_eq!(headers.matches("DKIM-Signature:").count(), 2);
    assert!(headers.contains("a=ed25519-sha256") && headers.contains("a=rsa-sha256"));
    assert!(headers.contains("c=relaxed/relaxed"));
    let mut signed = headers.into_bytes();
    signed.extend_from_slice(MSG);
    assert_eq!(verify(zone, &signed).await, vec!["pass", "pass"]);
}

#[tokio::test]
async fn a_changed_subject_breaks_the_signature() {
    let ed = generate_key(DkimAlgorithm::Ed25519).unwrap();
    let mut zone = Zone::new();
    zone.txt("ed._domainkey.correo.test", &public_record(&ed).unwrap());
    let mut s = DkimSigner::default();
    s.add("correo.test", "ed", &ed).unwrap();
    let mut signed = s.sign("correo.test", MSG).unwrap().into_bytes();
    signed.extend_from_slice(
        &String::from_utf8_lossy(MSG)
            .replace("Subject: hola", "Subject: otra")
            .into_bytes(),
    );
    assert_eq!(verify(zone, &signed).await, vec!["fail"]);
}

#[test]
fn unknown_domain_signs_nothing_and_bad_keys_are_rejected() {
    let s = DkimSigner::default();
    assert_eq!(s.sign("correo.test", MSG).unwrap(), "");
    let mut s = DkimSigner::default();
    assert!(
        s.add(
            "correo.test",
            "x",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        )
        .is_err()
    );
    assert!(s.add("correo.test", "x", "no es pem").is_err());
}

#[test]
fn public_records_have_the_expected_shape() {
    let ed = public_record(&generate_key(DkimAlgorithm::Ed25519).unwrap()).unwrap();
    assert!(ed.starts_with("v=DKIM1; k=ed25519; p="), "{ed}");
    let rsa = public_record(&generate_key(DkimAlgorithm::Rsa2048).unwrap()).unwrap();
    assert!(rsa.starts_with("v=DKIM1; k=rsa; p=MII"), "{rsa}");
}
