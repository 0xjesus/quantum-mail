//! Corpus de autenticación generado con dkimpy (scripts/gen-auth-corpus.sh): cada mensaje con su veredicto esperado.
use qm_smtp::auth::{Dns, Verifier};
use qm_testkit::dns::{TestDns, Zone};
use std::path::PathBuf;

#[derive(serde::Deserialize)]
struct Cases {
    case: Vec<Case>,
}

#[derive(serde::Deserialize)]
struct Case {
    file: String,
    ip: String,
    helo: String,
    mail_from: String,
    spf: String,
    dkim: Vec<String>,
    dmarc: String,
    policy: String,
    arc: String,
}

#[tokio::test]
async fn every_case_gets_the_expected_verdict() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/auth-corpus");
    let zone = Zone::from_toml(&std::fs::read_to_string(dir.join("zone.toml")).unwrap()).unwrap();
    let dns = TestDns::start(zone, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let v = Verifier::new("mx.correo.test", Dns::Servers(vec![dns.addr])).unwrap();
    let cases: Cases =
        toml::from_str(&std::fs::read_to_string(dir.join("cases.toml")).unwrap()).unwrap();
    assert!(
        cases.case.len() >= 30,
        "el corpus debe tener al menos 30 casos"
    );
    let mut bad = Vec::new();
    for c in &cases.case {
        let msg = std::fs::read(dir.join(&c.file)).unwrap();
        let got = v
            .verify(c.ip.parse().unwrap(), &c.helo, &c.mail_from, &msg)
            .await;
        let want = (
            c.spf.as_str(),
            c.dkim.iter().map(String::as_str).collect::<Vec<_>>(),
            c.dmarc.as_str(),
            c.policy.as_str(),
            c.arc.as_str(),
        );
        let have = (got.spf, got.dkim.clone(), got.dmarc, got.policy, got.arc);
        if want != have {
            bad.push(format!(
                "{}:\n  esperado {:?}\n  obtenido {:?}\n  {}",
                c.file,
                want,
                have,
                got.header.trim_end()
            ));
        }
        assert!(
            got.header
                .starts_with("Authentication-Results: mx.correo.test;"),
            "{}",
            got.header
        );
        assert!(got.header.ends_with("\r\n"));
    }
    assert!(
        bad.is_empty(),
        "{} de {} casos con veredicto distinto:\n{}",
        bad.len(),
        cases.case.len(),
        bad.join("\n")
    );
    eprintln!(
        "{} casos del corpus con veredicto correcto",
        cases.case.len()
    );
}
