//! `doctor` contra un DNS de prueba: una zona correcta no da errores y cada error sembrado se detecta.
use qm_deliverability::{Doctor, Expect, Level};
use qm_testkit::dns::{Rec, TestDns, Zone};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

const IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 25);
const HOST: &str = "mx.bien.test";
const KEY: &str = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsintetica";
const OTHER_KEY: &str =
    "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAotradistinta";

fn good(z: &mut Zone, d: &str) {
    z.mx(d, 10, HOST)
        .txt(d, "v=spf1 mx include:spf.relevo.test -all")
        .txt(
            &format!("_dmarc.{d}"),
            "v=DMARC1; p=quarantine; rua=mailto:dmarc@bien.test",
        )
        .txt(&format!("qm1._domainkey.{d}"), KEY)
        .add(
            &format!("_submissions._tcp.{d}"),
            Rec::Srv(0, 1, 465, HOST.into()),
        )
        .add(
            &format!("_imaps._tcp.{d}"),
            Rec::Srv(0, 1, 993, HOST.into()),
        );
}

fn expect(d: &str) -> Expect {
    Expect {
        domain: d.into(),
        hostname: HOST.into(),
        spf_include: vec!["spf.relevo.test".into()],
        dkim: vec![("qm1".into(), Some(KEY.into()))],
        srv: true,
    }
}

#[tokio::test]
async fn a_correct_zone_has_no_errors_and_each_seeded_error_is_found() {
    let mut z = Zone::new();
    z.a(HOST, IP).ptr(IpAddr::V4(IP), HOST);
    good(&mut z, "bien.test");
    // malo.test: MX ajeno, dos SPF, falta DKIM, falta DMARC, SRV con puerto equivocado.
    z.mx("malo.test", 10, "mx.otro.example")
        .txt("malo.test", "v=spf1 include:spf.relevo.test -all")
        .txt("malo.test", "v=spf1 mx ~all")
        .add(
            "_submissions._tcp.malo.test",
            Rec::Srv(0, 1, 587, HOST.into()),
        )
        .add("_imaps._tcp.malo.test", Rec::Srv(0, 1, 993, HOST.into()));
    // peor.test: sin MX, SPF con +all y sin el relevo, llave DKIM que no corresponde, DMARC p=none, sin SRV.
    z.txt("peor.test", "v=spf1 mx +all")
        .txt("_dmarc.peor.test", "v=DMARC1; p=none")
        .txt("qm1._domainkey.peor.test", OTHER_KEY)
        .txt("peor.test", "otro registro: google-site-verification=x");
    // caido.test: el DNS falla.
    z.fail("caido.test");
    let dns = TestDns::start(z, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let doc = Doctor::new(&[dns.addr]).unwrap();

    let ok = doc.check(&expect("bien.test")).await;
    assert!(ok.iter().all(|f| f.level == Level::Ok), "{ok:#?}");
    let host = doc.check_host(HOST, Some(IpAddr::V4(IP))).await;
    assert!(host.iter().all(|f| f.level == Level::Ok), "{host:#?}");

    let mut errors = BTreeSet::new();
    let mut warns = BTreeSet::new();
    for d in ["malo.test", "peor.test", "caido.test"] {
        for f in doc.check(&expect(d)).await {
            match f.level {
                Level::Error => errors.insert((d, f.check, f.message.clone())),
                Level::Warn => warns.insert((d, f.check, f.message.clone())),
                Level::Ok => false,
            };
        }
    }
    let has = |set: &BTreeSet<(&str, &str, String)>, d: &str, c: &str, text: &str| {
        set.iter()
            .any(|(dd, cc, m)| *dd == d && *cc == c && m.contains(text))
    };
    let seeded = [
        ("malo.test", "mx", "mx.otro.example"),
        ("malo.test", "spf", "2 registros SPF"),
        ("malo.test", "dkim", "no hay registro"),
        ("malo.test", "dmarc", "no hay registro DMARC"),
        ("malo.test", "srv", "puerto 587"),
        ("peor.test", "mx", "no tiene MX"),
        ("peor.test", "spf", "+all"),
        ("peor.test", "spf", "spf.relevo.test"),
        ("peor.test", "dkim", "no corresponde"),
        ("caido.test", "mx", "no se pudo consultar"),
    ];
    for (d, c, t) in seeded {
        assert!(
            has(&errors, d, c, t),
            "no detectó {d} {c} «{t}»; errores: {errors:#?}"
        );
    }
    assert!(has(&warns, "peor.test", "dmarc", "p=none"), "{warns:#?}");
    assert!(
        has(&warns, "peor.test", "srv", "_submissions"),
        "{warns:#?}"
    );

    // Servidor: A que no es la IP y PTR que falta.
    let mut z = Zone::new();
    z.a(HOST, Ipv4Addr::new(198, 51, 100, 7));
    let dns = TestDns::start(z, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let doc = Doctor::new(&[dns.addr]).unwrap();
    let h = doc.check_host(HOST, Some(IpAddr::V4(IP))).await;
    let bad: Vec<_> = h
        .iter()
        .filter(|f| f.level == Level::Error)
        .map(|f| (f.check, f.message.clone()))
        .collect();
    assert!(
        bad.iter()
            .any(|(c, m)| *c == "a" && m.contains("198.51.100.7")),
        "{bad:#?}"
    );
    assert!(
        bad.iter()
            .any(|(c, m)| *c == "ptr" && m.contains("no tiene PTR")),
        "{bad:#?}"
    );
    assert!(
        errors.len() + bad.len() >= 12,
        "se detectaron {} errores",
        errors.len() + bad.len()
    );
}
