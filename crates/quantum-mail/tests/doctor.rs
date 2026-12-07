//! `quantum-mail doctor` de punta a punta: lee dominios y llaves DKIM de la base (sin candado, con el servidor en
//! marcha), compara la llave publicada con la privada y sale con 1 si hay errores.
use qm_testkit::dns::{Rec, TestDns, Zone};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_quantum-mail")
}

fn admin(data: &Path, key: &Path, args: &[&str]) -> String {
    let o = Command::new(bin())
        .args([
            "admin",
            "--data",
            data.to_str().unwrap(),
            "--master-key",
            key.to_str().unwrap(),
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

const IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 25);

fn zone(dkim: &str) -> Zone {
    let mut z = Zone::new();
    z.a("mx.correo.test", IP)
        .ptr(IpAddr::V4(IP), "mx.correo.test")
        .mx("correo.test", 10, "mx.correo.test")
        .txt("correo.test", "v=spf1 include:spf.relevo.test -all")
        .txt("_dmarc.correo.test", "v=DMARC1; p=reject")
        .txt("qm1._domainkey.correo.test", dkim)
        .add(
            "_submissions._tcp.correo.test",
            Rec::Srv(0, 1, 465, "mx.correo.test".into()),
        )
        .add(
            "_imaps._tcp.correo.test",
            Rec::Srv(0, 1, 993, "mx.correo.test".into()),
        );
    z
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_checks_published_dns_against_the_server() {
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join("data");
    let key = d.path().join("maestra.key");
    let o = Command::new(bin())
        .args([
            "admin",
            "--data",
            data.to_str().unwrap(),
            "key",
            "init",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(o.status.success());
    admin(&data, &key, &["domain", "add", "correo.test"]);
    let out = admin(&data, &key, &["dkim", "generate", "correo.test", "qm1"]);
    let record = out.split('"').nth(1).expect("registro DKIM").to_string();

    let good = TestDns::start(zone(&record), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cfg = d.path().join("c.toml");
    let write = |dns: std::net::SocketAddr| {
        std::fs::write(
            &cfg,
            format!(
                "hostname = \"mx.correo.test\"\ndata_dir = \"{}\"\nmaster_key = \"{}\"\n[dns]\nservers = [\"{dns}\"]\n[doctor]\npublic_ip = \"{IP}\"\nspf_include = [\"spf.relevo.test\"]\n",
                data.display(),
                key.display()
            ),
        )
        .unwrap();
    };
    write(good.addr);
    // Con el candado tomado, como si el servidor estuviera corriendo.
    let held = qm_store::Store::open(&data, qm_store::StoreOptions::default()).unwrap();
    let o = Command::new(bin())
        .args(["doctor", "--config", cfg.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(
        o.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(text.contains("0 errores, 0 avisos"), "{text}");

    let bad = TestDns::start(
        zone("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    write(bad.addr);
    let o = Command::new(bin())
        .args(["doctor", "--config", cfg.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["errors"], 1, "{v}");
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["check"] == "dkim"
                && f["message"].as_str().unwrap().contains("no corresponde"))
    );
    drop(held);
}
