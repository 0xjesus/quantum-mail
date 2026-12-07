//! `quantum-mail backup` y `restore`: el respaldo cifrado devuelve una base idéntica (mismo volcado canónico, mismos
//! cuerpos y la misma cola), se puede tomar con el servidor en marcha y no se deja abrir si lo alteran, lo cortan o la
//! llave no es la suya.
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_quantum-mail")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn ok(args: &[&str]) -> String {
    let o = run(args);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn admin(data: &Path, args: &[&str]) -> String {
    let mut a = vec!["admin", "--data", data.to_str().unwrap()];
    a.extend_from_slice(args);
    ok(&a)
}

/// Datos sintéticos: dos dominios, cuentas, alias, banderas, un token, varios mensajes y un envío en cola.
fn seed(dir: &Path) -> std::path::PathBuf {
    let data = dir.join("data");
    admin(&data, &["domain", "add", "correo.test"]);
    admin(&data, &["domain", "add", "otro.test"]);
    admin(&data, &["account", "add", "sofia@correo.test"]);
    admin(&data, &["account", "add", "ana@otro.test"]);
    admin(
        &data,
        &["alias", "add", "ventas@correo.test", "sofia@correo.test"],
    );
    let mut c = Command::new(bin())
        .args([
            "admin",
            "--data",
            data.to_str().unwrap(),
            "account",
            "passwd",
            "sofia@correo.test",
            "--password-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(b"una clave sintetica larga\n")
        .unwrap();
    assert!(c.wait().unwrap().success());
    admin(
        &data,
        &[
            "token",
            "create",
            "--account",
            "sofia@correo.test",
            "--scopes",
            "read,send",
            "--label",
            "agente",
        ],
    );
    let eml = dir.join("eml");
    std::fs::create_dir_all(&eml).unwrap();
    for i in 0..40 {
        let body = format!(
            "From: Remitente {i} <r{i}@remoto.test>\r\nTo: sofia@correo.test\r\nSubject: Mensaje {i} ñandú\r\nDate: Mon, 7 Dec 2026 10:{:02}:00 +0000\r\nMessage-ID: <m{i}@remoto.test>\r\n\r\nCuerpo {i}\r\n{}\r\n",
            i % 60,
            "línea de relleno ".repeat(i * 7)
        );
        std::fs::write(eml.join(format!("{i:03}.eml")), body).unwrap();
    }
    admin(
        &data,
        &[
            "import",
            "sofia@correo.test",
            "INBOX",
            eml.to_str().unwrap(),
        ],
    );
    admin(
        &data,
        &["import", "ana@otro.test", "Archive", eml.to_str().unwrap()],
    );
    let q = qm_queue::Queue::open(
        &data.join("queue"),
        qm_queue::QueueConfig::new("mx.correo.test"),
        Arc::new(qm_queue::SystemClock),
    )
    .unwrap();
    q.enqueue(qm_queue::NewMessage {
        route: "relay".into(),
        sender: Some("sofia@correo.test".into()),
        rcpts: vec!["x@remoto.test".into()],
        body: b"Subject: en cola\r\n\r\nx\r\n".to_vec(),
    })
    .unwrap();
    data
}

fn queue_dump(data: &Path) -> Vec<(String, Vec<String>)> {
    let q = qm_queue::Queue::open(
        &data.join("queue"),
        qm_queue::QueueConfig::new("mx.correo.test"),
        Arc::new(qm_queue::SystemClock),
    )
    .unwrap();
    q.pending()
        .unwrap()
        .into_iter()
        .map(|p| (p.id, p.rcpts.into_iter().map(|r| r.0).collect()))
        .collect()
}

#[test]
fn backup_and_restore_give_back_an_identical_server() {
    let d = tempfile::tempdir().unwrap();
    let data = seed(d.path());
    let key = d.path().join("respaldo.key");
    admin(&data, &["key", "init", key.to_str().unwrap()]);
    let before = admin(&data, &["dump-hash"]);
    let out = d.path().join("respaldo.qmb");
    let report = ok(&[
        "backup",
        "--data",
        data.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(report.contains("cuerpos"), "{report}");
    // El archivo no deja ver el correo.
    let raw = std::fs::read(&out).unwrap();
    for needle in [
        &b"Mensaje 1"[..],
        b"sofia@correo.test",
        b"correo.test",
        b"Remitente",
    ] {
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle),
            "texto en claro en el respaldo"
        );
    }

    let restored = d.path().join("restaurado");
    let r = ok(&[
        "restore",
        "--key",
        key.to_str().unwrap(),
        "--in",
        out.to_str().unwrap(),
        "--data",
        restored.to_str().unwrap(),
    ]);
    assert!(r.contains("paridad"), "{r}");
    assert_eq!(
        admin(&restored, &["dump-hash"]),
        before,
        "el volcado canónico coincide"
    );
    assert!(admin(&restored, &["verify"]).contains("0 cuerpos faltantes"));
    assert_eq!(queue_dump(&restored), queue_dump(&data), "la cola coincide");
    // La contraseña y el token siguen sirviendo.
    let s = qm_store::Store::open(&restored, qm_store::StoreOptions::default()).unwrap();
    assert!(qm_auth::authenticate(&s, "sofia@correo.test", "una clave sintetica larga").is_ok());
    assert_eq!(qm_auth::token::list(&s).unwrap().len(), 1);
    drop(s);

    // No restaura encima de datos existentes.
    let o = run(&[
        "restore",
        "--key",
        key.to_str().unwrap(),
        "--in",
        out.to_str().unwrap(),
        "--data",
        restored.to_str().unwrap(),
    ]);
    assert!(!o.status.success());
}

#[test]
fn a_tampered_truncated_or_foreign_backup_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let data = seed(d.path());
    let key = d.path().join("k");
    admin(&data, &["key", "init", key.to_str().unwrap()]);
    let out = d.path().join("r.qmb");
    ok(&[
        "backup",
        "--data",
        data.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    let good = std::fs::read(&out).unwrap();
    let try_restore = |bytes: &[u8], key: &Path, name: &str| {
        let f = d.path().join(format!("{name}.qmb"));
        std::fs::write(&f, bytes).unwrap();
        let dst = d.path().join(name);
        let o = run(&[
            "restore",
            "--key",
            key.to_str().unwrap(),
            "--in",
            f.to_str().unwrap(),
            "--data",
            dst.to_str().unwrap(),
        ]);
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).to_string(),
            dst,
        )
    };
    let mut bad = good.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    let (s, err, dst) = try_restore(&bad, &key, "alterado");
    assert!(!s && err.contains("alterado"), "{err}");
    assert!(
        !dst.join("journal.log").exists(),
        "no deja una restauración a medias"
    );
    let (s, err, _) = try_restore(&good[..good.len() - 100], &key, "cortado");
    assert!(
        !s && (err.contains("incompleto") || err.contains("alterado")),
        "{err}"
    );
    let other = d.path().join("otra.key");
    admin(&data, &["key", "init", other.to_str().unwrap()]);
    let (s, err, _) = try_restore(&good, &other, "ajena");
    assert!(!s && err.contains("llave"), "{err}");
    let (s, _, _) = try_restore(&good, &key, "buena");
    assert!(s);
}

#[test]
fn a_backup_can_be_taken_while_the_server_holds_the_store() {
    let d = tempfile::tempdir().unwrap();
    let data = seed(d.path());
    let key = d.path().join("k");
    admin(&data, &["key", "init", key.to_str().unwrap()]);
    let before = admin(&data, &["dump-hash"]);
    // El servidor tiene el candado de la base.
    let held = qm_store::Store::open(&data, qm_store::StoreOptions::default()).unwrap();
    let out = d.path().join("vivo.qmb");
    ok(&[
        "backup",
        "--data",
        data.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    drop(held);
    let restored = d.path().join("rest");
    ok(&[
        "restore",
        "--key",
        key.to_str().unwrap(),
        "--in",
        out.to_str().unwrap(),
        "--data",
        restored.to_str().unwrap(),
    ]);
    assert_eq!(admin(&restored, &["dump-hash"]), before);
}
