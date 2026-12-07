use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn qm(data: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_quantum-mail"))
        .arg("admin")
        .arg("--data")
        .arg(data)
        .args(args)
        .output()
        .expect("run")
}

fn qm_stdin(data: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_quantum-mail"))
        .arg("admin")
        .arg("--data")
        .arg(data)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn ok(o: Output) -> String {
    assert!(
        o.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn setup(d: &Path) {
    ok(qm(d, &["domain", "add", "midominio.example"]));
    ok(qm(d, &["domain", "add", "segundo.example"]));
    ok(qm(
        d,
        &[
            "domain-alias",
            "add",
            "inbox.segundo.example",
            "segundo.example",
        ],
    ));
    ok(qm_stdin(
        d,
        &[
            "account",
            "add",
            "sofia@midominio.example",
            "--quota",
            "2147483648",
            "--password-stdin",
        ],
        "clave-sintetica\n",
    ));
    ok(qm(d, &["account", "add", "dario@segundo.example"]));
    ok(qm(
        d,
        &[
            "alias",
            "add",
            "postmaster@midominio.example",
            "sofia@midominio.example",
        ],
    ));
}

#[test]
fn domains_accounts_and_aliases_are_listed() {
    let d = tempfile::tempdir().unwrap();
    setup(d.path());
    let domains = ok(qm(d.path(), &["domain", "list"]));
    assert_eq!(
        domains,
        "midominio.example\nsegundo.example\ninbox.segundo.example -> segundo.example\n"
    );
    let accounts = ok(qm(d.path(), &["account", "list"]));
    assert!(
        accounts.contains("sofia@midominio.example\tuser\t2147483648"),
        "{accounts}"
    );
    assert!(
        accounts.contains("dario@segundo.example\tuser\t-"),
        "{accounts}"
    );
    let aliases = ok(qm(d.path(), &["alias", "list"]));
    assert_eq!(
        aliases,
        "postmaster@midominio.example -> sofia@midominio.example\n"
    );
    let boxes = ok(qm(
        d.path(),
        &["mailbox", "list", "sofia@midominio.example"],
    ));
    assert!(boxes.contains("Sent Items"), "{boxes}");
}

#[test]
fn errors_exit_non_zero_with_a_message() {
    let d = tempfile::tempdir().unwrap();
    let o = qm(d.path(), &["account", "add", "x@nolocal.test"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no existe"));
}

#[test]
fn password_is_stored_as_argon2id_and_never_in_plain_text() {
    let d = tempfile::tempdir().unwrap();
    setup(d.path());
    ok(qm_stdin(
        d.path(),
        &[
            "account",
            "passwd",
            "sofia@midominio.example",
            "--password-stdin",
        ],
        "nueva-clave\n",
    ));
    let journal = std::fs::read_to_string(d.path().join("journal.log")).unwrap();
    assert!(!journal.contains("nueva-clave") && !journal.contains("clave-sintetica"));
    assert!(journal.contains("$argon2id$"));
}

#[test]
fn reindex_rebuilds_an_identical_database() {
    let d = tempfile::tempdir().unwrap();
    setup(d.path());
    let mails = d.path().join("in");
    std::fs::create_dir(&mails).unwrap();
    for i in 0..10 {
        std::fs::write(
            mails.join(format!("{i}.eml")),
            format!("Subject: {i}\r\n\r\nhola {i}\r\n"),
        )
        .unwrap();
    }
    let out = ok(qm(
        d.path(),
        &[
            "import",
            "sofia@midominio.example",
            "INBOX",
            mails.to_str().unwrap(),
        ],
    ));
    assert!(out.contains("10 mensajes"), "{out}");
    let before = ok(qm(d.path(), &["dump-hash"]));
    std::fs::remove_file(d.path().join("index.db")).unwrap();
    let _ = std::fs::remove_file(d.path().join("index.db-wal"));
    let _ = std::fs::remove_file(d.path().join("index.db-shm"));
    let r = ok(qm(d.path(), &["reindex"]));
    assert!(r.contains("reconstruida"), "{r}");
    assert_eq!(ok(qm(d.path(), &["dump-hash"])), before);
    // reindex con la base presente también la reconstruye igual
    ok(qm(d.path(), &["reindex"]));
    assert_eq!(ok(qm(d.path(), &["dump-hash"])), before);
    let v = ok(qm(d.path(), &["verify"]));
    assert!(
        v.contains("10 cuerpos verificados") && v.contains("integridad ok"),
        "{v}"
    );
}

#[test]
fn verify_detects_a_damaged_body() {
    let d = tempfile::tempdir().unwrap();
    setup(d.path());
    let mails = d.path().join("in");
    std::fs::create_dir(&mails).unwrap();
    std::fs::write(mails.join("a.eml"), "Subject: a\r\n\r\nhola\r\n").unwrap();
    ok(qm(
        d.path(),
        &[
            "import",
            "sofia@midominio.example",
            "INBOX",
            mails.to_str().unwrap(),
        ],
    ));
    let blob_dir = std::fs::read_dir(d.path().join("blobs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap() != "tmp")
        .unwrap();
    let f = std::fs::read_dir(blob_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::write(f, "dañado").unwrap();
    let o = qm(d.path(), &["verify"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("1 cuerpos dañados"));
}

#[test]
fn export_writes_each_message_byte_for_byte() {
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join("data");
    setup(&data);
    let src = d.path().join("src");
    std::fs::create_dir(&src).unwrap();
    let a = b"Subject: uno\r\n\r\nhola \xc3\xb1\r\n".to_vec();
    let b = b"Subject: dos\r\n\r\nadios\r\n".to_vec();
    std::fs::write(src.join("1.eml"), &a).unwrap();
    std::fs::write(src.join("2.eml"), &b).unwrap();
    ok(qm(
        &data,
        &[
            "import",
            "sofia@midominio.example",
            "INBOX",
            src.to_str().unwrap(),
        ],
    ));
    let out = d.path().join("out");
    let msg = ok(qm(
        &data,
        &[
            "mailbox",
            "export",
            "sofia@midominio.example",
            "INBOX",
            out.to_str().unwrap(),
        ],
    ));
    assert_eq!(msg.trim(), "2 mensajes exportados");
    let mut got: Vec<Vec<u8>> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect();
    got.sort();
    let mut want = vec![a, b];
    want.sort();
    assert_eq!(got, want);
    assert!(out.join("1.eml").exists(), "un archivo por UID");
    assert!(
        !qm(
            &data,
            &[
                "mailbox",
                "export",
                "sofia@midominio.example",
                "NoExiste",
                out.to_str().unwrap()
            ]
        )
        .status
        .success()
    );
}

fn grep_dir(dir: &Path, needle: &[u8]) -> Vec<String> {
    let mut hits = vec![];
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            hits.extend(grep_dir(&p, needle));
        } else if std::fs::read(&p)
            .unwrap()
            .windows(needle.len())
            .any(|w| w == needle)
        {
            hits.push(p.display().to_string());
        }
    }
    hits
}

#[test]
fn outbound_secrets_are_encrypted_at_rest_and_never_listed() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("data");
    let key = t.path().join("master.key");
    let k = key.to_str().unwrap();
    setup(&d);
    ok(qm(&d, &["key", "init", k]));
    assert!(
        !qm(&d, &["key", "init", k]).status.success(),
        "no sobrescribe la llave"
    );
    // Sin llave maestra no se puede guardar un secreto.
    assert!(
        !qm_stdin(
            &d,
            &[
                "relay",
                "add",
                "proveedor",
                "--host",
                "smtp.proveedor.test",
                "--port",
                "2525",
                "--user",
                "u",
                "--password-stdin"
            ],
            "secreto-relevo\n"
        )
        .status
        .success()
    );

    ok(qm_stdin(
        &d,
        &[
            "--master-key",
            k,
            "relay",
            "add",
            "proveedor",
            "--host",
            "smtp.proveedor.test",
            "--port",
            "2525",
            "--tls",
            "starttls",
            "--user",
            "correo",
            "--password-stdin",
        ],
        "secreto-relevo\n",
    ));
    ok(qm(&d, &["route", "set", "*", "proveedor"]));
    assert!(
        !qm(&d, &["route", "set", "segundo.example", "no-existe"])
            .status
            .success()
    );
    let rec = ok(qm(
        &d,
        &[
            "--master-key",
            k,
            "dkim",
            "generate",
            "midominio.example",
            "ed",
            "--algorithm",
            "ed25519",
        ],
    ));
    assert!(
        rec.contains("ed._domainkey.midominio.example") && rec.contains("v=DKIM1; k=ed25519; p="),
        "{rec}"
    );
    let pem = qm_queue::dkim::generate_key(qm_queue::dkim::DkimAlgorithm::Rsa2048).unwrap();
    let pem_path = t.path().join("rsa.pem");
    std::fs::write(&pem_path, &pem).unwrap();
    let rec = ok(qm(
        &d,
        &[
            "--master-key",
            k,
            "dkim",
            "add",
            "midominio.example",
            "rsa",
            pem_path.to_str().unwrap(),
        ],
    ));
    assert!(rec.contains("v=DKIM1; k=rsa; p=MII"), "{rec}");

    let relays = ok(qm(&d, &["relay", "list"]));
    assert!(
        relays.contains("proveedor\tsmtp.proveedor.test:2525\tstarttls\tcorreo"),
        "{relays}"
    );
    assert!(!relays.contains("secreto"));
    let routes = ok(qm(&d, &["route", "list"]));
    assert!(routes.contains("*\tproveedor"), "{routes}");
    let keys = ok(qm(&d, &["dkim", "list"]));
    assert!(
        keys.contains("midominio.example\ted") && keys.contains("midominio.example\trsa"),
        "{keys}"
    );
    assert!(!keys.contains("PRIVATE"));
    ok(qm(&d, &["--master-key", k, "outbound", "check"]));
    assert!(
        !qm(&d, &["outbound", "check"]).status.success(),
        "sin llave no se puede descifrar"
    );

    // Ni la contraseña del relevo ni la llave privada están en claro en ningún archivo de datos.
    assert!(grep_dir(&d, b"secreto-relevo").is_empty());
    let b64_line = pem.lines().nth(1).unwrap();
    assert!(grep_dir(&d, b64_line.as_bytes()).is_empty());
    assert!(grep_dir(&d, b"PRIVATE KEY").is_empty());

    // Con otra llave maestra no se descifra.
    let other = t.path().join("otra.key");
    ok(qm(&d, &["key", "init", other.to_str().unwrap()]));
    assert!(
        !qm(
            &d,
            &["--master-key", other.to_str().unwrap(), "outbound", "check"]
        )
        .status
        .success()
    );

    ok(qm(&d, &["dkim", "rm", "midominio.example", "rsa"]));
    ok(qm(&d, &["route", "rm", "*"]));
    ok(qm(&d, &["relay", "rm", "proveedor"]));
    assert!(!ok(qm(&d, &["dkim", "list"])).contains("rsa"));
}

#[test]
fn queue_list_and_log_work_on_an_empty_queue() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("data");
    setup(&d);
    assert_eq!(ok(qm(&d, &["queue", "list"])), "cola vacía\n");
    assert_eq!(ok(qm(&d, &["queue", "log"])), "");
}
