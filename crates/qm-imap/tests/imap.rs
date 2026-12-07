//! Sesiones IMAP reales sobre TCP contra un almacén temporal.
use qm_imap::{Imap, ImapConfig, ImapListenOptions};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::{EmailAddress, FlagSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct Env {
    _d: tempfile::TempDir,
    store: Store,
    addr: std::net::SocketAddr,
    _stop: tokio::sync::watch::Sender<bool>,
}

async fn env() -> Env {
    let d = tempfile::tempdir().unwrap();
    let store = Store::open(
        d.path(),
        StoreOptions {
            sync: false,
            readers: 4,
        },
    )
    .unwrap();
    let h = qm_auth::hash_password("clave buena");
    store
        .write(move |tx| {
            tx.add_domain("correo.test")?;
            for a in ["sofia@correo.test", "ana@correo.test"] {
                let id = tx.create_account(&EmailAddress::parse(a).unwrap(), Role::User, None)?;
                let _ = id;
                tx.set_password(&EmailAddress::parse(a).unwrap(), &h)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let imap = Imap::new(
        store.clone(),
        ImapConfig {
            hostname: "mx.correo.test".into(),
            allow_plaintext_auth: true,
            max_message_size: 1 << 20,
            ..Default::default()
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(qm_imap::serve(l, imap, ImapListenOptions::default(), rx));
    Env {
        _d: d,
        store,
        addr,
        _stop: tx,
    }
}

struct Client {
    io: BufReader<TcpStream>,
    n: u32,
}

impl Client {
    async fn connect(e: &Env) -> Client {
        let mut c = Client {
            io: BufReader::new(TcpStream::connect(e.addr).await.unwrap()),
            n: 0,
        };
        let g = c.line().await;
        assert!(g.starts_with("* OK [CAPABILITY IMAP4rev1"), "{g}");
        c
    }

    async fn login(e: &Env, user: &str) -> Client {
        let mut c = Client::connect(e).await;
        let r = c.cmd(&format!("LOGIN {user} \"clave buena\"")).await;
        assert!(r.last().unwrap().contains(" OK "), "{r:?}");
        c
    }

    /// Una línea, con literales incluidos en el texto.
    async fn line(&mut self) -> String {
        let mut out = Vec::new();
        loop {
            let mut l = Vec::new();
            let n =
                tokio::time::timeout(Duration::from_secs(10), self.io.read_until(b'\n', &mut l))
                    .await
                    .expect("respuesta a tiempo")
                    .unwrap();
            assert!(n > 0, "conexión cerrada");
            out.extend_from_slice(&l);
            let t = String::from_utf8_lossy(&l).to_string();
            let t = t.trim_end();
            if let Some(open) = t.rfind('{')
                && t.ends_with('}')
                && let Ok(len) = t[open + 1..t.len() - 1].parse::<usize>()
            {
                let mut buf = vec![0; len];
                self.io.read_exact(&mut buf).await.unwrap();
                out.extend_from_slice(&buf);
                continue;
            }
            return String::from_utf8_lossy(&out).trim_end().to_string();
        }
    }

    async fn send(&mut self, raw: &[u8]) {
        self.io.get_mut().write_all(raw).await.unwrap();
    }

    /// Envía un comando y devuelve las líneas hasta la respuesta con etiqueta (incluida).
    async fn cmd(&mut self, c: &str) -> Vec<String> {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.send(format!("{tag} {c}\r\n").as_bytes()).await;
        self.until(&tag).await
    }

    async fn until(&mut self, tag: &str) -> Vec<String> {
        let mut v = vec![];
        loop {
            let l = self.line().await;
            let done = l.starts_with(&format!("{tag} "));
            v.push(l);
            if done {
                return v;
            }
        }
    }

    async fn append(&mut self, mailbox: &str, flags: &str, msg: &[u8]) -> Vec<String> {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.send(
            format!(
                "{tag} APPEND \"{mailbox}\" ({flags}) {{{}+}}\r\n",
                msg.len()
            )
            .as_bytes(),
        )
        .await;
        self.send(msg).await;
        self.send(b"\r\n").await;
        self.until(&tag).await
    }
}

fn tagged_ok(r: &[String]) -> bool {
    r.last().unwrap().split(' ').nth(1) == Some("OK")
}

fn msg(i: u32, subject: &str) -> Vec<u8> {
    format!(
        "From: Ana <ana@otro.test>\r\nTo: sofia@correo.test\r\nSubject: {subject}\r\nDate: Mon, 7 Dec 2026 10:0{}:00 +0000\r\nMessage-ID: <{i}@prueba>\r\n\r\nhola número {i}\r\n",
        i % 10
    )
    .into_bytes()
}

#[tokio::test]
async fn login_capabilities_and_folders() {
    let e = env().await;
    let mut c = Client::connect(&e).await;
    let r = c.cmd("LOGIN sofia@correo.test mala").await;
    assert!(r[0].contains("NO [AUTHENTICATIONFAILED]"), "{r:?}");
    let r = c.cmd("SELECT INBOX").await;
    assert!(r[0].contains("BAD"), "{r:?}");
    // AUTHENTICATE PLAIN con respuesta inicial (SASL-IR): "\0sofia@correo.test\0clave buena".
    let r = c
        .cmd("AUTHENTICATE PLAIN AHNvZmlhQGNvcnJlby50ZXN0AGNsYXZlIGJ1ZW5h")
        .await;
    assert!(tagged_ok(&r), "{r:?}");
    let r = c.cmd("LIST \"\" \"*\"").await;
    let all = r.join("\n");
    for f in [
        "* LIST (\\HasNoChildren) \"/\" INBOX",
        "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent Items\"",
        "* LIST (\\HasNoChildren \\Trash) \"/\" \"Deleted Items\"",
        "* LIST (\\HasNoChildren \\Junk) \"/\" \"Junk Mail\"",
        "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Drafts\"",
        "* LIST (\\HasNoChildren \\Archive) \"/\" \"Archive\"",
    ] {
        assert!(all.contains(f), "{f}\n{all}");
    }
    assert!(tagged_ok(&c.cmd("CREATE Proyectos/2026").await));
    let r = c.cmd("LIST \"\" \"%\"").await.join("\n");
    assert!(r.contains("(\\HasChildren) \"/\" \"Proyectos\""), "{r}");
    assert!(!r.contains("2026"));
    let r = c.cmd("NAMESPACE").await;
    assert_eq!(r[0], "* NAMESPACE ((\"\" \"/\")) NIL NIL");
    let r = c.cmd("LOGOUT").await;
    assert!(r[0].starts_with("* BYE"));
}

#[tokio::test]
async fn append_select_fetch_and_seen() {
    let e = env().await;
    let mut c = Client::login(&e, "sofia@correo.test").await;
    let r = c.append("INBOX", "\\Flagged", &msg(1, "primero")).await;
    assert!(r.last().unwrap().contains("[APPENDUID "), "{r:?}");
    c.append("INBOX", "", &msg(2, "segundo")).await;
    let r = c.cmd("SELECT INBOX").await.join("\n");
    assert!(r.contains("* 2 EXISTS"), "{r}");
    assert!(
        r.contains("[UIDNEXT 3]") && r.contains("[UIDVALIDITY "),
        "{r}"
    );
    assert!(r.contains("[UNSEEN 1]"), "{r}");
    assert!(r.contains("[READ-WRITE]"), "{r}");
    let r = c
        .cmd("FETCH 1:* (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        .await;
    let len1 = msg(1, "primero").len();
    assert!(
        r[0].starts_with(&format!(
            "* 1 FETCH (UID 1 FLAGS (\\Flagged) RFC822.SIZE {len1} BODY[HEADER.FIELDS (SUBJECT)] {{"
        )),
        "{r:?}"
    );
    assert!(r[0].ends_with("Subject: primero\r\n\r\n)"), "{r:?}");
    // BODY[] marca \Seen y lo informa.
    let r = c.cmd("UID FETCH 2 BODY[]").await;
    assert!(r[0].starts_with("* 2 FETCH (UID 2 BODY[] {"), "{r:?}");
    assert!(r[0].ends_with("FLAGS (\\Seen))"), "{r:?}");
    assert!(r[0].contains("hola número 2"));
    let r = c.cmd("FETCH 2 (FLAGS)").await;
    assert_eq!(r[0], "* 2 FETCH (FLAGS (\\Seen))");
    // Parcial.
    let r = c.cmd("FETCH 1 BODY.PEEK[]<0.4>").await;
    assert_eq!(r[0], "* 1 FETCH (BODY[]<0> {4}\r\nFrom)");
    let r = c.cmd("FETCH 1 (ENVELOPE BODYSTRUCTURE INTERNALDATE)").await;
    assert!(r[0].contains("ENVELOPE (\"Mon, 7 Dec 2026 10:01:00 +0000\" \"primero\" ((\"Ana\" NIL \"ana\" \"otro.test\"))"), "{r:?}");
    assert!(r[0].contains("BODYSTRUCTURE (\"text\" \"plain\""), "{r:?}");
    let r = c.cmd("FETCH 9 FLAGS").await;
    assert!(r[0].contains("BAD"), "{r:?}");
    // EXAMINE: solo lectura, BODY[] no marca.
    c.cmd("EXAMINE INBOX").await;
    let r = c.cmd("FETCH 1 BODY[TEXT]").await;
    assert!(!r[0].contains("\\Seen"), "{r:?}");
    let r = c.cmd("STORE 1 +FLAGS (\\Seen)").await;
    assert!(r[0].contains("NO [READ-ONLY]"), "{r:?}");
}

#[tokio::test]
async fn store_search_expunge_copy_move() {
    let e = env().await;
    let mut c = Client::login(&e, "sofia@correo.test").await;
    for i in 1..=5 {
        c.append("INBOX", "", &msg(i, &format!("factura {i}")))
            .await;
    }
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("STORE 2:3 +FLAGS (\\Deleted)").await;
    assert_eq!(r[0], "* 2 FETCH (FLAGS (\\Deleted))");
    let r = c.cmd("UID STORE 5 +FLAGS.SILENT ($Trabajo)").await;
    assert!(!r.iter().any(|l| l.contains("FETCH")), "{r:?}");
    let r = c.cmd("SEARCH DELETED").await;
    assert_eq!(r[0], "* SEARCH 2 3");
    let r = c.cmd("UID SEARCH KEYWORD $Trabajo").await;
    assert_eq!(r[0], "* SEARCH 5");
    let r = c.cmd("SEARCH SUBJECT \"FACTURA 4\"").await;
    assert_eq!(r[0], "* SEARCH 4");
    let r = c.cmd("SEARCH CHARSET UTF-8 TEXT \"número 1\"").await;
    assert_eq!(r[0], "* SEARCH 1");
    let r = c.cmd("SEARCH NOT DELETED FROM ana SINCE 1-Jan-2000").await;
    assert_eq!(r[0], "* SEARCH 1 4 5");
    let r = c.cmd("SEARCH OR 1 5 UNDELETED").await;
    assert_eq!(r[0], "* SEARCH 1 5", "{r:?}");
    // Sin la palabra CHARSET, como lo manda imaplib.uid() de Python.
    let r = c.cmd("UID SEARCH UTF-8 TEXT \"número 1\"").await;
    assert_eq!(r[0], "* SEARCH 1", "{r:?}");
    let r = c.cmd("SEARCH CHARSET KOI8-R ALL").await;
    assert!(r[0].contains("BADCHARSET"), "{r:?}");
    let r = c.cmd("EXPUNGE").await;
    assert_eq!(&r[..2], ["* 3 EXPUNGE", "* 2 EXPUNGE"]);
    let r = c.cmd("UID COPY 1,4 Archive").await;
    assert!(
        r[0].contains("[COPYUID ") && r[0].contains(" 1,4 1:2]"),
        "{r:?}"
    );
    let r = c.cmd("UID MOVE 5 \"Deleted Items\"").await;
    assert!(
        r[0].starts_with("* OK [COPYUID ") && r[0].contains(" 5 1]"),
        "{r:?}"
    );
    assert_eq!(r[1], "* 3 EXPUNGE");
    let r = c.cmd("COPY 1 \"No existe\"").await;
    assert!(r[0].contains("NO [TRYCREATE]"), "{r:?}");
    let r = c.cmd("STATUS Archive (MESSAGES UIDNEXT UNSEEN)").await;
    assert!(
        r[0].starts_with("* STATUS Archive (MESSAGES 2 UIDNEXT 3 UNSEEN 2)")
            || r[0].starts_with("* STATUS \"Archive\" (MESSAGES 2 UIDNEXT 3 UNSEEN 2)"),
        "{r:?}"
    );
    // CLOSE borra lo marcado sin avisar.
    c.cmd("STORE 1 +FLAGS (\\Deleted)").await;
    let r = c.cmd("CLOSE").await;
    assert_eq!(r.len(), 1);
    let a = e
        .store
        .read(|c| queries::account_by_address(c, "sofia@correo.test"))
        .unwrap()
        .unwrap();
    let inbox = e
        .store
        .read(|c| queries::mailbox_by_name(c, a.id, "INBOX"))
        .unwrap()
        .unwrap();
    assert_eq!(
        e.store
            .read(|c| queries::mailbox_uids(c, inbox.id))
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn other_sessions_see_changes_and_idle_is_notified_quickly() {
    let e = env().await;
    let mut a = Client::login(&e, "sofia@correo.test").await;
    let mut b = Client::login(&e, "sofia@correo.test").await;
    a.append("INBOX", "", &msg(1, "uno")).await;
    a.append("INBOX", "", &msg(2, "dos")).await;
    a.cmd("SELECT INBOX").await;
    b.cmd("SELECT INBOX").await;
    a.cmd("STORE 1 +FLAGS (\\Answered)").await;
    a.cmd("STORE 2 +FLAGS (\\Deleted)").await;
    a.cmd("EXPUNGE").await;
    let r = b.cmd("NOOP").await;
    assert!(r.contains(&"* 2 EXPUNGE".to_string()), "{r:?}");
    assert!(
        r.contains(&"* 1 FETCH (FLAGS (\\Answered))".to_string()),
        "{r:?}"
    );

    // IDLE: una entrega por otro camino (el almacén directo, como hace SMTP) llega en ≤ 2 s.
    b.send(b"i1 IDLE\r\n").await;
    assert!(b.line().await.starts_with("+ "));
    let acc = e
        .store
        .read(|c| queries::account_by_address(c, "sofia@correo.test"))
        .unwrap()
        .unwrap();
    let inbox = e
        .store
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    let t0 = Instant::now();
    e.store
        .append_bytes_async(acc.id, inbox.id, msg(3, "nuevo"), 0, FlagSet::new())
        .await
        .unwrap();
    let l = b.line().await;
    let dt = t0.elapsed();
    assert_eq!(l, "* 2 EXISTS");
    assert!(dt < Duration::from_secs(2), "{dt:?}");
    assert_eq!(b.line().await, "* 1 RECENT");
    b.send(b"DONE\r\n").await;
    let r = b.until("i1").await;
    assert!(r.last().unwrap().starts_with("i1 OK"), "{r:?}");
    eprintln!("IDLE: aviso en {dt:?}");
}

#[tokio::test]
async fn literals_too_big_and_garbage_are_handled() {
    let e = env().await;
    let mut c = Client::login(&e, "sofia@correo.test").await;
    // Literal sincronizado demasiado grande: NO sin pedir los datos.
    c.send(b"t1 APPEND INBOX {2000000}\r\n").await;
    let l = c.line().await;
    assert!(l.starts_with("t1 NO [TOOBIG]"), "{l}");
    // No sincronizado: se descarta lo que llega.
    let big = vec![b'x'; 1_100_000];
    c.send(format!("t2 APPEND INBOX {{{}+}}\r\n", big.len()).as_bytes())
        .await;
    c.send(&big).await;
    c.send(b"\r\n").await;
    let l = c.line().await;
    assert!(l.starts_with("t2 NO [TOOBIG]"), "{l}");
    // Literal sincronizado normal: el servidor pide los datos con "+".
    let m = msg(1, "sync");
    c.send(format!("t3 APPEND INBOX {{{}}}\r\n", m.len()).as_bytes())
        .await;
    assert!(c.line().await.starts_with("+ "));
    c.send(&m).await;
    c.send(b"\r\n").await;
    assert!(c.line().await.starts_with("t3 OK [APPENDUID"));
    let r = c.cmd("FETCH {{{ garbage").await;
    assert!(r[0].contains("BAD"), "{r:?}");
    let r = c.cmd("NOOP").await;
    assert!(tagged_ok(&r));
}

#[tokio::test]
async fn brute_force_is_throttled() {
    let e = env().await;
    let mut c = Client::connect(&e).await;
    for _ in 0..10 {
        let r = c.cmd("LOGIN sofia@correo.test mala").await;
        assert!(r[0].contains("AUTHENTICATIONFAILED"), "{r:?}");
    }
    let r = c.cmd("LOGIN sofia@correo.test \"clave buena\"").await;
    assert!(r[0].contains("NO [UNAVAILABLE]"), "{r:?}");
}

#[tokio::test]
async fn plaintext_login_is_refused_without_tls() {
    let d = tempfile::tempdir().unwrap();
    let store = Store::open(
        d.path(),
        StoreOptions {
            sync: false,
            readers: 2,
        },
    )
    .unwrap();
    let imap = Imap::new(store, ImapConfig::default());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(qm_imap::serve(
        l,
        Arc::clone(&imap),
        ImapListenOptions::default(),
        rx,
    ));
    let mut io = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let mut g = String::new();
    io.read_line(&mut g).await.unwrap();
    assert!(
        g.contains("LOGINDISABLED") && !g.contains("AUTH=PLAIN"),
        "{g}"
    );
    io.get_mut().write_all(b"a LOGIN x y\r\n").await.unwrap();
    let mut r = String::new();
    io.read_line(&mut r).await.unwrap();
    assert!(r.starts_with("a NO [PRIVACYREQUIRED]"), "{r}");
}

#[tokio::test]
async fn a_message_expunged_elsewhere_can_still_be_fetched_until_reported() {
    let e = env().await;
    let mut a = Client::login(&e, "sofia@correo.test").await;
    let mut b = Client::login(&e, "sofia@correo.test").await;
    a.append("INBOX", "", &msg(1, "uno")).await;
    a.append("INBOX", "", &msg(2, "dos")).await;
    a.cmd("SELECT INBOX").await;
    b.cmd("SELECT INBOX").await;
    a.cmd("STORE 2 +FLAGS (\\Deleted)").await;
    a.cmd("EXPUNGE").await;
    // b todavía no recibió el EXPUNGE: FETCH por secuencia devuelve el mensaje y no informa el borrado.
    let r = b
        .cmd("FETCH 2 (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        .await;
    assert!(
        r[0].starts_with("* 2 FETCH (FLAGS () BODY[HEADER.FIELDS (SUBJECT)]"),
        "{r:?}"
    );
    assert!(r[0].contains("Subject: dos"), "{r:?}");
    assert!(tagged_ok(&r), "{r:?}");
    assert!(!r.iter().any(|l| l.contains("EXPUNGE")), "{r:?}");
    let r = b.cmd("STORE 2 +FLAGS (\\Seen)").await;
    assert!(tagged_ok(&r), "{r:?}");
    let r = b.cmd("NOOP").await;
    assert!(r.contains(&"* 2 EXPUNGE".to_string()), "{r:?}");
}

#[tokio::test]
async fn new_keywords_are_announced_before_they_are_used() {
    let e = env().await;
    let mut a = Client::login(&e, "sofia@correo.test").await;
    let mut b = Client::login(&e, "sofia@correo.test").await;
    a.append("INBOX", "", &msg(1, "uno")).await;
    a.cmd("SELECT INBOX").await;
    b.cmd("SELECT INBOX").await;
    let r = a.cmd("STORE 1 +FLAGS ($Etiqueta)").await;
    assert!(
        r[0].starts_with("* FLAGS (") && r[0].contains("$Etiqueta"),
        "{r:?}"
    );
    assert!(
        r[1].contains("PERMANENTFLAGS") && r[1].contains("$Etiqueta"),
        "{r:?}"
    );
    assert_eq!(r[2], "* 1 FETCH (FLAGS ($Etiqueta))");
    let r = b.cmd("NOOP").await;
    let fl = r
        .iter()
        .position(|l| l.starts_with("* FLAGS (") && l.contains("$Etiqueta"));
    let fe = r
        .iter()
        .position(|l| l.contains("FETCH (FLAGS ($Etiqueta))"));
    assert!(fl.is_some() && fe.is_some() && fl < fe, "{r:?}");
    // Mensaje nuevo con palabra clave nueva.
    a.append("INBOX", "$Otra", &msg(2, "dos")).await;
    let r = b.cmd("NOOP").await;
    let fl = r
        .iter()
        .position(|l| l.starts_with("* FLAGS (") && l.contains("$Otra"));
    let ex = r.iter().position(|l| l == "* 2 EXISTS");
    assert!(fl.is_some() && ex.is_some() && fl < ex, "{r:?}");
}

#[tokio::test]
async fn esearch_and_list_extended() {
    let e = env().await;
    let mut c = Client::login(&e, "sofia@correo.test").await;
    let r = c.cmd("CAPABILITY").await;
    assert!(
        r[0].contains(" ESEARCH") && r[0].contains(" LIST-EXTENDED"),
        "{r:?}"
    );
    for i in 1..=6 {
        c.append(
            "INBOX",
            if i % 3 == 0 { "\\Seen" } else { "" },
            &msg(i, "x"),
        )
        .await;
    }
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID SEARCH RETURN (MIN MAX COUNT ALL) UNSEEN").await;
    assert_eq!(
        r[0],
        format!(
            "* ESEARCH (TAG \"a{}\") UID MIN 1 MAX 5 COUNT 4 ALL 1:2,4:5",
            c.n
        )
    );
    let r = c.cmd("SEARCH RETURN () SEEN").await;
    assert_eq!(r[0], format!("* ESEARCH (TAG \"a{}\") ALL 3,6", c.n));
    let r = c.cmd("SEARCH RETURN (COUNT) KEYWORD $Nada").await;
    assert_eq!(r[0], format!("* ESEARCH (TAG \"a{}\") COUNT 0", c.n));
    let r = c.cmd("SEARCH RETURN (SAVE) ALL").await;
    assert!(r[0].contains(" BAD "), "{r:?}");

    assert!(tagged_ok(&c.cmd("CREATE Pap&AOE-/Hijo").await));
    assert!(tagged_ok(&c.cmd("SUBSCRIBE Pap&AOE-/Hijo").await));
    assert!(tagged_ok(&c.cmd("UNSUBSCRIBE Pap&AOE-").await));
    // En el almacén queda en UTF-8.
    let a = e
        .store
        .read(|c| queries::account_by_address(c, "sofia@correo.test"))
        .unwrap()
        .unwrap();
    assert!(
        e.store
            .read(|c| queries::mailbox_by_name(c, a.id, "Papá/Hijo"))
            .unwrap()
            .is_some()
    );
    let r = c.cmd("LIST (SPECIAL-USE) \"\" \"*\"").await;
    assert_eq!(r.len(), 6, "{r:?}");
    assert!(
        r.iter().all(|l| !l.contains("INBOX") && !l.contains("Pap")),
        "{r:?}"
    );
    let r = c.cmd("LIST \"\" (INBOX Drafts) RETURN (SUBSCRIBED)").await;
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(
        r[0].contains("\\Subscribed") && r[1].contains("\\Subscribed"),
        "{r:?}"
    );
    let r = c
        .cmd("LIST (SUBSCRIBED RECURSIVEMATCH) \"\" %")
        .await
        .join("\n");
    assert!(
        r.contains("* LIST () \"/\" \"Pap&AOE-\" (\"CHILDINFO\" (\"SUBSCRIBED\"))"),
        "{r}"
    );
    let r = c.cmd("LIST (SUBSCRIBED) \"\" *").await.join("\n");
    assert!(
        r.contains("* LIST (\\HasNoChildren \\Subscribed) \"/\" \"Pap&AOE-/Hijo\"")
            && !r.contains("\"Pap&AOE-\" "),
        "{r}"
    );
    let r = c.cmd("LIST (RECURSIVEMATCH) \"\" *").await;
    assert!(r[0].contains(" BAD "), "{r:?}");
}

#[tokio::test]
async fn fetch_reflects_changes_made_by_other_sessions() {
    let e = env().await;
    let mut a = Client::login(&e, "sofia@correo.test").await;
    let mut b = Client::login(&e, "sofia@correo.test").await;
    a.append("INBOX", "", &msg(1, "uno")).await;
    a.cmd("SELECT INBOX").await;
    b.cmd("EXAMINE INBOX").await;
    a.cmd("STORE 1 +FLAGS (\\Flagged)").await;
    // b no hizo NOOP: el FETCH igual debe traer la bandera nueva, en la respuesta misma.
    let r = b.cmd("UID FETCH 1 (FLAGS)").await;
    let last_fetch = r.iter().rev().find(|l| l.contains("FETCH (")).unwrap();
    assert!(last_fetch.contains("\\Flagged"), "{r:?}");
    assert!(
        r[0].contains("\\Flagged"),
        "la primera respuesta ya está al día: {r:?}"
    );
}
