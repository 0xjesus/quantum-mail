//! Banco de pruebas IMAP con datos sintéticos.
//!
//!   bench-imap fill <data_dir> <n> [realista|estres]
//!       crea bench@correo.test con n mensajes en INBOX. «realista» (por omisión): vocabulario de 30 000 palabras con
//!       distribución de Zipf, como el lenguaje natural, y las frases buscadas en ~2 % de los mensajes. «estres»: 15
//!       palabras repetidas en todos los mensajes; es el peor caso para el índice (cada trigrama en cada mensaje).
//!   bench-imap measure <host:port> <corridas> mide SELECT, FETCH y SEARCH contra un servidor en marcha
//!   bench-imap fill7 <data_dir> <n> crea 7 cuentas (u0…u6@correo.test) con n mensajes cada una
//!   bench-imap load <imap> <smtp> <segundos> <msg/s> la carga de la sección 7 del plan: 100 sesiones en IDLE, 20 con
//!       FETCH y SEARCH, y mensajes de ~20 KB entrando por SMTP; al final cuenta que no se perdió ninguno
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::{EmailAddress, Flag, FlagSet};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const USER: &str = "bench@correo.test";
const PASS: &str = "clave-de-banco";

/// Palabras frecuentes del español, en orden aproximado de frecuencia (las primeras posiciones de la ley de Zipf).
const COMMON: &[&str] = &[
    "de",
    "la",
    "que",
    "el",
    "en",
    "y",
    "a",
    "los",
    "se",
    "del",
    "las",
    "un",
    "por",
    "con",
    "no",
    "una",
    "su",
    "para",
    "es",
    "al",
    "lo",
    "como",
    "más",
    "o",
    "pero",
    "sus",
    "le",
    "ha",
    "me",
    "si",
    "sin",
    "sobre",
    "este",
    "ya",
    "entre",
    "cuando",
    "todo",
    "esta",
    "ser",
    "son",
    "dos",
    "también",
    "fue",
    "había",
    "era",
    "muy",
    "años",
    "hasta",
    "desde",
    "está",
    "mi",
    "porque",
    "qué",
    "sólo",
    "han",
    "yo",
    "hay",
    "vez",
    "puede",
    "todos",
    "así",
    "nos",
    "ni",
    "parte",
    "tiene",
    "él",
    "uno",
    "donde",
    "bien",
    "tiempo",
    "mismo",
    "ese",
    "ahora",
    "cada",
    "e",
    "vida",
    "otro",
    "después",
    "te",
    "otros",
    "aunque",
    "esa",
    "eso",
    "hace",
    "otra",
    "gobierno",
    "tan",
    "durante",
    "siempre",
    "día",
    "tanto",
    "ella",
    "tres",
    "sí",
    "dijo",
    "sido",
    "gran",
    "país",
    "según",
    "menos",
    "mundo",
    "año",
    "antes",
    "estado",
    "contra",
    "sino",
    "forma",
    "caso",
    "nada",
    "hacer",
    "general",
    "estaba",
    "poco",
    "estos",
    "presidente",
    "mayor",
    "ante",
    "unos",
    "les",
    "algo",
    "hacia",
    "casa",
    "ellos",
    "ayer",
    "hecho",
    "primera",
    "mucho",
    "mientras",
    "además",
    "quien",
    "momento",
    "millones",
    "esto",
    "españa",
    "hombre",
    "están",
    "pues",
    "hoy",
    "lugar",
    "madrid",
    "nacional",
    "trabajo",
    "otras",
    "mejor",
    "nuevo",
    "decir",
    "algunos",
    "entonces",
    "todas",
    "días",
    "debe",
    "política",
    "cómo",
    "casi",
    "toda",
    "tal",
    "luego",
    "pasado",
    "primer",
    "medio",
    "va",
    "estas",
    "sea",
    "tenía",
    "nunca",
    "poder",
    "aquí",
    "ver",
    "veces",
    "embargo",
    "partido",
    "personas",
    "grupo",
    "cuenta",
    "pueden",
    "tienen",
    "misma",
    "nueva",
    "cual",
    "fueron",
    "mujer",
    "frente",
    "josé",
    "tras",
    "cosas",
    "fin",
    "ciudad",
    "he",
    "social",
    "manera",
    "tener",
    "sistema",
    "será",
    "historia",
    "muchos",
    "juan",
    "tipo",
    "cuatro",
    "dentro",
    "nuestro",
    "punto",
    "dice",
    "ello",
    "cualquier",
    "noche",
    "aún",
];

/// Palabras que buscan las consultas: en el corpus realista caen en rangos medios de frecuencia.
const TOPICAL: &[&str] = &[
    "factura",
    "contrato",
    "pago",
    "reunión",
    "mañana",
    "proyecto",
    "envío",
    "correo",
    "servidor",
    "informe",
    "datos",
    "lunes",
    "banco",
    "cliente",
    "pedido",
    "entrega",
    "precio",
    "propuesta",
    "equipo",
    "oficina",
];

const SYL: &[&str] = &[
    "ba", "be", "bi", "bo", "ca", "ce", "co", "cu", "da", "de", "di", "do", "fa", "fe", "ga", "go",
    "la", "le", "li", "lo", "ma", "me", "mi", "mo", "na", "ne", "ni", "no", "pa", "pe", "pi", "po",
    "ra", "re", "ri", "ro", "sa", "se", "si", "so", "ta", "te", "ti", "to", "va", "ve", "vi", "za",
    "tra", "tre", "pla", "cla", "gra", "bri", "cio", "sión", "dad", "mente", "ción", "ar", "er",
    "ir", "es", "an", "en", "al", "or", "ul", "ñu", "che",
];

/// Palabra de rango `r` (0 = la más frecuente). Las comunes son reales, las temáticas van en rangos 300–2 200 y el
/// resto son palabras inventadas con sílabas del español, distintas para cada rango.
fn word(r: usize) -> String {
    if r < COMMON.len() {
        return COMMON[r].to_string();
    }
    if (300..300 + TOPICAL.len() * 100).contains(&r) && (r - 300).is_multiple_of(100) {
        return TOPICAL[(r - 300) / 100].to_string();
    }
    let mut x = r * 2_654_435_761 % 1_000_003;
    let n = 2 + x % 3;
    let mut w = String::new();
    for _ in 0..n {
        w.push_str(SYL[x % SYL.len()]);
        x /= SYL.len();
        x = x * 31 + r;
    }
    w
}

/// Rango con distribución de Zipf (s = 1) sobre `v` palabras, por inversión de la acumulada aproximada.
fn zipf(u: f64, v: usize) -> usize {
    let g = std::f64::consts::EULER_GAMMA;
    let h = (v as f64).ln() + g;
    ((u * h - g).exp().floor() as usize).min(v - 1)
}

fn realistic(i: usize, rnd: &mut u64) -> Vec<u8> {
    let mut next = || {
        *rnd ^= *rnd << 13;
        *rnd ^= *rnd >> 7;
        *rnd ^= *rnd << 17;
        *rnd
    };
    let mut unit = || (next() >> 11) as f64 / (1u64 << 53) as f64;
    let mut body = String::new();
    let words = 40 + (unit() * 360.0) as usize;
    let mut line = 0;
    for _ in 0..words {
        let w = word(zipf(unit(), 30_000));
        line += w.len() + 1;
        body.push_str(&w);
        if line > 70 {
            body.push_str("\r\n");
            line = 0;
        } else {
            body.push(' ');
        }
    }
    let phrases = [
        "pago del contrato",
        "pago contrato",
        "reunión mañana",
        "factura pendiente",
    ];
    if unit() < 0.02 {
        body.push_str(&format!("\r\n{}.", phrases[(unit() * 4.0) as usize % 4]));
    }
    let subject = format!(
        "{} {} {i}",
        word(zipf(unit(), 30_000)),
        TOPICAL[i % TOPICAL.len()]
    );
    format!(
        "From: Remitente {} <r{}@origen.test>\r\nTo: {USER}\r\nSubject: {subject}\r\nDate: Mon, 7 Dec 2026 10:{:02}:00 +0000\r\nMessage-ID: <{i}.m@origen.test>\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{body}\r\n",
        i % 97,
        i % 97,
        i % 60
    )
    .into_bytes()
}

fn message(i: usize, rnd: &mut u64) -> Vec<u8> {
    let mut next = || {
        *rnd ^= *rnd << 13;
        *rnd ^= *rnd >> 7;
        *rnd ^= *rnd << 17;
        *rnd
    };
    let words = [
        "hola", "factura", "cuenta", "reunión", "mañana", "proyecto", "envío", "correo", "prueba",
        "servidor", "informe", "datos", "lunes", "contrato", "pago",
    ];
    let mut body = String::new();
    for _ in 0..(20 + next() % 60) {
        let mut line = String::new();
        for _ in 0..10 {
            line.push_str(words[(next() % words.len() as u64) as usize]);
            line.push(' ');
        }
        body.push_str(line.trim_end());
        body.push_str("\r\n");
    }
    format!(
        "From: Remitente {} <r{}@origen.test>\r\nTo: {USER}\r\nSubject: {} {i}\r\nDate: Mon, 7 Dec 2026 10:{:02}:00 +0000\r\nMessage-ID: <{i}.banco@origen.test>\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{body}",
        i % 97,
        i % 97,
        words[i % words.len()],
        i % 60
    )
    .into_bytes()
}

fn fill(dir: &str, n: usize, stress: bool) {
    let store = Store::open(std::path::Path::new(dir), StoreOptions::default()).unwrap();
    let h = qm_auth::hash_password(PASS);
    store
        .write_blocking(move |tx| {
            let _ = tx.add_domain("correo.test");
            let a = EmailAddress::parse(USER).unwrap();
            let _ = tx.create_account(&a, Role::User, None);
            tx.set_password(&a, &h)
        })
        .unwrap();
    let acc = store
        .read(|c| queries::account_by_address(c, USER))
        .unwrap()
        .unwrap();
    let inbox = store
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    let t0 = Instant::now();
    let mut rnd = 0x9e37_79b9_7f4a_7c15u64;
    let mut i = 0;
    while i < n {
        let k = (n - i).min(1000);
        let items = (i..i + k)
            .map(|j| {
                let mut f = FlagSet::new();
                if j % 10 < 7 {
                    f.insert(Flag::Seen);
                }
                if j % 50 == 0 {
                    f.insert(Flag::Flagged);
                }
                let m = if stress {
                    message(j, &mut rnd)
                } else {
                    realistic(j, &mut rnd)
                };
                (m, 1_700_000_000 + j as i64 * 60, f)
            })
            .collect();
        store.import_batch(acc.id, inbox.id, items).unwrap();
        i += k;
    }
    println!("ok    {n} mensajes en {:?}", t0.elapsed());
}

struct C {
    io: BufReader<TcpStream>,
    n: u32,
}

impl C {
    async fn cmd(&mut self, c: &str) -> (Duration, usize) {
        self.n += 1;
        let tag = format!("b{}", self.n);
        let t0 = Instant::now();
        self.io
            .get_mut()
            .write_all(format!("{tag} {c}\r\n").as_bytes())
            .await
            .unwrap();
        let mut lines = 0;
        loop {
            let mut l = Vec::new();
            self.io.read_until(b'\n', &mut l).await.unwrap();
            assert!(!l.is_empty(), "conexión cerrada");
            lines += 1;
            if let Some(p) = l.iter().rposition(|b| *b == b'{')
                && l.ends_with(b"}\r\n")
                && let Ok(n) = std::str::from_utf8(&l[p + 1..l.len() - 3])
                    .unwrap_or("")
                    .parse::<usize>()
            {
                let mut buf = vec![0; n];
                self.io.read_exact(&mut buf).await.unwrap();
                continue;
            }
            if l.starts_with(format!("{tag} ").as_bytes()) {
                assert!(
                    l.starts_with(format!("{tag} OK").as_bytes()),
                    "{}",
                    String::from_utf8_lossy(&l)
                );
                return (t0.elapsed(), lines);
            }
        }
    }
}

fn stats(name: &str, mut v: Vec<Duration>) {
    if v.is_empty() {
        println!("{name:<34} (sin datos)");
        return;
    }
    v.sort();
    let p = |q: f64| v[((v.len() as f64 * q).ceil() as usize).clamp(1, v.len()) - 1];
    println!(
        "{name:<34} p50 {:>8.1} ms   p95 {:>8.1} ms   máx {:>8.1} ms",
        p(0.5).as_secs_f64() * 1e3,
        p(0.95).as_secs_f64() * 1e3,
        v[v.len() - 1].as_secs_f64() * 1e3
    );
}

async fn measure(addr: &str, runs: usize) {
    let mut c = C {
        io: BufReader::new(TcpStream::connect(addr).await.unwrap()),
        n: 0,
    };
    let mut g = String::new();
    c.io.read_line(&mut g).await.unwrap();
    c.cmd(&format!("LOGIN {USER} {PASS}")).await;
    let mut sel = vec![];
    let mut exists = 0;
    for _ in 0..runs {
        let (d, _) = c.cmd("SELECT INBOX").await;
        sel.push(d);
        c.cmd("UNSELECT").await;
    }
    let (_, _) = c.cmd("SELECT INBOX").await;
    stats("SELECT INBOX", sel);
    let mut flags = vec![];
    for _ in 0..runs.min(10) {
        let (d, l) = c.cmd("UID FETCH 1:* (FLAGS)").await;
        exists = l - 1;
        flags.push(d);
    }
    stats("UID FETCH 1:* (FLAGS)", flags);
    for q in [
        "UID SEARCH UNSEEN",
        "UID SEARCH FLAGGED SINCE 1-Jan-2024",
        "UID SEARCH FROM r7@origen.test",
        "UID SEARCH SUBJECT contrato",
        "UID SEARCH TEXT \"pago contrato\"",
        "UID SEARCH BODY \"reunión mañana\"",
        "UID SEARCH TEXT banco",
        "UID SEARCH TEXT \"factura pendiente\"",
        "UID SEARCH OR FROM r3@origen.test SUBJECT \"factura 49\"",
    ] {
        let mut v = vec![];
        let k = runs;
        for _ in 0..k {
            v.push(c.cmd(q).await.0);
        }
        stats(q, v);
    }
    let mut hdr = vec![];
    for i in 0..runs {
        let lo = 1 + (i * 997) % (exists.max(51) - 50);
        hdr.push(
            c.cmd(&format!(
                "FETCH {lo}:{} (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])",
                lo + 49
            ))
            .await
            .0,
        );
    }
    stats("FETCH 50 cabeceras (lista de correo)", hdr);
    println!("mensajes en INBOX: {exists}");
}

fn account(i: usize) -> String {
    format!("u{i}@correo.test")
}

fn fill7(dir: &str, n: usize) {
    let store = Store::open(std::path::Path::new(dir), StoreOptions::default()).unwrap();
    let h = qm_auth::hash_password(PASS);
    store
        .write_blocking(move |tx| {
            let _ = tx.add_domain("correo.test");
            for i in 0..7 {
                let a = EmailAddress::parse(&account(i)).unwrap();
                let _ = tx.create_account(&a, Role::User, None);
                tx.set_password(&a, &h)?;
            }
            Ok(())
        })
        .unwrap();
    let mut rnd = 0x2545_f491_4f6c_dd1du64;
    for i in 0..7 {
        let a = account(i);
        let acc = store
            .read(|c| queries::account_by_address(c, &a))
            .unwrap()
            .unwrap();
        let inbox = store
            .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
            .unwrap()
            .unwrap();
        let items = (0..n)
            .map(|j| {
                let mut f = FlagSet::new();
                if j % 10 < 7 {
                    f.insert(Flag::Seen);
                }
                (realistic(j, &mut rnd), 1_700_000_000 + j as i64 * 60, f)
            })
            .collect();
        store.import_batch(acc.id, inbox.id, items).unwrap();
    }
    println!("ok    7 cuentas con {n} mensajes cada una");
}

async fn login(addr: &str, user: &str) -> C {
    let s = TcpStream::connect(addr).await.unwrap();
    let mut c = C {
        io: BufReader::new(s),
        n: 0,
    };
    let mut l = String::new();
    c.io.read_line(&mut l).await.unwrap();
    c.cmd(&format!("LOGIN {user} {PASS}")).await;
    c
}

async fn exists_of(addr: &str, user: &str) -> u64 {
    let mut c = login(addr, user).await;
    c.n += 1;
    let tag = format!("b{}", c.n);
    c.io.get_mut()
        .write_all(format!("{tag} STATUS INBOX (MESSAGES)\r\n").as_bytes())
        .await
        .unwrap();
    let mut n = 0;
    loop {
        let mut l = String::new();
        c.io.read_line(&mut l).await.unwrap();
        if let Some(p) = l.find("MESSAGES ") {
            n = l[p + 9..]
                .trim_end_matches(|c: char| !c.is_ascii_digit())
                .parse()
                .unwrap_or(0);
        }
        if l.starts_with(&tag) {
            return n;
        }
    }
}

fn mail20k(i: usize, to: &str, rnd: &mut u64) -> Vec<u8> {
    let mut body = Vec::new();
    while body.len() < 20_000 {
        body.extend_from_slice(&realistic(i, rnd));
    }
    let mut m = format!(
        "From: Carga <carga@origen.test>\r\nTo: {to}\r\nSubject: carga {i}\r\nMessage-ID: <carga{i}@origen.test>\r\n\r\n"
    )
    .into_bytes();
    // Cuerpo con los puntos iniciales escapados (RFC 5321 §4.5.2).
    for line in String::from_utf8_lossy(&body).split("\r\n") {
        if line.starts_with('.') {
            m.push(b'.');
        }
        m.extend_from_slice(line.as_bytes());
        m.extend_from_slice(b"\r\n");
    }
    m
}

async fn smtp_reply(io: &mut BufReader<TcpStream>) -> String {
    loop {
        let mut l = String::new();
        if io.read_line(&mut l).await.unwrap() == 0 {
            return "cerrado".into();
        }
        if l.len() < 4 || l.as_bytes()[3] == b' ' {
            return l;
        }
    }
}

async fn load(imap: String, smtp: String, secs: u64, rate: u64) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    let stop = Arc::new(AtomicBool::new(false));
    let mut before = vec![];
    for i in 0..7 {
        before.push(exists_of(&imap, &account(i)).await);
    }
    // 100 sesiones en IDLE.
    let notified = Arc::new(AtomicU64::new(0));
    let mut idlers = vec![];
    let env = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (n_idle, n_work, think) = (
        env("QM_IDLE", 100),
        env("QM_WORKERS", 20),
        env("QM_THINK_MS", 100),
    );
    for k in 0..n_idle as usize {
        let (imap, notified, stop) = (imap.clone(), notified.clone(), stop.clone());
        idlers.push(tokio::spawn(async move {
            let mut c = login(&imap, &account(k % 7)).await;
            c.cmd("SELECT INBOX").await;
            c.io.get_mut().write_all(b"i IDLE\r\n").await.unwrap();
            let mut last = 0u64;
            loop {
                let mut l = String::new();
                let r =
                    tokio::time::timeout(Duration::from_millis(500), c.io.read_line(&mut l)).await;
                if stop.load(Relaxed) {
                    let _ = c.io.get_mut().write_all(b"DONE\r\n").await;
                    return last;
                }
                match r {
                    Ok(Ok(0)) => panic!("IDLE cerrado por el servidor"),
                    Ok(Ok(_)) => {
                        if let Some(n) = l
                            .strip_prefix("* ")
                            .and_then(|x| x.strip_suffix(" EXISTS\r\n"))
                        {
                            last = n.parse().unwrap_or(last);
                            notified.fetch_add(1, Relaxed);
                        }
                    }
                    _ => {}
                }
            }
        }));
    }
    // 20 sesiones con FETCH y SEARCH.
    let mut workers = vec![];
    for k in 0..n_work as usize {
        let (imap, stop) = (imap.clone(), stop.clone());
        workers.push(tokio::spawn(async move {
            let mut c = login(&imap, &account(k % 7)).await;
            c.cmd("SELECT INBOX").await;
            let (mut fetch, mut search) = (vec![], vec![]);
            let mut i = k as u64;
            let words = [
                "contrato",
                "factura",
                "reunión",
                "banco",
                "\"pago contrato\"",
                "mañana",
            ];
            while !stop.load(Relaxed) {
                i += 1;
                let lo = 1 + (i * 37) % 1500;
                fetch.push(
                    c.cmd(&format!(
                        "UID FETCH {lo}:{} (FLAGS ENVELOPE RFC822.SIZE)",
                        lo + 19
                    ))
                    .await
                    .0,
                );
                fetch.push(c.cmd(&format!("UID FETCH {} BODY.PEEK[]", lo + 3)).await.0);
                let w = words[i as usize % words.len()];
                let q = if w.is_ascii() {
                    format!("UID SEARCH TEXT {w}")
                } else {
                    format!("UID SEARCH CHARSET UTF-8 TEXT {{{}+}}\r\n{w}", w.len())
                };
                search.push(c.cmd(&q).await.0);
                search.push(c.cmd(&format!("UID SEARCH FROM \"r{}@\"", i % 97)).await.0);
                c.cmd("NOOP").await;
                tokio::time::sleep(Duration::from_millis(think)).await;
            }
            (fetch, search)
        }));
    }
    // Espera a que las 120 sesiones estén dentro (los LOGIN con argon2 cuestan CPU) antes de medir.
    tokio::time::sleep(Duration::from_secs(3)).await;
    println!("carga estable: sesiones abiertas, empieza el SMTP");
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    // SMTP a ritmo fijo, por varias conexiones (como llegan de muchos servidores a la vez).
    let accepted = Arc::new(AtomicU64::new(0));
    let rejected = Arc::new(AtomicU64::new(0));
    let (tx, rx) = tokio::sync::mpsc::channel::<(usize, Instant)>(10_000);
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    let lat = Arc::new(std::sync::Mutex::new(vec![]));
    let mut senders = vec![];
    for _ in 0..env("QM_SMTP_CONNS", 20) {
        let (smtp, rx, accepted, rejected, lat) = (
            smtp.clone(),
            rx.clone(),
            accepted.clone(),
            rejected.clone(),
            lat.clone(),
        );
        senders.push(tokio::spawn(async move {
            let mut io = BufReader::new(TcpStream::connect(&smtp).await.unwrap());
            smtp_reply(&mut io).await;
            io.get_mut()
                .write_all(b"EHLO carga.test\r\n")
                .await
                .unwrap();
            smtp_reply(&mut io).await;
            let mut rnd = 0x1234_5678u64;
            loop {
                let Some((i, due)) = rx.lock().await.recv().await else {
                    break;
                };
                let to = account(i % 7);
                let msg = mail20k(i, &to, &mut rnd);
                io.get_mut()
                    .write_all(
                        format!("MAIL FROM:<carga@origen.test>\r\nRCPT TO:<{to}>\r\nDATA\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                let (a, b, c) = (
                    smtp_reply(&mut io).await,
                    smtp_reply(&mut io).await,
                    smtp_reply(&mut io).await,
                );
                if !(a.starts_with("250") && b.starts_with("250") && c.starts_with("354")) {
                    rejected.fetch_add(1, Relaxed);
                    io.get_mut().write_all(b"RSET\r\n").await.unwrap();
                    smtp_reply(&mut io).await;
                    continue;
                }
                io.get_mut().write_all(&msg).await.unwrap();
                io.get_mut().write_all(b".\r\n").await.unwrap();
                let r = smtp_reply(&mut io).await;
                if r.starts_with("250") {
                    accepted.fetch_add(1, Relaxed);
                    lat.lock().unwrap().push(due.elapsed());
                } else {
                    rejected.fetch_add(1, Relaxed);
                }
            }
        }));
    }
    let t0 = Instant::now();
    let total = secs * rate;
    let mut tick = tokio::time::interval(Duration::from_micros(1_000_000 / rate));
    for i in 0..total as usize {
        tick.tick().await;
        tx.send((i, Instant::now())).await.unwrap();
    }
    drop(tx);
    for s in senders {
        s.await.unwrap();
    }
    let send_time = t0.elapsed();
    println!("fin del envío");
    let _ = std::io::stdout().flush();
    // Deja que los avisos IDLE lleguen.
    tokio::time::sleep(Duration::from_secs(3)).await;
    stop.store(true, Relaxed);
    let mut idle_last = vec![];
    for h in idlers {
        idle_last.push(h.await.unwrap());
    }
    let (mut fetch, mut search) = (vec![], vec![]);
    for w in workers {
        let (f, s) = w.await.unwrap();
        fetch.extend(f);
        search.extend(s);
    }
    let mut after = vec![];
    for i in 0..7 {
        after.push(exists_of(&imap, &account(i)).await);
    }
    let acc = accepted.load(Relaxed);
    let stored: u64 = after.iter().zip(&before).map(|(a, b)| a - b).sum();
    let up_to_date = idle_last
        .iter()
        .enumerate()
        .filter(|(k, n)| **n == after[k % 7])
        .count();
    println!(
        "smtp: {acc} aceptados, {} rechazados en {:.1} s ({:.1} msg/s); guardados {stored}; perdidos {}",
        rejected.load(Relaxed),
        send_time.as_secs_f64(),
        acc as f64 / send_time.as_secs_f64(),
        acc.saturating_sub(stored)
    );
    stats(
        "smtp: desde que toca enviar hasta 250",
        lat.lock().unwrap().clone(),
    );
    println!(
        "idle: {} avisos EXISTS; {up_to_date}/{n_idle} sesiones vieron el conteo final",
        notified.load(Relaxed)
    );
    println!(
        "fetch+search: {} FETCH, {} SEARCH",
        fetch.len(),
        search.len()
    );
    stats("FETCH bajo carga", fetch);
    stats("SEARCH bajo carga", search);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("fill") => fill(
            &a[2],
            a[3].parse().unwrap(),
            a.get(4).is_some_and(|c| c == "estres"),
        ),
        Some("measure") => tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(measure(&a[2], a[3].parse().unwrap())),
        Some("fill7") => fill7(&a[2], a[3].parse().unwrap()),
        Some("load") => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(load(
                a[2].clone(),
                a[3].clone(),
                a[4].parse().unwrap(),
                a[5].parse().unwrap(),
            )),
        _ => eprintln!("uso: bench-imap fill <data_dir> <n> | measure <host:port> <corridas>"),
    }
}
