//! El índice de búsqueda da exactamente lo mismo que leer cada mensaje: dos servidores sobre el mismo almacén, uno con
//! índice y otro sin él, contestan las mismas consultas.
use qm_imap::fts::Index;
use qm_imap::{Imap, ImapConfig, ImapListenOptions};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::{EmailAddress, Flag, FlagSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const USER: &str = "sofia@correo.test";

fn corpus() -> Vec<Vec<u8>> {
    let mut v: Vec<String> = vec![
        // Texto plano con acentos en 8 bits.
        "From: Ana López <ana@acme.test>\r\nTo: sofia@correo.test\r\nSubject: Factura de diciembre\r\nDate: Mon, 7 Dec 2026 10:00:00 -0600\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nHola, va la factura del niño. Pago contrato el lunes 9:00.\r\nÑandú.\r\n".into(),
        // Quoted-printable con salto suave y bytes codificados.
        "From: \"Pagos\" <pagos@banco.test>\r\nTo: Sofía <sofia@correo.test>, otro@x.test\r\nCc: contabilidad@acme.test\r\nSubject: =?UTF-8?Q?Recordatorio_de_pago_=C3=B1and=C3=BA?=\r\nDate: Tue, 8 Dec 2026 09:00:00 +0000\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nSu pago del contr=\r\nato vence. El ni=C3=B1o =3D feliz.\r\n".into(),
        // Base64 en el cuerpo y asunto en base64.
        format!("From: robot@avisos.test\r\nTo: sofia@correo.test\r\nBcc: oculto@acme.test\r\nSubject: =?UTF-8?B?{}?=\r\nDate: Wed, 9 Dec 2026 12:00:00 +0100\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            b64("Aviso de envío número 7"), b64("Texto en base64 con \"comillas\" y la palabra secreta x7k9.")),
        // multipart/alternative: texto y HTML.
        "From: Boletín <news@lista.test>\r\nTo: sofia@correo.test\r\nSubject: Novedades\r\nDate: Thu, 10 Dec 2026 08:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nLas novedades de la semana: reunión mañana.\r\n--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<div><b>Las novedades</b> de la semana: reuni&oacute;n ma&ntilde;ana.</div>\r\n--b1--\r\n".into(),
        // Solo HTML.
        "From: tienda@shop.test\r\nTo: sofia@correo.test\r\nSubject: Tu pedido\r\nDate: Fri, 11 Dec 2026 08:00:00 +0000\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Tu pedido <i>ABC-123</i> va en camino.</p></body></html>\r\n".into(),
        // Adjunto en base64 y cabeceras plegadas.
        format!("From: Ana López\r\n <ana@acme.test>\r\nTo: sofia@correo.test,\r\n\tbeto@acme.test\r\nSubject: Contrato firmado\r\n con anexo\r\nX-Etiqueta: urgente-uno\r\nDate: Sat, 12 Dec 2026 08:00:00 +0000\r\nContent-Type: multipart/mixed; boundary=\"m\"\r\n\r\n--m\r\nContent-Type: text/plain\r\n\r\nVa el contrato.\r\n--m\r\nContent-Type: application/pdf; name=\"contrato.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--m--\r\n", b64("%PDF-1.4 contenido binario del contrato")),
        // Saltos solo con LF, mayúsculas, ISO-8859-1 en Q.
        "From: =?ISO-8859-1?Q?Jos=E9_P=E9rez?= <jose@viejo.test>\nTo: sofia@correo.test\nSubject: =?ISO-8859-1?Q?Informe_a=F1o?=\nDate: 1 Jan 2025 00:00:00 GMT\n\nINFORME ANUAL DEL AÑO\nfactura\n".into(),
        // Sin fecha ni asunto.
        "From: nadie@x.test\r\nTo: sofia@correo.test\r\n\r\nsin asunto ni fecha; pago contrato\r\n".into(),
    ];
    for i in 0..40 {
        v.push(format!(
            "From: Remitente {i} <r{i}@origen.test>\r\nTo: sofia@correo.test\r\nSubject: {} {i}\r\nDate: Mon, {} Dec 2026 10:00:00 +0000\r\n\r\n{}\r\n",
            ["hola", "factura", "contrato", "reunión"][i % 4],
            1 + i % 28,
            ["pago contrato lunes", "nada que ver", "la factura del niño", "ÑANDÚ grande"][i % 4]
        ));
    }
    v.into_iter().map(String::into_bytes).collect()
}

fn b64(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

fn queries_to_try() -> Vec<String> {
    let needles = [
        "ñandú",
        "NIÑO",
        "factura",
        "pago contrato",
        "contrato",
        "=c3=b1",
        "acme",
        "<div",
        "ana@",
        "ana lópez",
        "x7k9",
        "lunes 9:00",
        "\"comillas\"",
        "abc-123",
        "reunión",
        "mañana",
        "josé",
        "año",
        "informe anual",
        "con anexo",
        "urgente-uno",
        "oculto",
        "contabilidad",
        "número 7",
        "r17@origen",
        "ab",
        "zz-no-existe",
        "el ni",
        "va en camino",
    ];
    let mut q = vec![];
    for n in needles {
        for k in [
            "FROM",
            "TO",
            "CC",
            "BCC",
            "SUBJECT",
            "BODY",
            "TEXT",
            "HEADER SUBJECT",
            "HEADER X-Etiqueta",
        ] {
            q.push(format!("{k} {{{}+}}\r\n{n}", n.len()));
        }
        q.push(format!("NOT TEXT {{{}+}}\r\n{n}", n.len()));
        q.push(format!("OR FROM {{{}+}}\r\n{n} SUBJECT factura", n.len()));
        q.push(format!("UNSEEN BODY {{{}+}}\r\n{n}", n.len()));
    }
    for d in [
        "SENTSINCE 9-Dec-2026",
        "SENTBEFORE 9-Dec-2026",
        "SENTON 7-Dec-2026",
        "SENTON 1-Jan-2025",
    ] {
        q.push(d.into());
        q.push(format!("{d} TEXT contrato"));
    }
    q
}

struct Server {
    addr: std::net::SocketAddr,
    _stop: tokio::sync::watch::Sender<bool>,
}

async fn server(store: &Store, index: Option<Arc<Index>>) -> Server {
    let imap = Imap::with_index(
        store.clone(),
        ImapConfig {
            allow_plaintext_auth: true,
            ..Default::default()
        },
        index,
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(qm_imap::serve(l, imap, ImapListenOptions::default(), rx));
    Server { addr, _stop: tx }
}

struct Client {
    io: BufReader<TcpStream>,
    n: u32,
}

impl Client {
    async fn new(s: &Server) -> Client {
        let mut c = Client {
            io: BufReader::new(TcpStream::connect(s.addr).await.unwrap()),
            n: 0,
        };
        c.line().await;
        let r = c.cmd("LOGIN sofia@correo.test \"clave buena\"").await;
        assert!(r.last().unwrap().contains(" OK"), "{r:?}");
        let r = c.cmd("SELECT INBOX").await;
        assert!(r.last().unwrap().contains(" OK"), "{r:?}");
        c
    }

    async fn line(&mut self) -> String {
        let mut l = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), self.io.read_until(b'\n', &mut l))
            .await
            .expect("respuesta a tiempo")
            .unwrap();
        assert!(!l.is_empty(), "conexión cerrada");
        String::from_utf8_lossy(&l).trim_end().to_string()
    }

    async fn cmd(&mut self, c: &str) -> Vec<String> {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.io
            .get_mut()
            .write_all(format!("{tag} {c}\r\n").as_bytes())
            .await
            .unwrap();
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

    async fn search(&mut self, q: &str) -> String {
        let r = self.cmd(&format!("UID SEARCH CHARSET UTF-8 {q}")).await;
        assert!(r.last().unwrap().contains(" OK"), "{q}: {r:?}");
        r.into_iter().find(|l| l.starts_with("* SEARCH")).unwrap()
    }
}

fn catch_up(index: &Index, store: &Store) {
    while index.index_pending(store, 7).unwrap() > 0 {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn index_answers_exactly_like_reading_every_message() {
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
            let a = EmailAddress::parse(USER).unwrap();
            tx.create_account(&a, Role::User, None)?;
            tx.set_password(&a, &h)
        })
        .await
        .unwrap();
    let acc = store
        .read(|c| queries::account_by_address(c, USER))
        .unwrap()
        .unwrap();
    let inbox = store
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    let items = corpus()
        .into_iter()
        .enumerate()
        .map(|(i, m)| {
            let mut f = FlagSet::new();
            if i % 3 == 0 {
                f.insert(Flag::Seen);
            }
            (m, 1_765_000_000 + i as i64 * 3600, f)
        })
        .collect();
    let st = store.clone();
    tokio::task::spawn_blocking(move || st.import_batch(acc.id, inbox.id, items).unwrap())
        .await
        .unwrap();

    let index = Arc::new(Index::open(d.path()).unwrap());
    catch_up(&index, &store);
    let plain = server(&store, None).await;
    let fast = server(&store, Some(index.clone())).await;
    let mut a = Client::new(&plain).await;
    let mut b = Client::new(&fast).await;
    let qs = queries_to_try();
    let mut nonempty = 0;
    for q in &qs {
        let (x, y) = (a.search(q).await, b.search(q).await);
        assert_eq!(x, y, "con y sin índice difieren en: {q}");
        if x != "* SEARCH" {
            nonempty += 1;
        }
    }
    // Que la prueba compare algo: muchas combinaciones (BCC «ñandú») son vacías por naturaleza, pero no la mayoría.
    assert!(nonempty >= qs.len() / 3, "{nonempty} de {}", qs.len());

    // Que el índice de verdad se use: sin el archivo del cuerpo, solo el índice encuentra el mensaje.
    let blob = corpus()[2].clone();
    let path = store.blobs().path(&qm_store::blob::BlobStore::id_of(&blob));
    let saved = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(a.search("TEXT x7k9").await, "* SEARCH");
    assert_eq!(b.search("TEXT x7k9").await, "* SEARCH 3");
    std::fs::write(&path, saved).unwrap();

    // Un mensaje que llega después (todavía sin indexar) también se encuentra.
    let late = "From: tarde@x.test\r\nSubject: llegada tardia\r\n\r\npalabra-nueva-zq\r\n";
    let r = b
        .cmd(&format!("APPEND INBOX {{{}+}}\r\n{late}", late.len()))
        .await;
    assert!(r.last().unwrap().contains(" OK"), "{r:?}");
    a.cmd("NOOP").await;
    for q in ["TEXT palabra-nueva-zq", "SUBJECT tardia"] {
        let (x, y) = (a.search(q).await, b.search(q).await);
        assert_eq!(x, y, "{q}");
        assert_ne!(y, "* SEARCH", "{q}");
    }
    catch_up(&index, &store);
    assert_eq!(
        b.search("TEXT palabra-nueva-zq").await,
        a.search("TEXT palabra-nueva-zq").await
    );

    // Borrar y limpiar: el índice suelta los mensajes que ya no existen.
    b.cmd("UID STORE 1:5 +FLAGS (\\Deleted)").await;
    b.cmd("EXPUNGE").await;
    a.cmd("NOOP").await;
    assert!(index.cleanup(&store).unwrap() >= 5);
    for q in ["TEXT factura", "FROM ana", "BODY contrato"] {
        assert_eq!(a.search(q).await, b.search(q).await, "{q}");
    }
}

#[test]
fn a_stale_or_damaged_index_file_is_rebuilt() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("search.db"), b"esto no es una base").unwrap();
    let ix = Index::open(d.path()).unwrap();
    assert_eq!(ix.watermark(), 0);
}

/// Un mensaje enorme (adjuntos) no entra al índice de texto: se marca como «sin indexar» y la búsqueda lo lee. Así el
/// índice no crece con base64 ni dispara la memoria, y el resultado sigue siendo exacto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn huge_messages_stay_out_of_the_text_index_and_are_still_found() {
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
            let a = EmailAddress::parse(USER).unwrap();
            tx.create_account(&a, Role::User, None)?;
            tx.set_password(&a, &h)
        })
        .await
        .unwrap();
    let acc = store
        .read(|c| queries::account_by_address(c, USER))
        .unwrap()
        .unwrap();
    let inbox = store
        .read(|c| queries::mailbox_by_name(c, acc.id, "INBOX"))
        .unwrap()
        .unwrap();
    // 3 MB de bytes pseudoaleatorios en base64 (como un PDF o una foto), con una marca dentro del base64.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let bin: Vec<u8> = (0..3 * 1024 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    use base64::Engine;
    let enc = base64::engine::general_purpose::STANDARD.encode(&bin);
    let lines: Vec<&str> = enc
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let marca = &lines[1000][10..30].to_ascii_lowercase();
    let big = format!(
        "From: Ana López <ana@acme.test>\r\nTo: sofia@correo.test\r\nSubject: Planos grandes\r\nDate: Mon, 7 Dec 2026 10:00:00 -0600\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"m\"\r\n\r\n--m\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVan los planos del edificio ñandú-77.\r\n--m\r\nContent-Type: application/octet-stream; name=\"planos.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--m--\r\n",
        lines.join("\r\n")
    );
    let mut items: Vec<(Vec<u8>, i64, FlagSet)> = corpus()
        .into_iter()
        .take(10)
        .enumerate()
        .map(|(i, m)| (m, 1_765_000_000 + i as i64 * 3600, FlagSet::new()))
        .collect();
    items.insert(3, (big.into_bytes(), 1_765_100_000, FlagSet::new()));
    let st = store.clone();
    tokio::task::spawn_blocking(move || st.import_batch(acc.id, inbox.id, items).unwrap())
        .await
        .unwrap();

    let index = Arc::new(Index::open(d.path()).unwrap());
    while index.index_pending(&store, 256).unwrap() > 0 {}
    let size: u64 = ["search.db", "search.db-wal"]
        .iter()
        .filter_map(|f| std::fs::metadata(d.path().join(f)).ok())
        .map(|m| m.len())
        .sum();
    assert!(size < 2 * 1024 * 1024, "el índice creció a {size} bytes");
    let hits = index
        .lookup(&[(qm_imap::fts::Field::Body, "ñandú-77".into())], true)
        .unwrap();
    assert!(hits.watermark >= 11, "todo procesado: {}", hits.watermark);
    assert!(
        !hits.covers(4),
        "el mensaje enorme no se contesta desde el índice"
    );
    assert!(hits.covers(3) && hits.covers(5));
    assert!(
        hits.sent.as_ref().unwrap().contains_key(&4),
        "la fecha del enorme sí se guarda"
    );

    let plain = server(&store, None).await;
    let fast = server(&store, Some(index.clone())).await;
    let mut a = Client::new(&plain).await;
    let mut b = Client::new(&fast).await;
    for q in [
        format!("BODY {{{}+}}\r\nñandú-77", "ñandú-77".len()),
        format!("BODY \"{marca}\""),
        format!("TEXT \"{marca}\""),
        "SUBJECT planos".into(),
        "SENTON 7-Dec-2026".into(),
        "SENTON 7-Dec-2026 TEXT edificio".into(),
        "TEXT factura".into(),
        "FROM ana".into(),
    ] {
        let (x, y) = (a.search(&q).await, b.search(&q).await);
        assert_eq!(x, y, "con y sin índice difieren en: {q}");
    }
    assert_eq!(b.search("BODY edificio").await, "* SEARCH 4");
    assert_eq!(b.search(&format!("BODY \"{marca}\"")).await, "* SEARCH 4");
}
