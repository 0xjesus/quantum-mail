//! API y MCP de punta a punta: almacén, índice de búsqueda, cola con entrega local y un relevo simulado, servidor HTTP
//! real. Cada herramienta del catálogo se llama por `/mcp` (la prueba falla si alguna queda sin llamar) y los
//! permisos se prueban también en negativo.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use qm_api::Api;
use qm_auth::token::Scope;
use qm_queue::{BoxFuture, Job, Outcome, Queue, QueueConfig, Transport, TransportError, Worker};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::{EmailAddress, Flag, FlagSet};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SOFIA: &str = "sofia@correo.test";
const ANA: &str = "ana@correo.test";

#[derive(Default)]
struct Relay(Mutex<Vec<Job>>);
impl Transport for Relay {
    fn send<'a>(&'a self, job: &'a Job) -> BoxFuture<'a, Result<Vec<Outcome>, TransportError>> {
        Box::pin(async move {
            self.0.lock().unwrap().push(job.clone());
            Ok(job
                .rcpts
                .iter()
                .map(|_| Outcome::Delivered("250 2.0.0 ok relevo".into()))
                .collect())
        })
    }
}

struct Env {
    _d: tempfile::TempDir,
    store: Store,
    addr: std::net::SocketAddr,
    relay: Arc<Relay>,
    alerter: Arc<qm_observe::Alerter>,
    index: Arc<qm_imap::fts::Index>,
    tokens: HashMap<&'static str, String>,
    called: Mutex<BTreeSet<String>>,
    _stop: tokio::sync::watch::Sender<bool>,
}

fn msg(from: &str, subject: &str, id: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "From: {from}\r\nTo: Sofía <sofia@correo.test>\r\nSubject: {subject}\r\nDate: Mon, 7 Dec 2026 10:00:00 +0000\r\nMessage-ID: <{id}>\r\n{extra}{body}"
    )
    .into_bytes()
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
    store
        .write(|tx| {
            tx.add_domain("correo.test")?;
            for a in [SOFIA, ANA] {
                tx.create_account(&EmailAddress::parse(a).unwrap(), Role::User, None)?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let acc = |a: &'static str| {
        let s = store.clone();
        async move {
            s.read_async(move |c| queries::account_by_address(c, a))
                .await
                .unwrap()
                .unwrap()
                .id
        }
    };
    let (sofia, ana) = (acc(SOFIA).await, acc(ANA).await);
    let mb = |name: &'static str, a| {
        let s = store.clone();
        async move {
            s.read_async(move |c| queries::mailbox_by_name(c, a, name))
                .await
                .unwrap()
                .unwrap()
                .id
        }
    };
    // Correo de partida en la cuenta de Sofía.
    let pdf = B64.encode(b"%PDF-1.4 factura sintetica");
    let m1 = msg(
        "Ana López <ana@acme.test>",
        "Factura de diciembre",
        "m1@acme.test",
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n",
        &format!(
            "--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVa la factura del mes, número 4471.\r\n--b\r\nContent-Type: application/pdf; name=\"factura.pdf\"\r\nContent-Disposition: attachment; filename=\"factura.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{pdf}\r\n--b--\r\n"
        ),
    );
    let m2 = msg(
        "Beto <beto@acme.test>",
        "Re: Factura de diciembre",
        "m2@acme.test",
        "In-Reply-To: <m1@acme.test>\r\nReferences: <m1@acme.test>\r\n\r\n",
        "Recibida, gracias.\r\n",
    );
    let m3 = msg(
        "Boletín <news@lista.test>",
        "Novedades de la semana",
        "m3@lista.test",
        "List-Unsubscribe: <mailto:baja@lista.test>\r\n\r\n",
        "Ofertas y novedades.\r\n",
    );
    let mut flagged = FlagSet::new();
    flagged.insert(Flag::Flagged);
    store
        .append_bytes_async(
            sofia,
            mb("INBOX", sofia).await,
            m1,
            1_796_600_000,
            FlagSet::new(),
        )
        .await
        .unwrap();
    store
        .append_bytes_async(
            sofia,
            mb("Archive", sofia).await,
            m2,
            1_796_610_000,
            FlagSet::new(),
        )
        .await
        .unwrap();
    store
        .append_bytes_async(sofia, mb("INBOX", sofia).await, m3, 1_796_620_000, flagged)
        .await
        .unwrap();
    let _ = ana;

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let index = Arc::new(qm_imap::fts::Index::open(d.path()).unwrap());
    qm_imap::fts::spawn_indexer(store.clone(), index.clone(), stop_rx.clone());

    let queue = Arc::new(
        Queue::open(
            &d.path().join("queue"),
            QueueConfig::new("mx.correo.test"),
            Arc::new(qm_queue::SystemClock),
        )
        .unwrap(),
    );
    let mut routes = qm_queue::submission::Routes::default();
    routes.set("*", "relay");
    let sub = Arc::new(qm_queue::submission::SubmissionBackend::new(
        store.clone(),
        queue.clone(),
        "mx.correo.test",
        Arc::new(qm_queue::dkim::DkimSigner::default()),
        routes,
    ));
    let relay = Arc::new(Relay::default());
    let mut transports: HashMap<String, Arc<dyn Transport>> = HashMap::new();
    transports.insert(
        "local".into(),
        Arc::new(qm_queue::submission::LocalTransport::new(store.clone())),
    );
    transports.insert("relay".into(), relay.clone());
    let worker = Arc::new(Worker::new(
        queue.clone(),
        transports,
        Arc::new(qm_queue::LogAlerts),
        Arc::new(qm_queue::SystemClock),
    ));
    {
        let (w, rx) = (worker.clone(), stop_rx.clone());
        tokio::spawn(async move { w.run(rx).await });
    }
    let alerter = Arc::new(qm_observe::Alerter::new(
        Some(store.clone()),
        EmailAddress::parse(SOFIA).ok(),
        "mx.correo.test",
    ));

    let mut tokens = HashMap::new();
    let mk = |acc: Option<qm_types::AccountId>, scopes: Vec<Scope>| {
        let s = store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                qm_auth::token::create(&s, acc, &scopes, "prueba", None)
                    .unwrap()
                    .0
            })
            .await
            .unwrap()
        }
    };
    use Scope::*;
    tokens.insert(
        "full",
        mk(Some(sofia), vec![Read, Draft, Organize, Send, Aliases]).await,
    );
    tokens.insert("ro", mk(Some(sofia), vec![Read]).await);
    tokens.insert(
        "confirm",
        mk(Some(sofia), vec![Read, Draft, SendConfirm]).await,
    );
    tokens.insert("ana", mk(Some(ana), vec![Read]).await);
    tokens.insert("admin", mk(None, vec![Admin, Metrics]).await);
    tokens.insert("metrics", mk(None, vec![Metrics]).await);

    let mut api = Api::new(store.clone(), "mx.correo.test");
    api.index = Some(index.clone());
    api.submission = Some(sub);
    api.queue = Some(queue);
    api.alerter = Some(alerter.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(qm_api::serve(l, api, stop_rx));
    let e = Env {
        _d: d,
        store,
        addr,
        relay,
        alerter,
        index,
        tokens,
        called: Mutex::new(BTreeSet::new()),
        _stop: stop_tx,
    };
    e.indexed().await;
    e
}

impl Env {
    /// Espera a que el índice alcance todo lo guardado.
    async fn indexed(&self) {
        for _ in 0..200 {
            let max = self
                .store
                .read(|c| {
                    Ok(queries::messages_after(c, 0, 1_000_000)?
                        .last()
                        .map(|x| x.0.0)
                        .unwrap_or(0))
                })
                .unwrap();
            if self.index.watermark() >= max {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("el índice no se puso al día");
    }

    async fn http(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, String) {
        http(self.addr, method, path, token, body).await
    }

    async fn rest(
        &self,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let (s, b) = self
            .http(method, path, Some(&self.tokens[token]), body)
            .await;
        (s, serde_json::from_str(&b).unwrap_or(json!({"raw": b})))
    }

    async fn rpc(&self, token: &str, method: &str, params: Value) -> Value {
        let (s, b) = self
            .http(
                "POST",
                "/mcp",
                Some(&self.tokens[token]),
                Some(json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})),
            )
            .await;
        assert_eq!(s, 200, "{b}");
        serde_json::from_str(&b).unwrap()
    }

    /// Llama una herramienta por MCP. `Err` con el texto si la herramienta falló.
    async fn tool(&self, token: &str, name: &str, args: Value) -> Result<Value, String> {
        self.called.lock().unwrap().insert(name.to_string());
        let r = self
            .rpc(
                token,
                "tools/call",
                json!({"name": name, "arguments": args}),
            )
            .await;
        let res = &r["result"];
        assert!(res.is_object(), "{r}");
        if res["isError"] == true {
            Err(res["content"][0]["text"].as_str().unwrap().to_string())
        } else {
            Ok(res["structuredContent"].clone())
        }
    }

    async fn ok(&self, token: &str, name: &str, args: Value) -> Value {
        self.tool(token, name, args.clone())
            .await
            .unwrap_or_else(|e| panic!("{name}({args}): {e}"))
    }

    async fn find(&self, token: &str, args: Value) -> Vec<Value> {
        self.ok(token, "search_messages", args).await["messages"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn count(&self, account: &str, folder: &str) -> usize {
        let (a, f) = (account.to_string(), folder.to_string());
        self.store
            .read_async(move |c| {
                let acc = queries::account_by_address(c, &a)?.unwrap();
                let m = queries::mailbox_by_name(c, acc.id, &f)?.unwrap();
                queries::mailbox_count(c, m.id)
            })
            .await
            .unwrap()
    }
}

async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = vec![];
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut out))
        .await
        .expect("respuesta a tiempo")
        .unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut b = String::new();
        let mut r = rest;
        loop {
            let (len, after) = r.split_once("\r\n").unwrap();
            let n = usize::from_str_radix(len.trim(), 16).unwrap();
            if n == 0 {
                break;
            }
            b.push_str(&after[..n]);
            r = &after[n + 2..];
        }
        b
    } else {
        rest.to_string()
    };
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_mcp_tool_works_end_to_end() {
    let e = env().await;
    // Protocolo.
    let r = e.rpc("full", "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "prueba", "version": "1"}})).await;
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(r["result"]["serverInfo"]["name"], "quantum-mail");
    let (s, _) = e
        .http(
            "POST",
            "/mcp",
            Some(&e.tokens["full"]),
            Some(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
        )
        .await;
    assert_eq!(s, 202);
    assert_eq!(e.rpc("full", "ping", json!({})).await["result"], json!({}));
    let names: BTreeSet<String> = e.rpc("full", "tools/list", json!({})).await["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(
        names.contains("send_message") && names.contains("search_messages"),
        "{names:?}"
    );
    assert_eq!(
        e.rpc("full", "nada/raro", json!({})).await["error"]["code"],
        -32601
    );

    // Perfil y carpetas.
    let p = e.ok("full", "get_profile", json!({})).await;
    assert_eq!(p["email"], SOFIA);
    let f = e.ok("full", "list_folders", json!({})).await;
    let folders: Vec<&str> = f["folders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    for n in [
        "INBOX",
        "Drafts",
        "Sent Items",
        "Deleted Items",
        "Junk Mail",
        "Archive",
    ] {
        assert!(folders.contains(&n), "{folders:?}");
    }
    let inbox = f["folders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "INBOX")
        .unwrap();
    assert_eq!(
        (inbox["total"].as_u64(), inbox["unseen"].as_u64()),
        (Some(2), Some(2))
    );

    // Búsqueda.
    let hits = e.find("full", json!({"query": "factura"})).await;
    assert_eq!(hits.len(), 1);
    let m1 = hits[0]["id"].as_str().unwrap().to_string();
    assert_eq!(hits[0]["subject"], "Factura de diciembre");
    assert_eq!(hits[0]["has_attachments"], true);
    assert_eq!(
        e.find("full", json!({"query": "factura", "folder": "*"}))
            .await
            .len(),
        2
    );
    assert_eq!(e.find("full", json!({"from": "ana@acme"})).await.len(), 1);
    assert_eq!(
        e.find("full", json!({"flagged": true})).await[0]["subject"],
        "Novedades de la semana"
    );
    assert_eq!(e.find("full", json!({"unseen": false})).await.len(), 0);
    assert_eq!(
        e.find(
            "full",
            json!({"since": "2026-12-07", "before": "2026-12-08"})
        )
        .await
        .len(),
        1
    );
    assert_eq!(e.find("full", json!({"body": "4471"})).await.len(), 1);
    assert_eq!(
        e.find("full", json!({"query": "ñandú-no-está"}))
            .await
            .len(),
        0
    );

    // Lectura sin marcar, adjunto, hilo.
    let r = e.ok("ro", "read_message", json!({"id": m1})).await;
    assert!(r["text"].as_str().unwrap().contains("número 4471"));
    assert_eq!(r["attachments"][0]["filename"], "factura.pdf");
    assert!(!r["flags"].as_array().unwrap().iter().any(|x| x == "\\Seen"));
    let a = e
        .ok("ro", "get_attachment", json!({"id": m1, "index": 0}))
        .await;
    assert_eq!(
        B64.decode(a["content_base64"].as_str().unwrap()).unwrap(),
        b"%PDF-1.4 factura sintetica"
    );
    assert_eq!(a["content_type"], "application/pdf");
    let t = e.ok("ro", "get_thread", json!({"id": m1})).await;
    let subj: Vec<&str> = t["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["subject"].as_str().unwrap())
        .collect();
    assert_eq!(
        subj,
        vec!["Factura de diciembre", "Re: Factura de diciembre"]
    );
    let r = e
        .ok("full", "read_message", json!({"id": m1, "mark_seen": true}))
        .await;
    assert!(
        r["flags"].as_array().unwrap().iter().any(|x| x == "\\Seen")
            || e.find("full", json!({"unseen": false})).await.len() == 1
    );

    // Borradores.
    let d = e
        .ok(
            "full",
            "create_draft",
            json!({"reply_to_id": m1, "text": "Recibida."}),
        )
        .await;
    let did = d["draft_id"].as_str().unwrap().to_string();
    let g = e.ok("full", "read_message", json!({"id": did})).await;
    assert_eq!(g["subject"], "Re: Factura de diciembre");
    assert_eq!(g["in_reply_to"][0], "m1@acme.test");
    assert_eq!(g["to"][0], "Ana López <ana@acme.test>");
    let ld = e.ok("full", "list_drafts", json!({})).await;
    assert_eq!(ld["drafts"].as_array().unwrap().len(), 1);
    let u = e
        .ok(
            "full",
            "update_draft",
            json!({"draft_id": did, "subject": "Re: Factura (corregida)"}),
        )
        .await;
    let did2 = u["draft_id"].as_str().unwrap().to_string();
    assert_ne!(did, did2);
    assert!(
        e.tool("full", "read_message", json!({"id": did}))
            .await
            .is_err(),
        "el borrador viejo se quitó"
    );
    let g = e.ok("full", "read_message", json!({"id": did2})).await;
    assert_eq!(
        (g["subject"].as_str(), g["text"].as_str().map(str::trim)),
        (Some("Re: Factura (corregida)"), Some("Recibida."))
    );
    assert_eq!(
        g["references"][0], "m1@acme.test",
        "update conserva el hilo"
    );
    e.ok("full", "delete_draft", json!({"draft_id": did2}))
        .await;
    assert_eq!(e.count(SOFIA, "Drafts").await, 0);

    // Enviar: a una cuenta local y a un destino remoto, con adjunto.
    let s = e.ok("full", "send_message", json!({
        "to": [ANA, "Externo <ext@remoto.test>"], "subject": "Hola Ana ñandú", "text": "Va el reporte.",
        "attachments": [{"filename": "reporte.txt", "content_type": "text/plain", "content_base64": B64.encode("contenido")}],
    })).await;
    assert_eq!(s["sent"], true, "{s}");
    assert_eq!(e.count(SOFIA, "Sent Items").await, 1);
    assert_eq!(e.count(SOFIA, "Drafts").await, 0);
    for _ in 0..200 {
        if e.count(ANA, "INBOX").await == 1 && !e.relay.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(e.count(ANA, "INBOX").await, 1, "llegó a la cuenta local");
    let job = e.relay.0.lock().unwrap()[0].clone();
    assert_eq!(job.rcpts, vec!["ext@remoto.test".to_string()]);
    let body = String::from_utf8_lossy(&job.body);
    assert!(body.contains("Received: by mx.correo.test") && !body.contains("Bcc:"));
    let ana_msg = e.find("ana", json!({})).await;
    assert_eq!(ana_msg[0]["subject"], "Hola Ana ñandú");
    let ar = e
        .ok("ana", "read_message", json!({"id": ana_msg[0]["id"]}))
        .await;
    assert_eq!(ar["attachments"][0]["filename"], "reporte.txt");

    // send_draft con Bcc: el Bcc recibe pero no aparece en el mensaje.
    let d = e.ok("full", "create_draft", json!({"to": ["ext2@remoto.test"], "bcc": [ANA], "subject": "Con copia oculta", "text": "x"})).await;
    let s = e
        .ok("full", "send_draft", json!({"draft_id": d["draft_id"]}))
        .await;
    assert_eq!(s["sent"], true);
    assert_eq!(e.count(SOFIA, "Drafts").await, 0);
    for _ in 0..200 {
        if e.count(ANA, "INBOX").await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(e.count(ANA, "INBOX").await, 2, "el Bcc llegó");
    assert!(
        e.relay
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|j| !String::from_utf8_lossy(&j.body).contains("Bcc:"))
    );
    // Un remitente ajeno se rechaza.
    let err = e
        .tool(
            "full",
            "send_message",
            json!({"to": [ANA], "subject": "x", "from": "otro@correo.test"}),
        )
        .await
        .unwrap_err();
    assert!(err.contains("sin_permiso"), "{err}");

    // Estado de entrega de lo enviado.
    let mut st = json!({});
    for _ in 0..200 {
        st = e.ok("ro", "delivery_status", json!({})).await;
        if st["log"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["outcome"] == "entregado")
            .count()
            >= 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let log = st["log"].as_array().unwrap();
    assert!(
        log.iter().any(|l| l["rcpt"] == "ext@remoto.test"
            && l["route"] == "relay"
            && l["response"].as_str().unwrap().starts_with("250")),
        "{st}"
    );
    assert!(
        e.ok("ana", "delivery_status", json!({})).await["log"]
            .as_array()
            .unwrap()
            .is_empty(),
        "cada cuenta ve solo lo suyo"
    );

    // Organizar: banderas, etiquetas, mover, borrar.
    let m3 = e.find("full", json!({"flagged": true})).await[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let fl = e
        .ok(
            "full",
            "set_flags",
            json!({"id": m3, "add": ["$Boletin", "seen"], "remove": ["\\Flagged"]}),
        )
        .await;
    let flags: Vec<&str> = fl["flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert!(
        flags.contains(&"$Boletin") && flags.contains(&"\\Seen") && !flags.contains(&"\\Flagged"),
        "{flags:?}"
    );
    let mv = e
        .ok(
            "full",
            "move_message",
            json!({"id": m3, "folder": "Archive"}),
        )
        .await;
    assert_eq!(mv["folder"], "Archive");
    let del = e
        .ok("full", "delete_message", json!({"id": mv["id"]}))
        .await;
    assert_eq!(del["folder"], "Deleted Items");
    assert!(
        e.tool(
            "full",
            "delete_message",
            json!({"id": m1, "permanent": true})
        )
        .await
        .unwrap_err()
        .contains("solo se borra")
    );
    e.ok(
        "full",
        "delete_message",
        json!({"id": del["id"], "permanent": true}),
    )
    .await;
    assert_eq!(e.count(SOFIA, "Deleted Items").await, 0);

    // Alias.
    let c = e
        .ok(
            "full",
            "create_alias",
            json!({"alias": "tienda.x7k2@correo.test"}),
        )
        .await;
    assert_eq!(c["created"], true);
    assert!(
        e.ok("ro", "list_aliases", json!({})).await["aliases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "tienda.x7k2@correo.test")
    );
    assert!(
        e.tool("full", "create_alias", json!({"alias": "x@otro.test"}))
            .await
            .unwrap_err()
            .contains("sin_permiso")
    );
    assert!(
        e.tool("full", "create_alias", json!({"alias": "ana@correo.test"}))
            .await
            .unwrap_err()
            .contains("ya_existe")
    );
    e.ok(
        "full",
        "delete_alias",
        json!({"alias": "tienda.x7k2@correo.test"}),
    )
    .await;
    assert!(
        e.ok("ro", "list_aliases", json!({})).await["aliases"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Envío con confirmación.
    let before = e.relay.0.lock().unwrap().len();
    let p = e
        .ok(
            "confirm",
            "send_message",
            json!({"to": ["jefe@remoto.test"], "subject": "Propuesta", "text": "¿Va?"}),
        )
        .await;
    assert_eq!(
        (p["sent"].as_bool(), p["needs_confirmation"].as_bool()),
        (Some(false), Some(true))
    );
    let pid = p["pending_id"].as_str().unwrap().to_string();
    let pend = e.ok("confirm", "list_pending_sends", json!({})).await;
    assert_eq!(pend["pending"][0]["pending_id"], pid.as_str());
    assert!(
        e.tool("confirm", "confirm_send", json!({"pending_id": pid}))
            .await
            .unwrap_err()
            .contains("sin_permiso"),
        "quien pide no confirma"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        e.relay.0.lock().unwrap().len(),
        before,
        "nada salió sin confirmar"
    );
    let ok = e
        .ok("full", "confirm_send", json!({"pending_id": pid}))
        .await;
    assert_eq!(ok["sent"], true);
    assert!(
        e.ok("confirm", "list_pending_sends", json!({})).await["pending"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let p2 = e
        .ok(
            "confirm",
            "send_message",
            json!({"to": ["x@remoto.test"], "subject": "No", "text": "no"}),
        )
        .await;
    e.ok(
        "confirm",
        "cancel_send",
        json!({"pending_id": p2["pending_id"]}),
    )
    .await;
    assert!(
        e.tool(
            "full",
            "confirm_send",
            json!({"pending_id": p2["pending_id"]})
        )
        .await
        .is_err()
    );

    // La misma herramienta por REST.
    let (s, v) = e
        .rest(
            "POST",
            "/api/v1/tools/search_messages",
            "ro",
            Some(json!({"query": "factura", "folder": "*"})),
        )
        .await;
    assert_eq!((s, v["total"].as_u64()), (200, Some(2)));
    let (s, v) = e.rest("GET", "/api/v1/tools", "ro", None).await;
    assert_eq!(s, 200);
    assert!(
        v["tools"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != "send_message")
    );

    // Todas las herramientas del catálogo se probaron.
    let all: BTreeSet<String> = qm_api::tools::catalog()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    let called = e.called.lock().unwrap().clone();
    let missing: Vec<_> = all.difference(&called).collect();
    assert!(missing.is_empty(), "herramientas sin prueba: {missing:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_only_token_cannot_send_change_or_delete() {
    let e = env().await;
    let m1 = e.find("ro", json!({"query": "factura"})).await[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let listed: BTreeSet<String> = e.rpc("ro", "tools/list", json!({})).await["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for t in [
        "send_message",
        "send_draft",
        "confirm_send",
        "delete_message",
        "move_message",
        "set_flags",
        "create_draft",
        "update_draft",
        "delete_draft",
        "create_alias",
        "delete_alias",
        "cancel_send",
    ] {
        assert!(
            !listed.contains(t),
            "{t} no debe aparecer para solo lectura"
        );
    }
    let attempts = [
        (
            "send_message",
            json!({"to": ["x@remoto.test"], "subject": "s", "text": "t"}),
        ),
        ("send_draft", json!({"draft_id": "1.1"})),
        ("confirm_send", json!({"pending_id": "ab"})),
        ("delete_message", json!({"id": m1})),
        ("delete_message", json!({"id": m1, "permanent": true})),
        ("move_message", json!({"id": m1, "folder": "Archive"})),
        ("set_flags", json!({"id": m1, "add": ["\\Deleted"]})),
        ("create_draft", json!({"to": ["x@remoto.test"]})),
        ("update_draft", json!({"draft_id": m1})),
        ("delete_draft", json!({"draft_id": m1})),
        ("create_alias", json!({"alias": "a@correo.test"})),
        ("delete_alias", json!({"alias": "a@correo.test"})),
        ("cancel_send", json!({"pending_id": "ab"})),
        ("read_message", json!({"id": m1, "mark_seen": true})),
    ];
    for (name, args) in attempts {
        let err = e.tool("ro", name, args.clone()).await.unwrap_err();
        assert!(err.starts_with("sin_permiso"), "{name}: {err}");
        let (s, _) = e
            .rest("POST", &format!("/api/v1/tools/{name}"), "ro", Some(args))
            .await;
        assert_eq!(s, 403, "{name} por REST");
    }
    // Nada cambió ni salió.
    assert_eq!(
        (
            e.count(SOFIA, "INBOX").await,
            e.count(SOFIA, "Drafts").await,
            e.count(SOFIA, "Sent Items").await
        ),
        (2, 0, 0)
    );
    assert!(e.find("ro", json!({"unseen": true})).await.len() == 2);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(e.relay.0.lock().unwrap().is_empty());
    // Sin permiso de administración ni de métricas.
    assert_eq!(
        e.rest("GET", "/api/v1/admin/status", "ro", None).await.0,
        403
    );
    assert_eq!(
        e.rest(
            "POST",
            "/api/v1/admin/accounts",
            "ro",
            Some(json!({"address": "x@correo.test"}))
        )
        .await
        .0,
        403
    );
    assert_eq!(
        e.http("GET", "/metrics", Some(&e.tokens["ro"]), None)
            .await
            .0,
        403
    );
    // Otra cuenta no ve sus mensajes.
    assert!(
        e.tool("ana", "read_message", json!({"id": m1}))
            .await
            .unwrap_err()
            .starts_with("no_existe")
    );
    // El token de administración no lee correo.
    let (s, b) = e
        .http(
            "POST",
            "/mcp",
            Some(&e.tokens["admin"]),
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})),
        )
        .await;
    assert_eq!(s, 403, "{b}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_tokens_are_refused_and_then_blocked() {
    let e = env().await;
    assert_eq!(e.http("GET", "/healthz", None, None).await.0, 200);
    let (s, _) = e
        .http(
            "POST",
            "/mcp",
            None,
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
        )
        .await;
    assert_eq!(s, 401);
    for i in 0..10 {
        let (s, _) = e
            .http(
                "POST",
                "/mcp",
                Some(&format!("qm_falso{i}")),
                Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
            )
            .await;
        assert_eq!(s, 401);
    }
    // Ya bloqueada la IP: ni con un token bueno.
    let (s, _) = e
        .http(
            "POST",
            "/mcp",
            Some(&e.tokens["full"]),
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
        )
        .await;
    assert_eq!(s, 429);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_api_manages_the_server() {
    let e = env().await;
    let (s, v) = e.rest("GET", "/api/v1/admin/status", "admin", None).await;
    assert_eq!(s, 200);
    assert_eq!(v["accounts"], 2);
    assert!(v["memory"]["rss_bytes"].as_u64().unwrap() > 0);

    assert_eq!(
        e.rest(
            "POST",
            "/api/v1/admin/domains",
            "admin",
            Some(json!({"name": "nuevo.test"}))
        )
        .await
        .0,
        200
    );
    assert!(
        e.rest("GET", "/api/v1/admin/domains", "admin", None)
            .await
            .1["domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == "nuevo.test")
    );
    let (s, v) = e
        .rest(
            "POST",
            "/api/v1/admin/accounts",
            "admin",
            Some(json!({"address": "beto@nuevo.test", "password": "corta"})),
        )
        .await;
    assert_eq!(s, 400, "{v}");
    let (s, _) = e.rest("POST", "/api/v1/admin/accounts", "admin", Some(json!({"address": "beto@nuevo.test", "password": "una clave bastante larga", "quota": 1000000}))).await;
    assert_eq!(s, 200);
    assert_eq!(
        e.rest(
            "POST",
            "/api/v1/admin/accounts",
            "admin",
            Some(json!({"address": "beto@nuevo.test"}))
        )
        .await
        .0,
        409
    );
    let s2 = e.store.clone();
    let acc = tokio::task::spawn_blocking(move || {
        qm_auth::authenticate(&s2, "beto@nuevo.test", "una clave bastante larga")
    })
    .await
    .unwrap();
    assert!(acc.is_ok(), "la contraseña sirve");
    assert_eq!(
        e.rest(
            "POST",
            "/api/v1/admin/accounts/beto@nuevo.test/password",
            "admin",
            Some(json!({"password": "otra clave bastante larga"}))
        )
        .await
        .0,
        200
    );
    let accounts = e
        .rest("GET", "/api/v1/admin/accounts", "admin", None)
        .await
        .1;
    assert!(
        accounts["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["address"] == "beto@nuevo.test" && a["quota"] == 1000000)
    );
    assert_eq!(
        e.rest(
            "POST",
            "/api/v1/admin/aliases",
            "admin",
            Some(json!({"alias": "ventas@nuevo.test", "target": "beto@nuevo.test"}))
        )
        .await
        .0,
        200
    );
    assert!(
        e.rest("GET", "/api/v1/admin/aliases", "admin", None)
            .await
            .1["aliases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["alias"] == "ventas@nuevo.test" && a["target"] == "beto@nuevo.test")
    );
    assert_eq!(
        e.rest(
            "DELETE",
            "/api/v1/admin/aliases/ventas@nuevo.test",
            "admin",
            None
        )
        .await
        .0,
        200
    );

    // Tokens por API: se crea, sirve, se revoca y deja de servir.
    let (s, t) = e
        .rest(
            "POST",
            "/api/v1/admin/tokens",
            "admin",
            Some(json!({"account": "beto@nuevo.test", "scopes": ["read"], "label": "agente"})),
        )
        .await;
    assert_eq!(s, 200, "{t}");
    let tok = t["token"].as_str().unwrap().to_string();
    let (s, _) = http(
        e.addr,
        "POST",
        "/api/v1/tools/get_profile",
        Some(&tok),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        e.rest("GET", "/api/v1/admin/tokens", "admin", None).await.1["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x.get("token").is_none())
    );
    assert_eq!(
        e.rest(
            "DELETE",
            &format!("/api/v1/admin/tokens/{}", t["id"].as_str().unwrap()),
            "admin",
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        http(
            e.addr,
            "POST",
            "/api/v1/tools/get_profile",
            Some(&tok),
            Some(json!({}))
        )
        .await
        .0,
        401
    );
    assert_eq!(
        e.rest(
            "POST",
            "/api/v1/admin/tokens",
            "admin",
            Some(json!({"scopes": ["read"]}))
        )
        .await
        .0,
        400
    );

    assert_eq!(
        e.rest(
            "DELETE",
            "/api/v1/admin/accounts/beto@nuevo.test",
            "admin",
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        e.rest("DELETE", "/api/v1/admin/domains/nuevo.test", "admin", None)
            .await
            .0,
        200
    );

    // Cola, entregas, alertas y envíos pendientes.
    let p = e
        .ok(
            "confirm",
            "send_message",
            json!({"to": ["x@remoto.test"], "subject": "Pendiente", "text": "x"}),
        )
        .await;
    let (s, v) = e.rest("GET", "/api/v1/admin/outbox", "admin", None).await;
    assert_eq!((s, v["pending"].as_array().unwrap().len()), (200, 1));
    let (s, v) = e
        .rest(
            "POST",
            &format!(
                "/api/v1/admin/outbox/{}/confirm",
                p["pending_id"].as_str().unwrap()
            ),
            "admin",
            None,
        )
        .await;
    assert_eq!((s, v["sent"].as_bool()), (200, Some(true)), "{v}");
    for _ in 0..200 {
        if !e.relay.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (s, v) = e
        .rest("GET", "/api/v1/admin/deliveries?limit=10", "admin", None)
        .await;
    assert_eq!(s, 200);
    assert!(
        v["log"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["rcpt"] == "x@remoto.test" && l["sender"] == SOFIA),
        "{v}"
    );
    assert_eq!(
        e.rest("GET", "/api/v1/admin/queue", "admin", None).await.0,
        200
    );
    assert!(e.alerter.raise("disco", "/datos", "quedan 300 MB libres"));
    let al = e.rest("GET", "/api/v1/admin/alerts", "admin", None).await.1;
    assert_eq!(al["alerts"][0]["kind"], "disco");

    // Métricas.
    let (s, m) = e
        .http("GET", "/metrics", Some(&e.tokens["metrics"]), None)
        .await;
    assert_eq!(s, 200);
    for k in [
        "qm_api_requests_total",
        "qm_process_resident_bytes",
        "qm_deliveries_total{route=\"relay\",outcome=\"entregado\"}",
        "qm_alerts_total",
    ] {
        assert!(m.contains(k), "falta {k}");
    }
    // El token de métricas no administra.
    assert_eq!(
        e.rest("GET", "/api/v1/admin/status", "metrics", None)
            .await
            .0,
        403
    );
}
