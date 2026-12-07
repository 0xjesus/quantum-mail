//! Una conexión IMAP: lectura de comandos (con literales), estados y comandos.
use crate::mime::{self, Spec};
use crate::search::{self, Ctx, Item, Parsed};
use crate::selected::{RecentTracker, Selected};
use crate::wire::{self, string};
use base64::Engine;
use chrono::{TimeZone, Utc};
use imap_codec::CommandCodec;
use imap_codec::decode::Decoder;
use imap_codec::imap_types::command::{Command, CommandBody};
use imap_codec::imap_types::fetch::{
    Macro, MacroOrMessageDataItemNames, MessageDataItemName, Section,
};
use imap_codec::imap_types::flag::{Flag as IFlag, StoreResponse, StoreType};
use imap_codec::imap_types::mailbox::{ListMailbox, Mailbox as IMailbox};
use imap_codec::imap_types::search::SearchKey;
use imap_codec::imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use imap_codec::imap_types::status::StatusDataItemName;
use qm_auth::{AuthError, Throttle};
use qm_store::{FlagMode, Store, StoreError, queries};
use qm_types::{AccountId, Flag, FlagSet, MailboxId, Uid};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::broadcast::error::RecvError;

/// Configuración compartida de todas las sesiones.
pub struct ImapConfig {
    pub hostname: String,
    /// Tamaño máximo de un mensaje (APPENDLIMIT) y de un literal.
    pub max_message_size: usize,
    /// Permitir LOGIN sin TLS (solo para pruebas en una red local).
    pub allow_plaintext_auth: bool,
    pub login_timeout: Duration,
    /// RFC 3501: al menos 30 minutos.
    pub idle_timeout: Duration,
}

impl Default for ImapConfig {
    fn default() -> Self {
        ImapConfig {
            hostname: "localhost".into(),
            max_message_size: 32 * 1024 * 1024,
            allow_plaintext_auth: false,
            login_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(30 * 60),
        }
    }
}

/// Estado compartido del servicio IMAP.
pub struct Imap {
    pub store: Store,
    pub cfg: ImapConfig,
    pub throttle: Throttle,
    pub recent: RecentTracker,
    /// Índice de búsqueda de texto. Sin él, SEARCH lee cada mensaje (mismo resultado, más lento).
    pub index: Option<Arc<crate::fts::Index>>,
}

impl Imap {
    pub fn new(store: Store, cfg: ImapConfig) -> Arc<Imap> {
        Self::with_index(store, cfg, None)
    }

    pub fn with_index(
        store: Store,
        cfg: ImapConfig,
        index: Option<Arc<crate::fts::Index>>,
    ) -> Arc<Imap> {
        Arc::new(Imap {
            store,
            cfg,
            index,
            throttle: Throttle::new(qm_auth::ThrottlePolicy {
                max_failures: 10,
                window: Duration::from_secs(600),
                block_for: Duration::from_secs(900),
            }),
            recent: RecentTracker::default(),
        })
    }
}

const MAX_LINE: usize = 64 * 1024;
const MAX_BAD: u32 = 20;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

enum Frame {
    Command(Vec<u8>),
    /// Literal demasiado grande: se respondió y se descartó.
    TooBig,
    Eof,
}

#[derive(PartialEq)]
enum Flow {
    Continue,
    Close,
}

pub struct Session<S> {
    io: BufReader<S>,
    imap: Arc<Imap>,
    peer: IpAddr,
    tls: bool,
    account: Option<AccountId>,
    login: String,
    sel: Option<Selected>,
    out: Vec<u8>,
    changes: tokio::sync::broadcast::Receiver<MailboxId>,
    shutdown: tokio::sync::watch::Receiver<bool>,
    bad: u32,
    /// Opciones de `SEARCH RETURN` del comando en curso (ESEARCH).
    esearch: Option<(String, crate::ext::Esearch)>,
}

type R<T> = std::result::Result<T, String>;

/// Respuesta de un comando: (estado, código opcional, texto).
struct Done(&'static str, String);

fn ok(t: &str) -> Done {
    Done("OK", t.to_string())
}
fn no(t: &str) -> Done {
    Done("NO", t.to_string())
}
fn bad(t: &str) -> Done {
    Done("BAD", t.to_string())
}

fn store_err(e: StoreError) -> Done {
    match e {
        StoreError::NotFound(_) => no("[NONEXISTENT] No existe esa carpeta"),
        StoreError::Conflict(_) => no("[ALREADYEXISTS] Ya existe"),
        StoreError::QuotaExceeded => no("[OVERQUOTA] Cuota excedida"),
        StoreError::Invalid(m) => no(&format!("[CANNOT] {m}")),
        e => {
            tracing::error!("imap: error del almacén: {e}");
            no("[SERVERBUG] Error interno")
        }
    }
}

fn mailbox_name(m: &IMailbox) -> R<String> {
    match m {
        IMailbox::Inbox => Ok("INBOX".into()),
        IMailbox::Other(o) => {
            let s = std::str::from_utf8(o.as_ref())
                .map_err(|_| "nombre de carpeta no es UTF-8".to_string())?;
            let s = crate::utf7::from_client(s.trim_end_matches('/'));
            if s.eq_ignore_ascii_case("INBOX") {
                Ok("INBOX".into())
            } else {
                Ok(s)
            }
        }
    }
}

fn to_flag(f: &IFlag) -> Option<Flag> {
    let s = match f {
        IFlag::Answered => "\\Answered".to_string(),
        IFlag::Deleted => "\\Deleted".into(),
        IFlag::Draft => "\\Draft".into(),
        IFlag::Flagged => "\\Flagged".into(),
        IFlag::Seen => "\\Seen".into(),
        IFlag::Keyword(a) => a.as_ref().to_string(),
        IFlag::Extension(_) => return None,
    };
    Flag::parse(&s)
}

fn imap_date(t: i64) -> String {
    Utc.timestamp_opt(t, 0)
        .single()
        .unwrap_or_default()
        .format("%d-%b-%Y %H:%M:%S +0000")
        .to_string()
}

/// Compacta UIDs ordenados: `1:3,7,9:10`.
fn uid_set(uids: &[u32]) -> String {
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < uids.len() {
        let mut j = i;
        while j + 1 < uids.len() && uids[j + 1] == uids[j] + 1 {
            j += 1;
        }
        out.push(if i == j {
            uids[i].to_string()
        } else {
            format!("{}:{}", uids[i], uids[j])
        });
        i = j + 1;
    }
    out.join(",")
}

/// Patrón de LIST (`*` cualquier cosa, `%` sin cruzar el separador).
fn list_match(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| list_match(rest, &name[i..])),
        Some((b'%', rest)) => (0..=name.len())
            .take_while(|&i| i == 0 || name[i - 1] != b'/')
            .any(|i| list_match(rest, &name[i..])),
        Some((c, rest)) => name.first() == Some(c) && list_match(rest, &name[1..]),
    }
}

#[derive(Default)]
struct ListOpts {
    lsub: bool,
    sel_subscribed: bool,
    sel_special_use: bool,
    recursive_match: bool,
    ret_subscribed: bool,
}

fn list_match_mailbox(pattern: &str, name: &str) -> bool {
    // INBOX no distingue mayúsculas.
    let p = if pattern.len() >= 5 && pattern[..5].eq_ignore_ascii_case("INBOX") {
        format!("INBOX{}", &pattern[5..])
    } else {
        pattern.to_string()
    };
    list_match(p.as_bytes(), name.as_bytes())
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Session<S> {
    pub fn new(
        stream: S,
        imap: Arc<Imap>,
        peer: IpAddr,
        tls: bool,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        let changes = imap.store.subscribe();
        Session {
            io: BufReader::with_capacity(16 * 1024, stream),
            imap,
            peer,
            tls,
            account: None,
            login: String::new(),
            sel: None,
            out: Vec::with_capacity(16 * 1024),
            changes,
            shutdown,
            bad: 0,
            esearch: None,
        }
    }

    fn can_login(&self) -> bool {
        self.tls || self.imap.cfg.allow_plaintext_auth
    }

    fn capabilities(&self) -> String {
        let mut c = String::from(
            "IMAP4rev1 SASL-IR LITERAL+ ID ENABLE IDLE NAMESPACE UIDPLUS MOVE SPECIAL-USE UNSELECT CHILDREN ESEARCH LIST-EXTENDED",
        );
        c.push_str(&format!(" APPENDLIMIT={}", self.imap.cfg.max_message_size));
        if self.account.is_none() {
            if self.can_login() {
                c.push_str(" AUTH=PLAIN");
            } else {
                c.push_str(" LOGINDISABLED");
            }
        }
        c
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        if !self.out.is_empty() {
            self.io.get_mut().write_all(&self.out).await?;
            self.out.clear();
        }
        self.io.get_mut().flush().await
    }

    fn w(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    /// Sesión ya autenticada (solo para fuzzing: evita el costo de argon2 en cada caso).
    #[doc(hidden)]
    pub fn preauthenticated(mut self, account: AccountId, login: &str) -> Self {
        self.account = Some(account);
        self.login = login.to_string();
        self
    }

    pub async fn run(mut self) {
        let _active = qm_observe::metrics::GaugeGuard::new(&qm_observe::metrics::IMAP_SESSIONS);
        let greet = format!(
            "* OK [CAPABILITY {}] {} quantum-mail listo\r\n",
            self.capabilities(),
            self.imap.cfg.hostname
        );
        self.w(&greet);
        if self.flush().await.is_err() {
            return;
        }
        loop {
            let timeout = if self.account.is_some() {
                self.imap.cfg.idle_timeout
            } else {
                self.imap.cfg.login_timeout
            };
            let mut sd = self.shutdown.clone();
            let frame = tokio::select! {
                f = tokio::time::timeout(timeout, self.read_frame()) => f,
                _ = stopped(&mut sd) => {
                    self.w("* BYE el servidor se está apagando\r\n");
                    let _ = self.flush().await;
                    return;
                }
            };
            let frame = match frame {
                Err(_) => {
                    self.w("* BYE tiempo de espera agotado\r\n");
                    let _ = self.flush().await;
                    return;
                }
                Ok(Err(_)) => return,
                Ok(Ok(f)) => f,
            };
            let buf = match frame {
                Frame::Eof => return,
                Frame::TooBig => {
                    if self.flush().await.is_err() {
                        return;
                    }
                    continue;
                }
                Frame::Command(b) => b,
            };
            let flow = self.dispatch(&buf).await;
            if self.flush().await.is_err() || flow == Flow::Close {
                return;
            }
            if self.bad >= MAX_BAD {
                self.w("* BYE demasiados errores\r\n");
                let _ = self.flush().await;
                return;
            }
        }
    }

    /// Lee una línea (con su fin de línea), hasta `MAX_LINE`.
    async fn read_line(&mut self, buf: &mut Vec<u8>) -> std::io::Result<bool> {
        let start = buf.len();
        loop {
            let avail = self.io.fill_buf().await?;
            if avail.is_empty() {
                return Ok(buf.len() > start);
            }
            if let Some(p) = avail.iter().position(|&b| b == b'\n') {
                buf.extend_from_slice(&avail[..=p]);
                self.io.consume(p + 1);
                return Ok(true);
            }
            let n = avail.len();
            buf.extend_from_slice(avail);
            self.io.consume(n);
            if buf.len() - start > MAX_LINE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "línea demasiado larga",
                ));
            }
        }
    }

    async fn read_frame(&mut self) -> std::io::Result<Frame> {
        let mut buf = Vec::new();
        loop {
            let start = buf.len();
            if !self.read_line(&mut buf).await? {
                return Ok(Frame::Eof);
            }
            let Some((n, nonsync)) = literal_announced(&buf[start..]) else {
                return Ok(Frame::Command(buf));
            };
            let limit = self.imap.cfg.max_message_size + MAX_LINE;
            if n > self.imap.cfg.max_message_size || buf.len() + n > limit {
                let tag = buf
                    .split(|&b| b == b' ')
                    .next()
                    .map(|t| String::from_utf8_lossy(t).to_string());
                let tag = tag.filter(|t| {
                    !t.is_empty() && t.len() < 64 && t.bytes().all(|b| b.is_ascii_graphic())
                });
                if nonsync {
                    // Hay que leer y tirar lo que ya viene en camino, y el resto del comando.
                    self.discard(n).await?;
                    let mut rest = Vec::new();
                    loop {
                        rest.clear();
                        if !self.read_line(&mut rest).await? {
                            return Ok(Frame::Eof);
                        }
                        match literal_announced(&rest) {
                            Some((m, true)) => self.discard(m).await?,
                            _ => break,
                        }
                    }
                }
                let t = tag.unwrap_or_else(|| "*".into());
                self.w(&format!(
                    "{t} NO [TOOBIG] El mensaje es demasiado grande\r\n"
                ));
                return Ok(Frame::TooBig);
            }
            if !nonsync {
                self.w("+ Listo para recibir\r\n");
                self.flush().await?;
            }
            let at = buf.len();
            buf.resize(at + n, 0);
            self.io.read_exact(&mut buf[at..]).await?;
        }
    }

    async fn discard(&mut self, mut n: usize) -> std::io::Result<()> {
        let mut sink = vec![0u8; 64 * 1024];
        while n > 0 {
            let k = n.min(sink.len());
            self.io.read_exact(&mut sink[..k]).await?;
            n -= k;
        }
        Ok(())
    }

    async fn dispatch(&mut self, buf: &[u8]) -> Flow {
        self.esearch = None;
        let tag_of = |buf: &[u8]| {
            buf.split(|&b| b == b' ' || b == b'\r' || b == b'\n')
                .next()
                .filter(|t| {
                    !t.is_empty()
                        && t.len() < 64
                        && t.iter()
                            .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]+".contains(b))
                })
                .map(|t| String::from_utf8_lossy(t).to_string())
        };
        // LIST-EXTENDED: se atiende aquí entero.
        match crate::ext::list_extended(buf) {
            Ok(None) => {}
            r => {
                let tag = tag_of(buf).unwrap_or_else(|| "*".into());
                let done = match r {
                    _ if tag == "*" => bad("Error de sintaxis en el comando"),
                    _ if self.account.is_none() => bad("Primero hay que autenticarse"),
                    Ok(Some(l)) => {
                        self.list_core(
                            l.reference,
                            l.patterns,
                            ListOpts {
                                lsub: false,
                                sel_subscribed: l.sel_subscribed,
                                sel_special_use: l.sel_special_use,
                                recursive_match: l.recursive_match,
                                ret_subscribed: l.ret_subscribed,
                            },
                        )
                        .await
                    }
                    Err(e) => bad(&e),
                    Ok(None) => unreachable!(),
                };
                if done.0 == "BAD" {
                    self.bad += 1;
                }
                self.w(&format!("{tag} {} {}\r\n", done.0, done.1));
                return Flow::Continue;
            }
        }
        // ESEARCH: se quita `RETURN (...)` y el resto lo lee el decodificador.
        let rewritten;
        let buf = match crate::ext::search_return(buf) {
            Ok(None) => buf,
            Ok(Some((b, o))) => {
                self.esearch = Some((tag_of(buf).unwrap_or_default(), o));
                rewritten = b;
                &rewritten[..]
            }
            Err(e) => {
                self.bad += 1;
                let tag = tag_of(buf).unwrap_or_else(|| "*".into());
                self.w(&format!("{tag} BAD {e}\r\n"));
                return Flow::Continue;
            }
        };
        let quirk;
        let buf = match crate::ext::search_bare_charset(buf) {
            Some(b) => {
                quirk = b;
                &quirk[..]
            }
            None => buf,
        };
        let cmd = match CommandCodec::default().decode(buf) {
            Ok((b"", cmd)) => cmd,
            _ => {
                self.bad += 1;
                let tag = tag_of(buf).unwrap_or_else(|| "*".into());
                self.w(&format!("{tag} BAD Error de sintaxis en el comando\r\n"));
                return Flow::Continue;
            }
        };
        let tag = cmd.tag.inner().to_string();
        let (done, flow) = self.command(&tag, cmd).await;
        if done.0 == "BAD" {
            self.bad += 1;
        }
        self.out
            .extend_from_slice(format!("{tag} {} {}\r\n", done.0, done.1).as_bytes());
        flow
    }

    async fn command(&mut self, tag: &str, cmd: Command<'_>) -> (Done, Flow) {
        let authed = self.account.is_some();
        let selected = self.sel.is_some();
        let d = match cmd.body {
            CommandBody::Capability => {
                let c = self.capabilities();
                self.w(&format!("* CAPABILITY {c}\r\n"));
                ok("Capacidades")
            }
            CommandBody::Noop => {
                self.sync(true).await;
                ok("NOOP")
            }
            CommandBody::Check if selected => {
                self.sync(true).await;
                ok("CHECK")
            }
            CommandBody::Logout => {
                self.w("* BYE hasta luego\r\n");
                return (ok("LOGOUT"), Flow::Close);
            }
            CommandBody::Id { .. } => {
                self.w("* ID (\"name\" \"quantum-mail\")\r\n");
                ok("ID")
            }
            CommandBody::Login { username, password } if !authed => {
                let u = String::from_utf8_lossy(username.as_ref()).to_string();
                let p = String::from_utf8_lossy(password.declassify().as_ref()).to_string();
                self.login(&u, &p).await
            }
            CommandBody::Authenticate {
                mechanism,
                initial_response,
            } if !authed => {
                if !mechanism.as_ref().eq_ignore_ascii_case("PLAIN") {
                    no("Mecanismo no soportado")
                } else if !self.can_login() {
                    no("[PRIVACYREQUIRED] Hace falta TLS")
                } else {
                    let data = match initial_response {
                        Some(d) => Some(d.declassify().to_vec()),
                        None => {
                            self.w("+ \r\n");
                            if self.flush().await.is_err() {
                                return (no("cancelado"), Flow::Close);
                            }
                            let mut line = Vec::new();
                            match self.read_line(&mut line).await {
                                Ok(true) => {
                                    let l = String::from_utf8_lossy(&line).trim().to_string();
                                    if l == "*" {
                                        None
                                    } else {
                                        base64::engine::general_purpose::STANDARD
                                            .decode(l)
                                            .ok()
                                            .or(Some(vec![0xff]))
                                    }
                                }
                                _ => return (no("cancelado"), Flow::Close),
                            }
                        }
                    };
                    match data {
                        None => bad("Autenticación cancelada"),
                        Some(d) => {
                            let parts: Vec<&[u8]> = d.split(|&b| b == 0).collect();
                            if parts.len() != 3 || (!parts[0].is_empty() && parts[0] != parts[1]) {
                                no("[AUTHENTICATIONFAILED] Credenciales inválidas")
                            } else {
                                let u = String::from_utf8_lossy(parts[1]).to_string();
                                let p = String::from_utf8_lossy(parts[2]).to_string();
                                self.login(&u, &p).await
                            }
                        }
                    }
                }
            }
            CommandBody::Login { .. } | CommandBody::Authenticate { .. } => bad("Ya autenticado"),
            _ if !authed => bad("Primero hay que autenticarse"),
            CommandBody::Enable { .. } => {
                self.w("* ENABLED\r\n");
                ok("ENABLE")
            }
            CommandBody::Namespace => {
                self.w("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n");
                ok("NAMESPACE")
            }
            CommandBody::Select { mailbox, .. } => self.select(&mailbox, false).await,
            CommandBody::Examine { mailbox, .. } => self.select(&mailbox, true).await,
            CommandBody::Create { mailbox } => self.create(&mailbox).await,
            CommandBody::Delete { mailbox } => self.delete(&mailbox).await,
            CommandBody::Rename { from, to } => self.rename(&from, &to).await,
            CommandBody::Subscribe { mailbox } => self.subscribe(&mailbox, true).await,
            CommandBody::Unsubscribe { mailbox } => self.subscribe(&mailbox, false).await,
            CommandBody::List {
                reference,
                mailbox_wildcard,
            } => self.list(&reference, &mailbox_wildcard, false).await,
            CommandBody::Lsub {
                reference,
                mailbox_wildcard,
            } => self.list(&reference, &mailbox_wildcard, true).await,
            CommandBody::Status {
                mailbox,
                item_names,
            } => self.status(&mailbox, &item_names).await,
            CommandBody::Append {
                mailbox,
                flags,
                date,
                message,
            } => {
                let bytes: &[u8] = match &message {
                    imap_codec::imap_types::extensions::binary::LiteralOrLiteral8::Literal(l) => {
                        l.as_ref()
                    }
                    imap_codec::imap_types::extensions::binary::LiteralOrLiteral8::Literal8(l) => {
                        l.data.as_ref()
                    }
                };
                let date = date.map(|d| d.as_ref().timestamp());
                self.append(&mailbox, &flags, date, bytes).await
            }
            CommandBody::Idle => return self.idle(tag).await,
            _ if !selected => bad("No hay carpeta seleccionada"),
            CommandBody::Close => {
                if !self.sel.as_ref().is_some_and(|s| s.readonly) {
                    let id = self.sel.as_ref().map(|s| s.id).expect("seleccionada");
                    let uids: Vec<Uid> = self.deleted_uids(None);
                    let _ = self
                        .imap
                        .store
                        .write(move |tx| expunge_if_deleted(tx, id, &uids))
                        .await;
                }
                self.sel = None;
                ok("CLOSE")
            }
            CommandBody::Unselect => {
                self.sel = None;
                ok("UNSELECT")
            }
            CommandBody::Expunge => self.expunge(None).await,
            CommandBody::ExpungeUid { sequence_set } => self.expunge(Some(&sequence_set)).await,
            CommandBody::Search {
                charset,
                criteria,
                uid,
            } => {
                if let Some(c) = charset
                    && !["UTF-8", "US-ASCII"]
                        .iter()
                        .any(|x| c.as_ref().eq_ignore_ascii_case(x))
                {
                    no("[BADCHARSET (UTF-8 US-ASCII)] Juego de caracteres no soportado")
                } else {
                    let key = SearchKey::And(criteria);
                    self.search(&key, uid).await
                }
            }
            CommandBody::Fetch {
                sequence_set,
                macro_or_item_names,
                uid,
                ..
            } => self.fetch(&sequence_set, &macro_or_item_names, uid).await,
            CommandBody::Store {
                sequence_set,
                kind,
                response,
                flags,
                uid,
                ..
            } => {
                self.store_cmd(&sequence_set, kind, response, &flags, uid)
                    .await
            }
            CommandBody::Copy {
                sequence_set,
                mailbox,
                uid,
            } => self.copy(&sequence_set, &mailbox, uid, false).await,
            CommandBody::Move {
                sequence_set,
                mailbox,
                uid,
            } => self.copy(&sequence_set, &mailbox, uid, true).await,
            _ => bad("Comando no soportado"),
        };
        // Tras cada comando, la vista se pone al día (sin borrados durante FETCH/STORE/SEARCH por secuencia).
        (d, Flow::Continue)
    }

    async fn login(&mut self, user: &str, pass: &str) -> Done {
        if !self.can_login() {
            return no("[PRIVACYREQUIRED] Hace falta TLS");
        }
        let t = now() as u64;
        let keys = [
            format!("ip:{}", self.peer),
            format!("cuenta:{}", user.to_ascii_lowercase()),
        ];
        if keys.iter().any(|k| self.imap.throttle.check(k, t).is_err()) {
            return no("[UNAVAILABLE] Demasiados intentos fallidos, espere unos minutos");
        }
        let r = qm_auth::authenticate_async(&self.imap.store, user, pass).await;
        match r {
            Ok(a) => {
                self.imap.throttle.record_success(&keys[1]);
                self.account = Some(a);
                self.login = user.to_string();
                qm_observe::metrics::IMAP_LOGINS.inc();
                tracing::info!(login = user, peer = %self.peer, "imap: autenticado");
                let c = self.capabilities();
                Done("OK", format!("[CAPABILITY {c}] Sesión iniciada"))
            }
            Err(AuthError::Internal(e)) => {
                tracing::error!("imap: error al autenticar: {e}");
                no("[UNAVAILABLE] Error temporal")
            }
            Err(_) => {
                for k in &keys {
                    self.imap.throttle.record_failure(k, t);
                }
                qm_observe::metrics::AUTH_FAILURES.inc();
                tracing::warn!(login = user, peer = %self.peer, "imap: autenticación fallida");
                no("[AUTHENTICATIONFAILED] Credenciales inválidas")
            }
        }
    }

    fn acct(&self) -> AccountId {
        self.account.expect("autenticado")
    }

    async fn mailbox_by_name(&self, name: &str) -> Option<qm_store::Mailbox> {
        let (a, n) = (self.acct(), name.to_string());
        self.imap
            .store
            .read_async(move |c| queries::mailbox_by_name(c, a, &n))
            .await
            .ok()
            .flatten()
    }

    /// Pone al día la carpeta seleccionada y escribe lo que cambió.
    async fn sync(&mut self, allow_expunge: bool) {
        let Some(s) = &self.sel else { return };
        // Vaciar avisos pendientes: esta lectura ya ve todo lo confirmado.
        while !matches!(
            self.changes.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty
                | tokio::sync::broadcast::error::TryRecvError::Closed)
        ) {}
        let (id, modseq, known, max) = (s.id, s.modseq, s.msgs.len(), s.max_uid());
        let snap = match self
            .imap
            .store
            .read_async(move |c| Selected::snapshot(c, id, modseq, known, max))
            .await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("imap: no se pudo leer la carpeta: {e}");
                return;
            }
        };
        let imap = self.imap.clone();
        let mut out = std::mem::take(&mut self.out);
        let alive = self.sel.as_mut().expect("seleccionada").apply(
            snap,
            allow_expunge,
            &imap.recent,
            &mut out,
        );
        self.out = out;
        if !alive {
            self.w("* BYE la carpeta seleccionada fue borrada\r\n");
            self.sel = None;
        }
    }

    async fn select(&mut self, m: &IMailbox<'_>, readonly: bool) -> Done {
        self.sel = None;
        let name = match mailbox_name(m) {
            Ok(n) => n,
            Err(e) => return no(&e),
        };
        let Some(mb) = self.mailbox_by_name(&name).await else {
            return no("[NONEXISTENT] No existe esa carpeta");
        };
        let r = self
            .imap
            .store
            .read_async(move |c| Selected::load(c, mb, readonly))
            .await;
        let (mut s, uids) = match r {
            Ok(x) => x,
            Err(e) => return store_err(e),
        };
        s.init_recent(&self.imap.recent, uids);
        let first_unseen = s.msgs.iter().position(|m| !m.flags.contains(&Flag::Seen));
        let fl = s.flags_line();
        self.w(&fl);
        self.w(&format!(
            "* {} EXISTS\r\n* {} RECENT\r\n",
            s.msgs.len(),
            s.recent.len()
        ));
        if let Some(i) = first_unseen {
            self.w(&format!(
                "* OK [UNSEEN {}] Primer mensaje sin leer\r\n",
                i + 1
            ));
        }
        let pl = s.permanent_line();
        self.w(&pl);
        self.w(&format!(
            "* OK [UIDVALIDITY {}] UIDs válidos\r\n* OK [UIDNEXT {}] Próximo UID\r\n",
            s.uidvalidity, s.uidnext
        ));
        self.sel = Some(s);
        if readonly {
            ok("[READ-ONLY] EXAMINE completo")
        } else {
            ok("[READ-WRITE] SELECT completo")
        }
    }

    async fn create(&mut self, m: &IMailbox<'_>) -> Done {
        let name = match mailbox_name(m) {
            Ok(n) => n,
            Err(e) => return no(&e),
        };
        if name == "INBOX" {
            return no("[ALREADYEXISTS] INBOX ya existe");
        }
        let a = self.acct();
        match self
            .imap
            .store
            .write(move |tx| tx.create_mailbox(a, &name, None))
            .await
        {
            Ok(_) => ok("CREATE completo"),
            Err(e) => store_err(e),
        }
    }

    async fn delete(&mut self, m: &IMailbox<'_>) -> Done {
        let name = match mailbox_name(m) {
            Ok(n) => n,
            Err(e) => return no(&e),
        };
        if self.sel.as_ref().is_some_and(|s| s.name == name) {
            self.sel = None;
        }
        let a = self.acct();
        match self
            .imap
            .store
            .write(move |tx| tx.delete_mailbox(a, &name))
            .await
        {
            Ok(_) => ok("DELETE completo"),
            Err(e) => store_err(e),
        }
    }

    async fn rename(&mut self, from: &IMailbox<'_>, to: &IMailbox<'_>) -> Done {
        let (from, to) = match (mailbox_name(from), mailbox_name(to)) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return no("Nombre inválido"),
        };
        let a = self.acct();
        match self
            .imap
            .store
            .write(move |tx| tx.rename_mailbox(a, &from, &to))
            .await
        {
            Ok(_) => ok("RENAME completo"),
            Err(e) => store_err(e),
        }
    }

    async fn subscribe(&mut self, m: &IMailbox<'_>, on: bool) -> Done {
        let name = match mailbox_name(m) {
            Ok(n) => n,
            Err(e) => return no(&e),
        };
        let Some(mb) = self.mailbox_by_name(&name).await else {
            return no("[NONEXISTENT] No existe esa carpeta");
        };
        match self
            .imap
            .store
            .write(move |tx| tx.subscribe(mb.id, on))
            .await
        {
            Ok(_) => ok("Hecho"),
            Err(e) => store_err(e),
        }
    }

    async fn list(&mut self, reference: &IMailbox<'_>, pat: &ListMailbox<'_>, lsub: bool) -> Done {
        let reference = match reference {
            IMailbox::Inbox => "INBOX".to_string(),
            IMailbox::Other(o) => String::from_utf8_lossy(o.as_ref()).to_string(),
        };
        let pattern = match pat {
            ListMailbox::Token(t) => String::from_utf8_lossy(t.as_ref()).to_string(),
            ListMailbox::String(s) => String::from_utf8_lossy(s.as_ref()).to_string(),
        };
        self.list_core(
            reference,
            vec![pattern],
            ListOpts {
                lsub,
                ..Default::default()
            },
        )
        .await
    }

    /// LIST, LSUB y LIST extendido (RFC 3501 §6.3.8, RFC 5258, RFC 6154).
    async fn list_core(&mut self, reference: String, patterns: Vec<String>, o: ListOpts) -> Done {
        let cmd = if o.lsub { "LSUB" } else { "LIST" };
        let reference = crate::utf7::from_client(&reference);
        let patterns: Vec<String> = patterns
            .iter()
            .map(|p| crate::utf7::from_client(p))
            .collect();
        if patterns.len() == 1 && patterns[0].is_empty() && !o.lsub {
            self.w("* LIST (\\Noselect) \"/\" \"\"\r\n");
            return ok("LIST completo");
        }
        let full: Vec<String> = patterns
            .into_iter()
            .map(|pattern| {
                if pattern.starts_with('/') || reference.is_empty() {
                    pattern
                } else if reference.ends_with('/') {
                    format!("{reference}{pattern}")
                } else {
                    format!("{reference}/{pattern}")
                }
            })
            .collect();
        let a = self.acct();
        let mbs = match self
            .imap
            .store
            .read_async(move |c| queries::list_mailboxes(c, a))
            .await
        {
            Ok(m) => m,
            Err(e) => return store_err(e),
        };
        let matches = |name: &str| full.iter().any(|p| list_match_mailbox(p, name));
        for mb in &mbs {
            if !matches(&mb.name) {
                continue;
            }
            let prefix = format!("{}/", mb.name);
            // Descendientes suscritos que el patrón no devuelve (RECURSIVEMATCH → CHILDINFO).
            let hidden_sub = o.recursive_match
                && mbs
                    .iter()
                    .any(|x| x.subscribed && x.name.starts_with(&prefix) && !matches(&x.name));
            if (o.lsub || o.sel_subscribed) && !mb.subscribed && !hidden_sub {
                continue;
            }
            if o.sel_special_use && mb.special_use.is_none() {
                continue;
            }
            let children = mbs.iter().any(|x| x.name.starts_with(&prefix));
            let mut attrs: Vec<String> = vec![];
            if !(o.sel_subscribed && !mb.subscribed) {
                attrs.push(
                    if children {
                        "\\HasChildren"
                    } else {
                        "\\HasNoChildren"
                    }
                    .to_string(),
                );
                if let Some(su) = &mb.special_use {
                    attrs.push(su.clone());
                }
            }
            if (o.sel_subscribed || o.ret_subscribed) && mb.subscribed {
                attrs.push("\\Subscribed".into());
            }
            let mut line = format!("* {cmd} ({}) \"/\" ", attrs.join(" ")).into_bytes();
            wire::mailbox(&mut line, &mb.name);
            if hidden_sub {
                line.extend_from_slice(b" (\"CHILDINFO\" (\"SUBSCRIBED\"))");
            }
            line.extend_from_slice(b"\r\n");
            self.out.extend_from_slice(&line);
        }
        ok(&format!("{cmd} completo"))
    }

    async fn status(&mut self, m: &IMailbox<'_>, items: &[StatusDataItemName]) -> Done {
        let name = match mailbox_name(m) {
            Ok(n) => n,
            Err(e) => return no(&e),
        };
        let Some(mb) = self.mailbox_by_name(&name).await else {
            return no("[NONEXISTENT] No existe esa carpeta");
        };
        let id = mb.id;
        let flags = match self
            .imap
            .store
            .read_async(move |c| queries::mailbox_flags(c, id, None))
            .await
        {
            Ok(f) => f,
            Err(e) => return store_err(e),
        };
        let uids: Vec<Uid> = flags.iter().map(|(u, _)| *u).collect();
        let mut parts = vec![];
        for it in items {
            match it {
                StatusDataItemName::Messages => parts.push(format!("MESSAGES {}", flags.len())),
                StatusDataItemName::Recent => parts.push(format!(
                    "RECENT {}",
                    self.imap.recent.count(id, &uids, mb.uidnext)
                )),
                StatusDataItemName::UidNext => parts.push(format!("UIDNEXT {}", mb.uidnext)),
                StatusDataItemName::UidValidity => {
                    parts.push(format!("UIDVALIDITY {}", mb.uidvalidity))
                }
                StatusDataItemName::Unseen => parts.push(format!(
                    "UNSEEN {}",
                    flags
                        .iter()
                        .filter(|(_, f)| !f.contains(&Flag::Seen))
                        .count()
                )),
                StatusDataItemName::Deleted => parts.push(format!(
                    "DELETED {}",
                    flags
                        .iter()
                        .filter(|(_, f)| f.contains(&Flag::Deleted))
                        .count()
                )),
                _ => {}
            }
        }
        let mut line = b"* STATUS ".to_vec();
        wire::mailbox(&mut line, &mb.name);
        line.extend_from_slice(format!(" ({})\r\n", parts.join(" ")).as_bytes());
        self.out.extend_from_slice(&line);
        ok("STATUS completo")
    }

    async fn append(
        &mut self,
        m: &IMailbox<'_>,
        flags: &[IFlag<'_>],
        date: Option<i64>,
        bytes: &[u8],
    ) -> Done {
        let name = match mailbox_name(m) {
            Ok(n) => n,
            Err(e) => return no(&e),
        };
        if bytes.is_empty() {
            return no("No se guarda un mensaje vacío");
        }
        let Some(mb) = self.mailbox_by_name(&name).await else {
            return no("[TRYCREATE] No existe esa carpeta");
        };
        let mut fs = FlagSet::new();
        for f in flags {
            match to_flag(f) {
                Some(f) => {
                    fs.insert(f);
                }
                None => return bad("Bandera inválida"),
            }
        }
        let r = self
            .imap
            .store
            .append_bytes_async(
                self.acct(),
                mb.id,
                bytes.to_vec(),
                date.unwrap_or_else(now),
                fs,
            )
            .await;
        match r {
            Ok(a) => {
                if self.sel.as_ref().is_some_and(|s| s.id == mb.id) {
                    self.sync(true).await;
                }
                Done(
                    "OK",
                    format!("[APPENDUID {} {}] APPEND completo", mb.uidvalidity, a.uid.0),
                )
            }
            Err(e) => store_err(e),
        }
    }

    /// Resuelve un conjunto (secuencia o UID) a (secuencia, UID) de la vista. `Err` si una secuencia no existe.
    fn resolve(&self, set: &SequenceSet, uid: bool) -> R<Vec<(usize, u32)>> {
        let s = self.sel.as_ref().expect("seleccionada");
        let n = s.msgs.len() as u32;
        let mut out = vec![];
        if uid {
            let max = s.max_uid();
            let v = |x: &SeqOrUid| match x {
                SeqOrUid::Value(v) => v.get(),
                SeqOrUid::Asterisk => max,
            };
            for q in set.0.as_ref() {
                let (a, b) = match q {
                    Sequence::Single(x) => (v(x), v(x)),
                    Sequence::Range(a, b) => (v(a).min(v(b)), v(a).max(v(b))),
                };
                // Con `*` y carpeta vacía o rango por encima del último, `n:*` incluye el último (RFC 3501 §6.4.8).
                let lo = s.msgs.partition_point(|m| m.uid < a);
                let hi = s.msgs.partition_point(|m| m.uid <= b);
                out.extend(
                    s.msgs[lo..hi]
                        .iter()
                        .enumerate()
                        .map(|(k, m)| (lo + k + 1, m.uid)),
                );
                if lo == hi
                    && matches!(
                        q,
                        Sequence::Range(_, SeqOrUid::Asterisk)
                            | Sequence::Range(SeqOrUid::Asterisk, _)
                    )
                    && n > 0
                {
                    out.push((n as usize, max));
                }
            }
        } else {
            if n == 0 {
                return Err("No hay mensajes".into());
            }
            let v = |x: &SeqOrUid| match x {
                SeqOrUid::Value(v) => v.get(),
                SeqOrUid::Asterisk => n,
            };
            for q in set.0.as_ref() {
                let (a, b) = match q {
                    Sequence::Single(x) => (v(x), v(x)),
                    Sequence::Range(a, b) => (v(a).min(v(b)), v(a).max(v(b))),
                };
                if b > n {
                    return Err("Número de secuencia inválido".into());
                }
                for i in a..=b {
                    out.push((i as usize, s.msgs[i as usize - 1].uid));
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    fn deleted_uids(&self, set: Option<&[u32]>) -> Vec<Uid> {
        let s = self.sel.as_ref().expect("seleccionada");
        s.msgs
            .iter()
            .filter(|m| m.flags.contains(&Flag::Deleted))
            .filter(|m| set.is_none_or(|v| v.binary_search(&m.uid).is_ok()))
            .map(|m| Uid(m.uid))
            .collect()
    }

    async fn expunge(&mut self, set: Option<&SequenceSet>) -> Done {
        if self.sel.as_ref().is_some_and(|s| s.readonly) {
            return no("[READ-ONLY] Carpeta de solo lectura");
        }
        self.sync(true).await;
        if self.sel.is_none() {
            return no("La carpeta ya no existe");
        }
        let only: Option<Vec<u32>> = match set {
            Some(set) => match self.resolve(set, true) {
                Ok(v) => Some(v.into_iter().map(|(_, u)| u).collect()),
                Err(e) => return bad(&e),
            },
            None => None,
        };
        let uids = self.deleted_uids(only.as_deref());
        let id = self.sel.as_ref().expect("seleccionada").id;
        let gone = match self
            .imap
            .store
            .write(move |tx| expunge_if_deleted(tx, id, &uids))
            .await
        {
            Ok(g) => g,
            Err(e) => return store_err(e),
        };
        self.report_expunged(&gone);
        self.sync(true).await;
        ok("EXPUNGE completo")
    }

    fn report_expunged(&mut self, gone: &[Uid]) {
        let mut out = std::mem::take(&mut self.out);
        if let Some(s) = self.sel.as_mut() {
            let mut seqs: Vec<usize> = gone.iter().filter_map(|u| s.seq_of(u.0)).collect();
            seqs.sort_unstable();
            for seq in seqs.into_iter().rev() {
                out.extend_from_slice(format!("* {seq} EXPUNGE\r\n").as_bytes());
                let uid = s.msgs[seq - 1].uid;
                s.recent.remove(&uid);
                s.msgs.remove(seq - 1);
            }
        }
        self.out = out;
    }

    async fn copy(&mut self, set: &SequenceSet, m: &IMailbox<'_>, uid: bool, mv: bool) -> Done {
        if mv && self.sel.as_ref().is_some_and(|s| s.readonly) {
            return no("[READ-ONLY] Carpeta de solo lectura");
        }
        let targets = match self.resolve(set, uid) {
            Ok(t) => t,
            Err(e) => return bad(&e),
        };
        let name = match mailbox_name(m) {
            Ok(n) => n,
            Err(e) => return no(&e),
        };
        let Some(dst) = self.mailbox_by_name(&name).await else {
            return no("[TRYCREATE] No existe esa carpeta");
        };
        let src = self.sel.as_ref().expect("seleccionada").id;
        let uids: Vec<Uid> = targets.iter().map(|(_, u)| Uid(*u)).collect();
        if uids.is_empty() {
            self.sync(true).await;
            return ok("No hay mensajes que copiar");
        }
        let r = self
            .imap
            .store
            .write(move |tx| {
                if mv {
                    tx.move_messages(src, &uids, dst.id)
                } else {
                    tx.copy(src, &uids, dst.id)
                }
            })
            .await;
        let pairs = match r {
            Ok(p) => p,
            Err(e) => return store_err(e),
        };
        let code = if pairs.is_empty() {
            String::new()
        } else {
            let a: Vec<u32> = pairs.iter().map(|p| p.0.0).collect();
            let b: Vec<u32> = pairs.iter().map(|p| p.1.0).collect();
            format!(
                "[COPYUID {} {} {}] ",
                dst.uidvalidity,
                uid_set(&a),
                uid_set(&b)
            )
        };
        if mv {
            if !code.is_empty() {
                self.w(&format!("* OK {code}Movidos\r\n"));
            }
            let gone: Vec<Uid> = pairs.iter().map(|p| p.0).collect();
            self.report_expunged(&gone);
            self.sync(true).await;
            ok("MOVE completo")
        } else {
            self.sync(uid).await;
            ok(&format!("{code}COPY completo"))
        }
    }

    async fn store_cmd(
        &mut self,
        set: &SequenceSet,
        kind: StoreType,
        resp: StoreResponse,
        flags: &[IFlag<'_>],
        uid: bool,
    ) -> Done {
        if self.sel.as_ref().is_some_and(|s| s.readonly) {
            return no("[READ-ONLY] Carpeta de solo lectura");
        }
        // Al día antes de resolver números de secuencia (sin EXPUNGE salvo en la variante UID, RFC 3501 §7.4.1).
        self.sync(uid).await;
        let targets = match self.resolve(set, uid) {
            Ok(t) => t,
            Err(e) => return bad(&e),
        };
        let mut fs = FlagSet::new();
        for f in flags {
            match to_flag(f) {
                Some(f) => {
                    fs.insert(f);
                }
                None => return bad("Bandera inválida"),
            }
        }
        let mode = match kind {
            StoreType::Add => FlagMode::Add,
            StoreType::Remove => FlagMode::Remove,
            StoreType::Replace => FlagMode::Replace,
        };
        let id = self.sel.as_ref().expect("seleccionada").id;
        let uids: Vec<Uid> = targets.iter().map(|(_, u)| Uid(*u)).collect();
        let r = self
            .imap
            .store
            .write(move |tx| {
                tx.store_flags(id, &uids, mode, &fs)?;
                // Banderas resultantes (también de los que no cambiaron); los borrados no vienen.
                let mut out = vec![];
                for u in uids {
                    if let Some(e) = queries::mailbox_entry(tx.conn(), id, u)? {
                        out.push((u.0, e.flags));
                    }
                }
                Ok(out)
            })
            .await;
        let result = match r {
            Ok(x) => x,
            Err(e) => return store_err(e),
        };
        let silent = matches!(resp, StoreResponse::Silent);
        let s = self.sel.as_mut().expect("seleccionada");
        let mut lines = String::new();
        let mut ann = Vec::new();
        for (u, f) in &result {
            if let Some(seq) = s.seq_of(*u) {
                s.announce(f, &mut ann);
                s.msgs[seq - 1].flags = f.clone();
                if !silent {
                    let uidpart = if uid {
                        format!(" UID {u}")
                    } else {
                        String::new()
                    };
                    lines.push_str(&format!(
                        "* {seq} FETCH (FLAGS ({}){uidpart})\r\n",
                        s.flag_list(seq)
                    ));
                }
            }
        }
        self.out.extend_from_slice(&ann);
        self.w(&lines);
        // Mensajes que otra sesión ya borró: se ignoran sin error (RFC 2180 §4.2.1); el EXPUNGE llega después.
        self.sync(uid).await;
        ok("STORE completo")
    }

    async fn search(&mut self, key: &SearchKey<'_>, uid: bool) -> Done {
        self.sync(uid).await;
        let need_body = search::needs_body(key);
        // Índice: una consulta por clave de texto, para todo el buzón.
        let mut plan = search::Plan::new(key);
        let use_index = need_body
            && (!plan.queries.is_empty() || plan.want_sent)
            && match self.imap.index.clone() {
                Some(ix) => {
                    let (q, w) = (plan.queries.clone(), plan.want_sent);
                    match tokio::task::spawn_blocking(move || ix.lookup(&q, w)).await {
                        Ok(Ok(h)) => {
                            plan.fill(h);
                            true
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "imap: índice de búsqueda no disponible, se leen los mensajes");
                            false
                        }
                        Err(_) => false,
                    }
                }
                None => false,
            };
        let s = self.sel.as_ref().expect("seleccionada");
        let cx = Ctx {
            max_seq: s.msgs.len() as u32,
            max_uid: s.max_uid(),
            now: now(),
        };
        let mut hits = vec![];
        for i in 0..s.msgs.len() {
            let s = self.sel.as_ref().expect("seleccionada");
            let m = &s.msgs[i];
            let indexed = use_index && plan.covers(m.message);
            let parsed = if need_body && !indexed {
                let (store, b) = (self.imap.store.clone(), m.blob);
                match tokio::task::spawn_blocking(move || {
                    store.blobs().get(&b).map(|r| Parsed::new(&r))
                })
                .await
                {
                    Ok(Ok(p)) => Some(p),
                    _ => None,
                }
            } else {
                None
            };
            let s = self.sel.as_ref().expect("seleccionada");
            let m = &s.msgs[i];
            let src = match &parsed {
                Some(p) => search::Src::Parsed(p),
                None if indexed => search::Src::Index(&plan, m.message),
                None => search::Src::Missing,
            };
            let it = Item {
                seq: i as u32 + 1,
                uid: m.uid,
                flags: &m.flags,
                recent: s.recent.contains(&m.uid),
                size: m.size,
                internal_date: m.internal_date,
            };
            if search::matches(key, &it, &src, &cx) {
                hits.push(if uid { m.uid } else { i as u32 + 1 });
            }
        }
        if let Some((tag, o)) = self.esearch.take() {
            let line = crate::ext::esearch_line(&tag, uid, &o, &hits);
            self.w(&line);
        } else {
            let list: String = hits.iter().map(|h| format!(" {h}")).collect();
            self.w(&format!("* SEARCH{list}\r\n"));
        }
        self.sync(uid).await;
        ok("SEARCH completo")
    }

    async fn fetch(
        &mut self,
        set: &SequenceSet,
        items: &MacroOrMessageDataItemNames<'_>,
        uid: bool,
    ) -> Done {
        self.sync(uid).await;
        let targets = match self.resolve(set, uid) {
            Ok(t) => t,
            Err(e) => return bad(&e),
        };
        let mut names: Vec<MessageDataItemName> = match items {
            MacroOrMessageDataItemNames::Macro(m) => {
                let mut v = vec![
                    MessageDataItemName::Flags,
                    MessageDataItemName::InternalDate,
                    MessageDataItemName::Rfc822Size,
                ];
                match m {
                    Macro::Fast => {}
                    Macro::All => v.push(MessageDataItemName::Envelope),
                    Macro::Full => {
                        v.push(MessageDataItemName::Envelope);
                        v.push(MessageDataItemName::Body);
                    }
                    _ => {}
                }
                v
            }
            MacroOrMessageDataItemNames::MessageDataItemNames(v) => v.clone(),
        };
        if uid && !names.contains(&MessageDataItemName::Uid) {
            names.insert(0, MessageDataItemName::Uid);
        }
        if targets.is_empty() {
            self.sync(uid).await;
            return ok("FETCH completo");
        }
        let readonly = self.sel.as_ref().expect("seleccionada").readonly;
        let need_body = names.iter().any(|n| {
            matches!(
                n,
                MessageDataItemName::Body
                    | MessageDataItemName::BodyExt { .. }
                    | MessageDataItemName::BodyStructure
                    | MessageDataItemName::Envelope
                    | MessageDataItemName::Rfc822
                    | MessageDataItemName::Rfc822Header
                    | MessageDataItemName::Rfc822Text
                    | MessageDataItemName::Binary { .. }
                    | MessageDataItemName::BinarySize { .. }
            )
        });
        let sets_seen = !readonly
            && names.iter().any(|n| {
                matches!(
                    n,
                    MessageDataItemName::BodyExt { peek: false, .. }
                        | MessageDataItemName::Rfc822
                        | MessageDataItemName::Rfc822Text
                )
            });
        let id = self.sel.as_ref().expect("seleccionada").id;
        // \Seen al leer el cuerpo.
        if sets_seen {
            let unseen: Vec<Uid> = targets
                .iter()
                .filter(|(seq, _)| {
                    !self.sel.as_ref().expect("sel").msgs[seq - 1]
                        .flags
                        .contains(&Flag::Seen)
                })
                .map(|(_, u)| Uid(*u))
                .collect();
            if !unseen.is_empty() {
                let seen = FlagSet::from_flags([Flag::Seen]);
                if self
                    .imap
                    .store
                    .write(move |tx| tx.store_flags(id, &unseen, FlagMode::Add, &seen))
                    .await
                    .is_ok()
                {
                    let s = self.sel.as_mut().expect("sel");
                    for (seq, _) in &targets {
                        s.msgs[seq - 1].flags.insert(Flag::Seen);
                    }
                }
            }
        }
        let mut missing = false;
        for (seq, u) in &targets {
            let (blob, size, idate) = {
                let m = &self.sel.as_ref().expect("sel").msgs[seq - 1];
                (m.blob, m.size, m.internal_date)
            };
            let raw = if need_body {
                let store = self.imap.store.clone();
                match tokio::task::spawn_blocking(move || store.blobs().get(&blob)).await {
                    Ok(Ok(r)) => Some(r),
                    _ => {
                        tracing::error!("imap: no se pudo leer el cuerpo del UID {u}");
                        missing = true;
                        continue;
                    }
                }
            } else {
                None
            };
            let parsed = raw.as_deref().map(mime::parse);
            let s = self.sel.as_ref().expect("sel");
            let mut line = format!("* {seq} FETCH (").into_bytes();
            let mut flags_done = false;
            for (k, n) in names.iter().enumerate() {
                if k > 0 {
                    line.push(b' ');
                }
                let raw = raw.as_deref().unwrap_or(&[]);
                match n {
                    MessageDataItemName::Uid => {
                        line.extend_from_slice(format!("UID {u}").as_bytes())
                    }
                    MessageDataItemName::Flags => {
                        flags_done = true;
                        line.extend_from_slice(format!("FLAGS ({})", s.flag_list(*seq)).as_bytes());
                    }
                    MessageDataItemName::InternalDate => line.extend_from_slice(
                        format!("INTERNALDATE \"{}\"", imap_date(idate)).as_bytes(),
                    ),
                    MessageDataItemName::Rfc822Size => {
                        line.extend_from_slice(format!("RFC822.SIZE {size}").as_bytes())
                    }
                    MessageDataItemName::Envelope => {
                        line.extend_from_slice(b"ENVELOPE ");
                        mime::envelope(
                            raw,
                            parsed.as_ref().expect("cuerpo").header.clone(),
                            &mut line,
                        );
                    }
                    MessageDataItemName::BodyStructure => {
                        line.extend_from_slice(b"BODYSTRUCTURE ");
                        mime::bodystructure(raw, parsed.as_ref().expect("cuerpo"), true, &mut line);
                    }
                    MessageDataItemName::Body => {
                        line.extend_from_slice(b"BODY ");
                        mime::bodystructure(
                            raw,
                            parsed.as_ref().expect("cuerpo"),
                            false,
                            &mut line,
                        );
                    }
                    MessageDataItemName::Rfc822 => {
                        line.extend_from_slice(b"RFC822 ");
                        wire::literal(&mut line, raw);
                    }
                    MessageDataItemName::Rfc822Header => {
                        line.extend_from_slice(b"RFC822.HEADER ");
                        let e = parsed.as_ref().expect("cuerpo");
                        wire::literal(&mut line, &raw[e.header.clone()]);
                    }
                    MessageDataItemName::Rfc822Text => {
                        line.extend_from_slice(b"RFC822.TEXT ");
                        let e = parsed.as_ref().expect("cuerpo");
                        wire::literal(&mut line, &raw[e.body.clone()]);
                    }
                    MessageDataItemName::BodyExt {
                        section, partial, ..
                    } => {
                        let e = parsed.as_ref().expect("cuerpo");
                        let (label, data) = body_section(raw, e, section.as_ref());
                        line.extend_from_slice(b"BODY[");
                        line.extend_from_slice(label.as_bytes());
                        line.push(b']');
                        match (data, partial) {
                            (Some(d), Some((origin, len))) => {
                                let o = (*origin as usize).min(d.len());
                                let end = o.saturating_add(len.get() as usize).min(d.len());
                                line.extend_from_slice(format!("<{origin}> ").as_bytes());
                                wire::literal(&mut line, &d[o..end]);
                            }
                            (Some(d), None) => {
                                line.push(b' ');
                                wire::literal(&mut line, &d);
                            }
                            (None, Some((origin, _))) => {
                                line.extend_from_slice(format!("<{origin}> \"\"").as_bytes())
                            }
                            (None, None) => line.extend_from_slice(b" \"\""),
                        }
                    }
                    MessageDataItemName::Binary { .. } | MessageDataItemName::BinarySize { .. } => {
                        // No anunciado: se omite el elemento.
                        line.pop();
                    }
                }
            }
            if sets_seen && !flags_done {
                line.extend_from_slice(format!(" FLAGS ({})", s.flag_list(*seq)).as_bytes());
            }
            line.extend_from_slice(b")\r\n");
            self.out.extend_from_slice(&line);
            if self.out.len() > 1 << 20 && self.flush().await.is_err() {
                return no("conexión perdida");
            }
        }
        self.sync(uid).await;
        if missing {
            return no("[SERVERBUG] No se pudo leer algún mensaje");
        }
        ok("FETCH completo")
    }

    async fn idle(&mut self, tag: &str) -> (Done, Flow) {
        self.sync(true).await;
        self.w("+ esperando\r\n");
        if self.flush().await.is_err() {
            return (no("conexión perdida"), Flow::Close);
        }
        let deadline = tokio::time::Instant::now() + self.imap.cfg.idle_timeout;
        let mut line = Vec::new();
        let mut sd = self.shutdown.clone();
        loop {
            let sel_id = self.sel.as_ref().map(|s| s.id);
            tokio::select! {
                r = self.changes.recv() => {
                    let relevant = match r {
                        Ok(id) => Some(id) == sel_id,
                        Err(RecvError::Lagged(_)) => true,
                        Err(RecvError::Closed) => false,
                    };
                    if relevant {
                        self.sync(true).await;
                        if self.flush().await.is_err() {
                            return (no("conexión perdida"), Flow::Close);
                        }
                    }
                }
                r = self.io.read_until(b'\n', &mut line) => {
                    match r {
                        Ok(0) | Err(_) => return (no("conexión perdida"), Flow::Close),
                        Ok(_) => {
                            let l = String::from_utf8_lossy(&line).trim().to_ascii_uppercase();
                            if l == "DONE" {
                                return (ok("IDLE terminado"), Flow::Continue);
                            }
                            self.bad += 1;
                            let _ = tag;
                            return (bad("Se esperaba DONE"), Flow::Continue);
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    self.w("* BYE demasiado tiempo en IDLE\r\n");
                    return (no("tiempo agotado"), Flow::Close);
                }
                _ = stopped(&mut sd) => {
                    self.w("* BYE el servidor se está apagando\r\n");
                    return (no("apagando"), Flow::Close);
                }
            }
            if line.len() > MAX_LINE {
                return (bad("línea demasiado larga"), Flow::Close);
            }
        }
    }
}

/// Termina cuando se pide el apagado (o el emisor desaparece sin pedirlo: entonces nunca).
async fn stopped(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// `{n}` o `{n+}` al final de la línea (antes del CRLF).
fn literal_announced(line: &[u8]) -> Option<(usize, bool)> {
    let l = line.strip_suffix(b"\n")?;
    let l = l.strip_suffix(b"\r").unwrap_or(l);
    let l = l.strip_suffix(b"}")?;
    let open = l.iter().rposition(|&b| b == b'{')?;
    let mut inner = &l[open + 1..];
    let nonsync = inner.ends_with(b"+");
    if nonsync {
        inner = &inner[..inner.len() - 1];
    }
    if inner.is_empty() || inner.len() > 10 || !inner.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n: usize = std::str::from_utf8(inner).ok()?.parse().ok()?;
    Some((n, nonsync))
}

/// Borra los UID dados que todavía tengan `\Deleted`.
fn expunge_if_deleted(
    tx: &mut qm_store::Tx,
    id: MailboxId,
    uids: &[Uid],
) -> qm_store::Result<Vec<Uid>> {
    let mut keep = vec![];
    for u in uids {
        if let Some(e) = queries::mailbox_entry(tx.conn(), id, *u)?
            && e.flags.contains(&Flag::Deleted)
        {
            keep.push(*u);
        }
    }
    tx.expunge(id, &keep)
}

/// Bytes de `BODY[section]` y el nombre de la sección tal como se repite en la respuesta.
fn body_section(
    raw: &[u8],
    e: &mime::Entity,
    section: Option<&Section>,
) -> (String, Option<Vec<u8>>) {
    let parts = |p: &Option<imap_codec::imap_types::fetch::Part>| -> Vec<u32> {
        p.as_ref()
            .map(|p| p.0.as_ref().iter().map(|n| n.get()).collect())
            .unwrap_or_default()
    };
    let label_parts = |v: &[u32]| {
        v.iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".")
    };
    let names = |v: &imap_codec::imap_types::core::Vec1<imap_codec::imap_types::core::AString>| -> Vec<Vec<u8>> {
        v.as_ref().iter().map(|a| a.as_ref().to_vec()).collect()
    };
    let field_label = |v: &[Vec<u8>]| -> String {
        let mut o = Vec::new();
        for (i, n) in v.iter().enumerate() {
            if i > 0 {
                o.push(b' ');
            }
            if !n.is_empty()
                && n.iter()
                    .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(b))
            {
                o.extend_from_slice(n);
            } else {
                string(&mut o, n);
            }
        }
        String::from_utf8_lossy(&o).to_string()
    };
    let join = |p: &[u32], s: &str| {
        if p.is_empty() {
            s.to_string()
        } else {
            format!("{}.{s}", label_parts(p))
        }
    };
    match section {
        None => (String::new(), mime::section(raw, e, &[], Spec::Whole)),
        Some(Section::Part(p)) => {
            let v: Vec<u32> = p.0.as_ref().iter().map(|n| n.get()).collect();
            (label_parts(&v), mime::section(raw, e, &v, Spec::Whole))
        }
        Some(Section::Header(p)) => {
            let v = parts(p);
            (join(&v, "HEADER"), mime::section(raw, e, &v, Spec::Header))
        }
        Some(Section::Text(p)) => {
            let v = parts(p);
            (join(&v, "TEXT"), mime::section(raw, e, &v, Spec::Text))
        }
        Some(Section::Mime(p)) => {
            let v: Vec<u32> = p.0.as_ref().iter().map(|n| n.get()).collect();
            (join(&v, "MIME"), mime::section(raw, e, &v, Spec::Mime))
        }
        Some(Section::HeaderFields(p, f)) => {
            let v = parts(p);
            let n = names(f);
            (
                join(&v, &format!("HEADER.FIELDS ({})", field_label(&n))),
                mime::section(raw, e, &v, Spec::Fields(&n, false)),
            )
        }
        Some(Section::HeaderFieldsNot(p, f)) => {
            let v = parts(p);
            let n = names(f);
            (
                join(&v, &format!("HEADER.FIELDS.NOT ({})", field_label(&n))),
                mime::section(raw, e, &v, Spec::Fields(&n, true)),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_announcements() {
        assert_eq!(literal_announced(b"a APPEND x {12}\r\n"), Some((12, false)));
        assert_eq!(literal_announced(b"a APPEND x {12+}\r\n"), Some((12, true)));
        assert_eq!(literal_announced(b"a LOGIN x y\r\n"), None);
        assert_eq!(literal_announced(b"a {x}\r\n"), None);
        assert_eq!(literal_announced(b"a {99999999999}\r\n"), None);
    }

    #[test]
    fn list_patterns() {
        assert!(list_match_mailbox("*", "Archive/2026"));
        assert!(!list_match_mailbox("%", "Archive/2026"));
        assert!(list_match_mailbox("%", "Archive"));
        assert!(list_match_mailbox("Archive/%", "Archive/2026"));
        assert!(list_match_mailbox("inbox", "INBOX"));
        assert!(list_match_mailbox("S*", "Sent Items"));
    }

    #[test]
    fn uid_sets_are_compact() {
        assert_eq!(uid_set(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
        assert_eq!(uid_set(&[5]), "5");
    }
}
