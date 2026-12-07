//! Envío autenticado (465) y entrega local desde la cola.
//!
//! - La cuenta autenticada solo puede usar como remitente (sobre, `From` y `Sender`) direcciones que resuelven a
//!   ella: la suya, sus alias, `+etiqueta` y alias de dominio.
//! - Se añaden `Date` y `Message-ID` si faltan, un `Received` sin la IP del cliente, y la firma DKIM del dominio
//!   del `From`.
//! - Todo pasa por la cola: destinatarios de dominios propios por la ruta `local`, el resto por el relevo que toque
//!   al dominio del remitente. El 250 se responde cuando el mensaje ya está en disco.
use crate::dkim::DkimSigner;
use crate::queue::{Job, NewMessage, Outcome, Queue};
use crate::worker::{BoxFuture, Transport, TransportError};
use qm_auth::{AuthError, Throttle, ThrottlePolicy};
use qm_smtp::Reply;
use qm_smtp::command::Path;
use qm_smtp::inbound::rfc5322_date;
use qm_smtp::session::{Authenticated, Backend, Envelope, Recipient};
use qm_store::{Store, StoreError, queries};
use qm_types::{AccountId, EmailAddress, FlagSet};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Ruta de salida por dominio del remitente; `*` es la ruta por omisión.
#[derive(Clone, Debug, Default)]
pub struct Routes(HashMap<String, String>);

impl Routes {
    pub fn set(&mut self, domain: &str, route: &str) {
        self.0
            .insert(domain.to_ascii_lowercase(), route.to_string());
    }
    pub fn for_sender(&self, sender: &str) -> Option<String> {
        let domain = sender
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default();
        self.0.get(&domain).or_else(|| self.0.get("*")).cloned()
    }
    pub fn entries(&self) -> Vec<(String, String)> {
        let mut v: Vec<_> = self.0.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
        v.sort();
        v
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("generador aleatorio del sistema");
    hex::encode(b)
}

pub struct SubmissionBackend {
    store: Store,
    queue: Arc<Queue>,
    hostname: String,
    signer: Arc<DkimSigner>,
    routes: Routes,
    throttle: Throttle,
}

fn store_failure(e: StoreError) -> Reply {
    tracing::error!(error = %e, "envío: error del almacén");
    Reply::new(451, "4.3.0", "error temporal, intente más tarde")
}

fn header_end(msg: &[u8]) -> usize {
    msg.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .unwrap_or(msg.len())
}

fn has_header(msg: &[u8], name: &str) -> bool {
    let head = &msg[..header_end(msg)];
    String::from_utf8_lossy(head).split("\r\n").any(|l| {
        l.len() > name.len()
            && l.as_bytes()[name.len()] == b':'
            && l[..name.len()].eq_ignore_ascii_case(name)
    })
}

/// Direcciones de las cabeceras `From` y `Sender`.
fn author_addresses(msg: &[u8]) -> (Vec<String>, Vec<String>) {
    let head = &msg[..header_end(msg)];
    let Some(m) = mail_parser::MessageParser::default().parse_headers(head) else {
        return (vec![], vec![]);
    };
    let addrs = |l: mail_parser::AddressList<'_>| -> Vec<String> {
        l.mailboxes()
            .filter_map(|x| x.address().map(str::to_string))
            .collect()
    };
    let from = m.all_from().flat_map(addrs).collect();
    let sender = m.sender().map(addrs).unwrap_or_default();
    (from, sender)
}

impl SubmissionBackend {
    pub fn new(
        store: Store,
        queue: Arc<Queue>,
        hostname: &str,
        signer: Arc<DkimSigner>,
        routes: Routes,
    ) -> Self {
        SubmissionBackend {
            store,
            queue,
            hostname: hostname.to_string(),
            signer,
            routes,
            throttle: Throttle::new(ThrottlePolicy {
                max_failures: 10,
                window: Duration::from_secs(600),
                block_for: Duration::from_secs(900),
            }),
        }
    }

    /// ¿La dirección pertenece a la cuenta?
    async fn owns(&self, account: AccountId, address: &str) -> Result<bool, Reply> {
        let Ok(a) = EmailAddress::parse(address) else {
            return Ok(false);
        };
        self.store
            .read_async(move |c| Ok(queries::resolve_recipient(c, &a)? == Some(account)))
            .await
            .map_err(store_failure)
    }
}

impl Backend for SubmissionBackend {
    async fn authenticate(
        &self,
        peer: IpAddr,
        login: &str,
        password: &str,
    ) -> Result<Authenticated, Reply> {
        let now = now_secs();
        let keys = [
            format!("ip:{peer}"),
            format!("cuenta:{}", login.to_ascii_lowercase()),
        ];
        if keys.iter().any(|k| self.throttle.check(k, now).is_err()) {
            return Err(Reply::new(
                454,
                "4.7.0",
                "demasiados intentos fallidos, espere unos minutos",
            ));
        }
        let r = qm_auth::authenticate_async(&self.store, login, password).await;
        match r {
            Ok(account) => {
                self.throttle.record_success(&keys[1]);
                tracing::info!(login, %peer, "envío: autenticado");
                Ok(Authenticated {
                    account,
                    login: login.to_string(),
                })
            }
            Err(AuthError::Internal(e)) => {
                tracing::error!("envío: error al autenticar: {e}");
                Err(Reply::new(454, "4.7.0", "error temporal de autenticación"))
            }
            Err(_) => {
                for k in &keys {
                    self.throttle.record_failure(k, now);
                }
                qm_observe::metrics::AUTH_FAILURES.inc();
                tracing::warn!(login, %peer, "envío: autenticación fallida");
                Err(Reply::new(535, "5.7.8", "usuario o contraseña incorrectos"))
            }
        }
    }

    async fn mail(&self, env: &Envelope) -> Result<(), Reply> {
        let Some(auth) = &env.auth else {
            return Err(Reply::new(530, "5.7.0", "autenticación requerida"));
        };
        let deny = || {
            Reply::new(
                553,
                "5.7.1",
                "esa dirección de remitente no es de tu cuenta",
            )
        };
        match &env.mail_from {
            Path::Address(a) if self.owns(auth.account, &a.to_string()).await? => Ok(()),
            _ => Err(deny()),
        }
    }

    async fn rcpt(&self, env: &Envelope, to: &Path) -> Result<Recipient, Reply> {
        let address = match to {
            Path::Address(a) => a.clone(),
            Path::Postmaster => {
                let domain = env
                    .auth
                    .as_ref()
                    .and_then(|a| a.login.rsplit_once('@').map(|(_, d)| d.to_string()));
                EmailAddress::parse(&format!("postmaster@{}", domain.unwrap_or_default()))
                    .map_err(|_| Reply::new(501, "5.1.3", "destinatario inválido"))?
            }
            Path::Null => return Err(Reply::new(501, "5.1.3", "destinatario vacío")),
        };
        Ok(Recipient {
            address,
            account: None,
        })
    }

    async fn deliver(&self, env: &Envelope, message: Vec<u8>) -> Reply {
        let Some(auth) = &env.auth else {
            return Reply::new(530, "5.7.0", "autenticación requerida");
        };
        let deny = |m: &str| Reply::new(550, "5.7.1", m.to_string());
        let (from, sender) = author_addresses(&message);
        if from.is_empty() {
            return deny("el mensaje no tiene cabecera From");
        }
        for a in from.iter().chain(&sender) {
            match self.owns(auth.account, a).await {
                Ok(true) => {}
                Ok(false) => return deny(&format!("{a} no es de tu cuenta")),
                Err(r) => return r,
            }
        }
        let Path::Address(envelope_from) = &env.mail_from else {
            return Reply::new(553, "5.7.1", "remitente nulo no permitido");
        };
        let envelope_from = envelope_from.to_string();

        // Destinatarios: propios por la ruta local, el resto por el relevo del dominio remitente.
        let addrs: Vec<EmailAddress> = env.rcpts.iter().map(|r| r.address.clone()).collect();
        let locality = match self
            .store
            .read_async(move |c| {
                addrs
                    .into_iter()
                    .map(|a| Ok((a.to_string(), queries::is_local_domain(c, a.domain())?)))
                    .collect::<Result<Vec<_>, StoreError>>()
            })
            .await
        {
            Ok(v) => v,
            Err(e) => return store_failure(e),
        };
        let local: Vec<String> = locality
            .iter()
            .filter(|x| x.1)
            .map(|x| x.0.clone())
            .collect();
        let remote: Vec<String> = locality
            .iter()
            .filter(|x| !x.1)
            .map(|x| x.0.clone())
            .collect();
        let relay = if remote.is_empty() {
            None
        } else {
            match self.routes.for_sender(&envelope_from) {
                Some(r) => Some(r),
                None => return Reply::new(451, "4.3.5", "no hay ruta de salida configurada"),
            }
        };

        // Cabeceras que faltan, firma y traza.
        let now = now_secs() as i64;
        let mut extra = String::new();
        if !has_header(&message, "Date") {
            extra.push_str(&format!("Date: {}\r\n", rfc5322_date(now)));
        }
        if !has_header(&message, "Message-ID") {
            extra.push_str(&format!(
                "Message-ID: <{}@{}>\r\n",
                random_hex(16),
                self.hostname
            ));
        }
        let mut body = Vec::with_capacity(extra.len() + message.len() + 1024);
        body.extend_from_slice(extra.as_bytes());
        body.extend_from_slice(&message);
        drop(message);
        let domain = from[0]
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default();
        let signature = match self.signer.sign(&domain, &body) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(%domain, "no se pudo firmar con DKIM: {e}");
                return Reply::new(451, "4.3.0", "error temporal al firmar, intente más tarde");
            }
        };
        let received = format!(
            "Received: by {} (quantum-mail) with {} id {};\r\n\t{}\r\n",
            self.hostname,
            env.protocol(),
            env.session_id,
            rfc5322_date(now)
        );
        let mut full = Vec::with_capacity(signature.len() + received.len() + body.len());
        full.extend_from_slice(signature.as_bytes());
        full.extend_from_slice(received.as_bytes());
        full.extend_from_slice(&body);
        drop(body);

        let mut ids = Vec::new();
        for (route, rcpts) in [(relay, remote), (Some("local".to_string()), local)] {
            let (Some(route), false) = (route, rcpts.is_empty()) else {
                continue;
            };
            let q = self.queue.clone();
            let m = NewMessage {
                route,
                sender: Some(envelope_from.clone()),
                rcpts,
                body: full.clone(),
            };
            match tokio::task::spawn_blocking(move || q.enqueue(m)).await {
                Ok(Ok(id)) => ids.push(id),
                Ok(Err(e)) => {
                    tracing::error!("no se pudo encolar: {e}");
                    return Reply::new(
                        451,
                        "4.3.0",
                        "error temporal al encolar, intente más tarde",
                    );
                }
                Err(_) => {
                    return Reply::new(
                        451,
                        "4.3.0",
                        "error temporal al encolar, intente más tarde",
                    );
                }
            }
        }
        qm_observe::metrics::SUBMISSION_ACCEPTED.inc();
        tracing::info!(login = %auth.login, from = %envelope_from, rcpts = env.rcpts.len(), cola = ?ids, "envío aceptado");
        Reply::new(250, "2.0.0", format!("en cola {}", ids.join(" ")))
    }
}

/// Entrega en buzones propios (ruta `local`): DSN y destinatarios de nuestros dominios.
pub struct LocalTransport {
    store: Store,
    forwarder: Option<Arc<dyn qm_smtp::forward::Forward>>,
}

impl LocalTransport {
    pub fn new(store: Store) -> Self {
        LocalTransport {
            store,
            forwarder: None,
        }
    }

    /// Activa los reenvíos por buzón en la entrega local.
    pub fn with_forwarder(mut self, f: Arc<dyn qm_smtp::forward::Forward>) -> Self {
        self.forwarder = Some(f);
        self
    }

    async fn deliver(&self, job: &Job) -> Result<Vec<Outcome>, TransportError> {
        let rcpts = job.rcpts.clone();
        let resolved: Vec<Option<AccountId>> = self
            .store
            .read_async(move |c| {
                rcpts
                    .iter()
                    .map(|r| match EmailAddress::parse(r) {
                        Ok(a) => queries::resolve_recipient(c, &a),
                        Err(_) => Ok(None),
                    })
                    .collect::<Result<Vec<_>, StoreError>>()
            })
            .await
            .map_err(|e| TransportError::Protocol(format!("almacén: {e}")))?;
        let mut full = format!(
            "Return-Path: <{}>\r\n",
            job.sender.clone().unwrap_or_default()
        )
        .into_bytes();
        full.extend_from_slice(&job.body);
        let size = full.len() as u64;
        let s = self.store.clone();
        let blob = tokio::task::spawn_blocking(move || s.blobs().put(&full))
            .await
            .map_err(|_| TransportError::Protocol("tarea".into()))?
            .map_err(|e| TransportError::Protocol(format!("almacén: {e}")))?;
        let mut unique: Vec<AccountId> = resolved.iter().flatten().copied().collect();
        unique.sort_by_key(|a| a.0);
        unique.dedup();
        let plans =
            qm_smtp::inbound::deliveries(&self.store, unique, &job.body, self.forwarder.is_some())
                .await
                .map_err(|e| TransportError::Protocol(format!("almacén: {e}")))?;
        let mut per_account: HashMap<AccountId, Outcome> = HashMap::new();
        for p in plans {
            let acc = p.account;
            let mut o = Outcome::Delivered("250 2.0.0 guardado".into());
            if p.store_copy {
                let r = self
                    .store
                    .write(move |tx| {
                        let now = tx.now();
                        let mb = queries::mailbox_by_name(tx.conn(), acc, "INBOX")?
                            .ok_or_else(|| StoreError::NotFound("INBOX".into()))?;
                        tx.append(acc, mb.id, blob, size, now, FlagSet::new())
                            .map(|_| ())
                    })
                    .await;
                o = match r {
                    Ok(()) => o,
                    Err(StoreError::QuotaExceeded) => {
                        Outcome::Temporary("452 4.2.2 buzón lleno".into())
                    }
                    Err(e) => Outcome::Temporary(format!("451 4.3.0 error al guardar: {e}")),
                };
            }
            if matches!(o, Outcome::Delivered(_))
                && !p.forward_to.is_empty()
                && let Some(f) = &self.forwarder
            {
                let copy = qm_smtp::forward::prepare(&job.body, &p.address);
                o = match f.forward(&p.address, &p.forward_to, copy).await {
                    Ok(()) if p.store_copy => {
                        Outcome::Delivered("250 2.0.0 guardado y reenviado".into())
                    }
                    Ok(()) => Outcome::Delivered("250 2.0.0 reenviado".into()),
                    Err(e) => Outcome::Temporary(format!("451 4.3.0 no se pudo reenviar: {e}")),
                };
            }
            per_account.insert(acc, o);
        }
        let out = resolved
            .iter()
            .map(|acc| match acc {
                Some(a) => per_account[a].clone(),
                None => Outcome::Permanent("550 5.1.1 buzón inexistente".into()),
            })
            .collect();
        Ok(out)
    }
}

impl Transport for LocalTransport {
    fn send<'a>(&'a self, job: &'a Job) -> BoxFuture<'a, Result<Vec<Outcome>, TransportError>> {
        Box::pin(self.deliver(job))
    }
}
