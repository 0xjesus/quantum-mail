//! Backend de recepción: destinatarios contra la base, límites, verificación y entrega local.
use crate::auth::{AuthVerdict, Verifier};
use crate::command::Path;
use crate::forward::{self, Forward};
use crate::limits::{Limiter, Refusal};
use crate::reply::Reply;
use crate::session::{Backend, Envelope, Recipient};
use qm_store::{Store, StoreError, queries};
use qm_types::{AccountId, EmailAddress, FlagSet};
use std::net::IpAddr;
use std::sync::Arc;

pub struct InboundBackend {
    forwarder: Option<Arc<dyn Forward>>,
    store: Store,
    hostname: String,
    limiter: Arc<Limiter>,
    verifier: Option<Arc<Verifier>>,
}

/// Fecha RFC 5322 en UTC.
pub fn rfc5322_date(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // Días desde 1970-01-01 a fecha civil (algoritmo de Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if mo <= 2 { 1 } else { 0 };
    const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MO: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} +0000",
        WD[days.rem_euclid(7) as usize],
        d,
        MO[(mo - 1) as usize],
        y,
        h,
        m,
        s
    )
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Texto del cliente apto para una cabecera de traza.
fn safe(s: &str) -> String {
    let t: String = s
        .chars()
        .filter(|c| c.is_alphanumeric() || ".-_:[]@".contains(*c))
        .take(255)
        .collect();
    if t.is_empty() {
        "desconocido".into()
    } else {
        t
    }
}

/// Cambia el nombre de las `Authentication-Results` que dicen venir de nosotros (RFC 8601 §5): nadie de fuera
/// puede colar un veredicto falso con nuestro nombre.
pub fn neutralize_auth_results(message: Vec<u8>, hostname: &str) -> Vec<u8> {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .unwrap_or(message.len());
    let name = b"authentication-results:";
    let mut starts = Vec::new();
    let mut i = 0;
    while i < end {
        let line_end = message[i..end]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| i + p + 1)
            .unwrap_or(end);
        let line = &message[i..line_end];
        if line.len() > name.len() && line[..name.len()].eq_ignore_ascii_case(name) {
            let value = String::from_utf8_lossy(&line[name.len()..]);
            let id = value
                .trim_start()
                .split([';', ' ', '\t', '\r', '\n'])
                .next()
                .unwrap_or("");
            if id.eq_ignore_ascii_case(hostname) {
                starts.push(i);
            }
        }
        i = line_end;
    }
    if starts.is_empty() {
        return message;
    }
    let mut out = Vec::with_capacity(message.len() + starts.len() * 11);
    let mut last = 0;
    for s in starts {
        out.extend_from_slice(&message[last..s]);
        out.extend_from_slice(b"X-Original-");
        last = s;
    }
    out.extend_from_slice(&message[last..]);
    out
}

impl InboundBackend {
    /// Activa los reenvíos por buzón (sin esto, las reglas se ignoran y todo se guarda).
    pub fn with_forwarder(mut self, f: Arc<dyn Forward>) -> Self {
        self.forwarder = Some(f);
        self
    }

    pub fn new(
        store: Store,
        hostname: &str,
        limiter: Arc<Limiter>,
        verifier: Option<Arc<Verifier>>,
    ) -> Self {
        InboundBackend {
            forwarder: None,
            store,
            hostname: hostname.to_string(),
            limiter,
            verifier,
        }
    }

    fn trace_headers(&self, env: &Envelope, verdict: Option<&AuthVerdict>) -> String {
        let from = match &env.mail_from {
            Path::Address(a) => a.to_string(),
            _ => String::new(),
        };
        let mut h = format!("Return-Path: <{from}>\r\n");
        h.push_str(&format!(
            "Received: from {} ([{}])\r\n\tby {} (quantum-mail) with {} id {}",
            safe(&env.helo),
            env.peer,
            self.hostname,
            env.protocol(),
            env.session_id
        ));
        if let Some(t) = &env.tls {
            let t: String = t
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "._- ".contains(*c))
                .take(120)
                .collect();
            h.push_str(&format!("\r\n\t(using tls {t})"));
        }
        let date = rfc5322_date(now_secs());
        match env.rcpts.as_slice() {
            [one] => h.push_str(&format!("\r\n\tfor <{}>; {date}\r\n", one.address)),
            _ => h.push_str(&format!(";\r\n\t{date}\r\n")),
        }
        if let Some(v) = verdict {
            h.push_str(&v.header);
        }
        h
    }
}

fn store_failure(e: StoreError) -> Reply {
    match e {
        StoreError::QuotaExceeded => Reply::new(452, "4.2.2", "buzón lleno"),
        other => {
            tracing::error!(error = %other, "no se pudo guardar un mensaje entrante");
            Reply::new(451, "4.3.0", "error temporal al guardar, intente más tarde")
        }
    }
}

impl Backend for InboundBackend {
    async fn connect(&self, peer: IpAddr) -> Result<(), Reply> {
        if self.limiter.is_blocked(peer) {
            return Err(Reply::new(
                421,
                "4.7.0",
                "IP bloqueada temporalmente por abuso",
            ));
        }
        Ok(())
    }

    async fn mail(&self, env: &Envelope) -> Result<(), Reply> {
        let sender = match &env.mail_from {
            Path::Address(a) => a.canonical(),
            _ => String::new(),
        };
        let verdict = self.limiter.message(env.peer, &sender);
        if let Err(r) = &verdict {
            tracing::info!(sesion = %env.session_id, peer = %env.peer, de = %sender, "entrada: rechazada por límite ({r:?})");
        }
        match verdict {
            Ok(()) => Ok(()),
            Err(Refusal::Blocked) => Err(Reply::new(
                421,
                "4.7.0",
                "IP bloqueada temporalmente por abuso",
            )),
            Err(_) => Err(Reply::new(
                451,
                "4.7.1",
                "demasiados mensajes, intente más tarde",
            )),
        }
    }

    async fn rcpt(&self, env: &Envelope, to: &Path) -> Result<Recipient, Reply> {
        let postmaster = matches!(to, Path::Postmaster);
        let given = match to {
            Path::Address(a) => Some(a.clone()),
            Path::Postmaster => None,
            Path::Null => return Err(Reply::new(501, "5.1.3", "destinatario vacío")),
        };
        let res = self
            .store
            .read_async(move |c| {
                if postmaster {
                    for d in queries::list_domains(c)? {
                        let a = EmailAddress::parse(&format!("postmaster@{d}"))
                            .map_err(|e| StoreError::Invalid(e.to_string()))?;
                        if let Some(id) = queries::resolve_recipient(c, &a)? {
                            return Ok((true, Some((a, id))));
                        }
                    }
                    return Ok((true, None));
                }
                let a = given.expect("dirección");
                let local = queries::is_local_domain(c, a.domain())?;
                let id = if local {
                    queries::resolve_recipient(c, &a)?
                } else {
                    None
                };
                Ok((local, id.map(|id| (a, id))))
            })
            .await;
        match res {
            Ok((_, Some((address, id)))) => Ok(Recipient {
                address,
                account: Some(id),
            }),
            Ok((local, None)) => {
                self.limiter.failure(env.peer);
                qm_observe::metrics::SMTP_REJECTED.inc();
                tracing::info!(sesion = %env.session_id, peer = %env.peer, local, "entrada: destinatario rechazado");
                if local {
                    Err(Reply::new(550, "5.1.1", "buzón inexistente"))
                } else {
                    Err(Reply::new(550, "5.7.1", "relevo no permitido"))
                }
            }
            Err(e) => Err(store_failure(e)),
        }
    }

    async fn deliver(&self, env: &Envelope, message: Vec<u8>) -> Reply {
        let verdict = match &self.verifier {
            Some(v) => {
                let from = match &env.mail_from {
                    Path::Address(a) => a.to_string(),
                    _ => String::new(),
                };
                Some(v.verify(env.peer, &env.helo, &from, &message).await)
            }
            None => None,
        };
        let junk = verdict.as_ref().is_some_and(AuthVerdict::dmarc_says_junk);
        let message = if self.verifier.is_some() {
            neutralize_auth_results(message, &self.hostname)
        } else {
            message
        };
        let head = self.trace_headers(env, verdict.as_ref());
        let mut full = Vec::with_capacity(head.len() + message.len());
        full.extend_from_slice(head.as_bytes());
        full.extend_from_slice(&message);
        drop(message);

        let mut accounts: Vec<AccountId> = env.rcpts.iter().filter_map(|r| r.account).collect();
        accounts.sort_by_key(|a| a.0);
        accounts.dedup();
        let plans = match deliveries(&self.store, accounts, &full, self.forwarder.is_some()).await {
            Ok(p) => p,
            Err(e) => return store_failure(e),
        };
        let keep: Vec<AccountId> = plans
            .iter()
            .filter(|p| p.store_copy)
            .map(|p| p.account)
            .collect();
        let size = full.len() as u64;
        let r = if keep.is_empty() {
            Ok(())
        } else {
            let s = self.store.clone();
            let body = full.clone();
            let blob = match tokio::task::spawn_blocking(move || s.blobs().put(&body)).await {
                Ok(Ok(b)) => b,
                Ok(Err(e)) => return store_failure(e),
                Err(_) => return store_failure(StoreError::Closed),
            };
            self.store
                .write(move |tx| {
                    let now = tx.now();
                    for acc in keep {
                        let wanted = if junk { "Junk Mail" } else { "INBOX" };
                        let mb = match queries::mailbox_by_name(tx.conn(), acc, wanted)? {
                            Some(m) => m,
                            None => queries::mailbox_by_name(tx.conn(), acc, "INBOX")?
                                .ok_or_else(|| StoreError::NotFound("INBOX".into()))?,
                        };
                        tx.append(acc, mb.id, blob, size, now, FlagSet::new())?;
                    }
                    Ok(())
                })
                .await
        };
        if r.is_ok()
            && let Some(f) = &self.forwarder
        {
            for p in plans.iter().filter(|p| !p.forward_to.is_empty()) {
                if let Err(e) = f
                    .forward(
                        &p.address,
                        &p.forward_to,
                        forward::prepare(&full, &p.address),
                    )
                    .await
                {
                    tracing::error!(cuenta = %p.address, "no se pudo encolar el reenvío: {e}");
                    return Reply::new(
                        451,
                        "4.3.0",
                        "error temporal al reenviar, intente más tarde",
                    );
                }
            }
        }
        // Una línea por mensaje recibido: sin ella no se puede saber después si un remitente reintentó por una
        // respuesta nuestra o por su cuenta.
        let from = match &env.mail_from {
            Path::Address(a) => a.to_string(),
            _ => "<>".to_string(),
        };
        match r {
            Ok(()) => {
                qm_observe::metrics::SMTP_ACCEPTED.inc();
                tracing::info!(
                    sesion = %env.session_id,
                    peer = %env.peer,
                    de = %from,
                    destinatarios = env.rcpts.len(),
                    bytes = size,
                    junk,
                    "entrada: guardado"
                );
                Reply::new(250, "2.0.0", format!("guardado {}", env.session_id))
            }
            Err(e) => {
                tracing::warn!(sesion = %env.session_id, peer = %env.peer, de = %from, "entrada: no se guardó: {e}");
                store_failure(e)
            }
        }
    }
}

/// Plan de entrega por cuenta. Sin quien reenvíe, todo se guarda.
pub async fn deliveries(
    store: &Store,
    accounts: Vec<AccountId>,
    message: &[u8],
    can_forward: bool,
) -> Result<Vec<forward::Plan>, StoreError> {
    if !can_forward {
        return Ok(accounts
            .into_iter()
            .map(|account| forward::Plan {
                account,
                address: String::new(),
                store_copy: true,
                forward_to: Vec::new(),
            })
            .collect());
    }
    let delivered = forward::delivered_to(message);
    store
        .read_async(move |c| forward::plan(c, &accounts, &delivered))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(rfc5322_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            rfc5322_date(1_796_465_400),
            "Sat, 05 Dec 2026 10:10:00 +0000"
        );
        assert_eq!(rfc5322_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 +0000");
    }

    #[test]
    fn neutralize_only_our_own_results_in_the_header() {
        let m = b"Authentication-Results: otro.test; spf=pass\r\nauthentication-results:  MX.correo.test; dkim=pass\r\nSubject: x\r\n\r\nAuthentication-Results: mx.correo.test; en el cuerpo\r\n".to_vec();
        let out = String::from_utf8(neutralize_auth_results(m, "mx.correo.test")).unwrap();
        assert!(out.starts_with("Authentication-Results: otro.test; spf=pass\r\nX-Original-authentication-results:  MX.correo.test"));
        assert!(out.ends_with("\r\n\r\nAuthentication-Results: mx.correo.test; en el cuerpo\r\n"));
    }
}
