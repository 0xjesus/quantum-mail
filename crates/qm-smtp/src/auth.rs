//! Verificación de SPF, DKIM, DMARC, ARC e iprev con `mail-auth`, y la cabecera `Authentication-Results`.
use mail_auth::dmarc::Policy;
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{
    AuthenticatedMessage, DkimResult, DmarcResult, MessageAuthenticator, SpfOutput, SpfResult,
};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// De dónde salen las respuestas DNS.
#[derive(Debug, Clone)]
pub enum Dns {
    /// `/etc/resolv.conf`.
    System,
    /// Servidores explícitos (UDP y TCP), p. ej. un resolvedor local o el DNS de prueba.
    Servers(Vec<SocketAddr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthVerdict {
    pub spf: &'static str,
    /// Una entrada por firma DKIM, en el orden de las cabeceras.
    pub dkim: Vec<&'static str>,
    pub dmarc: &'static str,
    /// Política DMARC publicada que aplica (`none`, `quarantine`, `reject`).
    pub policy: &'static str,
    pub arc: &'static str,
    pub iprev: &'static str,
    /// `Authentication-Results: ...` con CRLF final.
    pub header: String,
}

impl AuthVerdict {
    /// El mensaje falló DMARC y el dominio pide rechazo o cuarentena.
    pub fn dmarc_says_junk(&self) -> bool {
        self.dmarc == "fail" && matches!(self.policy, "quarantine" | "reject")
    }
}

pub struct Verifier {
    auth: MessageAuthenticator,
    hostname: String,
}

fn spf_word(r: SpfResult) -> &'static str {
    match r {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
        SpfResult::None => "none",
    }
}

fn dkim_word(r: &DkimResult) -> &'static str {
    match r {
        DkimResult::Pass => "pass",
        DkimResult::Neutral(_) => "neutral",
        DkimResult::Fail(_) => "fail",
        DkimResult::PermError(_) => "permerror",
        DkimResult::TempError(_) => "temperror",
        DkimResult::None => "none",
    }
}

/// ARC solo tiene `pass`, `fail` y `none` (RFC 8617 §4.4.3).
fn arc_word(r: &DkimResult) -> &'static str {
    match r {
        DkimResult::Pass => "pass",
        DkimResult::None => "none",
        _ => "fail",
    }
}

/// Deja solo caracteres seguros en un valor de propiedad de `Authentication-Results` (evita inyectar cabeceras).
fn prop(v: &str) -> String {
    let clean: String = v
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect();
    let plain = clean
        .chars()
        .all(|c| c.is_alphanumeric() || "._-@+=/".contains(c));
    if plain && !clean.is_empty() {
        clean
    } else {
        format!("\"{}\"", clean.replace(['\\', '"'], ""))
    }
}

fn dmarc_word(r: &DmarcResult) -> &'static str {
    match r {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::TempError(_) => "temperror",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::None => "none",
    }
}

fn base64_prefix(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3).take(2) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            out.push(T[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
    }
    out
}

impl Verifier {
    /// Cuántos registros `v=spf1` publica el dominio.
    async fn spf_records(&self, domain: &str) -> usize {
        let Ok(l) = self
            .auth
            .resolver()
            .txt_lookup(format!("{}.", domain.trim_end_matches('.')))
            .await
        else {
            return 0;
        };
        l.answers()
            .iter()
            .filter(|a| {
                let t = a.data.to_string();
                let t = t.as_bytes();
                t.len() >= 6
                    && t[..6].eq_ignore_ascii_case(b"v=spf1")
                    && (t.len() == 6 || t[6] == b' ')
            })
            .count()
    }

    pub fn new(hostname: &str, dns: Dns) -> std::io::Result<Verifier> {
        let auth = match dns {
            Dns::System => MessageAuthenticator::new_system_conf(),
            Dns::Servers(servers) => {
                let mut ns = Vec::new();
                for s in servers {
                    let mut c = NameServerConfig::udp_and_tcp(s.ip());
                    for conn in &mut c.connections {
                        conn.port = s.port();
                    }
                    ns.push(c);
                }
                let mut opts = ResolverOpts::default();
                opts.timeout = Duration::from_secs(5);
                opts.attempts = 2;
                MessageAuthenticator::new(ResolverConfig::from_parts(None, vec![], ns), opts)
            }
        }
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Verifier {
            auth,
            hostname: hostname.to_string(),
        })
    }

    /// `mail_from` vacío = remitente nulo (se evalúa la identidad HELO).
    pub async fn verify(
        &self,
        ip: IpAddr,
        helo: &str,
        mail_from: &str,
        message: &[u8],
    ) -> AuthVerdict {
        let Some(msg) = AuthenticatedMessage::parse(message) else {
            return AuthVerdict {
                spf: "none",
                dkim: vec![],
                dmarc: "none",
                policy: "none",
                arc: "none",
                iprev: "none",
                header: format!(
                    "Authentication-Results: {}; none (mensaje ilegible)\r\n",
                    self.hostname
                ),
            };
        };
        let spf_params = if mail_from.is_empty() {
            SpfParameters::helo(ip, helo, &self.hostname)
        } else {
            SpfParameters::mail_from(ip, helo, &self.hostname, mail_from)
        };
        let spf_domain = if mail_from.is_empty() {
            helo.to_string()
        } else {
            mail_from
                .rsplit_once('@')
                .map(|(_, d)| d.to_ascii_lowercase())
                .unwrap_or_default()
        };
        let mut spf = self.auth.verify_spf(spf_params).await;
        // RFC 7208 §4.5: más de un registro SPF es `permerror` (mail-auth usa el primero).
        if !matches!(spf.result(), SpfResult::None | SpfResult::TempError)
            && self.spf_records(&spf_domain).await > 1
        {
            spf = SpfOutput::new(spf_domain.clone()).with_result(SpfResult::PermError);
        }
        let dkim = self.auth.verify_dkim(&msg).await;
        let arc = self.auth.verify_arc(&msg).await;
        let iprev = self.auth.verify_iprev(ip).await;
        let dmarc = self
            .auth
            .verify_dmarc(DmarcParameters::new(&msg, &dkim, &spf_domain, &spf))
            .await;
        let policy = match dmarc.policy() {
            Policy::Reject => "reject",
            Policy::Quarantine => "quarantine",
            Policy::None | Policy::Unspecified => "none",
        };
        let mut v = AuthVerdict {
            spf: spf_word(spf.result()),
            dkim: dkim.iter().map(|d| dkim_word(d.result())).collect(),
            dmarc: dmarc_word(&dmarc.result()),
            policy,
            arc: arc_word(arc.result()),
            iprev: match iprev.result() {
                mail_auth::IprevResult::Pass => "pass",
                mail_auth::IprevResult::Fail(_) => "fail",
                mail_auth::IprevResult::TempError(_) => "temperror",
                mail_auth::IprevResult::PermError(_) => "permerror",
                mail_auth::IprevResult::None => "none",
            },
            header: String::new(),
        };
        // Cabecera propia (RFC 8601) para que diga exactamente el veredicto de arriba.
        let mut parts = Vec::new();
        if dkim.is_empty() {
            parts.push("dkim=none".to_string());
        }
        for (d, word) in dkim.iter().zip(&v.dkim) {
            match d.signature() {
                Some(sig) => {
                    let b: String = base64_prefix(&sig.b);
                    parts.push(format!(
                        "dkim={word} header.d={} header.s={} header.b={}",
                        prop(&sig.d),
                        prop(&sig.s),
                        prop(&b)
                    ));
                }
                None => parts.push(format!("dkim={word}")),
            }
        }
        if mail_from.is_empty() {
            parts.push(format!("spf={} smtp.helo={}", v.spf, prop(helo)));
        } else {
            parts.push(format!("spf={} smtp.mailfrom={}", v.spf, prop(mail_from)));
        }
        let from_domain = msg
            .first_from_address()
            .rsplit_once('@')
            .map(|(_, d)| d)
            .unwrap_or("");
        parts.push(format!(
            "dmarc={} policy.dmarc={} header.from={}",
            v.dmarc,
            v.policy,
            prop(from_domain)
        ));
        parts.push(format!("arc={}", v.arc));
        parts.push(format!("iprev={} policy.iprev={}", v.iprev, ip));
        v.header = format!(
            "Authentication-Results: {};\r\n\t{}\r\n",
            self.hostname,
            parts.join(";\r\n\t")
        );
        v
    }
}
