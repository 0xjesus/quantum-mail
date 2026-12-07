//! `doctor`: revisa el DNS de cada dominio (MX, SPF, DKIM, DMARC, SRV) y el del servidor (A y PTR) contra lo que el
//! servidor espera, y explica cada problema en una línea.
#![forbid(unsafe_code)]

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Warn,
    Error,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Warn => "aviso",
            Level::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub domain: String,
    pub check: &'static str,
    pub level: Level,
    pub message: String,
}

/// Lo que el servidor espera ver publicado para un dominio.
#[derive(Debug, Clone)]
pub struct Expect {
    pub domain: String,
    /// Nombre del servidor: destino del MX y de los SRV.
    pub hostname: String,
    /// Lo que el SPF debe incluir (`include:<x>`) para que el relevo pueda enviar.
    pub spf_include: Vec<String>,
    /// Selector y registro esperado (`None` si no se pudo derivar: solo se revisa que exista).
    pub dkim: Vec<(String, Option<String>)>,
    /// Revisar `_submissions._tcp` e `_imaps._tcp` (autoconfiguración de clientes).
    pub srv: bool,
}

pub struct Doctor {
    r: TokioResolver,
}

enum Answer<T> {
    Found(Vec<T>),
    None,
    Failed(String),
}

fn system_servers() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

fn norm(h: &str) -> String {
    h.trim_end_matches('.').to_ascii_lowercase()
}

/// Etiquetas `k=v` de un registro DKIM o DMARC.
fn tag<'a>(rec: &'a str, name: &str) -> Option<&'a str> {
    rec.split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

impl Doctor {
    /// `servers` vacío: los de `/etc/resolv.conf` (y si no hay, 1.1.1.1).
    pub fn new(servers: &[SocketAddr]) -> Result<Doctor, String> {
        let mut list = servers.to_vec();
        if list.is_empty() {
            list = system_servers();
        }
        if list.is_empty() {
            list.push("1.1.1.1:53".parse().expect("ip"));
        }
        let ns = list
            .iter()
            .map(|s| {
                let mut c = NameServerConfig::udp_and_tcp(s.ip());
                for conn in &mut c.connections {
                    conn.port = s.port();
                }
                c
            })
            .collect();
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_secs(5);
        opts.attempts = 2;
        opts.cache_size = 0;
        let r = TokioResolver::builder_with_config(
            ResolverConfig::from_name_servers(ns),
            TokioRuntimeProvider::default(),
        )
        .with_options(opts)
        .build()
        .map_err(|e| e.to_string())?;
        Ok(Doctor { r })
    }

    async fn get(
        &self,
        name: &str,
        kind: hickory_resolver::proto::rr::RecordType,
    ) -> Answer<RData> {
        let fq = format!("{}.", name.trim_end_matches('.'));
        match self.r.lookup(fq, kind).await {
            Ok(l) => {
                let v: Vec<RData> = l
                    .answers()
                    .iter()
                    .map(|r| r.data.clone())
                    .filter(|d| d.record_type() == kind)
                    .collect();
                if v.is_empty() {
                    Answer::None
                } else {
                    Answer::Found(v)
                }
            }
            Err(e) if e.is_no_records_found() || e.is_nx_domain() => Answer::None,
            Err(e) => Answer::Failed(e.to_string()),
        }
    }

    async fn txt(&self, name: &str) -> Answer<String> {
        match self
            .get(name, hickory_resolver::proto::rr::RecordType::TXT)
            .await
        {
            Answer::Found(v) => Answer::Found(
                v.into_iter()
                    .filter_map(|d| match d {
                        RData::TXT(t) => Some(
                            t.txt_data
                                .iter()
                                .map(|b| String::from_utf8_lossy(b).to_string())
                                .collect::<String>(),
                        ),
                        _ => None,
                    })
                    .collect(),
            ),
            Answer::None => Answer::None,
            Answer::Failed(e) => Answer::Failed(e),
        }
    }

    /// A y PTR del servidor.
    pub async fn check_host(&self, hostname: &str, ip: Option<IpAddr>) -> Vec<Finding> {
        use hickory_resolver::proto::rr::RecordType;
        let mut out = vec![];
        let mut f = |check, level, message: String| {
            out.push(Finding {
                domain: hostname.to_string(),
                check,
                level,
                message,
            })
        };
        let host = norm(hostname);
        match self.get(&host, RecordType::A).await {
            Answer::Failed(e) => f(
                "a",
                Level::Error,
                format!("no se pudo consultar A de {host}: {e}"),
            ),
            Answer::None => f(
                "a",
                Level::Error,
                format!("{host} no tiene registro A: los demás servidores no pueden entregarle"),
            ),
            Answer::Found(v) => {
                let ips: Vec<IpAddr> = v
                    .into_iter()
                    .filter_map(|d| match d {
                        RData::A(a) => Some(IpAddr::V4(a.0)),
                        _ => None,
                    })
                    .collect();
                match ip {
                    Some(want) if !ips.contains(&want) => f(
                        "a",
                        Level::Error,
                        format!(
                            "{host} apunta a {} y el servidor está en {want}",
                            ips.iter()
                                .map(|i| i.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ),
                    _ => f(
                        "a",
                        Level::Ok,
                        format!(
                            "{host} → {}",
                            ips.iter()
                                .map(|i| i.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ),
                }
            }
        }
        let Some(ip) = ip else {
            f(
                "ptr",
                Level::Warn,
                "sin IP pública configurada ([doctor] public_ip) no se revisa el PTR".into(),
            );
            return out;
        };
        let rev = qm_reverse(ip);
        match self.get(&rev, RecordType::PTR).await {
            Answer::Failed(e) => f(
                "ptr",
                Level::Error,
                format!("no se pudo consultar el PTR de {ip}: {e}"),
            ),
            Answer::None => f(
                "ptr",
                Level::Error,
                format!("{ip} no tiene PTR: muchos receptores rechazan o marcan como spam"),
            ),
            Answer::Found(v) => {
                let names: Vec<String> = v
                    .into_iter()
                    .filter_map(|d| match d {
                        RData::PTR(p) => Some(norm(&p.0.to_ascii())),
                        _ => None,
                    })
                    .collect();
                if names.contains(&host) {
                    f("ptr", Level::Ok, format!("{ip} → {host}"));
                } else {
                    f(
                        "ptr",
                        Level::Error,
                        format!(
                            "el PTR de {ip} es {} y debería ser {host}",
                            names.join(", ")
                        ),
                    );
                }
            }
        }
        out
    }

    pub async fn check(&self, e: &Expect) -> Vec<Finding> {
        use hickory_resolver::proto::rr::RecordType;
        let d = norm(&e.domain);
        let host = norm(&e.hostname);
        let mut out = vec![];
        let mut f = |check, level, message: String| {
            out.push(Finding {
                domain: d.clone(),
                check,
                level,
                message,
            })
        };

        // MX
        match self.get(&d, RecordType::MX).await {
            Answer::Failed(err) => {
                f(
                    "mx",
                    Level::Error,
                    format!("no se pudo consultar el DNS de {d}: {err}"),
                );
                return out;
            }
            Answer::None => f(
                "mx",
                Level::Error,
                format!("{d} no tiene MX: el correo para {d} no llega"),
            ),
            Answer::Found(v) => {
                let mx: Vec<String> = v
                    .into_iter()
                    .filter_map(|r| match r {
                        RData::MX(m) => Some(norm(&m.exchange.to_ascii())),
                        _ => None,
                    })
                    .collect();
                if mx.contains(&host) {
                    f("mx", Level::Ok, format!("MX → {host}"));
                } else {
                    f(
                        "mx",
                        Level::Error,
                        format!(
                            "el MX de {d} apunta a {} y no a este servidor ({host})",
                            mx.join(", ")
                        ),
                    );
                }
            }
        }

        // SPF
        match self.txt(&d).await {
            Answer::Failed(err) => f(
                "spf",
                Level::Error,
                format!("no se pudo consultar TXT de {d}: {err}"),
            ),
            found => {
                let all = match found {
                    Answer::Found(v) => v,
                    _ => vec![],
                };
                let spf: Vec<&String> = all
                    .iter()
                    .filter(|t| t.trim_start().to_ascii_lowercase().starts_with("v=spf1"))
                    .collect();
                match spf.len() {
                    0 => f(
                        "spf",
                        Level::Error,
                        format!(
                            "{d} no tiene registro SPF: lo que envíe puede ir a spam o rebotar"
                        ),
                    ),
                    1 => {
                        let terms: Vec<String> = spf[0]
                            .split_whitespace()
                            .skip(1)
                            .map(|t| t.to_ascii_lowercase())
                            .collect();
                        let mut ok = true;
                        if let Some(a) = terms.iter().find(|t| *t == "+all" || *t == "all") {
                            ok = false;
                            f(
                                "spf",
                                Level::Error,
                                format!(
                                    "el SPF de {d} termina en «{a}» (+all): autoriza a cualquiera a enviar como {d}"
                                ),
                            );
                        } else if terms.iter().any(|t| t == "?all") {
                            ok = false;
                            f(
                                "spf",
                                Level::Warn,
                                format!("el SPF de {d} termina en ?all (neutral): use ~all o -all"),
                            );
                        }
                        for inc in &e.spf_include {
                            let want = format!("include:{}", inc.to_ascii_lowercase());
                            if !terms.contains(&want) {
                                ok = false;
                                f(
                                    "spf",
                                    Level::Error,
                                    format!(
                                        "el SPF de {d} no incluye «{want}»: el relevo no puede enviar por {d}"
                                    ),
                                );
                            }
                        }
                        if ok {
                            f("spf", Level::Ok, spf[0].clone());
                        }
                    }
                    n => f(
                        "spf",
                        Level::Error,
                        format!(
                            "{d} tiene {n} registros SPF: los receptores lo tratan como error permanente; deje uno solo"
                        ),
                    ),
                }
            }
        }

        // DKIM
        if e.dkim.is_empty() {
            f(
                "dkim",
                Level::Warn,
                format!("{d} no tiene llave DKIM en el servidor: lo enviado sale sin firma propia"),
            );
        }
        for (sel, want) in &e.dkim {
            let name = format!("{sel}._domainkey.{d}");
            match self.txt(&name).await {
                Answer::Failed(err) => f(
                    "dkim",
                    Level::Error,
                    format!("no se pudo consultar {name}: {err}"),
                ),
                Answer::None => f(
                    "dkim",
                    Level::Error,
                    format!("no hay registro {name}: las firmas DKIM no se pueden verificar"),
                ),
                Answer::Found(v) => {
                    let rec = v
                        .iter()
                        .find(|t| tag(t, "p").is_some())
                        .or(v.first())
                        .cloned()
                        .unwrap_or_default();
                    let p = tag(&rec, "p")
                        .map(|p| p.split_whitespace().collect::<String>())
                        .unwrap_or_default();
                    let want_p = want
                        .as_deref()
                        .and_then(|w| tag(w, "p"))
                        .map(|p| p.split_whitespace().collect::<String>());
                    if p.is_empty() {
                        f(
                            "dkim",
                            Level::Error,
                            format!("{name} no tiene llave (p= vacío: revocada)"),
                        );
                    } else if want_p.as_ref().is_some_and(|w| *w != p) {
                        f(
                            "dkim",
                            Level::Error,
                            format!(
                                "la llave publicada en {name} no corresponde a la llave privada del servidor"
                            ),
                        );
                    } else if want_p.is_none() {
                        f(
                            "dkim",
                            Level::Warn,
                            format!("{name} existe, pero sin la llave maestra no se pudo comparar"),
                        );
                    } else {
                        f(
                            "dkim",
                            Level::Ok,
                            format!("{name} corresponde a la llave del servidor"),
                        );
                    }
                }
            }
        }

        // DMARC
        let name = format!("_dmarc.{d}");
        match self.txt(&name).await {
            Answer::Failed(err) => f(
                "dmarc",
                Level::Error,
                format!("no se pudo consultar {name}: {err}"),
            ),
            found => {
                let v = match found {
                    Answer::Found(v) => v,
                    _ => vec![],
                };
                let recs: Vec<&String> = v
                    .iter()
                    .filter(|t| t.trim_start().to_ascii_uppercase().starts_with("V=DMARC1"))
                    .collect();
                match recs.len() {
                    0 => f(
                        "dmarc",
                        Level::Error,
                        format!("no hay registro DMARC en {name}: Gmail y Yahoo lo exigen"),
                    ),
                    1 => match tag(recs[0], "p").map(|p| p.to_ascii_lowercase()) {
                        None => f(
                            "dmarc",
                            Level::Error,
                            format!("el DMARC de {d} no tiene p="),
                        ),
                        Some(p) if p == "none" => f(
                            "dmarc",
                            Level::Warn,
                            format!(
                                "el DMARC de {d} tiene p=none: solo observa, no protege el dominio"
                            ),
                        ),
                        Some(_) => f("dmarc", Level::Ok, recs[0].clone()),
                    },
                    n => f(
                        "dmarc",
                        Level::Error,
                        format!("{name} tiene {n} registros DMARC: los receptores lo ignoran"),
                    ),
                }
            }
        }

        // SRV (autoconfiguración de clientes de correo)
        if e.srv {
            for (svc, port) in [("_submissions._tcp", 465u16), ("_imaps._tcp", 993)] {
                let name = format!("{svc}.{d}");
                match self.get(&name, RecordType::SRV).await {
                    Answer::Failed(err) => f(
                        "srv",
                        Level::Error,
                        format!("no se pudo consultar {name}: {err}"),
                    ),
                    Answer::None => f(
                        "srv",
                        Level::Warn,
                        format!("no hay {name}: los clientes no se configuran solos"),
                    ),
                    Answer::Found(v) => {
                        let srv: Vec<(String, u16)> = v
                            .into_iter()
                            .filter_map(|r| match r {
                                RData::SRV(s) => Some((norm(&s.target.to_ascii()), s.port)),
                                _ => None,
                            })
                            .collect();
                        if srv.iter().any(|(t, p)| *t == host && *p == port) {
                            f("srv", Level::Ok, format!("{name} → {host}:{port}"));
                        } else {
                            let got: Vec<String> =
                                srv.iter().map(|(t, p)| format!("{t} puerto {p}")).collect();
                            f(
                                "srv",
                                Level::Error,
                                format!(
                                    "{name} apunta a {} y debería ser {host} puerto {port}",
                                    got.join(", ")
                                ),
                            );
                        }
                    }
                }
            }
        }
        out
    }
}

/// Nombre in-addr.arpa / ip6.arpa de una IP.
fn qm_reverse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v) => {
            let mut s = String::new();
            for b in v.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_tags() {
        assert_eq!(
            super::tag("v=DMARC1; p=reject; rua=mailto:x", "p"),
            Some("reject")
        );
        assert_eq!(super::tag("v=DKIM1; k=rsa; p=", "p"), Some(""));
        assert_eq!(super::tag("v=DKIM1", "p"), None);
        assert_eq!(
            super::qm_reverse("203.0.113.25".parse().unwrap()),
            "25.113.0.203.in-addr.arpa"
        );
    }
}
