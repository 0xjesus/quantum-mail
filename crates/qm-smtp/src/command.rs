//! Analizador de comandos SMTP (RFC 5321 y extensiones anunciadas). Sin E/S.
use qm_types::EmailAddress;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Path {
    /// `<>`: remitente nulo (avisos de no entrega).
    Null,
    /// `<postmaster>` sin dominio (RFC 5321 §4.5.1).
    Postmaster,
    Address(EmailAddress),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    SevenBit,
    EightBitMime,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailParams {
    pub size: Option<u64>,
    pub body: Option<Body>,
    pub smtputf8: bool,
    /// Parámetro AUTH= de MAIL (RFC 4954): se acepta y se ignora.
    pub auth: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Ehlo(String),
    Helo(String),
    Mail {
        from: Path,
        params: MailParams,
    },
    Rcpt {
        to: Path,
    },
    Data,
    Bdat {
        size: u64,
        last: bool,
    },
    Rset,
    Noop,
    Quit,
    Vrfy,
    Expn,
    Help,
    StartTls,
    Auth {
        mechanism: String,
        initial: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Verbo desconocido (500 5.5.1).
    Unknown,
    /// Sintaxis de argumentos (501 5.5.4).
    Syntax(&'static str),
    /// Dirección mal formada (501 5.1.3 / 5.1.7).
    BadAddress,
    /// Parámetro no reconocido o no anunciado (555 5.5.4).
    BadParam(String),
}

/// Analiza una línea de comando sin el CRLF final.
pub fn parse(line: &[u8]) -> Result<Command, ParseError> {
    let line =
        std::str::from_utf8(line).map_err(|_| ParseError::Syntax("la línea no es UTF-8 válido"))?;
    let line = line.trim_end_matches(['\r', '\n']);
    let (verb, rest) = match line.find(' ') {
        Some(i) => (&line[..i], line[i + 1..].trim_start()),
        None => (line, ""),
    };
    match verb.to_ascii_uppercase().as_str() {
        "EHLO" | "HELO" => {
            let host = rest
                .split_whitespace()
                .next()
                .ok_or(ParseError::Syntax("falta el nombre del cliente"))?;
            Ok(if verb.eq_ignore_ascii_case("EHLO") {
                Command::Ehlo(host.into())
            } else {
                Command::Helo(host.into())
            })
        }
        "MAIL" => {
            let rest = strip_keyword(rest, "FROM:")
                .ok_or(ParseError::Syntax("se esperaba MAIL FROM:<dirección>"))?;
            let (path, params) = parse_path(rest, true)?;
            Ok(Command::Mail {
                from: path,
                params: parse_mail_params(params)?,
            })
        }
        "RCPT" => {
            let rest = strip_keyword(rest, "TO:")
                .ok_or(ParseError::Syntax("se esperaba RCPT TO:<dirección>"))?;
            let (path, params) = parse_path(rest, false)?;
            if let Some(p) = params.split_whitespace().next() {
                return Err(ParseError::BadParam(param_key(p)));
            }
            Ok(Command::Rcpt { to: path })
        }
        "DATA" => Ok(Command::Data),
        "BDAT" => {
            let mut it = rest.split_whitespace();
            let size = it
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or(ParseError::Syntax("BDAT necesita un tamaño"))?;
            let last = match it.next() {
                None => false,
                Some(l) if l.eq_ignore_ascii_case("LAST") => true,
                Some(_) => return Err(ParseError::Syntax("BDAT solo admite LAST")),
            };
            if it.next().is_some() {
                return Err(ParseError::Syntax("argumentos de más en BDAT"));
            }
            Ok(Command::Bdat { size, last })
        }
        "RSET" => Ok(Command::Rset),
        "NOOP" => Ok(Command::Noop),
        "QUIT" => Ok(Command::Quit),
        "VRFY" => Ok(Command::Vrfy),
        "EXPN" => Ok(Command::Expn),
        "HELP" => Ok(Command::Help),
        "STARTTLS" => Ok(Command::StartTls),
        "AUTH" => {
            let mut it = rest.split_whitespace();
            let mechanism = it
                .next()
                .ok_or(ParseError::Syntax("AUTH necesita un mecanismo"))?
                .to_ascii_uppercase();
            let initial = it.next().map(str::to_string);
            if it.next().is_some() {
                return Err(ParseError::Syntax("argumentos de más en AUTH"));
            }
            Ok(Command::Auth { mechanism, initial })
        }
        _ => Err(ParseError::Unknown),
    }
}

fn strip_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let head = s.get(..kw.len())?;
    head.eq_ignore_ascii_case(kw)
        .then(|| s[kw.len()..].trim_start())
}

fn param_key(p: &str) -> String {
    p.split('=').next().unwrap_or(p).to_ascii_uppercase()
}

/// Separa `<ruta>` del resto (parámetros). Respeta comillas en la parte local.
fn parse_path(s: &str, allow_null: bool) -> Result<(Path, &str), ParseError> {
    let (inner, rest) = if let Some(body) = s.strip_prefix('<') {
        let mut in_quotes = false;
        let mut escaped = false;
        let mut end = None;
        for (i, c) in body.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match c {
                '\\' if in_quotes => escaped = true,
                '"' => in_quotes = !in_quotes,
                '>' if !in_quotes => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let end = end.ok_or(ParseError::BadAddress)?;
        (&body[..end], &body[end + 1..])
    } else {
        match s.find(' ') {
            Some(i) => (&s[..i], &s[i..]),
            None => (s, ""),
        }
    };
    if !rest.is_empty() && !rest.starts_with(' ') {
        return Err(ParseError::Syntax("falta espacio antes de los parámetros"));
    }
    let mut inner = inner.trim();
    if inner.is_empty() {
        return if allow_null {
            Ok((Path::Null, rest))
        } else {
            Err(ParseError::BadAddress)
        };
    }
    // Ruta de origen (obsoleta): `@a,@b:usuario@dominio` -> se ignora la ruta.
    if inner.starts_with('@') {
        inner = inner.split_once(':').ok_or(ParseError::BadAddress)?.1;
    }
    if !allow_null && inner.eq_ignore_ascii_case("postmaster") {
        return Ok((Path::Postmaster, rest));
    }
    let a = EmailAddress::parse(inner).map_err(|_| ParseError::BadAddress)?;
    Ok((Path::Address(a), rest))
}

fn parse_mail_params(s: &str) -> Result<MailParams, ParseError> {
    let mut p = MailParams::default();
    for tok in s.split_whitespace() {
        let (k, v) = match tok.split_once('=') {
            Some((k, v)) => (k.to_ascii_uppercase(), Some(v)),
            None => (tok.to_ascii_uppercase(), None),
        };
        match (k.as_str(), v) {
            ("SIZE", Some(v)) => {
                p.size = Some(v.parse().map_err(|_| ParseError::BadParam(k.clone()))?)
            }
            ("BODY", Some(v)) if v.eq_ignore_ascii_case("7BIT") => p.body = Some(Body::SevenBit),
            ("BODY", Some(v)) if v.eq_ignore_ascii_case("8BITMIME") => {
                p.body = Some(Body::EightBitMime)
            }
            ("SMTPUTF8", None) => p.smtputf8 = true,
            ("AUTH", Some(v)) => p.auth = Some(v.to_string()),
            _ => return Err(ParseError::BadParam(k)),
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Command, ParseError> {
        parse(s.as_bytes())
    }
    fn addr(s: &str) -> Path {
        Path::Address(EmailAddress::parse(s).unwrap())
    }

    #[test]
    fn verbs_are_case_insensitive() {
        assert_eq!(
            p("ehlo mx.ejemplo.test"),
            Ok(Command::Ehlo("mx.ejemplo.test".into()))
        );
        assert_eq!(p("HELO [10.0.0.1]"), Ok(Command::Helo("[10.0.0.1]".into())));
        assert_eq!(p("DaTa"), Ok(Command::Data));
        assert_eq!(p("RSET"), Ok(Command::Rset));
        assert_eq!(p("NOOP algo"), Ok(Command::Noop));
        assert_eq!(p("QUIT"), Ok(Command::Quit));
        assert_eq!(p("STARTTLS"), Ok(Command::StartTls));
        assert_eq!(p("VRFY sofia"), Ok(Command::Vrfy));
        assert_eq!(p("EXPN lista"), Ok(Command::Expn));
        assert_eq!(p("HELP"), Ok(Command::Help));
        assert_eq!(p("XYZZY"), Err(ParseError::Unknown));
        assert_eq!(p(""), Err(ParseError::Unknown));
    }

    #[test]
    fn ehlo_requires_a_domain() {
        assert!(matches!(p("EHLO"), Err(ParseError::Syntax(_))));
        assert!(matches!(p("HELO   "), Err(ParseError::Syntax(_))));
    }

    #[test]
    fn mail_from_with_and_without_space_and_params() {
        assert_eq!(
            p("MAIL FROM:<a@b.test>"),
            Ok(Command::Mail {
                from: addr("a@b.test"),
                params: MailParams::default()
            })
        );
        assert_eq!(
            p("mail from: <a@b.test>"),
            Ok(Command::Mail {
                from: addr("a@b.test"),
                params: MailParams::default()
            })
        );
        assert_eq!(
            p("MAIL FROM:<>"),
            Ok(Command::Mail {
                from: Path::Null,
                params: MailParams::default()
            })
        );
        let Ok(Command::Mail { params, .. }) =
            p("MAIL FROM:<a@b.test> SIZE=1024 BODY=8BITMIME SMTPUTF8 AUTH=<>")
        else {
            panic!()
        };
        assert_eq!(
            params,
            MailParams {
                size: Some(1024),
                body: Some(Body::EightBitMime),
                smtputf8: true,
                auth: Some("<>".into())
            }
        );
    }

    #[test]
    fn unknown_or_unannounced_params_are_rejected() {
        assert_eq!(
            p("MAIL FROM:<a@b.test> RET=FULL"),
            Err(ParseError::BadParam("RET".into()))
        );
        assert_eq!(
            p("MAIL FROM:<a@b.test> BODY=BINARYMIME"),
            Err(ParseError::BadParam("BODY".into()))
        );
        assert_eq!(
            p("MAIL FROM:<a@b.test> SIZE=abc"),
            Err(ParseError::BadParam("SIZE".into()))
        );
        assert_eq!(
            p("RCPT TO:<a@b.test> NOTIFY=NEVER"),
            Err(ParseError::BadParam("NOTIFY".into()))
        );
    }

    #[test]
    fn rcpt_handles_postmaster_source_routes_and_brackets() {
        assert_eq!(
            p("RCPT TO:<sofia@midominio.example>"),
            Ok(Command::Rcpt {
                to: addr("sofia@midominio.example")
            })
        );
        assert_eq!(
            p("RCPT TO:<Postmaster>"),
            Ok(Command::Rcpt {
                to: Path::Postmaster
            })
        );
        assert_eq!(
            p("RCPT TO:<@relay.test,@otro.test:user@destino.test>"),
            Ok(Command::Rcpt {
                to: addr("user@destino.test")
            })
        );
        assert_eq!(
            p("RCPT TO:sofia@midominio.example"),
            Ok(Command::Rcpt {
                to: addr("sofia@midominio.example")
            })
        );
        assert_eq!(p("RCPT TO:<>"), Err(ParseError::BadAddress));
        assert_eq!(p("RCPT TO:<sin-arroba>"), Err(ParseError::BadAddress));
        assert_eq!(p("RCPT TO:<a@b.test"), Err(ParseError::BadAddress));
        assert!(matches!(p("RCPT <a@b.test>"), Err(ParseError::Syntax(_))));
        assert!(matches!(
            p("MAIL TO:<a@b.test>"),
            Err(ParseError::Syntax(_))
        ));
    }

    #[test]
    fn relay_tricks_parse_as_local_parts_not_as_remote_addresses() {
        assert_eq!(
            p("RCPT TO:<user%destino.test@midominio.example>"),
            Ok(Command::Rcpt {
                to: addr("user%destino.test@midominio.example")
            })
        );
        assert_eq!(
            p("RCPT TO:<destino.test!user@midominio.example>"),
            Ok(Command::Rcpt {
                to: addr("destino.test!user@midominio.example")
            })
        );
        assert_eq!(
            p("RCPT TO:<\"user@destino.test\"@midominio.example>"),
            Ok(Command::Rcpt {
                to: addr("\"user@destino.test\"@midominio.example")
            })
        );
        assert_eq!(
            p("RCPT TO:<user@destino.test@midominio.example>"),
            Err(ParseError::BadAddress)
        );
    }

    #[test]
    fn utf8_addresses_parse() {
        assert_eq!(
            p("RCPT TO:<josé@midominio.example>"),
            Ok(Command::Rcpt {
                to: addr("josé@midominio.example")
            })
        );
        assert!(parse(b"RCPT TO:<\xff@midominio.example>").is_err());
    }

    #[test]
    fn bdat_and_auth() {
        assert_eq!(
            p("BDAT 1000"),
            Ok(Command::Bdat {
                size: 1000,
                last: false
            })
        );
        assert_eq!(
            p("bdat 0 last"),
            Ok(Command::Bdat {
                size: 0,
                last: true
            })
        );
        assert!(matches!(p("BDAT"), Err(ParseError::Syntax(_))));
        assert!(matches!(p("BDAT x"), Err(ParseError::Syntax(_))));
        assert!(matches!(p("BDAT 10 FIRST"), Err(ParseError::Syntax(_))));
        assert_eq!(
            p("AUTH PLAIN AGpAcA=="),
            Ok(Command::Auth {
                mechanism: "PLAIN".into(),
                initial: Some("AGpAcA==".into())
            })
        );
        assert_eq!(
            p("auth login"),
            Ok(Command::Auth {
                mechanism: "LOGIN".into(),
                initial: None
            })
        );
        assert!(matches!(p("AUTH"), Err(ParseError::Syntax(_))));
    }
}
