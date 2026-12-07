//! Firma DKIM al enviar (RFC 6376; ed25519 según RFC 8463) con las llaves de cada dominio. Se firma con todas las
//! llaves del dominio del remitente (hoy midominio.example tiene una ed25519 y una RSA), canonicalización relaxed/relaxed.
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use mail_auth::crypto::{DkimKey, Ed25519Key, RsaKey, Sha256};
use mail_auth::dkim::{Canonicalization, DkimSigner as MaSigner};
use mail_auth::headers::HeaderWriter;
use std::collections::HashMap;

#[derive(Debug, thiserror::Error)]
pub enum DkimError {
    #[error("llave DKIM inválida: {0}")]
    Key(String),
    #[error("no se pudo firmar: {0}")]
    Sign(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkimAlgorithm {
    Ed25519,
    Rsa2048,
}

/// Cabeceras que se firman si están en el mensaje.
const SIGNED: &[&str] = &[
    "From",
    "Sender",
    "Reply-To",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
];

fn pem_der(pem: &str) -> Result<(String, Vec<u8>), DkimError> {
    let begin = pem
        .find("-----BEGIN ")
        .ok_or_else(|| DkimError::Key("no es PEM".into()))?;
    let rest = &pem[begin + 11..];
    let label_end = rest
        .find("-----")
        .ok_or_else(|| DkimError::Key("PEM mal formado".into()))?;
    let label = rest[..label_end].to_string();
    let body_start = label_end + 5;
    let end = rest
        .find("-----END ")
        .ok_or_else(|| DkimError::Key("PEM sin fin".into()))?;
    let b64: String = rest[body_start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = B64
        .decode(b64)
        .map_err(|_| DkimError::Key("base64 inválido".into()))?;
    Ok((label, der))
}

fn to_pem(label: &str, der: &[u8]) -> String {
    let b = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

enum Parsed {
    Ed25519(Vec<u8>),
    Rsa {
        pkcs8: Option<Vec<u8>>,
        pkcs1: Option<Vec<u8>>,
    },
}

fn parse(pem: &str) -> Result<Parsed, DkimError> {
    let (label, der) = pem_der(pem)?;
    match label.as_str() {
        "RSA PRIVATE KEY" => Ok(Parsed::Rsa {
            pkcs8: None,
            pkcs1: Some(der),
        }),
        "PRIVATE KEY" => {
            if aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).is_ok() {
                Ok(Parsed::Ed25519(der))
            } else if aws_lc_rs::rsa::KeyPair::from_pkcs8(&der).is_ok() {
                Ok(Parsed::Rsa {
                    pkcs8: Some(der),
                    pkcs1: None,
                })
            } else {
                Err(DkimError::Key("PKCS#8 que no es ed25519 ni RSA".into()))
            }
        }
        other => Err(DkimError::Key(format!("tipo PEM no admitido: {other}"))),
    }
}

fn load(pem: &str) -> Result<DkimKey, DkimError> {
    let e = |x: mail_auth::Error| DkimError::Key(x.to_string());
    Ok(match parse(pem)? {
        Parsed::Ed25519(der) => {
            DkimKey::Ed25519(Ed25519Key::from_pkcs8_maybe_unchecked_der(&der).map_err(e)?)
        }
        Parsed::Rsa {
            pkcs8: Some(der), ..
        } => DkimKey::Rsa(
            RsaKey::<Sha256>::from_key_der(rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()))
                .map_err(e)?,
        ),
        Parsed::Rsa {
            pkcs1: Some(der), ..
        } => DkimKey::Rsa(
            RsaKey::<Sha256>::from_key_der(rustls::pki_types::PrivateKeyDer::Pkcs1(der.into()))
                .map_err(e)?,
        ),
        Parsed::Rsa { .. } => unreachable!(),
    })
}

/// Genera una llave privada nueva en PEM (PKCS#8). Para pruebas y dominios nuevos; los actuales se importan.
pub fn generate_key(alg: DkimAlgorithm) -> Result<String, DkimError> {
    let der = match alg {
        DkimAlgorithm::Ed25519 => {
            let k = aws_lc_rs::signature::Ed25519KeyPair::generate()
                .map_err(|e| DkimError::Key(e.to_string()))?;
            AsDer::<Pkcs8V1Der>::as_der(&k)
                .map_err(|e| DkimError::Key(e.to_string()))?
                .as_ref()
                .to_vec()
        }
        DkimAlgorithm::Rsa2048 => {
            let k = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
                .map_err(|e| DkimError::Key(e.to_string()))?;
            AsDer::<Pkcs8V1Der>::as_der(&k)
                .map_err(|e| DkimError::Key(e.to_string()))?
                .as_ref()
                .to_vec()
        }
    };
    Ok(to_pem("PRIVATE KEY", &der))
}

/// Registro TXT que corresponde a la llave privada: `v=DKIM1; k=…; p=…`.
pub fn public_record(pem: &str) -> Result<String, DkimError> {
    use aws_lc_rs::signature::KeyPair;
    let ke = |e: aws_lc_rs::error::KeyRejected| DkimError::Key(e.to_string());
    match parse(pem)? {
        Parsed::Ed25519(der) => {
            let k = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
                .map_err(ke)?;
            Ok(format!(
                "v=DKIM1; k=ed25519; p={}",
                B64.encode(k.public_key().as_ref())
            ))
        }
        Parsed::Rsa { pkcs8, pkcs1 } => {
            let k = match (pkcs8, pkcs1) {
                (Some(d), _) => aws_lc_rs::rsa::KeyPair::from_pkcs8(&d).map_err(ke)?,
                (_, Some(d)) => aws_lc_rs::rsa::KeyPair::from_der(&d).map_err(ke)?,
                _ => unreachable!(),
            };
            let spki = k
                .public_key()
                .as_der()
                .map_err(|e| DkimError::Key(e.to_string()))?;
            Ok(format!("v=DKIM1; k=rsa; p={}", B64.encode(spki.as_ref())))
        }
    }
}

/// Llaves por dominio (PEM validado al añadir; se carga en cada firma para ajustar `h=` a cada mensaje).
#[derive(Default)]
pub struct DkimSigner {
    keys: HashMap<String, Vec<(String, String)>>,
}

impl DkimSigner {
    pub fn add(&mut self, domain: &str, selector: &str, pem: &str) -> Result<(), DkimError> {
        load(pem)?;
        self.keys
            .entry(domain.to_ascii_lowercase())
            .or_default()
            .push((selector.to_string(), pem.to_string()));
        Ok(())
    }

    pub fn domains(&self) -> Vec<String> {
        let mut d: Vec<String> = self.keys.keys().cloned().collect();
        d.sort();
        d
    }

    /// Cabeceras `DKIM-Signature` (con CRLF) para anteponer. Vacío si el dominio no tiene llaves.
    pub fn sign(&self, domain: &str, message: &[u8]) -> Result<String, DkimError> {
        let Some(keys) = self.keys.get(&domain.to_ascii_lowercase()) else {
            return Ok(String::new());
        };
        let present = present_headers(message);
        let headers: Vec<&str> = SIGNED
            .iter()
            .copied()
            .filter(|h| present.contains(&h.to_ascii_lowercase()))
            .collect();
        if !headers.contains(&"From") {
            return Err(DkimError::Sign("el mensaje no tiene From".into()));
        }
        let mut out = String::new();
        for (selector, pem) in keys {
            let sig = MaSigner::from_key(load(pem)?)
                .domain(domain.to_ascii_lowercase())
                .selector(selector.clone())
                .headers(headers.iter().copied())
                .header_canonicalization(Canonicalization::Relaxed)
                .body_canonicalization(Canonicalization::Relaxed)
                .sign(message)
                .map_err(|e| DkimError::Sign(e.to_string()))?;
            out.push_str(&sig.to_header());
        }
        Ok(out)
    }
}

/// Nombres (en minúsculas) de las cabeceras del mensaje.
fn present_headers(message: &[u8]) -> Vec<String> {
    let end = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(message.len());
    String::from_utf8_lossy(&message[..end])
        .split("\r\n")
        .filter(|l| !l.starts_with([' ', '\t']))
        .filter_map(|l| {
            l.split_once(':')
                .map(|(n, _)| n.trim().to_ascii_lowercase())
        })
        .collect()
}
