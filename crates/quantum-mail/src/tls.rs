//! Certificado TLS leído de archivos (los de certbot) y recargable sin reiniciar.
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

pub struct CertReloader {
    cert: PathBuf,
    key: PathBuf,
    provider: Arc<CryptoProvider>,
    current: RwLock<(Arc<CertifiedKey>, Option<SystemTime>)>,
}

impl std::fmt::Debug for CertReloader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertReloader")
            .field("cert", &self.cert)
            .finish()
    }
}

fn mtime(p: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl CertReloader {
    fn read(
        cert: &PathBuf,
        key: &PathBuf,
        provider: &CryptoProvider,
    ) -> Result<Arc<CertifiedKey>, String> {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
            .map_err(|e| format!("{}: {e}", cert.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", cert.display()))?;
        if chain.is_empty() {
            return Err(format!("{}: sin certificados", cert.display()));
        }
        let k = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
        let signing = provider
            .key_provider
            .load_private_key(k)
            .map_err(|e| format!("{}: {e}", key.display()))?;
        let ck = CertifiedKey::new(chain, signing);
        ck.keys_match()
            .map_err(|e| format!("el certificado no corresponde a la llave: {e}"))?;
        Ok(Arc::new(ck))
    }

    pub fn load(cert: PathBuf, key: PathBuf) -> Result<Arc<CertReloader>, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let ck = Self::read(&cert, &key, &provider)?;
        let m = mtime(&cert).max(mtime(&key));
        Ok(Arc::new(CertReloader {
            cert,
            key,
            provider,
            current: RwLock::new((ck, m)),
        }))
    }

    /// Vuelve a leer los archivos. Si fallan, se queda el certificado anterior.
    pub fn reload(&self) -> Result<(), String> {
        let ck = Self::read(&self.cert, &self.key, &self.provider)?;
        let m = mtime(&self.cert).max(mtime(&self.key));
        *self.current.write().expect("lock") = (ck, m);
        Ok(())
    }

    /// Recarga solo si los archivos cambiaron (para revisar cada minuto).
    pub fn reload_if_changed(&self) -> Result<bool, String> {
        let m = mtime(&self.cert).max(mtime(&self.key));
        if m == self.current.read().expect("lock").1 {
            return Ok(false);
        }
        self.reload().map(|_| true)
    }

    /// Vencimiento (`notAfter`, segundos Unix) del certificado en uso.
    pub fn not_after(&self) -> Option<i64> {
        let ck = self.current.read().expect("lock").0.clone();
        not_after(ck.cert.first()?.as_ref())
    }

    pub fn server_config(self: &Arc<Self>) -> Arc<rustls::ServerConfig> {
        let cfg = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .expect("versiones de TLS")
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        Arc::new(cfg)
    }
}

impl ResolvesServerCert for CertReloader {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().expect("lock").0.clone())
    }
}

/// Lector DER mínimo: (etiqueta, contenido, resto).
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, d) = d.split_first()?;
    let (&l0, mut d) = d.split_first()?;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || d.len() < n {
            return None;
        }
        let mut l = 0usize;
        for &b in &d[..n] {
            l = (l << 8) | b as usize;
        }
        d = &d[n..];
        l
    };
    if d.len() < len {
        return None;
    }
    Some((tag, &d[..len], &d[len..]))
}

/// `notAfter` de un certificado X.509 en DER (RFC 5280 §4.1).
pub fn not_after(der: &[u8]) -> Option<i64> {
    let (_, cert, _) = tlv(der)?;
    let (_, tbs, _) = tlv(cert)?;
    let mut rest = tbs;
    let (tag, _, r) = tlv(rest)?;
    if tag == 0xa0 {
        rest = r; // versión
    }
    let (_, _, r) = tlv(rest)?; // número de serie
    let (_, _, r) = tlv(r)?; // algoritmo
    let (_, _, r) = tlv(r)?; // emisor
    let (_, validity, _) = tlv(r)?;
    let (_, _, r) = tlv(validity)?; // notBefore
    let (tag, t, _) = tlv(r)?;
    let t = std::str::from_utf8(t).ok()?;
    let (year, rest) = match tag {
        0x17 => {
            let y: i64 = t.get(0..2)?.parse().ok()?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, t.get(2..)?)
        }
        0x18 => (t.get(0..4)?.parse().ok()?, t.get(4..)?),
        _ => return None,
    };
    let n = |a: usize| -> Option<i64> { rest.get(a..a + 2)?.parse().ok() };
    let (mo, d, h, mi, s) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    // Días desde 1970 (Howard Hinnant).
    let y = if mo <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((mo + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + mi * 60 + s)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_not_after_from_a_certificate() {
        let mut p = rcgen::CertificateParams::new(vec!["mx.correo.test".into()]).unwrap();
        p.not_after = rcgen::date_time_ymd(2027, 2, 5);
        let k = rcgen::KeyPair::generate().unwrap();
        let c = p.self_signed(&k).unwrap();
        assert_eq!(super::not_after(c.der()), Some(1_801_785_600));
        let mut p = rcgen::CertificateParams::new(vec!["x".into()]).unwrap();
        p.not_after = rcgen::date_time_ymd(2051, 1, 1);
        let c = p.self_signed(&k).unwrap();
        assert_eq!(super::not_after(c.der()), Some(2_556_144_000));
        assert_eq!(super::not_after(b"basura"), None);
    }
}
