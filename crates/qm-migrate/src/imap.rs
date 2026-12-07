//! Conexión al servidor de origen: TLS implícito (o texto plano solo en pruebas locales) y entrada como cada
//! cuenta, con contraseña propia o suplantando con un usuario maestro.

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Cómo suplanta el usuario maestro a cada cuenta.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MasterMode {
    /// `AUTHENTICATE PLAIN` con identidad de autorización (RFC 4616): `cuenta \0 maestro \0 clave`.
    #[default]
    Authzid,
    /// `LOGIN "cuenta*maestro" clave`, como los usuarios maestros de Dovecot.
    Star,
}

/// Servidor de origen (sección `[mirror]` de la configuración).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub host: String,
    pub port: u16,
    /// `implicit` (TLS desde el primer byte) o `none` (solo para pruebas en la misma máquina).
    #[serde(default = "default_tls")]
    pub tls: String,
    /// Nombre del certificado si `host` es una IP (p. ej. conectar a 127.0.0.1 con el certificado de mail.midominio.example).
    pub server_name: Option<String>,
    /// CA propia; sin esto se usan las del sistema.
    pub ca_file: Option<PathBuf>,
    pub master_user: Option<String>,
    pub master_password_file: Option<PathBuf>,
    #[serde(default)]
    pub master_mode: MasterMode,
    /// Archivo con `cuenta<TAB>contraseña` por línea, si no hay usuario maestro.
    pub passwords_file: Option<PathBuf>,
    /// Cuentas a espejar; vacío = todas las cuentas locales.
    #[serde(default)]
    pub accounts: Vec<String>,
    /// Segundos entre pasadas cuando corre dentro del servidor; 0 = no corre solo.
    #[serde(default)]
    pub interval_secs: u64,
}

fn default_tls() -> String {
    "implicit".into()
}

#[derive(Debug)]
pub enum Conn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub type Session = async_imap::Session<Conn>;

/// Credenciales leídas una vez de los archivos de la configuración.
pub struct Credentials {
    master: Option<(String, String, MasterMode)>,
    per_account: HashMap<String, String>,
}

fn read_secret(p: &PathBuf) -> Result<String, String> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

impl Credentials {
    pub fn load(cfg: &SourceConfig) -> Result<Credentials, String> {
        let master = match (&cfg.master_user, &cfg.master_password_file) {
            (Some(u), Some(p)) => Some((u.clone(), read_secret(p)?, cfg.master_mode)),
            (None, None) => None,
            _ => return Err("[mirror] master_user y master_password_file van juntos".into()),
        };
        let mut per_account = HashMap::new();
        if let Some(p) = &cfg.passwords_file {
            for (i, line) in read_secret(p)?.lines().enumerate() {
                let line = line.trim_end_matches('\r');
                if line.trim().is_empty() || line.starts_with('#') {
                    continue;
                }
                let (a, pw) = line
                    .split_once('\t')
                    .ok_or_else(|| format!("{}:{}: falta el tabulador", p.display(), i + 1))?;
                per_account.insert(a.trim().to_ascii_lowercase(), pw.to_string());
            }
        }
        if master.is_none() && per_account.is_empty() {
            return Err("[mirror] necesita master_user o passwords_file".into());
        }
        Ok(Credentials {
            master,
            per_account,
        })
    }
}

struct Plain(Vec<u8>);

impl async_imap::Authenticator for Plain {
    type Response = Vec<u8>;
    fn process(&mut self, _challenge: &[u8]) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

fn tls_connector(cfg: &SourceConfig) -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    match &cfg.ca_file {
        Some(p) => {
            let pem = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            for c in rustls::pki_types::pem::PemObject::pem_slice_iter(&pem) {
                let c: rustls::pki_types::CertificateDer<'static> =
                    c.map_err(|e| format!("{}: {e}", p.display()))?;
                roots.add(c).map_err(|e| e.to_string())?;
            }
        }
        None => {
            for c in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(c);
            }
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Abre una sesión en el origen como `account`.
pub async fn connect(
    cfg: &SourceConfig,
    creds: &Credentials,
    account: &str,
) -> Result<Session, String> {
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        TcpStream::connect((cfg.host.as_str(), cfg.port)),
    )
    .await
    .map_err(|_| format!("{}:{}: tiempo agotado al conectar", cfg.host, cfg.port))?
    .map_err(|e| format!("{}:{}: {e}", cfg.host, cfg.port))?;
    let conn = match cfg.tls.as_str() {
        "implicit" => {
            let name = cfg.server_name.clone().unwrap_or_else(|| cfg.host.clone());
            let sn = rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|e| format!("{name}: {e}"))?;
            let tls = tls_connector(cfg)?
                .connect(sn, tcp)
                .await
                .map_err(|e| format!("TLS con {name}: {e}"))?;
            Conn::Tls(Box::new(tls))
        }
        "none" => Conn::Plain(tcp),
        o => return Err(format!("[mirror] tls = {o:?}: usa implicit o none")),
    };
    let mut client = async_imap::Client::new(conn);
    client
        .read_response()
        .await
        .map_err(|e| format!("saludo: {e}"))?
        .ok_or("el origen cerró la conexión al saludar")?;
    let account_l = account.to_ascii_lowercase();
    let r = if let Some(pw) = creds.per_account.get(&account_l) {
        client.login(account, pw).await
    } else if let Some((m, pw, mode)) = &creds.master {
        match mode {
            MasterMode::Authzid => {
                let mut v = Vec::new();
                v.extend_from_slice(account.as_bytes());
                v.push(0);
                v.extend_from_slice(m.as_bytes());
                v.push(0);
                v.extend_from_slice(pw.as_bytes());
                client.authenticate("PLAIN", Plain(v)).await
            }
            MasterMode::Star => client.login(format!("{account}*{m}"), pw).await,
        }
    } else {
        return Err(format!("no hay contraseña para {account}"));
    };
    r.map_err(|(e, _)| format!("entrar al origen como {account}: {e}"))
}
