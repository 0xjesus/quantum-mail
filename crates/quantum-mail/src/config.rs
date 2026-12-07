//! Archivo de configuración (TOML): lo que no cambia (rutas, puertos, certificado). Lo demás vive en la base.
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Nombre del servidor (saludo SMTP, `Received`, `Authentication-Results`).
    pub hostname: String,
    pub data_dir: PathBuf,
    /// Llave maestra (0600, fuera de `data_dir`) para descifrar llaves DKIM y credenciales de relevo.
    pub master_key: Option<PathBuf>,
    #[serde(default)]
    pub smtp: Smtp,
    #[serde(default)]
    pub submission: Submission,
    #[serde(default)]
    pub imap: Imap,
    pub tls: Option<Tls>,
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub http: Http,
    #[serde(default)]
    pub alerts: Alerts,
    #[serde(default)]
    pub doctor: DoctorCfg,
    /// Servidor anterior del que se espejan los buzones durante la migración.
    pub mirror: Option<qm_migrate::SourceConfig>,
}

/// Lo que `doctor` espera ver en el DNS.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DoctorCfg {
    /// IP pública del servidor (A del hostname y PTR).
    pub public_ip: Option<std::net::IpAddr>,
    /// Lo que el SPF de cada dominio debe incluir para el relevo (por ejemplo `spf.relevo.example`).
    pub spf_include: Vec<String>,
    /// Revisar los SRV de autoconfiguración.
    pub srv: bool,
}

impl Default for DoctorCfg {
    fn default() -> Self {
        DoctorCfg {
            public_ip: None,
            spf_include: vec![],
            srv: true,
        }
    }
}

/// API, métricas y MCP. Solo en loopback: nginx pone TLS delante.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Http {
    pub listen: Vec<SocketAddr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Alerts {
    /// Cuenta local que recibe cada alerta como correo.
    pub notify: Option<String>,
    pub cert_warn_days: i64,
    pub disk_min_free_mb: u64,
    pub disk_min_free_percent: u64,
}

impl Default for Alerts {
    fn default() -> Self {
        Alerts {
            notify: None,
            cert_warn_days: 14,
            disk_min_free_mb: 1024,
            disk_min_free_percent: 10,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Smtp {
    /// Recepción con STARTTLS (puerto 25 en producción).
    pub listen: Vec<SocketAddr>,
    pub max_message_size: usize,
    pub max_recipients: usize,
    /// Verificar SPF, DKIM, DMARC y ARC.
    pub verify: bool,
}

impl Default for Smtp {
    fn default() -> Self {
        Smtp {
            listen: vec![],
            max_message_size: 32 * 1024 * 1024,
            max_recipients: 100,
            verify: true,
        }
    }
}

/// Envío autenticado con TLS desde el primer byte (465, RFC 8314).
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Submission {
    pub listen: Vec<SocketAddr>,
}

/// Lectura (993, TLS desde el primer byte).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Imap {
    pub listen: Vec<SocketAddr>,
    /// En claro y con LOGIN permitido: SOLO para pruebas dentro de una red local (imaptest, imapsync). Nunca público.
    pub listen_plain: Vec<SocketAddr>,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
}

impl Default for Imap {
    fn default() -> Self {
        Imap {
            listen: vec![],
            listen_plain: vec![],
            max_connections: 1000,
            max_connections_per_ip: 50,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Dns {
    /// Vacío = `/etc/resolv.conf`.
    pub servers: Vec<SocketAddr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub max_connections: usize,
    pub connections_per_ip: u32,
    pub messages_per_ip_per_minute: u32,
    pub messages_per_sender_per_minute: u32,
    pub failures_before_block: u32,
    pub block_minutes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        let d = qm_smtp::limits::LimitsConfig::default();
        Limits {
            max_connections: 1000,
            connections_per_ip: d.max_connections_per_ip,
            messages_per_ip_per_minute: d.messages_per_ip,
            messages_per_sender_per_minute: d.messages_per_sender,
            failures_before_block: d.failures_before_block,
            block_minutes: d.block_for.as_secs() / 60,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("no se pudo leer {}: {e}", path.display()))?;
        let c: Config = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if c.hostname.trim().is_empty() {
            return Err("hostname vacío".into());
        }
        if let Some(a) = c.http.listen.iter().find(|a| !a.ip().is_loopback()) {
            return Err(format!(
                "[http] listen {a}: la API solo escucha en loopback (nginx pone TLS delante)"
            ));
        }
        Ok(c)
    }
}
