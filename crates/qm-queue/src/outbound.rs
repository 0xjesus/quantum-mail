//! Configuración de salida guardada como ajustes del almacén (viaja en la bitácora y en los respaldos):
//!
//! - `relay:<nombre>`: JSON con host, puerto, TLS, usuario, archivo de CA y la contraseña **cifrada**.
//! - `route:<dominio>` / `route:*`: nombre del relevo para remitentes de ese dominio.
//! - `dkim:<dominio>:<selector>`: llave privada PEM **cifrada**.
//!
//! Los secretos se cifran con la llave maestra (`qm_auth::vault`), que vive fuera del directorio de datos.
use crate::client::{RelayConfig, TlsMode};
use crate::dkim::DkimSigner;
use crate::submission::Routes;
use qm_auth::vault::MasterKey;
use qm_store::{Store, queries};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelaySetting {
    pub host: String,
    pub port: u16,
    /// `starttls`, `implicit` o `none`.
    pub tls: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Cifrada con la llave maestra.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// Tope de envíos por día UTC (destinatarios aceptados). Lo que pase espera en cola.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_limit: Option<u32>,
    /// Tope de envíos por mes UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_limit: Option<u32>,
}

pub fn relay_setting_key(name: &str) -> String {
    format!("relay:{name}")
}
pub fn relay_password_label(name: &str) -> String {
    format!("relay:{name}:password")
}
pub fn dkim_setting_key(domain: &str, selector: &str) -> String {
    format!("dkim:{}:{selector}", domain.to_ascii_lowercase())
}
pub fn route_setting_key(domain: &str) -> String {
    format!("route:{}", domain.to_ascii_lowercase())
}

pub fn parse_tls(s: &str) -> Result<TlsMode, String> {
    match s {
        "starttls" => Ok(TlsMode::StartTls),
        "implicit" => Ok(TlsMode::Implicit),
        "none" => Ok(TlsMode::None),
        o => Err(format!("tls debe ser starttls, implicit o none (no {o:?})")),
    }
}

pub struct Outbound {
    pub signer: DkimSigner,
    pub relays: Vec<(String, RelayConfig)>,
    pub routes: Routes,
    /// Topes por relevo (solo los que tienen alguno).
    pub quotas: Vec<(String, crate::worker::Quota)>,
}

fn need_key(key: Option<&MasterKey>) -> Result<&MasterKey, String> {
    key.ok_or_else(|| {
        "hay secretos guardados y no se configuró la llave maestra (master_key)".to_string()
    })
}

/// Lee relevos, rutas y llaves DKIM. Falla si un secreto no se puede descifrar o una ruta apunta a un relevo
/// que no existe: mejor no arrancar que enviar sin firma o por donde no es.
pub fn load(store: &Store, key: Option<&MasterKey>, helo: &str) -> Result<Outbound, String> {
    let all = store
        .read(|c| {
            Ok((
                queries::settings_with_prefix(c, "relay:")?,
                queries::settings_with_prefix(c, "route:")?,
                queries::settings_with_prefix(c, "dkim:")?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let (relays_raw, routes_raw, dkim_raw) = all;

    let mut relays = Vec::new();
    let mut quotas = Vec::new();
    for (k, v) in relays_raw {
        let name = k.trim_start_matches("relay:").to_string();
        let r: RelaySetting = serde_json::from_str(&v).map_err(|e| format!("{k}: {e}"))?;
        let password = match &r.password {
            Some(sealed) => {
                let p = need_key(key)?
                    .open(&relay_password_label(&name), sealed)
                    .map_err(|e| format!("{k}: {e}"))?;
                Some(String::from_utf8(p).map_err(|_| format!("{k}: contraseña no es UTF-8"))?)
            }
            None => None,
        };
        let ca_pem = match &r.ca_file {
            Some(f) => Some(std::fs::read_to_string(f).map_err(|e| format!("{k}: CA {f}: {e}"))?),
            None => None,
        };
        if r.daily_limit.is_some() || r.monthly_limit.is_some() {
            quotas.push((
                name.clone(),
                crate::worker::Quota {
                    daily: r.daily_limit,
                    monthly: r.monthly_limit,
                },
            ));
        }
        relays.push((
            name,
            RelayConfig {
                host: r.host,
                port: r.port,
                tls: parse_tls(&r.tls)?,
                username: r.username,
                password,
                ca_pem,
                helo: helo.to_string(),
                timeout: Duration::from_secs(120),
            },
        ));
    }

    let mut routes = Routes::default();
    for (k, v) in routes_raw {
        if !relays.iter().any(|(n, _)| *n == v) {
            return Err(format!("{k} apunta al relevo {v:?}, que no existe"));
        }
        routes.set(k.trim_start_matches("route:"), &v);
    }

    let mut signer = DkimSigner::default();
    for (k, v) in dkim_raw {
        let mut parts = k.splitn(3, ':');
        let (_, domain, selector) = (
            parts.next(),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let pem = need_key(key)?
            .open(&k, &v)
            .map_err(|e| format!("{k}: {e}"))?;
        let pem = String::from_utf8(pem).map_err(|_| format!("{k}: no es texto"))?;
        signer
            .add(domain, selector, &pem)
            .map_err(|e| format!("{k}: {e}"))?;
    }
    Ok(Outbound {
        signer,
        relays,
        routes,
        quotas,
    })
}
