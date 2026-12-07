//! `quantum-mail migrate`: importar la configuración del servidor anterior, espejar buzones, verificar paridad y
//! exportar de vuelta (vuelta atrás). El inventario con secretos vive fuera del repositorio.

use std::path::{Path, PathBuf};

use clap::Subcommand;
use qm_migrate::imap::{Credentials, connect};
use qm_migrate::state::State;
use qm_migrate::{SourceConfig, export, mirror, verify};
use qm_store::{Role, Store, StoreOptions, queries};
use qm_types::EmailAddress;
use serde::Deserialize;

use crate::config::Config;

#[derive(Subcommand)]
pub enum MigrateCmd {
    /// Carga dominios, cuentas (con su hash de contraseña), alias, reenvíos, llaves DKIM, relevos y rutas desde un
    /// inventario JSON. Repetible. Con el servidor detenido.
    ImportConfig { inventory: PathBuf },
    /// Una pasada del espejo desde el servidor de `[mirror]`. Con el servidor detenido (si está en marcha, el
    /// servidor mismo espeja cada `interval_secs`).
    Mirror,
    /// Compara por carpeta: número de mensajes, SHA-256, banderas y fecha. Sirve con el servidor en marcha.
    /// Sale con 1 si hay diferencias.
    Verify {
        #[arg(long)]
        json: bool,
    },
    /// Vuelta atrás: copia al servidor de `[mirror]` lo que llegó aquí y no vino de allá. Solo agrega.
    Export {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    #[serde(default)]
    domains: Vec<InvDomain>,
    #[serde(default)]
    accounts: Vec<InvAccount>,
    #[serde(default)]
    dkim: Vec<InvDkim>,
    #[serde(default)]
    relays: Vec<InvRelay>,
    #[serde(default)]
    routes: Vec<InvRoute>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvDomain {
    name: String,
    #[serde(default)]
    aliases: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvAccount {
    address: String,
    #[serde(default)]
    admin: bool,
    quota: Option<u64>,
    password_hash: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    forward: Option<InvForward>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvForward {
    to: Vec<String>,
    #[serde(default = "yes")]
    keep_copy: bool,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvDkim {
    domain: String,
    selector: String,
    private_key_pem: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvRelay {
    name: String,
    host: String,
    port: u16,
    #[serde(default = "starttls")]
    tls: String,
    user: Option<String>,
    password: Option<String>,
    ca_file: Option<PathBuf>,
    #[serde(default)]
    daily_limit: Option<u32>,
    #[serde(default)]
    monthly_limit: Option<u32>,
}

fn starttls() -> String {
    "starttls".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvRoute {
    domain: String,
    relay: String,
}

fn e(x: impl std::fmt::Display) -> String {
    x.to_string()
}

fn addr(s: &str) -> Result<EmailAddress, String> {
    EmailAddress::parse(s.trim()).map_err(|x| format!("{s}: {x}"))
}

pub fn run(config: &Path, cmd: MigrateCmd) -> Result<bool, String> {
    let cfg = Config::load(config)?;
    match cmd {
        MigrateCmd::ImportConfig { inventory } => import_config(&cfg, &inventory).map(|_| true),
        MigrateCmd::Mirror => {
            let src = source(&cfg)?;
            let store = Store::open(&cfg.data_dir, StoreOptions::default()).map_err(|x| {
                format!("{x} (si el servidor está en marcha, el espejo lo hace él: [mirror] interval_secs)")
            })?;
            let rt = runtime()?;
            rt.block_on(async {
                let state = State::open(&cfg.data_dir)?;
                let t0 = std::time::Instant::now();
                let total = mirror_pass(&store, &state, &src).await?;
                println!(
                    "espejo listo en {:.1} s: {} carpetas, {} nuevos, {} ya estaban, {} con banderas cambiadas, {} quitados",
                    t0.elapsed().as_secs_f64(),
                    total.folders,
                    total.added,
                    total.adopted,
                    total.flags,
                    total.removed
                );
                Ok(true)
            })
        }
        MigrateCmd::Verify { json } => {
            let src = source(&cfg)?;
            let rt = runtime()?;
            rt.block_on(verify_all(&cfg, &src, json))
        }
        MigrateCmd::Export { dry_run } => {
            let src = source(&cfg)?;
            let rt = runtime()?;
            rt.block_on(export_all(&cfg, &src, dry_run)).map(|_| true)
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(e)
}

fn source(cfg: &Config) -> Result<SourceConfig, String> {
    cfg.mirror.clone().ok_or_else(|| {
        "falta la sección [mirror] (servidor de origen) en la configuración".to_string()
    })
}

/// Cuentas a espejar: las de `[mirror] accounts` o todas las cuentas de usuario locales.
fn accounts(c: &rusqlite::Connection, src: &SourceConfig) -> Result<Vec<String>, String> {
    if !src.accounts.is_empty() {
        return Ok(src.accounts.clone());
    }
    Ok(queries::list_accounts(c)
        .map_err(e)?
        .into_iter()
        .filter(|a| a.role == Role::User)
        .map(|a| a.address)
        .collect())
}

/// Una pasada del espejo para todas las cuentas. Un error en una cuenta no detiene a las demás.
pub async fn mirror_pass(
    store: &Store,
    state: &State,
    src: &SourceConfig,
) -> Result<mirror::Stats, String> {
    let creds = Credentials::load(src)?;
    let list = {
        let s2 = src.clone();
        store
            .read_async(move |c| Ok(accounts(c, &s2)))
            .await
            .map_err(e)??
    };
    let mut total = mirror::Stats::default();
    let mut errors = Vec::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    for a in list {
        let r = async {
            let mut s = connect(src, &creds, &a).await?;
            let st = mirror::mirror_account(store, state, &mut s, &a).await;
            let _ = s.logout().await;
            st
        }
        .await;
        match r {
            Ok(st) => {
                state.record_run(now, &a, st.added, st.flags, st.removed, None)?;
                tracing::info!(cuenta = %a, nuevos = st.added, banderas = st.flags, quitados = st.removed, "espejo");
                total += st;
            }
            Err(x) => {
                state.record_run(now, &a, 0, 0, 0, Some(&x))?;
                tracing::error!(cuenta = %a, "espejo: {x}");
                errors.push(format!("{a}: {x}"));
            }
        }
    }
    if errors.is_empty() {
        Ok(total)
    } else {
        Err(errors.join("; "))
    }
}

async fn verify_all(cfg: &Config, src: &SourceConfig, json: bool) -> Result<bool, String> {
    let creds = Credentials::load(src)?;
    let db = qm_store::open_read_only(&cfg.data_dir).map_err(e)?;
    let blobs = cfg.data_dir.join("blobs");
    let mut reports = Vec::new();
    for a in accounts(&db, src)? {
        let mut s = connect(src, &creds, &a).await?;
        let r = verify::verify_account(&db, &blobs, &mut s, &a).await;
        let _ = s.logout().await;
        reports.push(r?);
    }
    let ok = reports.iter().all(verify::AccountReport::ok);
    if json {
        println!("{}", serde_json::json!({"ok": ok, "accounts": reports}));
        return Ok(ok);
    }
    let mut msgs = 0;
    for r in &reports {
        let (s, t) = r.messages();
        msgs += s;
        println!(
            "{}: {} — {} mensajes en el origen, {} aquí, {} carpetas",
            r.account,
            if r.ok() { "ok" } else { "DIFERENCIAS" },
            s,
            t,
            r.folders.len()
        );
        for f in &r.missing_folders {
            println!("  falta la carpeta {f}");
        }
        for f in r.folders.iter().filter(|f| !f.ok()) {
            println!(
                "  {}: origen {} aquí {}; faltan {}, sobran {}, banderas distintas {}, fechas distintas {}",
                f.folder,
                f.source,
                f.target,
                f.missing.len(),
                f.extra.len(),
                f.flags.len(),
                f.dates.len()
            );
        }
    }
    println!(
        "{} ({} cuentas, {} mensajes)",
        if ok {
            "PARIDAD TOTAL"
        } else {
            "HAY DIFERENCIAS"
        },
        reports.len(),
        msgs
    );
    Ok(ok)
}

async fn export_all(cfg: &Config, src: &SourceConfig, dry_run: bool) -> Result<(), String> {
    let creds = Credentials::load(src)?;
    let db = qm_store::open_read_only(&cfg.data_dir).map_err(e)?;
    let state = State::open_read_only(&cfg.data_dir)?;
    let blobs = cfg.data_dir.join("blobs");
    let mut total = 0;
    for a in accounts(&db, src)? {
        let mut s = connect(src, &creds, &a).await?;
        let r = export::export_account(&db, &blobs, &state, &mut s, &a, dry_run).await;
        let _ = s.logout().await;
        let r = r?;
        let n: usize = r.copied.iter().map(|x| x.1).sum();
        total += n;
        println!(
            "{}: {} {} ({} ya estaban){}",
            a,
            if dry_run { "copiaría" } else { "copiados" },
            n,
            r.already,
            if r.created_folders.is_empty() {
                String::new()
            } else {
                format!("; carpetas nuevas: {}", r.created_folders.join(", "))
            }
        );
    }
    println!(
        "{} {total} mensajes al servidor anterior",
        if dry_run { "se copiarían" } else { "copiados" }
    );
    Ok(())
}

fn import_config(cfg: &Config, path: &Path) -> Result<(), String> {
    use qm_queue::outbound::{
        RelaySetting, dkim_setting_key, parse_tls, relay_password_label, relay_setting_key,
        route_setting_key,
    };
    let text = std::fs::read_to_string(path).map_err(|x| format!("{}: {x}", path.display()))?;
    let inv: Inventory =
        serde_json::from_str(&text).map_err(|x| format!("{}: {x}", path.display()))?;
    drop(text);
    let needs_key = !inv.dkim.is_empty() || inv.relays.iter().any(|r| r.password.is_some());
    let key = match (&cfg.master_key, needs_key) {
        (Some(p), _) => {
            Some(qm_auth::vault::MasterKey::load(p).map_err(|x| format!("{}: {x}", p.display()))?)
        }
        (None, true) => {
            return Err("hace falta master_key en la configuración para guardar secretos".into());
        }
        (None, false) => None,
    };

    // Todo se valida antes de escribir nada.
    for a in &inv.accounts {
        addr(&a.address)?;
        if let Some(h) = &a.password_hash
            && qm_auth::scheme_of(h).is_none()
        {
            return Err(format!("{}: formato de hash desconocido", a.address));
        }
        for x in &a.aliases {
            addr(x)?;
        }
        if let Some(f) = &a.forward {
            qm_smtp::forward::Rule::new(&f.to, f.keep_copy)
                .map_err(|x| format!("{}: {x}", a.address))?;
        }
    }
    let mut sealed_dkim = Vec::new();
    for d in &inv.dkim {
        qm_queue::dkim::public_record(&d.private_key_pem)
            .map_err(|x| format!("DKIM {} {}: {x}", d.domain, d.selector))?;
        let k = dkim_setting_key(&d.domain, &d.selector);
        let v = key
            .as_ref()
            .expect("llave")
            .seal(&k, d.private_key_pem.as_bytes())
            .map_err(e)?;
        sealed_dkim.push((d.domain.to_ascii_lowercase(), k, v));
    }
    let mut relays = Vec::new();
    for r in &inv.relays {
        if r.name.is_empty() || r.name.contains([':', ' ', '\t']) || r.name == "local" {
            return Err(format!("nombre de relevo inválido: {:?}", r.name));
        }
        parse_tls(&r.tls)?;
        if r.tls == "none" && (r.user.is_some() || r.password.is_some()) {
            return Err(format!(
                "relevo {}: no se guarda una credencial sin TLS",
                r.name
            ));
        }
        let password = match &r.password {
            Some(p) => Some(
                key.as_ref()
                    .expect("llave")
                    .seal(&relay_password_label(&r.name), p.as_bytes())
                    .map_err(e)?,
            ),
            None => None,
        };
        let s = RelaySetting {
            host: r.host.clone(),
            port: r.port,
            tls: r.tls.clone(),
            username: r.user.clone(),
            password,
            ca_file: r.ca_file.as_ref().map(|p| p.display().to_string()),
            daily_limit: r.daily_limit,
            monthly_limit: r.monthly_limit,
        };
        relays.push((
            relay_setting_key(&r.name),
            serde_json::to_string(&s).map_err(e)?,
        ));
    }
    for r in &inv.routes {
        if !inv.relays.iter().any(|x| x.name == r.relay) {
            return Err(format!(
                "ruta {}: el relevo {} no está en el inventario",
                r.domain, r.relay
            ));
        }
    }

    let store = Store::open(&cfg.data_dir, StoreOptions::default()).map_err(e)?;
    store
        .write_blocking(move |tx| {
            let mut n = (0, 0, 0, 0);
            for d in &inv.domains {
                if !queries::is_local_domain(tx.conn(), &d.name)? {
                    tx.add_domain(&d.name)?;
                }
            }
            for d in &inv.domains {
                for a in &d.aliases {
                    if !queries::is_local_domain(tx.conn(), a)? {
                        tx.add_domain_alias(a, &d.name)?;
                    }
                }
            }
            let taken: Vec<String> = queries::list_aliases(tx.conn())?
                .into_iter()
                .map(|a| a.address)
                .collect();
            for a in &inv.accounts {
                let ad = EmailAddress::parse(&a.address).expect("validada");
                let role = if a.admin { Role::Admin } else { Role::User };
                if queries::account_by_address(tx.conn(), &ad.canonical())?.is_none() {
                    tx.create_account(&ad, role, a.quota)?;
                    n.0 += 1;
                } else {
                    tx.set_quota(&ad, a.quota)?;
                }
                if let Some(h) = &a.password_hash {
                    tx.set_password(&ad, h)?;
                }
                for x in &a.aliases {
                    let al = EmailAddress::parse(x).expect("validada");
                    if !taken.contains(&al.canonical()) {
                        tx.add_alias(&al, &ad)?;
                        n.1 += 1;
                    }
                }
                let fk = qm_smtp::forward::setting_key(&ad.canonical());
                match &a.forward {
                    Some(f) => {
                        let rule = qm_smtp::forward::Rule::new(&f.to, f.keep_copy)
                            .map_err(qm_store::StoreError::Invalid)?;
                        tx.set_setting(&fk, &rule.encode())?;
                    }
                    None => {
                        if queries::setting(tx.conn(), &fk)?.is_some() {
                            tx.remove_setting(&fk)?;
                        }
                    }
                }
            }
            for (domain, k, v) in &sealed_dkim {
                if !queries::is_local_domain(tx.conn(), domain)? {
                    return Err(qm_store::StoreError::Invalid(format!("DKIM de {domain}: no es dominio propio")));
                }
                tx.set_setting(k, v)?;
                n.2 += 1;
            }
            for (k, v) in &relays {
                tx.set_setting(k, v)?;
            }
            for r in &inv.routes {
                tx.set_setting(&route_setting_key(&r.domain), &r.relay)?;
                n.3 += 1;
            }
            Ok(n)
        })
        .map(|n| {
            println!(
                "configuración importada: {} cuentas nuevas, {} alias nuevos, {} llaves DKIM, {} rutas",
                n.0, n.1, n.2, n.3
            );
        })
        .map_err(e)
}
