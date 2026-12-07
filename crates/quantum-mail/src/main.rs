#![forbid(unsafe_code)]
//! quantum-mail: servidor de correo propio.

mod admin;
mod backup;
mod checks;
mod config;
mod doctor;
mod migrate;
mod serve;
mod tls;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "quantum-mail",
    version,
    about = "Servidor de correo quantum-mail"
)]
#[command(arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Arranca el servidor.
    Serve {
        /// Archivo de configuración.
        #[arg(long, env = "QM_CONFIG", default_value = "quantum-mail.toml")]
        config: PathBuf,
    },
    /// Revisa el DNS de cada dominio (MX, SPF, DKIM, DMARC, SRV) y el A y PTR del servidor.
    Doctor {
        #[arg(long, env = "QM_CONFIG", default_value = "quantum-mail.toml")]
        config: PathBuf,
        /// Solo este dominio.
        #[arg(long)]
        domain: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Respaldo cifrado de los datos (se puede tomar con el servidor en marcha).
    Backup {
        #[arg(long, env = "QM_DATA", default_value = "data")]
        data: PathBuf,
        /// Llave del respaldo (`admin key init`), guardada aparte de los datos y de la llave maestra.
        #[arg(long, env = "QM_BACKUP_KEY")]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Restaura un respaldo en un directorio vacío y reconstruye la base.
    Restore {
        #[arg(long, env = "QM_BACKUP_KEY")]
        key: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        data: PathBuf,
    },
    /// Migración desde el servidor anterior: importar configuración, espejar, verificar y exportar de vuelta.
    Migrate {
        #[arg(long, env = "QM_CONFIG", default_value = "quantum-mail.toml")]
        config: PathBuf,
        #[command(subcommand)]
        cmd: migrate::MigrateCmd,
    },
    /// Administración local: dominios, cuentas, alias, importación y mantenimiento.
    Admin {
        /// Directorio de datos.
        #[arg(long, env = "QM_DATA", default_value = "data")]
        data: PathBuf,
        /// Llave maestra para cifrar y descifrar secretos (archivo 0600 fuera del directorio de datos).
        #[arg(long, env = "QM_MASTER_KEY")]
        master_key: Option<PathBuf>,
        #[command(subcommand)]
        cmd: admin::AdminCmd,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Admin {
            data,
            master_key,
            cmd,
        } => {
            if let Err(msg) = admin::run(&data, master_key.as_deref(), cmd) {
                eprintln!("error: {msg}");
                std::process::exit(1);
            }
        }
        Command::Doctor {
            config,
            domain,
            json,
        } => match doctor::run(&config, domain, json) {
            Ok(true) => {}
            Ok(false) => std::process::exit(1),
            Err(msg) => {
                eprintln!("error: {msg}");
                std::process::exit(2);
            }
        },
        Command::Migrate { config, cmd } => match migrate::run(&config, cmd) {
            Ok(true) => {}
            Ok(false) => std::process::exit(1),
            Err(msg) => {
                eprintln!("error: {msg}");
                std::process::exit(2);
            }
        },
        Command::Backup { data, key, out } => exit_on(backup_cmd(&data, &key, &out)),
        Command::Restore { key, input, data } => exit_on(restore_cmd(&input, &key, &data)),
        Command::Serve { config } => {
            if let Err(msg) = serve::run(&config) {
                eprintln!("error: {msg}");
                std::process::exit(1);
            }
        }
    }
}

fn exit_on(r: Result<(), String>) {
    if let Err(msg) = r {
        eprintln!("error: {msg}");
        std::process::exit(1);
    }
}

fn load_key(p: &std::path::Path) -> Result<qm_auth::vault::MasterKey, String> {
    qm_auth::vault::MasterKey::load(p).map_err(|e| format!("llave {}: {e}", p.display()))
}

fn backup_cmd(
    data: &std::path::Path,
    key: &std::path::Path,
    out: &std::path::Path,
) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    let s = backup::backup(data, &load_key(key)?, out)?;
    println!(
        "respaldo listo en {:.1} s: bitácora {} bytes, {} cuerpos ({} bytes), cola {}; archivo {} bytes",
        t0.elapsed().as_secs_f64(),
        s.journal_bytes,
        s.blobs,
        s.blob_bytes,
        if s.queue { "incluida" } else { "no había" },
        s.out_bytes
    );
    Ok(())
}

fn restore_cmd(
    input: &std::path::Path,
    key: &std::path::Path,
    data: &std::path::Path,
) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    let s = backup::restore(input, &load_key(key)?, data)?;
    let store = qm_store::Store::rebuild(data, qm_store::StoreOptions::default())
        .map_err(|e| e.to_string())?;
    let v = store.verify().map_err(|e| e.to_string())?;
    if !v.is_ok() {
        return Err(format!(
            "la base restaurada no pasa la verificación: {} faltantes, {} dañados, integridad {}",
            v.missing.len(),
            v.damaged.len(),
            v.integrity
        ));
    }
    let dump = store
        .read(qm_store::queries::canonical_dump)
        .map_err(|e| e.to_string())?;
    println!(
        "restaurado en {:.1} s: {} cuerpos, {} verificados, cola {}\nhuella de paridad {} (compárela con `admin dump-hash` del origen)",
        t0.elapsed().as_secs_f64(),
        s.blobs,
        v.checked,
        if s.queue { "restaurada" } else { "vacía" },
        blake3::hash(dump.as_bytes()).to_hex()
    );
    Ok(())
}
