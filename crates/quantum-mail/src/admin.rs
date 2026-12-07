//! `quantum-mail admin`: administración local sobre el directorio de datos.
use clap::Subcommand;
use qm_store::{Role, Store, StoreError, StoreOptions, queries};
use qm_types::{EmailAddress, Flag, FlagSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum AdminCmd {
    /// Dominios propios.
    Domain {
        #[command(subcommand)]
        cmd: DomainCmd,
    },
    /// Alias de dominio (otro nombre para un dominio propio).
    DomainAlias {
        #[command(subcommand)]
        cmd: DomainAliasCmd,
    },
    /// Cuentas (buzones).
    Account {
        #[command(subcommand)]
        cmd: AccountCmd,
    },
    /// Contraseñas de aplicación.
    AppPassword {
        #[command(subcommand)]
        cmd: AppPasswordCmd,
    },
    /// Alias de dirección que entregan a una cuenta.
    Alias {
        #[command(subcommand)]
        cmd: AliasCmd,
    },
    /// Carpetas de una cuenta.
    Mailbox {
        #[command(subcommand)]
        cmd: MailboxCmd,
    },
    /// Importa archivos .eml o un Maildir a una carpeta.
    Import {
        account: String,
        mailbox: String,
        dir: PathBuf,
    },
    /// Borra la base y la reconstruye desde la bitácora.
    Reindex,
    /// Revisa la base y los cuerpos de mensaje.
    Verify,
    /// Hash del volcado canónico de la base (para comparar dos bases).
    DumpHash,
    /// Llave maestra que cifra los secretos.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Llaves DKIM por dominio (se guardan cifradas).
    Dkim {
        #[command(subcommand)]
        cmd: DkimCmd,
    },
    /// Relevos de salida (la contraseña se guarda cifrada).
    Relay {
        #[command(subcommand)]
        cmd: RelayCmd,
    },
    /// Qué relevo usa cada dominio remitente (`*` = por omisión).
    Route {
        #[command(subcommand)]
        cmd: RouteCmd,
    },
    /// Revisa que la configuración de salida se carga (descifra secretos y valida rutas).
    Outbound {
        #[command(subcommand)]
        cmd: OutboundCmd,
    },
    /// Cola de salida.
    Queue {
        #[command(subcommand)]
        cmd: QueueCmd,
    },
    /// Tokens de la API y del MCP.
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// Envíos que esperan confirmación (se confirman por la API o con la herramienta confirm_send).
    Outbox {
        #[command(subcommand)]
        cmd: OutboxCmd,
    },
    /// Reenvíos por buzón.
    Forward {
        #[command(subcommand)]
        cmd: ForwardCmd,
    },
}

#[derive(Subcommand)]
pub enum ForwardCmd {
    /// Reenvía lo que recibe la cuenta a una o varias direcciones (separadas por comas).
    Set {
        account: String,
        #[arg(value_delimiter = ',', required = true)]
        to: Vec<String>,
        /// No guardar copia en el buzón.
        #[arg(long)]
        no_copy: bool,
    },
    Rm {
        account: String,
    },
    List,
}

#[derive(Subcommand)]
pub enum TokenCmd {
    /// Crea un token y lo muestra una sola vez.
    Create {
        /// Cuenta dueña del token. Sin cuenta solo sirve para `admin` y `metrics`.
        #[arg(long)]
        account: Option<String>,
        /// Permisos separados por coma: read, draft, organize, send, send_confirm, aliases, admin, metrics.
        #[arg(long, value_delimiter = ',', required = true)]
        scopes: Vec<String>,
        #[arg(long, default_value = "")]
        label: String,
        /// Días de vigencia (sin valor: no vence).
        #[arg(long)]
        days: Option<i64>,
    },
    List,
    Revoke {
        id: String,
    },
}

#[derive(Subcommand)]
pub enum OutboxCmd {
    List,
}

#[derive(Subcommand)]
pub enum KeyCmd {
    /// Crea una llave nueva (0600). Nunca sobrescribe.
    Init { path: PathBuf },
}

#[derive(Subcommand)]
pub enum DkimCmd {
    /// Importa una llave privada PEM (PKCS#8 o RSA PKCS#1) e imprime el registro DNS que le corresponde.
    Add {
        domain: String,
        selector: String,
        key_file: PathBuf,
    },
    /// Genera una llave nueva e imprime el registro DNS.
    Generate {
        domain: String,
        selector: String,
        #[arg(long, default_value = "ed25519")]
        algorithm: String,
    },
    List,
    Rm {
        domain: String,
        selector: String,
    },
}

#[derive(Subcommand)]
pub enum RelayCmd {
    Add {
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
        /// starttls, implicit o none.
        #[arg(long, default_value = "starttls")]
        tls: String,
        #[arg(long)]
        user: Option<String>,
        /// Lee la contraseña de la entrada estándar.
        #[arg(long)]
        password_stdin: bool,
        /// Certificados de CA (PEM) en los que confiar en vez de los del sistema.
        #[arg(long)]
        ca_file: Option<PathBuf>,
        /// Tope de envíos por día UTC; lo que pase espera en cola hasta el día siguiente.
        #[arg(long)]
        daily_limit: Option<u32>,
        /// Tope de envíos por mes UTC.
        #[arg(long)]
        monthly_limit: Option<u32>,
    },
    List,
    Rm {
        name: String,
    },
}

#[derive(Subcommand)]
pub enum RouteCmd {
    Set { domain: String, relay: String },
    Rm { domain: String },
    List,
}

#[derive(Subcommand)]
pub enum OutboundCmd {
    Check,
}

#[derive(Subcommand)]
pub enum QueueCmd {
    List,
    /// Últimos intentos de entrega.
    Log {
        #[arg(short, default_value_t = 50)]
        n: usize,
    },
}

#[derive(Subcommand)]
pub enum DomainCmd {
    Add { name: String },
    Rm { name: String },
    List,
}

#[derive(Subcommand)]
pub enum DomainAliasCmd {
    Add { alias: String, target: String },
    Rm { alias: String },
}

#[derive(Subcommand)]
pub enum AccountCmd {
    Add {
        address: String,
        #[arg(long)]
        admin: bool,
        /// Cuota en bytes.
        #[arg(long)]
        quota: Option<u64>,
        /// Lee la contraseña de la entrada estándar (nunca como argumento).
        #[arg(long)]
        password_stdin: bool,
    },
    Rm {
        address: String,
    },
    List,
    Passwd {
        address: String,
        #[arg(long, required = true)]
        password_stdin: bool,
    },
    Quota {
        address: String,
        bytes: Option<u64>,
    },
}

#[derive(Subcommand)]
pub enum AppPasswordCmd {
    Add {
        address: String,
        label: String,
        #[arg(long, required = true)]
        password_stdin: bool,
    },
    Rm {
        address: String,
        label: String,
    },
}

#[derive(Subcommand)]
pub enum AliasCmd {
    Add { alias: String, target: String },
    Rm { alias: String },
    List,
}

#[derive(Subcommand)]
pub enum MailboxCmd {
    List {
        account: String,
    },
    /// Escribe cada mensaje de la carpeta como `<uid>.eml`, tal cual está guardado.
    Export {
        account: String,
        mailbox: String,
        dir: PathBuf,
    },
}

type R<T> = Result<T, String>;

fn e(err: StoreError) -> String {
    err.to_string()
}

fn addr(s: &str) -> R<EmailAddress> {
    EmailAddress::parse(s).map_err(|x| format!("dirección inválida {s:?}: {x}"))
}

fn read_password() -> R<String> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|x| x.to_string())?;
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    if pw.is_empty() {
        return Err("contraseña vacía".into());
    }
    Ok(pw)
}

fn account_id(store: &Store, a: &EmailAddress) -> R<qm_types::AccountId> {
    let canonical = a.canonical();
    store
        .read(|c| queries::account_by_address(c, &canonical))
        .map_err(e)?
        .map(|x| x.id)
        .ok_or_else(|| format!("no existe: {a}"))
}

fn master(path: Option<&Path>) -> R<qm_auth::vault::MasterKey> {
    let p = path.ok_or("hace falta --master-key (o QM_MASTER_KEY) para guardar o leer secretos")?;
    qm_auth::vault::MasterKey::load(p).map_err(|x| format!("{}: {x}", p.display()))
}

fn set(store: &Store, key: String, value: String) -> R<()> {
    store
        .write_blocking(move |tx| tx.set_setting(&key, &value))
        .map_err(e)
}

fn unset(store: &Store, key: String) -> R<()> {
    let exists = store
        .read(|c| queries::setting(c, &key))
        .map_err(e)?
        .is_some();
    if !exists {
        return Err(format!("no existe: {key}"));
    }
    store
        .write_blocking(move |tx| tx.remove_setting(&key))
        .map_err(e)
}

pub fn run(data: &Path, master_key: Option<&Path>, cmd: AdminCmd) -> R<()> {
    if let AdminCmd::Key {
        cmd: KeyCmd::Init { path },
    } = &cmd
    {
        qm_auth::vault::MasterKey::generate(path).map_err(|x| x.to_string())?;
        println!(
            "llave maestra creada en {} (0600). Guárdala aparte de los respaldos.",
            path.display()
        );
        return Ok(());
    }
    if let AdminCmd::Reindex = cmd {
        let s = Store::rebuild(data, StoreOptions::default()).map_err(e)?;
        let n = s.read(|c| queries::meta(c, "last_seq")).map_err(e)?;
        println!("base reconstruida desde la bitácora ({n} cambios)");
        return Ok(());
    }
    let store = Store::open(data, StoreOptions::default()).map_err(e)?;
    match cmd {
        AdminCmd::Domain { cmd } => match cmd {
            DomainCmd::Add { name } => store
                .write_blocking(move |tx| tx.add_domain(&name))
                .map_err(e)?,
            DomainCmd::Rm { name } => store
                .write_blocking(move |tx| tx.remove_domain(&name))
                .map_err(e)?,
            DomainCmd::List => {
                for d in store.read(queries::list_domains).map_err(e)? {
                    println!("{d}");
                }
                for (a, t) in store.read(queries::list_domain_aliases).map_err(e)? {
                    println!("{a} -> {t}");
                }
            }
        },
        AdminCmd::DomainAlias { cmd } => match cmd {
            DomainAliasCmd::Add { alias, target } => store
                .write_blocking(move |tx| tx.add_domain_alias(&alias, &target))
                .map_err(e)?,
            DomainAliasCmd::Rm { alias } => store
                .write_blocking(move |tx| tx.remove_domain_alias(&alias))
                .map_err(e)?,
        },
        AdminCmd::Account { cmd } => match cmd {
            AccountCmd::Add {
                address,
                admin,
                quota,
                password_stdin,
            } => {
                let a = addr(&address)?;
                let hash = if password_stdin {
                    Some(qm_auth::hash_password(&read_password()?))
                } else {
                    None
                };
                let role = if admin { Role::Admin } else { Role::User };
                store
                    .write_blocking(move |tx| {
                        tx.create_account(&a, role, quota)?;
                        if let Some(h) = hash {
                            tx.set_password(&a, &h)?;
                        }
                        Ok(())
                    })
                    .map_err(e)?;
            }
            AccountCmd::Rm { address } => {
                let a = addr(&address)?;
                store
                    .write_blocking(move |tx| tx.remove_account(&a))
                    .map_err(e)?;
            }
            AccountCmd::List => {
                for a in store.read(queries::list_accounts).map_err(e)? {
                    let used = store.read(|c| queries::account_usage(c, a.id)).map_err(e)?;
                    let quota = a.quota.map(|q| q.to_string()).unwrap_or_else(|| "-".into());
                    println!("{}\t{}\t{}\t{}", a.address, a.role.as_str(), quota, used);
                }
            }
            AccountCmd::Passwd { address, .. } => {
                let a = addr(&address)?;
                let h = qm_auth::hash_password(&read_password()?);
                store
                    .write_blocking(move |tx| tx.set_password(&a, &h))
                    .map_err(e)?;
            }
            AccountCmd::Quota { address, bytes } => {
                let a = addr(&address)?;
                store
                    .write_blocking(move |tx| tx.set_quota(&a, bytes))
                    .map_err(e)?;
            }
        },
        AdminCmd::AppPassword { cmd } => match cmd {
            AppPasswordCmd::Add { address, label, .. } => {
                let id = account_id(&store, &addr(&address)?)?;
                let h = qm_auth::hash_password(&read_password()?);
                store
                    .write_blocking(move |tx| tx.set_credential(id, "app", &label, &h))
                    .map_err(e)?;
            }
            AppPasswordCmd::Rm { address, label } => {
                let id = account_id(&store, &addr(&address)?)?;
                store
                    .write_blocking(move |tx| tx.remove_credential(id, "app", &label))
                    .map_err(e)?;
            }
        },
        AdminCmd::Alias { cmd } => match cmd {
            AliasCmd::Add { alias, target } => {
                let (a, t) = (addr(&alias)?, addr(&target)?);
                store
                    .write_blocking(move |tx| tx.add_alias(&a, &t))
                    .map_err(e)?;
            }
            AliasCmd::Rm { alias } => {
                let a = addr(&alias)?;
                store
                    .write_blocking(move |tx| tx.remove_alias(&a))
                    .map_err(e)?;
            }
            AliasCmd::List => {
                for al in store.read(queries::list_aliases).map_err(e)? {
                    let target = store.read(|c| queries::account(c, al.account)).map_err(e)?;
                    println!(
                        "{} -> {}",
                        al.address,
                        target.map(|t| t.address).unwrap_or_default()
                    );
                }
            }
        },
        AdminCmd::Mailbox { cmd } => match cmd {
            MailboxCmd::List { account } => {
                let id = account_id(&store, &addr(&account)?)?;
                for m in store.read(|c| queries::list_mailboxes(c, id)).map_err(e)? {
                    let n = store
                        .read(|c| queries::mailbox_entries(c, m.id))
                        .map_err(e)?
                        .len();
                    println!("{}\t{}\t{}", m.name, m.special_use.unwrap_or_default(), n);
                }
            }
            MailboxCmd::Export {
                account,
                mailbox,
                dir,
            } => {
                let id = account_id(&store, &addr(&account)?)?;
                let name = mailbox.clone();
                let mb = store
                    .read(|c| queries::mailbox_by_name(c, id, &name))
                    .map_err(e)?
                    .ok_or_else(|| format!("no existe la carpeta {mailbox}"))?;
                let entries = store
                    .read(|c| queries::mailbox_entries(c, mb.id))
                    .map_err(e)?;
                std::fs::create_dir_all(&dir).map_err(|x| format!("{}: {x}", dir.display()))?;
                for en in &entries {
                    let bytes = store.blobs().get(&en.blob).map_err(e)?;
                    let p = dir.join(format!("{}.eml", en.uid.0));
                    std::fs::write(&p, bytes).map_err(|x| format!("{}: {x}", p.display()))?;
                }
                println!("{} mensajes exportados", entries.len());
            }
        },
        AdminCmd::Import {
            account,
            mailbox,
            dir,
        } => {
            let started = std::time::Instant::now();
            let n = import(&store, &addr(&account)?, &mailbox, &dir)?;
            println!(
                "{n} mensajes importados en {:.2} s",
                started.elapsed().as_secs_f64()
            );
        }
        AdminCmd::Verify => {
            let r = store.verify().map_err(e)?;
            println!("integridad {}", r.integrity);
            println!("{} cuerpos verificados", r.checked);
            println!("{} cuerpos faltantes", r.missing.len());
            println!("{} cuerpos dañados", r.damaged.len());
            if !r.is_ok() {
                return Err("la verificación encontró problemas".into());
            }
        }
        AdminCmd::DumpHash => {
            let dump = store.read(queries::canonical_dump).map_err(e)?;
            println!("{}", blake3::hash(dump.as_bytes()).to_hex());
        }
        AdminCmd::Reindex | AdminCmd::Key { .. } => unreachable!(),
        AdminCmd::Dkim { cmd } => dkim(&store, master_key, cmd)?,
        AdminCmd::Relay { cmd } => relay(&store, master_key, cmd)?,
        AdminCmd::Route { cmd } => match cmd {
            RouteCmd::Set { domain, relay } => {
                let exists = store
                    .read(|c| queries::setting(c, &qm_queue::outbound::relay_setting_key(&relay)))
                    .map_err(e)?
                    .is_some();
                if !exists {
                    return Err(format!("no existe el relevo {relay}"));
                }
                set(
                    &store,
                    qm_queue::outbound::route_setting_key(&domain),
                    relay,
                )?;
            }
            RouteCmd::Rm { domain } => {
                unset(&store, qm_queue::outbound::route_setting_key(&domain))?
            }
            RouteCmd::List => {
                for (k, v) in store
                    .read(|c| queries::settings_with_prefix(c, "route:"))
                    .map_err(e)?
                {
                    println!("{}\t{v}", k.trim_start_matches("route:"));
                }
            }
        },
        AdminCmd::Token { cmd } => token(&store, cmd)?,
        AdminCmd::Forward { cmd } => forward(&store, cmd)?,
        AdminCmd::Outbox {
            cmd: OutboxCmd::List,
        } => {
            let rows = store
                .read(|c| queries::settings_with_prefix(c, "pending_send:"))
                .map_err(e)?;
            if rows.is_empty() {
                println!("no hay envíos esperando confirmación");
            }
            for (k, v) in rows {
                let p: serde_json::Value = serde_json::from_str(&v).unwrap_or_default();
                println!(
                    "{}\t{}\t{}\t{}",
                    k.trim_start_matches("pending_send:"),
                    p["account"],
                    p["to"],
                    p["subject"].as_str().unwrap_or("")
                );
            }
        }
        AdminCmd::Outbound {
            cmd: OutboundCmd::Check,
        } => {
            let key = match master_key {
                Some(p) => Some(master(Some(p))?),
                None => None,
            };
            let o = qm_queue::outbound::load(&store, key.as_ref(), "localhost")?;
            println!(
                "salida en orden: {} relevos, {} rutas, llaves DKIM para {:?}",
                o.relays.len(),
                o.routes.entries().len(),
                o.signer.domains()
            );
        }
        AdminCmd::Queue { cmd } => {
            let q = qm_queue::Queue::open(
                &data.join("queue"),
                qm_queue::QueueConfig::new("localhost"),
                std::sync::Arc::new(qm_queue::SystemClock),
            )
            .map_err(|x| x.to_string())?;
            match cmd {
                QueueCmd::List => {
                    let p = q.pending().map_err(|x| x.to_string())?;
                    if p.is_empty() {
                        println!("cola vacía");
                    }
                    for m in p {
                        println!(
                            "{}\t{}\t<{}>\t{} bytes\tdesde {}",
                            m.id,
                            m.route,
                            m.sender.unwrap_or_default(),
                            m.size,
                            qm_smtp::inbound::rfc5322_date(m.created)
                        );
                        for (r, attempts, next, last) in m.rcpts {
                            println!(
                                "\t{r}\t{attempts} intentos\tpróximo {}\t{}",
                                qm_smtp::inbound::rfc5322_date(next),
                                last.unwrap_or_default()
                            );
                        }
                    }
                }
                QueueCmd::Log { n } => {
                    for l in q.delivery_log(n).map_err(|x| x.to_string())? {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            qm_smtp::inbound::rfc5322_date(l.ts),
                            l.msg,
                            l.rcpt,
                            l.route,
                            l.outcome,
                            l.response
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn dkim(store: &Store, master_key: Option<&Path>, cmd: DkimCmd) -> R<()> {
    use qm_queue::dkim::{DkimAlgorithm, generate_key, public_record};
    use qm_queue::outbound::dkim_setting_key;
    let save = |domain: &str, selector: &str, pem: &str| -> R<()> {
        let is_local = store
            .read(|c| queries::is_local_domain(c, domain))
            .map_err(e)?;
        if !is_local {
            return Err(format!("{domain} no es un dominio propio"));
        }
        let record = public_record(pem).map_err(|x| x.to_string())?;
        let key = master(master_key)?;
        let k = dkim_setting_key(domain, selector);
        let sealed = key.seal(&k, pem.as_bytes()).map_err(|x| x.to_string())?;
        set(store, k, sealed)?;
        println!("{selector}._domainkey.{domain}. TXT \"{record}\"");
        Ok(())
    };
    match cmd {
        DkimCmd::Add {
            domain,
            selector,
            key_file,
        } => {
            let pem = std::fs::read_to_string(&key_file)
                .map_err(|x| format!("{}: {x}", key_file.display()))?;
            save(&domain, &selector, &pem)?;
        }
        DkimCmd::Generate {
            domain,
            selector,
            algorithm,
        } => {
            let alg = match algorithm.as_str() {
                "ed25519" => DkimAlgorithm::Ed25519,
                "rsa" | "rsa2048" => DkimAlgorithm::Rsa2048,
                o => return Err(format!("algoritmo {o:?}: usa ed25519 o rsa")),
            };
            let pem = generate_key(alg).map_err(|x| x.to_string())?;
            save(&domain, &selector, &pem)?;
        }
        DkimCmd::List => {
            for (k, _) in store
                .read(|c| queries::settings_with_prefix(c, "dkim:"))
                .map_err(e)?
            {
                let mut p = k.splitn(3, ':').skip(1);
                println!("{}\t{}", p.next().unwrap_or(""), p.next().unwrap_or(""));
            }
        }
        DkimCmd::Rm { domain, selector } => unset(store, dkim_setting_key(&domain, &selector))?,
    }
    Ok(())
}

fn relay(store: &Store, master_key: Option<&Path>, cmd: RelayCmd) -> R<()> {
    use qm_queue::outbound::{RelaySetting, parse_tls, relay_password_label, relay_setting_key};
    match cmd {
        RelayCmd::Add {
            name,
            host,
            port,
            tls,
            user,
            password_stdin,
            ca_file,
            daily_limit,
            monthly_limit,
        } => {
            if name.is_empty() || name.contains([':', ' ', '\t']) || name == "local" {
                return Err(format!("nombre de relevo inválido: {name:?}"));
            }
            parse_tls(&tls)?;
            let password = if password_stdin {
                let key = master(master_key)?;
                let p = read_password()?;
                Some(
                    key.seal(&relay_password_label(&name), p.as_bytes())
                        .map_err(|x| x.to_string())?,
                )
            } else {
                None
            };
            if tls == "none" && (user.is_some() || password.is_some()) {
                return Err("no se guarda una credencial para un relevo sin TLS".into());
            }
            let ca_file = match ca_file {
                Some(f) => Some(
                    std::fs::canonicalize(&f)
                        .map_err(|x| format!("{}: {x}", f.display()))?
                        .display()
                        .to_string(),
                ),
                None => None,
            };
            let r = RelaySetting {
                host,
                port,
                tls,
                username: user,
                password,
                ca_file,
                daily_limit,
                monthly_limit,
            };
            set(
                store,
                relay_setting_key(&name),
                serde_json::to_string(&r).map_err(|x| x.to_string())?,
            )?;
        }
        RelayCmd::List => {
            for (k, v) in store
                .read(|c| queries::settings_with_prefix(c, "relay:"))
                .map_err(e)?
            {
                let r: RelaySetting = serde_json::from_str(&v).map_err(|x| format!("{k}: {x}"))?;
                let lim = |l: Option<u32>| l.map_or("-".to_string(), |n| n.to_string());
                println!(
                    "{}\t{}:{}\t{}\t{}\t{}\ttope día {} mes {}",
                    k.trim_start_matches("relay:"),
                    r.host,
                    r.port,
                    r.tls,
                    r.username.clone().unwrap_or_else(|| "-".into()),
                    if r.password.is_some() {
                        "con contraseña"
                    } else {
                        "sin contraseña"
                    },
                    lim(r.daily_limit),
                    lim(r.monthly_limit)
                );
            }
        }
        RelayCmd::Rm { name } => {
            let used: Vec<String> = store
                .read(|c| queries::settings_with_prefix(c, "route:"))
                .map_err(e)?
                .into_iter()
                .filter(|(_, v)| *v == name)
                .map(|(k, _)| k)
                .collect();
            if !used.is_empty() {
                return Err(format!(
                    "el relevo {name} se usa en {used:?}; quita esas rutas primero"
                ));
            }
            unset(store, relay_setting_key(&name))?;
        }
    }
    Ok(())
}

/// Banderas de un nombre de archivo Maildir (`...:2,FRS`).
fn maildir_flags(name: &str) -> FlagSet {
    let Some((_, info)) = name.rsplit_once(":2,") else {
        return FlagSet::new();
    };
    FlagSet::from_flags(info.chars().filter_map(|c| match c {
        'S' => Some(Flag::Seen),
        'R' => Some(Flag::Answered),
        'F' => Some(Flag::Flagged),
        'T' => Some(Flag::Deleted),
        'D' => Some(Flag::Draft),
        _ => None,
    }))
}

fn import(store: &Store, a: &EmailAddress, mailbox: &str, dir: &Path) -> R<usize> {
    let account = account_id(store, a)?;
    let mb = store
        .read(|c| queries::mailbox_by_name(c, account, mailbox))
        .map_err(e)?
        .ok_or_else(|| format!("no existe la carpeta {mailbox}"))?;
    let mut files = Vec::new();
    let maildir = dir.join("cur").is_dir() || dir.join("new").is_dir();
    let dirs: Vec<PathBuf> = if maildir {
        vec![dir.join("cur"), dir.join("new")]
    } else {
        vec![dir.to_path_buf()]
    };
    for d in dirs.iter().filter(|d| d.is_dir()) {
        for f in std::fs::read_dir(d).map_err(|x| x.to_string())? {
            let f = f.map_err(|x| x.to_string())?;
            if f.file_type().map_err(|x| x.to_string())?.is_file() {
                files.push(f.path());
            }
        }
    }
    files.sort();
    let mut total = 0;
    for chunk in files.chunks(2000) {
        let mut items = Vec::with_capacity(chunk.len());
        for p in chunk {
            let bytes = std::fs::read(p).map_err(|x| format!("{}: {x}", p.display()))?;
            let date = std::fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            items.push((bytes, date, maildir_flags(&name)));
        }
        total += store.import_batch(account, mb.id, items).map_err(e)?.len();
    }
    Ok(total)
}

fn token(store: &Store, cmd: TokenCmd) -> R<()> {
    use qm_auth::token::{self, Scope};
    match cmd {
        TokenCmd::Create {
            account,
            scopes,
            label,
            days,
        } => {
            let scopes = scopes
                .iter()
                .map(|s| Scope::parse(s.trim()).ok_or_else(|| format!("permiso desconocido: {s}")))
                .collect::<Result<Vec<_>, _>>()?;
            let account = match account {
                Some(a) => {
                    let a = a.to_ascii_lowercase();
                    Some(
                        store
                            .read(|c| queries::account_by_address(c, &a))
                            .map_err(e)?
                            .ok_or_else(|| format!("no existe la cuenta {a}"))?
                            .id,
                    )
                }
                None => None,
            };
            let expires = days.map(|d| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|t| t.as_secs() as i64)
                    .unwrap_or(0)
                    + d * 86_400
            });
            let (t, id) = token::create(store, account, &scopes, &label, expires)
                .map_err(|x| x.to_string())?;
            println!("id {id}\n{t}\nGuárdalo ahora: no se puede volver a ver.");
        }
        TokenCmd::List => {
            let accounts: std::collections::HashMap<_, _> = store
                .read(queries::list_accounts)
                .map_err(e)?
                .into_iter()
                .map(|a| (a.id, a.address))
                .collect();
            for (id, i) in token::list(store).map_err(|x| x.to_string())? {
                println!(
                    "{id}\t{}\t{}\t{}\t{}",
                    i.account
                        .and_then(|a| accounts.get(&a).cloned())
                        .unwrap_or_else(|| "-".into()),
                    i.scopes
                        .iter()
                        .map(|s| s.name())
                        .collect::<Vec<_>>()
                        .join(","),
                    i.label,
                    i.expires
                        .map(|t| format!("vence {}", qm_smtp::inbound::rfc5322_date(t)))
                        .unwrap_or_default()
                );
            }
        }
        TokenCmd::Revoke { id } => {
            if !token::revoke(store, &id).map_err(|x| x.to_string())? {
                return Err(format!("no existe el token {id}"));
            }
            println!("token {id} revocado");
        }
    }
    Ok(())
}

fn forward(store: &Store, cmd: ForwardCmd) -> Result<(), String> {
    use qm_smtp::forward::{Rule, SETTING_PREFIX, setting_key};
    match cmd {
        ForwardCmd::Set {
            account,
            to,
            no_copy,
        } => {
            let a = addr(&account)?;
            account_id(store, &a)?;
            let rule = Rule::new(&to, !no_copy)?;
            if rule
                .to
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&a.to_string()))
            {
                return Err("una cuenta no puede reenviarse a sí misma".into());
            }
            let key = setting_key(&a.to_string());
            let value = rule.encode();
            store
                .write_blocking(move |tx| tx.set_setting(&key, &value))
                .map_err(e)?;
        }
        ForwardCmd::Rm { account } => {
            let key = setting_key(&addr(&account)?.to_string());
            store
                .write_blocking(move |tx| tx.remove_setting(&key))
                .map_err(e)?;
        }
        ForwardCmd::List => {
            for (k, v) in store
                .read(|c| queries::settings_with_prefix(c, SETTING_PREFIX))
                .map_err(e)?
            {
                if let Some(r) = Rule::decode(&v) {
                    println!(
                        "{}\t{}\t{}",
                        &k[SETTING_PREFIX.len()..],
                        if r.keep_copy { "copia" } else { "sin copia" },
                        r.to.join(",")
                    );
                }
            }
        }
    }
    Ok(())
}
