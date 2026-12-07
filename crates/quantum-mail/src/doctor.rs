//! `quantum-mail doctor`: revisa el DNS de cada dominio del servidor. Corre junto al servidor (lee la base sin
//! candado). Sale con 1 si hay errores, para poder usarlo en una tarea programada.
use crate::config::Config;
use qm_deliverability::{Doctor, Expect, Finding, Level};
use qm_store::queries;
use std::path::Path;

pub fn run(config: &Path, only: Option<String>, json: bool) -> Result<bool, String> {
    let cfg = Config::load(config)?;
    let c = qm_store::open_read_only(&cfg.data_dir).map_err(|e| format!("base: {e}"))?;
    let mut domains = queries::list_domains(&c).map_err(|e| e.to_string())?;
    if let Some(d) = &only {
        let d = d.to_ascii_lowercase();
        if !domains.contains(&d) {
            return Err(format!("{d} no es un dominio de este servidor"));
        }
        domains = vec![d];
    }
    let dkim_raw = queries::settings_with_prefix(&c, "dkim:").map_err(|e| e.to_string())?;
    drop(c);
    let master = match &cfg.master_key {
        Some(p) => {
            Some(qm_auth::vault::MasterKey::load(p).map_err(|e| format!("{}: {e}", p.display()))?)
        }
        None => None,
    };
    let mut notes = vec![];
    let mut dkim: std::collections::HashMap<String, Vec<(String, Option<String>)>> =
        Default::default();
    for (k, sealed) in dkim_raw {
        let mut parts = k.splitn(3, ':').skip(1);
        let (domain, selector) = (
            parts.next().unwrap_or("").to_string(),
            parts.next().unwrap_or("").to_string(),
        );
        let want = match &master {
            Some(m) => match m.open(&k, &sealed) {
                Ok(pem) => String::from_utf8(pem)
                    .ok()
                    .and_then(|p| qm_queue::dkim::public_record(&p).ok()),
                Err(e) => {
                    notes.push(format!("{k}: no se pudo descifrar ({e})"));
                    None
                }
            },
            None => None,
        };
        dkim.entry(domain).or_default().push((selector, want));
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let findings: Vec<Finding> = rt.block_on(async {
        let doc = Doctor::new(&cfg.dns.servers)?;
        let mut all = doc.check_host(&cfg.hostname, cfg.doctor.public_ip).await;
        for d in &domains {
            let e = Expect {
                domain: d.clone(),
                hostname: cfg.hostname.clone(),
                spf_include: cfg.doctor.spf_include.clone(),
                dkim: dkim.remove(d).unwrap_or_default(),
                srv: cfg.doctor.srv,
            };
            all.extend(doc.check(&e).await);
        }
        Ok::<_, String>(all)
    })?;
    let errors = findings.iter().filter(|f| f.level == Level::Error).count();
    let warns = findings.iter().filter(|f| f.level == Level::Warn).count();
    if json {
        let v: Vec<serde_json::Value> = findings
            .iter()
            .map(|f| serde_json::json!({"domain": f.domain, "check": f.check, "level": f.level.as_str(), "message": f.message}))
            .collect();
        println!(
            "{}",
            serde_json::json!({"errors": errors, "warnings": warns, "findings": v, "notes": notes})
        );
    } else {
        for f in &findings {
            println!(
                "{:<6} {:<22} {:<6} {}",
                f.level.as_str(),
                f.domain,
                f.check,
                f.message
            );
        }
        for n in &notes {
            println!("nota   {n}");
        }
        println!(
            "\n{} dominios: {errors} errores, {warns} avisos",
            domains.len()
        );
    }
    Ok(errors == 0)
}
