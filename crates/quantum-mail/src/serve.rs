//! `quantum-mail serve`: abre la base, levanta los puertos y atiende señales.
use crate::config::Config;
use crate::tls::CertReloader;
use qm_smtp::auth::{Dns, Verifier};
use qm_smtp::inbound::InboundBackend;
use qm_smtp::limits::{Limiter, LimitsConfig};
use qm_smtp::server::{ServerOptions, serve};
use qm_smtp::session::SessionConfig;
use qm_store::{Store, StoreOptions};
use std::sync::Arc;
use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};

pub fn run(config: &std::path::Path) -> Result<(), String> {
    let cfg = Config::load(config)?;
    let filter = tracing_subscriber::EnvFilter::try_from_env("QM_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(main(cfg))
}

async fn main(cfg: Config) -> Result<(), String> {
    let store = Store::open(&cfg.data_dir, StoreOptions::default())
        .map_err(|e| format!("base de datos: {e}"))?;
    let notify = match &cfg.alerts.notify {
        Some(a) => Some(
            qm_types::EmailAddress::parse(&a.to_ascii_lowercase())
                .map_err(|e| format!("[alerts] notify {a}: {e}"))?,
        ),
        None => None,
    };
    let alerter = Arc::new(qm_observe::Alerter::new(
        Some(store.clone()),
        notify,
        &cfg.hostname,
    ));
    let certs = match &cfg.tls {
        Some(t) => Some(CertReloader::load(t.cert.clone(), t.key.clone())?),
        None => None,
    };
    let verifier = if cfg.smtp.verify {
        let dns = if cfg.dns.servers.is_empty() {
            Dns::System
        } else {
            Dns::Servers(cfg.dns.servers.clone())
        };
        Some(Arc::new(
            Verifier::new(&cfg.hostname, dns).map_err(|e| format!("DNS: {e}"))?,
        ))
    } else {
        None
    };
    let l = &cfg.limits;
    let limiter = Limiter::new(LimitsConfig {
        max_connections_per_ip: l.connections_per_ip,
        messages_per_ip: l.messages_per_ip_per_minute,
        messages_per_sender: l.messages_per_sender_per_minute,
        window: Duration::from_secs(60),
        failures_before_block: l.failures_before_block,
        block_for: Duration::from_secs(l.block_minutes * 60),
    });
    let tls_acceptor = certs
        .as_ref()
        .map(|c| tokio_rustls::TlsAcceptor::from(c.server_config()));
    let mut scfg = SessionConfig::new(cfg.hostname.clone());
    scfg.max_message_size = cfg.smtp.max_message_size;
    scfg.max_recipients = cfg.smtp.max_recipients;
    scfg.tls = tls_acceptor.clone();
    let mut sub_cfg = scfg.clone();
    sub_cfg.submission = true;
    let (scfg, sub_cfg) = (Arc::new(scfg), Arc::new(sub_cfg));
    let inbound = InboundBackend::new(
        store.clone(),
        &cfg.hostname,
        limiter.clone(),
        verifier.clone(),
    );

    if !cfg.imap.listen.is_empty() && certs.is_none() {
        return Err("[imap] listen necesita [tls]".into());
    }
    // Índice de búsqueda (derivado; si falta se rehace en segundo plano).
    let search_index = Arc::new(
        qm_imap::fts::Index::open(&cfg.data_dir).map_err(|e| format!("índice de búsqueda: {e}"))?,
    );
    let imap = qm_imap::Imap::with_index(
        store.clone(),
        qm_imap::ImapConfig {
            hostname: cfg.hostname.clone(),
            max_message_size: cfg.smtp.max_message_size,
            allow_plaintext_auth: !cfg.imap.listen_plain.is_empty(),
            ..Default::default()
        },
        Some(search_index.clone()),
    );

    // Salida: cola, relevos, rutas y llaves DKIM.
    if !cfg.submission.listen.is_empty() && certs.is_none() {
        return Err("[submission] necesita [tls]: el envío solo va cifrado".into());
    }
    let master = match &cfg.master_key {
        Some(p) => {
            Some(qm_auth::vault::MasterKey::load(p).map_err(|e| format!("{}: {e}", p.display()))?)
        }
        None => None,
    };
    let outbound = qm_queue::outbound::load(&store, master.as_ref(), &cfg.hostname)?;
    drop(master);
    let dsn_store = store.clone();
    let dsn_routes = outbound.routes.clone();
    let mut qcfg = qm_queue::QueueConfig::new(&cfg.hostname);
    qcfg.dsn_route = Arc::new(move |rcpt: &str| {
        let domain = rcpt
            .rsplit_once('@')
            .map(|(_, d)| d.to_string())
            .unwrap_or_default();
        let local = dsn_store
            .read(|c| qm_store::queries::is_local_domain(c, &domain))
            .unwrap_or(true);
        if local {
            "local".into()
        } else {
            dsn_routes
                .for_sender(rcpt)
                .unwrap_or_else(|| "local".into())
        }
    });
    let clock: Arc<dyn qm_queue::Clock> = Arc::new(qm_queue::SystemClock);
    let queue = Arc::new(
        qm_queue::Queue::open(&cfg.data_dir.join("queue"), qcfg, clock.clone())
            .map_err(|e| format!("cola: {e}"))?,
    );
    // Reenvíos por buzón: entran a la cola desde la recepción y desde la entrega local.
    let forwarder: Arc<dyn qm_smtp::forward::Forward> =
        Arc::new(qm_queue::forward::QueueForwarder::new(
            store.clone(),
            queue.clone(),
            outbound.routes.clone(),
        ));
    let backend = Arc::new(inbound.with_forwarder(forwarder.clone()));
    let mut transports: std::collections::HashMap<String, Arc<dyn qm_queue::Transport>> =
        std::collections::HashMap::new();
    transports.insert(
        "local".into(),
        Arc::new(
            qm_queue::submission::LocalTransport::new(store.clone()).with_forwarder(forwarder),
        ),
    );
    for (name, rc) in outbound.relays {
        tracing::info!(relevo = %name, host = %rc.host, port = rc.port, "relevo configurado");
        let relay = qm_queue::SmtpRelay::new(rc).map_err(|e| format!("relevo {name}: {e}"))?;
        transports.insert(name, Arc::new(relay));
    }
    for (d, r) in outbound.routes.entries() {
        tracing::info!(dominio = %d, relevo = %r, "ruta de salida");
    }
    for d in outbound.signer.domains() {
        tracing::info!(dominio = %d, "firma DKIM activa");
    }
    let mut worker = qm_queue::Worker::new(queue.clone(), transports, alerter.clone(), clock);
    for (name, q) in &outbound.quotas {
        tracing::info!(relevo = %name, diario = ?q.daily, mensual = ?q.monthly, "tope del relevo");
        worker.set_quota(name, *q);
    }
    let worker = Arc::new(worker);
    let sub_backend = Arc::new(qm_queue::submission::SubmissionBackend::new(
        store.clone(),
        queue.clone(),
        &cfg.hostname,
        Arc::new(outbound.signer),
        outbound.routes,
    ));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let worker_task = {
        let (w, rx) = (worker.clone(), stop_rx.clone());
        tokio::spawn(async move { w.run(rx).await })
    };
    let opts = ServerOptions {
        max_connections: l.max_connections,
        ..Default::default()
    };
    let mut servers = Vec::new();
    servers.push(qm_imap::fts::spawn_indexer(
        store.clone(),
        search_index.clone(),
        stop_rx.clone(),
    ));
    for addr in &cfg.smtp.listen {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("smtp {addr}: {e}"))?;
        let local = listener.local_addr().map_err(|e| e.to_string())?;
        tracing::info!("smtp escuchando en {local}");
        servers.push(tokio::spawn(serve(
            listener,
            scfg.clone(),
            backend.clone(),
            limiter.clone(),
            opts.clone(),
            stop_rx.clone(),
        )));
    }
    for addr in &cfg.submission.listen {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("envío {addr}: {e}"))?;
        let local = listener.local_addr().map_err(|e| e.to_string())?;
        tracing::info!("envío escuchando en {local}");
        servers.push(tokio::spawn(serve(
            listener,
            sub_cfg.clone(),
            sub_backend.clone(),
            limiter.clone(),
            ServerOptions {
                implicit_tls: true,
                ..opts.clone()
            },
            stop_rx.clone(),
        )));
    }
    for (addrs, tls) in [
        (&cfg.imap.listen, tls_acceptor.clone()),
        (&cfg.imap.listen_plain, None),
    ] {
        for addr in addrs {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("imap {addr}: {e}"))?;
            let local = listener.local_addr().map_err(|e| e.to_string())?;
            if tls.is_some() {
                tracing::info!("imap escuchando en {local}");
            } else {
                tracing::warn!("imap EN CLARO escuchando en {local} (solo pruebas)");
            }
            servers.push(tokio::spawn(qm_imap::serve(
                listener,
                imap.clone(),
                qm_imap::ImapListenOptions {
                    tls: tls.clone(),
                    max_connections: cfg.imap.max_connections,
                    max_per_ip: cfg.imap.max_connections_per_ip,
                    ..Default::default()
                },
                stop_rx.clone(),
            )));
        }
    }

    for addr in &cfg.http.listen {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| format!("http {addr}: {e}"))?;
        let local = listener.local_addr().map_err(|e| e.to_string())?;
        tracing::info!("http escuchando en {local}");
        let mut api = qm_api::Api::new(store.clone(), &cfg.hostname);
        api.index = Some(search_index.clone());
        api.submission = Some(sub_backend.clone());
        api.queue = Some(queue.clone());
        api.alerter = Some(alerter.clone());
        api.max_message_size = cfg.smtp.max_message_size;
        let (q, idx) = (queue.clone(), search_index.clone());
        api.extra_metrics = Some(Arc::new(move || {
            use qm_observe::metrics::Sample;
            vec![
                Sample {
                    name: "qm_queue_pending",
                    help: "Mensajes en la cola de salida.",
                    gauge: true,
                    value: q.pending_count().unwrap_or(0) as f64,
                },
                Sample {
                    name: "qm_search_index_watermark",
                    help: "Último mensaje indexado para búsqueda.",
                    gauge: true,
                    value: idx.watermark() as f64,
                },
            ]
        }));
        servers.push(tokio::spawn(qm_api::serve(listener, api, stop_rx.clone())));
    }

    // Espejo del servidor anterior (solo durante la migración).
    if let Some(src) = cfg.mirror.clone()
        && src.interval_secs > 0
    {
        let state = qm_migrate::state::State::open(&cfg.data_dir)?;
        qm_migrate::imap::Credentials::load(&src)?;
        let (st, al, mut rx) = (store.clone(), alerter.clone(), stop_rx.clone());
        tracing::info!(origen = %src.host, cada = src.interval_secs, "espejo activo");
        servers.push(tokio::spawn(async move {
            let every = Duration::from_secs(src.interval_secs);
            loop {
                let t0 = std::time::Instant::now();
                match crate::migrate::mirror_pass(&st, &state, &src).await {
                    Ok(t) => tracing::info!(
                        nuevos = t.added,
                        banderas = t.flags,
                        quitados = t.removed,
                        ms = t0.elapsed().as_millis() as u64,
                        "pasada del espejo"
                    ),
                    Err(e) => {
                        al.raise(
                            "espejo",
                            "origen",
                            &format!("el espejo del servidor anterior falló: {e}"),
                        );
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(every) => {}
                    _ = rx.changed() => break,
                }
            }
        }));
    }

    tracing::info!("quantum-mail listo");
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = hup.recv() => if let Some(c) = &certs {
                match c.reload() {
                    Ok(()) => tracing::info!("certificado recargado"),
                    Err(e) => tracing::error!("no se pudo recargar el certificado: {e}"),
                }
            },
            _ = tick.tick() => {
                if let Some(c) = &certs {
                    match c.reload_if_changed() {
                        Ok(true) => tracing::info!("certificado cambiado en disco, recargado"),
                        Ok(false) => {}
                        Err(e) => tracing::error!("certificado cambiado pero inválido: {e}"),
                    }
                }
                periodic_checks(&cfg, certs.as_deref(), &alerter);
                let (s, i, q) = (store.clone(), search_index.clone(), queue.clone());
                tokio::task::spawn_blocking(move || {
                    s.release_memory();
                    i.release_memory();
                    q.release_memory();
                });
            },
        }
    }
    tracing::info!("apagando: no se aceptan conexiones nuevas");
    let _ = stop_tx.send(true);
    for s in servers {
        let _ = s.await;
    }
    let _ = worker_task.await;
    drop(backend);
    drop(imap);
    drop(search_index);
    drop(sub_backend);
    drop(alerter);
    drop(worker);
    drop(queue);
    drop(store);
    tracing::info!("apagado");
    Ok(())
}

fn periodic_checks(cfg: &Config, certs: Option<&CertReloader>, alerter: &qm_observe::Alerter) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some(na) = certs.and_then(|c| c.not_after())
        && let Some(m) = crate::checks::cert_problem(na, now, cfg.alerts.cert_warn_days)
    {
        alerter.raise("certificado", "tls", &m);
    }
    match crate::checks::disk_space(&cfg.data_dir) {
        Ok((free, total)) => {
            if let Some(m) = crate::checks::disk_problem(
                &cfg.data_dir,
                free,
                total,
                cfg.alerts.disk_min_free_mb * 1024 * 1024,
                cfg.alerts.disk_min_free_percent,
            ) {
                alerter.raise("disco", "datos", &m);
            }
        }
        Err(e) => tracing::warn!("no se pudo medir el disco: {e}"),
    }
}
