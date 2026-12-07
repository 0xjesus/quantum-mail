//! HTTP local (detrás de nginx): salud, métricas, API de administración, API de usuario y MCP.
//!
//! - `GET /healthz`: sin autenticación; 200 si el almacén responde.
//! - `GET /metrics`: Prometheus; token con permiso `metrics` o `admin`.
//! - `POST /mcp`: MCP por HTTP (JSON-RPC 2.0, respuesta JSON). Token de cuenta.
//! - `GET /api/v1/tools` y `POST /api/v1/tools/<nombre>`: las mismas herramientas que el MCP.
//! - `/api/v1/admin/...`: dominios, cuentas, alias, tokens, cola, entregas, alertas, envíos pendientes y estado.
//!
//! Todo pide `Authorization: Bearer qm_…`. Los tokens inválidos cuentan como intentos fallidos por IP: tras 10 en
//! 10 minutos la IP queda bloqueada 15 minutos.
#![forbid(unsafe_code)]

mod admin;
pub mod compose;
mod mcp;
pub mod tools;

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use qm_auth::token::{Scope, TokenInfo};
use qm_store::{Account, Store, queries};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Valores que se calculan al pedir las métricas (cola, índice…).
pub type ExtraMetrics = Arc<dyn Fn() -> Vec<qm_observe::metrics::Sample> + Send + Sync>;

#[derive(Clone)]
pub struct Api {
    pub store: Store,
    pub index: Option<Arc<qm_imap::fts::Index>>,
    pub submission: Option<Arc<qm_queue::submission::SubmissionBackend>>,
    pub queue: Option<Arc<qm_queue::Queue>>,
    pub alerter: Option<Arc<qm_observe::Alerter>>,
    pub hostname: String,
    pub max_message_size: usize,
    pub started: Instant,
    pub throttle: Arc<qm_auth::Throttle>,
    pub extra_metrics: Option<ExtraMetrics>,
}

impl Api {
    pub fn new(store: Store, hostname: &str) -> Api {
        Api {
            store,
            index: None,
            submission: None,
            queue: None,
            alerter: None,
            hostname: hostname.to_string(),
            max_message_size: 32 * 1024 * 1024,
            started: Instant::now(),
            throttle: Arc::new(qm_auth::Throttle::new(qm_auth::ThrottlePolicy {
                max_failures: 10,
                window: Duration::from_secs(600),
                block_for: Duration::from_secs(900),
            })),
            extra_metrics: None,
        }
    }

    pub(crate) fn clone_handle(&self) -> Api {
        self.clone()
    }
}

/// Quién llama a una herramienta de correo: su token y su cuenta.
#[derive(Clone)]
pub struct Caller {
    pub info: TokenInfo,
    pub account: Account,
}

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, m: impl Into<String>) -> Self {
        ApiError {
            status,
            code,
            message: m.into(),
        }
    }
    pub fn bad(m: impl Into<String>) -> Self {
        Self::new(400, "peticion_invalida", m)
    }
    pub fn unauthorized(m: impl Into<String>) -> Self {
        Self::new(401, "sin_autenticacion", m)
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(403, "sin_permiso", m)
    }
    pub fn not_found(m: impl Into<String>) -> Self {
        Self::new(404, "no_existe", m)
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(409, "ya_existe", m)
    }
    pub fn unavailable(m: impl Into<String>) -> Self {
        Self::new(503, "no_disponible", m)
    }
    pub fn internal(m: impl Into<String>) -> Self {
        let m = m.into();
        tracing::error!("api: {m}");
        Self::new(500, "error_interno", m)
    }
}

impl From<qm_store::StoreError> for ApiError {
    fn from(e: qm_store::StoreError) -> Self {
        use qm_store::StoreError::*;
        match e {
            NotFound(m) => ApiError::not_found(m),
            Conflict(m) => ApiError::conflict(m),
            Invalid(m) => ApiError::bad(m),
            QuotaExceeded => ApiError::new(507, "cuota_excedida", "cuota excedida"),
            e => ApiError::internal(e.to_string()),
        }
    }
}

impl From<qm_auth::token::TokenError> for ApiError {
    fn from(e: qm_auth::token::TokenError) -> Self {
        match e {
            qm_auth::token::TokenError::Invalid(m) => ApiError::bad(m),
            qm_auth::token::TokenError::Store(e) => e.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut r = (
            status,
            axum::Json(json!({"error": {"code": self.code, "message": self.message}})),
        )
            .into_response();
        if self.status == 401 {
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer realm=\"quantum-mail\""),
            );
        }
        r
    }
}

pub(crate) fn rfc5322(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    format!(
        "{wd}, {d} {mon} {y} {:02}:{:02}:{:02} +0000",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// IP del cliente: detrás de nginx (conexión desde la propia máquina) se toma `X-Real-IP`.
fn client_ip(peer: SocketAddr, h: &HeaderMap) -> IpAddr {
    let ip = peer.ip();
    if ip.is_loopback()
        && let Some(v) = h.get("x-real-ip").and_then(|v| v.to_str().ok())
        && let Ok(real) = v.trim().parse()
    {
        return real;
    }
    ip
}

/// Comprueba el token. Los inválidos cuentan como intento fallido de la IP.
pub(crate) async fn authenticate(
    api: &Api,
    peer: SocketAddr,
    h: &HeaderMap,
) -> Result<TokenInfo, ApiError> {
    qm_observe::metrics::API_REQUESTS.inc();
    let ip = client_ip(peer, h);
    let key = format!("api:{ip}");
    if api.throttle.check(&key, now_secs()).is_err() {
        return Err(ApiError::new(
            429,
            "bloqueado",
            "demasiados intentos fallidos, espere unos minutos",
        ));
    }
    let token = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| ApiError::unauthorized("falta Authorization: Bearer <token>"))?
        .to_string();
    let store = api.store.clone();
    let info = tokio::task::spawn_blocking(move || qm_auth::token::verify(&store, &token))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    match info {
        Some(i) => Ok(i),
        None => {
            api.throttle.record_failure(&key, now_secs());
            qm_observe::metrics::AUTH_FAILURES.inc();
            tracing::warn!(%ip, "api: token inválido");
            Err(ApiError::unauthorized("token inválido o vencido"))
        }
    }
}

pub(crate) async fn caller(api: &Api, info: TokenInfo) -> Result<Caller, ApiError> {
    let Some(acc) = info.account else {
        return Err(ApiError::forbidden(
            "este token no tiene cuenta: no puede usar herramientas de correo",
        ));
    };
    let account = api
        .store
        .read_async(move |c| queries::account(c, acc))
        .await?
        .ok_or_else(|| ApiError::unauthorized("la cuenta del token ya no existe"))?;
    Ok(Caller { info, account })
}

async fn healthz(State(api): State<Api>) -> Response {
    match api.store.read_async(|c| queries::meta(c, "last_seq")).await {
        Ok(seq) => axum::Json(json!({"ok": true, "last_seq": seq})).into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn metrics(
    State(api): State<Api>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Result<Response, ApiError> {
    let info = authenticate(&api, peer, &h).await?;
    if !info.has(Scope::Metrics) && !info.has(Scope::Admin) {
        return Err(ApiError::forbidden(
            "/metrics necesita el permiso metrics o admin",
        ));
    }
    let mut extra = api.extra_metrics.as_ref().map(|f| f()).unwrap_or_default();
    let (rss, hwm) = qm_observe::metrics::process_memory();
    extra.push(qm_observe::metrics::Sample {
        name: "qm_process_resident_bytes",
        help: "Memoria residente (VmRSS).",
        gauge: true,
        value: rss as f64,
    });
    extra.push(qm_observe::metrics::Sample {
        name: "qm_process_resident_peak_bytes",
        help: "Pico de memoria residente (VmHWM).",
        gauge: true,
        value: hwm as f64,
    });
    extra.push(qm_observe::metrics::Sample {
        name: "qm_uptime_seconds",
        help: "Segundos desde el arranque.",
        gauge: true,
        value: api.started.elapsed().as_secs_f64(),
    });
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        qm_observe::metrics::render(&extra),
    )
        .into_response())
}

async fn tools_list(
    State(api): State<Api>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Result<axum::Json<Value>, ApiError> {
    let info = authenticate(&api, peer, &h).await?;
    let c = caller(&api, info).await?;
    let list: Vec<Value> = tools::allowed(&c)
        .into_iter()
        .map(
            |t| json!({"name": t.name, "description": t.description, "input_schema": (t.schema)()}),
        )
        .collect();
    Ok(axum::Json(json!({"tools": list})))
}

async fn tool_call(
    State(api): State<Api>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(name): Path<String>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<axum::Json<Value>, ApiError> {
    let info = authenticate(&api, peer, &h).await?;
    let c = caller(&api, info).await?;
    let args: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad(format!("JSON inválido: {e}")))?
    };
    Ok(axum::Json(tools::call(&api, &c, &name, args).await?))
}

pub fn router(api: Api) -> Router {
    let limit = api.max_message_size * 4 / 3 + 1024 * 1024;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route(
            "/mcp",
            post(mcp::handle)
                .get(mcp::not_allowed)
                .delete(mcp::not_allowed),
        )
        .route("/api/v1/tools", get(tools_list))
        .route("/api/v1/tools/{name}", post(tool_call))
        .nest("/api/v1/admin", admin::router())
        .layer(DefaultBodyLimit::max(limit))
        .with_state(api)
}

/// Sirve la API hasta que `shutdown` cambie a `true`.
pub async fn serve(
    listener: tokio::net::TcpListener,
    api: Api,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let app = router(api).into_make_service_with_connect_info::<SocketAddr>();
    let r = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        })
        .await;
    if let Err(e) = r {
        tracing::error!("http: {e}");
    }
}
