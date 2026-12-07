//! API de administración (`/api/v1/admin`): solo tokens con permiso `admin`. No lee correo.
use crate::{Api, ApiError, Caller, authenticate, tools};
use axum::Router;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post};
use qm_auth::token::{Scope, TokenInfo};
use qm_store::{Role, queries};
use qm_types::{AccountId, EmailAddress};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;

type J = Result<axum::Json<Value>, ApiError>;

async fn admin(api: &Api, peer: SocketAddr, h: &HeaderMap) -> Result<TokenInfo, ApiError> {
    let info = authenticate(api, peer, h).await?;
    if !info.has(Scope::Admin) {
        qm_observe::metrics::API_DENIED.inc();
        return Err(ApiError::forbidden("necesita el permiso admin"));
    }
    Ok(info)
}

fn email(s: &str) -> Result<EmailAddress, ApiError> {
    EmailAddress::parse(&s.trim().to_ascii_lowercase())
        .map_err(|e| ApiError::bad(format!("dirección inválida {s}: {e}")))
}

fn body(b: &axum::body::Bytes) -> Result<Value, ApiError> {
    if b.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(b).map_err(|e| ApiError::bad(format!("JSON inválido: {e}")))
}

fn field(v: &Value, k: &str) -> Result<String, ApiError> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ApiError::bad(format!("falta `{k}`")))
}

macro_rules! handler {
    ($name:ident, |$api:ident, $h:ident $(, $extra:ident : $ty:ty)*| $body:block) => {
        async fn $name(
            State($api): State<Api>,
            ConnectInfo(peer): ConnectInfo<SocketAddr>,
            $h: HeaderMap,
            $($extra: $ty,)*
        ) -> J {
            admin(&$api, peer, &$h).await?;
            $body
        }
    };
}

handler!(status, |api, h| {
    let s = api.store.clone();
    let (accounts, domains, last_seq) =
        tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
            Ok((
                s.read(queries::list_accounts)?.len(),
                s.read(queries::list_domains)?.len(),
                s.read(|c| queries::meta(c, "last_seq"))?,
            ))
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    let pending = match &api.queue {
        Some(q) => q.pending().map(|p| p.len()).unwrap_or(0),
        None => 0,
    };
    let index = api.index.as_ref().map(|i| i.watermark());
    let (rss, hwm) = qm_observe::metrics::process_memory();
    Ok(axum::Json(json!({
        "version": env!("CARGO_PKG_VERSION"), "hostname": api.hostname,
        "uptime_seconds": api.started.elapsed().as_secs(),
        "memory": {"rss_bytes": rss, "peak_bytes": hwm},
        "accounts": accounts, "domains": domains, "journal_seq": last_seq,
        "queue_pending": pending, "search_index_watermark": index,
        "alerts": api.alerter.as_ref().map(|a| a.recent().len()).unwrap_or(0),
    })))
});

handler!(domains_list, |api, h| {
    Ok(axum::Json(
        json!({"domains": api.store.read_async(queries::list_domains).await?}),
    ))
});

handler!(domains_add, |api, h, b: axum::body::Bytes| {
    let v = body(&b)?;
    let name = field(&v, "name")?.to_ascii_lowercase();
    let n = name.clone();
    api.store.write(move |tx| tx.add_domain(&n)).await?;
    Ok(axum::Json(json!({"domain": name, "created": true})))
});

handler!(domains_del, |api, h, p: Path<String>| {
    let n = p.0.to_ascii_lowercase();
    api.store.write(move |tx| tx.remove_domain(&n)).await?;
    Ok(axum::Json(json!({"deleted": true})))
});

handler!(accounts_list, |api, h| {
    let list = api.store.read_async(queries::list_accounts).await?;
    let mut out = vec![];
    for a in list {
        let id = a.id;
        let used = api
            .store
            .read_async(move |c| queries::account_usage(c, id))
            .await?;
        out.push(
            json!({"address": a.address, "role": a.role.as_str(), "quota": a.quota, "used": used}),
        );
    }
    Ok(axum::Json(json!({"accounts": out})))
});

handler!(accounts_add, |api, h, b: axum::body::Bytes| {
    let v = body(&b)?;
    let addr = email(&field(&v, "address")?)?;
    let role = match v.get("role").and_then(Value::as_str) {
        Some("admin") => Role::Admin,
        _ => Role::User,
    };
    let quota = v.get("quota").and_then(Value::as_u64);
    let hash = match v.get("password").and_then(Value::as_str) {
        Some(p) => {
            if p.chars().count() < 12 {
                return Err(ApiError::bad(
                    "la contraseña necesita al menos 12 caracteres",
                ));
            }
            let p = p.to_string();
            Some(
                tokio::task::spawn_blocking(move || qm_auth::hash_password(&p))
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?,
            )
        }
        None => None,
    };
    let a = addr.clone();
    api.store
        .write(move |tx| {
            tx.create_account(&a, role, quota)?;
            if let Some(h) = &hash {
                tx.set_password(&a, h)?;
            }
            Ok(())
        })
        .await?;
    Ok(axum::Json(
        json!({"address": addr.to_string(), "created": true}),
    ))
});

handler!(accounts_del, |api, h, p: Path<String>| {
    let a = email(&p.0)?;
    api.store.write(move |tx| tx.remove_account(&a)).await?;
    Ok(axum::Json(json!({"deleted": true})))
});

handler!(
    accounts_password,
    |api, h, p: Path<String>, b: axum::body::Bytes| {
        let a = email(&p.0)?;
        let pw = field(&body(&b)?, "password")?;
        if pw.chars().count() < 12 {
            return Err(ApiError::bad(
                "la contraseña necesita al menos 12 caracteres",
            ));
        }
        let hash = tokio::task::spawn_blocking(move || qm_auth::hash_password(&pw))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        api.store
            .write(move |tx| tx.set_password(&a, &hash))
            .await?;
        Ok(axum::Json(json!({"updated": true})))
    }
);

handler!(aliases_list, |api, h| {
    let list = api.store.read_async(queries::list_aliases).await?;
    let accounts: HashMap<AccountId, String> = api
        .store
        .read_async(queries::list_accounts)
        .await?
        .into_iter()
        .map(|a| (a.id, a.address))
        .collect();
    let out: Vec<Value> = list
        .into_iter()
        .map(|a| json!({"alias": a.address, "target": accounts.get(&a.account)}))
        .collect();
    Ok(axum::Json(json!({"aliases": out})))
});

handler!(aliases_add, |api, h, b: axum::body::Bytes| {
    let v = body(&b)?;
    let (alias, target) = (email(&field(&v, "alias")?)?, email(&field(&v, "target")?)?);
    let (a, t) = (alias.clone(), target.clone());
    api.store.write(move |tx| tx.add_alias(&a, &t)).await?;
    Ok(axum::Json(
        json!({"alias": alias.to_string(), "target": target.to_string(), "created": true}),
    ))
});

handler!(aliases_del, |api, h, p: Path<String>| {
    let a = email(&p.0)?;
    api.store.write(move |tx| tx.remove_alias(&a)).await?;
    Ok(axum::Json(json!({"deleted": true})))
});

handler!(tokens_list, |api, h| {
    let s = api.store.clone();
    let list = tokio::task::spawn_blocking(move || qm_auth::token::list(&s))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    let accounts: HashMap<AccountId, String> = api
        .store
        .read_async(queries::list_accounts)
        .await?
        .into_iter()
        .map(|a| (a.id, a.address))
        .collect();
    let out: Vec<Value> = list
        .into_iter()
        .map(|(id, i)| json!({
            "id": id, "account": i.account.and_then(|a| accounts.get(&a).cloned()), "label": i.label,
            "scopes": i.scopes.iter().map(|s| s.name()).collect::<Vec<_>>(), "created": i.created, "expires": i.expires,
        }))
        .collect();
    Ok(axum::Json(json!({"tokens": out})))
});

handler!(tokens_add, |api, h, b: axum::body::Bytes| {
    let v = body(&b)?;
    let scopes = v
        .get("scopes")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::bad("falta `scopes`"))?
        .iter()
        .map(|s| {
            s.as_str()
                .and_then(Scope::parse)
                .ok_or_else(|| ApiError::bad(format!("permiso desconocido: {s}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let account = match v.get("account").and_then(Value::as_str) {
        Some(a) => {
            let a = a.to_ascii_lowercase();
            Some(
                api.store
                    .read_async(move |c| queries::account_by_address(c, &a))
                    .await?
                    .ok_or_else(|| ApiError::not_found("no existe esa cuenta"))?
                    .id,
            )
        }
        None => None,
    };
    let label = v
        .get("label")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let expires = v.get("expires").and_then(Value::as_i64);
    let s = api.store.clone();
    let (token, id) = tokio::task::spawn_blocking(move || {
        qm_auth::token::create(&s, account, &scopes, &label, expires)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    Ok(axum::Json(
        json!({"id": id, "token": token, "note": "guárdalo ahora: no se puede volver a ver"}),
    ))
});

handler!(tokens_del, |api, h, p: Path<String>| {
    let s = api.store.clone();
    let id = p.0.clone();
    let ok = tokio::task::spawn_blocking(move || qm_auth::token::revoke(&s, &id))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    if !ok {
        return Err(ApiError::not_found("no existe ese token"));
    }
    Ok(axum::Json(json!({"revoked": true})))
});

handler!(queue_list, |api, h| {
    let Some(q) = &api.queue else {
        return Ok(axum::Json(json!({"pending": []})));
    };
    let p = q.pending().map_err(|e| ApiError::internal(e.to_string()))?;
    let out: Vec<Value> = p
        .into_iter()
        .map(|p| json!({
            "id": p.id, "route": p.route, "sender": p.sender, "created": p.created, "size": p.size,
            "recipients": p.rcpts.iter().map(|r| json!({"rcpt": r.0, "attempts": r.1, "next_attempt": r.2, "last_response": r.3})).collect::<Vec<_>>(),
        }))
        .collect();
    Ok(axum::Json(json!({"pending": out})))
});

handler!(deliveries, |api, h, q: Query<HashMap<String, String>>| {
    let Some(queue) = &api.queue else {
        return Ok(axum::Json(json!({"log": []})));
    };
    let limit = q
        .get("limit")
        .and_then(|l| l.parse().ok())
        .unwrap_or(100usize)
        .min(5000);
    let log = queue
        .delivery_log(limit)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let out: Vec<Value> = log
        .into_iter()
        .map(|l| json!({"ts": l.ts, "queue_id": l.msg, "sender": l.sender, "rcpt": l.rcpt, "route": l.route, "outcome": l.outcome, "response": l.response}))
        .collect();
    Ok(axum::Json(json!({"log": out})))
});

handler!(alerts, |api, h| {
    Ok(axum::Json(
        json!({"alerts": api.alerter.as_ref().map(|a| a.recent()).unwrap_or_default()}),
    ))
});

handler!(outbox_list, |api, h| {
    let rows = api
        .store
        .read_async(|c| queries::settings_with_prefix(c, "pending_send:"))
        .await?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|(k, v)| {
            let mut p: Value = serde_json::from_str(&v).unwrap_or_default();
            p["pending_id"] = json!(k["pending_send:".len()..]);
            p
        })
        .collect();
    Ok(axum::Json(json!({"pending": out})))
});

handler!(outbox_confirm, |api, h, p: Path<String>| {
    // El administrador confirma en nombre de la cuenta dueña del envío.
    let key = format!("pending_send:{}", p.0);
    let v = api
        .store
        .read_async(move |c| queries::setting(c, &key))
        .await?
        .ok_or_else(|| ApiError::not_found("no existe ese envío pendiente"))?;
    let pv: Value = serde_json::from_str(&v).map_err(|e| ApiError::internal(e.to_string()))?;
    let acc = AccountId(pv["account"].as_i64().unwrap_or(-1));
    let account = api
        .store
        .read_async(move |c| queries::account(c, acc))
        .await?
        .ok_or_else(|| ApiError::not_found("la cuenta del envío ya no existe"))?;
    let c = Caller {
        info: TokenInfo {
            account: Some(acc),
            scopes: vec![Scope::Send],
            label: "admin".into(),
            created: 0,
            expires: None,
        },
        account,
    };
    Ok(axum::Json(
        tools::call(&api, &c, "confirm_send", json!({"pending_id": p.0})).await?,
    ))
});

pub fn router() -> Router<Api> {
    Router::new()
        .route("/status", get(status))
        .route("/domains", get(domains_list).post(domains_add))
        .route("/domains/{name}", delete(domains_del))
        .route("/accounts", get(accounts_list).post(accounts_add))
        .route("/accounts/{address}", delete(accounts_del))
        .route("/accounts/{address}/password", post(accounts_password))
        .route("/aliases", get(aliases_list).post(aliases_add))
        .route("/aliases/{alias}", delete(aliases_del))
        .route("/tokens", get(tokens_list).post(tokens_add))
        .route("/tokens/{id}", delete(tokens_del))
        .route("/queue", get(queue_list))
        .route("/deliveries", get(deliveries))
        .route("/alerts", get(alerts))
        .route("/outbox", get(outbox_list))
        .route("/outbox/{id}/confirm", post(outbox_confirm))
}
