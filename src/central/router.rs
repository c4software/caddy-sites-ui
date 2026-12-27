//! The central's routes: its own API, the agents' behind it, the login,
//! MCP and the page

use super::alerts::api as alerts;
use super::backup::api as backup;
use super::backup::forge;
use super::{auth, mcp, mux, proxy, tokens, web, Central, Server};
use crate::util::sync::ReadWrite;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// The servers, for the page's selector: names and state, never their address nor token
async fn servers(axum::extract::State(c): axum::extract::State<Arc<Central>>) -> Json<Value> {
    Json(c.servers_json())
}

/// Figures of the agents added up when several are shown
const SUMMED: [&str; 5] = ["targets_down", "errors_5min", "refused_5min", "certs_expiring", "certs_failing"];

/// One server's status, as its agent gives it
async fn one_status(c: &Arc<Central>, s: &Arc<Server>) -> Result<Value, String> {
    // Another protocol: not read (its answer could be taken for this one's)
    // One read of the lock (a second one taken while the first is held could wait on a writer)
    let incompatible = {
        let seen = s.seen.reading();
        seen.incompatible.then(|| seen.error.clone())
    };
    if let Some(e) = incompatible {
        return Err(e);
    }
    let v = proxy::get_json(c, s, "/api/status", Duration::from_secs(20)).await?;
    if v.is_object() { Ok(v) } else { Err("réponse illisible".into()) }
}

/// /api/status with a single server: its own (monitoring set up before the
/// central keeps working); with several, each one's and the totals, not ok
/// when one does not answer. Read by the page or a token opening every
/// server: the backups too (`backup`), not ok when they fail
async fn status(axum::extract::State(c): axum::extract::State<Arc<Central>>, req: axum::extract::Request) -> Response {
    // Read with a token: the servers it opens only (a session: all)
    let grant = req.extensions().get::<crate::central::tokens::Grant>().cloned();
    let shown: Vec<&Arc<Server>> = c.servers.iter().filter(|s| grant.as_ref().is_none_or(|g| g.allows(&s.cfg.name))).collect();
    let backup = if shown.len() == c.servers.len() { Some(crate::central::backup::health::summary(&c).await) } else { None };
    if let [one] = shown.as_slice() {
        let Some(b) = backup else { return proxy::relay(&c, (*one).clone(), "/status", req).await };
        // The agent not answering: 502 as when relayed, the backups too
        let (code, mut v) = match one_status(&c, one).await {
            Ok(v) => (axum::http::StatusCode::OK, v),
            Err(e) => (axum::http::StatusCode::BAD_GATEWAY, json!({ "ok": false, "error": format!("{} injoignable : {e}", one.cfg.name) })),
        };
        if b["ok"] != json!(true) {
            v["ok"] = json!(false);
        }
        v["backup"] = b;
        return (code, Json(v)).into_response();
    }
    let all = shown.iter().map(|s| one_status(&c, s));
    let answers = futures_util::future::join_all(all).await;
    let mut servers = serde_json::Map::new();
    let mut ok = true;
    let mut sums = [0u64; SUMMED.len()];
    for (s, a) in shown.iter().zip(answers) {
        match a {
            Ok(v) => {
                ok &= v["ok"].as_bool().unwrap_or(false);
                for (sum, key) in sums.iter_mut().zip(SUMMED) {
                    *sum = sum.saturating_add(v[key].as_u64().unwrap_or(0));
                }
                servers.insert(s.cfg.name.clone(), v);
            }
            Err(e) => {
                ok = false;
                servers.insert(s.cfg.name.clone(), json!({ "ok": false, "error": format!("{} injoignable : {e}", s.cfg.name) }));
            }
        }
    }
    if let Some(b) = &backup {
        ok &= b["ok"] == json!(true);
    }
    let mut out = json!({ "ok": ok, "servers": servers, "ts": crate::util::time::now_secs() });
    if let Some(b) = backup {
        out["backup"] = b;
    }
    for (sum, key) in sums.iter().zip(SUMMED) {
        out[key] = json!(sum);
    }
    Json(out).into_response()
}

/// The API of the central: its own data, and the agents' behind /api/s/<server>/
pub fn api_router(c: Arc<Central>) -> Router<Arc<Central>> {
    Router::new()
        .route("/api/servers", get(servers))
        .route("/api/status", get(status))
        .route("/api/mcp", get(tokens::api::mcp))
        .route("/api/mcp/log", get(tokens::api::mcp_log))
        .route("/api/tokens", get(tokens::api::list).post(tokens::api::create))
        .route("/api/tokens/{id}", put(tokens::api::edit).delete(tokens::api::revoke))
        .route("/api/tokens/env/{var}", put(tokens::api::env))
        .route("/api/all/events", get(mux::events))
        .route("/api/alerts", get(alerts::get).put(alerts::put))
        .route("/api/alerts/measures", get(alerts::measures))
        .route("/api/alerts/site", put(alerts::site))
        .route("/api/alerts/test", axum::routing::post(alerts::test))
        .route("/api/backup/status", get(backup::status))
        .route("/api/backup/config", get(forge::get_config).put(forge::put_config))
        .route("/api/backup/key", axum::routing::post(forge::key))
        .route("/api/backup/test", axum::routing::post(forge::test))
        .route("/api/backup/trust", axum::routing::post(forge::trust))
        .route("/api/backup/run", axum::routing::post(backup::run))
        .route("/api/backup/catch-up", axum::routing::post(backup::catch_up))
        .route("/api/backup/files", get(backup::files))
        .route("/api/backup/log", get(backup::log))
        .route("/api/backup/file", get(backup::file))
        .route("/api/backup/diff", get(backup::diff))
        .route("/api/backup/archive", get(backup::archive))
        .route("/api/backup/restore/preview", axum::routing::post(backup::preview))
        .route("/api/backup/restore", axum::routing::post(backup::restore))
        .route("/api/s/{server}/{*rest}", any(proxy::handle))
        .layer(axum::middleware::from_fn_with_state(c, guard))
        // Configuration and logs are not kept by a cache (the browser's, a proxy's)
        // Never run as a page, whatever an agent answers
        .layer(axum::middleware::map_response(|r: Response| async move {
            let mut r = crate::http::security::uncached(r);
            let h = r.headers_mut();
            h.insert(axum::http::header::X_CONTENT_TYPE_OPTIONS, axum::http::HeaderValue::from_static("nosniff"));
            h.insert(axum::http::header::CONTENT_SECURITY_POLICY, axum::http::HeaderValue::from_static("default-src 'none'; sandbox"));
            r
        }))
}

/// The page's own checks, as on the agent (which checks them again)
async fn guard(axum::extract::State(c): axum::extract::State<Arc<Central>>, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if let Some(no) = crate::http::security::refused_origin(&req) {
        return no;
    }
    // Only the agents the request relies on: one server's routes, or the views of all
    let path = req.uri().path();
    if let Some(rest) = path.strip_prefix("/api/s/") {
        let name = rest.split('/').next().unwrap_or("").to_string();
        c.relied_on(Some(&name)).await;
    } else if matches!(path, "/api/servers" | "/api/status" | "/api/all/events") {
        c.relied_on(None).await;
    } else {
        c.touch();
    }
    next.run(req).await
}

/// Everything the central answers: the API, the login, MCP, the page, all behind `auth::gate`
pub fn app(central: Arc<Central>) -> Router {
    api_router(central.clone())
        .merge(auth::router())
        .route("/mcp", any(mcp::handle))
        // For the container's healthcheck: open, says nothing
        .route("/healthz", get(|| async { "ok" }))
        .fallback(web::serve)
        .layer(axum::middleware::from_fn_with_state(central.clone(), auth::gate))
        .with_state(central)
}
