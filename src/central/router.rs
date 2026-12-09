//! The central's routes: its own API, the agents' behind it, the login,
//! MCP and the page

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
    let list: Vec<Value> = c
        .servers
        .iter()
        .map(|s| {
            let seen = s.seen.reading();
            json!({ "name": s.cfg.name, "online": seen.online, "version": seen.version, "error": seen.error, "last_ok": seen.last_ok, "read_only": seen.read_only })
        })
        .collect();
    Json(json!({ "servers": list, "version": env!("CARGO_PKG_VERSION") }))
}

/// /api/status with a single server: its own (monitoring set up before the
/// central keeps working); with several, each one's and the totals, not ok
/// when one does not answer
async fn status(axum::extract::State(c): axum::extract::State<Arc<Central>>, req: axum::extract::Request) -> Response {
    // Read with a token: the servers it opens only (a session: all)
    let grant = req.extensions().get::<crate::central::tokens::Grant>().cloned();
    let shown: Vec<&Arc<Server>> = c.servers.iter().filter(|s| grant.as_ref().is_none_or(|g| g.allows(&s.cfg.name))).collect();
    if let [one] = shown.as_slice() {
        return proxy::relay(&c, (*one).clone(), "/status", req).await;
    }
    let all = shown.iter().map(|s| async {
        // Another protocol: not read (its answer could be taken for this one's)
        // One read of the lock (a second one taken while the first is held could wait on a writer)
        let incompatible = {
            let seen = s.seen.reading();
            seen.incompatible.then(|| seen.error.clone())
        };
        if let Some(e) = incompatible {
            return Err(e);
        }
        proxy::get_json(&c, s, "/api/status", Duration::from_secs(20)).await
    });
    let answers = futures_util::future::join_all(all).await;
    let mut servers = serde_json::Map::new();
    let mut ok = true;
    let mut sums = [0u64; 4];
    const SUMMED: [&str; 4] = ["targets_down", "errors_5min", "refused_5min", "certs_expiring"];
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
    let mut out = json!({ "ok": ok, "servers": servers, "ts": crate::util::time::now_secs() });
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
    // Nobody used it lately: what is known of the agents may be old, checked again
    let quiet = !c.in_use();
    c.touch();
    // Only the agents the request relies on: one server's routes, or the views of all
    let path = req.uri().path();
    if let Some(rest) = path.strip_prefix("/api/s/") {
        let name = rest.split('/').next().unwrap_or("").to_string();
        c.fresh(quiet, Some(&name)).await;
    } else if matches!(path, "/api/servers" | "/api/status" | "/api/all/events") {
        c.fresh(quiet, None).await;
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
