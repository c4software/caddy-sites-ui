//! HTTP API, under /api. Reads are GET; every change goes through `guard`.

mod blocks;
mod certs;
mod containers;
mod history;
mod tokens;
mod overview;
mod settings;
mod sites;
mod stats;
mod status;
pub mod stream;
mod traffic;

use crate::app::{ApiError, App};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use std::sync::Arc;
use std::time::Duration;

/// Requests sharing the application state
pub(super) type Shared = State<Arc<App>>;

/// Reads of the traffic only, from memory and the log files (the live
/// stream is not one: its first message holds the sites)
const TRAFFIC: [&str; 3] = ["/api/ips", "/api/recent", "/api/search"];

/// Largest request body (a site file, a snippet)
const MAX_BODY: usize = 1 << 20;

fn refuse(status: StatusCode, msg: &str) -> Response {
    ApiError(status, msg.into(), String::new()).into_response()
}

/// Changes need the `x-requested-by` header: a cross-site form cannot send
/// it without a CORS preflight, which this server never accepts. They run
/// one at a time, from reading the files to saving the settings, in a task
/// of their own: a closed tab or a proxy timeout cannot stop one between
/// writing a file and putting it back. The body is read before waiting for
/// the others, so that a slow client cannot hold them up.
async fn guard(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    // Asked by another site (browsers say so): refused, reads included (a
    // log search costs; the page never asks across sites)
    if req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_some_and(|v| v != "same-origin" && v != "none") {
        return refuse(StatusCode::FORBIDDEN, "Requête venant d'un autre site");
    }
    if req.method() == Method::GET || req.method() == Method::HEAD {
        // Reads of the configuration wait for a change being checked by Caddy:
        // its files are not final until validate and reload have said so.
        // Those of the traffic never wait
        if !TRAFFIC.contains(&req.uri().path()) {
            app.caddy.settled().await;
        }
        return next.run(req).await;
    }
    if req.headers().get("x-requested-by").map(|v| v != "caddy-sites-ui").unwrap_or(true) {
        return refuse(StatusCode::FORBIDDEN, "En-tête x-requested-by manquant");
    }
    // Preview of the form: changes nothing
    if req.uri().path() == "/api/render" {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = match tokio::time::timeout(Duration::from_secs(15), axum::body::to_bytes(body, MAX_BODY)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return refuse(StatusCode::PAYLOAD_TOO_LARGE, "Requête trop grande ou interrompue"),
        Err(_) => return refuse(StatusCode::REQUEST_TIMEOUT, "Requête trop lente"),
    };
    // Who changed what, in the server's log (a login of this server, or the MCP token)
    let who = parts.extensions.get::<crate::auth::User>().map_or_else(|| "page".to_string(), |u| u.name.clone());
    let what = format!("{} {}", parts.method, parts.uri.path());
    let req = Request::from_parts(parts, Body::from(bytes));
    tokio::spawn(async move {
        let _one = app.edit.lock().await;
        let res = next.run(req).await;
        eprintln!("change: {} by {}: {}", crate::app::loggable(&what), crate::app::loggable(&who), res.status().as_u16());
        if res.status().is_success() {
            app.notify_sites();
            app.health.now.notify_one();
        }
        res
    })
    .await
    .unwrap_or_else(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "Modification interrompue"))
}

pub fn router(app: Arc<App>) -> Router<Arc<App>> {
    Router::new()
        .route("/api/info", get(stream::info))
        .route("/api/events", get(stream::events))
        .route("/api/sites", get(sites::list).post(sites::create))
        .route("/api/sites/{name}", put(sites::update).delete(sites::delete))
        .route("/api/sites/{name}/toggle", post(sites::toggle))
        .route("/api/render", post(sites::render))
        .route("/api/reload", post(sites::reload))
        .route("/api/settings", get(settings::get).put(settings::put_roles))
        .route("/api/access/{name}", put(settings::put_access).delete(settings::delete_access))
        .route("/api/snippets/{name}", put(settings::put_snippet).delete(settings::delete_snippet))
        .route("/api/mcp", get(tokens::mcp))
        .route("/api/mcp/log", get(tokens::mcp_log))
        .route("/api/tokens", get(tokens::list).post(tokens::create))
        .route("/api/tokens/{id}", axum::routing::put(tokens::edit).delete(tokens::revoke))
        .route("/api/tokens/{id}/secret", get(tokens::secret))
        .route("/api/tokens/env/{var}", axum::routing::put(tokens::env))
        .route("/api/certs", get(certs::list))
        .route("/api/history", get(history::list))
        .route("/api/history/version", get(history::version))
        .route("/api/history/restore", post(history::restore))
        .route("/api/stats/{name}", get(stats::site))
        .route("/api/overview", get(overview::get))
        .route("/api/containers", get(containers::list))
        .route("/api/blocks", get(blocks::list).post(blocks::add))
        .route("/api/blocks/remove", post(blocks::remove))
        .route("/api/blocks/setup", post(blocks::setup))
        .route("/api/status", get(status::get))
        .route("/api/ips", get(traffic::ips))
        .route("/api/recent", get(traffic::recent))
        .route("/api/search", get(traffic::search))
        .layer(middleware::from_fn_with_state(app, guard))
        // Configuration and logs are not kept by a cache (the browser's, a proxy's)
        .layer(middleware::map_response(|mut r: Response| async move {
            r.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
            r
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    fn app(tag: &str) -> (std::path::PathBuf, Router) {
        let (dir, r, _) = app_state(tag);
        (dir, r)
    }

    fn app_state(tag: &str) -> (std::path::PathBuf, Router, Arc<App>) {
        let (dir, cfg) = crate::caddy::tests::fake(tag);
        let geo = Arc::new(crate::geo::Geo::new(None));
        let logs = Arc::new(crate::logs::Logs::new(cfg.clone(), geo.clone()));
        let auth = crate::auth::Auth::new(&cfg).unwrap();
        let app = Arc::new(App::new(cfg, logs, geo, auth));
        (dir, router(app.clone()).route("/mcp", axum::routing::any(crate::mcp::handle)).with_state(app.clone()), app)
    }

    async fn send(r: &Router, method: &str, path: &str, headers: &[(&str, &str)]) -> StatusCode {
        let mut req = HttpRequest::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let body = if method == "GET" { Body::empty() } else { Body::from("{}") };
        r.clone().oneshot(req.header("content-type", "application/json").body(body).unwrap()).await.unwrap().status()
    }

    #[tokio::test]
    async fn guard_rules() {
        let (dir, r) = app("guard");
        // Reads: open, but not from another site
        assert_eq!(send(&r, "GET", "/api/status", &[]).await, StatusCode::OK);
        assert_eq!(send(&r, "GET", "/api/status", &[("sec-fetch-site", "same-origin")]).await, StatusCode::OK);
        assert_eq!(send(&r, "GET", "/api/status", &[("sec-fetch-site", "cross-site")]).await, StatusCode::FORBIDDEN);
        // Changes: only with the header, never from another site
        assert_eq!(send(&r, "POST", "/api/reload", &[]).await, StatusCode::FORBIDDEN);
        let ours = ("x-requested-by", "caddy-sites-ui");
        assert_eq!(send(&r, "POST", "/api/reload", &[ours, ("sec-fetch-site", "same-site")]).await, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/reload", &[ours]).await, StatusCode::OK);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn tokens_page() {
        let (dir, r, state) = app_state("mcpset");
        let bearer = |t: &str| {
            let mut h = axum::http::HeaderMap::new();
            h.insert(axum::http::header::AUTHORIZATION, format!("Bearer {t}").parse().unwrap());
            h
        };
        let ours = ("x-requested-by", "caddy-sites-ui");
        let call = |method: &str, path: &str, body: &str, agent: bool| {
            let mut req = HttpRequest::builder().method(method).uri(path).header("content-type", "application/json").header(ours.0, ours.1).body(Body::from(body.to_string())).unwrap();
            if agent {
                req.extensions_mut().insert(crate::mcp::FromMcp);
            }
            let r = r.clone();
            async move {
                let res = r.oneshot(req).await.unwrap();
                let status = res.status();
                let b = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
                (status, serde_json::from_slice::<serde_json::Value>(&b).unwrap_or_default())
            }
        };
        let auth = |t: &str| format!("Bearer {t}");
        // Off until a token opens it
        assert_eq!(send(&r, "POST", "/mcp", &[]).await, StatusCode::NOT_FOUND);
        let (s, v) = call("POST", "/api/tokens", r#"{"name":"Kuma","scope":"status"}"#, false).await;
        assert_eq!(s, StatusCode::OK);
        let kuma = v["token"].as_str().unwrap().to_string();
        let kuma_id = v["id"].as_str().unwrap().to_string();
        assert!(kuma.len() >= 40);
        // A status token: /api/status only, /mcp stays off
        assert!(crate::auth::status_bearer(&state, &bearer(&kuma)) && !crate::auth::status_bearer(&state, &bearer("nope")));
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::NOT_FOUND);
        let (_, v) = call("POST", "/api/tokens", r#"{"name":"Claude","scope":"read"}"#, false).await;
        let agent = v["token"].as_str().unwrap().to_string();
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", "Bearer nope")]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&agent))]).await, StatusCode::BAD_REQUEST);
        assert!(crate::auth::status_bearer(&state, &bearer(&agent)));
        // A tool called is in the journal, with the token's name; the page only reads it
        let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", auth(&agent));
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_site","arguments":{"name":"x"}}}"#;
        assert_eq!(r.clone().oneshot(req.body(Body::from(body)).unwrap()).await.unwrap().status(), StatusCode::OK);
        let (s, v) = call("GET", "/api/mcp/log", "", false).await;
        assert_eq!(s, StatusCode::OK);
        let e = &v["entries"][0];
        assert_eq!((e["token"].as_str(), e["tool"].as_str(), e["write"].as_bool(), e["ok"].as_bool()), (Some("Claude"), Some("delete_site"), Some(true), Some(false)));
        assert_eq!(call("GET", "/api/mcp/log", "", true).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call("GET", "/api/mcp", "", true).await.0, StatusCode::FORBIDDEN);
        let (_, v) = call("GET", "/api/mcp", "", false).await;
        assert!(v["on"] == true && v["tools"].as_array().unwrap().iter().any(|t| t["name"] == "update_site" && t["need"] == "write" && t["raw_text"] == true));
        // Bad input; an agent changes no token
        assert_eq!(call("POST", "/api/tokens", r#"{"name":"  ","scope":"read"}"#, false).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call("POST", "/api/tokens", r#"{"name":"x","scope":"all"}"#, false).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call("POST", "/api/tokens", r#"{"name":"x","scope":"raw"}"#, true).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call("GET", "/api/tokens", "", true).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"scope":"raw"}"#, true).await.0, StatusCode::FORBIDDEN);
        // Listed without the token, changed, revoked
        let (_, v) = call("GET", "/api/tokens", "", false).await;
        assert_eq!(v["tokens"].as_array().unwrap().len(), 2);
        assert!(!v.to_string().contains(&kuma) && v["mcp_on"] == true && v["tokens"][0]["used"].is_u64());
        // Shown again to the page, not to an agent
        let (s, v) = call("GET", &format!("/api/tokens/{kuma_id}/secret"), "", false).await;
        assert_eq!((s, v["token"].as_str()), (StatusCode::OK, Some(kuma.as_str())));
        assert_eq!(call("GET", &format!("/api/tokens/{kuma_id}/secret"), "", true).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call("GET", "/api/tokens/nope/secret", "", false).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"name":"Uptime","scope":"read"}"#, false).await.0, StatusCode::OK);
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::BAD_REQUEST);
        assert_eq!(call("PUT", "/api/tokens/nope", r#"{"scope":"read"}"#, false).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call("DELETE", &format!("/api/tokens/{kuma_id}"), "", false).await.0, StatusCode::OK);
        assert!(!crate::auth::status_bearer(&state, &bearer(&kuma)));
        assert_eq!(call("PUT", "/api/tokens/env/MCP_TOKEN", r#"{"off":true}"#, false).await.0, StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What a client such as claude.ai sends, in order
    #[tokio::test]
    async fn mcp_client_flow() {
        let (dir, r, state) = app_state("mcpflow");
        let (_, agent) = state.tokens.create("claude.ai".into(), crate::tokens::Scope::Read).unwrap();
        let (_, kuma) = state.tokens.create("Kuma".into(), crate::tokens::Scope::Status).unwrap();
        let rpc = |token: String, version: Option<&'static str>, body: &'static str| {
            let r = r.clone();
            async move {
                let mut req = HttpRequest::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .header("authorization", format!("Bearer {token}"));
                if let Some(v) = version {
                    req = req.header("mcp-protocol-version", v);
                }
                let res = r.oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
                let status = res.status();
                let b = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
                (status, serde_json::from_slice::<serde_json::Value>(&b).unwrap_or_default())
            }
        };
        let (s, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#).await;
        assert_eq!((s, v["result"]["protocolVersion"].as_str()), (StatusCode::OK, Some("2025-11-25")));
        // A version newer than those known is served; a malformed one refused
        let (s, v) = rpc(agent.clone(), Some("2099-01-01"), r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}"#).await;
        assert_eq!((s, v["result"]["protocolVersion"].as_str()), (StatusCode::OK, Some("2025-11-25")));
        assert_eq!(rpc(agent.clone(), Some("latest"), r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await.0, StatusCode::ACCEPTED);
        let (s, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).await;
        assert!(s == StatusCode::OK && v["result"]["tools"].as_array().unwrap().iter().any(|t| t["name"] == "list_sites"));
        let (s, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_sites","arguments":{}}}"#).await;
        assert_eq!((s, v["result"]["isError"].as_bool()), (StatusCode::OK, Some(false)));
        let (_, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":4,"method":"prompts/list"}"#).await;
        assert!(v["result"]["prompts"].as_array().unwrap().is_empty());
        let (_, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_site","arguments":{"name":"x"}}}"#).await;
        assert_eq!(v["error"]["code"], -32602);
        // Refusals say why
        let (s, v) = rpc(kuma, None, r#"{"jsonrpc":"2.0","id":6,"method":"ping"}"#).await;
        assert!(s == StatusCode::UNAUTHORIZED && v["error"]["message"].as_str().unwrap().contains("/api/status"));
        let (s, v) = rpc(String::new(), None, r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#).await;
        assert!(s == StatusCode::UNAUTHORIZED && v["error"]["message"].as_str().unwrap().contains("manquant"));
        let req = HttpRequest::builder().method("GET").uri("/mcp").header("authorization", format!("Bearer {agent}")).body(Body::empty()).unwrap();
        assert_eq!(r.clone().oneshot(req).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}