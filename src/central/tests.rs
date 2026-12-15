//! The central with real agents in front of it, from end to end

use super::*;
use crate::http::testing::send;
use super::router::api_router;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};
use crate::util::sync::ReadWrite;
use axum::body::Body;
use axum::http::StatusCode;
use axum::http::Request as HttpRequest;
use tower::ServiceExt;

const AGENT: &str = "agent-token-0123456789abcdef0123456789";

/// An agent on a port of its own (stopped with the sender), and the
/// central in front of it, server « local »
/// `AGENT_READONLY`: reads and previews answered, every change refused
#[tokio::test]
async fn agent_read_only() {
    let (dir, cfg) = crate::infra::caddy::tests::fake("agentro");
    let mut acfg = (*cfg).clone();
    acfg.agent_token = Some(crate::config::Secret(AGENT.into()));
    acfg.agent_read_only = true;
    let acfg = Arc::new(acfg);
    let app = Arc::new(crate::agent::app::App::open(acfg));
    let r = crate::agent::router(app);
    let send = |m: &str, uri: &str| {
        let req = HttpRequest::builder().method(m).uri(uri).header("host", "localhost").header("authorization", format!("Bearer {AGENT}")).header("x-requested-by", "caddy-sites-ui").header("content-type", "application/json").body(Body::from("{}")).unwrap();
        let r = r.clone();
        async move { r.oneshot(req).await.unwrap() }
    };
    let ping = body_of(send("GET", "/api/ping").await).await;
    assert_eq!((&ping["read_only"], &ping["backup"]), (&serde_json::json!(true), &serde_json::json!(true)));
    assert_eq!(send("GET", "/api/backup").await.status(), StatusCode::OK);
    assert_eq!(send("POST", "/api/backup/restore").await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send("POST", "/api/reload").await.status(), StatusCode::FORBIDDEN);
    assert_eq!(send("DELETE", "/api/sites/x").await.status(), StatusCode::FORBIDDEN);
    assert_ne!(send("POST", "/api/render").await.status(), StatusCode::FORBIDDEN);
    assert_ne!(send("POST", "/api/ports/render").await.status(), StatusCode::FORBIDDEN);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Nothing in the background: in use after a request, for a while
#[tokio::test]
async fn in_use_only() {
    let (dir, _r, c, _stop) = central_state("inuse").await;
    assert!(!c.in_use());
    c.touch();
    assert!(c.in_use());
    c.used.last.store(0, std::sync::atomic::Ordering::Relaxed);
    let open = Open::new(&c);
    c.used.last.store(0, std::sync::atomic::Ordering::Relaxed);
    assert!(c.in_use());
    drop(open);
    assert!(c.in_use(), "a stream that ends counts as a use");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// After a quiet time, a request checks the agents again first: never an old "down"
#[tokio::test]
async fn quiet_then_checked() {
    let (dir, r, c, _stop) = central_state("quiet").await;
    {
        let mut seen = c.servers[0].seen.writing();
        seen.online = false;
        seen.error = "connexion impossible".into();
        seen.checked = Some(std::time::Instant::now());
    }
    assert!(!c.in_use());
    let req = HttpRequest::builder().uri("/api/servers").header("host", "localhost").body(Body::empty()).unwrap();
    let v = body_of(r.oneshot(req).await.unwrap()).await;
    assert_eq!(v["servers"][0]["online"], true);
    assert!(c.in_use());
    std::fs::remove_dir_all(&dir).unwrap();
}

pub(super) async fn central_state(tag: &str) -> (std::path::PathBuf, Router, Arc<Central>, tokio::sync::oneshot::Sender<()>) {
    let (dir, cfg) = crate::infra::caddy::tests::fake(tag);
    let mut acfg = (*cfg).clone();
    acfg.agent_token = Some(crate::config::Secret(AGENT.into()));
    let acfg = Arc::new(acfg);
    let app = Arc::new(crate::agent::app::App::open(acfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let agent = crate::agent::router(app);
    tokio::spawn(async move {
        axum::serve(listener, agent).with_graceful_shutdown(async { let _ = stopped.await; }).await.unwrap();
    });
    let mut ccfg = (*cfg).clone();
    ccfg.servers = vec![ServerCfg { name: "local".into(), url: format!("http://{addr}"), token: crate::config::Secret(AGENT.into()) }];
    let auth = crate::central::auth::Auth::new(&ccfg).unwrap();
    let c = Arc::new(Central::new(&ccfg, auth));
    c.check(&c.servers[0]).await;
    let r = api_router(c.clone()).route("/mcp", axum::routing::any(crate::central::mcp::handle)).with_state(c.clone());
    (dir, r, c, stop)
}

#[tokio::test]
async fn merged_stream() {
    let (dir, r, _c, stop) = central_state("mux").await;
    let res = r.clone().oneshot(HttpRequest::builder().uri("/api/all/events").body(Body::empty()).unwrap()).await.unwrap();
    assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let mut body = res.into_body().into_data_stream();
    let mut seen = String::new();
    while !seen.contains("event: hello") {
        let b = tokio::time::timeout(Duration::from_secs(5), futures_util::StreamExt::next(&mut body)).await.unwrap().unwrap().unwrap();
        seen.push_str(&String::from_utf8_lossy(&b));
    }
    assert!(seen.contains("event: server") && seen.contains(r#""online":true"#));
    assert!(seen.contains(r#"data: {"server":"local","d":{"#));
    drop(body);
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}

async fn json_of(r: &Router, method: &str, path: &str) -> (StatusCode, Value) {
    let req = HttpRequest::builder().method(method).uri(path).header("x-requested-by", "caddy-sites-ui").body(Body::empty()).unwrap();
    let res = r.clone().oneshot(req).await.unwrap();
    let s = res.status();
    let b = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (s, serde_json::from_slice(&b).unwrap_or_default())
}

#[tokio::test]
async fn agent_gate() {
    let (dir, cfg) = crate::infra::caddy::tests::fake("agentgate");
    let mut acfg = (*cfg).clone();
    acfg.agent_token = Some(crate::config::Secret(AGENT.into()));
    let acfg = Arc::new(acfg);
    let r = crate::agent::router(Arc::new(crate::agent::app::App::open(acfg)));
    let bearer = format!("Bearer {AGENT}");
    assert_eq!(send(&r, "GET", "/healthz", &[]).await, StatusCode::OK);
    assert_eq!(send(&r, "GET", "/api/sites", &[]).await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&r, "GET", "/api/sites", &[("authorization", "Bearer nope")]).await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&r, "GET", "/api/sites", &[("authorization", &format!("Bearer {AGENT}x"))]).await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&r, "GET", "/api/sites", &[("authorization", &bearer)]).await, StatusCode::OK);
    assert_eq!(send(&r, "GET", "/api/ping", &[("authorization", &bearer)]).await, StatusCode::OK);
    // No page, no login, no token store here
    assert_eq!(send(&r, "GET", "/", &[("authorization", &bearer)]).await, StatusCode::NOT_FOUND);
    assert_eq!(send(&r, "GET", "/api/tokens", &[("authorization", &bearer)]).await, StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn relay() {
    let (dir, r, c, stop) = central_state("relay").await;
    let (s, v) = json_of(&r, "GET", "/api/servers").await;
    assert_eq!((s, v["servers"][0]["name"].as_str(), v["servers"][0]["online"].as_bool()), (StatusCode::OK, Some("local"), Some(true)));
    assert!(!v.to_string().contains(AGENT) && !v.to_string().contains("127.0.0.1"));
    let (s, v) = json_of(&r, "GET", "/api/s/local/sites").await;
    assert!(s == StatusCode::OK && v["sites"].is_array());
    // Single server: /api/status is its own
    assert_eq!(send(&r, "GET", "/api/status", &[]).await, StatusCode::OK);
    // Checked at the central too
    assert_eq!(send(&r, "POST", "/api/s/local/reload", &[]).await, StatusCode::FORBIDDEN);
    assert_eq!(send(&r, "GET", "/api/s/local/sites", &[("sec-fetch-site", "cross-site")]).await, StatusCode::FORBIDDEN);
    assert_eq!(send(&r, "POST", "/api/s/local/reload", &[("x-requested-by", "caddy-sites-ui")]).await, StatusCode::OK);
    assert_eq!(send(&r, "GET", "/api/s/nope/sites", &[]).await, StatusCode::NOT_FOUND);
    assert_eq!(send(&r, "GET", "/api/s/local/%2e%2e/x", &[]).await, StatusCode::BAD_REQUEST);
    assert_eq!(send(&r, "GET", "/api/s/local/a%2Fb", &[]).await, StatusCode::BAD_REQUEST);
    // The agent's 404 comes back as is; the stream is relayed
    assert_eq!(send(&r, "GET", "/api/s/local/nothing", &[]).await, StatusCode::NOT_FOUND);
    let req = HttpRequest::builder().uri("/api/s/local/events").body(Body::empty()).unwrap();
    let res = r.clone().oneshot(req).await.unwrap();
    assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let mut body = res.into_body().into_data_stream();
    let first = futures_util::StreamExt::next(&mut body).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).contains("event: hello"));
    drop(body);
    // Another token: never a 401 to the page (it would go to the login)
    c.servers[0].seen.writing().incompatible = false;
    let mut bad = Central::new(&crate::infra::caddy::tests::fake("relay-bad").1, crate::central::auth::Auth::new(&crate::infra::caddy::tests::fake("relay-bad2").1).unwrap());
    let mut s0 = c.servers[0].cfg.clone();
    s0.token = crate::config::Secret("x".repeat(40));
    bad.servers = vec![Arc::new(Server { cfg: s0, seen: RwLock::new(Seen::default()), back: tokio::sync::Notify::new() })];
    let bad = Arc::new(bad);
    let rb = api_router(bad.clone()).with_state(bad.clone());
    let (s, v) = json_of(&rb, "GET", "/api/s/local/sites").await;
    assert!(s == StatusCode::BAD_GATEWAY && v["error"].as_str().unwrap().contains("jeton d'agent refusé"));
    // Agent stopped: 502, and seen offline
    let _ = stop.send(());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (s, v) = json_of(&r, "GET", "/api/s/local/sites").await;
    assert!(s == StatusCode::BAD_GATEWAY && v["error"].as_str().unwrap().contains("injoignable"), "{s} {v}");
    assert!(!c.servers[0].seen.reading().online);
    for d in [dir, crate::infra::caddy::tests::fake("relay-bad").0, crate::infra::caddy::tests::fake("relay-bad2").0] {
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[tokio::test]
async fn tokens_page() {
    let (dir, r, state, _stop) = central_state("mcpset").await;
    let bearer = |t: &str| {
        let mut h = axum::http::HeaderMap::new();
        h.insert(axum::http::header::AUTHORIZATION, format!("Bearer {t}").parse().unwrap());
        h
    };
    let ours = ("x-requested-by", "caddy-sites-ui");
    let call = |method: &str, path: &str, body: &str| {
        let req = HttpRequest::builder().method(method).uri(path).header("content-type", "application/json").header(ours.0, ours.1).body(Body::from(body.to_string())).unwrap();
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
    let (s, v) = call("POST", "/api/tokens", r#"{"name":"Kuma","scope":"status"}"#).await;
    assert_eq!(s, StatusCode::OK);
    let kuma = v["token"].as_str().unwrap().to_string();
    let kuma_id = v["id"].as_str().unwrap().to_string();
    assert!(kuma.len() >= 40);
    // A status token: /api/status only, /mcp stays off
    assert!(crate::central::auth::http::status_bearer(&state.tokens, &bearer(&kuma)).is_some() && crate::central::auth::http::status_bearer(&state.tokens, &bearer("nope")).is_none());
    assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::NOT_FOUND);
    let (_, v) = call("POST", "/api/tokens", r#"{"name":"Claude","scope":"read"}"#).await;
    let agent = v["token"].as_str().unwrap().to_string();
    assert_eq!(send(&r, "POST", "/mcp", &[("authorization", "Bearer nope")]).await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&agent))]).await, StatusCode::BAD_REQUEST);
    assert!(crate::central::auth::http::status_bearer(&state.tokens, &bearer(&agent)).is_some());
    // A tool called is in the journal, with the token's name; the page only reads it
    let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", auth(&agent));
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_site","arguments":{"name":"x"}}}"#;
    assert_eq!(r.clone().oneshot(req.body(Body::from(body)).unwrap()).await.unwrap().status(), StatusCode::OK);
    let (s, v) = call("GET", "/api/mcp/log", "").await;
    assert_eq!(s, StatusCode::OK);
    let e = &v["entries"][0];
    assert_eq!((e["token"].as_str(), e["tool"].as_str(), e["write"].as_bool(), e["ok"].as_bool()), (Some("Claude"), Some("delete_site"), Some(true), Some(false)));
    let (_, v) = call("GET", "/api/mcp", "").await;
    assert!(v["on"] == true && v["tools"].as_array().unwrap().iter().any(|t| t["name"] == "update_site" && t["need"] == "write" && t["raw_text"] == true));
    // Bad input
    assert_eq!(call("POST", "/api/tokens", r#"{"name":"  ","scope":"read"}"#).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call("POST", "/api/tokens", r#"{"name":"x","scope":"all"}"#).await.0, StatusCode::BAD_REQUEST);
    // Listed without the token, changed, revoked
    let (_, v) = call("GET", "/api/tokens", "").await;
    assert_eq!(v["tokens"].as_array().unwrap().len(), 2);
    assert!(!v.to_string().contains(&kuma) && v["mcp_on"] == true && v["tokens"][1]["used"].is_u64());
    // Shown once, at its making: never again
    assert_ne!(call("GET", &format!("/api/tokens/{kuma_id}/secret"), "").await.0, StatusCode::OK);
    assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"name":"Uptime","scope":"read"}"#).await.0, StatusCode::OK);
    assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::BAD_REQUEST);
    assert_eq!(call("PUT", "/api/tokens/nope", r#"{"scope":"read"}"#).await.0, StatusCode::NOT_FOUND);
    // Servers: known names, one at least; null for all; left out, unchanged
    assert_eq!(call("POST", "/api/tokens", r#"{"name":"x","scope":"read","servers":["zz"]}"#).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call("POST", "/api/tokens", r#"{"name":"x","scope":"read","servers":[]}"#).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"servers":["local","local"]}"#).await.0, StatusCode::OK);
    assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"name":"Uptime"}"#).await.0, StatusCode::OK);
    let (_, v) = call("GET", "/api/tokens", "").await;
    assert_eq!(v["tokens"][0]["servers"], json!(["local"]));
    assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"servers":null}"#).await.0, StatusCode::OK);
    assert!(call("GET", "/api/tokens", "").await.1["tokens"][0]["servers"].is_null());
    assert_eq!(call("DELETE", &format!("/api/tokens/{kuma_id}"), "").await.0, StatusCode::OK);
    assert!(crate::central::auth::http::status_bearer(&state.tokens, &bearer(&kuma)).is_none());
    assert_eq!(call("PUT", "/api/tokens/env/MCP_TOKEN", r#"{"off":true}"#).await.0, StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What a client such as claude.ai sends, in order
#[tokio::test]
async fn mcp_client_flow() {
    let (dir, r, state, _stop) = central_state("mcpflow").await;
    let (_, agent) = state.tokens.create("claude.ai".into(), crate::central::tokens::Scope::Read, None).unwrap();
    let (_, kuma) = state.tokens.create("Kuma".into(), crate::central::tokens::Scope::Status, None).unwrap();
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
    // CrowdSec: its files not mounted, said as such; an alert needs its id
    let (_, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"list_crowdsec_rules","arguments":{"q":"env"}}}"#).await;
    let text = v["result"]["content"][0]["text"].as_str().unwrap();
    assert!(v["result"]["isError"] == false && text.contains("\"configured\":false"), "{v}");
    let (_, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"crowdsec_alert","arguments":{"id":"x"}}}"#).await;
    assert_eq!(v["error"]["code"], -32602);
    let (_, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"crowdsec_rule","arguments":{"kind":"appsec"}}}"#).await;
    assert_eq!(v["error"]["code"], -32602);
    let (_, v) = rpc(agent.clone(), Some("2025-11-25"), r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"crowdsec_rule","arguments":{"kind":"x","name":"a"}}}"#).await;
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

/// An agent that says what it received, for two servers « a » and « b »
pub(super) async fn echo_central(tag: &str, password: bool) -> (std::path::PathBuf, Arc<Central>) {
    async fn echo(req: axum::extract::Request) -> Response {
        let path = req.uri().path().to_string();
        if path.ends_with("/html") {
            return ([(axum::http::header::CONTENT_TYPE, "text/html")], "<script>alert(1)</script>").into_response();
        }
        if path == "/api/ping" {
            return Json(json!({ "api": crate::http::protocol::API, "version": "t" })).into_response();
        }
        let headers: serde_json::Map<String, Value> = req.headers().iter().map(|(k, v)| (k.to_string(), json!(v.to_str().unwrap_or("")))).collect();
        Json(json!({ "path": path, "query": req.uri().query(), "headers": headers })).into_response()
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, Router::new().fallback(echo)).await.unwrap() });
    let (dir, cfg) = crate::infra::caddy::tests::fake(tag);
    let mut ccfg = (*cfg).clone();
    ccfg.servers = ["a", "b"].iter().map(|n| ServerCfg { name: n.to_string(), url: format!("http://{addr}"), token: crate::config::Secret(format!("{AGENT}{n}")) }).collect();
    if password {
        ccfg.auth.user = Some("admin".into());
        ccfg.auth.password = Some("a-long-enough-password".into());
    }
    let auth = crate::central::auth::Auth::new(&ccfg).unwrap();
    let c = Arc::new(Central::new(&ccfg, auth));
    for s in &c.servers {
        c.check(s).await;
    }
    (dir, c)
}

pub(super) async fn body_of(res: Response) -> Value {
    serde_json::from_slice(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap_or_default()
}

#[tokio::test]
async fn relay_headers() {
    let (dir, c) = echo_central("relayhdr", false).await;
    let r = api_router(c.clone()).with_state(c.clone());
    let mut req = HttpRequest::builder()
        .uri("/api/s/b/echo?x=1%2F2")
        .header("cookie", "__Host-csu=secret")
        .header("authorization", "Bearer from-the-page")
        .header("x-csu-user", "forged")
        .header("x-forwarded-for", "1.2.3.4")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(crate::http::protocol::User::named("élise"));
    let v = body_of(r.clone().oneshot(req).await.unwrap()).await;
    let h = &v["headers"];
    assert_eq!(v["path"], "/api/echo");
    assert_eq!(v["query"], "x=1%2F2");
    assert!(h.get("cookie").is_none() && h.get("x-forwarded-for").is_none());
    assert_eq!(h["authorization"], format!("Bearer {AGENT}b"));
    assert_eq!(h["x-csu-user"], crate::util::text::url_encode("élise"));
    // A page from an agent is never served as one
    let res = r.clone().oneshot(HttpRequest::builder().uri("/api/s/a/html").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.headers()["content-type"], "text/plain; charset=utf-8");
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert!(res.headers()["content-security-policy"].to_str().unwrap().contains("sandbox"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn status_token_gate() {
    let (dir, c) = echo_central("statusgate", true).await;
    let (_, kuma) = c.tokens.create("Kuma".into(), crate::central::tokens::Scope::Status, None).unwrap();
    let r = api_router(c.clone()).layer(axum::middleware::from_fn_with_state(c.clone(), crate::central::auth::gate)).with_state(c.clone());
    let auth = format!("Bearer {kuma}");
    let go = |method: &str, path: &str, token: bool| {
        let mut req = HttpRequest::builder().method(method).uri(path).header("host", "localhost").header("x-requested-by", "caddy-sites-ui");
        if token {
            req = req.header("authorization", &auth);
        }
        r.clone().oneshot(req.body(Body::empty()).unwrap())
    };
    assert_eq!(go("GET", "/api/s/a/status", true).await.unwrap().status(), StatusCode::OK);
    assert_eq!(go("GET", "/api/s/a/status", false).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(go("POST", "/api/s/a/status", true).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(go("GET", "/api/s/a/sites", true).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(go("GET", "/api/s/zz/status", true).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(go("GET", "/api/s/a/status/x", true).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    // The history and the backups: the page's session only, whatever the token
    let (_, reader) = c.tokens.create("Claude".into(), crate::central::tokens::Scope::Raw, None).unwrap();
    for (m, path) in [("GET", "/api/backup/log?server=a"), ("GET", "/api/backup/archive?server=a"), ("POST", "/api/backup/restore"), ("GET", "/api/backup/status"), ("GET", "/api/backup/config"), ("PUT", "/api/backup/config"), ("POST", "/api/backup/key"), ("POST", "/api/backup/test"), ("POST", "/api/backup/trust")] {
        assert_eq!(go(m, path, true).await.unwrap().status(), StatusCode::UNAUTHORIZED, "{path}");
        let req = HttpRequest::builder().method(m).uri(path).header("host", "localhost").header("authorization", format!("Bearer {reader}"));
        assert_eq!(r.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::UNAUTHORIZED, "{path}");
    }
    // Several servers: each one's, and the totals
    let res = go("GET", "/api/status", true).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v = body_of(res).await;
    assert!(v["servers"]["a"].is_object() && v["servers"]["b"].is_object() && v["targets_down"].is_u64());
    // A token of one server: its status only, and /api/status is that one's
    let (_, only_b) = c.tokens.create("Kuma b".into(), crate::central::tokens::Scope::Status, Some(vec!["b".into()])).unwrap();
    let go_b = |path: &str| {
        let req = HttpRequest::builder().method("GET").uri(path).header("host", "localhost").header("authorization", format!("Bearer {only_b}"));
        r.clone().oneshot(req.body(Body::empty()).unwrap())
    };
    assert_eq!(go_b("/api/s/a/status").await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(go_b("/api/s/b/status").await.unwrap().status(), StatusCode::OK);
    let res = go_b("/api/status").await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_of(res).await.get("servers").is_none());
    // One no longer in the list: refused
    let (_, gone) = c.tokens.create("old".into(), crate::central::tokens::Scope::Status, Some(vec!["zz".into()])).unwrap();
    let req = HttpRequest::builder().method("GET").uri("/api/status").header("host", "localhost").header("authorization", format!("Bearer {gone}"));
    assert_eq!(r.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Login off (a proxy in front): a token of one server still reads that one only
#[tokio::test]
async fn status_token_login_off() {
    let (dir, c) = echo_central("statusoff", false).await;
    let (_, only_b) = c.tokens.create("Kuma b".into(), crate::central::tokens::Scope::Status, Some(vec!["b".into()])).unwrap();
    let r = api_router(c.clone()).layer(axum::middleware::from_fn_with_state(c.clone(), crate::central::auth::gate)).with_state(c.clone());
    let go = |path: &str, token: Option<&str>| {
        let mut req = HttpRequest::builder().method("GET").uri(path).header("host", "localhost");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        r.clone().oneshot(req.body(Body::empty()).unwrap())
    };
    assert_eq!(go("/api/s/a/status", Some(&only_b)).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    let res = go("/api/status", Some(&only_b)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_of(res).await.get("servers").is_none());
    // Without a token: open, as the rest of the page
    assert!(body_of(go("/api/status", None).await.unwrap()).await["servers"]["a"].is_object());
    // Without a login, a token only reads: none made to write, one already there reads only
    let r2 = api_router(c.clone()).with_state(c.clone());
    let req = HttpRequest::builder().method("POST").uri("/api/tokens").header("host", "localhost").header("content-type", "application/json").header("x-requested-by", "caddy-sites-ui");
    let res = r2.oneshot(req.body(Body::from(r#"{"name":"w","scope":"write"}"#)).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let (_, writer) = c.tokens.create("w".into(), crate::central::tokens::Scope::Raw, None).unwrap();
    let mcp = api_router(c.clone()).route("/mcp", axum::routing::any(crate::central::mcp::handle)).with_state(c.clone());
    let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", format!("Bearer {writer}"));
    let v = body_of(mcp.oneshot(req.body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)).unwrap()).await.unwrap()).await;
    assert!(!v["result"]["tools"].as_array().unwrap().iter().any(|t| t["name"] == "create_site"));
    // MCP: a token whose servers are all gone lists no empty enum
    let (_, gone) = c.tokens.create("old".into(), crate::central::tokens::Scope::Read, Some(vec!["zz".into()])).unwrap();
    let mcp = api_router(c.clone()).route("/mcp", axum::routing::any(crate::central::mcp::handle)).with_state(c.clone());
    let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", format!("Bearer {gone}"));
    let v = body_of(mcp.oneshot(req.body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)).unwrap()).await.unwrap()).await;
    assert!(v["result"]["tools"].as_array().unwrap().iter().all(|t| t["inputSchema"]["properties"]["server"].is_null()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mcp_two_servers() {
    let (dir, c) = echo_central("mcptwo", true).await;
    let (_, t) = c.tokens.create("agent".into(), crate::central::tokens::Scope::Read, None).unwrap();
    let r = api_router(c.clone()).route("/mcp", axum::routing::any(crate::central::mcp::handle)).with_state(c.clone());
    let rpc = |body: String| {
        let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", format!("Bearer {t}")).body(Body::from(body)).unwrap();
        let r = r.clone();
        async move { body_of(r.oneshot(req).await.unwrap()).await }
    };
    let call = |tool: &str, args: Value| json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": tool, "arguments": args } }).to_string();
    let v = rpc(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string()).await;
    let sites = v["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "list_sites").unwrap().clone();
    assert_eq!(sites["inputSchema"]["properties"]["server"]["enum"], json!(["a", "b"]));
    assert!(sites["inputSchema"]["required"].as_array().unwrap().contains(&json!("server")));
    let v = rpc(call("list_sites", json!({}))).await;
    assert!(v["error"]["message"].as_str().unwrap().contains("server attendu"));
    let v = rpc(call("list_sites", json!({ "server": "zz" }))).await;
    assert!(v["error"]["message"].as_str().unwrap().contains("serveur inconnu"));
    let v = rpc(call("nope", json!({}))).await;
    assert!(v["error"]["message"].as_str().unwrap().contains("outil inconnu"));
    let v = rpc(call("list_sites", json!({ "server": "b" }))).await;
    assert_eq!(v["result"]["isError"], false);
    let v = rpc(call("list_servers", json!({}))).await;
    assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("\"b\""));
    // Several servers, with a login: a token that writes names its servers
    let page = |m: &str, uri: String, body: &'static str| {
        let req = HttpRequest::builder().method(m).uri(uri).header("host", "localhost").header("content-type", "application/json").header("x-requested-by", "caddy-sites-ui").body(Body::from(body)).unwrap();
        let r = r.clone();
        async move { r.oneshot(req).await.unwrap().status() }
    };
    {
        assert!(!c.auth.off());
        assert_eq!(page("POST", "/api/tokens".into(), r#"{"name":"w","scope":"write"}"#).await, StatusCode::BAD_REQUEST);
        assert_eq!(page("POST", "/api/tokens".into(), r#"{"name":"w","scope":"write","servers":["a"]}"#).await, StatusCode::OK);
        let (id, _) = c.tokens.create("r".into(), crate::central::tokens::Scope::Read, None).unwrap();
        assert_eq!(page("PUT", format!("/api/tokens/{id}"), r#"{"scope":"raw"}"#).await, StatusCode::BAD_REQUEST);
        assert_eq!(page("PUT", format!("/api/tokens/{id}"), r#"{"scope":"raw","servers":["b"]}"#).await, StatusCode::OK);
    }
    // A token of server b: only b listed and used, without naming it
    let (_, tb) = c.tokens.create("agent b".into(), crate::central::tokens::Scope::Read, Some(vec!["b".into()])).unwrap();
    let rpc_b = |body: String| {
        let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", format!("Bearer {tb}")).body(Body::from(body)).unwrap();
        let r = r.clone();
        async move { body_of(r.oneshot(req).await.unwrap()).await }
    };
    let v = rpc_b(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string()).await;
    let sites = v["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "list_sites").unwrap().clone();
    assert_eq!(sites["inputSchema"]["properties"]["server"]["enum"], json!(["b"]));
    assert!(!sites["inputSchema"]["required"].as_array().unwrap().contains(&json!("server")));
    let v = rpc_b(call("list_sites", json!({ "server": "a" }))).await;
    assert!(v["error"]["message"].as_str().unwrap().contains("serveur inconnu"));
    assert_eq!(rpc_b(call("list_sites", json!({}))).await["result"]["isError"], false);
    let text = rpc_b(call("list_servers", json!({}))).await["result"]["content"][0]["text"].as_str().unwrap().to_string();
    assert!(text.contains("\"b\"") && !text.contains("\"a\""));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A change relayed to an agent: read before and after, committed under
/// its author; what changed by hand in between, apart
#[tokio::test]
async fn changes_backed_up() {
    let (dir, r, c, stop) = central_state("backedup").await;
    c.backup.start();
    for _ in 0..100 {
        if c.backup.git_ok.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(c.backup.covers(&c.servers[0]), "git or the agent's backup missing");
    let create = |name: &str| {
        let body = serde_json::json!({ "name": name, "raw": format!("{name}.example {{\n\trespond ok\n}}\n") }).to_string();
        let mut req = HttpRequest::builder().method("POST").uri("/api/s/local/sites").header("x-requested-by", "caddy-sites-ui").header("content-type", "application/json").body(Body::from(body)).unwrap();
        req.extensions_mut().insert(crate::http::protocol::User::named("élise"));
        let r = r.clone();
        async move { r.oneshot(req).await.unwrap().status() }
    };
    assert_eq!(create("one").await, StatusCode::OK);
    std::fs::write(dir.join("sites/hand.caddy"), "hand.example {\n}\n").unwrap();
    assert_eq!(create("two").await, StatusCode::OK);
    // A preview changes nothing
    let (s, _) = json_of(&r, "POST", "/api/s/local/render").await;
    assert_ne!(s, StatusCode::INTERNAL_SERVER_ERROR);
    // Never relayed: the central's own
    let (s, _) = json_of(&r, "POST", "/api/s/local/backup/restore").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    c.backup.sync().await;
    let repo = c.backup.repo();
    let log = crate::central::backup::git::git(&repo.env, &repo.path, &["log", "--format=%an: %s"], crate::central::backup::git::LOCAL).await.unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), ["élise: Nouveau site", "caddy-sites-ui: Modification hors de la page", "élise: Nouveau site", "caddy-sites-ui: État initial"]);
    assert!(repo.path.join("local/sites/two.caddy").is_file() && repo.path.join("local/sites/hand.caddy").is_file());
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The history of a server through the central's API: versions, contents,
/// diffs, an archive, a file restored then the whole server; and MCP's tool
#[tokio::test]
#[allow(clippy::many_single_char_names)] // answers read one after the other
async fn history_and_restore() {
    use serde_json::json;
    let (dir, r, c, stop) = central_state("restore").await;
    c.backup.start();
    for _ in 0..100 {
        if c.backup.git_ok.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let call = |method: &str, path: &str, body: Value| {
        let mut req = HttpRequest::builder().method(method).uri(path).header("x-requested-by", "caddy-sites-ui").header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(crate::http::protocol::User::named("élise"));
        let r = r.clone();
        async move {
            let res = r.oneshot(req).await.unwrap();
            let s = res.status();
            let b = axum::body::to_bytes(res.into_body(), 1 << 24).await.unwrap();
            (s, serde_json::from_slice::<Value>(&b).unwrap_or_else(|_| json!({ "raw": b.to_vec() })))
        }
    };
    let site = |text: &str| json!({ "name": "one", "raw": format!("one.example {{\n\trespond {text}\n}}\n") });
    assert_eq!(call("POST", "/api/s/local/sites", site("first")).await.0, StatusCode::OK);
    assert_eq!(call("PUT", "/api/s/local/sites/one", site("second")).await.0, StatusCode::OK);
    c.backup.sync().await;

    let (s, v) = call("GET", "/api/backup/log?server=local", json!(null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let messages: Vec<&str> = v["entries"].as_array().unwrap().iter().map(|e| e["message"].as_str().unwrap()).collect();
    assert_eq!(messages, ["Site one modifié", "Nouveau site", "État initial"]);
    let sha = |i: usize| v["entries"][i]["sha"].as_str().unwrap().to_string();
    let (first, initial) = (sha(1), sha(2));
    let (_, f) = call("GET", "/api/backup/files?server=local", json!(null)).await;
    assert!(f["files"].as_array().unwrap().iter().any(|x| x["file"] == "sites/one.caddy" && x["versions"] == 2 && x["deleted"] == false), "{f}");
    let (_, l) = call("GET", "/api/backup/log?server=local&path=sites/one.caddy", json!(null)).await;
    assert_eq!(l["entries"].as_array().unwrap().len(), 2);
    let (s, t) = call("GET", &format!("/api/backup/file?server=local&sha={first}&path=sites/one.caddy"), json!(null)).await;
    assert!(s == StatusCode::OK && t["text"].as_str().unwrap().contains("respond first"), "{t}");
    let (_, d) = call("GET", &format!("/api/backup/diff?server=local&sha={first}&path=sites/one.caddy&against=current"), json!(null)).await;
    assert!(d["diff"].as_str().unwrap().contains("-\trespond second\n+\trespond first"), "{d}");
    let (_, d) = call("GET", &format!("/api/backup/diff?server=local&sha={first}"), json!(null)).await;
    assert!(d["diff"].as_str().unwrap().contains("+++ b/sites/one.caddy"), "{d}");
    // Refused: unknown version, a path out of the folder, layer4 alone
    assert_eq!(call("GET", &format!("/api/backup/file?server=local&sha={}&path=Caddyfile", "0".repeat(40)), json!(null)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call("GET", &format!("/api/backup/file?server=local&sha={first}&path=../x"), json!(null)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call("POST", "/api/backup/restore", json!({ "server": "local", "sha": first, "path": "layer4.caddy" })).await.0, StatusCode::BAD_REQUEST);

    // One file back
    let ask = json!({ "server": "local", "sha": first, "path": "sites/one.caddy" });
    let (_, p) = call("POST", "/api/backup/restore/preview", ask.clone()).await;
    assert_eq!(p["files"]["write"], json!(["sites/one.caddy"]), "{p}");
    let (s, v) = call("POST", "/api/backup/restore", ask).await;
    assert!(s == StatusCode::OK && v["commit_error"].is_null(), "{v}");
    assert!(std::fs::read_to_string(dir.join("sites/one.caddy")).unwrap().contains("respond first"));
    let (_, v) = call("GET", "/api/backup/log?server=local", json!(null)).await;
    assert_eq!(v["entries"][0]["message"], format!("Restauration de {} (sites/one.caddy)", &first[..7]));
    assert_eq!(v["entries"][0]["author"], "élise");

    // Disabled: its enabled version back takes the disabled file away
    assert_eq!(call("POST", "/api/s/local/sites/one/toggle", json!({ "enabled": false })).await.0, StatusCode::OK);
    c.backup.sync().await;
    let (_, l) = call("GET", "/api/backup/log?server=local&path=sites/one.caddy", json!(null)).await;
    assert_eq!((&l["entries"][0]["off"], &l["entries"][1]["off"]), (&json!(true), &json!(false)), "{l}");
    let (s, v) = call("POST", "/api/backup/restore", json!({ "server": "local", "sha": first, "path": "sites/one.caddy.off" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(dir.join("sites/one.caddy").exists() && !dir.join("sites/one.caddy.off").exists());
    assert_eq!(call("POST", "/api/s/local/sites/one/toggle", json!({ "enabled": false })).await.0, StatusCode::OK);

    // Read only: shown, never applied; an agent too old: refused with its code
    let ask = json!({ "server": "local", "sha": initial });
    c.servers[0].seen.writing().read_only = true;
    let (_, p) = call("POST", "/api/backup/restore/preview", ask.clone()).await;
    assert_eq!(p["read_only"], true, "{p}");
    assert_eq!(call("POST", "/api/backup/restore", ask.clone()).await.0, StatusCode::FORBIDDEN);
    c.servers[0].seen.writing().read_only = false;
    c.servers[0].seen.writing().backup = false;
    let (s, v) = call("POST", "/api/backup/restore/preview", ask.clone()).await;
    assert_eq!((s, &v["code"]), (StatusCode::CONFLICT, &json!("agent_outdated")), "{v}");
    c.servers[0].seen.writing().backup = true;
    // A restore running: another one waits its turn
    let held = c.backup.restoring("local").unwrap();
    let (s, v) = call("POST", "/api/backup/restore", ask).await;
    assert_eq!((s, &v["code"]), (StatusCode::CONFLICT, &json!("restoring")), "{v}");
    drop(held);

    // The whole server as it first was: the site goes
    let (s, v) = call("POST", "/api/backup/restore", json!({ "server": "local", "sha": initial, "delete_added": false })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(dir.join("sites/one.caddy.off").exists(), "kept without delete_added");
    let (s, v) = call("POST", "/api/backup/restore", json!({ "server": "local", "sha": initial, "delete_added": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!dir.join("sites/one.caddy.off").exists() && !dir.join("sites/one.caddy").exists());
    let (_, f) = call("GET", "/api/backup/files?server=local", json!(null)).await;
    assert!(f["files"].as_array().unwrap().iter().any(|x| x["file"] == "sites/one.caddy" && x["deleted"] == true), "{f}");

    // The archive of a version
    let req = HttpRequest::builder().uri(format!("/api/backup/archive?server=local&sha={initial}")).body(Body::empty()).unwrap();
    let res = r.clone().oneshot(req).await.unwrap();
    assert_eq!(res.headers()["content-type"], "application/gzip");
    let b = axum::body::to_bytes(res.into_body(), 1 << 24).await.unwrap();
    assert_eq!(&b[..2], &[0x1f, 0x8b]);

    // MCP: the files with a history, the versions of one
    let (_, v) = call("POST", "/api/tokens", json!({ "name": "Claude", "scope": "read" })).await;
    let token = v["token"].as_str().unwrap().to_string();
    let mcp = |args: Value| {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "history", "arguments": args } }).to_string();
        let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("accept", "application/json, text/event-stream").header("authorization", format!("Bearer {token}")).body(Body::from(body)).unwrap();
        let r = r.clone();
        async move { String::from_utf8(axum::body::to_bytes(r.oneshot(req).await.unwrap().into_body(), 1 << 20).await.unwrap().to_vec()).unwrap() }
    };
    let out = mcp(json!({})).await;
    assert!(out.contains("sites/one.caddy") && out.contains("versions"), "{out}");
    let out = mcp(json!({ "file": "sites/one.caddy" })).await;
    assert!(out.contains("Restauration de") && out.contains("Nouveau site"), "{out}");
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(&dir);
}

async fn backups_started(c: &Central) {
    for _ in 0..100 {
        if c.backup.git_ok.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("git missing");
}

/// The forge set: pushed to when empty; its history taken in place of this
/// one only when asked; secrets never given back
#[tokio::test]
async fn forge_settings() {
    use crate::central::backup::{git::Mode, Pending};
    use crate::util::sync::Locked;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    let call = |r: &Router, method: &str, path: &str, body: Value| {
        let req = HttpRequest::builder().method(method).uri(path).header("x-requested-by", "caddy-sites-ui").header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
        let r = r.clone();
        async move {
            let res = r.oneshot(req).await.unwrap();
            let s = res.status();
            (s, serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap_or_default())
        }
    };
    let site = |name: &str| json!({ "name": name, "raw": format!("{name}.example {{\n\trespond ok\n}}\n") });
    let (dir, r, c, stop) = central_state("forge1").await;
    c.backup.start();
    backups_started(&c).await;
    assert_eq!(call(&r, "POST", "/api/s/local/sites", site("one")).await.0, StatusCode::OK);
    c.backup.sync().await;
    let bare = dir.with_extension("forge.git");
    let _ = std::fs::remove_dir_all(&bare);
    assert!(std::process::Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&bare).status().unwrap().success());
    let url = format!("file://{}", bare.display());

    let (_, v) = call(&r, "GET", "/api/backup/config", json!(null)).await;
    assert_eq!((&v["token_set"], &v["url"], &v["branch"]), (&json!(false), &json!(""), &json!("main")), "{v}");
    let (s, v) = call(&r, "POST", "/api/backup/key", json!(null)).await;
    assert!(s == StatusCode::OK && v["public_key"].as_str().unwrap().starts_with("ssh-ed25519 "), "{v}");
    assert_eq!(call(&r, "POST", "/api/backup/trust", json!({ "url": "git@forge.example:a.git", "fingerprints": [] })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&r, "PUT", "/api/backup/config", json!({ "url": url, "token": "a\nb" })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&r, "PUT", "/api/backup/config", json!({ "url": url, "branch": "-x" })).await.0, StatusCode::BAD_REQUEST);
    // An empty forge: the local history pushed there
    let (s, v) = call(&r, "PUT", "/api/backup/config", json!({ "url": url, "token": "secret-for-test" })).await;
    assert!(s == StatusCode::OK && v["push_error"] == "", "{v}");
    let (_, v) = call(&r, "GET", "/api/backup/config", json!(null)).await;
    assert!(v["token_set"] == true && v["url"] == url && !v.to_string().contains("secret-for-test"), "{v}");
    let (_, st) = call(&r, "GET", "/api/backup/status", json!(null)).await;
    assert!(st["forge"] == true && st["unpushed"] == 0 && st["pushed"].as_i64().unwrap() > 0, "{st}");
    let pushed = std::process::Command::new("git").args(["--git-dir", bare.to_str().unwrap(), "rev-list", "--count", "main"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&pushed.stdout).trim(), "2");

    // Another central, its own history: the forge's branch is there
    let (dir2, r2, c2, stop2) = central_state("forge2").await;
    c2.backup.start();
    backups_started(&c2).await;
    assert_eq!(call(&r2, "POST", "/api/s/local/sites", site("two")).await.0, StatusCode::OK);
    c2.backup.sync().await;
    let (s, v) = call(&r2, "PUT", "/api/backup/config", json!({ "url": url, "token": "not-kept" })).await;
    assert_eq!((s, &v["code"], &v["data"]["unpushed"]), (StatusCode::CONFLICT, &json!("remote_not_empty"), &json!(2)), "{v}");
    assert_eq!(c2.backup.settings.reading().url, "", "nothing kept when refused");
    assert!(!c2.backup.dir.join("token").exists() && !c2.backup.dir.join("token.new").exists());
    let (s, v) = call(&r2, "PUT", "/api/backup/config", json!({ "url": url, "adopt_remote": true })).await;
    assert!(s == StatusCode::OK && v["adopted"] == true, "{v}");
    let repo = c2.backup.repo();
    let log = crate::central::backup::git::git(&repo.env, &repo.path, &["log", "--format=%s"], crate::central::backup::git::LOCAL).await.unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), ["Modification hors de la page", "Nouveau site", "État initial"]);
    // Forge taken away: the history stays here
    let (s, _) = call(&r2, "PUT", "/api/backup/config", json!({ "url": "" })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(c2.backup.repo().commits().await, 3);
    // Another branch, no forge: the local one renamed
    assert_eq!(call(&r2, "PUT", "/api/backup/config", json!({ "url": "", "branch": "conf" })).await.0, StatusCode::OK);
    let head = crate::central::backup::git::git(&repo.env, &repo.path, &["symbolic-ref", "--short", "HEAD"], crate::central::backup::git::LOCAL).await.unwrap();
    assert_eq!(head.trim(), "conf");
    // A second, empty forge: the history pushed there, on its branch
    let bare2 = dir2.with_extension("forge2.git");
    let _ = std::fs::remove_dir_all(&bare2);
    assert!(std::process::Command::new("git").args(["init", "-q", "--bare"]).arg(&bare2).status().unwrap().success());
    let (s, v) = call(&r2, "PUT", "/api/backup/config", json!({ "url": format!("file://{}", bare2.display()) })).await;
    assert!(s == StatusCode::OK && v["push_error"] == "", "{v}");
    let pushed = std::process::Command::new("git").args(["--git-dir", bare2.to_str().unwrap(), "rev-list", "--count", "conf"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&pushed.stdout).trim(), "3");

    // Refused or failed: the secrets in use stay as they were
    let token = c.backup.dir.join("token");
    let (s, _) = call(&r, "PUT", "/api/backup/config", json!({ "url": format!("file://{}", dir.join("nowhere.git").display()), "token": "other" })).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!(std::fs::read_to_string(&token).unwrap(), "secret-for-test");
    assert!(!c.backup.dir.join("token.new").exists() && c.backup.settings.reading().url == url);
    // A test with another token: tried apart, nothing in use changed
    let (s, v) = call(&r, "POST", "/api/backup/test", json!({ "url": url, "token": "try" })).await;
    assert!(s == StatusCode::OK && v["ok"] == true && v["branch_exists"] == true, "{v}");
    assert_eq!(std::fs::read_to_string(&token).unwrap(), "secret-for-test");
    assert!(std::fs::read_dir(&c.backup.dir).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with("token.")));
    for bad in [json!({ "url": url, "email": "a b" }), json!({ "url": url, "name": " " }), json!({ "url": url, "https_user": "a:b" }), json!({ "url": url, "ca": "nope" }), json!({ "url": url, "token": "ok", "ca": "nope" })] {
        assert_eq!(call(&r, "PUT", "/api/backup/config", bad.clone()).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(std::fs::read_to_string(&token).unwrap(), "secret-for-test");
    // An authority pasted, then taken away; the token too
    let ca = include_str!("backup/testdata/ca.pem");
    let fp = "50:9E:50:7B:79:62:B3:9B:E9:E8:C2:E0:6E:2D:54:3B:BA:0B:DF:FD:40:9A:A4:9E:51:E2:AF:6F:A7:BD:27:48";
    assert_eq!(call(&r, "PUT", "/api/backup/config", json!({ "url": url, "ca": ca })).await.0, StatusCode::OK);
    assert_eq!(call(&r, "GET", "/api/backup/config", json!(null)).await.1["ca"], json!([fp]));
    assert_eq!(call(&r, "PUT", "/api/backup/config", json!({ "url": url, "ca": "", "token": "" })).await.0, StatusCode::OK);
    let (_, v) = call(&r, "GET", "/api/backup/config", json!(null)).await;
    assert_eq!((&v["ca"], &v["token_set"]), (&json!([]), &json!(false)));

    // Trusting what a test showed, and that only
    let cand = || {
        let der = x509_parser::pem::parse_x509_pem(ca.as_bytes()).unwrap().1.contents;
        crate::central::backup::tls::authority(&[der]).unwrap()
    };
    let shown = |mode, host: &str, p| {
        c.backup.pending.locked().insert((mode, host.to_string()), (std::time::Instant::now(), p));
    };
    let https = "https://forge.example/a.git";
    shown(Mode::Https, "forge.example", Pending::Https(cand()));
    assert_eq!(call(&r, "POST", "/api/backup/trust", json!({ "url": https, "fingerprints": ["AA"] })).await.0, StatusCode::BAD_REQUEST);
    // Used once: test again
    assert_eq!(call(&r, "POST", "/api/backup/trust", json!({ "url": https, "fingerprints": [fp] })).await.0, StatusCode::BAD_REQUEST);
    shown(Mode::Https, "forge.example", Pending::Https(cand()));
    // Not what was shown for SSH
    assert_eq!(call(&r, "POST", "/api/backup/trust", json!({ "url": "git@forge.example:a.git", "fingerprints": [fp] })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&r, "POST", "/api/backup/trust", json!({ "url": https, "fingerprints": [] })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&r, "POST", "/api/backup/trust", json!({ "url": https, "fingerprints": [fp] })).await.0, StatusCode::OK);
    // Apart until saved: the forge in use keeps its authority
    assert_eq!(std::fs::metadata(c.backup.dir.join("ca.pinned.pem")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!c.backup.dir.join("ca.pem").exists());
    let (_, v) = call(&r, "GET", "/api/backup/config", json!(null)).await;
    assert_eq!((v["ca"].as_array().map(Vec::len), v["ca_pinned"].as_array().map(Vec::len)), (Some(0), Some(1)));
    let line = "forge.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICl7K4/aw6fzfMzGLZc8aMppMvtK2A2qaiQKexYLZW6Q\n";
    let fp_ssh = json!(["ssh-ed25519 SHA256:0/cdbPZ5zQsbnpR0aB9iKCFJTRVflQGNlEpsOeYl0fI"]);
    // Keys replacing others: their replacement confirmed too, kept until then
    shown(Mode::Ssh, "forge.example", Pending::Ssh { lines: line.into(), changed: true });
    let (s, v) = call(&r, "POST", "/api/backup/trust", json!({ "url": "git@forge.example:a.git", "fingerprints": fp_ssh })).await;
    assert_eq!((s, &v["code"]), (StatusCode::BAD_REQUEST, &json!("confirm")), "{v}");
    assert!(!std::fs::read_to_string(c.backup.dir.join("known_hosts")).unwrap_or_default().contains("forge.example"));
    let (s, v) = call(&r, "POST", "/api/backup/trust", json!({ "url": "git@forge.example:a.git", "fingerprints": fp_ssh, "confirmed": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    shown(Mode::Ssh, "forge.example", Pending::Ssh { lines: line.into(), changed: false });
    let (s, v) = call(&r, "POST", "/api/backup/trust", json!({ "url": "git@forge.example:a.git", "fingerprints": fp_ssh })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&r, "GET", "/api/backup/config", json!(null)).await;
    assert_eq!(v["known_hosts"], json!([{ "host": "forge.example", "fingerprint": "ssh-ed25519 SHA256:0/cdbPZ5zQsbnpR0aB9iKCFJTRVflQGNlEpsOeYl0fI" }]));
    assert_eq!(std::fs::metadata(c.backup.dir.join("known_hosts")).unwrap().permissions().mode() & 0o777, 0o600);

    let _ = (stop.send(()), stop2.send(()));
    for d in [dir, dir2, bare, bare2] {
        let _ = std::fs::remove_dir_all(d);
    }
}
