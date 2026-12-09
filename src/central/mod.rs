//! MODE=central: the page, the login, the tokens and the MCP server. It
//! touches no Caddy itself: every server, its own machine's included, is
//! driven through its agent (MODE=agent), reached at /api/s/<server>/… .
//!
//! The agents are listed in SERVERS, each with its token; they are asked
//! every few seconds whether they answer, and in which version.

mod mux;
mod proxy;
mod tokens;

use crate::config::{Config, ServerCfg};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, put};
use axum::{Json, Router};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::util::sync::ReadWrite;

/// Seconds between two checks of the agents
const CHECK_EVERY: u64 = 15;
/// An agent seen down is checked again this often
const RETRY_DOWN: Duration = Duration::from_secs(3);
/// Nothing runs in the background: the agents are checked while the page,
/// MCP or a monitoring tool was used this recently, or a stream is open
const IN_USE: u64 = 60;

pub type HttpClient = Client<HttpConnector, axum::body::Body>;

/// What the central knows of an agent from its last check
#[derive(Clone, Default)]
pub struct Seen {
    pub online: bool,
    pub version: String,
    /// The agent's protocol is another one: requests refused
    pub incompatible: bool,
    pub error: String,
    /// Seconds
    pub last_ok: u64,
    /// AGENT_READONLY on the agent: the page offers no change there
    pub read_only: bool,
    /// When it was last checked (none: never)
    pub checked: Option<std::time::Instant>,
}

pub struct Server {
    pub cfg: ServerCfg,
    pub seen: RwLock<Seen>,
    /// Told when the agent is seen back: its streams open again at once
    pub back: tokio::sync::Notify,
}

/// What uses the central: when last, and the streams open
#[derive(Default)]
pub struct Use {
    last: std::sync::atomic::AtomicU64,
    open: std::sync::atomic::AtomicUsize,
    wake: tokio::sync::Notify,
    /// One check of the agents at a time when a request finds them not checked lately
    fresh: tokio::sync::Mutex<()>,
}

/// A stream open: the central in use as long as it lasts
pub struct Open(Arc<Central>);

impl Open {
    pub fn new(c: &Arc<Central>) -> Open {
        c.used.open.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        c.touch();
        Open(c.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.used.open.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        self.0.touch();
    }
}

pub struct Central {
    /// Login: none, a password, or OIDC
    pub auth: crate::auth::Auth,
    /// Tokens of the MCP server and of /api/status
    pub tokens: crate::tokens::Store,
    /// MCP tools called
    pub mcp_log: crate::mcplog::Log,
    pub servers: Vec<Arc<Server>>,
    pub client: HttpClient,
    /// Set when the server stops: the live streams end
    pub closing: tokio::sync::watch::Sender<bool>,
    pub used: Use,
}

impl Central {
    pub fn new(cfg: Arc<Config>, auth: crate::auth::Auth) -> Central {
        let mut http = HttpConnector::new();
        http.set_connect_timeout(Some(Duration::from_secs(3)));
        http.set_nodelay(true);
        // A tailnet link gone silent is found out, not waited on
        http.set_keepalive(Some(Duration::from_secs(30)));
        let client = Client::builder(TokioExecutor::new()).pool_idle_timeout(Duration::from_secs(60)).build(http);
        Central {
            tokens: crate::tokens::Store::load(&cfg),
            mcp_log: crate::mcplog::Log::load(&cfg.state_dir),
            servers: cfg.servers.iter().map(|s| Arc::new(Server { cfg: s.clone(), seen: RwLock::new(Seen::default()), back: tokio::sync::Notify::new() })).collect(),
            auth,
            client,
            closing: tokio::sync::watch::Sender::new(false),
            used: Use::default(),
        }
    }

    /// A request: the checks go on (or start again)
    pub fn touch(&self) {
        self.used.last.store(crate::util::time::now_secs(), std::sync::atomic::Ordering::Relaxed);
        self.used.wake.notify_one();
    }

    fn in_use(&self) -> bool {
        self.used.open.load(std::sync::atomic::Ordering::Relaxed) > 0 || crate::util::time::now_secs().saturating_sub(self.used.last.load(std::sync::atomic::Ordering::Relaxed)) < IN_USE
    }

    /// The agents not checked lately (nobody used the central), checked
    /// before a request relies on what is known of them
    pub async fn fresh(&self, quiet: bool, only: Option<&str>) {
        let stale = |s: &Server| {
            let seen = s.seen.reading();
            // One seen down is checked again sooner, as by the loop
            let limit = if seen.online { Duration::from_secs(2 * CHECK_EVERY) } else { RETRY_DOWN };
            only.is_none_or(|n| n == s.cfg.name) && (quiet || seen.checked.is_none_or(|t| t.elapsed() > limit))
        };
        if !self.servers.iter().any(|s| stale(s)) {
            return;
        }
        let _one = self.used.fresh.lock().await;
        futures_util::future::join_all(self.servers.iter().filter(|s| stale(s)).map(|s| self.check(s))).await;
    }

    pub fn server(&self, name: &str) -> Option<&Arc<Server>> {
        self.servers.iter().find(|s| s.cfg.name == name)
    }

    /// Asks an agent whether it answers, and its version
    pub async fn check(&self, s: &Server) {
        let res = proxy::get_json(self, s, "/api/ping", Duration::from_secs(5)).await;
        let mut seen = s.seen.writing();
        let was = seen.online;
        match res {
            Ok(v) => {
                let api = v["api"].as_u64().unwrap_or(0);
                // Shown and given to MCP agents: a version, nothing an agent taken over could write in
                seen.version = v["version"].as_str().filter(|x| x.len() <= 32 && x.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))).unwrap_or("?").to_string();
                seen.incompatible = api != u64::from(crate::http::protocol::API);
                seen.read_only = v["read_only"].as_bool().unwrap_or(false);
                // An agent named otherwise: addresses swapped, said once
                if let Some(other) = v["server"].as_str().filter(|n| !n.is_empty() && *n != s.cfg.name) {
                    if seen.last_ok == 0 {
                        eprintln!("central: {} answers as « {} » (AGENT_NAME): SERVERS swapped?", s.cfg.name, crate::util::text::loggable(other));
                    }
                }
                seen.online = !seen.incompatible;
                seen.error = if seen.incompatible { format!("version incompatible : agent {} (protocole {api}), central {} (protocole {})", seen.version, env!("CARGO_PKG_VERSION"), crate::http::protocol::API) } else { String::new() };
                seen.last_ok = crate::util::time::now_secs();
            }
            Err(e) => {
                seen.incompatible = false;
                if seen.online || seen.error != e {
                    eprintln!("central: {} unreachable: {e}", s.cfg.name);
                }
                seen.online = false;
                seen.error = e;
            }
        }
        seen.checked = Some(std::time::Instant::now());
        let back = seen.online && !was;
        drop(seen);
        if back {
            s.back.notify_waiters();
        }
    }

    /// The agents' checks, all at once
    pub fn spawn_checks(self: &Arc<Self>) {
        let c = self.clone();
        tokio::spawn(async move {
            // Every CHECK_EVERY; one seen down every RETRY_DOWN, so that an agent
            // starting after the central (or back up) is used within seconds
            let mut tick = tokio::time::interval(RETRY_DOWN);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                // Nobody uses the central: no checks until somebody does
                while !c.in_use() {
                    c.used.wake.notified().await;
                }
                // From when each was last checked, by this loop or before a request
                let due: Vec<usize> = (0..c.servers.len())
                    .filter(|&i| {
                        let seen = c.servers[i].seen.reading();
                        let every = if seen.online { Duration::from_secs(CHECK_EVERY) } else { RETRY_DOWN };
                        seen.checked.is_none_or(|t| t.elapsed() + Duration::from_millis(500) >= every)
                    })
                    .collect();
                futures_util::future::join_all(due.iter().map(|&i| c.check(&c.servers[i]))).await;
            }
        });
    }
}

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
    let grant = req.extensions().get::<crate::tokens::Grant>().cloned();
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
        .route("/api/mcp", get(tokens::mcp))
        .route("/api/mcp/log", get(tokens::mcp_log))
        .route("/api/tokens", get(tokens::list).post(tokens::create))
        .route("/api/tokens/{id}", put(tokens::edit).delete(tokens::revoke))
        .route("/api/tokens/env/{var}", put(tokens::env))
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    const AGENT: &str = "agent-token-0123456789abcdef0123456789";

    /// An agent on a port of its own (stopped with the sender), and the
    /// central in front of it, server « local »
    /// AGENT_READONLY: reads and previews answered, every change refused
    #[tokio::test]
    async fn agent_read_only() {
        let (dir, cfg) = crate::caddy::tests::fake("agentro");
        let mut acfg = (*cfg).clone();
        acfg.agent_token = Some(crate::config::Secret(AGENT.into()));
        acfg.agent_read_only = true;
        let acfg = Arc::new(acfg);
        let geo = Arc::new(crate::geo::Geo::new(None));
        let logs = Arc::new(crate::logs::Logs::new(acfg.clone(), geo.clone()));
        let app = Arc::new(crate::app::App::new(acfg, logs, geo));
        let r = crate::agent::router(app);
        let send = |m: &str, uri: &str| {
            let req = HttpRequest::builder().method(m).uri(uri).header("host", "localhost").header("authorization", format!("Bearer {AGENT}")).header("x-requested-by", "caddy-sites-ui").header("content-type", "application/json").body(Body::from("{}")).unwrap();
            let r = r.clone();
            async move { r.oneshot(req).await.unwrap() }
        };
        let ping = body_of(send("GET", "/api/ping").await).await;
        assert_eq!(ping["read_only"], true);
        assert_eq!(send("POST", "/api/reload").await.status(), StatusCode::FORBIDDEN);
        assert_eq!(send("DELETE", "/api/sites/x").await.status(), StatusCode::FORBIDDEN);
        assert_ne!(send("POST", "/api/render").await.status(), StatusCode::FORBIDDEN);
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

    async fn central_state(tag: &str) -> (std::path::PathBuf, Router, Arc<Central>, tokio::sync::oneshot::Sender<()>) {
        let (dir, cfg) = crate::caddy::tests::fake(tag);
        let mut acfg = (*cfg).clone();
        acfg.agent_token = Some(crate::config::Secret(AGENT.into()));
        let acfg = Arc::new(acfg);
        let geo = Arc::new(crate::geo::Geo::new(None));
        let logs = Arc::new(crate::logs::Logs::new(acfg.clone(), geo.clone()));
        let app = Arc::new(crate::app::App::new(acfg, logs, geo));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let agent = crate::agent::router(app);
        tokio::spawn(async move {
            axum::serve(listener, agent).with_graceful_shutdown(async { let _ = stopped.await; }).await.unwrap();
        });
        let mut ccfg = (*cfg).clone();
        ccfg.servers = vec![ServerCfg { name: "local".into(), url: format!("http://{addr}"), token: crate::config::Secret(AGENT.into()) }];
        let auth = crate::auth::Auth::new(&ccfg).unwrap();
        let c = Arc::new(Central::new(Arc::new(ccfg), auth));
        c.check(&c.servers[0]).await;
        let r = api_router(c.clone()).route("/mcp", axum::routing::any(crate::mcp::handle)).with_state(c.clone());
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

    async fn send(r: &Router, method: &str, path: &str, headers: &[(&str, &str)]) -> StatusCode {
        let mut req = HttpRequest::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let body = if method == "GET" { Body::empty() } else { Body::from("{}") };
        r.clone().oneshot(req.header("content-type", "application/json").body(body).unwrap()).await.unwrap().status()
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
        let (dir, cfg) = crate::caddy::tests::fake("agentgate");
        let mut acfg = (*cfg).clone();
        acfg.agent_token = Some(crate::config::Secret(AGENT.into()));
        let acfg = Arc::new(acfg);
        let geo = Arc::new(crate::geo::Geo::new(None));
        let logs = Arc::new(crate::logs::Logs::new(acfg.clone(), geo.clone()));
        let r = crate::agent::router(Arc::new(crate::app::App::new(acfg, logs, geo)));
        let bearer = format!("Bearer {AGENT}");
        assert_eq!(send(&r, "GET", "/healthz", &[]).await, StatusCode::OK);
        assert_eq!(send(&r, "GET", "/api/sites", &[]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/api/sites", &[("authorization", "Bearer nope")]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/api/sites", &[("authorization", &format!("Bearer {}x", AGENT))]).await, StatusCode::UNAUTHORIZED);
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
        let mut bad = Central::new(Arc::new((*crate::caddy::tests::fake("relay-bad").1).clone()), crate::auth::Auth::new(&crate::caddy::tests::fake("relay-bad2").1).unwrap());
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
        for d in [dir, crate::caddy::tests::fake("relay-bad").0, crate::caddy::tests::fake("relay-bad2").0] {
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
        assert!(crate::auth::status_bearer(&state.tokens, &bearer(&kuma)).is_some() && !crate::auth::status_bearer(&state.tokens, &bearer("nope")).is_some());
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::NOT_FOUND);
        let (_, v) = call("POST", "/api/tokens", r#"{"name":"Claude","scope":"read"}"#, false).await;
        let agent = v["token"].as_str().unwrap().to_string();
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", "Bearer nope")]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&agent))]).await, StatusCode::BAD_REQUEST);
        assert!(crate::auth::status_bearer(&state.tokens, &bearer(&agent)).is_some());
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
        assert!(!v.to_string().contains(&kuma) && v["mcp_on"] == true && v["tokens"][1]["used"].is_u64());
        // Shown once, at its making: never again
        assert_ne!(call("GET", &format!("/api/tokens/{kuma_id}/secret"), "", false).await.0, StatusCode::OK);
        assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"name":"Uptime","scope":"read"}"#, false).await.0, StatusCode::OK);
        assert_eq!(send(&r, "POST", "/mcp", &[("authorization", &auth(&kuma))]).await, StatusCode::BAD_REQUEST);
        assert_eq!(call("PUT", "/api/tokens/nope", r#"{"scope":"read"}"#, false).await.0, StatusCode::NOT_FOUND);
        // Servers: known names, one at least; null for all; left out, unchanged
        assert_eq!(call("POST", "/api/tokens", r#"{"name":"x","scope":"read","servers":["zz"]}"#, false).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call("POST", "/api/tokens", r#"{"name":"x","scope":"read","servers":[]}"#, false).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"servers":["local","local"]}"#, false).await.0, StatusCode::OK);
        assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"name":"Uptime"}"#, false).await.0, StatusCode::OK);
        let (_, v) = call("GET", "/api/tokens", "", false).await;
        assert_eq!(v["tokens"][0]["servers"], json!(["local"]));
        assert_eq!(call("PUT", &format!("/api/tokens/{kuma_id}"), r#"{"servers":null}"#, false).await.0, StatusCode::OK);
        assert!(call("GET", "/api/tokens", "", false).await.1["tokens"][0]["servers"].is_null());
        assert_eq!(call("DELETE", &format!("/api/tokens/{kuma_id}"), "", false).await.0, StatusCode::OK);
        assert!(!crate::auth::status_bearer(&state.tokens, &bearer(&kuma)).is_some());
        assert_eq!(call("PUT", "/api/tokens/env/MCP_TOKEN", r#"{"off":true}"#, false).await.0, StatusCode::NOT_FOUND);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What a client such as claude.ai sends, in order
    #[tokio::test]
    async fn mcp_client_flow() {
        let (dir, r, state, _stop) = central_state("mcpflow").await;
        let (_, agent) = state.tokens.create("claude.ai".into(), crate::tokens::Scope::Read, None).unwrap();
        let (_, kuma) = state.tokens.create("Kuma".into(), crate::tokens::Scope::Status, None).unwrap();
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

    /// An agent that says what it received, for two servers « a » and « b »
    async fn echo_central(tag: &str, password: bool) -> (std::path::PathBuf, Arc<Central>) {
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
        let (dir, cfg) = crate::caddy::tests::fake(tag);
        let mut ccfg = (*cfg).clone();
        ccfg.servers = ["a", "b"].iter().map(|n| ServerCfg { name: n.to_string(), url: format!("http://{addr}"), token: crate::config::Secret(format!("{AGENT}{n}")) }).collect();
        if password {
            ccfg.auth.user = Some("admin".into());
            ccfg.auth.password = Some("a-long-enough-password".into());
        }
        let auth = crate::auth::Auth::new(&ccfg).unwrap();
        let c = Arc::new(Central::new(Arc::new(ccfg), auth));
        for s in &c.servers {
            c.check(s).await;
        }
        (dir, c)
    }

    async fn body_of(res: Response) -> Value {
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
        let (_, kuma) = c.tokens.create("Kuma".into(), crate::tokens::Scope::Status, None).unwrap();
        let r = api_router(c.clone()).layer(axum::middleware::from_fn_with_state(c.clone(), crate::auth::gate)).with_state(c.clone());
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
        // Several servers: each one's, and the totals
        let res = go("GET", "/api/status", true).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let v = body_of(res).await;
        assert!(v["servers"]["a"].is_object() && v["servers"]["b"].is_object() && v["targets_down"].is_u64());
        // A token of one server: its status only, and /api/status is that one's
        let (_, only_b) = c.tokens.create("Kuma b".into(), crate::tokens::Scope::Status, Some(vec!["b".into()])).unwrap();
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
        let (_, gone) = c.tokens.create("old".into(), crate::tokens::Scope::Status, Some(vec!["zz".into()])).unwrap();
        let req = HttpRequest::builder().method("GET").uri("/api/status").header("host", "localhost").header("authorization", format!("Bearer {gone}"));
        assert_eq!(r.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Login off (a proxy in front): a token of one server still reads that one only
    #[tokio::test]
    async fn status_token_login_off() {
        let (dir, c) = echo_central("statusoff", false).await;
        let (_, only_b) = c.tokens.create("Kuma b".into(), crate::tokens::Scope::Status, Some(vec!["b".into()])).unwrap();
        let r = api_router(c.clone()).layer(axum::middleware::from_fn_with_state(c.clone(), crate::auth::gate)).with_state(c.clone());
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
        let (_, writer) = c.tokens.create("w".into(), crate::tokens::Scope::Raw, None).unwrap();
        let mcp = api_router(c.clone()).route("/mcp", axum::routing::any(crate::mcp::handle)).with_state(c.clone());
        let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", format!("Bearer {writer}"));
        let v = body_of(mcp.oneshot(req.body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)).unwrap()).await.unwrap()).await;
        assert!(!v["result"]["tools"].as_array().unwrap().iter().any(|t| t["name"] == "create_site"));
        // MCP: a token whose servers are all gone lists no empty enum
        let (_, gone) = c.tokens.create("old".into(), crate::tokens::Scope::Read, Some(vec!["zz".into()])).unwrap();
        let mcp = api_router(c.clone()).route("/mcp", axum::routing::any(crate::mcp::handle)).with_state(c.clone());
        let req = HttpRequest::builder().method("POST").uri("/mcp").header("content-type", "application/json").header("authorization", format!("Bearer {gone}"));
        let v = body_of(mcp.oneshot(req.body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)).unwrap()).await.unwrap()).await;
        assert!(v["result"]["tools"].as_array().unwrap().iter().all(|t| t["inputSchema"]["properties"]["server"].is_null()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_two_servers() {
        let (dir, c) = echo_central("mcptwo", true).await;
        let (_, t) = c.tokens.create("agent".into(), crate::tokens::Scope::Read, None).unwrap();
        let r = api_router(c.clone()).route("/mcp", axum::routing::any(crate::mcp::handle)).with_state(c.clone());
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
            let (id, _) = c.tokens.create("r".into(), crate::tokens::Scope::Read, None).unwrap();
            assert_eq!(page("PUT", format!("/api/tokens/{id}"), r#"{"scope":"raw"}"#).await, StatusCode::BAD_REQUEST);
            assert_eq!(page("PUT", format!("/api/tokens/{id}"), r#"{"scope":"raw","servers":["b"]}"#).await, StatusCode::OK);
        }
        // A token of server b: only b listed and used, without naming it
        let (_, tb) = c.tokens.create("agent b".into(), crate::tokens::Scope::Read, Some(vec!["b".into()])).unwrap();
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
}
