//! MODE=agent: next to one Caddy server, its files, logs and certificates,
//! with no page and no login. Only the central calls it, with the token of
//! this agent (AGENT_TOKEN); /healthz is open and says nothing.
//!
//! Listen only on a private network (tailnet, Docker network): the token
//! gives as much power as the page (Caddyfile text included).

pub mod api;
pub mod app;
pub mod service;
mod workers;

use crate::config::Config;
use app::App;
use crate::http::protocol::{User, API, USER_HEADER};
use crate::http::security::refuse_uncached;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::{Json, Router};
use serde_json::json;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Every request but /healthz: the agent's token, or refused
pub async fn gate(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    if req.uri().path() == "/healthz" {
        return next.run(req).await;
    }
    // Digests compared: the time taken says nothing of the token, not even its length
    let want = app.cfg.agent_token.as_ref().map(|t| crate::util::crypto::digest(&t.0));
    let given = crate::util::crypto::digest(crate::http::security::bearer(req.headers()));
    if !want.is_some_and(|w| bool::from(given.ct_eq(&w))) {
        return refuse_uncached(StatusCode::UNAUTHORIZED, "Jeton d'agent refusé");
    }
    // A server only watched: reading only (a preview of a site is reading)
    let reads = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD) || req.uri().path() == "/api/render";
    if app.cfg.agent_read_only && !reads {
        return refuse_uncached(StatusCode::FORBIDDEN, "Serveur en lecture seule (AGENT_READONLY sur son agent) : rien n'y est modifié");
    }
    // The author of a change, as the central names it, for the log
    let who = req.headers().get(USER_HEADER).and_then(|v| v.to_str().ok()).map(crate::util::text::url_decode).filter(|w| !w.is_empty()).unwrap_or_else(|| "central".into());
    req.extensions_mut().insert(User::named(&who));
    next.run(req).await
}

/// What the central asks every few seconds: out of `guard`, never waits
/// for a change being checked by Caddy
async fn ping(State(app): State<Arc<App>>) -> Json<serde_json::Value> {
    Json(json!({ "api": API, "version": env!("CARGO_PKG_VERSION"), "server": app.cfg.agent_name, "read_only": app.cfg.agent_read_only }))
}

pub fn router(app: Arc<App>) -> Router {
    api::router(app.clone())
        .route("/api/ping", axum::routing::get(ping))
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(app.clone(), gate))
        .with_state(app)
}

/// Serves the agent until it is stopped
pub async fn run(cfg: Arc<Config>) -> anyhow::Result<()> {
    anyhow::ensure!(cfg.agent_token.as_ref().is_some_and(|t| t.0.len() >= 32 && t.0.bytes().all(|b| b.is_ascii_graphic())), "AGENT_TOKEN : jeton d'au moins 32 caractères imprimables, sans espace, attendu (par ex. openssl rand -hex 32), le même que SERVER_TOKEN_<NOM> au central");
    // A typo must not leave writable a server meant to be only watched
    let ro = std::env::var("AGENT_READONLY").unwrap_or_default().trim().to_ascii_lowercase();
    anyhow::ensure!(matches!(ro.as_str(), "" | "on" | "off" | "true" | "false" | "1" | "0" | "yes" | "no"), "AGENT_READONLY : on ou off attendu");
    // Only watched: nothing written, not even the first Caddyfile
    if !cfg.agent_read_only {
        crate::infra::bootstrap::init_conf(&cfg)?;
    }
    let app = Arc::new(App::open(cfg.clone()));
    {
        let geo = app.geo.clone();
        std::thread::spawn(move || geo.refresh_loop());
    }
    // The sites' hosts known before the logs are read: theirs are kept whole
    let _ = app.site_list();
    {
        let logs = app.logs.clone();
        std::thread::spawn(move || logs.follow());
    }
    workers::spawn_ticker(app.clone());
    workers::spawn_health(app.clone());
    // Expired blocks are taken out by a change: not on a server only watched
    if !cfg.agent_read_only {
        workers::spawn_blocks(app.clone());
    }
    // Alerts were taken out in 0.4.0: say so to those who had set them
    if ["ALERTS", "ALERT_WEBHOOK_URL", "ALERT_TELEGRAM_TOKEN", "ALERT_TELEGRAM_CHAT"].iter().any(|v| std::env::var(v).is_ok_and(|s| !s.trim().is_empty())) {
        eprintln!("alerts: no longer sent by caddy-sites-ui (ALERTS, ALERT_* ignored); poll /api/status from a monitoring tool, see the README");
    }
    // Settings of the page, now the central's: say where they went
    let moved: Vec<&str> = ["OIDC_ISSUER", "AUTH_USER", "MCP_TOKEN", "STATUS_TOKEN", "PUBLIC_URL"].into_iter().filter(|v| std::env::var(v).is_ok_and(|s| !s.trim().is_empty())).collect();
    if !moved.is_empty() {
        eprintln!("agent: {} ignored here: set them on the central", moved.join(", "));
    }
    let router = router(app.clone());
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    eprintln!("caddy-sites-ui agent {} listening on {}", cfg.agent_name, cfg.listen);
    axum::serve(listener, router).with_graceful_shutdown(crate::stopped(app.closing.clone())).await?;
    // A change whose page went away, or an expiry of blocks, runs outside
    // any request: it ends before the process does
    let _edit = app.edit.lock().await;
    app.caddy.settled().await;
    eprintln!("stopped");
    Ok(())
}
