//! MODE=agent: next to one Caddy server, its files, logs and certificates,
//! with no page and no login. Only the central calls it, with the token of
//! this agent (AGENT_TOKEN); /healthz is open and says nothing.
//!
//! Listen only on a private network (tailnet, Docker network): the token
//! gives as much power as the page (Caddyfile text included).

use crate::api;
use crate::app::App;
use crate::auth::User;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::json;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Version of the protocol between the central and its agents: a central
/// refuses an agent with another one
pub const API: u32 = 1;

/// Header naming the user of the central behind a change (percent-encoded)
pub const USER_HEADER: &str = "x-csu-user";

/// Every request but /healthz: the agent's token, or refused
pub async fn gate(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    if req.uri().path() == "/healthz" {
        return next.run(req).await;
    }
    // Digests compared: the time taken says nothing of the token, not even its length
    let want = app.cfg.agent_token.as_ref().map(|t| crate::tokens::digest(&t.0));
    let given = crate::tokens::digest(crate::auth::bearer(req.headers()));
    if !want.is_some_and(|w| bool::from(given.ct_eq(&w))) {
        return (StatusCode::UNAUTHORIZED, [(header::CACHE_CONTROL, "no-store")], Json(json!({ "error": "Jeton d'agent refusé", "detail": "" }))).into_response();
    }
    // A server only watched: reading only (a preview of a site is reading)
    let reads = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD) || req.uri().path() == "/api/render";
    if app.cfg.agent_read_only && !reads {
        return (StatusCode::FORBIDDEN, [(header::CACHE_CONTROL, "no-store")], Json(json!({ "error": "Serveur en lecture seule (AGENT_READONLY sur son agent) : rien n'y est modifié", "detail": "" }))).into_response();
    }
    // The author of a change, as the central names it, for the log
    let who = req.headers().get(USER_HEADER).and_then(|v| v.to_str().ok()).map(decode).filter(|w| !w.is_empty()).unwrap_or_else(|| "central".into());
    req.extensions_mut().insert(User::named(&who));
    next.run(req).await
}

fn decode(v: &str) -> String {
    url::form_urlencoded::parse(format!("u={v}").as_bytes()).next().map(|(_, u)| u.into_owned()).unwrap_or_default()
}

pub fn encode(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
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
