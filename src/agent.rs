//! MODE=agent: next to one Caddy server, its files, logs and certificates,
//! with no page and no login. Only the central calls it, with the token of
//! this agent (AGENT_TOKEN); /healthz is open and says nothing.
//!
//! Listen only on a private network (tailnet, Docker network): the token
//! gives as much power as the page (Caddyfile text included).

use crate::api;
use crate::app::App;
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
