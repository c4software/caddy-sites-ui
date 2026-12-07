//! HTTP API, under /api. Reads are GET; every change goes through `guard`.

pub mod alerts;
mod blocks;
mod certs;
mod containers;
mod history;
mod overview;
mod settings;
mod sites;
mod stats;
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
    if req.method() == Method::GET || req.method() == Method::HEAD {
        return next.run(req).await;
    }
    if req.headers().get("x-requested-by").map(|v| v != "caddy-sites-ui").unwrap_or(true) {
        return refuse(StatusCode::FORBIDDEN, "En-tête x-requested-by manquant");
    }
    // Preview of the form, test message: change nothing
    if matches!(req.uri().path(), "/api/render" | "/api/alerts/test") {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = match tokio::time::timeout(Duration::from_secs(15), axum::body::to_bytes(body, MAX_BODY)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return refuse(StatusCode::PAYLOAD_TOO_LARGE, "Requête trop grande ou interrompue"),
        Err(_) => return refuse(StatusCode::REQUEST_TIMEOUT, "Requête trop lente"),
    };
    let req = Request::from_parts(parts, Body::from(bytes));
    tokio::spawn(async move {
        let _one = app.edit.lock().await;
        let res = next.run(req).await;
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
        .route("/api/alerts", get(alerts::get).put(alerts::put))
        .route("/api/alerts/test", post(alerts::test))
        .route("/api/ips", get(traffic::ips))
        .route("/api/recent", get(traffic::recent))
        .route("/api/search", get(traffic::search))
        .layer(middleware::from_fn_with_state(app, guard))
}
