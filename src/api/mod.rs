//! HTTP API, under /api. Reads are GET; every change goes through `guard`.

mod blocks;
mod certs;
mod containers;
mod history;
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

/// Asked by another site (browsers say so): refused, reads included (a log
/// search costs; the page never asks across sites). A change without the
/// page's header: refused. Here and at the central, in front of the agents
pub fn refused_origin(req: &Request) -> Option<Response> {
    if req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_some_and(|v| v != "same-origin" && v != "none") {
        return Some(refuse(StatusCode::FORBIDDEN, "Requête venant d'un autre site"));
    }
    let read = req.method() == Method::GET || req.method() == Method::HEAD;
    if !read && req.headers().get("x-requested-by").map(|v| v != "caddy-sites-ui").unwrap_or(true) {
        return Some(refuse(StatusCode::FORBIDDEN, "En-tête x-requested-by manquant"));
    }
    None
}

/// Changes need the `x-requested-by` header: a cross-site form cannot send
/// it without a CORS preflight, which this server never accepts. They run
/// one at a time, from reading the files to saving the settings, in a task
/// of their own: a closed tab or a proxy timeout cannot stop one between
/// writing a file and putting it back. The body is read before waiting for
/// the others, so that a slow client cannot hold them up.
async fn guard(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    if let Some(no) = refused_origin(&req) {
        return no;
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
    // Who changed what, in the server's log (the central's user, a login or an MCP token)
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
        let app = Arc::new(App::new(cfg, logs, geo));
        (dir, router(app.clone()).with_state(app.clone()), app)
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

}
