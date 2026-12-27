//! The login's routes and the gate in front of every request

use super::{oidc, session, Mode};
use crate::central::Central as App;
use crate::http::security::{no_store, same_origin};
use axum::extract::{Form, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;


/// A server's /api/status without a session: any token (an MCP one reads the same through its status tool)
pub fn status_bearer(tokens: &crate::central::tokens::Store, headers: &HeaderMap) -> Option<crate::central::tokens::Grant> {
    tokens.check(crate::http::security::bearer(headers))
}

/// /api/status (all the token's servers), or /api/s/<a server>/status: what
/// a status token reads, if it opens that server
fn status_allowed(app: &App, path: &str, g: &crate::central::tokens::Grant) -> bool {
    if path == "/api/status" {
        return app.servers.iter().any(|s| g.allows(&s.cfg.name));
    }
    path.strip_prefix("/api/s/").and_then(|p| p.strip_suffix("/status")).is_some_and(|name| app.server(name).is_some() && g.allows(name))
}

/// Paths open without a session
fn open_path(path: &str) -> bool {
    let root_file = path.rfind('/') == Some(0) && path.contains('.') && path != "/index.html";
    path.starts_with("/auth/") || path == "/mcp" || path == "/healthz" || ["/js/", "/css/", "/views/", "/vendor/"].iter().any(|d| path.starts_with(d)) || root_file
}

/// A page of this site to go back to after the login, nothing else
/// (printable ASCII only: a redirection header takes nothing else)
fn local_next(next: Option<&str>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.starts_with("/\\") && !n.starts_with("/auth/") && n.bytes().all(|b| (0x21..=0x7e).contains(&b)) => n.to_string(),
        _ => "/".into(),
    }
}

/// Every request: let in, sent to the login, or refused
pub async fn gate(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    let auth = &app.auth;
    let path = req.uri().path();
    // Asked by a name that is not this page's: refused in every mode (HTTP/2 gives it in the URI)
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).or(req.uri().host()).unwrap_or("");
    if path != "/healthz" && !auth.host_allowed(host) {
        eprintln!("auth: refused, unknown host {}", crate::util::text::loggable(host));
        return (StatusCode::MISDIRECTED_REQUEST, "Nom d'hôte inconnu : ajoutez-le à ALLOWED_HOSTS\n").into_response();
    }
    if open_path(path) {
        return next.run(req).await;
    }
    // A status token: what it opens only, the login off too (a token of one
    // server reads that one's state, never all of them)
    if (req.method() == axum::http::Method::GET || req.method() == axum::http::Method::HEAD) && (path == "/api/status" || path.starts_with("/api/s/")) {
        if let Some(g) = status_bearer(&app.tokens, req.headers()) {
            if status_allowed(&app, path, &g) {
                app.tokens.note_used(&g);
                req.extensions_mut().insert(g);
                return next.run(req).await;
            }
            if auth.off() {
                return (StatusCode::UNAUTHORIZED, "Jeton sans accès à ce serveur\n").into_response();
            }
        }
    }
    if auth.off() {
        return next.run(req).await;
    }
    match auth.user(req.headers()) {
        Some(u) => {
            req.extensions_mut().insert(u);
            next.run(req).await
        }
        None if path == "/api" || path.starts_with("/api/") => {
            crate::http::security::refuse_uncached(StatusCode::UNAUTHORIZED, "Connexion nécessaire")
        }
        None => {
            let here = req.uri().path_and_query().map_or("/", axum::http::uri::PathAndQuery::as_str);
            Redirect::to(&format!("/auth/login?next={}", crate::util::text::url_encode(here))).into_response()
        }
    }
}

pub fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/auth/login", get(login_page).post(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .route("/auth/info", get(info))
        .layer(axum::middleware::map_response(no_store))
}

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
    error: Option<String>,
    out: Option<String>,
}

/// The login page; with OIDC, straight to the provider (unless coming back
/// from an error or a logout, to show it)
async fn login_page(State(app): State<Arc<App>>, Query(q): Query<LoginQuery>, headers: HeaderMap) -> Response {
    let auth = &app.auth;
    let next = local_next(q.next.as_deref());
    if auth.off() || auth.user(&headers).is_some() {
        return Redirect::to(&next).into_response();
    }
    if let Mode::Oidc(o) = &auth.mode {
        if q.error.is_none() && q.out.is_none() {
            return match o.start(&auth.keys, next.clone()).await {
                Ok((url, pending)) => {
                    let mut r = Redirect::to(&url).into_response();
                    r.headers_mut().append(header::SET_COOKIE, auth.set_cookie("-login", &pending, oidc::PENDING_SECS));
                    r
                }
                Err(e) => {
                    eprintln!("auth: OIDC: {}", crate::util::text::loggable(&e.detail));
                    error_redirect(e.code, &next)
                }
            };
        }
    }
    crate::central::web::page("login.html", &headers)
}

/// Back to the login page with an error code (the page has the words: no
/// text from the request or the provider is shown)
fn error_redirect(code: &str, next: &str) -> Response {
    Redirect::to(&format!("/auth/login?error={}&next={}", crate::util::text::url_encode(code), crate::util::text::url_encode(next))).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    user: String,
    password: String,
    next: Option<String>,
}

async fn login(
    State(app): State<Arc<App>>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    let ip = app.auth.throttle.client_ip(peer.map(|p| p.0 .0), &headers);
    let next = local_next(f.next.as_deref());
    let Mode::Password { user, .. } = &app.auth.mode else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let user = user.clone();
    let ok = {
        // A few at a time, the failures counted before the next one is checked
        let Ok(_permit) = app.auth.checking.acquire().await else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
        if app.auth.throttle.throttled(ip) {
            return error_redirect("throttled", &next);
        }
        let a = app.clone();
        let given_user = f.user.trim().to_string();
        let ok = tokio::task::spawn_blocking(move || {
            let Mode::Password { user, password } = &a.auth.mode else { return false };
            // Checked even for an unknown user: the answer takes as long
            let pw_ok = password.verify(&f.password);
            pw_ok && bool::from(subtle::ConstantTimeEq::ct_eq(given_user.as_bytes(), user.as_bytes()))
        })
        .await
        .unwrap_or(false);
        if !ok {
            app.auth.throttle.failed(ip);
        }
        ok
    };
    if !ok {
        eprintln!("auth: failed login from {ip}");
        tokio::time::sleep(Duration::from_secs(1)).await;
        return error_redirect("password", &next);
    }
    eprintln!("auth: {} logged in", crate::util::text::loggable(&user));
    app.auth.login_response(&super::Login { name: user, ..Default::default() }, &next)
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<Callback>) -> Response {
    let auth = &app.auth;
    let Mode::Oidc(o) = &auth.mode else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(e) = q.error {
        eprintln!("auth: OIDC provider refused: {}", crate::util::text::loggable(&e));
        return error_redirect("refused", "/");
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return error_redirect("provider", "/");
    };
    let pending = session::cookie(&headers, &auth.cookie_name("-login"));
    match o.finish(&auth.keys, pending, &code, &state).await {
        Ok((user, next)) => {
            eprintln!("auth: {} logged in", crate::util::text::loggable(&user.name));
            auth.login_response(&user, &local_next(Some(&next)))
        }
        Err(e) => {
            eprintln!("auth: OIDC login refused: {}", crate::util::text::loggable(&e.detail));
            error_redirect(e.code, "/")
        }
    }
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    // From this page only: not a form of a sibling site (same-site, cookie sent)
    let from_page = headers.get("sec-fetch-site").is_some_and(|v| v == "same-origin") || headers.get(crate::http::security::REQUESTED_BY).is_some_and(|v| v == crate::http::security::REQUESTED_BY_VALUE);
    if !same_origin(&headers) || !from_page {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(u) = app.auth.user(&headers) {
        app.auth.revoke(&u);
        eprintln!("auth: {} logged out", crate::util::text::loggable(&u.name));
    }
    let mut r = Redirect::to("/auth/login?out=1").into_response();
    r.headers_mut().append(header::SET_COOKIE, app.auth.set_cookie("", "", 0));
    r
}

/// Login mode and user, for the page and the login page
async fn info(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let user = app.auth.user(&headers).map(|u| u.name);
    Json(json!({ "mode": app.auth.mode.name(), "user": user })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_next() {
        for open in ["/auth/login", "/mcp", "/healthz", "/js/main.js", "/css/app.css", "/views/site.html", "/login.html", "/favicon.png"] {
            assert!(open_path(open), "{open}");
        }
        for closed in ["/", "/index.html", "/sites", "/site/x", "/api/sites", "/api/status", "/mcp/x", "/api/backup/log", "/api/backup/restore", "/api/alerts", "/api/alerts/measures", "/api/alerts/site", "/api/alerts/test"] {
            assert!(!open_path(closed), "{closed}");
        }
        assert_eq!(local_next(Some("/site/a?x=1")), "/site/a?x=1");
        for bad in ["https://evil", "//evil", "/\\evil", "/auth/logout", "x", "/a\nb", "/é", "/a b"] {
            assert_eq!(local_next(Some(bad)), "/", "{bad}");
        }
    }
}
