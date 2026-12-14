//! Checks of a request, the same at the central and at the agents

use super::error::refuse;
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;

/// Header the page puts on its changes (with its value): a cross-site form cannot send it
pub const REQUESTED_BY: &str = "x-requested-by";
pub const REQUESTED_BY_VALUE: &str = "caddy-sites-ui";
/// Largest request body (a site file, a snippet, an MCP message)
pub const MAX_BODY: usize = 1 << 20;
/// Time to receive a request body
pub const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The bearer token given, empty without one
pub fn bearer(headers: &HeaderMap) -> &str {
    headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("").trim()
}

/// Asked by this site: a cross-site form cannot log in or out. A header
/// that cannot be read counts as another site.
pub fn same_origin(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return site.to_str().is_ok_and(|s| s == "same-origin" || s == "none");
    }
    let Some(origin) = headers.get(header::ORIGIN) else { return true };
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    match (origin.to_str().ok(), host) {
        (Some(o), Some(h)) => o.split_once("://").is_some_and(|(_, oh)| oh.eq_ignore_ascii_case(h)),
        _ => false,
    }
}

/// Asked by another site (browsers say so): refused, reads included (a log
/// search costs; the page never asks across sites). A change without the
/// page's header: refused. Here and at the central, in front of the agents
pub fn refused_origin(req: &Request) -> Option<Response> {
    if req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_some_and(|v| v != "same-origin" && v != "none") {
        return Some(refuse(StatusCode::FORBIDDEN, "Requête venant d'un autre site"));
    }
    let read = req.method() == Method::GET || req.method() == Method::HEAD;
    if !read && req.headers().get(REQUESTED_BY).is_none_or(|v| v != REQUESTED_BY_VALUE) {
        return Some(refuse(StatusCode::FORBIDDEN, "En-tête x-requested-by manquant"));
    }
    None
}

/// Not kept by a cache (the browser's, a proxy's)
pub fn uncached(mut r: Response) -> Response {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `uncached`, as a layer (`map_response`)
pub async fn no_store(r: Response) -> Response {
    uncached(r)
}

/// An error with no detail, not kept by a cache
pub fn refuse_uncached(status: StatusCode, msg: &str) -> Response {
    uncached(refuse(status, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_and_bearer() {
        let mut h = HeaderMap::new();
        assert!(same_origin(&h));
        h.insert(header::HOST, "ui.example.com".parse().unwrap());
        h.insert(header::ORIGIN, "https://evil.example.com".parse().unwrap());
        assert!(!same_origin(&h));
        h.insert(header::ORIGIN, "https://ui.example.com".parse().unwrap());
        assert!(same_origin(&h));
        h.insert(header::ORIGIN, HeaderValue::from_bytes(b"https://\xc3\xa9").unwrap());
        assert!(!same_origin(&h));
        h.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!same_origin(&h));
        let mut b = HeaderMap::new();
        b.insert(header::AUTHORIZATION, "Bearer s3cret".parse().unwrap());
        assert_eq!((bearer(&b), bearer(&HeaderMap::new())), ("s3cret", ""));
    }
}
