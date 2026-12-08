//! The page: files of static/ embedded in the binary (read from disk in debug
//! builds). Paths that are neither an API nor a file are routes of the page.

use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "static/"]
struct Assets;

fn content_type(path: &str) -> &'static str {
    match std::path::Path::new(path).extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        _ => "application/octet-stream",
    }
}

/// What the page may load: its own files, the pinned libraries of jsDelivr
/// (those packages and versions only: not anything else jsDelivr serves;
/// Alpine needs eval, Tailwind and Leaflet inline styles), the map tiles
const CSP: &str = "default-src 'self'; \
    script-src 'self' https://cdn.jsdelivr.net/npm/alpinejs@3.17.6/ https://cdn.jsdelivr.net/npm/pinecone-router@7.6.0/ https://cdn.jsdelivr.net/npm/leaflet@1.9.4/ https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5/ 'unsafe-eval'; \
    style-src 'self' https://cdn.jsdelivr.net/npm/leaflet@1.9.4/ 'unsafe-inline'; \
    img-src 'self' data: https://cdn.jsdelivr.net/npm/leaflet@1.9.4/ https://*.tile.openstreetmap.org https://server.arcgisonline.com https://*.tile.opentopomap.org; \
    connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

fn file(path: &str, headers: &HeaderMap) -> Option<Response> {
    let f = Assets::get(path)?;
    // Validated by its hash and the version: sent again when either changed
    // (a new version may change the headers below, kept with a 304)
    let hash: String = f.metadata.sha256_hash().iter().take(12).map(|b| format!("{b:02x}")).collect();
    let etag = format!("\"{}-{hash}\"", env!("CARGO_PKG_VERSION"));
    let mut h = HeaderMap::new();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::ETAG, HeaderValue::from_str(&etag).ok()?);
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("strict-origin-when-cross-origin"));
    if path.ends_with(".html") {
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(',').map(str::trim).any(|e| e == "*" || e.strip_prefix("W/").unwrap_or(e) == etag)) {
        return Some((StatusCode::NOT_MODIFIED, h).into_response());
    }
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type(path)));
    Some((h, f.data).into_response())
}

/// A file of the page, as served (headers included)
pub fn page(path: &str, headers: &HeaderMap) -> Response {
    file(path, headers).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub async fn serve(method: Method, uri: Uri, headers: HeaderMap) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let path = uri.path().trim_start_matches('/');
    if path == "api" || path.starts_with("api/") || path.contains("..") || path.contains('\\') {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(r) = (!path.is_empty()).then(|| file(path, &headers)).flatten() {
        return r;
    }
    // A missing file in an asset folder is an error, not a route
    if ["js/", "css/", "views/"].iter().any(|d| path.starts_with(d)) || (!path.contains('/') && path.contains('.')) {
        return StatusCode::NOT_FOUND.into_response();
    }
    file("index.html", &headers).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(path: &str, headers: HeaderMap) -> Response {
        serve(Method::GET, path.parse().unwrap(), headers).await
    }

    #[tokio::test]
    async fn files_routes_and_refusals() {
        // A route of the page: index.html, with its policy
        let r = get("/sites", HeaderMap::new()).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("frame-ancestors 'none'"));
        assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        // Same file again with its tag: not sent
        let mut h = HeaderMap::new();
        h.insert(header::IF_NONE_MATCH, r.headers()[header::ETAG].clone());
        let same = get("/flux", h).await;
        assert_eq!(same.status(), StatusCode::NOT_MODIFIED);
        // The policy comes with the 304: a cached page gets the new one
        assert!(same.headers().contains_key(header::CONTENT_SECURITY_POLICY));
        // Files, and what is never served
        assert_eq!(get("/js/main.js", HeaderMap::new()).await.headers()[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
        for path in ["/js/nope.js", "/views/nope.html", "/api", "/api/nope", "/../Cargo.toml", "/x\\y", "/favicon.ico"] {
            assert_eq!(get(path, HeaderMap::new()).await.status(), StatusCode::NOT_FOUND, "{path}");
        }
        assert_eq!(serve(Method::POST, "/".parse().unwrap(), HeaderMap::new()).await.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
}
