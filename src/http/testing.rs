//! For the tests: requests to a router

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use tower::ServiceExt;

/// Status of a request (a JSON body `{}` but for GET)
pub async fn send(r: &Router, method: &str, path: &str, headers: &[(&str, &str)]) -> StatusCode {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = if method == "GET" { Body::empty() } else { Body::from("{}") };
    r.clone().oneshot(req.header("content-type", "application/json").body(body).unwrap()).await.unwrap().status()
}
