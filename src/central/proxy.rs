//! /api/s/<server>/… : the page's request, sent on to that server's agent
//! with the agent's token and the name of the user behind it. Only a few
//! headers go through, both ways: never the page's cookies, nor anything
//! from the agent that the page would act on (cookies, redirections, 401).

use super::{Central, Server};
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// Time for an agent's answer to begin: a change may wait for another one,
/// then validate (45 s), reload (30 s) and, refused, reload the old files (30 s)
const ANSWER: Duration = Duration::from_secs(150);
/// A live stream that says nothing for this long is cut (the agent sends a
/// keep-alive every 15 s): a network gone silent does not freeze the page
const STREAM_IDLE: Duration = Duration::from_secs(45);
/// Request headers sent on
const SENT: [header::HeaderName; 3] = [header::CONTENT_TYPE, header::ACCEPT, header::HeaderName::from_static(crate::http::security::REQUESTED_BY)];
/// Answer headers sent back
const BACK: [header::HeaderName; 2] = [header::CONTENT_TYPE, header::CACHE_CONTROL];

fn fail(status: StatusCode, msg: String) -> Response {
    let mut v = json!({ "detail": "" });
    v["error"] = Value::String(msg);
    (status, Json(v)).into_response()
}

/// A path of the agent's API, as asked: nothing that would lead elsewhere
fn ok_rest(rest: &str) -> bool {
    let lower = rest.to_ascii_lowercase();
    rest.starts_with('/') && !rest.split('/').any(|seg| seg == "." || seg == "..") && !rest.contains("//") && !rest.contains('\\') && !["%2e", "%2f", "%5c"].iter().any(|e| lower.contains(e))
        // The central's own: a restore relayed would skip its preview, lock and commit
        && lower != "/backup" && !lower.starts_with("/backup/")
}

pub async fn handle(State(c): State<Arc<Central>>, Path((server, _)): Path<(String, String)>, req: Request) -> Response {
    let Some(s) = c.server(&server).filter(|_| crate::config::ok_server_name(&server)).cloned() else {
        return fail(StatusCode::NOT_FOUND, format!("Serveur inconnu : {}", crate::util::text::loggable(&server)));
    };
    // From the path as sent, not as decoded: an encoded / or ? stays what it is
    let prefix = format!("/api/s/{server}");
    let Some(rest) = req.uri().path().strip_prefix(&prefix).map(str::to_string) else {
        return fail(StatusCode::BAD_REQUEST, "Chemin invalide".into());
    };
    relay(&c, s, &rest, req).await
}

/// Sends the request to the agent at /api<rest>, and its answer back. A
/// change of the configuration is backed up: read before, read after (before
/// the answer goes back, so that the next change is read after it), queued
pub async fn relay(c: &Arc<Central>, s: Arc<Server>, rest: &str, req: Request) -> Response {
    if !(ok_rest(rest) && super::backup::routes::changes(req.method(), rest) && c.backup.covers(&s)) {
        return forward(c, s, rest, req).await;
    }
    let user = req.extensions().get::<crate::http::protocol::User>().map(super::backup::repo::Author::of);
    let method = req.method().clone();
    let before = c.backup.before(c, &s).await;
    let res = forward(c, s.clone(), rest, req).await;
    if !res.status().is_success() {
        return res;
    }
    let (parts, body) = res.into_parts();
    let bytes = match tokio::time::timeout(STREAM_IDLE, axum::body::to_bytes(body, crate::http::security::MAX_BODY)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return fail(StatusCode::BAD_GATEWAY, format!("{} : réponse illisible (la modification peut s'être appliquée : rechargez)", s.cfg.name)),
        Err(_) => return fail(StatusCode::GATEWAY_TIMEOUT, format!("{} : réponse trop lente (la modification peut s'être appliquée : rechargez)", s.cfg.name)),
    };
    let author = user.unwrap_or_else(|| super::backup::repo::Author::named(&crate::util::sync::ReadWrite::reading(&c.backup.settings).name));
    let message = super::backup::routes::message(&method, rest, &bytes);
    c.backup.after(c, &s, before, &author, message).await;
    Response::from_parts(parts, Body::from(bytes))
}

async fn forward(c: &Arc<Central>, s: Arc<Server>, rest: &str, req: Request) -> Response {
    let name = s.cfg.name.clone();
    if !ok_rest(rest) {
        return fail(StatusCode::BAD_REQUEST, "Chemin invalide".into());
    }
    let (incompatible, down) = s.seen.read().map_or_default(|x| (x.incompatible, (!x.online && !x.error.is_empty()).then(|| x.error.clone())));
    if incompatible {
        return fail(StatusCode::BAD_GATEWAY, format!("{name} : version de l'agent incompatible, mettez-le à jour"));
    }
    // Seen down at its last check (every 15 s): answered at once, not after
    // the timeouts of a name or an address that no longer answers
    if let Some(why) = down {
        return fail(StatusCode::BAD_GATEWAY, format!("{name} injoignable : {why}"));
    }
    let (parts, body) = req.into_parts();
    let user = parts.extensions.get::<crate::http::protocol::User>().cloned();
    let body = if parts.method == Method::GET || parts.method == Method::HEAD {
        Body::empty()
    } else {
        match tokio::time::timeout(crate::http::security::BODY_TIMEOUT, axum::body::to_bytes(body, crate::http::security::MAX_BODY)).await {
            Ok(Ok(b)) => Body::from(b),
            Ok(Err(_)) => return fail(StatusCode::PAYLOAD_TOO_LARGE, "Requête trop grande ou interrompue".into()),
            Err(_) => return fail(StatusCode::REQUEST_TIMEOUT, "Requête trop lente".into()),
        }
    };
    let query = parts.uri.query().map_or_default(|q| format!("?{q}"));
    let mut out = axum::http::Request::builder().method(parts.method.clone()).uri(format!("{}/api{rest}{query}", s.cfg.url));
    for h in SENT {
        if let Some(v) = parts.headers.get(&h) {
            out = out.header(h, v);
        }
    }
    out = out.header(header::AUTHORIZATION, format!("Bearer {}", s.cfg.token.0));
    if let Some(u) = &user {
        out = out.header(crate::http::protocol::USER_HEADER, crate::util::text::url_encode(&u.name));
    }
    let Ok(out) = out.body(body) else {
        return fail(StatusCode::BAD_REQUEST, "Requête invalide".into());
    };
    let res = match tokio::time::timeout(ANSWER, c.client.request(out)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            // Not reached at all: seen down for the next requests, until a check finds it again
            if e.is_connect() {
                if let Ok(mut seen) = s.seen.write() {
                    seen.online = false;
                    seen.error = reason(&e);
                }
            }
            return fail(StatusCode::BAD_GATEWAY, format!("{name} injoignable : {}", reason(&e)));
        }
        Err(_) => return fail(StatusCode::GATEWAY_TIMEOUT, format!("{name} : pas de réponse en {} s (la modification peut s'appliquer quand même : rechargez)", ANSWER.as_secs())),
    };
    let status = res.status();
    // The page would take a 401 for the end of its own session
    if status == StatusCode::UNAUTHORIZED {
        return fail(StatusCode::BAD_GATEWAY, format!("{name} : jeton d'agent refusé (SERVER_TOKEN_… et AGENT_TOKEN différents)"));
    }
    if status.is_redirection() || status.is_informational() {
        return fail(StatusCode::BAD_GATEWAY, format!("{name} : réponse inattendue ({status})"));
    }
    // JSON or the live stream, nothing a browser would run on the central's
    // origin (an agent taken over cannot serve a page there)
    let kind = res.headers().get(header::CONTENT_TYPE).map_or_default(|v| v.as_bytes().to_ascii_lowercase());
    // The type itself, before its parameters; a stream only where the agent has one
    let mime = kind.split(|&b| b == b';').next().unwrap_or_default().trim_ascii();
    let stream = mime == b"text/event-stream" && rest == "/events";
    let mut back = Response::builder().status(status);
    for h in BACK {
        if let Some(v) = res.headers().get(&h) {
            back = back.header(h, v);
        }
    }
    if !stream && mime != b"application/json" {
        back.headers_mut().map(|h| h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8")));
    }
    let body = Body::new(res.into_body());
    let body = if stream { live(c, user, body) } else { idle(body) };
    back.body(body).unwrap_or_else(|_| fail(StatusCode::BAD_GATEWAY, format!("{name} : réponse illisible")))
}

/// A live stream relayed until the central stops, the page's session ends,
/// or the agent says nothing for too long
fn live(c: &Arc<Central>, user: Option<crate::http::protocol::User>, body: Body) -> Body {
    use futures_util::StreamExt as _;
    let stop = c.stream_end(user);
    let data = tokio_stream::StreamExt::timeout(body.into_data_stream(), STREAM_IDLE);
    let open = super::Open::new(c);
    let data = tokio_stream::StreamExt::map_while(data, move |r| {
        let _open = &open;
        r.ok()
    });
    Body::from_stream(data.take_until(Box::pin(stop)))
}

/// Longest an ordinary answer may take to come in whole
const ANSWER_ALL: Duration = Duration::from_secs(300);

/// An ordinary answer whose body stops coming: broken off (never a short
/// answer that would look complete)
fn idle(body: Body) -> Body {
    let data = tokio_stream::StreamExt::timeout(body.into_data_stream(), STREAM_IDLE);
    // And at most ANSWER_ALL in all: an agent that sends a little at a time does not hold it
    let start = std::time::Instant::now();
    Body::from_stream(tokio_stream::StreamExt::map(data, move |r| match r {
        _ if start.elapsed() > ANSWER_ALL => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "réponse trop longue")),
        Ok(Ok(b)) => Ok(b),
        Ok(Err(e)) => Err(std::io::Error::other(e.to_string())),
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "agent muet")),
    }))
}

/// Why a request failed, without the agent's address
fn reason(e: &hyper_util::client::legacy::Error) -> String {
    if e.is_connect() {
        "connexion impossible".into()
    } else {
        "connexion interrompue".into()
    }
}

/// A POST of JSON to the agent's API, for the central itself, in the name
/// of `user`: Err(status, the agent's message, its detail)
pub async fn post_json_max(c: &Central, s: &Server, path: &str, body: &Value, user: &str, wait: Duration, max: usize) -> Result<Value, (StatusCode, String, String)> {
    let gateway = |e: String| (StatusCode::BAD_GATEWAY, e, String::new());
    let req = axum::http::Request::post(format!("{}{path}", s.cfg.url))
        .header(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", s.cfg.token.0)).map_err(|_| gateway("jeton illisible".into()))?)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-requested-by", "caddy-sites-ui")
        .header(crate::http::protocol::USER_HEADER, crate::util::text::url_encode(user))
        .body(Body::from(serde_json::to_vec(body).map_err(|e| gateway(e.to_string()))?))
        .map_err(|e| gateway(e.to_string()))?;
    let res = match tokio::time::timeout(wait, c.client.request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(gateway(reason(&e))),
        Err(_) => return Err((StatusCode::GATEWAY_TIMEOUT, format!("pas de réponse en {} s", wait.as_secs()), String::new())),
    };
    let status = res.status();
    if status == StatusCode::UNAUTHORIZED {
        return Err(gateway("jeton d'agent refusé".into()));
    }
    let bytes = tokio::time::timeout(wait, axum::body::to_bytes(Body::new(res.into_body()), max)).await.map_err(|_| gateway("réponse trop lente".into()))?.map_err(|e| gateway(e.to_string()))?;
    let v: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    if status.is_success() {
        Ok(v)
    } else {
        // The agent's own refusal (read only, refused by Caddy…), as it said it
        let msg = v["error"].as_str().map_or_else(|| format!("réponse {status}"), |e| crate::util::text::cut(e.to_string(), 2000));
        let detail = crate::util::text::cut(v["detail"].as_str().unwrap_or_default().to_string(), 8000);
        Err((if status.is_client_error() { status } else { StatusCode::BAD_GATEWAY }, msg, detail))
    }
}

/// A GET to the agent's API, for the central itself
pub async fn get_json(c: &Central, s: &Server, path: &str, wait: Duration) -> Result<Value, String> {
    get_json_max(c, s, path, wait, 1 << 20).await
}

/// A GET to the agent's API, read up to `max` bytes
pub async fn get_json_max(c: &Central, s: &Server, path: &str, wait: Duration, max: usize) -> Result<Value, String> {
    read_json(c, s, path, wait, max).await.map_err(|e| e.message)
}

/// Why an agent gave no answer to use, with its status when it refused
pub struct Refused {
    pub status: Option<StatusCode>,
    pub message: String,
}

impl From<String> for Refused {
    fn from(message: String) -> Refused {
        Refused { status: None, message }
    }
}

/// The same, a refusal told by its status
pub async fn read_json(c: &Central, s: &Server, path: &str, wait: Duration, max: usize) -> Result<Value, Refused> {
    let req = axum::http::Request::get(format!("{}{path}", s.cfg.url))
        .header(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", s.cfg.token.0)).map_err(|_| "jeton illisible".to_string())?)
        .body(Body::empty())
        .map_err(|e| e.to_string())?;
    let res = match tokio::time::timeout(wait, c.client.request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(reason(&e).into()),
        Err(_) => return Err(format!("pas de réponse en {} s", wait.as_secs()).into()),
    };
    match res.status() {
        StatusCode::UNAUTHORIZED => return Err("jeton d'agent refusé".to_string().into()),
        s if !s.is_success() => return Err(Refused { status: Some(s), message: format!("réponse {s}") }),
        _ => {}
    }
    let bytes = tokio::time::timeout(wait, axum::body::to_bytes(Body::new(res.into_body()), max)).await.map_err(|_| "réponse trop lente".to_string())?.map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "réponse illisible".to_string().into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn rest_paths() {
        for ok in ["/sites", "/sites/app/toggle", "/events", "/search", "/sites/a..b"] {
            assert!(super::ok_rest(ok), "{ok}");
        }
        for no in ["", "sites", "/../x", "/a//b", "/a\\b", "/a%2Fb", "/%2e%2e/x", "/a%5cb", "/a/..", "/./x", "/backup", "/backup/restore", "/Backup/restore"] {
            assert!(!super::ok_rest(no), "{no}");
        }
    }
}
