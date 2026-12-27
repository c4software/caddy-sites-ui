//! HTTP API, under /api. Reads are GET; every change goes through `guard`.

mod acme;
mod attack;
mod backup;
mod blocks;
mod certs;
mod containers;
mod crowdsec;
mod overview;
mod ports;
mod settings;
mod sites;
mod stats;
mod status;
mod stream;
mod traffic;

use crate::agent::app::App;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::Router;
use std::sync::Arc;

/// Previews of the forms (POST): they change nothing
pub const PREVIEWS: [&str; 2] = ["/api/render", "/api/ports/render"];

/// A preview of a form: read-only, outside the change log
pub fn preview(req: &Request) -> bool {
    req.method() == Method::POST && PREVIEWS.contains(&req.uri().path())
}

/// Requests sharing the application state
pub(super) type Shared = State<Arc<App>>;

/// Reads of the traffic only, from memory and the log files (the live
/// stream is not one: its first message holds the sites)
const TRAFFIC: [&str; 3] = ["/api/ips", "/api/recent", "/api/search"];

/// The one change whose body may be a whole configuration
const RESTORE: &str = "/api/backup/restore";


/// Changes need the `x-requested-by` header: a cross-site form cannot send
/// it without a CORS preflight, which this server never accepts. They run
/// one at a time, from reading the files to saving the settings, in a task
/// of their own: a closed tab or a proxy timeout cannot stop one between
/// writing a file and putting it back. The body is read before waiting for
/// the others, so that a slow client cannot hold them up.
async fn guard(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    if let Some(no) = crate::http::security::refused_origin(&req) {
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
    if preview(&req) {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    // A restore carries a whole configuration
    let max = if parts.method == Method::POST && parts.uri.path() == RESTORE { backup::MAX_BODY } else { crate::http::security::MAX_BODY };
    let bytes = match tokio::time::timeout(crate::http::security::BODY_TIMEOUT, axum::body::to_bytes(body, max)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return crate::http::error::refuse(StatusCode::PAYLOAD_TOO_LARGE, "Requête trop grande ou interrompue"),
        Err(_) => return crate::http::error::refuse(StatusCode::REQUEST_TIMEOUT, "Requête trop lente"),
    };
    // Who changed what, in the server's log (the central's user, a login or an MCP token)
    let who = parts.extensions.get::<crate::http::protocol::User>().map_or_else(|| "page".to_string(), |u| u.name.clone());
    let what = format!("{} {}", parts.method, parts.uri.path());
    let req = Request::from_parts(parts, Body::from(bytes));
    tokio::spawn(async move {
        let _one = app.edit.lock().await;
        let res = next.run(req).await;
        eprintln!("change: {} by {}: {}", crate::util::text::loggable(&what), crate::util::text::loggable(&who), res.status().as_u16());
        if res.status().is_success() {
            app.notify_sites();
            app.health.now.notify_one();
        }
        res
    })
    .await
    .unwrap_or_else(|_| crate::http::error::refuse(StatusCode::INTERNAL_SERVER_ERROR, "Modification interrompue"))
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
        .route("/api/unlimited", put(settings::put_unlimited))
        .route("/api/access/{name}", put(settings::put_access).delete(settings::delete_access))
        .route("/api/snippets/{name}", put(settings::put_snippet).delete(settings::delete_snippet))
        .route("/api/certs", get(certs::list))
        .route("/api/acme", get(acme::get))
        .route("/api/backup", get(backup::get))
        .route(RESTORE, post(backup::restore).layer(axum::extract::DefaultBodyLimit::max(backup::MAX_BODY)))
        .route("/api/stats/{name}", get(stats::site))
        .route("/api/overview", get(overview::get))
        .route("/api/containers", get(containers::list))
        .route("/api/blocks", get(blocks::list).post(blocks::add))
        .route("/api/blocks/remove", post(blocks::remove))
        .route("/api/blocks/setup", post(blocks::setup))
        .route("/api/crowdsec/bans", get(crowdsec::bans))
        .route("/api/crowdsec/allowlists", get(crowdsec::allowlists))
        .route("/api/crowdsec/unban", post(crowdsec::unban))
        .route("/api/crowdsec/waf", get(crowdsec::waf))
        .route("/api/crowdsec/alerts/{id}", get(crowdsec::alert))
        .route("/api/crowdsec/rules", get(crowdsec::rules))
        .route("/api/crowdsec/rule", get(crowdsec::rule))
        .route("/api/ports", get(ports::list).post(ports::create))
        .route("/api/ports/setup", post(ports::setup))
        .route("/api/ports/render", post(ports::render))
        .route("/api/ports/{name}", put(ports::update).delete(ports::delete))
        .route("/api/status", get(status::get))
        .route("/api/attack", get(attack::get))
        .route("/api/ips", get(traffic::ips))
        .route("/api/recent", get(traffic::recent))
        .route("/api/search", get(traffic::search))
        .layer(middleware::from_fn_with_state(app, guard))
        // Configuration and logs are not kept by a cache (the browser's, a proxy's)
        .layer(middleware::map_response(crate::http::security::no_store))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::testing::send;
    use serde_json::json;

    fn app(tag: &str) -> (std::path::PathBuf, Router) {
        let (dir, r, _) = app_state(tag);
        (dir, r)
    }

    fn app_state(tag: &str) -> (std::path::PathBuf, Router, Arc<App>) {
        let (dir, cfg) = crate::infra::caddy::tests::fake(tag);
        let app = Arc::new(App::open(cfg));
        (dir, router(app.clone()).with_state(app.clone()), app)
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
        let ours = (crate::http::security::REQUESTED_BY, crate::http::security::REQUESTED_BY_VALUE);
        assert_eq!(send(&r, "POST", "/api/reload", &[ours, ("sec-fetch-site", "same-site")]).await, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/reload", &[ours]).await, StatusCode::OK);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A request with a JSON body: status and answer
    async fn call(r: &Router, method: &str, path: &str, body: &serde_json::Value) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header(crate::http::security::REQUESTED_BY, crate::http::security::REQUESTED_BY_VALUE)
            .body(if method == "GET" { Body::empty() } else { Body::from(body.to_string()) })
            .unwrap();
        let res = r.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    /// Without `CrowdSec`'s credentials: said, nothing fails
    #[tokio::test]
    async fn crowdsec_not_configured() {
        let (dir, r) = app("crowdsec");
        let (st, v) = call(&r, "GET", "/api/crowdsec/waf?hours=999&limit=99999", &serde_json::Value::Null).await;
        assert_eq!((st, v["configured"].as_bool(), v["hours"].as_u64(), v["limit"].as_u64()), (StatusCode::OK, Some(false), Some(24), Some(1000)));
        let (st, _) = call(&r, "GET", "/api/crowdsec/waf?ip=not-an-address", &serde_json::Value::Null).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = call(&r, "GET", "/api/crowdsec/alerts/12", &serde_json::Value::Null).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, v) = call(&r, "GET", "/api/crowdsec/bans", &serde_json::Value::Null).await;
        assert_eq!((st, v["configured"].as_bool()), (StatusCode::OK, Some(false)));
        // A decision numbered 0 or less is refused before CrowdSec is asked
        for body in [serde_json::json!({ "id": 0 }), serde_json::json!({ "ids": [3, -1] })] {
            let (st, v) = call(&r, "POST", "/api/crowdsec/unban", &body).await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
            assert!(v.to_string().contains("Décision inconnue"), "{v}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The figures the alerts are decided on
    #[tokio::test]
    async fn attack_measured() {
        let (dir, r, app) = app_state("attack");
        std::fs::write(dir.join("sites/cloud.caddy"), "cloud.example {\n}\n").unwrap();
        std::fs::write(dir.join("snippets.caddy"), crate::domain::unlimited::render(&["198.51.100.0/24".into()])).unwrap();
        let t = crate::util::time::now();
        let feed = |ts: f64, ip: &str, host: &str, status: u16, n: usize| {
            for _ in 0..n {
                app.logs.feed(&format!(r#"{{"ts":{ts},"request":{{"remote_ip":"{ip}","host":"{host}","method":"GET","uri":"/"}},"status":{status}}}"#));
            }
        };
        let measured = |minutes: &str| {
            let (r, uri) = (r.clone(), format!("/api/attack{minutes}"));
            async move { call(&r, "GET", &uri, &serde_json::Value::Null).await }
        };
        let (st, v) = measured("").await;
        assert_eq!((st, &v["total"], &v["address"], &v["bans"], &v["ready"]), (StatusCode::OK, &json!(0), &json!(null), &json!(null), &json!(false)));
        app.logs.loading.store(false, std::sync::atomic::Ordering::Relaxed);

        feed(t, "192.0.2.7", "cloud.example", 404, 6);
        feed(t, "192.0.2.7", "cloud.example", 403, 2);
        // A login, a private address, one without rate limit, a flood served
        feed(t, "203.0.113.9", "cloud.example", 401, 30);
        feed(t, "192.168.1.5", "cloud.example", 404, 30);
        feed(t, "198.51.100.7", "cloud.example", 404, 30);
        feed(t, "203.0.113.10", "cloud.example", 200, 30);
        // Before the window
        feed(t - 700.0, "203.0.113.11", "cloud.example", 403, 50);
        let (_, v) = measured("?minutes=5").await;
        assert_eq!((&v["ready"], &v["total"], &v["refused"]), (&json!(true), &json!(128), &json!(2)));
        assert_eq!((&v["address"]["ip"], &v["address"]["count"]), (&json!("192.0.2.7"), &json!(8)));
        assert_eq!(v["address"]["hosts"], json!(["cloud.example"]));
        assert_eq!((&v["refused_sites"], &v["total_sites"]), (&json!(["cloud"]), &json!(["cloud"])));
        let (_, v) = measured("?minutes=15").await;
        assert_eq!((&v["refused"], &v["address"]["ip"]), (&json!(52), &json!("203.0.113.11")));
        // Brought back between the bounds
        assert_eq!(measured("?minutes=100000").await.1["refused"], json!(52));

        // Hosts made up: all counted, here and in the status, none named
        for i in 0..2500 {
            feed(t, "203.0.113.12", &format!("x{i}.invalid"), 403, 1);
        }
        let (_, v) = measured("").await;
        assert_eq!((&v["refused"], &v["total"]), (&json!(2502), &json!(2628)));
        assert!(!v.to_string().contains("invalid"), "{v}");
        let (_, s) = call(&r, "GET", "/api/status", &serde_json::Value::Null).await;
        assert_eq!(s["refused_5min"], json!(2502));

        // The local network left out, on demand; an application's 403 never counted
        std::fs::write(dir.join("sites/intranet.caddy"), "intranet.example {\n}\n").unwrap();
        let refused = |ip: &str, host: &str, status: u16, more: &str| app.logs.feed(&format!(r#"{{"ts":{t},"request":{{"remote_ip":"{ip}","host":"{host}","method":"GET","uri":"/"}},"status":{status}{more}}}"#));
        for (ip, host) in [("192.168.1.5", "intranet.example"), ("100.64.0.3", "intranet.example"), ("203.0.113.9", "cloud.example")] {
            refused(ip, host, 403, "");
            refused(ip, host, 429, r#","resp_headers":{"Via":["1.1 Caddy"]}"#);
        }
        let (_, v) = measured("").await;
        assert_eq!((&v["refused"], &v["total"]), (&json!(2505), &json!(2634)));
        assert_eq!((&v["refused_sites"], &v["total_sites"]), (&json!(["cloud", "intranet"]), &json!(["cloud", "intranet"])));
        let (_, s) = call(&r, "GET", "/api/status", &serde_json::Value::Null).await;
        assert_eq!(s["refused_5min"], json!(2505));
        let (_, v) = measured("?nolocal=true").await;
        assert_eq!((&v["refused"], &v["total"]), (&json!(2503), &json!(2600)));
        assert_eq!((&v["refused_sites"], &v["total_sites"]), (&json!(["cloud"]), &json!(["cloud"])));
        // A site without alerts: neither its requests nor the addresses it refuses
        let (_, v) = measured("?muted=intranet,gone").await;
        assert_eq!((&v["refused"], &v["total"]), (&json!(2503), &json!(2630)));
        assert_eq!((&v["refused_sites"], &v["total_sites"]), (&json!(["cloud"]), &json!(["cloud"])));
        std::fs::write(dir.join("sites/all.caddy"), "*.example {\n}\n").unwrap();
        let (_, v) = measured("?muted=all,cloud").await;
        assert_eq!((&v["refused"], &v["total_sites"]), (&json!(2502), &json!(["intranet"])), "a site of its own beside a muted wildcard");
        assert_eq!((&v["address"]["ip"], &v["address"]["hosts"]), (&json!("203.0.113.12"), &json!([])), "made-up hosts are not named");
        // A host under a wildcard: said as its site does
        feed(t, "203.0.113.12", "made-up.example", 404, 2);
        feed(t, "203.0.113.12", "cloud.example", 404, 1);
        assert_eq!(measured("").await.1["address"]["hosts"], json!(["*.example", "cloud.example"]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The worst address: blocked once Caddy refuses all it asks for
    #[tokio::test]
    async fn blocked_or_not() {
        let (dir, r, app) = app_state("attack-blocked");
        let t = crate::util::time::now();
        let feed = |status: u16, n: usize, more: &str| {
            for _ in 0..n {
                app.logs.feed(&format!(r#"{{"ts":{t},"request":{{"remote_ip":"192.0.2.7","host":"a.example","method":"GET","uri":"/"}},"status":{status}{more}}}"#));
            }
        };
        let blocked = || async { call(&r, "GET", "/api/attack", &serde_json::Value::Null).await.1["address"]["blocked"].clone() };
        feed(403, 3, "");
        assert_eq!(blocked().await, json!(null), "too few to tell");
        feed(404, 30, "");
        feed(403, 9, "");
        assert_eq!(blocked().await, json!(false));
        feed(0, 1, "");
        assert_eq!(blocked().await, json!(true));
        // Another one goes on: told too, while the first is blocked only
        for _ in 0..5 {
            app.logs.feed(&format!(r#"{{"ts":{t},"request":{{"remote_ip":"198.51.100.9","host":"a.example","method":"GET","uri":"/"}},"status":404}}"#));
        }
        let passing = || async { call(&r, "GET", "/api/attack", &serde_json::Value::Null).await.1["passing"].clone() };
        assert_eq!((&passing().await["ip"], &passing().await["count"]), (&json!("198.51.100.9"), &json!(5)));
        assert_eq!(call(&r, "GET", "/api/attack", &serde_json::Value::Null).await.1["address"]["refused"], json!(13));
        // Something served, slowed down, or refused by the application: it still gets through
        feed(200, 1, "");
        assert_eq!((blocked().await, passing().await), (json!(false), json!(null)));
        feed(429, 20, "");
        assert_eq!(blocked().await, json!(false));
        feed(403, 20, r#","resp_headers":{"Via":["1.1 Caddy"]}"#);
        assert_eq!(blocked().await, json!(false));
        // More than is kept in memory: not said
        feed(403, crate::infra::logs::RECENT, "");
        assert_eq!((blocked().await, passing().await), (json!(null), json!(null)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The targets down, for the alerts that ask for them
    #[tokio::test]
    async fn targets_down() {
        let (dir, r, app) = app_state("attack-down");
        std::fs::write(dir.join("sites/cloud.caddy"), "cloud.example {\n\treverse_proxy nowhere.invalid:80\n}\n").unwrap();
        std::fs::write(dir.join("sites/off.caddy.off"), "off.example {\n\treverse_proxy off.invalid:80\n}\n").unwrap();
        let down = |uri: &str| {
            let (r, uri) = (r.clone(), uri.to_string());
            async move { call(&r, "GET", &uri, &serde_json::Value::Null).await.1["down"].clone() }
        };
        // Not asked for: the checks stay asleep. Asked: none was done yet
        assert!(down("/api/attack").await.is_null() && !app.health.wanted(0));
        assert!(down("/api/attack?down=true").await.is_null() && app.health.wanted(0));
        app.health.run(vec!["nowhere.invalid:80".into(), "off.invalid:80".into()]).await;
        let v = down("/api/attack?down=true").await;
        assert_eq!((v.as_array().unwrap().len(), &v[0]["target"], &v[0]["sites"]), (1, &json!("nowhere.invalid:80"), &json!(["cloud"])));
        assert!(down("/api/attack").await.is_null());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A search waits for the one given up before it to end
    #[tokio::test]
    async fn searches_one_after_the_other() {
        let (dir, r, app) = app_state("search");
        let one = app.searching.clone().try_acquire_owned().unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(one);
        });
        assert_eq!(call(&r, "GET", "/api/search?from=1", &serde_json::Value::Null).await.0, StatusCode::OK);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn backup_and_restore() {
        use serde_json::json;
        let (dir, r, app) = app_state("backup");
        std::fs::write(dir.join("snippets.caddy"), "(base) {\n}\n").unwrap();
        std::fs::write(dir.join("sites/a.caddy"), "a.example {\n}\n").unwrap();
        std::fs::write(dir.join("sites/b.caddy.off"), "b.example {\n}\n").unwrap();
        std::fs::write(dir.join("notes.txt"), "not a backup").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", dir.join("sites/link.caddy")).unwrap();
        let (st, v) = call(&r, "GET", "/api/backup", &json!({})).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let files: Vec<&str> = v["files"].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(files, ["Caddyfile", "sites/a.caddy", "sites/b.caddy.off", "snippets.caddy"]);
        assert_eq!((v["caddyfile"].as_str(), v["sites_dir"].as_str()), (Some("Caddyfile"), Some("sites")));

        // A site restored disabled: its enabled file goes; another taken away
        let body = json!({ "files": { "sites/a.caddy.off": "a.example {\n\trespond 1\n}\n" }, "delete": ["sites/b.caddy.off", "sites/gone.caddy"] });
        let (st, v) = call(&r, "POST", "/api/backup/restore", &body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!((v["written"].as_u64(), v["deleted"].as_u64()), (Some(1), Some(2)));
        assert!(!dir.join("sites/a.caddy").exists() && dir.join("sites/a.caddy.off").exists() && !dir.join("sites/b.caddy.off").exists());

        // The settings follow their file
        let mut saved = app.saved();
        saved.blocks.push(serde_json::from_value(json!({ "ip": "192.0.2.1", "added": 1 })).unwrap());
        let text = serde_json::to_string(&saved).unwrap();
        let (st, v) = call(&r, "POST", "/api/backup/restore", &json!({ "files": { "caddy-sites-ui.json": text } })).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(app.blocks().len(), 1);
        let (st, _) = call(&r, "POST", "/api/backup/restore", &json!({ "delete": ["caddy-sites-ui.json"] })).await;
        assert_eq!(st, StatusCode::OK);
        assert!(app.blocks().is_empty() && !dir.join("caddy-sites-ui.json").exists());

        // Refused: outside the backup, through a link, both written and taken away
        for body in [
            json!({ "files": { "../x.caddy": "" } }),
            json!({ "files": { ".git/config": "" } }),
            json!({ "files": { "notes.txt": "" } }),
            json!({ "files": { "sites/link.caddy": "" } }),
            json!({ "files": { "sites/c.caddy": "" }, "delete": ["sites/c.caddy"] }),
            json!({ "files": { "caddy-sites-ui.json": "{" } }),
        ] {
            let (st, v) = call(&r, "POST", "/api/backup/restore", &body).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{body} {v}");
        }
        assert_eq!(std::fs::read_to_string("/etc/hostname").ok(), std::fs::read_to_string(dir.join("sites/link.caddy")).ok());

        // A twin that is a link is never followed nor taken away
        std::os::unix::fs::symlink("/etc/hostname", dir.join("sites/t.caddy.off")).unwrap();
        let (st, _) = call(&r, "POST", "/api/backup/restore", &json!({ "files": { "sites/t.caddy": "t {\n}\n" } })).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(std::fs::symlink_metadata(dir.join("sites/t.caddy.off")).unwrap().file_type().is_symlink() && !dir.join("sites/t.caddy").exists());
        // Settings that parse but are refused: nothing written
        let mut bad = app.saved();
        bad.blocks.push(serde_json::from_value(json!({ "ip": "not an address", "added": 1 })).unwrap());
        let (st, _) = call(&r, "POST", "/api/backup/restore", &json!({ "files": { "caddy-sites-ui.json": serde_json::to_string(&bad).unwrap() } })).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        // Too big for any route but the restore; the restore takes more than 2 MiB
        let big = "x".repeat(3 << 20);
        let (st, _) = call(&r, "PUT", "/api/settings", &json!({ "pad": big })).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
        let (st, v) = call(&r, "POST", "/api/backup/restore", &json!({ "files": { "sites/big.caddy": format!("# {big}\nbig {{\n}}\n") } })).await;
        assert_eq!(st, StatusCode::OK, "{v}");

        // Refused by Caddy: nothing changed
        std::fs::write(dir.join("fail-validate"), "").unwrap();
        let (st, _) = call(&r, "POST", "/api/backup/restore", &json!({ "files": { "sites/a.caddy": "x" } })).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!dir.join("sites/a.caddy").exists() && dir.join("sites/a.caddy.off").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn backup_sites_directory() {
        use serde_json::json;
        // Missing: made by a restore
        let (dir, r, _) = app_state("backup-mkdir");
        std::fs::remove_dir_all(dir.join("sites")).unwrap();
        let (st, v) = call(&r, "POST", "/api/backup/restore", &json!({ "files": { "sites/a.caddy": "a {\n}\n" } })).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(dir.join("sites/a.caddy").is_file());
        std::fs::remove_dir_all(&dir).unwrap();
        // A link: neither read nor written through
        let (dir, r, _) = app_state("backup-link");
        let elsewhere = dir.with_extension("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("x.caddy"), "secret").unwrap();
        std::fs::remove_dir_all(dir.join("sites")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("sites")).unwrap();
        let (st, v) = call(&r, "GET", "/api/backup", &json!({})).await;
        assert_eq!(st, StatusCode::OK);
        assert!(v["files"].get("sites/x.caddy").is_none(), "{v}");
        for body in [json!({ "files": { "sites/a.caddy": "a {\n}\n" } }), json!({ "delete": ["sites/x.caddy"] })] {
            let (st, _) = call(&r, "POST", "/api/backup/restore", &body).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        }
        assert!(!elsewhere.join("a.caddy").exists() && elsewhere.join("x.caddy").exists());
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&elsewhere).unwrap();
    }
}
