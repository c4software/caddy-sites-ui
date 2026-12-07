//! caddy-sites-ui: manage Caddy site files from a web page and watch the
//! access log live (feed, map, graph). No login of its own: put it behind
//! Caddy's forward_auth / an access list.

mod caddy;
mod config;
mod geo;
mod logs;
mod sites;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

struct App {
    cfg: Arc<config::Config>,
    logs: Arc<logs::Logs>,
    geo: Arc<geo::Geo>,
    caddy: caddy::Caddy,
}

type Shared = State<Arc<App>>;

struct ApiError(StatusCode, String, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1, "detail": self.2 }))).into_response()
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into(), String::new())
}

impl From<caddy::Failure> for ApiError {
    fn from(f: caddy::Failure) -> Self {
        ApiError(StatusCode::UNPROCESSABLE_ENTITY, f.message, f.detail)
    }
}

const INDEX: &str = include_str!("../static/index.html");
const APP_JS: &str = include_str!("../static/app.js");

fn page(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

/// Changes need this header: a cross-site form cannot send it without a
/// CORS preflight, which this server never accepts
async fn csrf(headers: HeaderMap, req: Request, next: Next) -> Result<Response, StatusCode> {
    if req.method() != Method::GET
        && req.method() != Method::HEAD
        && headers.get("x-requested-by").map(|v| v != "caddy-sites-ui").unwrap_or(true)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(req).await)
}

async fn info(State(app): Shared) -> Json<Value> {
    Json(json!({
        "base_domain": app.cfg.base_domain,
        "home": app.cfg.home,
        "snippets": app.cfg.snippets,
        "geo": app.geo.ready(),
        "loading": app.logs.loading.load(Ordering::Relaxed),
        "backlog_days": app.cfg.backlog_days,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

async fn list_sites(State(app): Shared) -> Result<Json<Value>, ApiError> {
    let list = sites::list(&app.cfg.sites_dir, &app.cfg.snippets)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "Dossier des sites illisible".into(), e.to_string()))?;
    let minute = (now() / 60.0) as i64;
    let agg = app.logs.agg.lock().unwrap();
    let stats: HashMap<&String, Value> = agg
        .hosts
        .iter()
        .map(|(host, minutes)| {
            let (mut day, mut hour) = (logs::Bucket::default(), 0);
            let mut spark = vec![0u64; 24];
            for (m, b) in minutes {
                day.total += b.total;
                day.blocked += b.blocked;
                day.errors += b.errors;
                if *m > minute - 60 {
                    hour += b.total;
                }
                let h = ((minute - m) / 60).clamp(0, 23) as usize;
                spark[23 - h] += b.total;
            }
            (host, json!({ "day": day, "hour": hour, "spark": spark }))
        })
        .collect();
    Ok(Json(json!({ "sites": list, "stats": stats })))
}

#[derive(Deserialize)]
struct SiteBody {
    name: Option<String>,
    spec: Option<sites::SiteSpec>,
    raw: Option<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

impl App {
    fn file(&self, name: &str, enabled: bool) -> PathBuf {
        let ext = if enabled { sites::ENABLED_EXT } else { sites::DISABLED_EXT };
        self.cfg.sites_dir.join(format!("{name}{ext}"))
    }

    /// Current file of a site: (path, enabled)
    fn existing(&self, name: &str) -> Option<(PathBuf, bool)> {
        [true, false].into_iter().map(|e| (self.file(name, e), e)).find(|(p, _)| p.exists())
    }

    fn content(&self, body: &SiteBody) -> Result<String, ApiError> {
        match (&body.spec, &body.raw) {
            (Some(spec), _) => {
                spec.check(&self.cfg.snippets).map_err(bad)?;
                Ok(spec.render(&self.cfg.snippets))
            }
            (None, Some(raw)) if !raw.trim().is_empty() => {
                let mut raw = raw.replace("\r\n", "\n");
                if !raw.ends_with('\n') {
                    raw.push('\n');
                }
                Ok(raw)
            }
            _ => Err(bad("Formulaire ou texte du site attendu")),
        }
    }
}

fn check_name(name: &str) -> Result<(), ApiError> {
    if sites::ok_name(name) {
        Ok(())
    } else {
        Err(bad("Nom de fichier invalide : minuscules, chiffres, - _ . uniquement"))
    }
}

async fn create_site(State(app): Shared, Json(body): Json<SiteBody>) -> Result<Json<Value>, ApiError> {
    let name = body.name.clone().unwrap_or_default();
    check_name(&name)?;
    if app.existing(&name).is_some() {
        return Err(ApiError(StatusCode::CONFLICT, format!("Le site « {name} » existe déjà"), String::new()));
    }
    let content = app.content(&body)?;
    app.caddy.apply(vec![caddy::Op::Write(app.file(&name, body.enabled), content)]).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn update_site(
    State(app): Shared,
    Path(name): Path<String>,
    Json(body): Json<SiteBody>,
) -> Result<Json<Value>, ApiError> {
    check_name(&name)?;
    let (path, _) = app.existing(&name).ok_or_else(|| bad(format!("Site inconnu : {name}")))?;
    let content = app.content(&body)?;
    app.caddy.apply(vec![caddy::Op::Write(path, content)]).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn toggle_site(State(app): Shared, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    check_name(&name)?;
    let (path, enabled) = app.existing(&name).ok_or_else(|| bad(format!("Site inconnu : {name}")))?;
    let content = std::fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?;
    app.caddy
        .apply(vec![caddy::Op::Write(app.file(&name, !enabled), content), caddy::Op::Delete(path)])
        .await?;
    Ok(Json(json!({ "ok": true, "enabled": !enabled })))
}

async fn delete_site(State(app): Shared, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    check_name(&name)?;
    let (path, _) = app.existing(&name).ok_or_else(|| bad(format!("Site inconnu : {name}")))?;
    app.caddy.apply(vec![caddy::Op::Delete(path)]).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn render(State(app): Shared, Json(spec): Json<sites::SiteSpec>) -> Result<Json<Value>, ApiError> {
    spec.check(&app.cfg.snippets).map_err(bad)?;
    Ok(Json(json!({ "text": spec.render(&app.cfg.snippets) })))
}

async fn reload(State(app): Shared) -> Result<Json<Value>, ApiError> {
    app.caddy.reload().await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct Since {
    since: Option<f64>,
}

async fn ips(State(app): Shared, Query(q): Query<Since>) -> Json<Value> {
    let limit = q.since.map(|s| now() - s).unwrap_or(0.0);
    let agg = app.logs.agg.lock().unwrap();
    let list: Vec<Value> = agg
        .ips
        .values()
        .filter(|s| s.last >= limit && s.lat.is_some())
        .map(|s| {
            let mut hosts: Vec<(&String, &u64)> = s.hosts.iter().collect();
            hosts.sort_by(|a, b| b.1.cmp(a.1));
            hosts.truncate(6);
            json!({
                "ip": s.ip, "kind": s.kind, "cc": s.cc, "country": s.country, "city": s.city,
                "lat": s.lat, "lon": s.lon, "count": s.count, "first": s.first, "last": s.last,
                "hosts": hosts, "status": s.status,
            })
        })
        .collect();
    Json(json!({ "ips": list, "total": agg.ips.len() }))
}

async fn recent(State(app): Shared) -> Json<Value> {
    let agg = app.logs.agg.lock().unwrap();
    Json(json!({ "events": agg.recent }))
}

async fn events(State(app): Shared) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let stream = BroadcastStream::new(app.logs.tx.subscribe())
        .filter_map(|m| m.ok().map(|json| Ok(SseEvent::default().data(json.as_str()))));
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Arc::new(config::Config::from_env());
    let geo = Arc::new(geo::Geo::new(cfg.geo_dir.clone()));
    let logs = Arc::new(logs::Logs::new(cfg.clone(), geo.clone()));
    {
        let geo = geo.clone();
        std::thread::spawn(move || geo.refresh_loop());
        let logs = logs.clone();
        std::thread::spawn(move || logs.follow());
    }
    let app = Arc::new(App { caddy: caddy::Caddy::new(cfg.clone()), cfg: cfg.clone(), logs, geo });

    let router = Router::new()
        .route("/", get(|| async { page("text/html; charset=utf-8", INDEX) }))
        .route("/app.js", get(|| async { page("text/javascript; charset=utf-8", APP_JS) }))
        .route("/api/info", get(info))
        .route("/api/sites", get(list_sites).post(create_site))
        .route("/api/sites/{name}", axum::routing::put(update_site).delete(delete_site))
        .route("/api/sites/{name}/toggle", post(toggle_site))
        .route("/api/render", post(render))
        .route("/api/reload", post(reload))
        .route("/api/ips", get(ips))
        .route("/api/recent", get(recent))
        .route("/api/events", get(events))
        .layer(middleware::from_fn(csrf))
        .with_state(app);

    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    eprintln!("caddy-sites-ui listening on {}", cfg.listen);
    axum::serve(listener, router).await?;
    Ok(())
}
