//! caddy-sites-ui: manage Caddy site files from a web page and watch the
//! access log live (feed, map, graph). No login of its own: put it behind
//! Caddy's forward_auth / an access list.

mod caddy;
mod config;
mod geo;
mod logs;
mod settings;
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
use std::sync::{Arc, RwLock};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

struct App {
    cfg: Arc<config::Config>,
    /// Snippet roles of the form (settings page)
    snippets: RwLock<config::Snippets>,
    logs: Arc<logs::Logs>,
    geo: Arc<geo::Geo>,
    caddy: caddy::Caddy,
    /// Held by each change, from reading files to saving settings
    edit: tokio::sync::Mutex<()>,
    /// Named events of the page stream besides requests: site list, statistics
    ui: tokio::sync::broadcast::Sender<(&'static str, Arc<String>)>,
    /// Last site list sent on the stream, to send only changes
    last_sites: std::sync::Mutex<String>,
}

impl App {
    /// Sends the site list on the stream when it changed (from the page or by hand)
    fn notify_sites(&self) {
        let Ok(v) = sites_value(self) else { return };
        let text = v.to_string();
        let mut last = self.last_sites.lock().unwrap();
        if *last != text {
            *last = text.clone();
            let _ = self.ui.send(("sites", Arc::new(text)));
        }
    }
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
/// Changes need the `x-requested-by` header (a cross-site form cannot send it).
/// They run one at a time, from reading the files to saving the settings, in
/// a task of their own: a closed tab or a proxy timeout cannot stop one
/// between writing a file and putting it back.
async fn guard(State(app): Shared, headers: HeaderMap, req: Request, next: Next) -> Result<Response, StatusCode> {
    if req.method() == Method::GET || req.method() == Method::HEAD {
        return Ok(next.run(req).await);
    }
    if headers.get("x-requested-by").map(|v| v != "caddy-sites-ui").unwrap_or(true) {
        return Err(StatusCode::FORBIDDEN);
    }
    let preview = req.uri().path() == "/api/render";
    tokio::spawn(async move {
        let _one = app.edit.lock().await;
        let res = next.run(req).await;
        if res.status().is_success() && !preview {
            app.notify_sites();
        }
        res
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn info(State(app): Shared) -> Json<Value> {
    Json(info_value(&app))
}

fn info_value(app: &App) -> Value {
    json!({
        "base_domain": app.cfg.base_domain,
        "home": app.cfg.home,
        "snippets": app.sn(),
        "geo": app.geo.ready(),
        "loading": app.logs.loading.load(Ordering::Relaxed),
        "backlog_days": app.cfg.backlog_days,
        "version": env!("CARGO_PKG_VERSION"),
    })
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

async fn list_sites(State(app): Shared) -> Result<Json<Value>, ApiError> {
    let list = sites::list(&app.cfg.sites_dir, &app.sn())
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "Dossier des sites illisible".into(), e.to_string()))?;
    Ok(Json(json!({ "sites": list, "stats": host_stats(&app) })))
}

/// Site files and the form's snippet roles
fn sites_value(app: &App) -> std::io::Result<Value> {
    let sn = app.sn();
    let list = sites::list(&app.cfg.sites_dir, &sn)?;
    Ok(json!({ "sites": list, "roles": sn }))
}

/// Per host: last 24 h, last hour, and requests per hour
fn host_stats(app: &App) -> Value {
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
    json!(stats)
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
    fn sn(&self) -> config::Snippets {
        let mut sn = self.snippets.read().unwrap().clone();
        sn.bodies = settings::bodies(&self.cfg.conf_dir, &self.cfg.caddyfile);
        sn
    }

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
                let sn = self.sn();
                spec.check(&sn).map_err(bad)?;
                Ok(spec.render(&sn))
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
    let sn = app.sn();
    spec.check(&sn).map_err(bad)?;
    Ok(Json(json!({ "text": spec.render(&sn) })))
}

async fn reload(State(app): Shared) -> Result<Json<Value>, ApiError> {
    app.caddy.reload().await?;
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------- settings

fn owned_write(path: &std::path::Path, content: &str, owner_of: &std::path::Path) -> std::io::Result<()> {
    caddy::write_owned(path, content.as_bytes(), owner_of)
}

impl App {
    /// Site files (and snippets, as "(name)") importing each snippet
    fn usage(&self) -> HashMap<String, Vec<String>> {
        let mut used: HashMap<String, Vec<String>> = HashMap::new();
        for s in sites::list(&self.cfg.sites_dir, &self.sn()).unwrap_or_default() {
            for i in sites::imports(&s.raw) {
                used.entry(i).or_default().push(s.name.clone());
            }
        }
        for (name, body) in &self.sn().bodies {
            for i in sites::imports_nodes(body) {
                if i == *name {
                    continue;
                }
                used.entry(i).or_default().push(format!("({name})"));
            }
        }
        used
    }

    /// Where a snippet is, or where a new one goes
    fn snippet_path(&self, name: &str, found: &[settings::SnippetInfo]) -> Result<(PathBuf, bool), ApiError> {
        if let Some(s) = found.iter().find(|s| s.name == name) {
            return Ok((self.cfg.conf_dir.join(&s.file), true));
        }
        let file = self.snippets_file(found).ok_or_else(|| {
            bad("Aucun fichier de snippets trouvé (par ex. snippets.caddy importé par le Caddyfile)")
        })?;
        Ok((self.cfg.conf_dir.join(file), false))
    }

    fn save_settings(&self, saved: settings::Saved) -> Result<(), ApiError> {
        settings::check(&saved).map_err(bad)?;
        let json = serde_json::to_string_pretty(&saved).unwrap() + "\n";
        owned_write(&self.cfg.conf_dir.join(settings::FILE), &json, &self.cfg.sites_dir)
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "Réglages non enregistrés".into(), e.to_string()))?;
        *self.snippets.write().unwrap() = saved.into();
        Ok(())
    }

    /// File where new snippets go: the first one already holding snippets,
    /// other than the Caddyfile
    fn snippets_file(&self, found: &[settings::SnippetInfo]) -> Option<String> {
        let caddyfile = self.cfg.caddyfile.file_name()?.to_string_lossy().to_string();
        found.iter().map(|s| s.file.clone()).find(|f| *f != caddyfile).or_else(|| {
            // No snippet left: any other *.caddy next to the Caddyfile
            settings::conf_files(&self.cfg.conf_dir, &self.cfg.caddyfile)
                .into_iter()
                .skip(1)
                .find_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        })
    }
}

async fn get_settings(State(app): Shared) -> Json<Value> {
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    Json(json!({
        "roles": settings::Saved::from(&app.sn()),
        "snippets": found,
        "snippets_file": app.snippets_file(&found),
        "used": app.usage(),
        "file": settings::FILE,
    }))
}

async fn put_settings(State(app): Shared, Json(saved): Json<settings::Saved>) -> Result<Json<Value>, ApiError> {
    app.save_settings(saved)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct AccessBody {
    label: String,
    ranges: Vec<String>,
}

async fn put_access(
    State(app): Shared,
    Path(name): Path<String>,
    Json(body): Json<AccessBody>,
) -> Result<Json<Value>, ApiError> {
    if !settings::ok_snippet_name(&name) {
        return Err(bad("Nom invalide : lettres, chiffres, _ et - uniquement"));
    }
    let ranges: Vec<String> = body.ranges.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    if ranges.is_empty() {
        return Err(bad("Au moins une plage d'adresses est nécessaire"));
    }
    if let Some(r) = ranges.iter().find(|r| !settings::ok_range(r)) {
        return Err(bad(format!("Plage invalide : {r} (ex. 192.168.0.0/16, 10.0.0.1, fd00::/8)")));
    }
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    let file = match found.iter().find(|s| s.name == name) {
        Some(s) if s.ranges.is_none() => {
            return Err(bad(format!("Le snippet {name} ne contient pas qu'une liste d'adresses : modifiez-le à la main")))
        }
        Some(s) => s.file.clone(),
        None => app.snippets_file(&found).ok_or_else(|| {
            bad("Aucun fichier de snippets trouvé (par ex. snippets.caddy importé par le Caddyfile)")
        })?,
    };
    let path = app.cfg.conf_dir.join(&file);
    let text = std::fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?;
    let new = settings::replace_snippet(&text, &name, Some(&settings::render_access(&name, &ranges))).map_err(bad)?;
    // Settings checked before Caddy is touched
    let mut saved = settings::Saved::from(&app.sn());
    let label = body.label.trim().to_string();
    match saved.access.iter_mut().find(|a| a.snippet == name) {
        Some(a) => a.label = label,
        None => saved.access.push(config::AccessProfile { snippet: name.clone(), label }),
    }
    settings::check(&saved).map_err(bad)?;
    app.caddy.apply(vec![caddy::Op::Write(path, new)]).await?;
    app.save_settings(saved)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct SnippetBody {
    text: String,
}

async fn put_snippet(
    State(app): Shared,
    Path(name): Path<String>,
    Json(body): Json<SnippetBody>,
) -> Result<Json<Value>, ApiError> {
    if !settings::ok_snippet_name(&name) {
        return Err(bad("Nom invalide : lettres, chiffres, _ et - uniquement"));
    }
    let mut text = body.text.replace("\r\n", "\n").trim().to_string();
    text.push('\n');
    settings::check_snippet_text(&name, &text).map_err(bad)?;
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    let (path, _) = app.snippet_path(&name, &found)?;
    let current = std::fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?;
    let new = settings::replace_snippet(&current, &name, Some(&text)).map_err(bad)?;
    app.caddy.apply(vec![caddy::Op::Write(path, new)]).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_snippet(State(app): Shared, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    if let Some(users) = app.usage().get(&name) {
        return Err(bad(format!("Encore utilisé par : {}", users.join(", "))));
    }
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    let (path, exists) = app.snippet_path(&name, &found)?;
    if !exists {
        return Err(bad(format!("Snippet inconnu : {name}")));
    }
    let current = std::fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?;
    let new = settings::replace_snippet(&current, &name, None).map_err(bad)?;
    app.caddy.apply(vec![caddy::Op::Write(path, new)]).await?;
    let mut saved = settings::Saved::from(&app.sn());
    for role in [&mut saved.tls, &mut saved.tls_no_hsts, &mut saved.sso, &mut saved.public] {
        if *role == name {
            role.clear();
        }
    }
    saved.access.retain(|a| a.snippet != name);
    app.save_settings(saved)?;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_access(State(app): Shared, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    if let Some(sites) = app.usage().get(&name) {
        return Err(bad(format!("Encore utilisé par : {}", sites.join(", "))));
    }
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    if let Some(s) = found.iter().find(|s| s.name == name) {
        if s.ranges.is_none() {
            return Err(bad(format!("Le snippet {name} ne contient pas qu'une liste d'adresses : retirez-le à la main")));
        }
        let path = app.cfg.conf_dir.join(&s.file);
        let text = std::fs::read_to_string(&path).map_err(|e| bad(e.to_string()))?;
        let new = settings::replace_snippet(&text, &name, None).map_err(bad)?;
        app.caddy.apply(vec![caddy::Op::Write(path, new)]).await?;
    }
    let mut saved = settings::Saved::from(&app.sn());
    saved.access.retain(|a| a.snippet != name);
    app.save_settings(saved)?;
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

#[derive(Deserialize)]
struct RecentQuery {
    /// Comma-separated hosts: only their requests
    host: Option<String>,
}

async fn recent(State(app): Shared, Query(q): Query<RecentQuery>) -> Json<Value> {
    let hosts: Vec<String> = q.host.unwrap_or_default().split(',').map(|h| h.trim().to_lowercase()).filter(|h| !h.is_empty()).collect();
    Json(json!({ "events": recent_events(&app, &hosts) }))
}

/// Last requests, all of them or those of some hosts
fn recent_events(app: &App, hosts: &[String]) -> Value {
    let agg = app.logs.agg.lock().unwrap();
    let mut events: Vec<&logs::Event> = agg
        .recent
        .iter()
        .rev()
        .filter(|e| hosts.is_empty() || hosts.iter().any(|h| e.host.split(':').next().unwrap_or("").eq_ignore_ascii_case(h)))
        .take(logs::RECENT_SENT)
        .collect();
    events.reverse();
    json!(events)
}


/// The page's only stream: first `hello` (settings, last requests, sites,
/// statistics), then each request as it is logged, the site list when it
/// changes and the statistics every minute
async fn events(State(app): Shared) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let requests = BroadcastStream::new(app.logs.tx.subscribe())
        .filter_map(|m| m.ok().map(|json| Ok(SseEvent::default().data(json.as_str()))));
    let named = BroadcastStream::new(app.ui.subscribe())
        .filter_map(|m| m.ok().map(|(name, json)| Ok(SseEvent::default().event(name).data(json.as_str()))));
    let hello = json!({
        "info": info_value(&app),
        "recent": recent_events(&app, &[]),
        "sites": sites_value(&app).ok(),
        "stats": host_stats(&app),
    });
    let first = tokio_stream::once(Ok(SseEvent::default().event("hello").data(hello.to_string())));
    Sse::new(first.chain(requests.merge(named))).keep_alive(KeepAlive::default())
}

/// Every minute, while a page is open: statistics, and the site list if the
/// files were changed by hand
fn spawn_ticker(app: Arc<App>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.tick().await;
        loop {
            tick.tick().await;
            if app.ui.receiver_count() == 0 {
                continue;
            }
            let stats = json!({ "stats": host_stats(&app), "info": info_value(&app) });
            let _ = app.ui.send(("stats", Arc::new(stats.to_string())));
            app.notify_sites();
        }
    });
}

/// New installation: no Caddyfile yet, write a minimal one, the base
/// snippets and the settings, so that Caddy can start on them
fn init_conf(cfg: &config::Config) -> anyhow::Result<()> {
    if !cfg.caddyfile.exists() && cfg.bootstrap {
        std::fs::create_dir_all(&cfg.sites_dir)?;
        let b = settings::bootstrap(&cfg.admin, &cfg.acme_email, &cfg.caddy_log_path, &cfg.sites_subdir);
        let snippets = cfg.conf_dir.join("snippets.caddy");
        if !snippets.exists() {
            owned_write(&snippets, &b.snippets, &cfg.conf_dir)?;
        }
        let saved = cfg.conf_dir.join(settings::FILE);
        if !saved.exists() {
            owned_write(&saved, &(serde_json::to_string_pretty(&b.saved)? + "\n"), &cfg.conf_dir)?;
        }
        if !cfg.ui_host.is_empty() {
            let spec = sites::SiteSpec {
                hosts: vec![cfg.ui_host.clone()],
                description: "Cette interface (réseau local seulement)".into(),
                upstream: cfg.ui_upstream.clone(),
                hsts: false,
                access: b.saved.access[0].snippet.clone(),
                streaming: true,
                ..Default::default()
            };
            let sn: config::Snippets = b.saved.clone().into();
            spec.check(&sn).map_err(|e| anyhow::anyhow!("UI_HOST: {e}"))?;
            owned_write(&cfg.sites_dir.join("caddy-ui.caddy"), &spec.render(&sn), &cfg.conf_dir)?;
        }
        owned_write(&cfg.caddyfile, &b.caddyfile, &cfg.conf_dir)?;
        eprintln!("new installation: {} written", cfg.caddyfile.display());
    } else if cfg.caddyfile.exists() && !cfg.sites_dir.exists() {
        std::fs::create_dir_all(&cfg.sites_dir)?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Arc::new(config::Config::from_env());
    init_conf(&cfg)?;
    let geo = Arc::new(geo::Geo::new(cfg.geo_dir.clone()));
    let logs = Arc::new(logs::Logs::new(cfg.clone(), geo.clone()));
    {
        let geo = geo.clone();
        std::thread::spawn(move || geo.refresh_loop());
        let logs = logs.clone();
        std::thread::spawn(move || logs.follow());
    }
    let snippets = RwLock::new(settings::load(&cfg.conf_dir, &cfg.snippets));
    let app = Arc::new(App {
        caddy: caddy::Caddy::new(cfg.clone()),
        cfg: cfg.clone(),
        snippets,
        logs,
        geo,
        edit: tokio::sync::Mutex::new(()),
        ui: tokio::sync::broadcast::channel(64).0,
        last_sites: std::sync::Mutex::new(String::new()),
    });
    spawn_ticker(app.clone());

    let router = Router::new()
        .route("/", get(|| async { page("text/html; charset=utf-8", INDEX) }))
        .route("/app.js", get(|| async { page("text/javascript; charset=utf-8", APP_JS) }))
        .route("/api/info", get(info))
        .route("/api/sites", get(list_sites).post(create_site))
        .route("/api/sites/{name}", axum::routing::put(update_site).delete(delete_site))
        .route("/api/sites/{name}/toggle", post(toggle_site))
        .route("/api/render", post(render))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/access/{name}", axum::routing::put(put_access).delete(delete_access))
        .route("/api/snippets/{name}", axum::routing::put(put_snippet).delete(delete_snippet))
        .route("/api/reload", post(reload))
        .route("/api/ips", get(ips))
        .route("/api/recent", get(recent))
        .route("/api/events", get(events))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app);

    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    eprintln!("caddy-sites-ui listening on {}", cfg.listen);
    axum::serve(listener, router).await?;
    Ok(())
}
