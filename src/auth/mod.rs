//! Login. With OIDC_ISSUER, through an OpenID Connect provider; otherwise
//! with AUTH_USER, one user and its password; otherwise none, as before
//! (the page is protected in front of it, by Caddy's forward_auth or an
//! access list). A login gives a signed session cookie.
//!
//! Without a session: the page sends to the login, the API answers 401.
//! Open without one: the login itself, the page's own files (code, no
//! data), /healthz, /mcp (its own token) and /api/status with STATUS_TOKEN or the MCP token.
//!
//! A session ends at its end, at a logout (its id is kept as revoked until
//! then, on disk), and when the login settings change (the user, its
//! password, the provider, who is let in): their fingerprint is in it.

mod oidc;
pub mod password;
pub mod session;

use crate::app::App;
use crate::config::Config;
use crate::sync::{Locked, ReadWrite};
use axum::extract::{Form, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Failed logins in a minute from one address before its next ones are refused outright
const MAX_FAILURES: usize = 10;
/// Addresses whose failures are counted, at most
const MAX_FAILING: usize = 1000;
/// Failed logins in a minute from all addresses together before every
/// login is refused for a while: X-Forwarded-For can be forged by a client
/// that reaches the port directly, this bounds what it gains
const MAX_FAILURES_ALL: usize = 100;
/// Shortest STATUS_TOKEN and MCP_TOKEN accepted
const MIN_TOKEN: usize = 32;
/// Kind of the session cookie (signed with it)
const SESSION_KIND: &str = "session";
/// Passwords checked at the same time (Argon2 takes memory and time on purpose)
static CHECKING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub enum Mode {
    Off,
    Password { user: String, password: password::Stored },
    Oidc(Box<oidc::Oidc>),
}

impl Mode {
    fn name(&self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Password { .. } => "password",
            Mode::Oidc(_) => "oidc",
        }
    }
}

pub struct Auth {
    pub mode: Mode,
    keys: session::Keys,
    /// Login settings, short hash: sessions made with other ones are not taken
    fingerprint: String,
    hours: u64,
    secure: bool,
    status_token: Option<String>,
    /// Failed logins by client address
    failures: Mutex<HashMap<std::net::IpAddr, VecDeque<Instant>>>,
    /// Names the page may be asked by (against DNS rebinding), besides the sites' hosts
    hosts: Vec<String>,
    /// Proxies whose X-Forwarded-For gives the client's address
    proxies: Vec<Range>,
    /// Hosts of the sites, read again every few seconds
    site_hosts: Mutex<(Option<Instant>, Vec<String>)>,
    /// Sessions ended by a logout: id → end (seconds), kept in `revoked_file`
    revoked: Mutex<HashMap<String, u64>>,
    revoked_file: PathBuf,
    /// Bumped at each logout: live streams check whether theirs ended
    pub logouts: tokio::sync::watch::Sender<u64>,
}

/// The user of a request, for the handlers: name, session end and id
#[derive(Clone)]
pub struct User {
    pub name: String,
    pub end: u64,
    pub id: String,
}

impl User {
    /// A user of no session (the MCP token)
    pub fn named(name: &str) -> User {
        User { name: name.to_string(), end: u64::MAX, id: String::new() }
    }
}

#[derive(Serialize, Deserialize)]
struct Session {
    /// User
    u: String,
    /// Login settings it was made with (mode and fingerprint)
    m: String,
    /// End (seconds)
    e: u64,
    /// Id, for a logout
    j: String,
}

impl Auth {
    /// From the configuration; refuses one that is incomplete
    pub fn new(cfg: &Config) -> anyhow::Result<Auth> {
        let a = &cfg.auth;
        let mut print: Vec<u8> = Vec::new();
        let mut add = |part: &[u8]| {
            print.extend_from_slice(part);
            print.push(0);
        };
        for (name, token) in [("STATUS_TOKEN", &a.status_token), ("MCP_TOKEN", &cfg.mcp.token)] {
            anyhow::ensure!(token.as_ref().is_none_or(|t| t.len() >= MIN_TOKEN), "{name} : au moins {MIN_TOKEN} caractères (par ex. openssl rand -hex 32)");
        }
        let mode = match (&a.oidc, &a.user) {
            (Some(o), _) => {
                if a.user.is_some() {
                    eprintln!("auth: OIDC is set, AUTH_USER is ignored");
                }
                for part in [&o.issuer, &o.client_id, &o.users.join(","), &o.groups.join(","), &o.groups_claim] {
                    add(part.as_bytes());
                }
                add(if o.allow_any { b"any" } else { b"lists" });
                Mode::Oidc(Box::new(oidc::Oidc::new(o.clone(), a.public_url.as_deref())?))
            }
            (None, Some(user)) => {
                for part in [Some(user), a.password_hash.as_ref(), a.password.as_ref()] {
                    add(part.map(String::as_bytes).unwrap_or_default());
                }
                Mode::Password { user: user.clone(), password: password::Stored::new(a.password_hash.as_deref(), a.password.as_deref())? }
            }
            (None, None) => Mode::Off,
        };
        if matches!(mode, Mode::Off) {
            eprintln!("auth: no login (set OIDC_ISSUER or AUTH_USER): protect the page in front of it");
        }
        let dir = cfg.state_dir.clone();
        if !matches!(mode, Mode::Off) && a.session_secret.is_none() && dir.starts_with(&cfg.conf_dir) {
            eprintln!("auth: session key kept under CONF_DIR, which Caddy reads: set STATE_DIR or SESSION_SECRET");
        }
        let keys = session::Keys::load(a.session_secret.as_deref(), &dir)?;
        let fingerprint = format!("{}-{}", mode.name(), keys.digest(&print));
        let mut hosts: Vec<String> = a.allowed_hosts.clone();
        for h in [a.public_url.as_deref().and_then(|u| url::Url::parse(u).ok()).and_then(|u| u.host_str().map(str::to_string)), Some(cfg.ui_host.clone())].into_iter().flatten() {
            hosts.push(h);
        }
        let mut hosts: Vec<String> = hosts.iter().map(|h| crate::logs::host_name(h).trim_end_matches('.').to_string()).filter(|h| !h.is_empty()).collect();
        hosts.dedup();
        let revoked_file = dir.join("logouts.json");
        let revoked = std::fs::read_to_string(&revoked_file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Ok(Auth {
            mode,
            keys,
            fingerprint,
            hours: a.session_hours,
            secure: !a.insecure_cookies,
            status_token: a.status_token.clone(),
            failures: Mutex::new(HashMap::new()),
            hosts,
            proxies: trusted_proxies(&a.trusted_proxies)?,
            site_hosts: Mutex::new((None, Vec::new())),
            revoked: Mutex::new(revoked),
            revoked_file,
            logouts: tokio::sync::watch::Sender::new(0),
        })
    }

    pub fn off(&self) -> bool {
        matches!(self.mode, Mode::Off)
    }

    fn cookie_name(&self, suffix: &str) -> String {
        // __Host-: only over https, for this host and path /
        format!("{}csu{suffix}", if self.secure { "__Host-" } else { "" })
    }

    fn set_cookie(&self, suffix: &str, value: &str, max_age: u64) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        let c = format!("{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}", self.cookie_name(suffix));
        HeaderValue::from_str(&c).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    /// The user of a session cookie still valid
    pub fn user(&self, headers: &HeaderMap) -> Option<User> {
        let s: Session = self.keys.open(SESSION_KIND, session::cookie(headers, &self.cookie_name(""))?)?;
        let valid = s.e > crate::app::now() as u64 && s.m == self.fingerprint && !self.revoked.locked().contains_key(&s.j);
        valid.then_some(User { name: s.u, end: s.e, id: s.j })
    }

    /// Whether a session was ended by a logout
    pub fn is_revoked(&self, id: &str) -> bool {
        !id.is_empty() && self.revoked.locked().contains_key(id)
    }

    fn revoke(&self, user: &User) {
        let now = crate::app::now() as u64;
        {
            // Written under the lock: two logouts never write over each other
            let mut r = self.revoked.locked();
            r.retain(|_, end| *end > now);
            r.insert(user.id.clone(), user.end);
            let json = serde_json::to_string(&*r).unwrap_or_default();
            if let Err(e) = session::write_private(&self.revoked_file, &json) {
                eprintln!("auth: logout not kept on disk ({e}): the session works again after a restart");
            }
        }
        self.logouts.send_modify(|n| *n += 1);
    }

    fn login_response(&self, user: &str, next: &str) -> Response {
        let max_age = self.hours * 3600;
        let s = Session { u: user.to_string(), m: self.fingerprint.clone(), e: crate::app::now() as u64 + max_age, j: session::token() };
        let mut r = Redirect::to(next).into_response();
        r.headers_mut().append(header::SET_COOKIE, self.set_cookie("", &self.keys.seal(SESSION_KIND, &s), max_age));
        r.headers_mut().append(header::SET_COOKIE, self.set_cookie("-login", "", 0));
        r
    }

    fn status_token_ok(&self, headers: &HeaderMap) -> bool {
        self.status_token.as_deref().is_some_and(|t| bearer_is(headers, t))
    }

    /// Too many failed logins lately from this address: refused without
    /// checking (others still get in: one address cannot lock the admin out)
    fn throttled(&self, ip: std::net::IpAddr) -> bool {
        let mut all = self.failures.locked();
        let recent = |t: &Instant| t.elapsed() <= Duration::from_secs(60);
        if all.values().map(|f| f.iter().filter(|t| recent(t)).count()).sum::<usize>() >= MAX_FAILURES_ALL {
            return true;
        }
        let Some(f) = all.get_mut(&ip) else { return false };
        while f.front().is_some_and(|t| t.elapsed() > Duration::from_secs(60)) {
            f.pop_front();
        }
        f.len() >= MAX_FAILURES
    }

    fn failed(&self, ip: std::net::IpAddr) {
        let mut all = self.failures.locked();
        if all.len() >= MAX_FAILING && !all.contains_key(&ip) {
            all.retain(|_, f| f.back().is_some_and(|t| t.elapsed() < Duration::from_secs(60)));
            if all.len() >= MAX_FAILING {
                return;
            }
        }
        let f = all.entry(ip).or_default();
        f.push_back(Instant::now());
        // Never more than the window needs
        while f.len() > MAX_FAILURES {
            f.pop_front();
        }
    }

    /// Whether the page may answer to this Host: an address, localhost, a
    /// name without a dot (a container), a name set (PUBLIC_URL, UI_HOST,
    /// ALLOWED_HOSTS) or the host of a site. Not any other name, which a
    /// page of another site could make point here (DNS rebinding).
    fn host_allowed(&self, app: &App, host: &str) -> bool {
        let name = crate::logs::host_name(host);
        let name = name.trim_end_matches('.');
        let name = name.to_string();
        if name.is_empty() {
            return false;
        }
        if name.parse::<std::net::IpAddr>().is_ok() || name == "localhost" || name.ends_with(".localhost") || !name.contains('.') || self.hosts.contains(&name) {
            return true;
        }
        let mut cache = self.site_hosts.locked();
        if cache.0.is_none_or(|at| at.elapsed() > Duration::from_secs(10)) {
            let list = app.site_list().unwrap_or_default();
            cache.1 = list.iter().flat_map(|s| s.hosts.iter()).map(|a| crate::logs::host_name(crate::certs::without_scheme(a).split('/').next().unwrap_or_default())).collect();
            cache.0 = Some(Instant::now());
        }
        cache.1.iter().any(|h| *h == name || h.strip_prefix("*.").is_some_and(|base| name.strip_suffix(base).is_some_and(|sub| sub.len() > 1 && sub.ends_with('.') && !sub[..sub.len() - 1].contains('.'))))
    }

    /// Resolves when the session of `user` ends: its end, or a logout
    pub async fn ended(&self, user: &User) {
        let wait = user.end.saturating_sub(crate::app::now() as u64).min(400 * 86400);
        let mut logouts = self.logouts.subscribe();
        let revoked = async {
            // A logout between the request's check and the subscription
            if self.is_revoked(&user.id) {
                return;
            }
            while logouts.changed().await.is_ok() {
                if self.is_revoked(&user.id) {
                    return;
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = revoked => {}
        }
    }
}

/// Whether the request carries `Authorization: Bearer <token>` (constant time)
pub fn bearer_is(headers: &HeaderMap, token: &str) -> bool {
    !token.is_empty() && bearer_matches(headers, &Sha256::digest(token.as_bytes()).into())
}

/// The bearer token given, compared by its SHA-256
pub fn bearer_matches(headers: &HeaderMap, digest: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("").trim();
    !given.is_empty() && bool::from(Sha256::digest(given.as_bytes()).ct_eq(digest))
}

/// /api/status without a session: STATUS_TOKEN, or the MCP token (its status tool reads the same)
pub fn status_bearer(app: &App, headers: &HeaderMap) -> bool {
    app.auth.status_token_ok(headers) || app.mcp.reading().token.is_some_and(|d| bearer_matches(headers, &d))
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

/// Every request: let in, sent to the login, or refused
pub async fn gate(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    let auth = &app.auth;
    let path = req.uri().path();
    // Asked by a name that is not this page's: refused in every mode (HTTP/2 gives it in the URI)
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).or(req.uri().host()).unwrap_or("");
    if path != "/healthz" && !auth.host_allowed(&app, host) {
        eprintln!("auth: refused, unknown host {}", crate::app::loggable(host));
        return (StatusCode::MISDIRECTED_REQUEST, "Nom d'hôte inconnu : ajoutez-le à ALLOWED_HOSTS\n").into_response();
    }
    if auth.off() || open_path(path) {
        return next.run(req).await;
    }
    if path == "/api/status" && status_bearer(&app, req.headers()) {
        return next.run(req).await;
    }
    match auth.user(req.headers()) {
        Some(u) => {
            req.extensions_mut().insert(u);
            next.run(req).await
        }
        None if path == "/api" || path.starts_with("/api/") => {
            (StatusCode::UNAUTHORIZED, [(header::CACHE_CONTROL, "no-store")], Json(json!({ "error": "Connexion nécessaire", "detail": "" }))).into_response()
        }
        None => {
            let here = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
            Redirect::to(&format!("/auth/login?next={}", enc(here))).into_response()
        }
    }
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Nothing of the login is kept by a cache
async fn no_store(mut r: Response) -> Response {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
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
                    eprintln!("auth: OIDC: {}", crate::app::loggable(&e.detail));
                    error_redirect(e.code, &next)
                }
            };
        }
    }
    crate::web::page("login.html", &headers)
}

/// Back to the login page with an error code (the page has the words: no
/// text from the request or the provider is shown)
fn error_redirect(code: &str, next: &str) -> Response {
    Redirect::to(&format!("/auth/login?error={}&next={}", enc(code), enc(next))).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    user: String,
    password: String,
    next: Option<String>,
}

/// An address range `ip/bits` (an address alone: all its bits)
#[derive(Clone, Copy, Debug)]
struct Range(std::net::IpAddr, u8);

impl Range {
    fn parse(s: &str) -> Option<Range> {
        let (ip, bits) = s.trim().split_once('/').map_or((s.trim(), None), |(i, b)| (i, Some(b)));
        let ip: std::net::IpAddr = ip.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(b) => b.parse().ok().filter(|b| *b <= max)?,
            None => max,
        };
        Some(Range(ip, bits))
    }

    fn contains(&self, ip: std::net::IpAddr) -> bool {
        let wide = |ip: std::net::IpAddr| match ip {
            std::net::IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
            std::net::IpAddr::V6(v) => (u128::from(v), 128),
        };
        let ((a, la), (b, lb)) = (wide(self.0), wide(ip));
        if la != lb {
            return false;
        }
        let shift = la - u32::from(self.1);
        self.1 == 0 || a >> shift == b >> shift
    }
}

/// Proxies whose X-Forwarded-For is believed (TRUSTED_PROXIES): by default
/// private networks and this machine, where Caddy is; `none` for none
fn trusted_proxies(list: &[String]) -> anyhow::Result<Vec<Range>> {
    if list.iter().any(|s| s.eq_ignore_ascii_case("none")) {
        anyhow::ensure!(list.len() == 1, "TRUSTED_PROXIES : none seul, ou des adresses");
        return Ok(Vec::new());
    }
    let defaults = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"];
    let list: Vec<String> = if list.is_empty() { defaults.iter().map(|s| s.to_string()).collect() } else { list.to_vec() };
    list.iter().map(|s| Range::parse(s).ok_or_else(|| anyhow::anyhow!("TRUSTED_PROXIES : {s:?} n'est pas une adresse ni une plage"))).collect()
}

/// The address of the client: the connection's, or, from a trusted proxy
/// (Caddy), the first address of X-Forwarded-For from the right that is no
/// trusted proxy (one added by the proxies, not by the client)
fn client_ip(proxies: &[Range], peer: Option<std::net::SocketAddr>, headers: &HeaderMap) -> std::net::IpAddr {
    let peer = peer.map(|p| crate::logs::unmapped(p.ip())).unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    let proxy = proxies.iter().any(|r| r.contains(peer));
    let chain: Vec<std::net::IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| v.trim().parse().ok())
        .map(crate::logs::unmapped)
        .collect();
    let forwarded = chain.iter().rev().find(|ip| !proxies.iter().any(|r| r.contains(**ip))).or(chain.first()).copied();
    let ip = if proxy { forwarded.unwrap_or(peer) } else { peer };
    // IPv6: one counter per /64, which one client usually holds whole
    match ip {
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            std::net::IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

async fn login(
    State(app): State<Arc<App>>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    let ip = client_ip(&app.auth.proxies, peer.map(|p| p.0 .0), &headers);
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
        let Ok(_permit) = CHECKING.acquire().await else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
        if app.auth.throttled(ip) {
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
            app.auth.failed(ip);
        }
        ok
    };
    if !ok {
        eprintln!("auth: failed login from {ip}");
        tokio::time::sleep(Duration::from_secs(1)).await;
        return error_redirect("password", &next);
    }
    eprintln!("auth: {} logged in", crate::app::loggable(&user));
    app.auth.login_response(&user, &next)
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
        eprintln!("auth: OIDC provider refused: {}", crate::app::loggable(&e));
        return error_redirect("refused", "/");
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return error_redirect("provider", "/");
    };
    let pending = session::cookie(&headers, &auth.cookie_name("-login"));
    match o.finish(&auth.keys, pending, &code, &state).await {
        Ok((user, next)) => {
            eprintln!("auth: {} logged in", crate::app::loggable(&user));
            auth.login_response(&user, &local_next(Some(&next)))
        }
        Err(e) => {
            eprintln!("auth: OIDC login refused: {}", crate::app::loggable(&e.detail));
            error_redirect(e.code, "/")
        }
    }
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    // From this page only: not a form of a sibling site (same-site, cookie sent)
    let from_page = headers.get("sec-fetch-site").is_some_and(|v| v == "same-origin") || headers.get("x-requested-by").is_some_and(|v| v == "caddy-sites-ui");
    if !same_origin(&headers) || !from_page {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(u) = app.auth.user(&headers) {
        app.auth.revoke(&u);
        eprintln!("auth: {} logged out", crate::app::loggable(&u.name));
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
        for closed in ["/", "/index.html", "/sites", "/site/x", "/api/sites", "/api/status", "/mcp/x"] {
            assert!(!open_path(closed), "{closed}");
        }
        assert_eq!(local_next(Some("/site/a?x=1")), "/site/a?x=1");
        for bad in ["https://evil", "//evil", "/\\evil", "/auth/logout", "x", "/a\nb", "/é", "/a b"] {
            assert_eq!(local_next(Some(bad)), "/", "{bad}");
        }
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
        assert!(bearer_is(&b, "s3cret") && !bearer_is(&b, "s3cre") && !bearer_is(&HeaderMap::new(), "s3cret") && !bearer_is(&b, ""));
    }

    #[test]
    fn proxies() {
        let r = trusted_proxies(&[]).unwrap();
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(r.iter().any(|x| x.contains(ip("172.19.0.1"))) && !r.iter().any(|x| x.contains(ip("8.8.8.8"))));
        let only = trusted_proxies(&["172.20.0.0/16".into()]).unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.1, 203.0.113.9, 172.20.9.9".parse().unwrap());
        let from = |p: &str| client_ip(&only, Some(std::net::SocketAddr::new(ip(p), 1)), &h);
        assert_eq!(from("172.20.1.2"), ip("203.0.113.9"));
        assert_eq!(from("192.168.1.5"), ip("192.168.1.5"));
        assert!(trusted_proxies(&["NONE".into()]).unwrap().is_empty() && trusted_proxies(&["x".into()]).is_err() && trusted_proxies(&["none".into(), "10.0.0.1".into()]).is_err());
        assert!(Range::parse("::/0").unwrap().contains(ip("2001:db8::1")) && !Range::parse("10.0.0.0/8").unwrap().contains(ip("::1")));
    }

    #[test]
    fn failures_by_address() {
        let mut cfg = crate::config::Config::from_vars(|_| None);
        cfg.state_dir = std::env::temp_dir().join(format!("csu-fail-{}", std::process::id()));
        cfg.auth.user = Some("a".into());
        cfg.auth.password = Some("p".into());
        let auth = Auth::new(&cfg).unwrap();
        let (a, b): (std::net::IpAddr, std::net::IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        for _ in 0..MAX_FAILURES {
            auth.failed(a);
        }
        assert!(auth.throttled(a) && !auth.throttled(b));
        for i in 0..MAX_FAILURES_ALL {
            auth.failed(std::net::IpAddr::from([10, 0, (i / 256) as u8, i as u8]));
        }
        assert!(auth.throttled(b));
    }

    #[test]
    fn sessions() {
        let d = std::env::temp_dir().join(format!("csu-auth-{}", std::process::id()));
        let mut cfg = crate::config::Config::from_vars(|_| None);
        cfg.conf_dir = d.clone();
        cfg.state_dir = d.join(".caddy-sites-ui");
        cfg.auth.user = Some("admin".into());
        cfg.auth.password = Some("pw".into());
        cfg.auth.insecure_cookies = true;
        let auth = Auth::new(&cfg).unwrap();
        let r = auth.login_response("admin", "/");
        let cookie = r.headers().get_all(header::SET_COOKIE).iter().next().unwrap().to_str().unwrap().split(';').next().unwrap().to_string();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        let u = auth.user(&h).expect("session valid");
        assert_eq!(u.name, "admin");
        // Another password: the session no longer counts
        cfg.auth.password = Some("other".into());
        assert!(Auth::new(&cfg).unwrap().user(&h).is_none());
        // Logged out: refused, also by a server started afterwards
        auth.revoke(&u);
        assert!(auth.user(&h).is_none());
        cfg.auth.password = Some("pw".into());
        assert!(Auth::new(&cfg).unwrap().user(&h).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
