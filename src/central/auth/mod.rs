//! Login. With `OIDC_ISSUER`, through an `OpenID` Connect provider; otherwise
//! with `AUTH_USER`, one user and its password; otherwise none, as before
//! (the page is protected in front of it, by Caddy's `forward_auth` or an
//! access list). A login gives a signed session cookie.
//!
//! Without a session: the page sends to the login, the API answers 401.
//! Open without one: the login itself, the page's own files (code, no
//! data), /healthz, /mcp (its own token) and /api/status with any token (see `crate::central::tokens`).
//!
//! A session ends at its end, at a logout (its id is kept as revoked until
//! then, on disk), and when the login settings change (the user, its
//! password, the provider, who is let in): their fingerprint is in it.

pub mod http;
mod oidc;
pub mod password;
pub mod session;
mod throttle;

pub use http::{gate, router};

use crate::config::Config;
use crate::http::protocol::User;
use crate::util::sync::Locked;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

/// Shortest `STATUS_TOKEN` and `MCP_TOKEN` accepted
const MIN_TOKEN: usize = 32;
/// Kind of the session cookie (signed with it)
const SESSION_KIND: &str = "session";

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
    hours: i64,
    secure: bool,
    /// Failed logins by client address, and the proxies telling it
    throttle: throttle::Throttle,
    /// Names the page may be asked by (against DNS rebinding), besides the sites' hosts
    hosts: Vec<String>,
    /// Sessions ended by a logout: id → end (seconds), kept in `revoked_file`
    revoked: Mutex<HashMap<String, i64>>,
    revoked_file: PathBuf,
    /// Bumped at each logout: live streams check whether theirs ended
    pub logouts: tokio::sync::watch::Sender<u64>,
    /// Passwords checked at the same time (Argon2 takes memory and time on purpose)
    pub checking: tokio::sync::Semaphore,
}

#[derive(Serialize, Deserialize)]
struct Session {
    /// User
    u: String,
    /// Login settings it was made with (mode and fingerprint)
    m: String,
    /// End (seconds)
    e: i64,
    /// Id, for a logout
    j: String,
    /// Full name, from the login provider
    #[serde(default, skip_serializing_if = "String::is_empty")]
    f: String,
    /// E-mail verified by the login provider
    #[serde(default, skip_serializing_if = "String::is_empty")]
    a: String,
}

/// Who logs in: the name the page knows them by, and what the provider
/// says of them (for the authors of the backups)
#[derive(Default)]
pub struct Login {
    pub name: String,
    pub full: String,
    pub email: String,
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
                    add(part.map_or_default(String::as_bytes));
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
        let mut hosts: Vec<String> = hosts.iter().map(|h| crate::util::net::host_name(h).trim_end_matches('.').to_string()).filter(|h| !h.is_empty()).collect();
        hosts.dedup();
        let revoked_file = dir.join("logouts.json");
        let revoked = std::fs::read_to_string(&revoked_file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Ok(Auth {
            mode,
            keys,
            fingerprint,
            hours: a.session_hours,
            secure: !a.insecure_cookies,
            hosts,
            throttle: throttle::Throttle::new(&a.trusted_proxies)?,
            revoked: Mutex::new(revoked),
            checking: tokio::sync::Semaphore::new(2),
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

    fn set_cookie(&self, suffix: &str, value: &str, max_age: i64) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        let c = format!("{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}", self.cookie_name(suffix));
        HeaderValue::from_str(&c).unwrap_or_else(|_| HeaderValue::from_static(""))
    }

    /// The user of a session cookie still valid
    pub fn user(&self, headers: &HeaderMap) -> Option<User> {
        let s: Session = self.keys.open(SESSION_KIND, session::cookie(headers, &self.cookie_name(""))?)?;
        let valid = s.e > crate::util::time::now_secs() && s.m == self.fingerprint && !self.revoked.locked().contains_key(&s.j);
        valid.then_some(User { name: s.u, end: s.e, id: s.j, full: s.f, email: s.a })
    }

    /// Whether a session was ended by a logout
    pub fn is_revoked(&self, id: &str) -> bool {
        !id.is_empty() && self.revoked.locked().contains_key(id)
    }

    fn revoke(&self, user: &User) {
        let now = crate::util::time::now_secs();
        {
            // Written under the lock: two logouts never write over each other
            let mut r = self.revoked.locked();
            r.retain(|_, end| *end > now);
            r.insert(user.id.clone(), user.end);
            let json = serde_json::to_string(&*r).unwrap_or_default();
            if let Err(e) = crate::util::fs::write_private(&self.revoked_file, &json) {
                eprintln!("auth: logout not kept on disk ({e}): the session works again after a restart");
            }
        }
        self.logouts.send_modify(|n| *n += 1);
    }

    fn login_response(&self, user: &Login, next: &str) -> Response {
        let max_age = self.hours * 3600;
        let s = Session { u: user.name.clone(), m: self.fingerprint.clone(), e: crate::util::time::now_secs() + max_age, j: crate::util::crypto::token(), f: user.full.clone(), a: user.email.clone() };
        let mut r = Redirect::to(next).into_response();
        r.headers_mut().append(header::SET_COOKIE, self.set_cookie("", &self.keys.seal(SESSION_KIND, &s), max_age));
        r.headers_mut().append(header::SET_COOKIE, self.set_cookie("-login", "", 0));
        r
    }

    /// Whether the page may answer to this Host: an address, localhost, a
    /// name without a dot (a container) or a name set (`PUBLIC_URL`, `UI_HOST`,
    /// `ALLOWED_HOSTS`). Not any other name, which a page of another site
    /// could make point here (DNS rebinding).
    fn host_allowed(&self, host: &str) -> bool {
        let name = crate::util::net::host_name(host);
        let name = name.trim_end_matches('.');
        if name.is_empty() {
            return false;
        }
        name.parse::<std::net::IpAddr>().is_ok() || name == "localhost" || name.ends_with(".localhost") || !name.contains('.') || self.hosts.iter().any(|h| h == name)
    }

    /// Resolves when the session of `user` ends: its end, or a logout
    pub async fn ended(&self, user: &User) {
        let wait = user.end.saturating_sub(crate::util::time::now_secs()).min(400 * 86400);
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
            () = tokio::time::sleep(Duration::from_secs(wait.max(0).unsigned_abs())) => {}
            () = revoked => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let r = auth.login_response(&Login { name: "admin".into(), full: "Ada Admin".into(), email: String::new() }, "/");
        let cookie = r.headers().get_all(header::SET_COOKIE).iter().next().unwrap().to_str().unwrap().split(';').next().unwrap().to_string();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        let u = auth.user(&h).expect("session valid");
        assert_eq!((u.name.as_str(), u.full.as_str(), u.email.as_str()), ("admin", "Ada Admin", ""));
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
