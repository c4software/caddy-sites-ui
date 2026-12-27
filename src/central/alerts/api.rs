//! `/api/alerts*`: the settings of the alerts, the servers' current figures
//! and a test message. For the page's session, never a token.

use super::settings::{address, Settings};
use super::send;
use crate::central::Central;
use crate::config::Secret;
use crate::domain::alerts::{Thresholds, MINUTES};
use crate::domain::messages::Texts;
use crate::http::error::{bad, internal, ok, ApiError, ApiResult};
use crate::util::sync::{Locked, ReadWrite};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

type Shared = State<Arc<Central>>;

/// The settings, the address as it was given, and how the sending goes
pub async fn get(State(c): Shared) -> ApiResult {
    let s = c.alerts.settings.reading().clone();
    let told = c.alerts.told.locked().servers.clone();
    let servers: Vec<Value> = c
        .servers
        .iter()
        .map(|srv| {
            let t = told.get(&srv.cfg.name).cloned().unwrap_or_default();
            json!({ "server": srv.cfg.name, "sent": t.sent, "error": t.error, "unread": t.unread })
        })
        .collect();
    Ok(Json(json!({
        "enabled": s.enabled,
        "url": s.url.0,
        // (for a page opened before an update: it keeps the address)
        "url_set": !s.url.0.is_empty(),
        "minutes": s.minutes,
        "repeat": s.repeat,
        "thresholds": s.thresholds,
        "nolocal": s.nolocal,
        "certs": s.certs,
        "down": s.down,
        "muted": s.muted,
        "texts": s.texts.shown(),
        "broken": c.alerts.broken.load(Ordering::Relaxed),
        "servers": servers,
    })))
}

#[derive(Deserialize)]
pub struct Form {
    enabled: bool,
    /// Absent: the one saved is kept; empty: taken away
    url: Option<String>,
    minutes: i64,
    repeat: i64,
    thresholds: Thresholds,
    /// Absent (a page opened before an update): as saved
    nolocal: Option<bool>,
    certs: Option<bool>,
    down: Option<bool>,
    /// Each one empty: the usual one
    texts: Option<Texts>,
}

/// The address given, which Apprise must know (none: taken away)
async fn checked(c: &Central, given: &str) -> Result<Secret, ApiError> {
    let url = Secret(given.trim().to_string());
    if !url.0.is_empty() {
        address(&url).map_err(bad)?;
        send::known(&c.alerts.bin, &url).await.map_err(|e| bad(format!("Adresse refusée : {e}")))?;
    }
    Ok(url)
}

pub async fn put(State(c): Shared, Json(f): Json<Form>) -> ApiResult {
    let texts = f.texts.map(Texts::kept).transpose().map_err(bad)?;
    let url = match f.url {
        Some(u) => {
            let _one = c.alerts.testing.acquire().await.map_err(|e| internal("Réglage non enregistré", e))?;
            Some(checked(&c, &u).await?)
        }
        None => None,
    };
    let old = c.alerts.settings.reading().clone();
    let s = Settings { enabled: f.enabled, url: url.unwrap_or(old.url), minutes: f.minutes, repeat: f.repeat, thresholds: f.thresholds, nolocal: f.nolocal.unwrap_or(old.nolocal), certs: f.certs.unwrap_or(old.certs), down: f.down.unwrap_or(old.down), muted: old.muted, texts: texts.unwrap_or(old.texts) };
    s.check().map_err(bad)?;
    c.alerts.save(&s).map_err(|e| internal("Réglage non enregistré", e))?;
    ok()
}

#[derive(Deserialize)]
pub struct Site {
    server: String,
    site: String,
    on: bool,
}

/// Alerts sent for a site, or not: set from its page
pub async fn site(State(c): Shared, Json(f): Json<Site>) -> ApiResult {
    if !c.servers.iter().any(|s| s.cfg.name == f.server) {
        return Err(bad(format!("Serveur inconnu : {}", f.server)));
    }
    if c.alerts.broken.load(Ordering::Relaxed) {
        return Err(bad("Réglage des alertes illisible : enregistrez-le d'abord dans Réglages › Alertes"));
    }
    let mut s = c.alerts.settings.reading().clone();
    let muted = s.muted.entry(f.server).or_default();
    muted.retain(|n| *n != f.site);
    if !f.on {
        muted.push(f.site);
    }
    s.muted.retain(|_, l| !l.is_empty());
    s.check().map_err(bad)?;
    c.alerts.save(&s).map_err(|e| internal("Réglage non enregistré", e))?;
    ok()
}

#[derive(Deserialize)]
pub struct Window {
    minutes: Option<i64>,
    #[serde(default)]
    nolocal: bool,
    #[serde(default)]
    down: bool,
}

/// Each server's figures now, alerts on or off: what to set the thresholds from
pub async fn measures(State(c): Shared, Query(w): Query<Window>) -> ApiResult {
    let minutes = w.minutes.unwrap_or(5).clamp(*MINUTES.start(), *MINUTES.end());
    let muted = c.alerts.settings.reading().muted.clone();
    let muted = &muted;
    let all = c.servers.iter().map(|s| async {
        match c.measure(s, minutes, w.nolocal, w.down, muted.get(&s.cfg.name)).await {
            Ok(m) => json!({ "server": s.cfg.name, "measure": m }),
            Err(e) => json!({ "server": s.cfg.name, "outdated": e.outdated, "error": e.message }),
        }
    });
    let servers = futures_util::future::join_all(all).await;
    Ok(Json(json!({ "minutes": minutes, "servers": servers })))
}

#[derive(Deserialize)]
pub struct Test {
    /// Absent: the one saved
    url: Option<String>,
}

/// A message sent with the form's address, nothing saved
pub async fn test(State(c): Shared, Json(t): Json<Test>) -> ApiResult {
    let Ok(_one) = c.alerts.testing.try_acquire() else {
        return Err(ApiError::new(StatusCode::CONFLICT, "Un essai est déjà en cours", ""));
    };
    let url = match t.url {
        Some(u) => checked(&c, &u).await?,
        None => c.alerts.settings.reading().url.clone(),
    };
    if url.0.is_empty() {
        return Err(bad("Adresse Apprise vide"));
    }
    match send::send(&c.alerts.bin, &url, "✅ Essai : les alertes de caddy-sites-ui arriveront ici.", send::Kind::Test).await {
        Ok(()) => ok(),
        Err(e) => Ok(Json(json!({ "ok": false, "error": e }))),
    }
}
