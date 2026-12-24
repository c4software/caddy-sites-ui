//! `/api/alerts*`: the settings of the alerts, the servers' current figures
//! and a test message. For the page's session, never a token.

use super::settings::{channel, webhook, Format, Settings};
use super::send;
use crate::central::Central;
use crate::config::Secret;
use crate::domain::alerts::{Thresholds, MINUTES};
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

/// The settings, the webhook as its host only, and how the sending goes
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
        "format": s.format,
        "url_set": !s.url.0.is_empty(),
        "url_host": s.host(),
        "channel": s.channel,
        "minutes": s.minutes,
        "repeat": s.repeat,
        "thresholds": s.thresholds,
        "nolocal": s.nolocal,
        "certs": s.certs,
        "down": s.down,
        "broken": c.alerts.broken.load(Ordering::Relaxed),
        "servers": servers,
    })))
}

#[derive(Deserialize)]
pub struct Form {
    enabled: bool,
    format: Format,
    /// Absent: the one saved is kept; empty: taken away
    url: Option<String>,
    /// Absent (a page opened before the update): as saved; so are
    /// `nolocal`, `certs` and `down`
    channel: Option<String>,
    minutes: i64,
    repeat: i64,
    thresholds: Thresholds,
    nolocal: Option<bool>,
    certs: Option<bool>,
    down: Option<bool>,
}

/// The address given, or the one saved
fn address(c: &Central, given: Option<String>) -> Secret {
    given.map_or_else(|| c.alerts.settings.reading().url.clone(), |u| Secret(u.trim().to_string()))
}

pub async fn put(State(c): Shared, Json(f): Json<Form>) -> ApiResult {
    let old = c.alerts.settings.reading().clone();
    let channel = f.channel.map_or(old.channel, |n| n.trim().to_string());
    let s = Settings { enabled: f.enabled, format: f.format, url: address(&c, f.url), channel, minutes: f.minutes, repeat: f.repeat, thresholds: f.thresholds, nolocal: f.nolocal.unwrap_or(old.nolocal), certs: f.certs.unwrap_or(old.certs), down: f.down.unwrap_or(old.down) };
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
    let all = c.servers.iter().map(|s| async {
        match c.measure(s, minutes, w.nolocal, w.down).await {
            Ok(m) => json!({ "server": s.cfg.name, "measure": m }),
            Err(e) => json!({ "server": s.cfg.name, "outdated": e.outdated, "error": e.message }),
        }
    });
    let servers = futures_util::future::join_all(all).await;
    Ok(Json(json!({ "minutes": minutes, "servers": servers })))
}

#[derive(Deserialize)]
pub struct Test {
    format: Format,
    /// Absent: the one saved
    url: Option<String>,
    #[serde(default)]
    channel: String,
}

/// A message sent with the form's address, nothing saved
pub async fn test(State(c): Shared, Json(t): Json<Test>) -> ApiResult {
    let url = address(&c, t.url);
    if url.0.is_empty() {
        return Err(bad("Adresse du webhook vide"));
    }
    webhook(t.format, &url).map_err(bad)?;
    let to = t.channel.trim();
    channel(to).map_err(bad)?;
    let Ok(_one) = c.alerts.testing.try_acquire() else {
        return Err(ApiError::new(StatusCode::CONFLICT, "Un essai est déjà en cours", ""));
    };
    let a = send::Alert { title: "Essai des alertes", message: "✅ Essai : les alertes de caddy-sites-ui arriveront ici.", server: "", rules: &[], test: true };
    match send::post(&url, send::body(t.format, to, &a)).await {
        Ok(()) => ok(),
        Err(e) => Ok(Json(json!({ "ok": false, "error": e }))),
    }
}
