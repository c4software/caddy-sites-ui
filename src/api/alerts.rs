//! Alerts: settings, last ones sent, test message; and the check every minute.

use super::stats::host_of;
use super::Shared;
use crate::alerts::{self, Alert, AlertSettings, Snapshot};
use crate::app::{bad, internal, now, ok, ApiResult, App};
use crate::sites;
use axum::extract::State;
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

pub async fn get(State(app): Shared) -> ApiResult {
    let recent: Vec<Alert> = app.alerts.recent.lock().unwrap().iter().cloned().collect();
    Ok(Json(json!({
        "channels": { "webhook": app.channels.webhook.is_some(), "telegram": app.channels.telegram.is_some() },
        "off": !app.cfg.alerts,
        "settings": app.saved().alerts,
        "recent": recent,
    })))
}

pub async fn put(State(app): Shared, Json(s): Json<AlertSettings>) -> ApiResult {
    s.check().map_err(bad)?;
    let mut saved = app.saved();
    saved.alerts = s;
    app.save_settings(saved)?;
    ok()
}

/// Sends an alert and keeps it, with where it failed
async fn deliver(app: &Arc<App>, mut a: Alert) -> Alert {
    let ch = app.channels.clone();
    let copy = a.clone();
    a.failed = tokio::task::spawn_blocking(move || alerts::send(&ch, &copy)).await.unwrap_or_else(|_| vec!["envoi interrompu".into()]);
    if !a.failed.is_empty() {
        eprintln!("alerts: {} not sent: {}", a.kind, a.failed.join(", "));
    }
    app.alerts.remember(a.clone());
    a
}

pub async fn test(State(app): Shared) -> ApiResult {
    if !app.channels.any() {
        return Err(bad("Aucun canal configuré : ALERT_TELEGRAM_TOKEN + ALERT_TELEGRAM_CHAT, ou ALERT_WEBHOOK_URL"));
    }
    let a = Alert { kind: "test", subject: String::new(), message: "✅ Test des alertes de caddy-sites-ui".into(), ts: now() as i64, failed: vec![], key: String::new() };
    let a = deliver(&app, a).await;
    if a.failed.is_empty() {
        ok()
    } else {
        Err(bad(format!("Échec : {}", a.failed.join(" ; "))))
    }
}

/// What the alerts look at, now
fn snapshot(app: &App) -> Result<Snapshot, std::io::Error> {
    let t = now() as i64;
    let list = sites::list(&app.cfg.sites_dir, &app.snippets())?;
    let mut s = Snapshot::default();
    // Targets that do not answer, with the enabled sites using them
    let health = app.health.snapshot();
    let mut by_target: HashMap<&str, Vec<String>> = HashMap::new();
    for site in list.iter().filter(|x| x.enabled) {
        for u in &site.features.upstreams {
            by_target.entry(u.as_str()).or_default().push(site.name.clone());
        }
    }
    for (u, sites) in by_target {
        match health.get(u) {
            Some(h) if !h.ok => s.down.push((u.to_string(), sites, h.since as i64, h.error.clone())),
            Some(_) => s.up.push(u.to_string()),
            None => {}
        }
    }
    s.down.sort();
    // Last 5 whole minutes and the current one
    let from = t / 60 - 5;
    {
        let agg = app.logs.agg.lock().unwrap();
        for m in agg.hosts.values() {
            s.refused += m.range(from..).map(|(_, b)| b.blocked).sum::<u64>();
        }
        for site in &list {
            let mut hosts: Vec<String> = site.hosts.iter().map(|h| host_of(h)).collect();
            hosts.sort();
            hosts.dedup();
            let n: u64 = hosts.iter().filter_map(|h| agg.hosts.get(h)).map(|m| m.range(from..).map(|(_, b)| b.errors).sum::<u64>()).sum();
            if n > 0 {
                s.errors.push((site.name.clone(), n));
            }
        }
    }
    let certs = super::certs::certs_value(app)?;
    for c in certs["certs"].as_array().into_iter().flatten() {
        let used = c["used"].as_array().is_some_and(|u| !u.is_empty());
        let state = c["state"].as_str().unwrap_or("ok");
        if used && (state == "expiring" || state == "expired") {
            let name = c["names"][0].as_str().unwrap_or("?").to_string();
            s.certs.push((name, state.to_string(), c["not_after"].as_i64().unwrap_or(0)));
        }
    }
    Ok(s)
}

/// Every minute, once the log history is read: checks and sends
pub fn spawn(app: Arc<App>) {
    if !app.cfg.alerts {
        eprintln!("alerts: off (ALERTS=off)");
        return;
    }
    if !app.channels.any() {
        eprintln!("alerts: no channel (ALERT_TELEGRAM_TOKEN + ALERT_TELEGRAM_CHAT, or ALERT_WEBHOOK_URL)");
        return;
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if app.logs.loading.load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            let s = match snapshot(&app) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("alerts: {}", internal("état illisible", e).1);
                    continue;
                }
            };
            for a in app.alerts.evaluate(&s, &app.saved().alerts, now() as i64) {
                let channels = app.channels.count();
                let a = deliver(&app, a).await;
                // Sent nowhere: tried again next minute (sent somewhere: not repeated)
                if a.failed.len() >= channels {
                    app.alerts.forget(&a.key);
                }
            }
        }
    });
}
