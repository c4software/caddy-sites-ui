//! State for a monitoring tool (Home Assistant, Uptime Kuma, Gatus…):
//! targets that do not answer, server errors and refused requests over the
//! last 5 minutes, certificates that expire or that Caddy fails to obtain.
//! Read-only: the monitoring tool polls this and decides when to warn (this
//! tool tells some of it itself, when set to: `crate::central::alerts`).

use crate::util::sync::Locked;
use crate::agent::service::{targets, traffic::site_counts};
use super::Shared;
use crate::http::error::{internal, ApiResult};
use crate::util::time::now_secs;
use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

pub async fn get(State(app): Shared) -> ApiResult {
    let t = now_secs();
    let list = app.site_list().map_err(|e| internal("sites illisibles", e))?;

    // Targets that do not answer, with the enabled sites using them. Checked
    // now when nobody asked for a while (the checks had stopped)
    app.health.asked();
    if let Some(every) = app.cfg.health_interval {
        if app.health.refresh(every.saturating_mul(2), || app.upstreams()).await {
            app.push("health", &json!(app.health.snapshot()));
        }
    }
    let down: Vec<Value> = targets::down(&app, &list)
        .into_iter()
        .map(|d| json!({ "target": d.target, "sites": d.sites, "since": d.since, "minutes": (t - d.since).max(0) / 60, "error": d.error }))
        .collect();

    // Last 5 whole minutes and the current one
    let from = t / 60 - 5;
    let (all, mut errors) = {
        let agg = app.logs.agg.locked();
        let sites = site_counts(&agg, &list, from, |_| false).into_iter().filter(|(_, b)| b.errors > 0).map(|(n, b)| (n, b.errors));
        (crate::infra::logs::since(&agg.minutes, from), sites.collect::<Vec<_>>())
    };
    errors.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    // Certificates in use that expire soon or have expired
    let certs_all = crate::agent::service::certs::certs_view(&app, &list);
    let certs: Vec<Value> = certs_all
        .certs
        .iter()
        .filter(|c| !c.used.is_empty() && matches!(c.state, "expiring" | "expired"))
        .map(|c| json!({ "name": c.cert.names.first().map_or("?", |n| n.as_str()), "state": c.state, "not_after": c.cert.not_after }))
        .collect();
    // Hosts whose certificate Caddy fails to obtain or renew
    let failing: Vec<Value> = crate::agent::service::certs::failing(&certs_all)
        .into_iter()
        .map(|(s, f)| json!({ "site": s.site, "host": s.host, "name": f.name, "code": f.code, "hint": f.hint, "error": f.error, "since": f.since, "fallback": f.fallback }))
        .collect();

    Ok(Json(json!({
        "ok": down.is_empty() && certs.is_empty() && failing.is_empty(),
        // The log history is still being read: the 5-minute counts may be low
        "ready": !app.logs.loading.load(std::sync::atomic::Ordering::Relaxed),
        "health_checks": app.cfg.health_interval.is_some(),
        "targets_down": down.len(),
        "down": down,
        "errors_5min": all.errors,
        "errors": errors.into_iter().map(|(site, count)| json!({ "site": site, "count": count })).collect::<Vec<_>>(),
        "refused_5min": all.blocked,
        "certs_expiring": certs.len(),
        "certs": certs,
        "certs_failing": failing.len(),
        "failing": failing,
        "ts": t,
    })))
}
