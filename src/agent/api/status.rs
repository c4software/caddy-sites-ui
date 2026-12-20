//! State for a monitoring tool (Home Assistant, Uptime Kuma, Gatus…):
//! targets that do not answer, server errors and refused requests over the
//! last 5 minutes, certificates that expire or that Caddy fails to obtain.
//! Read-only: this tool sends nothing, the monitoring tool polls this and
//! decides when to warn.

use crate::util::sync::Locked;
use crate::agent::service::traffic::hosts_of;
use super::Shared;
use crate::http::error::{internal, ApiResult};
use crate::util::time::now_secs;
use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;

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
    let health = app.health.snapshot();
    let mut by_target: HashMap<&str, Vec<String>> = HashMap::new();
    for site in list.iter().filter(|x| x.enabled) {
        for u in &site.features.upstreams {
            by_target.entry(u.as_str()).or_default().push(site.name.clone());
        }
    }
    let ports = app.port_targets();
    for (name, target) in &ports {
        by_target.entry(target.as_str()).or_default().push(format!("port {name}"));
    }
    let mut down: Vec<(&str, Vec<String>, i64, String)> = by_target
        .into_iter()
        .filter_map(|(u, sites)| health.get(u).filter(|h| !h.ok).map(|h| (u, sites, h.since, h.error.clone())))
        .collect();
    down.sort();
    let down: Vec<Value> = down
        .into_iter()
        .map(|(u, sites, since, error)| json!({ "target": u, "sites": sites, "since": since, "minutes": (t - since).max(0) / 60, "error": error }))
        .collect();

    // Last 5 whole minutes and the current one
    let from = t / 60 - 5;
    let (mut refused, mut error_total, mut errors) = (0u64, 0u64, Vec::new());
    {
        let agg = app.logs.agg.locked();
        for m in agg.hosts.values() {
            refused += m.range(from..).map(|(_, b)| b.blocked).sum::<u64>();
            error_total += m.range(from..).map(|(_, b)| b.errors).sum::<u64>();
        }
        // Per enabled site (a host shared by two sites counts for both)
        for site in list.iter().filter(|x| x.enabled) {
            let hosts = hosts_of(site);
            // `*.example.com` covers the hosts one label below
            let n: u64 = agg
                .hosts
                .iter()
                .filter(|(h, _)| hosts.iter().any(|s| crate::util::net::covers(s, h)))
                .map(|(_, m)| m.range(from..).map(|(_, b)| b.errors).sum::<u64>())
                .sum();
            if n > 0 {
                errors.push((site.name.clone(), n));
            }
        }
    }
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
        .filter_map(|s| s.failure.as_ref().map(|f| json!({ "site": s.site, "host": s.host, "name": f.name, "code": f.code, "hint": f.hint, "error": f.error, "since": f.since })))
        .collect();

    Ok(Json(json!({
        "ok": down.is_empty() && certs.is_empty() && failing.is_empty(),
        // The log history is still being read: the 5-minute counts may be low
        "ready": !app.logs.loading.load(std::sync::atomic::Ordering::Relaxed),
        "health_checks": app.cfg.health_interval.is_some(),
        "targets_down": down.len(),
        "down": down,
        "errors_5min": error_total,
        "errors": errors.into_iter().map(|(site, count)| json!({ "site": site, "count": count })).collect::<Vec<_>>(),
        "refused_5min": refused,
        "certs_expiring": certs.len(),
        "certs": certs,
        "certs_failing": failing.len(),
        "failing": failing,
        "ts": t,
    })))
}
