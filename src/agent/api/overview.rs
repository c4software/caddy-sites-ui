//! Dashboard: key figures of all sites over a period and the one before,
//! sites by traffic, and the state of targets, certificates and blocks.

use crate::util::sync::Locked;
use crate::agent::service::traffic::hosts_of;
use super::Shared;
use crate::http::error::{internal, ApiResult};
use crate::domain::sites;
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct Period {
    hours: Option<i64>,
}

/// Sites listed by traffic
const TOP_SITES: usize = 8;

pub async fn get(State(app): Shared, Query(p): Query<Period>) -> ApiResult {
    let hours = p.hours.unwrap_or(24).clamp(1, app.cfg.backlog_hours());
    let now = crate::util::time::now_secs();
    let list = app.site_list().map_err(|e| internal("Dossier des sites illisible", e))?;
    let site_hosts: Vec<(&sites::SiteInfo, Vec<String>)> = list
        .iter()
        .map(|s| (s, hosts_of(s)))
        .collect();

    let (current, previous, per_site, covered) = {
        let agg = app.logs.agg.locked();
        let all: Vec<String> = agg.detail.hosts.keys().cloned().collect();
        let since = now - (hours - 1) * 3600;
        let current = agg.detail.report(&all, since, now);
        // The same length of time just before, for the trend
        // (report counts whole hours: ends at the hour before `since`)
        let previous = agg.detail.report(&all, since - hours * 3600, since - 3600);
        // The trend means something only when the log reaches back to it
        let covered = agg.detail.first_hour().is_some_and(|f| f <= (since - hours * 3600) / 3600 * 3600);
        let per_site: Vec<Value> = site_hosts
            .iter()
            .map(|(s, h)| {
                let r = agg.detail.report(h, since, now);
                json!({
                    "name": s.name, "host": s.hosts.first(), "enabled": s.enabled,
                    "total": r.total, "refused": r.classes[3], "errors": r.classes[4],
                    "hours": r.hours.iter().map(|p| p.classes.iter().sum::<u64>()).collect::<Vec<_>>(),
                })
            })
            .collect();
        (current, previous, per_site, covered)
    };
    let mut top: Vec<Value> = per_site.into_iter().filter(|s| s["total"].as_u64().unwrap_or(0) > 0).collect();
    top.sort_by_key(|s| std::cmp::Reverse(s["total"].as_u64().unwrap_or(0)));
    top.truncate(TOP_SITES);

    // Targets that do not answer, with the sites using them
    let health = app.health.snapshot();
    let mut down: Vec<Value> = Vec::new();
    for (s, _) in site_hosts.iter().filter(|(s, _)| s.enabled) {
        for u in &s.features.upstreams {
            if let Some(h) = health.get(u).filter(|h| !h.ok) {
                down.push(json!({ "site": s.name, "upstream": u, "error": h.error, "since": h.since }));
            }
        }
    }
    for (name, u) in app.port_targets() {
        if let Some(h) = health.get(&u).filter(|h| !h.ok) {
            down.push(json!({ "site": format!("port {name}"), "upstream": u, "error": h.error, "since": h.since }));
        }
    }
    let checked = health.len();

    let certs = crate::agent::service::certs::certs_view(&app, &list);
    let mut cert_states: HashMap<&str, u64> = HashMap::new();
    let mut soonest: Option<&crate::agent::service::certs::CertUse> = None;
    for c in certs.certs.iter().filter(|c| !c.used.is_empty()) {
        *cert_states.entry(c.state).or_default() += 1;
        if soonest.is_none_or(|s| s.cert.not_after > c.cert.not_after) {
            soonest = Some(c);
        }
    }
    let soonest = soonest.map(|c| json!({ "names": c.cert.names, "not_after": c.cert.not_after, "state": c.state }));
    // Hosts whose certificate Caddy fails to obtain or renew, and why
    let failing: Vec<Value> = crate::agent::service::certs::failing(&certs).into_iter().map(|s| json!({ "site": s.site, "host": s.host, "failure": s.failure })).collect();

    let blocks = crate::agent::service::blocks::state(&app);
    let figures = |r: &crate::domain::stats::Report| {
        json!({
            "total": r.total, "bytes": r.bytes, "classes": r.classes,
            "p50": r.p50, "p90": r.p90,
            "hours": r.hours.iter().map(|p| p.classes).collect::<Vec<_>>(),
            // Start (seconds) of the first hour: labels follow the server's clock
            "start": r.hours.first().map(|p| p.t),
        })
    };
    Ok(Json(json!({
        "hours": hours,
        "max_hours": app.cfg.backlog_hours(),
        "current": figures(&current),
        "previous_complete": covered,
        "previous": { "total": previous.total, "bytes": previous.bytes, "classes": previous.classes, "p50": previous.p50 },
        "countries": current.countries.iter().take(6).map(|(cc, n)| json!({ "cc": cc, "count": n })).collect::<Vec<_>>(),
        "sites": {
            "enabled": list.iter().filter(|s| s.enabled).count(),
            "disabled": list.iter().filter(|s| !s.enabled).count(),
            "top": top,
        },
        "targets": { "checked": checked, "down": down },
        "certs": { "readable": certs.readable, "states": cert_states, "soonest": soonest, "missing": certs.missing.len(), "failing": failing, "log": certs.log },
        "blocks": { "count": blocks.entries.len(), "ready": blocks.ready },
    })))
}
