//! Dashboard: key figures of all sites over a period and the one before,
//! sites by traffic, and the state of targets, certificates and blocks.

use super::stats::host_of;
use super::Shared;
use crate::app::{internal, ApiResult};
use crate::sites;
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
    let max = app.cfg.backlog_days.max(1) as i64 * 24;
    let hours = p.hours.unwrap_or(24).clamp(1, max);
    let now = crate::app::now() as i64;
    let list = sites::list(&app.cfg.sites_dir, &app.snippets()).map_err(|e| internal("Dossier des sites illisible", e))?;
    let site_hosts: Vec<(&sites::SiteInfo, Vec<String>)> = list
        .iter()
        .map(|s| {
            let mut h: Vec<String> = s.hosts.iter().map(|x| host_of(x)).collect();
            h.sort();
            h.dedup();
            (s, h)
        })
        .collect();

    let (current, previous, per_site, covered) = {
        let agg = app.logs.agg.lock().unwrap();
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
    let checked = health.len();

    let certs = super::certs::certs_value(&app).ok();
    let mut cert_states: HashMap<String, u64> = HashMap::new();
    let mut soonest: Option<Value> = None;
    if let Some(c) = &certs {
        for c in c["certs"].as_array().into_iter().flatten().filter(|c| c["used"].as_array().is_some_and(|u| !u.is_empty())) {
            *cert_states.entry(c["state"].as_str().unwrap_or("ok").to_string()).or_default() += 1;
            if soonest.as_ref().is_none_or(|s| s["not_after"].as_i64() > c["not_after"].as_i64()) {
                soonest = Some(json!({ "names": c["names"], "not_after": c["not_after"], "state": c["state"] }));
            }
        }
    }

    let blocks = super::blocks::state(&app);
    let figures = |r: &crate::stats::Report| {
        json!({
            "total": r.total, "bytes": r.bytes, "classes": r.classes,
            "p50": r.p50, "p90": r.p90,
            "hours": r.hours.iter().map(|p| p.classes).collect::<Vec<_>>(),
        })
    };
    Ok(Json(json!({
        "hours": hours,
        "max_hours": max,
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
        "certs": certs.as_ref().map(|c| json!({ "readable": c["readable"], "states": cert_states, "soonest": soonest, "missing": c["missing"].as_array().map(|m| m.len()) })),
        "blocks": { "count": blocks["entries"].as_array().map(|e| e.len()), "ready": blocks["ready"] },
    })))
}
