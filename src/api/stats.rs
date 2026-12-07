//! Statistics page of a site: requests per hour by class, response times,
//! most requested paths, clients and countries.

use crate::sync::Locked;
use super::Shared;
use crate::app::{bad, internal, ApiResult};
use crate::{logs, stats};
use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct Period {
    /// Hours back from now (24 by default, at most the history kept)
    hours: Option<i64>,
}

/// Host of a site address, as requests name it: no scheme, port nor path
fn host_of(address: &str) -> String {
    logs::host_name(crate::certs::without_scheme(address).split('/').next().unwrap_or_default())
}

/// Hosts of a site, as requests name them, each once
pub(super) fn hosts_of(site: &crate::sites::SiteInfo) -> Vec<String> {
    let mut hosts: Vec<String> = site.hosts.iter().map(|h| host_of(h)).collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

pub async fn site(State(app): Shared, Path(name): Path<String>, Query(p): Query<Period>) -> ApiResult {
    let list = app.site_list().map_err(|e| internal("Dossier des sites illisible", e))?;
    let site = list.into_iter().find(|s| s.name == name).ok_or_else(|| bad(format!("Site inconnu : {name}")))?;
    let hosts = hosts_of(&site);
    let max = app.cfg.backlog_days.max(1) as i64 * 24;
    let hours = p.hours.unwrap_or(24).clamp(1, max);
    let now = crate::app::now() as i64;
    // Statistics read under the lock, the answer built after
    let (r, ips, names) = {
        let agg = app.logs.agg.locked();
        let r = agg.detail.report(&hosts, now - (hours - 1) * 3600, now);
        // Clients with what is known of them
        let ips: Vec<_> = r
            .ips
            .iter()
            .map(|(ip, n)| {
                let s = agg.ips.get(ip);
                json!({ "ip": ip, "count": n, "kind": s.map(|s| s.kind), "cc": s.map(|s| &s.cc), "city": s.map(|s| &s.city), "country": s.map(|s| &s.country) })
            })
            .collect();
        // Names of the listed countries, from the addresses seen: stops once all are found
        let mut names: HashMap<String, String> = HashMap::new();
        let wanted = r.countries.iter().filter(|(cc, _)| cc.len() == 2).count();
        for s in agg.ips.values() {
            if names.len() >= wanted {
                break;
            }
            if !s.cc.is_empty() && !names.contains_key(&s.cc) && r.countries.iter().any(|(cc, _)| *cc == s.cc) {
                names.insert(s.cc.clone(), s.country.clone());
            }
        }
        (r, ips, names)
    };
    let countries: Vec<_> = r.countries.iter().map(|(cc, n)| json!({ "cc": cc, "name": names.get(cc.as_str()), "count": n })).collect();
    let paths: Vec<_> = r.paths.iter().map(|(p, n)| json!({ "path": p, "count": n })).collect();
    Ok(Json(json!({
        "site": site.name,
        "hosts": hosts,
        "hours": hours,
        "max_hours": max,
        "classes": stats::CLASSES,
        "series": r.hours,
        "total": r.total,
        "bytes": r.bytes,
        "by_class": r.classes,
        "p50": r.p50, "p90": r.p90, "p99": r.p99,
        "paths": paths,
        "ips": ips,
        "countries": countries,
    })))
}
