//! Views of the traffic shared by several answers: hosts of a site, last
//! requests, per-host counters

use crate::agent::app::App;
use crate::infra::logs;
use crate::util::sync::Locked;
use crate::util::time::now;
use serde_json::{json, Value};
use std::collections::HashMap;

/// Hosts of a site, as requests name them, each once
pub fn hosts_of(site: &crate::domain::sites::SiteInfo) -> Vec<String> {
    let mut hosts: Vec<String> = site.hosts.iter().map(|h| crate::util::net::address_host(h)).collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Counters of each enabled site since a minute (a host shared by two sites
/// counts for both), some hosts left out
pub fn site_counts(agg: &logs::Agg, sites: &[crate::domain::sites::SiteInfo], from: i64, skipped: impl Fn(&str) -> bool) -> Vec<(String, logs::Bucket)> {
    sites
        .iter()
        .filter(|s| s.enabled)
        .map(|site| {
            let hosts = hosts_of(site);
            let mut sum = logs::Bucket::default();
            // `*.example.com` covers the hosts one label below
            for (_, m) in agg.hosts.iter().filter(|(h, _)| !skipped(h) && hosts.iter().any(|s| crate::util::net::covers(s, h))) {
                sum.add(&logs::since(m, from));
            }
            (site.name.clone(), sum)
        })
        .collect()
}

/// Last requests, all of them or those of some hosts
pub fn recent_events(app: &App, hosts: &[String]) -> Value {
    let agg = app.logs.agg.locked();
    let mut events: Vec<&logs::Event> = agg
        .recent
        .iter()
        .rev()
        .filter(|e| hosts.is_empty() || hosts.iter().any(|h| crate::util::net::host_key(&e.host) == *h))
        .take(logs::RECENT_SENT)
        .collect();
    events.reverse();
    json!(events)
}

/// Per host: last 24 h, last hour, and requests per hour
pub fn host_stats(app: &App) -> Value {
    let minute = crate::util::time::slot(now(), 60);
    let agg = app.logs.agg.locked();
    let stats: HashMap<&String, Value> = agg
        .hosts
        .iter()
        .map(|(host, minutes)| {
            let (mut day, mut hour) = (logs::Bucket::default(), 0);
            let mut spark = vec![0u64; 24];
            // The last 24 hours only: older minutes wait for the next prune
            for (m, b) in minutes.range(minute - 1439..) {
                day.total += b.total;
                day.blocked += b.blocked;
                day.errors += b.errors;
                if *m > minute - 60 {
                    hour += b.total;
                }
                let h = usize::try_from(((minute - m) / 60).clamp(0, 23)).unwrap_or(23);
                spark[23 - h] += b.total;
            }
            (host, json!({ "day": day, "hour": hour, "spark": spark }))
        })
        .collect();
    json!(stats)
}
