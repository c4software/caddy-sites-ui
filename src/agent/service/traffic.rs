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

/// Last requests, all of them or those of some hosts
pub fn recent_events(app: &App, hosts: &[String]) -> Value {
    let agg = app.logs.agg.locked();
    let mut events: Vec<&logs::Event> = agg
        .recent
        .iter()
        .rev()
        .filter(|e| hosts.is_empty() || hosts.iter().any(|h| crate::util::net::host_name(&e.host) == *h))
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
