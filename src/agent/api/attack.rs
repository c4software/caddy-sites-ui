//! What tells of an attack, measured over the last minutes, the certificates
//! in trouble and the targets down: the central reads this every minute when alerts
//! are on, compares it with the thresholds and sends
//! (`crate::central::alerts`). Nothing is kept here.

use super::Shared;
use crate::agent::service::{certs, targets, traffic::site_counts, unlimited};
use crate::domain::alerts::{failed, Address, Measure, MINUTES, TOP_SITES};
use crate::domain::outages;
use crate::http::error::{internal, ApiResult};
use crate::infra::logs::{since, Agg, Bucket};
use crate::util::net::{unmapped, Range};
use crate::util::sync::Locked;
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct Window {
    minutes: Option<i64>,
    /// Public addresses only
    #[serde(default)]
    nolocal: bool,
    /// The targets too: they are checked while this is asked
    #[serde(default)]
    down: bool,
}

pub async fn get(State(app): Shared, Query(w): Query<Window>) -> ApiResult {
    let minutes = w.minutes.unwrap_or(5).clamp(*MINUTES.start(), *MINUTES.end());
    // Whole minutes, and the current one
    let now = crate::util::time::now_secs();
    let from = now / 60 - minutes;
    let list = app.site_list().map_err(|e| internal("sites illisibles", e))?;
    let spared: Vec<Range> = unlimited::entries(&app).iter().filter_map(|r| Range::parse(r)).collect();
    let total = |b: &Bucket| if w.nolocal { b.public } else { b.total };
    let refused = |b: &Bucket| if w.nolocal { b.public_blocked } else { b.blocked };
    let mut m = {
        let agg = app.logs.agg.locked();
        let all = since(&agg.minutes, from);
        let sites = site_counts(&agg, &list, from);
        Measure {
            ready: !app.logs.loading.load(std::sync::atomic::Ordering::Relaxed),
            total: total(&all),
            refused: refused(&all),
            refused_sites: top(&sites, refused),
            total_sites: top(&sites, total),
            address: worst(&agg, from, &spared),
            ..Default::default()
        }
    };
    if w.down {
        m.down = targets::watched(&app, &list).map(|mut d| {
            d.truncate(outages::MAX);
            d
        });
    }
    let view = certs::certs_view(&app, &list);
    m.certs = view.readable.then(|| certs::to_tell(&view, now));
    if let Some(lapi) = app.lapi.clone() {
        match tokio::task::spawn_blocking(move || lapi.recent_bans(minutes)).await.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(n) => m.bans = Some(n),
            Err(e) => m.bans_error = e,
        }
    }
    Ok(Json(json!(m)))
}

/// Names of the sites with the highest count. Site names only: a Host header
/// is what the client wrote, it goes in no message
fn top(sites: &[(String, Bucket)], count: impl Fn(&Bucket) -> u64) -> Vec<String> {
    let mut v: Vec<(u64, &String)> = sites.iter().map(|(n, b)| (count(b), n)).filter(|(n, _)| *n > 0).collect();
    v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    v.into_iter().take(TOP_SITES).map(|(_, n)| n.clone()).collect()
}

/// The public address with the most failed requests, among the requests
/// kept, the addresses without rate limit left out
fn worst(agg: &Agg, from: i64, spared: &[Range]) -> Option<Address> {
    let start = (from * 60) as f64;
    let mut counts: HashMap<&str, (u64, &str)> = HashMap::new();
    for e in agg.recent.iter().filter(|e| e.ts >= start && e.kind == "public" && failed(e.status)) {
        counts.entry(&e.ip).or_insert((0, &e.cc)).0 += 1;
    }
    let free = |ip: &str| ip.parse().is_ok_and(|a| spared.iter().any(|r| r.contains(unmapped(a))));
    counts.into_iter().filter(|(ip, _)| !free(ip)).max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| b.0.cmp(a.0))).map(|(ip, (count, cc))| Address { ip: ip.into(), country: cc.into(), count })
}
