//! What tells of an attack, measured over the last minutes, the certificates
//! in trouble and the targets down: the central reads this every minute when alerts
//! are on, compares it with the thresholds and sends
//! (`crate::central::alerts`). Nothing is kept here.

use super::Shared;
use crate::agent::service::{certs, targets, traffic::{hosts_of, site_counts}, unlimited};
use crate::domain::alerts::{failed, Address, Measure, MINUTES, TOP_SITES};
use crate::domain::{outages, sites::SiteInfo, stats::refused};
use crate::http::error::{internal, ApiResult};
use crate::infra::logs::{since, Agg, Bucket, RECENT};
use crate::util::net::{covers, unmapped, Range};
use crate::util::sync::Locked;
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

/// Last requests of an address all refused: it is blocked, not one page closed to it
const BLOCKED: u64 = 10;
/// `CrowdSec` asked about one address: said without it when it takes longer
const BAN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Deserialize)]
pub struct Window {
    minutes: Option<i64>,
    /// Public addresses only
    #[serde(default)]
    nolocal: bool,
    /// The targets too: they are checked while this is asked
    #[serde(default)]
    down: bool,
    /// Sites without alerts, with commas between them
    #[serde(default)]
    muted: String,
}

pub async fn get(State(app): Shared, Query(w): Query<Window>) -> ApiResult {
    let minutes = w.minutes.unwrap_or(5).clamp(*MINUTES.start(), *MINUTES.end());
    // Whole minutes, and the current one
    let now = crate::util::time::now_secs();
    let from = now / 60 - minutes;
    let list = app.site_list().map_err(|e| internal("sites illisibles", e))?;
    // Nothing is told of these: requests, certificates, targets
    let (muted, list): (Vec<_>, Vec<_>) = list.into_iter().partition(|s| w.muted.split(',').any(|m| m == s.name));
    let hosts = |sites: &[SiteInfo]| -> Vec<String> { sites.iter().filter(|s| s.enabled).flat_map(hosts_of).collect() };
    let (muted, kept) = (hosts(&muted), hosts(&list));
    // (a host with a site of its own beside a muted `*.example.com` stays)
    let skipped = |host: &str| muted.iter().any(|m| covers(m, host)) && !kept.iter().any(|k| k == host);
    let spared: Vec<Range> = unlimited::entries(&app).iter().filter_map(|r| Range::parse(r)).collect();
    let total = |b: &Bucket| if w.nolocal { b.public } else { b.total };
    let stopped = |b: &Bucket| if w.nolocal { b.public_blocked } else { b.blocked };
    let mut m = {
        let agg = app.logs.agg.locked();
        let mut all = since(&agg.minutes, from);
        for (_, minutes) in agg.hosts.iter().filter(|(h, _)| skipped(h)) {
            all.remove(&since(minutes, from));
        }
        let sites = site_counts(&agg, &list, from, skipped);
        let (mut address, mut passing) = worst(&agg, from, &spared, skipped);
        for a in address.iter_mut().chain(&mut passing) {
            a.hosts = targeted(&agg, from, &a.ip, &kept, skipped);
        }
        Measure {
            ready: !app.logs.loading.load(std::sync::atomic::Ordering::Relaxed),
            total: total(&all),
            refused: stopped(&all),
            refused_sites: top(&sites, stopped),
            total_sites: top(&sites, total),
            address,
            passing,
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
        // Together: the central does not wait for one after the other
        let (one, ip) = (lapi.clone(), m.address.as_ref().filter(|a| a.count >= BLOCKED).and_then(|a| a.ip.parse().ok()).map(unmapped));
        let (bans, banned) = tokio::join!(
            tokio::task::spawn_blocking(move || lapi.recent_bans(minutes)),
            tokio::time::timeout(BAN_WAIT, tokio::task::spawn_blocking(move || ip.is_some_and(|ip| one.banned(&ip).unwrap_or(false))))
        );
        match bans.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(n) => m.bans = Some(n),
            Err(e) => m.bans_error = e,
        }
        if let Some(a) = &mut m.address {
            a.banned = matches!(banned, Ok(Ok(true)));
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

/// The hosts an address failed on, the most first: as the sites name them,
/// `*.example.com` for those it covers (a Host header is what the client wrote)
fn targeted(agg: &Agg, from: i64, ip: &str, sites: &[String], skipped: impl Fn(&str) -> bool) -> Vec<String> {
    let start = (from * 60) as f64;
    let mut asked: HashMap<&str, u64> = HashMap::new();
    for e in agg.recent.iter().filter(|e| e.ts >= start && e.ip == ip && failed(e.status) && !skipped(&e.host)) {
        *asked.entry(&e.host).or_default() += 1;
    }
    let mut named: HashMap<&String, u64> = HashMap::new();
    for (host, n) in asked {
        if let Some(s) = sites.iter().find(|s| *s == host).or_else(|| sites.iter().find(|s| covers(s, host))) {
            *named.entry(s).or_default() += n;
        }
    }
    let mut v: Vec<_> = named.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    // (one more: the message says there are others)
    v.into_iter().take(TOP_SITES + 1).map(|(s, _)| s.clone()).collect()
}

/// What the requests kept tell of an address
#[derive(Default)]
struct Seen<'a> {
    failed: u64,
    all: u64,
    /// By Caddy
    refused: u64,
    /// Its last ones, closed or 403 by Caddy without a break (429: slowed
    /// down, some of them get through)
    stopped: u64,
    country: &'a str,
}

impl Seen<'_> {
    fn address(&self, ip: &str) -> Address {
        let blocked = match self.stopped {
            n if n >= BLOCKED => Some(true),
            // All of them, but too few to tell
            n if n == self.all => None,
            _ => Some(false),
        };
        Address { ip: ip.into(), country: self.country.into(), count: self.failed, refused: self.refused, blocked, banned: false, hosts: Vec::new() }
    }
}

/// The public address with the most failed requests, among the requests
/// kept, the addresses without rate limit and the muted sites left out; and, when that one is
/// blocked, the first that still gets through
fn worst(agg: &Agg, from: i64, spared: &[Range], skipped: impl Fn(&str) -> bool) -> (Option<Address>, Option<Address>) {
    let start = (from * 60) as f64;
    let mut seen: HashMap<&str, Seen> = HashMap::new();
    // (oldest first)
    for e in agg.recent.iter().filter(|e| e.ts >= start && e.kind == "public" && !skipped(&e.host)) {
        let s = seen.entry(&e.ip).or_default();
        s.all += 1;
        s.failed += u64::from(failed(e.status));
        let no = refused(e.status, e.by_app);
        s.refused += u64::from(no);
        s.stopped = if no && e.status != 429 { s.stopped + 1 } else { 0 };
        s.country = &e.cc;
    }
    let free = |ip: &str| ip.parse().is_ok_and(|a| spared.iter().any(|r| r.contains(unmapped(a))));
    let mut all: Vec<Address> = seen.iter().filter(|(_, s)| s.failed > 0).map(|(ip, s)| s.address(ip)).collect();
    all.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.ip.cmp(&b.ip)));
    let mut all = all.into_iter().filter(|a| !free(&a.ip));
    let mut first = all.next();
    // More requests than are kept: another address may be missing, nothing is said of this one
    if let Some(a) = first.as_mut().filter(|_| agg.recent.len() >= RECENT && agg.recent.front().is_some_and(|e| e.ts > start)) {
        a.blocked = None;
    }
    let passing = if first.as_ref().is_some_and(|a| a.blocked == Some(true)) { all.find(|a| a.blocked == Some(false)) } else { None };
    (first, passing)
}
