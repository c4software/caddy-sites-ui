//! What the log tells, kept in memory: per address, per host and minute,
//! per site and hour; bounded against what clients make up

use super::parser::{kind, parse_line, status_class, Event, Parsed};
use super::Place;
use crate::util::time::now;
use super::{Logs, MAX_HOSTS, MAX_HOSTS_PER_IP, MAX_IPS, RECENT};
use crate::util::sync::Locked;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Default, Serialize)]
pub struct IpStat {
    pub ip: String,
    pub kind: &'static str,
    pub cc: String,
    pub country: String,
    pub city: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub count: u64,
    pub first: f64,
    pub last: f64,
    pub hosts: HashMap<String, u64>,
    /// By status class: 2xx, 3xx, 4xx, 5xx, 403, 429, 0 (connection closed)
    pub status: HashMap<&'static str, u64>,
}

/// Per-site counters by minute over the last 24 h
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Bucket {
    pub total: u64,
    /// Refused by Caddy (`crate::domain::stats::refused`)
    pub blocked: u64,
    /// 5xx
    pub errors: u64,
    /// Of `total` and `blocked`, those of public addresses (for the alerts)
    #[serde(skip)]
    pub public: u64,
    #[serde(skip)]
    pub public_blocked: u64,
}

impl Bucket {
    fn count(&mut self, status: u16, by_app: bool, public: bool) {
        let refused = u64::from(crate::domain::stats::refused(status, by_app));
        self.total += 1;
        self.blocked += refused;
        self.errors += u64::from(status >= 500);
        if public {
            self.public += 1;
            self.public_blocked += refused;
        }
    }

    pub fn add(&mut self, b: &Bucket) {
        self.total += b.total;
        self.blocked += b.blocked;
        self.errors += b.errors;
        self.public += b.public;
        self.public_blocked += b.public_blocked;
    }

    pub fn remove(&mut self, b: &Bucket) {
        self.total = self.total.saturating_sub(b.total);
        self.blocked = self.blocked.saturating_sub(b.blocked);
        self.errors = self.errors.saturating_sub(b.errors);
        self.public = self.public.saturating_sub(b.public);
        self.public_blocked = self.public_blocked.saturating_sub(b.public_blocked);
    }
}

/// Counters since a minute (it included)
pub fn since(minutes: &BTreeMap<i64, Bucket>, from: i64) -> Bucket {
    let mut sum = Bucket::default();
    for b in minutes.range(from..).map(|(_, b)| b) {
        sum.add(b);
    }
    sum
}

#[derive(Default)]
pub struct Agg {
    pub ips: HashMap<String, IpStat>,
    pub recent: VecDeque<Event>,
    pub hosts: HashMap<String, BTreeMap<i64, Bucket>>,
    /// All hosts together, over the same 24 h: `hosts` is bounded, and hosts
    /// a client makes up push each other's counters out
    pub minutes: BTreeMap<i64, Bucket>,
    /// Per site and per hour, over the days of history kept
    pub detail: crate::domain::stats::Detail,
}

/// The `RECENT` newest requests kept, oldest first
pub(super) fn keep_newest(recent: &mut VecDeque<Event>) {
    let v = recent.make_contiguous();
    v.sort_by(|a, b| a.ts.total_cmp(&b.ts));
    let extra = recent.len().saturating_sub(RECENT);
    recent.drain(..extra);
}

/// Drops the `k` addresses seen least recently (exactly `k`, even when many
/// share the same time)
pub(super) fn evict_ips(ips: &mut HashMap<String, IpStat>, k: usize) {
    let mut lasts: Vec<(f64, String)> = ips.iter().map(|(ip, s)| (s.last, ip.clone())).collect();
    if k == 0 || lasts.is_empty() {
        return;
    }
    let k = k.min(lasts.len());
    lasts.select_nth_unstable_by(k - 1, |a, b| a.0.total_cmp(&b.0));
    for (_, ip) in &lasts[..k] {
        ips.remove(ip);
    }
}

impl Logs {
    pub(super) fn handle(&self, line: &str, live: bool) {
        if let Some(p) = parse_line(line) {
            self.handle_parsed(p, live);
        }
    }

    /// A line of the access log, as if just written
    #[cfg(test)]
    pub fn feed(&self, line: &str) {
        self.handle(line, true);
    }

    /// One request (or connection relayed) counted, kept and sent to the pages
    pub(super) fn handle_parsed(&self, p: Parsed, live: bool) {
        let Parsed { l, by_app, ip_text, ip, host, method, path, ua } = p;
        let known = self.known.locked().clone();
        let keep = |h: &str| known.contains(h);
        let kind = kind(&ip);
        // Place of a public address not located yet, looked up outside the lock
        let place = if kind == "public" && self.agg.locked().ips.get(&ip_text).is_none_or(|s| s.lat.is_none()) {
            self.geo.lookup(ip)
        } else {
            None
        };

        let mut agg = self.agg.locked();
        if agg.ips.len() >= MAX_IPS && !agg.ips.contains_key(&ip_text) {
            evict_ips(&mut agg.ips, MAX_IPS / 10);
        }
        let stat = agg.ips.entry(ip_text.clone()).or_insert_with(|| {
            let mut s = IpStat { ip: ip_text.clone(), kind, first: l.ts, ..Default::default() };
            if kind != "public" {
                (s.lat, s.lon) = (Some(self.cfg.home.lat), Some(self.cfg.home.lon));
            }
            s
        });
        // New, or the database was downloaded after this IP was first seen
        if let Some(p) = place.filter(|_| stat.lat.is_none()) {
            (stat.cc, stat.country, stat.city, stat.lat, stat.lon) = (p.cc, p.country, p.city, p.lat, p.lon);
        }
        stat.count += 1;
        stat.first = stat.first.min(l.ts);
        stat.last = stat.last.max(l.ts);
        if stat.hosts.len() < MAX_HOSTS_PER_IP || stat.hosts.contains_key(&host) {
            *stat.hosts.entry(host.clone()).or_default() += 1;
        } else {
            *stat.hosts.entry("…".into()).or_default() += 1;
        }
        *stat.status.entry(status_class(l.status)).or_default() += 1;
        let ev = Event {
            ts: l.ts,
            ip: ip_text,
            kind,
            host: host.clone(),
            method,
            path,
            status: l.status,
            by_app,
            ms: (l.duration * 1000.0 * 10.0).round() / 10.0,
            size: l.size,
            ua,
            cc: stat.cc.clone(),
            country: stat.country.clone(),
            city: stat.city.clone(),
            lat: stat.lat,
            lon: stat.lon,
        };

        if l.ts > now() - 86400.0 {
            let minute = crate::util::time::slot(l.ts, 60);
            agg.minutes.entry(minute).or_default().count(l.status, by_app, kind == "public");
            if agg.hosts.len() >= MAX_HOSTS && !agg.hosts.contains_key(&host) {
                // The host seen least recently makes room, one that is no
                // site's: made-up hosts of a scanner replace each other, the sites stay
                // (one pass: the oldest of all, and the oldest that is no site's)
                let mut any: Option<(&String, i64)> = None;
                let mut other = any;
                for (k, m) in &agg.hosts {
                    let last = m.keys().next_back().copied().unwrap_or(i64::MIN);
                    if any.is_none_or(|(_, l)| last < l) {
                        any = Some((k, last));
                    }
                    if !keep(k) && other.is_none_or(|(_, l)| last < l) {
                        other = Some((k, last));
                    }
                }
                let victim = other.or(any.filter(|_| keep(&host))).map(|(k, _)| k.clone());
                if let Some(old) = victim {
                    agg.hosts.remove(&old);
                }
            }
            if agg.hosts.len() < MAX_HOSTS || agg.hosts.contains_key(&host) {
                agg.hosts.entry(host).or_default().entry(minute).or_default().count(l.status, by_app, kind == "public");
            }
        }
        if l.ts > now() - self.cfg.backlog_days as f64 * 86400.0 {
            let country = if kind == "public" { ev.cc.as_str() } else { kind };
            let r = crate::domain::stats::Request { ts: l.ts, status: l.status, by_app, ms: ev.ms, bytes: l.size, path: &ev.path, ip: &ev.ip, country };
            agg.detail.add(&ev.host, &r, &keep);
        }
        if live {
            if agg.recent.len() >= RECENT {
                agg.recent.pop_front();
            }
            agg.recent.push_back(ev.clone());
        } else {
            // History: two logs read one after the other, not in order of
            // time; the newest are kept (put in order once all is read)
            agg.recent.push_back(ev.clone());
            if agg.recent.len() >= 2 * RECENT {
                keep_newest(&mut agg.recent);
            }
        }
        drop(agg);
        if live {
            if let Ok(json) = serde_json::to_string(&ev) {
                let _ = self.tx.send(Arc::new(json));
            }
        }
    }

    /// Locates the addresses seen before the database was available
    pub(super) fn locate_missing(&self) {
        // Looked up without the lock: the pages reading the statistics are not kept waiting
        let missing: Vec<String> = self.agg.locked().ips.values().filter(|s| s.kind == "public" && s.lat.is_none()).map(|s| s.ip.clone()).collect();
        let found: Vec<(String, crate::infra::geo::Place)> = missing
            .into_iter()
            .filter_map(|key| {
                let place = self.geo.lookup(key.parse::<IpAddr>().ok()?)?;
                Some((key, place))
            })
            .collect();
        let mut agg = self.agg.locked();
        let mut n = 0;
        // Addresses that get a country now: their requests were counted under "?"
        let mut newly: HashMap<String, String> = HashMap::new();
        for (key, p) in found {
            // Gone or located meanwhile
            let Some(s) = agg.ips.get_mut(&key).filter(|s| s.lat.is_none()) else { continue };
            if s.cc.is_empty() && !p.cc.is_empty() {
                newly.insert(key, p.cc.clone());
            }
            (s.cc, s.country, s.city, s.lat, s.lon) = (p.cc, p.country, p.city, p.lat, p.lon);
            n += 1;
        }
        // Requests take the place found for their address
        let agg = &mut *agg;
        // Countries of the statistics: the requests counted without one move
        // to the country now known of their address (as far as the top lists keep them)
        if !newly.is_empty() {
            agg.detail.relocate(|ip| newly.get(ip).cloned());
        }
        for ev in agg.recent.iter_mut().filter(|e| e.kind == "public" && e.lat.is_none()) {
            if let Some(s) = agg.ips.get(&ev.ip) {
                (ev.cc, ev.country, ev.city, ev.lat, ev.lon) = (s.cc.clone(), s.country.clone(), s.city.clone(), s.lat, s.lon);
            }
        }
        if n > 0 {
            eprintln!("geo: {n} addresses located");
        }
    }

    /// Drops what is older than the history kept
    pub(super) fn prune(&self) {
        let t = now();
        let mut agg = self.agg.locked();
        let ip_limit = t - self.cfg.backlog_days as f64 * 86400.0;
        agg.ips.retain(|_, s| s.last >= ip_limit);
        let minute_limit = crate::util::time::slot(t - 86400.0, 60);
        for m in agg.hosts.values_mut() {
            *m = m.split_off(&minute_limit);
        }
        agg.hosts.retain(|_, m| !m.is_empty());
        agg.minutes = agg.minutes.split_off(&minute_limit);
        agg.detail.prune(crate::util::time::slot(ip_limit, 1));
    }

    /// Where an address is: known to the statistics, else looked up
    pub(super) fn place(&self, text: &str, ip: IpAddr) -> Place {
        if let Some(s) = self.agg.locked().ips.get(text) {
            return (s.cc.clone(), s.country.clone(), s.city.clone(), s.lat, s.lon);
        }
        if kind(&ip) != "public" {
            return (String::new(), String::new(), String::new(), Some(self.cfg.home.lat), Some(self.cfg.home.lon));
        }
        match self.geo.lookup(ip) {
            Some(p) => (p.cc, p.country, p.city, p.lat, p.lon),
            None => Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::logs::follower::rotated_name;

    #[test]
    fn eviction_and_rotated_names() {
        let mut ips: HashMap<String, IpStat> = HashMap::new();
        for (ip, last) in [("a", 5.0), ("b", 1.0), ("c", 1.0), ("d", 1.0), ("e", 9.0)] {
            ips.insert(ip.into(), IpStat { last, ..Default::default() });
        }
        // Exactly k removed, the oldest first, whatever the ties
        evict_ips(&mut ips, 2);
        assert_eq!(ips.len(), 3);
        assert!(ips.contains_key("a") && ips.contains_key("e"));
        evict_ips(&mut ips, 10);
        assert!(ips.is_empty());
        for good in ["access-2026-12-07T10-00-00.000.log", "access-2026-12-07T10-00-00.000.log.gz", "access.log.1", "access.log.2.gz", "access.log-20261207.gz"] {
            assert!(rotated_name("access.log", "access", good), "{good}");
        }
        for bad in ["access.log", "access.log.bak", "other.log.1", "access.log.1.gz.tmp", "access.log."] {
            assert!(!rotated_name("access.log", "access", bad), "{bad}");
        }
    }
}
