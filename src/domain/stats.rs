//! Statistics per site and per hour, over the days of history kept: response
//! classes, response times (histogram), volume, and the most requested paths,
//! clients and countries. Each hour keeps at most `TOP` entries of each list,
//! the most frequent ones (Space-Saving: a new entry takes the place of the
//! smallest and inherits its count, so a burst of one-off entries cannot push
//! out a frequent one); what the lists leave out is reported as "other".
//! Hosts are bounded too: when full, a new host replaces the least requested.
//! Read by the statistics page of a site and the dashboard.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// Upper bounds of the response time buckets (ms); a last bucket above
pub const DUR_EDGES: [f64; 14] = [1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0, 10000.0, 30000.0];
/// Response classes, in this order: success, redirection, client error, refused by Caddy, server error
pub const CLASSES: [&str; 5] = ["2xx", "3xx", "4xx", "refused", "5xx"];
/// Entries of each list kept per hour
const TOP: usize = 80;
/// Hosts followed in detail
pub const MAX_HOSTS: usize = 150;
/// Entries of each list in a report
const REPORT_TOP: usize = 15;

#[derive(Debug, Clone, Default)]
pub struct Hour {
    pub total: u64,
    pub bytes: u64,
    pub classes: [u64; 5],
    pub dur: [u64; DUR_EDGES.len() + 1],
    pub paths: HashMap<String, u64>,
    pub ips: HashMap<String, u64>,
    pub countries: HashMap<String, u64>,
}

/// Refused by Caddy itself: connection closed, 403, 429, unless the
/// application behind it gave that answer
pub fn refused(status: u16, by_app: bool) -> bool {
    status == 0 || matches!(status, 403 | 429) && !by_app
}

fn class_index(status: u16, by_app: bool) -> usize {
    match status {
        _ if refused(status, by_app) => 3,
        100..=299 => 0,
        300..=399 => 1,
        400..=499 => 2,
        _ => 4,
    }
}

/// Counts a key; when the hour already has TOP of them, it replaces the
/// smallest and starts from its count (Space-Saving)
fn bump(map: &mut HashMap<String, u64>, key: &str) {
    if let Some(n) = map.get_mut(key) {
        *n += 1;
    } else if map.len() < TOP {
        map.insert(key.to_string(), 1);
    } else if let Some((min_key, min)) = map.iter().min_by_key(|(_, n)| **n).map(|(k, n)| (k.clone(), *n)) {
        map.remove(&min_key);
        map.insert(key.to_string(), min + 1);
    }
}

/// One request, for `Detail::add`
pub struct Request<'a> {
    pub ts: f64,
    pub status: u16,
    /// A 403 or 429 of the application's own
    pub by_app: bool,
    pub ms: f64,
    pub bytes: u64,
    pub path: &'a str,
    pub ip: &'a str,
    /// Country code, or the kind of network for local clients
    pub country: &'a str,
}

#[derive(Default)]
pub struct Detail {
    pub hosts: HashMap<String, BTreeMap<i64, Hour>>,
    /// Requests of each host over the hours kept, to pick the one to drop
    totals: HashMap<String, u64>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Point {
    /// Start of the hour (seconds)
    pub t: i64,
    pub classes: [u64; 5],
}

#[derive(Debug, Serialize, Default)]
pub struct Report {
    pub hours: Vec<Point>,
    pub total: u64,
    pub bytes: u64,
    pub classes: [u64; 5],
    /// Response time percentiles (ms), estimated from the histogram
    pub p50: Option<f64>,
    pub p90: Option<f64>,
    pub p99: Option<f64>,
    pub paths: Vec<(String, u64)>,
    pub ips: Vec<(String, u64)>,
    pub countries: Vec<(String, u64)>,
}

/// Percentile from the histogram, linear within its bucket
pub fn percentile(hist: &[u64], q: f64) -> Option<f64> {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return None;
    }
    let target = q * total as f64;
    let mut seen = 0.0;
    for (i, &n) in hist.iter().enumerate() {
        if n == 0 {
            continue;
        }
        if seen + n as f64 >= target {
            let lo = if i == 0 { 0.0 } else { DUR_EDGES[i - 1] };
            let hi = DUR_EDGES.get(i).copied().unwrap_or(DUR_EDGES[DUR_EDGES.len() - 1] * 2.0);
            let k = ((target - seen) / n as f64).clamp(0.0, 1.0);
            return Some(((lo + (hi - lo) * k) * 10.0).round() / 10.0);
        }
        seen += n as f64;
    }
    None
}

/// The largest entries, then "other" (empty key): the rest of `total`
fn top(map: HashMap<String, u64>, total: u64) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(REPORT_TOP);
    let rest = total.saturating_sub(v.iter().map(|x| x.1).sum());
    if rest > 0 {
        v.push((String::new(), rest));
    }
    v
}

impl Detail {
    /// `keep`: hosts of the sites, never pushed out by others
    pub fn add(&mut self, host: &str, r: &Request, keep: &dyn Fn(&str) -> bool) {
        if self.hosts.len() >= MAX_HOSTS && !self.hosts.contains_key(host) {
            // The least requested host makes room, one that is no site's
            // first: hosts made up by a client never push out a site
            let mut any: Option<(&String, u64)> = None;
            let mut other = any;
            for k in self.hosts.keys() {
                let n = &self.totals.get(k).copied().unwrap_or(0);
                if any.is_none_or(|(_, m)| *n < m) {
                    any = Some((k, *n));
                }
                if !keep(k) && other.is_none_or(|(_, m)| *n < m) {
                    other = Some((k, *n));
                }
            }
            let victim = other.or(any.filter(|_| keep(host))).map(|(k, _)| k.clone());
            let Some(min) = victim else { return };
            {
                self.hosts.remove(&min);
                self.totals.remove(&min);
            }
        }
        // The host's name is copied only the first time it is seen
        match self.totals.get_mut(host) {
            Some(n) => *n += 1,
            None => {
                self.totals.insert(host.to_string(), 1);
            }
        }
        if !self.hosts.contains_key(host) {
            self.hosts.insert(host.to_string(), BTreeMap::default());
        }
        let Some(hours) = self.hosts.get_mut(host) else { return };
        let h = hours.entry(crate::util::time::slot(r.ts, 3600) * 3600).or_default();
        h.total += 1;
        h.bytes += r.bytes;
        h.classes[class_index(r.status, r.by_app)] += 1;
        let i = DUR_EDGES.iter().position(|e| r.ms <= *e).unwrap_or(DUR_EDGES.len());
        h.dur[i] += 1;
        bump(&mut h.paths, r.path);
        bump(&mut h.ips, r.ip);
        bump(&mut h.countries, if r.country.is_empty() { "?" } else { r.country });
    }

    /// Drops the hours before `since` (seconds)
    pub fn prune(&mut self, since: i64) {
        for hours in self.hosts.values_mut() {
            *hours = hours.split_off(&(since / 3600 * 3600));
        }
        self.hosts.retain(|_, h| !h.is_empty());
        self.totals = self.hosts.iter().map(|(k, h)| (k.clone(), h.values().map(|x| x.total).sum())).collect();
    }

    /// Requests counted without a country (`?`) moved to the country now known
    /// of their address; only the addresses the top lists kept can move
    pub fn relocate(&mut self, cc_of: impl Fn(&str) -> Option<String>) {
        for hours in self.hosts.values_mut() {
            for h in hours.values_mut() {
                let Some(mut unknown) = h.countries.get("?").copied() else { continue };
                for (ip, n) in &h.ips {
                    let Some(cc) = cc_of(ip) else { continue };
                    let n = (*n).min(unknown);
                    if n == 0 {
                        break;
                    }
                    *h.countries.entry(cc).or_default() += n;
                    unknown -= n;
                }
                if unknown == 0 {
                    h.countries.remove("?");
                } else {
                    h.countries.insert("?".into(), unknown);
                }
            }
        }
    }

    /// Start (seconds) of the oldest hour kept, all hosts
    pub fn first_hour(&self) -> Option<i64> {
        self.hosts.values().filter_map(|h| h.keys().next().copied()).min()
    }

    /// Hours from `since` to `now` (seconds) for these hosts (`*.example.com`
    /// covers the hosts one label below), every hour present
    pub fn report(&self, hosts: &[String], since: i64, now: i64) -> Report {
        let (first, last) = (since / 3600 * 3600, now / 3600 * 3600);
        let mut r = Report::default();
        if first > last {
            return r;
        }
        let mut by_hour: BTreeMap<i64, [u64; 5]> = (0..=(last - first) / 3600).map(|i| (first + i * 3600, [0; 5])).collect();
        let mut dur = [0u64; DUR_EDGES.len() + 1];
        let (mut paths, mut ips, mut countries) = (HashMap::new(), HashMap::new(), HashMap::new());
        let add = |into: &mut HashMap<String, u64>, from: &HashMap<String, u64>| {
            for (k, v) in from {
                *into.entry(k.clone()).or_default() += v;
            }
        };
        let mut seen: Vec<&String> = self.hosts.keys().filter(|h| hosts.iter().any(|s| crate::util::net::covers(s, h))).collect();
        seen.sort();
        for host in seen {
            let hours = &self.hosts[host];
            for (t, h) in hours.range(first..=last) {
                r.total += h.total;
                r.bytes += h.bytes;
                let point = by_hour.entry(*t).or_default();
                for i in 0..5 {
                    r.classes[i] += h.classes[i];
                    point[i] += h.classes[i];
                }
                for (i, n) in h.dur.iter().enumerate() {
                    dur[i] += n;
                }
                add(&mut paths, &h.paths);
                add(&mut ips, &h.ips);
                add(&mut countries, &h.countries);
            }
        }
        r.hours = by_hour.into_iter().map(|(t, classes)| Point { t, classes }).collect();
        (r.p50, r.p90, r.p99) = (percentile(&dur, 0.5), percentile(&dur, 0.9), percentile(&dur, 0.99));
        (r.paths, r.ips, r.countries) = (top(paths, r.total), top(ips, r.total), top(countries, r.total));
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ts: f64, status: u16, ms: f64, path: &str, ip: &str) -> Request<'static> {
        let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
        Request { ts, status, by_app: false, ms, bytes: 100, path: leak(path), ip: leak(ip), country: "FR" }
    }

    #[test]
    fn classes_and_hours() {
        let mut d = Detail::default();
        let t0 = 1_000_000 * 3600;
        d.add("a", &req(t0 as f64 + 10.0, 200, 5.0, "/", "1.1.1.1"), &|_| false);
        d.add("a", &req(t0 as f64 + 20.0, 403, 1.0, "/admin", "2.2.2.2"), &|_| false);
        d.add("a", &req(t0 as f64 + 3700.0, 502, 900.0, "/", "1.1.1.1"), &|_| false);
        d.add("b", &req(t0 as f64 + 30.0, 301, 3.0, "/", "3.3.3.3"), &|_| false);
        let r = d.report(&["a".into()], t0, t0 + 7200);
        assert_eq!(r.total, 3);
        assert_eq!(r.bytes, 300);
        assert_eq!(r.classes, [1, 0, 0, 1, 1]);
        assert_eq!(r.hours.len(), 3, "every hour, empty ones included");
        assert_eq!(r.hours[0].classes, [1, 0, 0, 1, 0]);
        assert_eq!(r.hours[2].classes, [0; 5]);
        assert_eq!(r.paths[0], ("/".to_string(), 2));
        assert_eq!(r.ips[0], ("1.1.1.1".to_string(), 2));
        // Two sites together
        assert_eq!(d.report(&["a".into(), "b".into()], t0, t0).total, 3);
        d.prune(t0 + 3600);
        assert_eq!(d.report(&["a".into()], t0, t0 + 7200).total, 1);
        assert!(!d.hosts.contains_key("b"));
        // The application's own 403 and 429 are client errors, not Caddy's refusals
        d.add("c", &Request { by_app: true, ..req(t0 as f64, 403, 1.0, "/", "1.1.1.1") }, &|_| false);
        d.add("c", &Request { by_app: true, ..req(t0 as f64, 429, 1.0, "/", "1.1.1.1") }, &|_| false);
        assert_eq!(d.report(&["c".into()], t0, t0).classes, [0, 0, 2, 0, 0]);
    }

    #[test]
    fn wildcards_relocation_and_empty_periods() {
        let mut d = Detail::default();
        let t0 = 1_000_000 * 3600;
        let r = |ip, country| Request { ts: t0 as f64 + 5.0, status: 200, by_app: false, ms: 1.0, bytes: 1, path: "/", ip, country };
        d.add("a.example.com", &r("1.1.1.1", "?"), &|_| false);
        d.add("a.example.com", &r("1.1.1.1", "?"), &|_| false);
        d.add("b.example.com", &r("2.2.2.2", "?"), &|_| false);
        d.add("x.b.example.com", &r("3.3.3.3", "FR"), &|_| false);
        // One label below only
        assert_eq!(d.report(&["*.example.com".into()], t0, t0).total, 3);
        // Located later: the "?" of 1.1.1.1 move to its country, 2.2.2.2 stays unknown
        d.relocate(|ip| (ip == "1.1.1.1").then(|| "DE".to_string()));
        let c = d.report(&["*.example.com".into()], t0, t0).countries;
        assert!(c.contains(&("DE".to_string(), 2)) && c.contains(&("?".to_string(), 1)), "{c:?}");
        // A period starting after its end: empty, no panic
        let empty = d.report(&["a.example.com".into()], t0 + 7200, t0);
        assert_eq!((empty.total, empty.hours.len()), (0, 0));
    }

    #[test]
    fn percentiles() {
        assert_eq!(percentile(&[0; 15], 0.5), None);
        // 100 requests between 10 and 20 ms
        let mut h = [0u64; 15];
        h[4] = 100;
        assert_eq!(percentile(&h, 0.5), Some(15.0));
        assert_eq!(percentile(&h, 0.9), Some(19.0));
        // A slow tail
        h[11] = 2; // 2–5 s
        let p99 = percentile(&h, 0.99).unwrap();
        assert!((2000.0..=5000.0).contains(&p99), "{p99}");
    }

    #[test]
    fn lists_are_bounded() {
        let mut d = Detail::default();
        // A frequent path, then a scan of many one-off paths
        for _ in 0..50 {
            d.add("a", &req(3600.0, 200, 1.0, "/", "1.1.1.1"), &|_| false);
        }
        for i in 0..(TOP * 3) {
            d.add("a", &req(3600.0, 404, 1.0, &format!("/scan/{i}"), "9.9.9.9"), &|_| false);
        }
        let h = &d.hosts["a"][&3600];
        assert_eq!(h.paths.len(), TOP);
        assert_eq!(h.paths["/"], 50, "the frequent path stays");
        let r = d.report(&["a".into()], 3600, 3600);
        assert_eq!(r.paths[0], ("/".to_string(), 50));
        assert_eq!(r.paths.len(), REPORT_TOP + 1);
        let listed: u64 = r.paths.iter().map(|p| p.1).sum();
        assert_eq!(listed, r.total, "other is the rest");
    }

    #[test]
    fn hosts_are_bounded() {
        let mut d = Detail::default();
        for _ in 0..10 {
            d.add("site.example.com", &req(3600.0, 200, 1.0, "/", "1.1.1.1"), &|_| false);
        }
        for i in 0..(MAX_HOSTS * 2) {
            d.add(&format!("junk{i}.test"), &req(3600.0, 404, 1.0, "/", "9.9.9.9"), &|h| h == "site.example.com");
        }
        assert!(d.hosts.len() <= MAX_HOSTS);
        assert_eq!(d.report(&["site.example.com".into()], 3600, 3600).total, 10);
        // A site with one request stays, however busy the made-up hosts are
        let mut d = Detail::default();
        let keep = |h: &str| h == "quiet.example.com";
        d.add("quiet.example.com", &req(3600.0, 200, 1.0, "/", "1.1.1.1"), &keep);
        for i in 0..(MAX_HOSTS * 2) {
            for _ in 0..3 {
                d.add(&format!("junk{i}.test"), &req(3600.0, 404, 1.0, "/", "9.9.9.9"), &keep);
            }
        }
        assert!(d.hosts.len() <= MAX_HOSTS);
        assert_eq!(d.report(&["quiet.example.com".into()], 3600, 3600).total, 1);
    }

    #[test]
    fn wildcards() {
        let mut d = Detail::default();
        d.add("a.example.com", &req(3600.0, 200, 1.0, "/", "1.1.1.1"), &|_| false);
        d.add("b.example.com", &req(3600.0, 200, 1.0, "/", "1.1.1.1"), &|_| false);
        d.add("x.a.example.com", &req(3600.0, 200, 1.0, "/", "1.1.1.1"), &|_| false);
        assert_eq!(d.report(&["*.example.com".into()], 3600, 3600).total, 2);
        // Listed twice (a host and the wildcard covering it): counted once
        assert_eq!(d.report(&["*.example.com".into(), "a.example.com".into()], 3600, 3600).total, 2);
    }
}
