//! Statistics per site and per hour, over the days of history kept: response
//! classes, response times (histogram), volume, and the most requested paths,
//! clients and countries. Each hour keeps at most `TOP` entries of each list;
//! the rest is counted as "other". Read by the statistics page of a site.

use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// Upper bounds of the response time buckets (ms); a last bucket above
pub const DUR_EDGES: [f64; 14] = [1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0, 10000.0, 30000.0];
/// Response classes, in this order: success, redirection, client error, refused by Caddy, server error
pub const CLASSES: [&str; 5] = ["2xx", "3xx", "4xx", "refused", "5xx"];
/// Entries of each list kept per hour
const TOP: usize = 40;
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

pub fn class_index(status: u16) -> usize {
    match status {
        0 | 403 | 429 => 3,
        100..=299 => 0,
        300..=399 => 1,
        400..=499 => 2,
        _ => 4,
    }
}

/// Counts a key, or "other" (empty key) when the hour already has TOP of them
fn bump(map: &mut HashMap<String, u64>, key: &str) {
    if let Some(n) = map.get_mut(key) {
        *n += 1;
    } else if map.len() < TOP {
        map.insert(key.to_string(), 1);
    } else {
        *map.entry(String::new()).or_default() += 1;
    }
}

/// One request, for `Detail::add`
pub struct Request<'a> {
    pub ts: f64,
    pub status: u16,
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

/// The largest entries, "other" last (empty key)
fn top(map: HashMap<String, u64>) -> Vec<(String, u64)> {
    let other = map.get("").copied().unwrap_or(0);
    let mut v: Vec<(String, u64)> = map.into_iter().filter(|(k, _)| !k.is_empty()).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let rest: u64 = v.iter().skip(REPORT_TOP).map(|x| x.1).sum::<u64>() + other;
    v.truncate(REPORT_TOP);
    if rest > 0 {
        v.push((String::new(), rest));
    }
    v
}

impl Detail {
    pub fn add(&mut self, host: &str, r: &Request) {
        if self.hosts.len() >= MAX_HOSTS && !self.hosts.contains_key(host) {
            return;
        }
        let h = self.hosts.entry(host.to_string()).or_default().entry((r.ts / 3600.0) as i64 * 3600).or_default();
        h.total += 1;
        h.bytes += r.bytes;
        h.classes[class_index(r.status)] += 1;
        let i = DUR_EDGES.iter().position(|e| r.ms <= *e).unwrap_or(DUR_EDGES.len());
        h.dur[i] += 1;
        bump(&mut h.paths, r.path);
        bump(&mut h.ips, r.ip);
        bump(&mut h.countries, r.country);
    }

    /// Drops the hours before `since` (seconds)
    pub fn prune(&mut self, since: i64) {
        for hours in self.hosts.values_mut() {
            *hours = hours.split_off(&(since / 3600 * 3600));
        }
        self.hosts.retain(|_, h| !h.is_empty());
    }

    /// Hours from `since` to `now` (seconds) for these hosts, every hour present
    pub fn report(&self, hosts: &[String], since: i64, now: i64) -> Report {
        let (first, last) = (since / 3600 * 3600, now / 3600 * 3600);
        let mut r = Report::default();
        let mut by_hour: BTreeMap<i64, [u64; 5]> = (0..=(last - first) / 3600).map(|i| (first + i * 3600, [0; 5])).collect();
        let mut dur = [0u64; DUR_EDGES.len() + 1];
        let (mut paths, mut ips, mut countries) = (HashMap::new(), HashMap::new(), HashMap::new());
        let add = |into: &mut HashMap<String, u64>, from: &HashMap<String, u64>| {
            for (k, v) in from {
                *into.entry(k.clone()).or_default() += v;
            }
        };
        for host in hosts {
            let Some(hours) = self.hosts.get(host) else { continue };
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
        (r.paths, r.ips, r.countries) = (top(paths), top(ips), top(countries));
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ts: f64, status: u16, ms: f64, path: &str, ip: &str) -> Request<'static> {
        let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
        Request { ts, status, ms, bytes: 100, path: leak(path), ip: leak(ip), country: "FR" }
    }

    #[test]
    fn classes_and_hours() {
        let mut d = Detail::default();
        let t0 = 1_000_000 * 3600;
        d.add("a", &req(t0 as f64 + 10.0, 200, 5.0, "/", "1.1.1.1"));
        d.add("a", &req(t0 as f64 + 20.0, 403, 1.0, "/admin", "2.2.2.2"));
        d.add("a", &req(t0 as f64 + 3700.0, 502, 900.0, "/", "1.1.1.1"));
        d.add("b", &req(t0 as f64 + 30.0, 301, 3.0, "/", "3.3.3.3"));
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
        for i in 0..(TOP + 10) {
            d.add("a", &req(3600.0, 404, 1.0, &format!("/scan/{i}"), "9.9.9.9"));
        }
        let h = &d.hosts["a"][&3600];
        assert_eq!(h.paths.len(), TOP + 1, "TOP paths and other");
        assert_eq!(h.paths[""], 10);
        let r = d.report(&["a".into()], 3600, 3600);
        assert_eq!(r.paths.len(), REPORT_TOP + 1);
        assert_eq!(r.paths.last().unwrap(), &(String::new(), (TOP - REPORT_TOP + 10) as u64));
    }
}
