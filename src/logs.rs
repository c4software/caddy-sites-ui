//! Follows Caddy's JSON access log: reads recent history (rotated .gz files
//! included) at startup, then new lines as they come, across rotations.
//! Keeps per-IP and per-site statistics and sends each request to the browsers.

use crate::sync::Locked;
use crate::config::Config;
use crate::geo::Geo;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::broadcast;

/// Bounds against what Internet clients put in their requests
const MAX_IPS: usize = 100_000;
const MAX_HOSTS: usize = 2_000;
const MAX_HOSTS_PER_IP: usize = 32;
const MAX_LINE: usize = 64 * 1024;

/// Cuts a string to `max` bytes on a character boundary
fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut n = max;
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        s.truncate(n);
        s.push('…');
    }
    s
}

/// Host header without port, IPv6 literals kept whole
pub fn host_name(h: &str) -> String {
    let h = h.trim();
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(n, _)| n).unwrap_or(h)
    };
    cut(name.to_lowercase(), 253)
}

/// Calls `f` with each line of a reader until it returns false; a bad byte
/// or an endless line skips that line only, without holding it in memory
fn each_line<R: Read>(reader: R, mut f: impl FnMut(&str) -> bool) {
    let mut buf = Vec::new();
    let mut r = BufReader::with_capacity(1 << 16, reader);
    loop {
        buf.clear();
        match (&mut r).take(MAX_LINE as u64).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) if buf.last() != Some(&b'\n') && buf.len() >= MAX_LINE => {
                // Rest of the line dropped as it is read
                loop {
                    let Ok(chunk) = r.fill_buf() else { return };
                    if chunk.is_empty() {
                        return;
                    }
                    match chunk.iter().position(|b| *b == b'\n') {
                        Some(i) => {
                            r.consume(i + 1);
                            break;
                        }
                        None => {
                            let n = chunk.len();
                            r.consume(n);
                        }
                    }
                }
            }
            Ok(_) => {
                if !f(String::from_utf8_lossy(&buf).trim_end()) {
                    return;
                }
            }
        }
    }
}

/// Country code, country, city, latitude, longitude
type Place = (String, String, String, Option<f64>, Option<f64>);

/// Addresses whose place is kept during one search
const SEARCH_PLACES: usize = 50_000;

/// Requests kept in memory for the feed (all sites)
const RECENT: usize = 20_000;
/// Sent to a page at once
pub const RECENT_SENT: usize = 600;

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub ts: f64,
    pub ip: String,
    pub kind: &'static str,
    pub host: String,
    pub method: String,
    /// Path without the query string (it may hold tokens)
    pub path: String,
    pub status: u16,
    pub ms: f64,
    pub size: u64,
    pub ua: String,
    pub cc: String,
    pub country: String,
    pub city: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

#[derive(Deserialize)]
struct Line {
    ts: f64,
    request: Option<Req>,
    #[serde(default)]
    status: u16,
    #[serde(default)]
    duration: f64,
    #[serde(default)]
    size: u64,
}

#[derive(Deserialize)]
struct Req {
    remote_ip: String,
    client_ip: Option<String>,
    #[serde(default)]
    host: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    uri: String,
    headers: Option<Headers>,
}

#[derive(Deserialize)]
struct Headers {
    #[serde(rename = "User-Agent")]
    ua: Option<Vec<String>>,
}

/// One access log line, read
pub struct Parsed {
    l: Line,
    pub ip_text: String,
    pub ip: IpAddr,
    pub host: String,
    pub method: String,
    pub path: String,
    pub ua: String,
}

/// Drops the `k` addresses seen least recently (exactly `k`, even when many
/// share the same time)
fn evict_ips(ips: &mut HashMap<String, IpStat>, k: usize) {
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

pub fn parse_line(line: &str) -> Option<Parsed> {
    let mut l = serde_json::from_str::<Line>(line).ok()?;
    // A date that cannot be real (negative, far in the future): the line is dropped,
    // rather than keeping minutes no count can reach
    if !l.ts.is_finite() || l.ts < 0.0 || l.ts > now() + 86400.0 {
        return None;
    }
    let r = l.request.take()?;
    let ip_text = r.client_ip.filter(|c| !c.is_empty()).unwrap_or(r.remote_ip);
    let ip = ip_text.parse::<IpAddr>().ok()?;
    let mut path = r.uri;
    if let Some(q) = path.find('?') {
        path.truncate(q);
    }
    Some(Parsed {
        path: cut(path, 300),
        host: host_name(&r.host),
        ua: cut(r.headers.and_then(|h| h.ua).and_then(|v| v.into_iter().next()).unwrap_or_default(), 256),
        method: cut(r.method, 16),
        ip_text,
        ip,
        l,
    })
}

impl Parsed {
    /// The request, placed with `place` (country code, country, city, lat, lon)
    pub fn event(self, place: Place) -> Event {
        let (cc, country, city, lat, lon) = place;
        Event {
            ts: self.l.ts,
            kind: kind(&self.ip),
            ip: self.ip_text,
            host: self.host,
            method: self.method,
            path: self.path,
            status: self.l.status,
            ms: (self.l.duration * 1000.0 * 10.0).round() / 10.0,
            size: self.l.size,
            ua: self.ua,
            cc,
            country,
            city,
            lat,
            lon,
        }
    }
}

/// Time of a line without reading it all (`"ts":<seconds>`)
pub fn line_ts(line: &str) -> Option<f64> {
    let i = line.find("\"ts\":")? + 5;
    let rest = line[i..].trim_start();
    let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-')).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// A rotated copy of the log `file` (`stem` without `.log`): Caddy's
/// `access-2026-12-07T10-00-00.000.log[.gz]`, or logrotate's `access.log.1[.gz]`
/// and `access.log-20261207[.gz]`
fn rotated_name(file: &str, stem: &str, name: &str) -> bool {
    let caddy = name.starts_with(&format!("{stem}-")) && (name.ends_with(".log.gz") || name.ends_with(".log"));
    let logrotate = name.strip_prefix(file).and_then(|r| r.strip_prefix(['.', '-'])).is_some_and(|r| {
        let r = r.strip_suffix(".gz").unwrap_or(r);
        !r.is_empty() && r.chars().all(|c| c.is_ascii_digit())
    });
    caddy || logrotate
}

/// An IPv4 address written as IPv6 (::ffff:a.b.c.d) as the IPv4 one
pub fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        ip => ip,
    }
}

/// local: private networks; tailscale: CGNAT range and Tailscale IPv6; else public
pub fn kind(ip: &IpAddr) -> &'static str {
    match &unmapped(*ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                "local"
            } else if o[0] == 100 && (64..128).contains(&o[1]) {
                "tailscale"
            } else {
                "public"
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if v6.is_loopback() || (s[0] & 0xffc0) == 0xfe80 {
                "local"
            } else if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
                "tailscale"
            } else if (s[0] & 0xfe00) == 0xfc00 {
                "local"
            } else {
                "public"
            }
        }
    }
}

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

pub fn status_class(s: u16) -> &'static str {
    match s {
        0 => "0",
        403 => "403",
        429 => "429",
        100..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

/// Per-site counters by minute over the last 24 h
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Bucket {
    pub total: u64,
    /// Refused by Caddy: connection closed, 403, 429
    pub blocked: u64,
    /// 5xx
    pub errors: u64,
}

#[derive(Default)]
pub struct Agg {
    pub ips: HashMap<String, IpStat>,
    pub recent: VecDeque<Event>,
    pub hosts: HashMap<String, BTreeMap<i64, Bucket>>,
    /// Per site and per hour, over the days of history kept
    pub detail: crate::stats::Detail,
}

pub struct Logs {
    pub agg: Mutex<Agg>,
    /// Addresses of the sites (`*.` for a wildcard): their statistics are
    /// never pushed out by hosts a client made up
    known: Mutex<Arc<std::collections::HashSet<String>>>,
    pub tx: broadcast::Sender<Arc<String>>,
    pub loading: AtomicBool,
    cfg: Arc<Config>,
    geo: Arc<Geo>,
}

use crate::app::now;

impl Logs {
    pub fn new(cfg: Arc<Config>, geo: Arc<Geo>) -> Logs {
        let (tx, _) = broadcast::channel(2048);
        Logs { agg: Mutex::new(Agg::default()), known: Mutex::new(Arc::new(Default::default())), tx, loading: AtomicBool::new(true), cfg, geo }
    }

    /// The sites' addresses, as their files give them. Exact names only: any
    /// client can make up a name under a wildcard
    pub fn set_known(&self, addresses: Vec<String>) {
        let names = addresses
            .iter()
            .map(|a| host_name(crate::certs::without_scheme(a).split('/').next().unwrap_or_default()))
            .filter(|h| !h.is_empty() && !h.contains('*'))
            .collect();
        *self.known.locked() = Arc::new(names);
    }

    fn handle(&self, line: &str, live: bool) {
        let Some(Parsed { l, ip_text, ip, host, method, path, ua }) = parse_line(line) else { return };
        let known = self.known.locked().clone();
        let keep = |h: &str| known.contains(h);
        let kind = kind(&ip);
        // Place of a public address not located yet, looked up outside the lock
        let place = if kind == "public" && !self.agg.locked().ips.get(&ip_text).is_some_and(|s| s.lat.is_some()) {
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
            if agg.hosts.len() >= MAX_HOSTS && !agg.hosts.contains_key(&host) {
                // The host seen least recently makes room, one that is no
                // site's: made-up hosts of a scanner replace each other, the sites stay
                // (one pass: the oldest of all, and the oldest that is no site's)
                let mut any: Option<(&String, i64)> = None;
                let mut other = any;
                for (k, m) in agg.hosts.iter() {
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
                let minutes = agg.hosts.entry(host).or_default();
                let b = minutes.entry((l.ts / 60.0) as i64).or_default();
                b.total += 1;
                match l.status {
                    0 | 403 | 429 => b.blocked += 1,
                    500.. => b.errors += 1,
                    _ => {}
                }
            }
        }
        if l.ts > now() - self.cfg.backlog_days as f64 * 86400.0 {
            let country = if kind == "public" { ev.cc.as_str() } else { kind };
            let r = crate::stats::Request { ts: l.ts, status: l.status, ms: ev.ms, bytes: l.size, path: &ev.path, ip: &ev.ip, country };
            agg.detail.add(&ev.host, &r, &keep);
        }
        if agg.recent.len() >= RECENT {
            agg.recent.pop_front();
        }
        agg.recent.push_back(ev.clone());
        drop(agg);
        if live {
            if let Ok(json) = serde_json::to_string(&ev) {
                let _ = self.tx.send(Arc::new(json));
            }
        }
    }

    /// Locates the addresses seen before the database was available
    fn locate_missing(&self) {
        // Looked up without the lock: the pages reading the statistics are not kept waiting
        let missing: Vec<String> = self.agg.locked().ips.values().filter(|s| s.kind == "public" && s.lat.is_none()).map(|s| s.ip.clone()).collect();
        let found: Vec<(String, crate::geo::Place)> = missing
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
    fn prune(&self) {
        let t = now();
        let mut agg = self.agg.locked();
        let ip_limit = t - self.cfg.backlog_days as f64 * 86400.0;
        agg.ips.retain(|_, s| s.last >= ip_limit);
        let minute_limit = ((t - 86400.0) / 60.0) as i64;
        for m in agg.hosts.values_mut() {
            *m = m.split_off(&minute_limit);
        }
        agg.hosts.retain(|_, m| !m.is_empty());
        agg.detail.prune(ip_limit as i64);
    }

    /// Reads what the open file holds past `pos`, in bounded chunks
    fn drain(&self, f: &mut File, pos: &mut u64, partial: &mut Vec<u8>, chunk: &mut [u8], live: bool) {
        if f.seek(SeekFrom::Start(*pos)).is_err() {
            return;
        }
        loop {
            let n = match f.read(chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            *pos += n as u64;
            partial.extend_from_slice(&chunk[..n]);
            if let Some(end) = partial.iter().rposition(|b| *b == b'\n') {
                for line in partial[..end].split(|b| *b == b'\n') {
                    if line.len() <= MAX_LINE {
                        self.handle(String::from_utf8_lossy(line).trim_end(), live);
                    }
                }
                partial.drain(..=end);
            }
            if partial.len() > MAX_LINE {
                partial.clear();
            }
        }
        if partial.capacity() > 4 * MAX_LINE {
            partial.shrink_to(MAX_LINE);
        }
    }

    /// Rotated files last written after `since`, oldest first
    fn rotated(&self, since: SystemTime) -> Vec<std::path::PathBuf> {
        let stem = self.cfg.log_file.trim_end_matches(".log");
        let mut files: Vec<(SystemTime, std::path::PathBuf)> = std::fs::read_dir(&self.cfg.log_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                let rotated = rotated_name(&self.cfg.log_file, stem, &name);
                let modified = e.metadata().ok()?.modified().ok()?;
                (rotated && modified >= since).then(|| (modified, e.path()))
            })
            .collect();
        files.sort();
        files.into_iter().map(|(_, p)| p).collect()
    }

    /// Lines of a log file, gzipped or not, until `f` returns false
    fn read_file(path: &std::path::Path, f: impl FnMut(&str) -> bool) {
        let Ok(file) = File::open(path) else { return };
        if path.extension().map(|e| e == "gz").unwrap_or(false) {
            each_line(GzDecoder::new(file), f);
        } else {
            each_line(file, f);
        }
    }

    /// Rotated files of the last days, oldest first
    fn backlog(&self) {
        let limit = SystemTime::now()
            .checked_sub(Duration::from_secs(self.cfg.backlog_days.saturating_mul(86400)))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        for path in self.rotated(limit) {
            Self::read_file(&path, |line| {
                self.handle(line, false);
                true
            });
        }
    }

    /// Requests of the log files matching a search, newest first: at most
    /// `limit` of them, with how many matched in all, and whether the search
    /// stopped early (`stop` set, or `budget` spent)
    pub fn search(&self, s: &crate::search::Search, stop: &AtomicBool, budget: Duration) -> (Vec<Event>, u64, bool) {
        let started = std::time::Instant::now();
        // The caller checked from < to, both finite and not before 1970
        let since = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs_f64(s.from.clamp(0.0, 1e11))).unwrap_or(SystemTime::UNIX_EPOCH);
        let mut files = self.rotated(since);
        files.push(self.cfg.log_dir.join(&self.cfg.log_file));
        let mut found = crate::search::Found::new(s.limit);
        let mut places: HashMap<String, Place> = HashMap::new();
        let mut cut = false;
        let mut n = 0u32;
        for path in files {
            Self::read_file(&path, |line| {
                n = n.wrapping_add(1);
                if n.is_multiple_of(4096) && (stop.load(Ordering::Relaxed) || started.elapsed() > budget) {
                    cut = true;
                    return false;
                }
                let Some(ts) = line_ts(line) else { return true };
                if ts < s.from || ts >= s.to || !s.may_match(line) {
                    return true;
                }
                let Some(p) = parse_line(line) else { return true };
                if (!s.hosts.is_empty() && !s.hosts.contains(&p.host)) || !s.may_keep(kind(&p.ip), p.l.status) {
                    return true;
                }
                let place = match places.get(&p.ip_text) {
                    Some(pl) => pl.clone(),
                    None => {
                        let pl = self.place(&p.ip_text, p.ip);
                        if places.len() < SEARCH_PLACES {
                            places.insert(p.ip_text.clone(), pl.clone());
                        }
                        pl
                    }
                };
                let ev = p.event(place);
                if s.matches(&ev) {
                    found.push(ev);
                }
                true
            });
            if cut {
                break;
            }
        }
        let (events, total) = found.finish();
        (events, total, cut)
    }

    /// Where an address is: known to the statistics, else looked up
    fn place(&self, text: &str, ip: IpAddr) -> Place {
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

    /// Reads history then follows the log; never returns
    pub fn follow(&self) {
        let path = self.cfg.log_dir.join(&self.cfg.log_file);
        let started = std::time::Instant::now();
        self.backlog();
        let mut file: Option<File> = None;
        let mut ino = 0;
        let mut pos = 0u64;
        let mut partial: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 256 << 10];
        let mut first = true;
        // Woken when the log directory changes; read again every few seconds anyway
        // (rotation by another container, a file system without notifications)
        // One pending wake-up is enough: the read that follows takes all that was written
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let watcher = notify::recommended_watcher(move |_| {
            let _ = tx.try_send(());
        })
        .and_then(|mut w| {
            use notify::Watcher;
            w.watch(&self.cfg.log_dir, notify::RecursiveMode::NonRecursive).map(|()| w)
        });
        let wait = match &watcher {
            Ok(_) => Duration::from_secs(5),
            Err(e) => {
                eprintln!("logs: no change notifications ({e}), read every second");
                Duration::from_secs(1)
            }
        };
        let mut last_prune = std::time::Instant::now();
        let mut geo_ready = self.geo.ready();
        loop {
            if !geo_ready && self.geo.ready() {
                geo_ready = true;
                self.locate_missing();
            }
            if file.is_none() {
                if let Ok(f) = File::open(&path) {
                    ino = f.metadata().map(|m| m.ino()).unwrap_or(0);
                    pos = 0;
                    partial.clear();
                    file = Some(f);
                }
            }
            if let Some(f) = file.as_mut() {
                self.drain(f, &mut pos, &mut partial, &mut chunk, !first);
                if first {
                    first = false;
                    self.loading.store(false, Ordering::Relaxed);
                    let n = self.agg.locked().ips.len();
                    eprintln!("logs: history read in {:.1}s, {n} addresses", started.elapsed().as_secs_f64());
                }
                // Rotation: the path now names another file (the end of the old
                // one was read above), or the file was truncated
                let rotated = match std::fs::metadata(&path) {
                    Ok(m) => m.ino() != ino || m.len() < pos,
                    Err(_) => true,
                };
                if rotated {
                    // Lines written to the old file just before the rotation
                    if let Some(f) = file.as_mut() {
                        self.drain(f, &mut pos, &mut partial, &mut chunk, true);
                    }
                    file = None;
                    // The new file is opened at once if it is there
                    if path.exists() {
                        continue;
                    }
                }
            } else if first {
                first = false;
                self.loading.store(false, Ordering::Relaxed);
            }
            if last_prune.elapsed() > Duration::from_secs(600) {
                self.prune();
                last_prune = std::time::Instant::now();
            }
            // Several changes at once make one read. Without notifications
            // (none set up, or their thread ended): a plain wait
            match rx.recv_timeout(wait) {
                Ok(()) => {
                    std::thread::sleep(Duration::from_millis(100));
                    while rx.try_recv().is_ok() {}
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn kinds() {
        let k = |s: &str| kind(&s.parse().unwrap());
        assert_eq!(k("192.168.1.2"), "local");
        assert_eq!(k("172.21.0.1"), "local");
        assert_eq!(k("100.64.0.3"), "tailscale");
        assert_eq!(k("100.128.0.1"), "public");
        assert_eq!(k("8.8.8.8"), "public");
        assert_eq!(k("fd7a:115c:a1e0::1"), "tailscale");
        assert_eq!(k("fd00::1"), "local");
        assert_eq!(k("2001:db8::1"), "public");
    }

    #[test]
    fn hosts() {
        assert_eq!(host_name("Example.COM:443"), "example.com");
        assert_eq!(host_name("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_name("a.example.com"), "a.example.com");
        assert_eq!(kind(&"::ffff:192.168.1.5".parse().unwrap()), "local");
        assert_eq!(cut("é".repeat(10), 5), "éé…");
    }

    #[test]
    fn times() {
        assert_eq!(line_ts(r#"{"level":"info","ts":1796657539.42,"x":1}"#), Some(1796657539.42));
        assert_eq!(line_ts(r#"{"ts": 1.5e9}"#), Some(1.5e9));
        assert_eq!(line_ts(r#"{"level":"info"}"#), None);
    }

    #[test]
    fn classes() {
        assert_eq!(status_class(0), "0");
        assert_eq!(status_class(204), "2xx");
        assert_eq!(status_class(403), "403");
        assert_eq!(status_class(404), "4xx");
        assert_eq!(status_class(502), "5xx");
    }
}
