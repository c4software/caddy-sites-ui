//! Follows Caddy's JSON access log: reads recent history (rotated .gz files
//! included) at startup, then new lines as they come, across rotations.
//! Keeps per-IP and per-site statistics and sends each request to the browsers.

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

const RECENT: usize = 600;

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

/// local: private networks; tailscale: CGNAT range and Tailscale IPv6; else public
pub fn kind(ip: &IpAddr) -> &'static str {
    match ip {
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
}

pub struct Logs {
    pub agg: Mutex<Agg>,
    pub tx: broadcast::Sender<Arc<String>>,
    pub loading: AtomicBool,
    cfg: Arc<Config>,
    geo: Arc<Geo>,
}

fn now() -> f64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

impl Logs {
    pub fn new(cfg: Arc<Config>, geo: Arc<Geo>) -> Logs {
        let (tx, _) = broadcast::channel(2048);
        Logs { agg: Mutex::new(Agg::default()), tx, loading: AtomicBool::new(true), cfg, geo }
    }

    fn handle(&self, line: &str, live: bool) {
        let Ok(l) = serde_json::from_str::<Line>(line) else { return };
        let Some(r) = l.request else { return };
        let ip_text = r.client_ip.filter(|c| !c.is_empty()).unwrap_or(r.remote_ip);
        let Ok(ip) = ip_text.parse::<IpAddr>() else { return };
        let mut path = r.uri;
        if let Some(q) = path.find('?') {
            path.truncate(q);
        }
        if path.len() > 300 {
            let mut cut = 300;
            while !path.is_char_boundary(cut) {
                cut -= 1;
            }
            path.truncate(cut);
            path.push('…');
        }
        let host = r.host.split(':').next().unwrap_or("").to_lowercase();
        let ua = r.headers.and_then(|h| h.ua).and_then(|v| v.into_iter().next()).unwrap_or_default();
        let kind = kind(&ip);

        let mut agg = self.agg.lock().unwrap();
        let stat = agg.ips.entry(ip_text.clone()).or_insert_with(|| {
            let mut s = IpStat { ip: ip_text.clone(), kind, first: l.ts, ..Default::default() };
            if kind == "public" {
                if let Some(p) = self.geo.lookup(ip) {
                    (s.cc, s.country, s.city, s.lat, s.lon) = (p.cc, p.country, p.city, p.lat, p.lon);
                }
            } else {
                (s.lat, s.lon) = (Some(self.cfg.home.lat), Some(self.cfg.home.lon));
            }
            s
        });
        // Database downloaded after this IP was first seen
        if stat.kind == "public" && stat.lat.is_none() {
            if let Some(p) = self.geo.lookup(ip) {
                (stat.cc, stat.country, stat.city, stat.lat, stat.lon) = (p.cc, p.country, p.city, p.lat, p.lon);
            }
        }
        stat.count += 1;
        stat.last = stat.last.max(l.ts);
        *stat.hosts.entry(host.clone()).or_default() += 1;
        *stat.status.entry(status_class(l.status)).or_default() += 1;
        let ev = Event {
            ts: l.ts,
            ip: ip_text,
            kind,
            host: host.clone(),
            method: r.method,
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
            let minutes = agg.hosts.entry(host).or_default();
            let b = minutes.entry((l.ts / 60.0) as i64).or_default();
            b.total += 1;
            match l.status {
                0 | 403 | 429 => b.blocked += 1,
                500.. => b.errors += 1,
                _ => {}
            }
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
        let mut agg = self.agg.lock().unwrap();
        let mut n = 0;
        for s in agg.ips.values_mut().filter(|s| s.kind == "public" && s.lat.is_none()) {
            let Ok(ip) = s.ip.parse::<IpAddr>() else { continue };
            if let Some(p) = self.geo.lookup(ip) {
                (s.cc, s.country, s.city, s.lat, s.lon) = (p.cc, p.country, p.city, p.lat, p.lon);
                n += 1;
            }
        }
        for ev in agg.recent.iter_mut().filter(|e| e.kind == "public" && e.lat.is_none()) {
            if let Ok(ip) = ev.ip.parse::<IpAddr>() {
                if let Some(p) = self.geo.lookup(ip) {
                    (ev.cc, ev.country, ev.city, ev.lat, ev.lon) = (p.cc, p.country, p.city, p.lat, p.lon);
                }
            }
        }
        if n > 0 {
            eprintln!("geo: {n} addresses located");
        }
    }

    /// Drops what is older than the history kept
    fn prune(&self) {
        let t = now();
        let mut agg = self.agg.lock().unwrap();
        let ip_limit = t - self.cfg.backlog_days as f64 * 86400.0;
        agg.ips.retain(|_, s| s.last >= ip_limit);
        let minute_limit = ((t - 86400.0) / 60.0) as i64;
        for m in agg.hosts.values_mut() {
            *m = m.split_off(&minute_limit);
        }
        agg.hosts.retain(|_, m| !m.is_empty());
    }

    fn read_all<R: Read>(&self, reader: R) {
        let mut buf = String::new();
        let mut r = BufReader::with_capacity(1 << 16, reader);
        loop {
            buf.clear();
            match r.read_line(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => self.handle(buf.trim_end(), false),
            }
        }
    }

    /// Rotated files of the last days, oldest first
    fn backlog(&self) {
        let stem = self.cfg.log_file.trim_end_matches(".log");
        let limit = SystemTime::now() - Duration::from_secs(self.cfg.backlog_days * 86400);
        let mut files: Vec<(SystemTime, std::path::PathBuf)> = std::fs::read_dir(&self.cfg.log_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                let rotated = name.starts_with(&format!("{stem}-")) && (name.ends_with(".log.gz") || name.ends_with(".log"));
                let modified = e.metadata().ok()?.modified().ok()?;
                (rotated && modified >= limit).then(|| (modified, e.path()))
            })
            .collect();
        files.sort();
        for (_, path) in files {
            let Ok(f) = File::open(&path) else { continue };
            if path.extension().map(|e| e == "gz").unwrap_or(false) {
                self.read_all(GzDecoder::new(f));
            } else {
                self.read_all(f);
            }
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
        let mut first = true;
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
                let mut chunk = Vec::new();
                if f.seek(SeekFrom::Start(pos)).is_ok() && f.read_to_end(&mut chunk).is_ok() {
                    pos += chunk.len() as u64;
                    partial.extend_from_slice(&chunk);
                    if let Some(end) = partial.iter().rposition(|b| *b == b'\n') {
                        let complete: Vec<u8> = partial.drain(..=end).collect();
                        for line in String::from_utf8_lossy(&complete).lines() {
                            self.handle(line, !first);
                        }
                    }
                }
                if first {
                    first = false;
                    self.loading.store(false, Ordering::Relaxed);
                    let n = self.agg.lock().unwrap().ips.len();
                    eprintln!("logs: history read in {:.1}s, {n} addresses", started.elapsed().as_secs_f64());
                }
                // Rotation: the path now names another file (the end of the old
                // one was read above), or the file was truncated
                match std::fs::metadata(&path) {
                    Ok(m) if m.ino() != ino || m.len() < pos => file = None,
                    Err(_) => file = None,
                    _ => {}
                }
            } else if first {
                first = false;
                self.loading.store(false, Ordering::Relaxed);
            }
            if last_prune.elapsed() > Duration::from_secs(600) {
                self.prune();
                last_prune = std::time::Instant::now();
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn classes() {
        assert_eq!(status_class(0), "0");
        assert_eq!(status_class(204), "2xx");
        assert_eq!(status_class(403), "403");
        assert_eq!(status_class(404), "4xx");
        assert_eq!(status_class(502), "5xx");
    }
}
