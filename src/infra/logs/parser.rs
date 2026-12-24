//! One line of Caddy's JSON access log, read: the request it describes,
//! and what is told of an address, a status and a time

use super::Place;
use crate::util::net::unmapped;
use crate::util::text::cut;
use crate::util::time::now;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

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
    /// A 403 or 429 the application gave, not Caddy
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub by_app: bool,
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
pub(super) struct Line {
    pub(super) ts: f64,
    pub(super) request: Option<Req>,
    #[serde(default)]
    pub(super) status: u16,
    #[serde(default)]
    pub(super) duration: f64,
    #[serde(default)]
    pub(super) size: u64,
}

#[derive(Deserialize)]
pub(super) struct Req {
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
pub(super) struct Headers {
    #[serde(rename = "User-Agent")]
    ua: Option<Vec<String>>,
}

/// One access log line, read
pub struct Parsed {
    pub(super) l: Line,
    pub(super) by_app: bool,
    pub ip_text: String,
    pub ip: IpAddr,
    pub host: String,
    pub method: String,
    pub path: String,
    pub ua: String,
}

/// Whether the application behind Caddy gave this answer: Caddy's proxy adds
/// `Via` to what it relays, not to what it answers itself. Told by the
/// response's headers only (a client writes what it likes in its own); not in
/// the log (an older Caddy, a filter), the answer counts as Caddy's
fn relayed(line: &str) -> bool {
    #[derive(Deserialize)]
    struct Answer {
        resp_headers: Relay,
    }
    #[derive(Deserialize)]
    struct Relay {
        #[serde(rename = "Via")]
        via: Vec<String>,
    }
    // Read a second time only when the name is there at all
    line.contains("\"Via\"") && serde_json::from_str::<Answer>(line).is_ok_and(|a| !a.resp_headers.via.is_empty())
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
        host: crate::util::net::host_key(&r.host),
        ua: cut(r.headers.and_then(|h| h.ua).and_then(|v| v.into_iter().next()).unwrap_or_default(), 256),
        method: cut(r.method, 16),
        ip_text,
        ip,
        by_app: matches!(l.status, 403 | 429) && relayed(line),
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
            by_app: self.by_app,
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

/// A line of caddy-l4's log (DEBUG): what tells of a connection
#[derive(Deserialize)]
struct L4Line {
    ts: f64,
    #[serde(default)]
    level: String,
    #[serde(default)]
    logger: String,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    local: String,
    #[serde(default)]
    remote: String,
    #[serde(default)]
    upstream: String,
    #[serde(default)]
    written: u64,
    #[serde(default)]
    duration: f64,
}

/// Connections open in caddy-l4's log: bounded against a log cut short
const L4_OPEN: usize = 10_000;

/// Reads caddy-l4's log: a connection is one line when it ends, relayed
/// (status 200, after « dial upstream »), refused by its matchers (403: no
/// route took it, `CrowdSec` or the addresses allowed) or failed (502)
#[derive(Default)]
pub struct L4 {
    /// Remote address of the open connections → (status, target)
    open: std::collections::HashMap<String, (u16, String)>,
}

/// Per-host key of a relayed port: `tcp/2222`, `udp/53` (no host name has a `/`)
pub fn l4_host(network: &str, port: u16) -> String {
    format!("{}/{port}", if network.starts_with("udp") { "udp" } else { "tcp" })
}

impl L4 {
    pub fn read(&mut self, line: &str) -> Option<Parsed> {
        let l = serde_json::from_str::<L4Line>(line).ok()?;
        if !l.logger.starts_with("layer4") || l.remote.is_empty() {
            return None;
        }
        if self.open.len() >= L4_OPEN {
            self.open.clear();
        }
        match l.msg.as_str() {
            // A new connection: nothing left of one before from the same address and port
            "started handling connection" => {
                self.open.remove(&l.remote);
                None
            }
            "dial upstream" => {
                self.open.insert(l.remote, (200, cut(l.upstream, 300)));
                None
            }
            "stopped handling connection; connection stats" => {
                let (status, target) = self.open.remove(&l.remote).unwrap_or((403, String::new()));
                if !l.ts.is_finite() || l.ts < 0.0 || l.ts > now() + 86400.0 {
                    return None;
                }
                let port = l.local.rsplit_once(':')?.1.parse::<u16>().ok()?;
                let (ip_text, _) = l.remote.rsplit_once(':')?;
                let ip_text = ip_text.trim_start_matches('[').trim_end_matches(']').to_string();
                let ip = ip_text.parse::<IpAddr>().ok()?;
                let udp = l.network.starts_with("udp");
                Some(Parsed {
                    l: Line { ts: l.ts, request: None, status, duration: l.duration.max(0.0), size: l.written },
                    by_app: false,
                    ip_text,
                    ip,
                    host: l4_host(&l.network, port),
                    method: if udp { "UDP" } else { "TCP" }.into(),
                    path: target,
                    ua: String::new(),
                })
            }
            _ => {
                if l.level == "error" {
                    self.open.entry(l.remote).or_insert((502, String::new())).0 = 502;
                }
                None
            }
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
    fn hosts() {
        assert_eq!(kind(&"::ffff:192.168.1.5".parse().unwrap()), "local");
    }

    #[test]
    fn times() {
        assert_eq!(line_ts(r#"{"level":"info","ts":1796657539.42,"x":1}"#), Some(1_796_657_539.42));
        assert_eq!(line_ts(r#"{"ts": 1.5e9}"#), Some(1.5e9));
        assert_eq!(line_ts(r#"{"level":"info"}"#), None);
    }

    #[test]
    fn who_refused() {
        let read = |status: u16, req: &str, rest: &str| {
            let l = format!(r#"{{"ts":1.0,"request":{{"remote_ip":"192.0.2.1","host":"a.example","uri":"/","headers":{req}}},"status":{status}{rest}}}"#);
            let p = parse_line(&l).unwrap();
            let by_app = p.by_app;
            // The page is told only when it is so
            let ev = serde_json::to_value(p.event(Place::default())).unwrap();
            assert_eq!(ev.get("by_app"), by_app.then_some(&serde_json::Value::Bool(true)));
            by_app
        };
        let via = r#","resp_headers":{"Server":["nginx"],"Via":["1.1 Caddy"]}"#;
        assert!(read(403, "{}", via) && read(429, "{}", via));
        assert!(!read(404, "{}", via), "of use for a refusal only");
        assert!(!read(403, "{}", r#","resp_headers":{"Server":["Caddy"]}"#));
        // Written by the client: tells nothing
        assert!(!read(403, r#"{"Via":["1.1 Caddy"]}"#, r#","resp_headers":{"Server":["Caddy"]}"#));
        // Headers not logged, or replaced by a filter: the line still counts
        assert!(!read(403, "{}", "") && !read(403, "{}", r#","resp_headers":"REDACTED""#));
        assert!(!read(403, "{}", r#","resp_headers":{"Via":[]}"#) && !read(403, "{}", r#","resp_headers":{"Via":null}"#));
    }

    #[test]
    fn l4_connections() {
        let mut r = L4::default();
        let t = now() - 10.0;
        let lines = [
            format!(r#"{{"level":"debug","ts":{t},"logger":"layer4","msg":"started handling connection","network":"tcp","local":"172.19.0.7:2222","remote":"198.51.100.7:52200"}}"#),
            format!(r#"{{"level":"debug","ts":{t},"logger":"layer4.handlers.proxy","msg":"dial upstream","remote":"198.51.100.7:52200","upstream":"forge:22"}}"#),
            format!(r#"{{"level":"debug","ts":{t},"logger":"layer4","msg":"stopped handling connection; connection stats","network":"tcp","local":"172.19.0.7:2222","remote":"198.51.100.7:52200","read":79,"written":210,"duration":1.5}}"#),
            format!(r#"{{"level":"debug","ts":{t},"logger":"layer4","msg":"stopped handling connection; connection stats","network":"udp","local":"[::]:53","remote":"[2001:db8::1]:4000","read":0,"written":0,"duration":0.0001}}"#),
            format!(r#"{{"level":"error","ts":{t},"logger":"layer4","msg":"handling connection","network":"tcp","local":"172.19.0.7:2222","remote":"203.0.113.9:1","error":"dial tcp: refused"}}"#),
            format!(r#"{{"level":"debug","ts":{t},"logger":"layer4","msg":"stopped handling connection; connection stats","network":"tcp","local":"172.19.0.7:2222","remote":"203.0.113.9:1","read":0,"written":0,"duration":0.01}}"#),
        ];
        let got: Vec<Parsed> = lines.iter().filter_map(|l| r.read(l)).collect();
        assert_eq!(got.len(), 3);
        let (ok, refused, failed) = (&got[0], &got[1], &got[2]);
        assert_eq!((ok.host.as_str(), ok.method.as_str(), ok.path.as_str(), ok.ip_text.as_str(), ok.l.status, ok.l.size), ("tcp/2222", "TCP", "forge:22", "198.51.100.7", 200, 210));
        assert_eq!((refused.host.as_str(), refused.ip_text.as_str(), refused.l.status), ("udp/53", "2001:db8::1", 403));
        assert_eq!(failed.l.status, 502);
        assert!(r.open.is_empty());
        // A connection left open (no stop line) says nothing of the next one from that address
        let start = format!(r#"{{"level":"debug","ts":{t},"logger":"layer4","msg":"started handling connection","network":"udp","local":"[::]:53","remote":"192.0.2.5:123"}}"#);
        let dial = format!(r#"{{"level":"debug","ts":{t},"logger":"layer4.handlers.proxy","msg":"dial upstream","remote":"192.0.2.5:123","upstream":"ntp:123"}}"#);
        let stop = format!(r#"{{"level":"debug","ts":{t},"logger":"layer4","msg":"stopped handling connection; connection stats","network":"udp","local":"[::]:53","remote":"192.0.2.5:123","written":0,"duration":0.1}}"#);
        for l in [&start, &dial, &start] {
            assert!(r.read(l).is_none());
        }
        assert_eq!(r.read(&stop).unwrap().l.status, 403);
        // An access log line is not one
        assert!(r.read(r#"{"level":"info","ts":1,"logger":"http.log.access","msg":"handled request"}"#).is_none());
    }

    /// The two readings of a time agree: « older ones » start right after the last shown
    #[test]
    fn times_to_the_last_bit() {
        for i in 0..2000_u64 {
            let line = format!(r#"{{"ts":{}.{:07},"request":{{"remote_ip":"203.0.113.8","host":"a.example","uri":"/","method":"GET"}},"status":200}}"#, 1_796_657_539 - i * 14, (i * 1_676_557) % 10_000_000);
            assert_eq!(parse_line(&line).unwrap().l.ts.to_bits(), line_ts(&line).unwrap().to_bits(), "{line}");
        }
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
