//! One line of Caddy's JSON access log, read: the request it describes,
//! and what is told of an address, a status and a time

use super::Place;
use crate::util::net::{host_name, unmapped};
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
    pub ip_text: String,
    pub ip: IpAddr,
    pub host: String,
    pub method: String,
    pub path: String,
    pub ua: String,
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
    fn classes() {
        assert_eq!(status_class(0), "0");
        assert_eq!(status_class(204), "2xx");
        assert_eq!(status_class(403), "403");
        assert_eq!(status_class(404), "4xx");
        assert_eq!(status_class(502), "5xx");
    }
}
