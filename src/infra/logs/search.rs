//! Search in the access log files, for the feed over a period longer than
//! the requests kept in memory.

use super::{status_class, Event};

/// Most requests returned at once
pub const MAX_LIMIT: usize = 2000;

#[derive(Debug, Default)]
pub struct Search {
    /// Period, seconds: from included, to excluded
    pub from: f64,
    pub to: f64,
    /// Only these hosts (lowercase, no port); all when empty
    pub hosts: Vec<String>,
    /// Text found in the host, path, address, place, method, status or user agent (lowercase)
    pub q: String,
    /// all, 2xx, 3xx, 4xx, 5xx, blocked (connection closed, 403, 429)
    pub cls: String,
    /// Public addresses only
    pub nolocal: bool,
    pub limit: usize,
}

impl Search {
    /// Cheap test on the raw line before reading it: one of the hosts is in it
    pub fn may_match(&self, line: &str) -> bool {
        self.hosts.is_empty() || self.hosts.iter().any(|h| contains_ci(line.as_bytes(), h.as_bytes()))
    }

    /// Test on the kind of address and the status, before placing the address
    pub fn may_keep(&self, kind: &str, status: u16) -> bool {
        if self.nolocal && kind != "public" {
            return false;
        }
        match self.cls.as_str() {
            "" | "all" => true,
            "blocked" => matches!(status, 0 | 403 | 429),
            c => status_class(status) == c,
        }
    }

    pub fn matches(&self, ev: &Event) -> bool {
        if !self.may_keep(ev.kind, ev.status) {
            return false;
        }
        let q = self.q.as_str();
        if q.is_empty() {
            return true;
        }
        let fields = [&ev.host, &ev.path, &ev.ip, &ev.country, &ev.city, &ev.cc, &ev.method, &ev.ua];
        // ASCII text (nearly always): compared in place, nothing copied
        let found = if q.is_ascii() {
            fields.iter().any(|v| contains_ci(v.as_bytes(), q.as_bytes()))
        } else {
            fields.iter().any(|v| v.to_lowercase().contains(q))
        };
        found || (q.bytes().all(|b| b.is_ascii_digit()) && ev.status.to_string().contains(q))
    }
}

/// Whether `hay` holds `needle` (lowercase), ASCII case ignored
fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// The `limit` newest matches, whatever the order they are read in (two
/// logs, rotated files that overlap): at most twice as many held
pub struct Found {
    kept: Vec<Event>,
    limit: usize,
    total: u64,
}

impl Found {
    pub fn new(limit: usize) -> Found {
        let limit = limit.clamp(1, MAX_LIMIT);
        Found { kept: Vec::with_capacity(2 * limit), limit, total: 0 }
    }

    pub fn push(&mut self, ev: Event) {
        self.total += 1;
        self.kept.push(ev);
        if self.kept.len() >= 2 * self.limit {
            self.trim();
        }
    }

    /// The `limit` newest, in no order
    fn trim(&mut self) {
        if self.kept.len() > self.limit {
            self.kept.select_nth_unstable_by(self.limit, |a, b| b.ts.total_cmp(&a.ts));
            self.kept.truncate(self.limit);
        }
    }

    /// Newest first
    pub fn finish(mut self) -> (Vec<Event>, u64) {
        self.trim();
        self.kept.sort_by(|a, b| b.ts.total_cmp(&a.ts));
        (self.kept, self.total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: f64, status: u16, path: &str, kind: &'static str) -> Event {
        Event {
            ts, ip: "203.0.113.7".into(), kind, host: "app.example.com".into(), method: "GET".into(), path: path.into(),
            status, by_app: false, ms: 1.0, size: 0, ua: "curl".into(), cc: "FR".into(), country: "France".into(), city: "Paris".into(), lat: None, lon: None,
        }
    }

    #[test]
    fn filters() {
        let s = Search { q: "wp-login".into(), ..Default::default() };
        assert!(s.matches(&ev(1.0, 404, "/wp-login.php", "public")));
        assert!(!s.matches(&ev(1.0, 404, "/", "public")));
        let s = Search { q: "paris".into(), ..Default::default() };
        assert!(s.matches(&ev(1.0, 200, "/", "public")));
        let s = Search { q: "404".into(), ..Default::default() };
        assert!(s.matches(&ev(1.0, 404, "/", "public")) && !s.matches(&ev(1.0, 200, "/", "public")));
        let s = Search { q: "/été".into(), ..Default::default() };
        assert!(s.matches(&ev(1.0, 200, "/ÉTÉ", "public")));
        let s = Search { cls: "blocked".into(), nolocal: true, ..Default::default() };
        assert!(s.matches(&ev(1.0, 403, "/", "public")));
        assert!(!s.matches(&ev(1.0, 403, "/", "local")));
        assert!(!s.matches(&ev(1.0, 404, "/", "public")));
        let s = Search { cls: "5xx".into(), ..Default::default() };
        assert!(s.matches(&ev(1.0, 502, "/", "public")));
    }

    #[test]
    fn raw_lines() {
        let s = Search { hosts: vec!["app.example.com".into()], ..Default::default() };
        assert!(s.may_match(r#"{"request":{"host":"App.Example.com:443"}}"#));
        assert!(!s.may_match(r#"{"request":{"host":"other.example.com"}}"#));
        assert!(Search::default().may_match("x"));
    }

    #[test]
    fn keeps_the_newest() {
        let mut f = Found::new(3);
        for i in 0..10 {
            f.push(ev(f64::from(i), 200, "/", "public"));
        }
        let (v, total) = f.finish();
        assert_eq!(total, 10);
        assert_eq!(v.iter().map(|e| e.ts.to_string()).collect::<Vec<_>>(), ["9", "8", "7"]);
        // Two logs read one after the other: the newest of both
        let mut f = Found::new(3);
        for i in [5, 6, 7, 8, 9, 1, 2, 10, 3, 4] {
            f.push(ev(f64::from(i), 200, "/", "public"));
        }
        let (v, _) = f.finish();
        assert_eq!(v.iter().map(|e| e.ts.to_string()).collect::<Vec<_>>(), ["10", "9", "8"]);
    }
}
