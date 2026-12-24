//! Follows Caddy's JSON access log: reads recent history (rotated .gz files
//! included) at startup, then new lines as they come, across rotations.
//! Keeps per-IP and per-site statistics and sends each request to the browsers.

mod agg;
mod follower;
mod parser;
pub mod search;

pub use agg::{since, Agg, Bucket};
pub use parser::{kind, l4_host, status_class, Event};

use crate::config::Config;
use crate::infra::geo::Geo;
use crate::util::sync::Locked;
use parser::{line_ts, parse_line};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::broadcast;

/// Bounds against what Internet clients put in their requests
const MAX_IPS: usize = 100_000;
const MAX_HOSTS: usize = 2_000;
const MAX_HOSTS_PER_IP: usize = 32;
const MAX_LINE: usize = 64 * 1024;

/// Country code, country, city, latitude, longitude
type Place = (String, String, String, Option<f64>, Option<f64>);

/// Addresses whose place is kept during one search
const SEARCH_PLACES: usize = 50_000;

/// Requests kept in memory for the feed (all sites)
pub const RECENT: usize = 20_000;
/// Sent to a page at once
pub const RECENT_SENT: usize = 600;

pub struct Logs {
    pub agg: Mutex<Agg>,
    /// Exact hosts of the sites: their statistics are never pushed out by
    /// hosts a client made up
    known: Mutex<Arc<std::collections::HashSet<String>>>,
    pub tx: broadcast::Sender<Arc<String>>,
    pub loading: AtomicBool,
    cfg: Arc<Config>,
    geo: Arc<Geo>,
}

impl Logs {
    pub fn new(cfg: Arc<Config>, geo: Arc<Geo>) -> Logs {
        let (tx, _) = broadcast::channel(2048);
        Logs { agg: Mutex::new(Agg::default()), known: Mutex::new(Arc::new(HashSet::default())), tx, loading: AtomicBool::new(true), cfg, geo }
    }

    /// The sites' addresses, as their files give them. Exact names only: any
    /// client can make up a name under a wildcard
    pub fn set_known(&self, addresses: &[String]) {
        // A relayed port's key (tcp/2222) is no address: kept as is
        let names = addresses
            .iter()
            .map(|a| if a.starts_with("tcp/") || a.starts_with("udp/") { a.clone() } else { crate::util::net::address_host(a) })
            .filter(|h| !h.is_empty() && !h.contains('*'))
            .collect();
        *self.known.locked() = Arc::new(names);
    }

    /// Requests of the log files matching a search, newest first: at most
    /// `limit` of them, with how many matched in all, and whether the search
    /// stopped early (`stop` set, or `budget` spent)
    pub fn search(&self, s: &crate::infra::logs::search::Search, stop: &AtomicBool, budget: Duration) -> (Vec<Event>, u64, bool) {
        let started = std::time::Instant::now();
        // The caller checked from < to, both finite and not before 1970
        let since = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs_f64(s.from.clamp(0.0, 1e11))).unwrap_or(SystemTime::UNIX_EPOCH);
        let is_port = |h: &String| h.starts_with("tcp/") || h.starts_with("udp/");
        // The access log has no connection of a port: skipped when only ports are asked
        let mut files = Vec::new();
        if s.hosts.is_empty() || !s.hosts.iter().all(is_port) {
            files = self.rotated(since);
            files.push(self.cfg.log_dir.join(&self.cfg.log_file));
        }
        let mut found = crate::infra::logs::search::Found::new(s.limit);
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
                if let Some(p) = parse_line(line) {
                    self.consider(p, s, &mut places, &mut found);
                }
                true
            });
            if cut {
                break;
            }
        }
        // The relayed ports' connections, unless the hosts asked are all sites'
        if (s.hosts.is_empty() || s.hosts.iter().any(is_port)) && !cut {
            let mut files = self.rotated_of(crate::domain::ports::LOG_FILE, since);
            files.push(self.cfg.log_dir.join(crate::domain::ports::LOG_FILE));
            // Oldest file first: a connection open across a rotation is followed
            let mut l4 = parser::L4::default();
            for path in files {
                Self::read_file(&path, |line| {
                    n = n.wrapping_add(1);
                    if n.is_multiple_of(4096) && (stop.load(Ordering::Relaxed) || started.elapsed() > budget) {
                        cut = true;
                        return false;
                    }
                    if let Some(p) = l4.read(line).filter(|p| p.l.ts >= s.from && p.l.ts < s.to) {
                        self.consider(p, s, &mut places, &mut found);
                    }
                    true
                });
                if cut {
                    break;
                }
            }
        }
        let (events, total) = found.finish();
        (events, total, cut)
    }

    /// A request read by a search: kept when it matches
    fn consider(&self, p: parser::Parsed, s: &crate::infra::logs::search::Search, places: &mut HashMap<String, Place>, found: &mut crate::infra::logs::search::Found) {
        if (!s.hosts.is_empty() && !s.hosts.contains(&p.host)) || !s.may_keep(kind(&p.ip), p.l.status) {
            return;
        }
        let place = if let Some(pl) = places.get(&p.ip_text) {
            pl.clone()
        } else {
            let pl = self.place(&p.ip_text, p.ip);
            if places.len() < SEARCH_PLACES {
                places.insert(p.ip_text.clone(), pl.clone());
            }
            pl
        };
        let ev = p.event(place);
        if s.matches(&ev) {
            found.push(ev);
        }
    }
}
