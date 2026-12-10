//! Failed logins counted by client address (refused for a while past a
//! limit), and that address, read behind the trusted proxies

use crate::util::net::Range;
use crate::util::sync::Locked;
use axum::http::HeaderMap;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Failed logins in a minute from one address before its next ones are refused outright
const MAX_FAILURES: usize = 10;
/// Addresses whose failures are counted, at most
const MAX_FAILING: usize = 1000;
/// Failed logins in a minute from all addresses together before every
/// login is refused for a while: X-Forwarded-For can be forged by a client
/// that reaches the port directly, this bounds what it gains
const MAX_FAILURES_ALL: usize = 100;
pub struct Throttle {
    /// Failed logins by client address
    failures: Mutex<HashMap<std::net::IpAddr, VecDeque<Instant>>>,
    /// Proxies whose X-Forwarded-For gives the client's address
    proxies: Vec<Range>,
}

impl Throttle {
    pub fn new(trusted_proxies_list: &[String]) -> anyhow::Result<Throttle> {
        Ok(Throttle { failures: Mutex::new(HashMap::new()), proxies: trusted_proxies(trusted_proxies_list)? })
    }

    /// The client's address for this connection and these headers
    pub fn client_ip(&self, peer: Option<std::net::SocketAddr>, headers: &HeaderMap) -> std::net::IpAddr {
        client_ip(&self.proxies, peer, headers)
    }

    /// Too many failed logins lately from this address: refused without
    /// checking (others still get in: one address cannot lock the admin out)
    pub fn throttled(&self, ip: std::net::IpAddr) -> bool {
        let mut all = self.failures.locked();
        let recent = |t: &Instant| t.elapsed() <= Duration::from_secs(60);
        if all.values().map(|f| f.iter().filter(|t| recent(t)).count()).sum::<usize>() >= MAX_FAILURES_ALL {
            return true;
        }
        let Some(f) = all.get_mut(&ip) else { return false };
        while f.front().is_some_and(|t| t.elapsed() > Duration::from_secs(60)) {
            f.pop_front();
        }
        f.len() >= MAX_FAILURES
    }

    pub fn failed(&self, ip: std::net::IpAddr) {
        let mut all = self.failures.locked();
        if all.len() >= MAX_FAILING && !all.contains_key(&ip) {
            all.retain(|_, f| f.back().is_some_and(|t| t.elapsed() < Duration::from_secs(60)));
            if all.len() >= MAX_FAILING {
                return;
            }
        }
        let f = all.entry(ip).or_default();
        f.push_back(Instant::now());
        // Never more than the window needs
        while f.len() > MAX_FAILURES {
            f.pop_front();
        }
    }
}

/// Proxies whose X-Forwarded-For is believed (`TRUSTED_PROXIES)`: by default
/// private networks and this machine, where Caddy is; `none` for none
fn trusted_proxies(list: &[String]) -> anyhow::Result<Vec<Range>> {
    if list.iter().any(|s| s.eq_ignore_ascii_case("none")) {
        anyhow::ensure!(list.len() == 1, "TRUSTED_PROXIES : none seul, ou des adresses");
        return Ok(Vec::new());
    }
    let defaults = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"];
    let list: Vec<String> = if list.is_empty() { defaults.iter().map(std::string::ToString::to_string).collect() } else { list.to_vec() };
    list.iter().map(|s| Range::parse(s).ok_or_else(|| anyhow::anyhow!("TRUSTED_PROXIES : {s:?} n'est pas une adresse ni une plage"))).collect()
}

/// The address of the client: the connection's, or, from a trusted proxy
/// (Caddy), the first address of X-Forwarded-For from the right that is no
/// trusted proxy (one added by the proxies, not by the client)
fn client_ip(proxies: &[Range], peer: Option<std::net::SocketAddr>, headers: &HeaderMap) -> std::net::IpAddr {
    let peer = peer.map_or(std::net::IpAddr::from([0, 0, 0, 0]), |p| crate::util::net::unmapped(p.ip()));
    let proxy = proxies.iter().any(|r| r.contains(peer));
    let chain: Vec<std::net::IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| v.trim().parse().ok())
        .map(crate::util::net::unmapped)
        .collect();
    let forwarded = chain.iter().rev().find(|ip| !proxies.iter().any(|r| r.contains(**ip))).or(chain.first()).copied();
    let ip = if proxy { forwarded.unwrap_or(peer) } else { peer };
    // IPv6: one counter per /64, which one client usually holds whole
    match ip {
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            std::net::IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
        v4 @ std::net::IpAddr::V4(_) => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies() {
        let r = trusted_proxies(&[]).unwrap();
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(r.iter().any(|x| x.contains(ip("172.19.0.1"))) && !r.iter().any(|x| x.contains(ip("8.8.8.8"))));
        let only = trusted_proxies(&["172.20.0.0/16".into()]).unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.1, 203.0.113.9, 172.20.9.9".parse().unwrap());
        let from = |p: &str| client_ip(&only, Some(std::net::SocketAddr::new(ip(p), 1)), &h);
        assert_eq!(from("172.20.1.2"), ip("203.0.113.9"));
        assert_eq!(from("192.168.1.5"), ip("192.168.1.5"));
        assert!(trusted_proxies(&["NONE".into()]).unwrap().is_empty() && trusted_proxies(&["x".into()]).is_err() && trusted_proxies(&["none".into(), "10.0.0.1".into()]).is_err());
    }

    #[test]
    fn failures_by_address() {
        let mut cfg = crate::config::Config::from_vars(|_| None);
        cfg.state_dir = std::env::temp_dir().join(format!("csu-fail-{}", std::process::id()));
        cfg.auth.user = Some("a".into());
        cfg.auth.password = Some("p".into());
        let auth = super::super::Auth::new(&cfg).unwrap();
        let (a, b): (std::net::IpAddr, std::net::IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        for _ in 0..MAX_FAILURES {
            auth.throttle.failed(a);
        }
        assert!(auth.throttle.throttled(a) && !auth.throttle.throttled(b));
        for i in 0..MAX_FAILURES_ALL {
            auth.throttle.failed(std::net::IpAddr::from([10, 0, u8::try_from(i / 256).unwrap(), u8::try_from(i % 256).unwrap()]));
        }
        assert!(auth.throttle.throttled(b));
    }
}
