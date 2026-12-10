//! Target health: every `HEALTH_INTERVAL` seconds (30; 0: off), a TCP connection to each target of the
//! enabled sites. Only the state is checked (does the port answer?), not the
//! application. Targets that cannot be checked from here are left out:
//! placeholders (`{…}`), Unix sockets, and loopback addresses (they are
//! Caddy's own, not this container's).

use crate::util::sync::Locked;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);
/// For one target, whatever number of addresses its name has
const TARGET_TIMEOUT: Duration = Duration::from_secs(6);
/// Addresses of a name tried
const MAX_ADDRS: usize = 4;
/// How long the checks go on after a monitoring tool asked (seconds)
const WATCHED: i64 = 15 * 60;
/// Targets checked at the same time
const PARALLEL: usize = 16;

/// Loopback or unspecified (0.0.0.0, `::)`: this container, not Caddy's
fn local_ip(ip: std::net::IpAddr) -> bool {
    let ip = crate::util::net::unmapped(ip);
    ip.is_loopback() || ip.is_unspecified()
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Health {
    pub ok: bool,
    /// Why it failed: refused, timeout, unknown name…
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Since when it is in this state (seconds)
    pub since: i64,
}

#[derive(Default)]
pub struct Checks {
    state: Mutex<HashMap<String, Health>>,
    /// Check again now (after a change of the sites)
    pub now: tokio::sync::Notify,
    /// When the last check ended, and when a monitoring tool last asked (seconds)
    checked: AtomicI64,
    asked: AtomicI64,
    /// One check at a time: two would write the state out of order
    running: tokio::sync::Mutex<()>,
}

/// Address to connect to: (host, port), or none when it cannot be checked from here
pub fn address(upstream: &str) -> Option<(String, u16)> {
    let u = upstream.trim();
    if u.is_empty() || u.contains('{') || u.starts_with("unix/") || u.starts_with("unix+h2c/") {
        return None;
    }
    let (scheme, rest) = match u.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), u),
    };
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" | "h2c" => 80,
        _ => return None,
    };
    let rest = rest.split('/').next().unwrap_or(rest);
    // A port range (8080-8082): the first one
    let port_of = |p: &str| p.split('-').next()?.parse::<u16>().ok();
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after {
            "" => default_port,
            a => port_of(a.strip_prefix(':')?)?,
        };
        (h.to_string(), port)
    } else {
        match rest.rsplit_once(':') {
            // An IPv6 literal without brackets has no port
            Some((h, _)) if h.contains(':') => (rest.to_string(), default_port),
            Some((h, p)) => (h.to_string(), port_of(p)?),
            None => (rest.to_string(), default_port),
        }
    };
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || lower == "localhost" || lower.ends_with(".localhost") {
        return None;
    }
    if host.parse::<std::net::IpAddr>().is_ok_and(local_ip) || lower.split('.').next().is_some_and(|o| o == "127") {
        return None;
    }
    Some((host, port))
}

/// One check: Ok, or why it failed. `local`: also connect to
/// loopback and unspecified addresses (tests only)
async fn probe_addrs(host: &str, port: u16, local: bool) -> Result<(), String> {
    let addrs = match tokio::time::timeout(TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Err(_) => return Err("nom non résolu (délai dépassé)".into()),
        Ok(Err(_)) => return Err("nom inconnu".into()),
        Ok(Ok(a)) => a.filter(|a| local || !local_ip(a.ip())).take(MAX_ADDRS).collect::<Vec<_>>(),
    };
    let mut last = String::from("aucune adresse joignable d'ici");
    for addr in addrs {
        match tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => last = "connexion refusée".into(),
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "pas de réponse".into(),
        }
    }
    Err(last)
}

impl Checks {
    /// Checks the targets given, forgets the others; true when a state changed
    pub async fn run(&self, upstreams: Vec<String>) -> bool {
        let _one = self.running.lock().await;
        self.run_held(upstreams).await
    }

    /// `run`, the `running` lock held by the caller
    async fn run_held(&self, upstreams: Vec<String>) -> bool {
        let targets = upstreams.into_iter().filter_map(|u| address(&u).map(|a| (u, a))).collect();
        self.check(targets, false).await
    }

    async fn check(&self, mut targets: Vec<(String, (String, u16))>, local: bool) -> bool {
        use futures_util::StreamExt;
        targets.sort();
        targets.dedup_by(|a, b| a.0 == b.0);
        let owned: Vec<(String, u16)> = targets.iter().map(|(_, a)| a.clone()).collect();
        let results: Vec<Result<(), String>> = futures_util::stream::iter(owned.into_iter().map(|(h, p)| async move {
            tokio::time::timeout(TARGET_TIMEOUT, probe_addrs(&h, p, local)).await.unwrap_or_else(|_| Err("pas de réponse".into()))
        }))
        .buffered(PARALLEL)
        .collect()
        .await;
        let t = crate::util::time::now_secs();
        let mut state = self.state.locked();
        let before: HashMap<String, bool> = state.iter().map(|(k, v)| (k.clone(), v.ok)).collect();
        let mut next = HashMap::new();
        for ((u, _), r) in targets.into_iter().zip(results) {
            let (ok, error) = match r {
                Ok(()) => (true, String::new()),
                Err(e) => (false, e),
            };
            let since = match state.get(&u) {
                Some(h) if h.ok == ok => h.since,
                _ => t,
            };
            next.insert(u, Health { ok, error, since });
        }
        let changed = next.len() != before.len() || next.iter().any(|(k, v)| before.get(k) != Some(&v.ok));
        *state = next;
        self.checked.store(t, Ordering::Relaxed);
        changed
    }

    /// Checks when the state is older than `max_age` seconds (a check
    /// running meanwhile is waited for, and counts); true when a state changed
    pub async fn refresh(&self, max_age: i64, upstreams: impl FnOnce() -> Vec<String>) -> bool {
        if self.age() <= max_age {
            return false;
        }
        let _one = self.running.lock().await;
        if self.age() <= max_age {
            return false;
        }
        self.run_held(upstreams()).await
    }

    /// Seconds since the last check (all of them when there was none)
    pub fn age(&self) -> i64 {
        crate::util::time::now_secs().saturating_sub(self.checked.load(Ordering::Relaxed))
    }

    /// A monitoring tool asked for the state: the checks go on for a while
    pub fn asked(&self) {
        self.asked.store(crate::util::time::now_secs(), Ordering::Relaxed);
    }

    /// Checks are needed while a page is open, or a monitoring tool asked lately
    pub fn wanted(&self, pages: usize) -> bool {
        pages > 0 || crate::util::time::now_secs().saturating_sub(self.asked.load(Ordering::Relaxed)) < WATCHED
    }

    pub fn snapshot(&self) -> HashMap<String, Health> {
        self.state.locked().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let a = |u: &str| address(u).map(|(h, p)| format!("{h} {p}"));
        assert_eq!(a("app:8080").as_deref(), Some("app 8080"));
        assert_eq!(a("app").as_deref(), Some("app 80"));
        assert_eq!(a("https://10.0.0.2:5001").as_deref(), Some("10.0.0.2 5001"));
        assert_eq!(a("https://nas").as_deref(), Some("nas 443"));
        assert_eq!(a("h2c://grpc:9000").as_deref(), Some("grpc 9000"));
        assert_eq!(a("[fd00::2]:8080").as_deref(), Some("fd00::2 8080"));
        assert_eq!(a("app:8080-8082").as_deref(), Some("app 8080"));
        assert_eq!(a("[fd00::2]:8080-8082").as_deref(), Some("fd00::2 8080"));
        assert_eq!(a("fd00::2").as_deref(), Some("fd00::2 80"));
        assert_eq!(a("[fd00::2]junk"), None);
        for skip in ["{upstream}", "unix//run/app.sock", "localhost:3000", "127.0.0.1:80", "[::1]:80", "srv+http://x", "",
            "0.0.0.0:8080", "[::]:8080", "[::ffff:127.0.0.1]:80", "localhost.:80", "app.localhost:80", "127.1:80"] {
            assert_eq!(a(skip), None, "{skip}");
        }
    }

    #[tokio::test]
    async fn checks_and_changes() {
        let open = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = open.local_addr().unwrap().port();
        // A port bound but not listening: refused, and kept so that nothing
        // else (a connection's own source port) takes it during the test
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let closed = reserved.local_addr().unwrap().port();
        // Loopback is refused by address() and probe(): checked here with it allowed
        let target = |p: u16| (format!("127.0.0.1:{p}"), ("127.0.0.1".to_string(), p));
        let c = Checks::default();
        let (up, down) = (target(port).0, target(closed).0);
        assert!(c.check(vec![target(port), target(closed)], true).await);
        let s = c.snapshot();
        assert!(s[&up].ok, "{:?}", s[&up]);
        assert!(!s[&down].ok && !s[&down].error.is_empty());
        // Same states: no change, same since
        assert!(!c.check(vec![target(port), target(closed)], true).await);
        assert_eq!(c.snapshot()[&up].since, s[&up].since);
        // A target gone: change
        assert!(c.check(vec![target(port)], true).await);
        // Not allowed outside tests
        assert!(probe_addrs("127.0.0.1", port, false).await.is_err());
        drop((open, reserved));
    }
}
