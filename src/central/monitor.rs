//! Whether the agents answer, and in which version: checked while the
//! central is in use, and before a request that relies on it

use super::{proxy, Central, Server};
use crate::util::sync::ReadWrite;
use std::sync::Arc;
use std::time::Duration;

/// Seconds between two checks of the agents
const CHECK_EVERY: u64 = 15;
/// An agent seen down is checked again this often
const RETRY_DOWN: Duration = Duration::from_secs(3);
/// Every server's configuration read for the backups at most this often,
/// while the central is used: its first state, and what changed by hand; the
/// versions not pushed yet are pushed
const BACKUP_LOOK: Duration = Duration::from_secs(3600);
/// After the start: time for git to be checked and the repository made
const BACKUP_FIRST: Duration = Duration::from_secs(10);
impl Central {
    /// The agents not checked lately (nobody used the central), checked
    /// before a request relies on what is known of them
    pub async fn fresh(&self, quiet: bool, only: Option<&str>) {
        let stale = |s: &Server| {
            let seen = s.seen.reading();
            // One seen down is checked again sooner, as by the loop
            let limit = if seen.online { Duration::from_secs(2 * CHECK_EVERY) } else { RETRY_DOWN };
            only.is_none_or(|n| n == s.cfg.name) && (quiet || seen.checked.is_none_or(|t| t.elapsed() > limit))
        };
        if !self.servers.iter().any(|s| stale(s)) {
            return;
        }
        let _one = self.used.fresh.lock().await;
        futures_util::future::join_all(self.servers.iter().filter(|s| stale(s)).map(|s| self.check(s))).await;
    }

    /// A request that relies on the agents (or on one): the central is in
    /// use, and what is known of them is checked again if it may be old
    pub async fn relied_on(&self, only: Option<&str>) {
        let quiet = !self.in_use();
        self.touch();
        self.fresh(quiet, only).await;
    }

    /// Asks an agent whether it answers, and its version
    pub async fn check(&self, s: &Server) {
        let res = proxy::get_json(self, s, "/api/ping", Duration::from_secs(5)).await;
        let mut seen = s.seen.writing();
        let was = seen.online;
        match res {
            Ok(v) => {
                let api = v["api"].as_u64().unwrap_or(0);
                // Shown and given to MCP agents: a version, nothing an agent taken over could write in
                seen.version = v["version"].as_str().filter(|x| x.len() <= 32 && x.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))).unwrap_or("?").to_string();
                seen.incompatible = api != u64::from(crate::http::protocol::API);
                seen.read_only = v["read_only"].as_bool().unwrap_or(false);
                seen.backup = v["backup"].as_bool().unwrap_or(false);
                // An agent named otherwise: addresses swapped, said once
                if let Some(other) = v["server"].as_str().filter(|n| !n.is_empty() && *n != s.cfg.name) {
                    if seen.last_ok == 0 {
                        eprintln!("central: {} answers as « {} » (AGENT_NAME): SERVERS swapped?", s.cfg.name, crate::util::text::loggable(other));
                    }
                }
                seen.online = !seen.incompatible;
                seen.error = if seen.incompatible { format!("version incompatible : agent {} (protocole {api}), central {} (protocole {})", seen.version, env!("CARGO_PKG_VERSION"), crate::http::protocol::API) } else { String::new() };
                seen.last_ok = crate::util::time::now_secs();
            }
            Err(e) => {
                seen.incompatible = false;
                if seen.online || seen.error != e {
                    eprintln!("central: {} unreachable: {e}", s.cfg.name);
                }
                seen.online = false;
                seen.error = e;
            }
        }
        seen.checked = Some(std::time::Instant::now());
        let back = seen.online && !was;
        drop(seen);
        if back {
            s.back.notify_waiters();
        }
    }

    /// Each server read for the backups while the central is used (as the
    /// checks): at its first use, then at most every hour. Nobody uses it:
    /// nothing read, nothing pushed again
    pub fn spawn_backup_looks(self: &Arc<Self>) {
        let c = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(BACKUP_FIRST).await;
            loop {
                while !c.in_use() {
                    c.used.look.notified().await;
                }
                // What is known of the agents may be old: the central unused
                c.fresh(true, None).await;
                futures_util::future::join_all(c.servers.iter().map(|s| c.backup.look(&c, s))).await;
                // What is left to push (a forge down, a restart) goes too
                c.backup.push_later();
                tokio::time::sleep(BACKUP_LOOK).await;
            }
        });
    }

    /// The agents' checks, all at once
    pub fn spawn_checks(self: &Arc<Self>) {
        let c = self.clone();
        tokio::spawn(async move {
            // Every CHECK_EVERY; one seen down every RETRY_DOWN, so that an agent
            // starting after the central (or back up) is used within seconds
            let mut tick = tokio::time::interval(RETRY_DOWN);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                // Nobody uses the central: no checks until somebody does
                while !c.in_use() {
                    c.used.wake.notified().await;
                }
                // From when each was last checked, by this loop or before a request
                let due: Vec<usize> = (0..c.servers.len())
                    .filter(|&i| {
                        let seen = c.servers[i].seen.reading();
                        let every = if seen.online { Duration::from_secs(CHECK_EVERY) } else { RETRY_DOWN };
                        seen.checked.is_none_or(|t| t.elapsed() + Duration::from_millis(500) >= every)
                    })
                    .collect();
                futures_util::future::join_all(due.iter().map(|&i| c.check(&c.servers[i]))).await;
            }
        });
    }
}
