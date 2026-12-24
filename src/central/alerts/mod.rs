//! Alerts: every minute, while they are on, each agent is asked for its
//! figures (`/api/attack`); a threshold crossed is told once through the
//! webhook, then again at most every `repeat` minutes. Off (the default),
//! nothing runs. One webhook for all servers, kept in `STATE_DIR`: in an
//! agent's settings it would go to the forge with the backups.
//!
//! Reading the agents here is not a use of the central: their checks, their
//! targets' and the backups stay asleep.

pub mod api;
mod send;
mod settings;
#[cfg(test)]
mod tests;

use super::{proxy, Central, Server};
use crate::domain::alerts::{evaluate, message, title, Measure, Rule};
use crate::util::sync::{Locked, ReadWrite};
use settings::Settings;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

const EVERY: Duration = Duration::from_secs(60);
/// An agent's answer waited for at most (its `CrowdSec` may take 10 s)
const READ_WAIT: Duration = Duration::from_secs(15);

/// What was told of a server, and what went wrong
#[derive(Clone, Default)]
struct Told {
    /// When each rule was last told
    rules: HashMap<Rule, i64>,
    /// Last alert sent (0: none since the start)
    sent: i64,
    /// Last sending that failed (empty: the last one went)
    error: String,
    /// Why its figures were not read at the last look
    unread: String,
}

/// Every server's, for the settings in use
#[derive(Default)]
struct Book {
    servers: HashMap<String, Told>,
    /// Grows when what was told no longer counts (another destination, off
    /// then on): what was being read or sent before is not written here
    turn: u64,
}

impl Book {
    fn of(&mut self, server: &str) -> &mut Told {
        self.servers.entry(server.to_string()).or_default()
    }
}

pub struct Alerts {
    file: std::path::PathBuf,
    settings: RwLock<Settings>,
    /// The file could not be read: alerts off until saved again
    broken: AtomicBool,
    told: Mutex<Book>,
    /// The settings changed: the loop looks at them again
    changed: tokio::sync::Notify,
    /// One test message at a time
    testing: tokio::sync::Semaphore,
}

/// Figures not read: the agent is too old to give them, or why
struct Unread {
    outdated: bool,
    message: String,
}

impl Alerts {
    pub fn new(state_dir: &std::path::Path) -> Alerts {
        let file = state_dir.join("alerts.json");
        let (settings, broken) = match settings::load(&file) {
            Ok(s) => (s, false),
            Err(e) => {
                eprintln!("alerts: {} unreadable ({e}): alerts are off", file.display());
                (Settings::default(), true)
            }
        };
        Alerts {
            file,
            settings: RwLock::new(settings),
            broken: AtomicBool::new(broken),
            told: Mutex::new(Book::default()),
            changed: tokio::sync::Notify::new(),
            testing: tokio::sync::Semaphore::new(1),
        }
    }

    fn save(&self, s: &Settings) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(s).map_err(std::io::Error::other)?;
        // Held while writing: the file and the settings in use stay the same
        let mut cur = self.settings.writing();
        crate::util::fs::write_private(&self.file, &text)?;
        let old = std::mem::replace(&mut *cur, s.clone());
        drop(cur);
        self.broken.store(false, Ordering::Relaxed);
        // Another destination, or on again: what goes on is told there
        if (old.enabled, old.format, &old.url) != (s.enabled, s.format, &s.url) {
            let mut book = self.told.locked();
            book.servers.clear();
            book.turn += 1;
        }
        self.changed.notify_one();
        Ok(())
    }
}

impl Central {
    /// The loop: asleep while the alerts are off
    pub fn spawn_alerts(self: &Arc<Self>) {
        let c = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                while !c.alerts.settings.reading().enabled {
                    c.alerts.changed.notified().await;
                }
                tick.tick().await;
                c.look_for_attacks().await;
            }
        });
    }

    /// Every server looked at once, all together
    async fn look_for_attacks(&self) {
        // The turn first: with the settings of a later one, at worst told twice
        let turn = self.alerts.told.locked().turn;
        let s = self.alerts.settings.reading().clone();
        if s.enabled {
            futures_util::future::join_all(self.servers.iter().map(|srv| self.look_at(srv, &s, turn))).await;
        }
    }

    async fn look_at(&self, srv: &Server, s: &Settings, turn: u64) {
        let name = &srv.cfg.name;
        let m = match self.measure(srv, s.minutes).await {
            Ok(m) => m,
            Err(e) => {
                let mut book = self.alerts.told.locked();
                if book.turn != turn {
                    return;
                }
                let t = book.of(name);
                if t.unread != e.message {
                    eprintln!("alerts: {name} not read: {}", crate::util::text::loggable(&e.message));
                    t.unread = e.message;
                }
                return;
            }
        };
        let now = crate::util::time::now_secs();
        let crossed = {
            let mut book = self.alerts.told.locked();
            if book.turn != turn {
                return;
            }
            let t = book.of(name);
            t.unread.clear();
            evaluate(&m, &s.thresholds, &t.rules, s.repeat * 60, now)
        };
        if crossed.is_empty() {
            return;
        }
        let rules: Vec<Rule> = crossed.iter().map(|c| c.rule).collect();
        let body = send::body(s.format, &send::Alert { title: &title(name), message: &message(name, s.minutes, &crossed, &m), server: name, rules: &rules, test: false });
        let res = send::post(&s.url, body).await;
        let mut book = self.alerts.told.locked();
        if book.turn != turn {
            return;
        }
        let t = book.of(name);
        match res {
            Ok(()) => {
                eprintln!("alerts: {name}: sent ({rules:?})");
                t.rules.extend(rules.into_iter().map(|r| (r, now)));
                t.sent = now;
                t.error.clear();
            }
            // Tried again at the next look, if it still goes on
            Err(e) => {
                eprintln!("alerts: {name}: not sent: {e}");
                t.error = e;
            }
        }
    }

    /// An agent's figures over the last minutes
    async fn measure(&self, s: &Server, minutes: i64) -> Result<Measure, Unread> {
        // Never looked at, or seen with another protocol: checked first (nobody
        // else does while the central is unused), and left alone if it has one
        let unsure = {
            let seen = s.seen.reading();
            seen.checked.is_none() || seen.incompatible
        };
        if unsure {
            self.check(s).await;
            let seen = s.seen.reading();
            if !seen.online {
                return Err(Unread { outdated: seen.incompatible, message: seen.error.clone() });
            }
        }
        let v = proxy::read_json(self, s, &format!("/api/attack?minutes={minutes}"), READ_WAIT, 1 << 16).await.map_err(|e| {
            let outdated = e.status == Some(axum::http::StatusCode::NOT_FOUND);
            Unread { outdated, message: if outdated { "agent trop ancien pour les alertes, mettez-le à jour".into() } else { e.message } }
        })?;
        serde_json::from_value::<Measure>(v).map(Measure::cleaned).map_err(|_| Unread { outdated: false, message: "réponse illisible".into() })
    }
}
