//! Alerts: every minute, while they are on, each agent is asked for its
//! figures (`/api/attack`); a threshold crossed is told once (`send`: by
//! Apprise, to any service), then again at most every `repeat` minutes; certificates in
//! trouble, in a message of their own, once a day; when set to, the targets
//! that do not answer and the servers not read, then their return. Off (the
//! default), nothing runs. One address for all servers, kept in `STATE_DIR`: in an
//! agent's settings it would go to the forge with the backups.
//!
//! Reading the agents here is not a use of the central: their checks and the
//! backups stay asleep; their targets' too, unless the outages are told.

pub mod api;
mod send;
mod settings;
#[cfg(test)]
mod tests;

use super::{proxy, Central, Server};
use crate::domain::alerts::{certs_details, certs_due, daily, details, evaluate, state, window, Measure, Rule};
use crate::domain::outages::{self, Down};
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
    /// When each certificate was
    certs: HashMap<String, i64>,
    /// Each target told down, by its address, and when
    down: HashMap<String, (Down, i64)>,
    /// Its figures cannot be read
    lost: Option<Lost>,
    /// Last alert sent (0: none since the start)
    sent: i64,
    /// Last sending that failed (empty: the last one went)
    error: String,
    /// How many failed in a row, and nothing sent before then
    failed: u32,
    wait: i64,
    /// Why its figures were not read at the last look
    unread: String,
}

/// A server not read: since when, and when it was told
#[derive(Clone, Copy)]
struct Lost {
    since: i64,
    told: Option<i64>,
}

/// Every server's, for the settings in use
#[derive(Default)]
struct Book {
    servers: HashMap<String, Told>,
    /// Grows when what was told no longer counts (another destination, off
    /// then on, outages told or not): what was being read or sent before is not written here
    turn: u64,
}

impl Book {
    fn of(&mut self, server: &str) -> &mut Told {
        self.servers.entry(server.to_string()).or_default()
    }
}

pub struct Alerts {
    file: std::path::PathBuf,
    /// Apprise's command
    bin: String,
    settings: RwLock<Settings>,
    /// The file could not be read: alerts off until saved again
    broken: AtomicBool,
    told: Mutex<Book>,
    /// The settings changed: the loop looks at them again
    changed: tokio::sync::Notify,
    /// One command asked for by the page at a time: a test, an address checked
    testing: tokio::sync::Semaphore,
}

/// What a message tells of
enum What {
    Attack(Vec<Rule>),
    Certs(Vec<String>),
    Down(Vec<Down>),
    /// Targets told down that are no more
    Up(Vec<String>),
    /// The server not read, then read again
    Lost,
    Back,
}

impl What {
    /// For the log
    fn names(&self) -> Vec<&'static str> {
        match self {
            What::Attack(rules) => rules.iter().map(|r| r.name()).collect(),
            What::Certs(_) => vec!["certs"],
            What::Down(_) | What::Lost => vec!["down"],
            What::Up(_) | What::Back => vec!["up"],
        }
    }

    fn kind(&self) -> send::Kind {
        match self {
            What::Up(_) | What::Back => send::Kind::Over,
            _ => send::Kind::Trouble,
        }
    }

    /// Sent: not told again before long
    fn keep(self, t: &mut Told, now: i64) {
        match self {
            What::Attack(rules) => t.rules.extend(rules.into_iter().map(|r| (r, now))),
            What::Certs(names) => t.certs = names.into_iter().map(|c| (c, now)).collect(),
            What::Down(all) => t.down.extend(all.into_iter().map(|d| (d.target.clone(), (d, now)))),
            What::Up(all) => t.down.retain(|target, _| !all.contains(target)),
            What::Lost => {
                if let Some(l) = &mut t.lost {
                    l.told = Some(now);
                }
            }
            What::Back => t.lost = None,
        }
    }
}

/// A message to send, and what it tells of
struct Due {
    message: String,
    what: What,
}

/// A server's figures not read: told once it has lasted
fn lost(server: &str, s: &Settings, why: &str, told: &mut Told, now: i64) -> Vec<Due> {
    if !s.down {
        return Vec::new();
    }
    let l = *told.lost.get_or_insert(Lost { since: now, told: None });
    if now.saturating_sub(l.since) < outages::AFTER || !daily(l.told, now) {
        return Vec::new();
    }
    vec![Due { message: s.texts.down(server, &outages::lost(why, l.since, now)), what: What::Lost }]
}

/// The server answers: said if it was told lost
fn back(server: &str, s: &Settings, told: &mut Told) -> Option<Due> {
    if told.lost.is_some_and(|l| l.told.is_some()) {
        return Some(Due { message: s.texts.up(server, outages::BACK), what: What::Back });
    }
    told.lost = None;
    None
}

/// Targets down for a while, each told once a day; those told that are down
/// no more. Not checked this time: nothing is known of them
fn targets(server: &str, s: &Settings, m: &Measure, told: &Told, now: i64) -> Vec<Due> {
    let Some(all) = &m.down else { return Vec::new() };
    let mut out = Vec::new();
    let mut over: Vec<&Down> = told.down.values().map(|(d, _)| d).filter(|d| !all.iter().any(|x| x.target == d.target)).collect();
    if !over.is_empty() {
        over.sort_by(|a, b| a.target.cmp(&b.target));
        out.push(Due { message: s.texts.up(server, &outages::over(&over)), what: What::Up(over.iter().map(|d| d.target.clone()).collect()) });
    }
    let new: Vec<&Down> = all.iter().filter(|d| d.lasting(now) && daily(told.down.get(&d.target).map(|x| x.1), now)).collect();
    if !new.is_empty() {
        out.push(Due { message: s.texts.down(server, &outages::details(&new, now)), what: What::Down(new.into_iter().cloned().collect()) });
    }
    out
}

/// What a server's figures give to tell now: an attack, certificates, outages
fn due(server: &str, s: &Settings, m: &Measure, told: &Told, now: i64) -> Vec<Due> {
    let mut out = Vec::new();
    let crossed = evaluate(m, &s.thresholds, &told.rules, s.repeat * 60, now);
    if !crossed.is_empty() {
        let message = s.texts.attack(server, state(&crossed, m, &s.thresholds), &window(s.minutes), &details(&crossed, m));
        out.push(Due { message, what: What::Attack(crossed.iter().map(|c| c.rule).collect()) });
    }
    let certs = m.certs.as_deref().filter(|_| s.certs).unwrap_or_default();
    if certs_due(certs, &told.certs, now) {
        out.push(Due { message: s.texts.certs(server, &certs_details(certs, now)), what: What::Certs(certs.iter().map(|c| c.name.clone()).collect()) });
    }
    if s.down {
        out.extend(targets(server, s, m, told, now));
    }
    out
}

/// Figures not read: the agent is too old to give them, or why
struct Unread {
    outdated: bool,
    message: String,
}

impl Alerts {
    pub fn new(state_dir: &std::path::Path, bin: &str) -> Alerts {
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
            bin: bin.to_string(),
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
        if (old.enabled, &old.url) != (s.enabled, &s.url) {
            let mut book = self.told.locked();
            book.servers.clear();
            book.turn += 1;
        } else if old.down != s.down {
            // The outages alone: what was told of them is forgotten, not said over
            let mut book = self.told.locked();
            for t in book.servers.values_mut() {
                t.down.clear();
                t.lost = None;
            }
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
        let read = self.measure(srv, s.minutes, s.nolocal, s.down, s.muted.get(name)).await;
        let now = crate::util::time::now_secs();
        let due = {
            let mut book = self.alerts.told.locked();
            if book.turn != turn {
                return;
            }
            let t = book.of(name);
            let due = match read {
                Ok(m) => {
                    t.unread.clear();
                    // Put right since: in trouble again, it is told again
                    if let Some(certs) = &m.certs {
                        t.certs.retain(|name, _| certs.iter().any(|c| c.name == *name));
                    }
                    let mut all: Vec<Due> = back(name, s, t).into_iter().collect();
                    all.extend(due(name, s, &m, t, now));
                    all
                }
                Err(e) => {
                    // Too old, it answers all the same
                    let all = if e.outdated { back(name, s, t).into_iter().collect() } else { lost(name, s, &e.message, t, now) };
                    if t.unread != e.message {
                        eprintln!("alerts: {name} not read: {}", crate::util::text::loggable(&e.message));
                        t.unread = e.message;
                    }
                    all
                }
            };
            if due.is_empty() {
                (t.failed, t.wait) = (0, 0);
            } else if now < t.wait {
                return;
            }
            due
        };
        for d in due {
            let rules = d.what.names();
            let res = send::send(&self.alerts.bin, &s.url, &d.message, d.what.kind()).await;
            let mut book = self.alerts.told.locked();
            if book.turn != turn {
                return;
            }
            let t = book.of(name);
            if let Err(e) = res {
                // Tried again at the next look, with what is left, if it still goes on;
                // then less and less often: one address may name several people, those
                // it reached would get it every minute
                eprintln!("alerts: {name}: not sent: {e}");
                t.error = e;
                // 1, 2, 4, 8 then 15 minutes, a look every minute
                t.wait = if t.failed == 0 { 0 } else { crate::util::time::now_secs() + ((60 << t.failed.min(4)) - 30).min(870) };
                t.failed += 1;
                return;
            }
            eprintln!("alerts: {name}: sent ({})", rules.join(", "));
            d.what.keep(t, now);
            t.sent = now;
            t.error.clear();
            (t.failed, t.wait) = (0, 0);
        }
    }

    /// An agent's figures over the last minutes, with or without its local
    /// network (an agent older than 1.13 counts it all the same); `down`: the
    /// targets too, which it then checks (older than 1.14: it does not);
    /// `muted`: sites left out (older than 1.17: they are not)
    async fn measure(&self, s: &Server, minutes: i64, nolocal: bool, down: bool, muted: Option<&Vec<String>>) -> Result<Measure, Unread> {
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
        let mut uri = format!("/api/attack?minutes={minutes}&nolocal={nolocal}&down={down}");
        if let Some(l) = muted.filter(|l| !l.is_empty()) {
            uri = format!("{uri}&muted={}", l.join(","));
        }
        let v = proxy::read_json(self, s, &uri, READ_WAIT, 1 << 18).await.map_err(|e| {
            let outdated = e.status == Some(axum::http::StatusCode::NOT_FOUND);
            Unread { outdated, message: if outdated { "agent trop ancien pour les alertes, mettez-le à jour".into() } else { e.message } }
        })?;
        serde_json::from_value::<Measure>(v).map(Measure::cleaned).map_err(|_| Unread { outdated: false, message: "réponse illisible".into() })
    }
}
