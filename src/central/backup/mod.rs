//! Backups and history of the servers' configurations: a git repository
//! kept by the central, always, one folder per server, pushed to a forge
//! when one is set.
//!
//! Around each change relayed to an agent, its configuration is read before
//! and after, outside any lock; both go into one ordered queue. A single
//! task commits them in order: what changed since the last commit before the
//! change is a « Modification hors de la page » (or blocks that expired),
//! the change itself is its author's. A backup never fails nor holds up a change.

pub mod api;
pub mod credential;
pub mod forge;
pub mod git;
pub mod health;
pub mod history;
pub mod hostcheck;
pub mod repo;
pub mod routes;
pub mod settings;
pub mod staged;
pub mod tls;
pub mod tree;
#[cfg(test)]
mod tests;

use crate::util::sync::{Locked, ReadWrite};
use repo::Repo;
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Notify};
pub use settings::{email_ok, Settings};
use tree::Snapshot;

/// How the backups of a server went
#[derive(Clone, Debug, Default, Serialize)]
pub struct ServerState {
    /// Last commit (seconds)
    pub last: i64,
    pub error: String,
}

/// How the backups went
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    pub servers: HashMap<String, ServerState>,
    /// Last push that went through (seconds)
    pub pushed: i64,
    pub push_error: String,
    /// The forge has commits this repository has not: pushes stopped
    pub diverged: bool,
}

/// One change, or one look, to commit
pub struct Event {
    pub server: String,
    /// Read before the change: commits what changed since the last commit
    pub before: Option<Snapshot>,
    /// Read after the change: commits the change
    pub after: Option<Snapshot>,
    pub author: repo::Author,
    pub message: String,
    /// Restore count of the server when read
    pub counter: u64,
    /// A restore: never dropped for the count
    pub restore: bool,
    /// Told when committed
    pub done: Option<oneshot::Sender<Result<(), String>>>,
}

/// What a change's read before it left for after it
pub struct Before {
    counter: u64,
    snap: Option<Snapshot>,
}

/// What a test of the forge showed, trusted once the page confirms it
pub enum Pending {
    /// `known_hosts` lines of the host; whether they replace other keys
    /// (trusted only once that is confirmed too)
    Ssh { lines: String, changed: bool },
    /// The authority to pin
    Https(tls::Candidate),
}

/// A restore of a server running: its count back to even when dropped,
/// the restore failed or its request given up
pub struct Restoring<'a>(&'a AtomicU64);

impl Drop for Restoring<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// What changed without the page: by hand, or the agent taking out the
/// blocks whose time is over
fn by_itself(last: &Snapshot, now: &Snapshot) -> String {
    match crate::domain::blocks::ended(&last.files, &now.files, crate::util::time::now_secs()).as_deref() {
        Some([ip]) => format!("Blocage expiré : {ip}"),
        Some(all) => format!("{} blocages expirés", all.len()),
        None => "Modification hors de la page".into(),
    }
}

/// A server's configuration read from its agent at most this often for a look
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// Reads around a change wait no longer than this
const READ_WAIT: Duration = Duration::from_secs(5);
/// Pushes grouped: at most one per this time
const PUSH_EVERY: Duration = Duration::from_secs(5);

pub struct Backup {
    /// `STATE_DIR/backup`: settings, key, hosts, token, repository
    pub dir: PathBuf,
    pub settings: RwLock<Settings>,
    /// Whether git can be run here (checked at start)
    pub git_ok: AtomicBool,
    /// Every git command of the backups, one at a time
    pub lock: tokio::sync::Mutex<()>,
    tx: mpsc::UnboundedSender<Event>,
    rx: Mutex<Option<mpsc::UnboundedReceiver<Event>>>,
    /// Per server, odd while a restore runs
    restoring: HashMap<String, AtomicU64>,
    pub state: RwLock<State>,
    push: Notify,
    looked: Mutex<HashMap<String, Instant>>,
    /// Host keys and certificates shown by a test, by host
    pub pending: Mutex<HashMap<(git::Mode, String), (Instant, Pending)>>,
    /// Tests of the forge made: names of their own files
    pub tests: AtomicU64,
}

impl Backup {
    pub fn new(state_dir: &std::path::Path, servers: &[String]) -> Backup {
        let dir = state_dir.join("backup");
        let settings = std::fs::read_to_string(dir.join("config.json")).ok().and_then(|t| serde_json::from_str::<Settings>(&t).ok()).unwrap_or_default().cleaned();
        let (tx, rx) = mpsc::unbounded_channel();
        Backup {
            dir,
            settings: RwLock::new(settings),
            git_ok: AtomicBool::new(false),
            lock: tokio::sync::Mutex::new(()),
            tx,
            rx: Mutex::new(Some(rx)),
            restoring: servers.iter().map(|s| (s.clone(), AtomicU64::new(0))).collect(),
            state: RwLock::new(State::default()),
            push: Notify::new(),
            looked: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            tests: AtomicU64::new(0),
        }
    }

    /// The repository as the settings say now
    pub fn repo(&self) -> Repo {
        let s = self.settings.reading().clone();
        self.repo_for(&s)
    }

    /// The repository with these settings
    pub fn repo_for(&self, s: &Settings) -> Repo {
        let s = s.clone();
        let remote = git::remote(&s.url).ok();
        let ca = self.dir.join("ca.pem");
        let env = git::Env {
            dir: self.dir.clone(),
            mode: remote.as_ref().map_or(git::Mode::Ssh, |r| r.mode),
            host: remote.map_or_default(|r| r.authority),
            https_user: s.https_user.clone(),
            ca: ca.is_file().then_some(ca),
            token: self.dir.join("token"),
        };
        Repo { path: self.dir.join("repo"), env, branch: s.branch, name: s.name, email: s.email }
    }

    /// Checks git, makes the repository, and starts the task that commits
    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            if !git::available().await {
                eprintln!("backup: git not found: no history nor backup");
                // Nothing will be committed: what is sent fails at once
                drop(me.rx.locked().take());
                return;
            }
            {
                let _g = me.lock.lock().await;
                if let Err(e) = me.repo().ready().await {
                    eprintln!("backup: repository not ready: {e}");
                    me.state.writing().push_error = e;
                    drop(me.rx.locked().take());
                    return;
                }
            }
            me.git_ok.store(true, Ordering::Relaxed);
            let Some(rx) = me.rx.locked().take() else { return };
            let pusher = me.clone();
            tokio::spawn(async move { pusher.push_loop().await });
            me.commit_loop(rx).await;
        });
    }

    /// A restore of this server begins (none if one is running)
    pub fn restoring(&self, server: &str) -> Option<Restoring<'_>> {
        let c = self.restoring.get(server)?;
        let v = c.load(Ordering::SeqCst);
        if v % 2 == 1 {
            return None;
        }
        c.compare_exchange(v, v + 1, Ordering::SeqCst, Ordering::SeqCst).ok().map(|_| Restoring(c))
    }

    /// Commits a restore, while it holds its server (the count odd): what was
    /// there before, then what it wrote. Waits for the commit
    pub async fn commit_restore(&self, server: &str, before: Option<Snapshot>, after: Option<Snapshot>, author: &repo::Author, message: String) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let ev = Event { server: server.to_string(), before, after, author: author.clone(), message, counter: self.counter(server), restore: true, done: Some(tx) };
        self.tx.send(ev).map_err(|_| "sauvegardes arrêtées".to_string())?;
        match tokio::time::timeout(Duration::from_secs(60), rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("sauvegardes arrêtées".into()),
            Err(_) => Err("commit trop lent : il se fera ensuite".into()),
        }
    }

    /// « Sauvegarder maintenant »: a server's configuration read and queued
    pub async fn snapshot_now(&self, c: &super::Central, s: &super::Server) -> Result<(), String> {
        if !self.covers(s) {
            return Err(format!("{} : agent hors ligne ou trop ancien", s.cfg.name));
        }
        let counter = self.counter(&s.cfg.name);
        if counter % 2 == 1 {
            return Err(format!("{} : restauration en cours", s.cfg.name));
        }
        let snap = Self::read(c, s, Duration::from_secs(20)).await.map_err(|e| {
            self.failed(&s.cfg.name, &e);
            format!("{} : {e}", s.cfg.name)
        })?;
        let ev = Event { server: s.cfg.name.clone(), before: Some(snap), after: None, author: repo::Author::default(), message: String::new(), counter, restore: false, done: None };
        self.tx.send(ev).map_err(|_| "sauvegardes arrêtées".to_string())
    }

    /// Before showing a history: what changed by hand committed first, if
    /// the agent answers soon (the history is shown either way)
    pub async fn freshen(&self, c: &super::Central, s: &super::Server) {
        let _ = tokio::time::timeout(Duration::from_secs(6), async {
            self.look(c, s).await;
            self.sync().await;
        })
        .await;
    }

    fn counter(&self, server: &str) -> u64 {
        self.restoring.get(server).map_or(0, |c| c.load(Ordering::SeqCst))
    }

    /// Reads a server's configuration from its agent
    pub async fn read(c: &super::Central, s: &super::Server, wait: Duration) -> Result<Snapshot, String> {
        let v = super::proxy::get_json_max(c, s, "/api/backup", wait, crate::domain::backup::MAX_BYTES * 2).await?;
        Snapshot::from_agent(&v)
    }

    /// Whether the changes of this server are backed up
    pub fn covers(&self, s: &super::Server) -> bool {
        let seen = s.seen.reading();
        self.git_ok.load(Ordering::Relaxed) && seen.online && !seen.incompatible && seen.backup
    }

    /// Before a change: the configuration as it is (none while a restore runs)
    pub async fn before(&self, c: &super::Central, s: &super::Server) -> Before {
        let counter = self.counter(&s.cfg.name);
        let snap = if counter.is_multiple_of(2) { Self::read(c, s, READ_WAIT).await.ok() } else { None };
        Before { counter, snap }
    }

    /// After a change that went through: the configuration as it is now,
    /// queued with what was read before
    pub async fn after(&self, c: &super::Central, s: &super::Server, before: Before, author: &repo::Author, message: String) {
        let name = &s.cfg.name;
        let counter = self.counter(name);
        if counter % 2 == 1 {
            return;
        }
        let after = Self::read(c, s, READ_WAIT).await.map_err(|e| self.failed(name, &e)).ok();
        // A restore in between: what was read before is not the state the change started from
        let before = if before.counter == counter { before.snap } else { None };
        if before.is_none() && after.is_none() {
            return;
        }
        let _ = self.tx.send(Event { server: name.clone(), before, after, author: author.clone(), message, counter, restore: false, done: None });
    }

    /// A look at a server (its history opened): what changed by hand since
    /// the last commit, at most every 30 s
    pub async fn look(&self, c: &super::Central, s: &super::Server) {
        if !self.covers(s) {
            return;
        }
        let name = &s.cfg.name;
        {
            let mut looked = self.looked.locked();
            if looked.get(name).is_some_and(|t| t.elapsed() < LOOK_EVERY) {
                return;
            }
            looked.insert(name.clone(), Instant::now());
        }
        let b = self.before(c, s).await;
        if let Some(snap) = b.snap {
            let _ = self.tx.send(Event { server: name.clone(), before: Some(snap), after: None, author: repo::Author::default(), message: String::new(), counter: b.counter, restore: false, done: None });
        }
    }

    fn failed(&self, server: &str, e: &str) {
        self.state.writing().servers.entry(server.to_string()).or_default().error = e.to_string();
    }

    async fn commit_loop(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Event>) {
        while let Some(ev) = rx.recv().await {
            let _g = self.lock.lock().await;
            let repo = self.repo();
            let mut ev = Some(ev);
            let mut made = false;
            // All that came in meanwhile, under one hold of the lock
            while let Some(e) = ev.take().or_else(|| rx.try_recv().ok()) {
                made |= self.commit(&repo, e).await.unwrap_or(false);
            }
            if made && !self.settings.reading().url.is_empty() {
                self.push.notify_one();
            }
        }
    }

    /// Commits one event (under the lock): whether a commit was made
    async fn commit(&self, repo: &Repo, mut ev: Event) -> Result<bool, String> {
        let done = ev.done.take();
        let res = self.commit_event(repo, &ev).await;
        let name = &ev.server;
        // The server's last read went through: the state after a change, or
        // a look (no message); a change whose state after could not be read
        // keeps its failure
        let read = !name.is_empty() && (ev.after.is_some() || (ev.before.is_some() && ev.message.is_empty()));
        match &res {
            Ok(true) => {
                let mut st = self.state.writing();
                let s = st.servers.entry(name.clone()).or_default();
                s.last = crate::util::time::now_secs();
                if read {
                    s.error.clear();
                }
            }
            // Read, nothing changed: a failure before is over
            Ok(false) if read => {
                if let Some(s) = self.state.writing().servers.get_mut(name) {
                    s.error.clear();
                }
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("backup: {name}: {e}");
                self.failed(name, e);
            }
        }
        if let Some(d) = done {
            let _ = d.send(res.clone().map(|_| ()));
        }
        res
    }

    async fn commit_event(&self, repo: &Repo, ev: &Event) -> Result<bool, String> {
        // A restore came in between: its own commit holds the state
        if !ev.restore && self.counter(&ev.server) != ev.counter {
            return Ok(false);
        }
        let mut made = false;
        if let Some(b) = &ev.before {
            let last = repo.last(&ev.server);
            if last != *b {
                let message = if repo.known(&ev.server).await { by_itself(&last, b) } else { "État initial".into() };
                made |= repo.commit(&ev.server, b, &repo::Author::named(&repo.name), &message).await?;
            }
        }
        if let Some(a) = &ev.after {
            let message = if repo.known(&ev.server).await { ev.message.as_str() } else { "État initial" };
            made |= repo.commit(&ev.server, a, &ev.author, message).await?;
        }
        Ok(made)
    }

    async fn push_loop(self: Arc<Self>) {
        loop {
            self.push.notified().await;
            tokio::time::sleep(PUSH_EVERY).await;
            self.push_now().await;
        }
    }

    /// A push asked again (versions left after a forge down or a restart);
    /// none when the forge is ahead: that waits for « Rattraper »
    pub fn push_later(&self) {
        if self.git_ok.load(Ordering::Relaxed) && !self.settings.reading().url.is_empty() && !self.state.reading().diverged {
            self.push.notify_one();
        }
    }

    /// Pushes to the forge, if one is set and the forge has not diverged
    pub async fn push_now(&self) {
        let _g = self.lock.lock().await;
        // Read under the lock: the forge may have changed while waiting for it
        if self.settings.reading().url.is_empty() || self.state.reading().diverged {
            return;
        }
        let res = self.repo().push().await;
        let mut st = self.state.writing();
        match res {
            Ok(()) => {
                st.pushed = crate::util::time::now_secs();
                st.push_error.clear();
            }
            Err((refused, e)) => {
                st.diverged = refused;
                st.push_error = e;
            }
        }
    }

    /// Waits for every event queued so far to be committed (at once when
    /// nothing commits)
    pub async fn sync(&self) {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx.send(Event { server: String::new(), before: None, after: None, author: repo::Author::default(), message: String::new(), counter: 0, restore: false, done: Some(tx) });
        let _ = rx.await;
    }

    /// The central stops: what is queued is committed, a push running ends
    pub async fn settled(&self) {
        if self.git_ok.load(Ordering::Relaxed) {
            let _ = tokio::time::timeout(Duration::from_secs(20), self.sync()).await;
        }
        drop(self.lock.lock().await);
    }
}
