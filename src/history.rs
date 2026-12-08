//! Versions of the configuration files, kept after each change applied by
//! Caddy: site files, snippet files and the Caddyfile. One JSON file per
//! configuration file in `<conf>/.caddy-sites-ui/history/`, newest last.
//!
//! A file is known by its path relative to the configuration directory, the
//! `.off` of a disabled site removed: enabling or disabling a site keeps its
//! history. A change made by hand since the last version is recorded too,
//! when the page changes the file again.

use crate::sync::Locked;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Versions kept per file
pub const MAX_VERSIONS: usize = 50;
pub const DIR: &str = ".caddy-sites-ui/history";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Version {
    /// Milliseconds since the epoch, unique within a file
    pub id: u64,
    /// File content; none: the file was deleted
    pub content: Option<String>,
    /// `initial`: as found before the first change from this page;
    /// `ui`: changed by this page; `external`: found changed by hand
    pub source: String,
    /// A site file that was disabled (`.off`): restored disabled
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
}

/// A file as found: content and whether it is a disabled site
pub struct State<'a> {
    pub content: &'a str,
    pub off: bool,
}

pub struct History {
    conf_dir: PathBuf,
    /// File name of the Caddyfile, the one file kept that is not a `.caddy`
    caddyfile: String,
    dir: PathBuf,
    /// Owner given to the files written
    owner_of: PathBuf,
    lock: Mutex<()>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl History {
    pub fn new(conf_dir: &Path, caddyfile: &Path, owner_of: &Path) -> History {
        History {
            conf_dir: conf_dir.to_path_buf(),
            caddyfile: caddyfile.strip_prefix(conf_dir).ok().and_then(|p| p.to_str()).unwrap_or("Caddyfile").to_string(),
            dir: conf_dir.join(DIR),
            owner_of: owner_of.to_path_buf(),
            lock: Mutex::new(()),
        }
    }

    /// Keys of the files kept: the Caddyfile and `.caddy` files, as `valid_key` allows
    pub fn valid(&self, key: &str) -> bool {
        valid_key(key) && (key == self.caddyfile || key.ends_with(crate::sites::ENABLED_EXT))
    }

    /// Key of a configuration file: its path in the configuration directory, without `.off`
    pub fn key(&self, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(&self.conf_dir).ok()?.to_str()?;
        let key = rel.strip_suffix(crate::sites::DISABLED_EXT).map_or_else(|| rel.to_string(), |r| format!("{r}{}", crate::sites::ENABLED_EXT));
        self.valid(&key).then_some(key)
    }

    /// Where the versions of a file are: its key, `/` written %2F (keys hold no %)
    fn store(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{}.json", key.replace('/', "%2F")))
    }

    /// Versions of a file, oldest first
    pub fn list(&self, key: &str) -> Vec<Version> {
        self.load(key).unwrap_or_else(|e| {
            eprintln!("history: {key}: {e}");
            Vec::new()
        })
    }

    /// Versions of a file; none yet is not an error, an unreadable store is
    fn load(&self, key: &str) -> std::io::Result<Vec<Version>> {
        if !self.valid(key) {
            return Ok(Vec::new());
        }
        match std::fs::read_to_string(self.store(key)) {
            Ok(t) => serde_json::from_str(&t).map_err(std::io::Error::other),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    pub fn get(&self, key: &str, id: u64) -> Option<Version> {
        self.list(key).into_iter().find(|v| v.id == id)
    }

    /// Paths a file may have: a site file is `.caddy` or `.caddy.off`
    pub fn paths(&self, key: &str) -> Vec<PathBuf> {
        if !self.valid(key) {
            return Vec::new();
        }
        let main = self.conf_dir.join(key);
        match key.strip_suffix(crate::sites::ENABLED_EXT) {
            Some(stem) if key.contains('/') => vec![main, self.conf_dir.join(format!("{stem}{}", crate::sites::DISABLED_EXT))],
            _ => vec![main],
        }
    }

    /// Current content of a file, under either of its paths
    pub fn current(&self, key: &str) -> Option<(PathBuf, String)> {
        self.paths(key).into_iter().find_map(|p| std::fs::read_to_string(&p).ok().map(|t| (p, t)))
    }

    /// Records a change applied to a path: content before (none: no file) and after (none: deleted)
    #[cfg(test)]
    pub fn record(&self, path: &Path, before: Option<&str>, after: Option<&str>) -> std::io::Result<()> {
        let off = is_off(path);
        match self.key(path) {
            Some(key) => self.record_key(&key, before.map(|content| State { content, off }), after.map(|content| State { content, off })),
            None => Ok(()),
        }
    }



    /// Records a change applied to a file: content before (none: no file) and after (none: deleted)
    pub fn record_key(&self, key: &str, before: Option<State>, after: Option<State>) -> std::io::Result<()> {
        if !self.valid(key) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "fichier sans historique"));
        }
        let _guard = self.lock.locked();
        // A store that cannot be read is never written over: kept aside, the history starts again
        let mut list = match self.load(key) {
            Ok(list) => list,
            Err(e) if e.kind() == std::io::ErrorKind::Other || e.kind() == std::io::ErrorKind::InvalidData => {
                let store = self.store(key);
                let aside = store.with_extension(format!("json.bad-{}", now_ms()));
                eprintln!("history: {key}: {e}, kept as {}", aside.display());
                std::fs::rename(&store, &aside)?;
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        let mut id = now_ms();
        let mut push = |list: &mut Vec<Version>, content: Option<String>, off: bool, source: &str| {
            if let Some(last) = list.last() {
                id = id.max(last.id + 1);
            }
            list.push(Version { id, content, source: source.into(), off });
        };
        // First change, or changed by hand since: keep the state found
        if let Some(b) = &before {
            let known = list.last().map(|v| v.content.as_deref());
            if known != Some(Some(b.content)) {
                let source = if known.is_none() { "initial" } else { "external" };
                push(&mut list, Some(b.content.to_string()), b.off, source);
            }
        }
        let off = after.as_ref().map(|a| a.off).unwrap_or_else(|| before.as_ref().is_some_and(|b| b.off));
        let after = after.map(|a| a.content.to_string());
        match list.last_mut() {
            // Same content: only enabled or disabled
            Some(last) if last.content == after => last.off = off,
            _ => push(&mut list, after, off, "ui"),
        }
        if list.len() > MAX_VERSIONS {
            list.drain(..list.len() - MAX_VERSIONS);
        }
        std::fs::create_dir_all(&self.dir)?;
        let json = serde_json::to_string(&list).map_err(std::io::Error::other)?;
        crate::caddy::write_owned(&self.store(key), json.as_bytes(), &self.owner_of)
    }

    /// Files with a history, most recently changed first: (key, last version id, versions)
    pub fn files(&self) -> Vec<(String, u64, usize)> {
        let mut out: Vec<(String, u64, usize)> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.strip_suffix(".json")?.replace("%2F", "/");
                let list = self.list(&name);
                Some((name, list.last()?.id, list.len()))
            })
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.1));
        out
    }
}

/// Whether a path is the disabled form of a site file
pub fn is_off(path: &Path) -> bool {
    path.to_string_lossy().ends_with(crate::sites::DISABLED_EXT)
}

/// Keys are relative paths in the configuration directory: no `..`, no
/// hidden part, plain characters (`History::valid` also checks the kind of file)
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() < 200
        && key.split('/').all(|p| !p.is_empty() && !p.starts_with('.'))
        && key.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
}

/// Unified diff from `old` to `new`, 3 lines of context
pub fn diff(old: &str, new: &str, from: &str, to: &str) -> String {
    similar::TextDiff::from_lines(old, new).unified_diff().context_radius(3).header(from, to).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempdir::Dir, History) {
        let d = tempdir::Dir::new();
        std::fs::create_dir_all(d.0.join("sites")).unwrap();
        let h = History::new(&d.0, &d.0.join("Caddyfile"), &d.0);
        (d, h)
    }

    /// Minimal temporary directory, removed on drop
    mod tempdir {
        pub struct Dir(pub std::path::PathBuf);
        impl Dir {
            pub fn new() -> Dir {
                use std::sync::atomic::{AtomicU32, Ordering};
                static N: AtomicU32 = AtomicU32::new(0);
                let p = std::env::temp_dir().join(format!("csu-hist-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
                std::fs::create_dir_all(&p).unwrap();
                Dir(p)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn unreadable_store_is_kept() {
        let (_d, h) = setup();
        let key = "sites/app.caddy";
        h.record_key(key, None, Some(State { content: "a", off: false })).unwrap();
        std::fs::write(h.store(key), "{ broken").unwrap();
        // Listed as empty, never written over: kept aside, the history starts again
        assert!(h.list(key).is_empty());
        h.record_key(key, Some(State { content: "a", off: false }), Some(State { content: "b", off: false })).unwrap();
        let aside: Vec<_> = std::fs::read_dir(&h.dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".bad-")).collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(std::fs::read_to_string(aside[0].path()).unwrap(), "{ broken");
        assert_eq!(h.list(key).len(), 2);
        // Keys that have no history are refused
        assert!(h.record_key("../x", None, Some(State { content: "a", off: false })).is_err());
    }

    #[test]
    fn keys() {
        let (d, h) = setup();
        assert_eq!(h.key(&d.0.join("sites/app.caddy")).as_deref(), Some("sites/app.caddy"));
        assert_eq!(h.key(&d.0.join("sites/app.caddy.off")).as_deref(), Some("sites/app.caddy"));
        assert_eq!(h.key(&d.0.join("Caddyfile")).as_deref(), Some("Caddyfile"));
        assert_eq!(h.key(Path::new("/elsewhere/x.caddy")), None);
        for bad in ["../x", "sites/../x", ".caddy-sites-ui/history/x", "a b", "", "sites//x"] {
            assert!(!valid_key(bad), "{bad}");
        }
        // Names with __ are kept apart from sub-directories
        assert_eq!(h.key(&d.0.join("sites/my__app.caddy")).as_deref(), Some("sites/my__app.caddy"));
        assert_ne!(h.store("sites/my__app.caddy"), h.store("sites/my/app.caddy"));
        // Only configuration files
        assert!(h.valid("Caddyfile") && h.valid("snippets.caddy"));
        assert!(!h.valid("caddy-sites-ui.json") && !h.valid("notes.txt"));
    }

    #[test]
    fn records_initial_ui_and_external_versions() {
        let (d, h) = setup();
        let p = d.0.join("sites/app.caddy");
        // Creation: no state before
        h.record(&p, None, Some("v1")).unwrap();
        // Change from the page
        h.record(&p, Some("v1"), Some("v2")).unwrap();
        // Changed by hand to v3, then by the page to v4
        h.record(&p, Some("v3"), Some("v4")).unwrap();
        // Disabled (other path, same key), then deleted
        h.record(&d.0.join("sites/app.caddy.off"), Some("v4"), Some("v4")).unwrap();
        // Deleted while disabled
        h.record(&d.0.join("sites/app.caddy.off"), Some("v4"), None).unwrap();
        let l = h.list("sites/app.caddy");
        let got: Vec<(Option<&str>, &str)> = l.iter().map(|v| (v.content.as_deref(), v.source.as_str())).collect();
        assert_eq!(got, vec![(Some("v1"), "ui"), (Some("v2"), "ui"), (Some("v3"), "external"), (Some("v4"), "ui"), (None, "ui")]);
        assert!(l.windows(2).all(|w| w[0].id < w[1].id), "ids increase");
        assert_eq!(h.get("sites/app.caddy", l[1].id).unwrap().content.as_deref(), Some("v2"));
        assert_eq!(h.files(), vec![("sites/app.caddy".to_string(), l[4].id, 5)]);
        // Disabling changed v4 in place; the deletion remembers it too
        assert!(l[3].off && l[4].off, "{l:?}");
        assert!(!l[2].off);
    }

    #[test]
    fn first_change_keeps_the_file_found() {
        let (d, h) = setup();
        let p = d.0.join("Caddyfile");
        h.record(&p, Some("old"), Some("new")).unwrap();
        let l = h.list("Caddyfile");
        assert_eq!(l.iter().map(|v| v.source.as_str()).collect::<Vec<_>>(), ["initial", "ui"]);
    }

    #[test]
    fn keeps_the_last_versions() {
        let (d, h) = setup();
        let p = d.0.join("sites/a.caddy");
        for i in 0..MAX_VERSIONS + 10 {
            h.record(&p, (i > 0).then(|| format!("{}", i - 1)).as_deref(), Some(&i.to_string())).unwrap();
        }
        let l = h.list("sites/a.caddy");
        assert_eq!(l.len(), MAX_VERSIONS);
        assert_eq!(l.last().unwrap().content.as_deref(), Some(&*(MAX_VERSIONS + 9).to_string()));
    }

    #[test]
    fn unified_diff() {
        let d = diff("a\nb\nc\n", "a\nB\nc\n", "avant", "après");
        assert!(d.contains("--- avant") && d.contains("+++ après") && d.contains("-b\n") && d.contains("+B\n"), "{d}");
    }
}
