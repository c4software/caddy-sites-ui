//! Journal of the MCP tools called: who (token name), which tool, with what,
//! and how it ended. Kept in STATE_DIR/mcp-log.jsonl (0600, one line per
//! call, the last MAX kept), read by the settings page.

use crate::util::sync::Locked;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Mutex;

const FILE: &str = "mcp-log.jsonl";
/// Calls kept
const MAX: usize = 1000;
/// Longest argument summary and error kept
const MAX_TEXT: usize = 400;
/// Longest tool and token name kept
const MAX_NAME: usize = 80;
/// Depth and array length looked at in the arguments
const MAX_DEPTH: usize = 4;
const MAX_ITEMS: usize = 16;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Unix seconds
    pub t: i64,
    /// Name of the token used
    pub token: String,
    pub tool: String,
    /// The arguments, shortened (text by its size, secrets masked)
    pub args: String,
    /// A tool that changes something
    pub write: bool,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Duration in milliseconds
    pub ms: u64,
}

pub struct Log {
    entries: Mutex<VecDeque<Entry>>,
    /// Taken before `entries`, for the file's writes: lines in it, to cut it back to MAX when it doubles
    file: Mutex<usize>,
    path: PathBuf,
}

/// Characters that hide or reorder text on screen
fn unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

fn short_n(s: &str, max: usize) -> String {
    let mut it = s.chars().filter(|c| !unsafe_char(*c));
    let mut out: String = it.by_ref().take(max).collect();
    if it.next().is_some() {
        out.push('…');
    }
    out
}

/// A token or a password in a value
fn secret_like(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("bearer ") || l.contains("basic ") || s.contains("csu_")
}

fn sensitive_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["token", "secret", "password", "passwd", "auth", "cookie", "key", "hash", "credential"].iter().any(|w| k.contains(w))
}

fn tidy(v: &Value, depth: usize) -> Value {
    match v {
        Value::String(s) if secret_like(s) => Value::String("<masqué>".into()),
        Value::String(s) if s.chars().count() > 80 || s.contains('\n') => Value::String(format!("<texte, {} caractères>", s.chars().count())),
        Value::Array(a) if depth >= MAX_DEPTH => Value::String(format!("<{} éléments>", a.len())),
        Value::Object(o) if depth >= MAX_DEPTH => Value::String(format!("<{} champs>", o.len())),
        Value::Array(a) => {
            let mut out: Vec<Value> = a.iter().take(MAX_ITEMS).map(|x| tidy(x, depth + 1)).collect();
            if a.len() > MAX_ITEMS {
                out.push(Value::String(format!("<+{}>", a.len() - MAX_ITEMS)));
            }
            Value::Array(out)
        }
        Value::Object(o) => Value::Object(
            o.iter()
                .take(MAX_ITEMS * 2)
                .map(|(k, x)| {
                    let x = match (k.as_str(), x) {
                        // A site's Caddyfile text, whatever its length
                        ("content" | "raw", Value::String(s)) => Value::String(format!("<texte, {} caractères>", s.chars().count())),
                        _ if sensitive_key(k) => Value::String("<masqué>".into()),
                        _ => tidy(x, depth + 1),
                    };
                    (short_n(k, MAX_NAME), x)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The arguments as compact JSON: long text by its size, secrets masked
pub fn summary(args: &Value) -> String {
    short_n(&tidy(args, 0).to_string(), MAX_TEXT)
}

/// An error message for the journal: masked if it carries a token
pub fn error_text(s: &str) -> String {
    if secret_like(s) {
        "<message masqué : il contenait un jeton>".into()
    } else {
        short_n(s, MAX_TEXT)
    }
}

impl Log {
    /// The file's last MAX lines; a line that cannot be read is left out, and
    /// the file written again clean
    pub fn load(dir: &std::path::Path) -> Log {
        let path = dir.join(FILE);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("mcp: journal {} unreadable ({e})", path.display());
                }
                Vec::new()
            }
        };
        let mut entries = VecDeque::new();
        let mut bad = !bytes.is_empty() && !bytes.ends_with(b"\n");
        let mut lines = 0;
        for l in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            lines += 1;
            match std::str::from_utf8(l).ok().and_then(|l| serde_json::from_str::<Entry>(l).ok()) {
                Some(e) => {
                    entries.push_back(e);
                    if entries.len() > MAX {
                        entries.pop_front();
                    }
                }
                None => bad = true,
            }
        }
        let log = Log { entries: Mutex::new(entries), file: Mutex::new(lines), path };
        if bad {
            let mut n = log.file.locked();
            if log.rewrite(&log.entries.locked()).is_ok() {
                *n = log.entries.locked().len();
            }
        } else if !bytes.is_empty() {
            let _ = std::fs::set_permissions(&log.path, std::fs::Permissions::from_mode(0o600));
        }
        log
    }

    pub fn add(&self, mut e: Entry) {
        e.token = short_n(&e.token, MAX_NAME);
        e.tool = short_n(&e.tool, MAX_NAME);
        e.args = short_n(&e.args, MAX_TEXT);
        e.error = e.error.map(|x| error_text(&x));
        let Ok(line) = serde_json::to_string(&e) else { return };
        let mut lines = self.file.locked();
        // The memory first, briefly: readers never wait for the disk
        let all = {
            let mut entries = self.entries.locked();
            entries.push_back(e);
            while entries.len() > MAX {
                entries.pop_front();
            }
            (*lines >= 2 * MAX).then(|| entries.clone())
        };
        let res = match &all {
            Some(all) => self.rewrite(all).map(|()| all.len()),
            None => self.append(&line).map(|()| *lines + 1),
        };
        match res {
            Ok(n) => *lines = n,
            Err(err) => eprintln!("mcp: journal not written ({err})"),
        }
    }

    fn rewrite(&self, all: &VecDeque<Entry>) -> std::io::Result<()> {
        let text: String = all.iter().filter_map(|e| serde_json::to_string(e).ok()).map(|l| l + "\n").collect();
        crate::util::fs::write_private(&self.path, &text)
    }

    fn append(&self, line: &str) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&self.path)?;
        writeln!(f, "{line}")
    }

    /// Newest first
    pub fn recent(&self, limit: usize, writes_only: bool) -> Vec<Entry> {
        self.entries.locked().iter().rev().filter(|e| !writes_only || e.write).take(limit).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_and_cut() {
        let dir = std::env::temp_dir().join(format!("csu-mcplog-{}-{}", std::process::id(), crate::util::crypto::token()));
        let log = Log::load(&dir);
        let e = |i: usize, write: bool| Entry { t: i64::try_from(i).unwrap(), token: "Claude".into(), tool: "x".into(), args: "{}".into(), write, ok: true, error: None, ms: 1 };
        for i in 0..2 * MAX + 5 {
            log.add(e(i, i % 2 == 0));
        }
        let again = Log::load(&dir);
        assert_eq!(again.entries.locked().len(), MAX);
        assert!(*again.file.locked() < 2 * MAX);
        let r = again.recent(3, true);
        assert_eq!(r[0].t, i64::try_from(2 * MAX + 4).unwrap());
        assert!(r.iter().all(|x| x.write));
        // A line cut by a crash: the rest is kept, and the file written again
        let path = dir.join(FILE);
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"t\":1,\"tok").unwrap();
        let cut = Log::load(&dir);
        assert_eq!(cut.entries.locked().len(), MAX);
        assert!(std::fs::read(&path).unwrap().ends_with(b"\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn summaries() {
        let s = summary(&serde_json::json!({
            "name": "app", "content": "short", "q": "x".repeat(100),
            "spec": { "upstream": "app:80", "basic_auth": "u:p", "extra": ["Bearer abc"] },
        }));
        assert!(s.contains("\"name\":\"app\"") && s.contains("<texte, 5 caractères>") && s.contains("<texte, 100 caractères>"));
        assert!(s.contains("\"upstream\":\"app:80\"") && !s.contains("u:p") && !s.contains("abc"));
        assert_eq!(short_n("a\u{1b}b\u{202e}c", 10), "abc");
        assert_eq!(short_n("abcd", 3), "abc…");
        assert_eq!(short_n("ab\u{1b}", 2), "ab");
        assert!(error_text("refused: Bearer csu_x").contains("masqué"));
        // Bounded names
        let dir = std::env::temp_dir().join(format!("csu-mcplog-n-{}-{}", std::process::id(), crate::util::crypto::token()));
        let log = Log::load(&dir);
        log.add(Entry { t: 0, token: "t".into(), tool: "x".repeat(10_000), args: String::new(), write: false, ok: false, error: None, ms: 0 });
        assert!(log.recent(1, false)[0].tool.chars().count() <= MAX_NAME + 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
