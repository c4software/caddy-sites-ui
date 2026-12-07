//! Applies changes to site files: write, `caddy validate`, `caddy reload`.
//! Any failure puts the files back as they were (and reloads them).

use crate::config::Config;
use crate::history::{self, History};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::Mutex;

/// Atomic write (unique temporary file + rename), owned like `owner_of`
pub fn write_owned(path: &std::path::Path, content: &[u8], owner_of: &std::path::Path) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}-{}.tmp-ui", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    if let Err(e) = std::fs::write(&tmp, content) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(meta) = std::fs::metadata(owner_of) {
        let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

pub enum Op {
    Write(PathBuf, String),
    Delete(PathBuf),
}

#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub detail: String,
}

pub struct Caddy {
    cfg: Arc<Config>,
    lock: Mutex<()>,
    /// Versions of the files changed through `apply`
    pub history: History,
}

/// Keeps the useful part of caddy's output: its error lines, without colors
fn clean(output: &str) -> String {
    let mut text = String::with_capacity(output.len());
    let mut chars = output.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            text.push(c);
        }
    }
    // Caddy logs JSON lines: keep the message of error lines
    let mut errors: Vec<String> = Vec::new();
    for line in text.lines() {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) if v["level"] == "error" => {
                let msg = v["msg"].as_str().unwrap_or("").to_string();
                let err = v["error"].as_str().map(|e| format!(" : {e}")).unwrap_or_default();
                errors.push(format!("{msg}{err}"));
            }
            Ok(_) => {}
            Err(_) if line.trim_start().starts_with("Error") => errors.push(line.trim().to_string()),
            Err(_) => {}
        }
    }
    errors.dedup();
    if errors.is_empty() {
        let all: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        return all[all.len().saturating_sub(12)..].join("\n");
    }
    errors.join("\n")
}

impl Caddy {
    pub fn new(cfg: Arc<Config>) -> Caddy {
        Caddy { history: History::new(&cfg.conf_dir, &cfg.caddyfile, &cfg.sites_dir), cfg, lock: Mutex::new(()) }
    }

    async fn run(&self, args: &[&str]) -> Result<(), String> {
        let caddyfile = self.cfg.caddyfile.to_string_lossy().to_string();
        let mut cmd = Command::new(&self.cfg.caddy_bin);
        cmd.args(args)
            .args(["--config", &caddyfile, "--adapter", "caddyfile"])
            .current_dir(&self.cfg.conf_dir)
            .kill_on_drop(true);
        if args[0] == "reload" {
            cmd.args(["--address", &self.cfg.admin]);
        }
        let out = tokio::time::timeout(Duration::from_secs(90), cmd.output())
            .await
            .map_err(|_| format!("caddy {} ne répond pas", args[0]))?
            .map_err(|e| format!("impossible de lancer {} : {e}", self.cfg.caddy_bin))?;
        if out.status.success() {
            Ok(())
        } else {
            let all = format!("{}\n{}", String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
            Err(clean(&all))
        }
    }

    /// Files written here get the owner of the sites directory (the container
    /// runs as root to reach Caddy's admin socket)
    fn write(&self, path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
        write_owned(path, content, &self.cfg.sites_dir)
    }

    /// Puts the saved files back; returns what could not be restored
    fn restore(&self, saved: &[(PathBuf, Option<Vec<u8>>)]) -> String {
        let mut errors = Vec::new();
        for (path, old) in saved.iter().rev() {
            let done = match old {
                Some(content) => self.write(path, content),
                None => std::fs::remove_file(path).or_else(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }
                }),
            };
            if let Err(e) = done {
                errors.push(format!("{} : {e}", path.display()));
            }
        }
        if errors.is_empty() {
            String::new()
        } else {
            format!("\n\nRestauration impossible :\n{}", errors.join("\n"))
        }
    }

    /// Applies the operations, checks the whole configuration and reloads Caddy
    pub async fn apply(&self, ops: Vec<Op>) -> Result<(), Failure> {
        let _guard = self.lock.lock().await;
        let mut saved: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        for op in &ops {
            let path = match op {
                Op::Write(p, _) | Op::Delete(p) => p.clone(),
            };
            if !saved.iter().any(|(p, _)| *p == path) {
                // Only a missing file may be "nothing to restore"
                let old = match std::fs::read(&path) {
                    Ok(b) => Some(b),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => {
                        return Err(Failure {
                            message: "Lecture du fichier impossible : rien n'a été modifié".into(),
                            detail: format!("{} : {e}", path.display()),
                        })
                    }
                };
                saved.push((path.clone(), old));
            }
        }
        for op in &ops {
            let done = match op {
                Op::Write(p, content) => self.write(p, content.as_bytes()),
                Op::Delete(p) => std::fs::remove_file(p),
            };
            if let Err(e) = done {
                let more = self.restore(&saved);
                return Err(Failure { message: "Impossible d'écrire le fichier du site".into(), detail: format!("{e}{more}") });
            }
        }
        if let Err(detail) = self.run(&["validate"]).await {
            let more = self.restore(&saved);
            return Err(Failure { message: "Caddy refuse la configuration : rien n'a été modifié".into(), detail: detail + &more });
        }
        if let Err(detail) = self.run(&["reload"]).await {
            let detail = detail + &self.restore(&saved);
            let back = self.run(&["reload"]).await.err();
            return Err(Failure {
                message: "Caddy n'a pas pu recharger : anciens fichiers remis en place".into(),
                detail: match back {
                    Some(b) => format!("{detail}\n\nLe rechargement des anciens fichiers a aussi échoué :\n{b}"),
                    None => detail,
                },
            });
        }
        self.record(&saved);
        Ok(())
    }

    /// Keeps a version of each file changed. A site enabled or disabled
    /// changes path, not content: before and after are read under both paths.
    fn record(&self, saved: &[(PathBuf, Option<Vec<u8>>)]) {
        let mut keys: Vec<String> = Vec::new();
        for (path, _) in saved {
            if let Some(k) = self.history.key(path) {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        for key in keys {
            let before = saved
                .iter()
                .filter(|(p, _)| self.history.key(p).as_deref() == Some(&*key))
                .find_map(|(p, old)| old.as_deref().map(|b| (String::from_utf8_lossy(b), history::is_off(p))));
            let after = self.history.current(&key);
            let state = |content, off| history::State { content, off };
            let before = before.as_ref().map(|(c, off)| state(c, *off));
            let after = after.as_ref().map(|(p, c)| state(c, history::is_off(p)));
            if let Err(e) = self.history.record_key(&key, before, after) {
                eprintln!("history: {key} not recorded: {e}");
            }
        }
    }

    pub async fn reload(&self) -> Result<(), Failure> {
        let _guard = self.lock.lock().await;
        self.run(&["reload"])
            .await
            .map_err(|detail| Failure { message: "Caddy n'a pas pu recharger".into(), detail })
    }
}
