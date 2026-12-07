//! Applies changes to site files: write, `caddy validate`, `caddy reload`.
//! Any failure puts the files back as they were (and reloads them).

use crate::config::Config;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::Mutex;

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
        Caddy { cfg, lock: Mutex::new(()) }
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
    fn write(&self, path: &PathBuf, content: &str) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp-ui");
        std::fs::write(&tmp, content)?;
        if let Ok(meta) = std::fs::metadata(&self.cfg.sites_dir) {
            let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
        }
        std::fs::rename(&tmp, path)
    }

    fn restore(&self, saved: &[(PathBuf, Option<String>)]) {
        for (path, old) in saved.iter().rev() {
            let _ = match old {
                Some(content) => self.write(path, content),
                None => std::fs::remove_file(path).or_else(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }
                }),
            };
        }
    }

    /// Applies the operations, checks the whole configuration and reloads Caddy
    pub async fn apply(&self, ops: Vec<Op>) -> Result<(), Failure> {
        let _guard = self.lock.lock().await;
        let mut saved: Vec<(PathBuf, Option<String>)> = Vec::new();
        for op in &ops {
            let path = match op {
                Op::Write(p, _) | Op::Delete(p) => p.clone(),
            };
            if !saved.iter().any(|(p, _)| *p == path) {
                saved.push((path.clone(), std::fs::read_to_string(&path).ok()));
            }
        }
        for op in &ops {
            let done = match op {
                Op::Write(p, content) => self.write(p, content),
                Op::Delete(p) => std::fs::remove_file(p),
            };
            if let Err(e) = done {
                self.restore(&saved);
                return Err(Failure { message: "Impossible d'écrire le fichier du site".into(), detail: e.to_string() });
            }
        }
        if let Err(detail) = self.run(&["validate"]).await {
            self.restore(&saved);
            return Err(Failure { message: "Caddy refuse la configuration : rien n'a été modifié".into(), detail });
        }
        if let Err(detail) = self.run(&["reload"]).await {
            self.restore(&saved);
            let back = self.run(&["reload"]).await.err();
            return Err(Failure {
                message: "Caddy n'a pas pu recharger : anciens fichiers remis en place".into(),
                detail: match back {
                    Some(b) => format!("{detail}\n\nLe rechargement des anciens fichiers a aussi échoué :\n{b}"),
                    None => detail,
                },
            });
        }
        Ok(())
    }

    pub async fn reload(&self) -> Result<(), Failure> {
        let _guard = self.lock.lock().await;
        self.run(&["reload"])
            .await
            .map_err(|detail| Failure { message: "Caddy n'a pas pu recharger".into(), detail })
    }
}
