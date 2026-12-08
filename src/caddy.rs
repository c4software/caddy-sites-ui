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

/// A file deleted when this is dropped
struct Removed(PathBuf);

impl Drop for Removed {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// User and group `nobody`
const NOBODY: u32 = 65534;

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

impl Caddy {
    pub fn new(cfg: Arc<Config>) -> Caddy {
        Caddy { history: History::new(&cfg.conf_dir, &cfg.caddyfile, &cfg.sites_dir), cfg, lock: Mutex::new(()) }
    }

    /// `caddy validate` or `caddy reload`. The text is first turned into JSON
    /// (imports, snippets, globs, {$VAR}) by `caddy adapt`, as `nobody` when
    /// this runs as root: it cannot read this program's files (session key)
    /// nor environment, so no import of them is quoted back. Caddy then checks
    /// or loads that same JSON, without reading the Caddyfile again.
    async fn run(&self, args: &[&str]) -> Result<(), String> {
        let caddyfile = self.cfg.caddyfile.to_string_lossy().to_string();
        let user = running_as_root().then_some(NOBODY);
        let json = self.exec(&["adapt", "--config", &caddyfile, "--adapter", "caddyfile"], user).await?;
        let file = std::env::temp_dir().join(format!("caddy-sites-ui-{}.json", crate::auth::session::token()));
        crate::auth::session::write_private(&file, &String::from_utf8_lossy(&json)).map_err(|e| format!("configuration adaptée non écrite : {e}"))?;
        // Removed however this ends (it holds Caddy's expanded {$VAR})
        let _gone = Removed(file.clone());
        let path = file.to_string_lossy().to_string();
        let mut full: Vec<&str> = args.to_vec();
        // JSON: no adapter
        full.extend(["--config", &path]);
        if args[0] == "reload" {
            full.extend(["--address", &self.cfg.admin]);
        }
        self.exec(&full, None).await.map(|_| ())
    }

    /// Runs caddy with these arguments; its standard output when it succeeds
    async fn exec(&self, args: &[&str], user: Option<u32>) -> Result<Vec<u8>, String> {
        let mut cmd = Command::new(&self.cfg.caddy_bin);
        if let Some(id) = user {
            // (std drops the supplementary groups too)
            cmd.uid(id).gid(id);
        }
        cmd.args(args).current_dir(&self.cfg.conf_dir).kill_on_drop(true);
        // Caddy's own variables stay ({$VAR} in the Caddyfile), not this program's secrets
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(crate::config::own_secret) {
                cmd.env_remove(&name);
            }
        }
        // Bounded: a change holds the edit lock, a Caddy that hangs must not hold it long
        let limit = if args[0] == "reload" { 30 } else { 45 };
        let out = tokio::time::timeout(Duration::from_secs(limit), cmd.output())
            .await
            .map_err(|_| format!("caddy {} ne répond pas", args[0]))?
            .map_err(|e| format!("impossible de lancer {} : {e}", self.cfg.caddy_bin))?;
        if out.status.success() {
            Ok(out.stdout)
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

    /// Waits for the change running, if any: its files may still be put back
    pub async fn settled(&self) {
        drop(self.lock.lock().await);
    }

    pub async fn reload(&self) -> Result<(), Failure> {
        let _guard = self.lock.lock().await;
        self.run(&["reload"])
            .await
            .map_err(|detail| Failure { message: "Caddy n'a pas pu recharger".into(), detail })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A configuration directory with a fake `caddy`: it fails `validate` or
    /// `reload` while a file `fail-validate` / `fail-reload` exists, and
    /// writes each call in `calls`
    pub(crate) fn fake(tag: &str) -> (PathBuf, Arc<Config>) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("csu-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sites")).unwrap();
        std::fs::write(dir.join("Caddyfile"), "import sites/*.caddy\n").unwrap();
        // Written once for all tests: a file being written while another
        // test forks cannot be run (text file busy)
        static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let bin = BIN
            .get_or_init(|| {
                let bin = std::env::temp_dir().join(format!("csu-fake-caddy-{}", std::process::id()));
                std::fs::write(&bin, "#!/bin/sh\necho \"$1\" >> calls\nif [ -e \"fail-$1\" ]; then echo \"Error: $1 refused\" >&2; exit 1; fi\n").unwrap();
                std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
                bin
            })
            .clone();
        let d = dir.clone();
        let cfg = Config::from_vars(move |name| match name {
            "CONF_DIR" => Some(d.to_string_lossy().to_string()),
            "CADDY_BIN" => Some(bin.to_string_lossy().to_string()),
            "GEO_DIR" => Some("off".into()),
            "LOG_DIR" => Some(d.join("logs").to_string_lossy().to_string()),
            _ => None,
        });
        (dir, Arc::new(cfg))
    }

    fn calls(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join("calls")).unwrap_or_default().replace('\n', " ")
    }

    #[tokio::test]
    async fn applies_or_puts_back() {
        let (dir, cfg) = fake("apply");
        let caddy = Caddy::new(cfg);
        let site = dir.join("sites/a.caddy");
        let other = dir.join("sites/b.caddy");
        caddy.apply(vec![Op::Write(site.clone(), "v1\n".into())]).await.unwrap();
        assert_eq!(std::fs::read_to_string(&site).unwrap(), "v1\n");
        assert_eq!(calls(&dir), "adapt validate adapt reload ");

        // Refused by validate: both files as they were, no reload
        std::fs::write(dir.join("fail-validate"), "").unwrap();
        let e = caddy.apply(vec![Op::Write(site.clone(), "v2\n".into()), Op::Write(other.clone(), "new\n".into())]).await.unwrap_err();
        assert!(e.message.contains("refuse") && e.detail.contains("validate refused"), "{e:?}");
        assert_eq!(std::fs::read_to_string(&site).unwrap(), "v1\n");
        assert!(!other.exists());
        std::fs::remove_file(dir.join("fail-validate")).unwrap();

        // Reload fails: files put back, then reloaded again
        std::fs::write(dir.join("calls"), "").unwrap();
        std::fs::write(dir.join("fail-reload"), "").unwrap();
        let e = caddy.apply(vec![Op::Delete(site.clone())]).await.unwrap_err();
        assert!(e.message.contains("anciens fichiers"), "{e:?}");
        assert_eq!(std::fs::read_to_string(&site).unwrap(), "v1\n");
        assert_eq!(calls(&dir), "adapt validate adapt reload adapt reload ");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
