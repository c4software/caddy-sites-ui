//! A server's configuration as an agent gives it, checked before it is
//! written in the server's folder of the repository: an agent taken over
//! must not write elsewhere (`.git`, another server's folder) nor fill the disk.

use crate::domain::backup::{self, Layout};
use std::collections::BTreeMap;
use std::path::Path;

/// Files by path relative to the configuration directory
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub files: BTreeMap<String, String>,
}

impl Snapshot {
    /// The answer of an agent's `GET /api/backup`, checked
    pub fn from_agent(v: &serde_json::Value) -> Result<Snapshot, String> {
        let layout = Layout { caddyfile: v["caddyfile"].as_str().unwrap_or_default().to_string(), sites_dir: v["sites_dir"].as_str().unwrap_or_default().to_string() };
        if !layout.valid() {
            return Err("sauvegarde refusée : emplacements invalides".into());
        }
        let map = v["files"].as_object().ok_or("sauvegarde illisible")?;
        if map.len() > backup::MAX_FILES {
            return Err("sauvegarde refusée : trop de fichiers".into());
        }
        let mut files = BTreeMap::new();
        let mut total = 0usize;
        for (rel, text) in map {
            if !layout.holds(rel) {
                return Err(format!("sauvegarde refusée : chemin {}", crate::util::text::loggable(rel)));
            }
            let text = text.as_str().ok_or("sauvegarde illisible")?;
            total += text.len();
            if total > backup::MAX_BYTES {
                return Err("sauvegarde refusée : trop grande".into());
            }
            files.insert(rel.clone(), text.to_string());
        }
        Ok(Snapshot { files })
    }

    /// The files of a server's folder (two levels at most, links left out)
    pub fn read(dir: &Path) -> Snapshot {
        let mut files = BTreeMap::new();
        for (rel, p) in walk(dir) {
            if let Ok(text) = std::fs::read_to_string(&p) {
                files.insert(rel, text);
            }
        }
        Snapshot { files }
    }

    /// Makes a server's folder hold exactly these files. Nothing is written
    /// through a link: any found here (none is ever written) is taken away
    pub fn write(&self, dir: &Path) -> std::io::Result<()> {
        if is_link(dir) {
            std::fs::remove_file(dir)?;
        }
        std::fs::create_dir_all(dir)?;
        for e in std::fs::read_dir(dir)?.flatten() {
            if is_link(&e.path()) {
                std::fs::remove_file(e.path())?;
            } else if e.file_type().is_ok_and(|t| t.is_dir()) {
                for f in std::fs::read_dir(e.path())?.flatten() {
                    if is_link(&f.path()) {
                        std::fs::remove_file(f.path())?;
                    }
                }
            }
        }
        for (rel, p) in walk(dir) {
            if !self.files.contains_key(&rel) {
                std::fs::remove_file(p)?;
            }
        }
        // Folders left empty go (git does not keep them), before writing: one
        // may bear the name of a file now
        for e in std::fs::read_dir(dir)?.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                let _ = std::fs::remove_dir(e.path());
            }
        }
        for (rel, text) in &self.files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&p, text)?;
        }
        Ok(())
    }
}

fn is_link(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

/// Regular files of a folder and of its folders, by relative path
fn walk(dir: &Path) -> Vec<(String, std::path::PathBuf)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(name) = e.file_name().into_string() else { continue };
        let Ok(t) = e.file_type() else { continue };
        if t.is_file() {
            out.push((name, e.path()));
        } else if t.is_dir() {
            for f in std::fs::read_dir(e.path()).into_iter().flatten().flatten() {
                if f.file_type().is_ok_and(|t| t.is_file()) {
                    if let Ok(n) = f.file_name().into_string() {
                        out.push((format!("{name}/{n}"), f.path()));
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn agent_answers_checked() {
        let ok = json!({ "caddyfile": "Caddyfile", "sites_dir": "sites", "files": { "Caddyfile": "x", "sites/a.caddy": "y" } });
        assert_eq!(Snapshot::from_agent(&ok).unwrap().files.len(), 2);
        for bad in [
            json!({ "caddyfile": ".git", "sites_dir": "sites", "files": {} }),
            json!({ "caddyfile": "Caddyfile", "sites_dir": "../x", "files": {} }),
            json!({ "caddyfile": "Caddyfile", "sites_dir": "sites", "files": { ".git/config": "x" } }),
            json!({ "caddyfile": "Caddyfile", "sites_dir": "sites", "files": { "../other/Caddyfile": "x" } }),
            json!({ "caddyfile": "Caddyfile", "sites_dir": "sites", "files": { "sites/a.caddy": 1 } }),
        ] {
            assert!(Snapshot::from_agent(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn written_exactly() {
        let d = std::env::temp_dir().join(format!("csu-tree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut s = Snapshot::default();
        s.files.insert("Caddyfile".into(), "a".into());
        s.files.insert("sites/x.caddy".into(), "b".into());
        s.write(&d).unwrap();
        assert_eq!(Snapshot::read(&d), s);
        s.files.remove("sites/x.caddy");
        s.files.insert("snippets.caddy".into(), "c".into());
        s.write(&d).unwrap();
        assert_eq!(Snapshot::read(&d), s);
        assert!(!d.join("sites").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
