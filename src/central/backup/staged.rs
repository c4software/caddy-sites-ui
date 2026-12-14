//! A token and an authority given with a test or a setting of the forge:
//! written apart (0600), in place of those in use only once the setting is
//! kept, taken away otherwise (the request given up included)

use std::path::{Path, PathBuf};

pub struct Staged {
    /// Token file git is given
    pub token: PathBuf,
    /// Authority git is given
    pub ca: Option<PathBuf>,
    /// Files written here, taken away unless kept: (written, in place of)
    made: Vec<(PathBuf, PathBuf)>,
    /// In use, to be taken away when kept (an empty value asked)
    cleared: Vec<PathBuf>,
    /// The certificate a test pinned for this forge (`ca.pinned.pem`): in
    /// place of the authority in use only when a setting is kept
    pinned: Option<(PathBuf, PathBuf)>,
}

/// File of the certificate pinned after a test, until a setting is kept
pub const PINNED: &str = "ca.pinned.pem";
/// The forge (`host:port`) it was pinned for
pub const PINNED_FOR: &str = "ca.pinned.host";

/// The forge a certificate is pinned for, waiting for its setting
pub fn pinned_for(dir: &Path) -> Option<String> {
    dir.join(PINNED).is_file().then(|| std::fs::read_to_string(dir.join(PINNED_FOR)).ok()).flatten()
}

impl Staged {
    /// `token`, `ca`: absent kept, empty taken away. `tag` names the files:
    /// one per setting kept (under the backups' lock), one per test.
    /// `authority`: the forge's (`host:port`), for a certificate pinned for it
    pub fn new(dir: &Path, token: Option<&str>, ca: Option<&str>, tag: &str, authority: &str) -> std::io::Result<Staged> {
        let pinned = dir.join(PINNED);
        let mut st = Staged { token: dir.join("token"), ca: Some(dir.join("ca.pem")).filter(|p| p.is_file()), made: Vec::new(), cleared: Vec::new(), pinned: None };
        match pinned_for(dir) {
            Some(host) if !authority.is_empty() && host == authority => {
                st.ca = Some(pinned.clone());
                st.pinned = Some((pinned.clone(), dir.join("ca.pem")));
            }
            // Pinned for another forge: dropped when a setting is kept
            _ => st.cleared.push(pinned.clone()),
        }
        st.cleared.push(dir.join(PINNED_FOR));
        if let Some(t) = token {
            let p = dir.join(format!("token.{tag}"));
            let _ = std::fs::remove_file(&p);
            if t.trim().is_empty() {
                st.cleared.push(dir.join("token"));
            } else {
                st.made.push((p.clone(), dir.join("token")));
                crate::util::fs::write_private(&p, t.trim())?;
            }
            st.token = p;
        }
        if let Some(text) = ca {
            // An authority given replaces the certificate pinned too
            st.ca = None;
            if st.pinned.take().is_some() {
                st.cleared.push(pinned);
            }

            if text.trim().is_empty() {
                st.cleared.push(dir.join("ca.pem"));
            } else {
                let p = dir.join(format!("ca.{tag}.pem"));
                st.made.push((p.clone(), dir.join("ca.pem")));
                crate::util::fs::write_private(&p, text)?;
                st.ca = Some(p);
            }
        }
        Ok(st)
    }

    /// The repository with these settings and these secrets
    pub fn repo(&self, b: &super::Backup, s: &super::Settings) -> super::repo::Repo {
        let mut repo = b.repo_for(s);
        repo.env.token.clone_from(&self.token);
        repo.env.ca.clone_from(&self.ca);
        repo
    }

    /// In place of those in use
    pub fn keep(&mut self) -> std::io::Result<()> {
        // Each one forgotten once in place: those left are taken away by Drop
        while let Some((new, to)) = self.made.last() {
            std::fs::rename(new, to)?;
            self.made.pop();
        }
        // Last: a failure above leaves the authority in use as it was
        if let Some((pinned, to)) = self.pinned.take() {
            if let Err(e) = std::fs::rename(pinned, to) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
        }
        for p in std::mem::take(&mut self.cleared) {
            if let Err(e) = std::fs::remove_file(&p) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        for (new, _) in &self.made {
            let _ = std::fs::remove_file(new);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_or_taken_away() {
        let d = std::env::temp_dir().join(format!("csu-staged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("token"), "old").unwrap();
        std::fs::write(d.join("ca.pem"), "old ca").unwrap();
        // A test: its own files, gone after; those in use untouched
        let t = Staged::new(&d, Some("try"), Some(""), "test1", "").unwrap();
        assert!(t.token.file_name().unwrap().to_string_lossy().starts_with("token.test") && t.ca.is_none());
        let tmp = t.token.clone();
        drop(t);
        assert!(!tmp.exists());
        assert_eq!(std::fs::read_to_string(d.join("token")).unwrap(), "old");
        // Kept: in place; an empty authority takes the old one away
        let mut k = Staged::new(&d, Some("new"), Some(""), "new", "").unwrap();
        k.keep().unwrap();
        drop(k);
        assert_eq!(std::fs::read_to_string(d.join("token")).unwrap(), "new");
        assert!(!d.join("ca.pem").exists() && !d.join("token.new").exists());
        // Absent: those in use given as they are
        let same = Staged::new(&d, None, None, "new", "").unwrap();
        assert_eq!(same.token, d.join("token"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
