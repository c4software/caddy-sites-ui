//! The repository of the backups: one folder per server, a commit per
//! change, pushed to the forge when one is set. Every function here runs
//! under the backups' git lock.

use super::git::{self, Env};
use super::tree::Snapshot;
use std::path::{Path, PathBuf};

/// Who made a change, as its commit names them
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Author {
    pub name: String,
    /// Empty: the address of the settings
    pub email: String,
}

impl Author {
    pub fn named(name: &str) -> Author {
        Author { name: name.to_string(), email: String::new() }
    }

    /// The user of a request: their full name if the login provider gave one,
    /// else their login; their verified e-mail
    pub fn of(u: &crate::http::protocol::User) -> Author {
        // A full name that is nothing once cleaned: the login
        let name = clean_name(&u.full).unwrap_or_else(|| u.name.clone());
        Author { name, email: u.email.clone() }
    }
}

/// The `*.lock` files under a folder of refs
fn remove_locks(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            remove_locks(&p);
        } else if p.extension().is_some_and(|x| x == "lock") {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub struct Repo {
    pub path: PathBuf,
    pub env: Env,
    pub branch: String,
    /// Committer, and author of what no one in particular did
    pub name: String,
    pub email: String,
}

/// Author of a commit, as git takes it: no angle bracket nor control
/// character, nor what git strips at its ends (a name of those alone fails)
pub fn author_name(n: &str) -> String {
    clean_name(n).unwrap_or_else(|| "inconnu".into())
}

fn clean_name(n: &str) -> Option<String> {
    let n: String = n.chars().filter(|c| !c.is_control() && !matches!(c, '<' | '>')).take(100).collect();
    let n = n.trim_matches(|c: char| c.is_whitespace() || ".,:;\"\\'".contains(c));
    (!n.is_empty()).then(|| n.to_string())
}

impl Repo {
    async fn git(&self, args: &[&str]) -> git::Out {
        git::git(&self.env, &self.path, args, git::LOCAL).await
    }

    /// The repository, made if missing; what an interrupted command left cleared
    pub async fn ready(&self) -> Result<(), String> {
        let parent = self.path.parent().ok_or("dossier des sauvegardes invalide")?;
        // Key, token and configurations: for this user only
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        }
        // An exchange with a clone that was cut: `repo.old` is the repository
        let old = parent.join("repo.old");
        if old.exists() && !self.path.exists() {
            std::fs::rename(&old, &self.path).map_err(|e| e.to_string())?;
        }
        let _ = std::fs::remove_dir_all(old);
        let _ = std::fs::remove_dir_all(parent.join("repo.tmp"));
        if !self.path.join(".git").is_dir() {
            std::fs::create_dir_all(&self.path).map_err(|e| e.to_string())?;
            self.git(&["init", "-q", "-b", &self.branch]).await?;
        }
        // Locks of a git command killed, and secrets of a test or setting cut
        for lock in ["index.lock", "HEAD.lock", "packed-refs.lock", "config.lock"] {
            let _ = std::fs::remove_file(self.path.join(".git").join(lock));
        }
        remove_locks(&self.path.join(".git/refs"));
        for e in std::fs::read_dir(parent).map_err(|e| e.to_string())?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let staged = (name.starts_with("token.") || (name.starts_with("ca.") && name.ends_with(".pem") && name != "ca.pem")) && name != super::staged::PINNED;
            if staged {
                let _ = std::fs::remove_file(e.path());
            }
        }
        if self.path.join(".git/rebase-merge").exists() || self.path.join(".git/rebase-apply").exists() {
            let _ = self.git(&["rebase", "--abort"]).await;
        }
        // Files written but not committed (stopped in between): the next read
        // of each server writes them again, and commits them where they belong
        if self.git(&["rev-parse", "--verify", "-q", "HEAD"]).await.is_ok() {
            self.git(&["reset", "-q", "--hard", "HEAD"]).await?;
        } else {
            // No commit yet: what was added goes with the index
            let _ = std::fs::remove_file(self.path.join(".git/index"));
        }
        self.git(&["clean", "-q", "-fd"]).await?;
        Ok(())
    }

    /// Whether the server has a commit yet
    pub async fn known(&self, server: &str) -> bool {
        self.git(&["log", "-1", "--format=%H", "--", server]).await.is_ok_and(|o| !o.trim().is_empty())
    }

    /// Whether the server's folder holds these files now
    pub fn same(&self, server: &str, s: &Snapshot) -> bool {
        Snapshot::read(&self.path.join(server)) == *s
    }

    /// Writes a server's files and commits them, if anything changed; whether
    /// a commit was made
    pub async fn commit(&self, server: &str, s: &Snapshot, author: &Author, message: &str) -> Result<bool, String> {
        s.write(&self.path.join(server)).map_err(|e| format!("écriture de {server} : {e}"))?;
        self.git(&["add", "-A", "--", server]).await?;
        if self.git(&["status", "--porcelain", "--", server]).await?.trim().is_empty() {
            return Ok(false);
        }
        let email = if super::settings::email_ok(&author.email) { &author.email } else { &self.email };
        let who = format!("{} <{email}>", author_name(&author.name));
        let me = (format!("user.name={}", author_name(&self.name)), format!("user.email={}", self.email));
        let message = message.replace('\0', "");
        self.git(&["-c", &me.0, "-c", &me.1, "commit", "-q", "--no-verify", "--author", &who, "-m", &message, "--", server]).await?;
        Ok(true)
    }

    /// Sets the forge (none: the remote is taken away)
    pub async fn set_remote(&self, url: &str) -> Result<(), String> {
        let has = self.git(&["remote"]).await?.lines().any(|l| l == "origin");
        if has {
            let now = self.git(&["remote", "get-url", "origin"]).await.unwrap_or_default();
            if now.trim() == url {
                return Ok(());
            }
            // Taken away with what was known of it (another forge: nothing pushed there yet)
            self.git(&["remote", "remove", "origin"]).await?;
        }
        if url.is_empty() {
            return Ok(());
        }
        self.git(&["remote", "add", "--", "origin", url]).await.map(|_| ())
    }

    /// Whether the branch exists on a forge (not set as the remote yet)
    pub async fn remote_has_branch(&self, url: &str) -> Result<bool, String> {
        let r = format!("refs/heads/{}", self.branch);
        // Outside the repository: it may be being swapped for a clone
        let out = git::git(&self.env, &self.env.dir, &["ls-remote", "--heads", "--", url, &r], git::NETWORK).await?;
        Ok(!out.trim().is_empty())
    }

    /// The commits not on the forge yet (all of them, when it has none)
    async fn unpushed_range(&self) -> String {
        let tracked = format!("refs/remotes/origin/{}", self.branch);
        if self.git(&["rev-parse", "--verify", "-q", &tracked]).await.is_ok() {
            format!("{tracked}..HEAD")
        } else {
            "HEAD".into()
        }
    }

    /// Commits not on the forge yet
    pub async fn unpushed(&self) -> u64 {
        let range = self.unpushed_range().await;
        self.git(&["rev-list", "--count", &range]).await.ok().and_then(|o| o.trim().parse().ok()).unwrap_or(0)
    }

    /// When the oldest commit not on the forge yet was made (none: all pushed)
    pub async fn oldest_unpushed(&self) -> Option<i64> {
        self.head().await?;
        let range = self.unpushed_range().await;
        let out = self.git(&["log", "--reverse", "--format=%ct", &range]).await.ok()?;
        out.lines().next()?.trim().parse().ok()
    }

    /// The local branch named as set (a repository made before the forge
    /// was), with or without a commit yet
    pub async fn name_branch(&self) -> Result<(), String> {
        let r = format!("refs/heads/{}", self.branch);
        if self.head().await.is_some() {
            let now = self.git(&["symbolic-ref", "--short", "HEAD"]).await?;
            if now.trim() == self.branch {
                return Ok(());
            }
            self.git(&["branch", "-M", "--", &self.branch]).await.map(|_| ())
        } else {
            self.git(&["symbolic-ref", "HEAD", &r]).await.map(|_| ())
        }
    }

    /// Commits of this repository
    pub async fn commits(&self) -> u64 {
        if self.head().await.is_none() {
            return 0;
        }
        self.git(&["rev-list", "--count", "HEAD"]).await.ok().and_then(|o| o.trim().parse().ok()).unwrap_or(0)
    }

    /// Pushes, never forced. Err(true, why): refused, the forge has commits
    /// this repository has not (a hook or a protected branch is another error)
    pub async fn push(&self) -> Result<(), (bool, String)> {
        if self.git(&["rev-parse", "--verify", "-q", "HEAD"]).await.is_err() {
            return Ok(());
        }
        let to = format!("HEAD:refs/heads/{}", self.branch);
        let out = git::git_both(&self.env, &self.path, &["push", "--porcelain", "origin", &to], git::NETWORK).await;
        match out {
            Ok(_) => {
                // The forge's state as known here
                let tracked = format!("refs/remotes/origin/{}", self.branch);
                let _ = self.git(&["update-ref", &tracked, "HEAD"]).await;
                Ok(())
            }
            Err((porcelain, e)) => {
                // « !<tab>HEAD:refs/heads/main<tab>[rejected] (fetch first | non-fast-forward) »;
                // « [remote rejected] » is the forge's refusal, not a divergence
                let refused = porcelain.lines().any(|l| l.starts_with('!') && l.contains("\t[rejected] (") && (l.ends_with("(fetch first)") || l.ends_with("(non-fast-forward)")));
                // The forge's refusal (« [remote rejected] ») is on stdout: kept with the error
                let more: Vec<&str> = porcelain.lines().filter(|l| l.starts_with('!') && !e.contains(*l)).collect();
                Err((refused, if more.is_empty() { e } else { format!("{e}\n{}", more.join("\n")) }))
            }
        }
    }

    /// Takes the forge's commits, ours put on top; a conflict leaves all as it was
    pub async fn catch_up(&self) -> Result<(), String> {
        let from = format!("+refs/heads/{0}:refs/remotes/origin/{0}", self.branch);
        git::git(&self.env, &self.path, &["fetch", "-q", "origin", &from], git::NETWORK).await?;
        let onto = format!("refs/remotes/origin/{}", self.branch);
        let me = (format!("user.name={}", author_name(&self.name)), format!("user.email={}", self.email));
        if let Err(e) = self.git(&["-c", &me.0, "-c", &me.1, "rebase", "-q", &onto]).await {
            let _ = self.git(&["rebase", "--abort"]).await;
            return Err(format!("conflit avec la forge, rien n'a changé : {e}"));
        }
        Ok(())
    }

    /// The forge's repository in place of this one (a clone, swapped in only
    /// when it succeeded)
    pub async fn adopt(&self, url: &str) -> Result<(), String> {
        let parent = self.path.parent().ok_or("dossier des sauvegardes invalide")?;
        let (tmp, old) = (parent.join("repo.tmp"), parent.join("repo.old"));
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_dir_all(&old);
        git::git(&self.env, parent, &["clone", "-q", "-b", &self.branch, "--", url, "repo.tmp"], git::NETWORK).await?;
        swap(&self.path, &tmp, &old)
    }
}

/// `tmp` becomes `path` (renaming onto a folder that is not empty fails: in three steps)
fn swap(path: &Path, tmp: &Path, old: &Path) -> Result<(), String> {
    if path.exists() {
        std::fs::rename(path, old).map_err(|e| e.to_string())?;
    }
    if let Err(e) = std::fs::rename(tmp, path) {
        let _ = std::fs::rename(old, path);
        return Err(e.to_string());
    }
    let _ = std::fs::remove_dir_all(old);
    Ok(())
}
