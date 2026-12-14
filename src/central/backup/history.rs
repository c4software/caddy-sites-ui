//! Reading the history of the repository: files with a history, commits,
//! a file's versions, contents, diffs and archives. Paths are relative to
//! a server's folder; a site's two files (`.caddy` and `.caddy.off`) are one.

use super::git;
use super::repo::Repo;
use super::tree::Snapshot;
use crate::domain::backup::{site_base, site_twin};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// Most commits listed
pub const MAX_LOG: usize = 500;

/// A file with a history
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct File {
    /// Its enabled name for a site
    pub file: String,
    pub versions: usize,
    /// Date of its last version (seconds)
    pub last: i64,
    /// Gone from the server's last state
    pub deleted: bool,
}

/// A commit
#[derive(Debug, Serialize)]
pub struct Entry {
    pub sha: String,
    pub date: i64,
    pub author: String,
    pub message: String,
    /// Files it changed
    pub files: Vec<String>,
    /// For one file's versions: the file was taken away by this commit
    pub deleted: bool,
    /// For one site's versions: disabled at this commit
    pub off: bool,
}

/// One commit of `git log --format=%x00%H%x1f%ct%x1f%an%x1f%s --name-status`
struct Raw {
    sha: String,
    date: i64,
    author: String,
    message: String,
    /// (status letter, path relative to the server)
    changes: Vec<(char, String)>,
}

fn parse_log(out: &str, server: &str) -> Vec<Raw> {
    let prefix = format!("{server}/");
    out.split('\0')
        .filter_map(|chunk| {
            let mut lines = chunk.lines();
            let mut head = lines.next()?.splitn(4, '\u{1f}');
            let sha = head.next()?.to_string();
            if !git::sha_ok(&sha) {
                return None;
            }
            let date = head.next()?.parse().ok()?;
            let author = head.next()?.to_string();
            let message = head.next().unwrap_or_default().to_string();
            let changes = lines
                .filter_map(|l| {
                    let (status, path) = l.split_once('\t')?;
                    Some((status.chars().next()?, path.strip_prefix(&prefix)?.to_string()))
                })
                .collect();
            Some(Raw { sha, date, author, message, changes })
        })
        .collect()
}

impl Repo {
    async fn log_raw(&self, server: &str, paths: &[String], limit: Option<usize>) -> Result<Vec<Raw>, String> {
        let n = limit.map(|n| format!("-n{n}"));
        let mut args = vec!["log", "--no-renames", "--format=%x00%H%x1f%ct%x1f%an%x1f%s", "--name-status"];
        if let Some(n) = &n {
            args.push(n);
        }
        args.push("--");
        let specs: Vec<String> = if paths.is_empty() { vec![format!("{server}/")] } else { paths.iter().map(|p| format!("{server}/{p}")).collect() };
        args.extend(specs.iter().map(String::as_str));
        // A repository with no commit yet has no history
        if self.head().await.is_none() {
            return Ok(Vec::new());
        }
        Ok(parse_log(&git::git(&self.env, &self.path, &args, git::LOCAL).await?, server))
    }

    /// The last commit, if any
    pub async fn head(&self) -> Option<String> {
        git::git(&self.env, &self.path, &["rev-parse", "--verify", "-q", "HEAD"], git::LOCAL).await.ok().map(|s| s.trim().to_string()).filter(|s| git::sha_ok(s))
    }

    /// Files of a server with a history, sites deleted since included
    pub async fn files(&self, server: &str) -> Result<Vec<File>, String> {
        let mut files: BTreeMap<String, File> = BTreeMap::new();
        for c in self.log_raw(server, &[], None).await? {
            // A commit touching both files of a site is one version
            let mut seen: Vec<String> = c.changes.iter().map(|(_, p)| site_base(p)).collect();
            seen.sort();
            seen.dedup();
            for f in seen {
                let e = files.entry(f.clone()).or_insert(File { file: f, versions: 0, last: 0, deleted: false });
                e.versions += 1;
                e.last = e.last.max(c.date);
            }
        }
        let dir = self.path.join(server);
        for f in files.values_mut() {
            let twin = site_twin(&f.file);
            f.deleted = !dir.join(&f.file).is_file() && twin.is_none_or(|t| !dir.join(t).is_file());
        }
        Ok(files.into_values().collect())
    }

    /// Commits of a server, newest first; with `path`, those of this file
    /// (and of its other state for a site)
    pub async fn log(&self, server: &str, path: Option<&str>) -> Result<Vec<Entry>, String> {
        let Some(path) = path else {
            let raw = self.log_raw(server, &[], Some(MAX_LOG)).await?;
            return Ok(raw.into_iter().map(|c| Entry { files: c.changes.into_iter().map(|(_, p)| p).collect(), sha: c.sha, date: c.date, author: c.author, message: c.message, deleted: false, off: false }).collect());
        };
        let base = site_base(path);
        let twin = site_twin(&base);
        let paths: Vec<String> = std::iter::once(base.clone()).chain(twin.clone()).collect();
        // Whole history, oldest first: whether each file is there after each commit
        let mut raw = self.log_raw(server, &paths, None).await?;
        raw.reverse();
        let mut there: HashMap<String, bool> = HashMap::new();
        let mut out = Vec::new();
        for c in raw {
            for (status, p) in &c.changes {
                there.insert(p.clone(), *status != 'D');
            }
            let on = there.get(&base).copied().unwrap_or(false);
            let off = twin.as_ref().is_some_and(|t| there.get(t).copied().unwrap_or(false));
            out.push(Entry { files: c.changes.into_iter().map(|(_, p)| p).collect(), sha: c.sha, date: c.date, author: c.author, message: c.message, deleted: !on && !off, off: off && !on });
        }
        out.reverse();
        out.truncate(MAX_LOG);
        Ok(out)
    }

    /// A file at a commit: (its path, enabled or not for a site, its text)
    pub async fn file_at(&self, server: &str, sha: &str, path: &str) -> Result<Option<(String, String)>, String> {
        let base = site_base(path);
        for p in std::iter::once(base.clone()).chain(site_twin(&base)) {
            let spec = format!("{sha}:{server}/{p}");
            if let Ok(b) = git::git_raw(&self.env, &self.path, &["cat-file", "blob", &spec], None, git::LOCAL).await {
                return Ok(Some((p, String::from_utf8_lossy(&b).into_owned())));
            }
        }
        // Not there at that commit; but the commit must exist
        self.commit_exists(sha).await?;
        Ok(None)
    }

    async fn commit_exists(&self, sha: &str) -> Result<(), String> {
        let spec = format!("{sha}^{{commit}}");
        git::git(&self.env, &self.path, &["cat-file", "-e", &spec], git::LOCAL).await.map(|_| ()).map_err(|_| "version inconnue".to_string())
    }

    /// A server's files at a commit
    pub async fn snapshot_at(&self, server: &str, sha: &str) -> Result<Snapshot, String> {
        self.commit_exists(sha).await?;
        let prefix = format!("{server}/");
        let list = git::git(&self.env, &self.path, &["ls-tree", "-r", "--name-only", sha, "--", &prefix], git::LOCAL).await?;
        let names: Vec<&str> = list.lines().filter(|l| l.starts_with(&prefix)).collect();
        let mut files = BTreeMap::new();
        if names.is_empty() {
            return Ok(Snapshot { files });
        }
        let input = names.iter().fold(String::new(), |mut all, n| {
            all += sha;
            all.push(':');
            all += n;
            all.push('\n');
            all
        });
        let out = git::git_raw(&self.env, &self.path, &["cat-file", "--batch"], Some(input.into_bytes()), git::LOCAL).await?;
        // « <oid> blob <size>\n<content>\n » for each, in order
        let mut rest = out.as_slice();
        for n in names {
            let nl = rest.iter().position(|&b| b == b'\n').ok_or("lecture de la version interrompue")?;
            let head = String::from_utf8_lossy(&rest[..nl]).into_owned();
            let size: usize = head.rsplit(' ').next().and_then(|s| s.parse().ok()).ok_or_else(|| format!("objet illisible : {head}"))?;
            let body = rest.get(nl + 1..nl + 1 + size).ok_or("lecture de la version interrompue")?;
            files.insert(n[prefix.len()..].to_string(), String::from_utf8_lossy(body).into_owned());
            rest = rest.get(nl + 2 + size..).unwrap_or_default();
        }
        Ok(Snapshot { files })
    }

    /// What a commit changed in a server's folder (or in one file), as a patch
    pub async fn diff_commit(&self, server: &str, sha: &str, path: Option<&str>) -> Result<String, String> {
        self.commit_exists(sha).await?;
        let relative = format!("--relative={server}/");
        let specs: Vec<String> = match path {
            None => vec![format!("{server}/")],
            Some(p) => {
                let base = site_base(p);
                std::iter::once(base.clone()).chain(site_twin(&base)).map(|p| format!("{server}/{p}")).collect()
            }
        };
        let mut args = vec!["show", "--format=", "--no-color", "--no-ext-diff", "--no-renames", &relative, sha, "--"];
        args.extend(specs.iter().map(String::as_str));
        git::git(&self.env, &self.path, &args, git::LOCAL).await
    }

    /// A server's folder at a commit, as `conf/…` in a .tar.gz
    pub async fn archive(&self, server: &str, sha: &str) -> Result<Vec<u8>, String> {
        self.commit_exists(sha).await?;
        let tree = format!("{sha}:{server}");
        git::git_raw(&self.env, &self.path, &["archive", "--format=tar.gz", "--prefix=conf/", &tree], None, git::LOCAL).await
    }
}

/// A unified diff between two texts
pub fn diff(old: &str, new: &str, old_name: &str, new_name: &str) -> String {
    similar::TextDiff::from_lines(old, new).unified_diff().context_radius(3).header(old_name, new_name).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_parsed() {
        let sha = "a".repeat(40);
        let out = format!("\0{sha}\u{1f}12\u{1f}élise\u{1f}PUT sites/x\u{1f}extra\n\nM\tsrv/sites/x.caddy\nD\tother/Caddyfile\n\0bad\u{1f}1\u{1f}x\u{1f}y\n");
        let raw = parse_log(&out, "srv");
        assert_eq!(raw.len(), 1);
        assert_eq!((raw[0].date, raw[0].author.as_str(), raw[0].message.as_str()), (12, "élise", "PUT sites/x\u{1f}extra"));
        assert_eq!(raw[0].changes, [('M', "sites/x.caddy".to_string())]);
    }
}
