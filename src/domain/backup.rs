//! What a backup of a server holds: the files needed to rebuild its
//! configuration directory, known by their path relative to it. The same
//! rules say which paths an agent may give (backup) and take (restore).

use std::path::{Path, PathBuf};

/// Most files in a backup, and most bytes in all
pub const MAX_FILES: usize = 5000;
pub const MAX_BYTES: usize = 16 << 20;

/// Where the files are, relative to the configuration directory: the
/// Caddyfile and the sites directory, one plain name each
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub caddyfile: String,
    pub sites_dir: String,
}

/// A plain name: one segment, not hidden, nothing a path or a shell would read
pub fn plain(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\\']) && !name.chars().any(char::is_control)
}

impl Layout {
    /// The layout of a configuration, when both are plain names inside it
    pub fn of(conf_dir: &Path, caddyfile: &Path, sites_dir: &Path) -> Option<Layout> {
        let name = |p: &Path| p.strip_prefix(conf_dir).ok().and_then(|r| r.to_str()).filter(|r| plain(r)).map(str::to_string);
        let l = Layout { caddyfile: name(caddyfile)?, sites_dir: name(sites_dir)? };
        (l.caddyfile != l.sites_dir).then_some(l)
    }

    /// Checks a layout given by an agent
    pub fn valid(&self) -> bool {
        plain(&self.caddyfile) && plain(&self.sites_dir) && self.caddyfile != self.sites_dir
    }

    /// Whether a relative path is one a backup holds: the Caddyfile, a
    /// `*.caddy` next to it (snippets, relayed ports), the settings, or a
    /// site file
    pub fn holds(&self, rel: &str) -> bool {
        match rel.split_once('/') {
            None => plain(rel) && (rel == self.caddyfile || rel == super::settings::FILE || (rel.ends_with(".caddy") && rel != ".caddy")),
            Some((dir, file)) => dir == self.sites_dir && plain(file) && site_name(file).is_some(),
        }
    }

    /// The other file of the same site: `sites/a.caddy` ⇄ `sites/a.caddy.off`
    pub fn twin(&self, rel: &str) -> Option<String> {
        let (dir, _) = rel.split_once('/')?;
        if dir != self.sites_dir {
            return None;
        }
        site_twin(rel)
    }
}

/// A path a backup may hold, whatever the layout: one or two plain names
pub fn rel_ok(rel: &str) -> bool {
    match rel.split_once('/') {
        None => plain(rel),
        Some((dir, file)) => plain(dir) && plain(file),
    }
}

/// The other file of a site in any folder (the history does not know the
/// layout a commit was made with): `d/a.caddy` ⇄ `d/a.caddy.off`
pub fn site_twin(rel: &str) -> Option<String> {
    let (dir, file) = rel.split_once('/')?;
    if !plain(dir) || !plain(file) {
        return None;
    }
    let other = match file.strip_suffix(super::sites::DISABLED_EXT) {
        Some(name) => format!("{name}{}", super::sites::ENABLED_EXT),
        None => format!("{file}.off"),
    };
    site_name(file).map(|_| format!("{dir}/{other}"))
}

/// The enabled name of a site file (`d/a.caddy.off` → `d/a.caddy`), any other path as is
pub fn site_base(rel: &str) -> String {
    match rel.strip_suffix(".off") {
        Some(b) if site_twin(rel).is_some() => b.to_string(),
        _ => rel.to_string(),
    }
}

/// Name of a site file, enabled or not
fn site_name(file: &str) -> Option<&str> {
    file.strip_suffix(super::sites::DISABLED_EXT).or_else(|| file.strip_suffix(super::sites::ENABLED_EXT)).filter(|n| !n.is_empty())
}

/// The files of a backup, as found: (relative path, path). Links are left
/// out: what they point to is not the configuration's own
pub fn inventory(conf_dir: &Path, layout: &Layout) -> Vec<(String, PathBuf)> {
    let regular = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file());
    let names = |dir: &Path| -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
        v.sort();
        v
    };
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for name in names(conf_dir) {
        let p = conf_dir.join(&name);
        if layout.holds(&name) && regular(&p) {
            out.push((name, p));
        }
    }
    let sites = conf_dir.join(&layout.sites_dir);
    if std::fs::symlink_metadata(&sites).is_ok_and(|m| m.is_dir()) {
        for name in names(&sites) {
            let rel = format!("{}/{name}", layout.sites_dir);
            let p = sites.join(&name);
            if layout.holds(&rel) && regular(&p) {
                out.push((rel, p));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        Layout { caddyfile: "Caddyfile".into(), sites_dir: "sites".into() }
    }

    #[test]
    fn paths_held() {
        let l = layout();
        for ok in ["Caddyfile", "snippets.caddy", "layer4.caddy", "caddy-sites-ui.json", "sites/app.caddy", "sites/app.caddy.off"] {
            assert!(l.holds(ok), "{ok}");
        }
        for no in ["", ".caddy", "sites/.caddy", "sites/.x.caddy", ".git/config", "sites/a/b.caddy", "../x.caddy", "sites/../x.caddy", "x/a.caddy", "notes.txt", "sites/a.txt", "a\\b.caddy", "a\n.caddy", "sites", "Caddyfile/x"] {
            assert!(!l.holds(no), "{no:?}");
        }
        assert_eq!(l.twin("sites/a.caddy").as_deref(), Some("sites/a.caddy.off"));
        assert_eq!(l.twin("sites/a.caddy.off").as_deref(), Some("sites/a.caddy"));
        assert_eq!(l.twin("snippets.caddy"), None);
        assert_eq!((l.twin("sites/../a.caddy"), l.twin("sites/.a.caddy")), (None, None));
    }

    #[test]
    fn inventory_without_links() {
        let d = std::env::temp_dir().join(format!("csu-backup-inv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sites")).unwrap();
        for f in ["Caddyfile", "snippets.caddy", "layer4.caddy", "caddy-sites-ui.json", "notes.txt", "sites/a.caddy", "sites/b.caddy.off", "sites/c.txt"] {
            std::fs::write(d.join(f), f).unwrap();
        }
        std::os::unix::fs::symlink("/etc/hostname", d.join("sites/link.caddy")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", d.join("other.caddy")).unwrap();
        let l = Layout::of(&d, &d.join("Caddyfile"), &d.join("sites")).unwrap();
        let got: Vec<String> = inventory(&d, &l).into_iter().map(|(r, _)| r).collect();
        assert_eq!(got, ["Caddyfile", "caddy-sites-ui.json", "layer4.caddy", "snippets.caddy", "sites/a.caddy", "sites/b.caddy.off"]);
        assert!(Layout::of(&d, Path::new("/elsewhere/Caddyfile"), &d.join("sites")).is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
