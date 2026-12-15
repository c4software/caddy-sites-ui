//! `CrowdSec`'s files, mounted read only in the agent (`CROWDSEC_CONFIG_DIR`):
//! `appsec-rules/`, `appsec-configs/` and `scenarios/` hold links into `hub/`
//! (absolute paths of `CrowdSec`'s own container), or local files;
//! `acquis.yaml` (and `acquis.d/`) says which `AppSec` configurations run.
//!
//! A link is not followed: the part after `/hub/` is read again under this
//! directory's `hub/`, so the mount point does not matter and nothing
//! outside it is read. Its credentials (`*_credentials.yaml`) are never read.

use crate::domain::crowdsec::hub::{self, Config, Kind, Rule};
use serde::Serialize;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Files read at most in a directory, and bytes of each
const MAX_FILES: usize = 2000;
const MAX_SIZE: u64 = 256 * 1024;

/// Why the rules cannot be listed (a code the page acts on)
#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// None of the directories expected is there: not mounted
    Missing,
    /// There, but the agent may not read it (the hub's files are root's, mode 600)
    Unreadable,
}

/// What `CrowdSec` has installed and runs
#[derive(Serialize, Debug, Default)]
pub struct Installed {
    pub configs: Vec<Config>,
    pub rules: Vec<Rule>,
    /// Files that could not be read or understood
    pub skipped: usize,
}

/// One installed file: its text, and whether it is a local one
struct Item {
    text: String,
    local: bool,
}

/// The three directories, or `Missing` when none is there (not mounted)
fn mounted(dir: &Path) -> Result<[PathBuf; 3], Problem> {
    let dirs = ["appsec-rules", "appsec-configs", "scenarios"].map(|d| dir.join(d));
    if dirs.iter().all(|d| !d.is_dir()) {
        return Err(Problem::Missing);
    }
    Ok(dirs)
}

/// Everything installed: rules, scenarios, configurations, and which run
pub fn installed(dir: &Path) -> Result<Installed, Problem> {
    let dirs = mounted(dir)?;
    let mut out = Installed::default();
    let mut denied = false;
    let mut each = |sub: &Path, f: &mut dyn FnMut(Item)| match items(dir, sub) {
        Ok((list, skipped)) => {
            out.skipped += skipped;
            list.into_iter().for_each(f);
        }
        Err(Problem::Unreadable) => denied = true,
        Err(Problem::Missing) => {}
    };
    let mut rules = Vec::new();
    let mut configs = Vec::new();
    each(&dirs[0], &mut |i| rules.extend(hub::rules_of(Kind::Appsec, &i.text, i.local)));
    each(&dirs[2], &mut |i| rules.extend(hub::rules_of(Kind::Scenario, &i.text, i.local)));
    each(&dirs[1], &mut |i| configs.extend(hub::config_of(&i.text)));
    if denied && rules.is_empty() && configs.is_empty() {
        return Err(Problem::Unreadable);
    }
    let running = running(dir);
    hub::resolve(&mut rules, &mut configs, &running);
    rules.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    configs.sort_by(|a, b| b.loaded.cmp(&a.loaded).then_with(|| a.name.cmp(&b.name)));
    out.rules = rules;
    out.configs = configs;
    Ok(out)
}

/// One rule or scenario, as the list says it runs, and its text as written
/// (`None`: not installed). Its directory's files are read one at a time
/// until it is found; the configurations only for an `AppSec` rule.
pub fn rule(dir: &Path, kind: Kind, name: &str) -> Result<Option<(Rule, String)>, Problem> {
    let dirs = mounted(dir)?;
    let sub = match kind {
        Kind::Appsec => &dirs[0],
        Kind::Scenario => &dirs[2],
    };
    let paths = match paths(sub) {
        Ok(p) => p,
        Err(Problem::Missing) => return Ok(None),
        Err(e) => return Err(e),
    };
    let root = hub_root(dir);
    let (mut read, mut denied, mut found) = (0, 0, None);
    for p in &paths {
        match item(root.as_deref(), p) {
            Ok(i) => {
                read += 1;
                if let Some(r) = hub::rules_of(kind, &i.text, i.local).into_iter().find(|r| r.name == name) {
                    found = Some((r, i.text));
                    break;
                }
            }
            Err(Problem::Unreadable) => denied += 1,
            Err(Problem::Missing) => {}
        }
    }
    let Some((mut r, text)) = found else {
        // As `items`: nothing read and something refused, the agent may not read them
        return if read == 0 && denied > 0 { Err(Problem::Unreadable) } else { Ok(None) };
    };
    if kind == Kind::Appsec {
        let mut configs: Vec<Config> = items(dir, &dirs[1]).map_or_else(|_| Vec::new(), |(l, _)| l.iter().filter_map(|i| hub::config_of(&i.text)).collect());
        hub::resolve(std::slice::from_mut(&mut r), &mut configs, &running(dir));
    }
    Ok(Some((r, text)))
}

/// The `AppSec` configurations `acquis.yaml` and `acquis.d/` run
fn running(dir: &Path) -> Vec<String> {
    let mut files = vec![dir.join("acquis.yaml")];
    if let Ok(more) = paths(&dir.join("acquis.d")) {
        files.extend(more);
    }
    files.iter().filter_map(|f| read_capped(f).ok()).flat_map(|t| hub::acquis_configs(&t)).collect()
}

/// The YAML files of a directory, sorted (its first entries only)
fn paths(sub: &Path) -> Result<Vec<PathBuf>, Problem> {
    let rd = match fs::read_dir(sub) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(Problem::Unreadable),
        Err(_) => return Err(Problem::Missing),
    };
    let mut paths: Vec<PathBuf> = rd.take(MAX_FILES).flatten().map(|e| e.path()).filter(|p| yaml(p)).collect();
    paths.sort();
    Ok(paths)
}

/// The hub, every link of its path resolved
fn hub_root(dir: &Path) -> Option<PathBuf> {
    fs::canonicalize(dir.join("hub")).ok()
}

/// The files of a directory: (read, skipped)
fn items(dir: &Path, sub: &Path) -> Result<(Vec<Item>, usize), Problem> {
    let paths = paths(sub)?;
    let root = hub_root(dir);
    let (mut out, mut skipped, mut denied) = (Vec::new(), 0, 0);
    for p in &paths {
        match item(root.as_deref(), p) {
            Ok(i) => out.push(i),
            Err(Problem::Unreadable) => denied += 1,
            Err(Problem::Missing) => skipped += 1,
        }
    }
    // Every file refused: the agent may not read them (not root)
    if out.is_empty() && denied > 0 {
        return Err(Problem::Unreadable);
    }
    Ok((out, skipped + denied))
}

/// A YAML file, and not one of `CrowdSec`'s credentials
fn yaml(p: &Path) -> bool {
    let name = p.file_name().map_or_else(String::new, |n| n.to_string_lossy().to_lowercase());
    (name.ends_with(".yaml") || name.ends_with(".yml")) && !name.contains("credentials")
}

/// One installed file: a link into the hub (`root`), read there, or a local file
fn item(root: Option<&Path>, entry: &Path) -> Result<Item, Problem> {
    let meta = fs::symlink_metadata(entry).map_err(|_| Problem::Missing)?;
    if meta.file_type().is_symlink() {
        let root = root.ok_or(Problem::Missing)?;
        let target = fs::read_link(entry).map_err(|_| Problem::Missing)?;
        let target = target.to_string_lossy();
        let rest = target.split_once("/hub/").map(|(_, r)| r).ok_or(Problem::Missing)?;
        let rel = Path::new(rest);
        if rest.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(Problem::Missing);
        }
        // Still inside the hub once every link of the way is resolved
        let real = fs::canonicalize(root.join(rel)).map_err(|_| Problem::Missing)?;
        if !real.starts_with(root) || !yaml(&real) {
            return Err(Problem::Missing);
        }
        Ok(Item { text: read_capped(&real)?, local: false })
    } else if meta.is_file() {
        Ok(Item { text: read_capped(entry)?, local: true })
    } else {
        Err(Problem::Missing)
    }
}

/// A regular file's text: never through a link (one put there since it was
/// checked), never waiting on a FIFO, at most `MAX_SIZE`
fn read_capped(p: &Path) -> Result<String, Problem> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| if e.kind() == std::io::ErrorKind::PermissionDenied { Problem::Unreadable } else { Problem::Missing })?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err(Problem::Missing);
    }
    let mut buf = Vec::new();
    f.take(MAX_SIZE + 1).read_to_end(&mut buf).map_err(|_| Problem::Missing)?;
    if buf.len() as u64 > MAX_SIZE {
        return Err(Problem::Missing);
    }
    String::from_utf8(buf).map_err(|_| Problem::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::crowdsec::hub::Mode;
    use std::os::unix::fs::symlink;

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("csu-hub-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for s in ["hub/appsec-rules/crowdsecurity", "hub/appsec-configs/crowdsecurity", "hub/scenarios/crowdsecurity", "appsec-rules", "appsec-configs", "scenarios"] {
            fs::create_dir_all(d.join(s)).unwrap();
        }
        let w = |p: &str, t: &str| fs::write(d.join(p), t).unwrap();
        w("hub/appsec-rules/crowdsecurity/vpatch-env-access.yaml", "name: crowdsecurity/vpatch-env-access\ndescription: \"Detect access to .env files\"\nlabels:\n  label: \"Environment File - Exposure\"\n");
        w("hub/appsec-rules/crowdsecurity/experimental-a.yaml", "name: crowdsecurity/experimental-a\n");
        w("hub/appsec-configs/crowdsecurity/appsec-default.yaml", "name: crowdsecurity/appsec-default\ninband_rules:\n - crowdsecurity/vpatch-*\noutofband_rules:\n - crowdsecurity/experimental-*\n");
        w("hub/scenarios/crowdsecurity/http-probing.yaml", "type: leaky\nname: crowdsecurity/http-probing\ncapacity: 10\nlabels:\n  remediation: true\n");
        // Links as CrowdSec writes them: absolute paths of its own container
        for (l, t) in [
            ("appsec-rules/vpatch-env-access.yaml", "/etc/crowdsec/hub/appsec-rules/crowdsecurity/vpatch-env-access.yaml"),
            ("appsec-rules/experimental-a.yaml", "/etc/crowdsec/hub/appsec-rules/crowdsecurity/experimental-a.yaml"),
            ("appsec-configs/appsec-default.yaml", "/etc/crowdsec/hub/appsec-configs/crowdsecurity/appsec-default.yaml"),
            ("scenarios/http-probing.yaml", "/etc/crowdsec/hub/scenarios/crowdsecurity/http-probing.yaml"),
            // Leading out: not read
            ("appsec-rules/out.yaml", "/etc/crowdsec/hub/../../../etc/passwd.yaml"),
            ("appsec-rules/broken.yaml", "/etc/crowdsec/hub/appsec-rules/crowdsecurity/none.yaml"),
            ("appsec-rules/elsewhere.yaml", "/etc/passwd"),
        ] {
            symlink(t, d.join(l)).unwrap();
        }
        w("appsec-rules/mine.yaml", "name: me/mine\ndescription: local\n");
        w("acquis.yaml", "filenames:\n - /var/log/x.log\n---\nsource: appsec\nappsec_configs:\n  - crowdsecurity/appsec-default\n");
        w("local_api_credentials.yaml", "password: secret\n");
        w("scenarios/Online_API_Credentials.yaml", "name: me/secret\n");
        d
    }

    #[test]
    fn reads_what_is_installed() {
        let d = tree("read");
        let i = installed(&d).unwrap();
        let names: Vec<(&str, Mode, bool)> = i.rules.iter().map(|r| (r.name.as_str(), r.mode, r.local)).collect();
        assert_eq!(
            names,
            vec![
                ("crowdsecurity/experimental-a", Mode::Outofband, false),
                ("crowdsecurity/vpatch-env-access", Mode::Inband, false),
                ("me/mine", Mode::Unused, true),
                ("crowdsecurity/http-probing", Mode::Scenario, false),
            ]
        );
        assert_eq!((i.configs.len(), i.configs[0].loaded, i.skipped), (1, true, 3));
        let (r, t) = rule(&d, Kind::Appsec, "crowdsecurity/vpatch-env-access").unwrap().unwrap();
        assert!(t.contains("Detect access") && r.mode == Mode::Inband && !r.local);
        assert!(rule(&d, Kind::Scenario, "crowdsecurity/vpatch-env-access").unwrap().is_none());
        assert_eq!(rule(&d, Kind::Scenario, "crowdsecurity/http-probing").unwrap().map(|x| x.0.mode), Some(Mode::Scenario));
        // Only scenarios mounted: an AppSec rule is unknown, not the files missing
        fs::remove_dir_all(d.join("appsec-rules")).unwrap();
        assert!(rule(&d, Kind::Appsec, "crowdsecurity/vpatch-env-access").unwrap().is_none());
        // A FIFO is not waited on, a link to it neither
        let fifo = d.join("scenarios/fifo.yaml");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        assert!(read_capped(&fifo).is_err());
        assert_eq!(installed(&d).unwrap().rules.len(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nothing_mounted() {
        let d = std::env::temp_dir().join(format!("csu-hub-none-{}", std::process::id()));
        assert_eq!(installed(&d).unwrap_err(), Problem::Missing);
    }
}
