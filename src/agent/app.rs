//! State shared by the HTTP handlers and the background workers.

use crate::http::error::{bad, internal, ApiError};
use crate::domain::caddyfile::{self, snippets, Bodies};
use crate::util::sync::{Locked, ReadWrite};
use crate::infra::caddy::{self, Caddy};
use crate::config::{Config, Snippets};
use crate::infra::geo::Geo;
use crate::infra::logs::Logs;
use crate::domain::{settings, sites};
use crate::infra::health;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::broadcast;

pub struct App {
    pub cfg: Arc<Config>,
    /// What the settings page saves (caddy-sites-ui.json)
    pub settings: RwLock<settings::Saved>,
    pub logs: Arc<Logs>,
    pub geo: Arc<Geo>,
    /// One search of the logs at a time: each reads the log files
    pub searching: Arc<tokio::sync::Semaphore>,
    pub caddy: Caddy,
    /// `CrowdSec`'s local API, when configured
    pub lapi: Option<Arc<crate::infra::crowdsec::Lapi>>,
    /// Last check of the site targets
    pub health: health::Checks,
    /// Certificates Caddy fails to obtain, from its log
    pub acme: Mutex<crate::agent::service::certs::Watch>,
    /// Held by each change, from reading files to saving settings
    pub edit: tokio::sync::Mutex<()>,
    /// Set when the server stops: the live streams end
    pub closing: tokio::sync::watch::Sender<bool>,
    /// Named events of the page stream besides requests (site list, statistics…)
    pub ui: broadcast::Sender<(&'static str, Arc<String>)>,
    /// Last value sent for each named event that is only sent on change
    last: Mutex<HashMap<&'static str, String>>,
    /// Configuration files as last read, kept while neither they nor the
    /// snippet roles change
    conf: Mutex<Option<Arc<Conf>>>,
}

/// A configuration file as seen: path, size, inode, change time (s, ns)
type ConfFile = (PathBuf, u64, u64, i64, i64);

/// Snippets and sites parsed from the files, with what they were read for:
/// the files' fingerprint and the snippet roles
struct Conf {
    key: Vec<ConfFile>,
    roles: Snippets,
    /// Keys of the relayed ports (tcp/2222), known to the logs
    ports: Vec<String>,
    bodies: Arc<Bodies>,
    sites: Vec<sites::SiteInfo>,
}

impl App {
    /// The agent's state, with its log follower and geolocation (started apart)
    pub fn open(cfg: Arc<Config>) -> App {
        let geo = Arc::new(Geo::new(cfg.geo_dir.clone()));
        let logs = Arc::new(Logs::new(cfg.clone(), geo.clone()));
        App {
            settings: RwLock::new(settings::load(&cfg.conf_dir, &cfg.snippets)),
            caddy: Caddy::new(cfg.clone()),
            lapi: cfg.crowdsec.clone().map(|c| Arc::new(crate::infra::crowdsec::Lapi::new(c))),
            health: health::Checks::default(),
            acme: Mutex::new(crate::agent::service::certs::Watch::default()),
            cfg,
            logs,
            geo,
            searching: Arc::new(tokio::sync::Semaphore::new(1)),
            edit: tokio::sync::Mutex::new(()),
            closing: tokio::sync::watch::Sender::new(false),
            ui: broadcast::channel(64).0,
            last: Mutex::new(HashMap::new()),
            conf: Mutex::new(None),
        }
    }

    /// Sends a named event to the open pages
    pub fn push(&self, name: &'static str, value: &Value) {
        let _ = self.ui.send((name, Arc::new(value.to_string())));
    }

    /// Sends a named event only when it differs from the last one sent
    pub fn push_changed(&self, name: &'static str, value: &Value) {
        let text = value.to_string();
        let mut last = self.last.locked();
        if last.get(name) != Some(&text) {
            last.insert(name, text.clone());
            let _ = self.ui.send((name, Arc::new(text)));
        }
    }

    /// Sends the site list when it changed (from the page or by hand)
    pub fn notify_sites(&self) {
        if let Ok(v) = self.sites_value() {
            self.push_changed("sites", &v);
        }
    }

    /// Snippet roles of the form
    pub fn snippets(&self) -> Snippets {
        self.settings.reading().roles.clone()
    }

    /// Body of every snippet, by name
    pub fn bodies(&self) -> Arc<Bodies> {
        match self.conf() {
            Ok(c) => c.bodies.clone(),
            // Sites unreadable: the snippets still are
            Err(_) => Arc::new(snippets::bodies(&self.cfg.conf_dir, &self.cfg.caddyfile)),
        }
    }

    /// The site files, described
    pub fn site_list(&self) -> std::io::Result<Vec<sites::SiteInfo>> {
        self.conf().map(|c| c.sites.clone())
    }

    /// Snippets and sites from one look at the files: as last read while
    /// neither the files nor the roles changed, else read and parsed again
    /// (without holding the cache: other readers are not kept waiting)
    fn conf(&self) -> std::io::Result<Arc<Conf>> {
        let key = self.fingerprint();
        let roles = self.snippets();
        let ports: Vec<String> = self.read_saved(|s| s.ports.iter().map(|p| crate::infra::logs::l4_host(if p.udp { "udp" } else { "tcp" }, p.port)).collect());
        if let Some(c) = self.conf.locked().as_ref().filter(|c| c.key == key && c.roles == roles && c.ports == ports) {
            return Ok(c.clone());
        }
        let bodies = Arc::new(snippets::bodies(&self.cfg.conf_dir, &self.cfg.caddyfile));
        let sites = sites::list(&self.cfg.sites_dir, &roles, &bodies)?;
        // The ports relayed too (their connections, per port)
        self.logs.set_known(&sites.iter().flat_map(|s| s.hosts.iter().cloned()).chain(ports.iter().cloned()).collect::<Vec<_>>());
        let c = Arc::new(Conf { key, roles, ports, bodies, sites });
        *self.conf.locked() = Some(c.clone());
        Ok(c)
    }

    /// Name, size, inode and change time of every configuration file: any
    /// write (atomic ones replace the inode) gives another fingerprint
    fn fingerprint(&self) -> Vec<ConfFile> {
        use std::os::unix::fs::MetadataExt;
        let sites = std::fs::read_dir(&self.cfg.sites_dir).into_iter().flatten().flatten().map(|e| e.path());
        let mut key: Vec<_> = snippets::conf_files(&self.cfg.conf_dir, &self.cfg.caddyfile)
            .into_iter()
            .chain(sites)
            .filter_map(|p| std::fs::metadata(&p).ok().map(|m| (p, m.len(), m.ino(), m.mtime(), m.mtime_nsec())))
            .collect();
        key.sort();
        key
    }

    /// Site files and the form's snippet roles
    pub fn sites_value(&self) -> std::io::Result<Value> {
        let c = self.conf()?;
        Ok(json!({ "sites": c.sites, "roles": c.roles }))
    }

    /// Targets to check: those of the enabled sites, then of the TCP ports relayed
    pub fn upstreams(&self) -> Vec<String> {
        let mut out = upstreams_of(&self.site_list().unwrap_or_default());
        out.extend(self.port_targets().into_iter().map(|(_, t)| t));
        out
    }

    /// Where Caddy writes the relayed connections, as Caddy sees it: next to
    /// its access log. None (no log) for a path Caddy would read as several tokens
    pub fn l4_log(&self) -> Option<String> {
        if !self.cfg.caddy_log_path.starts_with('/') {
            return None;
        }
        let p = std::path::Path::new(&self.cfg.caddy_log_path).with_file_name(crate::domain::ports::LOG_FILE).to_string_lossy().into_owned();
        crate::infra::bootstrap::plain_token(&p).then_some(p)
    }

    /// (name, target) of the enabled TCP ports relayed: UDP has no connection to check
    pub fn port_targets(&self) -> Vec<(String, String)> {
        self.read_saved(|s| s.ports.iter().filter(|p| !p.disabled && !p.udp).map(|p| (p.name.clone(), p.target.clone())).collect())
    }

    pub fn site_file(&self, name: &str, enabled: bool) -> PathBuf {
        let ext = if enabled { sites::ENABLED_EXT } else { sites::DISABLED_EXT };
        self.cfg.sites_dir.join(format!("{name}{ext}"))
    }

    /// Current file of a site: (path, enabled)
    pub fn existing(&self, name: &str) -> Option<(PathBuf, bool)> {
        [true, false].into_iter().map(|e| (self.site_file(name, e), e)).find(|(p, _)| p.exists())
    }

    /// Site files (and snippets, as "(name)") importing each snippet
    pub fn usage(&self) -> HashMap<String, Vec<String>> {
        let bodies = self.bodies();
        let mut used: HashMap<String, Vec<String>> = HashMap::new();
        for s in self.site_list().unwrap_or_default() {
            for i in caddyfile::imports(&s.raw) {
                used.entry(i).or_default().push(s.name.clone());
            }
        }
        for (name, body) in bodies.iter() {
            for i in caddyfile::imports_nodes(body) {
                if i != *name {
                    used.entry(i).or_default().push(format!("({name})"));
                }
            }
        }
        used
    }

    /// Whether snippet `from` imports `to`, directly or through other snippets
    pub fn reaches(&self, from: &str, to: &str) -> bool {
        let bodies = self.bodies();
        let mut seen = std::collections::HashSet::new();
        let mut todo = vec![from.to_string()];
        while let Some(s) = todo.pop() {
            if !seen.insert(s.clone()) || seen.len() > 64 {
                continue;
            }
            for i in bodies.get(&s).map_or_default(|b| caddyfile::imports_nodes(b)) {
                if i == to {
                    return true;
                }
                todo.push(i);
            }
        }
        false
    }

    /// File where new snippets go: the first one already holding snippets,
    /// other than the Caddyfile
    pub fn snippets_file(&self, found: &[snippets::SnippetInfo]) -> Option<String> {
        let caddyfile = self.cfg.caddyfile.file_name()?.to_string_lossy().to_string();
        found.iter().map(|s| s.file.clone()).find(|f| *f != caddyfile).or_else(|| {
            // No snippet left: any other *.caddy next to the Caddyfile
            snippets::conf_files(&self.cfg.conf_dir, &self.cfg.caddyfile)
                .into_iter()
                .skip(1)
                .find_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        })
    }

    /// Where a snippet is, or where a new one goes
    pub fn snippet_path(&self, name: &str, found: &[snippets::SnippetInfo]) -> Result<PathBuf, ApiError> {
        if let Some(s) = found.iter().find(|s| s.name == name) {
            return Ok(self.cfg.conf_dir.join(&s.file));
        }
        let file = self
            .snippets_file(found)
            .ok_or_else(|| bad("Aucun fichier de snippets trouvé (par ex. snippets.caddy importé par le Caddyfile)"))?;
        Ok(self.cfg.conf_dir.join(file))
    }

    pub fn save_settings(&self, saved: settings::Saved) -> Result<(), ApiError> {
        settings::check(&saved).map_err(bad)?;
        let json = serde_json::to_string_pretty(&saved).map_err(|e| internal("Réglages illisibles", e))? + "\n";
        crate::util::fs::write_owned(&self.cfg.conf_dir.join(settings::FILE), json.as_bytes(), &self.cfg.sites_dir)
            .map_err(|e| internal("Réglages non enregistrés", e))?;
        *self.settings.writing() = saved;
        Ok(())
    }

    /// Changes Caddy's files and the settings together: the settings file is
    /// one more file of the same change, put back with the others if Caddy
    /// refuses it, so the two never disagree
    pub async fn apply_saved(&self, mut ops: Vec<caddy::Op>, saved: settings::Saved) -> Result<(), ApiError> {
        if ops.is_empty() {
            return self.save_settings(saved);
        }
        settings::check(&saved).map_err(bad)?;
        let json = serde_json::to_string_pretty(&saved).map_err(|e| internal("Réglages illisibles", e))? + "\n";
        ops.push(caddy::Op::Write(self.cfg.conf_dir.join(settings::FILE), json));
        self.caddy.apply(ops).await?;
        *self.settings.writing() = saved;
        Ok(())
    }

    /// Copy of the saved settings, to change and save
    pub fn saved(&self) -> settings::Saved {
        self.settings.reading().clone()
    }

    /// Reads the saved settings without copying them; `f` must not call back
    /// into the settings (the lock is held)
    pub fn read_saved<R>(&self, f: impl FnOnce(&settings::Saved) -> R) -> R {
        f(&self.settings.reading())
    }

    /// Copy of the blocked addresses, to change and write
    pub fn blocks(&self) -> Vec<crate::domain::blocks::Block> {
        self.read_saved(|s| s.blocks.clone())
    }
}

/// A configuration file, read for a change
pub fn read_conf(path: &Path) -> Result<String, ApiError> {
    std::fs::read_to_string(path).map_err(|e| internal("Lecture du fichier impossible", e))
}

/// Targets of the enabled sites of a list
pub fn upstreams_of(list: &[sites::SiteInfo]) -> Vec<String> {
    list.iter().filter(|s| s.enabled).flat_map(|s| s.features.upstreams.iter().cloned()).collect()
}

impl From<caddy::Failure> for ApiError {
    fn from(f: caddy::Failure) -> Self {
        ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, f.message, f.detail)
    }
}
