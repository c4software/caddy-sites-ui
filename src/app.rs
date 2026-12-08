//! State shared by the HTTP handlers and the background workers, and the
//! error type of the API.

use crate::sync::{Locked, ReadWrite};
use crate::caddy::{self, Caddy};
use crate::config::{Config, Snippets};
use crate::geo::Geo;
use crate::logs::Logs;
use crate::{health, settings, sites};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::broadcast;

pub struct App {
    pub cfg: Arc<Config>,
    /// Login: none, a password, or OIDC
    pub auth: crate::auth::Auth,
    /// Token and rights of the MCP server
    pub tokens: crate::tokens::Store,
    /// MCP tools called
    pub mcp_log: crate::mcplog::Log,
    /// What the settings page saves (caddy-sites-ui.json)
    pub settings: RwLock<settings::Saved>,
    pub logs: Arc<Logs>,
    pub geo: Arc<Geo>,
    pub caddy: Caddy,
    /// Last check of the site targets
    pub health: health::Checks,
    /// Held by each change, from reading files to saving settings
    pub edit: tokio::sync::Mutex<()>,
    /// Set when the server stops: the live streams end
    pub closing: tokio::sync::watch::Sender<bool>,
    /// Named events of the page stream besides requests (site list, statistics…)
    pub ui: broadcast::Sender<(&'static str, Arc<String>)>,
    /// Last value sent for each named event that is only sent on change
    last: Mutex<HashMap<&'static str, String>>,
    /// Configuration files as last read, kept while they do not change
    conf: Mutex<Option<ConfCache>>,
    /// Changed with the settings: a parse begun with the old ones is not kept
    conf_gen: std::sync::atomic::AtomicU64,
}

/// A configuration file as seen: path, size, inode, change time (s, ns)
type ConfFile = (PathBuf, u64, u64, i64, i64);

/// Snippets and sites parsed from the files, with the files' fingerprint
struct ConfCache {
    key: Vec<ConfFile>,
    generation: u64,
    snippets: Snippets,
    sites: Option<Vec<sites::SiteInfo>>,
}

impl App {
    pub fn new(cfg: Arc<Config>, logs: Arc<Logs>, geo: Arc<Geo>, auth: crate::auth::Auth) -> App {
        App {
            auth,
            settings: RwLock::new(settings::load(&cfg.conf_dir, &cfg.snippets)),
            caddy: Caddy::new(cfg.clone()),
            tokens: crate::tokens::Store::load(&cfg),
            mcp_log: crate::mcplog::Log::load(&cfg.state_dir),
            health: health::Checks::default(),
            cfg,
            logs,
            geo,
            edit: tokio::sync::Mutex::new(()),
            closing: tokio::sync::watch::Sender::new(false),
            ui: broadcast::channel(64).0,
            last: Mutex::new(HashMap::new()),
            conf: Mutex::new(None),
            conf_gen: std::sync::atomic::AtomicU64::new(0),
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

    /// Snippet roles of the form, with the bodies of every snippet
    pub fn snippets(&self) -> Snippets {
        self.snippets_gen().0
    }

    /// The snippets, and the settings generation they were read with
    fn snippets_gen(&self) -> (Snippets, u64) {
        self.snippets_for(&self.fingerprint())
    }

    /// Snippets for the files as fingerprinted: from the cache, or read and
    /// parsed without holding it (other readers are not kept waiting)
    fn snippets_for(&self, key: &[ConfFile]) -> (Snippets, u64) {
        use std::sync::atomic::Ordering;
        let generation = self.conf_gen.load(Ordering::SeqCst);
        if let Some(c) = self.conf.locked().as_ref().filter(|c| c.key == key && c.generation == generation) {
            return (c.snippets.clone(), generation);
        }
        let mut sn: Snippets = self.settings.reading().clone().into();
        sn.bodies = settings::bodies(&self.cfg.conf_dir, &self.cfg.caddyfile);
        // Settings changed meanwhile: this parse is not kept
        let mut cache = self.conf.locked();
        if self.conf_gen.load(Ordering::SeqCst) == generation {
            *cache = Some(ConfCache { key: key.to_vec(), generation, snippets: sn.clone(), sites: None });
        }
        drop(cache);
        (sn, generation)
    }

    /// The site files, described (parsed again only when a file changed)
    pub fn site_list(&self) -> std::io::Result<Vec<sites::SiteInfo>> {
        self.conf_now().map(|(_, list)| list)
    }

    /// Snippets and site files, from one look at the files
    fn conf_now(&self) -> std::io::Result<(Snippets, Vec<sites::SiteInfo>)> {
        let key = self.fingerprint();
        let (sn, generation) = self.snippets_for(&key);
        let same = |c: &&ConfCache| c.key == key && c.generation == generation;
        if let Some(list) = self.conf.locked().as_ref().filter(same).and_then(|c| c.sites.clone()) {
            return Ok((sn, list));
        }
        let list = sites::list(&self.cfg.sites_dir, &sn)?;
        self.logs.set_known(list.iter().flat_map(|s| s.hosts.iter().cloned()).collect());
        if let Some(c) = self.conf.locked().as_mut().filter(|c| c.key == key && c.generation == generation) {
            c.sites = Some(list.clone());
        }
        Ok((sn, list))
    }

    /// Name, size, inode and change time of every configuration file: any
    /// write (atomic ones replace the inode) gives another fingerprint
    fn fingerprint(&self) -> Vec<ConfFile> {
        use std::os::unix::fs::MetadataExt;
        let sites = std::fs::read_dir(&self.cfg.sites_dir).into_iter().flatten().flatten().map(|e| e.path());
        let mut key: Vec<_> = settings::conf_files(&self.cfg.conf_dir, &self.cfg.caddyfile)
            .into_iter()
            .chain(sites)
            .filter_map(|p| std::fs::metadata(&p).ok().map(|m| (p, m.len(), m.ino(), m.mtime(), m.mtime_nsec())))
            .collect();
        key.sort();
        key
    }

    /// Forgets the files as read: the settings they are described with changed
    fn forget_conf(&self) {
        self.conf_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.conf.locked() = None;
    }

    /// Site files and the form's snippet roles
    pub fn sites_value(&self) -> std::io::Result<Value> {
        let (sn, list) = self.conf_now()?;
        Ok(json!({ "sites": list, "roles": sn }))
    }

    /// Targets of the enabled sites
    pub fn upstreams(&self) -> Vec<String> {
        upstreams_of(&self.site_list().unwrap_or_default())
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
        let sn = self.snippets();
        let mut used: HashMap<String, Vec<String>> = HashMap::new();
        for s in self.site_list().unwrap_or_default() {
            for i in sites::imports(&s.raw) {
                used.entry(i).or_default().push(s.name.clone());
            }
        }
        for (name, body) in &sn.bodies {
            for i in sites::imports_nodes(body) {
                if i != *name {
                    used.entry(i).or_default().push(format!("({name})"));
                }
            }
        }
        used
    }

    /// Whether snippet `from` imports `to`, directly or through other snippets
    pub fn reaches(&self, from: &str, to: &str) -> bool {
        let sn = self.snippets();
        let mut seen = std::collections::HashSet::new();
        let mut todo = vec![from.to_string()];
        while let Some(s) = todo.pop() {
            if !seen.insert(s.clone()) || seen.len() > 64 {
                continue;
            }
            for i in sn.bodies.get(&s).map(|b| sites::imports_nodes(b)).unwrap_or_default() {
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
    pub fn snippets_file(&self, found: &[settings::SnippetInfo]) -> Option<String> {
        let caddyfile = self.cfg.caddyfile.file_name()?.to_string_lossy().to_string();
        found.iter().map(|s| s.file.clone()).find(|f| *f != caddyfile).or_else(|| {
            // No snippet left: any other *.caddy next to the Caddyfile
            settings::conf_files(&self.cfg.conf_dir, &self.cfg.caddyfile)
                .into_iter()
                .skip(1)
                .find_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        })
    }

    /// Where a snippet is, or where a new one goes
    pub fn snippet_path(&self, name: &str, found: &[settings::SnippetInfo]) -> Result<PathBuf, ApiError> {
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
        write_text(&self.cfg.conf_dir.join(settings::FILE), &json, &self.cfg.sites_dir)
            .map_err(|e| internal("Réglages non enregistrés", e))?;
        *self.settings.writing() = saved;
        self.forget_conf();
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
        self.forget_conf();
        Ok(())
    }

    /// Copy of the saved settings, to change and save
    pub fn saved(&self) -> settings::Saved {
        self.settings.reading().clone()
    }
}

/// A configuration file, read for a change
pub fn read_conf(path: &Path) -> Result<String, ApiError> {
    std::fs::read_to_string(path).map_err(|e| internal("Lecture du fichier impossible", e))
}

/// Atomic write of a text file, owned like `owner_of`
pub fn write_text(path: &Path, content: &str, owner_of: &Path) -> std::io::Result<()> {
    caddy::write_owned(path, content.as_bytes(), owner_of)
}

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

// ---------------------------------------------------------------- errors

/// Status, message for the page, technical detail
pub struct ApiError(pub StatusCode, pub String, pub String);

pub type ApiResult = Result<Json<Value>, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1, "detail": self.2 }))).into_response()
    }
}

pub fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into(), String::new())
}

/// Targets of the enabled sites of a list
pub fn upstreams_of(list: &[sites::SiteInfo]) -> Vec<String> {
    list.iter().filter(|s| s.enabled).flat_map(|s| s.features.upstreams.iter().cloned()).collect()
}

/// Text from outside (a request, a provider) as one line of the server's
/// log: control characters replaced, length bounded
pub fn loggable(s: &str) -> String {
    s.chars().take(200).map(|c| if c.is_control() { '?' } else { c }).collect()
}

pub fn internal(msg: &str, e: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, msg.into(), e.to_string())
}

pub fn ok() -> ApiResult {
    Ok(Json(json!({ "ok": true })))
}

impl From<caddy::Failure> for ApiError {
    fn from(f: caddy::Failure) -> Self {
        ApiError(StatusCode::UNPROCESSABLE_ENTITY, f.message, f.detail)
    }
}
