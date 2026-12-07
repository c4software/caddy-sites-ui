//! State shared by the HTTP handlers and the background workers, and the
//! error type of the API.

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
    /// What the settings page saves (caddy-sites-ui.json)
    pub settings: RwLock<settings::Saved>,
    pub logs: Arc<Logs>,
    pub geo: Arc<Geo>,
    pub caddy: Caddy,
    /// Last check of the site targets
    pub health: health::Checks,
    /// Alerts sent, and where to send them (environment)
    pub alerts: crate::alerts::Alerts,
    pub channels: crate::alerts::Channels,
    /// Held by each change, from reading files to saving settings
    pub edit: tokio::sync::Mutex<()>,
    /// Named events of the page stream besides requests (site list, statistics…)
    pub ui: broadcast::Sender<(&'static str, Arc<String>)>,
    /// Last value sent for each named event that is only sent on change
    last: Mutex<HashMap<&'static str, String>>,
}

impl App {
    pub fn new(cfg: Arc<Config>, logs: Arc<Logs>, geo: Arc<Geo>) -> App {
        App {
            settings: RwLock::new(settings::load(&cfg.conf_dir, &cfg.snippets)),
            caddy: Caddy::new(cfg.clone()),
            health: health::Checks::default(),
            alerts: Default::default(),
            channels: if cfg.alerts { crate::alerts::Channels::from_env() } else { crate::alerts::Channels::none() },
            cfg,
            logs,
            geo,
            edit: tokio::sync::Mutex::new(()),
            ui: broadcast::channel(64).0,
            last: Mutex::new(HashMap::new()),
        }
    }

    /// Sends a named event to the open pages
    pub fn push(&self, name: &'static str, value: &Value) {
        let _ = self.ui.send((name, Arc::new(value.to_string())));
    }

    /// Sends a named event only when it differs from the last one sent
    pub fn push_changed(&self, name: &'static str, value: &Value) {
        let text = value.to_string();
        let mut last = self.last.lock().unwrap();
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
        let mut sn: Snippets = self.settings.read().unwrap().clone().into();
        sn.bodies = settings::bodies(&self.cfg.conf_dir, &self.cfg.caddyfile);
        sn
    }

    /// Site files and the form's snippet roles
    pub fn sites_value(&self) -> std::io::Result<Value> {
        let sn = self.snippets();
        let list = sites::list(&self.cfg.sites_dir, &sn)?;
        Ok(json!({ "sites": list, "roles": sn }))
    }

    /// Targets of the enabled sites
    pub fn upstreams(&self) -> Vec<String> {
        let sn = self.snippets();
        sites::list(&self.cfg.sites_dir, &sn)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.enabled)
            .flat_map(|s| s.features.upstreams)
            .collect()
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
        for s in sites::list(&self.cfg.sites_dir, &sn).unwrap_or_default() {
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

    /// Where a snippet is, or where a new one goes: (path, exists)
    pub fn snippet_path(&self, name: &str, found: &[settings::SnippetInfo]) -> Result<(PathBuf, bool), ApiError> {
        if let Some(s) = found.iter().find(|s| s.name == name) {
            return Ok((self.cfg.conf_dir.join(&s.file), true));
        }
        let file = self
            .snippets_file(found)
            .ok_or_else(|| bad("Aucun fichier de snippets trouvé (par ex. snippets.caddy importé par le Caddyfile)"))?;
        Ok((self.cfg.conf_dir.join(file), false))
    }

    pub fn save_settings(&self, saved: settings::Saved) -> Result<(), ApiError> {
        settings::check(&saved).map_err(bad)?;
        let json = serde_json::to_string_pretty(&saved).unwrap() + "\n";
        write_text(&self.cfg.conf_dir.join(settings::FILE), &json, &self.cfg.sites_dir)
            .map_err(|e| internal("Réglages non enregistrés", e))?;
        *self.settings.write().unwrap() = saved;
        Ok(())
    }

    /// Copy of the saved settings, to change and save
    pub fn saved(&self) -> settings::Saved {
        self.settings.read().unwrap().clone()
    }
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
