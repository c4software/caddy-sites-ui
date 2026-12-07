//! Settings, all from environment variables (see README).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessProfile {
    /// Snippet name, used as `import <snippet>`
    pub snippet: String,
    /// Label shown in the UI
    pub label: String,
}

/// Snippet names used by the form. All optional: an empty name hides the
/// matching option (and Caddy's automatic HTTPS does the rest).
#[derive(Clone, Debug, Serialize)]
pub struct Snippets {
    /// Imported by every site when HSTS is on (certificate, headers, log, HSTS)
    pub tls: String,
    /// Imported by every site (or when HSTS is off, if `tls` is set too);
    /// HSTS then comes from a `header Strict-Transport-Security` line
    pub tls_no_hsts: String,
    /// Login in front of the site (forward_auth)
    pub sso: String,
    /// Internet exposure protections: `import <public> <zone> <events per minute>`
    pub public: String,
    /// Access restrictions, at most one per site
    pub access: Vec<AccessProfile>,
    /// Parsed snippet bodies, to show what an imported snippet does
    #[serde(skip)]
    pub bodies: std::collections::HashMap<String, Vec<crate::sites::Node>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Home {
    pub name: String,
    pub lat: f64,
    pub lon: f64,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: String,
    /// Directory holding the Caddyfile
    pub conf_dir: PathBuf,
    /// Site files directory (`import sites/*.caddy` in the Caddyfile)
    pub sites_dir: PathBuf,
    pub sites_subdir: String,
    /// Create a minimal configuration when there is no Caddyfile
    pub bootstrap: bool,
    /// For the Caddyfile written at bootstrap
    pub acme_email: String,
    /// Access log path as seen by Caddy (bootstrap snippet)
    pub caddy_log_path: String,
    /// Domain of a site for this UI, written at bootstrap (local access only)
    pub ui_host: String,
    /// Address of this UI as seen by Caddy
    pub ui_upstream: String,
    pub caddyfile: PathBuf,
    pub caddy_bin: String,
    /// Caddy admin endpoint, e.g. `unix//config/admin.sock` or `localhost:2019`
    pub admin: String,
    /// Directory of the JSON access log and its rotated .gz files
    pub log_dir: PathBuf,
    pub log_file: String,
    /// Days of rotated logs read at startup (map history)
    pub backlog_days: u64,
    /// Where the DB-IP database is stored; geolocation off if empty
    pub geo_dir: Option<PathBuf>,
    /// Caddy's data directory, read-only: certificates
    pub caddy_data_dir: PathBuf,
    /// Docker API for container suggestions: unix:// socket or tcp:// socket proxy
    pub docker: Option<crate::docker::Endpoint>,
    /// Seconds between two checks of the targets; none: not checked
    pub health_interval: Option<u64>,
    /// Alerts on (ALERTS=off turns them off, whatever the channels)
    pub alerts: bool,
    pub base_domain: String,
    pub home: Home,
    pub snippets: Snippets,
}

fn env(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

impl Config {
    pub fn from_env() -> Config {
        let conf_dir = PathBuf::from(env("CONF_DIR", "/etc/caddy"));
        let sites_subdir = env("SITES_SUBDIR", "sites");
        let sites_dir = conf_dir.join(&sites_subdir);
        let caddyfile = conf_dir.join(env("CADDYFILE", "Caddyfile"));
        let access = env("ACCESS_SNIPPETS", "")
            .split(',')
            .filter_map(|part| {
                let (snippet, label) = part.split_once(':').unwrap_or((part, part));
                let snippet = snippet.trim();
                (!snippet.is_empty()).then(|| AccessProfile {
                    snippet: snippet.to_string(),
                    label: label.trim().to_string(),
                })
            })
            .collect();
        let geo = env("GEO_DIR", "/geo");
        Config {
            listen: env("LISTEN", "0.0.0.0:8080"),
            conf_dir,
            sites_dir,
            sites_subdir,
            bootstrap: env("BOOTSTRAP", "on") != "off",
            acme_email: env("ACME_EMAIL", ""),
            caddy_log_path: env("CADDY_LOG_PATH", "/var/log/caddy/access.log"),
            ui_host: env("UI_HOST", ""),
            ui_upstream: env("UI_UPSTREAM", "caddy-ui:8080"),
            caddyfile,
            caddy_bin: env("CADDY_BIN", "caddy"),
            admin: env("CADDY_ADMIN", "localhost:2019"),
            log_dir: PathBuf::from(env("LOG_DIR", "/logs")),
            log_file: env("LOG_FILE", "access.log"),
            backlog_days: env("BACKLOG_DAYS", "7").parse().unwrap_or(7),
            geo_dir: (geo != "off").then(|| PathBuf::from(geo)),
            caddy_data_dir: PathBuf::from(env("CADDY_DATA_DIR", "/caddy-data")),
            docker: crate::docker::endpoint(&env("DOCKER_HOST", "unix:///var/run/docker.sock")),
            health_interval: match env("HEALTH_INTERVAL", "30").parse::<u64>() {
                Ok(0) => None,
                Ok(s) => Some(s.max(5)),
                Err(_) => Some(30),
            },
            alerts: !matches!(env("ALERTS", "on").to_ascii_lowercase().as_str(), "off" | "0" | "false" | "no"),
            base_domain: env("BASE_DOMAIN", "example.com"),
            home: Home {
                name: env("HOME_NAME", "Caddy"),
                lat: env("HOME_LAT", "48.8566").parse().unwrap_or(48.8566),
                lon: env("HOME_LON", "2.3522").parse().unwrap_or(2.3522),
            },
            snippets: Snippets {
                tls: env("SNIPPET_TLS", ""),
                tls_no_hsts: env("SNIPPET_TLS_NO_HSTS", ""),
                sso: env("SNIPPET_SSO", ""),
                public: env("SNIPPET_PUBLIC", ""),
                access,
                bodies: Default::default(),
            },
        }
    }
}
