//! Settings, all from environment variables (see README).

use serde::Serialize;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize)]
pub struct AccessProfile {
    /// Snippet name, used as `import <snippet>`
    pub snippet: String,
    /// Label shown in the UI
    pub label: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Snippets {
    /// TLS + headers + log snippet, with HSTS
    pub tls: String,
    /// Same without HSTS
    pub tls_no_hsts: String,
    /// Login in front of the site (forward_auth)
    pub sso: String,
    /// Internet exposure protections: `import <public> <zone> <events per minute>`
    pub public: String,
    /// Access restrictions, at most one per site
    pub access: Vec<AccessProfile>,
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
        let sites_dir = conf_dir.join(env("SITES_SUBDIR", "sites"));
        let caddyfile = conf_dir.join(env("CADDYFILE", "Caddyfile"));
        let access = env("ACCESS_SNIPPETS", "local_only:Local network")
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
            caddyfile,
            caddy_bin: env("CADDY_BIN", "caddy"),
            admin: env("CADDY_ADMIN", "localhost:2019"),
            log_dir: PathBuf::from(env("LOG_DIR", "/logs")),
            log_file: env("LOG_FILE", "access.log"),
            backlog_days: env("BACKLOG_DAYS", "7").parse().unwrap_or(7),
            geo_dir: (geo != "off").then(|| PathBuf::from(geo)),
            base_domain: env("BASE_DOMAIN", "example.com"),
            home: Home {
                name: env("HOME_NAME", "Caddy"),
                lat: env("HOME_LAT", "48.8566").parse().unwrap_or(48.8566),
                lon: env("HOME_LON", "2.3522").parse().unwrap_or(2.3522),
            },
            snippets: Snippets {
                tls: env("SNIPPET_TLS", "interne"),
                tls_no_hsts: env("SNIPPET_TLS_NO_HSTS", "interne_sans_hsts"),
                sso: env("SNIPPET_SSO", "sso"),
                public: env("SNIPPET_PUBLIC", "public"),
                access,
            },
        }
    }
}
