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
    /// Session key and logouts: out of CONF_DIR, which Caddy reads (STATE_DIR)
    pub state_dir: PathBuf,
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
    pub base_domain: String,
    pub home: Home,
    pub snippets: Snippets,
    pub auth: AuthConfig,
    pub mcp: McpConfig,
}

/// Login: OpenID Connect when OIDC_ISSUER is set, otherwise one user from
/// AUTH_USER, otherwise none (the page is protected in front of it, by Caddy)
#[derive(Clone, Default)]
pub struct AuthConfig {
    pub oidc: Option<OidcConfig>,
    /// AUTH_USER, with AUTH_PASSWORD_HASH (Argon2 PHC string) or AUTH_PASSWORD
    pub user: Option<String>,
    pub password_hash: Option<String>,
    pub password: Option<String>,
    /// Signs the session cookies; none: a key kept in the configuration directory
    pub session_secret: Option<String>,
    pub session_hours: u64,
    /// Address of the page as the browser sees it (https://…), for the OIDC callback
    pub public_url: Option<String>,
    /// Bearer token that may read /api/status without a session
    pub status_token: Option<String>,
    /// Cookies without the Secure flag (plain http, tests only)
    pub insecure_cookies: bool,
    /// Names the page may be asked by, besides PUBLIC_URL, UI_HOST, the sites' hosts and addresses
    pub allowed_hosts: Vec<String>,
    /// Proxies whose X-Forwarded-For is believed, for the limit of failed logins
    pub trusted_proxies: Vec<String>,
}

#[derive(Clone, Default)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    /// Users let in (sub, preferred_username or e-mail) and groups; both empty: anyone the provider knows
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub groups_claim: String,
    /// A provider in plain http (tests only)
    pub allow_http: bool,
    /// Everyone the provider knows may log in (OIDC_ALLOW_ANY=on), when no list is set
    pub allow_any: bool,
    /// Hosts of the token and userinfo endpoints besides the issuer's (OIDC_ENDPOINT_HOSTS)
    pub endpoint_hosts: Vec<String>,
}

/// MCP server at /mcp: off without a token
#[derive(Clone, Default)]
pub struct McpConfig {
    pub token: Option<String>,
    /// MCP_TOKEN may change sites and blocks (MCP_WRITE=on): with the form's fields
    pub write: bool,
    /// MCP_WRITE=raw: also with a site's Caddyfile text (as much power as the admin)
    pub raw: bool,
}

/// Variables of this program's own secrets: never passed to `caddy` (a
/// Caddyfile could read them with {$VAR})
pub fn own_secret(name: &str) -> bool {
    ["AUTH_", "OIDC_", "SESSION_", "MCP_"].iter().any(|p| name.starts_with(p)) || name == "STATUS_TOKEN"
}

impl Config {
    pub fn from_env() -> Config {
        Config::from_vars(|name| std::env::var(name).ok())
    }

    /// From the variables `var` gives (the environment, or a test's own)
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Config {
        let env = |name: &str, default: &str| var(name).filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string());
        let conf_dir = PathBuf::from(env("CONF_DIR", "/etc/caddy"));
        let state_dir = var("STATE_DIR").filter(|s| !s.trim().is_empty()).map(PathBuf::from).unwrap_or_else(|| conf_dir.join(".caddy-sites-ui"));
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
        let opt = |name: &str| var(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let list = |name: &str| env(name, "").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
        let on = |name: &str| env(name, "off").trim() == "on";
        let oidc = opt("OIDC_ISSUER").map(|issuer| OidcConfig {
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id: env("OIDC_CLIENT_ID", ""),
            client_secret: env("OIDC_CLIENT_SECRET", ""),
            scopes: env("OIDC_SCOPES", "openid profile email"),
            users: list("OIDC_ALLOWED_USERS"),
            groups: list("OIDC_ALLOWED_GROUPS"),
            groups_claim: env("OIDC_GROUPS_CLAIM", "groups"),
            allow_http: on("OIDC_ALLOW_HTTP"),
            allow_any: on("OIDC_ALLOW_ANY"),
            endpoint_hosts: list("OIDC_ENDPOINT_HOSTS").into_iter().map(|h| h.to_ascii_lowercase()).collect(),
        });
        let auth = AuthConfig {
            oidc,
            user: opt("AUTH_USER"),
            password_hash: opt("AUTH_PASSWORD_HASH"),
            password: var("AUTH_PASSWORD").filter(|v| !v.is_empty()),
            session_secret: opt("SESSION_SECRET"),
            session_hours: env("SESSION_HOURS", "168").trim().parse().unwrap_or(168).clamp(1, 24 * 90),
            public_url: opt("PUBLIC_URL").map(|u| u.trim_end_matches('/').to_string()),
            status_token: opt("STATUS_TOKEN"),
            insecure_cookies: on("AUTH_INSECURE_COOKIES"),
            trusted_proxies: list("TRUSTED_PROXIES"),
            allowed_hosts: list("ALLOWED_HOSTS").into_iter().map(|h| h.to_ascii_lowercase()).collect(),
        };
        let mcp_write = env("MCP_WRITE", "off");
        let mcp = McpConfig { token: opt("MCP_TOKEN"), write: matches!(mcp_write.trim(), "on" | "raw"), raw: mcp_write.trim() == "raw" };
        Config {
            listen: env("LISTEN", "0.0.0.0:8080"),
            conf_dir,
            state_dir,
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
            auth,
            mcp,
        }
    }
}

// Secrets are never printed: only whether they are set
impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field("oidc", &self.oidc)
            .field("user", &self.user)
            .field("password", &(self.password_hash.is_some() || self.password.is_some()))
            .field("session_secret", &self.session_secret.is_some())
            .field("session_hours", &self.session_hours)
            .field("public_url", &self.public_url)
            .field("status_token", &self.status_token.is_some())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig").field("issuer", &self.issuer).field("client_id", &self.client_id).field("users", &self.users).field("groups", &self.groups).finish_non_exhaustive()
    }
}

impl std::fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpConfig").field("token", &self.token.is_some()).field("write", &self.write).field("raw", &self.raw).finish()
    }
}
