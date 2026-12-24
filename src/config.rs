//! Settings, all from environment variables (see README).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccessProfile {
    /// Snippet name, used as `import <snippet>`
    pub snippet: String,
    /// Label shown in the UI
    pub label: String,
}

/// Snippet names used by the form. All optional: an empty name hides the
/// matching option (and Caddy's automatic HTTPS does the rest).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snippets {
    /// Imported by every site when HSTS is on (certificate, headers, log, HSTS)
    pub tls: String,
    /// Imported by every site (or when HSTS is off, if `tls` is set too);
    /// HSTS then comes from a `header Strict-Transport-Security` line
    pub tls_no_hsts: String,
    /// Login in front of the site (`forward_auth`)
    pub sso: String,
    /// Internet exposure protections: `import <public> <zone> <events per minute>`
    pub public: String,
    /// The same, without `AppSec` on some paths:
    /// `import <public_skip> <zone> <events per minute> <path>…` (`{args[2:]}`)
    pub public_skip: String,
    /// Access restrictions, at most one per site
    pub access: Vec<AccessProfile>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Home {
    pub name: String,
    pub lat: f64,
    pub lon: f64,
}

/// What this process is: the agent of one Caddy server, or the page that drives the agents
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    Agent,
    Central,
}

/// A secret: never printed
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

/// An agent the central drives (SERVERS, `SERVER_TOKEN`_<NAME>)
#[derive(Clone, Debug)]
pub struct ServerCfg {
    pub name: String,
    /// http://host:port, without a trailing /
    pub url: String,
    pub token: Secret,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// MODE: agent or central; none: refused at startup
    pub mode: Option<RunMode>,
    /// Agent: the token the central gives (`AGENT_TOKEN`)
    pub agent_token: Option<Secret>,
    /// Agent: its name, shown by the central (`AGENT_NAME`)
    pub agent_name: String,
    /// `AGENT_READONLY=on`: an agent that changes nothing (a server only watched)
    pub agent_read_only: bool,
    /// `AGENT_READONLY` neither on nor off: refused at startup (a typo must
    /// not leave writable a server meant to be only watched)
    pub agent_read_only_invalid: bool,
    /// `AUTH=off`: a central without a login of its own, on purpose
    pub auth_off: bool,
    /// Central: the agents (SERVERS); errors found in it, refused at startup
    pub servers: Vec<ServerCfg>,
    pub servers_errors: Vec<String>,
    /// `STATE_DIR` was given (required for the central, which has no `CONF_DIR`)
    pub state_dir_set: bool,
    pub listen: String,
    /// Directory holding the Caddyfile
    pub conf_dir: PathBuf,
    /// Session key and logouts: out of `CONF_DIR`, which Caddy reads (`STATE_DIR`)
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
    /// Central: the command that sends the alerts (`APPRISE_BIN`)
    pub apprise_bin: String,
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
    pub docker: Option<Endpoint>,
    /// Caddy's container (name or Compose service), for the ports it publishes
    pub caddy_container: String,
    /// `CrowdSec`'s local API as a machine, for its bans; none without its credentials
    pub crowdsec: Option<LapiCfg>,
    /// `CrowdSec`'s files mounted read only, for the rules it loads; none: not listed
    pub crowdsec_dir: Option<PathBuf>,
    /// Seconds between two checks of the targets; none: not checked
    pub health_interval: Option<i64>,
    pub base_domain: String,
    pub home: Home,
    pub snippets: Snippets,
    pub auth: AuthConfig,
    pub mcp: McpConfig,
}

/// Login: `OpenID` Connect when `OIDC_ISSUER` is set, otherwise one user from
/// `AUTH_USER`, otherwise none (the page is protected in front of it, by Caddy)
#[derive(Clone, Default)]
pub struct AuthConfig {
    pub oidc: Option<OidcConfig>,
    /// `AUTH_USER`, with `AUTH_PASSWORD_HASH` (Argon2 PHC string) or `AUTH_PASSWORD`
    pub user: Option<String>,
    pub password_hash: Option<String>,
    pub password: Option<String>,
    /// Signs the session cookies; none: a key kept in `STATE_DIR`
    pub session_secret: Option<String>,
    pub session_hours: i64,
    /// Address of the page as the browser sees it (https://…), for the OIDC callback
    pub public_url: Option<String>,
    /// Bearer token that may read /api/status without a session
    pub status_token: Option<String>,
    /// Cookies without the Secure flag (plain http, tests only)
    pub insecure_cookies: bool,
    /// Names the page may be asked by, besides `PUBLIC_URL`, `UI_HOST` (given to the central) and addresses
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
    /// Users let in (sub, `preferred_username` or e-mail) and groups; both empty: anyone the provider knows
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub groups_claim: String,
    /// A provider in plain http (tests only)
    pub allow_http: bool,
    /// Everyone the provider knows may log in (`OIDC_ALLOW_ANY=on`), when no list is set
    pub allow_any: bool,
    /// Hosts of the token and userinfo endpoints besides the issuer's (`OIDC_ENDPOINT_HOSTS`)
    pub endpoint_hosts: Vec<String>,
}

/// MCP server at /mcp: off without a token
#[derive(Clone, Default)]
pub struct McpConfig {
    pub token: Option<String>,
    /// `MCP_TOKEN` may change sites and blocks (`MCP_WRITE=on)`: with the form's fields
    pub write: bool,
    /// `MCP_WRITE=raw`: also with a site's Caddyfile text (as much power as the admin)
    pub raw: bool,
}

/// Variables of this program's own secrets: never passed to `caddy` (a
/// Caddyfile could read them with {$VAR})
pub fn own_secret(name: &str) -> bool {
    ["AUTH_", "OIDC_", "SESSION_", "MCP_", "SERVER_TOKEN_"].iter().any(|p| name.starts_with(p)) || name == "STATUS_TOKEN" || name == "AGENT_TOKEN" || name == "CROWDSEC_MACHINE_PASSWORD"
}

/// A server name: lowercase letters, digits and -, 1 to 32
pub fn ok_server_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && !n.starts_with('-') && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// SERVERS=name=http://host:port,… with `SERVER_TOKEN`_<NAME> each (NAME
/// in capitals, - as _): the servers, and what is wrong in them
fn servers(list: &str, var: &dyn Fn(&str) -> Option<String>) -> (Vec<ServerCfg>, Vec<String>) {
    let (mut out, mut errors) = (Vec::new(), Vec::new());
    for part in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((name, url)) = part.split_once('=') else {
            errors.push(format!("SERVERS : « {part} » : nom=http://hôte:port attendu"));
            continue;
        };
        let (name, url) = (name.trim(), url.trim().trim_end_matches('/'));
        if !ok_server_name(name) {
            errors.push(format!("SERVERS : nom « {name} » : minuscules, chiffres et -, 32 au plus"));
            continue;
        }
        if out.iter().any(|s: &ServerCfg| s.name == name) {
            errors.push(format!("SERVERS : {name} en double"));
            continue;
        }
        // http only: the agents are reached through a private network (tailnet, Docker)
        let host_ok = url.strip_prefix("http://").is_some_and(|rest| !rest.is_empty() && !rest.contains(['/', '?', '#', '@', '\\']) && !rest.bytes().any(|b| b.is_ascii_control())) && url::Url::parse(url).is_ok_and(|u| u.host_str().is_some());
        if !host_ok {
            errors.push(format!("SERVERS : {name} : adresse http://hôte:port attendue (sans chemin ; https non pris en charge, passez par le tailnet)"));
            continue;
        }
        let var_name = format!("SERVER_TOKEN_{}", name.to_ascii_uppercase().replace('-', "_"));
        match var(&var_name).map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) {
            // Each server its own address and token: one shared would let a swap go unnoticed
            Some(_) if out.iter().any(|s| s.url == url) => errors.push(format!("SERVERS : {name} : même adresse qu'un autre serveur")),
            Some(t) if out.iter().any(|s| s.token.0 == t) => errors.push(format!("{var_name} : même jeton qu'un autre serveur, un par agent")),
            Some(t) if t.len() >= 32 && t.bytes().all(|b| b.is_ascii_graphic()) => out.push(ServerCfg { name: name.to_string(), url: url.to_string(), token: Secret(t) }),
            Some(_) => errors.push(format!("{var_name} : au moins 32 caractères imprimables, sans espace")),
            None => errors.push(format!("{var_name} : jeton de l'agent {name} manquant")),
        }
    }
    (out, errors)
}

/// Docker API (`DOCKER_HOST`)
#[derive(Debug, Clone, PartialEq)]
pub enum Endpoint {
    Unix(String),
    Tcp(String),
}

/// `DOCKER_HOST` as Docker reads it; only unix:// and tcp:// (no TLS)
pub fn endpoint(host: &str) -> Option<Endpoint> {
    let h = host.trim();
    if let Some(p) = h.strip_prefix("unix://") {
        return (!p.is_empty()).then(|| Endpoint::Unix(p.to_string()));
    }
    if let Some(a) = h.strip_prefix("tcp://").or_else(|| h.strip_prefix("http://")) {
        let a = a.trim_end_matches('/');
        return (!a.is_empty() && !a.contains('/')).then(|| Endpoint::Tcp(a.to_string()));
    }
    None
}

/// `CrowdSec`'s local API, as a machine (`CROWDSEC_*`)
#[derive(Clone, Debug)]
pub struct LapiCfg {
    /// http://host:port, without a trailing /
    pub url: String,
    pub machine: String,
    pub password: Secret,
}

impl Config {
    /// Hours of statistics kept (`BACKLOG_DAYS`), at least one day: the longest period asked
    pub fn backlog_hours(&self) -> i64 {
        i64::try_from(self.backlog_days.max(1)).map_or(i64::MAX, |d| d.saturating_mul(24))
    }

    pub fn from_env() -> Config {
        Config::from_vars(|name| std::env::var(name).ok())
    }

    /// From the variables `var` gives (the environment, or a test's own)
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Config {
        let env = |name: &str, default: &str| var(name).filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string());
        let conf_dir = PathBuf::from(env("CONF_DIR", "/etc/caddy"));
        let state_dir = var("STATE_DIR").filter(|s| !s.trim().is_empty()).map_or_else(|| conf_dir.join(".caddy-sites-ui"), PathBuf::from);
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
            session_hours: env("SESSION_HOURS", "168").trim().parse::<u64>().unwrap_or(168).clamp(1, 24 * 90).cast_signed(),
            public_url: opt("PUBLIC_URL").map(|u| u.trim_end_matches('/').to_string()),
            status_token: opt("STATUS_TOKEN"),
            insecure_cookies: on("AUTH_INSECURE_COOKIES"),
            trusted_proxies: list("TRUSTED_PROXIES"),
            allowed_hosts: list("ALLOWED_HOSTS").into_iter().map(|h| h.to_ascii_lowercase()).collect(),
        };
        let mode = match env("MODE", "").trim().to_ascii_lowercase().as_str() {
            "agent" => Some(RunMode::Agent),
            "central" => Some(RunMode::Central),
            _ => None,
        };
        let (servers, servers_errors) = servers(&env("SERVERS", ""), &var);
        let mcp_write = env("MCP_WRITE", "off");
        let mcp = McpConfig { token: opt("MCP_TOKEN"), write: matches!(mcp_write.trim(), "on" | "raw"), raw: mcp_write.trim() == "raw" };
        Config {
            mode,
            agent_token: opt("AGENT_TOKEN").map(Secret),
            agent_name: env("AGENT_NAME", ""),
            agent_read_only: matches!(env("AGENT_READONLY", "").trim().to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes"),
            agent_read_only_invalid: !matches!(env("AGENT_READONLY", "").trim().to_ascii_lowercase().as_str(), "" | "on" | "off" | "true" | "false" | "1" | "0" | "yes" | "no"),
            auth_off: env("AUTH", "").trim() == "off",
            servers,
            servers_errors,
            state_dir_set: opt("STATE_DIR").is_some(),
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
            apprise_bin: env("APPRISE_BIN", "apprise"),
            admin: env("CADDY_ADMIN", "localhost:2019"),
            log_dir: PathBuf::from(env("LOG_DIR", "/logs")),
            log_file: env("LOG_FILE", "access.log"),
            backlog_days: env("BACKLOG_DAYS", "7").parse().unwrap_or(7),
            geo_dir: (geo != "off").then(|| PathBuf::from(geo)),
            caddy_data_dir: PathBuf::from(env("CADDY_DATA_DIR", "/caddy-data")),
            docker: endpoint(&env("DOCKER_HOST", "unix:///var/run/docker.sock")),
            caddy_container: env("CADDY_CONTAINER", "caddy"),
            crowdsec: match (opt("CROWDSEC_MACHINE_ID"), opt("CROWDSEC_MACHINE_PASSWORD")) {
                (Some(machine), Some(password)) => Some(LapiCfg {
                    url: env("CROWDSEC_LAPI_URL", "http://crowdsec:8080").trim().trim_end_matches('/').to_string(),
                    machine,
                    password: Secret(password),
                }),
                _ => None,
            },
            crowdsec_dir: opt("CROWDSEC_CONFIG_DIR").map(PathBuf::from),
            health_interval: match env("HEALTH_INTERVAL", "30").parse::<u64>() {
                Ok(0) => None,
                Ok(s) => Some(i64::try_from(s.max(5)).unwrap_or(i64::MAX)),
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
                public_skip: env("SNIPPET_PUBLIC_SKIP", ""),
                access,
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

#[cfg(test)]
mod tests {
    #[test]
    fn endpoints() {
        assert_eq!(super::endpoint("unix:///var/run/docker.sock"), Some(super::Endpoint::Unix("/var/run/docker.sock".into())));
        assert_eq!(super::endpoint("tcp://docker-proxy:2375"), Some(super::Endpoint::Tcp("docker-proxy:2375".into())));
        assert_eq!(super::endpoint("ssh://host"), None);
        assert_eq!(super::endpoint(""), None);
    }

    #[test]
    fn servers_each_their_own() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let var = |n: &str| match n {
            "SERVER_TOKEN_ONE" | "SERVER_TOKEN_TWO" => Some(a.clone()),
            "SERVER_TOKEN_THREE" | "SERVER_TOKEN_FOUR" => Some(b.clone()),
            _ => None,
        };
        let (ok, errors) = super::servers("one=http://x:8080,two=http://y:8080,three=http://x:8080,four=http://z:8080", &var);
        assert_eq!(ok.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["one", "four"]);
        assert_eq!(errors.len(), 2, "{errors:?}");
    }
}
