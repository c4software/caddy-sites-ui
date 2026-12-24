//! MODE=central: the page, the login, the tokens and the MCP server. It
//! touches no Caddy itself: every server, its own machine's included, is
//! driven through its agent (MODE=agent), reached at /api/s/<server>/… .
//!
//! The agents are listed in SERVERS, each with its token; they are asked
//! every few seconds whether they answer, and in which version.

pub mod alerts;
pub mod auth;
pub mod backup;
pub mod mcp;
mod monitor;
mod mux;
mod proxy;
mod router;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_trust;
pub mod tokens;
pub mod web;


use crate::config::{Config, ServerCfg};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Nothing runs in the background (alerts aside, when they are on): the
/// agents are checked while the page, MCP or a monitoring tool was used this
/// recently, or a stream is open
const IN_USE: i64 = 60;

pub type HttpClient = Client<HttpConnector, axum::body::Body>;

/// What the central knows of an agent from its last check
#[derive(Clone, Default)]
pub struct Seen {
    pub online: bool,
    pub version: String,
    /// The agent's protocol is another one: requests refused
    pub incompatible: bool,
    pub error: String,
    /// Seconds
    pub last_ok: i64,
    /// `AGENT_READONLY` on the agent: the page offers no change there
    pub read_only: bool,
    /// When it was last checked (none: never)
    pub checked: Option<std::time::Instant>,
    /// The agent gives its configuration for the backups
    pub backup: bool,
}

pub struct Server {
    pub cfg: ServerCfg,
    pub seen: RwLock<Seen>,
    /// Told when the agent is seen back: its streams open again at once
    pub back: tokio::sync::Notify,
}

/// What uses the central: when last, and the streams open
#[derive(Default)]
pub struct Use {
    last: std::sync::atomic::AtomicI64,
    open: std::sync::atomic::AtomicUsize,
    wake: tokio::sync::Notify,
    /// The same, for the backups' reading of the servers
    look: tokio::sync::Notify,
    /// One check of the agents at a time when a request finds them not checked lately
    fresh: tokio::sync::Mutex<()>,
}

/// A stream open: the central in use as long as it lasts
pub struct Open(Arc<Central>);

impl Open {
    pub fn new(c: &Arc<Central>) -> Open {
        c.used.open.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        c.touch();
        Open(c.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.used.open.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        self.0.touch();
    }
}

pub struct Central {
    /// Login: none, a password, or OIDC
    pub auth: crate::central::auth::Auth,
    /// Tokens of the MCP server and of /api/status
    pub tokens: crate::central::tokens::Store,
    /// MCP tools called
    pub mcp_log: crate::central::mcp::log::Log,
    pub servers: Vec<Arc<Server>>,
    pub client: HttpClient,
    /// Set when the server stops: the live streams end
    pub closing: tokio::sync::watch::Sender<bool>,
    pub used: Use,
    /// History and backups of the configurations
    pub backup: Arc<backup::Backup>,
    /// Attacks, certificates and outages told
    pub alerts: alerts::Alerts,
}

impl Central {
    pub fn new(cfg: &Config, auth: crate::central::auth::Auth) -> Central {
        let mut http = HttpConnector::new();
        http.set_connect_timeout(Some(Duration::from_secs(3)));
        http.set_nodelay(true);
        // A tailnet link gone silent is found out, not waited on
        http.set_keepalive(Some(Duration::from_secs(30)));
        let client = Client::builder(TokioExecutor::new()).pool_idle_timeout(Duration::from_secs(60)).build(http);
        Central {
            tokens: crate::central::tokens::Store::load(cfg),
            mcp_log: crate::central::mcp::log::Log::load(&cfg.state_dir),
            servers: cfg.servers.iter().map(|s| Arc::new(Server { cfg: s.clone(), seen: RwLock::new(Seen::default()), back: tokio::sync::Notify::new() })).collect(),
            auth,
            client,
            closing: tokio::sync::watch::Sender::new(false),
            used: Use::default(),
            alerts: alerts::Alerts::new(&cfg.state_dir, &cfg.apprise_bin),
            backup: Arc::new(backup::Backup::new(&cfg.state_dir, &cfg.servers.iter().map(|s| s.name.clone()).collect::<Vec<_>>())),
        }
    }

    /// Resolves when a live stream of this user ends: the central stops,
    /// or the user's session ends (its end, a logout)
    pub fn stream_end(self: &Arc<Self>, user: Option<crate::http::protocol::User>) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut closing = self.closing.subscribe();
        let central = self.clone();
        async move {
            let session = async {
                match &user {
                    Some(u) => central.auth.ended(u).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = closing.wait_for(|c| *c) => {}
                () = session => {}
            }
        }
    }

    /// A request: the checks go on (or start again)
    pub fn touch(&self) {
        // SeqCst: seen by a loop woken by the notification below
        self.used.last.store(crate::util::time::now_secs(), std::sync::atomic::Ordering::SeqCst);
        self.used.wake.notify_one();
        self.used.look.notify_one();
    }

    pub(super) fn in_use(&self) -> bool {
        self.used.open.load(std::sync::atomic::Ordering::Relaxed) > 0 || crate::util::time::now_secs().saturating_sub(self.used.last.load(std::sync::atomic::Ordering::SeqCst)) < IN_USE
    }

    pub fn server(&self, name: &str) -> Option<&Arc<Server>> {
        self.servers.iter().find(|s| s.cfg.name == name)
    }

    /// The servers and their state, never their address nor token
    pub fn servers_json(&self) -> serde_json::Value {
        use crate::util::sync::ReadWrite;
        let list: Vec<serde_json::Value> = self
            .servers
            .iter()
            .map(|s| {
                let seen = s.seen.reading();
                serde_json::json!({ "name": s.cfg.name, "online": seen.online, "version": seen.version, "error": seen.error, "last_ok": seen.last_ok, "read_only": seen.read_only })
            })
            .collect();
        serde_json::json!({ "servers": list, "version": env!("CARGO_PKG_VERSION") })
    }


}

/// Before any thread: the settings checked, root left
pub fn prepare(cfg: &Config) -> anyhow::Result<()> {
    checks(cfg)?;
    leave_root(&cfg.state_dir)
}

/// User the central runs as when started as root (the image): it needs no
/// right of root, only its state folder, which is given to it
const CENTRAL_UID: u32 = 10001;

/// Gives a folder and all it holds to the central's user (links themselves, not followed)
fn give(p: &std::path::Path) -> std::io::Result<()> {
    std::os::unix::fs::lchown(p, Some(CENTRAL_UID), Some(CENTRAL_UID))?;
    if p.is_dir() && !p.is_symlink() {
        for e in std::fs::read_dir(p)? {
            give(&e?.path())?;
        }
    }
    Ok(())
}

fn leave_root(state: &std::path::Path) -> anyhow::Result<()> {
    if !crate::util::is_root() {
        return Ok(());
    }
    // Only a folder of its own: never / or one holding Caddy's configuration
    let s = state.canonicalize().unwrap_or_else(|_| state.to_path_buf());
    anyhow::ensure!(s.parent().is_some() && !s.join("Caddyfile").exists(), "STATE_DIR {} : un dossier propre au central est attendu (pas / ni celui du Caddyfile)", state.display());
    std::fs::create_dir_all(&s)?;
    give(&s).map_err(|e| anyhow::anyhow!("STATE_DIR {} : non confié à l'utilisateur {CENTRAL_UID} ({e}) ; sinon, lancez le central sous cet utilisateur (user: \"{CENTRAL_UID}:{CENTRAL_UID}\", dossier à lui)", state.display()))?;
    // SAFETY: plain system calls, with no pointer but a null list of groups;
    // groups, then group, then user (the order that leaves none of root's)
    let ok = unsafe { libc::setgroups(0, std::ptr::null()) == 0 && libc::setgid(CENTRAL_UID) == 0 && libc::setuid(CENTRAL_UID) == 0 };
    // SAFETY: plain reads of the ids
    let left = unsafe { libc::geteuid() != 0 && libc::getuid() != 0 && libc::getegid() != 0 && libc::getgid() != 0 };
    anyhow::ensure!(ok && left, "le central n'a pas pu quitter root : {} ; sinon, lancez-le sous user: \"{CENTRAL_UID}:{CENTRAL_UID}\"", std::io::Error::last_os_error());
    eprintln!("central: running as user {CENTRAL_UID}, not root");
    Ok(())
}

fn checks(cfg: &Config) -> anyhow::Result<()> {
    anyhow::ensure!(cfg.servers_errors.is_empty(), "{}", cfg.servers_errors.join("\n"));
    anyhow::ensure!(!cfg.servers.is_empty(), "SERVERS : au moins un agent attendu (SERVERS=nom=http://hôte:port, jeton dans SERVER_TOKEN_<NOM>)");
    anyhow::ensure!(cfg.state_dir_set, "STATE_DIR attendu : dossier des jetons et des sessions du central (anciennement sous CONF_DIR/.caddy-sites-ui : déplacez-le, voir le README)");
    Ok(())
}

/// Serves the page until it is stopped
pub async fn run(cfg: Arc<Config>) -> anyhow::Result<()> {
    let auth = auth::Auth::new(&cfg)?;
    if cfg.auth.public_url.is_none() && cfg.ui_host.is_empty() && cfg.auth.allowed_hosts.is_empty() {
        eprintln!("central: PUBLIC_URL, UI_HOST and ALLOWED_HOSTS empty: the page answers only to addresses, localhost and names without a dot (421 otherwise)");
    }
    if auth.off() {
        // Without a login, whatever reaches the central drives every server: said on purpose
        anyhow::ensure!(
            cfg.servers.len() < 2 || cfg.auth_off,
            "aucune connexion (AUTH_USER ou OIDC_ISSUER) alors que cette page pilote plusieurs serveurs : tout ce qui joint le central les piloterait tous. Ajoutez une connexion, ou AUTH=off pour la laisser à un proxy devant (voir « Login » dans le README)"
        );
        eprintln!("auth: no login: protect this page in front (Caddy forward_auth, access list); MCP tokens only read");
    }
    let central = Arc::new(Central::new(&cfg, auth));
    futures_util::future::join_all(central.servers.iter().map(|s| central.check(s))).await;
    central.spawn_checks();
    central.backup.start();
    central.spawn_backup_looks();
    central.spawn_alerts();
    let router = router::app(central.clone());
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    let names: Vec<&str> = central.servers.iter().map(|s| s.cfg.name.as_str()).collect();
    eprintln!("caddy-sites-ui central listening on {}, servers: {}", cfg.listen, names.join(", "));
    // With the client's address, for the limit of failed logins
    let service = router.into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, service).with_graceful_shutdown(crate::stopped(central.closing.clone())).await?;
    // A commit or a push running ends before the process does
    central.backup.settled().await;
    eprintln!("stopped");
    Ok(())
}

