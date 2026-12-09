//! caddy-sites-ui: manage Caddy site files from a web page and watch the
//! access log live (feed, map, graph), for one or more Caddy servers.
//! MODE=agent next to each Caddy (files, logs, certificates); MODE=central
//! for the page, which drives the agents: login through OIDC, one user from
//! the environment, or none (behind Caddy's forward_auth or an access
//! list), and an MCP server at /mcp for AI agents.
//!
//! Layout:
//! - `agent`, `central`: the two modes
//! - `config`, `settings`: environment and what the settings page saves
//! - `sites`, `caddy`: site files, Caddyfile reading, validate and reload
//! - `logs`, `geo`: access log follower, IP geolocation
//! - `app`: state shared by the API and the workers
//! - `api`: HTTP handlers, `web`: the page
//! - `auth`: login and sessions, `mcp`: the MCP server

mod agent;
mod api;
mod app;
mod auth;
mod blocks;
mod bootstrap;
mod caddy;
mod central;
mod certs;
mod config;
mod docker;
mod geo;
mod health;
mod history;
mod http;
mod logs;
mod mcp;
mod mcplog;
mod search;
mod settings;
mod sites;
mod stats;
mod tokens;
mod util;
mod web;

use std::sync::Arc;

fn main() -> anyhow::Result<()> {
    // `caddy-sites-ui hash-password`: the hash of the password read on stdin, for AUTH_PASSWORD_HASH
    if std::env::args().nth(1).as_deref() == Some("hash-password") {
        let mut pw = String::new();
        std::io::stdin().read_line(&mut pw)?;
        let pw = pw.trim_end_matches(['\r', '\n']);
        anyhow::ensure!(!pw.is_empty(), "mot de passe vide");
        println!("{}", auth::password::hash(pw)?);
        return Ok(());
    }
    let cfg = Arc::new(config::Config::from_env());
    // The central leaves root before any thread is started
    if cfg.mode == Some(config::RunMode::Central) {
        central_checks(&cfg)?;
        leave_root(&cfg.state_dir)?;
    }
    let rt = tokio::runtime::Runtime::new()?;
    match cfg.mode {
        Some(config::RunMode::Agent) => rt.block_on(agent_main(cfg)),
        Some(config::RunMode::Central) => rt.block_on(central_main(cfg)),
        None => {
            eprintln!("MODE=agent (à côté de chaque Caddy) ou MODE=central (la page) attendu : depuis la 1.0, la page pilote un agent par serveur ; voir « Migrating to 1.0 » dans le README");
            std::process::exit(2);
        }
    }
}

async fn agent_main(cfg: Arc<config::Config>) -> anyhow::Result<()> {
    anyhow::ensure!(cfg.agent_token.as_ref().is_some_and(|t| t.0.len() >= 32 && t.0.bytes().all(|b| b.is_ascii_graphic())), "AGENT_TOKEN : jeton d'au moins 32 caractères imprimables, sans espace, attendu (par ex. openssl rand -hex 32), le même que SERVER_TOKEN_<NOM> au central");
    // A typo must not leave writable a server meant to be only watched
    let ro = std::env::var("AGENT_READONLY").unwrap_or_default().trim().to_ascii_lowercase();
    anyhow::ensure!(matches!(ro.as_str(), "" | "on" | "off" | "true" | "false" | "1" | "0" | "yes" | "no"), "AGENT_READONLY : on ou off attendu");
    // Only watched: nothing written, not even the first Caddyfile
    if !cfg.agent_read_only {
        bootstrap::init_conf(&cfg)?;
    }
    let geo = Arc::new(geo::Geo::new(cfg.geo_dir.clone()));
    let logs = Arc::new(logs::Logs::new(cfg.clone(), geo.clone()));
    {
        let geo = geo.clone();
        std::thread::spawn(move || geo.refresh_loop());
    }
    let app = Arc::new(app::App::new(cfg.clone(), logs.clone(), geo));
    // The sites' hosts known before the logs are read: theirs are kept whole
    let _ = app.site_list();
    std::thread::spawn(move || logs.follow());
    api::stream::spawn_ticker(app.clone());
    api::stream::spawn_health(app.clone());
    // Expired blocks are taken out by a change: not on a server only watched
    if !cfg.agent_read_only {
        api::stream::spawn_blocks(app.clone());
    }
    // Alerts were taken out in 0.4.0: say so to those who had set them
    if ["ALERTS", "ALERT_WEBHOOK_URL", "ALERT_TELEGRAM_TOKEN", "ALERT_TELEGRAM_CHAT"].iter().any(|v| std::env::var(v).is_ok_and(|s| !s.trim().is_empty())) {
        eprintln!("alerts: no longer sent by caddy-sites-ui (ALERTS, ALERT_* ignored); poll /api/status from a monitoring tool, see the README");
    }
    // Settings of the page, now the central's: say where they went
    let moved: Vec<&str> = ["OIDC_ISSUER", "AUTH_USER", "MCP_TOKEN", "STATUS_TOKEN", "PUBLIC_URL"].into_iter().filter(|v| std::env::var(v).is_ok_and(|s| !s.trim().is_empty())).collect();
    if !moved.is_empty() {
        eprintln!("agent: {} ignored here: set them on the central", moved.join(", "));
    }
    let router = agent::router(app.clone());
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    eprintln!("caddy-sites-ui agent {} listening on {}", cfg.agent_name, cfg.listen);
    axum::serve(listener, router).with_graceful_shutdown(stopped(app.closing.clone())).await?;
    // A change whose page went away, or an expiry of blocks, runs outside
    // any request: it ends before the process does
    let _edit = app.edit.lock().await;
    app.caddy.settled().await;
    eprintln!("stopped");
    Ok(())
}

/// User the central runs as when started as root (the image): it needs no
/// right of root, only its state folder, which is given to it
const CENTRAL_UID: u32 = 10001;

fn leave_root(state: &std::path::Path) -> anyhow::Result<()> {
    // SAFETY: plain system calls, with no pointer but a null list of groups
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    fn give(p: &std::path::Path) -> std::io::Result<()> {
        std::os::unix::fs::lchown(p, Some(CENTRAL_UID), Some(CENTRAL_UID))?;
        if p.is_dir() && !p.is_symlink() {
            for e in std::fs::read_dir(p)? {
                give(&e?.path())?;
            }
        }
        Ok(())
    }
    // Only a folder of its own: never / or one holding Caddy's configuration
    let s = state.canonicalize().unwrap_or_else(|_| state.to_path_buf());
    anyhow::ensure!(s.parent().is_some() && !s.join("Caddyfile").exists(), "STATE_DIR {} : un dossier propre au central est attendu (pas / ni celui du Caddyfile)", state.display());
    std::fs::create_dir_all(&s)?;
    give(&s).map_err(|e| anyhow::anyhow!("STATE_DIR {} : non confié à l'utilisateur {CENTRAL_UID} ({e}) ; sinon, lancez le central sous cet utilisateur (user: \"{CENTRAL_UID}:{CENTRAL_UID}\", dossier à lui)", state.display()))?;
    // SAFETY: as above; groups, then group, then user (the order that leaves none of root's)
    let ok = unsafe { libc::setgroups(0, std::ptr::null()) == 0 && libc::setgid(CENTRAL_UID) == 0 && libc::setuid(CENTRAL_UID) == 0 };
    // SAFETY: plain reads of the ids
    let left = unsafe { libc::geteuid() != 0 && libc::getuid() != 0 && libc::getegid() != 0 && libc::getgid() != 0 };
    anyhow::ensure!(ok && left, "le central n'a pas pu quitter root : {} ; sinon, lancez-le sous user: \"{CENTRAL_UID}:{CENTRAL_UID}\"", std::io::Error::last_os_error());
    eprintln!("central: running as user {CENTRAL_UID}, not root");
    Ok(())
}

fn central_checks(cfg: &config::Config) -> anyhow::Result<()> {
    anyhow::ensure!(cfg.servers_errors.is_empty(), "{}", cfg.servers_errors.join("\n"));
    anyhow::ensure!(!cfg.servers.is_empty(), "SERVERS : au moins un agent attendu (SERVERS=nom=http://hôte:port, jeton dans SERVER_TOKEN_<NOM>)");
    anyhow::ensure!(cfg.state_dir_set, "STATE_DIR attendu : dossier des jetons et des sessions du central (anciennement sous CONF_DIR/.caddy-sites-ui : déplacez-le, voir le README)");
    Ok(())
}

async fn central_main(cfg: Arc<config::Config>) -> anyhow::Result<()> {
    let auth = auth::Auth::new(&cfg)?;
    if cfg.auth.public_url.is_none() && cfg.ui_host.is_empty() && cfg.auth.allowed_hosts.is_empty() {
        eprintln!("central: PUBLIC_URL, UI_HOST and ALLOWED_HOSTS empty: the page answers only to addresses, localhost and names without a dot (421 otherwise)");
    }
    if auth.off() {
        // Without a login, whatever reaches the central drives every server: said on purpose
        anyhow::ensure!(
            cfg.servers.len() < 2 || std::env::var("AUTH").is_ok_and(|v| v.trim() == "off"),
            "aucune connexion (AUTH_USER ou OIDC_ISSUER) alors que cette page pilote plusieurs serveurs : tout ce qui joint le central les piloterait tous. Ajoutez une connexion, ou AUTH=off pour la laisser à un proxy devant (voir « Login » dans le README)"
        );
        eprintln!("auth: no login: protect this page in front (Caddy forward_auth, access list); MCP tokens only read");
    }
    let central = Arc::new(central::Central::new(cfg.clone(), auth));
    futures_util::future::join_all(central.servers.iter().map(|s| central.check(s))).await;
    central.spawn_checks();
    let router = central::api_router(central.clone())
        .merge(auth::router())
        .route("/mcp", axum::routing::any(mcp::handle))
        // For the container's healthcheck: open, says nothing
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .fallback(web::serve)
        .layer(axum::middleware::from_fn_with_state(central.clone(), auth::gate))
        .with_state(central.clone());
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    let names: Vec<&str> = central.servers.iter().map(|s| s.cfg.name.as_str()).collect();
    eprintln!("caddy-sites-ui central listening on {}, servers: {}", cfg.listen, names.join(", "));
    // With the client's address, for the limit of failed logins
    let service = router.into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, service).with_graceful_shutdown(stopped(central.closing.clone())).await?;
    eprintln!("stopped");
    Ok(())
}

/// Stop asked (SIGTERM from `docker stop`, or Ctrl-C): no new connection,
/// the live streams end, and the requests running finish, a change among
/// them, so that its files are never left half applied
async fn stopped(closing: tokio::sync::watch::Sender<bool>) {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
    eprintln!("stopping: waiting for the requests running");
    closing.send_replace(true);
    // A request that never ends (a client that stops reading) does not hold the stop up
    tokio::spawn(async {
        // Longer than a change at its slowest (check, reload, putting back: 105 s)
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        eprintln!("stopped: requests still running after 120 s");
        std::process::exit(1);
    });
}
