//! caddy-sites-ui: manage Caddy site files from a web page and watch the
//! access log live (feed, map, graph). Login through OIDC, one user from the
//! environment, or none (behind Caddy's forward_auth or an access list).
//! An MCP server at /mcp for agents.
//!
//! Layout:
//! - `config`, `settings`: environment and what the settings page saves
//! - `sites`, `caddy`: site files, Caddyfile reading, validate and reload
//! - `logs`, `geo`: access log follower, IP geolocation
//! - `app`: state shared by the API and the workers
//! - `api`: HTTP handlers, `web`: the page
//! - `auth`: login and sessions, `mcp`: the MCP server

mod api;
mod app;
mod auth;
mod blocks;
mod bootstrap;
mod caddy;
mod certs;
mod config;
mod docker;
mod geo;
mod health;
mod history;
mod logs;
mod mcp;
mod mcplog;
mod search;
mod settings;
mod sites;
mod stats;
mod sync;
mod tokens;
mod web;

use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
    bootstrap::init_conf(&cfg)?;
    let auth = auth::Auth::new(&cfg)?;
    let geo = Arc::new(geo::Geo::new(cfg.geo_dir.clone()));
    let logs = Arc::new(logs::Logs::new(cfg.clone(), geo.clone()));
    {
        let geo = geo.clone();
        std::thread::spawn(move || geo.refresh_loop());
    }
    let app = Arc::new(app::App::new(cfg.clone(), logs.clone(), geo, auth));
    // The sites' hosts known before the logs are read: theirs are kept whole
    let _ = app.site_list();
    std::thread::spawn(move || logs.follow());
    api::stream::spawn_ticker(app.clone());
    api::stream::spawn_health(app.clone());
    api::stream::spawn_blocks(app.clone());
    // Alerts were taken out in 0.4.0: say so to those who had set them
    if ["ALERTS", "ALERT_WEBHOOK_URL", "ALERT_TELEGRAM_TOKEN", "ALERT_TELEGRAM_CHAT"].iter().any(|v| std::env::var(v).is_ok_and(|s| !s.trim().is_empty())) {
        eprintln!("alerts: no longer sent by caddy-sites-ui (ALERTS, ALERT_* ignored); poll /api/status from a monitoring tool, see the README");
    }

    let router = api::router(app.clone())
        .merge(auth::router())
        .route("/mcp", axum::routing::any(mcp::handle))
        // For the container's healthcheck: open, says nothing
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .fallback(web::serve)
        .layer(axum::middleware::from_fn_with_state(app.clone(), auth::gate))
        .with_state(app.clone());
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    eprintln!("caddy-sites-ui listening on {}", cfg.listen);
    // With the client's address, for the limit of failed logins
    let service = router.into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, service).with_graceful_shutdown(stopped(app.clone())).await?;
    // A change whose page went away, or an expiry of blocks, runs outside
    // any request: it ends before the process does
    let _edit = app.edit.lock().await;
    app.caddy.settled().await;
    eprintln!("stopped");
    Ok(())
}

/// Stop asked (SIGTERM from `docker stop`, or Ctrl-C): no new connection,
/// the live streams end, and the requests running finish, a change among
/// them, so that its files are never left half applied
async fn stopped(app: Arc<app::App>) {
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
    app.closing.send_replace(true);
    // A request that never ends (a client that stops reading) does not hold the stop up
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        eprintln!("stopped: requests still running after 60 s");
        std::process::exit(0);
    });
}
