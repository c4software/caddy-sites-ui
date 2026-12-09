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
mod search;
mod settings;
mod sites;
mod stats;
mod util;

use std::sync::Arc;

fn main() -> anyhow::Result<()> {
    // `caddy-sites-ui hash-password`: the hash of the password read on stdin, for AUTH_PASSWORD_HASH
    if std::env::args().nth(1).as_deref() == Some("hash-password") {
        let mut pw = String::new();
        std::io::stdin().read_line(&mut pw)?;
        let pw = pw.trim_end_matches(['\r', '\n']);
        anyhow::ensure!(!pw.is_empty(), "mot de passe vide");
        println!("{}", central::auth::password::hash(pw)?);
        return Ok(());
    }
    let cfg = Arc::new(config::Config::from_env());
    // The central leaves root before any thread is started
    if cfg.mode == Some(config::RunMode::Central) {
        central::prepare(&cfg)?;
    }
    let rt = tokio::runtime::Runtime::new()?;
    match cfg.mode {
        Some(config::RunMode::Agent) => rt.block_on(agent::run(cfg)),
        Some(config::RunMode::Central) => rt.block_on(central::run(cfg)),
        None => {
            eprintln!("MODE=agent (à côté de chaque Caddy) ou MODE=central (la page) attendu : depuis la 1.0, la page pilote un agent par serveur ; voir « Migrating to 1.0 » dans le README");
            std::process::exit(2);
        }
    }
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
