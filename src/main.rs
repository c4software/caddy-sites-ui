//! caddy-sites-ui: manage Caddy site files from a web page and watch the
//! access log live (feed, map, graph), for one or more Caddy servers.
//! MODE=agent next to each Caddy (files, logs, certificates); MODE=central
//! for the page, which drives the agents: login through OIDC, one user from
//! the environment, or none (behind Caddy's `forward_auth` or an access
//! list), and an MCP server at /mcp for AI agents.
//!
//! Layout, each layer using only those below it:
//! - `agent`, `central`: the two modes (the central never uses the agent's code)
//! - `infra`: Caddy, its files and logs, Docker, geolocation, target checks
//! - `domain`: Caddyfile reading, site files, settings, blocks, certificates,
//!   statistics
//! - `http`: errors, request checks, the agent protocol; `util`: helpers;
//!   `config`: the environment

mod agent;
mod central;
mod config;
mod domain;
mod http;
mod infra;
mod util;

use std::sync::Arc;

fn main() -> anyhow::Result<()> {
    // `caddy-sites-ui hash-password`: the hash of the password read on stdin, for AUTH_PASSWORD_HASH
    if std::env::args_os().nth(1).is_some_and(|a| a == "hash-password") {
        let mut pw = String::new();
        std::io::stdin().read_line(&mut pw)?;
        let pw = pw.trim_end_matches(['\r', '\n']);
        anyhow::ensure!(!pw.is_empty(), "mot de passe vide");
        println!("{}", central::auth::password::hash(pw)?);
        return Ok(());
    }
    // `caddy-sites-ui credential get`: git's credential helper for the backups' HTTPS forge
    if std::env::args_os().nth(1).is_some_and(|a| a == "credential") {
        let action = std::env::args().nth(2).unwrap_or_default();
        central::backup::credential::run(&action)?;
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
        () = term => {}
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
