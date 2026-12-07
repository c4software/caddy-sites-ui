//! caddy-sites-ui: manage Caddy site files from a web page and watch the
//! access log live (feed, map, graph). No login of its own: put it behind
//! Caddy's forward_auth or an access list.
//!
//! Layout:
//! - `config`, `settings`: environment and what the settings page saves
//! - `sites`, `caddy`: site files, Caddyfile reading, validate and reload
//! - `logs`, `geo`: access log follower, IP geolocation
//! - `app`: state shared by the API and the workers
//! - `api`: HTTP handlers, `web`: the page

mod alerts;
mod api;
mod app;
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
mod search;
mod settings;
mod sites;
mod stats;
mod web;

use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Arc::new(config::Config::from_env());
    bootstrap::init_conf(&cfg)?;
    let geo = Arc::new(geo::Geo::new(cfg.geo_dir.clone()));
    let logs = Arc::new(logs::Logs::new(cfg.clone(), geo.clone()));
    {
        let geo = geo.clone();
        std::thread::spawn(move || geo.refresh_loop());
        let logs = logs.clone();
        std::thread::spawn(move || logs.follow());
    }
    let app = Arc::new(app::App::new(cfg.clone(), logs, geo));
    api::stream::spawn_ticker(app.clone());
    api::stream::spawn_health(app.clone());
    api::stream::spawn_blocks(app.clone());
    api::alerts::spawn(app.clone());

    let router = api::router(app.clone()).fallback(web::serve).with_state(app);
    let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    eprintln!("caddy-sites-ui listening on {}", cfg.listen);
    axum::serve(listener, router).await?;
    Ok(())
}
