//! What the handlers and the background workers both use

pub mod blocks;
pub mod certs;
pub mod ports;
pub mod targets;
pub mod traffic;
pub mod unlimited;

use crate::agent::app::App;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

/// Settings and state of this agent, for the page
pub fn info(app: &App) -> Value {
    json!({
        "base_domain": app.cfg.base_domain,
        "sites_subdir": app.cfg.sites_subdir,
        "home": app.cfg.home,
        "snippets": app.snippets(),
        "geo": app.geo.ready(),
        "loading": app.logs.loading.load(Ordering::Relaxed),
        "backlog_days": app.cfg.backlog_days,
        "version": env!("CARGO_PKG_VERSION"),
        "server": app.cfg.agent_name,
        "health_checks": app.cfg.health_interval.is_some(),
    })
}
