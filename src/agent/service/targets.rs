//! Targets of the enabled sites and of the ports that do not answer, for the
//! monitoring (`/api/status`) and the alerts (`/api/attack`)

use crate::agent::app::App;
use crate::domain::outages::Down;
use crate::domain::sites::SiteInfo;
use std::collections::HashMap;

/// Those down at the last check, with what uses them
pub fn down(app: &App, sites: &[SiteInfo]) -> Vec<Down> {
    let mut by_target: HashMap<String, Vec<String>> = HashMap::new();
    for site in sites.iter().filter(|x| x.enabled) {
        for u in &site.features.upstreams {
            by_target.entry(u.clone()).or_default().push(site.name.clone());
        }
    }
    for (name, target) in app.port_targets() {
        by_target.entry(target).or_default().push(format!("port {name}"));
    }
    let health = app.health.snapshot();
    let mut down: Vec<Down> = by_target
        .into_iter()
        .filter_map(|(target, sites)| health.get(&target).filter(|h| !h.ok).map(|h| Down { sites, since: h.since, error: h.error.clone(), target: target.clone() }))
        .collect();
    down.sort_by(|a, b| a.target.cmp(&b.target));
    down
}

/// The same for the alerts, which ask every minute: the checks go on, none is
/// waited for. None while they are off, or not done lately
pub fn watched(app: &App, sites: &[SiteInfo]) -> Option<Vec<Down>> {
    app.health.asked();
    let every = app.cfg.health_interval?;
    (app.health.age() <= every.saturating_mul(2).saturating_add(30)).then(|| down(app, sites))
}
