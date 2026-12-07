//! Certificates of the sites: which one serves each host, until when.

use super::Shared;
use crate::app::{internal, ApiResult, App};
use crate::{certs, sites};
use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

/// Certificates with the sites they serve, and the hosts without one
pub fn certs_value(app: &App) -> std::io::Result<Value> {
    let found = certs::scan(&app.cfg.caddy_data_dir);
    let all = found.clone().unwrap_or_default();
    let list = sites::list(&app.cfg.sites_dir, &app.snippets())?;
    // Per certificate (index in `all`): the hosts it serves
    let mut serves: Vec<Vec<Value>> = vec![Vec::new(); all.len()];
    let mut missing = Vec::new();
    for s in list.iter().filter(|s| s.enabled) {
        for host in s.hosts.iter().filter_map(|h| certs::tls_host(h)) {
            match certs::for_host(&all, &host) {
                Some(c) => {
                    let i = all.iter().position(|x| std::ptr::eq(x, c)).unwrap_or(0);
                    serves[i].push(json!({ "site": s.name, "host": host }));
                }
                None => missing.push(json!({ "site": s.name, "host": host })),
            }
        }
    }
    let now = crate::app::now() as i64;
    let list: Vec<Value> = all
        .iter()
        .zip(serves)
        .map(|(c, used)| {
            json!({
                "names": c.names, "issuer": c.issuer, "source": c.source,
                "not_before": c.not_before, "not_after": c.not_after,
                "state": certs::state(c, now), "used": used,
            })
        })
        .collect();
    Ok(json!({
        "readable": found.is_some(),
        "dir": app.cfg.caddy_data_dir,
        "certs": list,
        "missing": missing,
    }))
}

pub async fn list(State(app): Shared) -> ApiResult {
    certs_value(&app).map(Json).map_err(|e| internal("Lecture des certificats impossible", e))
}
