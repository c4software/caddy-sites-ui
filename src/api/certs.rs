//! Certificates of the sites: which one serves each host, until when.

use super::Shared;
use crate::app::{internal, ApiResult, App};
use crate::certs;
use axum::extract::State;
use axum::Json;
use serde::Serialize;
use serde_json::json;

/// A host of an enabled site
#[derive(Serialize)]
pub struct Served {
    pub site: String,
    pub host: String,
}

/// A certificate, its state and the hosts it serves
#[derive(Serialize)]
pub struct CertUse {
    #[serde(flatten)]
    pub cert: certs::Cert,
    pub state: &'static str,
    pub used: Vec<Served>,
}

#[derive(Serialize)]
pub struct CertsView {
    /// Caddy's data directory could be read
    pub readable: bool,
    pub dir: std::path::PathBuf,
    pub certs: Vec<CertUse>,
    /// Hosts that should have a certificate and have none
    pub missing: Vec<Served>,
}

/// Certificates with the sites they serve, and the hosts without one
pub fn certs_view(app: &App) -> std::io::Result<CertsView> {
    let found = certs::scan(&app.cfg.caddy_data_dir);
    let all = found.clone().unwrap_or_default();
    let list = app.site_list()?;
    // Per certificate (index in `all`): the hosts it serves
    let mut serves: Vec<Vec<Served>> = (0..all.len()).map(|_| Vec::new()).collect();
    let mut missing = Vec::new();
    let now = crate::app::now() as i64;
    for s in list.iter().filter(|s| s.enabled) {
        for host in s.hosts.iter().filter_map(|h| certs::tls_host(h)) {
            let served = Served { site: s.name.clone(), host: host.clone() };
            match certs::for_host(&all, &host, now) {
                Some(c) => {
                    let i = all.iter().position(|x| std::ptr::eq(x, c)).unwrap_or(0);
                    serves[i].push(served);
                }
                None => missing.push(served),
            }
        }
    }
    let certs = all.into_iter().zip(serves).map(|(cert, used)| CertUse { state: certs::state(&cert, now), cert, used }).collect();
    Ok(CertsView { readable: found.is_some(), dir: app.cfg.caddy_data_dir.clone(), certs, missing })
}

pub async fn list(State(app): Shared) -> ApiResult {
    certs_view(&app).map(|v| Json(json!(v))).map_err(|e| internal("Lecture des certificats impossible", e))
}
