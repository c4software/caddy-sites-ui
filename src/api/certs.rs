//! Certificates of the sites: which one serves each host, until when.

use super::Shared;
use crate::app::App;
use crate::http::error::{internal, ApiResult};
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

/// Certificates with the hosts of the sites given that they serve, and the hosts without one
pub fn certs_view(app: &App, list: &[crate::sites::SiteInfo]) -> CertsView {
    let found = certs::scan(&app.cfg.caddy_data_dir);
    let readable = found.is_some();
    let all = found.unwrap_or_default();
    // Per certificate (index in `all`): the hosts it serves
    let mut serves: Vec<Vec<Served>> = (0..all.len()).map(|_| Vec::new()).collect();
    let mut missing = Vec::new();
    let now = crate::util::time::now_secs() as i64;
    for s in list.iter().filter(|s| s.enabled) {
        for host in s.hosts.iter().filter_map(|h| certs::tls_host(h)) {
            let served = Served { site: s.name.clone(), host: host.clone() };
            match certs::for_host(&all, &host, now) {
                Some(i) => serves[i].push(served),
                None => missing.push(served),
            }
        }
    }
    let certs = all.into_iter().zip(serves).map(|(cert, used)| CertUse { state: certs::state(&cert, now), cert, used }).collect();
    CertsView { readable, dir: app.cfg.caddy_data_dir.clone(), certs, missing }
}

pub async fn list(State(app): Shared) -> ApiResult {
    let list = app.site_list().map_err(|e| internal("Lecture des sites impossible", e))?;
    Ok(Json(json!(certs_view(&app, &list))))
}
