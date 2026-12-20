//! Certificates of the sites: which one serves each host, until when, and
//! why Caddy fails to obtain those it has not (read from its log)

use crate::agent::app::App;
use crate::domain::{acme, certs};
use crate::util::sync::Locked;
use serde::Serialize;

/// A host of an enabled site
#[derive(Serialize)]
pub struct Served {
    pub site: String,
    pub host: String,
    /// Why Caddy fails to obtain its certificate, when its log says
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<acme::Failure>,
}

/// A certificate, its state and the hosts it serves
#[derive(Serialize)]
pub struct CertUse {
    #[serde(flatten)]
    pub cert: certs::Cert,
    pub state: &'static str,
    pub used: Vec<Served>,
    /// Its renewal fails (not when it is valid for long still)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<acme::Failure>,
}

/// Whether Caddy's log can be read, for its failures
#[derive(Clone, Serialize)]
pub struct LogState {
    pub watched: bool,
    pub error: String,
}

#[derive(Serialize)]
pub struct CertsView {
    /// Caddy's data directory could be read
    pub readable: bool,
    pub dir: std::path::PathBuf,
    pub certs: Vec<CertUse>,
    /// Hosts that should have a certificate and have none
    pub missing: Vec<Served>,
    pub log: LogState,
}

/// Failures read from Caddy's log, and where the reading is
pub struct Watch {
    pub failures: acme::Failures,
    /// Start of the next read (Docker's `since`); 0 before the first
    since: i64,
    pub log: LogState,
}

impl Default for Watch {
    fn default() -> Self {
        Watch { failures: acme::Failures::default(), since: 0, log: LogState { watched: false, error: "Journal de Caddy pas encore lu".into() } }
    }
}

/// Lines read at most on the first read (a week back); then every line since
/// the last read, an answer cut at the size read being read on from its latest line
const FIRST_TAIL: u32 = 10_000;

/// Reads Caddy's log since the last time: true when the failures changed
pub async fn watch(app: &App) -> bool {
    let now = crate::util::time::now_secs();
    let since = app.acme.locked().since;
    let read = async {
        let ep = app.cfg.docker.as_ref().ok_or("API Docker non configurée (DOCKER_HOST) : journal de Caddy non lu")?;
        let list = crate::infra::docker::containers(ep).await?;
        let want = &app.cfg.caddy_container;
        let c = crate::infra::docker::find(&list, want).ok_or_else(|| format!("conteneur de Caddy introuvable ({want}, voir CADDY_CONTAINER)"))?;
        let (from, tail) = if since == 0 { (now - 7 * 86400, Some(FIRST_TAIL)) } else { (since, None) };
        crate::infra::docker::logs(ep, &c.name, from, tail).await
    };
    let got: Result<(String, bool), String> = read.await;
    let mut w = app.acme.locked();
    let before: Vec<_> = w.failures.list();
    match got {
        Ok((text, cut)) => {
            let latest = w.failures.read(&text, now);
            // Cut: the lines after the latest one read come next time (that
            // second read again); else all came up to now
            w.since = match latest {
                Some(t) if cut => t.max(since),
                _ => now,
            };
            w.log = LogState { watched: true, error: String::new() };
        }
        Err(e) => {
            if w.log.error != e {
                eprintln!("certs: Caddy's log not read: {e}");
            }
            w.log = LogState { watched: false, error: e };
        }
    }
    w.failures.forget_old(now);
    w.failures.list() != before
}

/// Certificates with the hosts of the sites given that they serve, and the hosts without one
pub fn certs_view(app: &App, list: &[crate::domain::sites::SiteInfo]) -> CertsView {
    let found = certs::scan(&app.cfg.caddy_data_dir);
    let readable = found.is_some();
    let all = found.unwrap_or_default();
    let w = app.acme.locked();
    // Per certificate (index in `all`): the hosts it serves
    let mut serves: Vec<Vec<Served>> = (0..all.len()).map(|_| Vec::new()).collect();
    let mut missing = Vec::new();
    let now = crate::util::time::now_secs();
    for s in list.iter().filter(|s| s.enabled) {
        for host in s.hosts.iter().filter_map(|h| certs::tls_host(h)) {
            if let Some(i) = certs::for_host(&all, &host, now) {
                serves[i].push(Served { site: s.name.clone(), host, failure: None });
            } else {
                let failure = w.failures.for_host(&host).cloned();
                missing.push(Served { site: s.name.clone(), host, failure });
            }
        }
    }
    let certs = all
        .into_iter()
        .zip(serves)
        .map(|(cert, used)| {
            let state = certs::state(&cert, now);
            // A failure from before the certificate was obtained is not its
            // renewal's (authorities date it back up to an hour). Its own
            // names only: a wildcard failing is another certificate
            // A stand-in from Caddy's authority comes just after the failure it stands in for
            let recent = |f: &&acme::Failure| (f.fallback && cert.source == acme::LOCAL) || (state != "ok" && f.last > cert.not_before + 3600);
            // Also a stand-in from Caddy's own authority while a public one fails
            let failure = if state == "ok" && cert.source != acme::LOCAL {
                None
            } else {
                cert.names.iter().find_map(|n| w.failures.exact(n).filter(recent)).cloned()
            };
            CertUse { cert, state, used, failure }
        })
        .collect();
    CertsView { readable, dir: app.cfg.caddy_data_dir.clone(), certs, missing, log: w.log.clone() }
}

/// Hosts of enabled sites whose certificate fails, with the failure: none
/// served, or one late to renew whose renewal fails
pub fn failing(view: &CertsView) -> Vec<(&Served, &acme::Failure)> {
    let missing = view.missing.iter().filter_map(|m| m.failure.as_ref().map(|f| (m, f)));
    let renewals = view.certs.iter().filter_map(|c| c.failure.as_ref().map(|f| (c, f))).flat_map(|(c, f)| c.used.iter().map(move |u| (u, f)));
    missing.chain(renewals).collect()
}
