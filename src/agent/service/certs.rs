//! Certificates of the sites: which one serves each host, until when, and
//! why Caddy fails to obtain those it has not (read from its log)

use crate::agent::app::App;
use crate::domain::alerts::{CertIssue, MAX_CERTS};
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

/// Seconds a failure lasts before an alert tells of it: Caddy tries again,
/// and a new site's name is often not there at once
const TOLD_AFTER: i64 = 3600;

/// Certificates of enabled sites an alert tells of: expired, expiring soon,
/// or that Caddy fails to obtain or renew
pub fn to_tell(view: &CertsView, now: i64) -> Vec<CertIssue> {
    let issue = |f: &acme::Failure, not_after| {
        let why = if f.hint.is_empty() { "cause dans l'onglet Certificats".into() } else { f.hint.clone() };
        CertIssue { name: f.name.clone(), not_after, why }
    };
    let lasting = |f: &&acme::Failure| now - f.since >= TOLD_AFTER;
    let missing = view.missing.iter().filter_map(|m| m.failure.as_ref().filter(lasting)).map(|f| issue(f, None));
    let used = view.certs.iter().filter(|c| !c.used.is_empty()).filter_map(|c| match c.failure.as_ref().filter(lasting) {
        // A stand-in from Caddy's own authority: the one wanted is not there
        Some(f) => Some(issue(f, (!f.fallback || c.cert.source != acme::LOCAL).then_some(c.cert.not_after))),
        None => matches!(c.state, "expiring" | "expired").then(|| CertIssue { name: c.cert.names.first().cloned().unwrap_or_default(), not_after: Some(c.cert.not_after), why: String::new() }),
    });
    let mut out: Vec<CertIssue> = missing.chain(used).collect();
    // The most pressing first: none at all, then by end; one line per name
    out.sort_by(|a, b| (a.not_after, &a.name).cmp(&(b.not_after, &b.name)));
    let mut seen = std::collections::HashSet::new();
    out.retain(|c| seen.insert(c.name.clone()));
    out.truncate(MAX_CERTS);
    out
}

/// Hosts of enabled sites whose certificate fails, with the failure: none
/// served, or one late to renew whose renewal fails
pub fn failing(view: &CertsView) -> Vec<(&Served, &acme::Failure)> {
    let missing = view.missing.iter().filter_map(|m| m.failure.as_ref().map(|f| (m, f)));
    let renewals = view.certs.iter().filter_map(|c| c.failure.as_ref().map(|f| (c, f))).flat_map(|(c, f)| c.used.iter().map(move |u| (u, f)));
    missing.chain(renewals).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn told_of() {
        let (now, day) = (100 * 86400, 86400);
        let failure = |name: &str, since, hint: &str, fallback| acme::Failure { name: name.into(), code: "", hint: hint.into(), error: "secret detail".into(), since, last: now, attempts: 3, retry: None, issuer: "acme".into(), fallback };
        let host = |h: &str, failure| Served { site: "s".into(), host: h.into(), failure };
        let cert = |name: &str, left: i64, state, used: bool, failure: Option<acme::Failure>| CertUse {
            cert: certs::Cert { names: vec![name.into()], issuer: "x".into(), source: if left < day { acme::LOCAL } else { "acme" }.into(), not_before: 0, not_after: now + left },
            state,
            used: if used { vec![host(name, None)] } else { Vec::new() },
            failure,
        };
        let view = CertsView {
            readable: true,
            dir: "/data".into(),
            certs: vec![
                cert("ok.example", 60 * day, "ok", true, None),
                cert("old.example", -day, "expired", false, None),
                cert("soon.example", 3 * day, "expiring", true, None),
                cert("late.example", 20 * day, "renew", true, None),
                cert("stuck.example", 20 * day, "renew", true, Some(failure("stuck.example", now - day, "délai dépassé", false))),
                cert("both.example", 10 * day, "renew", true, Some(failure("both.example", now - day, "refusé", true))),
                cert("standin.example", day / 2, "ok", true, Some(failure("standin.example", now - day, "", true))),
            ],
            // Two hosts of one wildcard; a site just made
            missing: vec![
                host("a.w.example", Some(failure("*.w.example", now - day, "jeton refusé", false))),
                host("b.w.example", Some(failure("*.w.example", now - day, "jeton refusé", false))),
                host("new.example", Some(failure("new.example", now - 60, "nom introuvable", false))),
                host("quiet.example", None),
            ],
            log: LogState { watched: true, error: String::new() },
        };
        let got: Vec<(String, Option<i64>, String)> = to_tell(&view, now).into_iter().map(|c| (c.name, c.not_after.map(|t| (t - now) / day), c.why)).collect();
        let want = |n: &str, left, why: &str| (n.to_string(), left, why.to_string());
        assert_eq!(
            got,
            [
                want("*.w.example", None, "jeton refusé"),
                want("standin.example", None, "cause dans l'onglet Certificats"),
                want("soon.example", Some(3), ""),
                want("both.example", Some(10), "refusé"),
                want("stuck.example", Some(20), "délai dépassé"),
            ]
        );
    }
}
