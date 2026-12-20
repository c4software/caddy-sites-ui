//! Settings page, certificates: how they are obtained as the configuration
//! says (global options, each `tls` directive and the sites it serves),
//! the DNS providers Caddy has, and how it goes (certificates by authority,
//! failures). Read-only; variables are named, never read.

use super::Shared;
use crate::domain::caddyfile::{self, snippets, tls};
use crate::domain::{certs, sites::SiteInfo};
use crate::http::error::{internal, ApiResult};
use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A `tls` directive with where it is
fn place(kind: &str, name: &str, file: &str, t: &tls::Tls, sites: &[String]) -> Value {
    json!({ "where": kind, "name": name, "file": file, "tls": t, "sites": sites })
}

/// Sites importing each snippet, directly or through other snippets
fn sites_of_snippets(list: &[SiteInfo], bodies: &caddyfile::Bodies) -> HashMap<String, BTreeSet<String>> {
    // Snippets each snippet imports, then each site's
    let inner: HashMap<&str, Vec<String>> = bodies.iter().map(|(n, b)| (n.as_str(), caddyfile::imports_nodes(b))).collect();
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    for s in list.iter().filter(|s| s.enabled) {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut todo = caddyfile::imports(&s.raw);
        while let Some(i) = todo.pop() {
            if seen.insert(i.clone()) {
                todo.extend(inner.get(i.as_str()).cloned().unwrap_or_default());
            }
        }
        for i in seen {
            out.entry(i).or_default().insert(s.name.clone());
        }
    }
    out
}

pub async fn get(State(app): Shared) -> ApiResult {
    let list = app.site_list().map_err(|e| internal("Lecture des sites impossible", e))?;
    let bodies = app.bodies();
    let by_snippet = sites_of_snippets(&list, &bodies);
    let mut places: Vec<Value> = Vec::new();
    let mut global = tls::Global::default();
    // Sites served by a `tls` directive (their own, or a snippet's)
    let mut covered: BTreeSet<String> = BTreeSet::new();

    // The Caddyfile and the *.caddy next to it: global options, snippets, sites written there
    for path in snippets::conf_files(&app.cfg.conf_dir, &app.cfg.caddyfile) {
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let Ok(nodes) = caddyfile::parse(&text) else { continue };
        let file = path.file_name().map_or_default(|f| f.to_string_lossy().to_string());
        if path == app.cfg.caddyfile {
            global = tls::global(&nodes);
        }
        for n in nodes.iter().filter(|n| n.children.is_some() && !n.tokens.is_empty()) {
            let body = n.children.as_deref().unwrap_or_default();
            let snippet = n.tokens[0].strip_prefix('(').and_then(|x| x.strip_suffix(')'));
            for t in tls::directives(body) {
                match snippet {
                    Some(name) => {
                        let users: Vec<String> = by_snippet.get(name).map_or_default(|s| s.iter().cloned().collect());
                        covered.extend(users.iter().cloned());
                        places.push(place("snippet", name, &file, &t, &users));
                    }
                    None => places.push(place("block", &n.tokens.join(" "), &file, &t, &[])),
                }
            }
        }
    }
    // Site files with a `tls` of their own
    for s in &list {
        let Ok(nodes) = caddyfile::parse(&s.raw) else { continue };
        let file = format!("{}/{}.caddy{}", app.cfg.sites_subdir, s.name, if s.enabled { "" } else { ".off" });
        for t in tls::directives(&nodes) {
            if s.enabled {
                covered.insert(s.name.clone());
            }
            places.push(place("site", &s.name, &file, &t, std::slice::from_ref(&s.name)));
        }
    }
    // Enabled sites with a certificate and no `tls`: Caddy's defaults (or the global options)
    let defaults: Vec<&str> = list
        .iter()
        .filter(|s| s.enabled && !covered.contains(&s.name) && s.hosts.iter().any(|h| certs::tls_host(h).is_some()))
        .map(|s| s.name.as_str())
        .collect();

    // How it goes: certificates in use by authority, failures
    let view = crate::agent::service::certs::certs_view(&app, &list);
    let mut sources: BTreeMap<&str, usize> = BTreeMap::new();
    for c in view.certs.iter().filter(|c| !c.used.is_empty()) {
        *sources.entry(c.cert.source.as_str()).or_default() += 1;
    }
    let failing: Vec<Value> = crate::agent::service::certs::failing(&view).into_iter().map(|(s, f)| json!({ "site": s.site, "host": s.host, "failure": f })).collect();
    let providers = app.caddy.dns_providers().await;

    Ok(Json(json!({
        "global": global,
        "places": places,
        "defaults": defaults,
        "dns_providers": providers.as_ref().ok(),
        "dns_providers_error": providers.err().unwrap_or_default(),
        "certs": { "readable": view.readable, "sources": sources, "missing": view.missing.len() },
        "failing": failing,
        "log": view.log,
    })))
}
