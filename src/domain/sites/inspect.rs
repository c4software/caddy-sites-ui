//! What a site file does, as far as it can be told: hosts, targets, the
//! protections it imports

use super::{Snippets, SiteSpec};
use crate::domain::caddyfile::{leading_comment, parse, split_hosts, Bodies, Node};
use serde::Serialize;

/// What can be read from any site file
#[derive(Debug, Clone, Default, Serialize)]
pub struct Features {
    pub tls: bool,
    pub hsts: bool,
    pub access: String,
    pub sso: bool,
    pub crowdsec: bool,
    pub appsec: bool,
    pub rate_limit: bool,
    pub http_only: bool,
    pub upstreams: Vec<String>,
}

fn scan(nodes: &[Node], sn: &Snippets, bodies: &Bodies, f: &mut Features) {
    scan_depth(nodes, sn, bodies, f, 0);
}

fn scan_depth(nodes: &[Node], sn: &Snippets, bodies: &Bodies, f: &mut Features, depth: u8) {
    for n in nodes {
        let t: Vec<&str> = n.tokens.iter().map(String::as_str).collect();
        if let ["import", s, ..] = t.as_slice() {
            if *s == sn.tls {
                (f.tls, f.hsts) = (true, true);
            }
            if *s == sn.tls_no_hsts {
                f.tls = true;
            }
            if *s == sn.sso {
                f.sso = true;
            }
            if sn.access.iter().any(|a| a.snippet == *s) && f.access.is_empty() {
                f.access = s.to_string();
            }
            // What the snippet holds (CrowdSec, HSTS, forward_auth…)
            if depth < 4 {
                if let Some(body) = bodies.get(*s) {
                    scan_depth(body, sn, bodies, f, depth + 1);
                }
            }
        }
        match t.as_slice() {
            ["forward_auth", ..] => f.sso = true,
            ["crowdsec", ..] => f.crowdsec = true,
            ["appsec", ..] => f.appsec = true,
            ["rate_limit", ..] => f.rate_limit = true,
            ["reverse_proxy", rest @ ..] => {
                for u in rest.iter().filter(|u| !u.starts_with('@') && !u.starts_with('/') && **u != "*") {
                    if !f.upstreams.iter().any(|x| x == u) {
                        f.upstreams.push(u.to_string());
                    }
                }
            }
            ["header", h, ..] if h.trim_start_matches(['?', '+', '-']) == "Strict-Transport-Security" => {
                f.hsts = true;
            }
            _ => {}
        }
        if let Some(c) = &n.children {
            scan_depth(c, sn, bodies, f, depth);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteInfo {
    /// File name without extension
    pub name: String,
    pub enabled: bool,
    pub hosts: Vec<String>,
    pub description: String,
    /// Editable with the form
    pub spec: Option<SiteSpec>,
    pub features: Features,
    pub raw: String,
    /// The file could not be read as a Caddyfile (shown as advanced)
    pub parse_error: Option<String>,
}

/// `bodies`: what the snippets imported hold
pub fn describe(name: &str, enabled: bool, raw: String, sn: &Snippets, bodies: &Bodies) -> SiteInfo {
    let mut features = Features::default();
    let mut hosts = Vec::new();
    let parse_error = match parse(&raw) {
        Ok(nodes) => {
            for n in nodes.iter().filter(|n| n.children.is_some()) {
                if n.tokens.first().is_none_or(|t| t.starts_with('(')) {
                    continue;
                }
                let h = split_hosts(&n.tokens);
                if h.iter().all(|h| h.starts_with("http://")) {
                    features.http_only = true;
                }
                hosts.extend(h);
            }
            if hosts.iter().any(|h| !h.starts_with("http://")) {
                features.http_only = false;
            }
            scan(&nodes, sn, bodies, &mut features);
            None
        }
        Err(e) => Some(e),
    };
    let spec = SiteSpec::from_text(&raw, sn);
    // With paths, what the whole file holds says little: the site's own access
    // is read without them (each path's is in spec.locations)
    if let Some(sp) = spec.as_ref().filter(|sp| !sp.locations.is_empty()) {
        let own = SiteSpec { locations: Vec::new(), ..sp.clone() };
        if let Ok(nodes) = parse(&own.render(sn)) {
            let upstreams = std::mem::take(&mut features.upstreams);
            features = Features::default();
            scan(&nodes, sn, bodies, &mut features);
            features.upstreams = upstreams;
        }
    }
    SiteInfo {
        name: name.to_string(),
        enabled,
        description: leading_comment(&raw),
        spec,
        hosts,
        features,
        raw,
        parse_error,
    }
}
