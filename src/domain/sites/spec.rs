//! The "simple site" edited by the form, and the checks of what it holds

use crate::domain::invalid::{Invalid, Section};
use super::Snippets;
use crate::domain::caddyfile::tokenize;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Protect {
    /// Rate limit zone name
    pub zone: String,
    /// Requests per minute and per client IP
    pub rate: u32,
    /// Paths `AppSec` does not inspect (git transfers, runners' API…): the
    /// `public_skip` snippet then, given them after the zone and the rate
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub appsec_skip: Vec<String>,
}

/// Paths without `AppSec` of a protection
pub const MAX_SKIP: usize = 20;

/// A path pattern of Caddy's `path` matcher: /x, /x/*, *.git/*; nothing
/// Caddy would read as another token or a placeholder
pub fn ok_skip(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200 && (p.starts_with('/') || p.starts_with('*')) && p.chars().all(|c| c.is_ascii_graphic() && !"{}\"'`\\#".contains(c))
}

/// A path of a proxy site with its own target or access (Nginx Proxy
/// Manager's custom locations): `/api` is /api and what is under it (/api/…), not /apiv2
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Location {
    pub path: String,
    /// Empty: the site's target
    #[serde(default)]
    pub upstream: String,
    /// None: the site's access
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<PathAccess>,
}

/// Who reaches a path: as the site's fields of the same names
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PathAccess {
    /// Access snippet, empty for the Internet
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub sso: bool,
    #[serde(default)]
    pub protect: Option<Protect>,
}

/// Path of a location: absolute, plain characters, not the whole site, no
/// trailing / (it covers what is under it), no . or .. segment (Caddy cleans
/// them from requests: such a path would never match)
fn ok_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() > 1
        && p.len() <= 200
        && !p.ends_with('/')
        && !p.contains("//")
        && !p.split('/').any(|s| s == "." || s == "..")
        && p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-~".contains(c))
}

/// Most paths a site has
const MAX_LOCATIONS: usize = 32;

/// What a form site does
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Forwards to a target (`reverse_proxy`)
    #[default]
    Proxy,
    /// Sends visitors to another address (redir)
    Redirect,
    /// Serves the files of a directory (`file_server`)
    Static,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SiteSpec {
    #[serde(default)]
    pub kind: Kind,
    pub hosts: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Target of a proxy
    #[serde(default)]
    pub upstream: String,
    /// Address of a redirection: https://… or a domain
    #[serde(default)]
    pub redirect_to: String,
    /// Keep the path of the request (`{uri}` appended)
    #[serde(default)]
    pub keep_path: bool,
    /// 302 instead of 301
    #[serde(default)]
    pub temporary: bool,
    /// Folder served by a static site, as Caddy sees it
    #[serde(default)]
    pub root: String,
    /// List the files of folders without an index
    #[serde(default)]
    pub browse: bool,
    /// Strict-Transport-Security header (TLS snippet with or without HSTS)
    #[serde(default = "yes")]
    pub hsts: bool,
    /// Access snippet, empty for an Internet-facing site
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub sso: bool,
    /// `CrowdSec`, `AppSec` and rate limit (public snippet)
    #[serde(default)]
    pub protect: Option<Protect>,
    /// Send each chunk at once (streaming, server-sent events)
    #[serde(default)]
    pub streaming: bool,
    /// HTTPS upstream with a certificate that is not checked
    #[serde(default)]
    pub insecure_tls: bool,
    /// Pass the name asked for to the target (`header_up Host {host}`): for
    /// an HTTPS target, Caddy otherwise sends the target's address
    #[serde(default)]
    pub keep_host: bool,
    /// Largest request body, e.g. 10MB
    #[serde(default)]
    pub max_body: String,
    /// Proxy: paths with their own target and/or access, the site's options
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<Location>,
}

pub fn yes() -> bool {
    true
}

/// Base lines of a site: (import tls, import `tls_no_hsts`, HSTS header line)
pub(super) fn base_lines(hsts: bool, sn: &Snippets) -> (bool, bool, bool) {
    if hsts && !sn.tls.is_empty() {
        (true, false, false)
    } else {
        (false, !sn.tls_no_hsts.is_empty(), hsts)
    }
}

/// Site address of the form: a domain (`*.` for a wildcard label), an IPv4
/// or nothing, then an optional port (`:8080` alone listens on a port)
pub(super) fn ok_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let (name, port) = match h.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().map_or(true, |p| p == 0)) {
        return false;
    }
    if name.is_empty() {
        return port.is_some();
    }
    let name = name.strip_prefix("*.").unwrap_or(name);
    // Labels of letters, digits and inner hyphens
    name.split('.').all(|l| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Target of `reverse_proxy`: `host:port`, `http(s)://…` or `[ipv6]:port`; not
/// starting with `/` (Caddy would read it as a path matcher)
pub(super) fn ok_upstream(u: &str) -> bool {
    // A network address: host:port, [v6]:port or http(s)/h2c://…; no Unix
    // socket (unix/…: Caddy's admin socket, Docker's) nor SRV lookup
    let lower = u.to_ascii_lowercase();
    let form_ok = match lower.split_once("://") {
        Some((scheme, rest)) => ["http", "https", "h2c"].contains(&scheme) && !rest.is_empty() && !rest.contains('/'),
        None => !lower.contains('/'),
    };
    !u.is_empty() && form_ok && !lower.starts_with("unix/") && !lower.starts_with("unix:") && !lower.starts_with("srv+") && u.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:/[]".contains(c))
}

/// Text of a site from the editor: imports name snippets only (not files,
/// which `caddy validate` would read and quote back), and no {file.…}
/// placeholder (Caddy would serve any file it can read)
pub fn check_raw(text: &str) -> Result<(), String> {
    if text.contains("{file.") {
        return Err("Le marqueur {file.…} n'est pas permis dans un site".into());
    }
    for line in text.lines() {
        // A line this parser cannot read (a quote left open, glued to a
        // word) is split on spaces: whatever Caddy makes of it, an import is seen
        let words = tokenize(line).unwrap_or_else(|| line.split_whitespace().map(str::to_string).collect());
        let plain = |w: &str| w.chars().filter(|c| !"\"`\\".contains(*c)).collect::<String>();
        for (i, w) in words.iter().enumerate() {
            if plain(w) == "import" {
                let arg = words.get(i + 1).map_or("", String::as_str);
                if arg.is_empty() || !arg.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) {
                    return Err(format!("import {arg} : seul un snippet peut être importé, pas un fichier"));
                }
            }
        }
    }
    Ok(())
}

/// Scheme of a redirection address (http:// or https://, any case) and the rest
pub(super) fn split_scheme(u: &str) -> (Option<&str>, &str) {
    for s in ["https://", "http://"] {
        if u.get(..s.len()).is_some_and(|p| p.eq_ignore_ascii_case(s)) {
            return (Some(&u[..s.len()]), &u[s.len()..]);
        }
    }
    (None, u)
}

/// Address of a redirection: http(s)://host… or host…, the host a domain,
/// an IPv4 or a bracketed IPv6 with an optional port; then plain URL
/// characters (no spaces, quotes, braces: nothing Caddy would read as a
/// placeholder or a new token)
fn ok_url(u: &str) -> bool {
    let (_, rest) = split_scheme(u);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = if let Some(v6) = authority.strip_prefix('[') { match v6.split_once(']') {
        Some((ip, port)) if ip.parse::<std::net::Ipv6Addr>().is_ok() => port.is_empty() || port.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok()),
        _ => false,
    } } else {
        let (h, port) = authority.rsplit_once(':').unwrap_or((authority, ""));
        (port.is_empty() || port.parse::<u16>().is_ok()) && !authority.ends_with(':') && ok_host(h) && !h.contains('*') && !h.contains(':')
    };
    host && u.len() <= 500 && !tail.contains("://") && tail.chars().all(|c| c.is_ascii_alphanumeric() || "-._~:/?&=%+@!$,;#[]".contains(c))
}

/// Folder of a static site: an absolute path, plain characters
pub(super) fn ok_root(p: &str) -> bool {
    // Not the whole disk, nor a folder of the system or of Caddy (its
    // configuration, certificates, admin socket)
    const SYSTEM: [&str; 21] = ["etc", "config", "data", "proc", "sys", "dev", "root", "run", "var", "usr", "bin", "sbin", "lib", "lib64", "boot", "tmp", "caddy-data", "state", "logs", "geo", "home"];
    let first = p.trim_start_matches('/').split('/').next().unwrap_or("");
    // /var/www is the one usual place for sites under /var
    let first = if p == "/var/www" || p.starts_with("/var/www/") { "www" } else { first };
    p.starts_with('/')
        && p.len() <= 300
        && !p.contains("..")
        && !p.contains("//")
        && !first.is_empty()
        && !first.starts_with('.')
        && !SYSTEM.contains(&first)
        && p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
}

/// Size for `request_body` `max_size`: a number above zero (`10`, `2.5`) and a unit,
/// spaces allowed only before it (render removes them). No bare number: Caddy reads
/// it as bytes, and `500` meant for 500 MB caps uploads at 500 bytes
pub(super) fn ok_size(s: &str) -> bool {
    let s = s.trim_matches(' ');
    let digits = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').count();
    let (num, unit) = s.split_at(digits);
    let parts: Vec<&str> = num.split('.').collect();
    let well_formed = match parts.as_slice() {
        [i] => !i.is_empty(),
        [i, f] => !i.is_empty() && !f.is_empty(),
        _ => false,
    };
    well_formed && num.parse::<f64>().is_ok_and(|n| n > 0.0) && ["B", "KB", "MB", "GB", "KiB", "MiB", "GiB"].contains(&unit.trim_start_matches(' '))
}

/// Access snippet, connection and protection of a site or a path
fn check_access(access: &str, sso: bool, protect: Option<&Protect>, sn: &Snippets) -> Result<(), Invalid> {
    if !access.is_empty() && !sn.access.iter().any(|a| a.snippet == access) {
        return Err(Invalid::access(format!("accès inconnu : {access}")));
    }
    if sso && sn.sso.is_empty() {
        return Err(Invalid::access("aucun snippet de connexion configuré (SNIPPET_SSO)"));
    }
    if protect.is_some() && sn.public.is_empty() {
        return Err(Invalid::access("aucun snippet de protection configuré (SNIPPET_PUBLIC)"));
    }
    if let Some(p) = protect {
        if !p.appsec_skip.is_empty() && sn.public_skip.is_empty() {
            return Err(Invalid::access("chemins sans AppSec : aucun snippet de protection sans AppSec configuré (Réglages)"));
        }
        if p.appsec_skip.len() > MAX_SKIP {
            return Err(Invalid::access(format!("chemins sans AppSec : {MAX_SKIP} au plus")));
        }
        if let Some(bad) = p.appsec_skip.iter().find(|x| !ok_skip(x)) {
            return Err(Invalid::access(format!("chemin sans AppSec invalide : {bad} (/chemin, /chemin/* ou *.ext/*)")));
        }
        if p.zone.is_empty() || p.zone.len() > 64 || !p.zone.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) {
            return Err(Invalid::access(format!("nom de zone invalide : {}", p.zone)));
        }
        if p.rate == 0 || p.rate > 1_000_000 {
            return Err(Invalid::access("la limite doit être entre 1 et 1000000 requêtes par minute"));
        }
    }
    Ok(())
}

impl SiteSpec {
    pub fn check(&self, sn: &Snippets) -> Result<(), Invalid> {
        if self.hosts.is_empty() {
            return Err(Invalid::new(Section::Site, "il faut au moins un domaine"));
        }
        if let Some(h) = self.hosts.iter().find(|h| !ok_host(h)) {
            return Err(Invalid::new(Section::Site, format!("domaine invalide : {h}")));
        }
        match self.kind {
            Kind::Proxy if !ok_upstream(&self.upstream) => return Err(Invalid::new(Section::Site, format!("cible invalide : {}", self.upstream))),
            Kind::Redirect if !ok_url(&self.redirect_to) => return Err(Invalid::new(Section::Site, format!("adresse de redirection invalide : {}", self.redirect_to))),
            // The path is added after the address: a query or a fragment would end up before it
            Kind::Redirect if self.keep_path && self.redirect_to.contains(['?', '#']) => {
                return Err(Invalid::site("« garder le chemin » : l'adresse de redirection ne peut pas contenir ? ni #"))
            }
            Kind::Static if !ok_root(&self.root) => return Err(Invalid::site(format!("dossier invalide (chemin absolu attendu) : {}", self.root))),
            _ => {}
        }
        if !self.locations.is_empty() && self.kind != Kind::Proxy {
            return Err(Invalid::new(Section::Paths, "les chemins particuliers ne concernent que les sites relayés"));
        }
        if self.locations.len() > MAX_LOCATIONS {
            return Err(Invalid::new(Section::Paths, format!("{MAX_LOCATIONS} chemins au plus")));
        }
        let site_access = PathAccess { access: self.access.clone(), sso: self.sso, protect: self.protect.clone() };
        let mut zones: Vec<&str> = self.protect.iter().map(|p| p.zone.as_str()).collect();
        for (i, l) in self.locations.iter().enumerate() {
            if !ok_path(&l.path) {
                return Err(Invalid::new(Section::Paths, format!("chemin invalide (/api, /static/img ; sans / final) : {}", l.path)));
            }
            if let Some(p) = l.access.as_ref().and_then(|a| a.protect.as_ref()) {
                if zones.contains(&p.zone.as_str()) {
                    return Err(Invalid::new(Section::Paths, format!("{} : la zone de limite {} est déjà utilisée par ce site", l.path, p.zone)));
                }
                zones.push(&p.zone);
            }
            if !l.upstream.is_empty() && !ok_upstream(&l.upstream) {
                return Err(Invalid::new(Section::Paths, format!("cible invalide pour {} : {}", l.path, l.upstream)));
            }
            // Written as it is read back: the site's target or access given again is the site's
            if (l.upstream.is_empty() || l.upstream == self.upstream) && l.access.as_ref().is_none_or(|a| *a == site_access) {
                return Err(Invalid::new(Section::Paths, format!("{} : indiquez une cible ou un accès différent de celui du site", l.path)));
            }
            if let Some(a) = &l.access {
                check_access(&a.access, a.sso, a.protect.as_ref(), sn).map_err(|e| Invalid::new(Section::Paths, format!("{} : {e}", l.path)))?;
            }
            if self.locations[..i].iter().any(|o| o.path.eq_ignore_ascii_case(&l.path)) {
                return Err(Invalid::new(Section::Paths, format!("chemin en double : {}", l.path)));
            }
        }
        if self.kind != Kind::Proxy && (self.streaming || self.insecure_tls || self.keep_host) {
            return Err(Invalid::new(Section::Options, "streaming, cible HTTPS non vérifiée et nom demandé ne concernent que les sites relayés"));
        }
        check_access(&self.access, self.sso, self.protect.as_ref(), sn)?;
        if !self.max_body.is_empty() && !ok_size(&self.max_body) {
            let size = self.max_body.trim_matches(' ');
            if size.parse::<f64>().is_ok_and(|n| n > 0.0) {
                return Err(Invalid::new(Section::Options, format!("taille sans unité : {size} serait compté en octets, précisez l'unité (ex. {size}MB, {size}KB, {size}B)")));
            }
            return Err(Invalid::new(Section::Options, format!("taille invalide : {}", self.max_body)));
        }
        Ok(())
    }
}
