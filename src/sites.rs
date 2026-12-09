//! Site files: a light Caddyfile reader, the "simple site" model edited by the
//! form, and the text it generates.
//!
//! A file is "simple" when it holds one site block made only of the directives
//! the form knows (snippets, request_body, reverse_proxy and two options).
//! Anything else is "advanced": listed with what can be detected, edited as text.

use crate::config::Snippets;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const ENABLED_EXT: &str = ".caddy";
/// HSTS line written when no snippet carries it
pub const HSTS_VALUE: &str = "\"max-age=63072000; includeSubDomains\"";
pub const DISABLED_EXT: &str = ".caddy.off";

// ---------------------------------------------------------------- Caddyfile tree

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub tokens: Vec<String>,
    pub children: Option<Vec<Node>>,
    /// First and last line (0-based) of the directive or block
    pub span: (usize, usize),
}

impl Node {
    pub fn is(&self, words: &[&str]) -> bool {
        self.tokens.len() == words.len() && self.tokens.iter().zip(words).all(|(a, b)| a == b)
    }
}

/// Splits one line into tokens. Quotes and backquotes group words; `#` at the
/// start of a token begins a comment. Returns None for an unclosed quote.
fn tokenize(line: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            break;
        }
        let mut tok = String::new();
        if c == '"' || c == '`' {
            let quote = c;
            tok.push(chars.next()?);
            let mut closed = false;
            while let Some(ch) = chars.next() {
                tok.push(ch);
                if ch == '\\' && quote == '"' {
                    if let Some(n) = chars.next() {
                        tok.push(n);
                    }
                    continue;
                }
                if ch == quote {
                    closed = true;
                    break;
                }
            }
            // Caddy goes on with the same token after a closing quote ("x"{ is x{):
            // refused rather than read differently from Caddy
            if !closed || chars.peek().is_some_and(|n| !n.is_whitespace()) {
                return None;
            }
        } else {
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                tok.push(ch);
                chars.next();
            }
        }
        tokens.push(tok);
    }
    Some(tokens)
}

/// Reads a Caddyfile fragment into a tree of directives and blocks.
pub fn parse(text: &str) -> Result<Vec<Node>, String> {
    let mut stack: Vec<Node> = vec![Node { tokens: vec![], children: Some(vec![]), span: (0, 0) }];
    for (n, line) in text.lines().enumerate() {
        let mut tokens = tokenize(line).ok_or_else(|| format!("line {}: unclosed quote", n + 1))?;
        if tokens.is_empty() {
            continue;
        }
        if tokens.iter().any(|t| t.starts_with("<<")) {
            return Err(format!("line {}: heredoc", n + 1));
        }
        if tokens.len() == 1 && tokens[0] == "}" {
            if stack.len() < 2 {
                return Err(format!("line {}: unexpected }}", n + 1));
            }
            let mut node = stack.pop().unwrap();
            node.span.1 = n;
            stack.last_mut().unwrap().children.as_mut().unwrap().push(node);
            continue;
        }
        let opens = tokens.last().map(|t| t == "{").unwrap_or(false);
        if opens {
            tokens.pop();
        }
        // Checked after removing the opening brace: `} other {` must not pass
        if tokens.iter().any(|t| t == "{" || t == "}") {
            return Err(format!("line {}: brace in the middle of a line", n + 1));
        }
        if opens {
            stack.push(Node { tokens, children: Some(vec![]), span: (n, n) });
            continue;
        }
        stack.last_mut().unwrap().children.as_mut().unwrap().push(Node { tokens, children: None, span: (n, n) });
    }
    if stack.len() != 1 {
        return Err("unclosed block".into());
    }
    Ok(stack.pop().unwrap().children.unwrap())
}

/// Comment lines at the top of the file, before anything else
fn leading_comment(text: &str) -> String {
    text.lines()
        .take_while(|l| l.trim_start().starts_with('#') || l.trim().is_empty())
        .filter(|l| l.trim_start().starts_with('#'))
        .map(|l| l.trim_start().trim_start_matches('#').trim().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

fn split_hosts(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .flat_map(|t| t.split(','))
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .collect()
}

// ---------------------------------------------------------------- simple site

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Protect {
    /// Rate limit zone name
    pub zone: String,
    /// Requests per minute and per client IP
    pub rate: u32,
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
    /// Forwards to a target (reverse_proxy)
    #[default]
    Proxy,
    /// Sends visitors to another address (redir)
    Redirect,
    /// Serves the files of a directory (file_server)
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
    /// CrowdSec, AppSec and rate limit (public snippet)
    #[serde(default)]
    pub protect: Option<Protect>,
    /// Send each chunk at once (streaming, server-sent events)
    #[serde(default)]
    pub streaming: bool,
    /// HTTPS upstream with a certificate that is not checked
    #[serde(default)]
    pub insecure_tls: bool,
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

/// Base lines of a site: (import tls, import tls_no_hsts, HSTS header line)
fn base_lines(hsts: bool, sn: &Snippets) -> (bool, bool, bool) {
    if hsts && !sn.tls.is_empty() {
        (true, false, false)
    } else {
        (false, !sn.tls_no_hsts.is_empty(), hsts)
    }
}

/// Site address of the form: a domain (`*.` for a wildcard label), an IPv4
/// or nothing, then an optional port (`:8080` alone listens on a port)
fn ok_host(h: &str) -> bool {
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

/// Target of reverse_proxy: `host:port`, `http(s)://…` or `[ipv6]:port`; not
/// starting with `/` (Caddy would read it as a path matcher)
fn ok_upstream(u: &str) -> bool {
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
                let arg = words.get(i + 1).map(String::as_str).unwrap_or("");
                if arg.is_empty() || !arg.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) {
                    return Err(format!("import {arg} : seul un snippet peut être importé, pas un fichier"));
                }
            }
        }
    }
    Ok(())
}

/// Scheme of a redirection address (http:// or https://, any case) and the rest
fn split_scheme(u: &str) -> (Option<&str>, &str) {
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
    let host = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((ip, port)) if ip.parse::<std::net::Ipv6Addr>().is_ok() => port.is_empty() || port.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok()),
            _ => false,
        },
        None => {
            let (h, port) = authority.rsplit_once(':').unwrap_or((authority, ""));
            (port.is_empty() || port.parse::<u16>().is_ok()) && !authority.ends_with(':') && ok_host(h) && !h.contains('*') && !h.contains(':')
        }
    };
    host && u.len() <= 500 && !tail.contains("://") && tail.chars().all(|c| c.is_ascii_alphanumeric() || "-._~:/?&=%+@!$,;#[]".contains(c))
}

/// Folder of a static site: an absolute path, plain characters
fn ok_root(p: &str) -> bool {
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

/// Size for request_body max_size: a number above zero (`10`, `2.5`), spaces
/// allowed only before the unit (render removes them)
fn ok_size(s: &str) -> bool {
    let s = s.trim_matches(' ');
    let digits = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').count();
    let (num, unit) = s.split_at(digits);
    let parts: Vec<&str> = num.split('.').collect();
    let well_formed = match parts.as_slice() {
        [i] => !i.is_empty(),
        [i, f] => !i.is_empty() && !f.is_empty(),
        _ => false,
    };
    well_formed && num.parse::<f64>().is_ok_and(|n| n > 0.0) && ["", "B", "KB", "MB", "GB", "KiB", "MiB", "GiB"].contains(&unit.trim_start_matches(' '))
}

/// Access snippet, connection and protection of a site or a path
fn check_access(access: &str, sso: bool, protect: &Option<Protect>, sn: &Snippets) -> Result<(), String> {
    if !access.is_empty() && !sn.access.iter().any(|a| a.snippet == access) {
        return Err(format!("accès inconnu : {access}"));
    }
    if sso && sn.sso.is_empty() {
        return Err("aucun snippet de connexion configuré (SNIPPET_SSO)".into());
    }
    if protect.is_some() && sn.public.is_empty() {
        return Err("aucun snippet de protection configuré (SNIPPET_PUBLIC)".into());
    }
    if let Some(p) = protect {
        if p.zone.is_empty() || p.zone.len() > 64 || !p.zone.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) {
            return Err(format!("nom de zone invalide : {}", p.zone));
        }
        if p.rate == 0 || p.rate > 1_000_000 {
            return Err("la limite doit être entre 1 et 1000000 requêtes par minute".into());
        }
    }
    Ok(())
}

/// Import lines of an access, a connection and a protection
fn access_lines(out: &mut String, indent: &str, access: &str, sso: bool, protect: &Option<Protect>, sn: &Snippets) {
    if !access.is_empty() {
        *out += &format!("{indent}import {access}\n");
    }
    if sso {
        *out += &format!("{indent}import {}\n", sn.sso);
    }
    if let Some(p) = protect {
        *out += &format!("{indent}import {} {} {}\n", sn.public, p.zone, p.rate);
    }
}

pub fn ok_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c))
        && !name.ends_with(".caddy")
        && !name.ends_with(".caddy.off")
        && !name.contains("..")
}

impl SiteSpec {
    pub fn check(&self, sn: &Snippets) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err("il faut au moins un domaine".into());
        }
        if let Some(h) = self.hosts.iter().find(|h| !ok_host(h)) {
            return Err(format!("domaine invalide : {h}"));
        }
        match self.kind {
            Kind::Proxy if !ok_upstream(&self.upstream) => return Err(format!("cible invalide : {}", self.upstream)),
            Kind::Redirect if !ok_url(&self.redirect_to) => return Err(format!("adresse de redirection invalide : {}", self.redirect_to)),
            // The path is added after the address: a query or a fragment would end up before it
            Kind::Redirect if self.keep_path && self.redirect_to.contains(['?', '#']) => {
                return Err("« garder le chemin » : l'adresse de redirection ne peut pas contenir ? ni #".into())
            }
            Kind::Static if !ok_root(&self.root) => return Err(format!("dossier invalide (chemin absolu attendu) : {}", self.root)),
            _ => {}
        }
        if !self.locations.is_empty() && self.kind != Kind::Proxy {
            return Err("les chemins particuliers ne concernent que les sites relayés".into());
        }
        if self.locations.len() > MAX_LOCATIONS {
            return Err(format!("{MAX_LOCATIONS} chemins au plus"));
        }
        let site_access = PathAccess { access: self.access.clone(), sso: self.sso, protect: self.protect.clone() };
        let mut zones: Vec<&str> = self.protect.iter().map(|p| p.zone.as_str()).collect();
        for (i, l) in self.locations.iter().enumerate() {
            if !ok_path(&l.path) {
                return Err(format!("chemin invalide (/api, /static/img ; sans / final) : {}", l.path));
            }
            if let Some(p) = l.access.as_ref().and_then(|a| a.protect.as_ref()) {
                if zones.contains(&p.zone.as_str()) {
                    return Err(format!("{} : la zone de limite {} est déjà utilisée par ce site", l.path, p.zone));
                }
                zones.push(&p.zone);
            }
            if !l.upstream.is_empty() && !ok_upstream(&l.upstream) {
                return Err(format!("cible invalide pour {} : {}", l.path, l.upstream));
            }
            // Written as it is read back: the site's target or access given again is the site's
            if (l.upstream.is_empty() || l.upstream == self.upstream) && l.access.as_ref().is_none_or(|a| *a == site_access) {
                return Err(format!("{} : indiquez une cible ou un accès différent de celui du site", l.path));
            }
            if let Some(a) = &l.access {
                check_access(&a.access, a.sso, &a.protect, sn).map_err(|e| format!("{} : {e}", l.path))?;
            }
            if self.locations[..i].iter().any(|o| o.path.eq_ignore_ascii_case(&l.path)) {
                return Err(format!("chemin en double : {}", l.path));
            }
        }
        if self.kind != Kind::Proxy && (self.streaming || self.insecure_tls) {
            return Err("streaming et cible HTTPS non vérifiée ne concernent que les sites relayés".into());
        }
        check_access(&self.access, self.sso, &self.protect, sn)?;
        if !self.max_body.is_empty() && !ok_size(&self.max_body) {
            return Err(format!("taille invalide : {}", self.max_body));
        }
        Ok(())
    }

    /// Caddyfile text for this site
    pub fn render(&self, sn: &Snippets) -> String {
        let mut out = String::new();
        for line in self.description.lines().map(str::trim).filter(|l| !l.is_empty()) {
            out += &format!("# {line}\n");
        }
        out += &format!("{} {{\n", self.hosts.join(", "));
        let (tls, plain, header) = base_lines(self.hsts, sn);
        if tls {
            out += &format!("\timport {}\n", sn.tls);
        }
        if plain {
            out += &format!("\timport {}\n", sn.tls_no_hsts);
        }
        if header {
            out += &format!("\theader Strict-Transport-Security {HSTS_VALUE}\n");
        }
        // With paths, the site's access goes in its handle, after theirs
        let paths = self.kind == Kind::Proxy && !self.locations.is_empty();
        if !paths {
            access_lines(&mut out, "\t", &self.access, self.sso, &self.protect, sn);
        }
        if !self.max_body.is_empty() {
            out += &format!("\trequest_body {{\n\t\tmax_size {}\n\t}}\n", self.max_body.replace(' ', ""));
        }
        match self.kind {
            Kind::Redirect => {
                let code = if self.temporary { "temporary" } else { "permanent" };
                out += &format!("\tredir {}{} {code}\n", self.redirect_url(), if self.keep_path { "{uri}" } else { "" });
            }
            Kind::Static => {
                out += &format!("\troot * {}\n\tfile_server{}\n", self.root, if self.browse { " browse" } else { "" });
            }
            Kind::Proxy if paths => {
                // One handle runs per request, the first that matches: the longest
                // path first (Caddy keeps the order of handles with named matchers), the site last
                let mut locations: Vec<&Location> = self.locations.iter().collect();
                locations.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.path.cmp(&b.path)));
                for (i, l) in locations.into_iter().enumerate() {
                    // `;`: a parameter some servers (Java) take off the path, /admin;x/y served as /admin/y
                    out += &format!("\t@path{} path {p} {p}/* {p};*\n\thandle @path{} {{\n", i + 1, i + 1, p = l.path);
                    match &l.access {
                        Some(a) => access_lines(&mut out, "\t\t", &a.access, a.sso, &a.protect, sn),
                        None => access_lines(&mut out, "\t\t", &self.access, self.sso, &self.protect, sn),
                    }
                    self.render_proxy(&mut out, "\t\t", if l.upstream.is_empty() { &self.upstream } else { &l.upstream });
                    out += "\t}\n";
                }
                out += "\thandle {\n";
                access_lines(&mut out, "\t\t", &self.access, self.sso, &self.protect, sn);
                self.render_proxy(&mut out, "\t\t", &self.upstream);
                out += "\t}\n";
            }
            Kind::Proxy => self.render_proxy(&mut out, "\t", &self.upstream),
        }
        out += "}\n";
        out
    }

    /// Redirection address with its scheme, without the trailing / when the path is kept
    fn redirect_url(&self) -> String {
        let u = self.redirect_to.trim();
        let u = match split_scheme(u) {
            (Some(_), _) => u.to_string(),
            (None, _) => format!("https://{u}"),
        };
        if self.keep_path { u.trim_end_matches('/').to_string() } else { u }
    }

    fn render_proxy(&self, out: &mut String, i: &str, upstream: &str) {
        if self.streaming || self.insecure_tls {
            *out += &format!("{i}reverse_proxy {upstream} {{\n");
            if self.streaming {
                *out += &format!("{i}\tflush_interval -1\n");
            }
            if self.insecure_tls {
                *out += &format!("{i}\ttransport http {{\n{i}\t\ttls_insecure_skip_verify\n{i}\t}}\n");
            }
            *out += &format!("{i}}}\n");
        } else {
            *out += &format!("{i}reverse_proxy {upstream}\n");
        }
    }

    /// Reads a file written by `render` (or by hand in the same shape)
    pub fn from_text(text: &str, sn: &Snippets) -> Option<SiteSpec> {
        // Comments other than the leading ones: the form would drop them, so
        // the site stays in text mode
        let leading = text.lines().take_while(|l| l.trim_start().starts_with('#') || l.trim().is_empty()).count();
        // A comment starts a token: `#` in a URL (…/a#b) is not one
        let comment = |l: &str| l.trim_start().starts_with('#') || l.contains(" #") || l.contains("\t#");
        if text.lines().skip(leading).any(comment) {
            return None;
        }
        let nodes = parse(text).ok()?;
        let [site] = nodes.as_slice() else { return None };
        let body = site.children.as_ref()?;
        if site.tokens.is_empty() || site.tokens[0].starts_with('(') || site.tokens[0].contains("://") {
            return None;
        }
        let mut spec = SiteSpec {
            hosts: split_hosts(&site.tokens),
            description: leading_comment(text),
            ..Default::default()
        };
        let (mut tls, mut plain, mut header, mut proxy) = (false, false, false, false);
        // Options of each reverse_proxy (streaming, insecure): the same on all
        let mut options: Vec<(bool, bool)> = Vec::new();
        // Paths: (prefix, or None for the site's own handle, last), access, target
        let mut handles: Vec<(Option<String>, PathAccess, String)> = Vec::new();
        let mut matcher: Option<(String, String)> = None;
        // What the site does: proxy, redirection, or root + file_server
        let (mut redirect, mut root, mut files) = (false, false, false);
        for n in body {
            let t: Vec<&str> = n.tokens.iter().map(String::as_str).collect();
            match (t.as_slice(), &n.children) {
                (["import", s], None) if !sn.tls.is_empty() && *s == sn.tls && !tls => tls = true,
                (["import", s], None) if !sn.tls_no_hsts.is_empty() && *s == sn.tls_no_hsts && !plain => plain = true,
                (["header", "Strict-Transport-Security", v], None) if *v == HSTS_VALUE && !header => header = true,
                (["import", s], None) if *s == sn.sso && !spec.sso => spec.sso = true,
                (["import", s], None)
                    if spec.access.is_empty() && sn.access.iter().any(|a| a.snippet == *s) =>
                {
                    spec.access = s.to_string()
                }
                (["import", s, zone, rate], None) if *s == sn.public && spec.protect.is_none() => {
                    spec.protect = Some(Protect { zone: zone.to_string(), rate: rate.parse().ok()? })
                }
                (["request_body"], Some(c)) if spec.max_body.is_empty() => match c.as_slice() {
                    [m] if m.tokens.len() == 2 && m.tokens[0] == "max_size" && m.children.is_none() => {
                        spec.max_body = m.tokens[1].clone()
                    }
                    _ => return None,
                },
                (["redir", to, code], None) if !redirect && (*code == "permanent" || *code == "temporary") => {
                    redirect = true;
                    spec.kind = Kind::Redirect;
                    spec.temporary = *code == "temporary";
                    match to.strip_suffix("{uri}") {
                        Some(base) => (spec.redirect_to, spec.keep_path) = (base.to_string(), true),
                        None => spec.redirect_to = to.to_string(),
                    }
                }
                (["root", "*", dir], None) if !root => {
                    root = true;
                    spec.root = dir.to_string();
                }
                (["file_server", rest @ ..], None) if !files && (rest.is_empty() || rest == ["browse"]) => {
                    files = true;
                    spec.kind = Kind::Static;
                    spec.browse = !rest.is_empty();
                }
                (["reverse_proxy", up], c) if !proxy => {
                    proxy = true;
                    spec.upstream = up.to_string();
                    options.push(proxy_options(c.as_deref())?);
                }
                // A path's matcher, just before its handle: @pathN path /p /p/* /p;*
                ([m, "path", p, under, param], None) if m.starts_with("@path") && matcher.is_none() && *under == format!("{p}/*") && *param == format!("{p};*") => {
                    matcher = Some((m.to_string(), p.to_string()));
                }
                (["handle", rest @ ..], Some(c)) if rest.len() <= 1 => {
                    let path = match rest {
                        [m] => match matcher.take() {
                            Some((name, p)) if name == *m && *m == format!("@path{}", handles.len() + 1) => Some(p),
                            _ => return None,
                        },
                        _ if matcher.is_none() => None,
                        _ => return None,
                    };
                    let (a, up, o) = read_handle(c, sn)?;
                    options.push(o);
                    handles.push((path, a, up));
                }
                _ => return None,
            }
        }
        // Locations without the site's own target, or with other options: text mode
        if let Some(&(streaming, insecure)) = options.first() {
            if options.iter().any(|o| *o != (streaming, insecure)) {
                return None;
            }
            (spec.streaming, spec.insecure_tls) = (streaming, insecure);
        }
        if matcher.is_some() {
            return None;
        }
        if !handles.is_empty() {
            // The site's access is in its own handle, the last one: none outside
            let (None, site, up) = handles.pop()? else { return None };
            if proxy || redirect || root || files || !spec.access.is_empty() || spec.sso || spec.protect.is_some() || handles.is_empty() {
                return None;
            }
            (proxy, spec.upstream, spec.access, spec.sso, spec.protect) = (true, up, site.access.clone(), site.sso, site.protect.clone());
            for (path, a, up) in handles {
                spec.locations.push(Location {
                    path: path?,
                    upstream: if up == spec.upstream { String::new() } else { up },
                    access: (a != site).then_some(a),
                });
            }
            // In the order render writes (Caddy follows the file's): else text mode
            if spec.locations.windows(2).any(|w| (w[1].path.len(), &w[0].path) > (w[0].path.len(), &w[1].path)) {
                return None;
            }
        }
        // The base lines must be exactly the ones `render` writes
        spec.hsts = tls || header;
        let ok_base = base_lines(spec.hsts, sn) == (tls, plain, header);
        // Exactly one action: a proxy, a redirection, or a folder served
        let one = match (proxy, redirect, root || files) {
            (true, false, false) | (false, true, false) => true,
            (false, false, true) => root && files,
            _ => false,
        };
        (ok_base && one && spec.check(sn).is_ok()).then_some(spec)
    }
}

/// Options of a reverse_proxy block: (streaming, insecure TLS)
fn proxy_options(c: Option<&[Node]>) -> Option<(bool, bool)> {
    let (mut streaming, mut insecure) = (false, false);
    for o in c.into_iter().flatten() {
        if o.is(&["flush_interval", "-1"]) && o.children.is_none() && !streaming {
            streaming = true;
        } else if o.is(&["transport", "http"])
            && matches!(o.children.as_deref(), Some([t]) if t.is(&["tls_insecure_skip_verify"]) && t.children.is_none())
            && !insecure
        {
            insecure = true;
        } else {
            return None;
        }
    }
    Some((streaming, insecure))
}

/// A handle written by `render`: access imports, then one reverse_proxy
fn read_handle(body: &[Node], sn: &Snippets) -> Option<(PathAccess, String, (bool, bool))> {
    let mut a = PathAccess::default();
    let [imports @ .., proxy] = body else { return None };
    for n in imports {
        let t: Vec<&str> = n.tokens.iter().map(String::as_str).collect();
        match (t.as_slice(), &n.children) {
            (["import", s], None) if !sn.sso.is_empty() && *s == sn.sso && !a.sso => a.sso = true,
            (["import", s], None) if a.access.is_empty() && sn.access.iter().any(|x| x.snippet == *s) => a.access = s.to_string(),
            (["import", s, zone, rate], None) if *s == sn.public && a.protect.is_none() => a.protect = Some(Protect { zone: zone.to_string(), rate: rate.parse().ok()? }),
            _ => return None,
        }
    }
    let [kw, up] = proxy.tokens.as_slice() else { return None };
    if kw != "reverse_proxy" {
        return None;
    }
    Some((a, up.clone(), proxy_options(proxy.children.as_deref())?))
}

/// Snippets imported anywhere in parsed directives
pub fn imports_nodes(nodes: &[Node]) -> Vec<String> {
    let mut out = Vec::new();
    walk_imports(nodes, &mut out);
    out
}

fn walk_imports(nodes: &[Node], out: &mut Vec<String>) {
    for n in nodes {
        if n.tokens.len() >= 2 && n.tokens[0] == "import" && !out.contains(&n.tokens[1]) {
            out.push(n.tokens[1].clone());
        }
        if let Some(c) = &n.children {
            walk_imports(c, out);
        }
    }
}

/// Snippets imported anywhere in a site file
pub fn imports(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(nodes) = parse(text) {
        walk_imports(&nodes, &mut out);
    }
    out
}

// ---------------------------------------------------------------- listing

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

fn scan(nodes: &[Node], sn: &Snippets, f: &mut Features) {
    scan_depth(nodes, sn, f, 0)
}

fn scan_depth(nodes: &[Node], sn: &Snippets, f: &mut Features, depth: u8) {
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
                if let Some(body) = sn.bodies.get(*s) {
                    scan_depth(body, sn, f, depth + 1);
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
                f.hsts = true
            }
            _ => {}
        }
        if let Some(c) = &n.children {
            scan_depth(c, sn, f, depth);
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

pub fn describe(name: &str, enabled: bool, raw: String, sn: &Snippets) -> SiteInfo {
    let mut features = Features::default();
    let mut hosts = Vec::new();
    let parse_error = match parse(&raw) {
        Ok(nodes) => {
            for n in nodes.iter().filter(|n| n.children.is_some()) {
                if n.tokens.first().map(|t| t.starts_with('(')).unwrap_or(true) {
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
            scan(&nodes, sn, &mut features);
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
            scan(&nodes, sn, &mut features);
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

/// Site file name from a directory entry: (name, enabled)
pub fn entry_name(file: &str) -> Option<(String, bool)> {
    if let Some(n) = file.strip_suffix(DISABLED_EXT) {
        return ok_name(n).then(|| (n.to_string(), false));
    }
    file.strip_suffix(ENABLED_EXT).filter(|n| ok_name(n)).map(|n| (n.to_string(), true))
}

pub fn list(dir: &Path, sn: &Snippets) -> std::io::Result<Vec<SiteInfo>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.file_name().to_string_lossy().to_string();
        let Some((name, enabled)) = entry_name(&file) else { continue };
        // Unreadable (rights, not UTF-8): listed with the reason, not as an empty file
        match std::fs::read_to_string(entry.path()) {
            Ok(raw) => out.push(describe(&name, enabled, raw, sn)),
            Err(e) => {
                let mut info = describe(&name, enabled, String::new(), sn);
                info.parse_error = Some(format!("fichier illisible : {e}"));
                out.push(info);
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AccessProfile;

    fn sn() -> Snippets {
        Snippets {
            tls: "base_hsts".into(),
            tls_no_hsts: "base".into(),
            sso: "sso".into(),
            public: "public".into(),
            access: vec![
                AccessProfile { snippet: "lan".into(), label: "LAN".into() },
                AccessProfile { snippet: "office".into(), label: "Office".into() },
            ],
            bodies: crate::sites::parse("(public) {\n\tcrowdsec\n\trate_limit {\n\t}\n}\n")
                .unwrap()
                .into_iter()
                .map(|n| ("public".to_string(), n.children.unwrap()))
                .collect(),
        }
    }

    const DASH: &str = "# Dashboard\ndash.example.com {\n\timport base_hsts\n\timport lan\n\timport sso\n\treverse_proxy dashboard:8080\n}\n";
    const EXT: &str = "# Cloud: self-signed upstream\next.example.com {\n\timport base_hsts\n\timport lan\n\treverse_proxy https://nextcloud:443 {\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}\n}\n";
    const HASS: &str = "hass.example.com {\n\timport base_hsts\n\timport public hass 600\n\trequest_body {\n\t\tmax_size 10MB\n\t}\n\treverse_proxy 192.168.1.10:8123 {\n\t\tflush_interval -1\n\t}\n}\n";
    const BOOKS: &str = "books.example.com {\n\timport base\n\timport lan\n\treverse_proxy books:8080\n}\n\nhttp://books.example.com {\n\timport http\n\timport lan\n\treverse_proxy books:8080\n}\n";
    const API: &str = "api.example.com {\n\timport base_hsts\n\tcrowdsec\n\trate_limit {\n\t\tzone api {\n\t\t\tkey {remote_host}\n\t\t\tevents 1200\n\t\t\twindow 1m\n\t\t}\n\t}\n\thandle /api/* {\n\t\treverse_proxy api:80\n\t}\n\thandle {\n\t\tabort\n\t}\n}\n";

    const LOC: &str = "app.example.com {\n\timport base_hsts\n\t@path1 path /api/admin /api/admin/* /api/admin;*\n\thandle @path1 {\n\t\timport office\n\t\treverse_proxy admin:9000 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n\t@path2 path /api /api/* /api;*\n\thandle @path2 {\n\t\timport lan\n\t\timport sso\n\t\treverse_proxy api:9000 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n\t@path3 path /mcp /mcp/* /mcp;*\n\thandle @path3 {\n\t\timport public app_mcp 120\n\t\treverse_proxy app:8080 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n\thandle {\n\t\timport lan\n\t\timport sso\n\t\treverse_proxy app:8080 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n}\n";

    #[test]
    fn locations() {
        let spec = SiteSpec::from_text(LOC, &sn()).expect("locations read");
        let mcp = PathAccess { access: String::new(), sso: false, protect: Some(Protect { zone: "app_mcp".into(), rate: 120 }) };
        let office = PathAccess { access: "office".into(), sso: false, protect: None };
        assert_eq!(
            spec.locations,
            vec![
                Location { path: "/api/admin".into(), upstream: "admin:9000".into(), access: Some(office) },
                Location { path: "/api".into(), upstream: "api:9000".into(), access: None },
                Location { path: "/mcp".into(), upstream: String::new(), access: Some(mcp) },
            ]
        );
        assert!(spec.streaming && spec.sso && spec.access == "lan");
        assert_eq!(spec.render(&sn()), LOC);
        // Written longest first whatever the order given
        let mut shuffled = spec.clone();
        shuffled.locations.reverse();
        assert_eq!(shuffled.render(&sn()), LOC);
        // The list shows the site's own access, not a path's
        let info = describe("app", true, LOC.into(), &sn());
        assert!(info.features.access == "lan" && info.features.sso && !info.features.crowdsec);
        assert_eq!(info.features.upstreams.len(), 3);
        // Options differing between handles, a matcher other than this one, paths out of
        // order, no site handle, access outside the handles, anything else in a handle: text mode
        assert!(SiteSpec::from_text(&LOC.replacen("\t\t\tflush_interval -1\n", "", 1).replacen("reverse_proxy admin:9000 {\n\t\t}", "reverse_proxy admin:9000", 1), &sn()).is_none());
        assert!(SiteSpec::from_text(&LOC.replace("path /api /api/* /api;*", "path /api /api/*"), &sn()).is_none());
        assert!(SiteSpec::from_text(&LOC.replace("handle @path2", "handle @path1"), &sn()).is_none());
        assert!(SiteSpec::from_text(&LOC.replace("/api/admin", "/zz").replace("path /api /api/* /api;*", "path /apiv /apiv/* /apiv;*"), &sn()).is_none());
        assert!(SiteSpec::from_text(&LOC.replace("\thandle {\n\t\timport lan\n\t\timport sso\n\t\treverse_proxy app:8080 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n", ""), &sn()).is_none());
        assert!(SiteSpec::from_text(&LOC.replace("\timport base_hsts\n", "\timport base_hsts\n\timport office\n"), &sn()).is_none());
        assert!(SiteSpec::from_text(&LOC.replace("\t\timport public app_mcp 120\n", "\t\tabort\n"), &sn()).is_none());
        let mut bad = spec.clone();
        for p in ["/", "api", "/a b", "/a{x}", "/../x", "/a/./b", "/a*", "/api/", "/a//b"] {
            bad.locations[0].path = p.into();
            assert!(bad.check(&sn()).is_err(), "{p}");
        }
        bad.locations[0].path = "/MCP".into();
        assert!(bad.check(&sn()).unwrap_err().contains("double"));
        // A path like the site: target and access given again are the site's
        let mut same = spec.clone();
        same.locations[1].upstream = "app:8080".into();
        assert!(same.check(&sn()).is_err());
        same.locations[1].upstream = String::new();
        same.locations[1].access = Some(PathAccess { access: "lan".into(), sso: true, protect: None });
        assert!(same.check(&sn()).is_err());
        // One rate limit zone per path
        let mut zone = spec.clone();
        zone.protect = Some(Protect { zone: "app_mcp".into(), rate: 600 });
        assert!(zone.check(&sn()).unwrap_err().contains("zone"));
        let mut redirect = spec.clone();
        redirect.kind = Kind::Redirect;
        redirect.redirect_to = "https://x.example.com".into();
        (redirect.streaming, redirect.insecure_tls) = (false, false);
        assert!(redirect.check(&sn()).is_err());
    }

    #[test]
    fn simple_sites_round_trip() {
        for text in [DASH, EXT, HASS] {
            let spec = SiteSpec::from_text(text, &sn()).expect(text);
            assert_eq!(spec.render(&sn()), text);
        }
    }

    #[test]
    fn simple_fields() {
        let s = SiteSpec::from_text(HASS, &sn()).unwrap();
        assert_eq!(s.hosts, vec!["hass.example.com"]);
        assert_eq!(s.protect, Some(Protect { zone: "hass".into(), rate: 600 }));
        assert!(s.streaming && !s.insecure_tls && s.hsts && s.access.is_empty());
        assert_eq!(s.max_body, "10MB");
        let d = SiteSpec::from_text(DASH, &sn()).unwrap();
        assert!(d.sso && d.access == "lan" && d.description == "Dashboard");
    }

    #[test]
    fn advanced_sites() {
        assert!(SiteSpec::from_text(BOOKS, &sn()).is_none());
        assert!(SiteSpec::from_text(API, &sn()).is_none());
        let api = describe("api", true, API.into(), &sn());
        assert!(api.features.crowdsec && api.features.rate_limit && !api.features.appsec);
        assert_eq!(api.features.upstreams, vec!["api:80"]);
        let books = describe("books", true, BOOKS.into(), &sn());
        assert_eq!(books.hosts, vec!["books.example.com", "http://books.example.com"]);
        assert!(books.features.tls && !books.features.hsts && books.features.access == "lan");
    }

    #[test]
    fn without_snippets() {
        let bare = Snippets { tls: "".into(), tls_no_hsts: "".into(), sso: "".into(), public: "".into(), access: vec![], bodies: Default::default() };
        let spec = SiteSpec {
            hosts: vec!["app.example.com".into()],
            upstream: "app:8080".into(),
            hsts: true,
            ..Default::default()
        };
        let text = spec.render(&bare);
        assert!(text.contains("header Strict-Transport-Security") && !text.contains("import"));
        assert_eq!(SiteSpec::from_text(&text, &bare), Some(spec.clone()));
        let off = SiteSpec { hsts: false, ..spec.clone() };
        assert_eq!(off.render(&bare), "app.example.com {\n\treverse_proxy app:8080\n}\n");
        assert_eq!(SiteSpec::from_text(&off.render(&bare), &bare), Some(off));
        assert!(SiteSpec { sso: true, ..spec.clone() }.check(&bare).is_err());
        // A single base snippet: HSTS from the header line
        let base = Snippets { tls_no_hsts: "base".into(), ..bare };
        let text = spec.render(&base);
        assert!(text.contains("import base\n\theader Strict-Transport-Security"));
        assert_eq!(SiteSpec::from_text(&text, &base), Some(spec));
        // Snippets set but not imported: not a form site
        assert!(SiteSpec::from_text("a.example.com {\n\treverse_proxy a:1\n}\n", &base).is_none());
    }

    #[test]
    fn hosts_targets_sizes() {
        for good in ["app.example.com", "*.example.com", "10.0.0.2", ":8080", "app.example.com:8443", "localhost"] {
            assert!(ok_host(good), "{good}");
        }
        for bad in ["a.example.com:+80", "...", ":", "***", "-a", "a:b:c", "a..b", "a-.example.com", "*", "a.*.com", ":0", ""] {
            assert!(!ok_host(bad), "{bad}");
        }
        assert!(ok_upstream("app:8080") && ok_upstream("https://nas:5001") && ok_upstream("[fd00::2]:80"));
        assert!(!ok_upstream("/api") && !ok_upstream("a b") && !ok_upstream(""));
        assert!(ok_upstream("unix-app:3000") && ok_upstream("unixbox.lan:80"));
        for bad in ["unix//config/admin.sock", "unix//var/run/docker.sock", "UNIX/x", "unix:x", "srv+http://x", "fastcgi://x:9000", "app:80/path"] {
            assert!(!ok_upstream(bad), "{bad}");
        }
        assert!(ok_root("/srv/www") && ok_root("/media/photos") && ok_root("/var/www/html"));
        assert!(check_raw("a.example.com {\n\timport tls\n\timport protect web 60\n}\n").is_ok());
        for bad in ["\"import\" /state/session.key\n", "`import` /proc/1/environ\n", "import \"\"/state/x\n", "import /state/x \"a\n", "x { import /a }\n", "import .caddy-sites-ui/session.key\n", "x {\n\timport /proc/1/environ\n}\n", "x {\n\timport sites/*\n}\n", "x {\n\trespond {file./etc/passwd}\n}\n", "x {\n\timport \"a b\"\n}\n"] {
            assert!(check_raw(bad).is_err(), "{bad}");
        }
        for bad in ["/", "/etc", "/etc/caddy", "/config", "/data/caddy", "/proc/self", "/root", "/.caddy-sites-ui", "//x", "/srv/../etc", "/var/lib", "/var/wwwx", "/state", "/logs"] {
            assert!(!ok_root(bad), "{bad}");
        }
        // Read as Caddy does, or refused: a closing quote ends nothing
        assert!(tokenize(r#"respond "x"{"#).is_none() && tokenize(r##"handle "/*"# {"##).is_none());
        assert_eq!(tokenize(r#"respond "x" 200"#).unwrap().len(), 3);
        for good in ["10MB", "10 MB", "2.5GiB", "100", "1 B"] {
            assert!(ok_size(good), "{good}");
        }
        for bad in ["1 0 MB", ".5MB", "10.MB", "0MB", "1.2.3MB", "MB", "10TB"] {
            assert!(!ok_size(bad), "{bad}");
        }
    }

    #[test]
    fn unreadable_file_is_listed() {
        let dir = std::env::temp_dir().join(format!("csu-list-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ok.caddy"), "ok.example.com {\n\trespond 200\n}\n").unwrap();
        std::fs::write(dir.join("bad.caddy"), [0xff, 0xfe, 0x00]).unwrap();
        let list = list(&dir, &sn()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let bad = list.iter().find(|s| s.name == "bad").unwrap();
        assert!(bad.parse_error.as_deref().is_some_and(|e| e.starts_with("fichier illisible")));
        assert!(list.iter().any(|s| s.name == "ok" && s.parse_error.is_none()));
    }

    #[test]
    fn inner_comments_keep_text_mode() {
        let text = "# Nextcloud\napp.example.com {\n\timport base\n\treverse_proxy app:80\n}\n";
        assert!(SiteSpec::from_text(text, &sn()).is_some());
        let inner = "# Nextcloud\napp.example.com {\n\timport base\n\t# ancienne cible : old:80\n\treverse_proxy app:80\n}\n";
        assert!(SiteSpec::from_text(inner, &sn()).is_none());
    }

    #[test]
    fn redirect_and_static() {
        let r = SiteSpec {
            kind: Kind::Redirect,
            hosts: vec!["old.example.com".into()],
            redirect_to: "new.example.com/".into(),
            keep_path: true,
            hsts: true,
            ..Default::default()
        };
        r.check(&sn()).unwrap();
        let text = r.render(&sn());
        assert_eq!(text, "old.example.com {\n\timport base_hsts\n\tredir https://new.example.com{uri} permanent\n}\n");
        let back = SiteSpec::from_text(&text, &sn()).unwrap();
        assert_eq!((back.kind, back.keep_path, back.temporary), (Kind::Redirect, true, false));
        assert_eq!(back.render(&sn()), text);
        let tmp = SiteSpec { keep_path: false, temporary: true, redirect_to: "https://x.example.com/page".into(), ..r.clone() };
        assert!(tmp.render(&sn()).contains("redir https://x.example.com/page temporary"));
        for good in ["new.example.com", "HTTPS://new.example.com:8443/a", "http://10.0.0.1/x", "https://[2001:db8::1]:443/"] {
            assert!(SiteSpec { redirect_to: good.into(), ..r.clone() }.check(&sn()).is_ok(), "{good}");
        }
        // A query or a fragment: only without the path kept (it would come before it)
        let q = "HTTPS://new.example.com:8443/a?b=c#d";
        assert!(SiteSpec { redirect_to: q.into(), ..r.clone() }.check(&sn()).is_err());
        let frag = SiteSpec { redirect_to: q.into(), keep_path: false, ..r.clone() };
        assert!(frag.check(&sn()).is_ok());
        // Its `#` is not a comment: read back by the form
        assert!(SiteSpec::from_text(&frag.render(&sn()), &sn()).is_some());
        for bad in ["", "https://", "a b", "x{uri}", "\"q\"", "/local", "file:///etc/passwd", "ftp://host", "javascript://x.com/%0a",
            "https://#foo", "https://?x", "a://", "x.com/next=https://evil.test", "*.example.com", "x.com:99999", "x.com:"] {
            assert!(SiteSpec { redirect_to: bad.into(), ..r.clone() }.check(&sn()).is_err(), "{bad}");
        }

        let s = SiteSpec { kind: Kind::Static, hosts: vec!["files.example.com".into()], root: "/srv/files".into(), browse: true, hsts: true, access: "lan".into(), ..Default::default() };
        let text = s.render(&sn());
        assert_eq!(text, "files.example.com {\n\timport base_hsts\n\timport lan\n\troot * /srv/files\n\tfile_server browse\n}\n");
        assert_eq!(SiteSpec::from_text(&text, &sn()), Some(s.clone()));
        for bad in ["srv", "/srv/../etc", "/srv/a b", "/srv/{x}"] {
            assert!(SiteSpec { root: bad.into(), ..s.clone() }.check(&sn()).is_err(), "{bad}");
        }
        assert!(SiteSpec { streaming: true, ..s.clone() }.check(&sn()).is_err());
        // Two actions in one site, or root without file_server: text mode
        assert!(SiteSpec::from_text("a.example.com {\n\timport base_hsts\n\tredir https://b.example.com permanent\n\treverse_proxy a:1\n}\n", &sn()).is_none());
        assert!(SiteSpec::from_text("a.example.com {\n\timport base_hsts\n\troot * /srv\n}\n", &sn()).is_none());
    }

    #[test]
    fn braces_in_line() {
        assert!(parse("(a) {\n\t} evil.example.com {\n\t\troute { route {\n\t\t}\n\t}\n}\n").is_err());
        assert!(parse("a {\n\troute { x\n\t}\n}\n").is_err());
        assert!(parse("{\n\tadmin off\n}\n").is_ok());
    }

    #[test]
    fn rejects() {
        assert!(parse("a {\n").is_err());
        assert!(parse("}\n").is_err());
        let mut s = SiteSpec::from_text(DASH, &sn()).unwrap();
        s.upstream = "dashboard:8080 {\nevil".into();
        assert!(s.check(&sn()).is_err());
        s.upstream = "dashboard:8080".into();
        s.access = "nope".into();
        assert!(s.check(&sn()).is_err());
        assert!(!ok_name("../x") && !ok_name("a.caddy") && ok_name("my-site"));
        assert!(ok_size("64KB") && ok_size("10 MB") && !ok_size("10 parsecs"));
    }
}
