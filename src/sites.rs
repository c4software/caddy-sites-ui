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
pub const DISABLED_EXT: &str = ".caddy.off";

// ---------------------------------------------------------------- Caddyfile tree

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub tokens: Vec<String>,
    pub children: Option<Vec<Node>>,
}

impl Node {
    fn is(&self, words: &[&str]) -> bool {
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
            if !closed {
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
    let mut stack: Vec<Node> = vec![Node { tokens: vec![], children: Some(vec![]) }];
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
            let node = stack.pop().unwrap();
            stack.last_mut().unwrap().children.as_mut().unwrap().push(node);
            continue;
        }
        if tokens.last().map(|t| t == "{").unwrap_or(false) {
            tokens.pop();
            stack.push(Node { tokens, children: Some(vec![]) });
            continue;
        }
        if tokens.iter().any(|t| t == "{" || t == "}") {
            return Err(format!("line {}: brace in the middle of a line", n + 1));
        }
        stack.last_mut().unwrap().children.as_mut().unwrap().push(Node { tokens, children: None });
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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SiteSpec {
    pub hosts: Vec<String>,
    #[serde(default)]
    pub description: String,
    pub upstream: String,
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
}

fn yes() -> bool {
    true
}

fn ok_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-*:".contains(c))
}

fn ok_upstream(u: &str) -> bool {
    !u.is_empty() && u.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:/[]".contains(c))
}

fn ok_size(s: &str) -> bool {
    let s = s.trim();
    let digits = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').count();
    digits > 0
        && ["", "B", "KB", "MB", "GB", "KiB", "MiB", "GiB"].contains(&s[digits..].trim())
}

pub fn ok_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c))
        && !name.ends_with(".caddy")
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
        if !ok_upstream(&self.upstream) {
            return Err(format!("cible invalide : {}", self.upstream));
        }
        if !self.access.is_empty() && !sn.access.iter().any(|a| a.snippet == self.access) {
            return Err(format!("accès inconnu : {}", self.access));
        }
        if let Some(p) = &self.protect {
            if p.zone.is_empty() || !p.zone.chars().all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) {
                return Err(format!("nom de zone invalide : {}", p.zone));
            }
            if p.rate == 0 || p.rate > 1_000_000 {
                return Err("la limite doit être entre 1 et 1000000 requêtes par minute".into());
            }
        }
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
        out += &format!("\timport {}\n", if self.hsts { &sn.tls } else { &sn.tls_no_hsts });
        if !self.access.is_empty() {
            out += &format!("\timport {}\n", self.access);
        }
        if self.sso {
            out += &format!("\timport {}\n", sn.sso);
        }
        if let Some(p) = &self.protect {
            out += &format!("\timport {} {} {}\n", sn.public, p.zone, p.rate);
        }
        if !self.max_body.is_empty() {
            out += &format!("\trequest_body {{\n\t\tmax_size {}\n\t}}\n", self.max_body.trim().replace(' ', ""));
        }
        if self.streaming || self.insecure_tls {
            out += &format!("\treverse_proxy {} {{\n", self.upstream);
            if self.streaming {
                out += "\t\tflush_interval -1\n";
            }
            if self.insecure_tls {
                out += "\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n";
            }
            out += "\t}\n";
        } else {
            out += &format!("\treverse_proxy {}\n", self.upstream);
        }
        out += "}\n";
        out
    }

    /// Reads a file written by `render` (or by hand in the same shape)
    pub fn from_text(text: &str, sn: &Snippets) -> Option<SiteSpec> {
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
        let (mut tls, mut proxy) = (false, false);
        for n in body {
            let t: Vec<&str> = n.tokens.iter().map(String::as_str).collect();
            match (t.as_slice(), &n.children) {
                (["import", s], None) if *s == sn.tls && !tls => (tls, spec.hsts) = (true, true),
                (["import", s], None) if *s == sn.tls_no_hsts && !tls => (tls, spec.hsts) = (true, false),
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
                (["reverse_proxy", up], c) if !proxy => {
                    proxy = true;
                    spec.upstream = up.to_string();
                    for o in c.iter().flatten() {
                        if o.is(&["flush_interval", "-1"]) && o.children.is_none() && !spec.streaming {
                            spec.streaming = true;
                        } else if o.is(&["transport", "http"])
                            && o.children.as_deref()
                                == Some(&[Node { tokens: vec!["tls_insecure_skip_verify".into()], children: None }])
                            && !spec.insecure_tls
                        {
                            spec.insecure_tls = true;
                        } else {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
        }
        (tls && proxy && spec.check(sn).is_ok()).then_some(spec)
    }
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
    for n in nodes {
        let t: Vec<&str> = n.tokens.iter().map(String::as_str).collect();
        match t.as_slice() {
            ["import", s, ..] if *s == sn.tls => (f.tls, f.hsts) = (true, true),
            ["import", s, ..] if *s == sn.tls_no_hsts => f.tls = true,
            ["import", s, ..] if *s == sn.sso => f.sso = true,
            ["import", s, ..] if *s == sn.public => (f.crowdsec, f.appsec, f.rate_limit) = (true, true, true),
            ["import", s, ..] if sn.access.iter().any(|a| a.snippet == *s) && f.access.is_empty() => {
                f.access = s.to_string()
            }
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
            scan(c, sn, f);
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
    SiteInfo {
        name: name.to_string(),
        enabled,
        description: leading_comment(&raw),
        spec: SiteSpec::from_text(&raw, sn),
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
        let raw = std::fs::read_to_string(entry.path()).unwrap_or_default();
        out.push(describe(&name, enabled, raw, sn));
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
            tls: "interne".into(),
            tls_no_hsts: "interne_sans_hsts".into(),
            sso: "sso".into(),
            public: "public".into(),
            access: vec![
                AccessProfile { snippet: "local_only".into(), label: "Local".into() },
                AccessProfile { snippet: "local_univ".into(), label: "Local + univ".into() },
            ],
        }
    }

    const DASH: &str = "# Dashboard\ndash.example.com {\n\timport interne\n\timport local_only\n\timport sso\n\treverse_proxy glance:8080\n}\n";
    const EXT: &str = "# Cloud: self-signed upstream\next.example.com {\n\timport interne\n\timport local_only\n\treverse_proxy https://nextcloud:443 {\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}\n}\n";
    const HASS: &str = "hass.example.com {\n\timport interne\n\timport public hass 600\n\trequest_body {\n\t\tmax_size 10MB\n\t}\n\treverse_proxy 192.168.1.10:8123 {\n\t\tflush_interval -1\n\t}\n}\n";
    const COPS: &str = "cops.example.com {\n\timport interne_sans_hsts\n\timport local_only\n\treverse_proxy cops:8080\n}\n\nhttp://cops.example.com {\n\timport http\n\timport local_only\n\treverse_proxy cops:8080\n}\n";
    const DOH: &str = "doh.example.com {\n\timport interne\n\tcrowdsec\n\trate_limit {\n\t\tzone doh {\n\t\t\tkey {remote_host}\n\t\t\tevents 1200\n\t\t\twindow 1m\n\t\t}\n\t}\n\thandle {$DOH_PATH} {\n\t\treverse_proxy adguardhome:80\n\t}\n\thandle {\n\t\tabort\n\t}\n}\n";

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
        assert!(d.sso && d.access == "local_only" && d.description == "Dashboard");
    }

    #[test]
    fn advanced_sites() {
        assert!(SiteSpec::from_text(COPS, &sn()).is_none());
        assert!(SiteSpec::from_text(DOH, &sn()).is_none());
        let doh = describe("doh", true, DOH.into(), &sn());
        assert!(doh.features.crowdsec && doh.features.rate_limit && !doh.features.appsec);
        assert_eq!(doh.features.upstreams, vec!["adguardhome:80"]);
        let cops = describe("cops", true, COPS.into(), &sn());
        assert_eq!(cops.hosts, vec!["cops.example.com", "http://cops.example.com"]);
        assert!(cops.features.tls && !cops.features.hsts && cops.features.access == "local_only");
    }

    #[test]
    fn rejects() {
        assert!(parse("a {\n").is_err());
        assert!(parse("}\n").is_err());
        let mut s = SiteSpec::from_text(DASH, &sn()).unwrap();
        s.upstream = "glance:8080 {\nevil".into();
        assert!(s.check(&sn()).is_err());
        s.upstream = "glance:8080".into();
        s.access = "nope".into();
        assert!(s.check(&sn()).is_err());
        assert!(!ok_name("../x") && !ok_name("a.caddy") && ok_name("my-site"));
        assert!(ok_size("64KB") && ok_size("10 MB") && !ok_size("10 parsecs"));
    }
}
