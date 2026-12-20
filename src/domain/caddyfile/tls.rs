//! How certificates are obtained, as the configuration says: the ACME
//! options of the global block and every `tls` directive (issuer, DNS
//! challenge, variables they read). Values never leave: a variable is named,
//! a secret written in clear is only flagged.

use super::Node;
use serde::Serialize;

/// The global options about certificates
#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Global {
    /// `email`: as written (a variable is named, `{$ACME_EMAIL}`)
    pub email: String,
    /// `acme_ca`: the authority instead of Let's Encrypt (then `ZeroSSL`)
    pub acme_ca: String,
    /// `acme_dns`: DNS challenge for every site, by this provider
    pub acme_dns: String,
    /// `local_certs`: every certificate from Caddy's own authority
    pub local_certs: bool,
    /// `cert_issuer`: issuers for every site
    pub cert_issuer: Vec<String>,
    /// `on_demand_tls` present
    pub on_demand: bool,
    /// Variables read by these options
    pub vars: Vec<String>,
    /// A value that looks secret written in clear (not a variable)
    pub clear_secret: bool,
}

/// A `tls` directive and what it does
#[derive(Debug, Serialize, PartialEq)]
pub struct Tls {
    /// `internal`, `files` (certificate and key given), `acme` (an authority)
    pub kind: &'static str,
    /// DNS provider of the challenge (`dns <provider>`), else empty: HTTP-01 / TLS-ALPN
    pub dns: String,
    /// `email` or `ca` given here
    pub email: String,
    pub ca: String,
    /// `on_demand` in the block
    pub on_demand: bool,
    /// An `issuer internal` after a public one: Caddy's authority as a stand-in
    pub internal_fallback: bool,
    /// Variables it reads (`{$VAR}`, `{env.VAR}`)
    pub vars: Vec<String>,
    /// An argument of the DNS provider written in clear, not a variable
    pub clear_secret: bool,
    /// First line (0-based) of the directive
    pub line: usize,
}

/// Names of the variables in a token
fn vars_in(token: &str, out: &mut Vec<String>) {
    for (open, close) in [("{$", '}'), ("{env.", '}')] {
        let mut rest = token;
        while let Some(i) = rest.find(open) {
            let after = &rest[i + open.len()..];
            let Some(end) = after.find(close) else { break };
            // {$VAR:default}: the name only
            let name = after[..end].split(':').next().unwrap_or_default();
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !out.iter().any(|v| v == name) {
                out.push(name.to_string());
            }
            rest = &after[end..];
        }
    }
}

fn is_var(token: &str) -> bool {
    let t = token.trim_matches('"');
    (t.starts_with("{$") || t.starts_with("{env.")) && t.ends_with('}')
}

/// Every variable of a directive and its block
fn all_vars(n: &Node, out: &mut Vec<String>) {
    for t in &n.tokens {
        vars_in(t, out);
    }
    for c in n.children.iter().flatten() {
        all_vars(c, out);
    }
}

/// A DNS provider line (`dns cloudflare <token>`, `acme_dns ovh { … }`): the
/// provider, and whether a value is written in clear
fn dns_of(n: &Node) -> (String, bool) {
    const PLAIN: [&str; 9] = ["endpoint", "region", "ttl", "max_retries", "timeout", "resolvers", "propagation_timeout", "propagation_delay", "polling_interval"];
    let provider = n.tokens.get(1).cloned().unwrap_or_default();
    // Arguments on the line, or `key value` lines in its block (but for
    // settings that are not secrets)
    let mut values: Vec<&String> = n.tokens.iter().skip(2).collect();
    for c in n.children.iter().flatten().filter(|c| c.tokens.first().is_none_or(|k| !PLAIN.contains(&k.as_str()))) {
        values.extend(c.tokens.iter().skip(1));
    }
    (provider, values.iter().any(|v| !is_var(v)))
}

/// Reads one `tls` directive
fn tls_of(n: &Node) -> Tls {
    let args: Vec<&str> = n.tokens.iter().skip(1).map(String::as_str).collect();
    let mut t = Tls { kind: "acme", dns: String::new(), email: String::new(), ca: String::new(), on_demand: false, internal_fallback: false, vars: Vec::new(), clear_secret: false, line: n.span.0 };
    match args.as_slice() {
        ["internal"] => t.kind = "internal",
        [cert, _key] if !cert.contains('@') => t.kind = "files",
        [email] => t.email = (*email).to_string(),
        _ => {}
    }
    // A public issuer among them: `issuer internal` is then its stand-in
    let mut public = false;
    let look = |c: &Node, t: &mut Tls, public: &mut bool| match c.tokens.first().map(String::as_str) {
        Some("dns") => {
            let (p, clear) = dns_of(c);
            t.dns = p;
            t.clear_secret |= clear;
        }
        Some("ca") => t.ca = c.tokens.get(1).cloned().unwrap_or_default(),
        Some("on_demand") => t.on_demand = true,
        Some("load" | "get_certificate") => t.kind = "files",
        Some("issuer") => {
            if c.tokens.get(1).is_some_and(|i| i == "internal") {
                t.internal_fallback = true;
            } else {
                *public = true;
            }
            for d in c.children.iter().flatten() {
                match d.tokens.first().map(String::as_str) {
                    Some("dns") => {
                        let (p, clear) = dns_of(d);
                        t.dns = p;
                        t.clear_secret |= clear;
                    }
                    Some("dir") => t.ca = d.tokens.get(1).cloned().unwrap_or_default(),
                    Some("email") => t.email = d.tokens.get(1).cloned().unwrap_or_default(),
                    _ => {}
                }
            }
        }
        _ => {}
    };
    for c in n.children.iter().flatten() {
        look(c, &mut t, &mut public);
    }
    if t.internal_fallback && !public {
        t.kind = "internal";
        t.internal_fallback = false;
    }
    all_vars(n, &mut t.vars);
    t
}

/// Every `tls` directive, at any depth
pub fn directives(nodes: &[Node]) -> Vec<Tls> {
    let mut out = Vec::new();
    for n in nodes {
        if n.tokens.first().is_some_and(|t| t == "tls") {
            out.push(tls_of(n));
        } else if let Some(c) = &n.children {
            out.extend(directives(c));
        }
    }
    out
}

/// The global options about certificates (the Caddyfile's first block without a name)
pub fn global(nodes: &[Node]) -> Global {
    let mut g = Global::default();
    let Some(block) = super::global(nodes) else { return g };
    for n in block.children.iter().flatten() {
        let arg = || n.tokens.get(1).cloned().unwrap_or_default();
        match n.tokens.first().map(String::as_str) {
            Some("email") => g.email = arg(),
            Some("acme_ca") => g.acme_ca = arg(),
            Some("acme_dns") => {
                let (p, clear) = dns_of(n);
                g.acme_dns = p;
                g.clear_secret |= clear;
            }
            Some("local_certs") => g.local_certs = true,
            Some("cert_issuer") => g.cert_issuer.push(arg()),
            Some("on_demand_tls") => g.on_demand = true,
            _ => continue,
        }
        all_vars(n, &mut g.vars);
    }
    g
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::caddyfile::parse;

    #[test]
    fn global_options() {
        let n = parse("{\n\temail {$ACME_EMAIL}\n\tacme_dns cloudflare {env.CF_TOKEN}\n\tadmin off\n}\nexample.com {\n}\n").unwrap();
        let g = global(&n);
        assert_eq!(g.email, "{$ACME_EMAIL}");
        assert_eq!(g.acme_dns, "cloudflare");
        assert_eq!(g.vars, vec!["ACME_EMAIL", "CF_TOKEN"]);
        assert!(!g.clear_secret);
        assert_eq!(global(&parse("example.com {\n}\n").unwrap()), Global::default());
    }

    #[test]
    fn tls_directives() {
        let text = "(base) {\n\ttls {\n\t\tprotocols tls1.2\n\t\tdns cloudflare {$DNS_TOKEN}\n\t}\n}\n\
                    a.example.com {\n\ttls internal\n}\n\
                    b.example.com {\n\thandle {\n\t\ttls /certs/b.pem /certs/b.key\n\t}\n}\n\
                    c.example.com {\n\ttls admin@example.com {\n\t\tissuer acme {\n\t\t\tdir https://ca.example/dir\n\t\t\tdns ovh {\n\t\t\t\tendpoint ovh-eu\n\t\t\t\tapplication_key secret-in-clear\n\t\t\t}\n\t\t}\n\t}\n}\n";
        let d = directives(&parse(text).unwrap());
        assert_eq!(d.len(), 4);
        assert_eq!((d[0].kind, d[0].dns.as_str(), d[0].vars.clone(), d[0].clear_secret, d[0].line), ("acme", "cloudflare", vec!["DNS_TOKEN".to_string()], false, 1));
        assert_eq!(d[1].kind, "internal");
        assert_eq!(d[2].kind, "files");
        assert_eq!((d[3].email.as_str(), d[3].ca.as_str(), d[3].dns.as_str(), d[3].clear_secret), ("admin@example.com", "https://ca.example/dir", "ovh", true));
        let both = directives(&parse("a.example.com {\n\ttls {\n\t\tissuer acme {\n\t\t\tdns cloudflare {$T}\n\t\t}\n\t\tissuer internal\n\t}\n}\n").unwrap());
        assert_eq!((both[0].kind, both[0].dns.as_str(), both[0].internal_fallback), ("acme", "cloudflare", true));
        let only = directives(&parse("a.example.com {\n\ttls {\n\t\tissuer internal\n\t}\n}\n").unwrap());
        assert_eq!((only[0].kind, only[0].internal_fallback), ("internal", false));
    }
}
