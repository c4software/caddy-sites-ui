//! Addresses the rate limit leaves alone: the address of a NAT (every
//! client of an office behind one box), a monitoring probe… A snippet
//! written by caddy-sites-ui,
//!
//! ```caddyfile
//! (sans_limite) {
//!     not client_ip 192.0.2.254
//! }
//! ```
//!
//! is the matcher of every zone of the protection snippets, so that the
//! limit counts only the other requests:
//!
//! ```caddyfile
//! rate_limit {
//!     zone {args[0]} {
//!         match {
//!             import sans_limite
//!         }
//!         key {remote_host}
//!         …
//! ```
//!
//! With no address it matches every request (`path *`): all are counted.

use crate::domain::caddyfile::Node;

pub const SNIPPET: &str = "sans_limite";
/// Addresses at most: a few NATs and probes, not a list of clients
pub const MAX_ENTRIES: usize = 100;

/// Snippet text for these addresses
pub fn render(ips: &[String]) -> String {
    let mut out = format!("({SNIPPET}) {{\n\t# Adresses sans limite de débit, écrites par caddy-sites-ui (Réglages › Accès) : ne pas modifier à la main\n");
    if ips.is_empty() {
        out += "\t# Aucune : toutes les requêtes comptent\n\tpath *\n";
    } else {
        out += &format!("\tnot client_ip {}\n", ips.join(" "));
    }
    out += "}\n";
    out
}

/// Addresses of a snippet written by `render`, None when it is something else
pub fn ranges_of(body: &[Node]) -> Option<Vec<String>> {
    match body {
        [n] if n.children.is_none() && n.is(&["path", "*"]) => Some(vec![]),
        [n] if n.children.is_none() && n.tokens.len() >= 3 && n.tokens[0] == "not" && n.tokens[1] == "client_ip" => {
            let ips = &n.tokens[2..];
            ips.iter().all(|t| crate::domain::blocks::normalize(t).as_deref() == Ok(t.as_str())).then(|| ips.to_vec())
        }
        _ => None,
    }
}

/// A zone of a `rate_limit` block
struct Zone {
    /// Its first line, `zone … {`
    line: usize,
    /// Its `match` block: importing the snippet (true) or not; None without one
    matched: Option<bool>,
}

fn find_zones(nodes: &[Node], in_rate_limit: bool, out: &mut Vec<Zone>) {
    for n in nodes {
        let Some(children) = &n.children else { continue };
        if in_rate_limit && n.tokens.first().is_some_and(|t| t == "zone") {
            let matched = children
                .iter()
                .filter(|c| c.tokens.first().is_some_and(|t| t == "match"))
                .map(|m| m.children.as_ref().is_some_and(|c| c.iter().any(|x| x.children.is_none() && x.is(&["import", SNIPPET]))))
                .reduce(|a, b| a || b);
            out.push(Zone { line: n.span.0, matched });
        } else {
            // rate_limit, or rate_limit <matcher>
            find_zones(children, n.tokens.first().is_some_and(|t| t == "rate_limit"), out);
        }
    }
}

fn zones_of(text: &str) -> Result<Vec<Zone>, String> {
    let nodes = crate::domain::caddyfile::parse(text)?;
    let mut out = Vec::new();
    find_zones(&nodes, false, &mut out);
    Ok(out)
}

/// Zones of the `rate_limit` blocks of a snippet's text
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Zones {
    pub zones: usize,
    /// Matching the snippet already
    pub ready: usize,
    /// With a `match` of their own: left as they are, to change by hand
    pub custom: usize,
}

impl Zones {
    /// Some zone gets the `match` when the snippet is written
    pub fn to_change(&self) -> bool {
        self.zones > self.ready + self.custom
    }
}

pub fn zones(text: &str) -> Zones {
    let z = zones_of(text).unwrap_or_default();
    Zones { zones: z.len(), ready: z.iter().filter(|z| z.matched == Some(true)).count(), custom: z.iter().filter(|z| z.matched == Some(false)).count() }
}

/// The snippet's text with `match { import sans_limite }` first in each zone
/// of its `rate_limit` blocks that has no `match` (one of its own is left alone)
pub fn with_match(text: &str) -> Result<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let insert: Vec<usize> = zones_of(text)?.into_iter().filter(|z| z.matched.is_none()).map(|z| z.line).collect();
    let mut out = String::new();
    for (i, l) in lines.iter().enumerate() {
        out += l;
        out.push('\n');
        if insert.contains(&i) {
            let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
            out += &format!("{indent}\tmatch {{\n{indent}\t\timport {SNIPPET}\n{indent}\t}}\n");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::caddyfile::parse;

    const PROTECT: &str = "(protection) {\n\tcrowdsec\n\tappsec\n\trate_limit {\n\t\tzone {args[0]} {\n\t\t\tkey {remote_host}\n\t\t\tevents {args[1]}\n\t\t\twindow 1m\n\t\t}\n\t}\n}";

    #[test]
    fn snippet() {
        for ips in [vec![], vec!["192.0.2.254".to_string(), "198.51.100.0/24".to_string()]] {
            let nodes = parse(&render(&ips)).unwrap();
            assert_eq!(ranges_of(nodes[0].children.as_ref().unwrap()), Some(ips));
        }
        let other = parse("(sans_limite) {\n\tremote_ip 10.0.0.1\n}\n").unwrap();
        assert_eq!(ranges_of(other[0].children.as_ref().unwrap()), None);
    }

    #[test]
    fn zones_get_the_match() {
        assert_eq!(zones(PROTECT), Zones { zones: 1, ready: 0, custom: 0 });
        let new = with_match(PROTECT).unwrap();
        assert!(new.contains("\t\tzone {args[0]} {\n\t\t\tmatch {\n\t\t\t\timport sans_limite\n\t\t\t}\n\t\t\tkey {remote_host}\n"), "{new}");
        assert_eq!(zones(&new), Zones { zones: 1, ready: 1, custom: 0 });
        assert_eq!(with_match(&new).unwrap().trim_end(), new.trim_end());
        assert_eq!(parse(&new).unwrap().len(), 1);
        // A match of its own: left as it is, the other zones changed
        let own = PROTECT.replace("\t\t\tkey", "\t\t\tmatch {\n\t\t\t\tmethod POST\n\t\t\t}\n\t\t\tkey");
        assert_eq!(with_match(&own).unwrap().trim_end(), own);
        assert!(!zones(&own).to_change());
        let two = own.replace("\t}\n}", "\t\tzone b {\n\t\t\tkey {remote_host}\n\t\t\tevents 9\n\t\t\twindow 1m\n\t\t}\n\t}\n}");
        assert_eq!(zones(&two), Zones { zones: 2, ready: 0, custom: 1 });
        assert_eq!(zones(&with_match(&two).unwrap()), Zones { zones: 2, ready: 1, custom: 1 });
        // No rate_limit: nothing to do
        assert_eq!(zones("(x) {\n\tcrowdsec\n}"), Zones::default());
        // `zone` outside rate_limit is not a zone
        assert_eq!(zones("(x) {\n\tdns {\n\t\tzone a {\n\t\t\tx\n\t\t}\n\t}\n}"), Zones::default());
        // Comments, tabs, a match after the other lines, the import not first
        let odd = "(p) {\n\trate_limit { # limite\n\t\tzone\t{args[0]} { # par IP\n\t\t\tkey {remote_host}\n\t\t\tmatch {\n\t\t\t\tmethod POST\n\t\t\t\timport sans_limite\n\t\t\t}\n\t\t\tevents 3\n\t\t\twindow 1m\n\t\t}\n\t}\n}";
        assert_eq!(zones(odd).ready, 1);
        assert_eq!(with_match(odd).unwrap().trim_end(), odd);
        let late = odd.replace("\t\t\t\timport sans_limite\n", "");
        assert_eq!(zones(&late), Zones { zones: 1, ready: 0, custom: 1 });
        assert_eq!(with_match(&late).unwrap().trim_end(), late);
        // rate_limit with a matcher
        let m = PROTECT.replace("\trate_limit {", "\trate_limit /api/* {");
        assert_eq!(zones(&with_match(&m).unwrap()).ready, 1);
        // An address that is not one: not ours
        let manual = parse("(sans_limite) {\n\tnot client_ip private_ranges\n}\n").unwrap();
        assert_eq!(ranges_of(manual[0].children.as_ref().unwrap()), None);
    }
}
