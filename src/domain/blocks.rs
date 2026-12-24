//! Blocked addresses: a snippet written by caddy-sites-ui,
//!
//! ```caddyfile
//! (blocage) {
//!     @bloque client_ip 203.0.113.7 198.51.100.0/24
//!     abort @bloque
//! }
//! ```
//!
//! imported by the base snippets of the sites. Caddy sorts directives in a
//! fixed order where `abort` comes after `redir` and `forward_auth`: the
//! global option `order abort first` makes it run before them (and before
//! the abort of the access restrictions too, which is what they mean).
//! When each address was blocked, why and until when is saved with the
//! settings; an expired one is taken out of the snippet.

use crate::domain::caddyfile::{parse, Node};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const DEFAULT_SNIPPET: &str = "blocage";
const MATCHER: &str = "@bloque";
/// More would make a slow matcher and a huge snippet: `CrowdSec` is the tool for that
pub const MAX_ENTRIES: usize = 2000;
/// Longest time-limited block (a year); longer is permanent
pub const MAX_HOURS: u64 = 24 * 366;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Block {
    /// An address or a range (CIDR)
    pub ip: String,
    #[serde(default)]
    pub reason: String,
    /// When it was blocked (seconds)
    pub added: i64,
    /// Unblocked after (seconds); never when none
    #[serde(default)]
    pub until: Option<i64>,
}

/// Canonical address or range, or why it is refused
pub fn normalize(input: &str) -> Result<String, String> {
    let s = input.trim();
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (s, None),
    };
    let addr: IpAddr = ip.parse().map_err(|_| format!("adresse invalide : {s}"))?;
    let p: Option<u8> = prefix.map(|p| p.parse().map_err(|_| format!("plage invalide : {s}"))).transpose()?;
    // An IPv4 written as IPv6 (::ffff:a.b.c.d): as IPv4, its range 96 less
    let (addr, p) = match (addr, p) {
        (IpAddr::V6(v6), p) if p.is_none_or(|p| p >= 96) => match v6.to_ipv4_mapped() {
            Some(v4) => (IpAddr::V4(v4), p.map(|p| p - 96)),
            None => (addr, p),
        },
        x => x,
    };
    let Some(p) = p else { return Ok(addr.to_string()) };
    let (max, min) = if addr.is_ipv4() { (32, 8) } else { (128, 32) };
    if p > max {
        return Err(format!("plage invalide : {s}"));
    }
    if p < min {
        return Err(format!("plage trop large : /{p} (au moins /{min})"));
    }
    Ok(if p == max { addr.to_string() } else { format!("{addr}/{p}") })
}

/// Snippet text for these addresses; an empty block when there are none
pub fn render(name: &str, ips: &[String]) -> String {
    let mut out = format!("({name}) {{\n\t# Adresses bloquées depuis caddy-sites-ui (page Blocages) : ne pas modifier à la main\n");
    if !ips.is_empty() {
        out += &format!("\t{MATCHER} client_ip {}\n\tabort {MATCHER}\n", ips.join(" "));
    }
    out += "}\n";
    out
}

/// Addresses of a snippet written by `render`, none when it is something else
pub fn ranges_of(body: &[Node]) -> Option<Vec<String>> {
    match body {
        [] => Some(vec![]),
        [m, a] if m.children.is_none() && a.children.is_none() => {
            let ok = m.tokens.len() >= 3 && m.tokens[0] == MATCHER && m.tokens[1] == "client_ip" && a.tokens == ["abort", MATCHER];
            ok.then(|| m.tokens[2..].to_vec())
        }
        _ => None,
    }
}


/// The addresses whose block ended between two states of a configuration (its
/// files by path), when nothing else changed
pub fn ended(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>, now: i64) -> Option<Vec<String>> {
    // The settings without the blocks, and the blocks
    let settings = |files: &BTreeMap<String, String>| {
        let mut v: serde_json::Value = serde_json::from_str(files.get(super::settings::FILE)?).ok()?;
        let list = v.as_object_mut()?.remove("blocks").map_or(Some(Vec::new()), |b| serde_json::from_value::<Vec<Block>>(b).ok())?;
        Some((v, list))
    };
    let ((was, before), (is, after)) = (settings(old)?, settings(new)?);
    let (kept, gone): (Vec<Block>, Vec<Block>) = before.into_iter().partition(|b| after.contains(b));
    if was != is || kept != after || gone.is_empty() || gone.iter().any(|b| b.until.is_none_or(|u| u > now) || normalize(&b.ip).as_ref() != Ok(&b.ip)) || !old.keys().eq(new.keys()) {
        return None;
    }
    let name = is["block_snippet"].as_str().unwrap_or(DEFAULT_SNIPPET);
    let ips: Vec<String> = after.into_iter().map(|b| b.ip).collect();
    let snippet = render(name, &ips);
    let same = old.iter().filter(|(path, _)| *path != super::settings::FILE).all(|(path, text)| {
        let now = &new[path];
        text == now || crate::domain::caddyfile::snippets::replace_snippet(text, name, Some(&snippet)).as_ref() == Ok(now)
    });
    same.then(|| gone.into_iter().map(|b| b.ip).collect())
}

/// Whether the global options order `abort` first
pub fn abort_first(caddyfile: &str) -> bool {
    let Ok(nodes) = parse(caddyfile) else { return false };
    crate::domain::caddyfile::global(&nodes).and_then(|g| g.children.as_ref()).is_some_and(|c| c.iter().any(|n| n.is(&["order", "abort", "first"])))
}

/// The Caddyfile with `order abort first` in its global options
pub fn with_abort_first(caddyfile: &str) -> Result<String, String> {
    if abort_first(caddyfile) {
        return Ok(caddyfile.to_string());
    }
    let nodes = parse(caddyfile)?;
    if let Some(g) = crate::domain::caddyfile::global(&nodes) {
        let line = g.span.0;
        let mut out = String::new();
        for (i, l) in caddyfile.lines().enumerate() {
            out += l;
            out.push('\n');
            if i == line {
                out += "\torder abort first\n";
            }
        }
        Ok(out)
    } else {
        Ok(format!("{{\n\torder abort first\n}}\n\n{caddyfile}"))
    }
}

/// A file with a new snippet after its leading comment lines, before the
/// snippets that import it
pub fn insert_first(text: &str, snippet: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let head = lines.iter().take_while(|l| l.trim_start().starts_with('#')).count();
    let blank = lines.get(head).is_some_and(|l| l.trim().is_empty());
    let mut out = String::new();
    for l in &lines[..head] {
        out += l;
        out.push('\n');
    }
    if head > 0 {
        out.push('\n');
    }
    out += snippet;
    out.push('\n');
    for l in &lines[head + usize::from(blank)..] {
        out += l;
        out.push('\n');
    }
    out
}

/// A snippet's text (`(name) {` … `}`) with `import <block>` as its first line
pub fn with_import(snippet: &str, block: &str) -> String {
    let mut lines = snippet.lines();
    let mut out = lines.next().unwrap_or_default().to_string();
    out += &format!("\n\timport {block}\n");
    for l in lines {
        out += l;
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(normalize(" 203.0.113.7 ").unwrap(), "203.0.113.7");
        assert_eq!(normalize("::ffff:203.0.113.7").unwrap(), "203.0.113.7");
        assert_eq!(normalize("::ffff:198.51.100.0/120").unwrap(), "198.51.100.0/24");
        assert_eq!(normalize("::ffff:0.0.0.0/40").unwrap(), "::ffff:0.0.0.0/40");
        assert_eq!(normalize("2001:DB8::1").unwrap(), "2001:db8::1");
        assert_eq!(normalize("198.51.100.0/24").unwrap(), "198.51.100.0/24");
        assert_eq!(normalize("198.51.100.9/32").unwrap(), "198.51.100.9");
        assert!(normalize("0.0.0.0/0").unwrap_err().contains("trop large"));
        assert!(normalize("2001:db8::/16").is_err());
        assert!(normalize("private_ranges").is_err());
        assert!(normalize("1.2.3.4 5.6.7.8").is_err());
        assert!(normalize("1.2.3.4/33").is_err());
    }

    #[test]
    fn snippet() {
        let text = render("blocage", &["203.0.113.7".into(), "198.51.100.0/24".into()]);
        let nodes = parse(&text).unwrap();
        assert_eq!(ranges_of(nodes[0].children.as_ref().unwrap()).unwrap(), vec!["203.0.113.7", "198.51.100.0/24"]);
        let empty = parse(&render("blocage", &[])).unwrap();
        assert_eq!(ranges_of(empty[0].children.as_ref().unwrap()), Some(vec![]));
        let other = parse("(blocage) {\n\trespond 403\n}\n").unwrap();
        assert_eq!(ranges_of(other[0].children.as_ref().unwrap()), None);
    }

    #[test]
    fn ended_alone() {
        let block = |ip: &str, until: Option<i64>| Block { ip: ip.into(), reason: String::new(), added: 1, until };
        let (first, second, kept) = (block("192.0.2.1", Some(50)), block("192.0.2.2", Some(60)), block("192.0.2.3", None));
        let state = |list: &[&Block], tls: &str, tail: &str| {
            let ips: Vec<String> = list.iter().map(|b| b.ip.clone()).collect();
            let mut settings = serde_json::json!({ "tls": tls });
            if !list.is_empty() {
                settings["blocks"] = serde_json::json!(list);
            }
            BTreeMap::from([
                ("caddy-sites-ui.json".to_string(), settings.to_string()),
                ("snippets.caddy".to_string(), format!("{}\n(base) {{\n\tlog\n}}\n{tail}", render(DEFAULT_SNIPPET, &ips))),
            ])
        };
        let old = state(&[&first, &second, &kept], "base", "");
        assert_eq!(ended(&old, &state(&[&kept], "base", ""), 100), Some(vec!["192.0.2.1".into(), "192.0.2.2".into()]));
        assert_eq!(ended(&state(&[&first], "base", ""), &state(&[], "base", ""), 100), Some(vec!["192.0.2.1".into()]));
        // Not over yet, taken off for good, or something else changed too
        assert_eq!(ended(&old, &state(&[&kept], "base", ""), 55), None);
        assert_eq!(ended(&old, &state(&[&first, &second], "base", ""), 100), None);
        assert_eq!(ended(&old, &state(&[&kept], "other", ""), 100), None);
        assert_eq!(ended(&old, &state(&[&kept], "base", "# by hand\n"), 100), None);
        assert_eq!(ended(&old, &old, 100), None);
        // Not an address: nothing of it in the message
        assert_eq!(ended(&state(&[&block("x\ny", Some(1))], "base", ""), &state(&[], "base", ""), 100), None);
        let mut more = state(&[&kept], "base", "");
        more.insert("sites/a.caddy".into(), "a".into());
        assert_eq!(ended(&old, &more, 100), None);
    }

    #[test]
    fn order() {
        let cf = "# options\n{\n\tadmin off\n}\n\nimport snippets.caddy\n";
        assert!(!abort_first(cf));
        let new = with_abort_first(cf).unwrap();
        assert_eq!(new, "# options\n{\n\torder abort first\n\tadmin off\n}\n\nimport snippets.caddy\n");
        assert!(abort_first(&new));
        assert_eq!(with_abort_first(&new).unwrap(), new);
        let bare = with_abort_first("import sites/*.caddy\n").unwrap();
        assert!(bare.starts_with("{\n\torder abort first\n}\n\nimport"));
        assert!(abort_first(&bare));
    }

    #[test]
    fn placed_after_the_header() {
        let s = "(b) {\n}\n";
        assert_eq!(insert_first("# a\n# b\n\n(base) {\n}\n", s), "# a\n# b\n\n(b) {\n}\n\n(base) {\n}\n");
        assert_eq!(insert_first("(base) {\n}\n", s), "(b) {\n}\n\n(base) {\n}\n");
    }

    #[test]
    fn imports() {
        assert_eq!(with_import("(base) {\n\tlog\n}", "blocage"), "(base) {\n\timport blocage\n\tlog\n}\n");
    }
}
