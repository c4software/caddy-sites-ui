//! Snippets of the configuration files: found, read, replaced as text; the
//! access restriction ones (allowed IP ranges) written from a list

use super::{parse, Bodies, Node};
use serde::Serialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct SnippetInfo {
    pub name: String,
    /// File name, relative to the Caddyfile directory
    pub file: String,
    /// Arguments used in the body ({args[0]}, {args[1]}…)
    pub args: usize,
    pub body: String,
    /// Allowed ranges when the snippet is a plain access restriction
    /// (`@m not remote_ip …` + `abort @m`), editable from the page
    pub ranges: Option<Vec<String>>,
}

/// Ranges of a snippet made of `@m not remote_ip|client_ip <ranges>` + `abort @m`
fn access_ranges(body: &[Node]) -> Option<Vec<String>> {
    let [matcher, abort] = body else { return None };
    if matcher.children.is_some() || abort.children.is_some() {
        return None;
    }
    let m = &matcher.tokens;
    // remote_ip only: a client_ip snippet (behind trusted proxies) stays text-edited
    if m.len() < 4 || !m[0].starts_with('@') || m[1] != "not" || m[2] != "remote_ip" {
        return None;
    }
    if abort.tokens.len() != 2 || abort.tokens[0] != "abort" || abort.tokens[1] != m[0] {
        return None;
    }
    Some(m[3..].to_vec())
}

pub fn ok_range(r: &str) -> bool {
    if r == "private_ranges" {
        return true;
    }
    let (ip, prefix) = match r.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (r, None),
    };
    let Ok(addr) = ip.parse::<IpAddr>() else { return false };
    let Some(prefix) = prefix else { return true };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    !prefix.is_empty()
        && prefix.len() <= 3
        && prefix.chars().all(|c| c.is_ascii_digit())
        && prefix.parse::<u8>().map(|p| p <= max).unwrap_or(false)
}

pub fn ok_snippet_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 48 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Snippet text for an access restriction
pub fn render_access(name: &str, ranges: &[String]) -> String {
    format!("({name}) {{\n\t@hors_acces not remote_ip {}\n\tabort @hors_acces\n}}\n", ranges.join(" "))
}

/// Configuration files that may hold snippets: the Caddyfile first, then the
/// other `*.caddy` files of its directory
pub fn conf_files(conf_dir: &Path, caddyfile: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(conf_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().map(|e| e == "caddy").unwrap_or(false))
        .collect();
    files.sort();
    files.retain(|p| p != caddyfile);
    files.insert(0, caddyfile.to_path_buf());
    files
}

/// Parsed bodies of every snippet, by name
pub fn bodies(conf_dir: &Path, caddyfile: &Path) -> Bodies {
    let mut out = Bodies::new();
    for path in conf_files(conf_dir, caddyfile) {
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let Ok(nodes) = parse(&text) else { continue };
        for n in nodes {
            if let ([name], Some(body)) = (n.tokens.as_slice(), n.children) {
                if let Some(name) = name.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
                    out.insert(name.to_string(), body);
                }
            }
        }
    }
    out
}

pub fn discover(conf_dir: &Path, caddyfile: &Path) -> Vec<SnippetInfo> {
    let mut out = Vec::new();
    for path in conf_files(conf_dir, caddyfile) {
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let Ok(nodes) = parse(&text) else { continue };
        let lines: Vec<&str> = text.lines().collect();
        for n in nodes {
            let [name] = n.tokens.as_slice() else { continue };
            let Some(name) = name.strip_prefix('(').and_then(|x| x.strip_suffix(')')) else { continue };
            let Some(body) = n.children.as_ref() else { continue };
            let text_body = lines[n.span.0.min(lines.len())..(n.span.1 + 1).min(lines.len())].join("\n");
            let args = (0..10).take_while(|i| text_body.contains(&format!("{{args[{i}]}}"))).count();
            out.push(SnippetInfo {
                name: name.to_string(),
                file: path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default(),
                args,
                body: text_body,
                ranges: access_ranges(body),
            });
        }
    }
    out
}

/// Text of snippet `name` in a file, from `(name) {` to its `}`
pub fn snippet_text(text: &str, name: &str) -> Option<String> {
    let nodes = parse(text).ok()?;
    let n = nodes.iter().find(|n| n.children.is_some() && n.tokens == [format!("({name})")])?;
    let lines: Vec<&str> = text.lines().collect();
    Some(lines.get(n.span.0..=n.span.1)?.join("\n"))
}

/// Replaces snippet `name` in `text` by `new` (or removes it when `new` is
/// None, with the comment lines just above it). Appends when absent.
pub fn replace_snippet(text: &str, name: &str, new: Option<&str>) -> Result<String, String> {
    let nodes = parse(text)?;
    let lines: Vec<&str> = text.lines().collect();
    let target = format!("({name})");
    let found = nodes.iter().find(|n| n.children.is_some() && n.tokens == [target.clone()]);
    let mut out = String::new();
    match found {
        Some(n) => {
            let mut start = n.span.0;
            if new.is_none() {
                while start > 0 && lines[start - 1].trim_start().starts_with('#') {
                    start -= 1;
                }
            }
            for l in &lines[..start] {
                out += l;
                out.push('\n');
            }
            if let Some(new) = new {
                out += new;
            }
            let mut rest = &lines[(n.span.1 + 1).min(lines.len())..];
            if new.is_none() && out.ends_with("\n\n") && rest.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
                rest = &rest[1..];
            }
            for l in rest {
                out += l;
                out.push('\n');
            }
        }
        None => {
            let new = new.ok_or_else(|| format!("snippet inconnu : {name}"))?;
            out += text.trim_end();
            out += "\n\n";
            out += new;
        }
    }
    Ok(out)
}

/// Checks a snippet written as text: one `(name) { … }` block, nothing else
pub fn check_snippet_text(name: &str, text: &str) -> Result<(), String> {
    let nodes = parse(text)?;
    match nodes.as_slice() {
        [n] if n.children.is_some() && n.tokens == [format!("({name})")] => Ok(()),
        _ => Err(format!("le texte doit contenir un seul bloc ({name}) {{ … }}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SNIPPETS: &str = "# Base\n(base) {\n\ttls internal\n}\n\n# Local\n(local_only) {\n\t@hors_local not remote_ip 192.168.0.0/16 10.0.0.0/8\n\tabort @hors_local\n}\n\n(limit) {\n\trate_limit {\n\t\tzone {args[0]} {\n\t\t\tevents {args[1]}\n\t\t}\n\t}\n}\n";

    #[test]
    fn discovers() {
        let dir = std::env::temp_dir().join(format!("csu-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Caddyfile"), "{\n}\nimport snippets.caddy\n").unwrap();
        std::fs::write(dir.join("snippets.caddy"), SNIPPETS).unwrap();
        let found = discover(&dir, &dir.join("Caddyfile"));
        std::fs::remove_dir_all(&dir).unwrap();
        let names: Vec<&str> = found.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["base", "local_only", "limit"]);
        assert_eq!(found[1].ranges.as_deref(), Some(&["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string()][..]));
        assert!(found[0].ranges.is_none());
        assert_eq!(found[2].args, 2);
        assert_eq!(found[1].file, "snippets.caddy");
    }

    #[test]
    fn edits_snippets() {
        let new = render_access("local_only", &["127.0.0.1/32".into()]);
        let t = replace_snippet(SNIPPETS, "local_only", Some(&new)).unwrap();
        assert!(t.contains("# Local\n(local_only) {\n\t@hors_acces not remote_ip 127.0.0.1/32\n\tabort @hors_acces\n}\n\n(limit)"));
        let t = replace_snippet(&t, "local_only", None).unwrap();
        assert!(!t.contains("local_only") && !t.contains("# Local") && t.contains("(base)") && t.contains("(limit)"));
        assert!(!t.contains("\n\n\n"));
        let t = replace_snippet(&t, "lan", Some(&render_access("lan", &["10.0.0.0/8".into()]))).unwrap();
        assert!(t.ends_with("}\n\n(lan) {\n\t@hors_acces not remote_ip 10.0.0.0/8\n\tabort @hors_acces\n}\n"));
        assert!(replace_snippet(SNIPPETS, "absent", None).is_err());
    }

    #[test]
    fn snippet_text() {
        assert!(check_snippet_text("a", "(a) {\n\tabort\n}\n").is_ok());
        assert!(check_snippet_text("a", "(b) {\n}\n").is_err());
        assert!(check_snippet_text("a", "(a) {\n}\nevil.example.com {\n}\n").is_err());
        assert!(check_snippet_text("a", "(a) {\n").is_err());
    }

    #[test]
    fn ranges() {
        assert!(ok_range("192.168.0.0/16") && ok_range("10.1.2.3") && ok_range("fd7a::/48"));
        assert!(!ok_range("192.168.0.0/33") && !ok_range("abc") && !ok_range("1.2.3.4 {") && ok_range("private_ranges"));
        assert!(!ok_range("1.2.3.4/") && !ok_range("1.2.3.4/+16"));
        assert!(ok_snippet_name("local_only") && !ok_snippet_name("a b") && !ok_snippet_name("(x)"));
    }
}
