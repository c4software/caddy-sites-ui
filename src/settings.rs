//! Settings edited from the page: which snippet plays which role in the site
//! form, and the access restriction snippets (allowed IP ranges).
//!
//! Snippets are found in the Caddyfile and the `*.caddy` files next to it.
//! The roles are saved in a JSON file next to the Caddyfile; environment
//! variables only give the first values.

use crate::config::{AccessProfile, Snippets};
use crate::sites::{parse, Node};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const FILE: &str = "caddy-sites-ui.json";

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
pub fn bodies(conf_dir: &Path, caddyfile: &Path) -> std::collections::HashMap<String, Vec<Node>> {
    let mut out = std::collections::HashMap::new();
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
                file: path.file_name().unwrap().to_string_lossy().to_string(),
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

/// Files written for a new installation (no Caddyfile yet)
pub struct Bootstrap {
    pub caddyfile: String,
    pub snippets: String,
    pub saved: Saved,
}

pub fn bootstrap(admin: &str, email: &str, log_path: &str, sites_subdir: &str) -> Bootstrap {
    let email = if email.is_empty() { String::new() } else { format!("\temail {email}\n") };
    let caddyfile = format!(
        "# Options globales de Caddy. Créé par caddy-sites-ui ; les sites sont dans {sites_subdir}/,\n\
         # les briques communes dans snippets.caddy.\n\
         {{\n\torder abort first\n\tadmin {admin}\n{email}}}\n\n\
         import snippets.caddy\n\
         import {sites_subdir}/*.caddy\n"
    );
    let snippets = format!(
        "# Briques importées par les sites (import <nom>). Créées par caddy-sites-ui,\n\
         # modifiables depuis la page Réglages ou à la main.\n\n\
         # Base de chaque site : journal d'accès JSON (lu par caddy-sites-ui) et en-têtes\n\
         (base) {{\n\
         \timport {block}\n\
         \tlog {{\n\t\toutput file {log_path} {{\n\t\t\troll_size 20MiB\n\t\t\troll_keep 10\n\t\t}}\n\t\tformat json\n\t}}\n\
         \theader {{\n\t\t?X-Content-Type-Options nosniff\n\t\t?Referrer-Policy strict-origin-when-cross-origin\n\t\t-Server\n\t}}\n\
         }}\n\n\
         # Réseau local seulement : connexion fermée pour les autres adresses\n\
         {}\n{}",
        render_access("local", &["private_ranges".to_string()]),
        crate::blocks::render(crate::blocks::DEFAULT_SNIPPET, &[]),
        block = crate::blocks::DEFAULT_SNIPPET,
    );
    let saved = Saved {
        roles: Roles {
            tls_no_hsts: "base".into(),
            access: vec![AccessProfile { snippet: "local".into(), label: "Réseau local".into() }],
            ..Default::default()
        },
        ..Default::default()
    };
    Bootstrap { caddyfile, snippets, saved }
}

/// Which snippet plays which role in the site form
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Roles {
    pub tls: String,
    pub tls_no_hsts: String,
    pub sso: String,
    pub public: String,
    pub access: Vec<AccessProfile>,
}

/// Everything the settings page saves, in caddy-sites-ui.json
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    /// At the top level of the file (its first format)
    #[serde(flatten)]
    pub roles: Roles,
    /// Snippet of the blocked addresses
    #[serde(default = "block_snippet")]
    pub block_snippet: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<crate::blocks::Block>,
}

fn block_snippet() -> String {
    crate::blocks::DEFAULT_SNIPPET.to_string()
}

impl Default for Saved {
    fn default() -> Saved {
        Saved { roles: Roles::default(), block_snippet: block_snippet(), blocks: vec![] }
    }
}

impl Saved {
    pub fn roles(&self) -> Roles {
        self.roles.clone()
    }

    pub fn set_roles(&mut self, roles: Roles) {
        self.roles = roles;
    }

    /// A deleted snippet no longer plays any role
    pub fn forget_snippet(&mut self, name: &str) {
        let r = &mut self.roles;
        for role in [&mut r.tls, &mut r.tls_no_hsts, &mut r.sso, &mut r.public] {
            if *role == name {
                role.clear();
            }
        }
        r.access.retain(|a| a.snippet != name);
    }
}

impl From<&Snippets> for Saved {
    fn from(s: &Snippets) -> Saved {
        Saved { roles: Roles::from(s), ..Default::default() }
    }
}

impl From<Saved> for Snippets {
    fn from(s: Saved) -> Snippets {
        s.roles.into()
    }
}

impl From<&Snippets> for Roles {
    fn from(s: &Snippets) -> Roles {
        Roles {
            tls: s.tls.clone(),
            tls_no_hsts: s.tls_no_hsts.clone(),
            sso: s.sso.clone(),
            public: s.public.clone(),
            access: s.access.clone(),
        }
    }
}

impl From<Roles> for Snippets {
    fn from(s: Roles) -> Snippets {
        Snippets { tls: s.tls, tls_no_hsts: s.tls_no_hsts, sso: s.sso, public: s.public, access: s.access, bodies: Default::default() }
    }
}

/// Saved settings, or the environment's when there is no file yet
pub fn load(conf_dir: &Path, defaults: &Snippets) -> Saved {
    let path = conf_dir.join(FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<Saved>(&text).map_err(|e| e.to_string()).and_then(|s| check(&s).map(|_| s)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("settings: {} unreadable ({e}), using the environment", path.display());
                Saved::from(defaults)
            }
        },
        Err(_) => {
            let env = Saved::from(defaults);
            match check(&env) {
                Ok(()) => env,
                Err(e) => {
                    eprintln!("settings: environment ignored ({e})");
                    Saved::default()
                }
            }
        }
    }
}

pub fn check(saved: &Saved) -> Result<(), String> {
    if !ok_snippet_name(&saved.block_snippet) {
        return Err(format!("nom de snippet invalide : {}", saved.block_snippet));
    }
    if saved.blocks.len() > crate::blocks::MAX_ENTRIES {
        return Err(format!("trop d'adresses bloquées (au plus {})", crate::blocks::MAX_ENTRIES));
    }
    if let Some(b) = saved.blocks.iter().find(|b| crate::blocks::normalize(&b.ip).as_deref() != Ok(b.ip.as_str())) {
        return Err(format!("adresse bloquée invalide : {}", b.ip));
    }
    let s = &saved.roles;
    for n in [&s.tls, &s.tls_no_hsts, &s.sso, &s.public] {
        if !n.is_empty() && !ok_snippet_name(n) {
            return Err(format!("nom de snippet invalide : {n}"));
        }
    }
    for a in &s.access {
        if !ok_snippet_name(&a.snippet) {
            return Err(format!("nom de snippet invalide : {}", a.snippet));
        }
        if a.label.trim().is_empty() || a.label.len() > 60 {
            return Err(format!("libellé manquant ou trop long pour {}", a.snippet));
        }
    }
    let mut names: Vec<&str> = s.access.iter().map(|a| a.snippet.as_str()).collect();
    names.sort();
    names.dedup();
    if names.len() != s.access.len() {
        return Err("une restriction d'accès figure deux fois".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SNIPPETS: &str = "# Base\n(base) {\n\ttls internal\n}\n\n# Local\n(local_only) {\n\t@hors_local not remote_ip 192.168.0.0/16 10.0.0.0/8\n\tabort @hors_local\n}\n\n(limit) {\n\trate_limit {\n\t\tzone {args[0]} {\n\t\t\tevents {args[1]}\n\t\t}\n\t}\n}\n";

    #[test]
    fn old_file_with_alerts_still_loads() {
        // Written by 0.2/0.3, which had alert thresholds
        let text = r#"{"tls":"base","block_snippet":"blocage","alerts":{"down_minutes":3,"errors_5min":25,"refused_5min":500,"certs":true}}"#;
        let s: Saved = serde_json::from_str(text).unwrap();
        assert_eq!(s.roles.tls, "base");
        assert_eq!(s.block_snippet, "blocage");
        assert!(!serde_json::to_string(&s).unwrap().contains("alerts"));
    }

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
    fn bootstrap_files() {
        let b = bootstrap("unix//config/admin.sock", "", "/var/log/caddy/access.log", "sites");
        let nodes = parse(&b.caddyfile).unwrap();
        assert_eq!(nodes[0].children.as_ref().unwrap()[1].tokens, ["admin", "unix//config/admin.sock"]);
        assert!(crate::blocks::abort_first(&b.caddyfile));
        assert!(b.caddyfile.contains("import sites/*.caddy") && !b.caddyfile.contains("email"));
        let dir = std::env::temp_dir().join(format!("csu-boot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Caddyfile"), &b.caddyfile).unwrap();
        std::fs::write(dir.join("snippets.caddy"), &b.snippets).unwrap();
        let found = discover(&dir, &dir.join("Caddyfile"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["base", "local", "blocage"]);
        assert!(found[0].body.contains("\timport blocage\n"));
        assert_eq!(found[1].ranges.as_deref(), Some(&["private_ranges".to_string()][..]));
        assert!(check(&b.saved).is_ok());
        assert!(bootstrap("localhost:2019", "me@example.com", "/l", "s").caddyfile.contains("\temail me@example.com\n"));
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
