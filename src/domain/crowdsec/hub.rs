//! `CrowdSec`'s hub files as the page lists them: `AppSec` rules, scenarios,
//! the `AppSec` configurations that load the rules, and `acquis.yaml`
//! that says which configurations run. Read with a small YAML reader of
//! its own: top-level keys, one level below (`labels:`), lists of scalars,
//! several documents (`---`). That is all these files need here; the rule
//! itself is shown as written.

use serde::Serialize;
use std::collections::BTreeMap;

/// What a hub file is
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Appsec,
    Scenario,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "appsec" => Some(Kind::Appsec),
            "scenario" => Some(Kind::Scenario),
            _ => None,
        }
    }
}

/// How a rule runs: refusing requests, only seeing them, or not loaded
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Inband,
    Outofband,
    Unused,
    /// A scenario: it bans when it fires (or only alerts)
    Scenario,
}

/// One rule or scenario
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Rule {
    pub kind: Kind,
    pub name: String,
    pub description: String,
    /// The hub's short label (« Environment File - Exposure »)
    pub label: String,
    pub cves: Vec<String>,
    /// MITRE ATT&CK techniques (`T1190`…)
    pub attacks: Vec<String>,
    pub behavior: String,
    pub confidence: Option<u8>,
    pub mode: Mode,
    /// Not from the hub: written on this server
    pub local: bool,
    /// Scenario: events it takes, and how fast they leak
    pub capacity: Option<i64>,
    pub leakspeed: String,
    /// Scenario: how long it stays quiet after firing
    pub blackhole: String,
    /// Scenario: it bans (`remediation: true`); false: only an alert
    pub bans: bool,
}

/// An `AppSec` configuration: which rules it loads, and how
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Config {
    pub name: String,
    pub inband: Vec<String>,
    pub outofband: Vec<String>,
    /// Named in `acquis.yaml`: it runs
    pub loaded: bool,
}

/// One YAML document: scalars and lists, by key (`labels.label`)
#[derive(Default, Debug, PartialEq)]
pub struct Doc {
    pub scalars: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl Doc {
    pub fn get(&self, key: &str) -> &str {
        self.scalars.get(key).map_or("", String::as_str)
    }
    pub fn list(&self, key: &str) -> &[String] {
        self.lists.get(key).map_or(&[], Vec::as_slice)
    }
}

/// The documents of a YAML file, as far as this reader goes
pub fn docs(text: &str) -> Vec<Doc> {
    let mut out = vec![Doc::default()];
    // Keys open at each indentation: (indent, key)
    let mut open: Vec<(usize, String)> = Vec::new();
    // A block scalar (`>` or `|`) being read: its key, the indentation above it
    let mut block: Option<(String, usize)> = None;
    for raw in text.lines() {
        let line = raw.trim_end();
        if line == "---" || line.starts_with("--- ") {
            out.push(Doc::default());
            open.clear();
            block = None;
            continue;
        }
        let body = line.trim_start();
        let indent = line.len() - body.len();
        let Some(doc) = out.last_mut() else { break };
        if let Some((key, above)) = &block {
            if body.is_empty() || indent > *above {
                if !body.is_empty() {
                    let v = doc.scalars.entry(key.clone()).or_default();
                    if !v.is_empty() {
                        v.push(' ');
                    }
                    v.push_str(body);
                }
                continue;
            }
            block = None;
        }
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let item = body.strip_prefix("- ").or(if body == "-" { Some("") } else { None });
        // A list item may sit at its key's own indentation (`key:` then `- a`)
        open.retain(|(i, _)| if item.is_some() { *i <= indent } else { *i < indent });
        if let Some(item) = item {
            // A list item: of the key open above it (a mapping item is left out)
            if let Some((_, key)) = open.last() {
                let item = scalar(item);
                if !item.is_empty() && !looks_like_mapping(item.as_str()) {
                    doc.lists.entry(key.clone()).or_default().push(item);
                }
            }
            continue;
        }
        let Some((k, v)) = split_key(body) else { continue };
        // Only two levels kept: `labels.label`, not deeper
        let key = match open.last() {
            None => k.to_string(),
            Some((_, parent)) if !parent.contains('.') => format!("{parent}.{k}"),
            Some(_) => continue,
        };
        let v = uncomment(v);
        if v.is_empty() {
            open.push((indent, key));
        } else if is_block(v) {
            block = Some((key, indent));
        } else if let Some(items) = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            let list: Vec<String> = items.split(',').map(scalar).filter(|s| !s.is_empty()).collect();
            doc.lists.insert(key, list);
        } else {
            doc.scalars.insert(key, scalar(v));
        }
    }
    out.retain(|d| !d.scalars.is_empty() || !d.lists.is_empty());
    out
}

/// `key: value` (the key plain, without spaces)
fn split_key(body: &str) -> Option<(&str, &str)> {
    let i = body.find(':')?;
    let (k, rest) = body.split_at(i);
    let rest = &rest[1..];
    if k.is_empty() || k.contains(' ') || !(rest.is_empty() || rest.starts_with(' ')) {
        return None;
    }
    Some((k.trim_matches(|c| c == '"' || c == '\''), rest))
}

fn looks_like_mapping(item: &str) -> bool {
    split_key(item).is_some()
}

/// `>` or `|`, with its chomping and indentation indicators (`>-`, `|2+`)
fn is_block(v: &str) -> bool {
    v.strip_prefix('>').or_else(|| v.strip_prefix('|')).is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '+' || c == '-'))
}

/// A value without its trailing comment (`#` after a space, outside quotes)
fn uncomment(v: &str) -> &str {
    let v = v.trim();
    let mut quote: Option<char> = None;
    let mut prev = ' ';
    let mut it = v.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match (quote, c) {
            (None, '#') if prev.is_whitespace() => return v[..i].trim_end(),
            (None, '"' | '\'') if prev.is_whitespace() || prev == '[' || prev == ',' => quote = Some(c),
            // An escape in double quotes (`\"`, `\\`): the next character is taken as is
            (Some('"'), '\\') => {
                it.next();
            }
            (Some('"'), '"') => quote = None,
            // `''` in single quotes: an apostrophe, the quote goes on
            (Some('\''), '\'') => {
                if it.peek().is_some_and(|&(_, n)| n == '\'') {
                    it.next();
                } else {
                    quote = None;
                }
            }
            _ => {}
        }
        prev = c;
    }
    v
}

/// A scalar: unquoted (with YAML's escapes), its trailing comment left out
fn scalar(v: &str) -> String {
    let v = uncomment(v);
    let mut chars = v.chars();
    match chars.next() {
        Some('"') => {
            let mut out = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => match chars.next() {
                        Some('n') => out.push('\n'),
                        Some('t') => out.push('\t'),
                        Some(e) => out.push(e),
                        None => break,
                    },
                    _ => out.push(c),
                }
            }
            out
        }
        Some('\'') => {
            let mut out = String::new();
            let mut rest = chars.peekable();
            while let Some(c) = rest.next() {
                if c == '\'' {
                    if rest.peek() == Some(&'\'') {
                        rest.next();
                    } else {
                        break;
                    }
                }
                out.push(c);
            }
            out
        }
        _ => v.to_string(),
    }
}

/// A rule or scenario from its file (several when the file holds several)
pub fn rules_of(kind: Kind, text: &str, local: bool) -> Vec<Rule> {
    docs(text)
        .into_iter()
        .filter(|d| !d.get("name").is_empty())
        .map(|d| {
            let classes = d.list("labels.classification");
            let after = |prefix: &str| -> Vec<String> { classes.iter().filter_map(|c| c.strip_prefix(prefix)).map(str::to_string).collect() };
            Rule {
                kind,
                name: d.get("name").to_string(),
                description: d.get("description").to_string(),
                label: d.get("labels.label").to_string(),
                cves: after("cve."),
                attacks: after("attack."),
                behavior: d.get("labels.behavior").to_string(),
                confidence: d.get("labels.confidence").parse().ok(),
                mode: if kind == Kind::Scenario { Mode::Scenario } else { Mode::Unused },
                local,
                capacity: d.get("capacity").parse().ok(),
                leakspeed: d.get("leakspeed").to_string(),
                blackhole: d.get("blackhole").to_string(),
                bans: d.get("labels.remediation") == "true",
            }
        })
        .collect()
}

/// An `AppSec` configuration from its file
pub fn config_of(text: &str) -> Option<Config> {
    let d = docs(text).into_iter().find(|d| !d.get("name").is_empty())?;
    Some(Config { name: d.get("name").to_string(), inband: d.list("inband_rules").to_vec(), outofband: d.list("outofband_rules").to_vec(), loaded: false })
}

/// The `AppSec` configurations `acquis.yaml` runs
pub fn acquis_configs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for d in docs(text).into_iter().filter(|d| d.get("source") == "appsec") {
        out.extend(d.list("appsec_configs").iter().cloned());
        if !d.get("appsec_config").is_empty() {
            out.push(d.get("appsec_config").to_string());
        }
    }
    out
}

/// A name against a pattern of the hub (`crowdsecurity/vpatch-*`: `*` only)
pub fn matches(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || name.len() < first.len() + last.len() || !name.ends_with(last) {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for p in &parts[1..parts.len() - 1] {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    true
}

/// Marks the configurations that run, and how each `AppSec` rule is loaded
/// (in band wins when two configurations disagree)
pub fn resolve(rules: &mut [Rule], configs: &mut [Config], running: &[String]) {
    for c in configs.iter_mut() {
        c.loaded = running.contains(&c.name);
    }
    for r in rules.iter_mut().filter(|r| r.kind == Kind::Appsec) {
        let on = |pick: fn(&Config) -> &Vec<String>| configs.iter().filter(|c| c.loaded).any(|c| pick(c).iter().any(|p| matches(p.trim(), &r.name)));
        r.mode = if on(|c| &c.inband) {
            Mode::Inband
        } else if on(|c| &c.outofband) {
            Mode::Outofband
        } else {
            Mode::Unused
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &str = "name: crowdsecurity/vpatch-env-access\ndescription: \"Detect access to .env files\"\nrules:\n  - zones:\n    - URI\n    transform:\n    - lowercase\n    match:\n      type: endsWith\n      value: .env\nlabels:\n  type: scan\n  service: http\n  confidence: 3\n  spoofable: 0\n  behavior: \"http:scan\"\n  intent: malicious\n  label: \"Environment File - Exposure\"\n  classification:\n   - attack.T1595\n   - attack.T1190\n";

    const REACT: &str = "name: crowdsecurity/vpatch-CVE-2025-55182\ndescription: 'Detects React RCE via crafted form action parameters'\n# a comment: with a colon\nrules:\n  - and:\n      - zones:\n        - METHOD\n        match:\n          type: equals\n          value: POST\n\nlabels:\n  type: exploit\n  confidence: 3\n  behavior: 'http:exploit'\n  label: 'React - RCE'\n  classification:\n    - cve.CVE-2025-55182\n    - attack.T1190\n    - cwe.CWE-94\n";

    const PROBING: &str = "# 404 scan\ntype: leaky\n#debug: true\nname: crowdsecurity/http-probing\ndescription: \"Detect site scanning/probing from a single ip\"\nfilter: \"evt.Meta.service == 'http' && evt.Meta.http_status in ['404', '403', '400']\"\ncapacity: 10\nleakspeed: \"10s\"\nblackhole: 5m\nlabels:\n  remediation: true\n  classification:\n    - attack.T1595\n  label: \"HTTP Probing\"\n  confidence: 1\n";

    const DEFAULT: &str = "name: crowdsecurity/appsec-default\ndefault_remediation: ban\ninband_rules:\n - crowdsecurity/base-config \n - crowdsecurity/vpatch-*\n - crowdsecurity/generic-*\noutofband_rules:\n - crowdsecurity/experimental-*\n - crowdsecurity/appsec-generic-test\n";

    const ACQUIS: &str = "filenames:\n  - /var/log/caddy/*.log\nlabels:\n  type: caddy\n---\n# AppSec\nsource: appsec\nlisten_addr: 0.0.0.0:7422\nappsec_configs:\n  - crowdsecurity/appsec-default\nlabels:\n  type: appsec\n";

    #[test]
    fn appsec_rules() {
        let r = &rules_of(Kind::Appsec, ENV, false)[0];
        assert_eq!((r.name.as_str(), r.description.as_str(), r.label.as_str(), r.confidence), ("crowdsecurity/vpatch-env-access", "Detect access to .env files", "Environment File - Exposure", Some(3)));
        assert_eq!((r.attacks.clone(), r.cves.len(), r.behavior.as_str()), (vec!["T1595".to_string(), "T1190".to_string()], 0, "http:scan"));
        let r = &rules_of(Kind::Appsec, REACT, true)[0];
        assert_eq!((r.cves.clone(), r.label.as_str(), r.local), (vec!["CVE-2025-55182".to_string()], "React - RCE", true));
        assert_eq!(r.description, "Detects React RCE via crafted form action parameters");
    }

    #[test]
    fn scenarios() {
        let r = &rules_of(Kind::Scenario, PROBING, false)[0];
        assert_eq!((r.capacity, r.leakspeed.as_str(), r.blackhole.as_str(), r.bans, r.mode), (Some(10), "10s", "5m", true, Mode::Scenario));
        // Several in one file
        let two = format!("{PROBING}---\nname: someone/other\ntype: trigger\n");
        assert_eq!(rules_of(Kind::Scenario, &two, false).len(), 2);
    }

    #[test]
    fn configs_and_acquis() {
        let mut c = vec![config_of(DEFAULT).unwrap()];
        assert_eq!(c[0].inband, vec!["crowdsecurity/base-config", "crowdsecurity/vpatch-*", "crowdsecurity/generic-*"]);
        let running = acquis_configs(ACQUIS);
        assert_eq!(running, vec!["crowdsecurity/appsec-default"]);
        assert_eq!(acquis_configs("source: appsec\nappsec_config: crowdsecurity/virtual-patching\n"), vec!["crowdsecurity/virtual-patching"]);
        let mut r = rules_of(Kind::Appsec, ENV, false);
        r.extend(rules_of(Kind::Appsec, "name: crowdsecurity/experimental-a\n", false));
        r.extend(rules_of(Kind::Appsec, "name: me/mine\n", true));
        resolve(&mut r, &mut c, &running);
        assert!(c[0].loaded);
        assert_eq!(r.iter().map(|x| x.mode).collect::<Vec<_>>(), vec![Mode::Inband, Mode::Outofband, Mode::Unused]);
        // Not run: nothing loaded
        resolve(&mut r, &mut c, &[]);
        assert!(r.iter().all(|x| x.mode == Mode::Unused));
    }

    #[test]
    fn patterns() {
        assert!(matches("crowdsecurity/vpatch-*", "crowdsecurity/vpatch-env-access"));
        assert!(matches("a*b*c", "a-x-b-y-c"));
        assert!(!matches("a*b*c", "a-x-c"));
        assert!(!matches("ab*ba", "aba"));
        assert!(matches("x", "x") && !matches("x", "xy"));
    }

    #[test]
    fn reader() {
        let d = &docs("a: 1 # note\nb: \"q: x\"\nc: [one, 'two']\nd: >\n  folded\n  text\ne: after\n")[0];
        assert_eq!((d.get("a"), d.get("b"), d.list("c"), d.get("d"), d.get("e")), ("1", "q: x", &["one".to_string(), "two".to_string()][..], "folded text", "after"));
        // Items at their key's indentation, comments after keys and values, quotes escaped
        let d = &docs("inband_rules: # in band\n- a/x-*\n- 'a/y' # why\nlabels: # meta\n  classification: [cve.CVE-1, attack.T1] # ref\n  classification2:\n  - z\n  label: 'It''s \"here\"'\ndescription: >2- # folded\n   one\n   two\nquoted: \"a \\\"b\\\" # c\" # d\n")[0];
        assert_eq!(d.list("inband_rules"), &["a/x-*".to_string(), "a/y".to_string()][..]);
        assert_eq!((d.list("labels.classification").len(), d.list("labels.classification2"), d.get("labels.label")), (2, &["z".to_string()][..], "It's \"here\""));
        assert_eq!((d.get("description"), d.get("quoted")), ("one two", "a \"b\" # c"));
        let d = &docs("a: 'It''s #1' # c\nb: [\"x\\\\\", 'y'] # ref\n")[0];
        assert_eq!((d.get("a"), d.list("b")), ("It's #1", &["x\\".to_string(), "y".to_string()][..]));
        assert!(docs("").is_empty());
        assert!(docs("---\n# only a comment\n").is_empty());
    }
}
