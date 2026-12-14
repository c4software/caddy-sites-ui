//! TCP and UDP ports relayed by Caddy (module caddy-l4): a file written by
//! caddy-sites-ui from the saved entries,
//!
//! ```caddyfile
//! layer4 {
//!     # git-ssh
//!     :2222 {
//!         @git-ssh {
//!             crowdsec
//!             remote_ip 203.0.113.0/24
//!         }
//!         route @git-ssh {
//!             proxy forge:22
//!         }
//!     }
//! }
//! ```
//!
//! imported in the global options of the Caddyfile (`import layer4.caddy`):
//! `layer4` is a global option. A connection no route takes is closed.
//! `crowdsec` (the layer4 matcher of the `CrowdSec` bouncer) lets through the
//! addresses `CrowdSec` does not ban; it needs the global `crowdsec` option.
//!
//! caddy-l4 tells of its connections at the DEBUG level only: the file also
//! sends its logs to a file of their own (`log` global option), next to the
//! access log, that the agent follows.

use crate::domain::invalid::Invalid;
use crate::domain::caddyfile::{parse, Node};
use serde::{Deserialize, Serialize};

/// File next to the Caddyfile, imported in its global options
pub const FILE: &str = "layer4.caddy";
pub const MAX_ENTRIES: usize = 100;
/// Connections relayed, next to the access log
pub const LOG_FILE: &str = "layer4.log";
/// Name of the logger written in the file
const LOGGER: &str = "caddy_sites_ui_layer4";
/// Ports Caddy serves the sites on
const HTTP_PORTS: [u16; 2] = [80, 443];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Port {
    /// Lower case letters, digits and `-`: the matcher's name too
    pub name: String,
    /// Port Caddy listens on, inside its container
    pub port: u16,
    /// UDP instead of TCP
    pub udp: bool,
    /// `host:port` connected to
    pub target: String,
    /// Addresses banned by `CrowdSec` refused
    pub crowdsec: bool,
    /// Only these addresses or ranges; all when empty
    pub allow: Vec<String>,
    /// Kept in the list, not relayed
    pub disabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// Routes under /api/ports take these
const RESERVED: [&str; 2] = ["setup", "render"];

pub fn ok_name(n: &str) -> bool {
    !RESERVED.contains(&n)
        && !n.is_empty() && n.len() <= 40 && n.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()) && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `host:port`, host a name, an IPv4 or a bracketed IPv6; no placeholder
pub fn ok_target(t: &str) -> bool {
    let Some((host, port)) = t.rsplit_once(':') else { return false };
    if port.parse::<u16>().map_or(true, |p| p == 0) || !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
}

impl Port {
    /// The entry as saved: trimmed, ranges in canonical form, or what is wrong
    pub fn normalized(mut self) -> Result<Port, Invalid> {
        self.name = self.name.trim().to_ascii_lowercase();
        self.target = self.target.trim().to_string();
        self.description = self.description.trim().chars().filter(|c| !c.is_control()).take(200).collect();
        if !ok_name(&self.name) {
            return Err(Invalid::site(format!("Nom invalide : {} (lettres minuscules, chiffres et -, 40 au plus)", self.name)));
        }
        if self.port == 0 {
            return Err(Invalid::site("Port d'écoute invalide"));
        }
        if !self.udp && HTTP_PORTS.contains(&self.port) {
            return Err(Invalid::site(format!("Port {} : déjà celui des sites", self.port)));
        }
        if !ok_target(&self.target) {
            return Err(Invalid::site(format!("Cible invalide : {} (hôte:port attendu)", self.target)));
        }
        let mut allow = Vec::new();
        for a in &self.allow {
            if a.trim().is_empty() {
                continue;
            }
            let r = crate::domain::blocks::normalize(a).map_err(Invalid::access)?;
            if !allow.contains(&r) {
                allow.push(r);
            }
        }
        self.allow = allow;
        Ok(self)
    }

    fn proto(&self) -> &'static str {
        if self.udp {
            "udp"
        } else {
            "tcp"
        }
    }
}

/// Entries that can be saved together: each valid, names and ports unique
pub fn check(list: &[Port]) -> Result<(), Invalid> {
    if list.len() > MAX_ENTRIES {
        return Err(Invalid::site(format!("trop de ports relayés (au plus {MAX_ENTRIES})")));
    }
    for (i, p) in list.iter().enumerate() {
        let n = p.clone().normalized()?;
        if n != *p {
            return Err(Invalid::site(format!("port relayé mal écrit : {}", p.name)));
        }
        if list[..i].iter().any(|o| o.name == p.name) {
            return Err(Invalid::site(format!("Nom déjà pris : {}", p.name)));
        }
        if list[..i].iter().any(|o| o.port == p.port && o.udp == p.udp) {
            return Err(Invalid::site(format!("Port {}/{} déjà relayé", p.port, p.proto())));
        }
    }
    Ok(())
}

/// Text of the file for these entries
/// First line of the file this page writes
const HEADER: &str = "# Ports TCP/UDP relayés par Caddy (module caddy-l4), importé dans les options globales\n";

/// Whether a file's text is one this page wrote (or nothing)
pub fn ours(text: &str) -> bool {
    text.trim().is_empty() || text.starts_with(HEADER)
}

/// `log`: where Caddy writes the connections (as Caddy sees it), none in a preview
pub fn render(list: &[Port], log: Option<&str>) -> String {
    let mut out = format!("{HEADER}# du Caddyfile. Écrit par caddy-sites-ui (ports relayés de la page Sites) : ne pas modifier à la main.\n");
    let on: Vec<&Port> = list.iter().filter(|p| !p.disabled).collect();
    if on.is_empty() {
        return out;
    }
    if let Some(path) = log {
        out += &format!(
            "# Connexions relayées (caddy-l4 ne les journalise qu'en DEBUG), lues par caddy-sites-ui\nlog {LOGGER} {{\n\toutput file {path} {{\n\t\troll_size 10MiB\n\t\troll_keep 5\n\t}}\n\tformat json\n\tlevel DEBUG\n\tinclude layer4\n}}\n"
        );
    }
    out += "layer4 {\n";
    for p in on {
        out += &format!("\t# {}{}\n", p.name, if p.description.is_empty() { String::new() } else { format!(" : {}", p.description) });
        let listen = if p.udp { format!("udp/:{}", p.port) } else { format!(":{}", p.port) };
        let target = if p.udp { format!("udp/{}", p.target) } else { p.target.clone() };
        out += &format!("\t{listen} {{\n");
        let mut conds = Vec::new();
        if p.crowdsec {
            conds.push("crowdsec".to_string());
        }
        if !p.allow.is_empty() {
            conds.push(format!("remote_ip {}", p.allow.join(" ")));
        }
        let route = if conds.is_empty() {
            "route".to_string()
        } else {
            out += &format!("\t\t@{} {{\n", p.name);
            for c in conds {
                out += &format!("\t\t\t{c}\n");
            }
            out += "\t\t}\n";
            format!("route @{}", p.name)
        };
        out += &format!("\t\t{route} {{\n\t\t\tproxy {target}\n\t\t}}\n\t}}\n");
    }
    out += "}\n";
    out
}

/// The global options block of a Caddyfile (a block without a name, first)
fn global(nodes: &[Node]) -> Option<&Node> {
    nodes.first().filter(|n| n.tokens.is_empty() && n.children.is_some())
}

fn import_line() -> [&'static str; 2] {
    ["import", FILE]
}

/// Whether the global options import the file
pub fn imported(caddyfile: &str) -> bool {
    let Ok(nodes) = parse(caddyfile) else { return false };
    global(&nodes).and_then(|g| g.children.as_ref()).is_some_and(|c| c.iter().any(|n| n.is(&import_line())))
}

/// Whether the global options configure `CrowdSec` (needed by its matcher)
pub fn has_crowdsec(caddyfile: &str) -> bool {
    let Ok(nodes) = parse(caddyfile) else { return false };
    global(&nodes).and_then(|g| g.children.as_ref()).is_some_and(|c| c.iter().any(|n| n.tokens.first().is_some_and(|t| t == "crowdsec")))
}

/// The Caddyfile with `import layer4.caddy` at the end of its global options
pub fn with_import(caddyfile: &str) -> Result<String, String> {
    if imported(caddyfile) {
        return Ok(caddyfile.to_string());
    }
    let nodes = parse(caddyfile)?;
    let line = format!("\t# Ports TCP/UDP relayés (page Sites)\n\timport {FILE}\n");
    let Some(g) = global(&nodes) else {
        return Ok(format!("{{\n{line}}}\n\n{caddyfile}"));
    };
    // Before the closing brace of the block
    let end = g.span.1;
    let mut out = String::new();
    for (i, l) in caddyfile.lines().enumerate() {
        if i == end {
            out += &line;
        }
        out += l;
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh() -> Port {
        Port { name: "git-ssh".into(), port: 2222, target: "forge:22".into(), crowdsec: true, ..Default::default() }
    }

    #[test]
    fn checks() {
        assert!(ssh().normalized().is_ok());
        assert!(Port { name: "A b".into(), ..ssh() }.normalized().is_err());
        assert!(Port { name: "setup".into(), ..ssh() }.normalized().is_err());
        assert!(Port { port: 443, ..ssh() }.normalized().is_err());
        assert!(Port { port: 443, udp: true, ..ssh() }.normalized().is_ok());
        for t in ["forge:22", "[2001:db8::1]:22", "10.0.0.1:2222", "my_host.lan:1"] {
            assert!(ok_target(t), "{t}");
        }
        for t in ["forge", "forge:0", "forge:x", ":22", "a b:22", "{env.X}:22", "[::1:22", "-a:22"] {
            assert!(!ok_target(t), "{t}");
        }
        let n = Port { allow: vec![" 10.0.0.0/8 ".into(), String::new(), "10.0.0.0/8".into()], ..ssh() }.normalized().unwrap();
        assert_eq!(n.allow, vec!["10.0.0.0/8"]);
        assert!(check(&[ssh(), Port { name: "b".into(), ..ssh() }]).unwrap_err().message.contains("déjà relayé"));
        assert!(check(&[ssh(), Port { name: "b".into(), udp: true, ..ssh() }]).is_ok());
        assert!(check(&[ssh(), Port { port: 1, ..ssh() }]).unwrap_err().message.contains("Nom déjà pris"));
        // The tab of each refusal: the filters are in Accès
        assert_eq!(Port { target: "x".into(), ..ssh() }.normalized().unwrap_err().section, crate::domain::invalid::Section::Site);
        assert_eq!(Port { allow: vec!["pas-une-ip".into()], ..ssh() }.normalized().unwrap_err().section, crate::domain::invalid::Section::Access);
    }

    #[test]
    fn rendered() {
        assert!(!render(&[], None).contains("layer4 {") && ours(&render(&[], Some("/l/layer4.log"))) && ours("") && !ours("layer4 {\n}\n"));
        assert!(!render(&[Port { disabled: true, ..ssh() }], Some("/l/layer4.log")).contains("log "));
        let logged = render(&[ssh()], Some("/var/log/caddy/layer4.log"));
        assert!(logged.contains("log caddy_sites_ui_layer4 {\n\toutput file /var/log/caddy/layer4.log {\n") && logged.contains("\tlevel DEBUG\n\tinclude layer4\n}\nlayer4 {\n"), "{logged}");
        assert_eq!(parse(&logged).unwrap().len(), 2);
        let open = Port { name: "dns".into(), port: 53, udp: true, target: "adguard:53".into(), ..Default::default() };
        let allowed = Port { allow: vec!["203.0.113.0/24".into()], ..ssh() };
        let text = render(&[allowed, open], None);
        assert!(text.contains("\t:2222 {\n\t\t@git-ssh {\n\t\t\tcrowdsec\n\t\t\tremote_ip 203.0.113.0/24\n\t\t}\n\t\troute @git-ssh {\n\t\t\tproxy forge:22\n"));
        assert!(text.contains("\tudp/:53 {\n\t\troute {\n\t\t\tproxy udp/adguard:53\n"));
        // Parses as a Caddyfile: braces balanced
        let nodes = parse(&text).unwrap();
        assert_eq!(nodes.len(), 1);
    }

    #[test]
    fn global_import() {
        let cf = "# options\n{\n\tadmin off\n\tcrowdsec {\n\t\tapi_key x\n\t}\n}\n\nimport snippets.caddy\n";
        assert!(!imported(cf) && has_crowdsec(cf));
        let new = with_import(cf).unwrap();
        assert!(new.contains("\t}\n\t# Ports TCP/UDP relayés (page Sites)\n\timport layer4.caddy\n}\n\nimport snippets.caddy"), "{new}");
        assert!(imported(&new));
        assert_eq!(with_import(&new).unwrap(), new);
        let bare = with_import("import sites/*.caddy\n").unwrap();
        assert!(imported(&bare) && !has_crowdsec(&bare));
    }
}
