//! Access tokens without a session: the MCP server (/mcp) and the state for
//! supervision tools (/api/status). Made, changed and revoked on the settings
//! page and kept in STATE_DIR/tokens.json (0600, beside the session key,
//! which gives as much), so the page can show them again; compared by their
//! SHA-256. MCP_TOKEN and STATUS_TOKEN from the environment work too, unless
//! the page turns them off.

use crate::config::Config;
use crate::sync::{Locked, ReadWrite};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

const FILE: &str = "tokens.json";
/// Kept by 0.7.0 to 0.7.3 (one MCP token): taken over once
const OLD_FILE: &str = "mcp.json";
const MAX_NAME: usize = 60;

/// What a token opens, each one more than the one before
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// /api/status only
    Status,
    /// /mcp, reading tools (and /api/status)
    Read,
    /// /mcp, changes with the form's fields and blocks too
    Write,
    /// /mcp, a site's Caddyfile text too (as much power as the admin)
    Raw,
}

impl Scope {
    pub fn parse(s: &str) -> Option<Scope> {
        serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
    }
    pub fn mcp(self) -> bool {
        self >= Scope::Read
    }
    pub fn write(self) -> bool {
        self >= Scope::Write
    }
    pub fn raw(self) -> bool {
        self == Scope::Raw
    }
}

/// A token made on the page
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Token {
    pub id: String,
    pub name: String,
    pub scope: Scope,
    /// Servers it opens, by name (none: all, those added later too)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<Vec<String>>,
    /// Unix seconds
    pub created: u64,
    /// SHA-256, hex
    sha256: String,
    /// The token itself, as 0.8 to 0.11 kept it: read to be checked, then
    /// dropped (from 1.0 a token is shown once, its digest only is kept)
    #[serde(default, skip_serializing)]
    secret: Option<String>,
    #[serde(skip)]
    digest: [u8; 32],
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Tokens {
    #[serde(default)]
    pub tokens: Vec<Token>,
    /// Environment variables turned off on the page
    #[serde(default)]
    pub env_off: Vec<String>,
    /// The file could not be read: every token is refused until the page saves a new one
    #[serde(skip)]
    pub broken: bool,
}

/// One from the environment
pub struct EnvToken {
    pub var: &'static str,
    pub scope: Scope,
    digest: [u8; 32],
}

/// Who called with a token
#[derive(Clone, Debug, PartialEq)]
pub struct Grant {
    /// Token id, or the environment variable
    pub id: String,
    pub name: String,
    pub scope: Scope,
    /// Servers it opens (none: all)
    pub servers: Option<Vec<String>>,
}

impl Grant {
    /// Opens this server
    pub fn allows(&self, server: &str) -> bool {
        self.servers.as_ref().is_none_or(|l| l.iter().any(|n| n == server))
    }
}

pub struct Store {
    pub state: RwLock<Tokens>,
    pub env: Vec<EnvToken>,
    /// Last use of each token since the start (id → Unix seconds)
    used: Mutex<HashMap<String, u64>>,
    dir: PathBuf,
}

pub fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A name for the page: trimmed, one line, not too long
pub fn clean_name(name: &str) -> Option<String> {
    let n: String = name.trim().chars().filter(|c| !c.is_control()).take(MAX_NAME).collect();
    (!n.is_empty()).then_some(n)
}

impl Tokens {
    /// The page's file; one that cannot be read refuses every token
    fn load(dir: &Path) -> Tokens {
        let broken = || Tokens { broken: true, ..Tokens::default() };
        let path = dir.join(FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Tokens::take_old(dir),
            Err(e) => {
                eprintln!("tokens: {} unreadable ({e}): every token refused", path.display());
                return broken();
            }
        };
        let Ok(mut t) = serde_json::from_str::<Tokens>(&text) else {
            eprintln!("tokens: {} unreadable: every token refused", path.display());
            return broken();
        };
        for k in &mut t.tokens {
            match unhex(&k.sha256).filter(|d| k.secret.as_deref().is_none_or(|s| digest(s) == *d)) {
                Some(d) => k.digest = d,
                None => {
                    eprintln!("tokens: {} unreadable: every token refused", path.display());
                    return broken();
                }
            }
        }
        if t.tokens.iter().any(|k| k.secret.is_some()) {
            for k in &mut t.tokens {
                k.secret = None;
            }
            match t.save(dir) {
                Ok(()) => eprintln!("tokens: tokens no longer kept in {FILE}, their digests only (shown once from 1.0)"),
                Err(e) => eprintln!("tokens: tokens still in {FILE} ({e}): kept as they were"),
            }
        }
        t
    }

    /// The single MCP token of 0.7.x becomes one of the list
    fn take_old(dir: &Path) -> Tokens {
        #[derive(Deserialize)]
        struct Old {
            token_sha256: Option<String>,
            write: String,
            changed: u64,
        }
        let path = dir.join(OLD_FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Tokens::default(),
            Err(e) => {
                eprintln!("tokens: {} unreadable ({e}): every token refused", path.display());
                return Tokens { broken: true, ..Tokens::default() };
            }
        };
        let old = serde_json::from_str::<Old>(&text).ok();
        let scope = old.as_ref().and_then(|o| match o.write.as_str() {
            "off" => Some(Scope::Read),
            "on" => Some(Scope::Write),
            "raw" => Some(Scope::Raw),
            _ => None,
        });
        let (Some(old), Some(scope)) = (old, scope) else {
            eprintln!("tokens: {} unreadable: every token refused", path.display());
            return Tokens { broken: true, ..Tokens::default() };
        };
        // The page had MCP set: MCP_TOKEN no longer applied
        let mut t = Tokens { env_off: vec!["MCP_TOKEN".into()], ..Tokens::default() };
        if let Some(sha) = old.token_sha256 {
            let Some(d) = unhex(&sha) else {
                eprintln!("tokens: {} unreadable: every token refused", path.display());
                return Tokens { broken: true, ..Tokens::default() };
            };
            t.tokens.push(Token { id: crate::auth::session::token()[..12].to_string(), name: "MCP".into(), scope, servers: None, created: old.changed, sha256: sha, secret: None, digest: d });
        }
        if let Err(e) = t.save(dir) {
            eprintln!("tokens: {OLD_FILE} not taken into {FILE} ({e}): every token refused");
            return Tokens { broken: true, ..Tokens::default() };
        }
        match std::fs::remove_file(&path) {
            Ok(()) => eprintln!("tokens: {OLD_FILE} taken into {FILE}"),
            Err(e) => eprintln!("tokens: {OLD_FILE} taken into {FILE}, not removed ({e})"),
        }
        t
    }

    fn save(&self, dir: &Path) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        crate::auth::session::write_private(&dir.join(FILE), &text)
    }
}

impl Store {
    pub fn load(cfg: &Config) -> Store {
        let mut env = Vec::new();
        if let Some(t) = cfg.mcp.token.as_deref() {
            let scope = match (cfg.mcp.write, cfg.mcp.raw) {
                (false, _) => Scope::Read,
                (true, false) => Scope::Write,
                (true, true) => Scope::Raw,
            };
            // It names no server: with several, it would change every one (those added later too)
            let scope = if scope.write() && cfg.servers.len() > 1 {
                eprintln!("tokens: MCP_TOKEN reads only: with several servers, a token that writes names its servers (make one on the page)");
                Scope::Read
            } else {
                scope
            };
            env.push(EnvToken { var: "MCP_TOKEN", scope, digest: digest(t) });
        }
        if let Some(t) = cfg.auth.status_token.as_deref() {
            env.push(EnvToken { var: "STATUS_TOKEN", scope: Scope::Status, digest: digest(t) });
        }
        Store { state: RwLock::new(Tokens::load(&cfg.state_dir)), env, used: Mutex::default(), dir: cfg.state_dir.clone() }
    }

    /// The token given, each compared in constant time (nothing noted)
    pub fn check(&self, given: &str) -> Option<Grant> {
        use subtle::ConstantTimeEq;
        if given.is_empty() {
            return None;
        }
        let d = digest(given);
        let t = self.state.reading();
        if t.broken {
            return None;
        }
        let mut found = None;
        for k in &t.tokens {
            if bool::from(d.ct_eq(&k.digest)) {
                found = Some(Grant { id: k.id.clone(), name: k.name.clone(), scope: k.scope, servers: k.servers.clone() });
            }
        }
        // The variables turned off are not compared (which ones is no secret)
        for e in self.env.iter().filter(|e| !t.env_off.iter().any(|v| v == e.var)) {
            if bool::from(d.ct_eq(&e.digest)) {
                found = found.or(Some(Grant { id: e.var.into(), name: e.var.into(), scope: e.scope, servers: None }));
            }
        }
        found
    }

    /// A token used for what it opens
    pub fn note_used(&self, g: &Grant) {
        self.used.locked().insert(g.id.clone(), now());
    }

    /// Some token opens /mcp (otherwise it answers 404)
    pub fn mcp_on(&self) -> bool {
        let t = self.state.reading();
        !t.broken && (t.tokens.iter().any(|k| k.scope.mcp()) || self.env.iter().any(|e| e.scope.mcp() && !t.env_off.iter().any(|v| v == e.var)))
    }

    pub fn used(&self, id: &str) -> Option<u64> {
        self.used.locked().get(id).copied()
    }

    /// Changes the list, saves it, then uses it; nothing is written when `f`
    /// refuses, nor while the file cannot be read (only `create` replaces it)
    pub fn change<R>(&self, f: impl FnOnce(&mut Tokens) -> Result<R, Refused>) -> Result<R, Refused> {
        let mut t = self.state.writing();
        if t.broken {
            return Err(Refused::Broken);
        }
        let mut next = t.clone();
        let r = f(&mut next)?;
        next.save(&self.dir).map_err(Refused::Io)?;
        *t = next;
        Ok(r)
    }

    /// A new token; a file that could not be read is replaced, with the
    /// environment's tokens off (to be turned back on on purpose)
    pub fn create(&self, name: String, scope: Scope, servers: Option<Vec<String>>) -> std::io::Result<(String, String)> {
        let token = format!("csu_{}", crate::auth::session::token());
        let id = crate::auth::session::token()[..12].to_string();
        let d = digest(&token);
        let k = Token { id: id.clone(), name, scope, servers, created: now(), sha256: hex(&d), secret: None, digest: d };
        let mut t = self.state.writing();
        let mut next = if t.broken { Tokens { env_off: self.env.iter().map(|e| e.var.to_string()).collect(), ..Tokens::default() } } else { t.clone() };
        next.tokens.push(k);
        next.save(&self.dir)?;
        *t = next;
        Ok((id, token))
    }
}

/// Why a change was not made
pub enum Refused {
    NotFound,
    /// A token that writes, left open to every server
    Wide,
    Broken,
    Io(std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(tag: &str) -> (PathBuf, Store) {
        let (dir, cfg) = crate::caddy::tests::fake(tag);
        let mut cfg = (*cfg).clone();
        cfg.mcp = crate::config::McpConfig { token: Some("m".repeat(40)), write: true, raw: false };
        cfg.auth.status_token = Some("s".repeat(40));
        (dir, Store::load(&cfg))
    }

    #[test]
    fn grants() {
        let (dir, s) = store("tokens");
        assert_eq!(s.check(&"m".repeat(40)).map(|g| g.scope), Some(Scope::Write));
        assert_eq!(s.check(&"s".repeat(40)).map(|g| g.scope), Some(Scope::Status));
        assert!(s.check("").is_none() && s.check("nope").is_none() && s.mcp_on());
        let (id, token) = s.create("Kuma".into(), Scope::Status, None).unwrap();
        let g = s.check(&token).unwrap();
        assert_eq!((g.id.as_str(), g.name.as_str(), g.scope), (id.as_str(), "Kuma", Scope::Status));
        assert!(s.used(&id).is_none());
        s.note_used(&g);
        assert!(s.used(&id).is_some());
        // Kept, and read back
        let again = Store { state: RwLock::new(Tokens::load(&s.dir)), env: Vec::new(), used: Mutex::default(), dir: s.dir.clone() };
        assert_eq!(again.check(&token).map(|g| g.scope), Some(Scope::Status));
        assert!(again.state.reading().tokens[0].secret.is_none() && !std::fs::read_to_string(s.dir.join(FILE)).unwrap().contains(&token));
        assert!(!again.mcp_on());
        // The environment's MCP token turned off; a refused change writes nothing
        let off = s.change(|t| {
            t.env_off.push("MCP_TOKEN".into());
            Ok::<_, Refused>(())
        });
        assert!(off.is_ok());
        assert!(s.check(&"m".repeat(40)).is_none() && !s.mcp_on());
        assert!(matches!(s.change(|_| Err::<(), _>(Refused::NotFound)), Err(Refused::NotFound)));
        // A file that cannot be read refuses everything, and changes; a new token replaces it, the environment's off
        std::fs::write(s.dir.join(FILE), "{\"tokens\":[{\"id\":\"a\",\"name\":\"a\",\"scope\":\"raw\",\"created\":0,\"sha256\":\"zz\"}]}").unwrap();
        let broken = Store { state: RwLock::new(Tokens::load(&s.dir)), env: s.env, used: Mutex::default(), dir: s.dir.clone() };
        assert!(broken.check(&"s".repeat(40)).is_none() && !broken.mcp_on());
        assert!(matches!(broken.change(|_| Ok::<_, Refused>(())), Err(Refused::Broken)));
        let (_, fresh) = broken.create("x".into(), Scope::Read, None).unwrap();
        assert!(broken.check(&fresh).is_some() && broken.check(&"s".repeat(40)).is_none());
        // A kept token that does not match its digest: unreadable
        std::fs::write(s.dir.join(FILE), format!("{{\"tokens\":[{{\"id\":\"a\",\"name\":\"a\",\"scope\":\"raw\",\"created\":0,\"sha256\":\"{}\",\"secret\":\"other\"}}]}}", hex(&digest("t")))).unwrap();
        assert!(Tokens::load(&s.dir).broken);
        // One kept by 0.8 to 0.11: still works, no longer written
        std::fs::write(s.dir.join(FILE), format!("{{\"tokens\":[{{\"id\":\"a\",\"name\":\"a\",\"scope\":\"read\",\"created\":0,\"sha256\":\"{}\",\"secret\":\"t\"}}]}}", hex(&digest("t")))).unwrap();
        let t = Tokens::load(&s.dir);
        assert!(!t.broken && t.tokens[0].secret.is_none() && !std::fs::read_to_string(s.dir.join(FILE)).unwrap().contains("secret"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// With several servers, the environment's MCP token reads only (it names no server)
    #[test]
    fn env_token_several_servers() {
        let (dir, cfg) = crate::caddy::tests::fake("tokens-env");
        let mut cfg = (*cfg).clone();
        cfg.mcp.token = Some("m".repeat(40));
        cfg.mcp.write = true;
        let one = crate::config::ServerCfg { name: "a".into(), url: "http://a:1".into(), token: crate::config::Secret("x".repeat(40)) };
        cfg.servers = vec![one.clone(), crate::config::ServerCfg { name: "b".into(), ..one }];
        assert_eq!(Store::load(&cfg).check(&"m".repeat(40)).map(|g| g.scope), Some(Scope::Read));
        cfg.servers.truncate(1);
        assert_eq!(Store::load(&cfg).check(&"m".repeat(40)).map(|g| g.scope), Some(Scope::Write));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn old_file() {
        let (dir, s) = store("tokens-old");
        std::fs::create_dir_all(&s.dir).unwrap();
        let d = digest("old-token");
        std::fs::write(s.dir.join(OLD_FILE), format!("{{\"token_sha256\":\"{}\",\"write\":\"raw\",\"changed\":5}}", hex(&d))).unwrap();
        let t = Tokens::load(&s.dir);
        assert_eq!((t.tokens.len(), t.tokens[0].scope, t.tokens[0].created, t.env_off.clone()), (1, Scope::Raw, 5, vec!["MCP_TOKEN".to_string()]));
        assert!(!s.dir.join(OLD_FILE).exists() && s.dir.join(FILE).exists());
        assert_eq!(Tokens::load(&s.dir), t);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn names_and_scopes() {
        assert_eq!(clean_name("  a\nb  "), Some("ab".into()));
        assert_eq!(clean_name("   "), None);
        assert_eq!(clean_name(&"x".repeat(99)).unwrap().len(), MAX_NAME);
        assert_eq!(Scope::parse("raw"), Some(Scope::Raw));
        assert_eq!(Scope::parse("all"), None);
        assert!(Scope::Read.mcp() && !Scope::Status.mcp() && Scope::Raw.write() && !Scope::Read.write());
    }
}
