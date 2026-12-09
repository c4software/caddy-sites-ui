//! Settings edited from the page: which snippet plays which role in the site
//! form, and the access restriction snippets (allowed IP ranges).
//!
//! Snippets are found in the Caddyfile and the `*.caddy` files next to it.
//! The roles are saved in a JSON file next to the Caddyfile; environment
//! variables only give the first values.

use crate::config::{AccessProfile, Snippets};
use crate::domain::caddyfile::snippets::ok_snippet_name;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const FILE: &str = "caddy-sites-ui.json";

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
    pub blocks: Vec<crate::domain::blocks::Block>,
}

fn block_snippet() -> String {
    crate::domain::blocks::DEFAULT_SNIPPET.to_string()
}

impl Default for Saved {
    fn default() -> Saved {
        Saved { roles: Roles::default(), block_snippet: block_snippet(), blocks: vec![] }
    }
}

impl Saved {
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
        Snippets { tls: s.tls, tls_no_hsts: s.tls_no_hsts, sso: s.sso, public: s.public, access: s.access }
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
    if saved.blocks.len() > crate::domain::blocks::MAX_ENTRIES {
        return Err(format!("trop d'adresses bloquées (au plus {})", crate::domain::blocks::MAX_ENTRIES));
    }
    if let Some(b) = saved.blocks.iter().find(|b| crate::domain::blocks::normalize(&b.ip).as_deref() != Ok(b.ip.as_str())) {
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

    #[test]
    fn old_file_with_alerts_still_loads() {
        // Written by 0.2/0.3, which had alert thresholds
        let text = r#"{"tls":"base","block_snippet":"blocage","alerts":{"down_minutes":3,"errors_5min":25,"refused_5min":500,"certs":true}}"#;
        let s: Saved = serde_json::from_str(text).unwrap();
        assert_eq!(s.roles.tls, "base");
        assert_eq!(s.block_snippet, "blocage");
        assert!(!serde_json::to_string(&s).unwrap().contains("alerts"));
    }
}
