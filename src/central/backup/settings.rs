//! What the settings page sets for the backups, kept in `config.json`

use super::{git, repo, Backup};
use crate::util::sync::ReadWrite;
use serde::{Deserialize, Serialize};

/// What the settings page sets
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    /// The forge's repository; empty: kept here only
    pub url: String,
    pub branch: String,
    /// User name given with an HTTPS token
    pub https_user: String,
    /// Committer of the backups
    pub name: String,
    pub email: String,
}

impl Settings {
    /// What a stored file may hold that git would refuse, put back to the defaults
    #[must_use]
    pub fn cleaned(mut self) -> Settings {
        let d = Settings::default();
        if !git::branch_ok(&self.branch) {
            self.branch = d.branch;
        }
        if !email_ok(&self.email) {
            self.email = d.email;
        }
        if repo::author_name(&self.name) == "inconnu" {
            self.name = d.name;
        }
        if self.https_user.is_empty() || !self.https_user.chars().all(|c| c.is_ascii_graphic() && c != ':' && c != '@') {
            self.https_user = d.https_user;
        }
        self
    }
}

/// An address git takes as a committer's
pub fn email_ok(e: &str) -> bool {
    e.len() <= 200 && e.contains('@') && !e.chars().any(|c| matches!(c, '<' | '>') || c.is_control() || c.is_whitespace())
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { url: String::new(), branch: "main".into(), https_user: "git".into(), name: "caddy-sites-ui".into(), email: "caddy-sites-ui@localhost".into() }
    }
}

impl Backup {
    /// Settings kept and in use from now on
    pub fn save_settings(&self, s: &Settings) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(s).map_err(std::io::Error::other)?;
        crate::util::fs::write_private(&self.dir.join("config.json"), &text)?;
        *self.settings.writing() = s.clone();
        Ok(())
    }
}
