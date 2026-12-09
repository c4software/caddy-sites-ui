//! New installation: with no Caddyfile yet, writes a minimal configuration
//! (Caddyfile, base snippets, settings, optionally a site for this page) so
//! that Caddy can start on it.

use crate::util::fs::write_owned;
use crate::config::{Config, Snippets};
use crate::{settings, sites};

pub fn init_conf(cfg: &Config) -> anyhow::Result<()> {
    if cfg.caddyfile.exists() || !cfg.bootstrap {
        if cfg.caddyfile.exists() && !cfg.sites_dir.exists() {
            std::fs::create_dir_all(&cfg.sites_dir)?;
        }
        return Ok(());
    }
    // Values written as they are in the first Caddyfile: one plain token each
    for (var, v) in [("CADDY_ADMIN", &cfg.admin), ("ACME_EMAIL", &cfg.acme_email), ("CADDY_LOG_PATH", &cfg.caddy_log_path), ("SITES_SUBDIR", &cfg.sites_subdir)] {
        // Only the e-mail may be left out
        anyhow::ensure!(var == "ACME_EMAIL" || !v.is_empty(), "{var} : valeur vide");
        anyhow::ensure!(plain_token(v), "{var} : une seule valeur sans espace, guillemet, accolade ni # attendue ({v:?})");
    }
    std::fs::create_dir_all(&cfg.sites_dir)?;
    let b = settings::bootstrap(&cfg.admin, &cfg.acme_email, &cfg.caddy_log_path, &cfg.sites_subdir);
    let snippets = cfg.conf_dir.join("snippets.caddy");
    if !snippets.exists() {
        write_owned(&snippets, b.snippets.as_bytes(), &cfg.conf_dir)?;
    }
    let saved = cfg.conf_dir.join(settings::FILE);
    if !saved.exists() {
        write_owned(&saved, (serde_json::to_string_pretty(&b.saved)? + "\n").as_bytes(), &cfg.conf_dir)?;
    }
    if !cfg.ui_host.is_empty() {
        let spec = sites::SiteSpec {
            hosts: vec![cfg.ui_host.clone()],
            description: "Cette interface (réseau local seulement)".into(),
            upstream: cfg.ui_upstream.clone(),
            hsts: false,
            access: b.saved.roles.access.first().map(|a| a.snippet.clone()).unwrap_or_default(),
            streaming: true,
            ..Default::default()
        };
        let sn: Snippets = b.saved.clone().into();
        spec.check(&sn).map_err(|e| anyhow::anyhow!("UI_HOST: {e}"))?;
        write_owned(&cfg.sites_dir.join("caddy-ui.caddy"), spec.render(&sn).as_bytes(), &cfg.conf_dir)?;
    }
    write_owned(&cfg.caddyfile, b.caddyfile.as_bytes(), &cfg.conf_dir)?;
    eprintln!("new installation: {} written", cfg.caddyfile.display());
    Ok(())
}

/// A value Caddy reads as one token: no spaces, quotes, braces nor comment
fn plain_token(v: &str) -> bool {
    !v.chars().any(|c| c.is_whitespace() || c.is_control() || "\"'`{}#".contains(c))
}

#[cfg(test)]
mod tests {
    #[test]
    fn plain_tokens() {
        assert!(super::plain_token("unix//config/admin.sock") && super::plain_token("") && super::plain_token("me@example.com"));
        for bad in ["a b", "x\n}", "{x}", "a#b", "\"q\""] {
            assert!(!super::plain_token(bad), "{bad}");
        }
    }
}
