//! New installation: with no Caddyfile yet, writes a minimal configuration
//! (Caddyfile, base snippets, settings, optionally a site for this page) so
//! that Caddy can start on it.

use crate::app::write_text;
use crate::config::{Config, Snippets};
use crate::{settings, sites};

pub fn init_conf(cfg: &Config) -> anyhow::Result<()> {
    if cfg.caddyfile.exists() || !cfg.bootstrap {
        if cfg.caddyfile.exists() && !cfg.sites_dir.exists() {
            std::fs::create_dir_all(&cfg.sites_dir)?;
        }
        return Ok(());
    }
    std::fs::create_dir_all(&cfg.sites_dir)?;
    let b = settings::bootstrap(&cfg.admin, &cfg.acme_email, &cfg.caddy_log_path, &cfg.sites_subdir);
    let snippets = cfg.conf_dir.join("snippets.caddy");
    if !snippets.exists() {
        write_text(&snippets, &b.snippets, &cfg.conf_dir)?;
    }
    let saved = cfg.conf_dir.join(settings::FILE);
    if !saved.exists() {
        write_text(&saved, &(serde_json::to_string_pretty(&b.saved)? + "\n"), &cfg.conf_dir)?;
    }
    if !cfg.ui_host.is_empty() {
        let spec = sites::SiteSpec {
            hosts: vec![cfg.ui_host.clone()],
            description: "Cette interface (réseau local seulement)".into(),
            upstream: cfg.ui_upstream.clone(),
            hsts: false,
            access: b.saved.roles.access[0].snippet.clone(),
            streaming: true,
            ..Default::default()
        };
        let sn: Snippets = b.saved.clone().into();
        spec.check(&sn).map_err(|e| anyhow::anyhow!("UI_HOST: {e}"))?;
        write_text(&cfg.sites_dir.join("caddy-ui.caddy"), &spec.render(&sn), &cfg.conf_dir)?;
    }
    write_text(&cfg.caddyfile, &b.caddyfile, &cfg.conf_dir)?;
    eprintln!("new installation: {} written", cfg.caddyfile.display());
    Ok(())
}
