//! New installation: with no Caddyfile yet, writes a minimal configuration
//! (Caddyfile, base snippets, settings, optionally a site for this page) so
//! that Caddy can start on it.

use crate::util::fs::write_owned;
use crate::config::{Config, Snippets};
use crate::domain::caddyfile::snippets::render_access;
use crate::domain::settings::Saved;
use crate::domain::{settings, sites};
use crate::config::AccessProfile;

/// Files written for a new installation (no Caddyfile yet)
pub struct Bootstrap {
    pub caddyfile: String,
    pub snippets: String,
    /// Relayed ports (none yet), imported by the global options
    pub layer4: String,
    pub saved: Saved,
}

pub fn bootstrap(admin: &str, email: &str, log_path: &str, sites_subdir: &str) -> Bootstrap {
    let email = if email.is_empty() { String::new() } else { format!("\temail {email}\n") };
    let caddyfile = format!(
        "# Options globales de Caddy. Créé par caddy-sites-ui ; les sites sont dans {sites_subdir}/,\n\
         # les briques communes dans snippets.caddy.\n\
         {{\n\torder abort first\n\tadmin {admin}\n{email}\t# Ports TCP/UDP relayés (page Sites)\n\timport {l4}\n}}\n\n\
         import snippets.caddy\n\
         import {sites_subdir}/*.caddy\n",
        l4 = crate::domain::ports::FILE,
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
        crate::domain::blocks::render(crate::domain::blocks::DEFAULT_SNIPPET, &[]),
        block = crate::domain::blocks::DEFAULT_SNIPPET,
    );
    let saved = Saved {
        roles: Snippets {
            tls_no_hsts: "base".into(),
            access: vec![AccessProfile { snippet: "local".into(), label: "Réseau local".into() }],
            ..Default::default()
        },
        ..Default::default()
    };
    Bootstrap { caddyfile, snippets, layer4: crate::domain::ports::render(&[], None), saved }
}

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
    let b = crate::infra::bootstrap::bootstrap(&cfg.admin, &cfg.acme_email, &cfg.caddy_log_path, &cfg.sites_subdir);
    let snippets = cfg.conf_dir.join("snippets.caddy");
    if !snippets.exists() {
        write_owned(&snippets, b.snippets.as_bytes(), &cfg.conf_dir)?;
    }
    let layer4 = cfg.conf_dir.join(crate::domain::ports::FILE);
    if !layer4.exists() {
        write_owned(&layer4, b.layer4.as_bytes(), &cfg.conf_dir)?;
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
            access: b.saved.roles.access.first().map_or_default(|a| a.snippet.clone()),
            streaming: true,
            ..Default::default()
        };
        let sn = b.saved.roles;
        spec.check(&sn).map_err(|e| anyhow::anyhow!("UI_HOST: {e}"))?;
        write_owned(&cfg.sites_dir.join("caddy-ui.caddy"), spec.render(&sn).as_bytes(), &cfg.conf_dir)?;
    }
    write_owned(&cfg.caddyfile, b.caddyfile.as_bytes(), &cfg.conf_dir)?;
    eprintln!("new installation: {} written", cfg.caddyfile.display());
    Ok(())
}

/// A value Caddy reads as one token: no spaces, quotes, braces nor comment
pub(crate) fn plain_token(v: &str) -> bool {
    !v.chars().any(|c| c.is_whitespace() || c.is_control() || "\"'`{}#".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::caddyfile::parse;
    use crate::domain::caddyfile::snippets::discover;
    use crate::domain::settings::check;

    #[test]
    fn plain_tokens() {
        assert!(super::plain_token("unix//config/admin.sock") && super::plain_token("") && super::plain_token("me@example.com"));
        for bad in ["a b", "x\n}", "{x}", "a#b", "\"q\""] {
            assert!(!super::plain_token(bad), "{bad}");
        }
    }

    #[test]
    fn bootstrap_files() {
        let b = bootstrap("unix//config/admin.sock", "", "/var/log/caddy/access.log", "sites");
        let nodes = parse(&b.caddyfile).unwrap();
        assert_eq!(nodes[0].children.as_ref().unwrap()[1].tokens, ["admin", "unix//config/admin.sock"]);
        assert!(crate::domain::blocks::abort_first(&b.caddyfile));
        assert!(b.caddyfile.contains("import sites/*.caddy") && !b.caddyfile.contains("email"));
        assert!(crate::domain::ports::imported(&b.caddyfile) && !b.layer4.contains("layer4 {"));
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
}
