//! TCP/UDP ports relayed by Caddy: their state, written in layer4.caddy,
//! the one-time setup that imports it in the global options, and what
//! Docker says of the ports Caddy's container publishes (see
//! `crate::domain::ports`)

use crate::domain::invalid::Invalid;
use crate::agent::app::{read_conf, App};
use crate::domain::ports::{self, Port};
use crate::http::error::{bad, ApiError};
use crate::infra::caddy::Op;
use crate::infra::docker;
use serde::Serialize;
use serde_json::json;

#[derive(Serialize)]
pub struct Published {
    /// Docker could be asked, and Caddy's container was found
    pub known: bool,
    /// Why not, when not
    pub error: String,
    /// Caddy's container, as found
    pub container: String,
    /// Ports it publishes: (container port, udp)
    pub ports: Vec<(u16, bool)>,
}

#[derive(Serialize)]
pub struct PortState {
    pub entries: Vec<Port>,
    pub file: &'static str,
    /// The global options import the file
    pub imported: bool,
    /// The global options configure `CrowdSec` (its matcher needs it)
    pub crowdsec: bool,
    pub published: Published,
}

/// Ports published by Caddy's container, from Docker
async fn published(app: &App) -> Published {
    let mut p = Published { known: false, error: String::new(), container: String::new(), ports: vec![] };
    let Some(ep) = app.cfg.docker.clone() else {
        p.error = "API Docker non configurée (DOCKER_HOST)".into();
        return p;
    };
    let want = &app.cfg.caddy_container;
    match docker::containers(&ep).await {
        Err(e) => p.error = e,
        Ok(list) => match list.iter().find(|c| c.name == *want).or_else(|| list.iter().find(|c| c.service == *want)) {
            None => p.error = format!("conteneur de Caddy introuvable ({want}, voir CADDY_CONTAINER)"),
            // Host network: Docker publishes nothing, Caddy listens on the host itself
            Some(c) if c.networks.iter().any(|n| n == "host") => p.error = format!("{} utilise le réseau de l'hôte : rien à publier", c.name),
            Some(c) => {
                p.known = true;
                p.container.clone_from(&c.name);
                p.ports.clone_from(&c.published);
            }
        },
    }
    p
}

pub async fn state(app: &App) -> PortState {
    let entries = app.read_saved(|s| s.ports.clone());
    let cf = std::fs::read_to_string(&app.cfg.caddyfile).unwrap_or_default();
    PortState { entries, file: ports::FILE, imported: ports::imported(&cf), crowdsec: ports::has_crowdsec(&cf), published: published(app).await }
}

/// Writes layer4.caddy for these entries, then saves them, in one change
/// checked by Caddy
pub async fn write(app: &App, entries: Vec<Port>) -> Result<(), ApiError> {
    let cf = read_conf(&app.cfg.caddyfile)?;
    let path = app.cfg.conf_dir.join(ports::FILE);
    if !ports::ours(&std::fs::read_to_string(&path).unwrap_or_default()) {
        return Err(bad(format!("{} n'a pas été écrit par cette page : renommez-le ou videz-le", ports::FILE)));
    }
    if !ports::imported(&cf) {
        return Err(Invalid::site(format!("Le Caddyfile n'importe pas encore {} : activez d'abord les ports relayés", ports::FILE)).into());
    }
    if entries.iter().any(|p| p.crowdsec && !p.disabled) && !ports::has_crowdsec(&cf) {
        return Err(Invalid::access("CrowdSec n'est pas configuré dans les options globales du Caddyfile (option crowdsec)").into());
    }
    let mut saved = app.saved();
    saved.ports = entries;
    let text = ports::render(&saved.ports, app.l4_log().as_deref());
    app.apply_saved(vec![Op::Write(path, text)], saved).await?;
    // The logs know the ports' keys at once
    let _ = app.site_list();
    app.push("ports", &json!(app.read_saved(|s| s.ports.clone())));
    Ok(())
}

/// Imports the file in the global options (written first, from the saved
/// entries), in one change checked by Caddy
pub async fn setup(app: &App) -> Result<(), ApiError> {
    let cf = read_conf(&app.cfg.caddyfile)?;
    let new = ports::with_import(&cf).map_err(bad)?;
    let text = app.read_saved(|s| ports::render(&s.ports, app.l4_log().as_deref()));
    let path = app.cfg.conf_dir.join(ports::FILE);
    let now = std::fs::read_to_string(&path).unwrap_or_default();
    if !ports::ours(&now) {
        return Err(bad(format!("{} existe déjà et n'a pas été écrit par cette page : renommez-le ou videz-le", ports::FILE)));
    }
    let mut ops = vec![];
    if now != text {
        ops.push(Op::Write(path, text));
    }
    if new != cf {
        ops.push(Op::Write(app.cfg.caddyfile.clone(), new));
    }
    if !ops.is_empty() {
        app.caddy.apply(ops).await?;
    }
    app.push("ports", &json!(app.read_saved(|s| s.ports.clone())));
    Ok(())
}

/// layer4.caddy as this version writes it (the connections' log came with
/// 1.6), once Caddy answers: an older one is written again, in a change
/// checked by Caddy. Nothing when the file is not this page's or not imported
pub async fn refresh(app: &App) -> Result<bool, ApiError> {
    let _edit = app.edit.lock().await;
    let path = app.cfg.conf_dir.join(ports::FILE);
    let now = std::fs::read_to_string(&path).unwrap_or_default();
    let cf = std::fs::read_to_string(&app.cfg.caddyfile).unwrap_or_default();
    let text = app.read_saved(|s| ports::render(&s.ports, app.l4_log().as_deref()));
    if now.trim().is_empty() || !ports::ours(&now) || !ports::imported(&cf) || now == text {
        return Ok(false);
    }
    app.caddy.apply(vec![Op::Write(path, text)]).await?;
    Ok(true)
}
