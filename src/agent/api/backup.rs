//! The configuration as a whole, for the central's backups: every file it
//! is rebuilt from, and the files of a backup put back in one change
//! (validated, reloaded or put back, like any other).

use super::Shared;
use crate::domain::backup::{self, Layout};
use crate::domain::settings;
use crate::http::error::{bad, internal, ApiError, ApiResult};
use crate::infra::caddy::Op;
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;

/// The longest body a restore may have (`guard` reads it before the route)
pub const MAX_BODY: usize = backup::MAX_BYTES * 2 + (1 << 20);

/// Where the files are, or why a backup cannot be made of them
fn layout(app: &crate::agent::app::App) -> Result<Layout, ApiError> {
    Layout::of(&app.cfg.conf_dir, &app.cfg.caddyfile, &app.cfg.sites_dir)
        .ok_or_else(|| bad("Sauvegarde impossible : CADDYFILE et SITES_SUBDIR doivent être des noms simples dans CONF_DIR"))
}

/// Every file of the configuration: `{ files: { path: content }, caddyfile, sites_dir }`
pub async fn get(State(app): Shared) -> ApiResult {
    let layout = layout(&app)?;
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    for (rel, path) in backup::inventory(&app.cfg.conf_dir, &layout) {
        let too_big = || bad("Sauvegarde impossible : configuration trop grande");
        if files.len() >= backup::MAX_FILES {
            return Err(too_big());
        }
        let left = backup::MAX_BYTES.saturating_sub(total);
        let bytes = match read_plain(&path, left) {
            Ok(Some(b)) => b,
            // Taken away, or become a link, since it was listed
            Ok(None) => continue,
            Err(e) => return Err(internal(&format!("Lecture de {rel} impossible"), e)),
        };
        // Before reading it as text: a cut character would say « not UTF-8 »
        if bytes.len() > left {
            return Err(too_big());
        }
        let text = String::from_utf8(bytes).map_err(|_| bad(format!("Sauvegarde impossible : {rel} n'est pas du texte UTF-8")))?;
        total += text.len();
        files.insert(rel, text);
    }
    Ok(Json(json!({ "files": files, "caddyfile": layout.caddyfile, "sites_dir": layout.sites_dir })))
}

/// A regular file read without following a link (nor waiting on a pipe), at most `max` + 1 bytes
/// (more than `max`: too big). None: missing, or not a regular file
fn read_plain(path: &std::path::Path, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    if !f.metadata()?.file_type().is_file() {
        return Ok(None);
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut b)?;
    Ok(Some(b))
}

#[derive(Deserialize)]
pub struct Restore {
    /// Files written, by path
    #[serde(default)]
    files: BTreeMap<String, String>,
    /// Files taken away (those missing already are left out)
    #[serde(default)]
    delete: Vec<String>,
}

/// Puts files of a backup back, in one change. Writing a site file takes
/// away its other state (`.caddy` ⇄ `.caddy.off`), unless written too. The
/// settings file is checked, and the settings in memory follow it.
pub async fn restore(State(app): Shared, Json(r): Json<Restore>) -> ApiResult {
    let layout = layout(&app)?;
    if r.files.len() + r.delete.len() > backup::MAX_FILES {
        return Err(bad("Trop de fichiers"));
    }
    if let Some(p) = r.files.keys().chain(&r.delete).find(|p| !layout.holds(p)) {
        return Err(bad(format!("Chemin refusé : {}", crate::util::text::loggable(p))));
    }
    if let Some(p) = r.delete.iter().find(|p| r.files.contains_key(*p)) {
        return Err(bad(format!("{} à la fois écrit et supprimé", crate::util::text::loggable(p))));
    }
    let conf = &app.cfg.conf_dir;
    // Never through a link: what it points to is not the configuration's.
    // The sites directory first (a link there would lead every site file elsewhere)
    let sites = conf.join(&layout.sites_dir);
    if r.files.keys().chain(&r.delete).any(|p| p.contains('/')) && std::fs::symlink_metadata(&sites).is_ok_and(|m| !m.file_type().is_dir()) {
        return Err(bad(format!("{} n'est pas un dossier ordinaire", layout.sites_dir)));
    }
    let not_plain = |rel: &str| std::fs::symlink_metadata(conf.join(rel)).is_ok_and(|m| !m.file_type().is_file());
    let regular = |rel: &str| std::fs::symlink_metadata(conf.join(rel)).is_ok_and(|m| m.file_type().is_file());
    let twins: Vec<String> = r.files.keys().filter_map(|p| layout.twin(p)).filter(|t| !r.files.contains_key(t)).collect();
    if let Some(p) = r.files.keys().chain(&r.delete).chain(&twins).find(|p| not_plain(p)) {
        return Err(bad(format!("{} n'est pas un fichier ordinaire", crate::util::text::loggable(p))));
    }
    let mut ops = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    let mut saved = None;
    for (rel, text) in &r.files {
        if rel == settings::FILE {
            let s = serde_json::from_str::<settings::Saved>(text).map_err(|e| bad(format!("{} illisible : {e}", settings::FILE)))?;
            settings::check(&s).map_err(bad)?;
            saved = Some(s);
            continue;
        }
        ops.push(Op::Write(conf.join(rel), text.clone()));
    }
    gone.extend(twins.into_iter().filter(|t| regular(t)));
    gone.extend(r.delete.iter().filter(|p| regular(p)).cloned());
    gone.sort();
    gone.dedup();
    let settings_gone = gone.iter().any(|p| p == settings::FILE);
    ops.extend(gone.iter().map(|p| Op::Delete(conf.join(p))));
    // A site written where the sites directory is not there yet
    if r.files.keys().any(|p| p.contains('/')) && !sites.exists() {
        std::fs::create_dir_all(&sites).map_err(|e| internal("Dossier des sites non créé", e))?;
    }
    let (written, deleted) = (r.files.len(), gone.len());
    if let Some(s) = saved {
        app.apply_saved(ops, s).await?;
    } else {
        if !ops.is_empty() {
            app.caddy.apply(ops).await?;
        }
        if settings_gone {
            *crate::util::sync::ReadWrite::writing(&app.settings) = settings::load(conf, &app.cfg.snippets);
        }
    }
    Ok(Json(json!({ "ok": true, "written": written, "deleted": deleted })))
}
