//! Blocked addresses: list, block, unblock, and the one-time setup that
//! makes the block snippet apply to every site (see `crate::blocks`).

use super::Shared;
use crate::app::{bad, internal, ok, now, ApiError, ApiResult, App};
use crate::blocks::{self, Block};
use crate::caddy::Op;
use crate::settings;
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

fn read(path: &std::path::Path) -> Result<String, ApiError> {
    std::fs::read_to_string(path).map_err(|e| internal("Lecture du fichier impossible", e))
}

/// Entries and whether blocking works: snippet present, imported by the
/// base snippets of the form, `abort` ordered first
pub fn state(app: &App) -> Value {
    let saved = app.saved();
    let name = &saved.block_snippet;
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    let exists = found.iter().any(|s| s.name == *name);
    let usage = app.usage();
    let users = usage.get(name).cloned().unwrap_or_default();
    let r = &saved.roles;
    let bases: Vec<Value> = [&r.tls, &r.tls_no_hsts]
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|b| json!({ "name": b, "imports": users.contains(&format!("({b})")) }))
        .collect();
    let order = std::fs::read_to_string(&app.cfg.caddyfile).map(|t| blocks::abort_first(&t)).unwrap_or(false);
    let ready = exists && order && !bases.is_empty() && bases.iter().all(|b| b["imports"] == true);
    json!({
        "snippet": name,
        "entries": saved.blocks,
        "exists": exists,
        "order_first": order,
        "bases": bases,
        "sites": users.iter().filter(|u| !u.starts_with('(')).collect::<Vec<_>>(),
        "ready": ready,
    })
}

/// Writes the snippet for these entries, then saves them
pub async fn write(app: &App, entries: Vec<Block>) -> Result<(), ApiError> {
    let mut saved = app.saved();
    let name = saved.block_snippet.clone();
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    if let Some(s) = found.iter().find(|s| s.name == name) {
        let body = settings::bodies(&app.cfg.conf_dir, &app.cfg.caddyfile).remove(&name).unwrap_or_default();
        if blocks::ranges_of(&body).is_none() || !s.body.starts_with(&format!("({name})")) {
            return Err(bad(format!("Le snippet {name} n'a pas été écrit par cette page : renommez-le ou retirez-le")));
        }
    }
    let (path, _) = app.snippet_path(&name, &found)?;
    let ips: Vec<String> = entries.iter().map(|b| b.ip.clone()).collect();
    let new = settings::replace_snippet(&read(&path)?, &name, Some(blocks::render(&name, &ips).as_str())).map_err(bad)?;
    saved.blocks = entries;
    settings::check(&saved).map_err(bad)?;
    app.caddy.apply(vec![Op::Write(path, new)]).await?;
    app.save_settings(saved)?;
    app.push("blocks", &state(app));
    Ok(())
}

pub async fn list(State(app): Shared) -> ApiResult {
    Ok(Json(state(&app)))
}

#[derive(Deserialize)]
pub struct BlockBody {
    ip: String,
    /// Hours; none or 0 for a permanent block
    hours: Option<u64>,
    #[serde(default)]
    reason: String,
}

pub async fn add(State(app): Shared, Json(b): Json<BlockBody>) -> ApiResult {
    let ip = blocks::normalize(&b.ip).map_err(bad)?;
    let reason: String = b.reason.trim().chars().take(200).collect();
    let t = now() as i64;
    let until = match b.hours {
        None | Some(0) => None,
        Some(h) if h <= blocks::MAX_HOURS => Some(t + h as i64 * 3600),
        Some(_) => return Err(bad("Durée trop longue : choisissez « sans limite »")),
    };
    let mut entries = app.saved().blocks;
    match entries.iter_mut().find(|e| e.ip == ip) {
        Some(e) => (e.until, e.reason) = (until, if reason.is_empty() { e.reason.clone() } else { reason }),
        None => entries.push(Block { ip, reason, added: t, until }),
    }
    if entries.len() > blocks::MAX_ENTRIES {
        return Err(bad(format!("Trop d'adresses bloquées (au plus {}) : CrowdSec convient mieux à ce volume", blocks::MAX_ENTRIES)));
    }
    write(&app, entries).await?;
    ok()
}

#[derive(Deserialize)]
pub struct IpBody {
    ip: String,
}

pub async fn remove(State(app): Shared, Json(b): Json<IpBody>) -> ApiResult {
    let mut entries = app.saved().blocks;
    let before = entries.len();
    entries.retain(|e| e.ip != b.ip.trim());
    if entries.len() == before {
        return Err(bad(format!("Adresse non bloquée : {}", b.ip)));
    }
    write(&app, entries).await?;
    ok()
}

/// Makes blocking apply everywhere, in one change checked by Caddy:
/// the snippet, `import` in the base snippets, `order abort first`
pub async fn setup(State(app): Shared) -> ApiResult {
    let saved = app.saved();
    let name = saved.block_snippet.clone();
    let r = &saved.roles;
    let bases: Vec<String> = [&r.tls, &r.tls_no_hsts].into_iter().filter(|b| !b.is_empty()).cloned().collect();
    if bases.is_empty() {
        return Err(bad("Aucun snippet de base choisi dans les réglages : le blocage n'aurait pas d'effet"));
    }
    let found = settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    let usage = app.usage();
    let users = usage.get(&name).cloned().unwrap_or_default();
    // Every file changed, each read once, the Caddyfile included
    let mut files: Vec<(std::path::PathBuf, String)> = Vec::new();
    let text_of = |path: std::path::PathBuf, files: &mut Vec<(std::path::PathBuf, String)>| -> Result<usize, ApiError> {
        if let Some(i) = files.iter().position(|(p, _)| *p == path) {
            return Ok(i);
        }
        let t = read(&path)?;
        files.push((path, t));
        Ok(files.len() - 1)
    };
    if !found.iter().any(|s| s.name == name) {
        let (path, _) = app.snippet_path(&name, &found)?;
        let i = text_of(path, &mut files)?;
        // Before the snippets importing it, for whoever reads the file
        let ips: Vec<String> = saved.blocks.iter().map(|b| b.ip.clone()).collect();
        files[i].1 = blocks::insert_first(&files[i].1, &blocks::render(&name, &ips));
    }
    for b in &bases {
        if users.contains(&format!("({b})")) {
            continue;
        }
        let s = found.iter().find(|s| s.name == *b).ok_or_else(|| bad(format!("Snippet de base introuvable : {b}")))?;
        let i = text_of(app.cfg.conf_dir.join(&s.file), &mut files)?;
        let body = settings::snippet_text(&files[i].1, b).ok_or_else(|| bad(format!("Snippet de base illisible : {b}")))?;
        files[i].1 = settings::replace_snippet(&files[i].1, b, Some(&blocks::with_import(&body, &name))).map_err(bad)?;
    }
    let i = text_of(app.cfg.caddyfile.clone(), &mut files)?;
    files[i].1 = blocks::with_abort_first(&files[i].1).map_err(bad)?;
    app.caddy.apply(files.into_iter().map(|(p, t)| Op::Write(p, t)).collect()).await?;
    app.push("blocks", &state(&app));
    ok()
}

/// Takes out the blocks that expired; called every minute
pub async fn expire(app: &App) {
    let t = now() as i64;
    if !app.saved().blocks.iter().any(|b| b.until.is_some_and(|u| u <= t)) {
        return;
    }
    let _one = app.edit.lock().await;
    let mut entries = app.saved().blocks;
    let before = entries.len();
    entries.retain(|b| b.until.is_none_or(|u| u > t));
    if entries.len() == before {
        return;
    }
    match write(app, entries).await {
        Ok(()) => eprintln!("blocks: {} expired", before - app.saved().blocks.len()),
        Err(ApiError(_, msg, detail)) => eprintln!("blocks: expiry not applied: {msg} {detail}"),
    }
}
