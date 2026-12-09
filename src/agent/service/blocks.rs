//! Blocked addresses: their state, written in the block snippet, the
//! one-time setup that makes it apply to every site, and their expiry
//! (see `crate::domain::blocks`)

use crate::agent::app::{read_conf, App};
use crate::domain::caddyfile::snippets;
use crate::domain::blocks::{self, Block};
use crate::infra::caddy::Op;
use crate::http::error::{bad, ApiError};
use crate::domain::settings;
use crate::util::time::now_secs;
use serde::Serialize;
use serde_json::json;

/// Base snippets of the form, each once
fn base_snippets(r: &settings::Roles) -> Vec<String> {
    let mut v: Vec<String> = [&r.tls, &r.tls_no_hsts].into_iter().filter(|b| !b.is_empty()).cloned().collect();
    v.dedup();
    v
}

/// Whether the block snippet is the one this page writes (or absent)
fn ours(app: &App, name: &str, found: &[snippets::SnippetInfo]) -> bool {
    match found.iter().find(|s| s.name == name) {
        None => true,
        Some(s) => {
            let body = snippets::bodies(&app.cfg.conf_dir, &app.cfg.caddyfile).remove(name).unwrap_or_default();
            blocks::ranges_of(&body).is_some() && s.body.starts_with(&format!("({name})"))
        }
    }
}

/// Entries and whether blocking works: snippet present and written by this
/// page, imported (directly or not) by the base snippets of the form,
/// `abort` ordered first
#[derive(Serialize)]
pub struct BaseImport {
    pub name: String,
    /// Imports the block snippet, directly or not
    pub imports: bool,
}

#[derive(Serialize)]
pub struct BlockState {
    pub snippet: String,
    pub entries: Vec<Block>,
    pub exists: bool,
    pub managed: bool,
    pub order_first: bool,
    pub bases: Vec<BaseImport>,
    /// Sites importing the snippet themselves
    pub sites: Vec<String>,
    pub ready: bool,
}

pub fn state(app: &App) -> BlockState {
    let saved = app.saved();
    let name = &saved.block_snippet;
    let found = snippets::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    let exists = found.iter().any(|s| s.name == *name);
    let managed = ours(app, name, &found);
    let usage = app.usage();
    let users = usage.get(name).cloned().unwrap_or_default();
    let bases: Vec<BaseImport> = base_snippets(&saved.roles).into_iter().map(|b| BaseImport { imports: app.reaches(&b, name), name: b }).collect();
    let order = std::fs::read_to_string(&app.cfg.caddyfile).map(|t| blocks::abort_first(&t)).unwrap_or(false);
    let ready = exists && managed && order && !bases.is_empty() && bases.iter().all(|b| b.imports);
    BlockState {
        snippet: name.clone(),
        entries: saved.blocks.clone(),
        exists,
        managed,
        order_first: order,
        bases,
        sites: users.into_iter().filter(|u| !u.starts_with('(')).collect(),
        ready,
    }
}

/// Writes the snippet for these entries, then saves them
pub async fn write(app: &App, entries: Vec<Block>) -> Result<(), ApiError> {
    let mut saved = app.saved();
    let name = saved.block_snippet.clone();
    let found = snippets::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    if !ours(app, &name, &found) {
        return Err(foreign(&name));
    }
    let path = app.snippet_path(&name, &found)?;
    let ips: Vec<String> = entries.iter().map(|b| b.ip.clone()).collect();
    let new = snippets::replace_snippet(&read_conf(&path)?, &name, Some(blocks::render(&name, &ips).as_str())).map_err(bad)?;
    saved.blocks = entries;
    app.apply_saved(vec![Op::Write(path, new)], saved).await?;
    app.push("blocks", &json!(state(app)));
    Ok(())
}

fn foreign(name: &str) -> ApiError {
    bad(format!("Le snippet {name} n'a pas été écrit par cette page : renommez-le ou retirez-le"))
}


/// Makes blocking apply everywhere, in one change checked by Caddy:
/// the snippet, `import` in the base snippets, `order abort first`
pub async fn setup(app: &App) -> Result<(), ApiError> {
    let saved = app.saved();
    let name = saved.block_snippet.clone();
    let bases = base_snippets(&saved.roles);
    if bases.is_empty() {
        return Err(bad("Aucun snippet de base choisi dans les réglages : le blocage n'aurait pas d'effet"));
    }
    let found = snippets::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    if !ours(app, &name, &found) {
        return Err(foreign(&name));
    }
    // Every file changed, each read once, the Caddyfile included
    let mut files: Vec<(std::path::PathBuf, String)> = Vec::new();
    let text_of = |path: std::path::PathBuf, files: &mut Vec<(std::path::PathBuf, String)>| -> Result<usize, ApiError> {
        if let Some(i) = files.iter().position(|(p, _)| *p == path) {
            return Ok(i);
        }
        let t = read_conf(&path)?;
        files.push((path, t));
        Ok(files.len() - 1)
    };
    if !found.iter().any(|s| s.name == name) {
        let path = app.snippet_path(&name, &found)?;
        let i = text_of(path, &mut files)?;
        // Before the snippets importing it, for whoever reads the file
        let ips: Vec<String> = saved.blocks.iter().map(|b| b.ip.clone()).collect();
        files[i].1 = blocks::insert_first(&files[i].1, &blocks::render(&name, &ips));
    }
    for b in &bases {
        // Imported already, or through another base that gets it (base_hsts
        // importing base): a second import would define its matcher twice
        if app.reaches(b, &name) || bases.iter().any(|o| o != b && app.reaches(b, o)) {
            continue;
        }
        let s = found.iter().find(|s| s.name == *b).ok_or_else(|| bad(format!("Snippet de base introuvable : {b}")))?;
        let i = text_of(app.cfg.conf_dir.join(&s.file), &mut files)?;
        let body = snippets::snippet_text(&files[i].1, b).ok_or_else(|| bad(format!("Snippet de base illisible : {b}")))?;
        files[i].1 = snippets::replace_snippet(&files[i].1, b, Some(&blocks::with_import(&body, &name))).map_err(bad)?;
    }
    let i = text_of(app.cfg.caddyfile.clone(), &mut files)?;
    files[i].1 = blocks::with_abort_first(&files[i].1).map_err(bad)?;
    app.caddy.apply(files.into_iter().map(|(p, t)| Op::Write(p, t)).collect()).await?;
    app.push("blocks", &json!(state(app)));
    Ok(())
}

/// Takes out the blocks that expired; called every minute
pub async fn expire(app: &App) {
    let t = now_secs() as i64;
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
