//! Addresses without rate limit: the snippet (where they are kept), and its
//! `match` in the zones of the protection snippets (see `crate::domain::unlimited`)

use crate::agent::app::{read_conf, App};
use crate::domain::blocks;
use crate::domain::caddyfile::snippets;
use crate::domain::unlimited::{self, SNIPPET};
use crate::http::error::{bad, ApiError};
use crate::infra::caddy::Op;
use serde::Serialize;

#[derive(Serialize)]
pub struct Protection {
    pub name: String,
    /// Zones of its `rate_limit` blocks: leaving the addresses alone (ready),
    /// with a `match` of their own (custom, left to change by hand)
    #[serde(flatten)]
    pub zones: unlimited::Zones,
}

#[derive(Serialize)]
pub struct State {
    pub snippet: &'static str,
    pub entries: Vec<String>,
    pub exists: bool,
    /// Written by this page (or absent)
    pub managed: bool,
    /// The protection snippets of the form
    pub protections: Vec<Protection>,
}

/// The protection snippets of the form, and the snippets they import
/// (directly or not): their zones are those of the protection
fn protection_names(app: &App, found: &[snippets::SnippetInfo]) -> Vec<String> {
    let roots: Vec<String> = app.read_saved(|s| [s.roles.public.clone(), s.roles.public_skip.clone()]).into_iter().filter(|n| !n.is_empty()).collect();
    let mut v: Vec<String> = Vec::new();
    for s in found {
        if s.name != SNIPPET && !v.contains(&s.name) && roots.iter().any(|r| *r == s.name || app.reaches(r, &s.name)) {
            v.push(s.name.clone());
        }
    }
    v
}

/// Addresses of the snippet (the one `write` would change), none when it is
/// absent; None when it is not one this page writes
fn current(found: &[snippets::SnippetInfo]) -> Option<Vec<String>> {
    let Some(s) = found.iter().find(|s| s.name == SNIPPET) else { return Some(vec![]) };
    let nodes = crate::domain::caddyfile::parse(&s.body).ok()?;
    match nodes.as_slice() {
        [n] => unlimited::ranges_of(n.children.as_deref()?),
        _ => None,
    }
}

/// The addresses alone, without looking at the protections
pub fn entries(app: &App) -> Vec<String> {
    current(&snippets::discover(&app.cfg.conf_dir, &app.cfg.caddyfile)).unwrap_or_default()
}

pub fn state(app: &App) -> State {
    let found = snippets::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    let protections = protection_names(app, &found)
        .into_iter()
        .filter_map(|n| found.iter().find(|s| s.name == n))
        .map(|s| {
            Protection { name: s.name.clone(), zones: unlimited::zones(&s.body) }
        })
        .collect();
    let entries = current(&found);
    State { snippet: SNIPPET, managed: entries.is_some(), entries: entries.unwrap_or_default(), exists: found.iter().any(|s| s.name == SNIPPET), protections }
}

/// Saves the addresses: the snippet written (before the snippets using
/// it), the zones of the protection snippets matching it, in one change
/// checked by Caddy
pub async fn write(app: &App, entries: &[String]) -> Result<(), ApiError> {
    let mut ips: Vec<String> = Vec::new();
    for e in entries.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        let n = blocks::normalize(e).map_err(bad)?;
        if !ips.contains(&n) {
            ips.push(n);
        }
    }
    if ips.len() > unlimited::MAX_ENTRIES {
        return Err(bad(format!("Au plus {} adresses", unlimited::MAX_ENTRIES)));
    }
    let found = snippets::discover(&app.cfg.conf_dir, &app.cfg.caddyfile);
    if current(&found).is_none() {
        return Err(bad(format!("Le snippet {SNIPPET} n'a pas été écrit par cette page : renommez-le ou retirez-le")));
    }
    let mut files: Vec<(std::path::PathBuf, String)> = Vec::new();
    let index = |path: std::path::PathBuf, files: &mut Vec<(std::path::PathBuf, String)>| -> Result<usize, ApiError> {
        if let Some(i) = files.iter().position(|(p, _)| *p == path) {
            return Ok(i);
        }
        let t = read_conf(&path)?;
        files.push((path, t));
        Ok(files.len() - 1)
    };
    let i = index(app.snippet_path(SNIPPET, &found)?, &mut files)?;
    files[i].1 = if found.iter().any(|s| s.name == SNIPPET) {
        snippets::replace_snippet(&files[i].1, SNIPPET, Some(&unlimited::render(&ips))).map_err(bad)?
    } else {
        // Before the snippets importing it
        blocks::insert_first(&files[i].1, &unlimited::render(&ips))
    };
    for name in protection_names(app, &found) {
        let Some(s) = found.iter().find(|s| s.name == name) else { continue };
        if !unlimited::zones(&s.body).to_change() {
            continue;
        }
        let i = index(app.cfg.conf_dir.join(&s.file), &mut files)?;
        let body = snippets::snippet_text(&files[i].1, &name).ok_or_else(|| bad(format!("Snippet illisible : {name}")))?;
        let new = unlimited::with_match(&body).map_err(|e| bad(format!("{name} : {e}")))?;
        files[i].1 = snippets::replace_snippet(&files[i].1, &name, Some(&new)).map_err(bad)?;
    }
    app.caddy.apply(files.into_iter().map(|(p, t)| Op::Write(p, t)).collect()).await?;
    Ok(())
}
