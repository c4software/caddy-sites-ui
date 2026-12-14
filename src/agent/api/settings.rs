//! Settings page: snippet roles, access restrictions, snippets as text.

use super::Shared;
use crate::domain::caddyfile::snippets;
use crate::agent::app::{read_conf, App};
use crate::http::error::{bad, ok, ApiResult};
use crate::infra::caddy::Op;
use crate::config::{AccessProfile, Snippets};
use crate::domain::settings;
use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

fn discover(app: &App) -> Vec<snippets::SnippetInfo> {
    snippets::discover(&app.cfg.conf_dir, &app.cfg.caddyfile)
}

pub async fn get(State(app): Shared) -> ApiResult {
    let found = discover(&app);
    Ok(Json(json!({
        "roles": app.snippets(),
        "snippets": found,
        "snippets_file": app.snippets_file(&found),
        "used": app.usage(),
        "file": settings::FILE,
        "unlimited": crate::agent::service::unlimited::state(&app),
    })))
}

#[derive(Deserialize)]
pub struct UnlimitedBody {
    ips: Vec<String>,
}

pub async fn put_unlimited(State(app): Shared, Json(body): Json<UnlimitedBody>) -> ApiResult {
    crate::agent::service::unlimited::write(&app, &body.ips).await?;
    ok()
}

pub async fn put_roles(State(app): Shared, Json(roles): Json<Snippets>) -> ApiResult {
    let mut saved = app.saved();
    saved.roles = roles;
    app.save_settings(saved)?;
    ok()
}

#[derive(Deserialize)]
pub struct AccessBody {
    label: String,
    ranges: Vec<String>,
}

pub async fn put_access(State(app): Shared, Path(name): Path<String>, Json(body): Json<AccessBody>) -> ApiResult {
    if !snippets::ok_snippet_name(&name) {
        return Err(bad("Nom invalide : lettres, chiffres, _ et - uniquement"));
    }
    let ranges: Vec<String> = body.ranges.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    if ranges.is_empty() {
        return Err(bad("Au moins une plage d'adresses est nécessaire"));
    }
    if let Some(r) = ranges.iter().find(|r| !snippets::ok_range(r)) {
        return Err(bad(format!("Plage invalide : {r} (ex. 192.168.0.0/16, 10.0.0.1, fd00::/8)")));
    }
    let found = discover(&app);
    if found.iter().any(|s| s.name == name && s.ranges.is_none()) {
        return Err(bad(format!("Le snippet {name} ne contient pas qu'une liste d'adresses : modifiez-le à la main")));
    }
    let path = app.snippet_path(&name, &found)?;
    let new = snippets::replace_snippet(&read_conf(&path)?, &name, Some(&snippets::render_access(&name, &ranges))).map_err(bad)?;
    // Settings checked before Caddy is touched
    let mut saved = app.saved();
    let label = body.label.trim().to_string();
    match saved.roles.access.iter_mut().find(|a| a.snippet == name) {
        Some(a) => a.label = label,
        None => saved.roles.access.push(AccessProfile { snippet: name.clone(), label }),
    }
    app.apply_saved(vec![Op::Write(path, new)], saved).await?;
    ok()
}

pub async fn delete_access(State(app): Shared, Path(name): Path<String>) -> ApiResult {
    if let Some(sites) = app.usage().get(&name) {
        return Err(bad(format!("Encore utilisé par : {}", sites.join(", "))));
    }
    let mut ops = Vec::new();
    if let Some(s) = discover(&app).into_iter().find(|s| s.name == name) {
        if s.ranges.is_none() {
            return Err(bad(format!("Le snippet {name} ne contient pas qu'une liste d'adresses : retirez-le à la main")));
        }
        let path = app.cfg.conf_dir.join(&s.file);
        let new = snippets::replace_snippet(&read_conf(&path)?, &name, None).map_err(bad)?;
        ops.push(Op::Write(path, new));
    }
    let mut saved = app.saved();
    saved.roles.access.retain(|a| a.snippet != name);
    app.apply_saved(ops, saved).await?;
    ok()
}

#[derive(Deserialize)]
pub struct SnippetBody {
    text: String,
}

pub async fn put_snippet(State(app): Shared, Path(name): Path<String>, Json(body): Json<SnippetBody>) -> ApiResult {
    if !snippets::ok_snippet_name(&name) {
        return Err(bad("Nom invalide : lettres, chiffres, _ et - uniquement"));
    }
    let mut text = body.text.replace("\r\n", "\n").trim().to_string();
    text.push('\n');
    snippets::check_snippet_text(&name, &text).map_err(bad)?;
    crate::domain::sites::check_raw(&text).map_err(bad)?;
    let path = app.snippet_path(&name, &discover(&app))?;
    let new = snippets::replace_snippet(&read_conf(&path)?, &name, Some(&text)).map_err(bad)?;
    app.caddy.apply(vec![Op::Write(path, new)]).await?;
    ok()
}

pub async fn delete_snippet(State(app): Shared, Path(name): Path<String>) -> ApiResult {
    if let Some(users) = app.usage().get(&name) {
        return Err(bad(format!("Encore utilisé par : {}", users.join(", "))));
    }
    let found = discover(&app);
    if !found.iter().any(|s| s.name == name) {
        return Err(bad(format!("Snippet inconnu : {name}")));
    }
    let path = app.snippet_path(&name, &found)?;
    let new = snippets::replace_snippet(&read_conf(&path)?, &name, None).map_err(bad)?;
    let mut saved = app.saved();
    saved.forget_snippet(&name);
    app.apply_saved(vec![Op::Write(path, new)], saved).await?;
    ok()
}
