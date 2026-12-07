//! Settings page: snippet roles, access restrictions, snippets as text.

use super::Shared;
use crate::app::{bad, internal, ok, ApiError, ApiResult, App};
use crate::caddy::Op;
use crate::config::AccessProfile;
use crate::settings;
use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;


fn discover(app: &App) -> Vec<settings::SnippetInfo> {
    settings::discover(&app.cfg.conf_dir, &app.cfg.caddyfile)
}

fn read(path: &std::path::Path) -> Result<String, ApiError> {
    std::fs::read_to_string(path).map_err(|e| internal("Lecture du fichier impossible", e))
}

pub async fn get(State(app): Shared) -> ApiResult {
    let found = discover(&app);
    Ok(Json(json!({
        "roles": app.saved().roles(),
        "snippets": found,
        "snippets_file": app.snippets_file(&found),
        "used": app.usage(),
        "file": settings::FILE,
    })))
}

pub async fn put_roles(State(app): Shared, Json(roles): Json<settings::Roles>) -> ApiResult {
    let mut saved = app.saved();
    saved.set_roles(roles);
    app.save_settings(saved)?;
    ok()
}

#[derive(Deserialize)]
pub struct AccessBody {
    label: String,
    ranges: Vec<String>,
}

pub async fn put_access(State(app): Shared, Path(name): Path<String>, Json(body): Json<AccessBody>) -> ApiResult {
    if !settings::ok_snippet_name(&name) {
        return Err(bad("Nom invalide : lettres, chiffres, _ et - uniquement"));
    }
    let ranges: Vec<String> = body.ranges.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    if ranges.is_empty() {
        return Err(bad("Au moins une plage d'adresses est nécessaire"));
    }
    if let Some(r) = ranges.iter().find(|r| !settings::ok_range(r)) {
        return Err(bad(format!("Plage invalide : {r} (ex. 192.168.0.0/16, 10.0.0.1, fd00::/8)")));
    }
    let found = discover(&app);
    if found.iter().any(|s| s.name == name && s.ranges.is_none()) {
        return Err(bad(format!("Le snippet {name} ne contient pas qu'une liste d'adresses : modifiez-le à la main")));
    }
    let (path, _) = app.snippet_path(&name, &found)?;
    let new = settings::replace_snippet(&read(&path)?, &name, Some(&settings::render_access(&name, &ranges))).map_err(bad)?;
    // Settings checked before Caddy is touched
    let mut saved = app.saved();
    let label = body.label.trim().to_string();
    match saved.roles.access.iter_mut().find(|a| a.snippet == name) {
        Some(a) => a.label = label,
        None => saved.roles.access.push(AccessProfile { snippet: name.clone(), label }),
    }
    settings::check(&saved).map_err(bad)?;
    app.caddy.apply(vec![Op::Write(path, new)]).await?;
    app.save_settings(saved)?;
    ok()
}

pub async fn delete_access(State(app): Shared, Path(name): Path<String>) -> ApiResult {
    if let Some(sites) = app.usage().get(&name) {
        return Err(bad(format!("Encore utilisé par : {}", sites.join(", "))));
    }
    if let Some(s) = discover(&app).into_iter().find(|s| s.name == name) {
        if s.ranges.is_none() {
            return Err(bad(format!("Le snippet {name} ne contient pas qu'une liste d'adresses : retirez-le à la main")));
        }
        let path = app.cfg.conf_dir.join(&s.file);
        let new = settings::replace_snippet(&read(&path)?, &name, None).map_err(bad)?;
        app.caddy.apply(vec![Op::Write(path, new)]).await?;
    }
    let mut saved = app.saved();
    saved.roles.access.retain(|a| a.snippet != name);
    app.save_settings(saved)?;
    ok()
}

#[derive(Deserialize)]
pub struct SnippetBody {
    text: String,
}

pub async fn put_snippet(State(app): Shared, Path(name): Path<String>, Json(body): Json<SnippetBody>) -> ApiResult {
    if !settings::ok_snippet_name(&name) {
        return Err(bad("Nom invalide : lettres, chiffres, _ et - uniquement"));
    }
    let mut text = body.text.replace("\r\n", "\n").trim().to_string();
    text.push('\n');
    settings::check_snippet_text(&name, &text).map_err(bad)?;
    let (path, _) = app.snippet_path(&name, &discover(&app))?;
    let new = settings::replace_snippet(&read(&path)?, &name, Some(&text)).map_err(bad)?;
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
    let (path, _) = app.snippet_path(&name, &found)?;
    let new = settings::replace_snippet(&read(&path)?, &name, None).map_err(bad)?;
    app.caddy.apply(vec![Op::Write(path, new)]).await?;
    let mut saved = app.saved();
    saved.forget_snippet(&name);
    app.save_settings(saved)?;
    ok()
}
