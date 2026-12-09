//! Site files: list, create, edit, enable/disable, delete, preview.

use super::Shared;
use crate::agent::app::App;
use crate::http::error::{bad, internal, ok, ApiError, ApiResult};
use crate::infra::caddy::Op;
use crate::domain::sites;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct SiteBody {
    name: Option<String>,
    spec: Option<sites::SiteSpec>,
    raw: Option<String>,
    #[serde(default = "crate::domain::sites::yes")]
    enabled: bool,
}

fn check_name(name: &str) -> Result<(), ApiError> {
    if sites::ok_name(name) {
        Ok(())
    } else {
        Err(bad("Nom de fichier invalide : minuscules, chiffres, - _ . uniquement"))
    }
}

/// File content from the form or the text editor
fn content(app: &App, body: &SiteBody) -> Result<String, ApiError> {
    match (&body.spec, &body.raw) {
        (Some(spec), _) => {
            let sn = app.snippets();
            spec.check(&sn).map_err(bad)?;
            Ok(spec.render(&sn))
        }
        (None, Some(raw)) if !raw.trim().is_empty() => {
            sites::check_raw(raw).map_err(bad)?;
            let mut raw = raw.replace("\r\n", "\n");
            if !raw.ends_with('\n') {
                raw.push('\n');
            }
            Ok(raw)
        }
        _ => Err(bad("Formulaire ou texte du site attendu")),
    }
}

pub async fn list(State(app): Shared) -> ApiResult {
    let v = app.sites_value().map_err(|e| internal("Dossier des sites illisible", e))?;
    Ok(Json(v))
}

pub async fn create(State(app): Shared, Json(body): Json<SiteBody>) -> ApiResult {
    let name = body.name.clone().unwrap_or_default();
    check_name(&name)?;
    if app.existing(&name).is_some() {
        return Err(ApiError(StatusCode::CONFLICT, format!("Le site « {name} » existe déjà"), String::new()));
    }
    let text = content(&app, &body)?;
    app.caddy.apply(vec![Op::Write(app.site_file(&name, body.enabled), text)]).await?;
    ok()
}

pub async fn update(State(app): Shared, Path(name): Path<String>, Json(body): Json<SiteBody>) -> ApiResult {
    check_name(&name)?;
    let (path, _) = app.existing(&name).ok_or_else(|| bad(format!("Site inconnu : {name}")))?;
    let text = content(&app, &body)?;
    app.caddy.apply(vec![Op::Write(path, text)]).await?;
    ok()
}

/// Enables a disabled site and the other way round; with `{"enabled": b}`,
/// puts it in that state (nothing to do if it is)
pub async fn toggle(State(app): Shared, Path(name): Path<String>, body: axum::body::Bytes) -> ApiResult {
    check_name(&name)?;
    let want = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("enabled").and_then(Value::as_bool));
    let (path, enabled) = app.existing(&name).ok_or_else(|| bad(format!("Site inconnu : {name}")))?;
    if want == Some(enabled) {
        return Ok(Json(json!({ "ok": true, "enabled": enabled, "unchanged": true })));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| internal("Lecture du site impossible", e))?;
    app.caddy.apply(vec![Op::Write(app.site_file(&name, !enabled), text), Op::Delete(path)]).await?;
    Ok(Json(json!({ "ok": true, "enabled": !enabled })))
}

pub async fn delete(State(app): Shared, Path(name): Path<String>) -> ApiResult {
    check_name(&name)?;
    let (path, _) = app.existing(&name).ok_or_else(|| bad(format!("Site inconnu : {name}")))?;
    app.caddy.apply(vec![Op::Delete(path)]).await?;
    ok()
}

pub async fn render(State(app): Shared, Json(spec): Json<sites::SiteSpec>) -> ApiResult {
    let sn = app.snippets();
    spec.check(&sn).map_err(bad)?;
    Ok(Json(json!({ "text": spec.render(&sn) })))
}

pub async fn reload(State(app): Shared) -> ApiResult {
    app.caddy.reload().await?;
    ok()
}
