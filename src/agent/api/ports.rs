//! TCP/UDP ports relayed by Caddy: list, add or change, delete, and the
//! one-time setup that imports layer4.caddy (see `crate::domain::ports`)

use super::Shared;
use crate::agent::service::ports::{self as service, state, write};
use crate::domain::ports::Port;
use crate::http::error::{bad, ok, ApiResult};
use axum::extract::{Path, State};
use axum::Json;
use serde_json::json;

pub async fn list(State(app): Shared) -> ApiResult {
    Ok(Json(json!(state(&app).await)))
}

/// Adds the entry, or replaces the one named in the path (it may be renamed)
async fn save(app: &crate::agent::app::App, old: Option<&str>, p: Port) -> ApiResult {
    let p = p.normalized().map_err(bad)?;
    let mut entries = app.read_saved(|s| s.ports.clone());
    match old {
        Some(name) => {
            let i = entries.iter().position(|e| e.name == name).ok_or_else(|| bad(format!("Port relayé inconnu : {name}")))?;
            entries[i] = p;
        }
        None => entries.push(p),
    }
    crate::domain::ports::check(&entries).map_err(bad)?;
    write(app, entries).await?;
    ok()
}

pub async fn create(State(app): Shared, Json(p): Json<Port>) -> ApiResult {
    save(&app, None, p).await
}

pub async fn update(State(app): Shared, Path(name): Path<String>, Json(p): Json<Port>) -> ApiResult {
    save(&app, Some(&name), p).await
}

pub async fn delete(State(app): Shared, Path(name): Path<String>) -> ApiResult {
    let mut entries = app.read_saved(|s| s.ports.clone());
    let before = entries.len();
    entries.retain(|e| e.name != name);
    if entries.len() == before {
        return Err(bad(format!("Port relayé inconnu : {name}")));
    }
    write(&app, entries).await?;
    ok()
}

/// Preview of the form: the block of this entry, as written in the file
pub async fn render(Json(p): Json<Port>) -> ApiResult {
    let mut p = p.normalized().map_err(bad)?;
    // Disabled: shown as it would be written once enabled
    p.disabled = false;
    let text = crate::domain::ports::render(&[p], None);
    let block: Vec<&str> = text.lines().skip_while(|l| l.starts_with('#')).collect();
    Ok(Json(json!({ "text": block.join("\n") + "\n" })))
}

pub async fn setup(State(app): Shared) -> ApiResult {
    service::setup(&app).await?;
    ok()
}
