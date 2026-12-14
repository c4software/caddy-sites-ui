//! Versions of the configuration files: list, difference with the current
//! file, restoration (applied like any change: validated, reloaded or put back).

use super::Shared;
use crate::http::error::{bad, ok, ApiResult};
use crate::infra::caddy::Op;
use crate::infra::history::{self, Version};
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
pub struct FileQuery {
    file: Option<String>,
}

#[derive(Deserialize)]
pub struct VersionQuery {
    file: String,
    id: u64,
}

fn summary(v: &Version) -> serde_json::Value {
    json!({
        "id": v.id,
        "source": v.source,
        "deleted": v.content.is_none(),
        "off": v.off,
        "lines": v.content.as_deref().map_or(0, |c| c.lines().count()),
    })
}

/// Files with versions, or the versions of one file (newest first)
pub async fn list(State(app): Shared, Query(q): Query<FileQuery>) -> ApiResult {
    let h = &app.caddy.history;
    let Some(file) = q.file else {
        let files: Vec<_> = h.files().into_iter().map(|(file, last, count)| json!({ "file": file, "last": last, "count": count })).collect();
        return Ok(Json(json!({ "files": files })));
    };
    if !h.valid(&file) {
        return Err(bad("Fichier invalide"));
    }
    let versions: Vec<_> = h.list(&file).iter().rev().map(summary).collect();
    let exists = h.paths(&file).iter().any(|p| p.is_file());
    Ok(Json(json!({ "file": file, "exists": exists, "versions": versions })))
}

/// A version, and what restoring it would change in the current file
pub async fn version(State(app): Shared, Query(q): Query<VersionQuery>) -> ApiResult {
    let h = &app.caddy.history;
    let v = h.get(&q.file, q.id).ok_or_else(|| bad("Version introuvable"))?;
    let current = h.current(&q.file).map(|(_, t)| t);
    let diff = history::diff(current.as_deref().unwrap_or(""), v.content.as_deref().unwrap_or(""), "actuel", "version");
    Ok(Json(json!({ "version": summary(&v), "content": v.content, "current": current.is_some(), "diff": diff })))
}

/// Puts a version back: the file as it was, or deleted if it was
pub async fn restore(State(app): Shared, Json(q): Json<VersionQuery>) -> ApiResult {
    let h = &app.caddy.history;
    // Written from the saved entries: a restored version would be overwritten at the next change
    if q.file == crate::domain::ports::FILE {
        return Err(bad("Ce fichier est écrit par la page Ports TCP/UDP : modifiez les ports depuis cette page"));
    }
    let v = h.get(&q.file, q.id).ok_or_else(|| bad("Version introuvable"))?;
    let current = h.current(&q.file);
    let op = match (v.content, current) {
        // Same path as now (a disabled site stays disabled)
        (Some(text), Some((path, _))) => Op::Write(path, text),
        (Some(text), None) => {
            let mut paths = h.paths(&q.file).into_iter();
            // A deleted site comes back as it was in that version: disabled if it was
            let main = paths.next().ok_or_else(|| bad("Fichier sans historique"))?;
            let path = if v.off { paths.next().unwrap_or(main) } else { main };
            Op::Write(path, text)
        }
        (None, Some((path, _))) => Op::Delete(path),
        (None, None) => return Err(bad("Le fichier n'existe déjà plus")),
    };
    app.caddy.apply(vec![op]).await?;
    ok()
}
