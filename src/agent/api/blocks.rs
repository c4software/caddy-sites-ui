//! Blocked addresses: list, block, unblock, and the one-time setup that
//! makes the block snippet apply to every site (see `crate::domain::blocks`).

use super::Shared;
use crate::agent::service::blocks::{self as service, state, write};
use crate::domain::blocks::{self, Block};
use crate::http::error::{bad, ok, ApiResult};
use crate::util::time::now_secs;
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::json;

pub async fn list(State(app): Shared) -> ApiResult {
    Ok(Json(json!(state(&app))))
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
    let t = now_secs() as i64;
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
    let ip = blocks::normalize(&b.ip).unwrap_or_else(|_| b.ip.trim().to_string());
    entries.retain(|e| e.ip != ip);
    if entries.len() == before {
        return Err(bad(format!("Adresse non bloquée : {}", b.ip)));
    }
    write(&app, entries).await?;
    ok()
}

/// Makes blocking apply everywhere, in one change checked by Caddy:
/// the snippet, `import` in the base snippets, `order abort first`
pub async fn setup(State(app): Shared) -> ApiResult {
    service::setup(&app).await?;
    ok()
}
