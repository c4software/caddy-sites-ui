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
    let t = now_secs();
    let until = match b.hours {
        None | Some(0) => None,
        Some(h) if h <= blocks::MAX_HOURS => Some(t + h.cast_signed() * 3600),
        Some(_) => return Err(bad("Durée trop longue : choisissez « sans limite »")),
    };
    let mut entries = app.blocks();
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
    let mut entries = app.blocks();
    let before = entries.len();
    let ip = blocks::normalize(&b.ip).unwrap_or_else(|_| b.ip.trim().to_string());
    entries.retain(|e| e.ip != ip);
    if entries.len() == before {
        return Err(bad(format!("Adresse non bloquée : {}", b.ip)));
    }
    write(&app, entries).await?;
    ok()
}

/// `CrowdSec`'s bans: { configured, error, bans }
pub async fn bans(State(app): Shared) -> ApiResult {
    let Some(lapi) = app.lapi.clone() else {
        return Ok(Json(json!({ "configured": false, "bans": [] })));
    };
    match tokio::task::spawn_blocking(move || lapi.bans()).await.map_err(|e| bad(e.to_string()))? {
        Ok(b) => Ok(Json(json!({ "configured": true, "bans": b }))),
        Err(e) => Ok(Json(json!({ "configured": true, "error": e, "bans": [] }))),
    }
}

/// `CrowdSec`'s allowlists, read only: its API cannot change them yet
pub async fn allowlists(State(app): Shared) -> ApiResult {
    let Some(lapi) = app.lapi.clone() else {
        return Ok(Json(json!({ "configured": false, "lists": [] })));
    };
    match tokio::task::spawn_blocking(move || lapi.allowlists()).await.map_err(|e| bad(e.to_string()))? {
        Ok(l) => Ok(Json(json!({ "configured": true, "lists": l }))),
        Err(e) => Ok(Json(json!({ "configured": true, "error": e, "lists": [] }))),
    }
}

#[derive(Deserialize)]
pub struct UnbanBody {
    /// One decision
    id: Option<i64>,
    /// Or these decisions (an address banned several times)
    ids: Option<Vec<i64>>,
    /// Or every decision on an address
    ip: Option<String>,
}

/// Lifts a `CrowdSec` ban; how many decisions were taken out
pub async fn unban(State(app): Shared, Json(b): Json<UnbanBody>) -> ApiResult {
    let lapi = app.lapi.clone().ok_or_else(|| bad("CrowdSec non configuré (CROWDSEC_MACHINE_ID et CROWDSEC_MACHINE_PASSWORD)"))?;
    let ip = b.ip.map(|ip| blocks::normalize(&ip)).transpose().map_err(bad)?;
    if b.ids.as_ref().is_some_and(|i| i.len() > 1000) {
        return Err(bad("Trop de décisions à la fois"));
    }
    let n = tokio::task::spawn_blocking(move || match (b.id, b.ids, ip) {
        (Some(id), _, _) => lapi.lift(id),
        // One ended meanwhile counts none; any other failure stops (and is said)
        (None, Some(ids), _) if !ids.is_empty() => ids.iter().try_fold(0, |n, id| lapi.lift(*id).map(|d| n + d)),
        (None, _, Some(ip)) => lapi.lift_ip(&ip),
        _ => Err("ni décision ni adresse".into()),
    })
    .await
    .map_err(|e| bad(e.to_string()))?
    .map_err(bad)?;
    Ok(Json(json!({ "deleted": n })))
}

/// Makes blocking apply everywhere, in one change checked by Caddy:
/// the snippet, `import` in the base snippets, `order abort first`
pub async fn setup(State(app): Shared) -> ApiResult {
    service::setup(&app).await?;
    ok()
}
