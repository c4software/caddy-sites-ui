//! `CrowdSec`, through the agent's machine account on its local API: its
//! bans (and lifting them), its allowlists, the requests `AppSec` refused.

use super::Shared;
use crate::domain::blocks;
use crate::domain::crowdsec::{rule_counts, waf_blocks_of};
use crate::http::error::{bad, ApiResult};
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

/// Hours of `AppSec` alerts offered: a day, a week (`CrowdSec` keeps 7 days)
const WAF_HOURS: [u32; 2] = [24, 168];
/// Alerts read at most
const WAF_MAX: usize = 1000;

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

#[derive(Deserialize)]
pub struct WafQuery {
    hours: Option<u32>,
    limit: Option<usize>,
    ip: Option<String>,
}

/// Requests `AppSec` refused (or only saw, out of band):
/// { configured, error, hours, limit, full, blocks, rules }
pub async fn waf(State(app): Shared, Query(q): Query<WafQuery>) -> ApiResult {
    let hours = q.hours.filter(|h| WAF_HOURS.contains(h)).unwrap_or(WAF_HOURS[0]);
    let limit = q.limit.unwrap_or(200).clamp(1, WAF_MAX);
    let ip = q.ip.filter(|i| !i.trim().is_empty()).map(|i| blocks::normalize(&i)).transpose().map_err(bad)?;
    // `CrowdSec` finds an alert by its exact address, not by range
    if ip.as_ref().is_some_and(|i| i.contains('/')) {
        return Err(bad("Une adresse est attendue, pas une plage"));
    }
    let Some(lapi) = app.lapi.clone() else {
        return Ok(Json(json!({ "configured": false, "hours": hours, "limit": limit, "blocks": [], "rules": [] })));
    };
    let read = tokio::task::spawn_blocking(move || lapi.waf(hours, limit, ip.as_deref())).await.map_err(|e| bad(e.to_string()))?;
    match read {
        Ok(v) => {
            let list = waf_blocks_of(&v);
            // As many as asked: older ones may be left out
            let full = v.as_array().is_some_and(|a| a.len() >= limit);
            Ok(Json(json!({ "configured": true, "hours": hours, "limit": limit, "full": full, "rules": rule_counts(&list), "blocks": list })))
        }
        Err(e) => Ok(Json(json!({ "configured": true, "error": e, "hours": hours, "limit": limit, "blocks": [], "rules": [] }))),
    }
}
