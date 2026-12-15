//! `CrowdSec`, through the agent's machine account on its local API: its
//! bans (and lifting them), its allowlists, the requests `AppSec` refused.

use super::Shared;
use crate::domain::blocks;
use crate::domain::crowdsec::hub::Kind;
use crate::domain::crowdsec::{alert_detail_of, rule_counts, waf_blocks_of};
use crate::infra::crowdsec::hub;
use crate::http::error::{bad, ApiError, ApiResult};
use axum::http::StatusCode;
use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

/// Hours of `AppSec` alerts offered: a day, a week (`CrowdSec` keeps 7 days)
const WAF_HOURS: [u32; 2] = [24, 168];
/// Alerts read at most
const WAF_MAX: usize = 1000;

/// `CrowdSec`'s bans: { configured, files, error, bans } (files: its files
/// are mounted, for the rules, with or without the local API)
pub async fn bans(State(app): Shared) -> ApiResult {
    let files = app.cfg.crowdsec_dir.is_some();
    let Some(lapi) = app.lapi.clone() else {
        return Ok(Json(json!({ "configured": false, "files": files, "bans": [] })));
    };
    match tokio::task::spawn_blocking(move || lapi.bans()).await.map_err(|e| bad(e.to_string()))? {
        Ok(b) => Ok(Json(json!({ "configured": true, "files": files, "bans": b }))),
        Err(e) => Ok(Json(json!({ "configured": true, "files": files, "error": e, "bans": [] }))),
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
    if b.ids.as_ref().is_some_and(|i| i.len() > 1000) {
        return Err(bad("Trop de décisions à la fois"));
    }
    // CrowdSec's decisions are numbered from 1: nothing to ask it otherwise
    if b.id.is_some_and(|i| i <= 0) || b.ids.as_ref().is_some_and(|i| i.iter().any(|x| *x <= 0)) {
        return Err(bad("Décision inconnue"));
    }
    let lapi = app.lapi.clone().ok_or_else(|| bad("CrowdSec non configuré (CROWDSEC_MACHINE_ID et CROWDSEC_MACHINE_PASSWORD)"))?;
    let ip = b.ip.map(|ip| blocks::normalize(&ip)).transpose().map_err(bad)?;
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

/// One alert in detail (a ban's reason, a request `AppSec` saw): its
/// scenario or rules and the requests behind it, never what matched
pub async fn alert(State(app): Shared, Path(id): Path<i64>) -> ApiResult {
    if id <= 0 {
        return Err(bad("Alerte inconnue"));
    }
    let lapi = app.lapi.clone().ok_or_else(|| bad("CrowdSec non configuré (CROWDSEC_MACHINE_ID et CROWDSEC_MACHINE_PASSWORD)"))?;
    let read = tokio::task::spawn_blocking(move || lapi.alert(id)).await.map_err(|e| bad(e.to_string()))?.map_err(bad)?;
    match read {
        Some(a) => Ok(Json(json!(alert_detail_of(&a)))),
        None => Err(ApiError::new(StatusCode::NOT_FOUND, "Alerte inconnue : CrowdSec ne garde ses alertes que quelques jours", "").coded("alert_gone", None)),
    }
}

/// The rules and scenarios `CrowdSec` has installed, and how each runs:
/// { configured, code, configs, rules, skipped }
pub async fn rules(State(app): Shared) -> ApiResult {
    let Some(dir) = app.cfg.crowdsec_dir.clone() else {
        return Ok(Json(json!({ "configured": false, "configs": [], "rules": [] })));
    };
    match tokio::task::spawn_blocking(move || hub::installed(&dir)).await.map_err(|e| bad(e.to_string()))? {
        Ok(i) => Ok(Json(json!({ "configured": true, "configs": i.configs, "rules": i.rules, "skipped": i.skipped }))),
        Err(code) => Ok(Json(json!({ "configured": true, "code": code, "configs": [], "rules": [] }))),
    }
}

#[derive(Deserialize)]
pub struct RuleQuery {
    kind: String,
    name: String,
}

/// One rule or scenario: what the list says of it, and its file as written
pub async fn rule(State(app): Shared, Query(q): Query<RuleQuery>) -> ApiResult {
    let kind = Kind::parse(&q.kind).ok_or_else(|| bad("Type de règle inconnu (appsec ou scenario)"))?;
    let dir = app.cfg.crowdsec_dir.clone().ok_or_else(|| bad("Fichiers de CrowdSec non montés (CROWDSEC_CONFIG_DIR)").coded("no_config_dir", None))?;
    let name = q.name;
    let found = tokio::task::spawn_blocking(move || hub::rule(&dir, kind, &name)).await.map_err(|e| bad(e.to_string()))?;
    match found {
        Ok(Some((rule, content))) => Ok(Json(json!({ "rule": rule, "content": content }))),
        Ok(None) => Err(ApiError::new(StatusCode::NOT_FOUND, "Règle non installée sur ce serveur", "").coded("rule_unknown", None)),
        Err(hub::Problem::Unreadable) => Err(bad("Fichiers de CrowdSec illisibles par l'agent").coded("unreadable", None)),
        Err(hub::Problem::Missing) => Err(bad("Fichiers de CrowdSec non montés (CROWDSEC_CONFIG_DIR)").coded("no_config_dir", None)),
    }
}
