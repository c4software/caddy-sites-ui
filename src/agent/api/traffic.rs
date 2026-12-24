//! Traffic read from the access log: client addresses, last requests,
//! per-host counters.

use crate::util::sync::Locked;
use super::Shared;
use crate::http::error::ApiResult;
use crate::util::time::now;
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Deserialize)]
pub struct Since {
    since: Option<f64>,
}

/// Client addresses with a position, seen in the last `since` seconds
pub async fn ips(State(app): Shared, Query(q): Query<Since>) -> ApiResult {
    let limit = q.since.map_or(0.0, |s| now() - s);
    let agg = app.logs.agg.locked();
    let list: Vec<Value> = agg
        .ips
        .values()
        .filter(|s| s.last >= limit && s.lat.is_some())
        .map(|s| {
            let mut hosts: Vec<(&String, &u64)> = s.hosts.iter().collect();
            hosts.sort_by(|a, b| b.1.cmp(a.1));
            hosts.truncate(6);
            json!({
                "ip": s.ip, "kind": s.kind, "cc": s.cc, "country": s.country, "city": s.city,
                "lat": s.lat, "lon": s.lon, "count": s.count, "first": s.first, "last": s.last,
                "hosts": hosts, "status": s.status,
            })
        })
        .collect();
    Ok(Json(json!({ "ips": list, "total": agg.ips.len() })))
}

#[derive(Deserialize)]
pub struct RecentQuery {
    /// Comma-separated hosts: only their requests
    host: Option<String>,
}

pub async fn recent(State(app): Shared, Query(q): Query<RecentQuery>) -> ApiResult {
    let hosts: Vec<String> =
        q.host.unwrap_or_default().split(',').map(|h| h.trim().to_lowercase()).filter(|h| !h.is_empty()).collect();
    Ok(Json(json!({ "events": crate::agent::service::traffic::recent_events(&app, &hosts) })))
}

#[derive(Deserialize)]
pub struct SearchQuery {
    /// Period in seconds since the epoch; `to` defaults to now
    from: f64,
    to: Option<f64>,
    host: Option<String>,
    #[serde(default)]
    q: String,
    #[serde(default)]
    cls: String,
    #[serde(default)]
    nolocal: bool,
    limit: Option<usize>,
}

/// Longest reading of the log files for one search
const SEARCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// A search before this one waited for at most
const SEARCH_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Set when the search request is dropped (page closed): the reading stops
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Requests of a period, read from the log files (rotated ones included)
pub async fn search(State(app): Shared, Query(q): Query<SearchQuery>) -> ApiResult {
    let hosts: Vec<String> =
        q.host.unwrap_or_default().split(',').map(|h| h.trim().to_lowercase()).filter(|h| !h.is_empty()).collect();
    let s = crate::infra::logs::search::Search {
        from: q.from,
        to: q.to.unwrap_or_else(|| now() + 1.0),
        hosts,
        q: q.q.trim().to_lowercase(),
        cls: q.cls,
        nolocal: q.nolocal,
        limit: q.limit.unwrap_or(1000).clamp(1, crate::infra::logs::search::MAX_LIMIT),
    };
    if !(s.from.is_finite() && s.to.is_finite() && s.from >= 0.0 && s.from < s.to) {
        return Err(crate::http::error::bad("Période invalide"));
    }
    // Held by the reading itself: a closed page does not free it before the reading
    // stops. One given up for this one (another filter) ends soon: waited for
    let Ok(Ok(one)) = tokio::time::timeout(SEARCH_WAIT, app.searching.clone().acquire_owned()).await else {
        return Err(crate::http::error::bad("Une recherche est déjà en cours, réessayez dans un instant"));
    };
    let stop = StopOnDrop(Arc::new(AtomicBool::new(false)));
    let flag = stop.0.clone();
    let started = std::time::Instant::now();
    let logs = app.logs.clone();
    let (events, total, cut) = tokio::task::spawn_blocking(move || {
        let _one = one;
        logs.search(&s, &flag, SEARCH_BUDGET)
    })
    .await
    .map_err(|e| crate::http::error::internal("Recherche interrompue", e))?;
    drop(stop);
    Ok(Json(json!({ "events": events, "total": total, "partial": cut, "ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX) })))
}
