//! The page's only stream (Server-Sent Events), and the agent's settings.

use super::Shared;
use crate::agent::service;
use crate::http::error::ApiResult;
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use serde_json::json;
use std::convert::Infallible;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

pub async fn info(State(app): Shared) -> ApiResult {
    Ok(Json(service::info(&app)))
}

/// First `hello` (settings, last requests, sites, statistics), then each
/// request as it is logged and the named events (site list when it changes,
/// statistics every minute…)
pub async fn events(State(app): Shared) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    // Subscribed before the state is read: nothing falls between the two.
    // A page too slow loses requests (the feed goes on), but a lost named
    // event (sites, health, blocks) would leave it wrong: the stream ends
    // there, the browser reconnects and gets a new `hello`
    let requests = BroadcastStream::new(app.logs.tx.subscribe())
        .filter_map(|m| m.ok().map(|json| Some(Event::default().data(json.as_str()))));
    let named = BroadcastStream::new(app.ui.subscribe())
        .map(|m| m.ok().map(|(name, json)| Event::default().event(name).data(json.as_str())));
    // The checks stop while nobody looks: a page opening starts them again
    if app.cfg.health_interval.is_some_and(|every| app.health.age() > every.saturating_mul(2)) {
        app.health.now.notify_one();
    }
    let hello = json!({
        "info": service::info(&app),
        "recent": service::traffic::recent_events(&app, &[]),
        "sites": app.sites_value().ok(),
        "stats": service::traffic::host_stats(&app),
        "health": app.health.snapshot(),
    });
    let first = tokio_stream::once(Ok(Event::default().event("hello").data(hello.to_string())));
    let live = requests.merge(named).take_while(std::option::Option::is_some).filter_map(|e| e.map(Ok));
    // Ends when the server stops (it does not wait for the open pages);
    // the central ends it when the page's session ends
    let mut closing = app.closing.subscribe();
    let stop = async move {
        let _ = closing.wait_for(|c| *c).await;
    };
    Sse::new(futures_util::StreamExt::take_until(first.chain(live), stop)).keep_alive(KeepAlive::default())
}

