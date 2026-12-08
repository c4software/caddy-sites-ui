//! The page's only stream (Server-Sent Events) and the worker that feeds
//! it with what changes outside requests.

use super::Shared;
use super::traffic::{host_stats, recent_events};
use crate::app::{ApiResult, App};
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

pub fn info_value(app: &App) -> Value {
    json!({
        "base_domain": app.cfg.base_domain,
        "sites_subdir": app.cfg.sites_subdir,
        "home": app.cfg.home,
        "snippets": app.snippets(),
        "geo": app.geo.ready(),
        "loading": app.logs.loading.load(Ordering::Relaxed),
        "backlog_days": app.cfg.backlog_days,
        "version": env!("CARGO_PKG_VERSION"),
        "health_checks": app.cfg.health_interval.is_some(),
    })
}

pub async fn info(State(app): Shared) -> ApiResult {
    Ok(Json(info_value(&app)))
}

/// First `hello` (settings, last requests, sites, statistics), then each
/// request as it is logged and the named events (site list when it changes,
/// statistics every minute…)
pub async fn events(State(app): Shared, user: Option<axum::Extension<crate::auth::User>>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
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
        "info": info_value(&app),
        "recent": recent_events(&app, &[]),
        "sites": app.sites_value().ok(),
        "stats": host_stats(&app),
        "health": app.health.snapshot(),
    });
    let first = tokio_stream::once(Ok(Event::default().event("hello").data(hello.to_string())));
    let live = requests.merge(named).take_while(|e| e.is_some()).filter_map(|e| e.map(Ok));
    // Ends when the server stops (it does not wait for the open pages), and
    // when the session of the page ends (its end, or a logout)
    let mut closing = app.closing.subscribe();
    let auth = app.clone();
    let stop = async move {
        let session = async {
            match user {
                Some(axum::Extension(u)) => auth.auth.ended(&u).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = closing.wait_for(|c| *c) => {}
            _ = session => {}
        }
    };
    Sse::new(futures_util::StreamExt::take_until(first.chain(live), stop)).keep_alive(KeepAlive::default())
}

/// Every minute: statistics while a page is open, and the site list when
/// the files were changed by hand
pub fn spawn_ticker(app: Arc<App>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            if app.ui.receiver_count() == 0 {
                continue;
            }
            // A change is being applied: files may be about to be put back,
            // and the change sends the site list itself when done
            let Ok(_idle) = app.edit.try_lock() else { continue };
            app.push("stats", &json!({ "stats": host_stats(&app), "info": info_value(&app) }));
            app.notify_sites();
        }
    });
}

/// Every minute: takes out the blocks that expired
pub fn spawn_blocks(app: Arc<App>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Not at startup: Caddy may start after this container
        tick.tick().await;
        loop {
            tick.tick().await;
            super::blocks::expire(&app).await;
        }
    });
}

/// Every HEALTH_INTERVAL seconds (30): checks the targets of the enabled
/// sites, and sends their state to the pages when one changed. Off with 0.
/// Only while a page is open or a monitoring tool reads /api/status, and
/// after a change of the sites.
pub fn spawn_health(app: Arc<App>) {
    let Some(every) = app.cfg.health_interval else {
        eprintln!("health: off (HEALTH_INTERVAL=0)");
        return;
    };
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(every));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if !app.health.wanted(app.ui.receiver_count()) {
                        continue;
                    }
                }
                _ = app.health.now.notified() => tick.reset(),
            }
            if app.health.run(app.upstreams()).await {
                app.push("health", &json!(app.health.snapshot()));
            }
        }
    });
}
