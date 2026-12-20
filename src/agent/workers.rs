//! Background work of the agent: statistics and site list for the open
//! pages, expiry of blocks, checks of the sites' targets

use super::app::App;
use super::service;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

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
            app.push("stats", &json!({ "stats": service::traffic::host_stats(&app), "info": service::info(&app) }));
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
            service::blocks::expire(&app).await;
        }
    });
}

/// Every `HEALTH_INTERVAL` seconds (30): checks the targets of the enabled
/// sites, and sends their state to the pages when one changed. Off with 0.
/// Only while a page is open or a monitoring tool reads /api/status, and
/// after a change of the sites.
pub fn spawn_health(app: Arc<App>) {
    let Some(every) = app.cfg.health_interval else {
        eprintln!("health: off (HEALTH_INTERVAL=0)");
        return;
    };
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(every.unsigned_abs()));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if !app.health.wanted(app.ui.receiver_count()) {
                        continue;
                    }
                }
                () = app.health.now.notified() => tick.reset(),
            }
            if app.health.run(app.upstreams()).await {
                app.push("health", &json!(app.health.snapshot()));
            }
        }
    });
}

/// After an update: layer4.caddy written again as this version writes it,
/// once Caddy answers (it may start after this container); a few tries
pub fn spawn_ports_refresh(app: Arc<App>) {
    tokio::spawn(async move {
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(30)).await;
            match service::ports::refresh(&app).await {
                Ok(true) => {
                    eprintln!("ports: layer4.caddy written again (connections log)");
                    return;
                }
                Ok(false) => return,
                Err(e) => eprintln!("ports: layer4.caddy not written again yet: {} {}", e.message, e.detail),
            }
        }
    });
}

/// Every 2 minutes: Caddy's log read since the last time, for the
/// certificates it fails to obtain; sent to the pages when that changed
pub fn spawn_acme(app: Arc<App>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(120));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if service::certs::watch(&app).await {
                app.push("certs", &json!({ "changed": true }));
            }
        }
    });
}
