//! Container suggestions for the site form: the running containers, the
//! target to write for each, and the sites already pointing at them.

use super::Shared;
use crate::http::error::{internal, ApiResult};
use crate::infra::docker;
use crate::infra::health;
use axum::extract::State;
use axum::Json;
use serde_json::json;

pub async fn list(State(app): Shared) -> ApiResult {
    let Some(ep) = app.cfg.docker.clone() else {
        return Ok(Json(json!({ "available": false, "error": "DOCKER_HOST non pris en charge (unix:// ou tcp://)" })));
    };
    let found = match docker::containers(&ep).await {
        Ok(c) => c,
        Err(e) => return Ok(Json(json!({ "available": false, "error": e }))),
    };
    let list = app.site_list().map_err(|e| internal("Dossier des sites illisible", e))?;
    // Host part of each target, with the sites using it
    let targets: Vec<(String, &str)> = list
        .iter()
        .flat_map(|s| s.features.upstreams.iter().filter_map(|u| health::address(u)).map(move |(h, _)| (h.to_ascii_lowercase(), s.name.as_str())))
        .collect();
    let containers: Vec<_> = found
        .iter()
        .map(|c| {
            let mut used: Vec<&str> = targets
                .iter()
                .filter(|(h, _)| *h == c.name.to_ascii_lowercase() || (!c.service.is_empty() && *h == c.service.to_ascii_lowercase()))
                .map(|(_, s)| *s)
                .collect();
            used.sort_unstable();
            used.dedup();
            json!({
                "name": c.name, "service": c.service, "project": c.project, "image": c.image,
                "ports": c.ports, "networks": c.networks, "used_by": used,
            })
        })
        .collect();
    Ok(Json(json!({ "available": true, "containers": containers })))
}
