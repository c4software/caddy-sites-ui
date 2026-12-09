//! Certificates of the sites: which one serves each host, until when.

use super::Shared;
use crate::agent::service::certs::certs_view;
use crate::http::error::{internal, ApiResult};
use axum::extract::State;
use axum::Json;
use serde_json::json;

pub async fn list(State(app): Shared) -> ApiResult {
    let list = app.site_list().map_err(|e| internal("Lecture des sites impossible", e))?;
    Ok(Json(json!(certs_view(&app, &list))))
}
