//! Settings page: the MCP server's token and what an agent may change.
//! Set here, it replaces MCP_TOKEN and MCP_WRITE until put back to them.

use super::Shared;
use crate::app::{bad, internal, ok, ApiError, ApiResult, App};
use crate::mcp::{Access, FromMcp};
use crate::sync::ReadWrite;
use axum::extract::State;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;

/// An agent does not change its own rights
fn not_agent(agent: &Option<Extension<FromMcp>>) -> Result<(), ApiError> {
    match agent {
        Some(_) => Err(ApiError(axum::http::StatusCode::FORBIDDEN, "Réglages MCP : réservés à la page".into(), String::new())),
        None => Ok(()),
    }
}

/// Changes the access, saves it as the page's choice, then uses it
fn change(app: &App, f: impl FnOnce(&mut Access)) -> Result<(), ApiError> {
    let mut a = app.mcp.reading().clone();
    f(&mut a);
    a.from_page = true;
    a.changed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    a.save(&app.cfg.state_dir).map_err(|e| internal("Réglages MCP non enregistrés", e))?;
    *app.mcp.writing() = a;
    Ok(())
}

pub async fn get(State(app): Shared) -> ApiResult {
    let a = app.mcp.reading().clone();
    let env = Access::from_env(&app.cfg.mcp);
    Ok(Json(json!({
        "on": a.token.is_some(),
        "write": a.mode(),
        "from_page": a.from_page,
        "changed": a.changed,
        "env": { "on": env.token.is_some(), "write": env.mode() },
    })))
}

#[derive(Deserialize)]
pub struct ModeBody {
    write: String,
}

pub async fn put_mode(State(app): Shared, agent: Option<Extension<FromMcp>>, Json(b): Json<ModeBody>) -> ApiResult {
    not_agent(&agent)?;
    let (write, raw) = match b.write.as_str() {
        "off" => (false, false),
        "on" => (true, false),
        "raw" => (true, true),
        _ => return Err(bad("Mode inconnu : off, on ou raw")),
    };
    change(&app, |a| {
        a.write = write;
        a.raw = raw;
    })?;
    eprintln!("mcp: mode {} set on the settings page", b.write);
    ok()
}

/// A new token, shown once: only its digest is kept
pub async fn new_token(State(app): Shared, agent: Option<Extension<FromMcp>>) -> ApiResult {
    not_agent(&agent)?;
    let token = format!("csu_{}", crate::auth::session::token());
    change(&app, |a| a.token = Some(crate::mcp::digest(&token)))?;
    eprintln!("mcp: new token from the settings page");
    Ok(Json(json!({ "token": token })))
}

/// MCP off (the environment's token too), back to reading only for the next token
pub async fn turn_off(State(app): Shared, agent: Option<Extension<FromMcp>>) -> ApiResult {
    not_agent(&agent)?;
    change(&app, |a| *a = Access::default())?;
    eprintln!("mcp: turned off on the settings page");
    ok()
}

/// Back to MCP_TOKEN and MCP_WRITE
pub async fn forget(State(app): Shared, agent: Option<Extension<FromMcp>>) -> ApiResult {
    not_agent(&agent)?;
    Access::forget(&app.cfg.state_dir).map_err(|e| internal("Réglages MCP non retirés", e))?;
    *app.mcp.writing() = Access::from_env(&app.cfg.mcp);
    eprintln!("mcp: back to the environment");
    ok()
}
