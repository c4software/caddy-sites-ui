//! Settings page: the access tokens (MCP server and /api/status), made,
//! changed and revoked here; those of the environment may be turned off.

type Shared = State<std::sync::Arc<crate::central::Central>>;
use crate::http::error::{bad, internal, ok, ApiError, ApiResult};
use crate::central::mcp::FromMcp;
use crate::util::sync::ReadWrite;
use crate::central::tokens::{clean_name, Refused, Scope};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;

/// An agent does not change tokens, its own or others
fn not_agent(agent: &Option<Extension<FromMcp>>) -> Result<(), ApiError> {
    match agent {
        Some(_) => Err(ApiError(StatusCode::FORBIDDEN, "Jetons : réservés à la page".into(), String::new())),
        None => Ok(()),
    }
}

fn not_saved(e: std::io::Error) -> ApiError {
    internal("Jetons non enregistrés", e)
}

fn refused(r: Refused) -> ApiError {
    match r {
        Refused::NotFound => ApiError(StatusCode::NOT_FOUND, "Jeton inconnu".into(), String::new()),
        Refused::Wide => bad(WIDE),
        Refused::Broken => ApiError(StatusCode::CONFLICT, "Fichier des jetons illisible : créez un jeton pour le remplacer".into(), String::new()),
        Refused::Io(e) => not_saved(e),
    }
}

/// Servers of a token: null for all, or names of the central's servers (one at least)
fn servers(app: &crate::central::Central, v: &serde_json::Value) -> Result<Option<Vec<String>>, ApiError> {
    if v.is_null() {
        return Ok(None);
    }
    let list = v.as_array().ok_or_else(|| bad("Serveurs : liste de noms, ou null pour tous"))?;
    let mut names: Vec<String> = Vec::new();
    for n in list {
        let n = n.as_str().filter(|n| app.server(n).is_some()).ok_or_else(|| bad("Serveur inconnu"))?;
        if !names.iter().any(|x| x == n) {
            names.push(n.to_string());
        }
    }
    if names.is_empty() {
        return Err(bad("Choisissez au moins un serveur"));
    }
    Ok(Some(names))
}

fn scope(app: &crate::central::Central, s: &str) -> Result<Scope, ApiError> {
    let scope = Scope::parse(s).ok_or_else(|| bad("Droits inconnus : status, read, write ou raw"))?;
    if scope.write() && app.auth.off() {
        return Err(bad("Sans connexion propre à cette page (AUTH_USER ou OIDC), un jeton ne fait que lire : un jeton qui modifie pourrait créer un site menant à cette page, et l'ouvrir à tous"));
    }
    Ok(scope)
}

/// With several servers, a token that writes names its own: "all" would open
/// to it every server added later too
fn wide(app: &crate::central::Central, scope: Scope, on: &Option<Vec<String>>) -> bool {
    scope.write() && on.is_none() && app.servers.len() > 1
}

const WIDE: &str = "Un jeton qui modifie nomme ses serveurs : « tous » l'ouvrirait aussi à ceux ajoutés plus tard";

pub async fn list(State(app): Shared, agent: Option<Extension<FromMcp>>) -> ApiResult {
    not_agent(&agent)?;
    let s = &app.tokens;
    let t = s.state.reading().clone();
    let tokens: Vec<_> = t.tokens.iter().map(|k| json!({ "id": k.id, "name": k.name, "scope": k.scope, "servers": k.servers, "created": k.created, "used": s.used(&k.id) })).collect();
    let env: Vec<_> = s.env.iter().map(|e| json!({ "var": e.var, "scope": e.scope, "off": t.broken || t.env_off.iter().any(|v| v == e.var), "used": s.used(e.var) })).collect();
    Ok(Json(json!({ "tokens": tokens, "env": env, "broken": t.broken, "mcp_on": s.mcp_on(), "read_only": app.auth.off() })))
}

#[derive(Deserialize)]
pub struct NewBody {
    name: String,
    scope: String,
    /// Absent or null: all servers
    #[serde(default)]
    servers: serde_json::Value,
}

pub async fn create(State(app): Shared, agent: Option<Extension<FromMcp>>, Json(b): Json<NewBody>) -> ApiResult {
    not_agent(&agent)?;
    let name = clean_name(&b.name).ok_or_else(|| bad("Nom du jeton manquant"))?;
    let scope = scope(&app, &b.scope)?;
    let on = servers(&app, &b.servers)?;
    if wide(&app, scope, &on) {
        return Err(bad(WIDE));
    }
    let (id, token) = app.tokens.create(name.clone(), scope, on.clone()).map_err(not_saved)?;
    eprintln!("tokens: {} ({scope:?}{}) made on the settings page", crate::util::text::loggable(&name), on_text(&on));
    Ok(Json(json!({ "id": id, "token": token })))
}

#[derive(Deserialize)]
pub struct EditBody {
    name: Option<String>,
    scope: Option<String>,
    /// Absent: unchanged; null: all servers; names: those only
    #[serde(default, deserialize_with = "present")]
    servers: Option<serde_json::Value>,
}

/// A field given, even as null (told apart from one left out)
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

fn on_text(on: &Option<Vec<String>>) -> String {
    on.as_ref().map(|l| format!(" on {}", crate::util::text::loggable(&l.join(", ")))).unwrap_or_default()
}

pub async fn edit(State(app): Shared, agent: Option<Extension<FromMcp>>, Path(id): Path<String>, Json(b): Json<EditBody>) -> ApiResult {
    not_agent(&agent)?;
    let name = b.name.as_deref().map(|n| clean_name(n).ok_or_else(|| bad("Nom du jeton manquant"))).transpose()?;
    let scope = b.scope.as_deref().map(|x| scope(&app, x)).transpose()?;
    let on = b.servers.as_ref().map(|v| servers(&app, v)).transpose()?;
    let what = scope.map(|s| format!(" ({s:?})")).unwrap_or_default() + &on.as_ref().map(|o| if o.is_some() { on_text(o) } else { " on all servers".into() }).unwrap_or_default();
    app.tokens
        .change(|t| {
            let k = t.tokens.iter_mut().find(|k| k.id == id).ok_or(Refused::NotFound)?;
            // Checked with the change, under the same lock
            if (scope.is_some() || on.is_some()) && wide(&app, scope.unwrap_or(k.scope), on.as_ref().unwrap_or(&k.servers)) {
                return Err(Refused::Wide);
            }
            if let Some(n) = name {
                k.name = n;
            }
            if let Some(s) = scope {
                k.scope = s;
            }
            if let Some(o) = on {
                k.servers = o;
            }
            Ok(())
        })
        .map_err(refused)?;
    eprintln!("tokens: {}{what} changed on the settings page", crate::util::text::loggable(&id));
    ok()
}

pub async fn revoke(State(app): Shared, agent: Option<Extension<FromMcp>>, Path(id): Path<String>) -> ApiResult {
    not_agent(&agent)?;
    app.tokens
        .change(|t| {
            let n = t.tokens.len();
            t.tokens.retain(|k| k.id != id);
            if n == t.tokens.len() {
                return Err(Refused::NotFound);
            }
            Ok(())
        })
        .map_err(refused)?;
    eprintln!("tokens: {} revoked on the settings page", crate::util::text::loggable(&id));
    ok()
}

#[derive(Deserialize)]
pub struct EnvBody {
    off: bool,
}

/// MCP_TOKEN or STATUS_TOKEN turned off, or back on
pub async fn env(State(app): Shared, agent: Option<Extension<FromMcp>>, Path(var): Path<String>, Json(b): Json<EnvBody>) -> ApiResult {
    not_agent(&agent)?;
    let Some(var) = app.tokens.env.iter().map(|e| e.var).find(|v| *v == var) else {
        return Err(ApiError(StatusCode::NOT_FOUND, "Variable non définie".into(), String::new()));
    };
    app.tokens
        .change(|t| {
            t.env_off.retain(|v| v != var);
            if b.off {
                t.env_off.push(var.to_string());
            }
            Ok(())
        })
        .map_err(refused)?;
    eprintln!("tokens: {var} turned {} on the settings page", if b.off { "off" } else { "on" });
    ok()
}

/// The MCP server for the page: on or off, and every tool with the right it needs
pub async fn mcp(State(app): Shared, agent: Option<Extension<FromMcp>>) -> ApiResult {
    not_agent(&agent)?;
    Ok(Json(json!({ "on": app.tokens.mcp_on(), "tools": crate::central::mcp::catalog() })))
}

#[derive(Deserialize)]
pub struct LogQuery {
    limit: Option<usize>,
    writes: Option<bool>,
}

/// Tools called, newest first
pub async fn mcp_log(State(app): Shared, agent: Option<Extension<FromMcp>>, axum::extract::Query(q): axum::extract::Query<LogQuery>) -> ApiResult {
    not_agent(&agent)?;
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    Ok(Json(json!({ "entries": app.mcp_log.recent(limit, q.writes.unwrap_or(false)) })))
}
