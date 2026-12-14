//! `/api/backup/*`: the history of the servers' configurations, its diffs
//! and archives, restoring a version, backing up now. For the page's
//! session only (a token never opens these routes; MCP reads the history
//! through its own tool).

use super::history;
use super::tree::Snapshot;
use crate::central::{Central, Server};
use crate::domain::backup::{rel_ok, site_base, site_twin};
use crate::http::error::{bad, ApiError, ApiResult};
use crate::http::protocol::User;
use crate::util::sync::ReadWrite;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

type Shared = State<Arc<Central>>;

/// Longest a restore waits for its agent
const RESTORE_WAIT: Duration = Duration::from_secs(150);
/// A server's configuration read for a preview or a restore
const READ_WAIT: Duration = Duration::from_secs(20);

fn unavailable(e: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, e, "")
}

fn failed(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Historique illisible", e.to_string())
}

/// A version or a file git cannot give: said in French, git's words as detail
fn absent(e: String) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "Version ou fichier absent pour ce serveur", e)
}

fn server<'a>(c: &'a Central, name: &str) -> Result<&'a Arc<Server>, ApiError> {
    c.server(name).filter(|_| crate::config::ok_server_name(name)).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("Serveur inconnu : {}", crate::util::text::loggable(name)), ""))
}

/// git runs here: the history exists
fn ready(c: &Central) -> Result<(), ApiError> {
    if c.backup.git_ok.load(Ordering::Relaxed) {
        Ok(())
    } else {
        Err(unavailable("Historique indisponible : git absent ou dépôt illisible (journaux du central)"))
    }
}

fn sha(s: &str) -> Result<&str, ApiError> {
    if super::git::sha_ok(s) {
        Ok(s)
    } else {
        Err(bad("Version invalide"))
    }
}

fn path(p: &str) -> Result<&str, ApiError> {
    if rel_ok(p) {
        Ok(p)
    } else {
        Err(bad(format!("Chemin invalide : {}", crate::util::text::loggable(p))))
    }
}

/// The agent can be read and written by the backups now
fn reachable(c: &Central, s: &Server) -> Result<(), ApiError> {
    if c.backup.covers(s) {
        return Ok(());
    }
    let seen = s.seen.reading();
    if seen.online && !seen.backup {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("{} : agent trop ancien pour les sauvegardes, mettez-le à jour", s.cfg.name), "").coded("agent_outdated", None));
    }
    Err(ApiError::new(StatusCode::BAD_GATEWAY, format!("{} injoignable : {}", s.cfg.name, seen.error), ""))
}

fn author(c: &Central, user: Option<&Extension<User>>) -> super::repo::Author {
    user.map_or_else(|| super::repo::Author::named(&c.backup.settings.reading().name), |u| super::repo::Author::of(u))
}

#[derive(Deserialize)]
pub struct Ask {
    server: String,
    #[serde(default)]
    sha: String,
    path: Option<String>,
    against: Option<String>,
}

/// How the backups go: per server, and the forge's
pub async fn status(State(c): Shared) -> ApiResult {
    let st = c.backup.state.reading().clone();
    let s = c.backup.settings.reading().clone();
    let servers: Vec<Value> = c
        .servers
        .iter()
        .map(|srv| {
            let one = st.servers.get(&srv.cfg.name).cloned().unwrap_or_default();
            let outdated = {
                let seen = srv.seen.reading();
                seen.online && !seen.backup
            };
            json!({ "server": srv.cfg.name, "last": one.last, "error": one.error, "covered": c.backup.covers(srv), "outdated": outdated })
        })
        .collect();
    let unpushed = if c.backup.git_ok.load(Ordering::Relaxed) && !s.url.is_empty() {
        let _g = c.backup.lock.lock().await;
        c.backup.repo().unpushed().await
    } else {
        0
    };
    Ok(Json(json!({
        "git": c.backup.git_ok.load(Ordering::Relaxed),
        "forge": !s.url.is_empty(),
        "branch": s.branch,
        "pushed": st.pushed,
        "push_hint": super::health::hint(&st.push_error),
        "push_error": st.push_error,
        "diverged": st.diverged,
        "unpushed": unpushed,
        "servers": servers,
    })))
}

#[derive(Deserialize, Default)]
pub struct Run {
    server: Option<String>,
}

/// « Sauvegarder maintenant »: one server, or all of them; then pushed
pub async fn run(State(c): Shared, body: Option<Json<Run>>) -> ApiResult {
    ready(&c)?;
    let only = body.and_then(|Json(r)| r.server);
    let chosen: Vec<&Arc<Server>> = match &only {
        Some(n) => vec![server(&c, n)?],
        None => c.servers.iter().collect(),
    };
    c.relied_on(only.as_deref()).await;
    let results = futures_util::future::join_all(chosen.iter().map(|s| c.backup.snapshot_now(&c, s))).await;
    c.backup.sync().await;
    c.backup.push_now().await;
    let errors: Vec<String> = results.into_iter().filter_map(Result::err).collect();
    Ok(Json(json!({ "ok": errors.is_empty(), "errors": errors })))
}

/// « Rattraper »: the forge's commits taken, ours on top, then pushed
pub async fn catch_up(State(c): Shared) -> ApiResult {
    ready(&c)?;
    if c.backup.settings.reading().url.is_empty() {
        return Err(bad("Aucune forge réglée"));
    }
    {
        let _g = c.backup.lock.lock().await;
        c.backup.repo().catch_up().await.map_err(|e| ApiError::new(StatusCode::CONFLICT, "Rattrapage impossible", e))?;
        c.backup.state.writing().diverged = false;
    }
    c.backup.push_now().await;
    let st = c.backup.state.reading().clone();
    Ok(Json(json!({ "ok": st.push_error.is_empty(), "push_hint": super::health::hint(&st.push_error), "push_error": st.push_error })))
}

/// Files of a server with a history
pub async fn files(State(c): Shared, Query(q): Query<Ask>) -> ApiResult {
    ready(&c)?;
    let s = server(&c, &q.server)?;
    c.relied_on(Some(&q.server)).await;
    c.backup.freshen(&c, s).await;
    let _g = c.backup.lock.lock().await;
    let files = c.backup.repo().files(&q.server).await.map_err(failed)?;
    Ok(Json(json!({ "files": files })))
}

/// Commits of a server, or of one file
pub async fn log(State(c): Shared, Query(q): Query<Ask>) -> ApiResult {
    ready(&c)?;
    let s = server(&c, &q.server)?;
    let p = q.path.as_deref().map(path).transpose()?;
    c.relied_on(Some(&q.server)).await;
    c.backup.freshen(&c, s).await;
    let _g = c.backup.lock.lock().await;
    let entries = c.backup.repo().log(&q.server, p).await.map_err(failed)?;
    Ok(Json(json!({ "entries": entries, "max": history::MAX_LOG })))
}

/// A file at a version
pub async fn file(State(c): Shared, Query(q): Query<Ask>) -> ApiResult {
    ready(&c)?;
    server(&c, &q.server)?;
    let p = path(q.path.as_deref().unwrap_or_default())?;
    let sha = sha(&q.sha)?;
    let _g = c.backup.lock.lock().await;
    match c.backup.repo().file_at(&q.server, sha, p).await.map_err(absent)? {
        Some((at, text)) => Ok(Json(json!({ "path": at, "text": text, "off": at != site_base(&at) }))),
        None => Err(ApiError::new(StatusCode::NOT_FOUND, "Fichier absent de cette version", "")),
    }
}

/// What a version changed; with `against=current`, what restoring it would
/// change: from the server's present state to that version
pub async fn diff(State(c): Shared, Query(q): Query<Ask>) -> ApiResult {
    ready(&c)?;
    let s = server(&c, &q.server)?;
    let p = q.path.as_deref().map(path).transpose()?;
    let sha = sha(&q.sha)?;
    if q.against.as_deref() != Some("current") {
        let _g = c.backup.lock.lock().await;
        let patch = c.backup.repo().diff_commit(&q.server, sha, p).await.map_err(absent)?;
        return Ok(Json(json!({ "diff": patch })));
    }
    c.relied_on(Some(&q.server)).await;
    reachable(&c, s)?;
    let target = target(&c, &q.server, sha, p).await?;
    let current = super::Backup::read(&c, s, READ_WAIT).await.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("{} : {e}", q.server), ""))?;
    let changes = plan(&current, &target, p, true);
    Ok(Json(json!({ "diff": changes.patch(&current, &target) })))
}

/// A server's folder at a version, as a .tar.gz
pub async fn archive(State(c): Shared, Query(q): Query<Ask>) -> Result<Response, ApiError> {
    ready(&c)?;
    server(&c, &q.server)?;
    let sha = sha(&q.sha)?;
    let bytes = {
        let _g = c.backup.lock.lock().await;
        c.backup.repo().archive(&q.server, sha).await.map_err(absent)?
    };
    let name = format!("attachment; filename=\"caddy-{}-{}.tar.gz\"", q.server, &sha[..7]);
    Ok(([(header::CONTENT_TYPE, "application/gzip".to_string()), (header::CONTENT_DISPOSITION, name)], bytes).into_response())
}

#[derive(Deserialize)]
pub struct RestoreAsk {
    server: String,
    sha: String,
    path: Option<String>,
    #[serde(default)]
    delete_added: bool,
}

/// What a version holds, as restored: the whole server, or one file in
/// either of its states
async fn target(c: &Central, server: &str, sha: &str, p: Option<&str>) -> Result<Snapshot, ApiError> {
    let _g = c.backup.lock.lock().await;
    let repo = c.backup.repo();
    match p {
        None => repo.snapshot_at(server, sha).await.map_err(absent),
        Some(p) => match repo.file_at(server, sha, p).await.map_err(absent)? {
            Some((at, text)) => Ok(Snapshot { files: BTreeMap::from([(at, text)]) }),
            None => Err(ApiError::new(StatusCode::NOT_FOUND, "Fichier absent de cette version", "")),
        },
    }
}

/// What a restore writes and takes away
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub write: BTreeMap<String, String>,
    pub delete: Vec<String>,
}

/// From `current` to `target`: files that differ written; for one file, its
/// other state taken away; for the whole server, files added since taken
/// away when asked
pub fn plan(current: &Snapshot, target: &Snapshot, one: Option<&str>, delete_added: bool) -> Plan {
    let mut p = Plan::default();
    for (rel, text) in &target.files {
        if current.files.get(rel) != Some(text) {
            p.write.insert(rel.clone(), text.clone());
        }
        // A site in the other state now: that file goes
        if let Some(t) = site_twin(rel).filter(|t| current.files.contains_key(t) && !target.files.contains_key(t)) {
            p.delete.push(t);
        }
    }
    if one.is_none() && delete_added {
        p.delete.extend(current.files.keys().filter(|k| !target.files.contains_key(*k)).cloned());
    }
    p.delete.sort();
    p.delete.dedup();
    p
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.write.is_empty() && self.delete.is_empty()
    }

    /// The changes as a patch: what is there now → what the version holds
    fn patch(&self, current: &Snapshot, target: &Snapshot) -> String {
        let mut out = String::new();
        for rel in self.write.keys().chain(&self.delete) {
            let old = current.files.get(rel).map_or("", String::as_str);
            let new = target.files.get(rel).filter(|_| !self.delete.contains(rel)).map_or("", String::as_str);
            let names = (if current.files.contains_key(rel) { format!("a/{rel}") } else { "/dev/null".into() }, if self.delete.contains(rel) { "/dev/null".into() } else { format!("b/{rel}") });
            out += &history::diff(old, new, &names.0, &names.1);
        }
        out
    }

    fn files(&self) -> Value {
        json!({ "write": self.write.keys().collect::<Vec<_>>(), "delete": self.delete })
    }
}

/// Checks of a restore asked: its server, version, file; the agent reachable
async fn restore_asked<'a>(c: &'a Central, r: &RestoreAsk) -> Result<(&'a Arc<Server>, String, Option<String>), ApiError> {
    ready(c)?;
    let s = server(c, &r.server)?;
    let sha = sha(&r.sha)?.to_string();
    let p = r.path.as_deref().map(path).transpose()?.map(site_base);
    if p.as_deref() == Some(crate::domain::ports::FILE) {
        return Err(bad(format!("{} se restaure avec tout le serveur (il est récrit d'après les réglages)", crate::domain::ports::FILE)));
    }
    c.relied_on(Some(&r.server)).await;
    reachable(c, s)?;
    Ok((s, sha, p))
}

/// What a restore would do: files written and taken away, as a patch
pub async fn preview(State(c): Shared, Json(r): Json<RestoreAsk>) -> ApiResult {
    let (s, sha, p) = restore_asked(&c, &r).await?;
    let target = target(&c, &r.server, &sha, p.as_deref()).await?;
    let current = super::Backup::read(&c, s, READ_WAIT).await.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("{} : {e}", r.server), ""))?;
    let plan = plan(&current, &target, p.as_deref(), r.delete_added);
    let read_only = s.seen.reading().read_only;
    Ok(Json(json!({ "files": plan.files(), "diff": plan.patch(&current, &target), "read_only": read_only, "empty": plan.is_empty() })))
}

/// Puts a version back on its server, then commits « Restauration de <sha> »
pub async fn restore(State(c): Shared, user: Option<Extension<User>>, Json(ask): Json<RestoreAsk>) -> ApiResult {
    let (srv, sha, one) = restore_asked(&c, &ask).await?;
    if srv.seen.reading().read_only {
        return Err(ApiError::new(StatusCode::FORBIDDEN, format!("{} est en lecture seule", ask.server), ""));
    }
    let Some(_holding) = c.backup.restoring(&ask.server) else {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("{} : une restauration est déjà en cours", ask.server), "").coded("restoring", None));
    };
    let target = target(&c, &ask.server, &sha, one.as_deref()).await?;
    let current = super::Backup::read(&c, srv, READ_WAIT).await.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("{} : {e}", ask.server), ""))?;
    let plan = plan(&current, &target, one.as_deref(), ask.delete_added);
    if plan.is_empty() {
        return Ok(Json(json!({ "ok": true, "written": 0, "deleted": 0, "unchanged": true })));
    }
    let who = author(&c, user.as_ref());
    // The agent logs the login, as for any change relayed
    let login = user.as_ref().map_or_else(|| who.name.clone(), |u| u.name.clone());
    let body = json!({ "files": plan.write, "delete": plan.delete });
    let done = crate::central::proxy::post_json_max(&c, srv, "/api/backup/restore", &body, &login, RESTORE_WAIT, 1 << 20).await.map_err(|(st, e, detail)| ApiError::new(st, format!("{} : {e}", ask.server), detail))?;
    // What is there now, committed while the server is still held
    let after = super::Backup::read(&c, srv, READ_WAIT).await;
    let message = match &one {
        Some(file) => format!("Restauration de {} ({file})", &sha[..7]),
        None => format!("Restauration de {}", &sha[..7]),
    };
    let committed = match after {
        Ok(a) => c.backup.commit_restore(&ask.server, Some(current), Some(a), &who, message).await,
        Err(e) => {
            // What was changed by hand before it is kept apart all the same
            let _ = c.backup.commit_restore(&ask.server, Some(current), None, &who, message).await;
            Err(format!("état après restauration illisible ({e}) : il sera sauvegardé plus tard"))
        }
    };
    Ok(Json(json!({ "ok": true, "written": done["written"], "deleted": done["deleted"], "commit_error": committed.err() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(files: &[(&str, &str)]) -> Snapshot {
        Snapshot { files: files.iter().map(|(p, t)| ((*p).to_string(), (*t).to_string())).collect() }
    }

    #[test]
    fn plans() {
        let now = snap(&[("Caddyfile", "1"), ("sites/a.caddy.off", "a"), ("sites/new.caddy", "n")]);
        let then = snap(&[("Caddyfile", "0"), ("sites/a.caddy", "a"), ("sites/gone.caddy", "g")]);
        // Whole server, files added since kept
        let p = plan(&now, &then, None, false);
        assert_eq!(p.write.keys().collect::<Vec<_>>(), ["Caddyfile", "sites/a.caddy", "sites/gone.caddy"]);
        assert_eq!(p.delete, ["sites/a.caddy.off"]);
        // … or taken away
        assert_eq!(plan(&now, &then, None, true).delete, ["sites/a.caddy.off", "sites/new.caddy"]);
        // One site, enabled at that version: never other files
        let one = snap(&[("sites/a.caddy", "a")]);
        let p = plan(&now, &one, Some("sites/a.caddy"), true);
        assert_eq!((p.write.len(), p.delete.as_slice()), (1, ["sites/a.caddy.off".to_string()].as_slice()));
        // Nothing to do
        assert!(plan(&now, &now, None, true).is_empty());
        let patch = plan(&now, &then, None, true).patch(&now, &then);
        assert!(patch.contains("--- a/Caddyfile\n+++ b/Caddyfile") && patch.contains("--- a/sites/new.caddy\n+++ /dev/null") && patch.contains("--- /dev/null\n+++ b/sites/gone.caddy"), "{patch}");
    }
}
