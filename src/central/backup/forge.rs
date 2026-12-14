//! Settings of the forge the backups are pushed to: its address, the SSH
//! key or the HTTPS token, the host key or certificate trusted.
//!
//! Saving trusts by itself the SSH keys of a host never seen, shown
//! afterwards. A key changed, a certificate not recognized: never without the
//! page's confirmation of what it showed.
//!
//! A token or an authority given with a test or a setting is written apart
//! first, and takes the place of the one in use only once the setting is
//! saved: a test, a refusal or an error leaves the forge in use as it was.

use super::hostcheck::{cert_check, cert_refused, host_keys, host_token, keep_back, lines_of, ssh_check, ssh_scan, take, untrusted, HostKeys, Scan};
use super::staged::Staged;
use super::{git, tls, Pending, Settings};
use crate::central::Central;
use crate::http::error::{bad, ApiError, ApiResult};
use crate::util::sync::ReadWrite;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

type Shared = State<Arc<Central>>;

fn ready(c: &Central) -> Result<(), ApiError> {
    if c.backup.git_ok.load(Ordering::Relaxed) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Sauvegardes indisponibles : git absent ou dépôt illisible (journaux du central)", ""))
    }
}

fn not_saved(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Réglage non enregistré", e.to_string())
}

/// A token, a user name: one line of git's credential protocol
fn one_line(s: &str) -> bool {
    !s.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
}

#[derive(Deserialize)]
pub struct Forge {
    #[serde(default)]
    url: String,
    branch: Option<String>,
    https_user: Option<String>,
    name: Option<String>,
    email: Option<String>,
    /// HTTPS token: absent kept, empty taken away
    token: Option<String>,
    /// Authority of an HTTPS forge, PEM: absent kept, empty taken away
    ca: Option<String>,
    /// The forge has the branch already: its history replaces this one
    #[serde(default)]
    adopt_remote: bool,
}

/// The settings asked, checked
fn wanted(cur: &Settings, f: &Forge) -> Result<Settings, ApiError> {
    let url = f.url.trim().to_string();
    if !url.is_empty() {
        git::remote(&url).map_err(bad)?;
    }
    let s = Settings {
        url,
        branch: f.branch.clone().unwrap_or_else(|| cur.branch.clone()).trim().to_string(),
        https_user: f.https_user.clone().unwrap_or_else(|| cur.https_user.clone()).trim().to_string(),
        name: f.name.clone().unwrap_or_else(|| cur.name.clone()).trim().to_string(),
        email: f.email.clone().unwrap_or_else(|| cur.email.clone()).trim().to_string(),
    };
    if !git::branch_ok(&s.branch) {
        return Err(bad("Branche invalide : lettres, chiffres, - _ . /"));
    }
    if !super::email_ok(&s.email) {
        return Err(bad("Adresse de l'auteur invalide"));
    }
    if super::repo::author_name(&s.name) == "inconnu" {
        return Err(bad("Nom de l'auteur vide"));
    }
    if s.https_user.is_empty() || !s.https_user.chars().all(|c| c.is_ascii_graphic() && c != ':' && c != '@') {
        return Err(bad("Utilisateur HTTPS invalide"));
    }
    if let Some(t) = f.token.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        if !one_line(t) || t.len() > 4096 {
            return Err(bad("Jeton invalide"));
        }
    }
    if let Some(ca) = f.ca.as_deref().filter(|ca| !ca.trim().is_empty()) {
        if !tls::pem_ok(ca) {
            return Err(bad("Certificat illisible : un ou plusieurs blocs PEM « CERTIFICATE » attendus"));
        }
    }
    Ok(s)
}

/// Fingerprints of the certificates of a PEM file
pub fn pem_fingerprints(path: &std::path::Path) -> Vec<String> {
    let Ok(b) = std::fs::read(path) else { return Vec::new() };
    x509_parser::pem::Pem::iter_from_buffer(&b).filter_map(Result::ok).map(|p| tls::fingerprint(&p.contents)).collect()
}

/// The authority of an HTTPS forge (none for SSH: a certificate pinned is for HTTPS)
fn https_authority(url: &str) -> String {
    git::remote(url).ok().filter(|r| r.mode == git::Mode::Https).map_or_default(|r| r.authority)
}

/// The settings, never a secret: the public key, the hosts trusted, whether
/// a token is set, the authorities pinned
pub async fn get_config(State(c): Shared) -> ApiResult {
    let pinned_for = super::staged::pinned_for(&c.backup.dir);
    let s = c.backup.settings.reading().clone();
    let env = c.backup.repo().env;
    let known = std::fs::read_to_string(env.known_hosts()).unwrap_or_default();
    let hosts: Vec<Value> = known
        .lines()
        .filter_map(|l| {
            let host = l.split_whitespace().next()?;
            git::fingerprints(l).into_iter().next().map(|f| json!({ "host": host, "fingerprint": f }))
        })
        .collect();
    Ok(Json(json!({
        "git": c.backup.git_ok.load(Ordering::Relaxed),
        "url": s.url,
        "mode": git::remote(&s.url).ok().map(|r| r.mode),
        "branch": s.branch,
        "https_user": s.https_user,
        "name": s.name,
        "email": s.email,
        "public_key": git::public_key(&env).ok(),
        "known_hosts": hosts,
        "token_set": env.token().is_file(),
        "ca": pem_fingerprints(&c.backup.dir.join("ca.pem")),
        "ca_pinned": pinned_for.as_ref().map_or_default(|_| pem_fingerprints(&c.backup.dir.join(super::staged::PINNED))),
        "ca_pinned_for": pinned_for,
    })))
}

/// A new SSH key, the old one replaced: its public half
pub async fn key(State(c): Shared) -> ApiResult {
    ready(&c)?;
    let _g = c.backup.lock.lock().await;
    let public = git::new_key(&c.backup.repo().env).await.map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Clé non créée", e))?;
    Ok(Json(json!({ "public_key": public })))
}

/// Tries the forge asked, the secrets given used apart (those in use stay):
/// the host's key or certificate to confirm if not trusted yet, else
/// whether the branch is there
pub async fn test(State(c): Shared, Json(f): Json<Forge>) -> ApiResult {
    ready(&c)?;
    let cur = c.backup.settings.reading().clone();
    let s = wanted(&cur, &f)?;
    if s.url.is_empty() {
        return Err(bad("Adresse de la forge vide"));
    }
    let remote = git::remote(&s.url).map_err(bad)?;
    // Its own files: the backups go on meanwhile, and nothing in use changes
    let staged = Staged::new(&c.backup.dir, f.token.as_deref(), f.ca.as_deref(), &format!("test{}", c.backup.tests.fetch_add(1, Ordering::Relaxed)), &https_authority(&s.url)).map_err(not_saved)?;
    test_with(&c, &s, &remote, &staged).await
}

async fn test_with(c: &Central, s: &Settings, remote: &git::Remote, staged: &Staged) -> ApiResult {
    let repo = staged.repo(&c.backup, s);
    if let Some(answer) = ssh_check(c, &repo.env, remote).await? {
        return Ok(Json(answer));
    }
    match repo.remote_has_branch(&s.url).await {
        Ok(has) => Ok(Json(json!({ "ok": true, "branch_exists": has }))),
        Err(e) if cert_refused(remote, &e) => cert_check(c, remote, e, &staged.ca.as_deref().map_or_default(pem_fingerprints)).await.map(Json),
        Err(e) => Ok(Json(json!({ "ok": false, "hint": super::health::hint(&e), "error": e }))),
    }
}

#[derive(Deserialize)]
pub struct Trust {
    url: String,
    /// As shown to the user: what is trusted must be what they saw
    fingerprints: Vec<String>,
    /// Keys replacing others: their replacement confirmed too
    #[serde(default)]
    confirmed: bool,
}

/// Trusts what the last test showed for this forge
pub async fn trust(State(c): Shared, Json(t): Json<Trust>) -> ApiResult {
    ready(&c)?;
    let remote = git::remote(t.url.trim()).map_err(bad)?;
    if t.fingerprints.is_empty() {
        return Err(bad("Aucune empreinte confirmée"));
    }
    let key = if remote.mode == git::Mode::Ssh { host_token(&remote) } else { remote.authority.clone() };
    let (found, pending) = take(&c, remote.mode, &key).ok_or_else(|| bad("Confirmation expirée : recommencez").coded("expired", None))?;
    let mut asked = t.fingerprints.clone();
    asked.sort();
    let _g = c.backup.lock.lock().await;
    match pending {
        Pending::Ssh { lines, changed } => {
            let path = c.backup.dir.join("known_hosts");
            let all = std::fs::read_to_string(&path).unwrap_or_default();
            // Other keys of the host trusted now (some trusted since the test
            // included): replaced only once that is confirmed too
            let known = lines_of(&all, &key);
            let replaces = changed || (!known.is_empty() && host_keys(&lines.lines().collect::<Vec<_>>(), &known) != HostKeys::Trusted);
            if replaces && !t.confirmed {
                // Kept for the confirmation, unless a newer test replaced it
                let known = git::fingerprints(&known.join("\n"));
                keep_back(&c, remote.mode, key, found, Pending::Ssh { lines, changed: true });
                return Err(bad("La clé de la forge a changé : confirmez son remplacement").coded("confirm", Some(json!({ "known": known }))));
            }
            let mut shown = git::fingerprints(&lines);
            shown.sort();
            if shown != asked {
                return Err(bad("Empreintes différentes de celles affichées : testez à nouveau"));
            }
            let mut kept: String = all.lines().filter(|l| l.split_whitespace().next() != Some(key.as_str())).flat_map(|l| [l, "\n"]).collect();
            kept += &lines;
            crate::util::fs::write_private(&path, &kept).map_err(not_saved)?;
        }
        Pending::Https(cand) => {
            if asked != [cand.fingerprint.clone()] {
                return Err(bad("Empreinte différente de celle affichée : testez à nouveau"));
            }
            // Apart until the forge is saved: the one in use keeps its authority
            crate::util::fs::write_private(&c.backup.dir.join(super::staged::PINNED), &cand.pem).map_err(not_saved)?;
            crate::util::fs::write_private(&c.backup.dir.join(super::staged::PINNED_FOR), &key).map_err(not_saved)?;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

/// Saves the forge. Its branch already there: refused unless its history is
/// taken in place of this one (409 `remote_not_empty`, with what would be
/// lost). A host not trusted yet: 409 `untrusted`, what to confirm (see the
/// top). Refused or failed, nothing changes
pub async fn put_config(State(c): Shared, Json(f): Json<Forge>) -> ApiResult {
    ready(&c)?;
    // The form first; then, before the lock, the host (a scan takes seconds)
    wanted(&c.backup.settings.reading().clone(), &f)?;
    let scan = host_scan(&c, &f).await?;
    let mut trusted = Value::Null;
    let (saved, pinned) = {
        let _g = c.backup.lock.lock().await;
        let cur = c.backup.settings.reading().clone();
        let s = wanted(&cur, &f)?;
        let authority = https_authority(&s.url);
        let staged = Staged::new(&c.backup.dir, f.token.as_deref(), f.ca.as_deref(), "new", &authority).map_err(not_saved)?;
        let pinned = staged.ca.as_deref().map_or_default(pem_fingerprints);
        // Dropped before the lock: put back under it
        let mut restore = Restore { path: c.backup.dir.join("known_hosts"), before: None };
        if let Some(sc) = &scan {
            restore.before = admit(&c, sc)?;
        }
        let saved = save(&c, &cur, &s, &f, staged).await;
        // Saved: the host stays trusted (failed, `restore` puts it back)
        if saved.is_ok() {
            if let (Some(_), Some(sc)) = (restore.before.take(), &scan) {
                eprintln!("backup: {} trusted on its first connection", crate::util::text::loggable(&sc.token));
                trusted = json!({ "host": sc.token, "fingerprints": git::fingerprints(&sc.lines) });
            }
        }
        (saved, pinned)
    };
    let adopted = match saved {
        Ok(a) => a,
        Err(e) if e.code == Some("certificate") => return Err(cert_untrusted(&c, f.url.trim(), e, &pinned).await),
        Err(e) => return Err(e),
    };
    if adopted {
        // What the servers hold now, on top of the forge's history
        c.relied_on(None).await;
        futures_util::future::join_all(c.servers.iter().map(|srv| c.backup.snapshot_now(&c, srv))).await;
        c.backup.sync().await;
    }
    c.backup.push_now().await;
    let st = c.backup.state.reading().clone();
    Ok(Json(json!({ "ok": true, "adopted": adopted, "push_hint": super::health::hint(&st.push_error), "push_error": st.push_error, "trusted": trusted })))
}

/// The SSH host of the forge to save, when it is not trusted for this
/// address yet: to trust by itself, or 409 `untrusted`
async fn host_scan(c: &Central, f: &Forge) -> Result<Option<Scan>, ApiError> {
    let url = f.url.trim();
    // (an address refused is said by `wanted`)
    let Ok(remote) = git::remote(url) else { return Ok(None) };
    let cur = c.backup.settings.reading().clone();
    let env = c.backup.repo().env;
    let branch = f.branch.as_deref().map_or(cur.branch.as_str(), str::trim);
    let known = std::fs::read_to_string(env.known_hosts()).unwrap_or_default();
    // Saved already with its keys: a key changed since is said by the pushes and the test
    if url == cur.url && branch == cur.branch && !lines_of(&known, &host_token(&remote)).is_empty() {
        return Ok(None);
    }
    match ssh_scan(&env, &remote).await? {
        Some(sc) if sc.state == HostKeys::Changed => Err(untrusted(sc.answer(c))),
        Some(sc) if sc.state == HostKeys::New => Ok(Some(sc)),
        _ => Ok(None),
    }
}

/// `known_hosts` as it was, put back unless the forge was saved (a request
/// dropped on the way included): a host trusted by itself stays only with it
pub(crate) struct Restore {
    pub(crate) path: std::path::PathBuf,
    pub(crate) before: Option<String>,
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Some(before) = self.before.take() {
            if let Err(e) = crate::util::fs::write_private(&self.path, &before) {
                eprintln!("backup: known_hosts not restored: {e}");
            }
        }
    }
}

/// Under the backups' lock: the keys of a host never seen added, what
/// `known_hosts` was before; none if it was trusted meanwhile
pub(crate) fn admit(c: &Central, sc: &Scan) -> Result<Option<String>, ApiError> {
    let path = c.backup.dir.join("known_hosts");
    let all = std::fs::read_to_string(&path).unwrap_or_default();
    let known = lines_of(&all, &sc.token);
    if !known.is_empty() {
        let lines: Vec<&str> = sc.lines.lines().collect();
        if host_keys(&lines, &known) == HostKeys::Trusted {
            return Ok(None);
        }
        // Other keys trusted meanwhile: a key changed, shown as such
        let changed = Scan { token: sc.token.clone(), lines: sc.lines.clone(), state: HostKeys::Changed, known: git::fingerprints(&known.join("\n")) };
        return Err(untrusted(changed.answer(c)));
    }
    let mut next = all.clone();
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next += &sc.lines;
    crate::util::fs::write_private(&path, &next).map_err(not_saved)?;
    Ok(Some(all))
}

/// Saving refused for the certificate: what to pin, as a test shows it
async fn cert_untrusted(c: &Central, url: &str, e: ApiError, pinned: &[String]) -> ApiError {
    let Ok(remote) = git::remote(url) else { return e };
    match cert_check(c, &remote, e.detail.clone(), pinned).await {
        Ok(a) if a.get("trust").is_some() => untrusted(a),
        Ok(a) if a.get("need_ca").is_some() => ApiError::new(StatusCode::BAD_GATEWAY, "Certificat non reconnu, et la forge n'envoie pas son autorité : collez-la (PEM)", e.detail).coded("need_ca", Some(a)),
        Ok(_) => ApiError::new(StatusCode::BAD_GATEWAY, "Certificat de la forge refusé", e.detail),
        Err(x) => x,
    }
}

/// Under the backups' lock: whether the forge's history was taken
async fn save(c: &Central, cur: &Settings, s: &Settings, f: &Forge, mut staged: Staged) -> Result<bool, ApiError> {
    let repo = staged.repo(&c.backup, s);
    let mut adopted = false;
    if s.url.is_empty() {
        repo.set_remote("").await.map_err(not_saved)?;
    } else if s.url != cur.url || s.branch != cur.branch {
        let has = repo.remote_has_branch(&s.url).await.map_err(|e| {
            if git::remote(&s.url).is_ok_and(|r| cert_refused(&r, &e)) {
                ApiError::new(StatusCode::BAD_GATEWAY, "Certificat de la forge refusé", e).coded("certificate", None)
            } else {
                ApiError::new(StatusCode::BAD_GATEWAY, super::health::hint(&e).unwrap_or("Forge injoignable"), e)
            }
        })?;
        if has && !f.adopt_remote {
            let unpushed = repo.commits().await;
            return Err(ApiError::new(StatusCode::CONFLICT, format!("La branche {} existe déjà sur la forge", s.branch), "").coded("remote_not_empty", Some(json!({ "unpushed": unpushed }))));
        }
        if has {
            repo.adopt(&s.url).await.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "Reprise de la forge impossible, rien n'a changé", e))?;
            adopted = true;
        } else {
            repo.set_remote(&s.url).await.map_err(not_saved)?;
        }
    }
    if !adopted && s.branch != cur.branch {
        repo.name_branch().await.map_err(not_saved)?;
    }
    staged.keep().map_err(not_saved)?;
    c.backup.save_settings(s).map_err(not_saved)?;
    let mut st = c.backup.state.writing();
    st.diverged = false;
    st.push_error.clear();
    Ok(adopted)
}
