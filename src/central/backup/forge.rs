//! Settings of the forge the backups are pushed to: its address, the SSH
//! key or the HTTPS token, the host key or certificate trusted after the
//! page confirmed it (shown, then confirmed: never trusted unseen).
//!
//! A token or an authority given with a test or a setting is written apart
//! first, and takes the place of the one in use only once the setting is
//! saved: a test, a refusal or an error leaves the forge in use as it was.

use super::{git, tls, Pending, Settings};
use crate::central::Central;
use crate::http::error::{bad, ApiError, ApiResult};
use crate::util::sync::{Locked, ReadWrite};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

type Shared = State<Arc<Central>>;

/// A test's findings wait this long for their confirmation
const PENDING_FOR: Duration = Duration::from_secs(600);
/// Most findings waiting
const PENDING_MAX: usize = 16;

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

/// How `known_hosts` names a host: `host`, or `[host]:port` off port 22
pub fn host_token(r: &git::Remote) -> String {
    match r.port.filter(|p| *p != 22) {
        Some(p) => format!("[{}]:{p}", r.host),
        None => r.host.clone(),
    }
}

/// `known_hosts` lines of one host, each with a key that can be read
fn lines_of<'a>(all: &'a str, token: &str) -> Vec<&'a str> {
    all.lines().filter(|l| l.split_whitespace().next() == Some(token) && !git::fingerprints(l).is_empty()).collect()
}

/// `type key` of a `known_hosts` line
fn key_of(line: &str) -> Option<(&str, &str)> {
    let mut f = line.split_whitespace().skip(1);
    Some((f.next()?, f.next()?))
}

/// What the keys a host presents are to us
#[derive(Debug, PartialEq, Eq)]
pub enum HostKeys {
    Trusted,
    New,
    /// A key of a type already known is another one
    Changed,
}

pub fn host_keys(scanned: &[&str], known: &[&str]) -> HostKeys {
    let known: Vec<(&str, &str)> = known.iter().filter_map(|l| key_of(l)).collect();
    if known.is_empty() {
        return HostKeys::New;
    }
    let scanned: Vec<(&str, &str)> = scanned.iter().filter_map(|l| key_of(l)).collect();
    let changed = scanned.iter().any(|(kind, key)| known.iter().any(|(k, v)| k == kind && v != key) && !known.contains(&(kind, key)));
    if changed || !scanned.iter().any(|s| known.contains(s)) {
        HostKeys::Changed
    } else {
        HostKeys::Trusted
    }
}

/// A test's findings kept for their confirmation (the oldest dropped)
fn remember(c: &Central, mode: git::Mode, host: String, p: Pending) {
    let mut all = c.backup.pending.locked();
    all.retain(|_, (at, _)| at.elapsed() < PENDING_FOR);
    while all.len() >= PENDING_MAX {
        let Some(oldest) = all.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone()) else { break };
        all.remove(&oldest);
    }
    all.insert((mode, host), (Instant::now(), p));
}

fn take(c: &Central, mode: git::Mode, host: &str) -> Option<Pending> {
    c.backup.pending.locked().remove(&(mode, host.to_string())).filter(|(at, _)| at.elapsed() < PENDING_FOR).map(|(_, p)| p)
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

/// A token and an authority as asked, written apart (0600) until kept
struct Staged {
    token: PathBuf,
    ca: Option<PathBuf>,
    made: Vec<PathBuf>,
}

impl Staged {
    /// Checked by `wanted` before
    fn new(c: &Central, f: &Forge) -> Result<Staged, ApiError> {
        let dir = &c.backup.dir;
        let mut st = Staged { token: dir.join("token"), ca: Some(dir.join("ca.pem")).filter(|p| p.is_file()), made: Vec::new() };
        if let Some(t) = &f.token {
            let p = dir.join("token.new");
            let _ = std::fs::remove_file(&p);
            if !t.trim().is_empty() {
                crate::util::fs::write_private(&p, t.trim()).map_err(not_saved)?;
                st.made.push(p.clone());
            }
            st.token = p;
        }
        if let Some(ca) = &f.ca {
            let p = dir.join("ca.new.pem");
            let _ = std::fs::remove_file(&p);
            st.ca = None;
            if !ca.trim().is_empty() {
                if let Err(e) = crate::util::fs::write_private(&p, ca) {
                    st.discard();
                    return Err(not_saved(e));
                }
                st.made.push(p.clone());
                st.ca = Some(p);
            }
        }
        Ok(st)
    }

    /// The repository with these settings and these secrets
    fn repo(&self, c: &Central, s: &Settings) -> super::repo::Repo {
        let mut repo = c.backup.repo_for(s);
        repo.env.token.clone_from(&self.token);
        repo.env.ca.clone_from(&self.ca);
        repo
    }

    fn discard(&self) {
        for p in &self.made {
            let _ = std::fs::remove_file(p);
        }
    }

    /// In place of those in use
    fn keep(c: &Central, f: &Forge) -> std::io::Result<()> {
        let dir = &c.backup.dir;
        let swap = |new: &std::path::Path, to: &std::path::Path| if new.is_file() { std::fs::rename(new, to) } else { std::fs::remove_file(to).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }) };
        if f.token.is_some() {
            swap(&dir.join("token.new"), &dir.join("token"))?;
        }
        if f.ca.is_some() {
            swap(&dir.join("ca.new.pem"), &dir.join("ca.pem"))?;
        }
        Ok(())
    }
}

/// Fingerprints of the certificates of a PEM file
fn pem_fingerprints(path: &std::path::Path) -> Vec<String> {
    let Ok(b) = std::fs::read(path) else { return Vec::new() };
    x509_parser::pem::Pem::iter_from_buffer(&b).filter_map(Result::ok).map(|p| tls::fingerprint(&p.contents)).collect()
}

/// The settings, never a secret: the public key, the hosts trusted, whether
/// a token is set, the authorities pinned
pub async fn get_config(State(c): Shared) -> ApiResult {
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
    })))
}

/// A new SSH key, the old one replaced: its public half
pub async fn key(State(c): Shared) -> ApiResult {
    ready(&c)?;
    let _g = c.backup.lock.lock().await;
    let public = git::new_key(&c.backup.repo().env).await.map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Clé non créée", e))?;
    Ok(Json(json!({ "public_key": public })))
}

/// The certificates an HTTPS forge presents, within 20 s in all
async fn presented(host: String, port: u16) -> Result<Vec<Vec<u8>>, String> {
    match tokio::time::timeout(Duration::from_secs(20), tokio::task::spawn_blocking(move || tls::presented(&host, port))).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("pas de réponse en 20 s".into()),
    }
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
    let _g = c.backup.lock.lock().await;
    let staged = Staged::new(&c, &f)?;
    let answer = test_with(&c, &s, &remote, &staged).await;
    staged.discard();
    answer
}

async fn test_with(c: &Central, s: &Settings, remote: &git::Remote, staged: &Staged) -> ApiResult {
    let repo = staged.repo(c, s);
    let env = &repo.env;
    if remote.mode == git::Mode::Ssh {
        if git::public_key(env).is_err() {
            return Err(bad("Générez d'abord la clé SSH, puis ajoutez-la à la forge"));
        }
        let token = host_token(remote);
        let all = git::scan(env, &remote.host, remote.port).await.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable", e))?;
        let scanned = lines_of(&all, &token);
        if scanned.is_empty() {
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable", "aucune clé d'hôte lisible reçue"));
        }
        let known_all = std::fs::read_to_string(env.known_hosts()).unwrap_or_default();
        let known = lines_of(&known_all, &token);
        let state = host_keys(&scanned, &known);
        if state != HostKeys::Trusted {
            let lines: String = scanned.iter().flat_map(|l| [*l, "\n"]).collect();
            let fingerprints = git::fingerprints(&lines);
            remember(c, git::Mode::Ssh, token.clone(), Pending::Ssh(lines));
            let trust = if state == HostKeys::Changed { "changed" } else { "new" };
            return Ok(Json(json!({ "ok": false, "trust": trust, "host": token, "fingerprints": fingerprints, "known": git::fingerprints(&known.join("\n")) })));
        }
    }
    match repo.remote_has_branch(&s.url).await {
        Ok(has) => Ok(Json(json!({ "ok": true, "branch_exists": has }))),
        Err(e) if remote.mode == git::Mode::Https && e.to_ascii_lowercase().contains("certificate") => {
            let chain = presented(remote.host.clone(), remote.port.unwrap_or(443)).await.map_err(|why| ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable", why))?;
            let pinned = staged.ca.as_deref().map_or_default(pem_fingerprints);
            match tls::authority(&chain) {
                // Pinned already: the certificate is refused for another reason (name, date)
                Some(cand) if pinned.contains(&cand.fingerprint) => Ok(Json(json!({ "ok": false, "error": e }))),
                Some(cand) => {
                    let answer = json!({ "ok": false, "trust": "certificate", "host": remote.authority, "fingerprints": [cand.fingerprint], "subject": cand.subject, "error": e });
                    remember(c, git::Mode::Https, remote.authority.clone(), Pending::Https(cand));
                    Ok(Json(answer))
                }
                None => Ok(Json(json!({ "ok": false, "need_ca": true, "error": e }))),
            }
        }
        Err(e) => Ok(Json(json!({ "ok": false, "error": e }))),
    }
}

#[derive(Deserialize)]
pub struct Trust {
    url: String,
    /// As shown to the user: what is trusted must be what they saw
    fingerprints: Vec<String>,
}

/// Trusts what the last test showed for this forge
pub async fn trust(State(c): Shared, Json(t): Json<Trust>) -> ApiResult {
    ready(&c)?;
    let remote = git::remote(t.url.trim()).map_err(bad)?;
    if t.fingerprints.is_empty() {
        return Err(bad("Aucune empreinte confirmée"));
    }
    let key = if remote.mode == git::Mode::Ssh { host_token(&remote) } else { remote.authority.clone() };
    let pending = take(&c, remote.mode, &key).ok_or_else(|| bad("Testez d'abord la connexion"))?;
    let mut asked = t.fingerprints.clone();
    asked.sort();
    let _g = c.backup.lock.lock().await;
    match pending {
        Pending::Ssh(lines) => {
            let mut shown = git::fingerprints(&lines);
            shown.sort();
            if shown != asked {
                return Err(bad("Empreintes différentes de celles affichées : testez à nouveau"));
            }
            let path = c.backup.dir.join("known_hosts");
            let all = std::fs::read_to_string(&path).unwrap_or_default();
            let mut kept: String = all.lines().filter(|l| l.split_whitespace().next() != Some(key.as_str())).flat_map(|l| [l, "\n"]).collect();
            kept += &lines;
            crate::util::fs::write_private(&path, &kept).map_err(not_saved)?;
        }
        Pending::Https(cand) => {
            if asked != [cand.fingerprint.clone()] {
                return Err(bad("Empreinte différente de celle affichée : testez à nouveau"));
            }
            crate::util::fs::write_private(&c.backup.dir.join("ca.pem"), &cand.pem).map_err(not_saved)?;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

/// Saves the forge. Its branch already there: refused unless its history is
/// taken in place of this one (409 `remote_not_empty`, with what would be
/// lost). Refused or failed, nothing changes
pub async fn put_config(State(c): Shared, Json(f): Json<Forge>) -> ApiResult {
    ready(&c)?;
    let adopted = {
        let _g = c.backup.lock.lock().await;
        let cur = c.backup.settings.reading().clone();
        let s = wanted(&cur, &f)?;
        let staged = Staged::new(&c, &f)?;
        let done = save(&c, &cur, &s, &f, &staged).await;
        staged.discard();
        done?
    };
    if adopted {
        // What the servers hold now, on top of the forge's history
        c.relied_on(None).await;
        futures_util::future::join_all(c.servers.iter().map(|srv| c.backup.snapshot_now(&c, srv))).await;
        c.backup.sync().await;
    }
    c.backup.push_now().await;
    let st = c.backup.state.reading().clone();
    Ok(Json(json!({ "ok": true, "adopted": adopted, "push_error": st.push_error })))
}

/// Under the backups' lock: whether the forge's history was taken
async fn save(c: &Central, cur: &Settings, s: &Settings, f: &Forge, staged: &Staged) -> Result<bool, ApiError> {
    let repo = staged.repo(c, s);
    let mut adopted = false;
    if s.url.is_empty() {
        repo.set_remote("").await.map_err(not_saved)?;
    } else if s.url != cur.url || s.branch != cur.branch {
        let has = repo.remote_has_branch(&s.url).await.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable : testez la connexion", e))?;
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
    Staged::keep(c, f).map_err(not_saved)?;
    c.backup.save_settings(s).map_err(not_saved)?;
    let mut st = c.backup.state.writing();
    st.diverged = false;
    st.push_error.clear();
    Ok(adopted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_named() {
        let r = git::remote("ssh://git@forge.example:2222/a.git").unwrap();
        assert_eq!(host_token(&r), "[forge.example]:2222");
        assert_eq!(host_token(&git::remote("git@forge.example:a.git").unwrap()), "forge.example");
        assert_eq!(host_token(&git::remote("ssh://git@forge.example:22/a.git").unwrap()), "forge.example");
        let k = "AAAAC3NzaC1lZDI1NTE5AAAAICl7K4/aw6fzfMzGLZc8aMppMvtK2A2qaiQKexYLZW6Q";
        let all = format!("forge.example ssh-ed25519 {k}\n[forge.example]:2222 ssh-ed25519 {k}\nother ssh-ed25519 {k}\nforge.example ssh-rsa !!!\n");
        assert_eq!(lines_of(&all, "forge.example"), [format!("forge.example ssh-ed25519 {k}")]);
        assert_eq!(key_of("h ssh-ed25519 AAA comment"), Some(("ssh-ed25519", "AAA")));
    }

    #[test]
    fn host_keys_compared() {
        let (ed, rsa, ed2) = ("h ssh-ed25519 A", "h ssh-rsa B", "h ssh-ed25519 C");
        assert_eq!(host_keys(&[ed, rsa], &[]), HostKeys::New);
        assert_eq!(host_keys(&[ed, rsa], &[ed, rsa]), HostKeys::Trusted);
        // A new type besides the known one
        assert_eq!(host_keys(&[ed, rsa], &[ed]), HostKeys::Trusted);
        // One renewed, another one kept: changed all the same
        assert_eq!(host_keys(&[ed2, rsa], &[ed, rsa]), HostKeys::Changed);
        assert_eq!(host_keys(&[ed2], &[ed]), HostKeys::Changed);
        assert_eq!(host_keys(&[rsa], &[ed]), HostKeys::Changed);
    }
}
