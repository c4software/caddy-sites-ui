//! Settings of the forge the backups are pushed to: its address, the SSH
//! key or the HTTPS token, the host key or certificate trusted after the
//! page confirmed it (shown, then confirmed: never trusted unseen).

use super::{git, tls, Pending, Settings};
use crate::central::Central;
use crate::http::error::{bad, ApiError, ApiResult};
use crate::util::sync::{Locked, ReadWrite};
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

/// How `known_hosts` names a host: `host`, or `[host]:port` off port 22
pub fn host_token(r: &git::Remote) -> String {
    match r.port.filter(|p| *p != 22) {
        Some(p) => format!("[{}]:{p}", r.host),
        None => r.host.clone(),
    }
}

/// `known_hosts` lines of one host
fn lines_of<'a>(all: &'a str, token: &str) -> Vec<&'a str> {
    all.lines().filter(|l| l.split_whitespace().next() == Some(token)).collect()
}

/// `type key` of a `known_hosts` line
fn key_of(line: &str) -> Option<(&str, &str)> {
    let mut f = line.split_whitespace().skip(1);
    Some((f.next()?, f.next()?))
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
    Ok(s)
}

/// Token and authority as asked: written (0600) or taken away
fn secrets(c: &Central, f: &Forge) -> Result<(), ApiError> {
    let dir = &c.backup.dir;
    if let Some(t) = &f.token {
        let t = t.trim();
        if t.is_empty() {
            let _ = std::fs::remove_file(dir.join("token"));
        } else if !one_line(t) || t.len() > 4096 {
            return Err(bad("Jeton invalide"));
        } else {
            crate::util::fs::write_private(&dir.join("token"), t).map_err(not_saved)?;
        }
    }
    if let Some(ca) = &f.ca {
        if ca.trim().is_empty() {
            let _ = std::fs::remove_file(dir.join("ca.pem"));
        } else if !tls::pem_ok(ca) {
            return Err(bad("Certificat illisible : un ou plusieurs blocs PEM « CERTIFICATE » attendus"));
        } else {
            crate::util::fs::write_private(&dir.join("ca.pem"), ca).map_err(not_saved)?;
        }
    }
    Ok(())
}

/// The settings, never a secret: the public key, the hosts trusted, whether
/// a token and an authority are set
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
    let ca = std::fs::read(c.backup.dir.join("ca.pem")).ok().and_then(|b| x509_parser::pem::parse_x509_pem(&b).ok().map(|(_, p)| tls::fingerprint(&p.contents)));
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
        "ca": ca,
    })))
}

/// A new SSH key, the old one replaced: its public half
pub async fn key(State(c): Shared) -> ApiResult {
    ready(&c)?;
    let _g = c.backup.lock.lock().await;
    let public = git::new_key(&c.backup.repo().env).await.map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Clé non créée", e))?;
    Ok(Json(json!({ "public_key": public })))
}

/// Tries the forge asked: the host's key or certificate to confirm if not
/// trusted yet, else whether the branch is there
pub async fn test(State(c): Shared, Json(f): Json<Forge>) -> ApiResult {
    ready(&c)?;
    let cur = c.backup.settings.reading().clone();
    let s = wanted(&cur, &f)?;
    if s.url.is_empty() {
        return Err(bad("Adresse de la forge vide"));
    }
    let remote = git::remote(&s.url).map_err(bad)?;
    secrets(&c, &f)?;
    let repo = c.backup.repo_for(&s);
    let env = &repo.env;
    if remote.mode == git::Mode::Ssh {
        if git::public_key(env).is_err() {
            return Err(bad("Générez d'abord la clé SSH, puis ajoutez-la à la forge"));
        }
        let token = host_token(&remote);
        let scanned = git::scan(env, &remote.host, remote.port).await.map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable", e))?;
        let scanned: String = lines_of(&scanned, &token).iter().flat_map(|l| [*l, "\n"]).collect();
        if scanned.is_empty() {
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable", "aucune clé d'hôte reçue"));
        }
        let known = std::fs::read_to_string(env.known_hosts()).unwrap_or_default();
        let known = lines_of(&known, &token);
        let trusted = scanned.lines().filter_map(key_of).any(|k| known.iter().filter_map(|l| key_of(l)).any(|t| t == k));
        if !trusted {
            let fingerprints = git::fingerprints(&scanned);
            c.backup.pending.locked().insert(token.clone(), Pending::Ssh(scanned));
            let changed = !known.is_empty();
            return Ok(Json(json!({ "ok": false, "trust": if changed { "changed" } else { "new" }, "host": token, "fingerprints": fingerprints, "known": git::fingerprints(&known.join("\n")) })));
        }
    }
    match repo.remote_has_branch(&s.url).await {
        Ok(has) => Ok(Json(json!({ "ok": true, "branch_exists": has }))),
        Err(e) if remote.mode == git::Mode::Https && e.to_ascii_lowercase().contains("certificate") => {
            let (host, port) = (remote.host.clone(), remote.port.unwrap_or(443));
            let chain = tokio::task::spawn_blocking(move || tls::presented(&host, port)).await.map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Lecture du certificat impossible", e.to_string()))?;
            let chain = chain.map_err(|why| ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable", why))?;
            match tls::authority(&chain) {
                Some(cand) => {
                    let answer = json!({ "ok": false, "trust": "certificate", "host": remote.authority, "fingerprints": [cand.fingerprint], "subject": cand.subject, "error": e });
                    c.backup.pending.locked().insert(remote.authority.clone(), Pending::Https(cand));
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
    let key = if remote.mode == git::Mode::Ssh { host_token(&remote) } else { remote.authority.clone() };
    let pending = c.backup.pending.locked().remove(&key).ok_or_else(|| bad("Testez d'abord la connexion"))?;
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
/// taken in place of this one (409 `remote_not_empty`, with what would be lost)
pub async fn put_config(State(c): Shared, Json(f): Json<Forge>) -> ApiResult {
    ready(&c)?;
    let cur = c.backup.settings.reading().clone();
    let s = wanted(&cur, &f)?;
    secrets(&c, &f)?;
    let adopted = {
        let _g = c.backup.lock.lock().await;
        let repo = c.backup.repo_for(&s);
        let moved = s.url != cur.url || s.branch != cur.branch;
        let mut adopted = false;
        if s.url.is_empty() {
            repo.set_remote("").await.map_err(not_saved)?;
        } else if moved {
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
                repo.name_branch().await.map_err(not_saved)?;
            }
        }
        c.backup.save_settings(&s).map_err(not_saved)?;
        let mut st = c.backup.state.writing();
        st.diverged = false;
        st.push_error.clear();
        adopted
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_named() {
        let r = git::remote("ssh://git@forge.example:2222/a.git").unwrap();
        assert_eq!(host_token(&r), "[forge.example]:2222");
        assert_eq!(host_token(&git::remote("git@forge.example:a.git").unwrap()), "forge.example");
        assert_eq!(host_token(&git::remote("ssh://git@forge.example:22/a.git").unwrap()), "forge.example");
        let all = "forge.example ssh-ed25519 AAA\n[forge.example]:2222 ssh-rsa BBB\nother ssh-ed25519 CCC\n";
        assert_eq!(lines_of(all, "forge.example"), ["forge.example ssh-ed25519 AAA"]);
        assert_eq!(key_of("h ssh-ed25519 AAA comment"), Some(("ssh-ed25519", "AAA")));
    }
}
