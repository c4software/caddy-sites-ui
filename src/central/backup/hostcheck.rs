//! Whether the host of a forge is trusted: its SSH keys against those
//! trusted, the certificate it presents when git refuses it. What is not
//! trusted yet is kept for the page to show and confirm (a host never seen is
//! trusted by saving the forge, see `forge`).

use super::{git, tls, Pending};
use crate::central::Central;
use crate::http::error::{bad, ApiError};
use crate::util::sync::Locked;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// A test's findings wait this long for their confirmation
const PENDING_FOR: Duration = Duration::from_secs(600);
/// Most findings waiting
const PENDING_MAX: usize = 16;

/// How `known_hosts` names a host: `host`, or `[host]:port` off port 22
pub fn host_token(r: &git::Remote) -> String {
    match r.port.filter(|p| *p != 22) {
        Some(p) => format!("[{}]:{p}", r.host),
        None => r.host.clone(),
    }
}

/// `known_hosts` lines of one host, each with a key that can be read
pub fn lines_of<'a>(all: &'a str, token: &str) -> Vec<&'a str> {
    all.lines().filter(|l| l.split_whitespace().next() == Some(token) && !git::fingerprints(l).is_empty()).collect()
}

/// `type key` of a `known_hosts` line
fn key_of(line: &str) -> Option<(&str, &str)> {
    let mut f = line.split_whitespace().skip(1);
    Some((f.next()?, f.next()?))
}

/// What the keys a host presents are to us
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
pub fn remember(c: &Central, mode: git::Mode, host: String, p: Pending) {
    let mut all = c.backup.pending.locked();
    all.retain(|_, (at, _)| at.elapsed() < PENDING_FOR);
    while all.len() >= PENDING_MAX {
        let Some(oldest) = all.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone()) else { break };
        all.remove(&oldest);
    }
    all.insert((mode, host), (Instant::now(), p));
}

/// Kept again for its confirmation, as long as before, unless a newer test
/// replaced it
pub fn keep_back(c: &Central, mode: git::Mode, host: String, at: Instant, p: Pending) {
    c.backup.pending.locked().entry((mode, host)).or_insert((at, p));
}

/// What a test found, with when, still waiting for its confirmation
pub fn take(c: &Central, mode: git::Mode, host: &str) -> Option<(Instant, Pending)> {
    c.backup.pending.locked().remove(&(mode, host.to_string())).filter(|(at, _)| at.elapsed() < PENDING_FOR)
}

/// What a host presents, against what is trusted
pub struct Scan {
    pub token: String,
    /// The `known_hosts` lines to trust
    pub lines: String,
    pub state: HostKeys,
    /// Fingerprints of the keys trusted until now
    pub known: Vec<String>,
}

impl Scan {
    /// What the page shows to confirm, kept for `trust`
    pub fn answer(&self, c: &Central) -> Value {
        let trust = if self.state == HostKeys::Changed { "changed" } else { "new" };
        remember(c, git::Mode::Ssh, self.token.clone(), Pending::Ssh { lines: self.lines.clone(), changed: self.state == HostKeys::Changed });
        json!({ "ok": false, "trust": trust, "host": self.token, "fingerprints": git::fingerprints(&self.lines), "known": self.known })
    }
}

/// SSH: the keys the host presents, against those trusted (none for a
/// forge in a folder, in tests)
pub async fn ssh_scan(env: &git::Env, remote: &git::Remote) -> Result<Option<Scan>, ApiError> {
    if remote.mode != git::Mode::Ssh || remote.host.is_empty() {
        return Ok(None);
    }
    // Trusting the host first would end on « permission denied »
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
    let lines: String = scanned.iter().flat_map(|l| [*l, "\n"]).collect();
    Ok(Some(Scan { token, lines, state, known: git::fingerprints(&known.join("\n")) }))
}

/// For a test: what the page shows to confirm, when the host is not trusted
pub async fn ssh_check(c: &Central, env: &git::Env, remote: &git::Remote) -> Result<Option<Value>, ApiError> {
    Ok(ssh_scan(env, remote).await?.filter(|s| s.state != HostKeys::Trusted).map(|s| s.answer(c)))
}

/// Saving waits for the page's confirmation of what it shows (409 `untrusted`)
pub fn untrusted(answer: Value) -> ApiError {
    let msg = match answer.get("trust").and_then(Value::as_str) {
        Some("changed") => "La clé de la forge a changé : vérifiez avant d'accepter",
        Some("certificate") => "Certificat de la forge non reconnu : vérifiez son empreinte",
        _ => "Première connexion à la forge : confirmez ses empreintes",
    };
    ApiError::new(StatusCode::CONFLICT, msg, "").coded("untrusted", Some(answer))
}

/// Whether git refused an HTTPS forge for its certificate
pub fn cert_refused(remote: &git::Remote, e: &str) -> bool {
    remote.mode == git::Mode::Https && e.to_ascii_lowercase().contains("certificate")
}

/// HTTPS refused for its certificate: the authority it presents, to pin
/// (kept for `trust`), as a test answers it
pub async fn cert_check(c: &Central, remote: &git::Remote, e: String, pinned: &[String]) -> Result<Value, ApiError> {
    let chain = presented(remote.host.clone(), remote.port.unwrap_or(443)).await.map_err(|why| ApiError::new(StatusCode::BAD_GATEWAY, "Forge injoignable", why))?;
    Ok(match tls::authority(&chain) {
        // Pinned already: the certificate is refused for another reason (name, date)
        Some(cand) if pinned.contains(&cand.fingerprint) => json!({ "ok": false, "error": e }),
        Some(cand) => {
            let answer = json!({ "ok": false, "trust": "certificate", "host": remote.authority, "fingerprints": [cand.fingerprint], "subject": cand.subject, "error": e });
            remember(c, git::Mode::Https, remote.authority.clone(), Pending::Https(cand));
            answer
        }
        None => json!({ "ok": false, "need_ca": true, "error": e }),
    })
}

/// The certificates an HTTPS forge presents, within 20 s in all
async fn presented(host: String, port: u16) -> Result<Vec<Vec<u8>>, String> {
    match tokio::time::timeout(Duration::from_secs(20), tokio::task::spawn_blocking(move || tls::presented(&host, port))).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("pas de réponse en 20 s".into()),
    }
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
