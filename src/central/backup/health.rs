//! What a failure of git means, said to the page and to monitoring (what to
//! do; git's own words stay as the detail, on the page only), and the backups' state as
//! `/api/status` gives it

use crate::central::Central;
use crate::util::sync::ReadWrite;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

/// A version waiting to be pushed for longer than this is a failure
const LATE: i64 = 3600;

/// What to do, from what git or ssh said; none when the cause is not known.
/// The certificate last: an address quoted may hold the word
pub fn hint(e: &str) -> Option<&'static str> {
    let l = e.to_ascii_lowercase();
    let has = |all: &[&str]| all.iter().any(|p| l.contains(p));
    if has(&["host key verification failed", "remote host identification has changed"]) {
        Some("La clé de la forge n'est pas celle connue (changée, ou jamais confirmée) : vérifiez-la dans Réglages › Sauvegarde (Tester la connexion)")
    } else if has(&["[remote rejected]", "protected branch", "pre-receive hook declined"]) {
        Some("La forge refuse l'envoi sur cette branche (branche protégée ou règle de la forge)")
    } else if has(&["repository not found", "does not appear to be a git repository", "' not found", "returned error: 404", "could not be found"]) {
        Some("Dépôt introuvable sur la forge, ou la clé (le jeton) du central n'y a pas accès")
    } else if has(&["permission denied (publickey", "permission denied, please try again"]) {
        Some("La forge refuse la clé du central : ajoutez-la au dépôt comme clé de déploiement, avec le droit d'écriture (Réglages › Sauvegarde)")
    } else if has(&["authentication failed", "could not read username", "could not read password", "invalid username or password", "http basic: access denied", "returned error: 401", "returned error: 403"]) {
        Some("La forge refuse l'accès HTTPS : jeton absent, expiré ou sans droit d'écriture (Réglages › Sauvegarde)")
    } else if has(&["could not resolve host", "connection refused", "connection timed out", "operation timed out", "no route to host", "network is unreachable", "connection closed by remote host", "délai dépassé"]) {
        Some("Forge injoignable : adresse, réseau ou pare-feu")
    } else if has(&["ssl certificate problem", "certificate verify failed", "server certificate verification failed", "unable to get local issuer certificate", "self-signed certificate", "self signed certificate", "certificate has expired"]) {
        Some("Certificat de la forge refusé : vérifiez-le dans Réglages › Sauvegarde (Tester la connexion)")
    } else {
        None
    }
}

/// The backups for monitoring: not ok when git is missing, the forge
/// diverged or refuses the pushes, a server's last backup failed, or a
/// version waits to be pushed for over an hour. The repository busy (a
/// commit, a push): the versions waiting are not counted this time
pub async fn summary(c: &Central) -> Value {
    let git = c.backup.git_ok.load(Ordering::Relaxed);
    let st = c.backup.state.reading().clone();
    let forge = !c.backup.settings.reading().url.is_empty();
    let (unpushed, since) = match c.backup.lock.try_lock() {
        Ok(_g) if git && forge => {
            let repo = c.backup.repo();
            (Some(repo.unpushed().await), repo.oldest_unpushed().await)
        }
        _ => (None, None),
    };
    let late = since.is_some_and(|t| crate::util::time::now_secs().saturating_sub(t) > LATE);
    let error = if !git {
        "Sauvegardes indisponibles : git absent ou dépôt illisible (journaux du central)".to_string()
    } else if st.diverged {
        "La forge a des versions que ce central n'a pas : envois arrêtés (Sauvegardes › Rattraper)".to_string()
    } else if !st.push_error.is_empty() {
        // What git said in full stays on the page
        hint(&st.push_error).map_or_else(|| "Envoi vers la forge en échec (détail sur la page Sauvegardes)".to_string(), |h| format!("Envoi vers la forge en échec. {h}"))
    } else if late {
        "Des versions attendent d'être envoyées à la forge depuis plus d'une heure".to_string()
    } else {
        String::new()
    };
    let failing: Vec<Value> = st.servers.iter().filter(|(_, s)| !s.error.is_empty()).map(|(n, s)| json!({ "server": n, "error": s.error })).collect();
    json!({
        "ok": error.is_empty() && failing.is_empty(),
        "error": error,
        "forge": forge,
        "unpushed": unpushed,
        "waiting_since": since,
        "pushed": st.pushed,
        "servers": failing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints() {
        let said = |e: &str| hint(e).unwrap_or_default();
        let key = "git@github.com: Permission denied (publickey).\nfatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\nand the repository exists.";
        assert!(said(key).starts_with("La forge refuse la clé du central"));
        assert!(said("ERROR: Repository not found.\nfatal: Could not read from remote repository.").starts_with("Dépôt introuvable"));
        assert!(said("Host key verification failed.\nfatal: Could not read from remote repository.").starts_with("La clé de la forge n'est pas celle connue"));
        assert!(said("remote: HTTP Basic: Access denied\nfatal: Authentication failed for 'https://forge.example/a.git/'").starts_with("La forge refuse l'accès HTTPS"));
        assert!(said("ssh: Could not resolve hostname forge.example: Name does not resolve").starts_with("Forge injoignable"));
        // As `push` gives it: stderr, then the porcelain refusal
        assert!(said("remote: GitLab: You are not allowed to push code to protected branches on this project.\n!\tHEAD:refs/heads/main\t[remote rejected] (pre-receive hook declined)").starts_with("La forge refuse l'envoi"));
        assert!(said("fatal: unable to access 'https://forge.example/certificates/a.git/': Could not resolve host: forge.example").starts_with("Forge injoignable"));
        assert!(said("délai dépassé (60 s)").starts_with("Forge injoignable"));
        assert!(said("fatal: unable to access 'https://forge.example/a.git/': SSL certificate problem: self-signed certificate").starts_with("Certificat"));
        assert!(said("remote: \nremote: The project you were looking for could not be found or you don't have permission to view it.").starts_with("Dépôt introuvable"));
        // Not known: none (git's words shown as they are)
        assert_eq!(hint("fatal: something else"), None);
    }
}
