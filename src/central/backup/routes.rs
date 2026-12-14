//! Which requests relayed to an agent change its configuration: those are
//! backed up. Previews, reloads and `CrowdSec`'s decisions change no file.

use axum::http::Method;

/// Whether `method` on the agent's `/api<rest>` changes the configuration
pub fn changes(method: &Method, rest: &str) -> bool {
    let parts: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    matches!(
        (method.as_str(), parts.as_slice()),
        ("POST", ["sites" | "blocks" | "ports"] | ["sites", _, "toggle"] | ["blocks", "remove" | "setup"] | ["ports", "setup"])
            | ("PUT", ["settings" | "unlimited"] | ["sites" | "access" | "snippets" | "ports", _])
            | ("DELETE", ["sites" | "access" | "snippets" | "ports", _])
    )
}

/// What a change did, as its version says it (`answer`: the agent's, which
/// says whether a site toggled is now on)
pub fn message(method: &Method, rest: &str, answer: &[u8]) -> String {
    let parts: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    match (method.as_str(), parts.as_slice()) {
        ("POST", ["sites"]) => "Nouveau site".into(),
        ("PUT", ["sites", n]) => format!("Site {n} modifié"),
        ("DELETE", ["sites", n]) => format!("Site {n} supprimé"),
        ("POST", ["sites", n, "toggle"]) => match serde_json::from_slice::<serde_json::Value>(answer).ok().and_then(|v| v["enabled"].as_bool()) {
            Some(true) => format!("Site {n} activé"),
            Some(false) => format!("Site {n} désactivé"),
            None => format!("Site {n} activé ou désactivé"),
        },
        ("POST", ["blocks"]) => "Blocage ajouté".into(),
        ("POST", ["blocks", "remove"]) => "Blocage retiré".into(),
        ("POST", ["blocks", "setup"]) => "Blocages mis en place".into(),
        ("POST", ["ports"]) => "Nouveau port".into(),
        ("POST", ["ports", "setup"]) => "Ports relayés mis en place".into(),
        ("PUT", ["ports", n]) => format!("Port {n} modifié"),
        ("DELETE", ["ports", n]) => format!("Port {n} supprimé"),
        ("PUT", ["settings"]) => "Réglages du formulaire modifiés".into(),
        ("PUT", ["unlimited"]) => "Adresses sans limite de débit modifiées".into(),
        ("PUT", ["access", n]) => format!("Accès {n} modifié"),
        ("DELETE", ["access", n]) => format!("Accès {n} supprimé"),
        ("PUT", ["snippets", n]) => format!("Snippet {n} modifié"),
        ("DELETE", ["snippets", n]) => format!("Snippet {n} supprimé"),
        _ => format!("{method} {}", rest.trim_start_matches('/')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        assert_eq!(message(&Method::POST, "/sites/app/toggle", br#"{"enabled":false,"ok":true}"#), "Site app désactivé");
        assert_eq!(message(&Method::POST, "/sites/app/toggle", b""), "Site app activé ou désactivé");
        assert_eq!(message(&Method::DELETE, "/snippets/base", b""), "Snippet base supprimé");
        assert_eq!(message(&Method::PATCH, "/x", b""), "PATCH x");
    }

    #[test]
    fn changes_only() {
        let yes = [
            ("POST", "/sites"),
            ("PUT", "/sites/app"),
            ("DELETE", "/sites/app"),
            ("POST", "/sites/app/toggle"),
            ("PUT", "/settings"),
            ("PUT", "/unlimited"),
            ("PUT", "/access/x"),
            ("DELETE", "/access/x"),
            ("PUT", "/snippets/x"),
            ("DELETE", "/snippets/x"),
            ("POST", "/blocks"),
            ("POST", "/blocks/remove"),
            ("POST", "/blocks/setup"),
            ("POST", "/ports"),
            ("POST", "/ports/setup"),
            ("PUT", "/ports/ssh"),
            ("DELETE", "/ports/ssh"),
        ];
        for (m, p) in yes {
            assert!(changes(&Method::from_bytes(m.as_bytes()).unwrap(), p), "{m} {p}");
        }
        let no = [("POST", "/render"), ("POST", "/ports/render"), ("POST", "/reload"), ("POST", "/crowdsec/unban"), ("GET", "/sites"), ("GET", "/settings"), ("POST", "/sites/app"), ("PUT", "/sites"), ("POST", "/backup/restore"), ("GET", "/backup")];
        for (m, p) in no {
            assert!(!changes(&Method::from_bytes(m.as_bytes()).unwrap(), p), "{m} {p}");
        }
    }
}
