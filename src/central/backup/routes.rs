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

#[cfg(test)]
mod tests {
    use super::*;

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
