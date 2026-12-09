//! Site files: the "simple site" model edited by the form, the text it
//! generates, and what any site file does (read with `domain::caddyfile`).
//!
//! A file is "simple" when it holds one site block made only of the directives
//! the form knows (snippets, request_body, reverse_proxy and two options).
//! Anything else is "advanced": listed with what can be detected, edited as text.

mod codec;
mod inspect;
mod spec;
#[cfg(test)]
mod tests;

pub use inspect::{describe, SiteInfo};
pub use spec::*;

use crate::config::Snippets;
use crate::domain::caddyfile::Bodies;
use std::path::Path;

pub const ENABLED_EXT: &str = ".caddy";
/// HSTS line written when no snippet carries it
pub const HSTS_VALUE: &str = "\"max-age=63072000; includeSubDomains\"";
pub const DISABLED_EXT: &str = ".caddy.off";

pub fn ok_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c))
        && !name.ends_with(".caddy")
        && !name.ends_with(".caddy.off")
        && !name.contains("..")
}

/// Site file name from a directory entry: (name, enabled)
pub fn entry_name(file: &str) -> Option<(String, bool)> {
    if let Some(n) = file.strip_suffix(DISABLED_EXT) {
        return ok_name(n).then(|| (n.to_string(), false));
    }
    file.strip_suffix(ENABLED_EXT).filter(|n| ok_name(n)).map(|n| (n.to_string(), true))
}

pub fn list(dir: &Path, sn: &Snippets, bodies: &Bodies) -> std::io::Result<Vec<SiteInfo>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.file_name().to_string_lossy().to_string();
        let Some((name, enabled)) = entry_name(&file) else { continue };
        // Unreadable (rights, not UTF-8): listed with the reason, not as an empty file
        match std::fs::read_to_string(entry.path()) {
            Ok(raw) => out.push(describe(&name, enabled, raw, sn, bodies)),
            Err(e) => {
                let mut info = describe(&name, enabled, String::new(), sn, bodies);
                info.parse_error = Some(format!("fichier illisible : {e}"));
                out.push(info);
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}
