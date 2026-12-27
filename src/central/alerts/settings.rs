//! What the settings page sets for the alerts, kept in `alerts.json`,
//! readable by the central only: the address told is a secret

use crate::config::Secret;
use crate::domain::alerts::{Thresholds, MINUTES, REPEAT};
use crate::domain::messages::Texts;
use crate::domain::sites::ok_name;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_URL: usize = 2000;
/// Sites of a server without alerts: they go in the address asked of its agent
const MAX_MUTED: usize = 300;

/// Never given to the page as is: `api::get` picks the fields it shows
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    /// Apprise's: `tgram://…`, `slack://…`, `mailto://…`
    #[serde(with = "secret")]
    pub url: Secret,
    /// Window measured
    pub minutes: i64,
    /// Minutes before the same alert is sent again
    pub repeat: i64,
    pub thresholds: Thresholds,
    /// Requests of the local network left out
    pub nolocal: bool,
    /// Certificates in trouble told too
    pub certs: bool,
    /// Outages told too: targets that do not answer, servers not read
    pub down: bool,
    /// Sites nothing is told of, by server
    pub muted: BTreeMap<String, Vec<String>>,
    /// The messages' own words
    pub texts: Texts,
}

mod secret {
    use super::{Deserialize, Secret};

    pub fn serialize<S: serde::Serializer>(s: &Secret, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&s.0)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Secret, D::Error> {
        String::deserialize(from).map(Secret)
    }
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { enabled: false, url: Secret::default(), minutes: 5, repeat: 60, thresholds: Thresholds::default(), nolocal: false, certs: true, down: false, muted: BTreeMap::new(), texts: Texts::default() }
    }
}

impl Settings {
    /// Whether they can be used: said for the page when not
    pub fn check(&self) -> Result<(), String> {
        if !MINUTES.contains(&self.minutes) {
            return Err(format!("Durée mesurée : de {} à {} minutes", MINUTES.start(), MINUTES.end()));
        }
        if !REPEAT.contains(&self.repeat) {
            return Err(format!("Délai de rappel : de {} à {} minutes", REPEAT.start(), REPEAT.end()));
        }
        self.thresholds.check()?;
        if self.muted.values().any(|l| l.len() > MAX_MUTED || !l.iter().all(|s| ok_name(s))) {
            return Err("Sites sans alertes invalides".into());
        }
        if !self.url.0.is_empty() {
            address(&self.url)?;
        }
        if self.enabled && self.url.0.is_empty() {
            return Err("Adresse Apprise nécessaire pour activer les alertes".into());
        }
        if self.enabled && self.thresholds.all_off() && !self.certs && !self.down {
            return Err("Tous les seuils sont à 0, certificats et pannes sont ignorés : aucune alerte ne partirait".into());
        }
        Ok(())
    }
}

/// The settings kept (the defaults without a file), checked
pub fn load(file: &std::path::Path) -> Result<Settings, String> {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
        Err(e) => return Err(e.to_string()),
    };
    // Where it stopped, not what it read: the address may be in it
    let mut s: Settings = serde_json::from_str(&text).map_err(|e| format!("line {}, column {}", e.line(), e.column()))?;
    s.texts = s.texts.kept()?;
    s.check()?;
    Ok(s)
}

/// The scheme of an address Apprise may be given. Which services there are is
/// its business (`send::known`); here, that it is one address, and that it
/// makes Apprise read no file of the central: some take a template or a key by its path
pub fn address(url: &Secret) -> Result<&str, String> {
    let text = url.0.as_str();
    if text.len() > MAX_URL || text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Adresse Apprise invalide : une seule, sans espace".into());
    }
    let (scheme, rest) = text.split_once("://").filter(|(s, r)| !r.is_empty() && !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric())).ok_or("Adresse Apprise invalide : <service>://…, par exemple tgram://<jeton>/<chat>")?;
    let place = rest.split('?').next().unwrap_or_default().to_ascii_lowercase();
    if place.contains("://") {
        return Err("Adresse Apprise invalide : une seule à la fois".into());
    }
    // Home Assistant's, as they were given before Apprise
    let hook = place.contains("/api/webhook/") || place.starts_with("hooks.nabu.casa/");
    if scheme.eq_ignore_ascii_case("http") || (scheme.eq_ignore_ascii_case("https") && hook) {
        return Err("Adresse Apprise attendue : pour un webhook, json:// à la place de http:// (jsons:// pour https://)".into());
    }
    if let Some((_, query)) = rest.split_once('?') {
        for part in decoded(query).split(['&', ';', '?']) {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            // A page to open, not a second address after it
            let web = ["http://", "https://"].iter().any(|w| value.trim_start().starts_with(w)) && value.matches("://").count() == 1;
            let name = name.trim_matches(|c: char| !c.is_alphanumeric());
            if name.eq_ignore_ascii_case("template") || (value.contains(['/', '\\']) && !web) {
                // Which one is not said: a « ? » in a password would show it
                return Err("Adresse Apprise refusée : pas de paramètre « template », ni de chemin de fichier après le « ? »".into());
            }
        }
    }
    Ok(scheme)
}

/// Every `%xx` read, those written twice too: Apprise reads some again
fn decoded(query: &str) -> String {
    let mut text = query.to_string();
    for _ in 0..8 {
        // (as one value, where a « + » is one)
        let next = crate::util::text::url_decode(&text.replace('&', "%26").replace('+', "%2B"));
        if next == text {
            break;
        }
        text = next;
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let read = |u: &str| address(&Secret(u.into())).map(ToString::to_string);
        for (u, scheme) in [("tgram://123:AA_b-c/-100123", "tgram"), ("slack://T/B/C/%23%C3%A9quipe/?footer=no", "slack"), ("https://hooks.slack.com/services/T/B/C", "https"), ("json://ha.lan:8123/api/webhook/x", "json"), ("ntfy://sujet?click=https://caddy.example/a", "ntfy"), ("mailto://u:p%3F@example.com?to=a@example.com,b@example.com", "mailto")] {
            assert_eq!(read(u).as_deref(), Ok(scheme), "{u}");
        }
        for u in ["", "tgram://", "://x", "a b://x", "tgram", "json://a json://b", "json://a\n", "x://a,tgram://1/2", "http://ha.lan:8123/api/webhook/x", "https://ha.example/api/webhook/x", "https://Hooks.Nabu.Casa/x", "json://a?x=http://c,tgram://1/2"] {
            assert!(read(u).is_err(), "{u}");
        }
        // No file of the central, however it is written
        for q in ["template=/state/session.key", "Template=x", "+template=x", "%20template=x", "template%20=x", "+%20Template%09=x", "%252Btemplate=x", "a=1&template=https://x.example/", "keyfile=state/key", "keyfile=%2Fstate%2Fkey", "keyfile=%252Fstate%252Fkey", "keyfile=file:///state/key", "a=b%26keyfile=/x", "x?keyfile=/x"] {
            assert!(read(&format!("workflows://host/a/b?{q}")).is_err(), "{q}");
        }
        assert!(read(&format!("json://{}", "x".repeat(MAX_URL))).is_err());
        assert!(!read("mailto://u:pass?s3cret=a/b@example.com").unwrap_err().contains("s3cret"));
    }

    #[test]
    fn checked() {
        let url = Secret("tgram://s3cret/12".into());
        let s = Settings { enabled: true, url, ..Settings::default() };
        assert!(s.check().is_ok() && Settings::default().check().is_ok());
        assert!(!format!("{s:?}").contains("s3cret"));
        assert!(Settings { url: Secret::default(), ..s.clone() }.check().is_err());
        assert!(Settings { minutes: 16, ..s.clone() }.check().is_err() && Settings { repeat: 4, ..s.clone() }.check().is_err());
        for bad in ["a,b", "a&down=true", "É", ""] {
            assert!(Settings { muted: BTreeMap::from([("maison".into(), vec![bad.into()])]), ..s.clone() }.check().is_err(), "{bad}");
        }
        // Certificates alone are enough
        let none = Settings { thresholds: Thresholds { refused: 0, address: 0, bans: 0, traffic: 0 }, ..s };
        assert!(none.check().is_ok() && Settings { certs: false, ..none.clone() }.check().is_err());
        assert!(Settings { certs: false, down: true, ..none }.check().is_ok());
        // Saved by 1.11.0: the certificates come with the update, the outages are asked for
        let old: Settings = serde_json::from_str(r#"{ "enabled": false, "minutes": 7 }"#).unwrap();
        assert!(old.certs && !old.down && !old.nolocal && old.minutes == 7);
    }
}
