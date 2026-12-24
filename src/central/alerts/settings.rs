//! What the settings page sets for the alerts, kept in `alerts.json`,
//! readable by the central only: the webhook's address is a secret

use crate::config::Secret;
use crate::domain::alerts::{Thresholds, MINUTES, REPEAT};
use serde::{Deserialize, Serialize};

const MAX_URL: usize = 2000;
/// Longest name Slack gives a channel, and its « # »
const MAX_CHANNEL: usize = 81;
const SLACK: &str = "hooks.slack.com";
const NABU_CASA: &str = "hooks.nabu.casa";
/// Path of a Home Assistant webhook, before its id
const HA_PATH: &str = "/api/webhook/";

/// Who receives: what is sent, and which addresses are taken
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Slack,
    HomeAssistant,
}

/// Never given to the page as is: `api::get` picks the fields it shows
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    pub format: Format,
    #[serde(with = "secret")]
    pub url: Secret,
    /// Slack: the channel, for a webhook that takes one (empty: its own)
    pub channel: String,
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
        Settings { enabled: false, format: Format::HomeAssistant, url: Secret::default(), channel: String::new(), minutes: 5, repeat: 60, thresholds: Thresholds::default(), nolocal: false, certs: true, down: false }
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
        channel(&self.channel)?;
        if !self.url.0.is_empty() {
            webhook(self.format, &self.url)?;
        }
        if self.enabled && self.url.0.is_empty() {
            return Err("Adresse du webhook nécessaire pour activer les alertes".into());
        }
        if self.enabled && self.thresholds.all_off() && !self.certs && !self.down {
            return Err("Tous les seuils sont à 0, certificats et pannes sont ignorés : aucune alerte ne partirait".into());
        }
        Ok(())
    }

    /// Host of the webhook, for the page (never its path, which opens it)
    pub fn host(&self) -> String {
        webhook(self.format, &self.url).map_or_default(|u| u.authority().to_string())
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
    let s: Settings = serde_json::from_str(&text).map_err(|e| format!("line {}, column {}", e.line(), e.column()))?;
    s.check()?;
    Ok(s)
}

/// A Slack channel's name, or empty
pub fn channel(name: &str) -> Result<(), String> {
    if name.chars().count() > MAX_CHANNEL || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Salon Slack invalide : son nom seul, sans espace (#alertes)".into());
    }
    Ok(())
}

/// The address of a webhook of this format, and nothing else: a mistake is
/// seen when saving, and the central cannot be made to call another service
pub fn webhook(format: Format, url: &Secret) -> Result<url::Url, String> {
    let u = Some(&url.0).filter(|t| t.len() <= MAX_URL).and_then(|t| url::Url::parse(t).ok()).ok_or("Adresse du webhook invalide")?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Adresse du webhook : sans identifiant ni mot de passe".into());
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("Adresse du webhook : sans « ? » ni « # »".into());
    }
    // One segment, for a proxy that decodes it first too
    let one = |id: &str| !id.is_empty() && !id.contains('/') && !["%2f", "%5c", "%2e"].iter().any(|x| id.to_ascii_lowercase().contains(x));
    let hosted = |host: &str| u.scheme() == "https" && u.host_str() == Some(host) && u.port().is_none();
    let good = match format {
        Format::Slack => hosted(SLACK) && u.path().len() > 1,
        Format::HomeAssistant if u.host_str() == Some(NABU_CASA) => hosted(NABU_CASA) && u.path().strip_prefix('/').is_some_and(one),
        Format::HomeAssistant => matches!(u.scheme(), "http" | "https") && u.path().strip_prefix(HA_PATH).is_some_and(one),
    };
    if good {
        return Ok(u);
    }
    Err(match format {
        Format::Slack => format!("Webhook Slack attendu : https://{SLACK}/services/…"),
        Format::HomeAssistant => format!("Webhook Home Assistant attendu : http(s)://<adresse>{HA_PATH}<identifiant>, ou https://{NABU_CASA}/<identifiant>"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let ok = |f, u: &str| webhook(f, &Secret(u.into())).is_ok();
        for u in ["https://hooks.slack.com/services/T0/B0/x", "https://hooks.slack.com:443/services/T0/B0/x"] {
            assert!(ok(Format::Slack, u), "{u}");
        }
        for u in ["", "http://hooks.slack.com/services/x", "https://hooks.slack.com/", "https://hooks.slack.com.evil.example/services/x", "https://hooks.slack.com:8443/x", "https://a@hooks.slack.com/x", "https://evil.example/hooks.slack.com/x", "http://ha.lan:8123/api/webhook/x"] {
            assert!(!ok(Format::Slack, u), "{u}");
        }
        for u in ["http://192.168.1.10:8123/api/webhook/caddy-attaque", "https://ha.example/api/webhook/x", "https://hooks.nabu.casa/gAAAA_x-y"] {
            assert!(ok(Format::HomeAssistant, u), "{u}");
        }
        for u in ["http://127.0.0.1:2019/stop", "http://ha.lan/api/webhook/", "http://ha.lan/api/webhook/a/b", "http://ha.lan/api/webhook/../services/x", "http://ha.lan/api/webhook/..%2F..%2fservices", "http://ha.lan/api/webhook/x?y=1", "http://ha.lan/api/webhook/x#y", "http://hooks.nabu.casa/x", "https://hooks.nabu.casa/a/b", "https://hooks.nabu.casa/", "ftp://ha.lan/api/webhook/x", "http://u:p@ha.lan/api/webhook/x", "ha.lan/api/webhook/x"] {
            assert!(!ok(Format::HomeAssistant, u), "{u}");
        }
        assert!(!ok(Format::HomeAssistant, &format!("http://ha.lan/api/webhook/{}", "x".repeat(MAX_URL))));
    }

    #[test]
    fn checked() {
        let url = Secret("http://ha.lan:8123/api/webhook/s3cret".into());
        let s = Settings { enabled: true, url, ..Settings::default() };
        assert!(s.check().is_ok() && Settings::default().check().is_ok());
        assert_eq!(s.host(), "ha.lan:8123");
        assert!(!format!("{s:?}").contains("s3cret"));
        // The format changed, the address kept: refused
        assert!(Settings { format: Format::Slack, ..s.clone() }.check().is_err());
        assert!(Settings { url: Secret::default(), ..s.clone() }.check().is_err());
        assert!(Settings { minutes: 16, ..s.clone() }.check().is_err() && Settings { repeat: 4, ..s.clone() }.check().is_err());
        assert!(Settings { channel: "#cercle-sécurité".into(), ..s.clone() }.check().is_ok() && Settings { channel: "#a b".into(), ..s.clone() }.check().is_err());
        // Certificates alone are enough
        let none = Settings { thresholds: Thresholds { refused: 0, address: 0, bans: 0, traffic: 0 }, ..s };
        assert!(none.check().is_ok() && Settings { certs: false, ..none.clone() }.check().is_err());
        assert!(Settings { certs: false, down: true, ..none }.check().is_ok());
        // Saved by 1.11.0: the certificates come with the update, the outages are asked for
        let old: Settings = serde_json::from_str(r#"{ "enabled": false, "minutes": 7 }"#).unwrap();
        assert!(old.certs && !old.down && !old.nolocal && old.channel.is_empty() && old.minutes == 7);
    }
}
