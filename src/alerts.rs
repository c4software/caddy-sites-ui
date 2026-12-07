//! Alerts sent to Telegram and/or a webhook (Home Assistant or any JSON
//! receiver): a target that stopped answering (and when it answers again),
//! a burst of server errors on a site, a burst of refused requests, and a
//! certificate close to expiry. Checked every minute; each problem is sent
//! once when it starts, a burst again after an hour at the earliest.
//! Where to send comes from the environment (secrets stay out of the
//! settings file); what to send is set on the settings page.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

/// Same burst sent again after
const COOLDOWN: i64 = 3600;
/// Certificate alert sent again after
const CERT_COOLDOWN: i64 = 86400;
/// Alerts kept for the settings page
const KEPT: usize = 30;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AlertSettings {
    /// Target down for this many minutes (0: off)
    pub down_minutes: u64,
    /// Server errors of a site within 5 minutes (0: off)
    pub errors_5min: u64,
    /// Refused requests, all sites, within 5 minutes (0: off)
    pub refused_5min: u64,
    /// Certificates expiring or expired
    pub certs: bool,
}

impl Default for AlertSettings {
    fn default() -> Self {
        AlertSettings { down_minutes: 3, errors_5min: 25, refused_5min: 500, certs: true }
    }
}

impl AlertSettings {
    pub fn check(&self) -> Result<(), String> {
        if self.down_minutes > 1440 || self.errors_5min > 1_000_000 || self.refused_5min > 1_000_000 {
            return Err("seuil d'alerte trop grand".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Channels {
    pub webhook: Option<String>,
    pub telegram: Option<(String, String)>,
}

impl Channels {
    pub fn from_env() -> Channels {
        let var = |n: &str| std::env::var(n).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        Channels {
            webhook: var("ALERT_WEBHOOK_URL").filter(|u| u.starts_with("http://") || u.starts_with("https://")),
            telegram: var("ALERT_TELEGRAM_TOKEN").zip(var("ALERT_TELEGRAM_CHAT")),
        }
    }
    /// No channel: alerts off
    pub fn none() -> Channels {
        Channels { webhook: None, telegram: None }
    }
    pub fn any(&self) -> bool {
        self.count() > 0
    }
    pub fn count(&self) -> usize {
        usize::from(self.webhook.is_some()) + usize::from(self.telegram.is_some())
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Alert {
    /// down, up, errors, refused, cert, test
    pub kind: &'static str,
    /// Site, target or certificate concerned
    pub subject: String,
    pub message: String,
    pub ts: i64,
    /// Where it could not be sent
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    /// Problem key it was recorded under (forgotten when it could not be sent)
    #[serde(skip)]
    pub key: String,
}

/// What the checks see, gathered by the caller
#[derive(Default)]
pub struct Snapshot {
    /// Targets that do not answer: (target, sites, since, error)
    pub down: Vec<(String, Vec<String>, i64, String)>,
    /// Targets of enabled sites that answer
    pub up: Vec<String>,
    /// Server errors per site over the last 5 minutes
    pub errors: Vec<(String, u64)>,
    /// Refused requests, all sites, over the last 5 minutes
    pub refused: u64,
    /// Certificates expiring or expired: (first name, state, not_after)
    pub certs: Vec<(String, String, i64)>,
}

#[derive(Default)]
pub struct Alerts {
    /// Problem key → when it was last sent; a target down stays until it answers
    active: Mutex<HashMap<String, i64>>,
    pub recent: Mutex<VecDeque<Alert>>,
}

fn date(ts: i64) -> String {
    // Days from the epoch to a calendar date (UTC)
    let days = ts.div_euclid(86400);
    let (z, era) = { let z = days + 719468; (z, z.div_euclid(146097)) };
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{d:02}/{m:02}/{y}")
}

impl Alerts {
    /// Alerts due now, and the problems over; marks them sent
    pub fn evaluate(&self, s: &Snapshot, cfg: &AlertSettings, now: i64) -> Vec<Alert> {
        let mut out = Vec::new();
        let mut active = self.active.lock().unwrap();
        let mut alert = |kind, key: String, subject: String, message: String| out.push(Alert { kind, subject, message, ts: now, failed: vec![], key });

        if cfg.down_minutes > 0 {
            for (target, sites, since, error) in &s.down {
                let key = format!("down:{target}");
                if now - since >= cfg.down_minutes as i64 * 60 && !active.contains_key(&key) {
                    active.insert(key.clone(), now);
                    alert("down", key, target.clone(), format!("🔴 {target} ne répond plus ({error}) depuis {} min · sites : {}", (now - since) / 60, sites.join(", ")));
                }
            }
        }
        // Targets that answer again; those no longer checked (site disabled,
        // target changed) or alerts turned off are forgotten without a word
        let over: Vec<String> = active.keys().filter(|k| k.starts_with("down:") && !s.down.iter().any(|d| k[5..] == d.0)).cloned().collect();
        for k in over {
            active.remove(&k);
            let target = k[5..].to_string();
            if cfg.down_minutes > 0 && s.up.contains(&target) {
                alert("up", String::new(), target.clone(), format!("🟢 {target} répond de nouveau"));
            }
        }

        let mut burst = |key: String, cooldown: i64| -> bool {
            match active.get(&key) {
                Some(t) if now - t < cooldown => false,
                _ => {
                    active.insert(key, now);
                    true
                }
            }
        };
        if cfg.errors_5min > 0 {
            for (site, n) in s.errors.iter().filter(|(_, n)| *n >= cfg.errors_5min) {
                let key = format!("errors:{site}");
                if burst(key.clone(), COOLDOWN) {
                    alert("errors", key, site.clone(), format!("🟠 {site} : {n} erreurs serveur (5xx) en 5 minutes"));
                }
            }
        }
        if cfg.refused_5min > 0 && s.refused >= cfg.refused_5min && burst("refused".into(), COOLDOWN) {
            alert("refused", "refused".into(), String::new(), format!("🛡️ {} requêtes refusées par Caddy en 5 minutes", s.refused));
        }
        if cfg.certs {
            for (name, state, until) in &s.certs {
                // By state: expiring, then expired, each said once a day
                let key = format!("cert:{name}:{state}");
                if burst(key.clone(), CERT_COOLDOWN) {
                    let what = if state == "expired" { "a expiré" } else { "expire bientôt" };
                    alert("cert", key, name.clone(), format!("📜 Le certificat de {name} {what} ({})", date(*until)));
                }
            }
        }
        out
    }

    /// An alert sent nowhere: tried again at the next check
    pub fn forget(&self, key: &str) {
        if !key.is_empty() {
            self.active.lock().unwrap().remove(key);
        }
    }

    pub fn remember(&self, a: Alert) {
        let mut r = self.recent.lock().unwrap();
        if r.len() >= KEPT {
            r.pop_back();
        }
        r.push_front(a);
    }
}

/// Sends an alert everywhere configured; returns where it failed (blocking)
pub fn send(ch: &Channels, a: &Alert) -> Vec<String> {
    let mut failed = Vec::new();
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
    if let Some(url) = &ch.webhook {
        let body = json!({ "title": "Caddy", "kind": a.kind, "subject": a.subject, "message": a.message, "ts": a.ts });
        if let Err(e) = agent.post(url).set("content-type", "application/json").send_string(&body.to_string()) {
            failed.push(format!("webhook : {}", short_error(&e)));
        }
    }
    if let Some((token, chat)) = &ch.telegram {
        let body = json!({ "chat_id": chat, "text": a.message, "disable_web_page_preview": true });
        let url = format!("https://api.telegram.org/bot{token}/sendMessage");
        if let Err(e) = agent.post(&url).set("content-type", "application/json").send_string(&body.to_string()) {
            failed.push(format!("Telegram : {}", short_error(&e)));
        }
    }
    failed
}

/// The error without the URL (it holds the Telegram token)
fn short_error(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, _) => format!("réponse {code}"),
        ureq::Error::Transport(t) => t.kind().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn down_then_up() {
        let a = Alerts::default();
        let cfg = AlertSettings::default();
        let mut s = Snapshot { down: vec![("nas:5001".into(), vec!["nas".into()], 1000, "refusée".into())], ..Default::default() };
        // Down for 1 minute: not yet
        assert!(a.evaluate(&s, &cfg, 1060).is_empty());
        let sent = a.evaluate(&s, &cfg, 1200);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].kind, "down");
        assert!(sent[0].message.contains("nas:5001") && sent[0].message.contains("3 min"));
        // Once only
        assert!(a.evaluate(&s, &cfg, 1300).is_empty());
        s.down.clear();
        s.up = vec!["nas:5001".into()];
        let back = a.evaluate(&s, &cfg, 1400);
        assert_eq!(back.iter().map(|x| x.kind).collect::<Vec<_>>(), ["up"]);
        assert!(a.evaluate(&s, &cfg, 1500).is_empty());
    }

    #[test]
    fn gone_is_not_up() {
        let a = Alerts::default();
        let cfg = AlertSettings::default();
        let down = Snapshot { down: vec![("nas:5001".into(), vec!["nas".into()], 1000, "refusée".into())], ..Default::default() };
        assert_eq!(a.evaluate(&down, &cfg, 2000).len(), 1);
        // Site disabled: the target is no longer checked, nothing said
        assert!(a.evaluate(&Snapshot::default(), &cfg, 2100).is_empty());
        // Not sent: forgotten, so sent again next time
        let b = Alerts::default();
        let sent = b.evaluate(&down, &cfg, 2000);
        b.forget(&sent[0].key);
        assert_eq!(b.evaluate(&down, &cfg, 2060).len(), 1);
    }

    #[test]
    fn bursts_wait_an_hour() {
        let a = Alerts::default();
        let cfg = AlertSettings { errors_5min: 10, refused_5min: 100, ..Default::default() };
        let s = Snapshot { errors: vec![("cloud".into(), 12), ("git".into(), 3)], refused: 150, ..Default::default() };
        let sent = a.evaluate(&s, &cfg, 10_000);
        assert_eq!(sent.iter().map(|x| x.kind).collect::<Vec<_>>(), ["errors", "refused"]);
        assert!(a.evaluate(&s, &cfg, 10_000 + 600).is_empty());
        assert_eq!(a.evaluate(&s, &cfg, 10_000 + COOLDOWN).len(), 2);
        // Off
        let off = AlertSettings { errors_5min: 0, refused_5min: 0, ..Default::default() };
        assert!(Alerts::default().evaluate(&s, &off, 0).is_empty());
    }

    #[test]
    fn certificates() {
        let a = Alerts::default();
        let s = Snapshot { certs: vec![("app.example.com".into(), "expiring".into(), 1_796_688_000)], ..Default::default() };
        let sent = a.evaluate(&s, &AlertSettings::default(), 0);
        assert!(sent[0].message.contains("expire bientôt") && sent[0].message.contains("/2026"), "{}", sent[0].message);
        assert!(a.evaluate(&s, &AlertSettings::default(), 3600).is_empty());
        // Expired a few hours later: said at once
        let gone = Snapshot { certs: vec![("app.example.com".into(), "expired".into(), 1_796_688_000)], ..Default::default() };
        assert!(a.evaluate(&gone, &AlertSettings::default(), 7200)[0].message.contains("a expiré"));
        assert_eq!(date(0), "01/01/1970");
        assert_eq!(date(1_709_164_800), "29/02/2024");
    }
}
