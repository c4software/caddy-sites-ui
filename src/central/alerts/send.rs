//! The webhook: what is sent to Slack or Home Assistant, and sending it.
//! Its address never leaves here: neither in an error nor in the log.

use super::settings::Format;
use crate::config::Secret;
use serde_json::{json, Value};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Alert<'a> {
    pub title: &'a str,
    pub message: &'a str,
    pub server: &'a str,
    pub rules: &'a [&'a str],
    pub test: bool,
}

pub fn body(format: Format, channel: &str, a: &Alert) -> Value {
    match format {
        Format::Slack => {
            // Slack reads <…> as links and mentions
            let mut v = json!({ "text": a.message.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;") });
            if !channel.is_empty() {
                v["channel"] = json!(channel);
            }
            v
        }
        Format::HomeAssistant => json!({ "title": a.title, "message": a.message, "server": a.server, "rules": a.rules, "test": a.test, "ts": crate::util::time::now_secs() }),
    }
}

/// Sent, or why not
pub async fn post(url: &Secret, body: Value) -> Result<(), String> {
    let url = url.clone();
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new().redirects(0).timeout(TIMEOUT).build();
        reason(agent.post(&url.0).set("content-type", "application/json").send_string(&body.to_string()))
    })
    .await
    .unwrap_or_else(|_| Err("envoi interrompu".into()))
}

/// The status or the kind of failure only: the rest of the error holds the address
fn reason(r: Result<ureq::Response, ureq::Error>) -> Result<(), String> {
    match r {
        Ok(r) if (200..300).contains(&r.status()) => Ok(()),
        Ok(r) => Err(format!("redirection refusée (réponse {})", r.status())),
        Err(ureq::Error::Status(code @ (403 | 404 | 410), _)) => Err(format!("réponse {code} : webhook inconnu ou révoqué")),
        Err(ureq::Error::Status(code, _)) => Err(format!("réponse {code}")),
        Err(ureq::Error::Transport(t)) => Err(match t.kind() {
            ureq::ErrorKind::Dns => "nom d'hôte introuvable".into(),
            ureq::ErrorKind::ConnectionFailed => "connexion impossible".into(),
            ureq::ErrorKind::Io => "pas de réponse, ou connexion coupée".into(),
            k => format!("échec de l'envoi ({k})"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slack_text_and_channel() {
        let a = Alert { title: "t", message: "a & <!channel>", server: "s", rules: &["certs"], test: false };
        assert_eq!(body(Format::Slack, "", &a), json!({ "text": "a &amp; &lt;!channel&gt;" }));
        assert_eq!(body(Format::Slack, "#cercle-sécurité", &a)["channel"], json!("#cercle-sécurité"));
        // The channel is Slack's only
        let v = body(Format::HomeAssistant, "#x", &a);
        assert_eq!((&v["message"], &v["rules"], v.get("channel")), (&json!("a & <!channel>"), &json!(["certs"]), None));
    }
}
