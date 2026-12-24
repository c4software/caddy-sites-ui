//! Where the alerts go, for the page: the service and who receives, picked
//! from the address by their shape. The rest of it is a secret, and what does
//! not look as expected is left out.

use super::settings::{address, decoded};
use crate::config::Secret;
use crate::util::text::{cut, loggable};

const SLACK: &str = "hooks.slack.com";

/// « Telegram » and « -100123 », « Slack » and « #alertes »; empty: not said
pub fn destination(url: &Secret) -> (String, String) {
    let Ok(scheme) = address(url).map(str::to_ascii_lowercase) else { return Default::default() };
    let rest = url.0.split_once("://").map_or("", |x| x.1);
    let (place, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (first, path) = place.split_once('/').unwrap_or((place, ""));
    let targets = |good: fn(&str) -> bool| path.split(['/', ',']).map(decoded).filter(|t| good(t)).collect::<Vec<_>>().join(", ");
    let param = |name: &str| decoded(query).split(['&', ';', '?']).filter_map(|p| p.split_once('=')).find(|(n, _)| *n == name).map_or_default(|(_, v)| v.to_string());
    let (service, to) = match scheme.as_str() {
        "tgram" => ("Telegram".into(), targets(chat)),
        "slack" => ("Slack".into(), targets(channel)),
        "https" if first.eq_ignore_ascii_case(SLACK) => ("Slack".into(), String::new()),
        "json" | "jsons" if first.eq_ignore_ascii_case(SLACK) => ("Slack".into(), Some(param(":channel")).filter(|c| channel(c)).unwrap_or_default()),
        "json" | "jsons" => (if path.starts_with("api/webhook/") { "Home Assistant" } else { "Webhook" }.into(), host(first, &rest[first.len()..])),
        "mailto" | "mailtos" => ("Mail".into(), mail(place, query, &param("to"))),
        "https" => (host(first, &rest[first.len()..]), String::new()),
        other => (format!("{other}://…"), String::new()),
    };
    (service, cut(loggable(&to), 120))
}

/// `-100123`, `-100123:4` (a topic), `@name`
fn chat(t: &str) -> bool {
    let id = t.strip_prefix('-').unwrap_or(t);
    let name = t.strip_prefix('@').is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    name || (id.starts_with(|c: char| c.is_ascii_digit()) && id.len() <= 24 && id.chars().all(|c| c.is_ascii_digit() || c == ':'))
}

/// `#name`, `@who`, `+C0123ABCD` (an ID)
fn channel(t: &str) -> bool {
    t.strip_prefix(['#', '@', '+']).is_some_and(|n| n.len() <= 90 && word(n, "-_."))
}

fn word(t: &str, also: &str) -> bool {
    !t.is_empty() && t.chars().all(|c| c.is_alphanumeric() || also.contains(c))
}

/// `ha.lan:8123`, without the user; nothing when a password may be in it
fn host(first: &str, after: &str) -> String {
    let h = first.rsplit_once('@').map_or(first, |x| x.1);
    let (name, port) = h.split_once(':').unwrap_or((h, "0"));
    let good = !decoded(after).contains('@') && word(name, ".-_") && port.parse::<u16>().is_ok();
    if good { h.to_string() } else { String::new() }
}

/// The recipients, or the account itself when none is named
fn mail(place: &str, query: &str, to: &str) -> String {
    // (a domain has a dot: after « user:p@ss », the end of a password has none)
    let good = |t: &&str| t.split_once('@').is_some_and(|(user, at)| word(user, ".-_+") && word(at, ".-") && at.trim_matches('.').contains('.'));
    if !to.is_empty() {
        return to.split(',').map(str::trim).filter(good).collect::<Vec<_>>().join(", ");
    }
    // (a « @ » further on: a « ? » in the password cut it)
    let Some((user, end)) = place.rsplit_once('@').filter(|_| !decoded(query).contains('@')) else { return String::new() };
    let user = decoded(user.split(':').next().unwrap_or_default());
    let at = end.split([':', '/']).next().unwrap_or_default();
    let whole = if user.contains('@') { user } else { format!("{user}@{at}") };
    Some(whole).filter(|w| good(&w.as_str())).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_receives_and_no_secret() {
        for (url, service, to) in [
            ("tgram://123:s3cret/-100123", "Telegram", "-100123"),
            ("tgram://123:s3cret/-100123:4/@moi/?silent=yes", "Telegram", "-100123:4, @moi"),
            ("tgram://123:s3cret/s3cret", "Telegram", ""),
            ("slack://T/B/s3cret/#alertes", "Slack", "#alertes"),
            ("slack://T/B/s3cret/%23%C3%A9quipe/+C0123ABCD?footer=no", "Slack", "#équipe, +C0123ABCD"),
            ("slack://T/B/s3cret", "Slack", ""),
            ("https://hooks.slack.com/services/T/B/s3cret", "Slack", ""),
            ("jsons://hooks.slack.com/services/T/B/s3cret?:message=text&:channel=%23%C3%A9quipe", "Slack", "#équipe"),
            ("json://ha.lan:8123/api/webhook/s3cret", "Home Assistant", "ha.lan:8123"),
            ("jsons://u:s3cret@x.example/hook/s3cret", "Webhook", "x.example"),
            ("json://u:s3cret/@x.example/", "Webhook", ""),
            ("json://s3cret:12/a@x.example/", "Webhook", ""),
            ("json://moi:1234?5@x.example/", "Webhook", ""),
            ("https://moi:1234?5@x.example/", "", ""),
            ("mailto://moi:s3cret@example.com", "Mail", "moi@example.com"),
            ("mailto://moi:s3cret@example.com?to=a@example.com,b@example.com", "Mail", "a@example.com, b@example.com"),
            ("mailto://moi:s3?cret@example.com", "Mail", ""),
            ("mailto://moi:p@s3cret", "Mail", ""),
            ("mailto://moi@example.com:1234?s3cret%40smtp.example.com", "Mail", ""),
            ("json://moi:1234?5%40x.example/", "Webhook", ""),
            ("json://moi:1234/a%2540x.example/", "Webhook", ""),
            ("mailto://moi@example.com:1234?s3cret@smtp.example.com", "Mail", ""),
            ("mailto://moi:s3cret@smtp.example.com:587", "Mail", "moi@smtp.example.com"),
            ("mailto://moi%40example.com:s3cret@smtp.example.com", "Mail", "moi@example.com"),
            ("mailto://example.com?to=a@b.example;pass=s3cret", "Mail", "a@b.example"),
            ("mailto://example.com?to=a@b.example?pass=s3cret", "Mail", "a@b.example"),
            ("mailto://example.com?to=a@b.example%23s3cret,c@d.example", "Mail", "c@d.example"),
            ("jsons://hooks.slack.com/services/T/B/C?:channel=%23a;token=s3cret", "Slack", "#a"),
            ("jsons://hooks.slack.com/services/T/B/C?:channel=%23a=s3cret", "Slack", ""),
            ("https://discord.com/api/webhooks/1/s3cret", "discord.com", ""),
            ("ntfy://s3cret", "ntfy://…", ""),
            ("s3cret", "", ""),
        ] {
            assert_eq!(destination(&Secret(url.into())), (service.to_string(), to.to_string()), "{url}");
        }
    }
}
