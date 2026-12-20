//! Certificates Caddy fails to obtain or renew, from its own log (JSON
//! lines on its output, `tls.obtain` and `tls.renew`): the last error of
//! each name, cleared when the certificate is finally obtained.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Longest error kept (Caddy's wrap the authority's answer several times)
const MAX_ERROR: usize = 600;
/// A failure without a new attempt for this long is forgotten (Caddy gives up after 30 days)
const FORGET_AFTER: i64 = 31 * 86400;

/// A line of Caddy's log, the fields read
#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    logger: String,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    ts: f64,
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    attempt: Option<u64>,
    #[serde(default)]
    retrying_in: Option<f64>,
}

/// What a line says of a certificate
#[derive(Debug, PartialEq)]
pub enum Event {
    /// An attempt failed; `retry` when Caddy says when it tries again
    Failed { name: String, error: String, ts: i64, attempt: Option<u64>, retry: Option<i64> },
    Obtained { name: String },
}

/// The event of a log line, if it is about obtaining a certificate
pub fn event(line: &str) -> Option<Event> {
    let line = line.trim();
    if !line.starts_with('{') || !line.contains("tls.") {
        return None;
    }
    let l: Line = serde_json::from_str(line).ok()?;
    if !matches!(l.logger.as_str(), "tls.obtain" | "tls.renew") {
        return None;
    }
    // "will retry" names it only at the start of its error: [name] Obtain: …
    let name = if l.identifier.is_empty() { l.error.strip_prefix('[').and_then(|r| r.split_once(']')).map_or("", |(n, _)| n) } else { &l.identifier };
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    let name = name.to_ascii_lowercase();
    #[allow(clippy::cast_possible_truncation)]
    let ts = l.ts as i64;
    match l.msg.as_str() {
        "certificate obtained successfully" | "certificate renewed successfully" => Some(Event::Obtained { name }),
        "could not get certificate from issuer" | "will retry" => {
            #[allow(clippy::cast_possible_truncation)]
            let retry = l.retrying_in.map(|s| ts + s as i64);
            Some(Event::Failed { name, error: shorten(&l.error), ts, attempt: l.attempt, retry })
        }
        _ => None,
    }
}

fn shorten(e: &str) -> String {
    match e.char_indices().nth(MAX_ERROR) {
        Some((i, _)) => format!("{}…", &e[..i]),
        None => e.to_string(),
    }
}

/// The last failure of a name, still not obtained
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Failure {
    /// Name asked (`*.example.com` for a wildcard)
    pub name: String,
    /// Cause recognised in the error (`dns_zone`, `dns_auth`, `dns`, `unreachable`, `rate_limit`, `caa`), else empty
    pub code: &'static str,
    /// The cause in a few words, in French; empty when not recognised
    pub hint: String,
    /// Caddy's error, as written
    pub error: String,
    /// First failure since it was last obtained
    pub since: i64,
    pub last: i64,
    pub attempts: u64,
    /// Next attempt, when Caddy said
    pub retry: Option<i64>,
}

/// Failures by name
#[derive(Default)]
pub struct Failures(HashMap<String, Failure>);

impl Failures {
    pub fn apply(&mut self, e: Event) {
        match e {
            Event::Obtained { name } => {
                self.0.remove(&name);
            }
            Event::Failed { name, error, ts, attempt, retry } => {
                let f = self.0.entry(name.clone()).or_insert_with(|| Failure { name, code: "", hint: String::new(), error: String::new(), since: ts, last: ts, attempts: 0, retry: None });
                f.last = f.last.max(ts);
                if let Some(n) = attempt {
                    f.attempts = f.attempts.max(n);
                } else if f.attempts == 0 {
                    f.attempts = 1;
                }
                if retry.is_some() {
                    f.retry = retry;
                }
                // "will retry" repeats the issuer's error, wrapped: the issuer's is kept when there is one
                if f.error.is_empty() || attempt.is_none() {
                    let (code, hint) = cause(&error);
                    f.code = code;
                    f.hint = hint;
                    f.error = error;
                }
            }
        }
    }

    /// Reads the lines of a piece of log
    pub fn read(&mut self, text: &str) {
        for e in text.lines().filter_map(event) {
            self.apply(e);
        }
    }

    /// Takes out failures with no attempt for a month
    pub fn forget_old(&mut self, now: i64) {
        self.0.retain(|_, f| now - f.last < FORGET_AFTER);
    }

    /// The failure of a host: its own name first, else a wildcard covering it
    pub fn for_host(&self, host: &str) -> Option<&Failure> {
        let host = host.to_ascii_lowercase();
        self.0.get(&host).or_else(|| self.0.values().filter(|f| crate::util::net::covers(&f.name, &host)).max_by_key(|f| f.last))
    }

    /// Every failure, by name
    pub fn list(&self) -> Vec<Failure> {
        let mut v: Vec<Failure> = self.0.values().cloned().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
}

/// The cause of an error from Caddy or the authority, when recognised
fn cause(error: &str) -> (&'static str, String) {
    let e = error.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| e.contains(w));
    if e.contains("expected 1 zone, got 0") {
        // ... adding temporary record for zone "example.com.": expected 1 zone, got 0 ...
        let zone = error.split("zone \"").nth(1).and_then(|r| r.split('"').next()).map_or("", |z| z.trim_end_matches('.'));
        let hint = if zone.is_empty() { "Le jeton DNS n'a pas accès à la zone du domaine".to_string() } else { format!("Le jeton DNS n'a pas accès à la zone {zone}") };
        return ("dns_zone", hint);
    }
    if has(&["invalid api token", "authentication error", "invalid access token", "invalid credentials", "unauthorized", "forbidden", "403"]) && has(&["presenting", "record", "dns", "zone"]) {
        return ("dns_auth", "Jeton DNS refusé par le fournisseur".into());
    }
    if has(&["ratelimited", "rate limit", "too many certificates", "too many failed authorizations"]) {
        return ("rate_limit", "Limite de l'autorité de certification atteinte : nouvel essai plus tard".into());
    }
    if has(&["caa record"]) {
        return ("caa", "Un enregistrement CAA du domaine interdit cette autorité".into());
    }
    if has(&["nxdomain", "no valid a records", "no valid ip addresses", "dns problem"]) {
        return ("dns", "Le domaine ne pointe pas (ou pas encore) vers ce serveur".into());
    }
    if has(&["timeout during connect", "connection refused", "connection reset", "fetching http://", "invalid response from"]) {
        return ("unreachable", "L'autorité n'a pas pu joindre ce serveur (ports 80/443)".into());
    }
    ("", String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAILED: &str = r#"{"level":"error","ts":1797788837.642424,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"*.artifacts.playmoweb.com","issuer":"acme-v02.api.letsencrypt.org-directory","error":"[*.artifacts.playmoweb.com] solving challenges: presenting for challenge: adding temporary record for zone \"playmoweb.com.\": expected 1 zone, got 0 for playmoweb.com. (order=https://x/order/1) (ca=https://x/directory)"}"#;
    const RETRY: &str = r#"{"level":"error","ts":1797788837.6424549,"logger":"tls.obtain","msg":"will retry","error":"[*.artifacts.playmoweb.com] Obtain: wrapped","attempt":10,"retrying_in":1200,"elapsed":4814.8,"max_duration":2592000}"#;

    #[test]
    fn reads_a_failure_then_a_success() {
        let mut f = Failures::default();
        f.read(&format!("not json\n{FAILED}\n{RETRY}\n{{\"logger\":\"http.log.access\",\"msg\":\"handled request\"}}\n"));
        let got = f.for_host("*.artifacts.playmoweb.com").unwrap();
        assert_eq!(got.code, "dns_zone");
        assert_eq!(got.hint, "Le jeton DNS n'a pas accès à la zone playmoweb.com");
        assert!(got.error.contains("expected 1 zone"), "the issuer's error, not the wrapped one");
        assert_eq!((got.attempts, got.since, got.retry), (10, 1_797_788_837, Some(1_797_788_837 + 1200)));
        // A host under the wildcard
        assert!(f.for_host("a.artifacts.playmoweb.com").is_some());
        assert!(f.for_host("a.b.artifacts.playmoweb.com").is_none());
        f.read(r#"{"level":"info","ts":1797790000,"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"*.artifacts.playmoweb.com"}"#);
        assert!(f.list().is_empty());
    }

    #[test]
    fn forgets_after_a_month() {
        let mut f = Failures::default();
        f.read(FAILED);
        f.forget_old(1_797_788_837 + 86400);
        assert_eq!(f.list().len(), 1);
        f.forget_old(1_797_788_837 + 40 * 86400);
        assert!(f.list().is_empty());
    }

    #[test]
    fn causes() {
        assert_eq!(cause("solving challenges: presenting for challenge: could not create record: Invalid API Token (10000)").0, "dns_auth");
        assert_eq!(cause("urn:ietf:params:acme:error:dns - DNS problem: NXDOMAIN looking up A for a.example.com").0, "dns");
        assert_eq!(cause("urn:ietf:params:acme:error:connection - 1.2.3.4: Timeout during connect (likely firewall problem)").0, "unreachable");
        assert_eq!(cause("urn:ietf:params:acme:error:rateLimited - too many certificates").0, "rate_limit");
        assert_eq!(cause("something else"), ("", String::new()));
    }
}
