//! Certificates Caddy fails to obtain or renew, from its own log (JSON
//! lines on its output, `tls.obtain` and `tls.renew`): the last error of
//! each name, cleared when the certificate is finally obtained.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Longest error kept (Caddy's wrap the authority's answer several times)
const MAX_ERROR: usize = 600;
/// A failure without a new attempt for this long is forgotten (Caddy gives up after 30 days)
const FORGET_AFTER: i64 = 31 * 86400;

/// A line of Caddy's log, the fields read. `ts` and `retrying_in` are
/// numbers with Caddy's default encoder, text with another `time_format` /
/// `duration_format`: read when numbers, the line kept either way
#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    logger: String,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    ts: serde_json::Value,
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    attempt: Option<u64>,
    #[serde(default)]
    retrying_in: serde_json::Value,
}

/// The time of any line (access log included), for where to read on from
#[derive(Deserialize)]
struct Ts {
    #[serde(default)]
    ts: serde_json::Value,
}

/// What a line says of a certificate
#[derive(Debug, PartialEq)]
pub enum Event {
    /// An attempt failed (`ts` when the line has it as a number); `retry`
    /// when Caddy says in how many seconds it tries again
    Failed { name: String, issuer: String, error: String, ts: Option<i64>, attempt: Option<u64>, retry_in: Option<i64> },
    /// `issuer`: Caddy's name for it (`local` for its own authority)
    Obtained { name: String, issuer: String, ts: Option<i64> },
}

#[allow(clippy::cast_possible_truncation)]
fn secs(v: &serde_json::Value) -> Option<i64> {
    v.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)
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
    match l.msg.as_str() {
        "certificate obtained successfully" | "certificate renewed successfully" => Some(Event::Obtained { name, issuer: l.issuer, ts: secs(&l.ts) }),
        "could not get certificate from issuer" | "will retry" => Some(Event::Failed { name, issuer: l.issuer, error: shorten(&redact(&l.error)), ts: secs(&l.ts), attempt: l.attempt, retry_in: secs(&l.retrying_in) }),
        _ => None,
    }
}

fn shorten(e: &str) -> String {
    match e.char_indices().nth(MAX_ERROR) {
        Some((i, _)) => format!("{}…", &e[..i]),
        None => e.to_string(),
    }
}

/// Values that may be secrets taken out of an error (a provider quoting its
/// request): what follows `token=`, `key=`, `Bearer `…
fn redact(e: &str) -> String {
    const MARKS: [&str; 16] = [
        "token=", "key=", "secret=", "password=", "signature=", "bearer ", "authorization: basic ", "api-key: ", "x-auth-key: ", "x-auth-token: ",
        "\"token\":", "\"api_key\":", "\"apikey\":", "\"key\":", "\"secret\":", "\"password\":",
    ];
    let lower = e.to_ascii_lowercase();
    let mut out = String::with_capacity(e.len());
    let mut i = 0;
    while i < e.len() {
        if let Some(m) = MARKS.iter().find(|m| lower[i..].starts_with(**m)) {
            out.push_str(&e[i..i + m.len()]);
            i += m.len();
            // Spaces before the value ("key": "…", X-Auth-Key:  …)
            while e.as_bytes().get(i) == Some(&b' ') {
                out.push(' ');
                i += 1;
            }
            // A quoted value: up to its closing quote
            let quote = e[i..].chars().next().filter(|c| *c == '"' || *c == '\'');
            let end = if let Some(q) = quote {
                out.push(q);
                i += 1;
                e[i..].find(q).map_or(e.len(), |n| i + n)
            } else {
                e[i..].find(|c: char| c.is_whitespace() || "&\"',;)".contains(c)).map_or(e.len(), |n| i + n)
            };
            if end > i {
                out.push_str("***");
            }
            i = end;
        } else {
            let c = e[i..].chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// The last failure of a name, still not obtained
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Failure {
    /// Name asked (`*.example.com` for a wildcard)
    pub name: String,
    /// Cause recognised in the error (`dns_zone`, `dns_auth`, `dns_provider`, `dns_propagation`, `dns`,
    /// `unreachable`, `challenge`, `rate_limit`, `caa`, `not_public`, `rejected`, `account`, `contact`, `ca_error`), else empty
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
    /// Issuer that failed (Caddy's name for it), when the line said
    pub issuer: String,
    /// A certificate from Caddy's own authority serves meanwhile (an
    /// `issuer internal` after the public one): browsers do not trust it
    pub fallback: bool,
}

/// Caddy's name for its own authority, as an issuer
pub const LOCAL: &str = "local";
/// A stand-in from Caddy's authority comes within seconds of the public failure
const STAND_IN_WITHIN: i64 = 600;

/// Failures by name
#[derive(Default)]
pub struct Failures(HashMap<String, Failure>);

impl Failures {
    /// `now`: the time of a line that does not give it as a number
    pub fn apply(&mut self, e: Event, now: i64) {
        match e {
            Event::Obtained { name, issuer, ts } => {
                // Caddy's own authority just after a public one failed (the
                // same attempt): the failure stands, a stand-in serves
                // meanwhile. Long after: the site is on Caddy's authority now
                let ts = ts.unwrap_or(now);
                match self.0.get_mut(&name) {
                    Some(f) if issuer == LOCAL && f.issuer != LOCAL && ts - f.last <= STAND_IN_WITHIN => f.fallback = true,
                    _ => {
                        self.0.remove(&name);
                    }
                }
            }
            Event::Failed { name, issuer, error, ts, attempt, retry_in } => {
                let ts = ts.unwrap_or(now);
                let retry = retry_in.map(|r| ts + r);
                let f = self.0.entry(name.clone()).or_insert_with(|| Failure { name, code: "", hint: String::new(), error: String::new(), since: ts, last: ts, attempts: 0, retry: None, issuer: String::new(), fallback: false });
                if !issuer.is_empty() {
                    f.issuer = issuer;
                }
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

    /// Reads the lines of a piece of log; the latest time given by a line
    pub fn read(&mut self, text: &str, now: i64) -> Option<i64> {
        let mut latest = None;
        for line in text.lines() {
            if let Some(ts) = line.contains("\"ts\":").then(|| serde_json::from_str::<Ts>(line.trim()).ok()).flatten().and_then(|v| secs(&v.ts)) {
                latest = latest.max(Some(ts));
            }
            if let Some(e) = event(line) {
                self.apply(e, now);
            }
        }
        latest
    }

    /// Takes out failures with no attempt for a month
    pub fn forget_old(&mut self, now: i64) {
        self.0.retain(|_, f| now - f.last < FORGET_AFTER);
    }

    /// The failure of this very name
    pub fn exact(&self, name: &str) -> Option<&Failure> {
        self.0.get(&name.to_ascii_lowercase())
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

/// The zone a DNS-01 failure names (`… for zone "example.com.": …`), from certmagic
fn zone_of(error: &str) -> &str {
    error.split("zone \"").nth(1).and_then(|r| r.split('"').next()).map_or("", |z| z.trim_end_matches('.'))
}

/// The cause of an error, when recognised: from certmagic's own messages
/// (Caddy's ACME library, whatever the DNS provider) and the problem types
/// every ACME authority uses (RFC 8555, `urn:ietf:params:acme:error:…`)
fn cause(error: &str) -> (&'static str, String) {
    let e = error.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| e.contains(w));
    let zone = zone_of(error);
    let in_zone = |text: &str| if zone.is_empty() { text.to_string() } else { format!("{text} {zone}") };

    // DNS-01: the provider's API, through certmagic's solver
    if e.contains("could not determine zone for domain") {
        return ("dns_zone", "Zone DNS du domaine introuvable (aucun serveur DNS ne la donne)".into());
    }
    if e.contains("adding temporary record for zone") {
        // What the provider's plugin said, after certmagic's words and before its (order=…) (ca=…)
        let said = e.split("adding temporary record for zone").nth(1).unwrap_or_default();
        let said = said.split(" (order=").next().unwrap_or_default();
        let has_said = |words: &[&str]| words.iter().any(|w| said.contains(w));
        // Credentials first: "token not found" is about them, not the zone
        if has_said(&["http 401", "http 403", " 401 ", " 403 ", "(401", "(403", "401:", "403:", "unauthorized", "unauthorised", "forbidden", "authentication", "invalid api", "invalid token", "invalid credentials", "invalid access", "access denied", "permission", "not authorized", "token not found", "credentials not found", "key not found"]) {
            return ("dns_auth", "Le fournisseur DNS refuse les identifiants : jeton invalide, expiré ou sans droit de modifier le DNS".into());
        }
        if has_said(&["expected 1 zone, got 0", "zone not found", "no zone", "could not find zone", "unknown zone", "zone does not exist", "no such zone", "not found"]) {
            return ("dns_zone", format!("{} : zone absente du compte ou identifiants limités à d'autres zones", in_zone("Le fournisseur DNS ne donne pas accès à la zone")));
        }
        return ("dns_provider", in_zone("Le fournisseur DNS n'a pas créé l'enregistrement de validation dans la zone"));
    }
    if has(&["timed out waiting for record to fully propagate", "checking dns propagation"]) {
        return ("dns_propagation", "L'enregistrement DNS de validation n'est pas visible à temps (propagation lente, ou serveurs DNS qui ne font pas autorité)".into());
    }
    if e.contains("does not qualify for a public certificate") {
        return ("not_public", "Nom non public : une autorité publique ne peut pas le certifier (autorité interne à utiliser)".into());
    }

    // The authority's answer
    let kind = e.split("urn:ietf:params:acme:error:").nth(1).map_or("", |r| r.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default());
    let hint = match kind {
        "ratelimited" => ("rate_limit", "Limite de l'autorité de certification atteinte : nouvel essai plus tard"),
        "caa" => ("caa", "Un enregistrement CAA du domaine interdit cette autorité"),
        "dns" => ("dns", "L'autorité ne trouve pas le domaine dans le DNS (enregistrement absent ou erroné)"),
        "connection" | "tls" => ("unreachable", "L'autorité n'a pas pu joindre ce serveur (ports 80/443 fermés, filtrés ou redirigés ailleurs)"),
        "unauthorized" | "incorrectresponse" if e.contains("txt record") || e.contains("_acme-challenge.") => ("dns_propagation", "L'autorité ne voit pas le bon enregistrement TXT de validation"),
        "unauthorized" | "incorrectresponse" => ("challenge", "La réponse de validation n'est pas celle attendue : un autre serveur ou un proxy répond pour ce domaine"),
        "rejectedidentifier" | "unsupportedidentifier" => ("rejected", "L'autorité refuse de certifier ce nom"),
        "externalaccountrequired" => ("account", "L'autorité exige un compte lié (EAB) non configuré"),
        "invalidcontact" | "unsupportedcontact" => ("contact", "L'adresse de contact est refusée par l'autorité (option email)"),
        "serverinternal" => ("ca_error", "Erreur de l'autorité de certification : nouvel essai plus tard"),
        _ => ("", ""),
    };
    (hint.0, hint.1.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAILED: &str = r#"{"level":"error","ts":1797788837.642424,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"*.files.example.com","issuer":"acme-v02.api.letsencrypt.org-directory","error":"[*.files.example.com] solving challenges: presenting for challenge: adding temporary record for zone \"example.com.\": expected 1 zone, got 0 for example.com. (order=https://x/order/1) (ca=https://x/directory)"}"#;
    const RETRY: &str = r#"{"level":"error","ts":1797788837.6424549,"logger":"tls.obtain","msg":"will retry","error":"[*.files.example.com] Obtain: wrapped","attempt":10,"retrying_in":1200,"elapsed":4814.8,"max_duration":2592000}"#;

    #[test]
    fn reads_a_failure_then_a_success() {
        let mut f = Failures::default();
        assert_eq!(f.read(&format!("not json\n{FAILED}\n{RETRY}\n{{\"logger\":\"http.log.access\",\"msg\":\"handled request\"}}\n"), 0), Some(1_797_788_837));
        let got = f.for_host("*.files.example.com").unwrap();
        assert_eq!(got.code, "dns_zone");
        assert!(got.hint.starts_with("Le fournisseur DNS ne donne pas accès à la zone example.com :"), "{}", got.hint);
        assert!(got.error.contains("expected 1 zone"), "the issuer's error, not the wrapped one");
        assert_eq!((got.attempts, got.since, got.retry), (10, 1_797_788_837, Some(1_797_788_837 + 1200)));
        // A host under the wildcard
        assert!(f.for_host("a.files.example.com").is_some());
        assert!(f.for_host("a.b.files.example.com").is_none());
        f.read(r#"{"level":"info","ts":1797790000,"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"*.files.example.com"}"#, 0);
        assert!(f.list().is_empty());
    }

    #[test]
    fn forgets_after_a_month() {
        let mut f = Failures::default();
        f.read(FAILED, 0);
        f.forget_old(1_797_788_837 + 86400);
        assert_eq!(f.list().len(), 1);
        f.forget_old(1_797_788_837 + 40 * 86400);
        assert!(f.list().is_empty());
    }

    #[test]
    fn stand_in_from_caddys_authority() {
        let mut f = Failures::default();
        let line = |msg: &str, issuer: &str| format!(r#"{{"ts":10,"logger":"tls.obtain","msg":"{msg}","identifier":"a.example.com","issuer":"{issuer}","error":"x"}}"#);
        f.read(&line("could not get certificate from issuer", "acme-v02.api.letsencrypt.org-directory"), 0);
        f.read(&line("certificate obtained successfully", "local"), 0);
        let got = f.for_host("a.example.com").unwrap();
        assert!(got.fallback, "still failing, served by Caddy's authority");
        // At renewal the public one is tried again: obtained at last
        f.read(&line("certificate obtained successfully", "acme-v02.api.letsencrypt.org-directory"), 0);
        assert!(f.list().is_empty());
        // Caddy's authority only (tls internal): nothing kept
        f.read(&line("certificate obtained successfully", "local"), 0);
        assert!(f.list().is_empty());
        // Moved to Caddy's authority alone: its next certificate, long after, clears it
        f.read(&line("could not get certificate from issuer", "acme-v02.api.letsencrypt.org-directory"), 0);
        f.read(&line("certificate obtained successfully", "local").replace("\"ts\":10", "\"ts\":90000"), 0);
        assert!(f.list().is_empty());
    }

    #[test]
    fn times_as_text() {
        let mut f = Failures::default();
        f.read(r#"{"ts":"2026-12-20T18:00:00Z","logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"a.example.com","error":"x","retrying_in":"20m0s"}"#, 1000);
        let got = f.for_host("a.example.com").unwrap();
        assert_eq!((got.since, got.retry), (1000, None));
    }

    #[test]
    fn secrets_taken_out() {
        assert_eq!(redact("GET https://api.example/x?token=abc123&zone=z: Authorization: Bearer xyz"), "GET https://api.example/x?token=***&zone=z: Authorization: Bearer ***");
        assert_eq!(redact("api_key=\"k k\" done é"), "api_key=\"***\" done é");
        assert_eq!(redact("token='t' x"), "token='***' x");
        assert_eq!(redact(r#"body {"api_key":"k1","zone":"z"} X-Auth-Key: k2"#), r#"body {"api_key":"***","zone":"z"} X-Auth-Key: ***"#);
        assert_eq!(redact(r#"{"api_key": "k1"} X-Auth-Key:  k2"#), r#"{"api_key": "***"} X-Auth-Key:  ***"#);
        assert_eq!(redact("secret=s3"), "secret=***");
    }

    #[test]
    fn causes() {
        let dns = |said: &str| cause(&format!("[a.example.com] solving challenges: presenting for challenge: adding temporary record for zone \"example.com.\": {said}")).0;
        // Whatever the provider: Cloudflare, OVH, Route 53, Gandi…
        assert_eq!(dns("expected 1 zone, got 0 for example.com"), "dns_zone");
        assert_eq!(dns("POST https://api.ovh.com/1.0/domain/zone/example.com/record: This service does not exist (404 Not Found)"), "dns_zone");
        assert_eq!(dns("Invalid API Token (10000)"), "dns_auth");
        assert_eq!(dns("AccessDenied: User is not authorized to perform route53:ChangeResourceRecordSets"), "dns_auth");
        assert_eq!(dns("HTTP 403: Forbidden"), "dns_auth");
        assert_eq!(dns("context deadline exceeded"), "dns_provider");
        assert_eq!(dns("API token not found"), "dns_auth");
        // Numbers of the order are not HTTP statuses
        assert_eq!(dns("i/o timeout (order=https://ca.example/acme/order/14031/40312) (ca=https://ca.example/dir)"), "dns_provider");
        assert!(cause("adding temporary record for zone \"example.com.\": x").1.contains("zone example.com"));
        assert_eq!(cause("timed out waiting for record to fully propagate; verify DNS provider configuration is correct - last error: <nil>").0, "dns_propagation");
        assert_eq!(cause("could not determine zone for domain \"_acme-challenge.a.example.com\": x").0, "dns_zone");
        assert_eq!(cause("subject 'nas.lan' does not qualify for a public certificate").0, "not_public");
        // RFC 8555 problems, whatever the authority
        assert_eq!(cause("HTTP 400 urn:ietf:params:acme:error:dns - DNS problem: NXDOMAIN looking up A for a.example.com").0, "dns");
        assert_eq!(cause("HTTP 400 urn:ietf:params:acme:error:connection - 192.0.2.1: Timeout during connect (likely firewall problem)").0, "unreachable");
        assert_eq!(cause("HTTP 429 urn:ietf:params:acme:error:rateLimited - too many certificates").0, "rate_limit");
        assert_eq!(cause("HTTP 403 urn:ietf:params:acme:error:unauthorized - Invalid response from http://a.example.com/.well-known/acme-challenge/x: 404").0, "challenge");
        assert_eq!(cause("HTTP 403 urn:ietf:params:acme:error:unauthorized - Incorrect TXT record \"x\" found at _acme-challenge.a.example.com").0, "dns_propagation");
        assert_eq!(cause("[txt.example.com] HTTP 403 urn:ietf:params:acme:error:unauthorized - Invalid response from http://txt.example.com/x: 404").0, "challenge");
        assert_eq!(cause("HTTP 403 urn:ietf:params:acme:error:caa - CAA record for example.com prevents issuance").0, "caa");
        assert_eq!(cause("something else"), ("", String::new()));
    }
}
