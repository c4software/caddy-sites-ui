//! `CrowdSec`'s `AppSec` alerts (`kind=waf`), as the page shows them: the
//! request refused (or only seen), its rule, never what matched.
//!
//! An alert carries fragments of the request in its events (`data`: values
//! of headers, arguments, bodies; secrets were seen there). Only named fields
//! are read here, and the path loses its query string: nothing else leaves.

pub mod hub;

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Longest path kept
const MAX_PATH: usize = 200;
/// Longest host, rule or zone name kept
const MAX_NAME: usize = 120;
/// Zones shown by name (Coraza's variables, `CrowdSec`'s `AppSec` zones);
/// any other is shown as `OTHER`: a zone is followed by the name of what
/// matched (an argument, a header), which may itself say too much
const ZONES: [&str; 40] = [
    "ARGS", "ARGS_GET", "ARGS_POST", "ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES", "BODY_ARGS", "BODY_ARGS_NAMES",
    "HEADERS", "HEADERS_NAMES", "REQUEST_HEADERS", "REQUEST_HEADERS_NAMES", "COOKIES", "COOKIES_NAMES", "REQUEST_COOKIES",
    "REQUEST_COOKIES_NAMES", "METHOD", "REQUEST_METHOD", "PROTOCOL", "REQUEST_PROTOCOL", "URI", "URI_FULL", "REQUEST_URI",
    "REQUEST_URI_RAW", "REQUEST_LINE", "REQUEST_FILENAME", "REQUEST_BASENAME", "QUERY_STRING", "RAW_BODY", "REQUEST_BODY",
    "FILES", "FILES_NAMES", "FILENAMES", "XML", "JSON", "MULTIPART_PART_HEADERS", "REQBODY_ERROR", "REQUEST_BODY_LENGTH",
    "REMOTE_ADDR", "TX",
];

/// One request seen by `AppSec`
#[derive(Serialize, Debug, PartialEq)]
pub struct WafBlock {
    /// The alert's id in `CrowdSec`
    pub id: i64,
    /// When (RFC 3339 or `CrowdSec`'s own form)
    pub at: String,
    pub ip: String,
    pub country: String,
    /// The rules that matched (out of band: several)
    pub rules: Vec<String>,
    pub host: String,
    /// Without its query string
    pub path: String,
    pub method: String,
    /// Where it matched (`REQUEST_FILENAME`, `ARGS`…), names only
    pub zones: Vec<String>,
    /// Refused (in band); false: only seen (out of band, no answer changed)
    pub inband: bool,
}

/// How many requests a rule matched in the alerts read
#[derive(Serialize, Debug, PartialEq)]
pub struct RuleCount {
    pub rule: String,
    pub count: usize,
    pub inband: bool,
}

/// `AppSec` alerts as the LAPI lists them; others are left out
pub fn waf_blocks_of(v: &Value) -> Vec<WafBlock> {
    v.as_array().into_iter().flatten().filter(|a| a["kind"] == "waf").map(block_of).collect()
}

fn block_of(a: &Value) -> WafBlock {
    let text = |x: &Value| x.as_str().unwrap_or_default().to_string();
    let events: Vec<&Value> = a["events"].as_array().into_iter().flatten().collect();
    let mut rules: Vec<String> = Vec::new();
    for e in &events {
        if let Some(r) = event_meta(e, "rule_name") {
            let r = short(r, MAX_NAME);
            if !r.is_empty() && !rules.contains(&r) {
                rules.push(r);
            }
        }
    }
    let scenario = text(&a["scenario"]);
    // In band, the scenario is the rule; out of band, a score (« anomaly score… »)
    if rules.is_empty() && scenario.contains('/') {
        rules.push(short(&scenario, MAX_NAME));
    }
    let first = |k: &str| events.iter().find_map(|e| event_meta(e, k)).map(str::to_string);
    let uri = first("uri").or_else(|| alert_meta(a, "target_uri")).unwrap_or_default();
    let mut zones: Vec<String> = Vec::new();
    for e in &events {
        for z in event_meta(e, "matched_zones").unwrap_or_default().split(',') {
            let z = zone_name(z);
            if !z.is_empty() && !zones.contains(&z) {
                zones.push(z);
            }
        }
    }
    WafBlock {
        id: a["id"].as_i64().unwrap_or(0),
        at: short(&text(&a["start_at"]), 40),
        ip: short(&text(&a["source"]["value"]), 64),
        country: short(&text(&a["source"]["cn"]), 4),
        rules,
        host: short(&first("target_fqdn").unwrap_or_default(), MAX_NAME),
        path: clean_path(&uri),
        method: short(&alert_meta(a, "method").unwrap_or_default(), 12),
        zones,
        inband: refused(a),
    }
}

/// An `AppSec` alert whose request was refused (in band), not only seen
fn refused(a: &Value) -> bool {
    a["kind"] == "waf" && a["message"].as_str().is_some_and(|m| m.starts_with("WAF block"))
}

/// Requests per rule, the most first
pub fn rule_counts(blocks: &[WafBlock]) -> Vec<RuleCount> {
    let mut by: BTreeMap<(&str, bool), usize> = BTreeMap::new();
    for b in blocks {
        for r in &b.rules {
            *by.entry((r.as_str(), b.inband)).or_default() += 1;
        }
    }
    let mut out: Vec<RuleCount> = by.into_iter().map(|((rule, inband), count)| RuleCount { rule: rule.to_string(), count, inband }).collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.rule.cmp(&b.rule)));
    out
}

/// Events shown at most in an alert's detail
pub const MAX_EVENTS: usize = 50;

/// One alert of `CrowdSec` (a ban's, or `AppSec`'s), as the page details it
#[derive(Serialize, Debug, PartialEq)]
pub struct AlertDetail {
    pub id: i64,
    /// crowdsec (a scenario fired), waf (`AppSec`), manual…
    pub kind: String,
    /// The scenario, or the rule (in band)
    pub scenario: String,
    /// `AppSec` alert: refused (in band); false: only seen
    pub inband: bool,
    pub version: String,
    pub ip: String,
    pub country: String,
    pub start: String,
    pub stop: String,
    /// Events that made it fire, as `CrowdSec` counted them
    pub events_count: i64,
    /// The scenario's bucket: how many events it takes, and how fast they leak
    pub capacity: Option<i64>,
    pub leakspeed: String,
    /// `AppSec` rules behind it (an `AppSec` scenario, an `AppSec` alert)
    pub rules: Vec<String>,
    /// The first `MAX_EVENTS` of them
    pub events: Vec<AlertEvent>,
}

/// One request (or line) behind an alert
#[derive(Serialize, Debug, PartialEq)]
pub struct AlertEvent {
    pub at: String,
    pub method: String,
    pub host: String,
    /// Without its query string
    pub path: String,
    pub status: String,
    pub rules: Vec<String>,
    pub zones: Vec<String>,
}

/// An alert as `GET /v1/alerts/{id}` gives it, only named fields kept
pub fn alert_detail_of(a: &Value) -> AlertDetail {
    let text = |x: &Value| x.as_str().unwrap_or_default().to_string();
    let method = alert_meta(a, "method").unwrap_or_default();
    let events: Vec<AlertEvent> = a["events"].as_array().into_iter().flatten().take(MAX_EVENTS).map(|e| event_of(e, a, &method)).collect();
    let mut rules: Vec<String> = Vec::new();
    for r in events.iter().flat_map(|e| e.rules.iter()) {
        if !rules.contains(r) {
            rules.push(r.clone());
        }
    }
    AlertDetail {
        id: a["id"].as_i64().unwrap_or(0),
        kind: short(&text(&a["kind"]), 20),
        scenario: short(&text(&a["scenario"]), MAX_NAME),
        inband: refused(a),
        version: short(&text(&a["scenario_version"]), 20),
        ip: short(&text(&a["source"]["value"]), 64),
        country: short(&text(&a["source"]["cn"]), 4),
        start: short(&text(&a["start_at"]), 40),
        stop: short(&text(&a["stop_at"]), 40),
        events_count: a["events_count"].as_i64().unwrap_or(0),
        capacity: a["capacity"].as_i64().filter(|c| *c > 0),
        leakspeed: short(&text(&a["leakspeed"]), 20),
        rules,
        events,
    }
}

fn event_of(e: &Value, a: &Value, method: &str) -> AlertEvent {
    let m = |k: &str| event_meta(e, k).unwrap_or_default();
    let either = |x: &str, y: &str| if m(x).is_empty() { m(y) } else { m(x) };
    let at = if m("timestamp").is_empty() { e["timestamp"].as_str().unwrap_or_default() } else { m("timestamp") };
    let path = ["http_path", "target_uri", "uri"].iter().map(|k| m(k)).find(|p| !p.is_empty()).unwrap_or_default();
    let rule = short(m("rule_name"), MAX_NAME);
    let zones = m("matched_zones").split(',').map(zone_name).filter(|z| !z.is_empty()).fold(Vec::new(), |mut v, z| {
        if !v.contains(&z) {
            v.push(z);
        }
        v
    });
    // An AppSec alert keeps its method in the alert's meta
    let verb = if m("http_verb").is_empty() && a["kind"] == "waf" { method } else { m("http_verb") };
    AlertEvent {
        at: short(at, 40),
        method: short(verb, 12),
        host: short(either("target_fqdn", "target_host"), MAX_NAME),
        path: clean_path(path),
        status: short(m("http_status"), 4),
        rules: if rule.is_empty() { vec![] } else { vec![rule] },
        zones,
    }
}

/// A value of an event's meta (plain strings)
fn event_meta<'a>(e: &'a Value, key: &str) -> Option<&'a str> {
    e["meta"].as_array()?.iter().find(|m| m["key"] == key)?["value"].as_str()
}

/// The first value of an alert's meta (each a JSON list in a string)
fn alert_meta(a: &Value, key: &str) -> Option<String> {
    let raw = a["meta"].as_array()?.iter().find(|m| m["key"] == key)?["value"].as_str()?;
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Array(l)) => l.first().and_then(Value::as_str).map(str::to_string),
        // A list cut short: nothing sure to read
        _ if raw.starts_with('[') => None,
        _ => Some(raw.to_string()),
    }
}

/// A path without its query string or fragment, cut to `MAX_PATH`
pub fn clean_path(uri: &str) -> String {
    let p = uri.split(['?', '#']).next().unwrap_or_default();
    short(p, MAX_PATH)
}

/// The zone alone (`ARGS_GET:token` names an argument, left out), when it
/// is a known one; `OTHER` else, '' for nothing
fn zone_name(z: &str) -> String {
    let z = z.trim();
    let head: String = z.chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
    if z.is_empty() {
        String::new()
    } else if ZONES.contains(&head.as_str()) {
        head
    } else {
        "OTHER".into()
    }
}

/// At most `max` characters, control characters left out
fn short(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "s3cr3t-T0KEN-do-not-show";

    fn inband() -> Value {
        json!({
            "id": 3576, "kind": "waf", "scenario": "crowdsecurity/vpatch-env-access",
            "message": "WAF block: crowdsecurity/vpatch-env-access from 192.0.2.7 (172.19.0.12)",
            "start_at": "2026-12-15T20:14:43Z",
            "source": { "cn": "LT", "ip": "192.0.2.7", "scope": "Ip", "value": "192.0.2.7" },
            "meta": [
                { "key": "target_uri", "value": format!("[\"/.env?key={SECRET}\"]") },
                { "key": "method", "value": "[\"GET\"]" },
                { "key": "user_agent", "value": format!("[\"curl {SECRET}\"]") },
                { "key": "ja4h", "value": format!("[\"{SECRET}\"]") }
            ],
            "decisions": null,
            "events": [{ "timestamp": "2026-12-15 20:14:43 +0000 UTC", "meta": [
                { "key": "rule_name", "value": "crowdsecurity/vpatch-env-access" },
                { "key": "message", "value": format!("Detect access to .env files {SECRET}") },
                { "key": "uri", "value": format!("/.env?key={SECRET}") },
                { "key": "matched_zones", "value": format!("REQUEST_FILENAME,ARGS_GET:{SECRET},ARGS_GET:a,{SECRET},HEADERS[{SECRET}],args_get") },
                { "key": "data", "value": SECRET },
                { "key": "target_fqdn", "value": "app.example.com" }
            ] }]
        })
    }

    fn outofband() -> Value {
        json!({
            "id": 12, "kind": "waf", "scenario": "anomaly score out-of-band: anomaly: 10, ",
            "message": "WAF out-of-band match: anomaly score out-of-band: anomaly: 10,  from 192.0.2.8 (172.19.0.12)",
            "start_at": "2026-12-15T10:00:00Z",
            "source": { "cn": "FR", "value": "192.0.2.8" },
            "meta": [{ "key": "method", "value": "[\"POST\"]" }],
            "events": [
                { "meta": [{ "key": "rule_name", "value": "crowdsecurity/experimental-a" }, { "key": "uri", "value": "/api/graphql" }, { "key": "matched_zones", "value": "ARGS.query" }, { "key": "target_fqdn", "value": "git.example.com" }] },
                { "meta": [{ "key": "rule_name", "value": "crowdsecurity/experimental-b" }, { "key": "matched_zones", "value": "BODY_ARGS" }] },
                { "meta": [{ "key": "rule_name", "value": "crowdsecurity/experimental-a" }] }
            ]
        })
    }

    #[test]
    fn in_band() {
        let b = waf_blocks_of(&json!([inband(), { "kind": "crowdsec", "scenario": "crowdsecurity/http-probing" }]));
        assert_eq!(b.len(), 1);
        let b = &b[0];
        assert_eq!((b.id, b.ip.as_str(), b.country.as_str(), b.host.as_str(), b.path.as_str(), b.method.as_str()), (3576, "192.0.2.7", "LT", "app.example.com", "/.env", "GET"));
        assert_eq!((b.rules.clone(), b.zones.clone(), b.inband), (vec!["crowdsecurity/vpatch-env-access".to_string()], vec!["REQUEST_FILENAME".to_string(), "ARGS_GET".to_string(), "OTHER".to_string(), "HEADERS".to_string()], true));
    }

    #[test]
    fn out_of_band() {
        let b = &waf_blocks_of(&json!([outofband()]))[0];
        assert!(!b.inband);
        assert_eq!(b.rules, vec!["crowdsecurity/experimental-a", "crowdsecurity/experimental-b"]);
        assert_eq!((b.path.as_str(), b.host.as_str(), b.method.as_str()), ("/api/graphql", "git.example.com", "POST"));
        assert_eq!(b.zones, vec!["ARGS", "BODY_ARGS"]);
        let c = rule_counts(&waf_blocks_of(&json!([inband(), inband(), outofband()])));
        assert_eq!((c[0].rule.as_str(), c[0].count, c[0].inband), ("crowdsecurity/vpatch-env-access", 2, true));
        assert_eq!(c.len(), 3);
    }

    /// Nothing of the request beyond its path leaves: not `data`, not the
    /// query string, not the user agent, not the fingerprint, not argument names
    #[test]
    fn never_what_matched() {
        let out = serde_json::to_string(&waf_blocks_of(&json!([inband(), outofband()]))).unwrap();
        assert!(!out.contains(SECRET), "{out}");
        assert!(!out.contains("query"), "{out}");
    }

    #[test]
    fn paths() {
        assert_eq!(clean_path("/a/b?x=1#y"), "/a/b");
        assert_eq!(clean_path("/a#x?y"), "/a");
        assert_eq!(clean_path(&"/x".repeat(300)).chars().count(), MAX_PATH);
        assert_eq!(clean_path("/a\u{0}\nb"), "/ab");
        assert!(waf_blocks_of(&json!(null)).is_empty());
        let cut = json!([{ "kind": "waf", "meta": [{ "key": "target_uri", "value": "[\"/a?x=1" }, { "key": "method", "value": "GET" }] }]);
        let b = &waf_blocks_of(&cut)[0];
        assert_eq!((b.path.as_str(), b.method.as_str()), ("", "GET"));
    }

    #[test]
    fn detail_of_a_ban() {
        let ban = json!({
            "id": 41, "kind": "crowdsec", "scenario": "crowdsecurity/http-probing", "scenario_version": "0.4",
            "start_at": "2026-12-15T13:11:00Z", "stop_at": "2026-12-15T13:11:11Z", "events_count": 11,
            "capacity": 10, "leakspeed": "10s", "source": { "value": "192.0.2.7", "cn": "FR" },
            "events": [{ "timestamp": "2026-12-15T13:11:00Z", "meta": [
                { "key": "http_path", "value": format!("/wp-login.php?pwd={SECRET}") }, { "key": "http_verb", "value": "POST" },
                { "key": "http_status", "value": "404" }, { "key": "target_fqdn", "value": "app.example.com" },
                { "key": "http_user_agent", "value": SECRET }, { "key": "source_ip", "value": "192.0.2.7" }
            ] }]
        });
        let d = alert_detail_of(&ban);
        assert_eq!((d.id, d.scenario.as_str(), d.capacity, d.leakspeed.as_str(), d.events_count), (41, "crowdsecurity/http-probing", Some(10), "10s", 11));
        let e = &d.events[0];
        assert_eq!((e.method.as_str(), e.host.as_str(), e.path.as_str(), e.status.as_str()), ("POST", "app.example.com", "/wp-login.php", "404"));
        // An AppSec scenario: its rules, from each event
        let vp = json!({ "kind": "crowdsec", "scenario": "crowdsecurity/appsec-vpatch", "events": [
            { "meta": [{ "key": "rule_name", "value": "crowdsecurity/vpatch-env-access" }, { "key": "target_uri", "value": "/.env" }, { "key": "target_host", "value": "app.example.com" }] },
            { "meta": [{ "key": "rule_name", "value": "crowdsecurity/vpatch-git-config" }, { "key": "target_uri", "value": "/.git/config" }] },
            { "meta": [{ "key": "rule_name", "value": "crowdsecurity/vpatch-env-access" }] }
        ] });
        let d = alert_detail_of(&vp);
        assert_eq!(d.rules, vec!["crowdsecurity/vpatch-env-access", "crowdsecurity/vpatch-git-config"]);
        assert_eq!((d.events[0].host.as_str(), d.events[1].path.as_str(), d.capacity), ("app.example.com", "/.git/config", None));
        // An AppSec alert: the method from the alert, nothing of what matched
        let d = alert_detail_of(&inband());
        assert_eq!((d.events[0].method.as_str(), d.events[0].path.as_str(), d.inband), ("GET", "/.env", true));
        assert!(!alert_detail_of(&outofband()).inband);
        for v in [ban, vp, inband(), outofband()] {
            let out = serde_json::to_string(&alert_detail_of(&v)).unwrap();
            assert!(!out.contains(SECRET), "{out}");
        }
        let many = json!({ "events": (0..80).map(|_| json!({})).collect::<Vec<_>>() });
        assert_eq!(alert_detail_of(&many).events.len(), MAX_EVENTS);
    }
}
