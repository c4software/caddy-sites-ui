//! `CrowdSec`'s local API (LAPI), as a machine: the bans the engine
//! decided, lifting them, and its allowlists (read only: the LAPI cannot
//! change them, `cscli allowlists` does). Optional: `CROWDSEC_MACHINE_ID` and
//! `CROWDSEC_MACHINE_PASSWORD`, a machine added with
//! `cscli machines add caddy-sites-ui --password …` on the `CrowdSec` side.
//! The bouncer in Caddy drops a lifted ban at its next pull.

pub mod hub;

use crate::config::LapiCfg;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);
/// A token is kept this long (the LAPI gives one for an hour)
const TOKEN_LIFE: i64 = 50 * 60;
/// Bans listed at most (alerts with an active decision, newest first)
const MAX_ALERTS: usize = 500;
/// Largest answer read: out-of-band alerts weigh up to ~50 kB each
const MAX_BODY: u64 = 32 << 20;

pub struct Lapi {
    cfg: LapiCfg,
    agent: ureq::Agent,
    /// Token and when it was given (seconds)
    token: Mutex<Option<(String, i64)>>,
}

/// An allowlist: addresses `CrowdSec` never decides on
#[derive(Serialize, Debug, PartialEq)]
pub struct Allowlist {
    pub name: String,
    pub description: String,
    /// Managed from the `CrowdSec` console
    pub console: bool,
    pub items: Vec<AllowItem>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct AllowItem {
    pub value: String,
    pub description: String,
    /// RFC 3339; empty when it never expires
    pub expires: String,
}

/// One active decision of the engine (or of cscli)
#[derive(Serialize, Debug, PartialEq)]
pub struct Ban {
    pub id: i64,
    /// The alert it came from (the one of `id`): its detail, `GET /api/crowdsec/alerts/{id}`
    pub alert_id: i64,
    /// Every decision on the address (an alert each time the scenario fired
    /// again): `id` is the one that lasts longest
    pub ids: Vec<i64>,
    /// Ip or Range
    pub scope: String,
    pub value: String,
    /// ban, captcha…
    pub kind: String,
    /// crowdsec, cscli, appsec…
    pub origin: String,
    pub scenario: String,
    /// Seconds left, when the LAPI says
    pub left: Option<i64>,
    pub country: String,
    pub as_name: String,
    /// When the alert came (RFC 3339)
    pub created: String,
}

impl Lapi {
    pub fn new(cfg: LapiCfg) -> Lapi {
        Lapi { cfg, agent: ureq::AgentBuilder::new().redirects(0).timeout(TIMEOUT).build(), token: Mutex::new(None) }
    }

    fn login(&self) -> Result<String, String> {
        let now = crate::util::time::now_secs();
        if let Some((t, at)) = self.token.lock().map_err(|e| e.to_string())?.clone() {
            if now - at < TOKEN_LIFE {
                return Ok(t);
            }
        }
        let body = json!({ "machine_id": self.cfg.machine, "password": self.cfg.password.0, "scenarios": [] });
        let r = self.agent.post(&format!("{}/v1/watchers/login", self.cfg.url)).set("Content-Type", "application/json").send_string(&body.to_string());
        let v = json_of(r)?;
        let t = v["token"].as_str().ok_or("réponse de connexion sans jeton")?.to_string();
        *self.token.lock().map_err(|e| e.to_string())? = Some((t.clone(), now));
        Ok(t)
    }

    /// A request with the token; logged in again once when it expired
    fn send(&self, method: &str, path: &str) -> Result<Result<ureq::Response, ureq::Error>, String> {
        for again in [false, true] {
            let token = self.login()?;
            let r = self.agent.request(method, &format!("{}{path}", self.cfg.url)).set("Authorization", &format!("Bearer {token}")).call();
            match r {
                Err(ureq::Error::Status(401, _)) if !again => {
                    if let Ok(mut t) = self.token.lock() {
                        *t = None;
                    }
                }
                r => return Ok(r),
            }
        }
        Err("connexion refusée par CrowdSec".into())
    }

    fn call(&self, method: &str, path: &str) -> Result<Value, String> {
        json_of(self.send(method, path)?)
    }

    /// Active decisions of this engine (the community lists left out: tens of thousands)
    pub fn bans(&self) -> Result<Vec<Ban>, String> {
        let v = self.call("GET", &format!("/v1/alerts?has_active_decision=true&include_capi=false&limit={MAX_ALERTS}"))?;
        Ok(bans_of(&v))
    }

    /// Addresses the engine banned lately: those of the alerts started within
    /// `minutes` (the LAPI filters on the start of an alert, not on its ban)
    pub fn recent_bans(&self, minutes: i64) -> Result<u64, String> {
        let v = self.call("GET", &format!("/v1/alerts?has_active_decision=true&include_capi=false&since={minutes}m&limit={MAX_ALERTS}"))?;
        Ok(engine_bans(&v))
    }

    /// Whether an address is banned now: by the engine or by hand (what the
    /// community lists ban is not asked: an alert of theirs has thousands)
    pub fn banned(&self, ip: &std::net::IpAddr) -> Result<bool, String> {
        let q: String = url::form_urlencoded::Serializer::new(String::new()).append_pair("ip", &ip.to_string()).finish();
        let v = self.call("GET", &format!("/v1/alerts?has_active_decision=true&include_capi=false&limit=20&{q}"))?;
        Ok(decisions_of(&v).iter().any(|b| b.kind == "ban"))
    }

    /// `AppSec` alerts of the last hours, newest first (as the LAPI gives
    /// them: `crate::domain::crowdsec` keeps what may be shown)
    pub fn waf(&self, hours: u32, limit: usize, ip: Option<&str>) -> Result<Value, String> {
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        q.append_pair("kind", "waf").append_pair("since", &format!("{hours}h")).append_pair("include_capi", "false").append_pair("limit", &limit.to_string());
        if let Some(ip) = ip {
            q.append_pair("scope", "ip").append_pair("value", ip);
        }
        self.call("GET", &format!("/v1/alerts?{}", q.finish()))
    }

    /// One alert, with its events (`None`: there is none of that id)
    pub fn alert(&self, id: i64) -> Result<Option<Value>, String> {
        match self.send("GET", &format!("/v1/alerts/{id}"))? {
            Err(ureq::Error::Status(404, _)) => Ok(None),
            // An empty answer reads as an empty list: not an alert
            r => json_of(r).map(|v| v.is_object().then_some(v)),
        }
    }

    pub fn allowlists(&self) -> Result<Vec<Allowlist>, String> {
        Ok(allowlists_of(&self.call("GET", "/v1/allowlists?with_content=true")?))
    }

    /// Lifts one decision; how many were taken out (none: it had ended)
    pub fn lift(&self, id: i64) -> Result<u64, String> {
        match self.send("DELETE", &format!("/v1/decisions/{id}"))? {
            Err(ureq::Error::Status(404, _)) => Ok(0),
            r => Ok(deleted(&json_of(r)?)),
        }
    }

    /// Lifts every decision on an address (or a range: those on it), whatever
    /// its origin, the community lists included; how many were taken out
    pub fn lift_ip(&self, ip: &str) -> Result<u64, String> {
        let key = if ip.contains('/') { "range" } else { "ip" };
        let q: String = url::form_urlencoded::Serializer::new(String::new()).append_pair(key, ip).finish();
        let v = self.call("DELETE", &format!("/v1/decisions?{q}"))?;
        Ok(deleted(&v))
    }
}

/// `{"nbDeleted": "3"}` (a string in the LAPI's answer)
fn deleted(v: &Value) -> u64 {
    match &v["nbDeleted"] {
        Value::String(s) => s.parse().unwrap_or(0),
        n => n.as_u64().unwrap_or(0),
    }
}

/// Allowlists as the LAPI gives them (a never-expiring item has the zero date)
pub fn allowlists_of(v: &Value) -> Vec<Allowlist> {
    let s = |x: &Value| x.as_str().unwrap_or_default().to_string();
    v.as_array()
        .into_iter()
        .flatten()
        .map(|l| Allowlist {
            name: s(&l["name"]),
            description: s(&l["description"]),
            console: l["console_managed"].as_bool().unwrap_or(false),
            items: l["items"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|i| {
                    let exp = s(&i["expiration"]);
                    AllowItem { value: s(&i["value"]), description: s(&i["description"]), expires: if exp.starts_with("0001-") { String::new() } else { exp } }
                })
                .collect(),
        })
        .collect()
}

/// Decisions of alerts as the LAPI lists them, one per address
pub fn bans_of(v: &Value) -> Vec<Ban> {
    one_per_address(decisions_of(v))
}

/// Addresses banned by the engine itself: neither by hand (cscli), nor from
/// a list imported or subscribed to (cscli-import, lists, CAPI, console)
fn engine_bans(v: &Value) -> u64 {
    let all = decisions_of(v);
    all.iter().filter(|b| b.kind == "ban" && b.origin == "crowdsec").map(|b| b.value.as_str()).collect::<std::collections::HashSet<_>>().len() as u64
}

fn decisions_of(v: &Value) -> Vec<Ban> {
    let mut out = Vec::new();
    for a in v.as_array().into_iter().flatten() {
        for d in a["decisions"].as_array().into_iter().flatten() {
            if d["simulated"].as_bool() == Some(true) {
                continue;
            }
            let left = d["duration"].as_str().and_then(go_duration);
            if left.is_some_and(|l| l <= 0) {
                continue;
            }
            out.push(Ban {
                id: d["id"].as_i64().unwrap_or(0),
                alert_id: a["id"].as_i64().unwrap_or(0),
                ids: vec![],
                scope: d["scope"].as_str().unwrap_or_default().to_string(),
                value: d["value"].as_str().unwrap_or_default().to_string(),
                kind: d["type"].as_str().unwrap_or_default().to_string(),
                origin: d["origin"].as_str().unwrap_or_default().to_string(),
                scenario: d["scenario"].as_str().or(a["scenario"].as_str()).unwrap_or_default().to_string(),
                left,
                country: a["source"]["cn"].as_str().unwrap_or_default().to_string(),
                as_name: a["source"]["as_name"].as_str().unwrap_or_default().to_string(),
                created: a["created_at"].as_str().unwrap_or_default().to_string(),
            });
        }
    }
    out
}

/// One entry per address and kind of decision: the one that lasts longest
/// (none: permanent), with the ids of all; in the order first seen
fn one_per_address(list: Vec<Ban>) -> Vec<Ban> {
    let mut out: Vec<Ban> = Vec::new();
    for mut b in list {
        let id = b.id;
        if let Some(o) = out.iter_mut().find(|o| o.scope == b.scope && o.value == b.value && o.kind == b.kind) {
            o.ids.push(id);
            if o.left.is_some_and(|l| b.left.is_none_or(|n| n > l)) {
                b.ids = std::mem::take(&mut o.ids);
                *o = b;
            }
        } else {
            b.ids = vec![id];
            out.push(b);
        }
    }
    out
}

/// Seconds of a Go duration (« 3h59m12.5s », « -2m »)
pub fn go_duration(s: &str) -> Option<i64> {
    let (neg, s) = s.strip_prefix('-').map_or((false, s), |r| (true, r));
    let mut total = 0f64;
    let mut num = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let mut unit = c.to_string();
        if (c == 'm' || c == 'u' || c == 'µ' || c == 'n') && chars.peek() == Some(&'s') {
            unit.push(chars.next()?);
        }
        let n: f64 = num.parse().ok()?;
        num.clear();
        total += n * match unit.as_str() {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" | "us" | "µs" | "ns" => 0.0,
            _ => return None,
        };
    }
    if !num.is_empty() {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let t = total.round() as i64;
    Some(if neg { -t } else { t })
}

fn json_of(r: Result<ureq::Response, ureq::Error>) -> Result<Value, String> {
    match r {
        Ok(r) => {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut std::io::Read::take(r.into_reader(), MAX_BODY + 1), &mut buf).map_err(|e| e.to_string())?;
            if buf.len() as u64 > MAX_BODY {
                return Err(format!("réponse de CrowdSec trop grosse (plus de {} Mo) : réduisez la période", MAX_BODY >> 20));
            }
            let s = String::from_utf8_lossy(&buf);
            if s.trim().is_empty() || s.trim() == "null" {
                return Ok(Value::Array(vec![]));
            }
            serde_json::from_str(&s).map_err(|e| format!("réponse illisible de CrowdSec : {e}"))
        }
        Err(ureq::Error::Status(code, r)) => {
            let body: String = r.into_string().unwrap_or_default().chars().take(200).collect();
            Err(format!("CrowdSec a répondu {code} {body}"))
        }
        Err(e) => Err(format!("CrowdSec injoignable : {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(go_duration("3h59m12.5s"), Some(14353));
        assert_eq!(go_duration("12m"), Some(720));
        assert_eq!(go_duration("-2m3s"), Some(-123));
        assert_eq!(go_duration("150ms"), Some(0));
        assert_eq!(go_duration("4x"), None);
        assert_eq!(go_duration("12"), None);
    }

    #[test]
    fn bans_of_the_engine() {
        let d = |value: &str, kind: &str, origin: &str| json!({ "decisions": [{ "id": 1, "scope": "Ip", "value": value, "type": kind, "origin": origin, "duration": "1h" }] });
        let v = json!([
            d("192.0.2.1", "ban", "crowdsec"), d("192.0.2.1", "ban", "crowdsec"), d("192.0.2.2", "ban", "crowdsec"),
            d("192.0.2.3", "captcha", "crowdsec"), d("192.0.2.4", "ban", "cscli"), d("192.0.2.5", "ban", "cscli-import"), d("192.0.2.6", "ban", "lists"),
        ]);
        assert_eq!(engine_bans(&v), 2);
        assert_eq!(engine_bans(&json!([])), 0);
    }

    #[test]
    fn alerts() {
        let v = json!([{
            "id": 3, "scenario": "crowdsecurity/http-probing", "created_at": "2026-12-10T23:23:33Z",
            "source": { "cn": "BR", "as_name": "EXAMPLE-AS" },
            "decisions": [
                { "id": 7, "scope": "Ip", "value": "192.0.2.7", "type": "ban", "origin": "crowdsec", "duration": "3h2m1s" },
                { "id": 8, "scope": "Ip", "value": "192.0.2.8", "type": "ban", "origin": "crowdsec", "duration": "-1s" },
                { "id": 9, "scope": "Ip", "value": "192.0.2.9", "type": "ban", "origin": "crowdsec", "duration": "1h", "simulated": true }
            ]
        }]);
        let b = bans_of(&v);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].id, b[0].value.as_str(), b[0].left, b[0].scenario.as_str(), b[0].country.as_str()), (7, "192.0.2.7", Some(10921), "crowdsecurity/http-probing", "BR"));
        assert_eq!(b[0].alert_id, 3);
        assert_eq!(deleted(&json!({ "nbDeleted": "3" })), 3);
        let l = allowlists_of(&json!([{ "name": "maison", "description": "nos adresses", "items": [
            { "value": "192.0.2.10", "description": "forge", "expiration": "0001-01-01T00:00:00.000Z" },
            { "value": "198.51.100.0/24", "expiration": "2027-01-01T00:00:00Z" }
        ] }]));
        assert_eq!((l[0].name.as_str(), l[0].items.len(), l[0].items[0].expires.as_str(), l[0].items[1].expires.as_str()), ("maison", 2, "", "2027-01-01T00:00:00Z"));
        assert!(bans_of(&Value::Array(vec![])).is_empty());
        // The same address banned again and again: one entry, the longest
        let again = |id: i64, d: &str| json!({ "scenario": "s", "created_at": "", "source": {}, "decisions": [{ "id": id, "scope": "Ip", "value": "192.0.2.7", "type": "ban", "origin": "crowdsec", "duration": d }] });
        let b = bans_of(&json!([again(1, "1h"), again(2, "4h"), again(3, "2h")]));
        assert_eq!((b.len(), b[0].id, b[0].left, b[0].ids.clone()), (1, 2, Some(14400), vec![1, 2, 3]));
        // A permanent one stays the one shown
        let forever = |id: i64| {
            let mut f = again(id, "");
            f["decisions"][0].as_object_mut().unwrap().remove("duration");
            f
        };
        let b = bans_of(&json!([forever(4), again(5, "4h")]));
        assert_eq!((b[0].id, b[0].left, b[0].ids.clone()), (4, None, vec![4, 5]));
        let b = bans_of(&json!([again(5, "4h"), forever(4)]));
        assert_eq!((b[0].id, b[0].left), (4, None));
        let b = bans_of(&json!([forever(4), forever(6)]));
        assert_eq!((b[0].id, b[0].ids.clone()), (4, vec![4, 6]));
    }
}
