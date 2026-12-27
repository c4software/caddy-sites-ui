//! Alerts: what an agent measures over the last minutes, the thresholds the
//! settings page gives, which ones are crossed, and how it is told; the
//! certificates in trouble too (the outages: `super::outages`). The agent only measures; the central decides
//! (`crate::central::alerts`).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Minutes measured: whole ones, and the current one on top
pub const MINUTES: std::ops::RangeInclusive<i64> = 1..=15;
/// Minutes before the same alert is sent again
pub const REPEAT: std::ops::RangeInclusive<i64> = 5..=1440;
/// Sites named by a measure
pub const TOP_SITES: usize = 3;
/// Seconds before a certificate still in trouble, or an outage, is told again: it lasts for days
const DAY: i64 = 86400;
/// Certificates given by a measure, and named by a message (Telegram takes
/// 4096 characters)
pub const MAX_CERTS: usize = 50;
const TOLD_CERTS: usize = 10;

/// A server's figures over the window
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Measure {
    /// False while the agent still reads the log's history
    pub ready: bool,
    pub total: u64,
    /// Refused by Caddy itself: connection closed, 403, 429 (not the applications')
    pub refused: u64,
    /// Names of the sites with the most requests refused, and the most requests
    pub refused_sites: Vec<String>,
    pub total_sites: Vec<String>,
    /// The public address with the most failed requests
    pub address: Option<Address>,
    /// That one blocked: the next that still gets through
    pub passing: Option<Address>,
    /// Addresses banned by `CrowdSec`'s engine (none: no `CrowdSec`, or not read)
    pub bans: Option<u64>,
    pub bans_error: String,
    /// Certificates in trouble (none: Caddy's are not read, or by an agent
    /// too old to tell)
    pub certs: Option<Vec<CertIssue>>,
    /// Targets that do not answer (none: not asked, not checked, or by an
    /// agent too old to tell)
    pub down: Option<Vec<super::outages::Down>>,
}

/// A certificate in use that expires soon, has expired, or that Caddy fails
/// to obtain
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CertIssue {
    pub name: String,
    /// End of the one in use (none: not obtained)
    pub not_after: Option<i64>,
    /// Why Caddy fails to obtain or renew it (empty: no failure known)
    pub why: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Address {
    pub ip: String,
    /// Two letters, empty when unknown
    pub country: String,
    pub count: u64,
    /// Those refused by Caddy
    pub refused: u64,
    /// Its last requests were all refused by Caddy (none: by an agent too old to tell)
    pub blocked: Option<bool>,
    /// `CrowdSec` has a ban on it
    pub banned: bool,
    /// Where its failed requests went, as the sites name it, the most first;
    /// one more than those told (empty: no site's, or by an agent too old to tell)
    pub hosts: Vec<String>,
}

impl Address {
    fn cleaned(mut self) -> Option<Address> {
        let ip: std::net::IpAddr = self.ip.parse().ok()?;
        names(&mut self.hosts, TOP_SITES + 1, 100);
        let known = self.country.len() == 2 && self.country.bytes().all(|b| b.is_ascii_uppercase());
        Some(Address { ip: ip.to_string(), country: if known { self.country } else { String::new() }, ..self })
    }

    fn line(&self, threshold: u64) -> String {
        let country = if self.country.is_empty() { String::new() } else { format!(" ({})", self.country) };
        let s = if self.count > 1 { "s" } else { "" };
        format!("• {}{country} : {} requête{s} en échec{} (seuil {threshold}){}", self.ip, self.count, self.to(), self.stopped())
    }

    /// Where to: « vers a.example, b.example… »
    fn to(&self) -> String {
        if self.hosts.is_empty() {
            return String::new();
        }
        let told: Vec<&str> = self.hosts.iter().take(TOP_SITES).map(String::as_str).collect();
        format!(" vers {}{}", told.join(", "), if self.hosts.len() > TOP_SITES { "…" } else { "" })
    }

    /// Whether it still gets through, to end a line
    fn stopped(&self) -> &'static str {
        match self.blocked {
            // Just now, or Caddy does not ask CrowdSec
            Some(false) if self.banned => ", bannie par CrowdSec mais passe encore",
            _ if self.banned => ", bannie par CrowdSec",
            Some(true) => ", bloquée par Caddy",
            Some(false) => ", non bloquée",
            None => "",
        }
    }
}

/// Names an agent gave, made safe to put in a message
fn names(list: &mut Vec<String>, most: usize, long: usize) {
    list.truncate(most);
    for n in list {
        *n = crate::util::text::cut(crate::util::text::loggable(n), long);
    }
}

/// A request that failed because of its client: refused, closed, not found…
/// Not 401: a registry's or an API's normal login starts with one
pub fn failed(status: u16) -> bool {
    matches!(status, 0 | 400 | 402..=499)
}

impl Measure {
    /// As an agent gave it, made safe to put in a message
    #[must_use]
    pub fn cleaned(mut self) -> Measure {
        for list in [&mut self.refused_sites, &mut self.total_sites] {
            names(list, TOP_SITES, 64);
        }
        // An address, or nothing: never a text the agent chose
        self.address = self.address.and_then(Address::cleaned);
        self.passing = self.passing.and_then(Address::cleaned);
        self.bans_error = crate::util::text::loggable(&self.bans_error);
        for c in self.certs.iter_mut().flat_map(|l| {
            l.truncate(MAX_CERTS);
            l
        }) {
            c.name = crate::util::text::cut(crate::util::text::loggable(&c.name), 100);
            c.why = crate::util::text::cut(crate::util::text::loggable(&c.why), 160);
        }
        self.down = self.down.map(super::outages::cleaned);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rule {
    Refused,
    Address,
    Bans,
    Traffic,
}

impl Rule {
    /// As sent to Home Assistant
    pub fn name(self) -> &'static str {
        match self {
            Rule::Refused => "refused",
            Rule::Address => "address",
            Rule::Bans => "bans",
            Rule::Traffic => "traffic",
        }
    }
}

/// Counts from which a server is said attacked, over the window (0: off)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    pub refused: u64,
    pub address: u64,
    pub bans: u64,
    pub traffic: u64,
}

impl Default for Thresholds {
    fn default() -> Thresholds {
        // traffic: as many requests as the agent keeps one by one, so that it
        // takes over when `address` starts to miss some
        Thresholds { refused: 500, address: 200, bans: 10, traffic: 20_000 }
    }
}

impl Thresholds {
    /// Refuses the ones no measure could reach
    pub fn check(&self) -> Result<(), String> {
        for (what, n, max) in [
            ("requêtes refusées", self.refused, 100_000_000),
            // Requests the agent keeps, alerts read from CrowdSec
            ("requêtes d'une même adresse", self.address, 20_000),
            ("adresses bannies", self.bans, 500),
            ("trafic total", self.traffic, 100_000_000),
        ] {
            if n > max {
                return Err(format!("Seuil trop grand ({what}) : au plus {max}"));
            }
        }
        Ok(())
    }

    pub fn all_off(&self) -> bool {
        [self.refused, self.address, self.bans, self.traffic].iter().all(|n| *n == 0)
    }
}

/// A threshold crossed
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Crossed {
    pub rule: Rule,
    pub count: u64,
    pub threshold: u64,
}

/// The thresholds a server crosses now and was not told of in the last
/// `repeat` seconds (`last`: when each rule was, for this server)
pub fn evaluate(m: &Measure, t: &Thresholds, last: &HashMap<Rule, i64>, repeat: i64, now: i64) -> Vec<Crossed> {
    if !m.ready {
        return Vec::new();
    }
    [
        (Rule::Refused, Some(m.refused), t.refused),
        (Rule::Address, m.address.as_ref().map(|a| a.count), t.address),
        (Rule::Bans, m.bans, t.bans),
        (Rule::Traffic, Some(m.total), t.traffic),
    ]
    .into_iter()
    .filter_map(|(rule, count, threshold)| Some(Crossed { rule, count: count.filter(|n| threshold > 0 && *n >= threshold)?, threshold }))
    .filter(|c| last.get(&c.rule).is_none_or(|at| now.saturating_sub(*at) >= repeat))
    .collect()
}

/// « 5 dernières minutes »
pub fn window(minutes: i64) -> String {
    if minutes == 1 { "dernière minute".to_string() } else { format!("{minutes} dernières minutes") }
}

/// « bloquée » when one address is behind it and gets nothing more. In doubt
/// (many addresses, another one that goes on, the whole traffic): « probable »
pub fn state(crossed: &[Crossed], m: &Measure, t: &Thresholds) -> &'static str {
    let Some(a) = m.address.as_ref().filter(|a| a.blocked == Some(true)) else { return "probable" };
    let known = crossed.iter().all(|c| match c.rule {
        Rule::Address => true,
        // Nearly all of them are its own
        Rule::Refused => a.refused >= m.refused - m.refused / 4,
        Rule::Bans | Rule::Traffic => false,
    });
    // (without a threshold: one that fails about as much)
    let other = passing(m, if t.address > 0 { t.address } else { (a.count / 2).max(1) });
    if known && other.is_none() { "bloquée" } else { "probable" }
}

/// Another address over the threshold, that still gets through
fn passing(m: &Measure, threshold: u64) -> Option<&Address> {
    m.passing.as_ref().filter(|p| threshold > 0 && p.count >= threshold)
}

/// One line per threshold crossed
pub fn details(crossed: &[Crossed], m: &Measure) -> String {
    let mostly = |sites: &[String]| if sites.is_empty() { String::new() } else { format!(", surtout : {}", sites.join(", ")) };
    let line = |Crossed { rule, count, threshold }: &Crossed| {
        let s = if *count > 1 { "s" } else { "" };
        match rule {
            Rule::Refused => format!("• {count} requête{s} refusée{s} (seuil {threshold}){}", mostly(&m.refused_sites)),
            Rule::Address => m.address.iter().chain(passing(m, *threshold)).map(|a| a.line(*threshold)).collect::<Vec<_>>().join("\n"),
            Rule::Bans => format!("• {count} adresse{s} bannie{s} par CrowdSec (seuil {threshold})"),
            Rule::Traffic => format!("• {count} requête{s} en tout (seuil {threshold}){}", mostly(&m.total_sites)),
        }
    };
    crossed.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// Whether what lasts is told now: never was, or not in the last day
pub fn daily(told: Option<i64>, now: i64) -> bool {
    told.is_none_or(|at| now.saturating_sub(at) >= DAY)
}

/// Whether certificates are to tell of now (`last`: when each was, for this server)
pub fn certs_due(certs: &[CertIssue], last: &HashMap<String, i64>, now: i64) -> bool {
    certs.iter().any(|c| daily(last.get(&c.name).copied(), now))
}

/// One line per certificate
pub fn certs_details(certs: &[CertIssue], now: i64) -> String {
    let mut out = Vec::new();
    for c in certs.iter().take(TOLD_CERTS) {
        let mut said = Vec::new();
        if let Some(end) = c.not_after {
            let left = end.saturating_sub(now);
            said.push(match left / 86400 {
                _ if left <= 0 => "a expiré".to_string(),
                0 => "expire dans moins d'un jour".into(),
                1 => "expire dans 1 jour".into(),
                n => format!("expire dans {n} jours"),
            });
        }
        if c.not_after.is_none() || !c.why.is_empty() {
            let what = if c.not_after.is_none() { "Caddy ne l'obtient pas" } else { "son renouvellement échoue" };
            said.push(if c.why.is_empty() { what.into() } else { format!("{what} ({})", c.why) });
        }
        out.push(format!("• {} : {}", c.name, said.join(", ")));
    }
    if certs.len() > TOLD_CERTS {
        out.push(format!("… et {} de plus, dans l'onglet Certificats", certs.len() - TOLD_CERTS));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measure() -> Measure {
        Measure {
            ready: true,
            total: 5210,
            refused: 1240,
            refused_sites: vec!["cloud".into(), "forge".into()],
            address: Some(Address { ip: "192.0.2.7".into(), country: "BR".into(), count: 640, ..Address::default() }),
            bans: Some(3),
            ..Default::default()
        }
    }

    fn rules(c: &[Crossed]) -> Vec<Rule> {
        c.iter().map(|c| c.rule).collect()
    }

    #[test]
    fn crossed_then_repeated() {
        let (m, t) = (measure(), Thresholds::default());
        let mut last = HashMap::new();
        let c = evaluate(&m, &t, &last, 3600, 10_000);
        assert_eq!(rules(&c), [Rule::Refused, Rule::Address]);
        assert_eq!(
            details(&c, &m),
            "• 1240 requêtes refusées (seuil 500), surtout : cloud, forge\n• 192.0.2.7 (BR) : 640 requêtes en échec (seuil 200)"
        );
        // Where to
        let mut to = m.clone();
        let line = |to: &Measure| details(&c[1..], &to.clone().cleaned());
        to.address.as_mut().unwrap().hosts = vec!["*.files.example".into(), "a\u{7}.example".into()];
        assert_eq!(line(&to), "• 192.0.2.7 (BR) : 640 requêtes en échec vers *.files.example, a?.example (seuil 200)");
        to.address.as_mut().unwrap().hosts = ["a", "b", "c", "d", "e"].map(Into::into).to_vec();
        assert_eq!(line(&to), "• 192.0.2.7 (BR) : 640 requêtes en échec vers a, b, c… (seuil 200)");
        let one = [Crossed { rule: Rule::Bans, count: 1, threshold: 1 }];
        assert_eq!(details(&one, &m), "• 1 adresse bannie par CrowdSec (seuil 1)");
        assert_eq!([window(1), window(5)], ["dernière minute", "5 dernières minutes"]);
        // Told: silent until the delay is over, each rule on its own
        last.insert(Rule::Address, 10_000);
        assert_eq!(rules(&evaluate(&m, &t, &last, 3600, 10_060)), [Rule::Refused]);
        last.insert(Rule::Refused, 10_060);
        assert!(evaluate(&m, &t, &last, 3600, 13_599).is_empty());
        assert_eq!(rules(&evaluate(&m, &t, &last, 3600, 13_600)), [Rule::Address]);
        // A scanner already told does not hide a flood
        let flood = Measure { total: 20_000, ..m };
        assert_eq!(rules(&evaluate(&flood, &t, &last, 3600, 10_120)), [Rule::Traffic]);
    }

    #[test]
    fn stopped_or_not() {
        let with = |blocked, banned| {
            let mut m = measure();
            m.address = m.address.map(|a| Address { blocked, banned, refused: 600, ..a });
            m
        };
        let c = |rule| [Crossed { rule, count: 640, threshold: 200 }];
        let t = Thresholds::default();
        for (blocked, banned, said, state_) in [
            (None, false, "", "probable"),
            (Some(false), false, ", non bloquée", "probable"),
            (Some(true), false, ", bloquée par Caddy", "bloquée"),
            (Some(true), true, ", bannie par CrowdSec", "bloquée"),
            // Banned, Caddy still lets it through
            (Some(false), true, ", bannie par CrowdSec mais passe encore", "probable"),
        ] {
            let m = with(blocked, banned);
            assert_eq!(details(&c(Rule::Address), &m), format!("• 192.0.2.7 (BR) : 640 requêtes en échec (seuil 200){said}"));
            assert_eq!(state(&c(Rule::Address), &m, &t), state_);
            // Many others were banned, or the traffic itself: not known
            assert_eq!((state(&c(Rule::Bans), &m, &t), state(&c(Rule::Traffic), &m, &t)), ("probable", "probable"));
        }
        // The requests refused: when nearly all are its own (600 of 800, then of 804)
        let m = Measure { refused: 800, ..with(Some(true), true) };
        assert_eq!(state(&c(Rule::Refused), &m, &t), "bloquée");
        assert_eq!(state(&c(Rule::Refused), &Measure { refused: 804, ..m.clone() }, &t), "probable");
        assert_eq!(state(&c(Rule::Refused), &Measure { address: None, ..m.clone() }, &t), "probable");
        // Another one goes on: named, once over the threshold
        let other = |count| Measure { passing: Some(Address { ip: "198.51.100.9".into(), count, blocked: Some(false), ..Address::default() }), ..m.clone() };
        assert_eq!((state(&c(Rule::Address), &other(199), &t), state(&c(Rule::Address), &other(200), &t)), ("bloquée", "probable"));
        assert_eq!(details(&c(Rule::Address), &other(199)).lines().count(), 1);
        let off = Thresholds { address: 0, ..Thresholds::default() };
        assert_eq!((state(&c(Rule::Refused), &other(319), &off), state(&c(Rule::Refused), &other(320), &off)), ("bloquée", "probable"));
        assert!(details(&c(Rule::Address), &other(300)).ends_with("bannie par CrowdSec\n• 198.51.100.9 : 300 requêtes en échec (seuil 200), non bloquée"));
    }

    #[test]
    fn limits() {
        let none = HashMap::new();
        let t = Thresholds { refused: 1240, address: 641, bans: 0, traffic: 0 };
        // Reached counts; just under does not; 0 is off
        assert_eq!(rules(&evaluate(&measure(), &t, &none, 3600, 0)), [Rule::Refused]);
        // History still being read, CrowdSec not read, no address
        assert!(evaluate(&Measure { ready: false, ..measure() }, &t, &none, 3600, 0).is_empty());
        let t = Thresholds { refused: 0, address: 1, bans: 1, traffic: 0 };
        assert!(evaluate(&Measure { bans: None, address: None, ..measure() }, &t, &none, 3600, 0).is_empty());
        assert!(Thresholds::default().check().is_ok() && !Thresholds::default().all_off());
        assert!(Thresholds { address: 20_001, ..Default::default() }.check().is_err());
        assert!(Thresholds { bans: 501, ..Default::default() }.check().is_err());
        assert!(Thresholds { refused: 0, address: 0, bans: 0, traffic: 0 }.all_off());
        assert!([0, 400, 403, 404, 429].into_iter().all(failed) && ![200, 301, 401, 500, 502].into_iter().any(failed));
    }

    #[test]
    fn certificates() {
        let day = 86400;
        let c = |name: &str, not_after: Option<i64>, why: &str| CertIssue { name: name.into(), not_after, why: why.into() };
        let list = [c("a.example", Some(3 * day + 60), ""), c("b.example", Some(day), "délai dépassé"), c("c.example", Some(60), ""), c("d.example", Some(0), ""), c("*.e.example", None, "jeton refusé"), c("f.example", None, "")];
        assert_eq!(
            certs_details(&list, 0),
            "• a.example : expire dans 3 jours\n• b.example : expire dans 1 jour, son renouvellement échoue (délai dépassé)\n• c.example : expire dans moins d'un jour\n• d.example : a expiré\n• *.e.example : Caddy ne l'obtient pas (jeton refusé)\n• f.example : Caddy ne l'obtient pas"
        );
        // Told once a day; one more: told at once
        let last: HashMap<String, i64> = list[..2].iter().map(|c| (c.name.clone(), 1000)).collect();
        assert!(!certs_due(&[], &last, 1000) && !certs_due(&list[..2], &last, 1000 + day - 1));
        assert!(certs_due(&list[..2], &last, 1000 + day) && certs_due(&list[..3], &last, 1001));
        // Many, as long as can be: still fits in a Telegram message
        let m = Measure { certs: Some(vec![c(&"x".repeat(300), Some(i64::MIN), &"y".repeat(300)); 80]), ..Default::default() }.cleaned();
        let text = certs_details(m.certs.as_ref().unwrap(), 0);
        assert!(text.ends_with("… et 40 de plus, dans l'onglet Certificats") && text.chars().count() < 4000, "{}", text.chars().count());
    }

    #[test]
    fn nothing_an_agent_chose() {
        let m: Measure = serde_json::from_str(r#"{ "ready": true, "refused_sites": ["a\nb", "b", "c", "d"], "address": { "ip": "<!channel>", "count": 9 }, "later": 1 }"#).unwrap();
        let m = m.cleaned();
        assert_eq!((m.refused_sites, m.address), (vec!["a?b".to_string(), "b".into(), "c".into()], None));
        let m = Measure { address: Some(Address { ip: "2001:db8::1".into(), country: "<b>".into(), count: 1, refused: 1, blocked: Some(true), banned: true, hosts: Vec::new() }), ..Default::default() }.cleaned();
        assert_eq!(m.address, Some(Address { ip: "2001:db8::1".into(), country: String::new(), count: 1, refused: 1, blocked: Some(true), banned: true, hosts: Vec::new() }));
    }
}
