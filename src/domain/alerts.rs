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
        for names in [&mut self.refused_sites, &mut self.total_sites] {
            names.truncate(TOP_SITES);
            for n in names {
                *n = crate::util::text::cut(crate::util::text::loggable(n), 64);
            }
        }
        // An address, or nothing: never a text the agent chose
        self.address = self.address.and_then(|a| {
            let ip: std::net::IpAddr = a.ip.parse().ok()?;
            let known = a.country.len() == 2 && a.country.bytes().all(|b| b.is_ascii_uppercase());
            Some(Address { ip: ip.to_string(), country: if known { a.country } else { String::new() }, count: a.count })
        });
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

pub fn title(server: &str) -> String {
    format!("Attaque probable sur {server}")
}

/// The message, one line per threshold crossed
pub fn message(server: &str, minutes: i64, crossed: &[Crossed], m: &Measure) -> String {
    let mostly = |sites: &[String]| if sites.is_empty() { String::new() } else { format!(", surtout : {}", sites.join(", ")) };
    let over = if minutes == 1 { "dernière minute".to_string() } else { format!("{minutes} dernières minutes") };
    let mut out = format!("🛡️ {} ({over})", title(server));
    for Crossed { rule, count, threshold } in crossed {
        let s = if *count > 1 { "s" } else { "" };
        out += &match rule {
            Rule::Refused => format!("\n• {count} requête{s} refusée{s} (seuil {threshold}){}", mostly(&m.refused_sites)),
            Rule::Address => {
                let a = m.address.clone().unwrap_or_default();
                let country = if a.country.is_empty() { String::new() } else { format!(" ({})", a.country) };
                format!("\n• {}{country} : {count} requête{s} en échec (seuil {threshold})", a.ip)
            }
            Rule::Bans => format!("\n• {count} adresse{s} bannie{s} par CrowdSec (seuil {threshold})"),
            Rule::Traffic => format!("\n• {count} requête{s} en tout (seuil {threshold}){}", mostly(&m.total_sites)),
        };
    }
    out
}

/// Whether what lasts is told now: never was, or not in the last day
pub fn daily(told: Option<i64>, now: i64) -> bool {
    told.is_none_or(|at| now.saturating_sub(at) >= DAY)
}

/// Whether certificates are to tell of now (`last`: when each was, for this server)
pub fn certs_due(certs: &[CertIssue], last: &HashMap<String, i64>, now: i64) -> bool {
    certs.iter().any(|c| daily(last.get(&c.name).copied(), now))
}

pub fn certs_title(server: &str) -> String {
    format!("Certificats à surveiller sur {server}")
}

/// The message, one line per certificate
pub fn certs_message(server: &str, certs: &[CertIssue], now: i64) -> String {
    let mut out = format!("📜 {}", certs_title(server));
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
        out += &format!("\n• {} : {}", c.name, said.join(", "));
    }
    if certs.len() > TOLD_CERTS {
        out += &format!("\n… et {} de plus, dans l'onglet Certificats", certs.len() - TOLD_CERTS);
    }
    out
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
            address: Some(Address { ip: "192.0.2.7".into(), country: "BR".into(), count: 640 }),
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
            message("maison", 5, &c, &m),
            "🛡️ Attaque probable sur maison (5 dernières minutes)\n• 1240 requêtes refusées (seuil 500), surtout : cloud, forge\n• 192.0.2.7 (BR) : 640 requêtes en échec (seuil 200)"
        );
        let one = [Crossed { rule: Rule::Bans, count: 1, threshold: 1 }];
        assert_eq!(message("maison", 1, &one, &m), "🛡️ Attaque probable sur maison (dernière minute)\n• 1 adresse bannie par CrowdSec (seuil 1)");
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
            certs_message("maison", &list, 0),
            "📜 Certificats à surveiller sur maison\n• a.example : expire dans 3 jours\n• b.example : expire dans 1 jour, son renouvellement échoue (délai dépassé)\n• c.example : expire dans moins d'un jour\n• d.example : a expiré\n• *.e.example : Caddy ne l'obtient pas (jeton refusé)\n• f.example : Caddy ne l'obtient pas"
        );
        // Told once a day; one more: told at once
        let last: HashMap<String, i64> = list[..2].iter().map(|c| (c.name.clone(), 1000)).collect();
        assert!(!certs_due(&[], &last, 1000) && !certs_due(&list[..2], &last, 1000 + day - 1));
        assert!(certs_due(&list[..2], &last, 1000 + day) && certs_due(&list[..3], &last, 1001));
        // Many, as long as can be: still fits in a Telegram message
        let m = Measure { certs: Some(vec![c(&"x".repeat(300), Some(i64::MIN), &"y".repeat(300)); 80]), ..Default::default() }.cleaned();
        let text = certs_message("maison", m.certs.as_ref().unwrap(), 0);
        assert!(text.ends_with("… et 40 de plus, dans l'onglet Certificats") && text.chars().count() < 4000, "{}", text.chars().count());
    }

    #[test]
    fn nothing_an_agent_chose() {
        let m: Measure = serde_json::from_str(r#"{ "ready": true, "refused_sites": ["a\nb", "b", "c", "d"], "address": { "ip": "<!channel>", "count": 9 }, "later": 1 }"#).unwrap();
        let m = m.cleaned();
        assert_eq!((m.refused_sites, m.address), (vec!["a?b".to_string(), "b".into(), "c".into()], None));
        let m = Measure { address: Some(Address { ip: "2001:db8::1".into(), country: "<b>".into(), count: 1 }), ..Default::default() }.cleaned();
        assert_eq!(m.address, Some(Address { ip: "2001:db8::1".into(), country: String::new(), count: 1 }));
    }
}
