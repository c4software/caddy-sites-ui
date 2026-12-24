//! Outages told by the alerts: targets of the sites that do not answer, and
//! servers whose agent cannot be read. The agent lists what is down, the
//! central decides when it is told (`crate::central::alerts`), and that it is over.

use crate::util::text::{cut, loggable};
use serde::{Deserialize, Serialize};

/// Down for this long before it is told (seconds): a container updated or a
/// server restarted is not an outage
pub const AFTER: i64 = 300;
/// Targets given by a measure, named by a message, sites named for each
pub const MAX: usize = 200;
const TOLD: usize = 10;
const SITES: usize = 3;

/// A target that does not answer
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Down {
    pub target: String,
    /// The enabled sites (or ports) using it
    pub sites: Vec<String>,
    /// Since when (seconds)
    pub since: i64,
    pub error: String,
}

impl Down {
    /// As an agent gave it, made safe to put in a message
    fn clean(&mut self) {
        self.target = cut(loggable(&self.target), 100);
        self.error = cut(loggable(&self.error), 160);
        // One more than named: a message says there are others
        self.sites.retain(|s| !s.trim().is_empty());
        self.sites.truncate(SITES + 1);
        for s in &mut self.sites {
            *s = cut(loggable(s), 64);
        }
    }

    /// « nas (nas.lan:5001) »
    fn label(&self) -> String {
        if self.sites.is_empty() {
            return self.target.clone();
        }
        let more = if self.sites.len() > SITES { "…" } else { "" };
        let sites: Vec<&str> = self.sites.iter().take(SITES).map(String::as_str).collect();
        format!("{}{more} ({})", sites.join(", "), self.target)
    }

    pub fn lasting(&self, now: i64) -> bool {
        now.saturating_sub(self.since) >= AFTER
    }
}

/// Those an agent gave, made safe: each target once, with a name and a date
pub fn cleaned(mut all: Vec<Down>) -> Vec<Down> {
    all.truncate(MAX);
    all.iter_mut().for_each(Down::clean);
    all.retain(|d| !d.target.is_empty() && d.since > 0);
    all.sort_by(|a, b| a.target.cmp(&b.target));
    all.dedup_by(|a, b| a.target == b.target);
    all
}

/// « 12 min », « 3 h », « 2 jours »
fn lasted(seconds: i64) -> String {
    match seconds.max(0) / 60 {
        m @ 0..120 => format!("{m} min"),
        m @ 120..2880 => format!("{} h", m / 60),
        m => format!("{} jours", m / 1440),
    }
}

/// One line for each, the rest counted
fn lines(head: String, downs: &[&Down], line: impl Fn(&Down) -> String) -> String {
    let mut out = head;
    for d in downs.iter().take(TOLD) {
        out += &format!("\n• {}", line(d));
    }
    if downs.len() > TOLD {
        out += &format!("\n… et {} de plus", downs.len() - TOLD);
    }
    out
}

pub fn title(server: &str) -> String {
    format!("Panne sur {server}")
}

pub fn message(server: &str, downs: &[&Down], now: i64) -> String {
    lines(format!("🔌 {}", title(server)), downs, |d| {
        let why = if d.error.is_empty() { "ne répond pas" } else { &d.error };
        format!("{} : {why}, depuis {}", d.label(), lasted(now.saturating_sub(d.since)))
    })
}

pub fn over_title(server: &str) -> String {
    format!("Fin de panne sur {server}")
}

/// Those told that are down no more: back, or their site changed since
pub fn over_message(server: &str, downs: &[&Down]) -> String {
    lines(format!("✅ {}", over_title(server)), downs, Down::label)
}

pub fn lost_title(server: &str) -> String {
    format!("{server} injoignable")
}

pub fn lost_message(server: &str, why: &str, since: i64, now: i64) -> String {
    format!(
        "🔌 {}\n• son agent ne répond plus depuis {} ({}) : plus rien n'y est surveillé",
        lost_title(server),
        lasted(now.saturating_sub(since)),
        cut(loggable(why), 160)
    )
}

pub fn back_title(server: &str) -> String {
    format!("{server} répond de nouveau")
}

pub fn back_message(server: &str) -> String {
    format!("✅ {}", back_title(server))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn told() {
        let d = |sites: &[&str], since, error: &str| Down { target: "nas:5001".into(), sites: sites.iter().map(ToString::to_string).collect(), since, error: error.into() };
        let (one, many) = (d(&["nas"], 1000, "connexion refusée"), d(&["a", "b", "c", "d"], 1000, ""));
        assert!(!one.lasting(1299) && one.lasting(1300));
        assert_eq!(
            message("maison", &[&one, &many], 1000 + 3 * 3600),
            "🔌 Panne sur maison\n• nas (nas:5001) : connexion refusée, depuis 3 h\n• a, b, c… (nas:5001) : ne répond pas, depuis 3 h"
        );
        assert_eq!(over_message("maison", &[&one]), "✅ Fin de panne sur maison\n• nas (nas:5001)");
        assert!(message("maison", &[&one; 12], 1300).ends_with("\n… et 2 de plus"));
        assert_eq!([lasted(719), lasted(7200), lasted(172_800)], ["11 min", "2 h", "2 jours"]);
        assert!(lost_message("maison", "délai\u{7} dépassé", 0, 360).contains("depuis 6 min (délai? dépassé)"));
        let bad = d(&["", " ", "x\ny"], 5, "\u{1b}[31m");
        let (never, nameless, bare) = (d(&["a"], 0, ""), Down { since: 5, ..Down::default() }, Down { target: "b:1".into(), since: 5, ..Down::default() });
        let all = cleaned(vec![bad.clone(), never, nameless, bare, bad]);
        assert_eq!((all.len(), all[1].sites[0].as_str(), all[1].error.as_str()), (2, "x?y", "?[31m"));
        assert_eq!(over_message("maison", &[&all[0]]), "✅ Fin de panne sur maison\n• b:1");
    }
}
