//! The texts of the alerts, as the settings page gives them: words of one's
//! own around what the program found, by `{variables}`

use serde::{Deserialize, Serialize};

/// Characters of a text, and of a message (Telegram takes 4096)
const MAX_TEXT: usize = 500;
const MAX_MESSAGE: usize = 4000;

/// One for each kind of message; empty: the usual one
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Texts {
    pub attack: String,
    pub certs: String,
    pub down: String,
    pub up: String,
}

/// The usual ones. The first line is the title, for the services that have one
const USUAL: [&str; 4] = [
    "🛡️ Attaque {etat} sur {serveur}\n{details}\n({duree})",
    "📜 Certificats à surveiller sur {serveur}\n{details}",
    "🔌 Panne sur {serveur}\n{details}",
    "✅ Fin de panne sur {serveur}\n{details}",
];
/// What an attack's text may say, the others the first two only
const VARS: [&str; 4] = ["serveur", "details", "etat", "duree"];

impl Texts {
    fn each(&mut self) -> [(&'static str, &mut String, &'static str, &'static [&'static str]); 4] {
        let [attack, certs, down, up] = USUAL;
        [
            ("Attaque", &mut self.attack, attack, &VARS),
            ("Certificats", &mut self.certs, certs, &VARS[..2]),
            ("Panne", &mut self.down, down, &VARS[..2]),
            ("Fin de panne", &mut self.up, up, &VARS[..2]),
        ]
    }

    /// As typed in, made ready to keep: the usual ones are left empty, to
    /// follow the program's
    pub fn kept(mut self) -> Result<Texts, String> {
        for (what, text, usual, vars) in self.each() {
            *text = text.chars().filter(|c| *c == '\n' || !c.is_control()).collect::<String>().trim().to_string();
            if text == usual {
                text.clear();
            }
            if text.chars().count() > MAX_TEXT {
                return Err(format!("Texte « {what} » trop long : au plus {MAX_TEXT} caractères"));
            }
            if let Some(v) = names(text).find(|v| !vars.contains(v)) {
                let all: Vec<String> = vars.iter().map(|v| format!("{{{v}}}")).collect();
                return Err(format!("Texte « {what} » : {{{v}}} n'existe pas, au choix {}", all.join(", ")));
            }
        }
        Ok(self)
    }

    /// Those in use, for the page: each one written out
    #[must_use]
    pub fn shown(mut self) -> Texts {
        for (_, text, usual, _) in self.each() {
            if text.is_empty() {
                *text = usual.to_string();
            }
        }
        self
    }

    pub fn attack(&self, server: &str, state: &str, over: &str, details: &str) -> String {
        fill(&self.attack, USUAL[0], &[("{serveur}", server), ("{etat}", state), ("{duree}", over)], details)
    }

    pub fn certs(&self, server: &str, details: &str) -> String {
        fill(&self.certs, USUAL[1], &[("{serveur}", server)], details)
    }

    pub fn down(&self, server: &str, details: &str) -> String {
        fill(&self.down, USUAL[2], &[("{serveur}", server)], details)
    }

    pub fn up(&self, server: &str, details: &str) -> String {
        fill(&self.up, USUAL[3], &[("{serveur}", server)], details)
    }
}

/// `{names}` of a text; other braces are only text
fn names(text: &str) -> impl Iterator<Item = &str> {
    text.split('{').skip(1).filter_map(|t| t.split_once('}')).map(|(n, _)| n).filter(|n| !n.is_empty() && n.chars().all(char::is_alphanumeric))
}

/// The details last: nothing in them is read as a variable. Several lines,
/// they do not fit in a title: a text that starts with them has none
fn fill(text: &str, usual: &str, vars: &[(&str, &str)], details: &str) -> String {
    let text = if text.is_empty() { usual } else { text };
    let titled = !text.lines().next().is_some_and(|l| l.contains("{details}"));
    let mut out = if titled { text.to_string() } else { format!("\n{text}") };
    for (name, value) in vars {
        out = out.replace(name, value);
    }
    let out = out.replace("{details}", details);
    if out.chars().count() <= MAX_MESSAGE {
        return out;
    }
    out.chars().take(MAX_MESSAGE).chain(['…']).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usual_or_ones_own() {
        let usual = Texts::default();
        assert_eq!(usual.attack("maison", "bloquée", "5 dernières minutes", "• a"), "🛡️ Attaque bloquée sur maison\n• a\n(5 dernières minutes)");
        assert_eq!([usual.certs("m", "• a"), usual.down("m", "• a"), usual.up("m", "• a")], ["📜 Certificats à surveiller sur m\n• a", "🔌 Panne sur m\n• a", "✅ Fin de panne sur m\n• a"]);
        // Shown written out; saved as shown: still the usual ones
        assert_eq!(usual.clone().shown().down, USUAL[2]);
        assert_eq!(usual.clone().shown().kept(), Ok(usual));
        let own = Texts { attack: " @moi {serveur} {etat}\r\n{details} {x y} {} { ".into(), ..Texts::default() }.kept().unwrap();
        assert_eq!(own.attack, "@moi {serveur} {etat}\n{details} {x y} {} {");
        // What was found is not read again
        assert_eq!(own.attack("maison", "probable", "", "• {serveur}"), "@moi maison probable\n• {serveur} {x y} {} {");
        assert_eq!(own.clone().shown().attack, own.attack);
        // Details on the first line: no title (`send` takes what comes before the first line's end)
        let flat = Texts { up: "{serveur}\0 :\t{details}".into(), ..Texts::default() }.kept().unwrap();
        assert_eq!(flat.up("m", "• a\n• b"), "\nm :• a\n• b");
    }

    #[test]
    fn refused() {
        let e = Texts { down: "{serveur} {duree}".into(), ..Texts::default() }.kept().unwrap_err();
        assert_eq!(e, "Texte « Panne » : {duree} n'existe pas, au choix {serveur}, {details}");
        assert!(Texts { attack: "{détails}".into(), ..Texts::default() }.kept().is_err());
        assert!(Texts { up: "é".repeat(MAX_TEXT), ..Texts::default() }.kept().is_ok() && Texts { up: "é".repeat(MAX_TEXT + 1), ..Texts::default() }.kept().is_err());
        assert_eq!(Texts::default().certs("m", &"é".repeat(5000)).chars().count(), MAX_MESSAGE + 1);
    }
}
