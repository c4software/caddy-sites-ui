//! A refusal of the values of a form, with the part of the form it is about:
//! the page opens that tab, without reading the message

use serde::Serialize;

/// Part of the site or port form (the id of its tab)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Section {
    Site,
    Access,
    Paths,
    Options,
}

impl Section {
    pub fn as_str(self) -> &'static str {
        match self {
            Section::Site => "site",
            Section::Access => "access",
            Section::Paths => "paths",
            Section::Options => "options",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    /// None: about what is above the tabs (a name), or the whole entry
    pub section: Option<Section>,
    pub message: String,
}

impl Invalid {
    pub fn new(section: Section, message: impl Into<String>) -> Invalid {
        Invalid { section: Some(section), message: message.into() }
    }

    /// Not about one tab
    pub fn none(message: impl Into<String>) -> Invalid {
        Invalid { section: None, message: message.into() }
    }

    pub fn site(message: impl Into<String>) -> Invalid {
        Invalid::new(Section::Site, message)
    }

    pub fn access(message: impl Into<String>) -> Invalid {
        Invalid::new(Section::Access, message)
    }
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<Invalid> for String {
    fn from(i: Invalid) -> String {
        i.message
    }
}
