//! Between the central and its agents

/// Version of the protocol between the central and its agents: a central
/// refuses an agent with another one
pub const API: u32 = 1;

/// Header naming the user of the central behind a change (percent-encoded)
pub const USER_HEADER: &str = "x-csu-user";

/// The user of a request, for the handlers: name, session end and id
#[derive(Clone)]
pub struct User {
    pub name: String,
    pub end: i64,
    pub id: String,
    /// Full name the login provider gave (OIDC `name`), if any
    pub full: String,
    /// E-mail the login provider verified, if any
    pub email: String,
}

impl User {
    /// A user of no session (the MCP token, the central as an agent sees it)
    pub fn named(name: &str) -> User {
        User { name: name.to_string(), end: i64::MAX, id: String::new(), full: String::new(), email: String::new() }
    }
}
