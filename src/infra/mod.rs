//! The agent's links to the system: Caddy, its files and logs, Docker,
//! geolocation, the checks of the targets

pub mod bootstrap;
pub mod caddy;
pub mod crowdsec;
pub mod docker;
pub mod geo;
pub mod health;
pub mod history;
pub mod logs;
