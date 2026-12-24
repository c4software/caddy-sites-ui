//! What the program knows of Caddy's configuration and traffic, without
//! I/O of its own beyond reading the files it is given

pub mod acme;
pub mod alerts;
pub mod backup;
pub mod blocks;
pub mod caddyfile;
pub mod certs;
pub mod crowdsec;
pub mod invalid;
pub mod messages;
pub mod outages;
pub mod ports;
pub mod settings;
pub mod sites;
pub mod stats;
pub mod unlimited;
