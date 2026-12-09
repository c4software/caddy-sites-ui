//! The clock, in the units the program keeps

use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn since_epoch() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Unix time, seconds with their fraction
pub fn now() -> f64 {
    since_epoch().as_secs_f64()
}

/// Unix time, whole seconds
pub fn now_secs() -> u64 {
    since_epoch().as_secs()
}

/// Unix time, milliseconds
pub fn now_ms() -> u64 {
    since_epoch().as_millis() as u64
}
