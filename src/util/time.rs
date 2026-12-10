//! The clock, in the units the program keeps

use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn since_epoch() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Unix time, seconds with their fraction
pub fn now() -> f64 {
    since_epoch().as_secs_f64()
}

/// Number of the `unit`-second slot holding `ts` (minute, hour…), counted from 1970
#[allow(clippy::cast_possible_truncation)] // dates of the log and the clock: far inside the range of i64
pub fn slot(ts: f64, unit: i64) -> i64 {
    (ts / unit as f64) as i64
}

/// Unix time, whole seconds: the type of every date the program keeps
pub fn now_secs() -> i64 {
    i64::try_from(since_epoch().as_secs()).unwrap_or(i64::MAX)
}

/// Unix time, milliseconds
pub fn now_ms() -> u64 {
    u64::try_from(since_epoch().as_millis()).unwrap_or(u64::MAX)
}
