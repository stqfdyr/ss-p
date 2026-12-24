//! The wall clock.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Time since the Unix epoch; zero when the clock is before it.
#[must_use]
pub fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Unix time in seconds, as SIP022 timestamps use.
#[must_use]
pub fn unix_time() -> u64 {
    since_epoch().as_secs()
}
