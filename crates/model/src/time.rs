//! Canonical hexagonal [`Clock`] port and UNIX wall-clock helpers.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current UNIX timestamp in milliseconds.
pub fn unix_now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Current UNIX timestamp in seconds.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Hexagonal time port enabling deterministic unit tests without wall-clock sleeps.
pub trait Clock: Send + Sync {
    /// Returns the current timestamp in milliseconds.
    fn now_ms(&self) -> u64;

    /// Returns the current timestamp in seconds.
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1_000
    }
}

/// Production [`Clock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        unix_now_ms()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn unix_now_helpers_return_consistent_epoch_timestamps() {
        let secs_before = unix_now_secs();
        let ms = unix_now_ms();
        let secs_after = unix_now_secs();

        assert!(ms > 0);
        assert!(secs_before > 0);
        let ms_secs = ms / 1_000;
        assert!(ms_secs >= secs_before && ms_secs <= secs_after + 1);
    }

    #[test]
    fn system_clock_implements_clock_port() {
        let clock = SystemClock;
        let dyn_clock: &dyn Clock = &clock;

        let ms = dyn_clock.now_ms();
        let secs = dyn_clock.now_secs();
        assert!(ms > 0);
        assert!(secs >= ms / 1_000 - 1 && secs <= ms / 1_000 + 1);
    }

    #[test]
    fn clock_default_now_secs_divides_milliseconds() {
        let clock = FixedClock(1_700_000_123_999);
        assert_eq!(clock.now_ms(), 1_700_000_123_999);
        assert_eq!(clock.now_secs(), 1_700_000_123);
    }
}
