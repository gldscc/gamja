//! Deterministic exponential backoff schedule with configurable multiplier and ceiling.
#![forbid(unsafe_code)]

use std::time::Duration;

/// Deterministic exponential backoff schedule capped at a maximum delay.
///
/// Supports both stateless lookup via [`Self::delay_for_attempt`] (0-indexed) and
/// stateful progression via [`Self::next_delay`] and [`Self::reset`]. All scaling
/// uses saturating arithmetic so arbitrarily large attempt counters never overflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExponentialBackoff {
    base: Duration,
    max: Duration,
    factor: u32,
    attempt: u32,
}

impl ExponentialBackoff {
    /// Construct a base-2 exponential backoff starting at `base` and capped at `max`.
    pub const fn new(base: Duration, max: Duration) -> Self {
        Self::with_factor(base, max, 2)
    }

    /// Construct a base-2 exponential backoff from millisecond bounds.
    pub const fn from_millis(base_ms: u64, max_ms: u64) -> Self {
        Self::new(
            Duration::from_millis(base_ms),
            Duration::from_millis(max_ms),
        )
    }

    /// Construct an exponential backoff with an explicit integer multiplier `factor`.
    ///
    /// A `factor` of `0` is clamped to `1` (constant backoff at `base.min(max)`).
    pub const fn with_factor(base: Duration, max: Duration, factor: u32) -> Self {
        let factor = if factor == 0 { 1 } else { factor };
        Self {
            base,
            max,
            factor,
            attempt: 0,
        }
    }

    /// Initial (attempt 0) delay before clamping against [`Self::max`].
    pub const fn base(&self) -> Duration {
        self.base
    }

    /// Maximum delay ceiling.
    pub const fn max(&self) -> Duration {
        self.max
    }

    /// Per-attempt growth multiplier (always `>= 1`).
    pub const fn factor(&self) -> u32 {
        self.factor
    }

    /// Current 0-indexed attempt counter used by [`Self::next_delay`].
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Compute the deterministic delay for a 0-indexed `attempt` without mutating state.
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        if self.base.is_zero() || self.max.is_zero() {
            return Duration::ZERO;
        }
        let mut current = self.base;
        if self.factor <= 1 || current >= self.max || attempt == 0 {
            return current.min(self.max);
        }
        for _ in 0..attempt {
            current = current.saturating_mul(self.factor);
            if current >= self.max {
                return self.max;
            }
        }
        current
    }

    /// Return the delay for the current attempt and advance the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.delay_for_attempt(self.attempt);
        self.attempt = self.attempt.saturating_add(1);
        delay
    }

    /// Reset the attempt counter back to `0`.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_two_progression_caps_and_resets() {
        let mut backoff = ExponentialBackoff::from_millis(25, 200);
        assert_eq!(backoff.base(), Duration::from_millis(25));
        assert_eq!(backoff.max(), Duration::from_millis(200));
        assert_eq!(backoff.factor(), 2);
        assert_eq!(backoff.attempt(), 0);

        let actual: Vec<Duration> = (0..6).map(|_| backoff.next_delay()).collect();
        assert_eq!(
            actual,
            vec![
                Duration::from_millis(25),
                Duration::from_millis(50),
                Duration::from_millis(100),
                Duration::from_millis(200),
                Duration::from_millis(200),
                Duration::from_millis(200),
            ]
        );
        assert_eq!(backoff.attempt(), 6);

        backoff.reset();
        assert_eq!(backoff.attempt(), 0);
        assert_eq!(backoff.next_delay(), Duration::from_millis(25));
    }

    #[test]
    fn custom_factor_and_sub_millisecond_precision() {
        let backoff = ExponentialBackoff::with_factor(
            Duration::from_micros(100),
            Duration::from_millis(2),
            3,
        );
        assert_eq!(backoff.delay_for_attempt(0), Duration::from_micros(100));
        assert_eq!(backoff.delay_for_attempt(1), Duration::from_micros(300));
        assert_eq!(backoff.delay_for_attempt(2), Duration::from_micros(900));
        assert_eq!(backoff.delay_for_attempt(3), Duration::from_millis(2));
        assert_eq!(
            backoff.delay_for_attempt(u32::MAX),
            Duration::from_millis(2)
        );
    }

    #[test]
    fn edge_cases_zero_inverted_bounds_factor_one_and_overflow() {
        let zero_base = ExponentialBackoff::from_millis(0, 100);
        assert_eq!(zero_base.delay_for_attempt(0), Duration::ZERO);
        assert_eq!(zero_base.delay_for_attempt(10), Duration::ZERO);

        let zero_max = ExponentialBackoff::from_millis(50, 0);
        assert_eq!(zero_max.delay_for_attempt(0), Duration::ZERO);
        assert_eq!(zero_max.delay_for_attempt(3), Duration::ZERO);

        let inverted = ExponentialBackoff::from_millis(500, 100);
        assert_eq!(inverted.delay_for_attempt(0), Duration::from_millis(100));
        assert_eq!(inverted.delay_for_attempt(4), Duration::from_millis(100));

        let constant = ExponentialBackoff::with_factor(
            Duration::from_millis(10),
            Duration::from_millis(100),
            0,
        );
        assert_eq!(constant.factor(), 1);
        assert_eq!(constant.delay_for_attempt(0), Duration::from_millis(10));
        assert_eq!(
            constant.delay_for_attempt(u32::MAX),
            Duration::from_millis(10)
        );

        let huge = ExponentialBackoff::new(Duration::from_secs(1), Duration::MAX);
        assert_eq!(huge.delay_for_attempt(u32::MAX), Duration::MAX);

        let mut maxed_attempt = ExponentialBackoff::from_millis(1, 10);
        maxed_attempt.attempt = u32::MAX;
        assert_eq!(maxed_attempt.next_delay(), Duration::from_millis(10));
        assert_eq!(maxed_attempt.attempt(), u32::MAX);
    }
}
