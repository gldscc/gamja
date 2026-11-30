#![forbid(unsafe_code)]
//! Shared token-bucket bandwidth throttler for background pool engines.
//!
//! Unifies rate limiting across Tier 2 self-healing (`SelfHealer`), Tier 2 auto-sealing
//! (`AutoSealer`), and Online GC compaction (`OnlineGcEngine`). Supports both injected
//! deterministic [`Clock`]s for unit/integration tests and monotonic [`Instant`] clocks with
//! interruptible bounded sleep slices for production background worker threads.

use model::{Error, Result, time::Clock};
use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SUB_TOKENS_PER_BYTE: u128 = 1_000_000_000;
const MIN_SLEEP_MICROS: u64 = 500;
const MAX_SLEEP_MILLIS: u64 = 20;

enum TimeSource {
    Clock {
        clock: Arc<dyn Clock>,
        last_refill_ms: u64,
    },
    Monotonic {
        last_refill: Instant,
    },
}

/// Deterministic byte-rate token-bucket throttler with optional debt tracking and
/// interruptible blocking acquisition.
pub struct BandwidthBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    max_sub_tokens: u128,
    sub_tokens: u128,
    debt_sub_tokens: u128,
    time: TimeSource,
}

impl fmt::Debug for BandwidthBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BandwidthBucket")
            .field("rate_bytes_per_sec", &self.rate_bytes_per_sec)
            .field("burst_bytes", &self.burst_bytes)
            .field("available_bytes", &self.available_bytes())
            .field("debt_bytes", &(self.debt_sub_tokens / SUB_TOKENS_PER_BYTE))
            .finish()
    }
}

impl BandwidthBucket {
    /// Construct a monotonic-clock [`BandwidthBucket`] starting full at `burst_bytes`.
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        Self::build(
            rate_bytes_per_sec,
            burst_bytes,
            TimeSource::Monotonic {
                last_refill: Instant::now(),
            },
        )
    }

    /// Construct a [`BandwidthBucket`] driven by an injected deterministic [`Clock`].
    pub fn with_clock(rate_bytes_per_sec: u64, burst_bytes: u64, clock: Arc<dyn Clock>) -> Self {
        let last_refill_ms = clock.now_ms();
        Self::build(
            rate_bytes_per_sec,
            burst_bytes,
            TimeSource::Clock {
                clock,
                last_refill_ms,
            },
        )
    }

    fn build(rate_bytes_per_sec: u64, burst_bytes: u64, time: TimeSource) -> Self {
        let rate = rate_bytes_per_sec.max(1);
        let burst = burst_bytes.max(1);
        let max_sub_tokens = u128::from(burst).saturating_mul(SUB_TOKENS_PER_BYTE);
        Self {
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            max_sub_tokens,
            sub_tokens: max_sub_tokens,
            debt_sub_tokens: 0,
            time,
        }
    }

    pub const fn rate_bytes_per_sec(&self) -> u64 {
        self.rate_bytes_per_sec
    }

    pub const fn burst_bytes(&self) -> u64 {
        self.burst_bytes
    }

    /// Whole bytes currently available in the bucket without refilling.
    pub fn available_bytes(&self) -> u64 {
        (self.sub_tokens / SUB_TOKENS_PER_BYTE) as u64
    }

    /// Refill tokens using the elapsed time from the configured clock source.
    pub fn refill(&mut self) {
        let elapsed_ns = match &mut self.time {
            TimeSource::Clock {
                clock,
                last_refill_ms,
            } => {
                let now_ms = clock.now_ms();
                if now_ms <= *last_refill_ms {
                    return;
                }
                let delta_ms = now_ms - *last_refill_ms;
                *last_refill_ms = now_ms;
                u128::from(delta_ms).saturating_mul(1_000_000)
            }
            TimeSource::Monotonic { last_refill } => {
                let now = Instant::now();
                let elapsed = now.saturating_duration_since(*last_refill);
                if elapsed.is_zero() {
                    return;
                }
                *last_refill = now;
                elapsed.as_nanos()
            }
        };
        self.refill_elapsed_ns(elapsed_ns);
    }

    fn refill_elapsed_ns(&mut self, elapsed_ns: u128) {
        if elapsed_ns == 0 {
            return;
        }
        let added = elapsed_ns.saturating_mul(u128::from(self.rate_bytes_per_sec));
        if self.debt_sub_tokens > 0 {
            if added <= self.debt_sub_tokens {
                self.debt_sub_tokens -= added;
                return;
            }
            let net = added - self.debt_sub_tokens;
            self.debt_sub_tokens = 0;
            self.sub_tokens = self.sub_tokens.saturating_add(net).min(self.max_sub_tokens);
        } else {
            self.sub_tokens = self
                .sub_tokens
                .saturating_add(added)
                .min(self.max_sub_tokens);
        }
    }

    /// Return whether `needed_bytes` can be spent right now without blocking.
    ///
    /// Single items larger than `burst_bytes` are admitted once the bucket has refilled
    /// to a full burst, with the excess tracked as future refill debt in [`Self::spend`].
    pub fn can_spend(&self, needed_bytes: u64) -> bool {
        if needed_bytes == 0 {
            return true;
        }
        let available = self.available_bytes();
        available >= needed_bytes
            || (needed_bytes > self.burst_bytes && available >= self.burst_bytes)
    }

    /// Deduct `spent_bytes` from the bucket, recording any overshoot as future refill debt.
    pub fn spend(&mut self, spent_bytes: u64) {
        if spent_bytes == 0 {
            return;
        }
        let cost = u128::from(spent_bytes).saturating_mul(SUB_TOKENS_PER_BYTE);
        if cost <= self.sub_tokens {
            self.sub_tokens -= cost;
        } else {
            let deficit = cost - self.sub_tokens;
            self.sub_tokens = 0;
            self.debt_sub_tokens = self.debt_sub_tokens.saturating_add(deficit);
        }
    }

    /// Refill and atomically reserve `needed_bytes` if permitted without sleeping.
    pub fn try_acquire(&mut self, needed_bytes: u64) -> bool {
        self.refill();
        if !self.can_spend(needed_bytes) {
            return false;
        }
        self.spend(needed_bytes);
        true
    }

    /// Refill and consume `step_bytes` (must be `<= burst_bytes`), or return the bounded
    /// sleep slice needed before retrying.
    pub fn try_consume_step(&mut self, step_bytes: u64) -> Option<Duration> {
        self.refill();
        if step_bytes == 0 {
            return None;
        }
        let step = step_bytes.min(self.burst_bytes);
        if self.available_bytes() >= step {
            self.spend(step);
            None
        } else {
            Some(self.sleep_slice_for(step))
        }
    }

    fn sleep_slice_for(&self, step_bytes: u64) -> Duration {
        let target_sub = u128::from(step_bytes).saturating_mul(SUB_TOKENS_PER_BYTE);
        let deficit_sub = self
            .debt_sub_tokens
            .saturating_add(target_sub.saturating_sub(self.sub_tokens));
        let needed_ns = deficit_sub.div_ceil(u128::from(self.rate_bytes_per_sec));
        match &self.time {
            TimeSource::Clock { .. } => {
                let ms = u64::try_from(needed_ns.div_ceil(1_000_000))
                    .unwrap_or(u64::MAX)
                    .clamp(1, MAX_SLEEP_MILLIS);
                Duration::from_millis(ms)
            }
            TimeSource::Monotonic { .. } => {
                let ns = u64::try_from(needed_ns).unwrap_or(u64::MAX);
                Duration::from_nanos(ns).clamp(
                    Duration::from_micros(MIN_SLEEP_MICROS),
                    Duration::from_millis(MAX_SLEEP_MILLIS),
                )
            }
        }
    }

    /// Consume `bytes` tokens, sleeping in bounded interruptible slices until `deadline` or `stop`.
    /// Returns the total time spent sleeping for throttling observability and tests.
    pub fn acquire(
        &mut self,
        bytes: u64,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<Duration> {
        let mut remaining = bytes;
        let mut slept = Duration::ZERO;
        while remaining > 0 {
            let step = remaining.min(self.burst_bytes);
            loop {
                if stop.load(Ordering::Acquire) {
                    return Err(Error::ResourceExhausted(
                        "bandwidth throttle stopped".into(),
                    ));
                }
                let Some(wait) = self.try_consume_step(step) else {
                    remaining -= step;
                    break;
                };
                let now = Instant::now();
                if now >= deadline {
                    return Err(Error::ResourceExhausted(
                        "bandwidth throttle deadline exceeded".into(),
                    ));
                }
                let wait = wait.min(deadline.saturating_duration_since(now));
                if wait.is_zero() {
                    return Err(Error::ResourceExhausted(
                        "bandwidth throttle deadline exceeded".into(),
                    ));
                }
                let before = Instant::now();
                // Sync rate-limiter sleep inside dedicated pool background worker thread.
                #[allow(clippy::disallowed_methods)]
                thread::sleep(wait);
                slept = slept.saturating_add(before.elapsed());
            }
        }
        Ok(slept)
    }

    /// Acquire `bytes` from a `Mutex`-guarded [`BandwidthBucket`], dropping the lock between
    /// interruptible sleep slices and returning `Ok(false)` cleanly if `stop` is signalled.
    pub fn acquire_mutex_interruptible(
        bucket: &Mutex<Self>,
        bytes: u64,
        stop: &AtomicBool,
    ) -> Result<bool> {
        if bytes == 0 {
            return Ok(true);
        }
        let burst = bucket.lock().map_err(|_| poisoned())?.burst_bytes();
        let mut remaining = bytes;
        while remaining > 0 {
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let step = remaining.min(burst);
            let wait = {
                let mut guard = bucket.lock().map_err(|_| poisoned())?;
                guard.try_consume_step(step)
            };
            match wait {
                None => remaining -= step,
                Some(delay) => {
                    // Sync rate-limiter sleep inside dedicated pool background worker thread.
                    #[allow(clippy::disallowed_methods)]
                    thread::sleep(delay);
                }
            }
        }
        Ok(true)
    }
}

fn poisoned() -> Error {
    Error::OutcomeUnknown("bandwidth throttle mutex poisoned".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct ManualClock(AtomicU64);

    impl ManualClock {
        fn new(initial_ms: u64) -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(initial_ms)))
        }

        fn advance_ms(&self, delta_ms: u64) {
            self.0.fetch_add(delta_ms, Ordering::Release);
        }

        fn rewind_ms(&self, target_ms: u64) {
            self.0.store(target_ms, Ordering::Release);
        }
    }

    impl Clock for ManualClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }

    #[test]
    fn clock_bucket_refills_deterministically_and_clamps_to_burst() {
        let clock = ManualClock::new(10_000);
        let mut bucket = BandwidthBucket::with_clock(64 * 1024, 64 * 1024, clock.clone());
        assert_eq!(bucket.available_bytes(), 64 * 1024);
        assert!(bucket.can_spend(0));
        assert!(bucket.try_acquire(64 * 1024));
        assert_eq!(bucket.available_bytes(), 0);
        assert!(!bucket.try_acquire(1));

        // +500ms at 64 KiB/s refills exactly 32 KiB.
        clock.advance_ms(500);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 32 * 1024);
        assert!(!bucket.try_acquire(64 * 1024));
        assert!(bucket.try_acquire(32 * 1024));
        assert_eq!(bucket.available_bytes(), 0);

        // Advancing far ahead clamps at burst_bytes, never over-accumulates.
        clock.advance_ms(60_000);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 64 * 1024);

        // Backward clock jump is safely ignored.
        clock.rewind_ms(1_000);
        assert!(bucket.try_acquire(16 * 1024));
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 48 * 1024);
    }

    #[test]
    fn clock_bucket_tracks_overshoot_debt_for_items_exceeding_burst() {
        let clock = ManualClock::new(1_000);
        let mut bucket = BandwidthBucket::with_clock(1000, 1000, clock.clone());

        // Single 2500-byte item exceeds 1000-byte burst: allowed once full, incurs 1500B debt.
        assert!(bucket.can_spend(2500));
        assert!(bucket.try_acquire(2500));
        assert_eq!(bucket.available_bytes(), 0);

        // +1000ms pays 1000B of debt -> still 500B in debt, 0 available.
        clock.advance_ms(1000);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 0);
        assert!(!bucket.can_spend(1));

        // +500ms pays remaining 500B debt -> 0 available.
        clock.advance_ms(500);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 0);

        // +1000ms now refills a full 1000B burst.
        clock.advance_ms(1000);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 1000);
        assert!(bucket.can_spend(2500));
    }

    #[test]
    fn sub_millisecond_ticks_do_not_lose_fractional_tokens() {
        let clock = ManualClock::new(0);
        // 500 B/s: 1ms adds 0.5 bytes. Integer ms truncation would refill 0 bytes per 1ms tick.
        let mut bucket = BandwidthBucket::with_clock(500, 500, clock.clone());
        assert!(bucket.try_acquire(500));
        for _ in 0..1000 {
            clock.advance_ms(1);
            bucket.refill();
        }
        assert_eq!(bucket.available_bytes(), 500);
    }

    #[test]
    fn monotonic_acquire_enforces_rate_respects_stop_and_deadline() -> Result<()> {
        let stop = AtomicBool::new(false);
        let mut bucket = BandwidthBucket::new(1024 * 1024, 64 * 1024);
        let deadline = Instant::now() + Duration::from_secs(5);

        assert_eq!(bucket.acquire(0, deadline, &stop)?, Duration::ZERO);
        assert_eq!(bucket.acquire(64 * 1024, deadline, &stop)?, Duration::ZERO);

        let slept = bucket.acquire(128 * 1024, deadline, &stop)?;
        assert!(
            slept >= Duration::from_millis(80),
            "expected >= 80ms sleep for 128 KiB @ 1 MiB/s, got {slept:?}"
        );

        let expired_deadline = Instant::now();
        assert!(matches!(
            bucket.acquire(64 * 1024, expired_deadline, &stop),
            Err(Error::ResourceExhausted(_))
        ));

        stop.store(true, Ordering::Release);
        assert!(matches!(
            bucket.acquire(4096, Instant::now() + Duration::from_secs(5), &stop),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    }

    #[test]
    fn mutex_interruptible_acquire_returns_false_when_stopped_and_completes_when_refilled()
    -> Result<()> {
        let clock = ManualClock::new(1_000);
        let bucket = Arc::new(Mutex::new(BandwidthBucket::with_clock(
            1000,
            1000,
            clock.clone(),
        )));
        let stop = Arc::new(AtomicBool::new(false));

        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &bucket, 0, &stop
        )?);
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &bucket, 1000, &stop
        )?);

        // Spawn helper thread that advances the ManualClock after a short pause so the
        // mutex-guarded waiter acquires without holding the lock across sleeps.
        let clock_bg = clock.clone();
        let advancer = thread::spawn(move || {
            #[allow(clippy::disallowed_methods)]
            thread::sleep(Duration::from_millis(15));
            clock_bg.advance_ms(500);
        });
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &bucket, 500, &stop
        )?);
        let _ = advancer.join();

        stop.store(true, Ordering::Release);
        assert!(!BandwidthBucket::acquire_mutex_interruptible(
            &bucket, 500, &stop
        )?);
        Ok(())
    }

    #[test]
    fn zero_rate_and_burst_clamp_safely_to_one() {
        let clock = ManualClock::new(0);
        let mut bucket = BandwidthBucket::with_clock(0, 0, clock);
        assert_eq!(bucket.rate_bytes_per_sec(), 1);
        assert_eq!(bucket.burst_bytes(), 1);
        assert!(bucket.try_acquire(1));
        assert!(!bucket.try_acquire(1));
    }
}
