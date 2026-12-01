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
    use crate::test_support::ManualClock;

    #[test]
    fn clock_bucket_deterministic_refill_debt_fractional_and_clamping() {
        let clock = ManualClock::new(10_000);
        let mut bucket = BandwidthBucket::with_clock(64 * 1024, 64 * 1024, clock.clone());
        assert_eq!(bucket.available_bytes(), 64 * 1024);
        assert!(
            bucket.can_spend(0)
                && bucket.try_acquire(64 * 1024)
                && !bucket.try_acquire(1)
                && bucket.available_bytes() == 0
        );
        clock.advance_ms(500);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 32 * 1024);
        assert!(
            !bucket.try_acquire(64 * 1024)
                && bucket.try_acquire(32 * 1024)
                && bucket.available_bytes() == 0
        );
        clock.advance_ms(60_000);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 64 * 1024);
        clock.rewind_ms(1_000);
        assert!(bucket.try_acquire(16 * 1024));
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 48 * 1024);

        // Overshoot debt tracking.
        let clock = ManualClock::new(1_000);
        let mut debt = BandwidthBucket::with_clock(1000, 1000, clock.clone());
        assert!(debt.can_spend(2500) && debt.try_acquire(2500) && debt.available_bytes() == 0);
        for (dt, avail, spend) in [(1000, 0, false), (500, 0, false), (1000, 1000, true)] {
            clock.advance_ms(dt);
            debt.refill();
            assert_eq!((debt.available_bytes(), debt.can_spend(1)), (avail, spend));
        }
        assert!(debt.can_spend(2500));

        // Sub-millisecond fractional token accumulation + zero rate/burst clamping.
        let clock = ManualClock::new(0);
        let mut frac = BandwidthBucket::with_clock(500, 500, clock.clone());
        assert!(frac.try_acquire(500));
        for _ in 0..1000 {
            clock.advance_ms(1);
            frac.refill();
        }
        assert_eq!(frac.available_bytes(), 500);

        let mut zero = BandwidthBucket::with_clock(0, 0, clock);
        assert_eq!((zero.rate_bytes_per_sec(), zero.burst_bytes()), (1, 1));
        assert!(zero.try_acquire(1) && !zero.try_acquire(1));
    }

    #[test]
    fn monotonic_and_interruptible_acquire_enforce_rate_stop_and_deadline() -> Result<()> {
        let stop = AtomicBool::new(false);
        let mut bucket = BandwidthBucket::new(1024 * 1024, 64 * 1024);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            (
                bucket.acquire(0, deadline, &stop)?,
                bucket.acquire(64 * 1024, deadline, &stop)?
            ),
            (Duration::ZERO, Duration::ZERO)
        );
        let slept = bucket.acquire(128 * 1024, deadline, &stop)?;
        assert!(slept >= Duration::from_millis(80), "got {slept:?}");
        assert!(matches!(
            bucket.acquire(64 * 1024, Instant::now(), &stop),
            Err(Error::ResourceExhausted(_))
        ));
        stop.store(true, Ordering::Release);
        assert!(matches!(
            bucket.acquire(4096, Instant::now() + Duration::from_secs(5), &stop),
            Err(Error::ResourceExhausted(_))
        ));

        let clock = ManualClock::new(1_000);
        let mbucket = Arc::new(Mutex::new(BandwidthBucket::with_clock(
            1000,
            1000,
            clock.clone(),
        )));
        let mstop = Arc::new(AtomicBool::new(false));
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 0, &mstop
        )?);
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 1000, &mstop
        )?);
        let advancer = thread::spawn({
            let clock = clock.clone();
            move || {
                #[allow(clippy::disallowed_methods)]
                thread::sleep(Duration::from_millis(15));
                clock.advance_ms(500);
            }
        });
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 500, &mstop
        )?);
        let _ = advancer.join();
        mstop.store(true, Ordering::Release);
        assert!(!BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 500, &mstop
        )?);
        Ok(())
    }
}
