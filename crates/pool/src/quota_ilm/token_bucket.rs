use model::{Error, Result};
use std::sync::atomic::{AtomicU64, Ordering};

/// Rate-limiter admission decision returned by [`AtomicTokenBucket`] / [`super::QuotaEnforcer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow,
    Throttled { retry_after_ms: u64 },
}

/// Lock-free atomic token bucket using milli-token precision (`1 token = 1,000 milli-tokens`)
/// so `elapsed_ms * rate_per_sec` refills with zero millisecond rounding error.
pub struct AtomicTokenBucket {
    rate_per_sec: u64,
    max_milli_tokens: u64,
    milli_tokens: AtomicU64,
    last_refill_ms: AtomicU64,
}

impl AtomicTokenBucket {
    pub fn new(rate_per_sec: u64, initial_now_ms: u64) -> Result<Self> {
        if rate_per_sec == 0 {
            return Err(Error::InvalidArgument(
                "token bucket rate_per_sec must be >= 1",
            ));
        }
        let max_milli_tokens = rate_per_sec.saturating_mul(1000);
        Ok(Self {
            rate_per_sec,
            max_milli_tokens,
            milli_tokens: AtomicU64::new(max_milli_tokens),
            last_refill_ms: AtomicU64::new(initial_now_ms),
        })
    }

    pub const fn rate_per_sec(&self) -> u64 {
        self.rate_per_sec
    }

    /// Refill up to `now_ms` using a single winning CAS on `last_refill_ms`, then atomically
    /// attempt to consume `units` tokens.
    pub fn try_consume(&self, units: u64, now_ms: u64) -> RateLimitDecision {
        if units == 0 {
            return RateLimitDecision::Allow;
        }
        let cost_milli = units.saturating_mul(1000);
        if cost_milli > self.max_milli_tokens {
            return RateLimitDecision::Throttled {
                retry_after_ms: u64::MAX,
            };
        }

        // Single-winner time advancement prevents duplicate refill races across threads.
        loop {
            let prev_ms = self.last_refill_ms.load(Ordering::Acquire);
            if now_ms <= prev_ms {
                break;
            }
            if self
                .last_refill_ms
                .compare_exchange_weak(prev_ms, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let elapsed_ms = now_ms - prev_ms;
                let refill_milli = u128::from(elapsed_ms)
                    .saturating_mul(u128::from(self.rate_per_sec))
                    .min(u128::from(self.max_milli_tokens))
                    as u64;
                if refill_milli > 0 {
                    let _ =
                        self.milli_tokens
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                Some(cur.saturating_add(refill_milli).min(self.max_milli_tokens))
                            });
                }
                break;
            }
        }

        let mut cur = self.milli_tokens.load(Ordering::Acquire);
        loop {
            if cur < cost_milli {
                let deficit_milli = cost_milli - cur;
                let retry_after_ms = deficit_milli.div_ceil(self.rate_per_sec).max(1);
                return RateLimitDecision::Throttled { retry_after_ms };
            }
            match self.milli_tokens.compare_exchange_weak(
                cur,
                cur - cost_milli,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return RateLimitDecision::Allow,
                Err(observed) => cur = observed,
            }
        }
    }
}
