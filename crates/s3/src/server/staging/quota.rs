//! Pure in-memory byte quota separating local in-flight staging from reconciled durable stripes.
//!
//! Keeping `inflight` (uncommitted local staging/reservations on this gateway) strictly separate
//! from `durable` (cluster-wide bytes committed on `quota#00..63` stripes) guarantees that:
//! - Durable refunds and cross-gateway stripe reconciliations never subtract from live local
//!   in-flight staging bytes.
//! - Startup needs only a single `read_quota` snapshot (no separate reservation scan race).
//! - Any durable bytes reclaimed by another gateway are reconciled cleanly on cleanup without
//!   permanently leaking into the startup counter.

use parking_lot::Mutex;
use s3s::S3Result;

#[derive(Default)]
struct QuotaCounters {
    durable: u64,
    inflight: u64,
}

pub(crate) struct Quota {
    counters: Mutex<QuotaCounters>,
    limit: u64,
}

impl Quota {
    pub(crate) fn with_used(durable_bytes: u64, limit: u64) -> model::Result<Self> {
        if durable_bytes > limit {
            return Err(model::Error::ResourceExhausted(
                "S3 staging quota already exceeds configured limit"
                    .to_owned()
                    .into(),
            ));
        }
        Ok(Self {
            counters: Mutex::new(QuotaCounters {
                durable: durable_bytes,
                inflight: 0,
            }),
            limit,
        })
    }

    #[cfg(test)]
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            counters: Mutex::new(QuotaCounters::default()),
            limit,
        }
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> u64 {
        let c = self.counters.lock();
        c.durable.saturating_add(c.inflight)
    }

    #[cfg(test)]
    pub(crate) fn inflight(&self) -> u64 {
        self.counters.lock().inflight
    }

    #[cfg(test)]
    pub(crate) fn durable(&self) -> u64 {
        self.counters.lock().durable
    }

    /// Reserve local in-flight staging bytes before committing to durable quota stripes.
    pub(crate) fn reserve(&self, bytes: u64) -> S3Result<()> {
        let mut c = self.counters.lock();
        let next = c
            .durable
            .checked_add(c.inflight)
            .and_then(|total| total.checked_add(bytes))
            .filter(|total| *total <= self.limit)
            .ok_or_else(|| s3s::s3_error!(SlowDown, "Staging quota exhausted"))?;
        let _ = next;
        c.inflight = c.inflight.saturating_add(bytes);
        Ok(())
    }

    /// Release local in-flight staging bytes (never touches `durable`).
    pub(crate) fn release(&self, bytes: u64) {
        let mut c = self.counters.lock();
        c.inflight = c.inflight.saturating_sub(bytes);
    }

    /// Atomically transfer committed local in-flight bytes to the durable counter.
    pub(crate) fn commit_inflight(&self, bytes: u64) {
        let mut c = self.counters.lock();
        let moved = bytes.min(c.inflight);
        c.inflight -= moved;
        c.durable = c.durable.saturating_add(moved);
    }

    /// Release durable bytes after a committed stripe decrement (never touches `inflight`).
    pub(crate) fn release_durable(&self, bytes: u64) {
        let mut c = self.counters.lock();
        c.durable = c.durable.saturating_sub(bytes);
    }

    /// Reconcile the durable counter with an authoritative `read_quota` stripe snapshot
    /// (never touches `inflight`).
    pub(crate) fn reconcile_durable(&self, observed_durable: u64) {
        let mut c = self.counters.lock();
        c.durable = observed_durable;
    }
}
