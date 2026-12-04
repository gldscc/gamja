//! Pure in-memory atomic byte quota for staged request payloads and pending multipart uploads.

use std::sync::atomic::{AtomicU64, Ordering};

use s3s::S3Result;

pub(crate) struct Quota {
    used: AtomicU64,
    limit: u64,
}

impl Quota {
    pub(crate) fn with_used(used: u64, limit: u64) -> model::Result<Self> {
        if used > limit {
            return Err(model::Error::ResourceExhausted(
                "S3 staging quota already exceeds configured limit"
                    .to_owned()
                    .into(),
            ));
        }
        Ok(Self {
            used: AtomicU64::new(used),
            limit,
        })
    }

    #[cfg(test)]
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    pub(crate) fn reserve(&self, bytes: u64) -> S3Result<()> {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|value| *value <= self.limit)
            })
            .map(|_| ())
            .map_err(|_| s3s::s3_error!(SlowDown, "Staging quota exhausted"))
    }

    pub(crate) fn release(&self, bytes: u64) {
        let _ = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(bytes))
            });
    }
}
