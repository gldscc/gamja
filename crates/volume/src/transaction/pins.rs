use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use super::Store;
use crate::{Error, Result};

/// Default maximum lifetime of a pinned read `Snapshot` under normal disk usage (30 minutes).
pub const DEFAULT_SNAPSHOT_PIN_TTL: Duration = Duration::from_secs(1800);
/// Default tightened snapshot pin lifetime when disk usage reaches `HIGH_PRESSURE_DISK_USAGE_PCT` (5 minutes).
pub const DEFAULT_HIGH_PRESSURE_PIN_TTL: Duration = Duration::from_secs(300);
/// Disk usage percentage at/above which `high_pressure_pin_ttl` is enforced.
pub const HIGH_PRESSURE_DISK_USAGE_PCT: u8 = 90;

/// Policy governing snapshot pin starvation protection under normal and high disk pressure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPinPolicy {
    pub snapshot_pin_ttl: Duration,
    pub high_pressure_pin_ttl: Duration,
    pub high_pressure_disk_usage_pct: u8,
}

impl Default for SnapshotPinPolicy {
    fn default() -> Self {
        Self {
            snapshot_pin_ttl: DEFAULT_SNAPSHOT_PIN_TTL,
            high_pressure_pin_ttl: DEFAULT_HIGH_PRESSURE_PIN_TTL,
            high_pressure_disk_usage_pct: HIGH_PRESSURE_DISK_USAGE_PCT,
        }
    }
}

impl SnapshotPinPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.snapshot_pin_ttl.is_zero()
            || self.high_pressure_pin_ttl.is_zero()
            || self.high_pressure_pin_ttl > self.snapshot_pin_ttl
            || self.high_pressure_disk_usage_pct == 0
            || self.high_pressure_disk_usage_pct > 100
        {
            return Err(Error::InvalidArgument("invalid snapshot pin TTL policy"));
        }
        Ok(())
    }

    pub const fn effective_ttl(&self, disk_usage_pct: u8) -> Duration {
        if disk_usage_pct >= self.high_pressure_disk_usage_pct {
            self.high_pressure_pin_ttl
        } else {
            self.snapshot_pin_ttl
        }
    }
}

pub(crate) struct SnapshotPin {
    pub generation: u64,
    pub created: Instant,
    pub revoked: AtomicBool,
}

impl SnapshotPin {
    pub(crate) fn new(generation: u64, created: Instant) -> Self {
        Self {
            generation,
            created,
            revoked: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }
}

impl Store {
    /// Configure normal and high-pressure snapshot pin TTLs for starvation protection.
    pub fn set_snapshot_pin_policy(&self, policy: SnapshotPinPolicy) -> Result<()> {
        policy.validate()?;
        *self.inner.lock_pin_policy()? = policy;
        Ok(())
    }

    /// Return the currently configured snapshot pin TTL policy.
    pub fn snapshot_pin_policy(&self) -> SnapshotPinPolicy {
        let Ok(policy) = self.inner.lock_pin_policy() else {
            return SnapshotPinPolicy::default();
        };
        *policy
    }

    /// Lowest root generation pinned by any currently active, un-revoked read `Snapshot`.
    /// Returns `None` when no live un-revoked read snapshots exist.
    pub fn min_active_reader_gen(&self) -> Option<u64> {
        let Ok(admission) = self.inner.lock_admission() else {
            // Fail closed if admission is poisoned so callers never assume zero active readers.
            return Some(0);
        };
        admission.min_active_reader_gen()
    }

    pub(super) fn min_active_reader_gen_checked(&self) -> Result<Option<u64>> {
        Ok(self.inner.lock_admission()?.min_active_reader_gen())
    }

    /// Age in seconds of the oldest currently pinned un-revoked read `Snapshot` (`0` if none active).
    pub fn oldest_pinned_snapshot_age_secs(&self) -> u64 {
        let Ok(admission) = self.inner.lock_admission() else {
            return 0;
        };
        admission.oldest_pinned_age_secs(Instant::now())
    }

    /// Count active un-revoked read snapshots whose age at `now` exceeds the effective pin TTL
    /// for `disk_usage_pct` (tightened at/above `high_pressure_disk_usage_pct`, default `90%`).
    pub fn snapshot_pin_pressure_expired(&self, now: Instant, disk_usage_pct: u8) -> usize {
        let ttl = self.snapshot_pin_policy().effective_ttl(disk_usage_pct);
        let Ok(admission) = self.inner.lock_admission() else {
            return 0;
        };
        admission
            .active_views
            .values()
            .filter(|pin| !pin.is_revoked() && now.saturating_duration_since(pin.created) >= ttl)
            .count()
    }

    /// Revoke zombie read `Snapshot` pins exceeding their effective TTL for `disk_usage_pct`.
    ///
    /// Acquires all 64 `read_epoch` write barriers after marking pins revoked so every in-flight
    /// physical read on a revoked snapshot finishes before this method returns. Subsequent reads
    /// through any revoked `Snapshot` fail closed with `Error::Conflict` and never touch freed
    /// or reused segments, allowing `min_active_reader_gen` to advance safely.
    pub fn expire_stale_snapshot_pins(&self, disk_usage_pct: u8) -> u64 {
        self.expire_stale_snapshot_pins_at(Instant::now(), disk_usage_pct)
    }

    /// Deterministic variant of [`Self::expire_stale_snapshot_pins`] evaluated at `now`.
    pub fn expire_stale_snapshot_pins_at(&self, now: Instant, disk_usage_pct: u8) -> u64 {
        let ttl = self.snapshot_pin_policy().effective_ttl(disk_usage_pct);
        let mut expired = 0u64;
        {
            let Ok(mut admission) = self.inner.lock_admission() else {
                return 0;
            };
            let mut revoked_ids = Vec::new();
            for (&id, pin) in &admission.active_views {
                if !pin.is_revoked() && now.saturating_duration_since(pin.created) >= ttl {
                    pin.revoked.store(true, Ordering::Release);
                    revoked_ids.push(id);
                    expired = expired.saturating_add(1);
                }
            }
            for id in revoked_ids {
                admission.active_views.remove(&id);
            }
        }
        if expired > 0 {
            // Barrier: wait for all in-flight physical reads across every epoch shard to complete
            // so no revoked snapshot can ever observe a subsequently reclaimed extent.
            for shard in &self.inner.read_epoch {
                let barrier = shard.0.write();
                drop(barrier);
            }
        }
        expired
    }
}
