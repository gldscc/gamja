use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use super::{ReadViewRegistry, Store};
use crate::{Error, Result};

pub(crate) const EPOCH_SLOT_COUNT: usize = 256;
pub(crate) const SLOT_INACTIVE: u64 = u64::MAX;
pub(crate) const SLOT_PENDING: u64 = u64::MAX - 1;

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
            return Err(Error::InvalidArgument(
                "invalid snapshot pin TTL policy".into(),
            ));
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

/// Wait-free atomic EBR slot for one active read snapshot.
///
/// Ownership protocol:
/// - `generation == SLOT_INACTIVE`: slot is idle (`seq` is even).
/// - `generation == SLOT_PENDING`: caller exclusively owns the slot via `SLOT_INACTIVE -> SLOT_PENDING`
///   CAS while initializing metadata (`created_ns`, `revoked = false`, odd `seq`) and linearizing
///   `published` before publishing `generation < SLOT_PENDING`.
/// - `generation < SLOT_PENDING` and odd `seq`: slot is live; teardown (`release` or `try_expire`)
///   claims the slot exclusively via `seq -> seq.wrapping_add(1)` CAS before resetting `generation`
///   to `SLOT_INACTIVE`, preventing ABA across slot reuse.
pub(crate) struct EpochSlot {
    pub(crate) generation: AtomicU64,
    pub(crate) seq: AtomicU64,
    pub(crate) created_ns: AtomicU64,
    pub(crate) revoked: AtomicBool,
}

impl EpochSlot {
    pub(crate) const fn new() -> Self {
        Self {
            generation: AtomicU64::new(SLOT_INACTIVE),
            seq: AtomicU64::new(0),
            created_ns: AtomicU64::new(0),
            revoked: AtomicBool::new(false),
        }
    }

    pub(crate) fn try_acquire(&self, created_ns: u64) -> Option<u64> {
        if self
            .generation
            .compare_exchange(
                SLOT_INACTIVE,
                SLOT_PENDING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }
        let next_seq = self.seq.load(Ordering::Relaxed).wrapping_add(1);
        debug_assert!((next_seq & 1) == 1);
        self.created_ns.store(created_ns, Ordering::Relaxed);
        self.revoked.store(false, Ordering::Release);
        self.seq.store(next_seq, Ordering::Release);
        Some(next_seq)
    }

    #[inline]
    pub(crate) fn publish_generation(&self, generation: u64) {
        self.generation.store(generation, Ordering::SeqCst);
    }

    #[inline]
    pub(crate) fn is_revoked_for(&self, expected_seq: u64) -> bool {
        self.revoked.load(Ordering::Acquire) || self.seq.load(Ordering::Acquire) != expected_seq
    }

    pub(crate) fn release(&self, expected_seq: u64) {
        if self
            .seq
            .compare_exchange(
                expected_seq,
                expected_seq.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.generation.store(SLOT_INACTIVE, Ordering::SeqCst);
        }
    }

    #[inline]
    pub(crate) fn active_generation(&self) -> Option<u64> {
        let generation = self.generation.load(Ordering::SeqCst);
        if generation < SLOT_PENDING && !self.revoked.load(Ordering::Acquire) {
            Some(generation)
        } else {
            None
        }
    }

    pub(crate) fn snapshot_created_ns(&self, expected_seq: u64) -> Option<u64> {
        let seq1 = self.seq.load(Ordering::Acquire);
        if seq1 != expected_seq || (seq1 & 1) == 0 {
            return None;
        }
        let generation = self.generation.load(Ordering::Acquire);
        if generation >= SLOT_PENDING || self.revoked.load(Ordering::Acquire) {
            return None;
        }
        let created_ns = self.created_ns.load(Ordering::Acquire);
        let seq2 = self.seq.load(Ordering::Acquire);
        if seq1 == seq2 && !self.revoked.load(Ordering::Acquire) {
            Some(created_ns)
        } else {
            None
        }
    }

    pub(crate) fn active_created_ns(&self) -> Option<u64> {
        let seq1 = self.seq.load(Ordering::Acquire);
        if (seq1 & 1) == 0 {
            return None;
        }
        let generation = self.generation.load(Ordering::Acquire);
        if generation >= SLOT_PENDING || self.revoked.load(Ordering::Acquire) {
            return None;
        }
        let created_ns = self.created_ns.load(Ordering::Acquire);
        let seq2 = self.seq.load(Ordering::Acquire);
        if seq1 == seq2 { Some(created_ns) } else { None }
    }

    pub(crate) fn try_revoke_if_stale(&self, is_expired: impl FnOnce(u64) -> bool) -> bool {
        let seq = self.seq.load(Ordering::Acquire);
        if (seq & 1) == 0 {
            return false;
        }
        let generation = self.generation.load(Ordering::Acquire);
        if generation >= SLOT_PENDING || self.revoked.load(Ordering::Acquire) {
            return false;
        }
        let created_ns = self.created_ns.load(Ordering::Acquire);
        if self.seq.load(Ordering::Acquire) != seq || !is_expired(created_ns) {
            return false;
        }
        if self
            .seq
            .compare_exchange(
                seq,
                seq.wrapping_add(1),
                Ordering::SeqCst,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.revoked.store(true, Ordering::Release);
            self.generation.store(SLOT_INACTIVE, Ordering::SeqCst);
            return true;
        }
        false
    }
}

#[must_use = "dropping a SnapshotPin releases snapshot generation protection"]
pub(crate) struct SnapshotPin {
    pub view_id: u64,
    pub generation: u64,
    pub created: Instant,
    pub revoked: AtomicBool,
}

impl SnapshotPin {
    pub(crate) fn new(view_id: u64, generation: u64, created: Instant) -> Self {
        Self {
            view_id,
            generation,
            created,
            revoked: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }
}

/// Lightweight handle identifying either a wait-free `EpochSlot` or an overflow shard `SnapshotPin`.
#[derive(Clone)]
#[must_use = "dropping a PinHandle without tracking it leaves the snapshot pin unguarded"]
pub(crate) enum PinHandle {
    EpochSlot { idx: u16, seq: u64 },
    Overflow(Arc<SnapshotPin>),
}

/// Snapshot-owned pin view providing wait-free revocation checks without exposing registry lookup.
#[must_use = "holding SnapshotPinRef keeps the snapshot pin view active"]
pub(crate) struct SnapshotPinRef {
    pub(crate) handle: PinHandle,
    read_views: Arc<ReadViewRegistry>,
}

impl SnapshotPinRef {
    pub(crate) fn new(handle: PinHandle, read_views: Arc<ReadViewRegistry>) -> Self {
        Self { handle, read_views }
    }

    #[inline]
    pub(crate) fn is_revoked(&self) -> bool {
        self.read_views.is_pin_revoked(&self.handle)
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
        if self.is_fenced() || self.inner.admission.is_poisoned() {
            // Fail closed if fenced or admission is poisoned so callers never assume zero active readers.
            return Some(0);
        }
        self.inner.reads.views.min_active_reader_gen()
    }

    pub(super) fn min_active_reader_gen_checked(&self) -> Result<Option<u64>> {
        if self.is_fenced() {
            return Err(super::fenced());
        }
        if self.inner.admission.is_poisoned() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(super::lock_error());
        }
        Ok(self.inner.reads.views.min_active_reader_gen())
    }

    /// Age in seconds of the oldest currently pinned un-revoked read `Snapshot` (`0` if none active).
    pub fn oldest_pinned_snapshot_age_secs(&self) -> u64 {
        if self.is_fenced() || self.inner.admission.is_poisoned() {
            return 0;
        }
        self.inner
            .reads
            .views
            .oldest_pinned_age_secs(Instant::now())
    }

    /// Count active un-revoked read snapshots whose age at `now` is at least the effective pin TTL
    /// for `disk_usage_pct` (tightened at/above `high_pressure_disk_usage_pct`, default `90%`).
    pub fn snapshot_pin_pressure_expired(&self, now: Instant, disk_usage_pct: u8) -> usize {
        if self.is_fenced() || self.inner.admission.is_poisoned() {
            return 0;
        }
        let ttl = self.snapshot_pin_policy().effective_ttl(disk_usage_pct);
        self.inner.reads.views.count_expired_pins(now, ttl)
    }

    /// Revoke read `Snapshot` pins that have reached their effective TTL for `disk_usage_pct`.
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
        if self.is_fenced() || self.inner.admission.is_poisoned() {
            return 0;
        }
        let ttl = self.snapshot_pin_policy().effective_ttl(disk_usage_pct);
        let expired = self.inner.reads.views.expire_stale_pins(now, ttl);
        if expired > 0 {
            // Barrier: wait for all in-flight physical reads across every epoch shard to complete
            // so no revoked snapshot can ever observe a subsequently reclaimed extent.
            for shard in &self.inner.reads.epoch {
                let barrier = shard.0.write();
                drop(barrier);
            }
        }
        expired
    }
}
