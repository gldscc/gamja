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
///   CAS while initializing metadata (`created_ns`, odd `seq`) and linearizing `published` before
///   publishing `generation < SLOT_PENDING`.
/// - `generation < SLOT_PENDING` and odd `seq`: slot is live; teardown (`release` or
///   `try_retire_if_stale`) claims the slot exclusively via `seq -> seq.wrapping_add(1)` CAS,
///   preventing ABA across slot reuse.
/// - `generation < SLOT_PENDING` and even `seq`: slot is retired (logically revoked) but its
///   generation still protects reclaim until the expiring caller crosses every read-epoch barrier
///   and calls `release_retired`. Slot reuse is impossible while `generation != SLOT_INACTIVE`.
pub(crate) struct EpochSlot {
    pub(crate) generation: AtomicU64,
    pub(crate) seq: AtomicU64,
    pub(crate) created_ns: AtomicU64,
}

impl EpochSlot {
    pub(crate) const fn new() -> Self {
        Self {
            generation: AtomicU64::new(SLOT_INACTIVE),
            seq: AtomicU64::new(0),
            created_ns: AtomicU64::new(0),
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
        self.seq.store(next_seq, Ordering::Release);
        Some(next_seq)
    }

    #[inline]
    pub(crate) fn publish_generation(&self, generation: u64) {
        self.generation.store(generation, Ordering::SeqCst);
    }

    #[inline]
    pub(crate) fn is_revoked_for(&self, expected_seq: u64) -> bool {
        self.seq.load(Ordering::Acquire) != expected_seq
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

    /// Generation protected from reclaim by this slot: live views and retired views whose
    /// read-epoch barrier has not yet been crossed both count.
    #[inline]
    pub(crate) fn protected_generation(&self) -> Option<u64> {
        let generation = self.generation.load(Ordering::SeqCst);
        (generation < SLOT_PENDING).then_some(generation)
    }

    pub(crate) fn snapshot_created_ns(&self, expected_seq: u64) -> Option<u64> {
        let seq1 = self.seq.load(Ordering::Acquire);
        if seq1 != expected_seq || (seq1 & 1) == 0 {
            return None;
        }
        self.live_created_ns(seq1)
    }

    pub(crate) fn active_created_ns(&self) -> Option<u64> {
        let seq1 = self.seq.load(Ordering::Acquire);
        self.live_created_ns(seq1)
    }

    /// Creation timestamp of the live view identified by odd `seq`, or `None` once it is
    /// released, retired, or still pending publication.
    fn live_created_ns(&self, seq: u64) -> Option<u64> {
        if (seq & 1) == 0 || self.generation.load(Ordering::Acquire) >= SLOT_PENDING {
            return None;
        }
        let created_ns = self.created_ns.load(Ordering::Acquire);
        (self.seq.load(Ordering::Acquire) == seq).then_some(created_ns)
    }

    /// Logically revoke a stale live view while keeping its generation protected from reclaim.
    ///
    /// The caller owns the retired slot and must call [`Self::release_retired`] only after every
    /// read-epoch barrier has been crossed.
    pub(crate) fn try_retire_if_stale(&self, is_expired: impl FnOnce(u64) -> bool) -> bool {
        let seq = self.seq.load(Ordering::Acquire);
        let Some(created_ns) = self.live_created_ns(seq) else {
            return false;
        };
        is_expired(created_ns)
            && self
                .seq
                .compare_exchange(
                    seq,
                    seq.wrapping_add(1),
                    Ordering::SeqCst,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    /// Drop the reclaim protection of a slot this caller retired via [`Self::try_retire_if_stale`].
    pub(crate) fn release_retired(&self) {
        debug_assert!((self.seq.load(Ordering::Acquire) & 1) == 0);
        debug_assert!(self.generation.load(Ordering::Acquire) < SLOT_PENDING);
        self.generation.store(SLOT_INACTIVE, Ordering::SeqCst);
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

    /// Lowest root generation protected by any registered read `Snapshot`: live pins and revoked
    /// pins whose in-flight reads have not yet drained through the expiry read-epoch barrier.
    /// Returns `None` when no protected read snapshots exist.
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
    /// Revocation is split from the release of reclaim protection: pins are first marked revoked
    /// while their generations stay visible to `min_active_reader_gen`, then all 64 `read_epoch`
    /// write barriers are crossed so every in-flight physical read on a revoked snapshot drains,
    /// and only then is the protection released. Subsequent reads through any revoked `Snapshot`
    /// fail closed with `Error::Conflict`, so concurrent online reclaim can never free or reuse a
    /// segment that an admitted read still touches.
    pub fn expire_stale_snapshot_pins(&self, disk_usage_pct: u8) -> u64 {
        self.expire_stale_snapshot_pins_at(Instant::now(), disk_usage_pct)
    }

    /// Deterministic variant of [`Self::expire_stale_snapshot_pins`] evaluated at `now`.
    pub fn expire_stale_snapshot_pins_at(&self, now: Instant, disk_usage_pct: u8) -> u64 {
        if self.is_fenced() || self.inner.admission.is_poisoned() {
            return 0;
        }
        let ttl = self.snapshot_pin_policy().effective_ttl(disk_usage_pct);
        let retired = self.inner.reads.views.retire_stale_pins(now, ttl);
        if retired.is_empty() {
            return 0;
        }
        let expired = retired.len();
        // Barrier: wait for all in-flight physical reads across every epoch shard to complete
        // while the retired generations still hold back reclaim.
        for shard in &self.inner.reads.epoch {
            let barrier = shard.0.write();
            drop(barrier);
        }
        self.inner.reads.views.release_retired(retired);
        expired
    }
}
