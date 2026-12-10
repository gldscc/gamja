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

const SEQ_STATE_MASK: u64 = 0b11;
const SEQ_STEP: u64 = 0b100;
const STATE_INACTIVE: u64 = 0b00;
const STATE_ADMITTING: u64 = 0b01;
const STATE_LIVE: u64 = 0b10;
const STATE_ADMITTING_EXPIRED: u64 = 0b11;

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

/// Exclusive admission token for one `EpochSlot` while it is in `STATE_ADMITTING` (or
/// `STATE_ADMITTING_EXPIRED`).
///
/// Consuming this token via [`EpochSlot::finalize_admission`] transitions the slot to `STATE_LIVE`
/// and yields the finalized `live_seq` for `PinHandle::EpochSlot`. Every non-live exit must
/// consume it via [`EpochSlot::abort_admission`], which `ViewSlotGuard` enforces via RAII `Drop`.
#[derive(Debug)]
#[must_use = "an EpochSlotAdmission must be finalized or aborted to release the epoch slot"]
pub(crate) struct EpochSlotAdmission {
    seq: u64,
}

/// Result of attempting to expire one `EpochSlot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetireOutcome {
    NotExpired,
    /// Live slot transitioned `STATE_LIVE -> STATE_INACTIVE` (retired); the caller owns
    /// [`EpochSlot::release_retired`] after crossing every read-epoch barrier.
    RetiredLive,
    /// Admitting slot transitioned `STATE_ADMITTING -> STATE_ADMITTING_EXPIRED`; the admitting
    /// `ViewSlotGuard` remains the sole owner that releases `generation = SLOT_INACTIVE`.
    RevokedAdmitting,
}

/// Wait-free atomic EBR slot for one active read snapshot.
///
/// Single-owner state machine encoded in the low 2 bits of `seq` (`seq & 0b11`), with each
/// acquisition cycle advancing the upper bits by `SEQ_STEP` (`4`) to prevent ABA:
/// - `STATE_INACTIVE (0b00)` + `generation == SLOT_INACTIVE`: slot is idle and acquirable via
///   `SLOT_INACTIVE -> SLOT_PENDING` CAS.
/// - `STATE_ADMITTING (0b01)`: caller exclusively owns the slot through [`EpochSlotAdmission`].
///   `stage_generation` exposes candidate `< SLOT_PENDING` generations to `min_active_reader_gen`
///   across retries without making the slot releasable by expiry.
/// - `STATE_ADMITTING_EXPIRED (0b11)`: expiry revoked an in-progress admission via
///   `STATE_ADMITTING -> STATE_ADMITTING_EXPIRED` CAS without releasing `generation`. The
///   admitting guard fails closed (`stage_generation`/`finalize_admission` reject) and remains the
///   sole owner that advances `seq` to the next `STATE_INACTIVE` cycle and resets `generation =
///   SLOT_INACTIVE` in `abort_admission`.
/// - `STATE_LIVE (0b10)` + `generation < SLOT_PENDING`: slot is finalized; teardown (`release` or
///   `try_retire_if_stale`) claims the slot exclusively via `STATE_LIVE -> next STATE_INACTIVE`
///   CAS, preventing ABA and dual release.
/// - `STATE_INACTIVE (0b00)` + `generation < SLOT_PENDING`: slot is retired (logically revoked)
///   and owned exclusively by `RetiredPins` until every read-epoch barrier is crossed and
///   `release_retired` restores `generation = SLOT_INACTIVE`.
pub(crate) struct EpochSlot {
    generation: AtomicU64,
    seq: AtomicU64,
    created_ns: AtomicU64,
}

impl EpochSlot {
    pub(crate) const fn new() -> Self {
        Self {
            generation: AtomicU64::new(SLOT_INACTIVE),
            seq: AtomicU64::new(0),
            created_ns: AtomicU64::new(0),
        }
    }

    pub(crate) fn try_acquire(&self, created_ns: u64) -> Option<EpochSlotAdmission> {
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
        let base = self.seq.load(Ordering::Relaxed);
        debug_assert_eq!(base & SEQ_STATE_MASK, STATE_INACTIVE);
        let admitting_seq = base | STATE_ADMITTING;
        self.created_ns.store(created_ns, Ordering::Relaxed);
        self.seq.store(admitting_seq, Ordering::Release);
        Some(EpochSlotAdmission { seq: admitting_seq })
    }

    #[inline]
    pub(crate) fn is_admission_expired(&self, admission: &EpochSlotAdmission) -> bool {
        debug_assert_eq!(admission.seq & SEQ_STATE_MASK, STATE_ADMITTING);
        self.seq.load(Ordering::Acquire) != admission.seq
    }

    /// Stage a candidate root generation for reclaim visibility while keeping exclusive admission
    /// ownership. Fails closed if expiry has already revoked this admission.
    #[inline]
    pub(crate) fn stage_generation(
        &self,
        admission: &EpochSlotAdmission,
        generation: u64,
    ) -> Result<()> {
        debug_assert_eq!(admission.seq & SEQ_STATE_MASK, STATE_ADMITTING);
        debug_assert!(generation < SLOT_PENDING);
        if self.seq.load(Ordering::Acquire) != admission.seq {
            return Err(super::read::pin_expired());
        }
        self.generation.store(generation, Ordering::SeqCst);
        Ok(())
    }

    /// Atomically transition an owned admission from `STATE_ADMITTING` to `STATE_LIVE`, returning
    /// the finalized live sequence on success or returning the unfinalized token for RAII abort.
    pub(crate) fn finalize_admission(
        &self,
        admission: EpochSlotAdmission,
    ) -> std::result::Result<u64, EpochSlotAdmission> {
        debug_assert_eq!(admission.seq & SEQ_STATE_MASK, STATE_ADMITTING);
        debug_assert!(self.generation.load(Ordering::Acquire) < SLOT_PENDING);
        let live_seq = (admission.seq & !SEQ_STATE_MASK) | STATE_LIVE;
        match self.seq.compare_exchange(
            admission.seq,
            live_seq,
            Ordering::SeqCst,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(live_seq),
            Err(_) => Err(admission),
        }
    }

    /// Sole release path for an unfinalized admission (whether still `STATE_ADMITTING` or
    /// `STATE_ADMITTING_EXPIRED`). Advances `seq` to the next inactive cycle before clearing
    /// `generation = SLOT_INACTIVE` so no new acquirer or racing expiry can observe stale state.
    pub(crate) fn abort_admission(&self, admission: EpochSlotAdmission) {
        debug_assert_eq!(admission.seq & SEQ_STATE_MASK, STATE_ADMITTING);
        let next_inactive = (admission.seq & !SEQ_STATE_MASK).wrapping_add(SEQ_STEP);
        self.seq.store(next_inactive, Ordering::Release);
        self.generation.store(SLOT_INACTIVE, Ordering::SeqCst);
    }

    #[inline]
    pub(crate) fn is_revoked_for(&self, expected_live_seq: u64) -> bool {
        debug_assert_eq!(expected_live_seq & SEQ_STATE_MASK, STATE_LIVE);
        self.seq.load(Ordering::Acquire) != expected_live_seq
    }

    pub(crate) fn release(&self, expected_live_seq: u64) {
        debug_assert_eq!(expected_live_seq & SEQ_STATE_MASK, STATE_LIVE);
        let next_inactive = (expected_live_seq & !SEQ_STATE_MASK).wrapping_add(SEQ_STEP);
        if self
            .seq
            .compare_exchange(
                expected_live_seq,
                next_inactive,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.generation.store(SLOT_INACTIVE, Ordering::SeqCst);
        }
    }

    /// Generation protected from reclaim by this slot: staged admissions, live views, and retired
    /// views whose read-epoch barrier has not yet been crossed all count.
    #[inline]
    pub(crate) fn protected_generation(&self) -> Option<u64> {
        let generation = self.generation.load(Ordering::SeqCst);
        (generation < SLOT_PENDING).then_some(generation)
    }

    pub(crate) fn snapshot_created_ns(&self, expected_live_seq: u64) -> Option<u64> {
        debug_assert_eq!(expected_live_seq & SEQ_STATE_MASK, STATE_LIVE);
        let seq1 = self.seq.load(Ordering::Acquire);
        if seq1 != expected_live_seq {
            return None;
        }
        self.created_ns_for_seq(seq1)
    }

    pub(crate) fn active_created_ns(&self) -> Option<u64> {
        let seq1 = self.seq.load(Ordering::Acquire);
        if (seq1 & SEQ_STATE_MASK) != STATE_LIVE {
            return None;
        }
        self.created_ns_for_seq(seq1)
    }

    /// Creation timestamp validated against `seq` to prevent reading across slot reuse.
    fn created_ns_for_seq(&self, seq: u64) -> Option<u64> {
        let created_ns = self.created_ns.load(Ordering::Acquire);
        (self.seq.load(Ordering::Acquire) == seq).then_some(created_ns)
    }

    /// Logically revoke a stale live view (retiring it for barrier-guarded release) or mark an
    /// in-progress stale admission expired so its owning guard aborts and releases the slot.
    pub(crate) fn try_retire_if_stale(
        &self,
        mut is_expired: impl FnMut(u64) -> bool,
    ) -> RetireOutcome {
        let mut seq = self.seq.load(Ordering::Acquire);
        loop {
            let state = seq & SEQ_STATE_MASK;
            if state != STATE_LIVE && state != STATE_ADMITTING {
                return RetireOutcome::NotExpired;
            }
            let base = seq & !SEQ_STATE_MASK;
            let live_seq = base | STATE_LIVE;
            let created_ns = self.created_ns.load(Ordering::Acquire);
            let seq_check = self.seq.load(Ordering::Acquire);
            if seq_check != seq {
                if state == STATE_ADMITTING && seq_check == live_seq {
                    seq = live_seq;
                    continue;
                }
                return RetireOutcome::NotExpired;
            }
            if !is_expired(created_ns) {
                return RetireOutcome::NotExpired;
            }
            let (next_seq, outcome) = if state == STATE_LIVE {
                (base.wrapping_add(SEQ_STEP), RetireOutcome::RetiredLive)
            } else {
                (
                    base | STATE_ADMITTING_EXPIRED,
                    RetireOutcome::RevokedAdmitting,
                )
            };
            match self
                .seq
                .compare_exchange(seq, next_seq, Ordering::SeqCst, Ordering::Acquire)
            {
                Ok(_) => return outcome,
                Err(observed) if state == STATE_ADMITTING && observed == live_seq => {
                    // This exact acquisition just finalized `ADMITTING -> LIVE`; retry once to
                    // retire the newly live snapshot.
                    seq = live_seq;
                }
                Err(_) => return RetireOutcome::NotExpired,
            }
        }
    }

    /// Drop the reclaim protection of a slot this caller retired via [`Self::try_retire_if_stale`].
    pub(crate) fn release_retired(&self) {
        debug_assert_eq!(
            self.seq.load(Ordering::Acquire) & SEQ_STATE_MASK,
            STATE_INACTIVE
        );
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
        if retired.needs_read_barrier() {
            // Barrier: wait for all in-flight physical reads across every epoch shard to complete
            // while the retired generations still hold back reclaim.
            for shard in &self.inner.reads.epoch {
                let barrier = shard.0.write();
                drop(barrier);
            }
            self.inner.reads.views.release_retired(retired);
        }
        expired
    }
}
