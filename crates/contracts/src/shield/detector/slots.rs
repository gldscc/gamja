#![forbid(unsafe_code)]
//! Per-slot synchronized cache-line-aligned sliding-window table for `ShieldDetector`.

use model::{Error, Result};
use parking_lot::Mutex;

pub(super) const SLOT_TABLE_LEN: usize = 1024;
pub(super) const PROBE_LEN: usize = 4;

#[derive(Clone, Copy, Debug)]
pub(super) struct SlotState {
    pub(super) tag: u64,
    pub(super) window_start_ms: u64,
    pub(super) last_alert_ms: Option<u64>,
    pub(super) last_alert_definite: bool,
    pub(super) burst_ops: u64,
    pub(super) raw_bytes: u64,
    pub(super) compressed_bytes: u64,
    pub(super) overwrite_ops: u64,
    pub(super) delete_ops: u64,
    pub(super) extension_mutated_ops: u64,
    pub(super) ransom_note_detected: bool,
}

impl SlotState {
    pub(super) const fn empty() -> Self {
        Self {
            tag: 0,
            window_start_ms: 0,
            last_alert_ms: None,
            last_alert_definite: false,
            burst_ops: 0,
            raw_bytes: 0,
            compressed_bytes: 0,
            overwrite_ops: 0,
            delete_ops: 0,
            extension_mutated_ops: 0,
            ransom_note_detected: false,
        }
    }

    pub(super) fn is_occupied(&self) -> bool {
        self.tag != 0
    }

    pub(super) fn is_expired(&self, now_ms: u64, window_ms: u64) -> bool {
        self.tag != 0 && now_ms.saturating_sub(self.window_start_ms) >= window_ms
    }

    /// Returns `true` when `now_ms` is at least one full window behind the active window start.
    pub(super) fn is_stale_observation(&self, now_ms: u64, window_ms: u64) -> bool {
        self.tag != 0 && self.window_start_ms.saturating_sub(now_ms) >= window_ms
    }

    pub(super) fn claim(&mut self, tag: u64, now_ms: u64) {
        self.tag = tag;
        self.window_start_ms = now_ms;
        self.last_alert_ms = None;
        self.reset_counters();
    }

    pub(super) fn roll_window_if_expired(&mut self, now_ms: u64, window_ms: u64) {
        if self.is_expired(now_ms, window_ms) {
            self.window_start_ms = now_ms;
            self.reset_counters();
        }
    }

    fn reset_counters(&mut self) {
        self.last_alert_definite = false;
        self.burst_ops = 0;
        self.raw_bytes = 0;
        self.compressed_bytes = 0;
        self.overwrite_ops = 0;
        self.delete_ops = 0;
        self.extension_mutated_ops = 0;
        self.ransom_note_detected = false;
    }
}

#[repr(align(64))]
pub(super) struct Slot {
    state: Mutex<SlotState>,
}

impl Slot {
    pub(super) const fn new() -> Self {
        Self {
            state: Mutex::new(SlotState::empty()),
        }
    }

    pub(super) fn is_occupied(&self) -> bool {
        self.state.lock().is_occupied()
    }
}

/// Result of attempting to apply an observation to a claimed slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimOutcome<T> {
    Applied(T),
    StaleObservation,
    TableSaturated,
}

fn alloc_slot_vec() -> Vec<Slot> {
    let mut vec = Vec::with_capacity(SLOT_TABLE_LEN);
    for _ in 0..SLOT_TABLE_LEN {
        vec.push(Slot::new());
    }
    vec
}

pub(super) fn try_alloc_slot_table() -> Result<Box<[Slot; SLOT_TABLE_LEN]>> {
    alloc_slot_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| Error::ResourceExhausted("failed to initialize shield slot table".into()))
}

pub(super) fn alloc_slot_table_infallible() -> Box<[Slot; SLOT_TABLE_LEN]> {
    // Size is fixed to SLOT_TABLE_LEN == 1024; fallback unreachable.
    match alloc_slot_vec().into_boxed_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => loop {
            std::hint::spin_loop();
        },
    }
}

/// Run `f` while holding the slot lock for an active (non-expired) slot owned by `tag`.
/// Returns `None` if no active slot exists for `tag` or if `now_ms` is stale relative to the slot.
pub(super) fn with_active_slot<T>(
    slots: &[Slot; SLOT_TABLE_LEN],
    tag: u64,
    now_ms: u64,
    window_ms: u64,
    f: impl FnOnce(&mut SlotState) -> Option<T>,
) -> Option<T> {
    let base = (tag as usize) & (SLOT_TABLE_LEN - 1);
    for offset in 0..PROBE_LEN {
        let idx = (base + offset) & (SLOT_TABLE_LEN - 1);
        let mut guard = slots[idx].state.lock();
        if guard.tag == tag {
            if guard.is_expired(now_ms, window_ms) || guard.is_stale_observation(now_ms, window_ms)
            {
                return None;
            }
            return f(&mut guard);
        }
    }
    None
}

/// Locate an existing slot for `tag` or claim an empty/expired slot in its probe window,
/// then run `f` atomically under that slot's lock.
///
/// Never aliases another active identity's slot: returns [`ClaimOutcome::TableSaturated`]
/// when every slot in the probe window is actively owned by another identity.
pub(super) fn with_claimed_slot<T>(
    slots: &[Slot; SLOT_TABLE_LEN],
    tag: u64,
    now_ms: u64,
    window_ms: u64,
    f: impl FnOnce(&mut SlotState) -> T,
) -> ClaimOutcome<T> {
    let base = (tag as usize) & (SLOT_TABLE_LEN - 1);

    // Pass 1: prefer an existing slot already owned by `tag`.
    for offset in 0..PROBE_LEN {
        let idx = (base + offset) & (SLOT_TABLE_LEN - 1);
        let mut guard = slots[idx].state.lock();
        if guard.tag == tag {
            if guard.is_stale_observation(now_ms, window_ms) {
                return ClaimOutcome::StaleObservation;
            }
            guard.roll_window_if_expired(now_ms, window_ms);
            return ClaimOutcome::Applied(f(&mut guard));
        }
    }

    // Pass 2: claim the first empty or expired slot in canonical probe order.
    for offset in 0..PROBE_LEN {
        let idx = (base + offset) & (SLOT_TABLE_LEN - 1);
        let mut guard = slots[idx].state.lock();
        if guard.tag == tag {
            if guard.is_stale_observation(now_ms, window_ms) {
                return ClaimOutcome::StaleObservation;
            }
            guard.roll_window_if_expired(now_ms, window_ms);
            return ClaimOutcome::Applied(f(&mut guard));
        }
        if !guard.is_occupied() || guard.is_expired(now_ms, window_ms) {
            guard.claim(tag, now_ms);
            return ClaimOutcome::Applied(f(&mut guard));
        }
    }

    ClaimOutcome::TableSaturated
}

pub(super) fn hash_principal_bucket(principal: &str, bucket: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in principal.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x100000001b3);
    for b in bucket.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    // SplitMix64 finalizer for uniform low bits in 1024-slot index.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^= h >> 31;
    if h == 0 { 1 } else { h }
}
