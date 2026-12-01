#![forbid(unsafe_code)]
//! Lock-free cache-line-aligned sliding-window slot table for `ShieldDetector`.

use model::{Error, Result};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(super) const SLOT_TABLE_LEN: usize = 1024;
const PROBE_LEN: usize = 4;

#[repr(align(64))]
pub(super) struct AtomicSlot {
    pub(super) tag: AtomicU64,
    pub(super) window_start_ms: AtomicU64,
    pub(super) last_alert_ms: AtomicU64,
    pub(super) last_alert_definite: AtomicBool,
    pub(super) burst_ops: AtomicU64,
    pub(super) raw_bytes: AtomicU64,
    pub(super) compressed_bytes: AtomicU64,
    pub(super) overwrite_ops: AtomicU64,
    pub(super) delete_ops: AtomicU64,
    pub(super) extension_mutated_ops: AtomicU64,
    pub(super) ransom_note_detected: AtomicBool,
}

impl AtomicSlot {
    pub(super) const fn new() -> Self {
        Self {
            tag: AtomicU64::new(0),
            window_start_ms: AtomicU64::new(0),
            last_alert_ms: AtomicU64::new(0),
            last_alert_definite: AtomicBool::new(false),
            burst_ops: AtomicU64::new(0),
            raw_bytes: AtomicU64::new(0),
            compressed_bytes: AtomicU64::new(0),
            overwrite_ops: AtomicU64::new(0),
            delete_ops: AtomicU64::new(0),
            extension_mutated_ops: AtomicU64::new(0),
            ransom_note_detected: AtomicBool::new(false),
        }
    }
}

fn alloc_slot_vec() -> Vec<AtomicSlot> {
    let mut vec = Vec::with_capacity(SLOT_TABLE_LEN);
    for _ in 0..SLOT_TABLE_LEN {
        vec.push(AtomicSlot::new());
    }
    vec
}

pub(super) fn try_alloc_slot_table() -> Result<Box<[AtomicSlot; SLOT_TABLE_LEN]>> {
    alloc_slot_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| Error::ResourceExhausted("failed to initialize shield slot table".into()))
}

pub(super) fn alloc_slot_table_infallible() -> Box<[AtomicSlot; SLOT_TABLE_LEN]> {
    // Size is fixed to SLOT_TABLE_LEN == 1024; fallback unreachable.
    match alloc_slot_vec().into_boxed_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => loop {
            std::hint::spin_loop();
        },
    }
}

pub(super) fn roll_window_if_expired(slot: &AtomicSlot, now_ms: u64, window_ms: u64) {
    let start = slot.window_start_ms.load(Ordering::Relaxed);
    if (start == 0 || now_ms.saturating_sub(start) >= window_ms)
        && slot
            .window_start_ms
            .compare_exchange(start, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    {
        reset_slot_counters(slot);
    }
}

pub(super) fn find_active_slot(
    slots: &[AtomicSlot; SLOT_TABLE_LEN],
    tag: u64,
    now_ms: u64,
    window_ms: u64,
) -> Option<&AtomicSlot> {
    let base = (tag as usize) & (SLOT_TABLE_LEN - 1);
    for offset in 0..PROBE_LEN {
        let idx = (base + offset) & (SLOT_TABLE_LEN - 1);
        let slot = &slots[idx];
        if slot.tag.load(Ordering::Acquire) == tag {
            let start = slot.window_start_ms.load(Ordering::Relaxed);
            if start == 0 || now_ms.saturating_sub(start) >= window_ms {
                return None;
            }
            return Some(slot);
        }
    }
    None
}

pub(super) fn locate_or_claim_slot(
    slots: &[AtomicSlot; SLOT_TABLE_LEN],
    tag: u64,
    now_ms: u64,
    window_ms: u64,
) -> Option<&AtomicSlot> {
    let base = (tag as usize) & (SLOT_TABLE_LEN - 1);
    let mut stale_candidate: Option<(usize, u64)> = None;

    for offset in 0..PROBE_LEN {
        let idx = (base + offset) & (SLOT_TABLE_LEN - 1);
        let slot = &slots[idx];
        let existing = slot.tag.load(Ordering::Acquire);
        if existing == tag {
            return Some(slot);
        }
        if existing == 0 {
            match slot
                .tag
                .compare_exchange(0, tag, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    reset_slot(slot, now_ms);
                    return Some(slot);
                }
                Err(actual) if actual == tag => return Some(slot),
                Err(_) => {}
            }
        } else if stale_candidate.is_none() {
            let start = slot.window_start_ms.load(Ordering::Relaxed);
            if start != 0 && now_ms.saturating_sub(start) >= window_ms {
                stale_candidate = Some((idx, existing));
            }
        }
    }

    if let Some((idx, stale_tag)) = stale_candidate {
        let slot = &slots[idx];
        if slot
            .tag
            .compare_exchange(stale_tag, tag, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            reset_slot(slot, now_ms);
            return Some(slot);
        }
    }

    Some(&slots[base])
}

fn reset_slot_counters(slot: &AtomicSlot) {
    slot.last_alert_definite.store(false, Ordering::Release);
    slot.burst_ops.store(0, Ordering::Release);
    slot.raw_bytes.store(0, Ordering::Release);
    slot.compressed_bytes.store(0, Ordering::Release);
    slot.overwrite_ops.store(0, Ordering::Release);
    slot.delete_ops.store(0, Ordering::Release);
    slot.extension_mutated_ops.store(0, Ordering::Release);
    slot.ransom_note_detected.store(false, Ordering::Release);
}

fn reset_slot(slot: &AtomicSlot, now_ms: u64) {
    slot.window_start_ms.store(now_ms, Ordering::Release);
    slot.last_alert_ms.store(0, Ordering::Release);
    reset_slot_counters(slot);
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
