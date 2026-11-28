#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware burst detector consuming existing FastCDC/Zstd ratios.

#[cfg(test)]
mod tests;

use contracts::security_shield::{RansomwareAlertPayload, ShieldPolicy};
use model::{Error, Result};
use std::sync::{
    RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

const SLOT_TABLE_LEN: usize = 1024;
const PROBE_LEN: usize = 4;
const PPM_SCALE: u128 = 1_000_000;

const PRECOMPRESSED_EXTENSIONS: &[&str] = &[
    "jpg",
    "jpeg",
    "png",
    "webp",
    "gif",
    "mp4",
    "mov",
    "mkv",
    "mp3",
    "aac",
    "flac",
    "gz",
    "zst",
    "zip",
    "7z",
    "xz",
    "br",
    "lz4",
    "parquet",
    "safetensors",
    "orc",
    "wasm",
];

#[repr(align(64))]
struct AtomicSlot {
    tag: AtomicU64,
    window_start_ms: AtomicU64,
    last_alert_ms: AtomicU64,
    burst_ops: AtomicU64,
    raw_bytes: AtomicU64,
    compressed_bytes: AtomicU64,
}

impl AtomicSlot {
    const fn new() -> Self {
        Self {
            tag: AtomicU64::new(0),
            window_start_ms: AtomicU64::new(0),
            last_alert_ms: AtomicU64::new(0),
            burst_ops: AtomicU64::new(0),
            raw_bytes: AtomicU64::new(0),
            compressed_bytes: AtomicU64::new(0),
        }
    }
}

/// Wait-free / lock-free fixed-size sliding-window burst detector.
///
/// Consumes `(raw_bytes, compressed_bytes)` already produced by the FastCDC/Zstd pipeline
/// with zero heap allocations and zero mutexes on the normal write path.
pub struct ShieldDetector {
    slots: Box<[AtomicSlot; SLOT_TABLE_LEN]>,
    policy: RwLock<ShieldPolicy>,
    enabled: AtomicBool,
    ratio_floor_ppm: AtomicU64,
    min_burst_ops: AtomicU64,
    min_burst_bytes: AtomicU64,
    window_secs: AtomicU64,
    window_ms: AtomicU64,
    pre_infection_generation: AtomicU64,
    suspected_alerts_total: AtomicU64,
}

impl Default for ShieldDetector {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl ShieldDetector {
    /// Create a detector initialized with validated [`ShieldPolicy`].
    pub fn new(policy: ShieldPolicy) -> Result<Self> {
        policy.validate()?;
        let mut vec = Vec::with_capacity(SLOT_TABLE_LEN);
        for _ in 0..SLOT_TABLE_LEN {
            vec.push(AtomicSlot::new());
        }
        let slots: Box<[AtomicSlot; SLOT_TABLE_LEN]> =
            vec.into_boxed_slice().try_into().map_err(|_| {
                Error::ResourceExhausted("failed to initialize shield slot table".into())
            })?;

        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);

        Ok(Self {
            slots,
            enabled: AtomicBool::new(policy.enabled),
            ratio_floor_ppm: AtomicU64::new(floor_ppm),
            min_burst_ops: AtomicU64::new(u64::from(policy.min_burst_ops)),
            min_burst_bytes: AtomicU64::new(policy.min_burst_bytes),
            window_secs: AtomicU64::new(policy.window_secs),
            window_ms: AtomicU64::new(window_ms),
            policy: RwLock::new(policy),
            pre_infection_generation: AtomicU64::new(0),
            suspected_alerts_total: AtomicU64::new(0),
        })
    }

    /// Create a detector using [`ShieldPolicy::default()`].
    pub fn with_defaults() -> Self {
        let policy = ShieldPolicy::default();
        let mut vec = Vec::with_capacity(SLOT_TABLE_LEN);
        for _ in 0..SLOT_TABLE_LEN {
            vec.push(AtomicSlot::new());
        }
        // Size is fixed to SLOT_TABLE_LEN == 1024; fallback unreachable.
        let slots: Box<[AtomicSlot; SLOT_TABLE_LEN]> = match vec.into_boxed_slice().try_into() {
            Ok(arr) => arr,
            Err(_) => loop {
                std::hint::spin_loop();
            },
        };
        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);
        Self {
            slots,
            enabled: AtomicBool::new(policy.enabled),
            ratio_floor_ppm: AtomicU64::new(floor_ppm),
            min_burst_ops: AtomicU64::new(u64::from(policy.min_burst_ops)),
            min_burst_bytes: AtomicU64::new(policy.min_burst_bytes),
            window_secs: AtomicU64::new(policy.window_secs),
            window_ms: AtomicU64::new(window_ms),
            policy: RwLock::new(policy),
            pre_infection_generation: AtomicU64::new(0),
            suspected_alerts_total: AtomicU64::new(0),
        }
    }

    /// Snapshot the current [`ShieldPolicy`].
    pub fn policy(&self) -> ShieldPolicy {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Atomically update the active [`ShieldPolicy`].
    pub fn update_policy(&self, policy: ShieldPolicy) -> Result<()> {
        policy.validate()?;
        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);
        self.enabled.store(policy.enabled, Ordering::Release);
        self.ratio_floor_ppm.store(floor_ppm, Ordering::Release);
        self.min_burst_ops
            .store(u64::from(policy.min_burst_ops), Ordering::Release);
        self.min_burst_bytes
            .store(policy.min_burst_bytes, Ordering::Release);
        self.window_secs
            .store(policy.window_secs, Ordering::Release);
        self.window_ms.store(window_ms, Ordering::Release);
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
        Ok(())
    }

    /// Update the latest known clean pre-infection store generation.
    pub fn set_pre_infection_generation(&self, generation: u64) {
        self.pre_infection_generation
            .store(generation, Ordering::Release);
    }

    /// Current tracked pre-infection generation.
    pub fn pre_infection_generation(&self) -> u64 {
        self.pre_infection_generation.load(Ordering::Acquire)
    }

    /// Total number of ransomware-suspected alerts emitted by this detector.
    pub fn suspected_alerts_total(&self) -> u64 {
        self.suspected_alerts_total.load(Ordering::Relaxed)
    }

    /// Record a write's pre-computed `(raw_bytes, compressed_bytes)` on the hot path.
    ///
    /// Performs zero heap allocations and zero mutex acquisitions on normal writes.
    #[allow(clippy::too_many_arguments)]
    pub fn record_write(
        &self,
        principal: &str,
        bucket: &str,
        key: &str,
        magic: &[u8],
        raw_bytes: u64,
        compressed_bytes: u64,
        _is_overwrite_or_delete: bool,
        now_ms: u64,
    ) -> Option<RansomwareAlertPayload> {
        if !self.enabled.load(Ordering::Relaxed)
            || raw_bytes == 0
            || is_precompressed_format(key, magic)
        {
            return None;
        }

        let floor_ppm = u128::from(self.ratio_floor_ppm.load(Ordering::Relaxed));
        let clamped_compressed = compressed_bytes.min(raw_bytes);
        let obj_lhs = u128::from(clamped_compressed).saturating_mul(PPM_SCALE);
        let obj_rhs = u128::from(raw_bytes).saturating_mul(floor_ppm);
        if obj_lhs < obj_rhs {
            return None;
        }

        let window_ms = self.window_ms.load(Ordering::Relaxed);
        let tag = hash_principal_bucket(principal, bucket);
        let slot = self.locate_or_claim_slot(tag, now_ms, window_ms)?;

        let start = slot.window_start_ms.load(Ordering::Relaxed);
        if (start == 0 || now_ms.saturating_sub(start) >= window_ms)
            && slot
                .window_start_ms
                .compare_exchange(start, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            slot.burst_ops.store(0, Ordering::Relaxed);
            slot.raw_bytes.store(0, Ordering::Relaxed);
            slot.compressed_bytes.store(0, Ordering::Relaxed);
        }

        let ops = slot
            .burst_ops
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let total_raw = slot
            .raw_bytes
            .fetch_add(raw_bytes, Ordering::Relaxed)
            .saturating_add(raw_bytes);
        let total_comp = slot
            .compressed_bytes
            .fetch_add(clamped_compressed, Ordering::Relaxed)
            .saturating_add(clamped_compressed);

        let min_ops = self.min_burst_ops.load(Ordering::Relaxed);
        let min_bytes = self.min_burst_bytes.load(Ordering::Relaxed);
        if ops < min_ops || total_raw < min_bytes || total_raw == 0 {
            return None;
        }

        if u128::from(total_comp).saturating_mul(PPM_SCALE)
            < u128::from(total_raw).saturating_mul(floor_ppm)
        {
            return None;
        }

        let prev_alert = slot.last_alert_ms.load(Ordering::Relaxed);
        if prev_alert != 0 && now_ms.saturating_sub(prev_alert) < window_ms {
            return None;
        }
        if slot
            .last_alert_ms
            .compare_exchange(prev_alert, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return None;
        }

        self.suspected_alerts_total.fetch_add(1, Ordering::Relaxed);
        let observed_ratio_pct =
            ((u128::from(total_comp).saturating_mul(100)) / u128::from(total_raw)).min(100) as u32;
        let sample_keys =
            if !key.is_empty() && key.len() <= 4096 && !key.chars().any(char::is_control) {
                vec![key.to_owned()]
            } else {
                Vec::new()
            };

        Some(RansomwareAlertPayload {
            principal_id: principal.to_owned(),
            bucket: bucket.to_owned(),
            burst_ops: u32::try_from(ops).unwrap_or(u32::MAX),
            burst_bytes: total_raw,
            observed_ratio_pct,
            window_secs: self.window_secs.load(Ordering::Relaxed),
            pre_infection_generation: self.pre_infection_generation.load(Ordering::Acquire),
            sample_keys,
            detected_at_ms: now_ms,
        })
    }

    fn locate_or_claim_slot(&self, tag: u64, now_ms: u64, window_ms: u64) -> Option<&AtomicSlot> {
        let base = (tag as usize) & (SLOT_TABLE_LEN - 1);
        let mut stale_candidate: Option<(usize, u64)> = None;

        for offset in 0..PROBE_LEN {
            let idx = (base + offset) & (SLOT_TABLE_LEN - 1);
            let slot = &self.slots[idx];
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
                        slot.window_start_ms.store(now_ms, Ordering::Release);
                        slot.last_alert_ms.store(0, Ordering::Release);
                        slot.burst_ops.store(0, Ordering::Release);
                        slot.raw_bytes.store(0, Ordering::Release);
                        slot.compressed_bytes.store(0, Ordering::Release);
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
            let slot = &self.slots[idx];
            if slot
                .tag
                .compare_exchange(stale_tag, tag, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                slot.window_start_ms.store(now_ms, Ordering::Release);
                slot.last_alert_ms.store(0, Ordering::Release);
                slot.burst_ops.store(0, Ordering::Release);
                slot.raw_bytes.store(0, Ordering::Release);
                slot.compressed_bytes.store(0, Ordering::Release);
                return Some(slot);
            }
        }

        Some(&self.slots[base])
    }
}

/// Return `true` when `key`'s final extension or `magic` header identifies a known pre-compressed
/// or inherently high-entropy media/archive/columnar/model format.
pub fn is_precompressed_format(key: &str, magic: &[u8]) -> bool {
    if has_precompressed_magic(magic) {
        return true;
    }
    let file_name = key.rsplit(['/', '\\']).next().unwrap_or(key);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if ext.is_empty() || ext.len() > 16 {
        return false;
    }
    PRECOMPRESSED_EXTENSIONS
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

fn has_precompressed_magic(magic: &[u8]) -> bool {
    magic.starts_with(b"\x89PNG")
        || magic.starts_with(b"\xff\xd8\xff")
        || magic.starts_with(b"\x1f\x8b")
        || magic.starts_with(b"\x28\xb5\x2f\xfd")
        || magic.starts_with(b"PK\x03\x04")
        || magic.starts_with(b"PAR1")
        || magic.starts_with(b"ftyp")
        || magic.get(4..8) == Some(b"ftyp".as_slice())
        || magic.starts_with(b"7z\xbc\xaf")
        || magic.starts_with(b"GIF87a")
        || magic.starts_with(b"GIF89a")
        || magic.starts_with(b"\0asm")
        || magic.starts_with(b"\xfd7zXZ")
        || magic.starts_with(b"\x04\x22\x4d\x18")
        || magic.starts_with(b"fLaC")
        || magic.starts_with(b"ORC")
        || (magic.starts_with(b"RIFF") && magic.get(8..12) == Some(b"WEBP".as_slice()))
}

fn ratio_to_ppm(ratio: f64) -> u64 {
    let scaled = (ratio * PPM_SCALE as f64).round();
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= PPM_SCALE as f64 {
        PPM_SCALE as u64
    } else {
        scaled as u64
    }
}

fn hash_principal_bucket(principal: &str, bucket: &str) -> u64 {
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
