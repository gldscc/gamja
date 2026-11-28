#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware write-burst detector & zero-alloc compressibility probe for `gamja-gw-s3`.

use crate::outbox::S3OutboxEmitter;
use contracts::security_shield::{RansomwareAlertPayload, ShieldPolicy};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    io::Read,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const SLOT_TABLE_LEN: usize = 1024;
const PROBE_LEN: usize = 4;
const PPM_SCALE: u128 = 1_000_000;
const SAMPLE_BYTES: usize = 4096;
const MAX_WRITER_CACHE: usize = 4096;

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

const RANSOMWARE_EXTENSIONS: &[&str] =
    &["locked", "encrypted", "crypt", "crypted", "enc", "ransom"];

const RANSOM_NOTE_MARKERS: &[&str] = &[
    "README_DECRYPT",
    "HOW_TO_RESTORE",
    "DECRYPT_INSTRUCTIONS",
    "RECOVER_FILES",
    "RESTORE_FILES",
    "YOUR_FILES_ARE_ENCRYPTED",
];

#[repr(align(64))]
struct AtomicSlot {
    tag: AtomicU64,
    window_start_ms: AtomicU64,
    last_alert_ms: AtomicU64,
    last_alert_definite: AtomicBool,
    burst_ops: AtomicU64,
    raw_bytes: AtomicU64,
    compressed_bytes: AtomicU64,
    overwrite_ops: AtomicU64,
    delete_ops: AtomicU64,
    extension_mutated_ops: AtomicU64,
    ransom_note_detected: AtomicBool,
}

impl AtomicSlot {
    const fn new() -> Self {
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

/// Lock-free fixed-size sliding-window ransomware burst detector for `gamja-gw-s3`.
pub struct GatewayShieldDetector {
    slots: Box<[AtomicSlot; SLOT_TABLE_LEN]>,
    policy: RwLock<ShieldPolicy>,
    enabled: AtomicBool,
    has_exemptions: AtomicBool,
    ratio_floor_ppm: AtomicU64,
    min_burst_ops: AtomicU64,
    min_burst_bytes: AtomicU64,
    window_secs: AtomicU64,
    window_ms: AtomicU64,
    pre_infection_generation: AtomicU64,
    suspected_alerts_total: AtomicU64,
}

impl Default for GatewayShieldDetector {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl GatewayShieldDetector {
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
        Ok(Self::from_parts(slots, policy))
    }

    pub fn with_defaults() -> Self {
        let policy = ShieldPolicy::default();
        let mut vec = Vec::with_capacity(SLOT_TABLE_LEN);
        for _ in 0..SLOT_TABLE_LEN {
            vec.push(AtomicSlot::new());
        }
        let slots: Box<[AtomicSlot; SLOT_TABLE_LEN]> = match vec.into_boxed_slice().try_into() {
            Ok(arr) => arr,
            Err(_) => loop {
                std::hint::spin_loop();
            },
        };
        Self::from_parts(slots, policy)
    }

    fn from_parts(slots: Box<[AtomicSlot; SLOT_TABLE_LEN]>, policy: ShieldPolicy) -> Self {
        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);
        let has_exemptions =
            !policy.exempt_principals.is_empty() || !policy.exempt_buckets.is_empty();
        Self {
            slots,
            enabled: AtomicBool::new(policy.enabled),
            has_exemptions: AtomicBool::new(has_exemptions),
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

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn policy(&self) -> ShieldPolicy {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn update_policy(&self, policy: ShieldPolicy) -> Result<()> {
        policy.validate()?;
        let floor_ppm = ratio_to_ppm(policy.compression_ratio_floor);
        let window_ms = policy.window_secs.saturating_mul(1000).max(1);
        let has_exemptions =
            !policy.exempt_principals.is_empty() || !policy.exempt_buckets.is_empty();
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
        self.has_exemptions.store(has_exemptions, Ordering::Release);
        Ok(())
    }

    pub fn is_exempt(&self, principal: &str, bucket: &str) -> bool {
        if !self.has_exemptions.load(Ordering::Acquire) {
            return false;
        }
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_exempt(principal, bucket)
    }

    pub fn set_pre_infection_generation(&self, generation: u64) {
        self.pre_infection_generation
            .store(generation, Ordering::Release);
    }

    pub fn suspected_alerts_total(&self) -> u64 {
        self.suspected_alerts_total.load(Ordering::Relaxed)
    }

    pub fn record_delete(&self, principal: &str, bucket: &str, _key: &str, now_ms: u64) {
        if !self.enabled.load(Ordering::Relaxed) || self.is_exempt(principal, bucket) {
            return;
        }
        let window_ms = self.window_ms.load(Ordering::Relaxed);
        let tag = hash_principal_bucket(principal, bucket);
        let Some(slot) = self.locate_or_claim_slot(tag, now_ms, window_ms) else {
            return;
        };
        Self::roll_window_if_expired(slot, now_ms, window_ms);
        slot.delete_ops.fetch_add(1, Ordering::Relaxed);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_write(
        &self,
        principal: &str,
        bucket: &str,
        key: &str,
        magic: &[u8],
        raw_bytes: u64,
        compressed_bytes_or_raw: u64,
        is_overwrite_or_delete: bool,
        now_ms: u64,
    ) -> Option<RansomwareAlertPayload> {
        if !self.enabled.load(Ordering::Relaxed)
            || raw_bytes == 0
            || self.is_exempt(principal, bucket)
        {
            return None;
        }

        let is_ransom_note = is_ransom_note_key(key);
        let is_ext_mutated = is_ransomware_extension(key);
        if !is_ransom_note && is_precompressed_format(key, magic) {
            return None;
        }

        let floor_ppm = u128::from(self.ratio_floor_ppm.load(Ordering::Relaxed));
        let clamped_compressed = compressed_bytes_or_raw.min(raw_bytes);
        let is_high_entropy = u128::from(clamped_compressed).saturating_mul(PPM_SCALE)
            >= u128::from(raw_bytes).saturating_mul(floor_ppm);
        if !is_ransom_note && !is_high_entropy {
            return None;
        }

        if !is_overwrite_or_delete && !is_ransom_note && !is_ext_mutated {
            return None;
        }

        let window_ms = self.window_ms.load(Ordering::Relaxed);
        let tag = hash_principal_bucket(principal, bucket);
        let slot = if !is_overwrite_or_delete && !is_ransom_note {
            let slot = self.find_active_slot(tag, now_ms, window_ms)?;
            if slot.delete_ops.load(Ordering::Relaxed) == 0
                && slot.overwrite_ops.load(Ordering::Relaxed) == 0
            {
                return None;
            }
            slot
        } else {
            let slot = self.locate_or_claim_slot(tag, now_ms, window_ms)?;
            Self::roll_window_if_expired(slot, now_ms, window_ms);
            slot
        };

        if is_overwrite_or_delete {
            slot.overwrite_ops.fetch_add(1, Ordering::Relaxed);
        }
        if is_ext_mutated {
            slot.extension_mutated_ops.fetch_add(1, Ordering::Relaxed);
        }
        if is_ransom_note {
            slot.ransom_note_detected.store(true, Ordering::Relaxed);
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

        let overwrite_ops =
            u32::try_from(slot.overwrite_ops.load(Ordering::Relaxed)).unwrap_or(u32::MAX);
        let delete_ops = u32::try_from(slot.delete_ops.load(Ordering::Relaxed)).unwrap_or(u32::MAX);
        let extension_mutated_ops =
            u32::try_from(slot.extension_mutated_ops.load(Ordering::Relaxed)).unwrap_or(u32::MAX);
        let ransom_note_detected = slot.ransom_note_detected.load(Ordering::Relaxed);
        let has_definite = ransom_note_detected
            || (extension_mutated_ops > 0 && (overwrite_ops > 0 || delete_ops > 0));

        let prev_alert = slot.last_alert_ms.load(Ordering::Relaxed);
        if prev_alert == 0 || now_ms.saturating_sub(prev_alert) >= window_ms {
            if slot
                .last_alert_ms
                .compare_exchange(prev_alert, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return None;
            }
            slot.last_alert_definite
                .store(has_definite, Ordering::Release);
        } else if has_definite && !slot.last_alert_definite.load(Ordering::Acquire) {
            if slot
                .last_alert_definite
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return None;
            }
            slot.last_alert_ms.store(now_ms, Ordering::Release);
        } else {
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
            overwrite_ops,
            delete_ops,
            extension_mutated_ops,
            ransom_note_detected,
        })
    }

    fn roll_window_if_expired(slot: &AtomicSlot, now_ms: u64, window_ms: u64) {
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

    fn find_active_slot(&self, tag: u64, now_ms: u64, window_ms: u64) -> Option<&AtomicSlot> {
        let base = (tag as usize) & (SLOT_TABLE_LEN - 1);
        for offset in 0..PROBE_LEN {
            let idx = (base + offset) & (SLOT_TABLE_LEN - 1);
            let slot = &self.slots[idx];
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
            let slot = &self.slots[idx];
            if slot
                .tag
                .compare_exchange(stale_tag, tag, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                reset_slot(slot, now_ms);
                return Some(slot);
            }
        }
        Some(&self.slots[base])
    }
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

/// Zero-heap-allocation stack probe capturing magic bytes and estimating compressibility.
pub struct ShieldSampleProbe {
    magic: [u8; 16],
    magic_len: usize,
    sample: [u8; SAMPLE_BYTES],
    sample_len: usize,
    raw_bytes: u64,
}

impl Default for ShieldSampleProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl ShieldSampleProbe {
    pub fn new() -> Self {
        Self {
            magic: [0u8; 16],
            magic_len: 0,
            sample: [0u8; SAMPLE_BYTES],
            sample_len: 0,
            raw_bytes: 0,
        }
    }

    pub fn observe(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.raw_bytes = self.raw_bytes.saturating_add(bytes.len() as u64);
        if self.magic_len < self.magic.len() {
            let take = (self.magic.len() - self.magic_len).min(bytes.len());
            self.magic[self.magic_len..self.magic_len + take].copy_from_slice(&bytes[..take]);
            self.magic_len += take;
        }
        if self.sample_len < self.sample.len() {
            let take = (self.sample.len() - self.sample_len).min(bytes.len());
            self.sample[self.sample_len..self.sample_len + take].copy_from_slice(&bytes[..take]);
            self.sample_len += take;
        }
    }

    pub fn magic(&self) -> &[u8] {
        &self.magic[..self.magic_len]
    }

    pub fn raw_bytes(&self) -> u64 {
        self.raw_bytes
    }

    pub fn estimated_compressed_bytes(&self) -> u64 {
        estimate_compressed_bytes(self.raw_bytes, &self.sample[..self.sample_len])
    }
}

/// Streaming `Read` wrapper feeding [`ShieldSampleProbe`] with zero extra allocations.
pub struct ShieldProbeReader<'a> {
    inner: &'a mut dyn Read,
    pub probe: ShieldSampleProbe,
}

impl<'a> ShieldProbeReader<'a> {
    pub fn new(inner: &'a mut dyn Read) -> Self {
        Self {
            inner,
            probe: ShieldSampleProbe::new(),
        }
    }
}

impl Read for ShieldProbeReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.probe.observe(&buf[..n]);
        }
        Ok(n)
    }
}

/// Estimate compressed output size from a bounded payload prefix using zero heap allocations.
pub fn estimate_compressed_bytes(raw_bytes: u64, sample: &[u8]) -> u64 {
    if raw_bytes == 0 {
        return 0;
    }
    let len = sample.len().min(SAMPLE_BYTES);
    if len < 32 {
        return raw_bytes / 2;
    }
    let slice = &sample[..len];
    let mut words = [0u64; 256];
    let mut repeats = 0u32;
    for word in slice.as_chunks::<4>().0 {
        let val = u32::from_le_bytes(*word);
        let slot = ((val.wrapping_mul(0x9e37_79b9)) >> 24) as usize;
        let entry = u64::from(val) + 1;
        if words[slot] == entry {
            repeats += 1;
            if repeats >= 2 {
                return (raw_bytes.saturating_mul(65)) / 100;
            }
        } else {
            words[slot] = entry;
        }
    }

    let mut counts = [0u16; 256];
    for &b in slice {
        counts[usize::from(b)] = counts[usize::from(b)].saturating_add(1);
    }
    let n = len as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / n;
            entropy -= p * p.log2();
        }
    }
    let max_bits = (len.min(256) as f64).log2();
    let threshold = (0.90 * max_bits).min(7.2);
    if entropy >= threshold {
        raw_bytes
    } else {
        (raw_bytes.saturating_mul(65)) / 100
    }
}

/// Bounded map recording recent authenticated S3 writers (`(bucket, key) -> principal_id`).
#[derive(Default)]
pub struct RecentWriterTracker {
    writers: RwLock<BTreeMap<(String, String), String>>,
}

impl RecentWriterTracker {
    pub fn record(&self, bucket: &str, key: &str, principal: &str) {
        if bucket.is_empty() || key.is_empty() || principal.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.writers.write() {
            if guard.len() >= MAX_WRITER_CACHE {
                guard.clear();
            }
            guard.insert((bucket.to_owned(), key.to_owned()), principal.to_owned());
        }
    }

    pub fn take_or_fallback(&self, bucket: &str, key: &str) -> String {
        if let Ok(mut guard) = self.writers.write()
            && let Some(principal) = guard.remove(&(bucket.to_owned(), key.to_owned()))
        {
            return principal;
        }
        "s3:anonymous".to_owned()
    }
}

#[derive(Clone)]
pub(crate) struct ShieldOutboxHook {
    pub detector: Arc<GatewayShieldDetector>,
    pub writers: Arc<RecentWriterTracker>,
}

impl ShieldOutboxHook {
    pub fn on_put_probe(
        &self,
        emitter: &S3OutboxEmitter,
        dataset: DatasetId,
        key: &str,
        probe: &ShieldSampleProbe,
        is_overwrite: bool,
    ) {
        self.record(
            emitter,
            dataset,
            key,
            probe.magic(),
            probe.raw_bytes(),
            probe.estimated_compressed_bytes(),
            is_overwrite,
        );
    }

    pub fn on_put_slice(
        &self,
        emitter: &S3OutboxEmitter,
        dataset: DatasetId,
        key: &str,
        slice: &[u8],
        is_overwrite: bool,
    ) {
        let raw_bytes = slice.len() as u64;
        let compressed = estimate_compressed_bytes(raw_bytes, slice);
        self.record(
            emitter,
            dataset,
            key,
            &slice[..slice.len().min(16)],
            raw_bytes,
            compressed,
            is_overwrite,
        );
    }

    pub fn on_delete(&self, emitter: &S3OutboxEmitter, dataset: DatasetId, key: &str) {
        let bucket = emitter.bucket_name(dataset);
        let principal = self.writers.take_or_fallback(&bucket, key);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.detector
            .record_delete(&principal, &bucket, key, now_ms);
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        emitter: &S3OutboxEmitter,
        dataset: DatasetId,
        key: &str,
        magic: &[u8],
        raw_bytes: u64,
        compressed_bytes: u64,
        is_overwrite_or_delete: bool,
    ) {
        let bucket = emitter.bucket_name(dataset);
        let principal = self.writers.take_or_fallback(&bucket, key);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Some(alert) = self.detector.record_write(
            &principal,
            &bucket,
            key,
            magic,
            raw_bytes,
            compressed_bytes,
            is_overwrite_or_delete,
            now_ms,
        ) {
            let event_id = emitter.next_shield_event_id(alert.detected_at_ms);
            if let Ok(event) = alert.to_cloud_event(event_id, "gamja/gw-s3") {
                emitter.try_emit_cloud_event(event);
            }
        }
    }
}

pub fn is_ransomware_extension(key: &str) -> bool {
    let file_name = key.rsplit(['/', '\\']).next().unwrap_or(key);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    !ext.is_empty()
        && ext.len() <= 16
        && RANSOMWARE_EXTENSIONS
            .iter()
            .any(|known| ext.eq_ignore_ascii_case(known))
}

pub fn is_ransom_note_key(key: &str) -> bool {
    let file_name = key.rsplit(['/', '\\']).next().unwrap_or(key);
    RANSOM_NOTE_MARKERS
        .iter()
        .any(|marker| contains_ascii_ignore_case(file_name, marker))
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Return `true` when `key`'s final extension or `magic` header identifies a known pre-compressed
/// or inherently high-entropy format.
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
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^= h >> 31;
    if h == 0 { 1 } else { h }
}
