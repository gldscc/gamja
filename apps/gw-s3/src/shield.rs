#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware write-burst detector & zero-alloc compressibility probe for `gamja-gw-s3`.

use crate::outbox::S3OutboxEmitter;
use contracts::security_shield::{RansomwareAlertPayload, ShieldPolicy};
pub use contracts::shield::{
    PRECOMPRESSED_EXTENSIONS, ShieldDetector, is_precompressed_format, is_ransom_note_key,
    is_ransomware_extension,
};
use model::{DatasetId, Result};
use std::{
    collections::BTreeMap,
    io::Read,
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

const SAMPLE_BYTES: usize = 4096;
const MAX_WRITER_CACHE: usize = 4096;

/// Lock-free fixed-size sliding-window ransomware burst detector for `gamja-gw-s3`,
/// delegating to [`contracts::shield::ShieldDetector`].
#[derive(Default)]
pub struct GatewayShieldDetector {
    inner: ShieldDetector,
}

impl GatewayShieldDetector {
    pub fn new(policy: ShieldPolicy) -> Result<Self> {
        Ok(Self {
            inner: ShieldDetector::new(policy)?,
        })
    }

    pub fn with_defaults() -> Self {
        Self {
            inner: ShieldDetector::with_defaults(),
        }
    }

    pub fn inner(&self) -> &ShieldDetector {
        &self.inner
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }

    pub fn policy(&self) -> ShieldPolicy {
        self.inner.policy()
    }

    pub fn update_policy(&self, policy: ShieldPolicy) -> Result<()> {
        self.inner.update_policy(policy)
    }

    pub fn is_exempt(&self, principal: &str, bucket: &str) -> bool {
        self.inner.is_exempt(principal, bucket)
    }

    pub fn set_pre_infection_generation(&self, generation: u64) {
        self.inner.set_pre_infection_generation(generation);
    }

    pub fn suspected_alerts_total(&self) -> u64 {
        self.inner.suspected_alerts_total()
    }

    pub fn record_delete(&self, principal: &str, bucket: &str, key: &str, now_ms: u64) {
        self.inner.record_delete(principal, bucket, key, now_ms);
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
        self.inner.record_write(
            principal,
            bucket,
            key,
            magic,
            raw_bytes,
            compressed_bytes_or_raw,
            is_overwrite_or_delete,
            now_ms,
        )
    }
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
