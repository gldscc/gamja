#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware write-burst detector & zero-alloc compressibility probe for `gamja-gw-s3`.

use crate::outbox::S3OutboxEmitter;
use contracts::security_shield::{RansomwareAlertPayload, ShieldPolicy};
pub use contracts::shield::{
    PRECOMPRESSED_EXTENSIONS, ShieldDetector, is_precompressed_format, is_ransom_note_key,
    is_ransomware_extension,
};
use model::{CachePadded, DatasetId, Result};
use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SAMPLE_BYTES: usize = 4096;
const WRITER_SHARDS: usize = 16;
const MAX_WRITER_CACHE: usize = 4096;
const MAX_WRITERS_PER_SHARD: usize = MAX_WRITER_CACHE / WRITER_SHARDS;
const WRITER_TTL: Duration = Duration::from_secs(300);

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

    pub fn record_write(
        &self,
        obs: contracts::shield::WriteObservation<'_>,
    ) -> Option<RansomwareAlertPayload> {
        self.inner.record_write(obs)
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

fn writer_shard_index(bucket: &str, key: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bucket.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash ^= 0xff;
    hash = hash.wrapping_mul(0x0100_0000_01b3);
    for &b in key.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (WRITER_SHARDS - 1)
}

struct WriterEntry {
    principal: String,
    recorded_at: Instant,
    seq: u64,
}

#[derive(Default)]
struct WriterShard {
    entries: HashMap<(String, String), WriterEntry>,
    order: VecDeque<(u64, (String, String))>,
    next_seq: u64,
}

impl WriterShard {
    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.recorded_at) <= WRITER_TTL);
        if self.order.len() > MAX_WRITERS_PER_SHARD.saturating_mul(2) {
            self.order
                .retain(|(seq, k)| self.entries.get(k).is_some_and(|e| e.seq == *seq));
        } else {
            while let Some((seq, front_key)) = self.order.front() {
                if self.entries.get(front_key).is_some_and(|e| e.seq == *seq) {
                    break;
                }
                self.order.pop_front();
            }
        }
    }

    fn record_at(&mut self, bucket: &str, key: &str, principal: &str, now: Instant) {
        self.prune_expired(now);

        let composite_key = (bucket.to_owned(), key.to_owned());
        if !self.entries.contains_key(&composite_key) {
            while self.entries.len() >= MAX_WRITERS_PER_SHARD {
                let Some((seq, oldest_key)) = self.order.pop_front() else {
                    break;
                };
                if self
                    .entries
                    .get(&oldest_key)
                    .is_some_and(|entry| entry.seq == seq)
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(
            composite_key.clone(),
            WriterEntry {
                principal: principal.to_owned(),
                recorded_at: now,
                seq,
            },
        );
        self.order.push_back((seq, composite_key));
        if self.order.len() > MAX_WRITERS_PER_SHARD.saturating_mul(2) {
            self.order
                .retain(|(s, k)| self.entries.get(k).is_some_and(|e| e.seq == *s));
        }
    }

    fn take_at(&mut self, bucket: &str, key: &str, now: Instant) -> Option<String> {
        let entry = self.entries.remove(&(bucket.to_owned(), key.to_owned()))?;
        if now.saturating_duration_since(entry.recorded_at) > WRITER_TTL {
            return None;
        }
        Some(entry.principal)
    }
}

/// 16-shard bounded map recording recent authenticated S3 writers (`(bucket, key) -> principal_id`).
pub struct RecentWriterTracker {
    shards: [CachePadded<Mutex<WriterShard>>; WRITER_SHARDS],
}

impl Default for RecentWriterTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RecentWriterTracker {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(Mutex::new(WriterShard::default()))),
        }
    }

    pub fn record(&self, bucket: &str, key: &str, principal: &str) {
        self.record_at(bucket, key, principal, Instant::now());
    }

    pub fn take_or_fallback(&self, bucket: &str, key: &str) -> String {
        if bucket.is_empty() || key.is_empty() {
            return "s3:anonymous".to_owned();
        }
        let idx = writer_shard_index(bucket, key);
        let now = Instant::now();
        if let Ok(mut guard) = self.shards[idx].lock()
            && let Some(principal) = guard.take_at(bucket, key, now)
        {
            return principal;
        }
        "s3:anonymous".to_owned()
    }

    fn record_at(&self, bucket: &str, key: &str, principal: &str, now: Instant) {
        if bucket.is_empty() || key.is_empty() || principal.is_empty() {
            return;
        }
        let idx = writer_shard_index(bucket, key);
        if let Ok(mut guard) = self.shards[idx].lock() {
            guard.record_at(bucket, key, principal, now);
        }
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
            OutboxRecordRequest {
                dataset,
                key,
                magic: probe.magic(),
                raw_bytes: probe.raw_bytes(),
                compressed_bytes: probe.estimated_compressed_bytes(),
                is_overwrite_or_delete: is_overwrite,
            },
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
            OutboxRecordRequest {
                dataset,
                key,
                magic: &slice[..slice.len().min(16)],
                raw_bytes,
                compressed_bytes: compressed,
                is_overwrite_or_delete: is_overwrite,
            },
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

    fn record(&self, emitter: &S3OutboxEmitter, req: OutboxRecordRequest<'_>) {
        let bucket = emitter.bucket_name(req.dataset);
        let principal = self.writers.take_or_fallback(&bucket, req.key);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Some(alert) = self
            .detector
            .record_write(contracts::shield::WriteObservation {
                principal: &principal,
                bucket: &bucket,
                key: req.key,
                magic: req.magic,
                raw_bytes: req.raw_bytes,
                compressed_bytes: req.compressed_bytes,
                is_overwrite_or_delete: req.is_overwrite_or_delete,
                now_ms,
            })
        {
            let event_id = emitter.next_shield_event_id(alert.detected_at_ms);
            if let Ok(event) = alert.to_cloud_event(event_id, "gamja/gw-s3") {
                emitter.try_emit_cloud_event(event);
            }
        }
    }
}

struct OutboxRecordRequest<'a> {
    dataset: DatasetId,
    key: &'a str,
    magic: &'a [u8],
    raw_bytes: u64,
    compressed_bytes: u64,
    is_overwrite_or_delete: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_writer_tracker_shards_prunes_expired_and_evicts_oldest() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<WriterShard>>>(),
            model::CACHE_LINE_ALIGN
        );
        let t = RecentWriterTracker::new();
        let mut keys: [Option<String>; WRITER_SHARDS] = std::array::from_fn(|_| None);
        for n in 0..10_000 {
            let k = format!("obj-{n}");
            let s = writer_shard_index("b", &k);
            if keys[s].is_none() {
                t.record("b", &k, &format!("u-{s}"));
                keys[s] = Some(k);
                if keys.iter().all(Option::is_some) {
                    break;
                }
            }
        }
        for (s, k) in keys.iter().enumerate() {
            let k = k.as_ref().unwrap();
            assert_eq!(t.take_or_fallback("b", k), format!("u-{s}"));
            assert_eq!(t.take_or_fallback("b", k), "s3:anonymous");
        }

        let t = RecentWriterTracker::new();
        let (exp_at, act_at) = (Instant::now(), Instant::now() + WRITER_TTL);
        let now = act_at + Duration::from_secs(10);
        let s0: Vec<_> = (0..100_000)
            .map(|i| format!("h-{i}"))
            .filter(|k| writer_shard_index("hot", k) == 0)
            .take(MAX_WRITERS_PER_SHARD + 8)
            .collect();
        for (i, k) in s0[..4].iter().enumerate() {
            t.record_at("hot", k, &format!("e-{i}"), exp_at);
        }
        for (i, k) in s0[4..MAX_WRITERS_PER_SHARD].iter().enumerate() {
            t.record_at("hot", k, &format!("a-{i}"), act_at);
        }
        t.record_at("hot", &s0[MAX_WRITERS_PER_SHARD], "extra", now);
        assert_eq!(
            t.shards[0].lock().unwrap().entries.len(),
            MAX_WRITERS_PER_SHARD - 3
        );
        for (i, k) in s0[MAX_WRITERS_PER_SHARD + 1..][..6].iter().enumerate() {
            t.record_at("hot", k, &format!("n-{i}"), now);
        }
        assert_eq!(
            t.shards[0].lock().unwrap().entries.len(),
            MAX_WRITERS_PER_SHARD
        );
        assert_eq!(t.take_or_fallback("hot", &s0[0]), "s3:anonymous");
        assert_eq!(
            t.take_or_fallback("hot", &s0[MAX_WRITERS_PER_SHARD]),
            "extra"
        );
        t.record_at("hot", &s0[0], "stale", exp_at);
        assert_eq!(
            t.shards[0].lock().unwrap().take_at("hot", &s0[0], now),
            None
        );
    }
}
