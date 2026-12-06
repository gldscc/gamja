#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware write-burst detector & zero-alloc compressibility probe for `gamja-gw-s3`.

use crate::outbox::S3OutboxEmitter;
use contracts::security_shield::{RansomwareAlertPayload, ShieldPolicy};
use contracts::shield::{COMPRESS_SAMPLE_BYTES, ShieldDetector, estimate_compressed_bytes};
use model::{DatasetId, Result, cache::ShardedTtlClockCache};
use std::{io::Read, sync::Arc, time::Duration};

const SAMPLE_BYTES: usize = COMPRESS_SAMPLE_BYTES;
const WRITER_SHARDS: usize = 16;
const MAX_WRITER_CACHE: usize = 4096;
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

/// 16-shard TTL-bounded map recording recent authenticated S3 writers (`(bucket, key) -> principal_id`).
pub struct RecentWriterTracker {
    cache: ShardedTtlClockCache<(String, String), String>,
}

impl Default for RecentWriterTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RecentWriterTracker {
    pub fn new() -> Self {
        Self::with_ttl(WRITER_TTL)
    }

    fn with_ttl(ttl: Duration) -> Self {
        Self {
            cache: ShardedTtlClockCache::with_shards(MAX_WRITER_CACHE, WRITER_SHARDS, ttl),
        }
    }

    pub fn record(&self, bucket: &str, key: &str, principal: &str) {
        if bucket.is_empty() || key.is_empty() || principal.is_empty() {
            return;
        }
        self.cache
            .insert((bucket.to_owned(), key.to_owned()), principal.to_owned());
    }

    pub fn take_or_fallback(&self, bucket: &str, key: &str) -> String {
        if bucket.is_empty() || key.is_empty() {
            return "s3:anonymous".to_owned();
        }
        self.cache
            .remove(&(bucket.to_owned(), key.to_owned()))
            .unwrap_or_else(|| "s3:anonymous".to_owned())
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
        let now_ms = model::time::now_ms();
        self.detector
            .record_delete(&principal, &bucket, key, now_ms);
    }

    fn record(&self, emitter: &S3OutboxEmitter, req: OutboxRecordRequest<'_>) {
        let bucket = emitter.bucket_name(req.dataset);
        let principal = self.writers.take_or_fallback(&bucket, req.key);
        let now_ms = model::time::now_ms();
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

    #[tokio::test]
    async fn recent_writer_tracker_shards_prunes_expired_and_evicts_oldest() {
        let t = RecentWriterTracker::new();
        assert_eq!(t.cache.shard_count(), WRITER_SHARDS);
        assert_eq!(t.cache.capacity(), MAX_WRITER_CACHE);
        for i in 0..32 {
            let k = format!("obj-{i}");
            t.record("b", &k, &format!("u-{i}"));
            assert_eq!(t.take_or_fallback("b", &k), format!("u-{i}"));
            assert_eq!(t.take_or_fallback("b", &k), "s3:anonymous");
        }

        let bounded = RecentWriterTracker::with_ttl(Duration::from_secs(60));
        for i in 0..(MAX_WRITER_CACHE + 64) {
            bounded.record("hot", &format!("k-{i}"), "alice");
        }
        assert!(bounded.cache.len() <= MAX_WRITER_CACHE);

        let short_ttl = RecentWriterTracker::with_ttl(Duration::from_millis(20));
        short_ttl.record("exp", "k-0", "bob");
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert_eq!(short_ttl.take_or_fallback("exp", "k-0"), "s3:anonymous");
    }
}
