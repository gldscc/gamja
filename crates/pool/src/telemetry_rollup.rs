//! `P2` 60-second `_gamja_ops` rollup aggregator/downsampler (`b"\x82ops/{1m,5m,1h}/..."`)
//! backed by data `volume::Store` with non-blocking fallback to [`TelemetryRingBuffer`].
#![forbid(unsafe_code)]

use crate::telemetry_ring::TelemetryRingBuffer;
use model::{Error, Result, io};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::Store;

/// Reserved internal ops namespace in data `volume::Store` (never Raft `controller.img`).
pub const OPS_KEY_PREFIX: &[u8] = b"\x82ops/";
pub const ROLLUP_1M_PREFIX: &[u8] = b"\x82ops/1m/";
pub const ROLLUP_5M_PREFIX: &[u8] = b"\x82ops/5m/";
pub const ROLLUP_1H_PREFIX: &[u8] = b"\x82ops/1h/";

pub const ROLLUP_1M_BUCKET_MS: u64 = 60_000;
pub const ROLLUP_5M_BUCKET_MS: u64 = 300_000;
pub const ROLLUP_1H_BUCKET_MS: u64 = 3_600_000;

/// Retention TTLs: 1m -> 24h, 5m -> 7d, 1h -> 30d.
pub const ROLLUP_1M_TTL_SECS: u64 = 86_400;
pub const ROLLUP_5M_TTL_SECS: u64 = 604_800;
pub const ROLLUP_1H_TTL_SECS: u64 = 2_592_000;

const MAX_METRIC_NAME_BYTES: usize = 128;
const MAX_PENDING_BUCKETS: usize = 4096;

/// Resolution tier for `_gamja_ops` telemetry rollups under `b"\x82ops/"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RollupResolution {
    OneMinute,
    FiveMinutes,
    OneHour,
}

impl RollupResolution {
    pub const fn prefix(self) -> &'static [u8] {
        match self {
            Self::OneMinute => ROLLUP_1M_PREFIX,
            Self::FiveMinutes => ROLLUP_5M_PREFIX,
            Self::OneHour => ROLLUP_1H_PREFIX,
        }
    }
    pub const fn bucket_ms(self) -> u64 {
        match self {
            Self::OneMinute => ROLLUP_1M_BUCKET_MS,
            Self::FiveMinutes => ROLLUP_5M_BUCKET_MS,
            Self::OneHour => ROLLUP_1H_BUCKET_MS,
        }
    }
    pub const fn ttl_ms(self) -> u64 {
        match self {
            Self::OneMinute => ROLLUP_1M_TTL_SECS * 1000,
            Self::FiveMinutes => ROLLUP_5M_TTL_SECS * 1000,
            Self::OneHour => ROLLUP_1H_TTL_SECS * 1000,
        }
    }
    pub const fn align_ts(self, timestamp_ms: u64) -> u64 {
        (timestamp_ms / self.bucket_ms()) * self.bucket_ms()
    }
}

/// Raw sample fed into [`TelemetryRollupStore`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub metric: String,
    pub timestamp_ms: u64,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub last: u64,
}

impl TelemetrySample {
    pub fn point(metric: impl Into<String>, timestamp_ms: u64, value: u64) -> Self {
        Self {
            metric: metric.into(),
            timestamp_ms,
            count: 1,
            sum: value,
            min: value,
            max: value,
            last: value,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.metric.is_empty()
            || self.metric.len() > MAX_METRIC_NAME_BYTES
            || self.metric.contains('\0')
        {
            return Err(Error::InvalidArgument("invalid telemetry metric name"));
        }
        if self.count == 0 {
            return Err(Error::InvalidArgument(
                "telemetry sample count must be >= 1",
            ));
        }
        Ok(())
    }
}

/// Aggregated rollup bucket stored under `b"\x82ops/{1m,5m,1h}/..."`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupBucket {
    pub metric: String,
    pub resolution: RollupResolution,
    pub bucket_start_ms: u64,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub last: u64,
}

impl RollupBucket {
    pub fn from_sample(resolution: RollupResolution, sample: &TelemetrySample) -> Self {
        Self {
            metric: sample.metric.clone(),
            resolution,
            bucket_start_ms: resolution.align_ts(sample.timestamp_ms),
            count: sample.count,
            sum: sample.sum,
            min: sample.min,
            max: sample.max,
            last: sample.last,
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.count = self.count.saturating_add(other.count);
        self.sum = self.sum.saturating_add(other.sum);
        self.min = self.min.min(other.min);
        self.max = self.max.max(other.max);
        self.last = other.last;
    }

    pub const fn mean(&self) -> Option<u64> {
        self.sum.checked_div(self.count)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushReport {
    pub flushed_to_store: usize,
    pub spilled_to_ring: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DownsampleReport {
    pub flushed_1m: usize,
    pub written_5m: usize,
    pub written_1h: usize,
    pub pruned_1m: usize,
    pub pruned_5m: usize,
    pub pruned_1h: usize,
    pub spilled_to_ring: usize,
}

pub fn encode_rollup_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Vec<u8> {
    let prefix = resolution.prefix();
    let mut key = Vec::with_capacity(prefix.len() + 8 + 1 + metric.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(&bucket_start_ms.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(metric.as_bytes());
    key
}

pub fn decode_rollup_key(resolution: RollupResolution, key: &[u8]) -> Option<(u64, String)> {
    let rest = key.strip_prefix(resolution.prefix())?;
    if rest.len() < 10 || rest[8] != b'/' {
        return None;
    }
    let ts = u64::from_be_bytes(rest[0..8].try_into().ok()?);
    let metric = std::str::from_utf8(&rest[9..]).ok()?.to_owned();
    Some((ts, metric))
}

#[derive(Serialize, Deserialize)]
struct RingRollupEnvelope {
    kind: u8,
    bucket: RollupBucket,
}

/// `P2` 60-second `_gamja_ops` rollup aggregator & downsampler backed by data `volume::Store`
/// (`b"\x82ops/{1m,5m,1h}/..."`) with non-blocking fallback to `TelemetryRingBuffer`.
pub struct TelemetryRollupStore {
    store: Arc<Store>,
    ring: Arc<TelemetryRingBuffer>,
    pending: Mutex<BTreeMap<(u64, String), RollupBucket>>,
    replayed_ring_seq: AtomicU64,
}

impl TelemetryRollupStore {
    pub fn new(store: Arc<Store>, ring: Arc<TelemetryRingBuffer>) -> Self {
        Self {
            store,
            ring,
            pending: Mutex::new(BTreeMap::new()),
            replayed_ring_seq: AtomicU64::new(0),
        }
    }

    pub fn ring(&self) -> &Arc<TelemetryRingBuffer> {
        &self.ring
    }

    /// Record one sample into the pending 60s window; non-blocking and bounded in memory.
    pub fn record_sample(&self, sample: TelemetrySample) -> Result<()> {
        sample.validate()?;
        let bucket = RollupBucket::from_sample(RollupResolution::OneMinute, &sample);
        let key = (bucket.bucket_start_ms, bucket.metric.clone());
        let should_flush = {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| Error::OutcomeUnknown("rollup pending lock poisoned".into()))?;
            pending
                .entry(key)
                .and_modify(|existing| existing.merge(&bucket))
                .or_insert(bucket);
            pending.len() >= MAX_PENDING_BUCKETS
        };
        if should_flush {
            let _ = self.flush_pending()?;
        }
        Ok(())
    }

    /// Non-blocking flush of pending 1m rollups into `Store` (`b"\x82ops/1m/..."`).
    /// If the store is fenced, draining, or congested (`ResourceExhausted`), falls back to `telemetry.ring`.
    pub fn flush_pending(&self) -> Result<FlushReport> {
        io::with_class(io::Class::Background, || self.flush_pending_inner())
    }

    fn flush_pending_inner(&self) -> Result<FlushReport> {
        let mut buckets: Vec<RollupBucket> = {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| Error::OutcomeUnknown("rollup pending lock poisoned".into()))?;
            if pending.is_empty() {
                Vec::new()
            } else {
                std::mem::take(&mut *pending).into_values().collect()
            }
        };

        // Also drain any previously spilled rollups from `telemetry.ring` when store is writable.
        if !self.store.is_fenced() && !self.store.is_draining() {
            let last_seq = self.replayed_ring_seq.load(Ordering::Acquire);
            if let Ok(spilled) = self.ring.read_since(last_seq, 256) {
                for rec in spilled {
                    if let Ok(env) = serde_json::from_slice::<RingRollupEnvelope>(&rec.payload)
                        && env.kind == 1
                    {
                        buckets.push(env.bucket);
                    }
                    self.replayed_ring_seq.fetch_max(rec.seq, Ordering::Release);
                }
            }
        }

        if buckets.is_empty() {
            return Ok(FlushReport::default());
        }

        let mut report = FlushReport::default();
        if self.store.is_fenced() || self.store.is_draining() {
            report.spilled_to_ring = self.spill_buckets_to_ring(&buckets)?;
            return Ok(report);
        }

        let batch_limit = crate::owner::checkpoint_batch_limit(&self.store);
        for chunk in buckets.chunks(batch_limit) {
            match self.write_buckets_nonblocking(chunk, true) {
                Ok(n) => report.flushed_to_store += n,
                Err(err) if is_transient_store_unavailable(&err) => {
                    report.spilled_to_ring += self.spill_buckets_to_ring(chunk)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(report)
    }

    /// Deterministically aggregate `1m -> 5m -> 1h` rollups and prune expired buckets
    /// according to `1m` (24h), `5m` (7d), and `1h` (30d) TTLs.
    pub fn downsample_and_prune(&self, now_ms: u64) -> Result<DownsampleReport> {
        io::with_class(io::Class::Background, || {
            self.downsample_and_prune_inner(now_ms)
        })
    }

    fn downsample_and_prune_inner(&self, now_ms: u64) -> Result<DownsampleReport> {
        let mut report = DownsampleReport::default();
        let flush = self.flush_pending_inner()?;
        report.flushed_1m = flush.flushed_to_store;
        report.spilled_to_ring = flush.spilled_to_ring;

        if self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        let batch_limit = crate::owner::checkpoint_batch_limit(&self.store);
        let Some(w5) = self.aggregate_resolution(
            RollupResolution::OneMinute,
            RollupResolution::FiveMinutes,
            now_ms,
            batch_limit,
        )?
        else {
            return Ok(report);
        };
        report.written_5m = w5;

        let Some(w1h) = self.aggregate_resolution(
            RollupResolution::FiveMinutes,
            RollupResolution::OneHour,
            now_ms,
            batch_limit,
        )?
        else {
            return Ok(report);
        };
        report.written_1h = w1h;

        report.pruned_1m =
            self.prune_resolution(RollupResolution::OneMinute, now_ms, batch_limit)?;
        report.pruned_5m =
            self.prune_resolution(RollupResolution::FiveMinutes, now_ms, batch_limit)?;
        report.pruned_1h = self.prune_resolution(RollupResolution::OneHour, now_ms, batch_limit)?;
        Ok(report)
    }

    /// Returns `Ok(None)` when a transient store outage/congestion aborts background work non-blockingly.
    fn aggregate_resolution(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        now_ms: u64,
        batch_limit: usize,
    ) -> Result<Option<usize>> {
        let entries = match self.read_all_resolution(source) {
            Ok(v) => v,
            Err(err) if is_transient_store_unavailable(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut aggregated: BTreeMap<(u64, String), RollupBucket> = BTreeMap::new();
        for bucket in &entries {
            if is_expired(source, bucket.bucket_start_ms, now_ms) {
                continue;
            }
            let target_ts = target.align_ts(bucket.bucket_start_ms);
            aggregated
                .entry((target_ts, bucket.metric.clone()))
                .and_modify(|acc| acc.merge(bucket))
                .or_insert_with(|| RollupBucket {
                    metric: bucket.metric.clone(),
                    resolution: target,
                    bucket_start_ms: target_ts,
                    count: bucket.count,
                    sum: bucket.sum,
                    min: bucket.min,
                    max: bucket.max,
                    last: bucket.last,
                });
        }
        let to_write: Vec<RollupBucket> = aggregated.into_values().collect();
        let mut written = 0usize;
        for chunk in to_write.chunks(batch_limit) {
            match self.write_buckets_nonblocking(chunk, false) {
                Ok(n) => written += n,
                Err(err) if is_transient_store_unavailable(&err) => return Ok(None),
                Err(err) => return Err(err),
            }
        }
        Ok(Some(written))
    }

    /// Query persisted rollup buckets for `resolution` in `[start_ms, end_ms]`.
    pub fn query(
        &self,
        resolution: RollupResolution,
        metric: Option<&str>,
        start_ms: u64,
        end_ms: u64,
        limit: usize,
    ) -> Result<Vec<RollupBucket>> {
        if limit == 0 || start_ms > end_ms {
            return Ok(Vec::new());
        }
        let mut cursor = Vec::with_capacity(resolution.prefix().len() + 8);
        cursor.extend_from_slice(resolution.prefix());
        cursor.extend_from_slice(&start_ms.to_be_bytes());
        let mut out = Vec::new();
        self.visit_resolution_rows(resolution, Some(&cursor), |ts, row_metric, val| {
            if ts > end_ms {
                return Ok(false);
            }
            if metric.is_none_or(|m| m == row_metric) {
                out.push(decode_bucket(val)?);
            }
            Ok(out.len() < limit)
        })?;
        Ok(out)
    }

    fn read_all_resolution(&self, resolution: RollupResolution) -> Result<Vec<RollupBucket>> {
        let mut out = Vec::new();
        self.visit_resolution_rows(resolution, None, |_, _, val| {
            out.push(decode_bucket(val)?);
            Ok(true)
        })?;
        Ok(out)
    }

    fn visit_resolution_rows(
        &self,
        resolution: RollupResolution,
        cursor: Option<&[u8]>,
        mut on_row: impl FnMut(u64, &str, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let snap = self.store.snapshot()?;
        let mut rows = snap.export(cursor.or(Some(resolution.prefix())))?;
        while let Some(row) = rows.next_row()? {
            if !row.key().starts_with(resolution.prefix()) {
                break;
            }
            let Some((ts, metric)) = decode_rollup_key(resolution, row.key()) else {
                continue;
            };
            if !on_row(ts, &metric, row.value())? {
                break;
            }
        }
        Ok(())
    }

    fn write_buckets_nonblocking(
        &self,
        buckets: &[RollupBucket],
        merge_existing: bool,
    ) -> Result<usize> {
        self.store.transaction(|tx| {
            let mut count = 0usize;
            for bucket in buckets {
                let key =
                    encode_rollup_key(bucket.resolution, bucket.bucket_start_ms, &bucket.metric);
                let mut merged = bucket.clone();
                if merge_existing && let Some(existing_bytes) = tx.get(&key)? {
                    let mut existing: RollupBucket =
                        serde_json::from_slice(existing_bytes.as_slice()).map_err(|_| {
                            Error::Corruption("corrupt rollup bucket record".into())
                        })?;
                    existing.merge(bucket);
                    merged = existing;
                }
                let val = serde_json::to_vec(&merged)
                    .map_err(|_| Error::InvalidArgument("failed to encode rollup bucket"))?;
                if merge_existing {
                    tx.put(&key, &val)?;
                } else {
                    tx.put_if_changed(&key, &val)?;
                }
                count += 1;
            }
            Ok(count)
        })
    }

    fn prune_resolution(
        &self,
        resolution: RollupResolution,
        now_ms: u64,
        batch_limit: usize,
    ) -> Result<usize> {
        let Some(cutoff_ms) = now_ms.checked_sub(resolution.ttl_ms()) else {
            return Ok(0);
        };
        let mut expired_keys = Vec::new();
        self.visit_resolution_rows(resolution, None, |ts, metric, _| {
            if ts > cutoff_ms {
                return Ok(false);
            }
            expired_keys.push(encode_rollup_key(resolution, ts, metric));
            Ok(true)
        })?;
        let mut deleted = 0usize;
        for chunk in expired_keys.chunks(batch_limit) {
            match self.store.transaction(|tx| {
                for key in chunk {
                    tx.delete(key)?;
                }
                Ok(chunk.len())
            }) {
                Ok(n) => deleted += n,
                Err(err) if is_transient_store_unavailable(&err) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(deleted)
    }

    fn spill_buckets_to_ring(&self, buckets: &[RollupBucket]) -> Result<usize> {
        let mut spilled = 0usize;
        for bucket in buckets {
            let payload = serde_json::to_vec(&RingRollupEnvelope {
                kind: 1,
                bucket: bucket.clone(),
            })
            .map_err(|_| Error::InvalidArgument("failed to encode ring rollup envelope"))?;
            if self
                .ring
                .try_append(bucket.bucket_start_ms, &payload)?
                .is_some()
            {
                spilled += 1;
            }
        }
        Ok(spilled)
    }
}

fn decode_bucket(bytes: &[u8]) -> Result<RollupBucket> {
    serde_json::from_slice(bytes)
        .map_err(|_| Error::Corruption("corrupt rollup bucket record".into()))
}

fn is_expired(resolution: RollupResolution, bucket_start_ms: u64, now_ms: u64) -> bool {
    now_ms
        .checked_sub(resolution.ttl_ms())
        .is_some_and(|cutoff| bucket_start_ms <= cutoff)
}

fn is_transient_store_unavailable(err: &Error) -> bool {
    matches!(
        err,
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_) | Error::Io(_)
    )
}
