use super::{
    DownsampleReport, FlushReport, RollupBucket, RollupResolution, TelemetryRollupStore,
    decode_rollup_key, encode_rollup_key,
    types::{RingRollupEnvelope, decode_bucket, is_expired, is_transient_store_unavailable},
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::atomic::Ordering};

impl TelemetryRollupStore {
    pub(super) fn flush_pending_inner(&self) -> Result<FlushReport> {
        let mut buckets = self.take_pending_buckets()?;
        self.append_replayed_ring_buckets(&mut buckets);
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

    fn take_pending_buckets(&self) -> Result<Vec<RollupBucket>> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| Error::OutcomeUnknown("rollup pending lock poisoned".into()))?;
        if pending.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(std::mem::take(&mut *pending).into_values().collect())
        }
    }

    fn append_replayed_ring_buckets(&self, buckets: &mut Vec<RollupBucket>) {
        // Also drain any previously spilled rollups from `telemetry.ring` when store is writable.
        if self.store.is_fenced() || self.store.is_draining() {
            return;
        }
        let last_seq = self.replayed_ring_seq.load(Ordering::Acquire);
        let Ok(spilled) = self.ring.read_since(last_seq, 256) else {
            return;
        };
        for rec in spilled {
            if let Ok(env) = serde_json::from_slice::<RingRollupEnvelope>(&rec.payload)
                && env.kind == 1
            {
                buckets.push(env.bucket);
            }
            self.replayed_ring_seq.fetch_max(rec.seq, Ordering::Release);
        }
    }

    pub(super) fn downsample_and_prune_inner(&self, now_ms: u64) -> Result<DownsampleReport> {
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

    pub(super) fn query_range(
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
                    let mut existing = decode_bucket(existing_bytes.as_slice())?;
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
