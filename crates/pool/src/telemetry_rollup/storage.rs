use super::{
    DownsampleReport, FlushReport, RollupBucket, RollupResolution, TelemetryRollupStore,
    decode_rollup_key, encode_rollup_key,
    types::{
        RingRollupEnvelope, decode_bucket, decode_ring_envelope, encode_bucket,
        encode_ring_envelope, is_expired,
    },
};
use model::Result;
use std::{collections::BTreeMap, sync::atomic::Ordering};
use volume::fault::{RetryClass, is_transient, retry_class};

/// What a failed 1m merge flush does with its chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FlushFailureAction {
    /// The Store refused the transaction before it could commit: replay later.
    Spill,
    /// The transaction may have committed: a replay would merge it twice.
    Drop,
    /// A permanent failure the caller must see.
    Fail,
}

/// Decide the fate of a failed non-idempotent merge flush. Only a failure that
/// is known not to have committed (`Backpressure`) may be replayed.
pub(super) fn flush_failure_action(err: &model::Error) -> FlushFailureAction {
    match retry_class(err) {
        RetryClass::Backpressure => FlushFailureAction::Spill,
        RetryClass::Indeterminate | RetryClass::DeviceFault => FlushFailureAction::Drop,
        RetryClass::Permanent => FlushFailureAction::Fail,
    }
}

impl TelemetryRollupStore {
    pub(super) fn flush_pending_inner(&self) -> Result<FlushReport> {
        let mut buckets = self.take_pending_buckets()?;
        let mut report = FlushReport {
            corrupt_ring_envelopes: self.append_replayed_ring_buckets(&mut buckets),
            ..FlushReport::default()
        };
        if buckets.is_empty() {
            return Ok(report);
        }

        if self.storage.is_fenced() || self.storage.is_draining() {
            report.spilled_to_ring = self.spill_buckets_to_ring(&buckets)?;
            return Ok(report);
        }

        let batch_limit = self.storage.checkpoint_batch_limit();
        for chunk in buckets.chunks(batch_limit) {
            match self.write_buckets_nonblocking(chunk, true) {
                Ok(n) => report.flushed_to_store += n,
                Err(err) => match flush_failure_action(&err) {
                    FlushFailureAction::Spill => {
                        report.spilled_to_ring += self.spill_buckets_to_ring(chunk)?;
                    }
                    FlushFailureAction::Drop => {
                        // The merge write is not idempotent (read-merge-put): the
                        // chunk may already be durable, so replaying it could
                        // double-count. Dropping loses at most this chunk and is
                        // counted in the report.
                        report.dropped_indeterminate += chunk.len();
                    }
                    FlushFailureAction::Fail => return Err(err),
                },
            }
        }
        Ok(report)
    }

    fn take_pending_buckets(&self) -> Result<Vec<RollupBucket>> {
        let mut pending = self.pending.lock();
        if pending.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(std::mem::take(&mut *pending).into_values().collect())
        }
    }

    fn append_replayed_ring_buckets(&self, buckets: &mut Vec<RollupBucket>) -> usize {
        // Also drain any previously spilled rollups from `telemetry.ring` when store is writable.
        if self.storage.is_fenced() || self.storage.is_draining() {
            return 0;
        }
        let last_seq = self.replayed_ring_seq.load(Ordering::Acquire);
        let Ok(spilled) = self.ring.read_since(last_seq, 256) else {
            return 0;
        };
        let mut corrupt = 0usize;
        for rec in spilled {
            match decode_ring_envelope(&rec.payload) {
                Ok(env) if env.kind == 1 => buckets.push(env.bucket),
                Ok(_) | Err(_) => corrupt += 1,
            }
            self.replayed_ring_seq.fetch_max(rec.seq, Ordering::Release);
        }
        if corrupt > 0 {
            self.corrupt_ring_envelopes
                .fetch_add(corrupt as u64, Ordering::Relaxed);
        }
        corrupt
    }

    pub(super) fn downsample_and_prune_inner(&self, now_ms: u64) -> Result<DownsampleReport> {
        let mut report = DownsampleReport::default();
        let flush = self.flush_pending_inner()?;
        report.flushed_1m = flush.flushed_to_store;
        report.spilled_to_ring = flush.spilled_to_ring;
        report.dropped_indeterminate = flush.dropped_indeterminate;
        report.corrupt_ring_envelopes = flush.corrupt_ring_envelopes;

        if self.storage.is_fenced() || self.storage.is_draining() {
            return Ok(report);
        }

        let batch_limit = self.storage.checkpoint_batch_limit();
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
            Err(err) if is_transient(&err) => return Ok(None),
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
                Err(err) if is_transient(&err) => return Ok(None),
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
        let snap = self.storage.snapshot()?;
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
        let mut count = 0usize;
        self.storage.write_tx(&mut |tx| {
            count = 0;
            for bucket in buckets {
                let key =
                    encode_rollup_key(bucket.resolution, bucket.bucket_start_ms, &bucket.metric);
                let mut merged = bucket.clone();
                if merge_existing && let Some(existing_bytes) = tx.get(&key)? {
                    let mut existing = decode_bucket(existing_bytes.as_slice())?;
                    existing.merge(bucket);
                    merged = existing;
                }
                let val = encode_bucket(&merged)?;
                if merge_existing {
                    tx.put(&key, &val)?;
                } else {
                    tx.put_if_changed(&key, &val)?;
                }
                count += 1;
            }
            Ok(())
        })?;
        Ok(count)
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
            match self.storage.write_tx(&mut |tx| {
                for key in chunk {
                    tx.delete(key)?;
                }
                Ok(())
            }) {
                Ok(()) => deleted += chunk.len(),
                Err(err) if is_transient(&err) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(deleted)
    }

    fn spill_buckets_to_ring(&self, buckets: &[RollupBucket]) -> Result<usize> {
        let mut spilled = 0usize;
        for bucket in buckets {
            let payload = encode_ring_envelope(&RingRollupEnvelope {
                kind: 1,
                bucket: bucket.clone(),
            })?;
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

#[cfg(test)]
mod tests {
    use super::{FlushFailureAction, flush_failure_action};
    use crate::{
        Pool, PoolStorageAccess, RollupResolution, TelemetryRingBuffer, TelemetryRollupStore,
        TelemetrySample,
    };
    use model::{Error, Result};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicU8, Ordering},
        },
        time::Duration,
    };

    /// How the next `write_tx` misbehaves.
    const PASS: u8 = 0;
    /// Commit the transaction, then report an unknown outcome.
    const COMMIT_THEN_UNKNOWN: u8 = 1;
    /// Commit the transaction, then report a device fault.
    const COMMIT_THEN_IO: u8 = 2;
    /// Refuse before running the transaction (admission backpressure).
    const REFUSE: u8 = 3;

    struct FaultPort {
        store: Arc<volume::Store>,
        next: AtomicU8,
    }

    impl PoolStorageAccess for FaultPort {
        fn is_fenced(&self) -> bool {
            self.store.is_fenced()
        }
        fn is_draining(&self) -> bool {
            self.store.is_draining()
        }
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            PoolStorageAccess::get(&self.store, key)
        }
        fn snapshot(&self) -> Result<volume::Snapshot> {
            self.store.snapshot()
        }
        fn limits(&self) -> volume::Limits {
            PoolStorageAccess::limits(&self.store)
        }
        fn storage_stats(&self) -> Result<volume::device::Stats> {
            PoolStorageAccess::storage_stats(&self.store)
        }
        fn reserve_memory(&self, bytes: usize) -> Result<volume::budget::MemoryLease> {
            self.store.reserve_memory(bytes)
        }
        fn write_tx(
            &self,
            op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> Result<()>,
        ) -> Result<()> {
            match self.next.swap(PASS, Ordering::SeqCst) {
                REFUSE => Err(Error::ResourceExhausted("writer busy".into())),
                COMMIT_THEN_UNKNOWN => {
                    PoolStorageAccess::write_tx(&self.store, op)?;
                    Err(Error::OutcomeUnknown("root durable, publish failed".into()))
                }
                COMMIT_THEN_IO => {
                    PoolStorageAccess::write_tx(&self.store, op)?;
                    Err(Error::Io(std::io::Error::other("post-commit device fault")))
                }
                _ => PoolStorageAccess::write_tx(&self.store, op),
            }
        }
        fn write_tx_wait(
            &self,
            timeout: Duration,
            op: &mut dyn FnMut(&mut volume::Transaction<'_>) -> Result<()>,
        ) -> Result<()> {
            PoolStorageAccess::write_tx_wait(&self.store, timeout, op)
        }
        fn raw_volume_store(&self) -> Arc<volume::Store> {
            Arc::clone(&self.store)
        }
    }

    fn rollup_count(rollups: &TelemetryRollupStore) -> Result<u64> {
        let rows = rollups.query(RollupResolution::OneMinute, Some("m"), 0, 120_000, 10)?;
        Ok(rows.iter().map(|b| b.count).sum())
    }

    fn harness(fault: u8) -> Result<(tempfile::TempDir, Arc<FaultPort>, TelemetryRollupStore)> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("rollup.img"),
            64 << 20,
            volume::Limits::default(),
        )?;
        let port = Arc::new(FaultPort {
            store: pool.raw_store(),
            next: AtomicU8::new(fault),
        });
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        let rollups = TelemetryRollupStore::new(Arc::clone(&port), ring);
        Ok((dir, port, rollups))
    }

    #[test]
    fn only_backpressure_replays_a_merge_flush() {
        assert_eq!(
            flush_failure_action(&Error::ResourceExhausted("busy".into())),
            FlushFailureAction::Spill
        );
        assert_eq!(
            flush_failure_action(&Error::OutcomeUnknown("unknown".into())),
            FlushFailureAction::Drop
        );
        assert_eq!(
            flush_failure_action(&Error::Io(std::io::Error::other("io"))),
            FlushFailureAction::Drop
        );
        assert_eq!(
            flush_failure_action(&Error::corruption("bad row")),
            FlushFailureAction::Fail
        );
    }

    #[test]
    fn ambiguous_flush_is_never_merged_twice() -> Result<()> {
        for fault in [COMMIT_THEN_UNKNOWN, COMMIT_THEN_IO] {
            let (_dir, _port, rollups) = harness(fault)?;
            rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
            let first = rollups.flush_pending()?;
            assert_eq!(
                (
                    first.flushed_to_store,
                    first.spilled_to_ring,
                    first.dropped_indeterminate
                ),
                (0, 0, 1)
            );
            // A later flush must not replay the chunk that already committed.
            let second = rollups.flush_pending()?;
            assert_eq!(second, Default::default());
            assert_eq!(rollup_count(&rollups)?, 1);
        }
        Ok(())
    }

    #[test]
    fn refused_flush_is_spilled_and_replayed_exactly_once() -> Result<()> {
        let (_dir, _port, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        let first = rollups.flush_pending()?;
        assert_eq!((first.flushed_to_store, first.spilled_to_ring), (0, 1));
        assert_eq!(rollup_count(&rollups)?, 0);
        let replay = rollups.flush_pending()?;
        assert_eq!((replay.flushed_to_store, replay.spilled_to_ring), (1, 0));
        assert_eq!(rollups.flush_pending()?, Default::default());
        assert_eq!(rollup_count(&rollups)?, 1);
        Ok(())
    }

    #[test]
    fn corrupt_ring_envelopes_are_counted_without_dropping_valid_spilled_buckets() -> Result<()> {
        let (_dir, _port, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        let spilled = rollups.flush_pending()?;
        assert_eq!(spilled.spilled_to_ring, 1);

        // Append a corrupt ring payload and an unknown-kind envelope alongside the valid spilled bucket.
        rollups
            .ring()
            .try_append(61_000, b"not-a-valid-tre1-envelope")?;
        let bad_kind = super::encode_ring_envelope(&super::RingRollupEnvelope {
            kind: 99,
            bucket: super::RollupBucket::from_sample(
                RollupResolution::OneMinute,
                &TelemetrySample::point("m", 60_000, 5),
            ),
        })?;
        rollups.ring().try_append(62_000, &bad_kind)?;

        let replay = rollups.flush_pending()?;
        assert_eq!(replay.flushed_to_store, 1);
        assert_eq!(replay.corrupt_ring_envelopes, 2);
        assert_eq!(rollups.corrupt_ring_envelopes(), 2);
        assert_eq!(rollup_count(&rollups)?, 1);

        // Subsequent flush does not double-count already scanned ring entries.
        assert_eq!(rollups.flush_pending()?, Default::default());
        assert_eq!(rollups.corrupt_ring_envelopes(), 2);
        Ok(())
    }
}
