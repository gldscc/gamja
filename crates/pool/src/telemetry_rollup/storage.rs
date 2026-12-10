use super::{
    DownsampleReport, FlushReport, RollupBucket, RollupResolution, TelemetryRollupStore,
    decode_rollup_key, encode_rollup_key,
    types::{
        RingRollupEnvelope, decode_bucket, decode_ring_envelope, encode_bucket,
        encode_ring_envelope, is_expired,
    },
};
use crate::telemetry_ring::RingRecord;
use model::{
    Error, Result,
    binary::{read_bytes, read_u64_be, seal_blake3_frame, verify_blake3_frame},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
};
use volume::fault::{RetryClass, is_transient, retry_class};

/// Durable replay cursor stored in the shard `volume::Store` alongside 1m rollups.
/// Lives under `OPS_KEY_PREFIX` (`b"\x82ops/"`) outside `{1m,5m,1h}/` so resolution
/// queries, downsampling, and TTL pruning never touch it.
const RING_REPLAY_CHECKPOINT_KEY: &[u8] = b"\x82ops/ring_replay_seq";
const RING_REPLAY_SCAN_LIMIT: usize = 256;
/// Durable per-parent accumulators of pruned source children, stored outside
/// `{1m,5m,1h}/` and updated atomically in the same Store transaction that
/// deletes expired source rows. Deleted atomically when the parent expires.
const PRUNED_5M_PREFIX: &[u8] = b"\x82ops/pruned/5m/";
const PRUNED_1H_PREFIX: &[u8] = b"\x82ops/pruned/1h/";

const fn parent_resolution(resolution: RollupResolution) -> Option<RollupResolution> {
    match resolution {
        RollupResolution::OneMinute => Some(RollupResolution::FiveMinutes),
        RollupResolution::FiveMinutes => Some(RollupResolution::OneHour),
        RollupResolution::OneHour => None,
    }
}

fn encode_pruned_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Option<Vec<u8>> {
    let prefix = match resolution {
        RollupResolution::OneMinute => return None,
        RollupResolution::FiveMinutes => PRUNED_5M_PREFIX,
        RollupResolution::OneHour => PRUNED_1H_PREFIX,
    };
    let mut key = Vec::with_capacity(prefix.len() + 8 + 1 + metric.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(&bucket_start_ms.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(metric.as_bytes());
    Some(key)
}

fn decode_checked_bucket(
    bytes: &[u8],
    expected_resolution: RollupResolution,
    expected_ts: u64,
    expected_metric: &str,
) -> Result<RollupBucket> {
    let bucket = decode_bucket(bytes)?;
    if bucket.resolution != expected_resolution
        || bucket.bucket_start_ms != expected_ts
        || bucket.metric != expected_metric
    {
        return Err(Error::corruption("telemetry rollup key/value mismatch"));
    }
    Ok(bucket)
}

/// Recompute a parent bucket `(target, target_ts, metric)` inside an atomic
/// Store transaction as `pruned_base ⊕ merge(all live source children)`.
/// Every committed source child is either still live in `source` or already
/// folded into `pruned_base` at the same committed version, so parent
/// aggregates never lose pruned children and never double-count.
fn recompute_parent_tx(
    tx: &mut volume::Transaction<'_>,
    source: RollupResolution,
    target: RollupResolution,
    target_ts: u64,
    metric: &str,
) -> Result<bool> {
    let mut parent = match encode_pruned_key(target, target_ts, metric)
        .map(|key| tx.get(&key))
        .transpose()?
        .flatten()
    {
        Some(bytes) => Some(decode_checked_bucket(
            bytes.as_slice(),
            target,
            target_ts,
            metric,
        )?),
        None => None,
    };

    let slots = target.bucket_ms() / source.bucket_ms();
    for slot in 0..slots {
        let child_ts = target_ts + slot * source.bucket_ms();
        let child_key = encode_rollup_key(source, child_ts, metric);
        if let Some(child_bytes) = tx.get(&child_key)? {
            let child = decode_checked_bucket(child_bytes.as_slice(), source, child_ts, metric)?;
            match &mut parent {
                Some(acc) => acc.merge(&child),
                None => {
                    parent = Some(RollupBucket {
                        resolution: target,
                        bucket_start_ms: target_ts,
                        ..child
                    });
                }
            }
        }
    }

    let Some(parent) = parent else {
        return Ok(false);
    };
    let target_key = encode_rollup_key(target, target_ts, metric);
    tx.put_if_changed(&target_key, &encode_bucket(&parent)?)?;
    Ok(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplayCheckpoint {
    ring_identity: [u8; 16],
    seq: u64,
}

impl ReplayCheckpoint {
    fn seq_for(checkpoint: Option<Self>, ring_identity: [u8; 16]) -> u64 {
        checkpoint
            .filter(|checkpoint| checkpoint.ring_identity == ring_identity)
            .map_or(0, |checkpoint| checkpoint.seq)
    }
}

fn encode_replay_checkpoint(checkpoint: &ReplayCheckpoint) -> Vec<u8> {
    // The dedicated Store key identifies this fixed-width record type.
    let mut body = [0u8; 24];
    body[..16].copy_from_slice(&checkpoint.ring_identity);
    body[16..].copy_from_slice(&checkpoint.seq.to_be_bytes());
    seal_blake3_frame(&[], &body)
}

fn decode_replay_checkpoint(bytes: &[u8]) -> Result<ReplayCheckpoint> {
    let body = verify_blake3_frame(bytes, &[], 24)?;
    if body.len() != 24 {
        return Err(Error::corruption(
            "invalid telemetry ring replay checkpoint length",
        ));
    }
    Ok(ReplayCheckpoint {
        ring_identity: read_bytes(&body[..16])?,
        seq: read_u64_be(&body[16..])?,
    })
}

fn read_replay_checkpoint_tx(tx: &mut volume::Transaction<'_>) -> Result<Option<ReplayCheckpoint>> {
    match tx.get(RING_REPLAY_CHECKPOINT_KEY)? {
        Some(bytes) => decode_replay_checkpoint(bytes.as_slice()).map(Some),
        None => Ok(None),
    }
}

fn write_replay_checkpoint_tx(
    tx: &mut volume::Transaction<'_>,
    checkpoint: ReplayCheckpoint,
) -> Result<()> {
    tx.put(
        RING_REPLAY_CHECKPOINT_KEY,
        &encode_replay_checkpoint(&checkpoint),
    )
}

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
        self.flush_pending_and_retire().map(|(report, _)| report)
    }

    /// The readiness bit is true only when obsolete buckets have been durably
    /// retired. Downsampling must not read the old keyspace before that point.
    fn flush_pending_and_retire(&self) -> Result<(FlushReport, bool)> {
        let _flush_guard = self.flush_lock.lock();
        let mut report = FlushReport::default();

        let format_ready = if self.store.is_fenced() || self.store.is_draining() {
            false
        } else {
            match self.ensure_current_bucket_format() {
                Ok(ready) => ready,
                Err(err) if is_transient(&err) => false,
                Err(err) => return Err(err),
            }
        };
        if !format_ready {
            let pending = self.take_pending_buckets()?;
            if !pending.is_empty() {
                report.spilled_to_ring = self.spill_buckets_to_ring(&pending)?;
            }
            return Ok((report, false));
        }

        let replay_blocked = self.replay_ring_buckets(&mut report)?;
        let pending = self.take_pending_buckets()?;
        if pending.is_empty() {
            return Ok((report, true));
        }
        if replay_blocked {
            report.spilled_to_ring += self.spill_buckets_to_ring(&pending)?;
            return Ok((report, true));
        }

        let batch_limit = self.checkpoint_batch_limit();
        for chunk in pending.chunks(batch_limit) {
            match self.write_merge_buckets_nonblocking(chunk) {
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
        Ok((report, true))
    }

    fn take_pending_buckets(&self) -> Result<Vec<RollupBucket>> {
        let mut pending = self.pending.lock();
        if pending.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(std::mem::take(&mut *pending).into_values().collect())
        }
    }

    fn load_replay_checkpoint(&self) -> Result<Option<ReplayCheckpoint>> {
        let snap = self.store.snapshot()?;
        snap.get_with(RING_REPLAY_CHECKPOINT_KEY, decode_replay_checkpoint)
    }

    /// Replay spilled ring records into `Store`, committing the durable replay
    /// checkpoint atomically with each chunk's bucket merges.
    ///
    /// Returns `Ok(true)` when a non-permanent store write failure stopped replay,
    /// signaling the caller to spill pending buckets to the ring instead of writing
    /// them directly to the store.
    fn replay_ring_buckets(&self, report: &mut FlushReport) -> Result<bool> {
        let checkpoint = match self.load_replay_checkpoint() {
            Ok(checkpoint) => checkpoint,
            Err(err) if is_transient(&err) => return Ok(true),
            Err(err) => return Err(err),
        };
        let ring_identity = self.ring.identity();
        let durable_seq = ReplayCheckpoint::seq_for(checkpoint, ring_identity);
        let Ok(spilled) = self.ring.read_since(durable_seq, RING_REPLAY_SCAN_LIMIT) else {
            return Ok(false);
        };
        if spilled.is_empty() {
            return Ok(false);
        }

        let batch_limit = self.checkpoint_batch_limit();
        for chunk in spilled.chunks(batch_limit) {
            match self.commit_ring_replay_chunk(chunk, ring_identity, checkpoint) {
                Ok((flushed, corrupt)) => {
                    report.flushed_to_store += flushed;
                    report.corrupt_ring_envelopes += corrupt;
                    if corrupt > 0 {
                        self.corrupt_ring_envelopes
                            .fetch_add(corrupt as u64, Ordering::Relaxed);
                    }
                }
                Err(err) => match flush_failure_action(&err) {
                    // Spilled records remain in `telemetry.ring` and the durable
                    // replay checkpoint only advances atomically with committed
                    // bucket merges: never re-spill them. A later flush reads the
                    // checkpoint and skips committed records or retries uncommitted
                    // ones exactly once.
                    FlushFailureAction::Spill | FlushFailureAction::Drop => return Ok(true),
                    FlushFailureAction::Fail => return Err(err),
                },
            }
        }
        Ok(false)
    }

    fn commit_ring_replay_chunk(
        &self,
        chunk: &[RingRecord],
        ring_identity: [u8; 16],
        observed_checkpoint: Option<ReplayCheckpoint>,
    ) -> Result<(usize, usize)> {
        let decoded: Vec<(u64, Option<RollupBucket>)> = chunk
            .iter()
            .map(|rec| {
                let bucket = match decode_ring_envelope(&rec.payload) {
                    Ok(env) if env.kind == 1 => Some(env.bucket),
                    Ok(_) | Err(_) => None,
                };
                (rec.seq, bucket)
            })
            .collect();

        let mut flushed = 0usize;
        let mut corrupt = 0usize;
        self.write_rollup_tx(|tx| {
            flushed = 0;
            corrupt = 0;
            let current_checkpoint = read_replay_checkpoint_tx(tx)?;
            if current_checkpoint.is_some_and(|c| c.ring_identity != ring_identity)
                && current_checkpoint != observed_checkpoint
            {
                // A different ring incarnation published progress since the
                // scan. Do not replace its checkpoint with a stale claim.
                return Err(Error::ResourceExhausted(
                    "telemetry ring replay checkpoint changed incarnation".into(),
                ));
            }
            let current_seq = ReplayCheckpoint::seq_for(current_checkpoint, ring_identity);
            let mut max_seq = current_seq;
            let mut merged_in_chunk: BTreeMap<(RollupResolution, u64, String), RollupBucket> =
                BTreeMap::new();

            for (seq, maybe_bucket) in &decoded {
                if *seq <= current_seq {
                    continue;
                }
                max_seq = max_seq.max(*seq);
                if let Some(bucket) = maybe_bucket {
                    let key = (
                        bucket.resolution,
                        bucket.bucket_start_ms,
                        bucket.metric.clone(),
                    );
                    merged_in_chunk
                        .entry(key)
                        .and_modify(|existing| existing.merge(bucket))
                        .or_insert_with(|| bucket.clone());
                    flushed += 1;
                } else {
                    corrupt += 1;
                }
            }

            if max_seq == current_seq {
                return Ok(());
            }

            for bucket in merged_in_chunk.values() {
                let key =
                    encode_rollup_key(bucket.resolution, bucket.bucket_start_ms, &bucket.metric);
                let mut merged = bucket.clone();
                if let Some(existing_bytes) = tx.get(&key)? {
                    let mut existing = decode_bucket(existing_bytes.as_slice())?;
                    existing.merge(bucket);
                    merged = existing;
                }
                let val = encode_bucket(&merged)?;
                tx.put(&key, &val)?;
            }
            write_replay_checkpoint_tx(
                tx,
                ReplayCheckpoint {
                    ring_identity,
                    seq: max_seq,
                },
            )?;
            Ok(())
        })?;
        Ok((flushed, corrupt))
    }

    pub(super) fn downsample_and_prune_inner(&self, now_ms: u64) -> Result<DownsampleReport> {
        let mut report = DownsampleReport::default();
        let (flush, format_ready) = self.flush_pending_and_retire()?;
        report.flushed_1m = flush.flushed_to_store;
        report.spilled_to_ring = flush.spilled_to_ring;
        report.dropped_indeterminate = flush.dropped_indeterminate;
        report.corrupt_ring_envelopes = flush.corrupt_ring_envelopes;

        if !format_ready || self.store.is_fenced() || self.store.is_draining() {
            return Ok(report);
        }

        let batch_limit = self.checkpoint_batch_limit();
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

        #[cfg(test)]
        if let Some(hook) = self.test_before_prune.lock().take() {
            hook();
        }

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
        let mut written = 0usize;
        let mut batch: Vec<(u64, String)> = Vec::with_capacity(batch_limit);
        let mut emit_window = |target_ts: u64, metrics: BTreeSet<String>| -> Result<()> {
            for metric in metrics {
                batch.push((target_ts, metric));
                if batch.len() == batch_limit {
                    written += self.recompute_targets_nonblocking(source, target, &batch)?;
                    batch.clear();
                }
            }
            Ok(())
        };
        // Source keys are ordered by timestamp. Keep only one destination
        // window's metric set in memory, plus a bounded write batch.
        let mut window_start: Option<u64> = None;
        let mut metrics: BTreeSet<String> = BTreeSet::new();
        let result = self
            .visit_resolution_rows(source, None, |ts, metric, _| {
                let target_ts = target.align_ts(ts);
                if is_expired(target, target_ts, now_ms) {
                    return Ok(true);
                }
                if window_start != Some(target_ts)
                    && let Some(prev_ts) = window_start.replace(target_ts)
                {
                    emit_window(prev_ts, std::mem::take(&mut metrics))?;
                }
                metrics.insert(metric.to_owned());
                Ok(true)
            })
            .and_then(|()| {
                if let Some(last_ts) = window_start {
                    emit_window(last_ts, metrics)?;
                }
                Ok(())
            })
            .and_then(|()| {
                if !batch.is_empty() {
                    written += self.recompute_targets_nonblocking(source, target, &batch)?;
                }
                Ok(written)
            });
        match result {
            Ok(written) => Ok(Some(written)),
            Err(err) if is_transient(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn recompute_targets_nonblocking(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        targets: &[(u64, String)],
    ) -> Result<usize> {
        let mut count = 0usize;
        self.write_rollup_tx(|tx| {
            count = 0;
            for (target_ts, metric) in targets {
                if recompute_parent_tx(tx, source, target, *target_ts, metric)? {
                    count += 1;
                }
            }
            Ok(())
        })?;
        Ok(count)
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

    fn write_rollup_tx(
        &self,
        op: impl FnMut(&mut volume::Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        #[cfg(test)]
        {
            match self.test_fault.swap(0, Ordering::SeqCst) {
                3 => {
                    return Err(model::Error::ResourceExhausted("writer busy".into()));
                }
                4 => {
                    return Err(model::Error::OutcomeUnknown(
                        "commit outcome unknown before durability".into(),
                    ));
                }
                1 => {
                    self.store.transaction(op)?;
                    return Err(model::Error::OutcomeUnknown(
                        "root durable, publish failed".into(),
                    ));
                }
                2 => {
                    self.store.transaction(op)?;
                    return Err(model::Error::Io(std::io::Error::other(
                        "post-commit device fault",
                    )));
                }
                _ => {}
            }
        }
        self.store.transaction(op)
    }

    fn write_merge_buckets_nonblocking(&self, buckets: &[RollupBucket]) -> Result<usize> {
        let mut count = 0usize;
        self.write_rollup_tx(|tx| {
            count = 0;
            for bucket in buckets {
                let key =
                    encode_rollup_key(bucket.resolution, bucket.bucket_start_ms, &bucket.metric);
                let mut merged = bucket.clone();
                if let Some(existing_bytes) = tx.get(&key)? {
                    let mut existing = decode_bucket(existing_bytes.as_slice())?;
                    existing.merge(bucket);
                    merged = existing;
                }
                tx.put(&key, &encode_bucket(&merged)?)?;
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
        // Each pruned row performs up to 4 KV writes (delete source, delete own
        // pruned base, update parent pruned base, update parent bucket).
        let prune_batch_limit = (batch_limit / 4).max(1);
        let parent = parent_resolution(resolution);
        let mut deleted = 0usize;
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let mut chunk: Vec<(u64, String, Vec<u8>)> = Vec::with_capacity(prune_batch_limit);
            let mut last_key: Option<Vec<u8>> = None;
            match self.visit_resolution_rows(resolution, cursor.as_deref(), |ts, metric, _| {
                if ts > cutoff_ms {
                    return Ok(false);
                }
                let key = encode_rollup_key(resolution, ts, metric);
                last_key = Some(key.clone());
                chunk.push((ts, metric.to_owned(), key));
                Ok(chunk.len() < prune_batch_limit)
            }) {
                Ok(()) => {}
                Err(err) if is_transient(&err) => break,
                Err(err) => return Err(err),
            }
            if chunk.is_empty() {
                break;
            }
            let mut chunk_deleted = 0usize;
            match self.write_rollup_tx(|tx| {
                chunk_deleted = 0;
                for (ts, metric, source_key) in &chunk {
                    let Some(raw) = tx.get(source_key)? else {
                        continue;
                    };
                    let bucket = decode_checked_bucket(raw.as_slice(), resolution, *ts, metric)?;
                    tx.delete(source_key)?;
                    if let Some(own_pruned_key) = encode_pruned_key(resolution, *ts, metric)
                        && tx.get(&own_pruned_key)?.is_some()
                    {
                        tx.delete(&own_pruned_key)?;
                    }
                    if let Some(target) = parent {
                        let target_ts = target.align_ts(*ts);
                        if !is_expired(target, target_ts, now_ms)
                            && let Some(pruned_key) = encode_pruned_key(target, target_ts, metric)
                        {
                            let mut folded = RollupBucket {
                                resolution: target,
                                bucket_start_ms: target_ts,
                                ..bucket
                            };
                            if let Some(existing_bytes) = tx.get(&pruned_key)? {
                                let mut existing = decode_checked_bucket(
                                    existing_bytes.as_slice(),
                                    target,
                                    target_ts,
                                    metric,
                                )?;
                                existing.merge(&folded);
                                folded = existing;
                            }
                            tx.put(&pruned_key, &encode_bucket(&folded)?)?;
                            recompute_parent_tx(tx, resolution, target, target_ts, metric)?;
                        }
                    }
                    chunk_deleted += 1;
                }
                Ok(())
            }) {
                Ok(()) => deleted += chunk_deleted,
                Err(err) if is_transient(&err) => break,
                Err(err) => return Err(err),
            }
            let Some(mut next_cursor) = last_key else {
                break;
            };
            next_cursor.push(0);
            cursor = Some(next_cursor);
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
        Pool, RollupResolution, TelemetryRingBuffer, TelemetryRollupStore, TelemetrySample,
    };
    use model::{Error, Result};
    use std::sync::{Arc, atomic::Ordering};

    /// Commit the transaction, then report an unknown outcome.
    const COMMIT_THEN_UNKNOWN: u8 = 1;
    /// Commit the transaction, then report a device fault.
    const COMMIT_THEN_IO: u8 = 2;
    /// Refuse before running the transaction (admission backpressure).
    const REFUSE: u8 = 3;
    /// Report an unknown outcome without committing the transaction.
    const ABORT_THEN_UNKNOWN: u8 = 4;

    fn rollup_totals(rollups: &TelemetryRollupStore) -> Result<(u64, u64)> {
        let rows = rollups.query(RollupResolution::OneMinute, Some("m"), 0, 120_000, 10)?;
        let count = rows.iter().map(|b| b.count).sum();
        let sum = rows.iter().map(|b| b.sum).sum();
        Ok((count, sum))
    }

    fn rollup_count(rollups: &TelemetryRollupStore) -> Result<u64> {
        Ok(rollup_totals(rollups)?.0)
    }

    fn harness(fault: u8) -> Result<(tempfile::TempDir, TelemetryRollupStore)> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("rollup.img"),
            64 << 20,
            volume::Limits::default(),
        )?;
        let ring = Arc::new(TelemetryRingBuffer::open(dir.path().join("ring"))?);
        let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
        rollups.test_fault.store(fault, Ordering::SeqCst);
        Ok((dir, rollups))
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
            let (_dir, rollups) = harness(fault)?;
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
        let (_dir, rollups) = harness(REFUSE)?;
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
    fn last_observation_survives_delayed_spill_replay_downsampling_and_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        let assert_bucket =
            |rollups: &TelemetryRollupStore, resolution, start, expected| -> Result<()> {
                let rows = rollups.query(resolution, Some("m"), start, start, 2)?;
                assert_eq!(rows.len(), 1);
                let b = &rows[0];
                assert_eq!(
                    (b.count, b.sum, b.min, b.max, b.last, b.last_observed_at_ms),
                    expected
                );
                Ok(())
            };
        let minute = RollupResolution::OneMinute;
        let five_minutes = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;

        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            // A newer, smaller value arrives before an older, larger one.
            rollups.record_sample(TelemetrySample::point("m", 119_999, 7))?;
            rollups.record_sample(TelemetrySample::point("m", 60_000, 100))?;
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            assert_bucket(&rollups, minute, 60_000, (2, 107, 7, 100, 7, 119_999))?;

            // Both spills are older than the durable observation and arrive in
            // reverse timestamp order. The second REFUSE also prevents replay
            // of the first spill until the next open.
            for (timestamp, value) in [(65_000, 200), (60_100, 300)] {
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }
            assert_bucket(&rollups, minute, 60_000, (2, 107, 7, 100, 7, 119_999))?;
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 2);
            assert_bucket(&rollups, minute, 60_000, (4, 607, 7, 300, 7, 119_999))?;
            assert_eq!(rollups.flush_pending()?, Default::default());

            // Late direct writes and ties must obey the same merge invariant.
            for (timestamp, value) in [(61_000, 400), (119_999, 8), (119_999, 1)] {
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
                assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            }
            assert_bucket(&rollups, minute, 60_000, (7, 1016, 1, 400, 8, 119_999))?;

            // Cross both the minute and five-minute boundaries. The winner
            // at each coarser tier must retain its unaligned observation time.
            for (timestamp, value) in [(179_999, 2), (120_000, 3), (359_999, 1), (300_000, 88)] {
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
            }
            let report = rollups.downsample_and_prune(360_000)?;
            assert_eq!((report.written_5m, report.written_1h), (2, 1));
            assert_bucket(&rollups, five_minutes, 0, (9, 1021, 1, 400, 2, 179_999))?;
            assert_bucket(&rollups, five_minutes, 300_000, (2, 89, 1, 88, 1, 359_999))?;
            assert_bucket(&rollups, hour, 0, (11, 1110, 1, 400, 1, 359_999))?;
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            assert_bucket(&rollups, minute, 60_000, (7, 1016, 1, 400, 8, 119_999))?;
            assert_bucket(&rollups, five_minutes, 0, (9, 1021, 1, 400, 2, 179_999))?;
            assert_bucket(&rollups, five_minutes, 300_000, (2, 89, 1, 88, 1, 359_999))?;
            assert_bucket(&rollups, hour, 0, (11, 1110, 1, 400, 1, 359_999))?;
        }
        Ok(())
    }

    fn assert_stats(
        rollups: &TelemetryRollupStore,
        resolution: RollupResolution,
        start: u64,
        expected: (u64, u64, u64, u64),
    ) -> Result<()> {
        let rows = rollups.query(resolution, Some("m"), start, start, 2)?;
        assert_eq!(rows.len(), 1);
        let b = &rows[0];
        assert_eq!((b.count, b.sum, b.min, b.max), expected);
        Ok(())
    }

    #[test]
    fn staggered_source_expiry_preserves_finalized_rollups_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let first_expiry = start + minute.ttl_ms();
        let five_expiry = start + five.ttl_ms();
        let hour_expiry = start + hour.ttl_ms();

        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            for (offset, value) in [
                (0, 1),
                (minute.bucket_ms(), 99),
                (4 * minute.bucket_ms(), 30),
                (five.bucket_ms(), 20),
                (11 * five.bucket_ms(), 40),
            ] {
                rollups.record_sample(TelemetrySample::point("m", start + offset, value))?;
            }
            rollups.downsample_and_prune(first_expiry - 1)?;
            assert_stats(&rollups, five, start, (3, 130, 1, 99))?;
            assert_stats(&rollups, hour, start, (5, 190, 1, 99))?;

            // A late observation is durable before the first prune. Refusal
            // of the aggregate write must not advance the frontier or delete
            // any children. The retry must finalize with this observation.
            rollups.record_sample(TelemetrySample::point(
                "m",
                start + 2 * minute.bucket_ms(),
                2,
            ))?;
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            assert_eq!(rollups.downsample_and_prune(first_expiry)?.pruned_1m, 0);
            assert_stats(&rollups, minute, start, (1, 1, 1, 1))?;
            assert_stats(&rollups, five, start, (3, 130, 1, 99))?;
            assert_eq!(rollups.downsample_and_prune(first_expiry)?.pruned_1m, 1);
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
            assert_stats(&rollups, hour, start, (6, 192, 1, 99))?;
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            // The earliest child (the minimum) is gone. A backwards clock
            // must not make this window mutable again.
            assert!(
                rollups
                    .query(minute, Some("m"), start, start, 2)?
                    .is_empty()
            );
            rollups.downsample_and_prune(first_expiry - 1)?;
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;

            // The next child is the maximum. Repeated aggregation before,
            // at, and after each TTL boundary must retain both extrema.
            for offset in [
                0,
                minute.bucket_ms() - 1,
                minute.bucket_ms(),
                2 * minute.bucket_ms(),
                4 * minute.bucket_ms(),
                4 * minute.bucket_ms() + 1,
            ] {
                rollups.downsample_and_prune(first_expiry + offset)?;
                assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
                assert_stats(&rollups, hour, start, (6, 192, 1, 99))?;
                let children =
                    rollups.query(minute, Some("m"), start, start + five.bucket_ms() - 1, 8)?;
                assert!(children.iter().all(|b| b.bucket_start_ms > start + offset));
            }
            // A different, still-retained window remains mutable even after
            // the first window has finalized.
            rollups.record_sample(TelemetrySample::point(
                "m",
                start + 6 * minute.bucket_ms(),
                80,
            ))?;
            rollups.downsample_and_prune(first_expiry + 4 * minute.bucket_ms() + 2)?;
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
            assert_stats(&rollups, five, start + five.bucket_ms(), (2, 100, 20, 80))?;
            assert_stats(&rollups, hour, start, (7, 272, 1, 99))?;

            // Repeat the same staggered-expiry failure path at 5m -> 1h.
            rollups.downsample_and_prune(five_expiry - 1)?;
            assert_stats(&rollups, five, start, (4, 132, 1, 99))?;
            for offset in [
                0,
                five.bucket_ms() - 1,
                five.bucket_ms(),
                11 * five.bucket_ms(),
            ] {
                rollups.downsample_and_prune(five_expiry + offset)?;
                assert_stats(&rollups, hour, start, (7, 272, 1, 99))?;
                let children =
                    rollups.query(five, Some("m"), start, start + hour.bucket_ms() - 1, 16)?;
                assert!(children.iter().all(|b| b.bucket_start_ms > start + offset));
            }
            rollups.downsample_and_prune(hour_expiry - 1)?;
            assert_stats(&rollups, hour, start, (7, 272, 1, 99))?;
            assert_eq!(rollups.downsample_and_prune(hour_expiry)?.pruned_1h, 1);
            let snap = rollups.store().snapshot()?;
            for resolution in [minute, five, hour] {
                assert!(rollups.query(resolution, None, 0, u64::MAX, 1)?.is_empty());
                let residual = snap.scan_prefix(resolution.prefix(), None, 1)?;
                assert!(residual.entries.is_empty());
                assert!(residual.next_cursor.is_none());
            }
            for prefix in [super::PRUNED_5M_PREFIX, super::PRUNED_1H_PREFIX] {
                let residual = snap.scan_prefix(prefix, None, 1)?;
                assert!(residual.entries.is_empty());
                assert!(residual.next_cursor.is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn first_pass_finalizes_retained_children_before_pruning() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let expiry = start + minute.ttl_ms();
        rollups.record_sample(TelemetrySample::point("m", start, 1))?;
        rollups.record_sample(TelemetrySample::point("m", start + minute.bucket_ms(), 99))?;

        // Even at the first child's TTL boundary, both rows are still on
        // disk. A missing destination must be built before either is pruned,
        // and the pruned child must remain folded on subsequent passes.
        assert_eq!(rollups.downsample_and_prune(expiry)?.pruned_1m, 1);
        assert_stats(&rollups, five, start, (2, 100, 1, 99))?;
        assert_stats(&rollups, hour, start, (2, 100, 1, 99))?;

        rollups.downsample_and_prune(expiry + 1)?;
        assert_stats(&rollups, five, start, (2, 100, 1, 99))?;
        assert_stats(&rollups, hour, start, (2, 100, 1, 99))?;
        Ok(())
    }

    #[test]
    fn delayed_writes_and_ring_replay_populate_absent_and_sparse_windows_after_boundary()
    -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let boundary = start + minute.ttl_ms();

        // Seed a sparse window for "sparse" (only minute 2) and an existing
        // partially-pruned window for "partial" (minute 0 + minute 2).
        // Metric "absent_direct" and "absent_replay" have no samples yet.
        rollups.record_sample(TelemetrySample::point(
            "sparse",
            start + 2 * minute.bucket_ms(),
            50,
        ))?;
        rollups.record_sample(TelemetrySample::point("partial", start, 1))?;
        rollups.record_sample(TelemetrySample::point(
            "partial",
            start + 2 * minute.bucket_ms(),
            99,
        ))?;
        assert_eq!(rollups.downsample_and_prune(boundary)?.pruned_1m, 1);

        // After the window start has crossed the 1m TTL boundary, deliver
        // delayed unexpired children via both direct flush and ring replay.
        rollups.record_sample(TelemetrySample::point(
            "absent_direct",
            start + minute.bucket_ms(),
            10,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "sparse",
            start + minute.bucket_ms(),
            20,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "partial",
            start + 3 * minute.bucket_ms(),
            40,
        ))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 3);

        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        rollups.record_sample(TelemetrySample::point(
            "absent_replay",
            start + minute.bucket_ms(),
            15,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "sparse",
            start + 3 * minute.bucket_ms(),
            80,
        ))?;
        rollups.record_sample(TelemetrySample::point(
            "partial",
            start + 4 * minute.bucket_ms(),
            60,
        ))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 3);

        rollups.downsample_and_prune(boundary + 1)?;
        for (metric, expected) in [
            ("absent_direct", (1, 10, 10, 10)),
            ("absent_replay", (1, 15, 15, 15)),
            ("sparse", (3, 150, 20, 80)),
            ("partial", (4, 200, 1, 99)),
        ] {
            for resolution in [five, hour] {
                let rows = rollups.query(resolution, Some(metric), start, start, 2)?;
                assert_eq!(rows.len(), 1, "missing {resolution:?} bucket for {metric}");
                let b = &rows[0];
                assert_eq!((b.count, b.sum, b.min, b.max), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn replay_backlog_exceeding_one_page_and_spill_backpressure_preserve_all_children() -> Result<()>
    {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let boundary = start + minute.ttl_ms();

        // Seed minute 0 durably in the Store, then spill > RING_REPLAY_SCAN_LIMIT
        // records so a valid unexpired minute-1 child for the same window sits
        // past the first replay page.
        rollups.record_sample(TelemetrySample::point("m", start, 1))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);

        let filler_count = super::RING_REPLAY_SCAN_LIMIT + 4;
        for i in 0..filler_count {
            let metric = format!("filler-{i}");
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point(&metric, start + five.bucket_ms(), 1))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        }
        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        rollups.record_sample(TelemetrySample::point("m", start + minute.bucket_ms(), 99))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);

        // Pass 1 at the first child's expiry replays only the first page (256)
        // and prunes minute 0; minute 1 for "m" is still waiting in the ring.
        let pass1 = rollups.downsample_and_prune(boundary)?;
        assert_eq!(pass1.flushed_1m, super::RING_REPLAY_SCAN_LIMIT);
        assert_eq!(pass1.pruned_1m, 1);
        assert_stats(&rollups, five, start, (1, 1, 1, 1))?;

        // Pass 2 replays the remaining backlog, plus a pending bucket that hits
        // backpressure and spills on pass 2 before replaying on pass 3.
        rollups.record_sample(TelemetrySample::point(
            "m",
            start + 2 * minute.bucket_ms(),
            50,
        ))?;
        let pass2 = rollups.downsample_and_prune(boundary + 1)?;
        assert!(pass2.flushed_1m >= 5);
        assert_stats(&rollups, five, start, (3, 150, 1, 99))?;
        assert_stats(&rollups, hour, start, (3, 150, 1, 99))?;

        // Transient refusal on a pending minute-3 sample at pass 3 spills it
        // while minute 1 expires; pass 4 replays and incorporates it cleanly.
        rollups.record_sample(TelemetrySample::point(
            "m",
            start + 3 * minute.bucket_ms(),
            25,
        ))?;
        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        let pass3 = rollups.downsample_and_prune(boundary + minute.bucket_ms())?;
        assert_eq!(pass3.spilled_to_ring, 1);
        assert_eq!(pass3.pruned_1m, 1);

        let pass4 = rollups.downsample_and_prune(boundary + minute.bucket_ms() + 1)?;
        assert_eq!(pass4.flushed_1m, 1);
        assert_stats(&rollups, five, start, (4, 175, 1, 99))?;
        assert_stats(&rollups, hour, start, (4, 175, 1, 99))?;
        Ok(())
    }

    #[test]
    fn concurrent_write_overlapping_prune_is_incorporated_without_double_counting() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let boundary = start + minute.ttl_ms();

        rollups.record_sample(TelemetrySample::point("m", start, 1))?;
        assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);

        // Deterministically overlap a concurrent flush from a second handle
        // AFTER aggregate_resolution has snapshotted and written, and right
        // BEFORE prune_resolution deletes expired 1m rows. Include both an
        // expired minute-0 contribution and an unexpired minute-1 contribution.
        let writer =
            TelemetryRollupStore::new(Arc::clone(rollups.store()), Arc::clone(rollups.ring()));
        *rollups.test_before_prune.lock() = Some(Box::new(move || {
            writer
                .record_sample(TelemetrySample::point("m", start + 500, 19))
                .unwrap();
            writer
                .record_sample(TelemetrySample::point("m", start + minute.bucket_ms(), 80))
                .unwrap();
            assert_eq!(writer.flush_pending().unwrap().flushed_to_store, 2);
        }));

        let first = rollups.downsample_and_prune(boundary)?;
        assert_eq!(first.pruned_1m, 1);
        // Pruning atomically folded the latest minute-0 row (1 + 19) into
        // pruned/5m and recomputed 5m with live minute-1 (80).
        assert_stats(&rollups, five, start, (3, 100, 1, 80))?;

        // Next pass propagates the updated 5m bucket to 1h without
        // double-counting either the pruned minute-0 or live minute-1 rows.
        rollups.downsample_and_prune(boundary + 1)?;
        assert_stats(&rollups, five, start, (3, 100, 1, 80))?;
        assert_stats(&rollups, hour, start, (3, 100, 1, 80))?;
        Ok(())
    }

    #[test]
    fn finalization_stream_keeps_metric_groups_across_write_batches() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let minute = RollupResolution::OneMinute;
        let five = RollupResolution::FiveMinutes;
        let hour = RollupResolution::OneHour;
        let start = hour.bucket_ms();
        let metrics = rollups.checkpoint_batch_limit() + 1;
        for index in 0..metrics {
            let metric = format!("batch-{index}");
            for (offset, value) in [(0, 1), (minute.bucket_ms(), 99), (five.bucket_ms(), 5)] {
                rollups.record_sample(TelemetrySample::point(&metric, start + offset, value))?;
            }
        }

        let first_expiry = start + minute.ttl_ms();
        let report = rollups.downsample_and_prune(first_expiry)?;
        assert_eq!(
            (report.written_5m, report.written_1h, report.pruned_1m),
            (2 * metrics, metrics, metrics)
        );
        rollups.downsample_and_prune(first_expiry + minute.bucket_ms())?;
        for (resolution, timestamp, expected) in [
            (five, start, (2, 100, 1, 99)),
            (five, start + five.bucket_ms(), (1, 5, 5, 5)),
            (hour, start, (3, 105, 1, 99)),
        ] {
            let rows = rollups.query(resolution, None, timestamp, timestamp, metrics + 1)?;
            assert_eq!(rows.len(), metrics);
            for row in rows {
                assert_eq!((row.count, row.sum, row.min, row.max), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn corrupt_ring_envelopes_are_counted_without_dropping_valid_spilled_buckets() -> Result<()> {
        let (_dir, rollups) = harness(REFUSE)?;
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

    #[test]
    fn reopen_preserves_exact_totals_without_replaying_committed_ring_records() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");

        // Phase 1: spill two samples, flush them durably, then close both Pool and ring.
        {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
            rollups.record_sample(TelemetrySample::point("m", 65_000, 15))?;
            let spilled = rollups.flush_pending()?;
            assert_eq!((spilled.flushed_to_store, spilled.spilled_to_ring), (0, 1));

            let replayed = rollups.flush_pending()?;
            assert_eq!(
                (replayed.flushed_to_store, replayed.spilled_to_ring),
                (1, 0)
            );
            assert_eq!(rollup_totals(&rollups)?, (2, 25));
        }

        // Phase 2: reopen from disk; committed ring records must not replay again.
        // Also spill a new sample without flushing before a second reopen.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            assert_eq!(rollup_totals(&rollups)?, (2, 25));

            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 70_000, 30))?;
            let spilled = rollups.flush_pending()?;
            assert_eq!(spilled.spilled_to_ring, 1);
        }

        // Phase 3: reopen again; only the uncommitted ring record replays, and a second
        // reopen observes zero replay and exact cumulative totals.
        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            let replayed = rollups.flush_pending()?;
            assert_eq!(
                (replayed.flushed_to_store, replayed.spilled_to_ring),
                (1, 0)
            );
            assert_eq!(rollup_totals(&rollups)?, (3, 55));
        }

        {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), ring);
            assert_eq!(rollups.flush_pending()?, Default::default());
            assert_eq!(rollup_totals(&rollups)?, (3, 55));
        }
        Ok(())
    }

    #[test]
    fn recovered_or_recreated_ring_replays_new_samples_exactly_once() -> Result<()> {
        for recreate in [false, true] {
            let dir = tempfile::tempdir()?;
            let img = dir.path().join("rollup.img");
            let ring_dir = dir.path().join("ring");
            let (ring_path, identity, prefix_len) = {
                let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
                let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
                let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
                let prefix_len = ring.file_len()?;
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 65_000, 15))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
                assert_eq!(rollups.flush_pending()?.flushed_to_store, 2);
                assert_eq!(rollup_totals(&rollups)?, (2, 25));
                assert_eq!(rollups.load_replay_checkpoint()?.unwrap().seq, 2);
                (ring.path().to_path_buf(), ring.identity(), prefix_len)
            };

            // Preserve the Store's checkpoint but lose either the whole ring
            // or only the committed tail, leaving record 1 and its header.
            if recreate {
                std::fs::remove_file(&ring_path)?;
            } else {
                let file = std::fs::OpenOptions::new().write(true).open(&ring_path)?;
                file.set_len(prefix_len)?;
                file.sync_all()?;
            }

            {
                let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
                let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
                let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
                if recreate {
                    assert_ne!(ring.identity(), identity);
                    assert_eq!(ring.next_seq()?, 1);
                } else {
                    assert_eq!(ring.identity(), identity);
                    assert_eq!(ring.next_seq()?, 3);
                    assert_eq!(ring.read_recent(10)?.len(), 1);
                }
                assert_eq!(rollups.flush_pending()?, Default::default());
                assert_eq!(rollup_totals(&rollups)?, (2, 25));
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 70_000, 30))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }

            // Reopen before replay to exercise both independently durable
            // files, including the new identity's lower sequence number.
            for expected_replayed in [1, 0] {
                let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
                let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
                let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
                assert_eq!(rollups.flush_pending()?.flushed_to_store, expected_replayed);
                assert_eq!(rollup_totals(&rollups)?, (3, 55));
                let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
                assert_eq!(checkpoint.ring_identity, ring.identity());
                assert_eq!(checkpoint.seq, if recreate { 1 } else { 3 });
            }
        }
        Ok(())
    }

    #[test]
    fn interrupted_ring_reservation_preserves_checkpoint_and_replay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("rollup.img");
        let ring_dir = dir.path().join("ring");
        let identity = {
            let pool = Pool::create_image(&img, 64 << 20, volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
            for (timestamp, value) in [(60_000, 10), (65_000, 15)] {
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", timestamp, value))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 2);
            assert_eq!(rollup_totals(&rollups)?, (2, 25));
            let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
            assert_eq!(checkpoint.ring_identity, ring.identity());
            assert_eq!(checkpoint.seq, 2);

            // One durable record remains uncheckpointed. Interrupt the next
            // reservation before any of its record bytes can be written.
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 70_000, 30))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            assert_eq!(ring.next_seq()?, 4);
            ring.interrupt_reservation_for_test()?;
            ring.identity()
        };

        {
            // The same open path is used at agent startup. Neither the
            // incarnation nor the checkpoint may be reset after a torn slot.
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq()?, 4);
            assert_eq!(ring.read_recent(10)?.len(), 3);
            let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
            assert_eq!(checkpoint.ring_identity, identity);
            assert_eq!(checkpoint.seq, 2);
            assert_eq!(rollup_totals(&rollups)?, (2, 25));
            assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
            assert_eq!(rollup_totals(&rollups)?, (3, 55));
            assert_eq!(rollups.flush_pending()?, Default::default());

            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 75_000, 40))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            assert_eq!(ring.next_seq()?, 5);
        }

        for expected_replayed in [1, 0] {
            let pool = Pool::open(std::slice::from_ref(&img), volume::Limits::default())?;
            let ring = Arc::new(TelemetryRingBuffer::open(&ring_dir)?);
            let rollups = TelemetryRollupStore::new(pool.raw_store(), Arc::clone(&ring));
            assert_eq!(ring.identity(), identity);
            assert_eq!(ring.next_seq()?, 5);
            assert_eq!(rollups.flush_pending()?.flushed_to_store, expected_replayed);
            assert_eq!(rollup_totals(&rollups)?, (4, 95));
            let checkpoint = rollups.load_replay_checkpoint()?.unwrap();
            assert_eq!(checkpoint.ring_identity, identity);
            assert_eq!(checkpoint.seq, 4);
        }
        Ok(())
    }

    #[test]
    fn concurrent_flushes_preserve_exact_totals_across_shared_and_distinct_handles() -> Result<()> {
        let (_dir, rollups) = harness(0)?;
        let rollups = Arc::new(rollups);

        // 1) Concurrent flushes on a single shared TelemetryRollupStore handle.
        for round in 0u64..4 {
            for i in 1u64..=4 {
                rollups.test_fault.store(REFUSE, Ordering::SeqCst);
                rollups.record_sample(TelemetrySample::point("m", 60_000, round * 10 + i))?;
                assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
            }
            let workers = 6usize;
            let barrier = Arc::new(std::sync::Barrier::new(workers));
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let r = Arc::clone(&rollups);
                    let b = Arc::clone(&barrier);
                    scope.spawn(move || {
                        b.wait();
                        r.flush_pending().unwrap();
                    });
                }
            });
            // Drain any transient backpressure left from contention.
            let _ = rollups.flush_pending()?;
        }
        let expected_count_1 = 16u64;
        let expected_sum_1: u64 = (0u64..4)
            .flat_map(|r| (1u64..=4).map(move |i| r * 10 + i))
            .sum();
        assert_eq!(rollup_totals(&rollups)?, (expected_count_1, expected_sum_1));

        // 2) Concurrent flushes across distinct TelemetryRollupStore handles sharing
        //    the same Store and TelemetryRingBuffer.
        let other = Arc::new(TelemetryRollupStore::new(
            Arc::clone(rollups.store()),
            Arc::clone(rollups.ring()),
        ));
        for v in [100u64, 200, 300, 400] {
            rollups.test_fault.store(REFUSE, Ordering::SeqCst);
            rollups.record_sample(TelemetrySample::point("m", 60_000, v))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        }
        let barrier = Arc::new(std::sync::Barrier::new(4));
        std::thread::scope(|scope| {
            for handle in [
                Arc::clone(&rollups),
                Arc::clone(&other),
                Arc::clone(&rollups),
                Arc::clone(&other),
            ] {
                let b = Arc::clone(&barrier);
                scope.spawn(move || {
                    b.wait();
                    handle.flush_pending().unwrap();
                });
            }
        });
        let _ = rollups.flush_pending()?;
        assert_eq!(
            rollup_totals(&rollups)?,
            (expected_count_1 + 4, expected_sum_1 + 1000)
        );
        Ok(())
    }

    #[test]
    fn unknown_commit_recovery_preserves_exact_totals_for_ring_replay() -> Result<()> {
        for fault in [COMMIT_THEN_UNKNOWN, COMMIT_THEN_IO, ABORT_THEN_UNKNOWN] {
            let (_dir, rollups) = harness(REFUSE)?;
            rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
            assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);

            // Inject the ambiguous commit fault on replay while also holding a new pending sample.
            rollups.record_sample(TelemetrySample::point("m", 65_000, 25))?;
            rollups.test_fault.store(fault, Ordering::SeqCst);
            let disrupted = rollups.flush_pending()?;
            assert_eq!(disrupted.flushed_to_store, 0);
            assert_eq!(disrupted.spilled_to_ring, 1);

            // Recovery flush must replay uncommitted records and skip committed ones.
            let recovery = rollups.flush_pending()?;
            let expected_recovered = if fault == ABORT_THEN_UNKNOWN { 2 } else { 1 };
            assert_eq!(recovery.flushed_to_store, expected_recovered);
            assert_eq!(rollup_totals(&rollups)?, (2, 35));

            // Subsequent flush and fresh handle over the same store/ring must be no-ops.
            assert_eq!(rollups.flush_pending()?, Default::default());
            let reopened =
                TelemetryRollupStore::new(Arc::clone(rollups.store()), Arc::clone(rollups.ring()));
            assert_eq!(reopened.flush_pending()?, Default::default());
            assert_eq!(rollup_totals(&reopened)?, (2, 35));
        }
        Ok(())
    }

    #[test]
    fn backpressure_during_ring_replay_does_not_respill_or_double_count() -> Result<()> {
        let (_dir, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        assert_eq!(rollups.ring().read_recent(10)?.len(), 1);

        rollups.test_fault.store(REFUSE, Ordering::SeqCst);
        let refused = rollups.flush_pending()?;
        assert_eq!(refused, Default::default());
        assert_eq!(rollups.ring().read_recent(10)?.len(), 1);
        assert_eq!(rollup_totals(&rollups)?, (0, 0));

        let replayed = rollups.flush_pending()?;
        assert_eq!(replayed.flushed_to_store, 1);
        assert_eq!(rollup_totals(&rollups)?, (1, 10));
        assert_eq!(rollups.flush_pending()?, Default::default());
        Ok(())
    }

    #[test]
    fn corrupt_replay_checkpoint_fails_closed() -> Result<()> {
        use crate::telemetry_rollup::types::MAX_PENDING_BUCKETS;

        let (_dir, rollups) = harness(REFUSE)?;
        rollups.record_sample(TelemetrySample::point("m", 60_000, 10))?;
        assert_eq!(rollups.flush_pending()?.spilled_to_ring, 1);
        rollups
            .store()
            .transaction(|tx| tx.put(super::RING_REPLAY_CHECKPOINT_KEY, b"bad"))?;
        assert!(matches!(rollups.flush_pending(), Err(Error::Corruption(_))));

        for i in 0..MAX_PENDING_BUCKETS - 1 {
            rollups.record_sample(TelemetrySample::point("m", 120_000 + i as u64 * 60_000, 1))?;
        }
        let limit_sample =
            TelemetrySample::point("m", 120_000 + (MAX_PENDING_BUCKETS - 1) as u64 * 60_000, 1);
        assert!(matches!(
            rollups.record_sample(limit_sample.clone()),
            Err(Error::Corruption(_))
        ));
        assert_eq!(rollups.pending.lock().len(), MAX_PENDING_BUCKETS);

        for i in 0..32 {
            let new_sample =
                TelemetrySample::point("m", 120_000 + (MAX_PENDING_BUCKETS + i) as u64 * 60_000, 1);
            assert!(matches!(
                rollups.record_sample(new_sample),
                Err(Error::Corruption(_))
            ));
            assert!(matches!(
                rollups.record_sample(limit_sample.clone()),
                Err(Error::Corruption(_))
            ));
            assert!(matches!(rollups.flush_pending(), Err(Error::Corruption(_))));
            assert_eq!(rollups.pending.lock().len(), MAX_PENDING_BUCKETS);
        }
        let snap = rollups.store().snapshot()?;
        assert_eq!(
            snap.get_with(
                super::RING_REPLAY_CHECKPOINT_KEY,
                |bytes| Ok(bytes.to_vec())
            )?,
            Some(b"bad".to_vec())
        );
        assert_eq!(rollups.ring().read_recent(10)?.len(), 1);
        assert_eq!(rollup_totals(&rollups)?, (0, 0));
        Ok(())
    }

    #[test]
    fn replay_checkpoint_codec_contract() {
        model::binary::contract::assert_codec_contract(
            &super::ReplayCheckpoint {
                ring_identity: [42; 16],
                seq: 123,
            },
            |checkpoint| Ok(super::encode_replay_checkpoint(checkpoint)),
            super::decode_replay_checkpoint,
        );
        model::binary::contract::assert_rejects_legacy_json(super::decode_replay_checkpoint);
    }
}
