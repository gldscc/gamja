//! Window aggregation and TTL pruning, including atomic pruned-child accounting.

use super::{
    DownsampleReport, RollupBucket, RollupResolution, TelemetryRollupStore, encode_rollup_key,
    types::{decode_bucket, encode_bucket, is_expired},
};
use model::{Error, Result};
use std::collections::BTreeSet;
use volume::fault::is_transient;

/// Durable per-parent accumulators of pruned source children, stored outside
/// `{1m,5m,1h}/` and updated atomically in the same Store transaction that
/// deletes expired source rows. Deleted atomically when the parent expires.
pub(super) const PRUNED_5M_PREFIX: &[u8] = b"\x82ops/pruned/5m/";
pub(super) const PRUNED_1H_PREFIX: &[u8] = b"\x82ops/pruned/1h/";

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

impl TelemetryRollupStore {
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
}
