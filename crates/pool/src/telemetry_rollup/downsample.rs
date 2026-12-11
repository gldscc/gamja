//! Window aggregation and TTL pruning, including atomic pruned-child accounting.

use super::{
    DownsampleReport, RollupBucket, RollupResolution, TelemetryRollupStore, encode_rollup_key,
    types::{
        MAX_ENCODED_BUCKET_BYTES, MAX_METRIC_NAME_BYTES, decode_bucket, encode_bucket, is_expired,
    },
};
use model::{Error, Result};
use std::collections::BTreeSet;
use volume::{Transaction, budget::WriteCost, fault::is_transient};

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

/// A fixed-size fan-in window. A materialized parent always has a durable
/// pruned base (possibly empty), established before any child mutation.
#[derive(Clone, Copy)]
struct Window<'a> {
    source: RollupResolution,
    target: RollupResolution,
    start: u64,
    metric: &'a str,
}

impl<'a> Window<'a> {
    fn for_child(source: RollupResolution, ts: u64, metric: &'a str) -> Option<Self> {
        let target = parent_resolution(source)?;
        Some(Self {
            source,
            target,
            start: target.align_ts(ts),
            metric,
        })
    }

    fn parent_key(self) -> Vec<u8> {
        encode_rollup_key(self.target, self.start, self.metric)
    }

    fn base_key(self) -> Result<Vec<u8>> {
        encode_pruned_key(self.target, self.start, self.metric)
            .ok_or_else(|| Error::corruption("invalid telemetry parent resolution"))
    }

    fn normalize(self, child: RollupBucket) -> RollupBucket {
        RollupBucket {
            resolution: self.target,
            bucket_start_ms: self.start,
            ..child
        }
    }

    fn empty_base(self) -> RollupBucket {
        RollupBucket {
            metric: self.metric.to_owned(),
            resolution: self.target,
            bucket_start_ms: self.start,
            count: 0,
            sum: 0,
            min: u64::MAX,
            max: 0,
            last: 0,
            last_observed_at_ms: self.start,
        }
    }

    fn read_children(self, tx: &mut Transaction<'_>) -> Result<Option<RollupBucket>> {
        let mut live: Option<RollupBucket> = None;
        for slot in 0..slots(self.source, self.target) {
            let Some(ts) = self
                .start
                .checked_add(slot as u64 * self.source.bucket_ms())
            else {
                // The final partial window cannot contain an unrepresentable slot.
                break;
            };
            let key = encode_rollup_key(self.source, ts, self.metric);
            if let Some(bytes) = tx.get(&key)? {
                let child = decode_checked_bucket(bytes.as_slice(), self.source, ts, self.metric)?;
                match &mut live {
                    Some(acc) => acc.merge(&child),
                    None => live = Some(self.normalize(child)),
                }
            }
        }
        Ok(live)
    }

    /// Establish the accounting baseline for pre-accounting parents before
    /// changing their live children. Subtract only the surviving contribution
    /// from additive fields. Extrema and last are idempotent under merge:
    /// retaining the historical envelope preserves known observations even
    /// when their individual source rows are no longer present.
    ///
    /// Counts/sums are already saturating; a stale parent may be smaller than
    /// its live children, and no deleted information can be reconstructed
    /// beyond what its persisted summary still contains.
    fn load_base(
        self,
        tx: &mut Transaction<'_>,
        live: impl FnOnce(&mut Transaction<'_>) -> Result<Option<RollupBucket>>,
    ) -> Result<Option<RollupBucket>> {
        let key = self.base_key()?;
        if let Some(bytes) = tx.get(&key)? {
            return decode_checked_bucket(bytes.as_slice(), self.target, self.start, self.metric)
                .map(Some);
        }
        let Some(bytes) = tx.get(&self.parent_key())? else {
            return Ok(None);
        };
        let mut base =
            decode_checked_bucket(bytes.as_slice(), self.target, self.start, self.metric)?;
        if let Some(children) = live(tx)? {
            base.count = base.count.saturating_sub(children.count);
            base.sum = base.sum.saturating_sub(children.sum);
        }
        tx.put(&key, &encode_bucket(&base)?)?;
        Ok(Some(base))
    }

    fn prepare_child_change(self, tx: &mut Transaction<'_>) -> Result<()> {
        self.load_base(tx, |tx| self.read_children(tx))?;
        Ok(())
    }

    fn write_parent(
        self,
        tx: &mut Transaction<'_>,
        mut base: RollupBucket,
        live: Option<RollupBucket>,
    ) -> Result<()> {
        // A 5m write is itself a child mutation at the hourly tier.
        if let Some(upper) = Self::for_child(self.target, self.start, self.metric) {
            upper.prepare_child_change(tx)?;
        }
        if let Some(children) = live {
            base.merge(&children);
        }
        tx.put_if_changed(&self.parent_key(), &encode_bucket(&base)?)
    }

    fn recompute(self, tx: &mut Transaction<'_>) -> Result<bool> {
        let live = self.read_children(tx)?;
        let base = match self.load_base(tx, |_| Ok(live.clone()))? {
            Some(base) => base,
            None if live.is_some() => {
                // Persist even an empty base with the new parent. Its
                // presence distinguishes initialized parents from historical
                // summaries, including across restarts and concurrent handles.
                let base = self.empty_base();
                tx.put(&self.base_key()?, &encode_bucket(&base)?)?;
                base
            }
            None => return Ok(false),
        };
        self.write_parent(tx, base, live)?;
        Ok(true)
    }
}

/// Called by both direct flush and ring replay before merging a child.
pub(super) fn prepare_parent_for_child_write(
    tx: &mut Transaction<'_>,
    bucket: &RollupBucket,
) -> Result<()> {
    if let Some(window) =
        Window::for_child(bucket.resolution, bucket.bucket_start_ms, &bucket.metric)
    {
        window.prepare_child_change(tx)?;
    }
    Ok(())
}

// Transaction::get and delete charge key bytes, put charges key + value.
// Use a worst-case valid metric and encoded value to bound logical bytes.
pub(super) fn rollup_cost(operations: usize, puts: usize) -> WriteCost {
    let key_bytes = PRUNED_5M_PREFIX.len() + 9 + MAX_METRIC_NAME_BYTES;
    WriteCost {
        operations,
        bytes: operations * key_bytes + puts * MAX_ENCODED_BUCKET_BYTES,
    }
}

fn slots(source: RollupResolution, target: RollupResolution) -> usize {
    (target.bucket_ms() / source.bucket_ms()) as usize
}

fn base_init_cost(source: RollupResolution) -> WriteCost {
    parent_resolution(source).map_or(WriteCost::default(), |target| {
        // Base get, historical parent get, child gets, base put.
        rollup_cost(3 + slots(source, target), 1)
    })
}

pub(super) fn merge_cost() -> WriteCost {
    // Before the direct/replayed minute get + put, initialize its parent.
    base_init_cost(RollupResolution::OneMinute) + rollup_cost(2, 1)
}

fn recompute_cost(source: RollupResolution, target: RollupResolution) -> WriteCost {
    // Child gets, base get, historical parent get, base put, parent put,
    // plus initialization of the next tier before changing its child.
    rollup_cost(slots(source, target) + 4, 2) + base_init_cost(target)
}

fn prune_cost(source: RollupResolution) -> WriteCost {
    // Source get/delete, own base get/delete (for materialized parents).
    let own = rollup_cost(
        if source == RollupResolution::OneMinute {
            2
        } else {
            4
        },
        0,
    );
    parent_resolution(source).map_or(own, |target| {
        // Initialize base before deletion, fold it with one put, read the
        // remaining children, put the parent and initialize its upper tier.
        own + base_init_cost(source)
            + rollup_cost(slots(source, target) + 2, 2)
            + base_init_cost(target)
    })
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

        let Some(w5) = self.aggregate_resolution(
            RollupResolution::OneMinute,
            RollupResolution::FiveMinutes,
            now_ms,
        )?
        else {
            return Ok(report);
        };
        report.written_5m = w5;

        let Some(w1h) = self.aggregate_resolution(
            RollupResolution::FiveMinutes,
            RollupResolution::OneHour,
            now_ms,
        )?
        else {
            return Ok(report);
        };
        report.written_1h = w1h;

        #[cfg(test)]
        if let Some(hook) = self.test_before_prune.lock().take() {
            hook();
        }

        report.pruned_1m = self.prune_resolution(RollupResolution::OneMinute, now_ms)?;
        report.pruned_5m = self.prune_resolution(RollupResolution::FiveMinutes, now_ms)?;
        report.pruned_1h = self.prune_resolution(RollupResolution::OneHour, now_ms)?;
        Ok(report)
    }

    /// Returns `Ok(None)` when a transient store outage/congestion aborts background work non-blockingly.
    fn aggregate_resolution(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        now_ms: u64,
    ) -> Result<Option<usize>> {
        let batch_limit =
            self.rollup_batch_limit(recompute_cost(source, target), WriteCost::default());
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
                let window = Window {
                    source,
                    target,
                    start: *target_ts,
                    metric,
                };
                if window.recompute(tx)? {
                    count += 1;
                }
            }
            Ok(())
        })?;
        Ok(count)
    }

    fn prune_resolution(&self, resolution: RollupResolution, now_ms: u64) -> Result<usize> {
        let Some(cutoff_ms) = now_ms.checked_sub(resolution.ttl_ms()) else {
            return Ok(0);
        };
        let prune_batch_limit =
            self.rollup_batch_limit(prune_cost(resolution), WriteCost::default());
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
                    // Initialize the parent against the pre-delete children.
                    let parent = Window::for_child(resolution, *ts, metric)
                        .filter(|window| !is_expired(window.target, window.start, now_ms));
                    let base = parent
                        .map(|window| window.load_base(tx, |tx| window.read_children(tx)))
                        .transpose()?
                        .flatten();
                    tx.delete(source_key)?;
                    if let Some(own_pruned_key) = encode_pruned_key(resolution, *ts, metric)
                        && tx.get(&own_pruned_key)?.is_some()
                    {
                        tx.delete(&own_pruned_key)?;
                    }
                    if let Some(window) = parent {
                        let mut folded = base.unwrap_or_else(|| window.empty_base());
                        folded.merge(&bucket);
                        tx.put(&window.base_key()?, &encode_bucket(&folded)?)?;
                        let live = window.read_children(tx)?;
                        window.write_parent(tx, folded, live)?;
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
