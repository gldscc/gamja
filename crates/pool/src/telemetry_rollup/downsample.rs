//! Incremental dirty-window aggregation and durable pruned-child baseline accounting.

use super::{
    DownsampleReport, RollupBucket, RollupResolution, TelemetryRollupStore, encode_rollup_key,
    storage::KvBatch,
    types::{
        MAX_ENCODED_BUCKET_BYTES, MAX_METRIC_NAME_BYTES, decode_bucket, decode_prefixed_key,
        encode_bucket, encode_prefixed_key, is_expired,
    },
};
use model::{Error, Result};
use std::collections::BTreeSet;
use volume::{Snapshot, budget::WriteCost, fault::is_transient};

/// Durable per-parent accumulators of pruned source children, stored outside
/// `{1m,5m,1h}/` and updated atomically in the same pure-KV commit that
/// deletes expired source rows. Deleted atomically when the parent expires.
pub(super) const PRUNED_5M_PREFIX: &[u8] = b"\x82ops/pruned/5m/";
pub(super) const PRUNED_1H_PREFIX: &[u8] = b"\x82ops/pruned/1h/";

/// Durable dirty-window markers written atomically alongside source mutations
/// and deleted atomically once the target window has been recomputed.
pub(super) const DIRTY_5M_PREFIX: &[u8] = b"\x82ops/dirty/5m/";
pub(super) const DIRTY_1H_PREFIX: &[u8] = b"\x82ops/dirty/1h/";

/// Upper bound on windows aggregated per resolution per `downsample_and_prune`
/// tick so CPU, allocations, and pure-KV commit volume remain bounded
/// regardless of total retained history or replay backlog.
pub(super) const MAX_DOWNSAMPLE_WINDOWS_PER_TICK: usize = 256;

pub(super) const fn parent_resolution(resolution: RollupResolution) -> Option<RollupResolution> {
    match resolution {
        RollupResolution::OneMinute => Some(RollupResolution::FiveMinutes),
        RollupResolution::FiveMinutes => Some(RollupResolution::OneHour),
        RollupResolution::OneHour => None,
    }
}

pub(super) const fn dirty_prefix(resolution: RollupResolution) -> Option<&'static [u8]> {
    match resolution {
        RollupResolution::OneMinute => None,
        RollupResolution::FiveMinutes => Some(DIRTY_5M_PREFIX),
        RollupResolution::OneHour => Some(DIRTY_1H_PREFIX),
    }
}

pub(super) fn encode_dirty_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Option<Vec<u8>> {
    dirty_prefix(resolution).map(|prefix| encode_prefixed_key(prefix, bucket_start_ms, metric))
}

pub(super) fn encode_pruned_key(
    resolution: RollupResolution,
    bucket_start_ms: u64,
    metric: &str,
) -> Option<Vec<u8>> {
    let prefix = match resolution {
        RollupResolution::OneMinute => return None,
        RollupResolution::FiveMinutes => PRUNED_5M_PREFIX,
        RollupResolution::OneHour => PRUNED_1H_PREFIX,
    };
    Some(encode_prefixed_key(prefix, bucket_start_ms, metric))
}

pub(super) fn decode_checked_bucket(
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
pub(super) struct Window<'a> {
    pub(super) source: RollupResolution,
    pub(super) target: RollupResolution,
    pub(super) start: u64,
    pub(super) metric: &'a str,
}

impl<'a> Window<'a> {
    pub(super) fn for_child(source: RollupResolution, ts: u64, metric: &'a str) -> Option<Self> {
        let target = parent_resolution(source)?;
        Some(Self {
            source,
            target,
            start: target.align_ts(ts),
            metric,
        })
    }

    pub(super) fn parent_key(self) -> Vec<u8> {
        encode_rollup_key(self.target, self.start, self.metric)
    }

    pub(super) fn base_key(self) -> Result<Vec<u8>> {
        encode_pruned_key(self.target, self.start, self.metric)
            .ok_or_else(|| Error::corruption("invalid telemetry parent resolution"))
    }

    pub(super) fn normalize(self, child: RollupBucket) -> RollupBucket {
        RollupBucket {
            resolution: self.target,
            bucket_start_ms: self.start,
            ..child
        }
    }

    pub(super) fn empty_base(self) -> RollupBucket {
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

    pub(super) fn read_children_guarded(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
    ) -> Result<Option<RollupBucket>> {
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
            let raw = snap.get_with(&key, |bytes| Ok(bytes.to_vec()))?;
            if let Some(ref bytes) = raw {
                let child = decode_checked_bucket(bytes, self.source, ts, self.metric)?;
                match &mut live {
                    Some(acc) => acc.merge(&child),
                    None => live = Some(self.normalize(child)),
                }
            }
            batch.guard_observed(key, raw);
        }
        Ok(live)
    }

    /// Establish the accounting baseline for a pre-accounting parent in a
    /// standalone atomic pure-KV commit before changing its live children.
    fn stage_historical_base(self, snap: &Snapshot, batch: &mut KvBatch) -> Result<()> {
        let base_key = self.base_key()?;
        if snap.get_with(&base_key, |_| Ok(()))?.is_some() {
            return Ok(());
        }
        let parent_key = self.parent_key();
        let Some(parent_raw) = snap.get_with(&parent_key, |bytes| Ok(bytes.to_vec()))? else {
            return Ok(());
        };
        let mut base = decode_checked_bucket(&parent_raw, self.target, self.start, self.metric)?;
        if let Some(children) = self.read_children_guarded(snap, batch)? {
            base.count = base.count.saturating_sub(children.count);
            base.sum = base.sum.saturating_sub(children.sum);
        }
        batch.guard_absent(base_key.clone());
        batch.guard_equal(parent_key, parent_raw);
        batch.put(base_key, encode_bucket(&base)?);
        Ok(())
    }

    /// Load an already-staged base or confirm no pre-accounting parent exists.
    /// Fails closed if a pre-accounting parent was not staged beforehand.
    pub(super) fn load_staged_base_snap(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
    ) -> Result<Option<RollupBucket>> {
        let base_key = self.base_key()?;
        if let Some(raw) = snap.get_with(&base_key, |bytes| Ok(bytes.to_vec()))? {
            let decoded = decode_checked_bucket(&raw, self.target, self.start, self.metric)?;
            batch.guard_equal(base_key, raw);
            return Ok(Some(decoded));
        }
        let parent_key = self.parent_key();
        if snap.get_with(&parent_key, |_| Ok(()))?.is_some() {
            return Err(Error::ResourceExhausted(
                "telemetry rollup historical baseline not staged".into(),
            ));
        }
        batch.guard_absent(base_key);
        batch.guard_absent(parent_key);
        Ok(None)
    }

    fn stage_recompute(
        self,
        snap: &Snapshot,
        batch: &mut KvBatch,
        checked_upper: &mut BTreeSet<(u64, &'a str)>,
        dirty_upper: &mut BTreeSet<(u64, &'a str)>,
        now_ms: u64,
    ) -> Result<bool> {
        let live = self.read_children_guarded(snap, batch)?;
        let base = match self.load_staged_base_snap(snap, batch)? {
            Some(base) => base,
            None if live.is_some() => {
                // Persist even an empty base with the new parent. Its
                // presence distinguishes initialized parents from historical
                // summaries, including across restarts and concurrent handles.
                let base = self.empty_base();
                batch.put(self.base_key()?, encode_bucket(&base)?);
                base
            }
            None => return Ok(false),
        };
        let parent_key = self.parent_key();
        let old_parent_raw = snap.get_with(&parent_key, |bytes| Ok(bytes.to_vec()))?;
        let mut merged = base;
        if let Some(children) = live {
            merged.merge(&children);
        }
        let new_parent_bytes = encode_bucket(&merged)?;
        if old_parent_raw.as_deref() == Some(new_parent_bytes.as_slice()) {
            return Ok(false);
        }
        // A 5m write is itself a child mutation at the hourly tier.
        if let Some(upper) = Self::for_child(self.target, self.start, self.metric) {
            if checked_upper.insert((upper.start, upper.metric)) {
                upper.load_staged_base_snap(snap, batch)?;
            }
            if !is_expired(upper.target, upper.start, now_ms) {
                dirty_upper.insert((upper.start, upper.metric));
            }
        }
        batch.guard_observed(parent_key.clone(), old_parent_raw);
        batch.put(parent_key, new_parent_bytes);
        Ok(true)
    }
}

/// Called by both direct flush and ring replay before merging a child.
pub(super) fn require_parent_base_staged_snap(
    snap: &Snapshot,
    batch: &mut KvBatch,
    bucket: &RollupBucket,
) -> Result<()> {
    if let Some(window) =
        Window::for_child(bucket.resolution, bucket.bucket_start_ms, &bucket.metric)
    {
        window.load_staged_base_snap(snap, batch)?;
    }
    Ok(())
}

// Logical cost estimate used to size pure-KV batches within Store write limits.
pub(super) fn rollup_cost(operations: usize, puts: usize) -> WriteCost {
    let key_bytes = PRUNED_5M_PREFIX.len() + 9 + MAX_METRIC_NAME_BYTES;
    WriteCost {
        operations,
        bytes: operations * key_bytes + puts * MAX_ENCODED_BUCKET_BYTES,
    }
}

pub(super) fn slots(source: RollupResolution, target: RollupResolution) -> usize {
    (target.bucket_ms() / source.bucket_ms()) as usize
}

pub(super) fn base_check_cost() -> WriteCost {
    // Base get plus parent get when confirming no pre-accounting parent exists.
    rollup_cost(2, 0)
}

fn base_init_cost(source: RollupResolution, target: RollupResolution) -> WriteCost {
    // Base get, historical parent get, child gets, base put.
    rollup_cost(3 + slots(source, target), 1)
}

pub(super) fn merge_cost() -> WriteCost {
    // Staged-base check for the 5m parent, minute get/put, and dirty marker put.
    base_check_cost() + rollup_cost(3, 1)
}

pub(super) fn recompute_cost(source: RollupResolution, target: RollupResolution) -> WriteCost {
    // Child gets, staged-base check, optional empty-base put, parent put,
    // dirty marker delete/put, plus staged-base check for the next tier.
    let upper = parent_resolution(target).map_or(WriteCost::default(), |_| base_check_cost());
    rollup_cost(slots(source, target) + 5, 2) + upper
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

        let Some(w5) = self.aggregate_dirty_windows(
            RollupResolution::OneMinute,
            RollupResolution::FiveMinutes,
            now_ms,
        )?
        else {
            return Ok(report);
        };
        report.written_5m = w5;

        let Some(w1h) = self.aggregate_dirty_windows(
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

    /// Stage missing historical baselines for `source -> parent` windows in
    /// individually affordable atomic pure-KV commits before mutating children.
    /// Drops the scanning snapshot before committing so `max_read_views == 1`
    /// is always respected.
    pub(super) fn stage_historical_bases<'a>(
        &self,
        source: RollupResolution,
        windows: impl IntoIterator<Item = (u64, &'a str)>,
    ) -> Result<()> {
        let Some(target) = parent_resolution(source) else {
            return Ok(());
        };
        let mut unique: BTreeSet<(u64, &'a str)> = BTreeSet::new();
        for (ts, metric) in windows {
            unique.insert((target.align_ts(ts), metric));
        }
        if unique.is_empty() {
            return Ok(());
        }
        let missing: Vec<(u64, &'a str)> = {
            let snap = self.store.snapshot()?;
            let mut missing = Vec::new();
            for (start, metric) in unique {
                let window = Window {
                    source,
                    target,
                    start,
                    metric,
                };
                let has_base = snap.get_with(&window.base_key()?, |_| Ok(()))?.is_some();
                if !has_base && snap.get_with(&window.parent_key(), |_| Ok(()))?.is_some() {
                    missing.push((start, metric));
                }
            }
            missing
        };
        if missing.is_empty() {
            return Ok(());
        }
        let batch_limit =
            self.rollup_batch_limit(base_init_cost(source, target), WriteCost::default());
        for chunk in missing.chunks(batch_limit) {
            self.run_kv_cas(|snap| {
                let mut batch = KvBatch::default();
                for &(start, metric) in chunk {
                    let window = Window {
                        source,
                        target,
                        start,
                        metric,
                    };
                    window.stage_historical_base(snap, &mut batch)?;
                }
                Ok((batch, ()))
            })?;
        }
        Ok(())
    }

    /// Stream only newly changed windows from `dirty/{5m,1h}/`, bounded by
    /// [`MAX_DOWNSAMPLE_WINDOWS_PER_TICK`] and batch write limits.
    /// Returns `Ok(None)` when a transient store outage/congestion aborts background work.
    fn aggregate_dirty_windows(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        now_ms: u64,
    ) -> Result<Option<usize>> {
        let Some(prefix) = dirty_prefix(target) else {
            return Ok(Some(0));
        };
        let batch_limit =
            self.rollup_batch_limit(recompute_cost(source, target), WriteCost::default());
        let mut written = 0usize;
        let mut remaining = MAX_DOWNSAMPLE_WINDOWS_PER_TICK;
        let mut cursor: Option<Vec<u8>> = None;

        while remaining > 0 {
            let page_limit = batch_limit.min(remaining);
            let page = match self
                .store
                .snapshot()
                .and_then(|snap| snap.scan_prefix(prefix, cursor.as_deref(), page_limit))
            {
                Ok(page) => page,
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            if page.entries.is_empty() {
                break;
            }
            let page_len = page.entries.len();
            let mut live_targets: Vec<(u64, &str, &[u8])> = Vec::with_capacity(page_len);
            let mut expired_keys: Vec<&[u8]> = Vec::new();
            for (key, _) in &page.entries {
                if let Some((target_ts, metric)) = decode_prefixed_key(prefix, key) {
                    if is_expired(target, target_ts, now_ms) {
                        expired_keys.push(key.as_slice());
                    } else {
                        live_targets.push((target_ts, metric, key.as_slice()));
                    }
                } else {
                    expired_keys.push(key.as_slice());
                }
            }
            let result =
                self.recompute_dirty_page(source, target, now_ms, &live_targets, &expired_keys);
            match result {
                Ok(count) => written += count,
                Err(err) if is_transient(&err) => return Ok(None),
                Err(err) => return Err(err),
            }
            remaining = remaining.saturating_sub(page_len);
            cursor = page.next_cursor.clone();
            if cursor.is_none() {
                break;
            }
        }
        Ok(Some(written))
    }

    fn recompute_dirty_page(
        &self,
        source: RollupResolution,
        target: RollupResolution,
        now_ms: u64,
        live_targets: &[(u64, &str, &[u8])],
        expired_keys: &[&[u8]],
    ) -> Result<usize> {
        if live_targets.is_empty() {
            if !expired_keys.is_empty() {
                let mut batch = KvBatch::default();
                for key in expired_keys {
                    batch.delete((*key).to_vec());
                }
                let _ = self.commit_kv_batch(&batch)?;
            }
            return Ok(0);
        }
        self.stage_historical_bases(
            source,
            live_targets.iter().map(|(ts, metric, _)| (*ts, *metric)),
        )?;
        self.stage_historical_bases(
            target,
            live_targets.iter().map(|(ts, metric, _)| (*ts, *metric)),
        )?;
        self.run_kv_cas(|snap| {
            let mut batch = KvBatch::default();
            let mut checked_upper = BTreeSet::new();
            let mut dirty_upper = BTreeSet::new();
            let mut count = 0usize;
            for &(target_ts, metric, dirty_key) in live_targets {
                let window = Window {
                    source,
                    target,
                    start: target_ts,
                    metric,
                };
                if window.stage_recompute(
                    snap,
                    &mut batch,
                    &mut checked_upper,
                    &mut dirty_upper,
                    now_ms,
                )? {
                    count += 1;
                }
                batch.delete(dirty_key.to_vec());
            }
            for &(upper_ts, metric) in &dirty_upper {
                if let Some(upper_target) = parent_resolution(target)
                    && let Some(dirty_key) = encode_dirty_key(upper_target, upper_ts, metric)
                {
                    batch.put(dirty_key, Vec::new());
                }
            }
            for key in expired_keys {
                batch.delete((*key).to_vec());
            }
            Ok((batch, count))
        })
    }
}
